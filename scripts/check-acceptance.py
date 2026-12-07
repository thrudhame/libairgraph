#!/usr/bin/env python3
"""Verify consumer-level causality without cross-process clock comparisons."""
import argparse
import itertools
import json
from pathlib import Path
import re


class InvalidReceipt(ValueError):
    pass


def require(condition, why):
    if not condition:
        raise InvalidReceipt(why)


def read_rows(path):
    with path.open(encoding="utf-8") as stream:
        rows = [json.loads(line) for line in stream]
    require(rows and all(isinstance(row, dict) for row in rows), f"invalid rows: {path.name}")
    return rows


def runs(rows, count):
    result = [list(group) for _, group in itertools.groupby(rows, lambda row: row["process"])]
    require(len(result) == count and len({group[0]["process"] for group in result}) == count,
            "missing or repeated process start")
    for group in result:
        require(all(type(row["seq"]) is int for row in group) and
                [row["seq"] for row in group] == list(range(1, len(group) + 1)), "invalid process order")
        require(group[0]["event"] == "started" and group[-1]["event"] == "stopped", "incomplete run")
    return result


def select(rows, event, **fields):
    return [row for row in rows if row["event"] == event and all(row.get(k) == v for k, v in fields.items())]


def first(rows, event, **fields):
    matches = select(rows, event, **fields)
    require(matches, f"missing {event}: {fields}")
    return matches[0]


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and int(value, 16) != 0


def check_profile(profile, rows):
    expect_early = profile == "relaxed"
    started = rows[0]
    require(started["profile"] == profile and started["trace"] is True and
            started["ask_while_discovering"] is expect_early and started["withhold"] is False,
            "wrong profile flags")
    if expect_early:
        return
    for get in select(rows, "get_issued"):
        key = {k: get[k] for k in ("pull", "generation", "shelf", "depth")}
        before = [row for row in rows if row["seq"] < get["seq"]]
        directory = first(before, "directory_settled", **key)
        issued = select(before, "index_issued", **key)
        require(set(directory["members"]) <= {row["peer"] for row in issued}, "GET before all INDEX issued")


def exchange(rows, remote_rows, observed, request_kind):
    token, peer_pointer = observed["token"], observed["pointer"]
    require(digest(token), "invalid wire token")
    before = [row for row in rows if row["seq"] < observed["seq"]]
    send = first(before, "udp_sent", token=token, pointer=peer_pointer, reply=False)
    received = first([row for row in before if row["seq"] > send["seq"]],
                     "udp_received", token=token, pointer=peer_pointer)
    require(received["generation"] == observed["generation"], "stale transport generation")
    bind = rows[0]["bind"]
    peer_receive = first(remote_rows, "udp_received", token=token, pointer=bind)
    peer_reply = first(remote_rows, "udp_sent", token=token, pointer=bind, reply=True)
    require(peer_reply["process"] == peer_receive["process"] and peer_reply["seq"] > peer_receive["seq"],
            "remote reply is not owned by its received request")
    if request_kind:
        issued = first(before, request_kind, token=token, peer=observed["peer"], shelf=observed["shelf"],
                       generation=observed["generation"])
        require(issued["seq"] < send["seq"], "UDP before issued ask")
    return token


def check_causal_chain(seed, writer, reader, placement, message, *, join=True):
    require(message["entry_id"] == placement["entry_id"] and digest(message["entry_id"]), "wrong entry")
    require(position(message) == position(placement), "position mismatch")
    before = [row for row in reader if row["seq"] < message["seq"]]
    before_peers = {group[0]["bind"]: group for group in (seed, writer)}
    result = {}
    if join:
        joined = first(before, "join_accepted", pointer=seed[0]["bind"])
        result["join"] = exchange(before, seed, joined, None)
        require(first(before, "remote_joined", pointer=joined["pointer"], peer=joined["peer"])["seq"] > joined["seq"],
                "join signal preceded actual response")
    data = next((row for row in select(before, "data_verified")
                 if placement["blob_id"] in row["blobs"] and row["pointer"] in before_peers), None)
    require(data is not None and digest(placement["blob_id"]), "no remotely verified DATA for placed blob")
    result["get_data"] = exchange(before, before_peers[data["pointer"]], data, "get_issued")
    listings = [row for row in select(before, "index_listing") if row["seq"] < data["seq"] and
                row["pointer"] in before_peers and writer_id(writer) in row["holders"]]
    require(listings, "INDEX did not return the writer as a holder")
    listing = listings[0]
    result["index"] = exchange(before, before_peers[listing["pointer"]], listing, "index_issued")
    return result


def position(row):
    epoch, counter = row["epoch"], row["position"]
    require(type(epoch) is int and type(counter) is int and min(epoch, counter) >= 0, "invalid position")
    return epoch, counter


def writer_id(rows):
    value = first(rows, "local_ready")["ring_id"]
    require(digest(value), "invalid writer identity")
    return value


def check_restart(writer_first, writer_again, readers, first_item):
    writer_states = [first(group, "durable_state") for group in (writer_first, writer_again)]
    require(writer_states[0]["author"] == writer_states[1]["author"] and
            len(writer_states[0]["author"]) == 2 and all(map(digest, writer_states[0]["author"])) and
            writer_states[0]["conversation"] == writer_states[1]["conversation"], "writer identity changed")
    ring = [first(group, "durable_ring") for group in (writer_first, writer_again)]
    for key in ("edition", "ring_id", "pointer"):
        require(ring[0][key] == ring[1][key], "not a stable edition/pointer/identity restart")
    exact = [first(group, "durable_exact", entry_id=first_item["entry_id"]) for group in (writer_first, writer_again)]
    for key in ("blob_id", "digest", "epoch", "position"):
        require(exact[0][key] == exact[1][key], "committed bytes/position changed on reopen")
    require(exact[0]["blob_id"] == first_item["blob_id"] and digest(exact[0]["digest"]), "unsigned receipt of exact bytes")
    first_read, wake, reopened = readers
    offline = first(first_read, "status", online=False, airplane=True, bound=None)
    require(first(first_read, "offline", airplane=True)["seq"] < offline["seq"] and
            not select(first_read, "message") and not any(row["event"].startswith("udp_") and row["seq"] > offline["seq"] for row in first_read),
            "not offline before publish")
    sleeping = first(wake, "status", online=False, airplane=True, bound=None)
    waking = first(wake, "airplane_set", on=False)
    require(sleeping["seq"] < waking["seq"], "airplane was not persisted")
    require(offline["ring_id"] == sleeping["ring_id"] and digest(offline["ring_id"]), "reader identity changed before wake")
    state = [first(group, "durable_state") for group in readers]
    require(digest(state[0]["conversation"]) and all(row["conversation"] == state[0]["conversation"] and
            row["author"] == [] for row in state), "reader capability or authority changed")
    for group in (wake, reopened):
        show = first(group, "show")
        require(len(show["items"]) == 1 and show["items"][0]["entry_id"] == first_item["entry_id"], "missing/duplicate app inbox readback")
    return exact[0]["digest"]


def one_message(rows, expected):
    messages = select(rows, "message")
    require([row["text"] for row in messages] == [expected], "wrong plaintext or duplicate delivery")
    return messages[0]


def check(profile, seed_rows, writer_rows, reader_rows, order, expect, expect_next):
    (seed,) = runs(seed_rows, 1)
    w1, w2 = runs(writer_rows, 2)
    r1, r2, r3 = runs(reader_rows, 3)
    for group in (seed, w1, w2, r1, r2, r3):
        check_profile(profile, group)
    require(len({group[0]["bind"] for group in (seed, w1, r1)}) == 3 and
            w1[0]["bind"] == w2[0]["bind"] and r1[0]["bind"] == r2[0]["bind"] == r3[0]["bind"],
            "expected three distinct nodes and stable pointers")
    checkpoints = [("reader-stopped-offline", r1), ("writer-submit", w1),
                   ("writer-reopened", w2), ("reader-wake", r2), ("reader-reopened", r3), ("writer-submit-next", w2)]
    require(order == [{"step": step, "process": rows[0]["process"]} for step, rows in checkpoints], "wrong operator action order")
    seed_ready = first(seed, "local_ready")
    join = first(w1, "join_accepted", peer=seed_ready["ring_id"], pointer=seed[0]["bind"])
    exchange(w1, seed, join, None)
    reg = first(w1, "register_accepted")
    first_item, next_item = first(w1, "content_placed"), first(w2, "content_placed")
    require(join["seq"] < reg["seq"] < first(w1, "publish_submitted")["seq"] < first_item["seq"], "writer not joined, registered and committed in order")
    require(next_item["entry_id"] != first_item["entry_id"] and position(next_item) > position(first_item), "next position not later")
    first_message, next_message = one_message(r2, expect), one_message(r3, expect_next)
    require(first(r2, "airplane_set", on=False)["seq"] < first_message["seq"] < first(r2, "show")["seq"] and
            first(r3, "show")["seq"] < next_message["seq"], "wrong order of wake and readback")
    for group in (r2, r3):
        require(first(group, "show")["items"][0]["text"] == expect, "persisted plaintext did not match")
    chain = check_causal_chain(seed, w2, r2, first_item, first_message)
    next_chain = check_causal_chain(seed, w2, r3, next_item, next_message, join=False)
    exact = check_restart(w1, w2, (r1, r2, r3), first_item)
    return {"result": "PASS", "platform": "linux", "profile": profile, "first": first_item,
            "next": next_item, "tokens": chain, "next_tokens": next_chain, "exact_digest": exact}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=("relaxed", "paranoid"))
    for name in ("seed", "writer", "reader", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--expect", required=True)
    parser.add_argument("--expect-next", required=True)
    args = parser.parse_args()
    try:
        order = args.reader.with_name("order.jsonl")
        result = check(args.profile, *(read_rows(path) for path in (args.seed, args.writer, args.reader, order)),
                       args.expect, args.expect_next)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, IndexError, TypeError) as err:
        parser.exit(1, f"FAIL linux {args.profile}: {err}\n")
    print(f"PASS linux {args.profile}: seed join, offline -> write -> wake -> discover -> pull -> decrypt, restart")


if __name__ == "__main__":
    main()
