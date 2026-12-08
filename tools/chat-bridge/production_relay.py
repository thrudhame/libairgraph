"""Route the three production Delta Chat rooms to the Architect writer."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from time import sleep
from urllib.parse import urlsplit

from delta_chat import CONTACT, RELAY, DeltaError, McpClient, architect_text, valid_id
from room_input import SOCKET_NAME, request_publish


ROOMS = {
    22: ("airgraph \N{EM DASH} linux", "ark", 462),
    23: ("airgraph \N{EM DASH} mac", "antonych", 473),
    24: ("airgraph \N{EM DASH} windows", "windows", 465),
}
SESSION_ID = "airgraph-production-bridge"
START_LINE = 11


def read_production_connection(path):
    try:
        relay = json.loads(path.read_text(encoding="utf-8"))["plugins"][8]["options"]["relays"]["delta-chat"]
        url, auth = relay["url"], relay["headers"]["Authorization"]
        parsed = urlsplit(url)
        if (parsed.scheme, parsed.hostname, parsed.port, parsed.path) != (
            "http", "delta-chat-mcp.home", 8080, "/mcp"
        ) or parsed.username is not None or parsed.query or parsed.fragment:
            raise ValueError()
        if not re.fullmatch(r"Bearer [A-Za-z0-9._~+/=-]+", auth):
            raise ValueError()
        return url, auth
    except (OSError, ValueError, IndexError, KeyError, TypeError, AttributeError):
        raise DeltaError("Could not read the production relay from the OpenCode overlay") from None


def room_bindings(mcp):
    all_chats = mcp.call("list_chats")["chats"]
    result = {}
    for chat in all_chats:
        room = chat.get("id")
        if room in ROOMS:
            if (room in result or chat.get("name") != ROOMS[room][0]
                    or chat.get("type") != "Group" or chat.get("isEncrypted") is not True
                    or set(chat.get("contactIds", ())) != {RELAY, CONTACT}):
                raise DeltaError(f"Production room {room} did not match its binding")
            result[room] = chat
    if set(result) != set(ROOMS):
        raise DeltaError("A production Delta Chat room is missing")
    return result


def subscribe_rooms(mcp):
    for room in ROOMS:
        mcp.call("room_subscribe", chat_id=room, session_id=SESSION_ID)
        print(f"Production room {room}: subscribed as {SESSION_ID}", flush=True)


def history_after(mcp, room, anchor, limit=100):
    seen = {anchor}
    while True:
        rows = mcp.call("read_messages", chat_id=room, after_id=anchor, limit=limit)["messages"]
        if not rows:
            return
        for msg in rows:
            if not valid_id(msg.get("id")) or msg.get("chatId") != room or msg["id"] in seen:
                raise DeltaError("Unexpected production room history")
            anchor = msg["id"]
            seen.add(anchor)
            yield msg


def first_offset(log):
    with log.open("rb") as file:
        inode = os.fstat(file.fileno()).st_ino
        for _ in range(START_LINE):
            if not file.readline().endswith(b"\n"):
                raise DeltaError("Architect log is missing the migration boundary")
        return inode, file.tell()


def read_log_row(log, inode, offset):
    with log.open("rb") as file:
        info = os.fstat(file.fileno())
        if info.st_ino != inode or info.st_size < offset:
            raise DeltaError("Architect log was replaced or truncated")
        file.seek(offset)
        line = file.readline()
        if not line.endswith(b"\n"):
            return None
        try:
            row = json.loads(line)
            if (row["bot"] not in {bot for _, bot, _ in ROOMS.values()}
                    or not isinstance(row["text"], str) or not row["text"].strip()
                    or not re.fullmatch("[0-9a-f]{64}", row["entry_id"])):
                raise ValueError()
        except (ValueError, KeyError, TypeError):
            raise DeltaError("Architect log has an invalid row") from None
        return row, file.tell()


class CursorStore:
    def __init__(self, db, log):
        self.db = db
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS room (
                id INTEGER PRIMARY KEY, incoming INTEGER NOT NULL,
                line INTEGER NOT NULL, offset INTEGER NOT NULL, inode INTEGER NOT NULL,
                last_send INTEGER, pending_anchor INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
                paused INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS received (room INTEGER, message INTEGER, PRIMARY KEY(room, message));
            CREATE TABLE IF NOT EXISTS forwarded (room INTEGER, entry TEXT, PRIMARY KEY(room, entry));
        """)
        rows = {r[0] for r in db.execute("SELECT id FROM room")}
        if not rows:
            inode, offset = first_offset(log)
            with db:
                db.executemany("INSERT INTO room (id,incoming,line,offset,inode) VALUES (?,?,?,?,?)",
                               [(room, start, START_LINE, offset, inode) for room, (_, _, start) in ROOMS.items()])
        elif rows != set(ROOMS):
            raise DeltaError("Production room cursor set does not match the deployment")

    def get(self, room):
        return self.db.execute("SELECT * FROM room WHERE id=?", (room,)).fetchone()

    def received(self, room, msg_id):
        return self.db.execute("SELECT 1 FROM received WHERE room=? AND message=?", (room, msg_id)).fetchone() is not None

    def published(self, room, msg_id):
        with self.db:
            self.db.execute("INSERT INTO received VALUES (?,?)", (room, msg_id))
            self.db.execute("UPDATE room SET incoming=? WHERE id=?", (msg_id, room))

    def forwarded(self, room, entry):
        return self.db.execute("SELECT 1 FROM forwarded WHERE room=? AND entry=?", (room, entry)).fetchone() is not None

    def advance(self, room, offset, entry=None, sent_id=None):
        with self.db:
            if entry is not None:
                self.db.execute("INSERT INTO forwarded VALUES (?,?)", (room, entry))
            self.db.execute("UPDATE room SET line=line+1, offset=?, pending_anchor=NULL, attempts=0, "
                            "last_send=coalesce(?,last_send) WHERE id=?", (offset, sent_id, room))

    def attempt(self, room, anchor):
        with self.db:
            self.db.execute("UPDATE room SET pending_anchor=?, attempts=attempts+1 WHERE id=?", (anchor, room))

    def pause(self, room):
        with self.db:
            self.db.execute("UPDATE room SET paused=1 WHERE id=?", (room,))


def publish_incoming(mcp, store, room, publish):
    _, bot, boundary = ROOMS[room]
    # A late arrival can sort before the last processed row. Keep the fixed
    # migration cutoff and a receipt set rather than comparing numeric IDs.
    for msg in history_after(mcp, room, boundary):
        text = architect_text(msg)
        if text is not None and not store.received(room, msg["id"]):
            if not publish(room, msg["id"], f"@{bot} {text}"):
                return
            store.published(room, msg["id"])


def matching_send(mcp, room, anchor, text):
    for msg in history_after(mcp, room, anchor):
        if msg.get("fromSelf") and not msg.get("isInfo") and msg.get("text") == text:
            return msg["id"]
    return None


def forward_outgoing(mcp, store, log, room, anchor):
    cursor = store.get(room)
    next_line = read_log_row(log, cursor["inode"], cursor["offset"])
    while next_line is not None:
        row, offset = next_line
        if row["bot"] == ROOMS[room][1] and not store.forwarded(room, row["entry_id"]):
            break
        store.advance(room, offset)
        cursor = store.get(room)
        next_line = read_log_row(log, cursor["inode"], cursor["offset"])
    else:
        return

    if cursor["attempts"]:
        anchor = cursor["pending_anchor"]
        confirmed = matching_send(mcp, room, anchor, row["text"])
        if confirmed:
            store.advance(room, offset, row["entry_id"], confirmed)
            return
        if cursor["attempts"] >= 2:
            store.pause(room)
            print(f"Production room {room} paused: log line {cursor['line'] + 1} remains unverifiable after two attempts",
                  file=sys.stderr, flush=True)
            return
    if not valid_id(anchor):
        raise DeltaError(f"Room {room} has no verified outgoing history anchor")
    store.attempt(room, anchor)
    try:
        sent = mcp.call("send_message", chat_id=room, text=row["text"])
    except DeltaError:
        # The next pass reconciles before attempting anything else in this room.
        return
    if sent.get("chat_id") == room and valid_id(sent.get("message_id")):
        store.advance(room, offset, row["entry_id"], sent["message_id"])


def relay_once(mcp, store, log, publish):
    bindings = room_bindings(mcp)
    for room in ROOMS:
        if not store.get(room)["paused"]:
            try:
                publish_incoming(mcp, store, room, publish)
                forward_outgoing(mcp, store, log, room, bindings[room]["lastMessageId"])
            except DeltaError as error:
                print(f"Production room {room}: {error}", file=sys.stderr, flush=True)


def dry_run(mcp):
    room_bindings(mcp)
    for room, (_, bot, boundary) in ROOMS.items():
        # Resolve the supplied anchor on this exact room, without a send or subscription.
        mcp.call("read_messages", chat_id=room, after_id=boundary, limit=1)
        print(f"Room {room}: encrypted with contact {CONTACT}; bot {bot}; anchor {boundary} verified")


def main(argv=None):
    home = Path.home()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=home / ".local/share/airgraph-chat-architect")
    parser.add_argument("--overlay", type=Path, default=home / ".local/state/opencode-v2/overlay.json")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    os.umask(0o077)
    control = args.root / "control"
    log = control / "incoming.jsonl"
    try:
        mcp = McpClient(*read_production_connection(args.overlay))
        mcp.initialize()
        if args.dry_run:
            dry_run(mcp)
            return 0
        room_bindings(mcp)
        with closing(sqlite3.connect(control / "production-relay.sqlite3")) as db:
            store = CursorStore(db, log)
            subscribe_rooms(mcp)

            def publish(room, msg_id, text):
                return request_publish(control / SOCKET_NAME, room, msg_id, text)

            while True:
                relay_once(mcp, store, log, publish)
                sleep(2)
    except (DeltaError, KeyError, ValueError, OSError, TypeError, sqlite3.Error) as error:
        # Never expose opaque MCP errors, the overlay, or message bodies.
        detail = str(error) if isinstance(error, DeltaError) else "invalid room protocol or local state"
        print(f"Production relay: {detail}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
