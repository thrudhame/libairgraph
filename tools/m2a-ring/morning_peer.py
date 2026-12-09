"""One disposable M2a 1:1 bot. Reuses the M1 model and node observer code."""
import argparse
from contextlib import ExitStack, closing
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import queue
import re
import signal
import sqlite3
import subprocess
import sys
import threading
from time import time_ns
from urllib.error import HTTPError
from urllib.request import Request, urlopen

# Embedded Windows Python uses a restricted _pth search path. Add just this
# deployment's sibling modules; do not change the shared runtime's _pth file.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import m1_chat
from m1_chat import (ModelError, ask_model, answer_with_retries, bot_setup,
                     prompt_facts, read_node, send_command, single_line, stop_node)


def remote_message(row, conversation, own_author):
    if row.get("conv_id") != conversation or row.get("author_cert") == own_author:
        return None
    entry, cert, text = (row.get(key) for key in ("entry_id", "author_cert", "text"))
    if (all(isinstance(key, str) and re.fullmatch("[a-f0-9]{64}", key) for key in (entry, cert))
            and isinstance(text, str) and text.strip()):
        return entry, text
    return None


def scoped_facts(setup, status):
    facts = prompt_facts(setup, status)
    return facts.replace(f"Writer bind: {setup['writer_bind']}; Architect reader bind: None;",
                         f"Single M2a node bind: {setup['writer_bind']};")


def publication(conversation, key, reply):
    return f"publish-once {conversation} {key} {json.dumps(reply, ensure_ascii=False)}"


def parse_probe(text):
    match = re.fullmatch(r"probe ([0-9]{1,10}) ([0-9]{1,20})", text)
    if match:
        seq, sent = map(int, match.groups())
        if 0 < seq < 2**32 and 0 <= sent < 2**64:
            return seq, sent
    return None


def probe_reply(probe, received_ms, replied_ms):
    seq, sent_ms = probe
    return f"probe-reply {seq} {sent_ms} {received_ms} {replied_ms}"


def timestamped_rows(stream):
    for line in stream:
        now = time_ns() // 1_000_000
        row = m1_chat.parse_event(line)
        if row:
            row["observed_ms"] = now
            yield json.dumps(row) + "\n"
        else:
            yield line


def ask_lan(config, name, text, facts, log):
    if config.get("model") != "chat-lan/Qwen3-4B-Q4_K_M":
        raise ValueError("expected the selected acropolis test model")
    prompt = (f"You are {name}, a friendly test participant on the airgraph network. "
              "Reply in one or two sentences, no reasoning shown.\n"
              "Answer from these facts only; if something is not in them, say you don't know.\n\n"
              f"Verified setup and node observations:\n{facts}\n\nArchitect: {text}")
    data = json.dumps({"model": "Qwen3-4B-Q4_K_M", "max_tokens": 128,
        "chat_template_kwargs": {"enable_thinking": False},
        "messages": [{"role": "user", "content": prompt}]}).encode("utf-8")
    request = Request("http://acropolis-llm.home/v1/chat/completions", data=data,
                      headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=180) as response:
            body = json.load(response)
    except HTTPError as error:
        raise ModelError({"status": error.code}) from error
    if body.get("model"):
        print(f"server model: {body['model']}", file=log, flush=True)
    reply = body["choices"][0]["message"].get("content")
    if not isinstance(reply, str):
        raise ValueError("model returned no text")
    return reply


def run(root, name, bind):
    events, stop = queue.Queue(), threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    logs = root / "logs"
    work = root / "model-workspace"
    for directory in (logs, work):
        directory.mkdir(exist_ok=True)
    config = json.loads((root / "model.json").read_text(encoding="utf-8-sig"))
    setup = bot_setup(root, config, bind, None)
    address = str(root / ("airgraph.exe" if os.name == "nt" else "airgraph"))
    with ExitStack() as stack:
        db = stack.enter_context(closing(sqlite3.connect(root / "replies.sqlite")))
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY, entry TEXT UNIQUE NOT NULL, text TEXT NOT NULL, reply TEXT, sent INTEGER NOT NULL DEFAULT 0)")
        model_log = stack.enter_context((logs / "model.log").open("a", encoding="utf-8"))
        node_log = stack.enter_context((logs / "node.log").open("a", encoding="utf-8"))
        child = subprocess.Popen([address, "node", "--state", str(root / "state"),
            "--bind", bind, "--seeds", str(root / "seeds.txt"), "--profile", "relaxed", "--trace"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding="utf-8", errors="replace")

        def read_rows():
            # The existing observer copies status with verified event facts.
            m1_chat.DISPLAY_EVENTS = m1_chat.DISPLAY_EVENTS | {"conversations", "local_ready"}
            read_node("writer", timestamped_rows(child.stdout), node_log, events)

        reader = threading.Thread(target=read_rows, daemon=True)
        reader.start()
        stack.callback(stop_node, child, reader)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
        stack.callback(stop.set)
        pending = set()
        conversation = own_author = status = None
        is_ready = False

        def maybe_reply(key, entry, text, cached, received_ms):
            if key in pending or not is_ready:
                return
            pending.add(key)
            if cached is not None:
                send_command(child, publication(conversation, key, cached))
                return
            if text.startswith("probe "):
                parsed = parse_probe(text)
                if parsed is None:
                    return
                reply = probe_reply(parsed, received_ms, time_ns() // 1_000_000)
                with db:
                    db.execute("UPDATE jobs SET reply=? WHERE id=?", (reply, key))
                send_command(child, publication(conversation, key, reply))
                print(f"[{name}] probe {parsed[0]} entry={entry} reply_key={key}", flush=True)
                return

            def answer(question):
                facts = scoped_facts(setup, status)
                raw = ask_lan(config, name, question, facts, model_log) if config.get("transport") == "lan-http" else ask_model(
                    config, name, question, work, model_log, stop, facts=facts)
                result = single_line(re.sub(r"<think>.*?</think>", "", raw, flags=re.S))
                # Keep the M1 short-answer prompt; the response cannot add CLI commands.
                if not result:
                    raise ValueError("empty model answer")
                return result

            future = pool.submit(answer_with_retries, entry, text, answer, stop,
                lambda detail: print(f"[{name}] {detail}", flush=True))
            future.add_done_callback(lambda result: events.put(("reply", (key, result))))

        def enqueue(row):
            message = remote_message(row, conversation, own_author)
            if message is None:
                return
            with db:
                db.execute("INSERT OR IGNORE INTO jobs(entry,text) VALUES (?,?)", message)
            job = db.execute("SELECT id,entry,text,reply FROM jobs WHERE entry=? AND sent=0", (message[0],)).fetchone()
            if job:
                if not message[1].startswith("probe "):
                    send_command(child, "status")
                maybe_reply(*job, row["observed_ms"])

        # Companion reader extends the existing poll-only adapter without modifying
        # the live wrapper's source or importing the live session configuration.
        send_command(child, "list")
        while not stop.is_set():
            try:
                role, row = events.get(timeout=0.25)
            except queue.Empty:
                continue
            if role == "reply":
                key, future = row
                reply = future.result()
                if reply is not None:
                    with db:
                        db.execute("UPDATE jobs SET reply=? WHERE id=?", (reply, key))
                    send_command(child, publication(conversation, key, reply))
                continue
            if row is None:
                raise RuntimeError(f"M2a node ended: {child.poll()}")
            event = row.get("event")
            if event == "conversations":
                [only] = row["conversations"]
                conversation, own_author = only["conv_id"], only["local_author"]
                if not own_author:
                    raise RuntimeError("fixture has no local writer")
                if is_ready:
                    send_command(child, "show")
            elif event == "local_ready":
                is_ready = True
                print(f"[{name}] network ready {bind}", flush=True)
                if conversation:
                    send_command(child, "show")
            elif event == "status":
                status = row
            elif event == "message" and conversation:
                enqueue(row)
            elif event == "show" and conversation:
                for item in row.get("items", []):
                    enqueue({**item, "observed_ms": row["observed_ms"]})
                for job in db.execute("SELECT id,entry,text,reply FROM jobs WHERE sent=0 ORDER BY id"):
                    maybe_reply(*job, row["observed_ms"])
            elif event == "publish_committed" and row.get("conv_id") == conversation:
                with db:
                    db.execute("UPDATE jobs SET sent=1 WHERE id=?", (row["key"],))
                print(f"[{name}] reply committed {row['key']}", flush=True)


def main():
    args = argparse.ArgumentParser()
    args.add_argument("name", choices=("ark", "mac", "windows"))
    args.add_argument("bind")
    args.add_argument("--root", type=Path, required=True)
    a = args.parse_args()
    run(a.root.resolve(), a.name, a.bind)


if __name__ == "__main__":
    main()
