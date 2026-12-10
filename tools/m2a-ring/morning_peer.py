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
from time import monotonic, time_ns
from urllib.error import HTTPError
from urllib.request import Request, urlopen

# Embedded Windows Python uses a restricted _pth search path. Add just this
# deployment's sibling modules; do not change the shared runtime's _pth file.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import m1_chat
from m1_chat import (ModelError, ask_model, answer_with_retries, bot_setup,
                     prompt_facts, read_node, send_command, single_line, stop_node)
from soak_resources import StatusSampler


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


def timestamped_rows(stream, allowed=None):
    for line in stream:
        now = time_ns() // 1_000_000
        row = m1_chat.parse_event(line)
        if row:
            if allowed is not None:
                if row['event'] not in allowed:
                    continue
                if row['event'] == 'request_path' and row.get('reason') not in {'session_slots', 'queue_count'}:
                    continue
            row["observed_ms"] = now
            yield json.dumps(row) + "\n"
        else:
            yield line


def ask_lan(config, name, text, facts, log):
    prompt = (f"You are {name}, a friendly test participant on the airgraph network. "
              "Reply in one or two sentences, no reasoning shown.\n"
              "Answer from these facts only; if something is not in them, say you don't know.\n\n"
              f"Verified setup and node observations:\n{facts}\n\nArchitect: {text}")
    return request_model(config, prompt, log)


def request_model(config, prompt, log):
    if config.get("model") != "chat-lan/Qwen3-4B-Q4_K_M":
        raise ValueError("expected the selected acropolis test model")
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


def bot_routes(conversations, contacts, name):
    expected = {"you", "probe-only"} | ({"ark", "mac", "windows"} - {name})
    routes = {row['conv_id']: (contacts.get(row['conv_id']), row['local_author']) for row in conversations}
    names = {route[0] for route in routes.values()}
    if (len(routes) != len(conversations) or len(names) != len(routes)
            or names not in ({"you"}, expected) or any(not author for _, author in routes.values())):
        raise ValueError('Unexpected verified conversation roster')
    return routes


def read_fixture_contacts(path):
    # The developer fixture emits a flat map with simple generated nicknames;
    # use that subset so the existing native Mac Python 3.9 needs no package.
    contacts = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        match = re.fullmatch(r'\s*"?([a-f0-9]{64})"?\s*=\s*"(you|probe-only|ark|mac|windows)"\s*', line)
        if not match or match[1] in contacts:
            raise ValueError('expected canonical fixture contact rows')
        contacts[match[1]] = match[2]
    return contacts


def model_route(peer, text):
    if text.startswith('probe '):
        return 'probe'
    if peer == 'you':
        return 'interactive'
    return 'ignore' if peer == 'probe-only' else 'soak'


def opening_message(name, peer):
    if peer in {'ark', 'mac', 'windows'} and name < peer:
        return f'Hey {peer}, what is something small that made your day better recently?'
    return None


def casual_prompt(name, peer, text):
    return (f'You are {name}, chatting casually with {peer}. Reply naturally in one or two '
            f'short sentences. No reasoning, role prefixes, commands, or narration.\n\n'
            f'{peer}: {text}')


def prepare_jobs(db):
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY, entry TEXT UNIQUE NOT NULL, text TEXT NOT NULL, reply TEXT, sent INTEGER NOT NULL DEFAULT 0)")
        columns = {row[1] for row in db.execute('PRAGMA table_info(jobs)')}
        if 'conversation' not in columns:
            db.execute('ALTER TABLE jobs ADD COLUMN conversation TEXT')
        if 'failed' not in columns:
            db.execute('ALTER TABLE jobs ADD COLUMN failed INTEGER NOT NULL DEFAULT 0')


def save_openings(db, name, routes):
    with db:
        for conversation, (peer, _) in routes.items():
            if text := opening_message(name, peer):
                db.execute('INSERT OR IGNORE INTO jobs(entry,text,reply,conversation) VALUES (?,?,?,?)',
                           (f'opening:{conversation}', text, text, conversation))


def record_event(stream, event, name, peer, row):
    print(json.dumps({'event': event, 'node': name, 'peer': peer, 'conversation': row['conv_id'],
                      'entry_id': row['entry_id'], 'time_ms': row['observed_ms']}), file=stream, flush=True)


def run(root, name, bind):
    events, stop = queue.Queue(), threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    logs = root / "logs"
    work = root / "model-workspace"
    for directory in (logs, work):
        directory.mkdir(exist_ok=True)
    config = json.loads((root / "model.json").read_text(encoding="utf-8-sig"))
    contacts = read_fixture_contacts(root / 'contacts.toml')
    setup = bot_setup(root, config, bind, None)
    address = str(root / ("airgraph.exe" if os.name == "nt" else "airgraph"))
    with ExitStack() as stack:
        db = stack.enter_context(closing(sqlite3.connect(root / "replies.sqlite")))
        prepare_jobs(db)
        model_log = stack.enter_context((logs / "model.log").open("a", encoding="utf-8"))
        node_log = stack.enter_context((logs / "node.log").open("a", encoding="utf-8"))
        message_log = stack.enter_context((logs / 'messages.jsonl').open('a', encoding='utf-8'))
        child = subprocess.Popen([address, "node", "--state", str(root / "state"),
            "--bind", bind, "--seeds", str(root / "seeds.txt"), "--profile", "relaxed", "--trace"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding="utf-8", errors="replace")

        def read_rows():
            # The existing observer copies status with verified event facts.
            m1_chat.DISPLAY_EVENTS = m1_chat.DISPLAY_EVENTS | {"conversations", "local_ready", "publish_error"}
            keep = m1_chat.DISPLAY_EVENTS | {'durable_ring', 'pull_finished', 'request_path'}
            read_node("writer", timestamped_rows(child.stdout, keep), node_log, events)

        reader = threading.Thread(target=read_rows, daemon=True)
        reader.start()
        stack.callback(stop_node, child, reader)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
        stack.callback(stop.set)
        pending = set()
        routes = {}
        status = None
        sampler = StatusSampler(child.pid, logs / 'resources.tsv')
        next_sample = monotonic()
        is_ready = False
        sent = received = 0

        def maybe_reply(key, entry, text, cached, conversation, received_ms):
            if key in pending or not is_ready:
                return
            pending.add(key)
            if cached is not None:
                send_command(child, publication(conversation, key, cached))
                return
            peer = routes[conversation][0]
            route = model_route(peer, text)
            if route == 'ignore':
                pending.discard(key)
                return
            if route == 'probe':
                parsed = parse_probe(text)
                if parsed is None:
                    with db:
                        db.execute('UPDATE jobs SET failed=1 WHERE id=?', (key,))
                    pending.discard(key)
                    return
                reply = probe_reply(parsed, received_ms, time_ns() // 1_000_000)
                with db:
                    db.execute("UPDATE jobs SET reply=? WHERE id=?", (reply, key))
                send_command(child, publication(conversation, key, reply))
                print(f"[{name}] probe {parsed[0]} entry={entry} reply_key={key}", flush=True)
                return

            def answer(question):
                if route == 'soak':
                    raw = request_model(config, casual_prompt(name, peer, question), model_log)
                else:
                    facts = scoped_facts(setup, status)
                    raw = ask_lan(config, name, question, facts, model_log) if config.get("transport") == "lan-http" else ask_model(
                        config, name, question, work, model_log, stop, facts=facts)
                result = single_line(re.sub(r"<think>.*?</think>", "", raw, flags=re.S))
                # Keep the M1 short-answer prompt; the response cannot add CLI commands.
                if not result:
                    raise ValueError("empty model answer")
                return result

            if route == 'soak':
                future = pool.submit(answer, text)
            else:
                future = pool.submit(answer_with_retries, entry, text, answer, stop,
                    lambda detail: print(f"[{name}] {detail}", flush=True))
            future.add_done_callback(lambda result: events.put(("reply", (key, conversation, entry, result))))

        def enqueue(row):
            nonlocal received
            conversation = row.get('conv_id')
            if conversation not in routes:
                return
            peer, own_author = routes[conversation]
            message = remote_message(row, conversation, own_author)
            if message is None:
                return
            if row.get('event') == 'message':
                received += 1
            if model_route(peer, message[1]) == 'ignore':
                return
            if peer not in ('you', 'probe-only') and row.get('event') == 'message':
                record_event(message_log, 'received', name, peer, row)
            with db:
                db.execute("INSERT OR IGNORE INTO jobs(entry,text,conversation) VALUES (?,?,?)", (*message, conversation))
            job = db.execute("SELECT id,entry,text,reply,conversation FROM jobs WHERE entry=? AND sent=0 AND failed=0", (message[0],)).fetchone()
            if job:
                if not message[1].startswith("probe "):
                    send_command(child, "status")
                maybe_reply(*job, row["observed_ms"])

        # Companion reader extends the existing poll-only adapter without modifying
        # the live wrapper's source or importing the live session configuration.
        send_command(child, "list")
        while not stop.is_set():
            if monotonic() >= next_sample:
                send_command(child, 'status')
                sampler.request()
                next_sample = monotonic() + 300
            try:
                role, row = events.get(timeout=0.25)
            except queue.Empty:
                continue
            if role == "reply":
                key, conversation, entry, future = row
                try:
                    reply = future.result()
                except Exception as error:
                    print(f'[{name}] model error conversation={conversation} input={entry}: {type(error).__name__}', flush=True)
                    with db:
                        db.execute('UPDATE jobs SET failed=1 WHERE id=?', (key,))
                    pending.discard(key)
                    continue
                if reply is not None:
                    with db:
                        db.execute("UPDATE jobs SET reply=? WHERE id=?", (reply, key))
                    send_command(child, publication(conversation, key, reply))
                else:
                    pending.discard(key)
                continue
            if row is None:
                raise RuntimeError(f"M2a node ended: {child.poll()}")
            event = row.get("event")
            if event == "conversations":
                routes = bot_routes(row['conversations'], contacts, name)
                you = next(conv for conv, (peer, _) in routes.items() if peer == 'you')
                with db:
                    db.execute('UPDATE jobs SET conversation=? WHERE conversation IS NULL', (you,))
                if is_ready:
                    send_command(child, "show")
            elif event == "local_ready":
                is_ready = True
                print(f"[{name}] network ready {bind}", flush=True)
                if routes:
                    send_command(child, "show")
            elif event == "status":
                status = row
                sampler.observe(status, len(routes), sent, received)
            elif event == "message" and routes:
                enqueue(row)
            elif event == "show" and routes:
                for item in row.get("items", []):
                    enqueue({**item, "observed_ms": row["observed_ms"]})
                save_openings(db, name, routes)
                for job in db.execute("SELECT id,entry,text,reply,conversation FROM jobs WHERE sent=0 AND failed=0 ORDER BY id"):
                    maybe_reply(*job, row["observed_ms"])
            elif event == 'content_placed' and row.get('conv_id') in routes:
                sent += 1
                peer = routes[row['conv_id']][0]
                if peer not in ('you', 'probe-only'):
                    record_event(message_log, 'sent', name, peer, row)
            elif event == "publish_committed" and row.get("conv_id") in routes:
                with db:
                    db.execute("UPDATE jobs SET sent=1 WHERE id=?", (row["key"],))
                pending.discard(row['key'])
                print(f"[{name}] reply committed {row['key']}", flush=True)
            elif event == "publish_error" and row.get("reason") == "store_full" and "key" in row:
                pending.discard(row["key"])
                print(f"[{name}] store full; reply {row['key']} is still queued", flush=True)


def main():
    args = argparse.ArgumentParser()
    args.add_argument("name", choices=("ark", "mac", "windows"))
    args.add_argument("bind")
    args.add_argument("--root", type=Path, required=True)
    a = args.parse_args()
    run(a.root.resolve(), a.name, a.bind)


if __name__ == "__main__":
    main()
