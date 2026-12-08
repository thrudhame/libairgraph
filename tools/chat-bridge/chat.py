"""Manual M1 chat over one existing CLI process per conversation role."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, closing
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import sqlite3
import subprocess
import sys
from tempfile import TemporaryFile
from threading import Event, Thread
from time import monotonic


BOT_NAMES = ("ark", "antonych", "windows")
WRITER = "writer"
USER = "architect"
DISPLAY_EVENTS = {"started", "remote_joined", "content_placed", "status", "message",
                  "publish_committed", "show"}
LOCAL_MODELS = {
    "chat-lan/Qwen3-4B-Q4_K_M",
    "chat-lan/gemma-4-12b-it-Q4_K_M",
    "chat-lan/Qwen3.5-9B-Q4_K_M",
    "chat-lan/Ministral-3-8B-Instruct-2512-Q4_K_M",
    "chat-lan/gemma4:12b-it-q8_0",
    "chat-lan/qwen35-9b-16k:latest",
}


def parse_event(line):
    try:
        row = json.loads(line)
    except ValueError:
        return {}
    return row if isinstance(row, dict) else {}


def message_from(row):
    entry, text = row.get("entry_id"), row.get("text")
    if (row.get("event") == "message" and isinstance(entry, str)
            and re.fullmatch("[0-9a-f]{64}", entry) and isinstance(text, str) and text.strip()):
        return entry, text
    return None


def single_line(text):
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def publish_command(text):
    text = single_line(text)
    if not text:
        raise ValueError("Nothing to publish")
    return "publish " + text


def keyed_publish_command(key, text):
    # JSON, not terminal normalization: preserve newlines and spacing without
    # allowing text to inject another command into the writer's stdin.
    return f"publish-once {key} {json.dumps(text, ensure_ascii=False)}"


def saved_messages(row):
    for item in row.get("items", []):
        message = message_from({**item, "event": "message"})
        if message:
            yield message


def console_action(line):
    if line is None or line.strip() == "/quit":
        return "quit", None
    if line.strip() == "/status":
        return "status", None
    if single_line(line):
        return "publish", publish_command(line)
    return "ignore", None


def claim_entry(db, entry):
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS handled (entry TEXT PRIMARY KEY)")
        return db.execute("INSERT OR IGNORE INTO handled VALUES (?)", (entry,)).rowcount == 1


def queue_reply(source, message, claim, jobs):
    if source == USER and message is not None and claim(message[0]):
        jobs.put(message)


def model_args(config, name, text):
    model = config["model"]
    if not isinstance(model, str) or not (model in LOCAL_MODELS or re.fullmatch(
            r"opencode/(?:[\w.-]+-free|big-pickle)", model)):
        raise ValueError("Select a chat LAN model or a free model from OpenCode's catalog")
    argv = config["argv"]
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
        raise ValueError("Missing OpenCode invocation in model.json")
    prompt = (f"You are {name}, a friendly test participant on the airgraph network. "
              f"Reply in one or two sentences, no reasoning shown.\n\nArchitect: {text}")
    return [*argv, "--standalone", "run", "--model", model, "--format", "json", prompt]


def model_timeout_seconds(config):
    if not isinstance(config, dict):
        raise ValueError("model.json must contain an object")
    seconds = config.get("timeout_seconds", 180)
    if type(seconds) is not int or seconds <= 0:
        raise ValueError("timeout_seconds in model.json must be a positive integer")
    return seconds


class ModelError(RuntimeError):
    def __init__(self, error):
        fields = error if isinstance(error, dict) else {}
        self.status = fields.get("status")
        hint = fields.get("retryAfterMs")
        self.retry_after_ms = hint if type(hint) in (int, float) and hint > 0 else 0
        super().__init__(str(error))


class ModelCancelled(RuntimeError):
    pass


def model_text(output, *, argv=(), returncode=0):
    chunks = []
    for line in output.splitlines():
        row = parse_event(line)
        if row.get("type") == "error":
            raise ModelError(row.get("error", "OpenCode reported an error"))
        part = row.get("part")
        if row.get("type") == "text" and isinstance(part, dict) and isinstance(part.get("text"), str):
            chunks.append(part["text"])
    if returncode:
        raise subprocess.CalledProcessError(returncode, argv, output=output)
    if not single_line(" ".join(chunks)):
        raise RuntimeError("OpenCode returned no reply text")
    return " ".join(chunks)


def wait_model(child, stop, timeout_seconds):
    started = monotonic()
    while child.poll() is None:
        elapsed = monotonic() - started
        if elapsed >= timeout_seconds:
            raise subprocess.TimeoutExpired(child.args, timeout_seconds)
        delay = 0.1 if elapsed + 0.1 < timeout_seconds else timeout_seconds - elapsed
        if stop.wait(delay):
            raise ModelCancelled()


def stop_model(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def ask_model(config, name, text, workspace, log, stop=None):
    stop = Event() if stop is None else stop
    if stop.is_set():
        raise ModelCancelled()
    timeout_seconds = model_timeout_seconds(config)
    argv = model_args(config, name, text)
    # A file drains stdout without blocking shutdown on a pipe held by a child.
    with TemporaryFile(dir=workspace, mode="w+", encoding="utf-8", errors="replace") as output:
        with subprocess.Popen(argv, cwd=workspace, stdin=subprocess.DEVNULL, stdout=output, stderr=log) as child:
            try:
                wait_model(child, stop, timeout_seconds)
            finally:
                stop_model(child)
                output.seek(0)
                stdout = output.read()
                log.write(stdout)
                log.flush()
    return model_text(stdout, argv=argv, returncode=child.returncode)


def answer_with_retries(entry, text, answer, stop, report):
    remaining_ms = 30_000
    for attempt in range(1, 4):
        try:
            if stop.is_set():
                raise ModelCancelled()
            return answer(text)
        except ModelCancelled:
            report(f"drop {entry}: cancelled")
            return None
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
            if not isinstance(error, ModelError) or error.status != 429:
                report(f"drop {entry}: {error}")
                return None
            if attempt == 3:
                report(f"drop {entry}: HTTP 429; all 3 attempts exhausted")
                return None
            delay_ms = max(1000 * 2**attempt, error.retry_after_ms)
            if delay_ms > remaining_ms:
                report(f"drop {entry}: HTTP 429; {delay_ms}ms delay exceeds remaining {remaining_ms}ms budget")
                return None
            report(f"retry {entry}: HTTP 429; attempt {attempt + 1}/3 in {delay_ms}ms")
            if stop.wait(delay_ms / 1000):
                report(f"drop {entry}: cancelled")
                return None
            remaining_ms -= delay_ms


def run_model_worker(jobs, events, stop, answer, report):
    while not stop.is_set():
        job = jobs.get()
        if job is None:
            return
        entry, text = job
        command = answer_with_retries(entry, text, answer, stop, report)
        if command is not None and not stop.is_set():
            events.put(("model_reply", (entry, command)))


def stop_model_worker(worker, stop, jobs):
    stop.set()
    jobs.put(None)
    worker.join()


def start_model_worker(stack, root, name, config, events):
    jobs, stop = queue.Queue(), Event()
    log = stack.enter_context((root / "logs" / "opencode.log").open("a", encoding="utf-8"))

    def answer(text):
        return publish_command(ask_model(config, name, text, root / "model-workspace", log, stop))

    def report(message):
        line = f"[{name}] {single_line(message)}"
        print(line, file=log, flush=True)
        print(f"{line}; see logs/opencode.log", file=sys.stderr, flush=True)

    worker = Thread(target=run_model_worker, args=(jobs, events, stop, answer, report))
    worker.start()
    stack.callback(stop_model_worker, worker, stop, jobs)
    return jobs


def roles_for(name):
    return (WRITER, *(BOT_NAMES if name == USER else (USER,)))


def node_args(root, binary, role, bind):
    return [str(binary), "node", "--state", str(root / "state" / role), "--bind", bind,
            "--seeds", str(root / "seeds.txt"), "--profile", "relaxed", "--trace"]


def init_reader(root, binary, role):
    state = root / "state" / role
    if state.exists():
        return
    bundle = root / "bundles" / role
    result = subprocess.run([str(binary), "import", "--state", str(state), "--bundle",
                             str(bundle / "knowledge.cbor"), "--author-fingerprint-file",
                             str(bundle / "author.txt")], check=True, capture_output=True,
                            encoding="utf-8", errors="replace")
    if not any(parse_event(line).get("event") == "imported" for line in result.stdout.splitlines()):
        raise RuntimeError(f"No verified import for {role}")


def read_node(role, stream, log, events):
    for line in stream:
        log.write(line)
        log.flush()
        row = parse_event(line)
        if row.get("event") in DISPLAY_EVENTS:
            events.put((role, row))
    events.put((role, None))


def send_command(child, command):
    child.stdin.write(command + "\n")
    child.stdin.flush()


def stop_node(child, reader):
    try:
        if child.poll() is None:
            send_command(child, "quit")
    except BrokenPipeError:
        pass
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
    reader.join()
    child.stdin.close()
    child.stdout.close()


def start_node(stack, root, binary, role, bind, events):
    log = stack.enter_context((root / "logs" / f"{role}.log").open("a", encoding="utf-8"))
    child = subprocess.Popen(node_args(root, binary, role, bind), stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             encoding="utf-8", errors="replace")
    reader = Thread(target=read_node, args=(role, child.stdout, log, events), daemon=True)
    reader.start()
    stack.callback(stop_node, child, reader)
    return child


def read_console(events, stream):
    for line in stream:
        events.put(("console", line))
    events.put(("console", None))


def run_chat(root, name, ip, port, delta_connection=None):
    events = queue.Queue()
    roles = roles_for(name)
    for directory in ("state", "logs", "model-workspace"):
        (root / directory).mkdir(exist_ok=True)
    if not (root / "state" / WRITER / "current.agstore").is_file():
        raise ValueError("Writer state is missing; extract the full test kit")
    binary = root / ("airgraph.exe" if os.name == "nt" else "airgraph")
    config = None
    if name != USER:
        config = json.loads((root / "model.json").read_text(encoding="utf-8-sig"))
        model_timeout_seconds(config)
    with ExitStack() as stack:
        for role in roles[1:]:
            init_reader(root, binary, role)
        nodes = {role: start_node(stack, root, binary, role, f"{ip}:{port + i}", events)
                 for i, role in enumerate(roles)}
        if config is not None:
            db = stack.enter_context(closing(sqlite3.connect(root / "handled.sqlite3")))
            jobs = start_model_worker(stack, root, name, config, events)
        delta = None
        if delta_connection is not None:
            from delta_chat import start_relay
            delta = start_relay(stack, root / "state", events, delta_connection)
            # The readers commit to their CLI inbox before emitting a live
            # message. Recover anything missed while the bridge was down.
            for role in BOT_NAMES:
                send_command(nodes[role], "show")
        Thread(target=read_console, args=(events, sys.stdin), daemon=True).start()
        print("Type a message and press Enter. /status checks each node; /quit stops this session.", flush=True)
        while True:
            role, row = events.get()
            if role == "console":
                if delta is not None and row is None:  # no terminal under systemd
                    continue
                action, command = console_action(row)
                if action == "quit":
                    return
                if action == "status":
                    for child in nodes.values():
                        send_command(child, "status")
                if action == "publish":
                    send_command(nodes[WRITER], command)
                continue
            if role == "delta_publish":
                send_command(nodes[WRITER], keyed_publish_command(*row))
                continue
            if role == "delta_ready":
                print(f"[delta-chat] ready (room {row})", flush=True)
                continue
            if role == "delta_error":
                raise RuntimeError(row)
            if role == "model_reply":
                entry, command = row
                send_command(nodes[WRITER], command)
                print(f"[{name}] reply submitted for {entry}", flush=True)
                continue
            if row is None:
                raise RuntimeError(f"{role} stopped; see logs/{role}.log")
            if delta is not None:
                if role == WRITER and row["event"] == "publish_committed":
                    delta.committed(row["key"])
                if role in BOT_NAMES and row["event"] == "show":
                    for saved in saved_messages(row):
                        delta.relay_bot(role, saved)
            if row["event"] in ("started", "remote_joined", "content_placed", "status"):
                print(f"[{role}] {row['event']} {row.get('pointer') or row.get('bind') or row.get('entry_id') or ''}",
                      flush=True)
            message = message_from(row) if role != WRITER else None
            if message:
                print(f"{role}: {single_line(message[1])}", flush=True)
                if delta is not None and role in BOT_NAMES:
                    delta.relay_bot(role, message)
            if config is not None:
                queue_reply(role, message, lambda entry: claim_entry(db, entry), jobs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--name", choices=(USER, *BOT_NAMES), default=USER)
    parser.add_argument("--ip", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--port", type=int, help="First UDP port; default: 1701 for Architect, 1700 for bots")
    parser.add_argument("--delta-chat", action="store_true", help="Relay the Architect's Delta Chat room")
    args = parser.parse_args(argv)
    if args.delta_chat and args.name != USER:
        parser.error("--delta-chat is only available to the Architect participant")
    port = args.port if args.port is not None else (1701 if args.name == USER else 1700)
    if not 0 < port <= 65536 - len(roles_for(args.name)):
        parser.error("Role ports must be in 1..65535")
    os.umask(0o077)
    try:
        delta_connection = None
        if args.delta_chat:
            from delta_chat import open_code_path, read_connection
            delta_connection = read_connection(open_code_path())
        run_chat(args.root.resolve(), args.name, args.ip, port, delta_connection)
    except KeyboardInterrupt:
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"airgraph chat: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
