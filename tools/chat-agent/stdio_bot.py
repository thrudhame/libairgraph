#!/usr/bin/env python3
"""Reply to airgraph-chat through its plain input and output streams."""
import argparse
from functools import partial
from http.client import HTTPException
import json
import random
import re
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

# The same ASCII target grammar used by airgraph-chat's /send and plain output.
BARE_TARGET = r'[^\s"\\:]+'
QUOTED_TARGET = r'"(?:[^"\\]|\\["\\])*"'
INCOMING = re.compile(
    rf'\[(?:[01]\d|2[0-3]):[0-5]\d\] ({QUOTED_TARGET}|{BARE_TARGET}): (.*)',
    re.ASCII,
)


def format_target_token(name):
    if re.fullmatch(BARE_TARGET, name, re.ASCII):
        return name
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_incoming(line):
    match = INCOMING.fullmatch(line.rstrip("\r\n"))
    if match is None:
        return None
    target, text = match.groups()
    if target.startswith('"'):
        target = re.sub(r'\\(["\\])', r'\1', target[1:-1])
    return target, text


def completion(endpoint, model, messages, max_tokens=128, choices=()):
    if choices:
        return random.choice(choices)
    if endpoint:
        try:
            request = Request(endpoint, json.dumps({
                "model": model,
                "messages": messages,
                "max_tokens": max_tokens,
                "chat_template_kwargs": {"enable_thinking": False},
            }).encode("utf-8"), {"Content-Type": "application/json"})
            with urlopen(request, timeout=30) as response:
                reply = json.load(response)["choices"][0]["message"]["content"]
            if isinstance(reply, str):
                reply = re.sub(r"<think>.*?</think>", "", reply, flags=re.DOTALL).strip()
                if reply:
                    return reply
            print("stdio_bot: empty completion; falling back to echo", file=sys.stderr)
        except (HTTPException, OSError, ValueError, KeyError, IndexError, TypeError) as error:
            detail = str(error)
            if isinstance(error, HTTPError):
                detail = f"HTTP {error.code}: {error.reason}"
                try:
                    with error:
                        body = error.read(4096).decode("utf-8", errors="replace").strip()
                    if body:
                        detail = f"{detail}: {body}"
                except (HTTPException, OSError):
                    pass
            print(f"stdio_bot: completion failed; falling back to echo: {detail}",
                  file=sys.stderr)
    return f"echo: {messages[-1]['content']}"


def send(outgoing, target, text, messages):
    text = " ".join(text.splitlines()).strip()
    if text:
        outgoing.write(f"/send {format_target_token(target)} {text}\n")
        outgoing.flush()
        messages.append({"role": "assistant", "content": text})


def session_for(sessions, target, system):
    if target not in sessions:
        sessions[target] = [{"role": "system", "content": system}] if system else []
    return sessions[target]


def pump(incoming, outgoing, reply, system=None, seeds=(), seed_delay=10):
    sessions: dict[str, list[dict]] = {}
    for line in incoming:
        if seeds and line.rstrip("\r\n") == "ready":
            if seed_delay:
                time.sleep(seed_delay)
            for target, text in seeds:
                send(outgoing, target, text, session_for(sessions, target, system))
            seeds = ()
            continue
        message = parse_incoming(line)
        if message is None:
            continue
        target, text = message
        messages = session_for(sessions, target, system)
        messages.append({"role": "user", "content": text})
        send(outgoing, target, reply(messages), messages)


def finish_chat(chat):
    try:
        chat.stdin.close()
    except BrokenPipeError:
        pass
    # Keep draining while the child finishes its pending publications on EOF.
    for _ in chat.stdout:
        pass
    return chat.wait()


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, help="path to an established chat kit")
    parser.add_argument("--chat", default="airgraph-chat", help="airgraph-chat executable")
    parser.add_argument("--port", type=int, help="override the chat kit's local UDP port")
    parser.add_argument("--trace", action="store_true", help="forward chat diagnostics to stderr")
    parser.add_argument("--endpoint", help="OpenAI-compatible chat completions URL")
    parser.add_argument("--model", help="model to request at the endpoint")
    parser.add_argument("--system", help="system prompt for each conversation")
    parser.add_argument("--max-tokens", type=int, default=128, help="maximum tokens per completion")
    parser.add_argument("--random-replies", action="append", default=[], metavar="CHOICES",
                        help="reply without HTTP; repeat or separate choices with |")
    parser.add_argument("--seed-message", action="append", nargs=2, default=[],
                        metavar=("TARGET", "TEXT"), help="send an opening message after ready")
    parser.add_argument("--seed-delay", type=float, default=10, metavar="SECONDS",
                        help="startup wait before seed messages (default: 10)")
    args = parser.parse_args()
    args.random_replies = [
        choice.strip() for group in args.random_replies for choice in group.split("|")
    ]
    if "" in args.random_replies:
        parser.error("--random-replies choices must not be empty")
    if args.endpoint and not (args.model or args.random_replies):
        parser.error("--endpoint requires --model")
    if args.max_tokens <= 0:
        parser.error("--max-tokens must be positive")
    if not 0 <= args.seed_delay < float("inf"):
        parser.error("--seed-delay must be finite and nonnegative")
    return args


def main():
    args = parse_args()
    reply = partial(completion, args.endpoint, args.model,
                    max_tokens=args.max_tokens, choices=args.random_replies)

    command = [args.chat, "--plain", "--data", args.data]
    if args.port is not None:
        command += ["--port", str(args.port)]
    if args.trace:
        command.append("--trace")
    try:
        with subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            encoding="utf-8", bufsize=1,
        ) as chat:
            interrupted = False
            try:
                pump(chat.stdout, chat.stdin, reply, args.system, args.seed_message, args.seed_delay)
            except BrokenPipeError:
                pass
            except KeyboardInterrupt:
                interrupted = True
            status = finish_chat(chat)
            return status or (130 if interrupted else 0)
    except OSError as error:
        print(f"stdio_bot: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
