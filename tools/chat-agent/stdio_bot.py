#!/usr/bin/env python3
"""Reply to airgraph-chat through its plain input and output streams."""
import argparse
from http.client import HTTPException
import json
import re
import subprocess
import sys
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


def completion(endpoint, model, text):
    if endpoint:
        try:
            request = Request(endpoint, json.dumps({
                "model": model,
                "messages": [{"role": "user", "content": text}],
            }).encode("utf-8"), {"Content-Type": "application/json"})
            with urlopen(request, timeout=30) as response:
                reply = json.load(response)["choices"][0]["message"]["content"]
            if isinstance(reply, str) and reply.strip():
                return reply
        except (HTTPException, OSError, ValueError, KeyError, IndexError, TypeError):
            pass
    return f"echo: {text}"


def pump(incoming, outgoing, reply):
    for line in incoming:
        message = parse_incoming(line)
        if message is None:
            continue
        target, text = message
        answer = " ".join(reply(text).splitlines()).strip()
        if answer:
            outgoing.write(f"/send {format_target_token(target)} {answer}\n")
            outgoing.flush()


def finish_chat(chat):
    try:
        chat.stdin.close()
    except BrokenPipeError:
        pass
    # Keep draining while the child finishes its pending publications on EOF.
    for _ in chat.stdout:
        pass
    return chat.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, help="path to an established chat kit")
    parser.add_argument("--chat", default="airgraph-chat", help="airgraph-chat executable")
    parser.add_argument("--port", type=int, help="override the chat kit's local UDP port")
    parser.add_argument("--trace", action="store_true", help="forward chat diagnostics to stderr")
    parser.add_argument("--endpoint", help="OpenAI-compatible chat completions URL")
    parser.add_argument("--model", help="model to request at the endpoint")
    args = parser.parse_args()
    if args.endpoint and not args.model:
        parser.error("--endpoint requires --model")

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
                pump(chat.stdout, chat.stdin,
                     lambda text: completion(args.endpoint, args.model, text))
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
