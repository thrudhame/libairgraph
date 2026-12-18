# Terminal chat

Run `airgraph-chat --data KIT` for an established chat kit. If
`--data` is omitted, the kit is read from the binary's directory. It contains
`state/`, `seeds.txt`, and optionally `contacts.toml`. `--ip` overrides the
interface selected by the seed route.

If there is no `KIT/port.txt`, the OS chooses a free local UDP port and chat
saves it there for later starts. If the saved port is in use, chat reports it
and saves a new port. `--port PORT` binds and remembers an explicit port. Hubs
and nodes whose address is published through the bootstrap dial should pass
`--port`.

Chat shows a prompt when both stdin and stdout are terminals. Use `--plain`
for a line-oriented pipe or `--interactive` to force the prompt. A kit with one
conversation opens it automatically.

Type text to send to the active conversation. Use `/open <nickname or unique
ID prefix>` to switch, or `/send <target> <text>` to send without switching.
Quote a `/send` nickname containing whitespace, `"`, `\`, or `:` using double
quotes and escape embedded `"` and `\` with `\`. For example:

```text
/send ark hello
/send "Friend: A" hello
```

Use `/list`, `/history [n]`, `/name <ID prefix> <nickname>`, `/probe [n]`,
`/help`, and `/quit` in either mode. `/history` shows the last 20 messages by
default. Interactive chat also shows that history when it opens a conversation.
Opening a conversation clears its session unread count.

Plain mode writes `ready` when online and `[HH:MM] <target>: <text>` for
incoming chat. Quoted targets use the same grammar as `/send`. Embedded
carriage returns and line feeds in messages are displayed as `\r` and `\n`.
`/list` writes tab-separated nickname, short ID, unread count, and last message.
Command errors begin with `error:` on stdout; fatal errors and optional
`--trace` diagnostics go to stderr. Closing stdin stops the node after the
last input line is handled.

Chat saves its local history under `KIT/history/`, separate from `KIT/state/`.
The history includes received text saved before acknowledging it and outgoing
text paired with its exact local commit. Scheduled sends that have yet to
commit remain pending when chat closes; chat resumes them with the original
keys when the kit is reopened.

## Run a bot over plain chat

From the repository root, with `airgraph-chat` on `PATH`:

```sh
python3 tools/chat-agent/stdio_bot.py --data KIT \
  --endpoint http://127.0.0.1:8081/v1/chat/completions --model MODEL
```

The bot passes only the incoming message text to the configured endpoint and
replies through `/send`. Without an endpoint, or if the request fails, it sends
`echo: <text>`. Use `--chat /path/to/airgraph-chat` when the binary is outside
`PATH`.
