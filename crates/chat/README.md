# Terminal chat

Run `airgraph-chat --data KIT --port PORT` for an established chat kit. If
`--data` is omitted, the kit is read from the binary's directory. It contains
`state/`, `seeds.txt`, and optionally `contacts.toml`. `--ip` overrides the
interface selected by the seed route.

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

Use `/list`, `/name <ID prefix> <nickname>`, `/probe [n]`, `/help`, and `/quit`
in either mode.

Plain mode writes `ready` when online and `[HH:MM] <target>: <text>` for
incoming chat. Quoted targets use the same grammar as `/send`. Embedded
carriage returns and line feeds in messages are displayed as `\r` and `\n`.
`/list` writes tab-separated nickname, short ID, unread count, and activity.
Command errors begin with `error:` on stdout; fatal errors and optional
`--trace` diagnostics go to stderr. Closing stdin stops the node after the
last input line is handled.
