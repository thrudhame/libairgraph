# Terminal chat

## Start a conversation

Use the same pilot build on both ends and exchange fresh codes. Each local
identity is a single device at generation 1. Runtime schema 31 does not
migrate earlier kits. Leave them separate and start with new directories:

```sh
# Alice
airgraph-chat --data Alice
# Bob
airgraph-chat --data Bob
```

Chat tries known addresses first and uses DNS if none answer. To provide a
starting address explicitly, pass `--seed HUB:PORT` with a reachable
distribution centre.

1. Bob runs `/card` and shares the standalone `airgraph1:...` line with Alice.
   This 148-character text encodes a 103-byte card with a key fingerprint.
   Chat does not accept cards carrying a public key.
2. Alice runs `/connect <Bob's card> hello`. `Knock queued.` confirms that the
   request was saved locally. Check `/knocks` for progress. The node finishes
   the current mailbox read before sending. A verified successor starts a new
   check; conflicting successions block sending. If the key is unavailable,
   leave chat running to retry when Bob publishes it. Use `/cancel <request ID
   or unique hex prefix>` while pending. A sent invitation cannot be recalled.
3. Bob checks the inbound invitation and intro in `/knocks`, then runs
   `/accept <knock ID or unique hex prefix>`. Accepting the same knock again
   returns the existing conversation ID, including after restart.
4. Both terminals announce the new conversation live. Use `/list` to find
   its ID, which is different from the knock ID, and `/open <conversation ID
   or unique hex prefix>` to select it. Alice can type the first message when
   the conversation says **Ready for first message**. Bob can reply when his
   conversation says **Ready to chat**. An unverified knock fingerprint is
   never peer proof.

Use `/quit` to close the chat. Reopen with `airgraph-chat --data KIT` and
the same directory. Chat reads `KIT/seeds.txt` for starting addresses unless
you pass `--seed`. It can create the file with explicit seeds for a new
identity, but never rewrites it. DNS-discovered addresses are saved separately
in the data directory. Chat also stores `state/`, `state.vault/`, and an
optional `contacts.toml` there. If `--data` is omitted, the binary's directory
is used. By default chat binds to a wildcard address instead of one local IP,
so it can follow network changes. Loopback-only seeds keep a loopback bind.
`--ip` overrides this bind address.

On startup, `Ready.` means the local chat is ready; `Connected to the network.`
means a device answered. If you see `No answer from the network yet. Still searching.`,
check that your network allows DNS and UDP traffic. Chat keeps trying on its
own. In saved airplane mode it skips DNS and reports `Offline.`
`Network unreachable. Waiting to reconnect...` means the network path is
unavailable. Chat recovers its socket and reconnects automatically after sleep,
Wi-Fi or VPN changes, without flooding the terminal with raw socket warnings.

If there is no `KIT/port.txt`, the OS chooses a free local UDP port and chat
saves it there for later starts. If the saved port is in use, chat reports it
and saves a new port. `--port PORT` binds and remembers an explicit port. Hubs
and nodes whose address is published through the bootstrap dial should pass
`--port`. For a hub, `--distribution-centre` serves every floor shelf (16 with
the shipped profiles), `--shelf-limit <BYTES|disk>` selects shelf capacity, and
`--no-input` serves without reading stdin.

## Use the terminal

Chat shows a prompt when both stdin and stdout are terminals. Use `--plain`
for a line-oriented pipe or `--interactive` to force the prompt. Chat opens a
sole installed conversation automatically.
Long input wraps across terminal rows without repeating the prompt;
wide-character widths are best effort.

Type text to send to the active conversation. Use `/open <nickname or unique
ID prefix>` to switch, or `/send <target> <text>` to send without switching.
Quote a `/send` nickname containing whitespace, `"`, `\`, or `:` using double
quotes and escape embedded `"` and `\` with `\`. For example:

```text
/send ark hello
/send "Friend: A" hello
```

Use `/name <conversation ID or unique hex prefix> <nickname>` to save a unique
local name. `/history [n]` shows the last 20 messages by default, keeping each
sender's messages in the order they were sent when that order is known.
History saved by older builds keeps its existing order. A message that
arrives after a newer one from the same sender appears in live interactive
chat as `(earlier message, arrived late)` and is placed before that sender's
newer messages in history. Interactive chat also shows recent history when it
opens a conversation. Opening clears its session unread count. `/probe [n]`,
`/help`, and `/quit` work in either mode.

| Status | Meaning |
|---|---|
| Awaiting witness | A reply arrived; the root still needs to settle before you can send. |
| Ready for first message | The requester can submit a message to start opening. |
| Opening | The initial controls are being placed. An accepter must wait before sending. |
| Ready to chat | The local writer can send. Peer proof and peer genesis are shown separately. |
| Listener (read only) | The conversation is read only. |
| Opening failed | Chat cannot send on this conversation. Text retained locally after a failed opening is not shown as sent. |

The shipped profiles use a provisional 16-epoch prekey validity window and
4-epoch settlement period (32 h + 8 h with the current 2 h chat epoch).
This is separate from the 64 h invitation window.

## Plain output

Plain mode writes `ready` when the local chat is ready. Network status uses
`network<TAB>searching`, `network<TAB>connected`, `network<TAB>unreachable`,
or `network<TAB>offline`, where `<TAB>` is a tab character. Incoming chat still uses
`[HH:MM] <target>: <text>` with no late-message marker. Quoted targets use
the same grammar as `/send`. Embedded carriage returns and line feeds in
messages are displayed as `\r` and `\n`.

`/list` starts with `conversations<TAB>COUNT`. Each row has eight tab-separated
fields: label, short ID, unread count, last message snippet, status, peer
status, full ID, and name origin. The origin is `named` if the kit has a
nickname for that full ID, even when it equals the generated ID prefix.
Otherwise it is `unnamed` and the label is the shortest unique ID prefix
of at least eight hex digits. The short ID is always the first eight digits.

`/connect` also writes `request<TAB>REQUEST_ID`. `/cancel` confirms a
durable cancellation with `cancelled<TAB>REQUEST_ID`.
`/knocks` starts with `knocks<TAB>COUNT`. The counted rows have direction,
full ID, full fingerprint, state, and intro (possibly empty). `Inbound` and
`Outbound` use thread IDs. An unanswered invitation past its window shows
`expired`. A verified succession retires an outbound invitation as `expired`;
conflicting verified paths show `conflict`. Retired rows have an empty intro
and retain the link to any established conversation. `Pending` uses a request ID and `checking`,
`pq-key-unavailable` or `conflict`. After those rows, each promoted request
has a local `contact-link<TAB>REQUEST_ID<TAB>THREAD_ID<TAB>CONVERSATION_ID`
line. The final field is `-` until a unique installed requester conversation
matches. Nicknames and request IDs stay local.
`/open` writes `opened<TAB>ID<TAB>STATUS<TAB>LABEL`; `/accept` writes
`accepted<TAB>THREAD<TAB>ID` or `already-accepted<TAB>THREAD<TAB>ID`.
Live notices use `acceptance-candidate` or `conversation-changed` tags.
`send-submitted` for an opening message confirms submission only. Command
errors begin with `error:` on stdout; fatal errors and optional `--trace`
diagnostics go to stderr. Closing stdin stops the node after the last input line.

With `--plain --activity`, `/activity` prints `activity<TAB>COUNT` and
five tab-separated fields per row: kind, shelf number, box number, ownership
and sequence. `held` rows have sequence zero. The last 128 `created`,
`received` and `sent` observations follow, newest first. Numbers are local
to this run. `local`, `incoming` and `unknown` describe the exact box,
not the shelf. A sent copy means another node acknowledged the transfer,
not that the person received a message. Collection is independent of `--trace`.

Chat saves its local history under `KIT/history/`, separate from `KIT/state/`.
The history includes received text saved before acknowledging it and outgoing
text paired with its exact local commit. Scheduled sends that have yet to
commit remain pending when chat closes; chat resumes them with the original
keys when the kit is reopened. Opening controls never appear in the chat
transcript or saved history.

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
