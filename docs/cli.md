# Low-level CLI and development fixtures

The `airgraph` node console is separate from the interactive
[`airgraph-chat` client](../crates/chat/README.md).

## Terminal chat quick reference

`airgraph-chat --data KIT` opens or initializes a private data directory.
Chat tries known addresses first, then discovers more via DNS. An existing
`seeds.txt` supplies starting addresses and is never rewritten.

| # | When | Interactive | Plain (`--plain`) |
|---|---|---|---|
| 1 | Local chat is ready | `Ready.` | `ready` |
| 2 | Still looking for an answer | `No answer from the network yet. Still searching.` | `network<TAB>searching` |
| 3 | A device answered | `Connected to the network.` | `network<TAB>connected` |
| 4 | Network path unavailable | `Network unreachable. Waiting to reconnect...` | `network<TAB>unreachable` |
| 5 | Saved airplane mode | `Offline.` | `network<TAB>offline` |

`<TAB>` represents a tab character. If chat keeps searching, check DNS and
UDP access. It retries on its own. Saved airplane mode skips DNS lookups.
Chat recovers its socket and reconnects automatically after sleep, Wi-Fi or
VPN changes, without repeated raw socket warnings. The default wildcard bind
follows local address changes; `--ip` overrides it. Loopback-only seeds
keep a loopback bind.

`/history [n]` shows recent messages in each sender's original order when
known. A late arrival is marked `(earlier message, arrived late)` in live
interactive chat. Plain incoming lines keep their usual format.

## Conversation API

One node can hold several fixture-established 1:1 conversations. The `node`
console's `list` shows their IDs; use `publish CONV_ID TEXT` or
`publish-once CONV_ID ID JSON_TEXT` to select one explicitly. `CONV_ID` is
64 hex characters. Message rows carry `conv_id` and the verified device
`author_cert` digest. Placement rows also carry `conv_id`. The C ABI likewise
requires the conversation ID on `ag_publish`, with `ag_list_conversations`
to enumerate IDs and local writer availability.

`publish-once` emits `publish_committed` only for the exact durable result of
that key. Reusing a key in the same conversation returns the original result,
including after reopen. The CLI writes no publication journal.

Use fresh M2a state and its app inbox; the earlier formats are not migrated.
Fixtures create development state only, not first contact or a card import.
The CLI loads its app inbox at startup. The running CLI node is its only
writer: editing the sibling `.cli-inbox` directory while it runs is not
supported. `show` reflects the startup inbox and new deliveries, not external
edits. Changes on disk are read at the next start.

## Developer fixture kits

To make disposable pre-paired kits, create separate directories and run the
developer fixture tool. It is excluded from the default build; build it with
`cargo build --locked --release -p airgraph-m1-fixture` first. With the tool
on `PATH`:

```sh
mkdir Alice Bob Charlie
airgraph-m1-fixture pair --participant Alice/state --peer Bob/state --peer Charlie/state
```

The tool writes reciprocal nicknames from the directory names. Add
`seeds.txt` to each kit for the same isolated test ring. Keep each kit's
private state on its own node, use different local ports for nodes on a
shared machine, and do not mix these kits with existing M1 or live chat
state.
