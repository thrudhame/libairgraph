# M1 chat bridge

This is hands-on test tooling, not a library API. It uses Python 3.9+ and the
M1 CLI. Each role has its own CLI process, state directory and UDP port.
The CLI verifies imports and messages using the pinned author bundle for
each reader. The wrapper labels incoming messages by the reader process, not
by any claimed sender in the message body.

Run the unit tests from this directory in the project VM:

```sh
python3 -B -m unittest -v
```

An operator directory contains `chat.py`, `airgraph` (or `airgraph.exe`),
`seeds.txt`, fixture-produced `state/writer/`, and separate folders
`bundles/<author>/` containing `author.txt` and `knowledge.cbor`. Architect
reads `ark`, `antonych` and `windows`; each bot reads only `architect`. The
wrapper imports each bundle once. Never reuse a reader state directory for
another identity, or run two copies of one writer's state.

When staging a writer on Windows, protect its storage directory and each
file with the account's owner-only, non-inherited NTFS DACL. A POSIX tarball
can transfer the contents but not that ACL. Match the DACL on a directory
and files made by `airgraph.exe import` as the same account; do not weaken
the store's private-file checks.

Run `python3 -u chat.py --ip LAN_IPV4 --name NAME`, with `NAME` from the node
names above. `--port` overrides the first UDP port (default 1701 on Architect,
1700 on peers); later roles use consecutive ports. Type text to publish,
`/status` to inspect the processes, or `/quit` to stop. Each role writes a
separate file in `logs/`.

## Architect local control

On Linux, `--control` adds two owner-only paths under the participant root:
`control/publish.fifo` takes one line at a time, just like CLI input, and
`control/incoming.jsonl` appends one `{ts, bot, text, entry_id}` object per
received bot message. Read the log without truncating it. Write to the FIFO
only while the wrapper is running (opening it otherwise blocks).

Start a message with `@ark `, `@antonych ` or `@windows ` to ask just that
bot. It sees the text after its address. Without an address all three bots
may reply. An unknown address does not fall back to broadcasting.

The Architect user service starts local control. The separate
`airgraph-chat-production-relay.service` uses its owner-only `control/room-input.sock`
and the production OpenCode V2 overlay at runtime. Rooms 22, 23 and 24 map to
Ark, Antonych and Windows. Its subscription and migration boundaries are
specific to this four-node test. Do not run a manual relay alongside it.

The bridge stores its cursors in `control/production-relay.sqlite3`. Preserve
that database with the append-only incoming log, writer state and CLI inbox.
For an unconfirmed Delta Chat send, it checks exact own text in room history,
then retries once if absent. A still-unconfirmed send pauses only that room
and retains its cursor for inspection. Do not truncate or replace the log.
`production_relay.py --dry-run` checks the live bindings and anchors without
sending or subscribing.

## Optional single-room development relay

With the matching `airgraph` binary and `delta_chat.py` beside `chat.py`,
add `--delta-chat` to Architect's normal launch command. The wrapper reads
the URL and bearer header at runtime from `delta-chat-live` in
`~/.config/opencode/opencode.jsonc` regardless of OpenCode's tool toggle. It
does not change that file or copy credentials into the kit. It creates or
reuses the dedicated `Ark` + em dash + `airgraph chat` group with Architect
(contact 11), not the existing room 21. Only text messages are relayed.
Bot replies appear as `bot: text`; the CLI terminal can still publish or
stop the wrapper. An absent terminal does not stop Delta Chat mode.

Delta Chat IDs are ordered by room history, not by their numbers. The bridge
persists processed IDs in `state/delta-chat.sqlite3` and revisits history,
including late arrivals before previously processed messages. It records an
Architect ID only after the CLI's `publish_committed` receipt. The library
stores the exact keyed result in writer state, so repeating the same key in
the same conversation after interruption does not author another entry. Keep
that writer state with the bridge's processed IDs. Preserve any legacy test
state and journal separately and re-provision; they are not migrated or
removed by the CLI. Airgraph-to-Delta Chat replays saved
bot messages when necessary; an interrupted MCP send can duplicate a bot
message if its acceptance was not recorded locally.

The prepared user-service layout uses `~/.local/share/airgraph-chat-architect`
for the private kit and ports UDP 1711-1714 on Ark, away from the local bot.
Do not run the service and another copy of the Architect kit at the same time.

For a bot, add `model.json` alongside the script with the local OpenCode
launcher argv and the selected model. The local deployments use IDs in the
`chat-lan` provider. Supply the provider config to the launcher, either as
`OPENCODE_CONFIG_CONTENT` in the container or as `opencode.json` in the
native `model-workspace`. Set an OpenAI-compatible base URL and disable
model tool calls. For example, a native deployment's launcher config is:

```json
{
  "argv": ["/path/to/opencode"],
  "model": "chat-lan/gemma-4-12b-it-Q4_K_M"
}
```

Set `timeout_seconds` to a positive integer if the model needs longer to
load or reply. The default is 180 seconds. Antonych uses 600 seconds.

Keep the verified deployment facts in `bot-setup.json` beside `model.json`:
`machine` is the platform and machine label, `revision` is the deployed
Airgraph binary's Git SHA, `server` is the model endpoint without credentials,
and `seed_label` is the operator's label for the configured seed. Missing
facts are reported as unknown. The wrapper asks the writer for fresh status
before sending a prompt, including on retry; its trace supplies only recent
contacts and completed pulls, not current membership or session totals.
The bot's `/status` prints the same facts without sending a model request.

The bridge starts a fresh standalone OpenCode session per attempt. A single
FIFO worker on each peer handles queued Architect messages in order. The
bridge stores a claim before queueing so a replayed entry cannot trigger a
second reply. HTTP 429 gets at most three total attempts and 30 seconds of
cumulative backoff. If the provider's wait exceeds the budget or attempts
run out, the bridge logs the failure and sends nothing. Use a new message
after the provider recovers. OpenCode's ordinary defaults apply. Use only
harmless test text: Architect messages become prompts to the provider.
