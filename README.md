# libairgraph

## M2a conversation API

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

### Terminal chat

Two people can start with fresh single-device identities and a reachable
distribution-centre seed. Each runs `airgraph-chat --data` with their own
directory (on Windows, use `airgraph-chat.exe`):

```sh
airgraph-chat --data Alice --seed HUB:PORT
airgraph-chat --data Bob --seed HUB:PORT
```

Bob runs `/card` and shares the standalone `airgraph1:...` line with Alice.
Alice runs `/connect <Bob's card> hello`. Bob uses `/knocks` to find the
inbound knock, then `/accept <knock ID or unique hex prefix>`. Both chats show
the resulting conversation live. The conversation has its own ID: use `/list`
and `/open <conversation ID or unique hex prefix>`. Alice can send the first
message at **Ready for first message**; Bob can reply at **Ready to chat**.
Use `/name <conversation ID or unique hex prefix> <nickname>` to save an
optional local name.

After `/quit`, restart with the same `--data` directory. Chat remembers the
seed and the UDP port in `seeds.txt` and `port.txt`. If a remembered port is
busy, chat reports it and chooses another. Pass `--port PORT` for hubs and
nodes published through the bootstrap dial. `/history` shows saved messages.
See the [terminal chat guide](crates/chat/README.md) for statuses and plain
output, and the hub options `--distribution-centre`, `--shelf-limit`, and
`--no-input`.

#### Developer fixture kits

To make disposable pre-paired kits, create separate directories and run the
developer fixture tool. It writes reciprocal nicknames from the directory names:

```sh
mkdir Alice Bob Charlie
airgraph-m1-fixture pair --participant Alice/state --peer Bob/state --peer Charlie/state
```

Add `seeds.txt` to each kit for the same isolated test ring. Keep each kit's
private state on its own node, use different local ports for nodes on a shared
machine, and do not mix these kits with existing M1 or live chat state.

Standalone Rust library scaffold for Airgraph draft-10, with a planned C
interface and a small CLI consumer. Package version `0.0.0` is unpublished
local metadata, not a protocol version or release.

S0 defines the workspace and shared Sans-I/O seam. It does not implement a
node, cryptography, wire codecs, storage, networking, provisioning or a C API.
The only CLI operation is `airgraph --version` (also `-V`); help describes
that limited surface. Unsupported operations fail. The developer-only
`airgraph-m1-fixture` executable always fails until real provisioning exists.

The sole normative protocol document is the sibling
[`airgraph/SPEC.md`](../airgraph/SPEC.md), draft-10. This project's docs
describe implementation choices, not a second protocol specification.

## Layout and boundaries

| # | Package | Role |
|---|---|---|
| 1 | `airgraph-wire` | Canonical bytes, semantic objects and working formats |
| 2 | `airgraph-crypto` | Checked primitives over those bytes |
| 3 | `airgraph-core` | Sans-I/O owners and ordered input/effect contract |
| 4 | `airgraph-store` | Opaque versioned durable state, independent of core |
| 5 | `airgraph-transport` | UDP mover and core/store driver |
| 6 | `airgraph-ffi` | Library target `airgraph`, `staticlib` and `rlib` |
| 7 | `airgraph-cli` | Binary `airgraph`, consuming the C interface when present |
| 8 | `airgraph-m1-fixture` | Developer-only tool, excluded from default members |

Read [architecture and contract](docs/ARCHITECTURE.md),
[dependency and implementation choices](docs/implementation-choices.md), and
[protocol-to-test map](docs/protocol-to-test.md) before adding behavior.

## Verification route

Builds and tests run only inside `libairgraph-s0-scaffold` on ark, using the
`ark-user-vms` route. Source editing is separate from guest execution. The
guest workspace is `/home/tester/Projects/libairgraph-s0-scaffold`, with
fresh `src/<candidate>`, `build/<candidate>`, `tmp/<candidate>`, `toolchain`
and `evidence` directories. Set `TMPDIR` before any workload, including
toolchain setup. Never use guest `/tmp` or run project checks on the host.

Rust is pinned to `1.95.0`, edition 2024, with rustfmt and clippy. Following
the S0 execution plan, install/bootstrap it in that guest, then set:

```bash
# Inside the verified libairgraph-s0-scaffold guest on ark only.
export WORK=/home/tester/Projects/libairgraph-s0-scaffold
export CANDIDATE=s0-candidate-1
export CARGO_HOME="$WORK/toolchain/cargo" RUSTUP_HOME="$WORK/toolchain/rustup"
export PATH="$CARGO_HOME/bin:$PATH"
install -d -m 700 "$WORK/tmp/$CANDIDATE" "$WORK/build/$CANDIDATE"
export TMPDIR="$WORK/tmp/$CANDIDATE" CARGO_TARGET_DIR="$WORK/build/$CANDIDATE"
cd "$WORK/src/$CANDIDATE"
```

Generate the initial `Cargo.lock` there with `cargo generate-lockfile`.
Checksum-transfer only that file back for review, then redeliver the exact
locked source to a fresh candidate directory and run:

```bash
# Same guest and candidate environment, never on the host.
cargo metadata --locked --no-deps --format-version 1
cargo run --locked -p airgraph-cli -- --version
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
bash scripts/cold-start.sh
```

Expected version output is `airgraph 0.0.0 (provisional scaffold)`.
Cold-start runs that command in a fresh private state directory; it proves
startup only, never message delivery or durable recovery. Contract tests
exercise representation, ownership and correlation, not production policy.

The tracked pre-commit hook delegates staged whitespace/conflict-marker
checks to `git diff --cached --check`; it does not build, format, lint or
test. Repository-local hook/signing setup and signed commits belong to the
separate ark Git setup step. No remote, license or publication is selected.
