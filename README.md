# libairgraph

Rust implementation of the Airgraph peer-to-peer messaging protocol, with a
C API, a terminal chat client, a [Qt desktop pilot](desktop/README.md)
with contact QR scanning, and a low-level node CLI.

**Experimental:** the implementation follows draft-10 with provisional wire
formats, a working C API, and evolving storage formats. Package version
`0.0.0` is unpublished development metadata, not a stable release.

## Install a test build

Download the [compact desktop pilot for Linux, Windows or Mac](INSTALL.md#downloads)
(`test-compact-20270101`). The [installation instructions](INSTALL.md) cover
extraction, launch and the first conversation. Both people need fresh kits
and new QR codes; keep old kits separate. See the
[legacy terminal installation guide](https://github.com/thrudhame/libairgraph/blob/test-3c1aec2/INSTALL.md)
for old builds, or the
[bundled participant guide](https://github.com/thrudhame/libairgraph/blob/test-compact-20270101/crates/chat/README.md)
for terminal use with this pilot. Linux and Apple Silicon passed runtime
checks; Windows and Intel Mac have packaging checks only, with native tests pending.

## Build

Install [Rust via rustup](https://rustup.rs/) and your platform's native
linker/build tools. The repository pins Rust **1.95.0** in
[`rust-toolchain.toml`](rust-toolchain.toml).

```bash
cargo build --locked --release
```

The default build includes `airgraph-chat`, `airgraph`, and the static C
library. The C header is [`include/airgraph.h`](include/airgraph.h).

## Try terminal chat

Each participant needs a private data directory. Run these commands in
separate terminals or on separate machines:

```sh
./target/release/airgraph-chat --data Alice
./target/release/airgraph-chat --data Bob
```

On Windows, the chat executable is `airgraph-chat.exe`.

Chat tries known addresses first and uses DNS if none answer. To specify
a distribution centre, pass `--seed HUB:PORT`. An existing `seeds.txt`
supplies starting addresses and is left unchanged.

`Ready.` means the local chat is ready. `Connected to the network.` means
a device answered. If you see `No answer from the network yet. Still searching.`,
check DNS and UDP access; chat keeps trying on its own. In saved airplane mode
it prints `Offline.` instead of searching. `Network unreachable. Waiting to reconnect...`
means the network path is unavailable (`network\tunreachable` with `--plain`,
where `\t` is a tab). Chat recovers its socket and reconnects automatically
after sleep, Wi-Fi or VPN changes, without repeated raw socket warnings.

Use this build on both ends with fresh data directories (runtime schema 31).
Keep older data separate. Bob shares the new 148-character `airgraph1:`
line from `/card`. Alice runs `/connect <Bob's card> hello`. This saves a
local request. Chat checks for a current key and signed forwarding notices
before sending. Check `/knocks` for progress or `/cancel <request ID>` to
cancel while pending. Bob checks the inbound invitation in `/knocks` and runs
`/accept <knock ID>`. Use `/list` and `/open <conversation ID>` to select the
conversation. Alice can send at **Ready for first message**; Bob can reply
at **Ready to chat**. `/quit` exits; reopen with the same `--data` directory.

Interactive chat marks a delayed earlier message `(earlier message, arrived late)`.
`/history` shows recent messages in each sender's original order when known.

See the [terminal chat guide](crates/chat/README.md) for commands, saved
history, bots, and running a distribution centre.

## Documentation

[Architecture](docs/ARCHITECTURE.md),
[implementation choices](docs/implementation-choices.md),
[working wire formats](docs/wire-v0-working.md),
[low-level CLI and development fixtures](docs/cli.md), and
[platform verification notes](docs/platforms.md).

These documents describe the implementation; they do not replace the
normative Airgraph protocol specification.

## License

libairgraph is licensed under the **GNU Lesser General Public License,
version 3 or (at your option) any later version** (`LGPL-3.0-or-later`).
See [LICENSE](LICENSE) for the project grant and [COPYING.LESSER](COPYING.LESSER)
and [COPYING](COPYING) for the full license texts.

Third-party dependencies and separately attributed material retain their
respective licenses and notices.
