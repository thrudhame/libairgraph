# libairgraph

Rust implementation of the Airgraph peer-to-peer messaging protocol, with a
C API, a terminal chat client, and a low-level node CLI.

**Experimental:** the implementation follows draft-10 with provisional wire
formats, a working C API, and evolving storage formats. Package version
`0.0.0` is unpublished development metadata, not a stable release.

## Install a test build

Prebuilt chat binaries are available for Linux x86-64, macOS Apple Silicon
and Windows x86-64. See [installation instructions](INSTALL.md) for downloads,
checksum verification and first launch. No Rust installation is needed.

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

Each participant needs a private data directory and a reachable
distribution-centre seed. Replace `HUB:PORT` with that seed's address; run
these commands in separate terminals or on separate machines:

```sh
./target/release/airgraph-chat --data Alice --seed HUB:PORT
./target/release/airgraph-chat --data Bob --seed HUB:PORT
```

On Windows, the chat executable is `airgraph-chat.exe`.

Bob shares his `/card` output with Alice. Alice runs
`/connect <Bob's card> hello`; Bob checks `/knocks` and runs
`/accept <knock ID>`. Use `/list` and `/open <conversation ID>` to select the
conversation. Alice can send at **Ready for first message**; Bob can reply
at **Ready to chat**. `/quit` exits; reopen with the same `--data` directory.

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
