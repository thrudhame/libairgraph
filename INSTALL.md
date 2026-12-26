# Installing Airgraph

The [published test build](https://github.com/thrudhame/libairgraph/releases/tag/test-118a03c)
contains standalone terminal chat executables. No Rust installation is needed.
Build: `test-118a03c`, released 2026-12-26, from source commit `118a03c`.
These are experimental builds, not a stable release. Use disposable test data;
future builds may not read existing state.

| # | System | Download |
|---|---|---|
| 1 | Linux x86-64 | `airgraph-chat-linux-x86_64` |
| 2 | macOS Apple Silicon (ARM64) | `airgraph-chat-macos-arm64` |
| 3 | Windows x86-64 | `airgraph-chat-windows-x86_64.exe` |

There is no Intel Mac, Linux ARM64 or Windows ARM64 build in this set.
Download `LICENSE`, `COPYING.LESSER` and `COPYING` from the
same release for the license texts.

## Upgrading from an earlier test build

Upgrading from `test-3780ba1` or `test-7a5be63` keeps the same data format.
Stop the old chat with `/quit`. Follow the steps for [Linux](#linux),
[macOS](#macos), or [Windows](#windows) to download the new executable and
`SHA256SUMS` into a new directory and verify the download. On Linux and
macOS, also run the `chmod` command.

Replace the fresh-install launch command with one that uses **the same
`--data` path you used before**. If you followed the `test-3780ba1` install
guide, run the command for your system from the new download directory:

| # | System | Upgrade command |
|---|---|---|
| 1 | Linux | `./airgraph-chat-linux-x86_64 --data "$HOME/airgraph-test-3780ba1/data"` |
| 2 | macOS | `./airgraph-chat-macos-arm64 --data "$HOME/airgraph-test-3780ba1/data"` |
| 3 | Windows (PowerShell) | `.\airgraph-chat-windows-x86_64.exe --data "$HOME\airgraph-test-3780ba1\data"` |

If you followed the `test-7a5be63` guide, keep `airgraph-test-7a5be63/data`
instead (use backslashes on Windows). If you used a different path,
substitute that path. The new build uses your existing data directory
directly, keeping your identity, contacts,
conversations and history. Starting with a new empty data directory creates
a new identity.

## What changed

- Chat binds to a wildcard address by default instead of pinning one local
  IP, so it can follow network changes. Explicit `--ip` still overrides the
  bind address; loopback-only seeds keep a loopback bind.
- Chat automatically recovers its socket and promptly reconnects after
  sleep, Wi-Fi or VPN changes, without flooding the terminal with raw socket
  warnings. While the path is unavailable, it shows
  `Network unreachable. Waiting to reconnect...`, or `network\tunreachable`
  with `--plain` (`\t` represents a tab character).
- Long lines wrap as you type without repeating the prompt.
- Messages from each sender are delivered in the order they were sent when
  available together. A message that arrives late is still shown, and
  `/history` places it before that sender's later messages.
- If no known address answers, chat keeps looking up addresses in DNS and
  trying them until a device answers. It remembers working addresses in its
  data directory, leaves `seeds.txt` alone, and honors saved airplane mode
  before any DNS lookup.
- Chat seals an invitation again if it retries after your IP address changes.
- If an intermediate development build stopped receiving messages after
  you opened a second conversation, restarting on this build restores
  reception; the previous published test build did not have that issue.

## Linux

Open a terminal. Download into a new directory:

```sh
mkdir -m 700 "$HOME/airgraph-test-118a03c"
cd "$HOME/airgraph-test-118a03c"
base=https://github.com/thrudhame/libairgraph/releases/download/test-118a03c
curl -fLO "$base/airgraph-chat-linux-x86_64"
curl -fLO "$base/SHA256SUMS"
grep '  airgraph-chat-linux-x86_64$' SHA256SUMS | sha256sum --check -
```

Continue only if the checksum command prints `airgraph-chat-linux-x86_64: OK`.
Make the file executable and start it:

```sh
chmod 700 airgraph-chat-linux-x86_64
./airgraph-chat-linux-x86_64 --data "$HOME/airgraph-test-118a03c/data"
```

The app discovers distribution centres automatically using DNS.
No root access or system-wide installation is required. If the loader reports
a missing library or incompatible glibc version, report the exact error and
your Linux distribution; do not replace system libraries to run this build.

## macOS

This build requires an Apple Silicon Mac. Open Terminal:

```sh
mkdir -m 700 "$HOME/airgraph-test-118a03c"
cd "$HOME/airgraph-test-118a03c"
base=https://github.com/thrudhame/libairgraph/releases/download/test-118a03c
curl -fLO "$base/airgraph-chat-macos-arm64"
curl -fLO "$base/SHA256SUMS"
grep '  airgraph-chat-macos-arm64$' SHA256SUMS | shasum -a 256 --check -
```

Continue only if the checksum command prints `airgraph-chat-macos-arm64: OK`.
Then run:

```sh
chmod 700 airgraph-chat-macos-arm64
./airgraph-chat-macos-arm64 --data "$HOME/airgraph-test-118a03c/data"
```

The app discovers distribution centres automatically using DNS. This test build
is not distributed as a notarized installer. If macOS blocks it, verify the
download and use the individual app approval in **System Settings > Privacy &
Security** if you choose to trust it. Do not disable Gatekeeper globally.

## Windows

Open PowerShell. Download into a new directory and verify its SHA-256:

```powershell
$dir = Join-Path $HOME "airgraph-test-118a03c"
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
Set-Location $dir
$base = "https://github.com/thrudhame/libairgraph/releases/download/test-118a03c"
$name = "airgraph-chat-windows-x86_64.exe"
Invoke-WebRequest "$base/$name" -OutFile $name
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$line = Get-Content SHA256SUMS | Where-Object { $_ -match '  airgraph-chat-windows-x86_64\.exe$' }
if (@($line).Count -ne 1) { throw "Missing or ambiguous checksum" }
$expected = ($line -split '\s+')[0]
if ((Get-FileHash $name -Algorithm SHA256).Hash -ine $expected) { throw "Checksum mismatch" }
Write-Host "Checksum OK"
```

Continue only after `Checksum OK`. Start the chat from PowerShell:

```powershell
.\airgraph-chat-windows-x86_64.exe --data "$dir\data"
```

The app discovers distribution centres automatically using DNS. If Windows shows
a SmartScreen warning, verify the download before deciding whether to run it.
Administrator rights are not required; do not disable SmartScreen or the firewall
globally.

## First conversation and later starts

Each person must use their own private data directory.
Do not share or run copies of another person's state.

At startup, `Ready.` means the local chat is ready. `Connected to the network.`
means a device answered. If you see `No answer from the network yet. Still searching.`,
check that your network allows DNS and UDP traffic. Chat keeps trying on its
own. It tries saved addresses first and falls back to DNS. An existing
`seeds.txt` supplies starting addresses and is never rewritten; addresses
learned from DNS are stored separately. In saved airplane mode, chat prints
`Offline.` and skips network discovery. If the network becomes unavailable,
chat prints `Network unreachable. Waiting to reconnect...` and reconnects
automatically when access returns, including after sleep, Wi-Fi or VPN changes.

Bob runs `/card` and shares that line with Alice. Alice runs
`/connect <Bob's card> hello`. Bob runs `/knocks`, then `/accept <knock ID>`.
Use `/list` and `/open <conversation ID>` to select the conversation. Alice
can send at **Ready for first message**; Bob can reply at **Ready to chat**.
An earlier message that arrives late is marked `(earlier message, arrived late)`
as it appears. `/history` shows recent messages in each sender's original order
when that order is known.

Use `/quit` to exit. To restart, repeat the launch command with the same
`--data` path. Keep that entire data directory private: it contains
your identity and local chat history.

See the [terminal chat guide](crates/chat/README.md) for the full command set
and distribution-centre options. A checksum verifies the downloaded bytes
against the release manifest; it is not an independent security audit.
