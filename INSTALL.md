# Installing Airgraph

The [published test build](https://github.com/thrudhame/libairgraph/releases/tag/test-3c1aec2)
contains standalone terminal chat executables. No Rust installation is needed.
Build: `test-3c1aec2`, released 2026-12-29, from source commit `3c1aec2`.
These are experimental builds, not a stable release. Use disposable test data;
future builds may not read existing state.

| # | System | Download |
|---|---|---|
| 1 | Linux x86-64 | `airgraph-chat-linux-x86_64` |
| 2 | macOS Apple Silicon (ARM64) | `airgraph-chat-macos-arm64` |
| 3 | Windows 7 SP1 or newer, x86-64 | `airgraph-chat-windows-x86_64.exe` |

There is no Intel Mac, Linux ARM64 or Windows ARM64 build in this set.
Download `LICENSE`, `COPYING.LESSER` and `COPYING` from the
same release for the license texts.

## Upgrading from an earlier test build

Upgrading from `test-e25e425`, `test-bbec976`, `test-e8e4c69`, `test-118a03c`,
`test-3780ba1` or `test-7a5be63` keeps the same data format.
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

If you used `airgraph-test-e25e425/data`, `airgraph-test-bbec976/data`, `airgraph-test-e8e4c69/data`,
`airgraph-test-118a03c/data` or `airgraph-test-7a5be63/data`, keep that path
instead (use backslashes on Windows). If you used a different path,
substitute that path. The new build uses your existing data directory
directly, keeping your identity, contacts,
conversations and history. Starting with a new empty data directory creates
a new identity.

## What changed

| # | Change |
|---|---|
| 1 | `3c1aec2`: Windows 7 SP1 x86-64 baseline with zero post-Win7 or UCRT imports, native DNS adapter discovery for localized Windows, real process tokens for store ACLs, and native Win32 console output fallback for pre-Win10 consoles. |
| 2 | `e25e425`: Grouped store directory syncs now use O(1) open file descriptors, fixing `Too many open files` on macOS during large store writes. |
| 3 | `bbec976`: Network requests can fall back through helpers after a direct path fails, including discovery, message reads, deposits and wake-ups. Recovery keeps the request's original deadline; it does not guarantee delivery. |
| 4 | `e8e4c69`: Queued core work and transport feedback are drained iteratively, fixing a stack-overflow crash caused by stack depth growing with queued work. |
| 5 | `118a03c`: Chat binds to a wildcard address by default so it can follow network changes. Explicit `--ip` still overrides it; loopback-only seeds keep a loopback bind. |
| 6 | `118a03c`: Chat recovers its socket and promptly reconnects after sleep, Wi-Fi or VPN changes without repeated raw socket warnings. While unavailable, it shows `Network unreachable. Waiting to reconnect...`, or `network\tunreachable` with `--plain` (`\t` is a tab). |
| 7 | Long lines wrap as you type without repeating the prompt. |
| 8 | Messages available together appear in each sender's original order. A late earlier message is still shown; `/history` places it before that sender's later messages when the order is known. |
| 9 | If no known address answers, chat keeps trying DNS and remembers working addresses separately from `seeds.txt`. Saved airplane mode skips DNS. |
| 10 | Chat seals an invitation again if it retries after your IP address changes. |
| 11 | Restarting on this build restores reception if an intermediate development build stopped receiving after a second conversation opened. |

## Linux

Open a terminal. Download into a new directory:

```sh
mkdir -m 700 "$HOME/airgraph-test-3c1aec2"
cd "$HOME/airgraph-test-3c1aec2"
base=https://github.com/thrudhame/libairgraph/releases/download/test-3c1aec2
curl -fLO "$base/airgraph-chat-linux-x86_64"
curl -fLO "$base/SHA256SUMS"
grep '  airgraph-chat-linux-x86_64$' SHA256SUMS | sha256sum --check -
```

Continue only if the checksum command prints `airgraph-chat-linux-x86_64: OK`.
Make the file executable and start it:

```sh
chmod 700 airgraph-chat-linux-x86_64
./airgraph-chat-linux-x86_64 --data "$HOME/airgraph-test-3c1aec2/data"
```

The app discovers distribution centres automatically using DNS.
No root access or system-wide installation is required. If the loader reports
a missing library or incompatible glibc version, report the exact error and
your Linux distribution; do not replace system libraries to run this build.

## macOS

This build requires an Apple Silicon Mac. Open Terminal:

```sh
mkdir -m 700 "$HOME/airgraph-test-3c1aec2"
cd "$HOME/airgraph-test-3c1aec2"
base=https://github.com/thrudhame/libairgraph/releases/download/test-3c1aec2
curl -fLO "$base/airgraph-chat-macos-arm64"
curl -fLO "$base/SHA256SUMS"
grep '  airgraph-chat-macos-arm64$' SHA256SUMS | shasum -a 256 --check -
```

Continue only if the checksum command prints `airgraph-chat-macos-arm64: OK`.
Then run:

```sh
chmod 700 airgraph-chat-macos-arm64
./airgraph-chat-macos-arm64 --data "$HOME/airgraph-test-3c1aec2/data"
```

The app discovers distribution centres automatically using DNS. This test build
is not distributed as a notarized installer. If macOS blocks it, verify the
download and use the individual app approval in **System Settings > Privacy &
Security** if you choose to trust it. Do not disable Gatekeeper globally.

## Windows

Requires Windows 7 SP1 or newer, x86-64 (through Windows 11).
On Windows 10/11, open PowerShell. Download into a new directory and verify its SHA-256:

```powershell
$dir = Join-Path $HOME "airgraph-test-3c1aec2"
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
Set-Location $dir
$base = "https://github.com/thrudhame/libairgraph/releases/download/test-3c1aec2"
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

Windows 7 SP1: download the executable using the release link above; PowerShell 2.0 lacks `Get-FileHash`.
From its download directory, run `.\airgraph-chat-windows-x86_64.exe --data .\data` in `cmd.exe` or PowerShell; `Get-FileHash` is not needed to launch it.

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
