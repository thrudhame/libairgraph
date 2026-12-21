# Install the test build

The [published test build](https://github.com/thrudhame/libairgraph/releases/tag/test-7a5be63)
contains standalone terminal chat executables. No Rust installation is needed.
These are experimental builds, not a stable release. Use disposable test data;
future builds may not read existing state.

| # | System | Download |
|---|---|---|
| 1 | Linux x86-64 | `airgraph-chat-linux-x86_64` |
| 2 | macOS Apple Silicon (ARM64) | `airgraph-chat-macos-arm64` |
| 3 | Windows x86-64 | `airgraph-chat-windows-x86_64.exe` |

There is no Intel Mac, Linux ARM64 or Windows ARM64 build in this set.
The `airgraph-m1-fixture-linux-x86_64` asset is developer tooling, not required
for normal chat. Download `LICENSE`, `COPYING.LESSER` and `COPYING` from the
same release for the license texts.

## Linux

Open a terminal. Download into a new directory:

```sh
mkdir -m 700 "$HOME/airgraph-test-7a5be63"
cd "$HOME/airgraph-test-7a5be63"
base=https://github.com/thrudhame/libairgraph/releases/download/test-7a5be63
curl -fLO "$base/airgraph-chat-linux-x86_64"
curl -fLO "$base/SHA256SUMS"
grep '  airgraph-chat-linux-x86_64$' SHA256SUMS | sha256sum --check -
```

Continue only if the checksum command prints `airgraph-chat-linux-x86_64: OK`.
Make the file executable and start it:

```sh
chmod 700 airgraph-chat-linux-x86_64
./airgraph-chat-linux-x86_64 --data "$HOME/airgraph-test-7a5be63/data"
```

The app discovers distribution centres automatically using DNS.
No root access or system-wide installation is required. If the loader reports
a missing library or incompatible glibc version, report the exact error and
your Linux distribution; do not replace system libraries to run this build.

## macOS

This build requires an Apple Silicon Mac. Open Terminal:

```sh
mkdir -m 700 "$HOME/airgraph-test-7a5be63"
cd "$HOME/airgraph-test-7a5be63"
base=https://github.com/thrudhame/libairgraph/releases/download/test-7a5be63
curl -fLO "$base/airgraph-chat-macos-arm64"
curl -fLO "$base/SHA256SUMS"
grep '  airgraph-chat-macos-arm64$' SHA256SUMS | shasum -a 256 --check -
```

Continue only if the checksum command prints `airgraph-chat-macos-arm64: OK`.
Then run:

```sh
chmod 700 airgraph-chat-macos-arm64
./airgraph-chat-macos-arm64 --data "$HOME/airgraph-test-7a5be63/data"
```

The app discovers distribution centres automatically using DNS. This test build
is not distributed as a notarized installer. If macOS blocks it, verify the
download and use the individual app approval in **System Settings > Privacy &
Security** if you choose to trust it. Do not disable Gatekeeper globally.

## Windows

Open PowerShell. Download into a new directory and verify its SHA-256:

```powershell
$dir = Join-Path $HOME "airgraph-test-7a5be63"
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
Set-Location $dir
$base = "https://github.com/thrudhame/libairgraph/releases/download/test-7a5be63"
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

Bob runs `/card` and shares that line with Alice. Alice runs
`/connect <Bob's card> hello`. Bob runs `/knocks`, then `/accept <knock ID>`.
Use `/list` and `/open <conversation ID>` to select the conversation. Alice
can send at **Ready for first message**; Bob can reply at **Ready to chat**.

Use `/quit` to exit. To restart, repeat the launch command with the same
`--data` path. Chat tries saved network pointers first. If none answer, it
keeps searching the DNS dial and reports when a peer answers. An existing
`seeds.txt` still supplies starting addresses; DNS does not rewrite it.
Chat skips network discovery in airplane mode.
Keep that entire data directory private: it contains
identity state and local chat history, not just settings.

See the [terminal chat guide](crates/chat/README.md) for the full command set
and distribution-centre options. A checksum verifies the downloaded bytes
against the release manifest; it is not an independent security audit.
