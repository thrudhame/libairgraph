# Installing Airgraph Desktop

Compact handshake pilot: `test-compact-20270101`, 2027-01-01.
This is an experimental pre-release. Use test messages, not important data.
The sources and guides are pinned to this tag.

## Downloads

| # | Computer | Direct download | Open after extracting |
|---|---|---|---|
| 1 | Linux x86-64 | [airgraph-compact-linux-x86_64.tar.gz](https://github.com/thrudhame/libairgraph/releases/download/test-compact-20270101/airgraph-compact-linux-x86_64.tar.gz) | `Airgraph/Airgraph` |
| 2 | Windows x64 | [airgraph-compact-windows-x86_64.zip](https://github.com/thrudhame/libairgraph/releases/download/test-compact-20270101/airgraph-compact-windows-x86_64.zip) | `Airgraph/Airgraph.exe` |
| 3 | Mac with Apple Silicon | [airgraph-compact-macos-arm64.zip](https://github.com/thrudhame/libairgraph/releases/download/test-compact-20270101/airgraph-compact-macos-arm64.zip) | `Airgraph.app` |
| 4 | Mac with an Intel processor | [airgraph-compact-macos-x86_64.zip](https://github.com/thrudhame/libairgraph/releases/download/test-compact-20270101/airgraph-compact-macos-x86_64.zip) | `Airgraph.app` |

Optional download check: [SHA256SUMS](https://github.com/thrudhame/libairgraph/releases/download/test-compact-20270101/SHA256SUMS).
The archives include Qt, the QR reader and the chat participant. You do not
need Rust or a terminal to chat. Keep all extracted files together.

## Before you start

Both people need this compact build, a fresh private folder (kit) each,
and new QR codes. Let the app create the kits. Do not open older kits or
import old codes. Keep older installations and their folders separate.

For an older terminal build, use the
[original installation guide at test-3c1aec2](https://github.com/thrudhame/libairgraph/blob/test-3c1aec2/INSTALL.md)
and its [terminal guide](https://github.com/thrudhame/libairgraph/blob/test-3c1aec2/crates/chat/README.md).
The old upgrade instructions do not apply to this desktop pilot.

## Extract and open

Download to a new folder instead of replacing an older build.

### Windows

Right-click the ZIP in File Explorer and choose **Extract All**. Open the
extracted `Airgraph` folder, then double-click **Airgraph.exe**. Do not run
it from inside the ZIP. Administrator rights are not needed.

Windows x64, 7 SP1 onward, is the build target, not a verified minimum.
This archive passed build and packaging checks only; native Windows tests
are still pending. If SmartScreen warns, check the source and checksum
before deciding whether to run it. Do not disable SmartScreen or the
firewall globally.

### macOS

Choose **Apple menu > About This Mac**. If it lists an Apple chip, download
the ARM64 ZIP. If it lists an Intel processor, download the x86_64 ZIP.
Open the ZIP in Finder, then open the extracted **Airgraph.app**.

These apps are ad-hoc signed, not notarized. If macOS blocks the app,
check the download first. If you trust it, use the individual app approval
in **System Settings > Privacy & Security**, then try opening it again.
Do not disable Gatekeeper globally.

The build targets are macOS 11 onward for Apple Silicon and 10.13 onward
for Intel. These are not verified minimum versions. Apple Silicon passed
runtime checks on macOS 27.2.1. Intel passed build and packaging checks
only; native tests are pending. The compiler warned that its C++ library
no longer supports the 10.13 target.

### Linux

Use an x86-64 desktop with glibc 2.38 or newer and X11 or Wayland. The Linux
build passed runtime checks on Debian 13. Camera scanning also needs
GStreamer with `camerabin` and `v4l2src`. Image exchange needs no camera.

Extract the archive with your archive manager. Open the extracted
`Airgraph` folder and run **Airgraph**. Or, in a terminal in the download
folder:

```sh
tar -xzf airgraph-compact-linux-x86_64.tar.gz
./Airgraph/Airgraph
```

Run as your desktop user, without sudo. If a library or glibc is missing,
report the exact error and your distribution. Do not replace system
libraries to run this pilot.

## Optional checksum check

Download `SHA256SUMS` to the same folder as the archive. Before extracting,
run the matching command in that folder:

| # | System | Command |
|---|---|---|
| 1 | Linux | `sha256sum airgraph-compact-linux-x86_64.tar.gz` |
| 2 | Apple Silicon Mac | `shasum -a 256 airgraph-compact-macos-arm64.zip` |
| 3 | Intel Mac | `shasum -a 256 airgraph-compact-macos-x86_64.zip` |
| 4 | Windows PowerShell | `Get-FileHash .\airgraph-compact-windows-x86_64.zip -Algorithm SHA256` |

Compare the full hash with the line for that exact filename in `SHA256SUMS`.
Letter case does not matter. If it differs, do not open the archive.
`Get-FileHash` is not available in Windows 7's default PowerShell.
A matching checksum confirms the bytes match the manifest, not a security audit.

## First conversation

| # | Action |
|---|---|
| 1 | Alice chooses **Show my code**. Bob chooses **Use a friend's code**. The app creates a private kit for each person. |
| 2 | Alice chooses **Copy QR image** and pastes it into another app to send to Bob. Bob copies that image, then chooses **Paste QR image** in Airgraph (Ctrl+V, or Cmd+V on Mac). In person, Bob can use **Scan with camera** on Alice's screen. |
| 3 | Bob checks that the code came from Alice. His nickname for Alice stays on his computer. The optional introduction goes to Alice. He chooses **Send invitation**. Scanning or pasting alone sends nothing. |
| 4 | Both stay online. Airgraph checks forwarding notices and fetches the public key matching the code's fingerprint. If the key is unavailable, the request waits and retries. Bob can choose **Cancel request** while it is pending, but cannot recall a sent invitation. |
| 5 | Alice opens **View invitations** from My code, or **More > Invitations** from Chats. She opens Bob's request and chooses **Accept invitation** only if she expects it. An introduction is not proof of identity. She can save a local nickname for Bob. No second scan is needed. |
| 6 | Bob opens the chat and sends the first message when enabled. Alice replies once her end is ready. Delivery can take several minutes, even after both connect. Check the message on the other screen before retrying. |
| 7 | Both close the app and let it finish saving. Reopen the same build. It reopens the last successful kit at **Chats**. Check the same chat, nickname and both messages in order. Use **My code** or **Add a friend** to contact someone else. |

If another app copies a link instead of the image, save the PNG and use
**Open an image**. Or use **Copy card text**, **Paste card text** and
**Review pasted card** with the complete 148-character `airgraph1:` line.

**More** is the three-dot button. **Connected** means a network peer
answered, not that a message arrived. If searching continues, check DNS
and UDP access. **Network activity** also does not prove delivery or reading.

## Private data and other guides

Share only your public code, never the kit. The kit contains your identity
and chat history. Drafts and recovery copies of submissions also remain
in your desktop account's Qt settings, including after successful sends.
Keep that account private. Do not run two participants on the same kit.

See the [desktop guide at this tag](https://github.com/thrudhame/libairgraph/blob/test-compact-20270101/desktop/README.md)
for settings and the
[bundled participant guide at this tag](https://github.com/thrudhame/libairgraph/blob/test-compact-20270101/crates/chat/README.md)
for terminal use. To reuse a terminal kit from this same build, quit that
participant first. Before opening a kit in the app, choose
**More > Use existing chats > Existing CLI folder...**.
