# Airgraph desktop pilot

Extract the whole archive. Open **Airgraph** on Linux, **Airgraph.exe**
on Windows, or **Airgraph.app** on macOS. Keep the bundled files together.

## Start chatting

1. Choose **Open kit** to use the default private folder. To keep using an
   existing terminal identity, quit that participant first, choose **Existing
   CLI folder**, select its data directory and open it. If you used the CLI
   without `--data`, select the folder containing that CLI executable.
   Each person needs their own folder. Keep it private.
2. One person opens **My card**. Show the QR at full size, save it as a
   PNG, or copy the public card text. Share only this public card.
3. The other person chooses **Add contact**. Scan the screen with a camera,
   open the image, or paste the text and select **Review pasted card**.
   Check the card, optionally add an introduction, and choose **Send
   invitation**. Scanning alone sends nothing.
4. The first person checks **Invitations** and chooses **Accept invitation**.
   The incoming fingerprint is unverified. No second scan is required.
5. The requester selects the conversation and sends the first message at
   **Ready for first message**. The recipient can reply at **Ready to chat**.
   Delivery can take several minutes, even after both devices connect.

Local readiness means the kit is open. Network status shows whether a peer
has answered. History shows local commits, including late arrivals in order.
Submitting text is not a delivery receipt. Check history before retrying.
Close the window or choose **Tools and settings > Close kit / reopen** to
let the participant finish saving. Reopen the same folder to continue.

## Other terminal features

**Network and serving options** exposes seeds and sticker domains (one per
line), DNS server, bind IP and UDP port, reader profile, trace, distribution
centre and shelf limit. Leave these blank or at their defaults for automatic
discovery. Serve only disables chat actions but retains a managed input pipe
for orderly shutdown. For unattended `--no-input`, bots, or `--interactive`,
use the included [terminal participant](../crates/chat/README.md) separately.

**Tools and settings** includes refresh, command help, local renaming, history
count, probes, sending to a full conversation ID without switching, and DNS
dial information with an optional namespace. Copy the conversation ID from
the chat header. The composer accepts a single line, including literal text
beginning with `/`. The pilot keeps drafts and a recovery list of submitted
text in this user's local Qt settings, separate from kit history. Use test
data and a private desktop account.

Recovery copies are retained, including after successful submissions and kit
restarts. The pilot does not automatically delete them or provide a management
control; manual recovery-copy management is separate follow-up work. Diagnostic
and dial-information displays show only the most recent 64 Ki UTF-16 code units.
This display limit does not truncate drafts or recovery copies.

## Build and test

Use CMake 3.16+, C++17, Qt 5.15 (Core, GUI, Widgets, Quick, Quick Controls 2,
Multimedia, Network and Test), and ZXing-C++ 2.3 with its QR reader and
MultiFormatWriter enabled. Use a matching `airgraph-chat` from this checkout.
For a static ZXing build, enable the OLD or BOTH writer backend.

```sh
cmake -S desktop -B build/desktop -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DAIRGRAPH_CHAT="$PWD/target/release/airgraph-chat"
cmake --build build/desktop
qmllint desktop/qml/*.qml
QT_QUICK_BACKEND=software xvfb-run -a ctest --test-dir build/desktop -V
```

CMake produces `airgraph-desktop` (`airgraph-desktop.exe` on Windows, or
`airgraph-desktop.app` on macOS). Pilot packaging explicitly renames this to
`Airgraph`, `Airgraph.exe`, or `Airgraph.app`; these are archive names, not
CMake output names. The default build and an explicit `--target
airgraph-desktop` build both copy the current `AIRGRAPH_CHAT` input, even when
only that helper changed and no GUI source needs rebuilding.

The Linux tests use Python 3 for the scripted participant and Xvfb with
xauth. They also run a real loopback distribution centre and two fresh
participants. The delivery wait follows `crates/chat/tests/support/delivery_wait.rs`.
To exercise just the local GUI, parser, scanner and child process:

```sh
QT_QUICK_BACKEND=software xvfb-run -a build/desktop/desktop_tests \
  protocol qr packedCameraFrames lifecycle coldLoad desktopActions \
  independentDrafts composeAcrossRefresh reopenKit
```

For deployment, include Qt's platform, image and camera plugins and the QML
imports, including QtQuick.Dialogs and its Controls 1 dependencies. Linux
camera capture needs GStreamer camerabin and v4l2. Check a physical camera
by scanning another display, checking the exact reviewed card, leaving the
page and confirming the camera stops. The frame and image tests do not
exercise a camera driver.

## How it works

`Session` runs one sibling `airgraph-chat --plain` per open kit. It passes
arguments directly to QProcess and serializes commands using the two `/help`
lines as a response boundary, including empty history. `protocol.cpp`
validates single-line input and parses counted snapshots and ordered history.
Live events trigger refreshes. Periodic reads pick up silent commits.
`CardTools` and `CardScanner` share the QR decoder and review path. Only the
participant validates the full public card and owns protocol state.
