# Airgraph desktop pilot

Extract the whole archive. Open **Airgraph** on Linux, **Airgraph.exe**
on Windows, or **Airgraph.app** on macOS. Keep the bundled files together.

## Start chatting

Both people need this build and fresh codes. Let the app create a private
folder (kit) for each person. It uses separate `AirgraphCompact` settings.
Leave earlier test folders alone. To reuse a terminal kit created by this
build, quit the terminal participant first. Before starting, open **More**
(three dots), choose **Use existing chats**, then **Existing CLI folder...**
and select its data directory. Never share the kit.

1. Alice chooses **Show my code**. Bob can scan her screen, or Alice can
   choose **Copy QR image** and paste it into another app to send to Bob.
2. Bob copies the received image, chooses **Use a friend's code**, then
   **Paste QR image** (Ctrl+V, or Cmd+V on Mac). A saved PNG or the complete
   148-character `airgraph1:` card text works too.
3. Bob reviews the card. A nickname is for Bob's device only. An introduction
   goes to Alice. Only **Send invitation** starts the request.
4. Both stay online. Airgraph checks for signed forwarding notices and
   retrieves the current public key over the network. The code contains its
   fingerprint. If the key isn't available yet, Airgraph retries. Bob can
   cancel a pending request, but cannot recall a sent invitation.
   The waiting invitation stays on **Chats**. Open the clock row for details.
   Several open invitations share a shortcut to the list.
5. Alice opens **View invitations** from My code, or **More > Invitations**.
   She chooses **Accept invitation** only for the request she expects.
   An introduction is not proof of identity. She does not scan Bob's code.
6. Bob sends the first message when enabled. Alice can reply once her end
   is ready. Delivery can take several minutes, even after both connect.

Local readiness means the kit is open. Network status shows whether a peer
has answered. History shows local commits, including late arrivals in order.
Your selected QR or saved chats open after local recovery, without waiting
for DNS or a peer. The header reports Connecting..., Searching..., Offline,
Reconnecting... or Connected independently. A network configuration error
does not close the kit; its detail is available under Advanced. Sending and
probes stay held until the participant's ring-ready boundary, and drafts
remain unchanged while it connects.

Send immediately shows the message in your chat. **Queued on this device**
means the participant saved the request. **Saved locally** means it is in
your local history. Neither confirms delivery. **On hold** means the
participant kept it to retry on restart. For **Status unknown**, check the
same kit before resending. Click **Not sent. Copy to edit.** to copy a
rejected message without replacing your current draft. If the rejected text
is still in the composer, click that caption or edit the text to send again.
Close the window and let the participant finish saving. On the next launch,
the app reopens the last successful kit at **Chats**. Use **My code** or
**Add a friend** to repeat the exchange with another person. Choose
**More > Advanced > Close kit** to switch folders or edit network settings.

## Network activity

Select the pulse button in Chats or a conversation, or choose **Network
activity** under More. Keep typing or switch chats while activity is open.
In narrow windows the panel sits below the chat. Close it with the pulse,
the X or Escape.

**Shelves** shows the inventory and the latest event. Select a blue shelf
or range to enlarge a dense group. Use **Previous** and **Next** to inspect
a large shelf at full size, and the back arrow for the overview. **Events**
shows recent activity. Select a box or event to filter the history across
shelves, then **Show all** to clear the filter.

A box can be stored on more than one shelf. The labels are local to this
run. A box can be created here, recognized as incoming, or unclassified.
Sending a copy leaves the original in place. It does not tell you whether
the other person received or read a message.

## Other terminal features

Before opening a kit, **More > Advanced** shows **Network and serving
options**. You can set seeds and sticker domains (one per
line), DNS server, bind IP and UDP port, reader profile, trace, distribution
centre and shelf limit. Leave these blank or at their defaults for automatic
discovery. Serve only disables chat actions but retains a managed input pipe
for orderly shutdown. For unattended `--no-input`, bots, or `--interactive`,
use the included [terminal participant](../crates/chat/README.md) separately.

With a kit open, **More > Advanced** opens **Tools and settings**. It
includes refresh, command help, local renaming, history
count, probes, sending to a full conversation ID without switching, and DNS
dial information with an optional namespace. Copy the conversation ID from
the field under **Selected chat** in Tools. The composer accepts a single line, including literal text
beginning with `/`. The pilot keeps drafts and a recovery list of submitted
text in this user's local Qt settings, separate from kit history. Use test
data and a private desktop account. A relative kit path is resolved when
you open it. Older settings saved under a relative path have no reliable
record of the original working directory. The app leaves them in place
and does not attach them to a kit or automatically resume that path.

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

`Session` runs one sibling `airgraph-chat --plain --local-first --activity` per open kit. It passes
arguments directly to QProcess and serializes commands using the two `/help`
lines as a response boundary. `protocol.cpp` validates counted lists and
the tagged JSON responses to `/desktop-send` and `/desktop-snapshot`.
Refreshes reconcile outstanding actions even after changing chats. A
history count of zero hides committed messages but keeps unresolved work.
Only the exact complete `kit-ready` line opens the kit and remembers its
options. The later `ready` line permits sends/probes, not another navigation.
`network` records describe actual connection state; candidate-family notices
are diagnostics only. Asynchronous `diagnostic<TAB>detail` records do not
invalidate an unrelated counted snapshot or command response. Partial CRLF
markers, duplicates and output after close cannot reopen a kit.
`CardTools` and `CardScanner` share the QR decoder and review path. The QR
holds the 103 canonical bytes in byte mode (version 6, ECC M), with a
four-module white border. Image copy and export use the full resolution,
independent of display scale. Only the participant validates the full
public card and owns protocol state.
