# M1 acceptance

## Linux: three Ark VMs

Two independent runs passed on three Ark VMs with Linux release code
`867098420d48a16dd552a7530cdd4ca39239c20b` and Rust 1.95.0. CLI SHA-256:
`99f4f03a62a5e2aa72d3c5ba8bd2a7d7045349a7686802d7eb147c222a2c75fe`.
Node-3 had no bound UDP socket before each first publish. It displayed each
first message only after waking, read it back exactly once after restart,
and displayed the next message as a distinct entry at the next position.
In both runs the writer retained its identity, current ring edition and exact
committed bytes across restart. The checker matched live UDP join, INDEX and
GET/DATA tokens for the first message and INDEX and GET/DATA for the second.

| # | Profile | Node-3 catch-up at position 0 | Node-3 follow-up at position 1 |
|---|---|---|---|
| 1 | relaxed | `offline-message-relaxed` | `after-restart-relaxed` |
| 2 | paranoid | `offline-message-paranoid` | `after-restart-paranoid` |

The run receipts, trace tokens, guest UUIDs and fixture provenance are under
`~/TemporaryFiles/airgraph/plans/libairgraph/evidence/s5/m1-bloom/`.

This is a working draft-10 slice, not an interoperability or release gate. Use
three independent nodes with distinct IPv4 UDP sockets. Node-1 is an ordinary
seed, not a privileged peer. Node-2 is the only writer; node-3 receives only a
seed socket pointer, the author's signed read-only knowledge bundle, and its
verified fingerprint. The fixture is a developer tool, not a product
provisioning API.

## Linux and macOS readers: same LAN ring

Relaxed and paranoid passed with both Linux and macOS readers on source
`77a89dbb2e3be046a60022e4c5dd413447cc7cb9`. The Linux reader ran in the CT
with independent state and UDP port `1702`.
The Linux seed (`10.4.10.147:1700`) and writer (`10.4.10.147:1701`) ran with
separate state in `/root/libairgraph-m1` on dedicated agora LXC CT 814
(`airgraph-m1-ring`, DHCP on `backbone`, `nesting=1`). The Linux CLI and
fixture were built there with Rust 1.95.0. The arm64 reader bound
`10.4.10.219:1700` on `antonych.home` and used the existing native release
build in `/Users/user/builds/libairgraph/m1/`.

| # | Profile | First displayed after wake (position 0) | Follow-up after restart (position 1) |
|---|---|---|---|
| 1 | relaxed | `offline-message-relaxed` | `after-restart-relaxed` |
| 2 | paranoid | `offline-message-paranoid` | `after-restart-paranoid` |

In all four runs the reader's UDP socket was absent after stopping offline
and present after restart and delivery. The checker verified the actual seed
join and remote INDEX and GET/DATA, the writer's committed bytes and stable
identity/edition across restart, and an exact once-only CLI readback of the
first item before the second delivery. The unmodified checker labels its
output `linux`; for the macOS runs the reader, socket checks and checker all
ran on the Mac.

CLI SHA-256: Linux `c461eee701714db32771e53b3038d6b80c3627acde8146c72f4092b766fbe80f`;
macOS `a4b155300908cf19bd4fc7fbc99e407cbf5aa90dea0c9383a69e4b93f1ce9316`.
Receipts and build evidence are in
`~/TemporaryFiles/airgraph/plans/libairgraph/evidence/s5/m1-lan/`
under `finallinux/`, `finalmac/`, and `gates/`.

The writer reopen fix bounds resolution of absent listed holders; reopening
copies of the original failing state let a fresh Linux reader fetch and
retain both messages. The cadence fix gives the existing periodic pull a
random initial phase and one owner. Deterministic tests cover both early and
late listing replies: a merge with no eligible wake recipient is recovered
by normal cadence, without delaying a write or manufacturing a wake.

## Retained messages across the LAN edition turn

The first native Windows reader joined edition `7798`, but displayed neither
message written in edition `7797`. The same signed fixture and retained ring
state reproduced the failure on macOS. The writer had re-registered the
original family shelf in the new edition. Both readers pulled only the
current and previous two-hour family shelves, and the receive chain had also
advanced past the old shelf. The verified DATA was unrelated to the two
messages; the edition change exposed the family look-back bug, not a Windows
I/O defect or an expired fixture.

`05999d514c4d49624e097412af8fd59593813820` gives the published-channel reader
one TTL-bounded recovery window for shelf discovery, receive-key advancement,
and deferred content delivery. Older eligible shelves use the current
directory edition. It does not repack committed boxes, renew their receipt
TTL, extend the writer's signing state, or recover receiver keys already
erased by an older build. The regression publishes before the turn, checks
byte-identical retained content and registration in the new edition, then
requires the late reader to display the original message.

The post-turn rerun reopened copies of the original seed and writer state in
CT 814. For each profile, every reader started with only the seed pointer,
the original signed bundle and its fingerprint. The checker matched the
remote join and INDEX and GET/DATA tokens against the seed and writer traces,
then checked both original entry IDs, positions, plaintexts and exactly-once
inbox readback after reopening. This is a retained-content replay, not a new
publication or a repeat of the three-VM offline-publish experiment above.

| # | Native reader | Relaxed | Paranoid |
|---|---|---|---|
| 1 | Linux x86-64, CT 814 (`airgraph-m1-ring`) | PASS | PASS |
| 2 | macOS arm64, `antonych.home` | PASS | PASS |
| 3 | Windows Server 2025 x86-64, VM 815 (`windows-test`) | PASS | PASS |

The Ark VM `libairgraph-s5-integration` passed the workspace gate (206 Rust
tests, checker tests, format, Clippy and cold start), plus the Windows PE and
import check. The native macOS workspace tests also passed. Checksummed LAN
receipts and gate logs are in
`~/TemporaryFiles/airgraph/plans/libairgraph/evidence/s5/m1-lan/turnfix/`;
the unchanged-build Mac reproduction is beside it in `turncontrol/handoff/`.
CT 814 and VM 815 were shut down; VM 815 and its `clean` snapshot were kept.

## Repeat the three-VM Linux run

Build in the designated builder VM with the locked Rust 1.95.0 toolchain:

```sh
cargo build --locked --release -p airgraph-cli -p airgraph-m1-fixture
sha256sum "$CARGO_TARGET_DIR/release/airgraph" "$CARGO_TARGET_DIR/release/airgraph-m1-fixture"
```

Transfer the same CLI to the three guests and the fixture executable only to
the writer. Verify the digests. In each guest set `TMPDIR` to a private,
disk-backed directory; use fresh disjoint state per profile. Set `S` to the
guest's profile state parent and `BIND` to its own reachable IPv4 `:1700`.
Create an explicitly empty `$S/seeds.txt` on node-1. On nodes 2 and 3 put
only node-1's socket pointer in `$S/seeds.txt`.

```sh
# Node-2 only, once, before starting its writer:
airgraph-m1-fixture writer --state "$S/node" --bundle "$S/knowledge.cbor" \
  --author-fingerprint "$S/author.txt"
# Node-3 only, after verified transfer of those two files, never writer state:
airgraph import --state "$S/node" --bundle "$S/knowledge.cbor" \
  --author-fingerprint-file "$S/author.txt"
# Each guest, also on restart, with its named trace (append on restart):
airgraph node --state "$S/node" --bind "$BIND" --seeds "$S/seeds.txt" \
  --profile "$PROFILE" --trace | tee -a "$E/$ROLE.jsonl"
```

| # | Operator action | Evidence before continuing |
|---|---|---|
| 1 | Start the seed and writer in that order. | Seed `local_ready`; writer's validated seed reply and matching `register_accepted`. |
| 2 | Import and start the reader, enter `status`, wait for join and `pull_finished`, then `airplane on`, `status`, `quit`. | Persistent offline status and no message. Confirm `ss -H -lun 'sport = :1700'` has no CLI socket; the process stops before writer submission. |
| 3 | Writer `publish offline-message-<profile>` then `status`, `quit`; reopen without reprovisioning and enter `status`. | `content_placed`, durable entry digest and same identity, pointer and current edition with byte-identical committed box on restart. Wait for writer `local_ready`. |
| 4 | Reopen the reader without reimporting, enter `status` while still asleep, then `airplane off`. | Reader detects the persisted airplane mode, joins and pulls; exact plaintext in a CLI `message` after a real remote INDEX and GET/DATA. |
| 5 | Reader `show`, `quit`, then reopen and enter `status`, `show`. When ready, publish `after-restart-<profile>` on the writer. | One saved first item, no replay as a new message; strictly later author position and one new CLI message. Confirm a live UDP socket with `ss`, then quit all three CLIs. |

Keep each process's trace together, with its sequence starting at 1. The
operator records the ordered cross-node actions as `order.jsonl`, one object
`{"step":"...","process":"..."}` per checkpoint. The order is
`reader-stopped-offline`, `writer-submit`, `writer-reopened`, `reader-wake`,
`reader-reopened`, `writer-submit-next`. These are observed checkpoints, not
wall-clock comparisons. If an actual pointer or epoch change intervenes,
preserve the evidence, verify the fence, and collect a separate stable-edition
restart result; do not assert invalid identity continuity.

Transfer checksum-verified writer and seed traces to node-3 and put
`order.jsonl` beside `reader.jsonl`. Run in node-3 for each profile:

```sh
python3 check-acceptance.py --profile "$PROFILE" --seed "$E/seed.jsonl" \
  --writer "$E/writer.jsonl" --reader "$E/reader.jsonl" \
  --expect "offline-message-$PROFILE" --expect-next "after-restart-$PROFILE" \
  --out "$E/result.json"
```

The checker uses matching received-peer and actual outbound wire tokens,
durable box/entry digests, and CLI plaintext and inbox events. Paranoid checks
settled discovery and all INDEX requests issued before GET, not all INDEX
replies. The relaxed early-ask opportunity is covered in the deterministic
core harness. This run is intentionally run-short; it does not prove viability
for eight classes, real NAT conditions or an IPv6 network.
