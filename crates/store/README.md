# Opaque runtime store (private format)

`airgraph-store` depends on no Airgraph product crate. It stores versioned opaque
runtime bytes, one pending authoring intent, and journal records that refer to
content-addressed exact bodies. It enforces no count or byte quota.
It never interprets a reader profile, signs, draws entropy, checks an epoch,
opens a socket, mints identity, or chooses a recovery/erase policy. Cold vaults,
future authority keys, chat history and the CLI inbox do not belong here.
The format is not encrypted at rest; access control is not a vault.

## Owner sequence

1. Explicitly create a NEW store directory with `OpenMode::Create(initial_state)`,
   or open a pre-existing store with `OpenMode::Existing`. Creation never replaces
   an existing or incompletely initialized directory.
2. Read `recover_metadata()`; apply core-owned calendar/epoch checks. Before any
   network effects, `erase_expired(scrubbed_state, retained_commit_transactions)`
   installs state without expired keys/outbox records. Outbox recovery itself is
   not permission to send, and neither offline mode nor backlog extends expiry.
3. For authoring, `reserve_intent(intent)` durably reserves a new position and
   returns `Reservation { transaction, position }`. Only that success permits
   the caller to sign/seal, using fresh fallible entropy. Intent includes the
   caller's content digest/context, not reconstructible half-built entropy.
4. `commit_exact_with_digest(reservation, exact_bytes, digest, dependent_state)`
   installs the exact body, then atomically publishes its journal record and
   all dependent runtime state in the image. Only its successful
   `DurableReceipt` permits publication, subject to current core fences. Its
   transaction is NEW and distinct from the reservation transaction.
5. `placement_bytes(commit_transaction)` reads the identical durable instance.
   The caller still validates epoch/TTL and never repacks/re-signs that instance.
   `write_box_reference(header, body_hash)` publishes a holding of that same
   body; the next checkpoint can release the journal record without rewriting it.
6. `write_process_marker(marker, progress_state)` stores monotonic finite-batch
   completion with state. Core decides which processing wipes depend on it.
   Calendar expiry through `erase_expired` does not wait for a marker; it also
   cancels an in-flight reservation without reusing its position.

`replace_durable(state)` is a generic checkpoint (e.g. airplane state). It keeps
pending intent and committed outbox unchanged, and cannot replace authoring's
reserve/commit ordering. `cancel_reserved` abandons a live reservation without
reclaiming any number. Reopen durably cancels abandoned pending intent before
returning a handle. Caller-owned copies of recovered state also zeroize on drop;
drop them promptly when their needed keys expire.

The driver correlates its original effect token with the returned store-local
transaction, without truncation or number reuse. An emitted persistence effect
is not a completion. No IO error is a completion, including an error AFTER the
namespace replacement became authoritative. Reopen resolves that uncertainty.

## Success, failure and bounds

Each image mutation writes a same-directory `current.next`, syncs the file, replaces
`current.agstore`, then syncs publication metadata before returning success.
`store.lock` is held for the handle lifetime with the OS lock (`File::try_lock`,
Rust 1.95; Unix flock / Windows LockFileEx). It is never unlinked or replaced.
All opens are close-on-exec on Unix and non-inheritable on Windows. Closing
the logical owner explicitly unlocks before closing the descriptor, including
failed opens after acquisition. Unix `fork` still duplicates descriptors before
`exec`; a forked copy must not use the store or unlock its parent's lock. Abrupt
termination relies on OS release; on Unix a pre-exec child can briefly retain
the descriptor until it execs or exits. No stale PID lock file or manual lock
deletion is needed.

There is only ONE authoritative image. Staging is never promoted or used to
rescue corrupt/missing current state. Valid current state is loaded before stale
staging is unlinked and synced. Unexpected files fail closed instead of enabling
a backup/history ring. No older image is revived after an erase boundary.

File reads use actual file lengths. Declared frame size, fixed CBOR shapes, byte
strings and counts are checked against the bytes present before allocation/copy.
Transaction/position high-water marks are monotonic and checked for overflow.
Byte buffers zeroize on retirement and do not reveal bytes through Debug.

| # | ErrorKind | Meaning |
|---|---|---|
| 1 | `Io` | IO or explicitly injected fault; mutation/exposure handle becomes poisoned |
| 2 | `Corrupt` | Damaged/partial authority, inconsistent counters, or unexpected layout; no fallback |
| 3 | `UnsupportedVersion` | Unknown PRIVATE store format version; not an app schema or wire version |
| 4 | `Locked` | Another OS lock holder owns the store |
| 5 | `InvalidOperation` | Absent/stale reservation, missing commit, bad retain selection or regressing marker |
| 6 | `LimitExceeded` | Legacy error kind; not emitted for storage quota |
| 7 | `CounterExhausted` | No fresh u64 transaction, position, or archive ordinal remains |
| 8 | `Poisoned` | Prior uncertain IO failure; close/reopen rather than retry or expose stale state |
| 9 | `InsecurePermissions` | Path permissions/ownership/alias checks failed |

Pure token/shape errors before IO leave the active state and reservation
intact. Once IO/fault processing starts, an error retires the in-memory image;
all access requires reopen. This prevents a caller from publishing its stale
view after an uncertain replacement/erase. No token claims anti-rollback
protection against malicious disk modification or cloning.

## Private image

Frame: `AGSTORE\0`, big-endian format u32 (3), big-endian body-length u64,
SHA-256(header-before-digest || body), then one fixed-shape CBOR body:

```text
[transaction_high_water, position_high_water,
 [app_schema_u32, runtime_bstr],
 null | [reservation_transaction, position, [app_schema_u32, intent_bstr]],
 null | process_marker_u64,
 [[commit_transaction, reservation_transaction, position, app_schema_u32,
   caller_digest_bstr32, body_hash_bstr32], ...]]
```

This namespace is independent of protocol wire v0. The checksum detects damage,
not forgery, encryption or rollback. CBOR uses the workspace's selected minicbor
0.26 typed Encoder/Decoder; SHA-256 uses sha2 0.10 only for local integrity.

Application schema 31 retains box-count depth samples and adds pending
contact requests before the dropped-box table. The outbound journal tags
live threads and retired records separately. Core owns these rows; the
store publishes their opaque snapshot atomically. Earlier runtime schemas
are refused before repair. Keep old data separate and provision a fresh kit.
Body files live
under `boxes/bodies/<hash prefix>/` keyed by unpersonalized BLAKE2b-256, and
ordinary holding references under `boxes/refs/<expiry / 3600>/`, with exact
whole-second expiry in each record. `write_box` orders
body before reference; the caller places the reference before its checkpoint.
Expiry removes holdings before collecting unreferenced bodies. On startup the
installed image alone determines the live journal pins before the archive
sweeps any body. A broken live journal body fails startup. `recover_boxes(now)`
returns warnings for broken ordinary holdings that were skipped and removed.
`usage()` measures logical file lengths without double-counting the journal;
image plus journal is the physical current image's length. No admission policy
is applied here. The legacy `recover_current()` materializes exact bytes on
request; legacy limits at open are ignored.

An installed v3 reference records a nonzero, store-local admission ordinal.
The live pathname is the BLAKE2b-256 digest of its 192-byte metadata and ordinal
prefix. Its independent 16-byte order tag binds the ordinal to that path and
expiry, allowing ordinary damaged live metadata to be discarded only when the
ordinal remains verifiable. Otherwise recovery fails closed. Semantic identity
does not include the ordinal; a live duplicate uses the original reference.
The exclusive owner allocates from the same counter for admissions and removals.
Admission still publishes only the one reference after its body is durable.

Expiry and checkpoint pruning atomically replace a reference at its existing
path with a checksummed removal record before releasing its body pin. A removal
retains the original metadata and both ordinals but owns no bytes and is never
in `box_files()`. `box_reference_history()` returns retained facts ordered by
admission. For legacy formats, `compact_box_references(oldest_cut)` can discard facts whose removal
is at or before that caller-proven cut. If discarding the newest fact, the
store first replaces its record with a checksummed high-water-only marker.
`usage().shelf_bytes` counts bodies, archive reference bytes, and retired
ordinal proofs against the fixed shelf limit. `facts_bytes` counts fact
groups separately. The aggregate `reference_bytes` includes archive metadata,
fact groups, and receipts; `reference_count` counts only live references.
Neither the store nor its metadata decides shelf
visibility. Older images and references are rejected before recovery cleanup;
there is no in-place migration.

For fresh runtime stores, `OpenMode::CreateWithOrdinalProof` selects private
image format 6. It preserves the format-5 receipt fields and semantics and
requires `boxes/retired/ordinals`, published before the initial image. Formats
3 through 5 do not use this record; older binaries reject format 6 before
repair. The proof frame is `AGRETIR1`, zero or more inclusive pairs of
big-endian u64 ordinals, then a BLAKE2b-256 checksum over the preceding bytes
(personalization `ag retired v1`). Ranges are nonzero, sorted, disjoint and
nonadjacent; there are no object identities. Admissions neither read nor write
the proof.

`complete_box_reference_history()` returns high-water and admission-ordered
surviving lifetimes only when verified facts and proved discards cover every
observed ordinal. Damage watermarks preserve order but do not supply facts;
an entirely unobserved lost suffix cannot be detected. The caller selects
distinct retired lifetimes by removal ordinal and proves policy eligibility.
`compact_retired_box_references()` verifies their tombstones, publishes and
syncs both their ordinals in the proof, then unlinks only the selected files.
It never compacts incomplete or legacy histories. A surviving covered tombstone
no longer appears in history and is reclaimed on complete reopen after
reasserting publication of the proof. A partial overlap, or coverage of a
live or damaged record, rejects the open before cleanup. Reference bytes include the
proof and any still-present covered tombstones.

A `Processing` reference gives the reader temporary custody, not a serving
holding. It shares the existing body and reference format and usage accounting.
Write its body and reference before checkpointing the reader state. After that
checkpoint is durable (or on reopen), `prune_processing_references` retires only
Processing references missing from the retained `(body hash, expiry)` pairs.
Calendar expiry can retire them independently. Other live references or a
journal pin keep the body available.

## Compact receipt authority

`OpenMode::CreateWithReceipts` selects private image format 5 on a fresh store.
It keeps the prior journal fields and adds `[nullable FactRoot, compact receipt
core transaction high-water]` as the two trailing fields. Formats 3 and 4
are unchanged, cannot publish receipts, and are not migrated. Pre-receipt
code rejects format 5 before archive/staging repair, even with no receipts.

`boxes/receipts/head` is required and checksummed, initially the empty sentinel.
It is 112 bytes: `AGRHEAD1`, the exact installed image header checksum (32), last
store transaction (8, big endian), record digest (32), and a BLAKE2b-256
checksum over those preceding bytes. All fields between magic and checksum
are zero for the empty sentinel. Only an exact image checksum selects its
chain; an intact head from a strictly older transaction is stale, and its
records are not replayed. A missing or malformed required head is corruption.

Records are named by their lowercase BLAKE2b-256 address. The frame is
`AGRACK01`, image checksum (32), previous record digest (32, zero for the
first), store transaction (8), core transaction (8), previous row digest
(32), opaque byte offset (8), old and new byte (1 each), then the nonempty
opaque fact key. Integers are big endian. Recovery follows only the selected
links, verifies continuous store transactions above the image, strictly
increasing core transactions, and the exact live row and previous byte before
applying each change in order. No record contains the fact row, a box, or a
payload. The caller alone proves original receipt eligibility/expiry,
that exactly one typed fact and no other durable fields changed (besides its
transaction), and that the transaction advances its decoded core snapshot.

Record publication precedes head publication, both using `box.next`, data
sync, same-directory replacement, then publication sync under the store lock.
The head is the ACK commit point. A cut during either staged write never
promotes scratch; a completed record without the new head is an orphan. An
indeterminate write poisons the handle. If the namespace changed before an
exit, reopen resolves the installed authority before returning progress.

Every ordinary image mutation incorporates the effective receipt rows and
core floor in its FactRoot/image first. A newer caller-owned fact update
applies to that effective projection (including intentional expiry/deletion).
The image is durably installed before record reclamation. A cut before image
replacement keeps the old head/chain live; a cut after replacement selects
only the new image and its already published fact group. Reopened handles
reassert the installed image's publication before pruning or overwriting a
stale head. The stale head itself is retained as the required checked sentinel
until the next successful ACK. No extra sync is added to ordinary box admission.

## Platform scope

Unix creates owner-only 0700 directories / 0600 regular files and rejects
non-owner, group/other access, symlinks and multi-linked files. It syncs image and
parent directory (and the new store's containing directory at creation). macOS
adds `F_FULLFSYNC` for image data and keeps directory sync.

Windows creates explicit current-user-only protected DACLs BEFORE writing bytes,
then validates those DACLs, reparse-point absence and single-link files. It uses
FlushFileBuffers and same-directory MoveFileExW with REPLACE_EXISTING and
WRITE_THROUGH, without COPY_ALLOWED or delayed moves. Installed-file metadata is
flushed too. Windows has no portable unprivileged POSIX directory-fsync analogue;
namespace publication relies on the write-through move, and new-directory and
power-loss guarantees remain filesystem-specific. Windows 8+ query pseudo-token
support is required by the private-permission adapter.

Supported filesystems must honor native lock, same-directory replacement and sync
semantics. Network, FUSE, cloud-sync paths and hostile same-user filesystem changes
are not covered. Process-crash tests cannot prove hardware power-loss behavior,
forensic erasure, SSD block deletion, removal from host snapshots/backups, or an
OS-backed vault. File-level erase removes superseded live names and zeroizes
retired in-memory buffers; it makes none of those stronger claims.

## API research and tests

Pinned provider/reference examples read during authoring:

| # | Reference | Use |
|---|---|---|
| 1 | <https://doc.rust-lang.org/1.95.0/std/fs/struct.File.html#method.try_lock> | OS release and nonblocking exclusive-lock example |
| 2 | <https://docs.rs/minicbor/0.26.5/minicbor/index.html> | Typed fixed-array encode/decode examples |
| 3 | <https://docs.rs/sha2/0.10.9/sha2/index.html> | Incremental digest example |
| 4 | <https://man7.org/linux/man-pages/man2/fsync.2.html> | Separate file and parent fsync obligations |
| 5 | <https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fsync.2.html> | F_FULLFSYNC requirements and limits |
| 6 | <https://docs.rs/crate/windows-sys/0.61.2/source/src/Windows/Win32/Security/mod.rs> | Pinned ACL/descriptor/token layouts and function signatures |
| 7 | <https://docs.rs/crate/windows-sys/0.61.2/source/src/Windows/Win32/Storage/FileSystem/mod.rs> | Pinned handle/flush/replace function signatures |
| 8 | <https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw> | Same-volume flags, write-through limits and temporary-file example |
| 9 | <https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers> | Flush contract and volume privilege limitations |
| 10 | <https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentprocesstoken> | Query-only, non-owned current-process pseudo-token |

`restart` and `crash_matrix` exercise actual files, bounded recovery and explicit
fault hooks. `Boundary::During` is partial image write; each other named operation
has before/after hooks. `Publish` is exact-byte readback, not a network send.
Sign-authorization observations in tests are ordering labels, not a cryptographic
implementation or evidence of downstream core/driver behavior. Fault hooks are
explicit constructor inputs, never production environment switches.

All tests are unrun in the code-first pass. Later execution belongs only in VM
`libairgraph-s3-store` on ark, `/home/tester/Projects/libairgraph-s3-store` with
disk-backed TMPDIR and candidate build/output directories, via `ark-user-vms`.
