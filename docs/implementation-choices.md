# Implementation choices

SPEC draft-10 alone is normative. These are local M1 implementation choices,
not product releases, reviewed cryptography or an interoperable wire freeze.

## Workspace and versions

Eight members, seven product default members, resolver 3, Rust 1.95.0,
edition 2024, rustfmt and clippy. All members inherit unpublished `0.0.0`.
The FFI package is `airgraph-ffi`; its library target is `airgraph`
(`staticlib`, `rlib`). The CLI binary is also `airgraph`.

`Cargo.toml` centralizes every direct dependency, feature set and path
edge. Compatibility requirements below use Cargo's caret series (`0.x`
stays within that compatibility line); local path versions are `=0.0.0`.
Exact transitive/direct resolutions must be recorded by the guest-generated
`Cargo.lock`. No lockfile or exact-resolution claim is fabricated by this
source-only scaffold. Feature declarations were checked against crates.io
release metadata; that is not dependency resolution or compilation proof.

## Direct external dependencies

Default features are disabled on **every** declaration below. Features
listed are requested directly; Cargo may unify additional transitive
features, which must be reviewed with the generated lock/feature graph.
Nothing enables generic serde decoding of signed protocol objects.

| # | Dependency / series | Explicit features | Direct consumers / purpose |
|---|---|---|---|
| 1 | `minicbor` 0.26 | `std` (includes alloc) | wire: strict canonical codec; core/store: separate private state/journal codecs, not an alternate signed-object codec |
| 2 | `ed25519-dalek` 2 | `fast`, `std`, `zeroize` | crypto: strict Ed25519 signatures; no legacy compatibility |
| 3 | `curve25519-dalek` 4 | `alloc`, `precomputed-tables`, `zeroize` | crypto: canonical/on-curve/non-small-order/torsion-free persona point checks |
| 4 | `x25519-dalek` 2 | `alloc`, `precomputed-tables`, `static_secrets`, `zeroize` | crypto: explicit secret-byte conversion and ephemeral agreement; static type support does not authorize static-static persona DH |
| 5 | `sha2` 0.10 | `std` | crypto: SHA-512 seed expansion and SHA-256 derivations; store: local integrity checksum only, not protocol hash |
| 6 | `ml-kem` 0.3 | `alloc`, `zeroize` | crypto: FIPS 203 ML-KEM-768, 64-byte seed regeneration, checked key parsing and implicit rejection |
| 7 | `chacha20poly1305` 0.10 | `std` (includes alloc) | crypto: XChaCha20-Poly1305; explicit caller-supplied keys/nonces, no direct convenience OS RNG feature |
| 8 | `argon2` 0.5 | `alloc`, `zeroize` | crypto: Argon2id vault stretch and eventual separately calibrated inner-work implementation |
| 9 | `hkdf` 0.12 | `std` | crypto: labeled HKDF-SHA256 outputs of 32/64 bytes |
| 10 | `hmac` 0.12 | `std` | crypto: HMAC-SHA256, including mover-authentication wrappers |
| 11 | `blake2b_simd` 1 | `std` | crypto: 32-byte parameterized BLAKE2b with distinct exact personalization for canonical/raw inputs |
| 12 | `hpke` 0.13 | `alloc`, `std`, `x25519` | crypto: RFC 9180 Base X25519/HKDF-SHA256/ChaCha20-Poly1305; P-256 disabled directly |
| 13 | `crypto_secretstream` 0.2 | `std` (includes alloc) | crypto: libsodium-compatible sequenced primitive, not a generic stream substitute |
| 14 | `getrandom` 0.4 | `std` | crypto: fallible production OS entropy; no seeded production generator |
| 15 | `zeroize` 1 | `std`, `derive` | crypto/core/store/transport/fixture: secret lifecycle; core's bounded payload privately zeroizes on drop |
| 16 | `subtle` 2 | `std` | crypto: constant-time comparisons in primitive wrappers |
| 17 | `rand_core_06` = package `rand_core` 0.6 | None | crypto-private adaptation for x25519/secretstream-era RNG traits |
| 18 | `rand_core_09` = package `rand_core` 0.9 | None | crypto-private HPKE 0.13 RNG trait adaptation |
| 19 | `rand_core_10` = package `rand_core` 0.10 | None | crypto-private ML-KEM 0.3 RNG trait adaptation |
| 20 | `tokio` 1 | `rt`, `net`, `time`, `sync`, `macros` | transport: single-owner runtime, UDP, scheduling and driver channels; no full runtime, filesystem or process feature |
| 21 | `socket2` 0.6 | None | transport: family-specific UDP configuration, including IPv6-only sockets |
| 22 | `libc` 0.2 | `std` | Unix-only store and CLI inbox adapters: file locks, sync and private permissions |
| 23 | `windows-sys` 0.61 | `Win32_Foundation`, `Win32_Security`, `Win32_Storage_FileSystem`, `Win32_System_IO` | Windows-only store and CLI inbox adapters: handle/lock, permission, flush and replacement primitives |
| 24 | `clap` 4 | `std`, `derive`, `help`, `usage`, `error-context` | CLI argument parser and later developer fixture commands; no protocol parsing |
| 25 | `serde` 1 | `std`, `derive` | CLI-owned profile/event/result structures, never signed network objects |
| 26 | `serde_json` 1 | `std` | CLI app/event JSON; wire/crypto/core dev-only independent vector input |
| 27 | `toml` 0.9 | `std`, `serde`, `parse`, `display` | CLI application recipe loading/diagnostics; no profile dependency inside core |
| 28 | `tempfile` 3 | None | Test-only dependency of all eight members; isolated scratch obeys guest TMPDIR |

All path edges are in the [architecture graph](ARCHITECTURE.md#dependency-direction).
`airgraph-store` is a core **dev-dependency** only. The fixture has explicit
core/store edges and is excluded from product defaults. No C crypto
provider, third-party DHT, SQLite/database runtime or Qt dependency is added.

`cbindgen` is a build/operator **tool**, pinned exactly to `0.29.2`, not a
runtime dependency or build dependency in the scaffold. C12 installs it in
the owned guest toolchain with `cargo install cbindgen --version '=0.29.2'
--locked`; it then generates/checks the header. No header or C ABI is claimed
in S0, and no build.rs can install a host tool as a side effect.

The aliased RNG traits intentionally coexist. They are not interchangeable
types even though their names look similar. C03 must keep adapters private,
read exact provider APIs and working examples, and preserve fallible entropy
without introducing a seeded production RNG or swallowing provider failure.
The observed metadata for HPKE 0.13.0, secretstream 0.2.0 and ML-KEM 0.3.4
uses respectively rand_core 0.9, 0.6 and 0.10. These metadata observations
are not locked versions. Transitive older getrandom/provider features may
remain; declared direct settings are not a claim of the entire graph's RNG
behavior, erasure or vendor audit.

## Crypto constraints for C03

Use strict Ed25519 verification and canonical point validation before
Montgomery conversion; reject all-zero DH and never perform static-static
persona agreement. Enforce FIPS 203 encapsulation-key checks and preserve
implicit rejection through authenticated open, without a KEM error oracle
or classical downgrade. BLAKE2b is parameterized to 32 bytes, never
truncated from 512 bits. Wrapper KATs are separate from vendor audit claims.

The M1 private vault format uses Argon2id v19, a persisted random 16-byte
salt, 64 MiB, t=3, p=1, stretched once at creation. This is not calibration
of `POW_INNER`. HPKE Base is not a substitute for SPEC's fixed-ephemeral
multi-recipient heal construction; generic AEAD streaming is not a
secretstream wire substitute. S0 implements none of these operations.

## Working wire and policy choices

C02's `wire::v0` will be the sole definition site. No numbers or serializers
are implemented in empty S0 wire modules. The master plan selects local
working formats: provisional object tags 1..28, eight mover opcodes 1..8,
canonical definite arrays/shortest heads, raw fixed-width placement/proof
fields, same-ask fingerprint/Bloom, and an authenticated parts/session
format. `docs/wire-v0-working.md` belongs to C02 and must give source,
working value and freeze obligation for every choice.

B must be derived by encoding the full 208-slot/21-key heal page and all
real overheads, not copied from old ladder size estimates. Recognition's
working 16-byte fingerprint, 16 snapshots, and salted Bloom with four indices
and a 4,096-bit minimum remain M1 choices. So do the `AGW0` framing/session
shape and outer work's 8-bit difficulty/8-byte nonce. No S0 payload limit
silently freezes one of those values.

Preserve sourced BATCH=32, six helpers, 16 seats, 32 bucket/reply entries,
64 h Network Epoch, 2..8192 h doubling family ladder, and seat-only IPv4
/26 and IPv6 /48 masks with exactly the three SPEC exclusions. The shipped
profiles set `initial_read_depth` and `k_min` to 4 and the conversation
epoch length to 2 h. These are working values. Working ALPHA,
device budget, maintenance/jitter, mover bounds and helper cap/lifetime
retain their documented measurement status. No T_IDLE value, held-line
keepalive, reader fast-fail or registration-retry timer is invented.

The relaxed/paranoid recipes will differ in ask-while-discovering; both
keep the separate withhold lever off for M1. Core receives values, not a
profile name. Current-only directory/orphan epochs never replace
conversation current/previous reads. Tenant-blind admission and both owned
SPEC 2.1 risks remain unchanged.

User decision 36: rotate the ring ID on a validated public IP address
change after the first observation, or at a Network Epoch turn. Peers
behind per-destination NAT can report different ports for the same IP.
Adopt each changed port within the current generation, without redrawing
the ID. Peers replace an unreachable old pointer through the existing
ping-on-conflict rule (SPEC lines 433-436).

The withholding lever releases the prior contribution on a full reader sweep
(cadence, ready rejoin, import or depth change). A scoped before-write pull
does not release withholding across the ring.

Reader and registration directory walks share a local window per ring
generation: 24 distinct flights, with at most 21 started for background work.
WAKE and before-write work can use the reserve. Matching subscribers share one
flight, including during delivery and serial carrier changes. A slot returns
when the directory flight ends; mover delivery alone leaves the reply pending.
Waiting for this window does not change lookup membership or per-walk width.

Every shelf walk offers its verified DATA to the census, including read-only
card, acceptance-candidate and measurement reads. An open estimate accepts
only its pinned read depth (the live read depth before the first sample).
The fixed card rung therefore contributes only at that rung, and a parent
measurement is outside a sample at the live child depth. Changes from
read-only walks are checkpointed. A mailbox single-copy check is outside
the census because it does not walk a shelf.

The working v0 C ABI reports census pressure as observed heartbeat and shelf
counts plus the read depth. Its optional expectation uses a big-endian
numerator in the event payload and a separate denominator, and only compares
consecutive finalized results at the same read depth. This replaces the
old census-pressure event's displayed estimate operands. It does not
change the census estimate used by core.

When a finalized cohort counted at least one heartbeat, `AG_CENSUS_SPACING`
reports `cohort`, `observed_heartbeats` and the largest counted content ID in
`blob_id`. The CLI prints a `census-spacing` row with that ID as 64 hex digits
in `largest_id`. These are operands for an application diagnostic; core
computes no ratio or verdict and uses neither operand to make decisions.

Runtime schema 31 stores the device's live read depth, box-count sample
window, and latest evaluated family boundary. Earlier schemas are refused
before repair with `unsupported store schema, re-provision`.

The working density target is 64 distinct boxes per read shelf. A read-only
measurement starts with the held and remembered IDs under the paid prefix
and adds every ID it verifies in DATA, independent of local capacity or box
kind. At least one holder must reach the normal end of its read. Strictly more
than half the shelves must measure for a round; its lower median represents
it, with shelf key breaking ties. Two consecutive medians of at least 128
permit one rise within the census ceiling. Medians of at most 32 permit one
fall if the representative shelf's parent measures at most 64. The working
census ceiling is `max(k_min, floor(log2(N-hat)))` using the exact latest
finalized estimate, or `k_min` when that estimate is less than 1. There is
no ceiling before the first finalization. A lower ceiling clamps the live
depth at once, observed only in opt-in depth tracing. A higher ceiling can
allow a density rise but cannot cause one. Each depth change clears the
samples. The registrants indicator is separate.

`AG_K_BAND` carries both depths and the verified conversation and author
certificate IDs. The CLI prints it as `k-band`; it does not block delivery or
change local policy.

Runtime schema 25 stores dropped box IDs and their original expiry in a
compact snapshot table grouped by shelf. It records only discretionary
evictions from actual custody. DATA cannot re-admit those IDs on that shelf
before expiry. The round-0 fingerprint still covers actual holdings only.
A low-risk Bloom also includes dropped IDs, suppressing their retransfer.
Starting at 1,723 occupied bits, the existing newest-first full sweep can
retransfer them to recover true missing boxes hidden by Bloom false positives.
The receiving node still skips re-admission. Schema 24 must be re-provisioned;
there is no wire change.

Scheduled send defaults to `now`. The CLI accepts `policy CONV_ID now`,
`policy CONV_ID quiet SECONDS`, `policy CONV_ID batch COUNT SECONDS`, and
`flush CONV_ID`. C callers use `ag_set_emission_policy` and
`ag_flush_emission_queue`. A delayed publish must fit on its own even if
the eventual position, timestamp, depth and parent list grow. A durable
queue may report `emission_blocked` at release under store pressure;
the uncommitted range is never reused and accepted entries stay queued.
The blocking keyed publish still waits for an exact result; use ordinary
`publish` to build a batch interactively in one CLI process. The private
state and exact-commit proof formats changed; re-provision older stores.

## API and operator references

Provider/feature metadata was read from `https://crates.io/api/v1/crates/`
for the declared series, including per-version dependency metadata for
HPKE, ML-KEM, secretstream and Argon2. This is feature-shape research only.
The S0 called external APIs are the clap builder parser and zeroize's
private buffer wrapper:

| # | Reference | Use |
|---|---|---|
| 1 | [clap Arg builder, examples and required/action semantics](https://docs.rs/clap/4.6.10/clap/builder/struct.Arg.html) | `Arg::new`, `SetTrue`, required version flag; docs include working builder examples |
| 2 | [Zeroizing methods and trait implementations](https://docs.rs/zeroize/1.9.2/zeroize/struct.Zeroizing.html) | `Zeroizing::new`, slice dereference, zeroize-on-drop; provider type remains private |

`parse_command` accepts argv including the executable name. Clap owns
syntax/help errors; only a recognized version operation returns `Command`.
`render_version` identifies unpublished metadata explicitly. The normal
hook is a staged Git source/whitespace check only; guest fmt/clippy/tests
and cold-start remain separate gates. Portability linker settings are not
chosen yet in `.cargo/config.toml`; C15 owns that configuration.

## Runtime schema 31: compact contact requests

The pilot accepts only compact cards. The pre-thread journal keeps terms,
the local request ID, public card path, wait state and any verified conflict
evidence. A library request can also supply the matching public key. No
thread secrets exist until the current pull completes across all participating
rings. Signed succession takes priority over a key and restarts the check;
missing keys wait. A single checkpoint replaces the request with a live
thread before release. Outbound rows tag live threads and terminal records,
both retaining the request ID when submitted locally. A terminal record
cannot send. Only a settled opening retains an outcome receipt.

Local authors remain at generation 1. A bare remote card requires a nonzero
authenticated generation; a verified path binds the actual recipient and
generation. Local rotation and the remaining `W_ALARM` erase policy are
unresolved. This schema has no migration or alternate tuple shapes.

## Runtime snapshot schema 7

Reader evidence keys each branch by a local digest of the verified entry's
canonical signed preimage. It keeps the original ciphertext `entry_id` for
receipts and an optional archive body reference. Re-encryption does not make
a new branch. The protocol entry address and wire format are unchanged.

Schema 6 has no signed-content identity and is not migrated. Opening it
reports `unsupported store schema, re-provision`. Preserve old fixtures and
provision fresh test stores. The outer store framing is unchanged.

## Runtime snapshot schema 8

The snapshot records cert-wide burns and their per-conversation fork cuts,
plus the membership-heal arms reached at a healthy writer's next publish.
Heals do not execute in M2a. Other conversations flag newly processed
content after burn observation; already processed content is not relabeled.
Re-offered receipts retain their original flag status.
Re-provision schema 7 test stores; no migration or wire changes.

## Runtime snapshot schema 9

Reader evidence distinguishes an observed branch without an installed
receipt from installed and installed-flagged receipts. A rejected piece can
prove a fork but cannot advance the installed tip or become a re-offer.
Re-provision schema 8 test stores; no migration or wire changes.

## Runtime snapshot schema 10

Piece observations move from each conversation's reader to a local history
keyed by the verified signing key, `blob_ref`, and index (SPEC 3.6). Each
observation ages on its conversation's clock. A detected conflict retains
exact archive references and explicit missing markers while any observation
remains. It does not burn the signing cert. Re-provision schema 9 test
stores; no migration, no wire change, and no outer store format change.

## Runtime snapshot schema 11

The runtime checkpoint distinguishes an unfinished receive batch from its
durable completion marker and records the box IDs still to process (SPEC
3.13). The marker records the recovery cutoff to use if a crash interrupts
erase-behind. Unheld ciphertext needed for resume has a `Processing` reference
in the shared body store. The reference header has a new role value; its
layout, outer image framing and the wire are unchanged. Re-provision
schema 10 test stores; no migration.

## Runtime snapshot schema 12

After an online restore, the first write of a restored author uses the ordinary
reconnect inventory and its authenticated, durably processed receipts (SPEC
3.6). A verified and undisputed head for the same conversation, local certificate
and stream can advance the author's signed head independently of the reservation
high-water mark. This update is durable before a new reservation. Explicitly
offline publication and a completed pull with no usable history still commit
locally as best effort. There is no additional pull or deadline.

A keyed publication's exact ciphertext commit records its result (entry ID and
position) under the caller's `u64` key within that conversation. Reconciliation,
reservation and placement do not create a result. Replaying the key returns the
original result even after the outbox entry retires; a different conversation
has independent keys. Results hold no plaintext or additional box bytes and have
no separate budget or expiry. Schema 11 is rejected with `unsupported store
schema, re-provision`; preserve the old state separately. There is no migration,
outer store format change, or wire change.

## Pre-sign author intent

The file driver installs the opaque runtime checkpoint (including the author
protocol high-water), its fact changes and the store's pending reservation in
one image before acknowledging the intent (SPEC 3.5). A cut before image
replacement leaves the previous checkpoint authoritative. Once the image is
installed, reopen discards pending construction and keeps both high-waters.
Processing references are pruned only after the image is durable, and a pruning
failure does not acknowledge the intent. Exact body commit and later placement
still use their separate receipts. No store format or wire change is needed.

## Runtime snapshot schema 13

Only a proved entry fork can retain canonical signed inner bytes. The reader
saves each readable branch with its public device certificate so verification
does not depend on a receive key or a later roster. An earlier branch that
cannot be recovered from the exact local ciphertext and live receive material
has an explicit missing marker under its signed-content digest. Ordinary
receipts still save progress metadata, not signed plaintext. Available
ciphertext pins, piece-conflict handling, and key erasure are unchanged; no new
branch limit is installed. Schema 12 stores are rejected without rewriting;
preserve them separately and re-provision. There is no migration, outer store
format change, or wire change.

## Runtime snapshot schema 14

An exact body hash and authenticated conversation generation record completed
PROCESS with the same durable write as the reader's progress. A piece sighting,
one entry receipt or ACK, and the protocol box ID are not proofs. Unfinished,
disputed, or newly examinable contexts still need PROCESS. Conclusive seal
misses can cover subsets of the examined epochs and eligible writer rows in
the same conversation generation, only on a body with successful PROCESS.
An unmatched body alone gets no durable negative. Proofs expire at the
ordinary receipt and family evidence floors and do not retain body bytes,
plaintext, or receive keys. The C16 marker and erase-behind still govern wipe.

An unacknowledged original app receipt can be re-offered separately from PROCESS
using its available exact ciphertext, authenticated position and entry ID,
original flags, and live authorization and receive keys. An app retry does not
install reader state or join the reconnect batch. Schema 13 stores are rejected
without rewriting: `unsupported store schema, re-provision`. Preserve old
stores separately; there is no migration, outer store format change, or wire change.

## Runtime snapshot schema 15

Store format 3 adds ordered archive reference lifetimes. The holder rebuilds
the last 16 durable membership cuts for the requested serving view using
reference admissions and removals. Exact recognition selects only from the
currently visible verified holdings. A Census custody pin never confers
serving authority; admission goes through the existing bounded tenant merge.
A history gap is not proof of a removal or a compaction floor. Schema 14 and
earlier are rejected before archive repair: `unsupported store schema,
re-provision`. There is no legacy migration or wire change.

On a saturated Bloom fallback only, the holder freezes the already visible
IDs in descending durable admission order. The most recent live reference
for an ID in the query's shared prefix or exact ring mailbox supplies its
rank. IDs without a verified rank still participate after the ranked IDs in
their shuffled order. This advances recent arrivals without changing normal
recognition or low-risk Bloom replies. Each disjoint page still checks current
visibility and custody; order and membership do not refresh during the sweep,
and an empty DATA still ends it without renewing the original lifetime.

## Runtime snapshot fact layout (introduced by schema 16)

The installed image has no per-entry Reader branches, exact PROCESS
coverage, piece sightings or application ACK ID table. The outer store frame
carries one fixed-size optional root. Core keys facts by (conversation,
certificate digest, stream, position), (exact body hash, conversation), or
verified PieceId (signing key, fragment reference, fragment index), respectively.
Branches by signed-content digest share their position row; a proved piece
conflict keeps the evidence map with its PieceId, not with a particular
conversation or certificate. Ordinary tips, active PROCESS progress, wipe
cutoffs, author state, posted flags and certificate-wide burns stay in the
checkpoint. Complete branches retain the approved signed inner evidence only
for a verified fork; ordinary rows contain no plaintext or receive keys.

An ACK consumes a live original installed receipt on its Reader row. Its
original receipt deadline is not renewed by replay. An unknown, expired or
already consumed ID does not create a row or write an ACK checkpoint. Before
outer format 5, a first ACK used the existing image replacement with a new
immutable group. On open, the single owner hydrates the
typed facts selected by the installed root before restoring core; the offline
acceptance audit uses the same typed view. Fact replacements/deletions are
published before the dependent image. Expiry and ordinary checkpoint writes
can publish a compact base and retire unreachable groups after the
authoritative switch. A delta compacts if the chain would reach 64 groups, or
at least 16 groups and more than twice the encoded size of the new projection.
Ordinary facts establish neither serving eligibility nor ciphertext/key custody.
Keyed publication results expire below their conversation's family recovery floor.

Previous schemas are rejected before archive repair with
`unsupported store schema, re-provision`. There is no runtime migration or wire
change. Quiescent fixed-width image size is distinct from reference storage:
physical fact bytes grow with retained evidence and deltas until reclamation.

## Private store format 5: compact application receipts

Outer format 5 introduced compact application ACKs with runtime snapshot schema 16.
An ACK that only consumes one existing, still-live original receipt updates
that row through an ordered, checksummed record selected by the durable
receipt head. The record is bound to the exact installed image. Success still
requires the matching durable store completion. Normal app order and the
ordinary path for an ACK with other pending changes are unchanged.

Reopen applies the selected records before restoring the runtime, including
the effective store and core transaction floors. An ordinary checkpoint folds
the effective facts before retiring the obsolete records. No extra write is
added to bare box admission. Older binaries reject format 5 with `unsupported
store schema, re-provision` before repair. Old fixtures can be preserved and
re-provisioned without a migration; there is no wire or package version change.

## Private store format 6: scoped archive history reclamation

Outer format 6 retained the runtime snapshot schema 16 layout and compact ACK
semantics. Verified archive references retain the last 16
membership cuts in each active GET view, no earlier than its first empty cut
when walking backwards. Shared paid-key prefixes and same-shelf ring mailboxes
can share owners, so removal is not retirement until the last member leaves.

On archive removal or reopen maintenance, the store publishes a coalesced
ordinal discard proof before unlinking a retired reference no serving view
still needs. The proof carries no old object IDs, does not keep a body alive,
and closes only deliberate gaps; damage still disables exact archive history.
Supported older frames read gap-free history without compaction or migration.
Older Nodes refuse format 6 before repair. No admission write or wire change.

## Shelf capacity

The fixed measuring line defaults to 8 MiB and counts shelf custody: exact
bodies, archive references, and their removal history and ordinal proofs.
Local facts, receipts, and the image are outside the line. When necessary the
node evicts the oldest droppable holdings. A chat participant keeps its own
sent and received text separately in its conversation history.
The disk setting instead checks available
filesystem space against the new files and replacement image, and keeps room
for one more checkpoint of that image's size. A peer merge that does not fit
is dropped silently; a local publish uses the existing full-store result.
An orphan deposit that does not fit gets the existing refusal reply and
does not start ancestor copies. The fixed mode keeps its separate directory budget.
Required checkpoints still report a write error if something else fills the disk.

Disk mode does not evict. The existing atomic admission writes its staged
files before releasing any victim bytes. Dropping the oldest holdings to
make room on a full filesystem would require a separate, earlier eviction.
Ordinary expiry and cleanup still reclaim space for later admissions.

## Runtime schema 17: image-owned archive publication

Fresh Nodes keep outer format 6 and compact ACK/ordinal proof semantics.
Each grouped live reference carries a checksummed physical image transaction;
its key and ordinal use the existing canonical admission prefix. New bodies
and references are durable, in that order, before the image install. Direct
store admissions and committed removals keep the existing record encoding.
A reopened store first syncs the checked installed image's authority. Valid
grouped records beyond that physical image transaction are removed before any
new install and are not missing or retired history. Effective receipt-chain
high-water still advances normal transaction allocation, but is not a group
visibility fence. Schema 16 is not migrated; a real Node rejects it before
repair with `unsupported store schema, re-provision`. No wire change.
