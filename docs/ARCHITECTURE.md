# Architecture and C01 contract

## Dependency direction

Dependencies point inward. Wire contains representation, crypto contains
checked primitives, core contains policy, and adapters perform IO. A
component owns its state; callers schedule its actions rather than mutate
its internals. Application recipes and rendering do not enter core.

| # | Owner | Production path dependencies | Responsibility |
|---|---|---|---|
| 1 | wire | None | Canonical CBOR, semantic objects, working mover/recognition formats |
| 2 | crypto | wire | Validated operations over explicit bytes; provider types stay private |
| 3 | core | wire, crypto | Ring/helper, directory/tenant, stream/recovery policy; no filesystem, sockets, Tokio or FFI |
| 4 | store | None | Opaque versioned bytes and store-local high-water marks; no network or reader policy |
| 5 | transport | core, store, wire, crypto | Validated IP mover and single-owner driver executing ordered effects |
| 6 | ffi | transport | Owned C handles, copy-on-entry, polling and explicit event release |
| 7 | cli | ffi; core and wire for profile validation | Consumer of the exported C API, app inbox, profiles and rendering |
| 8 | m1-fixture | core, store | Developer-only post-genesis fixture, not a product authoring API |
| 9 | chat | transport, chat-contacts; core and wire for profile validation | Terminal rendering and explicit conversation selection |
| 10 | chat-contacts | None (internal app format) | Local nickname mapping, also used by developer-only pair kit generation |

The sole `core -> store` edge is a **dev-dependency** for P6's real-file
harness. It is not available to production core source. Store has no
dependency on core; the driver translates store-local results to core
transaction tokens. The CLI's `airgraph-ffi` dependency exposes the Rust
crate name `airgraph`, matching the FFI library target, not `airgraph_ffi`.
The C static library is `libairgraph.a` on the Linux acceptance target.
CLI and chat share the app profile recipes and validate their clock fields
against the library's existing protocol bounds. Chat defaults to `relaxed`.
Neither app profile overrides an imported conversation's authenticated clock
or the library's tenant-expiry policy.

The synchronous consumer seam is `transport::blocking::BlockingNode`.
It translates explicit local options to the already-owned core/store
configuration. A private thread owns the async node, its exclusive store and
a current-thread Tokio runtime. Calls rendezvous with that owner and return
owned results. `poll_event` drives the existing async poll to completion and
drains a one-event mailbox; there is no autonomous reader or duplicate event
queue. Callers service poll for network and calendar progress. Dropping the
facade joins the owner and releases its resources; callers use explicit
`stop` for orderly shutdown. This adds no wire, store or core contract.

Core queued/loopback inputs and driver synchronous effect/completion feedback
use iterative owners with heap continuation stacks. Native stack depth is
O(1) in the number of drained inputs or feedbacks. Continuations preserve
depth-first effect order, each core frame's local-work priority and filtered
epilogue, and each driver frame's request-work lifetime through its final
network synchronization. The public core step still owns one receive-deadline
rollback boundary, and store fences still defer driver feedback.

Fresh-kit provisioning writes `state.vault/seed.cbor` before stretching the
seed and installing the runtime store in `state/`. The runtime snapshot
keeps only the public card and current persona/device authority. Core
regenerates the KEM companion from the current persona seed on restore.
`BlockingNode::export_compact_card` supplies chat with only the 103-byte
canonical card as `airgraph1:` text. The library's distinct `export_card`
profile includes the matching KEM public key.

Ordinary polls may return an already queued FIFO head before unrelated
driver work. Before another such return, one normal service turn must
complete, even if output remains queued. An empty FIFO still gets service
before waiting or reporting no output. Within a turn, ready datagrams are
drained before calendar and mover work; the existing fatal and warning
drain still applies. A Message enters the FIFO only through its original
durability boundary, not through polling.

The async keyed publish API submits and returns the command ID without waiting
for restore to finish. The blocking keyed call services the same mover and
calendar until the original command's terminal event, with no caller deadline.
It removes only that event; ordinary events and diagnostics stay queued in order.
A completed service turn in that wait also pays any ordinary poll debt.
The Rust-only FFI helper gives the CLI this exact result without a separate
publication journal. No keyed operation or result is added to the C ABI.

Scheduled send is a per-writer policy. `now` takes the existing immediate
publication path. `quiet` and `batch` admit unsigned content into a durable
FIFO under the same store measuring line as exact commits. The queue owns
payload, enqueue time and optional publication key. Flush and due releases
reserve a consecutive prefix only after the C19 restore fence, using the
actual current conversation epoch and full envelope widths. Every member
after the first links to the previous encrypted entry ID. The one exact
journal box owns the whole range, and placement uses its original bytes.
On refusal the erase checkpoint abandons the range and keeps the FIFO
intact. `EmissionBlocked` signals entry to that state; a lower store usage
or explicit flush gives the stream another release attempt.

The driver owns local path health per connection/family. Peer advisories stay
per-datagram warnings; local path outages emit transition warnings, with every
send fault retained in opt-in trace. Socket-invalidating faults or sustained
unreachable requests reopen the configured listener and retire old sessions
and pending requests with exact completions. An unavailable explicit bind is
retried on the monotonic clock without widening its address or stopping poll.
Stop and Airplane suppress all recovery IO. A restored socket or successful
IO prompts core's own-ID walk, preserving identity until a validated public
IP change. A remote answer schedules immediate shelf pulls; a zero-answer
walk reports NoContact even while old-wins contacts remain in the book.
The C boundary
owns result diagnostics per handle (or per calling thread for open or invalid
handles). These are borrowed strings, distinct from owned poll events; the
CLI copies diagnostics for failed calls and emits `poll_warning` JSON rows.

S0 modules are intentionally empty, except the contract and version CLI.
No unsupported codec, operation or validation returns fabricated success.

## One owned seam

`airgraph_core::contract` is the definition site for shared envelopes and
correlation tokens. The exact step signature is:

```rust
pub trait CoreStep {
    fn step(
        &mut self,
        input: Input,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError>;
}

pub type Effects = Vec<Effect>;

pub trait Entropy {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError>;
}
```

There is no default stepper or node implementation in C01. The single
owner supplies each input and clock sample, calls a later real stepper,
then drains its effects in program order. Returned errors contain no
successful effects. Failure must not expose partially authored work or
permit reuse of reserved position/entropy. A partial entropy fill is
unusable; callers discard/zeroize the entire destination. Deterministic
entropy exists only in test adapters; production entropy is fallible and
OS-backed. Crypto cannot import this core trait: its provider-private RNG
adapters use byte/error boundaries and are joined by the driver/core owner.

The exact input/effect variants are:

```rust
pub enum Input {
    Command(CommandEnvelope),
    Restore(VersionedBytes),
    Network(NetworkEnvelope),
    NetworkCompletion(NetworkCompletion),
    Deadline(DeadlineToken),
    ClockAdvanced,
    Durable(TransactionId),
    PersistenceFailed {
        transaction: TransactionId,
        failure: PersistenceFailure,
    },
}

pub enum Effect {
    Send(Box<NetworkEnvelope>),
    ArmDeadline(Deadline),
    CancelDeadline(DeadlineToken),
    Persist(Persist),
    Emit(EventEnvelope),
}
```

All envelopes transfer ownership, not borrowed buffers. Send boxes the
larger network metadata so each element of the effect list stays small.
No public type contains an IO object, storage handle, provider key, runtime
handle or app renderer. Standard-library `SocketAddr` is an address **value**, not a
socket. The later ABI is a separate, explicitly owned C representation;
these Rust enums are not a stable layout or wire serialization.

## Identity, clocks and ordering

| # | Type / exact shape | Interpretation |
|---|---|---|
| 1 | `ConnectionId(pub u64)`, `RingKey { connection: ConnectionId, family: AddressFamily }` | Ring owner per connection AND `Ipv4`/`Ipv6`; not per process alone |
| 2 | `Generation(pub u64)`, `GenerationContext { ring: RingKey, generation: Generation }` | Local retired/current identity-attempt fence, not persona generation or Network Epoch |
| 3 | `RequestId(pub [u8; 32])`, `RequestToken { context: GenerationContext, id: RequestId }` | Opaque id plus original local context; no numerical time/order semantics |
| 4 | `DeadlineId(pub u64)`, `DeadlineToken { scope: DeadlineScope, id: DeadlineId }` | Exact cancellation/firing token; scope is `Node` or `Ring(GenerationContext)` |
| 5 | `TransactionId(pub u64)` | Recovered single-store monotonic high-water mark, distinct from requests and ring generations |
| 6 | `CommandId(pub u64)` | Local app operation correlation, not a network token |
| 7 | `ReversePathToken(pub [u8; 32])` | Driver-owned reverse-path lookup, not proof of validation |
| 8 | `WallTime(pub Duration)` | Duration since Unix origin, used for calendar/family/network clocks |
| 9 | `MonotonicTime(pub Duration)` | Runtime-relative elapsed clock; never persisted or serialized |
| 10 | `ClockSample { wall: WallTime, monotonic: MonotonicTime }` | Independently sampled components, never derived from one another |
| 11 | `Deadline { token: DeadlineToken, at: DeadlineAt }` | `Calendar(WallTime)` or `Monotonic(MonotonicTime)` scheduling |

Generation numbers, request ids and deadline ids must not be reused within
their live correlation domain. A reschedule uses a new deadline id. After
ring retirement, old request results, confirmations, caches and ring-scoped
timers cannot repopulate new state. Only retained pointers become join
seeds. The driver retains the original context in its pending-request
lookup; it must not stamp an old response with the newest generation.
Local context is not a remote-supplied field. A newly received peer request
is assigned to the receiving ring's current input owner only after the
adapter has performed the relevant packet/session checks.

When changing generation, the mover records the exact issued request and
reverse handle for outstanding driver work only. The driver's common check
skips and counts operations on those retired owners, not arbitrary missing
handles. Releasing the last work reference erases the record. This keeps
neither a live reply path nor any deadline, credit, body, or durable state.

A Network Epoch turn or a change to an already observed public IP address
retires the ring generation and draws a new ring ID. Within an epoch the
first validated observation and subsequent same-IP port updates adopt the
new pointer. Adoption checkpoints it and updates the directory, helper,
and local registration member while retaining the ring's identity and
in-flight work. Re-observing a surviving mover session under a new
generation follows the same rule.

Node-owned calendar deadlines remain active while offline and through ring
retirement. `ClockAdvanced` permits explicit calendar processing without
network progress. Neither sleep, airplane mode, a processing backlog nor
new arrivals extends an erase deadline. Calendar and elapsed values are
different Rust types and cannot substitute accidentally. Display timestamps
never order entries; positions/parents do that in C09.

## Network envelope and completion origin

The shared network shapes are:

```rust
pub struct Peer {
    pub id: [u8; 32],
    pub pointer: SocketAddr,
}

pub enum NetworkPath {
    Direct,
    Carried { carrier: Peer },
}

pub struct NetworkMetadata {
    pub request: RequestToken,
    pub origin: Peer,
    pub recipient: Peer,
    pub path: NetworkPath,
    pub origin_validation: OriginValidation,
    pub reverse_path: Option<ReversePathToken>,
}

pub struct NetworkEnvelope {
    pub metadata: NetworkMetadata,
    pub body: BoundedBytes,
}

pub struct NetworkCompletion {
    pub metadata: NetworkMetadata,
    pub outcome: NetworkOutcome,
}

pub enum NetworkOutcome {
    DirectUnreachable,
    IntermediateAccepted { by: Peer },
    RelayHopHandedOff,
    FinalDelivered,
    CarrierRefused { by: Peer },
    Refused,
    GaveUp,
}
```

`OriginValidation` is `Unvalidated` or `ReturnRoutable`, a fact established
by the mover, not by constructing an address/token. Fresh outbound work has
`Unvalidated` and no reverse-path token. On inbound direct requests the
origin pointer is observed at the socket. On carried requests the origin
pointer is carrier-observed `forwarded_for`, initially hearsay; the visible
carrier is separate. The mover validates the origin before bulk traffic or
carried REGISTER acceptance, and uses only its validated reverse path for
bulk replies. Origin, recipient, family and pending-request identity must
match the driver-owned attempt; metadata is not a public validation bypass.
The envelope itself is a representation, not enforcement of those checks.

Intermediate helper acceptance and part ACKs are not final delivery.
`RelayHopHandedOff` releases only the helper's fully ACKed send and the
exact local forward attempt. It neither affects the requester's ask nor
sends a wire result or changes reach evidence.
`FinalDelivered` means the final recipient accepted the complete request;
it is still not a semantic reply. A reply arrives as `Input::Network` with
the owning token. Direct-unreachable/final-delivered-without-reply can
release foreground slots but must retain background reply ownership. No
new core acknowledgement verb, reader fast-fail timer or retry timer is
introduced by this seam.

`DirectUnreachable` is a verdict on the exact undelivered outbound path:
the direct recipient, or the attempted carrier when metadata identifies one.
An OPEN that is never admitted reports this verdict after its existing
retries and any eligible reconnect only while the request is live and an
eligible local or relay owner can recover it; otherwise it reports `GaveUp`.
Local slot refusal and ordinary expiry remain terminal. Core updates a
stored pointer and its namer together. A failed direct leg leaves the
pointer's naming evidence intact. A carried
answer records its helper; only a direct exchange proves a first-hand
contact. An active lookup keeps its own exact referral for dependent work.
Core tries the namer once for the route, or resolves again with ordinary
same-ring `FIND_NODE`. Discovery queries,
reader requests, deposits and WAKE keep their owning token and original
promotion deadline across recovery. A copy or invitation deposit starts on
the route that answered its check, under the new deposit's own token.
Both mover refusal paths retain the refusing peer's provenance for core:
`CarrierRefused` can recover the failed reach, `Refused` from the final
recipient closes it once. Standalone mover ingress still reports `Refused`.
An already admitted independent final reply retains exact custody; existing
same-session send abandonment still cancels its reply with `GaveUp`.

`GaveUp` ends the token in core, including any named fallbacks still attached
to a shared directory flight. An enqueue refusal caused by a mismatched
request or route is treated as an unsent effect: the driver reports the same
`GaveUp` used for capacity refusal when the send owns a request attempt, or
drops a reply. Polling continues.

Core handles usable replies under the existing ingress checks. If a decoded
reply is unusable, it closes the attempt through the ordinary give-up path
only when it matches the route the attempt is waiting on. Otherwise it leaves
the attempt alone. Replies while resolving a route or for a retired token
have no effect. Ring retirement and suspension cancel attempts at the fence.

The mover binds a partial reply to the exact outbound transfer matched by
authenticated OPEN, even when a carried reply uses a different session.
It shares that request's original give-up, including across same-ask GET
rounds. Neither an OPEN retry nor part progress renews the lifetime. A
completed reply releases its reservation; refusal, abandonment and session
or generation retirement release parts whose receive path or request owner
has ended. Retiring only the send session stops all send work but preserves the
exact owner of an accepted request or a reply already admitted on a separate
valid session. Its original give-up still applies; the retained owner cannot
send or report delivery progress.
An admitted incoming request has its own fixed 75-second assembly lifetime
from the first authenticated OPEN for that transfer. Carried requests do not
reserve assembly bytes until origin validation succeeds; unavailable validation
capacity sends the existing refusal to the authenticated carrier. A helper
holds incoming ownership until its outgoing leg settles. If its admitted
direct transfer exhausts retries, it may carry once through its own scoped
namer using the same reduced helper count. WAKE releases helper custody on a
successful hop handoff and uses the same path failure and fallback as other
verbs. Duplicate OPENs and
part progress do not renew the deadline. Completion or session or generation
cancellation releases the reservation early; the sender's original give-up
is independent. Readable parts are applied to retained state before expiry
maintenance, not after reclamation.

In the driver, authenticated complete ingress that cannot yet be dispatched
keeps its receive byte and count charge in FIFO order, with the original
receive deadline or exact requester ownership. Before lending that input to
core, the driver reserves room for its possible reply in the existing mover
send byte budget and holds that credit through the ordered effects and durable
completions. An admitted relay also retains credit for its terminal refusal.

A generated reply waiting for a send slot is no longer receive assembly. Its
encoded body counts against the send byte budget, and its exact ingress keeps
the receive count charge until promotion or reverse owner retirement. It has
no extra waiting deadline. The requester still gives up on its own original
clock; the responder does not infer that from elapsed time. The mover promotes
these replies in arrival order ahead of queued local sends, within the same
active send bounds, without evicting active work or extending a relay
successor's inherited lifetime.

Local requests wait in the mover's send queue behind authenticated replies
when all active slots are occupied. A fresh request's lifetime starts at
promotion. Work carried for another origin can still be refused under the
helper's send budget.

For a carried GET recognition successor, the driver lends core the mover's
authenticated inbound round and session. Core applies the existing helper
admission before offering the successor with its exact older reverse handle.
The mover replaces the matching old transfer only when it admits the new one.
This slot replacement is not delivery or failure. Old relay completions cannot
close the new round, and the requester's original give-up is unchanged.

C02 owns semantic objects, addresses and verbs in wire. C06-C09 and C10-C11
adapt them into this one envelope, preserving typed metadata and bounds;
they do not create rival request/effect envelopes. Only the semantic body
is encoded, never the Rust metadata struct wholesale. Raw request ids,
observed pointers, local generation context and driver reverse-path tokens
have different provenance. Session keys, UDP parts, provider types and
fragment acknowledgements stay in the mover.

## Opaque payload boundaries

`BoundedBytes` has private storage and these methods:

```rust
pub fn new(bytes: Vec<u8>, limit: ByteLimit) -> Result<Self, PayloadTooLarge>;
pub fn as_slice(&self) -> &[u8];
pub fn len(&self) -> usize;
pub fn is_empty(&self) -> bool;
pub fn into_vec(self) -> Vec<u8>;
```

`ByteLimit(pub usize)` is supplied by the boundary owner; there is no
invented protocol-wide object-size ceiling. Construction rejects rather
than truncates excess bytes, including a nonempty payload with zero budget.
Adapters must additionally check declared lengths before allocation.
Limits on a local packet/state/event boundary never replace SPEC's
multi-box delivery of larger logical objects. C02 will source applicable
mover limits from the single `wire::v0` working register.

Storage is privately zeroizing and immutable, with no implicit cloning.
Debug reports length only. `into_vec` transfers exact bytes without copying
and transfers responsibility for erasure to the recipient. This is memory
buffer hygiene, not forensic disk erasure or proof of all key lifetimes.

`VersionedBytes { version: SchemaVersion, bytes: BoundedBytes }` attaches a
local `SchemaVersion(pub u32)`. Store, command and event formats have
independent version namespaces, none equal by definition to wire v0.
`CommandEnvelope { id: CommandId, body: VersionedBytes }` is the app input
boundary. `EventEnvelope { command: Option<CommandId>, kind: EventKind,
body: VersionedBytes }` is the output boundary; `EventKind` is `Data` or
`Signal`. C06-C09 own typed semantic adapters, validation and version
checks. C01 byte wrappers do not grant authority or validate payloads.
Rendering and profile names stay outside core; signals are informational.

## Durable ordering

`Persist { transaction: TransactionId, state: VersionedBytes }` is a request.
Creating/draining `Effect::Persist` is **not** a completion. The driver
reports `Input::Durable(id)` only after store reports the full write, sync,
atomic replacement and publication-metadata durability boundary. Store-local
transaction ids are translated without narrowing/reusing the high-water
mark. A backend failure becomes `Input::PersistenceFailed` with the same id
and `PersistenceFailure::{Io, Corrupt, UnsupportedVersion}` classification;
it never becomes an acknowledgement. OS details stay in adapter diagnostics.

The generic `Persist` byte envelope and its strict decoder remain available.
At that same ordered effect, the live file driver takes the core's prepared
reference image, operation, fact delta and upload custody once for the exact
pending token. Core encodes the image before converting or releasing body
custody; the driver installs it without decoding the live byte envelope or
restoring its snapshot. Compact receipt writes still require an identical
installed inline image apart from the advancing transaction field, and a
fallback installs the already prepared image. Restore and erase cleanup are
separate reads of installed state, not part of preparing the live checkpoint.

One joined store worker per live node owns the exclusive store from open
through cleanup and close. The node has one pending core transition; its
matching ordered receipt releases dependent effects. While it waits, the
node can return already durable events and answer eligible GETs against the
committed membership and body reader. GETs that cannot use that cut stay in
the mover's charged ingress FIFO until they can be answered. No second
queue or capacity is reserved for those GETs. The worker interleaves bounded
cleanup slices with foreground jobs. Proved removal compaction can reclaim
space before the next admission is priced.

The later core's required ordering is:

| # | Boundary | What may happen next |
|---|---|---|
| 1 | Emit intent persistence with a fresh transaction/position reservation | Wait for its matching durable input; do not sign yet |
| 2 | Receive intent `Durable(id)` | Sign/seal the reserved instance with fallible fresh entropy |
| 3 | Emit exact committed bytes plus dependent state under a fresh transaction | Wait for its matching durable input; do not publish yet |
| 4 | Receive exact-commit `Durable(id)` | Make that instance visible through current, non-retired network context |
| 5 | Persist per-object processing and the finite batch marker | Only durable processing permits the associated erase-behind work; calendar expiry is never held by backlog |

Putting `Persist` and a dependent `Send` in one effect list is invalid. A
later step on the matching acknowledgement releases dependent work. Wrong,
duplicate, abandoned or obsolete acknowledgements cannot release it. A
valid store completion cannot bypass a newer airplane/rejoin fence. Crash
before commit abandons the reservation without reuse; crash after commit
reuses exact bytes only while their placement remains valid. Restore fails
closed on corruption and erases expired state before ordinary networking.
Store never guesses calendar policy or mints a replacement identity.

The library runtime snapshot stores conversation state by verified conversation
ID. This local state is distinct from the portable signed bundle and from the
store's outer framing. The M2a runtime does not migrate or reset version-1 M1
stores. Preserve old test state separately and provision a new state directory.

Outer verification travels with the exact immutable inline box bytes. Receive
work shares one checked frame across its stream trials; an archive descriptor
must first resolve to bytes matching its length, hash, ID and placement and
pass outer verification. Parsed frames do not become a body cache.

The archive body is the single durable copy of an exact box, including at the
own commit boundary. Core and the journal keep position/digest metadata and
the body address. Placement activates a holding for that existing body under
the same image that retires the journal reference. Recovery requires an exact match
for each live own journal reference; a later missing held box is logged and
skipped. There is no outbox count or byte quota.

Reader progress belongs to core. It records positions, signed-content digests,
and original ciphertext receipt IDs within the recovery window, not another
copy of the signed piece or encrypted entry. An ordinary observation does not
keep an archive body alive.
Explicit listener forget removes an imported conversation and its receive
state with one Erase checkpoint, including tombstones for its Reader and
PROCESS facts. A matching receipt releases `ConversationForgotten` and
discards that conversation's unread driver Messages. Shared serving holdings
and app inboxes have separate owners and lifetimes.
A proved entry fork retains its independently verifiable signed inner records
in the reader, with the public device certificate. The reader captures these
only when authenticated entries from one cert and stream disagree at one
position. It reopens an earlier branch only from its exact locally available
body with live receive material; failure leaves an explicit missing marker
under the signed-content digest. This evidence path does not deliver content
or keep old receive keys. Available ciphertext bodies still get their existing
pins. SPEC names `CAND_MAX` without a value, so no fork-branch limit is installed.
Expiry prunes ordinary evidence and never advances or wipes the tip merely
because entries age out. Each writer stream's tip keeps the exact last
installed ciphertext ID. Ordinary installs match authenticated parents by
exact ID against retained receipts and those tips. Unknown parents are
checkpointed until the claiming entry's ordinary recovery cutoff or until
that exact parent installs. They neither block delivery nor start fetches.

A verified fork publishes a local durable cert-wide burn with a cut for the
forking stream. The node checks that fact for signing authority in all
conversations. Entry verification can still authenticate later content for
flagged receipt. Healthy local writers record the membership-heal arm at
their next publish; the M2a node does not run the heal.
The reader records authenticated entries from rejected pieces as evidence
only. That path can prove a fork but does not install a position or a receipt.
One node-wide history compares verified piece identities across certificates
and conversations. It retains available conflicting exact boxes by reference
and records missing bodies without changing the tenant measuring line.
The PROCESS body probe records each authenticated ordinary piece even when
the inner entries cannot open. Its matching durable receipt emits the
informational `PieceArrived` for the first sighting by signing key, fragment
reference and index, independently of scanner progress and the batch marker.
An already durable sighting is not signaled again on reopen while it remains
in PieceHistory, even if the previous signal never reached the app. This is
an at-most-once indicator, not an acknowledged receipt or PROCESS coverage.
Own-history and original receipt replay do not produce arrival signals.
First contact uses fresh, unfrozen single-device local identities at
generation 1. A posts its own companion key on its current card shelf, as
does B. The request journal holds public authority, optional supplied public
key, terms, status and local request ID. Only the matching durable receipt
releases the command-correlated ID. The driver consumes it for both Rust
send APIs; it never enters the C event stream. A pending request can be
cancelled by ID. Promotion retains that ID alongside the thread, including
after retirement. Chat joins a thread to an installed conversation only by
its exact origin and role.

Before creating a thread A completes a non-registering pull of the current
card shelf, including local evidence, discovery and holder pages across the
participating rings. A supplied key does not bypass this check. An offline
or abandoned pass cannot promote. Core verifies the key fingerprint,
signed succession chain and next-key commitments. A verified successor
replaces the recipient and requires a fresh pass; conflicting signed paths
block promotion. Missing keys wait for another pass. The thread checkpoint
precedes any placement. A later verified succession or conflict retires
the live sending material through an erase checkpoint; a settled opening
can keep a non-sendable receipt. The recipient's authenticated certificate,
stream and generation must match the verified path when known. A bare card
does not itself specify the remote generation.

B installs the
conversation in the same durable write as the acceptance journal. B stores
the exact reply privately before placing a separate, evictable tenant
reference through an ordinary pull. Only the serving reference authorizes
registration and GET. The first durable reply placement releases B's
genesis PREKEY; B can send application content once that control is placed.

A records each authenticated reply by thread and B ephemeral public key
before signaling `AcceptanceCandidate`. A single posted Network Epoch with
no observed turn lets A install the conversation provisionally. Both sides
start at the first family tick of the accept epoch; only aligned family
rungs up to 64 hours are supported. For a crossed invitation, A acquires B's
current and historical stream boxes through the current Network Epoch's
directory. A tries only the epochs in its durable post record, oldest
first. Each unresolved pass starts again at the oldest epoch and resumes
the saved trial cursors. An eligible B-signed genesis PREKEY or CONTENT
entry proves the root. A writes the selected starting epoch, witness,
conversation, and recovery batch for the fetched boxes in one transaction.
Publication is held until the install is durable. The installed reader
then processes those boxes with their original receipts and historical
scope, including after restart.

A's first eligible send queues its text durably, places DESIGNATE and
genesis PREKEY in one controls-only piece, then publishes the text on the
ordinary stream. B proves A by verifying the bound root DESIGNATE. Genesis
must descend from DESIGNATE; the first content must descend from genesis.
Authenticated successors waiting for their predecessors retain exact
Processing custody across restart, without app delivery or terminal coverage.
An exact opening that misses its placement tick fails closed and keeps the
queued text. Rust callers can query live capability and peer proof with
`list_conversation_states`; controls do not produce `Message` or `ContentPlaced`.

Private runtime schema 31 stores pending contacts, tagged live and retired
threads, the opening cursor, pending links and genesis prekeys. Local
authoring takes an explicit `PrekeyPolicy`; the
private key is erased at the signed window's end plus the configured settle
period. Acceptance cache expiry does not retire a live conversation. The
handshake records still retain master or reconstructible root material;
their remaining erase-behind depends on the unresolved `W_ALARM` policy.
Local persona rotation, estate freeze, general duplicity adjudication,
REDIRECT execution, escrow, multi-box acceptances, recurring prekey
heartbeats and heals are outside this implementation.

PROCESS rotates over writer streams and takes the lowest untried position
across the boxes already in hand for each stream. It installs each hit
immediately; the matching progress receipt releases its Message. An older
arrival can still be delivered without regressing the reader tip, and pending
receipt re-offers go in proof order ahead of fresh scans of the same stream.
Pending slots keep the exact Processing body and withhold both completion
and full coverage. A malformed member is discarded on its own. Once the scan
is terminal, proved nonconsecutiveness withholds `PayloadComplete` and full
coverage without undoing verified sibling receipts. Only complete, verified
and undisputed membership grants full coverage. The terminal progress
receipt releases `PayloadComplete` before the later batch marker; an already
conflicted piece does not qualify. Completion shares its authenticated PieceHistory
watch's recovery lifetime. All live completed watches for the same reference
suppress repeats, including across reopen, and later disputes do not revoke
them. Completion grants neither PROCESS coverage nor archive custody.

The archive stores one exact body per BLAKE2b-256 digest under
`boxes/bodies/<prefix>/`. Each holding has its own hashed file under
`boxes/refs/<expiry / 3600>/`, with its exact expiry in the record. One typed
Persist syncs the new body files and their
touched directories, then the references and their directories, before facts
and the one runtime image. Grouped publication and unlink barriers retain
dirty directory paths, reopening and syncing one directory at a time, so open
directory descriptors remain O(1) regardless of shard or bucket fanout.
Grouped references become authoritative at that
image, not at their own rename. Reopen syncs the checked installed image
before repairing the archive and retires validated grouped references beyond
the physical image transaction (never the compact ACK high-water). These
inactive references do not count toward holdings or ordinal history. Direct
archive writes retain their immediate authority. Expiry removes references
durably before removing an unreferenced body. Recovery rebuilds the catalog
from the file names and verified contents;
the image is not a catalog. Startup lends each address-checked body and
its references to the driver once, and retains only per-reference verdicts.
After existing expiry and pruning, the driver applies verdicts in the same
reference order and checks exact Processing descriptors against the image.
The verdicts do not affect archive repair. Later use of an archived descriptor
reads and checks the exact bytes again. Census checkpoints name their bodies by hash.
Calendar expiry durably selects one checksummed watermark for the due
references, fenced by their existing archive ordinals. The watermark
reserves their removal ordinals in reference-key order and takes them out of
serving and custody immediately. A later admission cannot fall under that
watermark, even after wall-clock rollback. The worker returns the exact
retired references with the watermark receipt. Core applies those
retirements to its live and committed cuts before answering from the new
store view; an unrelated pending image does not leak into this cut. The
exclusive owner materializes
canonical removal records in bounded service passes, sharing a directory
barrier among the records in each touched bucket. Reopen validates and
replays the same decision before lending bodies; proof compaction can only
discard its tombstones after the watermark is durably redundant. Once proved
reclaimable, a removal stays eligible as the archive advances. Applying a
proof a second time leaves already-retired ordinals unchanged.
Census posting keeps the greatest committed Network Epoch, suppressing posts
at or below that epoch even after a clock rollback. This does not govern body
custody, admission or expiry. Every shelf pull offers its outer-verified DATA
to the census before admission or stream processing. This includes read-only
card, acceptance-candidate and measurement walks. Only the sample's pinned
read depth, or the live read depth before the first sample, contributes shelf
keys and heartbeat IDs. A card shelf uses its fixed rung and contributes only
to a sample at that rung. A copy-only mailbox check asks about one copy and
does not sample a shelf. Census changes checkpoint even on read-only walks.
At its calendar close the sample becomes
a numeric summary; only the latest two summaries survive, with each estimate
represented exactly as its weighted sum over its distinct shelf-key count.
At finalization a nonempty heartbeat set also yields a `CensusSpacing` signal
with the cohort, distinct heartbeat count and largest content ID. Those
operands are captured before the ID set is dropped and travel through the
same post-checkpoint event path as census pressure. They are not retained in
the summary and cannot influence the estimate, depth control or join.
Core selects holdings by metadata and the driver lends one body read at a time;
GET selection borrows visible tenant and request-ring mailbox descriptors and
shuffles IDs, not bodies. A finite continuation looks up its selected IDs in
current custody before it reads their bytes. The serving path has no application
body cache. The ring's shelf observer can reuse an unchanged ordered ID cut
and digest. Archive lifetimes can supply recognition and ordering, not current
custody; two unequal cuts with the same short fingerprint stay ambiguous.
The reader projects known IDs by paid-key prefix. Local pulls hash only
demanded cuts. The canonical set includes withheld tenant holdings and
unexpired removal memory, and excludes the indexer's mailbox and serving
history. DATA snapshots, WAKE digests and the cuts available for serving
recognition still describe holdings.
Calendar steps check the next wall expiry before walking snapshot rows. Tenant
custody retires in due-time order, and family recovery floors independently
retire reader evidence. Neither waits for a PROCESS batch marker.
The fixed measuring line defaults to 8 MiB and
counts logical shelf custody in bodies, holding references (including orphan
deposits), and archive reference history. The image, receipt files and fact
groups have separate accounting. To fit a new tenant holding or exact own
commit, the store projects shelf bytes and selects the oldest fitting prefix of droppable
verified tenant references. The own journal, fork evidence and unfinished
PROCESS (including the open reconnect inventory) protect their dependencies.
The same image commits removals and admission, plus one compact per-shelf
table of evicted IDs and their original expiry. Reference retirement and
sweeping follow. Before that image, reopen keeps the old references.
DATA retains its verified page and original receipt until the adapter reports
the owning image's admitted prefix; live membership, fingerprints and
continuations then use the committed state. No-fit DATA remains read-only;
a no-fit publish leaves no exact commit and never reuses its reserved position.
Round-0 fingerprints, Bloom filters and DATA admission use the same known IDs.
An eviction keeps the ID known until its original expiry. Older removal records
identify their recorded shelf and its covering prefixes. A challenged reader
sizes the filter for the set it inserts, including seen IDs for a read-only
card. A copy-only check sends the minimum empty filter. Low-risk Bloom
selection suppresses retransfers; a filter whose occupancy is too high for
its own length still triggers the ordinary exact safety sweep.
An ordinary DATA reply can continue with the same holder only if the reader
knows a different cut than it last sent to that holder. A valid page without
that progress finishes the holder like an empty reply. A same-request exact
sweep instead progresses through the holder's frozen inventory until empty.
Eviction counts appear in opt-in trace and node status.
The disk setting checks staging space, including room for another replacement
image, and does not evict. See [shelf capacity](implementation-choices.md#shelf-capacity).
An invitation post retries the same sealed box within its ring generation
and Network Epoch; a replacement ring generation seals a fresh box for the
same thread.
Ordinary orphan deposits and ancestor copies still go through the same
directory admission: current edition, proximity (including closer refusal),
and the existing deposit budget. In disk mode, the store checks staging
space before the node acknowledges a new deposit or starts ancestor copies.
Admitted deposits expire at the Network Epoch turn. Re-provision old M1/M2a
stores; the old layout is not migrated.

Reconnect inventories retained boxes and the initial holders' ordinary pull
results before opening the finite batch. Stop and Airplane close the inventory
before the next wake can start a new one; ring retirement closes that ring's
contributors without discarding their earlier replies. A closed selection is
sealed in the offline write when possible or waits in FIFO order behind
earlier sealed work, independently of network pull scheduling. The app receives
still-live content after its own durable progress receipt; the batch marker
follows processing.

The first online reservation after restore has a separate own-stream gate.
Core associates the restored conversation, certificate and stream with the
ordinary initial pull IDs for its eligible shelves on each ring. A shared
shelf can serve several writers. Only ordinary completion or give-up closes a
mapped pull, not mover progress, placement release or a reconnect marker. An
unfinished retired pass is remapped to the replacement ring generation.
Core uses exact retained bodies and verified DATA from those pulls, scoped to
the writer's live receive row before any inner counter scan. These read-only
observations do not install app entries or change PROCESS selection or delivery.
Proved disagreements use the normal piece and entry evidence rules. The
author reconciles only an undisputed own head; a changed head must receive its
matching durable receipt before reserve. Offline and no-pull publication retain
their local path. Deferred writes keep per-stream FIFO without blocking a
different eligible writer.

The exact own-commit journal reference binds the body address to conversation,
certificate, stream and protocol position (not the store reservation
ordinal). Its fragment identity comes from the signing operation. The
ordinary Own archive reference can inherit this proof only from the matching
live journal under the same image authority. Legacy references without it
remain readable but provide no proof. C19 skips covered exact history at or
below the durable mark, opens uncovered holder data normally, and opens a
covered witness only when an independently authenticated candidate names its
position or piece. PROCESS never uses this proof to skip work.

Restart and import exclude completed PROCESS at the exact body hash and
authenticated conversation generation, before staging or reading its body.
Only a completed exact object may carry conclusive seal misses for other
verified scopes. They cover the examined writer rows and epochs, never a new
bundle, expanded receive scope, or a failed or unfinished scan. Re-offering an unacknowledged
original receipt is separate local work: it opens only the original exact
ciphertext at its authenticated position using live material, never updates
reader progress, and is not part of the reconnect batch.
Recovery erase-behind follows that marker, while ordinary expiry still runs
on its own clock. Once online with no reconnect selection, PROCESS, or marker
wipe outstanding, a private reader keeps only current and previous family
epochs readable. The family turn advances its receive roots in bounded
slices through the existing erase checkpoint and drops older scanners and
delayed plaintext without waiting for a Network Epoch turn. Offline calendar
expiry, the author tip, and the published listener's archive floor are
unchanged.
An unheld box needed to resume processing uses a `Processing` reference in
the same body store, never a listed or served holding. The owning image
activates the reference with its other archive writes. The driver drops it
after the object's progress is durable or ordinary expiry, whichever comes first. If the box
also has a tenant reference, both references address the same body file.
New Processing-only custody uses the same exact fit when it can reclaim
space, but commits without evictions if it cannot fit. It is never refused;
its bytes count in total usage like any other reference and body.

The test-only `ContractProbe` exercises the seam's ability to express this
separate acknowledgement and ordered send/signal sequence. It is not a
production author/store implementation or evidence of crash durability.
Real cutpoints, signing-before-reservation negatives, generation fencing
and consumer-visible recovery belong to C04/C06/C09/C11.

## Retained protocol boundaries

K-control owns one conversation read depth per device. The profile supplies
the initial depth and floor. At a family epoch turn, core waits for any
active ordinary pull of each previous-epoch shelf before starting a separate
read-only shelf measurement. The measurement uses the usual holder discovery
and GET/DATA walk. Its recognition and count share one set: IDs already
held or remembered under the paid prefix, plus all IDs verified in the walk.
It neither admits boxes nor creates tenancy, custody, registration, write
duties or stream processing. Its fetched DATA is subject to the same census
depth gate as every other shelf pull. Ordinary pulls have the first turn for
available holder slots and the shared foreground budget.

The set is counted at the walk's end only if at least one holder completed
successfully. A successful empty read can measure zero. More than half of a
round's distinct shelves must measure. The lower median is one device sample;
a density fall measures the median shelf's parent using the same read.
Shelf key breaks median ties. Directory listing counts remain informational.

Each density step changes depth by one rung after two fresh samples. The
latest finalized census estimate supplies a rise ceiling. Finalization,
start/restore, and controller evaluation immediately clamp a higher depth
to that ceiling in one change, without a parent read or density samples.
Without a finalized estimate there is no ceiling. A census estimate never
raises depth. An open estimate keeps its original read depth;
the next cohort samples at the then-current depth. The depth checkpoint
saves the current depth, the two-sample hysteresis window, and the latest
evaluated round's boundary. Rolling the wall clock back cannot sample the
same boundary again, even if its round was discarded or the store reopens.
On a depth change, the normal reader and registration paths schedule the new shelves,
write rung, and its ancestors after the checkpoint receipt. Earlier
holdings keep their original placement.

Authors sign their live read depth as `k_attested` in each entry. The reader
keeps the latest peer claim per certificate and stream by signed position.
A newly verified peer entry more than one rung away emits the informational
`k-band` signal alongside normal receive processing.

The current ring owns one own-ID walk. Bootstrap uses the retained pointers
without assigning old IDs to them, and those probes share lookup width with
learned hops. Self-refresh starts from current contacts and leaves Ready
unchanged. A learned pointer keeps its exact namer for the existing reach path.

Before LocalReady, the ring settles discovery and schedules initial work for
the retained ladders. Remote REGISTER acceptance is not part of that fence.
Initial jitter belongs only to the jobs it scheduled; only normal pull and
wake opportunities spend pending retries. A current refusal can resolve bare
closer IDs through ordinary same-ring FIND_NODE, and ordinary non-answer can
start corrective discovery around a silent member. Current placement and
stripe selection retire released or changed obligations, including their
attempt owners, without delaying calendar erasure.

Chat chooses its bind and starting pointers after the transport recovers
the store. Automatic non-loopback starts listen on the family wildcard,
independently of their concrete initial peer pointer. Explicit addresses and
loopback-only starts retain their configured listener scope. BlockingNode
also normalizes wildcard listeners to concrete initial pointers. Only
validated remote observation establishes public reach.
The recovered airplane setting gates DNS and seed hostname
resolution. When an own-ID walk settles with no remote contact, chat
resumes the DNS dial on a separate worker. A DNS candidate adds pointers
to the running ring, and a validated join reply signals connection
independently of LocalReady. Later starts try the core's saved pointers;
DNS candidates are no longer written to `seeds.txt`.

The desktop opts into `--plain --local-first`. Its recovered ring provider
returns without selecting an address. Chat first loads contacts, histories
and keyed pending work and attaches stdin, then emits and flushes exactly one
`kit-ready` line. This is local kit availability, not `LocalReady`, a join or
connectivity. Ordinary CLI, blocking callers and the C ABI retain their
existing startup contracts.

The optional initial selection worker owns copied options, a cancellation
flag and one result channel, never a node or store. It performs explicit/file
hostname resolution and the same first usable DNS-family selection after
recovery. Every chat turn consumes its result nonblocking, including turns
with warnings or trace. Quit, EOF, interrupt and drop cancel without joining
DNS; cancellation is checked between hostnames and before route/port probes.
An in-flight platform hostname lookup may finish, but cannot touch the node
or attach a late result. The selected scan transfers its cancellation flag
and continuation to the existing discovery owner. Saved airplane skips all
selection and socket work and reports offline while the local kit stays open.

Late initial ring configuration runs on the same blocking owner before Start,
after foreground durability. Core owns the one initial configuration and adds
its `InitialOwnPulls` to each restored writer without reinstalling or clearing
the recovered image. The driver prepares its mover with the current observer
settings and reserves the actual family-specific UDP socket before changing
core configuration. That socket is neither registered for polling nor active
until the existing durable Start fence permits networking. An implicit bind
collision gets the existing single new-port retry on the same owner; an
explicit port is never replaced. No store close/reopen or second recovery is
part of this transition. Unchanged remembered ports are not rewritten.

Local commands, contact actions and calendar/store service remain available
during selection. Keyed pending sends resume once after Start, before new
sends are admitted. Local-first send/probe admission retains the previous
`ready` boundary and the existing per-conversation writer checks.
In this mode asynchronous errors and warnings, including resumed-send and
network-configuration diagnostics, use `diagnostic<TAB>detail`. They never
belong to a command response; immediate command rejections retain `error:`.
The desktop consumes these records only outside counted snapshot rows.
It opens and persists a kit on `kit-ready` once, consumes later `ready`
without navigation, and derives connectivity only from network state records.

Desktop uses one absolute directory for the helper and the settings key,
resolving existing directory aliases even when the kit is new. Only after
the helper grants the kit does Session synchronize settings and restore
recovery copies and names. A failed read stops the open. A dispatched
composer revision stays consumed even after rejection; editing or copying
that rejection for another attempt starts a new revision.

In plain local-first mode only, `/desktop-send` takes one compact JSON
object with a full conversation ID, local action UUID (32 lowercase hex
digits), and literal single-line text. Desktop syncs its kit-scoped recovery
copy before writing the command. Chat uses its ordinary writer checks and
stages the action with its own monotone publish key. Only a keyed staging
result or a reconciled local record can release the submitted draft revision.
An empty response fence and asynchronous diagnostics prove no outcome.

`/desktop-snapshot` returns the requested ordered history window, pending
work and one disposition per requested action, including commits outside
the window. Publish keys are decimal strings on this bridge. The chat JSONL
log indexes correlated outgoing records by action and key in addition to
entry ID. A correlated entry needs a full lowercase 64-digit hex ID before
append or recovery. A synced record wins over leftover pending work before
Start. Session keeps the observed identifier bindings, including incoming
and uncorrelated entries, independently of the visible history window.
It checks the proposed snapshot and distinct entry count against those
bindings before publishing it, including when the display count is zero.
Rejection and removal from replay are one pending-file replacement; held
work keeps its original key. Only chat resumes pending work. Earlier rows
without correlation remain independent. Action IDs never enter peer data.
The local-first `/knocks` response ends with a `contact-links` count because
the original row count excludes the trailing request-to-thread links.

Discovery is serviced on every chat loop turn, even when warnings or trace
rows are queued. A local path outage or loss of a connected walk discards the
cached DNS worker so the next scan uses current resolver configuration. Chat
shows unreachable/connected transitions and suppresses consecutive identical
warnings without changing the single-warning rendering API or trace output.

Pull scheduling is scoped to the trigger. WAKE refreshes its held shelf;
exact publication, emission and census commits pull the covering read shelf
at the committed depth. An open pull of that exact shelf releases the write.
Only missing registration obligations for the placement are started when
custody is established. Rejoin completes registration discovery before starting
its reader sweep. Cadence, import and depth changes still refresh the full ring.

An opt-in distribution centre tenants every prefix at the configured floor,
which must be shallower than the contact-card rung. Its extra shelves use the
ordinary reader budget, wake path, tenant capacity and receipt TTL. Each floor
shelf is registered in the current edition with a write depth one rung deeper
so peers infer the held floor; this alone creates no child registration.
Reads added solely by the option do not gate conversation reconnect or
contribute depth samples. Directory admission still uses its ordinary limits.
Enabling the option adds network and storage load and exposes broad shelf
coverage to peers. The option is supplied on open; restarting without it keeps
existing holdings under their ordinary lifetimes.

Wire choices live only in `wire::v0` when C02 implements them; they are
working M1 formats, not an interop freeze. SPEC's current BATCH is 32 and
carrying allows six helpers, with final receipt still allowed at zero.
Current-only directory editions are not current/previous family shelves.
Preserve tenant-blind, door-only deposit admission, no eviction/early
handoff, class masks for seats only, and both owned risks: aimed/silent
seats plus routing eclipse, and fill-first lockout of later card deposits.
Each ring owns its orphan mailbox and GET snapshot history. A GET draws
from that ring's mailbox and the node's visible tenant holdings; the
reader's local fingerprint and census input do not include orphan holdings.
Historical simulations price those risks but do not establish M1 delivery
guarantees. S0 implements no mitigation or behavior for them.
