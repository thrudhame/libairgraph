//! Single-owner Rust facade. Core owns policy/semantic adapters; this module
//! executes actual store and mover operations and correlates their completions.

mod live_store;
#[cfg(test)]
#[path = "driver/tests/store_fixture.rs"]
mod store_fixture;
mod store_worker;

use live_store::{
    CleanupResult, CommitResult, ForegroundResult, RecognitionUpdate, RemovalProof, StoreCut,
    StoreReply, StoreUpdate, cleanup_slice, collect_recognition, execute_commit,
};
use store_worker::StoreWorker;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::error::Error;
use std::future::{pending, poll_fn};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    IoDetail, MoverError,
    path_health::{FaultClass, PathHealth, path_unavailable},
    provenance::{AdmissionOutcome, CoreInput, Producer, TransferAdmission},
    trace::{
        RequestObservation, Trace, datagram_observation, mover_reason, outcome_reason, sent_trace,
        state_trace,
    },
    udp::{
        DatagramRead, DatagramSent, MoverEvent, MoverOutput, QueueAdmission, RequestWork,
        SessionSlotsSnapshot, SocketError, UdpMover,
    },
};
use airgraph_core::census::ArchivedHeartbeat;
use airgraph_core::contract::*;
use airgraph_core::events::{
    Command, HelperRelayRetirement, Node as CoreNode, decode_event, observed_pointer_input,
    validated_session_input,
};
use airgraph_core::recognition_history::{RecognitionDelta, ServingLifetime, ServingProjection};
use airgraph_core::recovery::{
    ArchiveHandoff, ArchiveUploads, Conversation, HeldBox, PersistOperation, PreparedArchive,
    PublicationResult, ReferenceDrops, ReferenceFactDelta, ReferenceImage, STATE_SCHEMA, Snapshot,
};
use airgraph_core::tenant::{Shelf, VerifiedBox};
use airgraph_crypto::fill_random;
use airgraph_store::{
    ArchiveCheckpoint, BoxBody, BoxFile, BoxHeader, BoxKey, BoxReference, BoxRole, BoxSequence,
    BoxWrite, CheckpointLimit, CommittedRef, DurableBytes, DurableReceipt, ErrorKind, FactChange,
    FactUpdate, FileStore, OpenMode, RecoveryMetadata, Reservation, StoreError, StoreLimits,
    Transaction,
};

use airgraph_core::events::Knocks;
pub use airgraph_core::events::{
    ConversationInfo, EmissionPolicy, NodeConfig, NodeEvent, RingConfig,
};
use airgraph_core::first_contact::KnockTerms;
pub use airgraph_core::pull::ReaderLevers;

type ReadyDatagram = (RingKey, Result<DatagramRead, MoverError>);
type ProcessingReferences = BTreeSet<([u8; 32], u64)>;
type BoxHash = [u8; 32];
type HoldingKey = ([u8; 34], [u8; 32], BoxHash, u64);
type LegacyOwners = BTreeMap<HoldingKey, Option<[u8; 32]>>;
type CensusTrials = BTreeMap<([u8; 32], u64), BTreeSet<u64>>;

const STORE_MEASURING_LINE: u64 = 8 * 1024 * 1024;
const RECEIVE_TURN_CUT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShelfLimit {
    Fixed(u64),
    Disk,
}

impl Default for ShelfLimit {
    fn default() -> Self {
        Self::Fixed(STORE_MEASURING_LINE)
    }
}

type AvailableBytes = dyn Fn(&Path) -> std::io::Result<u64> + Send + Sync;
type RecoveredRingProvider =
    dyn FnOnce(&Snapshot) -> std::io::Result<Option<(RingConfig, std::net::SocketAddr)>>;
type PreparedCore = (CoreNode, HashMap<RingKey, UdpMover>);

struct DiskSpace {
    path: PathBuf,
    available_bytes: Box<AvailableBytes>,
    last_read: AtomicU64,
}

impl DiskSpace {
    fn sample(&self) -> Result<u64, DriverError> {
        let bytes = (self.available_bytes)(&self.path)?;
        self.last_read.store(bytes, Ordering::Relaxed);
        Ok(bytes)
    }
}

#[derive(Debug)]
pub enum DriverError {
    Core(StepError),
    Mover(MoverError),
    Store(StoreError),
    UnsupportedStoreSchema,
    Clock,
    PersistenceProtocol,
    CounterExhausted,
    PollStopped,
}
impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(f, "node driver: {error}"),
            Self::Mover(error) => write!(f, "node driver: {error}"),
            Self::UnsupportedStoreSchema => write!(f, "{}", StepError::UnsupportedStoreSchema),
            Self::Store(error) => {
                write!(f, "{error}")?;
                if let Some(io) = error
                    .source()
                    .and_then(|err| err.downcast_ref::<std::io::Error>())
                {
                    write!(f, ": {}", IoDetail(io))?;
                }
                Ok(())
            }
            _ => write!(f, "node driver: {self:?}"),
        }
    }
}
impl Error for DriverError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            Self::Mover(error) => Some(error),
            Self::Store(error) => Some(error),
            _ => None,
        }
    }
}
impl From<StepError> for DriverError {
    fn from(error: StepError) -> Self {
        match error {
            StepError::UnsupportedStoreSchema => Self::UnsupportedStoreSchema,
            _ => Self::Core(error),
        }
    }
}
impl From<MoverError> for DriverError {
    fn from(error: MoverError) -> Self {
        Self::Mover(error)
    }
}
impl From<std::io::Error> for DriverError {
    fn from(error: std::io::Error) -> Self {
        StoreError::worker_io(error).into()
    }
}
impl From<StoreError> for DriverError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug, Default)]
pub struct OsEntropy;
impl Entropy for OsEntropy {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        fill_random(destination).map_err(|_| EntropyError::Unavailable)
    }
}

#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
    wall_override: Option<Arc<AtomicU64>>,
}
impl Default for SystemClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            wall_override: None,
        }
    }
}
impl SystemClock {
    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.origin.elapsed())
    }

    pub fn sample(&self) -> Result<ClockSample, DriverError> {
        // Independent sources: wall-clock adjustment never manufactures elapsed time.
        let wall = if let Some(wall) = &self.wall_override {
            Duration::from_secs(wall.load(Ordering::Relaxed))
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| DriverError::Clock)?
        };
        Ok(ClockSample {
            wall: WallTime(wall),
            monotonic: self.monotonic(),
        })
    }
}

#[derive(Debug, Default)]
pub struct Deadlines {
    entries: HashMap<DeadlineToken, DeadlineAt>,
}
impl Deadlines {
    pub fn arm(&mut self, deadline: Deadline) {
        self.entries.insert(deadline.token, deadline.at);
    }
    pub fn cancel(&mut self, token: DeadlineToken) {
        self.entries.remove(&token);
    }
    pub fn retire_ring(&mut self, ring: RingKey, current: Option<GenerationContext>) {
        self.entries.retain(|token,_|!matches!(token.scope,DeadlineScope::Ring(context) if context.ring==ring&&Some(context)!=current));
    }
    pub fn due(&mut self, clock: ClockSample) -> Vec<DeadlineToken> {
        let ready = self.due_tokens(clock);
        for token in &ready {
            self.entries.remove(token);
        }
        ready
    }
    fn due_tokens(&self, clock: ClockSample) -> Vec<DeadlineToken> {
        let mut ready = self
            .entries
            .iter()
            .filter_map(|(token, at)| deadline_due(*at, clock).then_some(*token))
            .collect::<Vec<_>>();
        // Stable local order is independent of wall/monotonic domains.
        ready.sort_by_key(|token| token.id.0);
        ready
    }
    pub fn next_wait(&self, clock: ClockSample) -> Option<Duration> {
        self.entries
            .values()
            .map(|at| deadline_wait(*at, clock))
            .min()
    }
}
pub fn deadline_due(at: DeadlineAt, clock: ClockSample) -> bool {
    match at {
        DeadlineAt::Calendar(wall) => wall <= clock.wall,
        DeadlineAt::Monotonic(elapsed) => elapsed <= clock.monotonic,
    }
}
pub fn deadline_wait(at: DeadlineAt, clock: ClockSample) -> Duration {
    match at {
        DeadlineAt::Calendar(wall) => wall.0.saturating_sub(clock.wall.0),
        DeadlineAt::Monotonic(elapsed) => elapsed.0.saturating_sub(clock.monotonic.0),
    }
}

/// Private fields prevent an app from manufacturing a successful disk completion.
#[derive(Debug)]
struct DurableCompletion {
    core: TransactionId,
    store: Transaction,
    serial: u64,
    airplane: bool,
    fence: u64,
    data_admitted: Option<usize>,
    deposit_admitted: Option<bool>,
}

enum ArchiveExecution {
    Durable(DurableCompletion, Vec<BoxFile>),
    PublishRefused,
}

struct Durability {
    store: FileStore,
    reservations: BTreeMap<TransactionId, (Reservation, airgraph_core::recovery::AuthorIntent)>,
    committed: BTreeMap<TransactionId, Transaction>,
    last_store: Transaction,
    last_core: TransactionId,
    serial: u64,
    pending: Option<(TransactionId, Transaction, u64)>,
    archive: bool,
    measuring_line: (u64, u64),
    disk_space: Option<Arc<DiskSpace>>,
    // Known Processing owners, possibly including references already expired
    // by the store. No catalog scan on writes that leave this set unchanged.
    processing: ProcessingReferences,
    removed_boxes: bool,
    legacy_compaction: bool,
}

struct ArchiveWork {
    prepared: PreparedArchive,
    exact_author: Option<([u8; 32], [u8; 16])>,
    legacy_owners: LegacyOwners,
    holdings: BTreeSet<HoldingKey>,
    processing_custody: Option<BTreeSet<BoxHash>>,
}

fn holding_key((shelf, boxed, received): &HeldBox) -> HoldingKey {
    (
        airgraph_wire::schema::encode_placement(&shelf.placement()),
        boxed.id(),
        boxed.body_hash(),
        received
            .0
            .as_secs()
            .saturating_add(airgraph_core::clock::TENANT_TTL.as_secs()),
    )
}

fn legacy_journal_owner(
    holding: &HeldBox,
    conversations: &BTreeMap<[u8; 32], Conversation>,
    read: &mut impl FnMut(BoxHash) -> Option<Vec<u8>>,
) -> Option<[u8; 32]> {
    let (shelf, boxed, received) = holding;
    let original = if boxed.is_archived() {
        VerifiedBox::verify(read(boxed.body_hash())?, *shelf).ok()?
    } else {
        boxed.clone()
    };
    let received = WallTime(Duration::from_secs(received.0.as_secs()));
    conversations.values().find_map(|conv| {
        let author = conv.author.as_ref()?;
        let epoch = conv.knowledge.clock.epoch(received);
        let scan =
            airgraph_core::receiver::EntryScanner::new(&conv.knowledge, &original, &[epoch], 0)
                .ok()?;
        (airgraph_core::identity::cert_digest(&author.identity.local.cert).ok()?
            == scan.authenticated_piece().0)
            .then_some(conv.knowledge.conv_id)
    })
}

impl ArchiveWork {
    /// Capture the owning core's exact planning facts before sending a job.
    /// Modern journal ownership stays on the authoritative store record. Only
    /// legacy journal entries need a receive trial; no reader/secret is sent.
    fn capture(
        archive: ArchiveHandoff<'_>,
        journal: &[CommittedRef],
        mut read: impl FnMut(BoxHash) -> Option<Vec<u8>>,
    ) -> Result<Self, DriverError> {
        let prepared = archive.prepared?;
        let exact_author = match &prepared.operation {
            PersistOperation::CommitExact { scope, .. }
                if prepared.uploads.own_commit_blob_ref.is_some() =>
            {
                archive
                    .conversations
                    .get(&scope.conv_id)
                    .and_then(|conv| conv.author.as_ref())
                    .and_then(|author| {
                        Some((
                            airgraph_core::identity::cert_digest(&author.identity.local.cert)
                                .ok()?,
                            author.identity.stream_index,
                        ))
                    })
            }
            _ => None,
        };
        let legacy_owners = prepared
            .uploads
            .held
            .iter()
            .chain(&prepared.data_offers)
            .filter(|(_, boxed, _)| {
                !prepared
                    .uploads
                    .held_owners
                    .contains_key(&boxed.body_hash())
                    && journal
                        .iter()
                        .find(|row| row.body == boxed.body_hash())
                        .is_some_and(|row| row.own_commit.is_none())
            })
            .map(|holding| {
                (
                    holding_key(holding),
                    legacy_journal_owner(holding, archive.conversations, &mut read),
                )
            })
            .collect();
        let retention = archive.processing_custody.is_some()
            && match &prepared.operation {
                PersistOperation::CommitExact { .. } | PersistOperation::EnqueueEmission { .. } => {
                    true
                }
                PersistOperation::Replace { .. } => {
                    prepared.acceptance_placement
                        || !prepared.data_offers.is_empty()
                        || !prepared.uploads.processing.is_empty()
                }
                _ => false,
            };
        let holdings = if retention {
            archive.holdings.iter().map(holding_key).collect()
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            prepared,
            exact_author,
            legacy_owners,
            holdings,
            processing_custody: archive.processing_custody,
        })
    }

    // Until the Node owns the last receipt's catalog, obtain the same cut at
    // its synchronous handoff. Worker dispatch uses `capture` with that cut.
    #[cfg(test)]
    fn capture_from_store(
        archive: ArchiveHandoff<'_>,
        store: &FileStore,
    ) -> Result<Self, DriverError> {
        let prepared = archive.prepared?;
        let journal = if prepared.uploads.held.is_empty() && prepared.data_offers.is_empty() {
            &[]
        } else {
            store.committed_journal()?
        };
        Self::capture(
            ArchiveHandoff {
                prepared: Ok(prepared),
                ..archive
            },
            journal,
            |hash| store.read_box_body(hash).ok(),
        )
    }
}

fn plan_retained_boxes<'a>(
    store: &FileStore,
    uploads: &'a ArchiveUploads,
    legacy_owners: &LegacyOwners,
    writes: &mut Vec<BoxWrite<'a>>,
) -> Result<std::ops::Range<usize>, DriverError> {
    plan_held_boxes(
        store,
        &uploads.held,
        &uploads.held_owners,
        legacy_owners,
        writes,
    )?;
    use airgraph_wire::schema::encode_placement;
    let span = airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600;
    let first_deposit = writes.len();
    for deposit in &uploads.deposits {
        let mut ring = [0; 9];
        ring[..8].copy_from_slice(&deposit.ring.connection.0.to_be_bytes());
        ring[8] = if deposit.ring.family == AddressFamily::Ipv4 {
            4
        } else {
            6
        };
        let header = BoxHeader {
            own_commit: None,
            role: BoxRole::Indexer,
            protocol_id: deposit.boxed.id(),
            shelf: encode_placement(&deposit.shelf.placement()),
            placement: encode_placement(&deposit.boxed.placement().placement()),
            expires: deposit.epoch.saturating_add(1).saturating_mul(span),
            conversation: None,
            ring,
        };
        writes.push(archive_write(header, &deposit.boxed));
    }
    let deposits = first_deposit..writes.len();
    for record in &uploads.census {
        let shelf = record
            .read_shelf()
            .ok_or(DriverError::PersistenceProtocol)?;
        writes.push(BoxWrite {
            header: BoxHeader {
                own_commit: None,
                role: BoxRole::Census,
                protocol_id: record.boxed.id(),
                shelf: encode_placement(&shelf.placement()),
                placement: encode_placement(&record.boxed.placement().placement()),
                expires: record
                    .received
                    .0
                    .as_secs()
                    .saturating_add(airgraph_core::clock::TENANT_TTL.as_secs()),
                conversation: None,
                ring: [0; 9],
            },
            body: BoxBody::New(record.boxed.bytes()),
        });
    }
    for (boxed, until) in &uploads.acceptances {
        let paid = encode_placement(&boxed.placement().placement());
        writes.push(archive_write(
            BoxHeader {
                own_commit: None,
                role: BoxRole::Acceptance,
                protocol_id: boxed.id(),
                shelf: paid,
                placement: paid,
                expires: until.0.as_secs(),
                conversation: None,
                ring: [0; 9],
            },
            boxed,
        ));
    }
    Ok(deposits)
}

fn plan_held_boxes<'a>(
    store: &FileStore,
    held: &'a [HeldBox],
    owners: &BTreeMap<[u8; 32], [u8; 32]>,
    legacy_owners: &LegacyOwners,
    writes: &mut Vec<BoxWrite<'a>>,
) -> Result<(), DriverError> {
    use airgraph_wire::schema::encode_placement;
    if held.is_empty() {
        return Ok(());
    }
    let journal = store.committed_journal()?;
    for holding @ (shelf, boxed, received) in held {
        let body = boxed.body_hash();
        let own = owners.get(&body).copied();
        // An earlier placement pass may already have dropped the in-core WAL
        // reference while the previous durable owner is still the journal.
        let journal_record = journal.iter().find(|row| row.body == body);
        let journal_own = journal_record.is_some();
        let own_commit = journal_record.and_then(|row| row.own_commit);
        let conversation = match (own_commit, own, journal_own) {
            (Some(proof), _, _) => Some(proof.conversation),
            (_, Some(owner), _) => Some(owner),
            (_, _, true) => *legacy_owners
                .get(&holding_key(holding))
                .ok_or(DriverError::PersistenceProtocol)?,
            _ => None,
        };
        let header = BoxHeader {
            own_commit,
            role: if own.is_some() || journal_own {
                BoxRole::Own
            } else {
                BoxRole::Tenant
            },
            protocol_id: boxed.id(),
            shelf: encode_placement(&shelf.placement()),
            placement: encode_placement(&boxed.placement().placement()),
            expires: received
                .0
                .as_secs()
                .saturating_add(airgraph_core::clock::TENANT_TTL.as_secs()),
            conversation,
            ring: [0; 9],
        };
        let body = if journal_own || boxed.is_archived() {
            BoxBody::Existing(body)
        } else {
            BoxBody::New(boxed.bytes())
        };
        writes.push(BoxWrite { header, body });
    }
    Ok(())
}

fn archive_write(header: BoxHeader, boxed: &VerifiedBox) -> BoxWrite<'_> {
    let body = if boxed.is_archived() {
        BoxBody::Existing(boxed.body_hash())
    } else {
        BoxBody::New(boxed.bytes())
    };
    BoxWrite { header, body }
}

fn plan_fork_bodies<'a>(
    store: &FileStore,
    fork: &'a [VerifiedBox],
    hashes: &BTreeSet<[u8; 32]>,
    writes: &mut Vec<BoxWrite<'a>>,
    journal_hash: Option<[u8; 32]>,
) -> Result<BTreeSet<[u8; 32]>, DriverError> {
    if hashes.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut pinned: BTreeSet<_> = store
        .box_files()?
        .filter(|file| file.header.role == BoxRole::Fork)
        .map(|file| file.body)
        .collect();
    let new_bodies = writes
        .iter()
        .filter_map(|write| match write.body {
            BoxBody::New(bytes) => Some(airgraph_store::box_body_hash(bytes)),
            BoxBody::Existing(_) => None,
        })
        .chain(journal_hash)
        .collect::<BTreeSet<_>>();
    for hash in hashes.difference(&pinned).copied().collect::<Vec<_>>() {
        let header = BoxHeader {
            own_commit: None,
            role: BoxRole::Fork,
            protocol_id: hash,
            shelf: [0; 34],
            placement: [0; 34],
            expires: u64::MAX,
            conversation: None,
            ring: [0; 9],
        };
        let body = if let Some(boxed) = fork
            .iter()
            .find(|boxed| boxed.body_hash() == hash && !boxed.is_archived())
        {
            BoxBody::New(boxed.bytes())
        } else if new_bodies.contains(&hash) {
            BoxBody::Existing(hash)
        } else {
            match store.read_box_body(hash) {
                Ok(_) => BoxBody::Existing(hash),
                Err(error) if error.kind() == ErrorKind::Corrupt => {
                    eprintln!(
                        "airgraph: fork ciphertext body {hash:02x?} unavailable; retaining evidence metadata"
                    );
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
        };
        writes.push(BoxWrite { header, body });
        pinned.insert(hash);
    }
    Ok(pinned)
}

fn reconcile_piece_body_availability(
    store: &FileStore,
    snapshot: &mut Snapshot,
) -> Result<(), DriverError> {
    if snapshot
        .piece_history
        .evidence_bodies()
        .any(|(_, present)| present)
    {
        let present = store
            .box_files()?
            .filter(|file| file.header.role == BoxRole::Fork)
            .map(|file| file.body)
            .collect();
        snapshot.piece_history.mark_missing(&present);
    }
    Ok(())
}

fn prune_evidence_references(
    store: &mut FileStore,
    snapshot: &Snapshot,
) -> Result<(), DriverError> {
    store.prune_checkpoint_references(
        &snapshot.fork_body_references(),
        &snapshot.census.body_references(),
        &snapshot.acceptance_references(),
    )?;
    Ok(())
}

fn processing_header(boxed: &VerifiedBox, received: WallTime) -> BoxHeader {
    let placement = airgraph_wire::schema::encode_placement(&boxed.placement().placement());
    BoxHeader {
        own_commit: None,
        role: BoxRole::Processing,
        protocol_id: boxed.id(),
        shelf: placement,
        placement,
        expires: received
            .0
            .as_secs()
            .saturating_add(airgraph_core::clock::TENANT_TTL.as_secs()),
        conversation: None,
        ring: [0; 9],
    }
}

fn recover_processing_references(
    store: &mut FileStore,
    snapshot: &Snapshot,
    now: WallTime,
    boxes: &mut BTreeMap<BoxKey, OpenBox>,
) -> Result<ProcessingReferences, DriverError> {
    let live: BTreeMap<_, _> = snapshot
        .batch
        .processing
        .values()
        .filter_map(|(boxed, received)| {
            let header = processing_header(boxed, *received);
            (header.expires > now.0.as_secs())
                .then(|| ((boxed.body_hash(), header.expires), (boxed, header)))
        })
        .collect();
    let retained = live.keys().copied().collect();
    // A crash between body/ref publication and image installation can leave
    // excess owners. Expired descriptors do not require any body or reference.
    store.prune_processing_references(&retained)?;
    if live.is_empty() {
        return Ok(retained);
    }
    let mut found = 0;
    for file in store
        .box_files()?
        .filter(|file| file.header.role == BoxRole::Processing)
    {
        let (descriptor, header) = live
            .get(&(file.body, file.key.expires))
            .ok_or(DriverError::PersistenceProtocol)?;
        if file.header != *header || !descriptor.is_archived() {
            return Err(DriverError::PersistenceProtocol);
        }
        if !matches!(boxes.remove(&file.key), Some(OpenBox::Processing(Some(exact))) if exact == **descriptor)
        {
            return Err(DriverError::PersistenceProtocol);
        }
        found += 1;
    }
    if found != live.len() {
        return Err(DriverError::PersistenceProtocol);
    }
    Ok(retained)
}

enum PlacedBox {
    Keep(Shelf, VerifiedBox),
    Invalid,
    Mismatched,
    BadMetadata,
}

enum OpenBox {
    Ignore,
    Placed(PlacedBox),
    Processing(Option<VerifiedBox>),
    Census(BTreeMap<u64, ArchivedHeartbeat>),
    Acceptance(bool),
}

fn restored_expiry(received: WallTime) -> u64 {
    received
        .0
        .as_secs()
        .saturating_add(airgraph_core::clock::TENANT_TTL.as_secs())
}

fn census_trials(snapshot: &Snapshot, now: WallTime) -> CensusTrials {
    let mut trials = CensusTrials::new();
    for (hash, cohort, received) in snapshot.census.box_reference_trials() {
        if !airgraph_core::clock::receipt_expired(received, airgraph_core::clock::TENANT_TTL, now) {
            trials
                .entry((hash, restored_expiry(received)))
                .or_default()
                .insert(cohort);
        }
    }
    trials
}

fn check_placed_reference(file: &BoxFile, frame: Option<&VerifiedBox>) -> PlacedBox {
    use airgraph_wire::schema::decode_placement;
    let Ok(shelf) = decode_placement(&file.header.shelf) else {
        return PlacedBox::BadMetadata;
    };
    let shelf = Shelf::from_placement(shelf);
    let Some(frame) = frame.filter(|boxed| shelf.covers(boxed.placement())) else {
        return PlacedBox::Invalid;
    };
    if frame.id() != file.header.protocol_id {
        return PlacedBox::Mismatched;
    }
    match decode_placement(&file.header.placement) {
        Err(_) => PlacedBox::BadMetadata,
        Ok(placement) if placement != frame.placement().placement() => PlacedBox::Mismatched,
        Ok(_) => PlacedBox::Keep(shelf, frame.clone().into_archive()),
    }
}

fn verify_open_body(
    bytes: Vec<u8>,
    refs: &[BoxFile],
    now: WallTime,
    trials: &CensusTrials,
    snapshot: Option<&Snapshot>,
) -> Vec<OpenBox> {
    let needs_frame = |file: &BoxFile| {
        file.key.expires > now.0.as_secs()
            && match file.header.role {
                BoxRole::Fork => false,
                BoxRole::Acceptance => snapshot.is_some(),
                BoxRole::Census => trials.contains_key(&(file.body, file.key.expires)),
                _ => true,
            }
    };
    // A root shelf authenticates the paid placement and exact frame without
    // assigning the requested prefix of any one holding to another holding.
    let frame = if refs.iter().any(needs_frame) {
        VerifiedBox::verify(bytes, Shelf::cut(0, [0; 32]).expect("root shelf")).ok()
    } else {
        None
    };
    refs.iter()
        .map(|file| {
            if !needs_frame(file) {
                return OpenBox::Ignore;
            }
            match file.header.role {
                BoxRole::Tenant | BoxRole::Own | BoxRole::Indexer => {
                    OpenBox::Placed(check_placed_reference(file, frame.as_ref()))
                }
                BoxRole::Processing => {
                    OpenBox::Processing(frame.clone().map(VerifiedBox::into_archive))
                }
                BoxRole::Census => {
                    let mut proofs = BTreeMap::new();
                    if matches!(
                        check_placed_reference(file, frame.as_ref()),
                        PlacedBox::Keep(..)
                    ) {
                        let boxed = frame.as_ref().expect("checked Census frame");
                        for &cohort in &trials[&(file.body, file.key.expires)] {
                            if let Some(proof) = ArchivedHeartbeat::verify(boxed, cohort) {
                                proofs.insert(cohort, proof);
                            }
                        }
                    }
                    OpenBox::Census(proofs)
                }
                BoxRole::Acceptance => OpenBox::Acceptance(
                    file.header.shelf == file.header.placement
                        && file.header.conversation.is_none()
                        && file.header.ring == [0; 9]
                        && matches!(
                            check_placed_reference(file, frame.as_ref()),
                            PlacedBox::Keep(..)
                        )
                        && snapshot.is_some_and(|value| {
                            frame.as_ref().is_some_and(|boxed| {
                                value.validate_acceptance_body(boxed, file.key.expires)
                            })
                        }),
                ),
                BoxRole::Fork => OpenBox::Ignore,
            }
        })
        .collect()
}

fn validate_open_acceptances(
    store: &FileStore,
    snapshot: &Snapshot,
    now: WallTime,
    verdicts: &mut BTreeMap<BoxKey, OpenBox>,
) -> Result<(), DriverError> {
    let mut expected = snapshot.live_acceptance_references(now);
    for file in store
        .box_files()?
        .filter(|file| file.header.role == BoxRole::Acceptance)
    {
        if matches!(verdicts.remove(&file.key), Some(OpenBox::Acceptance(true))) {
            expected.remove(&(file.body, file.key.expires));
        }
    }
    if !expected.is_empty() {
        return Err(DriverError::PersistenceProtocol);
    }
    Ok(())
}

fn archived_deposit_scope(header: &BoxHeader) -> Option<(RingKey, u64)> {
    let span = airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600;
    let epoch = (header.expires / span).checked_sub(1)?;
    let ring = RingKey {
        connection: ConnectionId(u64::from_be_bytes(
            header.ring[..8].try_into().expect("ring width"),
        )),
        family: match header.ring[8] {
            4 => AddressFamily::Ipv4,
            6 => AddressFamily::Ipv6,
            _ => return None,
        },
    };
    Some((ring, epoch))
}

fn apply_open_box_verdicts(
    store: &FileStore,
    snapshot: &mut Snapshot,
    now: WallTime,
    mut boxes: BTreeMap<BoxKey, OpenBox>,
) -> Result<bool, DriverError> {
    let mut deposits = Vec::new();
    let mut census = BTreeMap::new();
    let mut verified = true;
    for file in store.box_files()? {
        let (shelf, boxed) = match boxes.remove(&file.key) {
            Some(OpenBox::Placed(PlacedBox::Keep(shelf, boxed))) => (shelf, boxed),
            Some(OpenBox::Placed(PlacedBox::Invalid)) => {
                eprintln!("airgraph: skipping invalid placed box {:?}", file.key);
                verified = false;
                continue;
            }
            Some(OpenBox::Placed(PlacedBox::Mismatched)) => {
                eprintln!("airgraph: skipping mismatched placed box {:?}", file.key);
                verified = false;
                continue;
            }
            Some(OpenBox::Placed(PlacedBox::BadMetadata)) => {
                return Err(DriverError::PersistenceProtocol);
            }
            Some(OpenBox::Census(proofs)) => {
                // `files()` is in BoxKey order. A checked miss at the first
                // matching reference must not fall through to a later one.
                census
                    .entry((file.body, file.key.expires))
                    .or_insert(proofs);
                continue;
            }
            _ => continue,
        };
        if file.header.role == BoxRole::Indexer {
            let (ring, epoch) =
                archived_deposit_scope(&file.header).ok_or(DriverError::PersistenceProtocol)?;
            deposits.push(airgraph_core::recovery::ArchivedDeposit {
                ring,
                shelf,
                boxed,
                epoch,
            });
            continue;
        }
        let receipt = file
            .header
            .expires
            .checked_sub(airgraph_core::clock::TENANT_TTL.as_secs())
            .ok_or(DriverError::PersistenceProtocol)?;
        if let Some(proof) = file.header.own_commit {
            lend_own_commit(snapshot, file.body, proof)?;
        }
        snapshot.held.push((
            shelf,
            boxed,
            WallTime(std::time::Duration::from_secs(receipt)),
        ));
    }
    snapshot.restore_archive_deposits(deposits)?;
    snapshot
        .census
        .restore_verified_box_references(now, |hash, cohort, received| {
            census
                .get(&(hash, restored_expiry(received)))?
                .get(&cohort)
                .cloned()
        });
    Ok(verified)
}

struct OrderedRecognition {
    serving: Vec<ServingLifetime>,
    nonserving_removals: Vec<u64>,
}

fn serving_lifetime(fact: BoxReference) -> Result<Option<ServingLifetime>, ()> {
    use airgraph_wire::schema::decode_placement;

    if !matches!(
        fact.header.role,
        BoxRole::Own | BoxRole::Tenant | BoxRole::Indexer
    ) {
        // In particular, a Census custody pin never starts tenancy.
        return Ok(None);
    }
    let placement = |bytes: &[u8]| decode_placement(bytes).map(Shelf::from_placement);
    let shelf = placement(&fact.header.shelf).map_err(|_| ())?;
    let paid = placement(&fact.header.placement).map_err(|_| ())?;
    if !shelf.covers(paid) {
        return Err(());
    }
    let projection = if fact.header.role == BoxRole::Indexer {
        let family = match fact.header.ring[8] {
            4 => AddressFamily::Ipv4,
            6 => AddressFamily::Ipv6,
            _ => return Err(()),
        };
        ServingProjection::Mailbox {
            ring: RingKey {
                connection: ConnectionId(u64::from_be_bytes(
                    fact.header.ring[..8].try_into().expect("ring width"),
                )),
                family,
            },
            shelf,
        }
    } else {
        ServingProjection::Shared { paid }
    };
    Ok(Some(ServingLifetime {
        id: fact.header.protocol_id,
        projection,
        admitted: fact.admission.0,
        removed: fact.removal.map(|ordinal| ordinal.0),
    }))
}

fn ordered_recognition(
    store: &FileStore,
    high_water: BoxSequence,
    proof: bool,
    maintenance: bool,
) -> Result<Option<OrderedRecognition>, DriverError> {
    let facts = if proof {
        let Some((_, facts)) = store.complete_box_reference_history()? else {
            return Ok(None);
        };
        facts
    } else {
        let facts = store.box_reference_history()?;
        let ordinals: BTreeSet<_> = facts
            .iter()
            .flat_map(|fact| [Some(fact.admission), fact.removal].into_iter().flatten())
            .collect();
        // Earlier formats have no discard proof, so only a gap-free timeline
        // is authoritative. Do not run this path for a damaged format 6.
        if u64::try_from(ordinals.len()) != Ok(high_water.0)
            || ordinals.last().is_some_and(|last| *last != high_water)
        {
            return Ok(None);
        }
        facts
    };
    let mut serving = Vec::new();
    let mut nonserving_removals = Vec::new();
    for fact in facts {
        match serving_lifetime(fact) {
            Ok(Some(lifetime)) => serving.push(lifetime),
            Ok(None) => {
                if maintenance && let Some(removed) = fact.removal {
                    nonserving_removals.push(removed.0);
                }
            }
            Err(()) => return Ok(None),
        }
    }
    Ok(Some(OrderedRecognition {
        serving,
        nonserving_removals,
    }))
}

fn to_store(state: VersionedBytes) -> DurableBytes {
    DurableBytes::new(state.version.0, state.bytes.into_vec())
}
fn to_core(state: &DurableBytes, limit: ByteLimit) -> Result<VersionedBytes, DriverError> {
    Ok(VersionedBytes {
        version: SchemaVersion(state.schema()),
        bytes: BoundedBytes::new(state.as_slice().to_vec(), limit)
            .map_err(|_| DriverError::PersistenceProtocol)?,
    })
}
#[cfg(test)]
thread_local! {
    static PERSIST_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SNAPSHOT_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn take_persist_work() -> (usize, usize) {
    (PERSIST_DECODES.replace(0), SNAPSHOT_COPIES.replace(0))
}

// The byte adapter is still available to fixtures. Ordinary effect draining
// must never take either this decode path or the snapshot-copy path below.
#[cfg(test)]
fn decode_persist(persist: &Persist) -> Result<PersistOperation, StepError> {
    PERSIST_DECODES.set(PERSIST_DECODES.get() + 1);
    airgraph_core::recovery::decode_persist(persist)
}

#[cfg(test)]
fn snapshot_copy(state: &VersionedBytes) -> Result<Snapshot, DriverError> {
    SNAPSHOT_COPIES.set(SNAPSHOT_COPIES.get() + 1);
    Ok(Snapshot::decode(VersionedBytes {
        version: state.version,
        bytes: BoundedBytes::new(
            state.bytes.as_slice().to_vec(),
            ByteLimit(state.bytes.len()),
        )
        .map_err(|_| DriverError::PersistenceProtocol)?,
    })?)
}

/// Read the same authoritative typed checkpoint for node restore and offline
/// inspection, without loading serving references or running calendar policy.
pub fn recover_reference_snapshot(
    store: &FileStore,
    limit: ByteLimit,
) -> Result<Snapshot, DriverError> {
    recover_snapshot(store, &store.recover_metadata()?, limit)
}

fn recover_snapshot(
    store: &FileStore,
    recovery: &RecoveryMetadata,
    limit: ByteLimit,
) -> Result<Snapshot, DriverError> {
    let mut snapshot = Snapshot::decode(to_core(&recovery.state, limit)?)?;
    snapshot.restore_reference_facts(store.reference_facts()?)?;
    for record in &recovery.outbox {
        let Some(proof) = record.own_commit else {
            continue;
        };
        let Some(entry) = snapshot
            .outbox
            .iter()
            .find(|entry| entry.boxed.body_hash() == record.body)
        else {
            return Err(DriverError::PersistenceProtocol);
        };
        let author = snapshot
            .conversations
            .get(&entry.conv_id)
            .and_then(|conv| conv.author.as_ref())
            .ok_or(DriverError::PersistenceProtocol)?;
        if (
            entry.conv_id,
            entry.stream_index,
            entry.position.epoch,
            entry.first_counter(),
            entry.count(),
        ) != (
            proof.conversation,
            proof.stream,
            proof.epoch,
            proof.first_counter,
            proof.count,
        ) || airgraph_core::identity::cert_digest(&author.identity.local.cert)
            .map_err(|_| DriverError::PersistenceProtocol)?
            != proof.cert
        {
            return Err(DriverError::PersistenceProtocol);
        }
        lend_own_commit(&mut snapshot, record.body, proof)?;
    }
    if let Some(floor) = store.receipt_core_high_water()? {
        snapshot.transaction = snapshot.transaction.max(TransactionId(floor));
    }
    Ok(snapshot)
}

fn lend_own_commit(
    snapshot: &mut Snapshot,
    body: [u8; 32],
    proof: airgraph_store::OwnCommit,
) -> Result<(), DriverError> {
    let capacity = airgraph_wire::schema::derive_box_geometry()
        .map_err(|_| DriverError::PersistenceProtocol)?
        .box_bytes as u64;
    if proof.last_counter().is_none() || proof.count > capacity {
        return Err(DriverError::PersistenceProtocol);
    }
    let proof = airgraph_core::recovery::OwnCommitProof {
        conversation: proof.conversation,
        cert: proof.cert,
        stream: proof.stream,
        blob_ref: proof.blob_ref,
        position: airgraph_core::stream::Position {
            epoch: proof.epoch,
            counter: proof.first_counter,
        },
        count: proof.count,
    };
    if snapshot
        .own_commit_proofs
        .insert(body, proof)
        .is_some_and(|old| old != proof)
    {
        return Err(DriverError::PersistenceProtocol);
    }
    Ok(())
}

fn recover_commit_map(
    snapshot: &Snapshot,
    recovery: &RecoveryMetadata,
) -> Result<BTreeMap<TransactionId, Transaction>, DriverError> {
    let mut map = BTreeMap::new();
    for entry in &snapshot.outbox {
        let mut matching = recovery
            .outbox
            .iter()
            .filter(|record| record.body == entry.boxed.body_hash());
        let record = matching.next().ok_or(DriverError::PersistenceProtocol)?;
        if matching.next().is_some() || map.insert(entry.transaction, record.transaction).is_some()
        {
            return Err(DriverError::PersistenceProtocol);
        }
    }
    // A committed disk record absent from authoritative core state must not be
    // silently resurrected as a live placement by the adapter.
    if map.len() != recovery.outbox.len() {
        return Err(DriverError::PersistenceProtocol);
    }
    Ok(map)
}

impl Durability {
    fn open(
        store: FileStore,
        snapshot: &Snapshot,
        recovery: &RecoveryMetadata,
    ) -> Result<Self, DriverError> {
        Ok(Self {
            committed: recover_commit_map(snapshot, recovery)?,
            store,
            reservations: BTreeMap::new(),
            last_store: recovery.transaction_high_water,
            last_core: snapshot.transaction,
            serial: 0,
            pending: None,
            archive: false,
            measuring_line: (0, 0),
            disk_space: None,
            processing: BTreeSet::new(),
            removed_boxes: false,
            legacy_compaction: false,
        })
    }

    fn plan_processing<'a>(
        &self,
        processing: &'a [(VerifiedBox, WallTime)],
        writes: &mut Vec<BoxWrite<'a>>,
    ) -> ProcessingReferences {
        let mut retained = BTreeSet::new();
        for (boxed, received) in processing {
            let header = processing_header(boxed, *received);
            let key = (boxed.body_hash(), header.expires);
            if !self.processing.contains(&key) {
                // A new descriptor may transfer custody from the own journal.
                writes.push(archive_write(header, boxed));
            }
            retained.insert(key);
        }
        retained
    }

    fn retire_processing(&mut self, retained: ProcessingReferences) -> Result<(), DriverError> {
        if !self.processing.is_subset(&retained) {
            self.remove_archive_boxes(|store| Ok(store.prune_processing_references(&retained)?))?;
        }
        self.processing = retained;
        Ok(())
    }

    /// Bracket only a removal-only operation, so a high-water advance here
    /// cannot be mistaken for maintenance after an ordinary admission.
    fn remove_archive_boxes<T>(
        &mut self,
        remove: impl FnOnce(&mut FileStore) -> Result<T, DriverError>,
    ) -> Result<T, DriverError> {
        let before = self.store.box_reference_high_water()?;
        let result = remove(&mut self.store)?;
        self.removed_boxes |= self.store.box_reference_high_water()? != before;
        Ok(result)
    }

    fn try_app_ack(
        &mut self,
        core: TransactionId,
        image: &ReferenceImage,
        uploads: &ArchiveUploads,
        facts: &ReferenceFactDelta,
    ) -> Result<Option<DurableReceipt>, DriverError> {
        let Some((key, before)) = facts.original_receipt_change() else {
            return Ok(None);
        };
        if !self.archive
            || !self.reservations.is_empty()
            || !uploads.held.is_empty()
            || !uploads.deposits.is_empty()
            || !uploads.fork.is_empty()
            || !uploads.census.is_empty()
            || !uploads.acceptances.is_empty()
            || uploads
                .processing
                .iter()
                .any(|(boxed, _)| !boxed.is_archived())
        {
            return Ok(None);
        }
        let processing = uploads
            .processing
            .iter()
            .map(|(boxed, received)| {
                (
                    boxed.body_hash(),
                    processing_header(boxed, *received).expires,
                )
            })
            .collect::<ProcessingReferences>();
        if processing != self.processing || self.store.reference_fact(key)? != Some(before) {
            return Ok(None);
        }
        let Some(anchor) = self.store.receipt_checkpoint()? else {
            return Ok(None);
        };
        let recovery = self.store.recover_metadata()?;
        if recovery.transaction_high_water != self.last_store
            || !image.same_receipt_inline(to_core(&recovery.state, ByteLimit(usize::MAX))?)?
        {
            return Ok(None);
        }
        let (_, after) = facts.encode().next().expect("one typed receipt row");
        Ok(self.store.try_consume_receipt(
            anchor,
            core.0,
            key,
            after.as_deref().expect("receipt replacement"),
        )?)
    }

    #[cfg(test)]
    fn execute_operation(
        &mut self,
        core: TransactionId,
        operation: PersistOperation,
        fence: u64,
    ) -> Result<DurableCompletion, DriverError> {
        let state = match &operation {
            PersistOperation::ReserveIntent { state, .. }
            | PersistOperation::CommitExact { state, .. }
            | PersistOperation::Replace { state }
            | PersistOperation::EnqueueEmission { state }
            | PersistOperation::Erase { state, .. }
            | PersistOperation::ProcessMarker { state, .. } => state,
        };
        let mut snapshot = snapshot_copy(state)?;
        let image = snapshot.reference_image(ByteLimit(state.bytes.len()))?;
        let facts = snapshot.fixture_reference_facts();
        let held = std::mem::take(&mut snapshot.held);
        let uploads = snapshot.take_archive_uploads(held);
        self.execute_archive(
            ArchiveHandoff {
                prepared: Ok(PreparedArchive {
                    transaction: core,
                    operation: operation.map_state(|_| image),
                    airplane: snapshot.airplane,
                    facts,
                    uploads,
                    acceptance_placement: false,
                    data_offers: Vec::new(),
                }),
                conversations: &snapshot.conversations,
                holdings: &snapshot.held,
                processing_custody: None,
            },
            fence,
        )
    }

    #[cfg(test)]
    fn execute_archive(
        &mut self,
        archive: ArchiveHandoff<'_>,
        fence: u64,
    ) -> Result<DurableCompletion, DriverError> {
        match self.execute_archive_retained(archive, fence)? {
            ArchiveExecution::Durable(receipt, _) => Ok(receipt),
            ArchiveExecution::PublishRefused => Err(DriverError::PersistenceProtocol),
        }
    }

    #[cfg(test)]
    fn execute_archive_retained(
        &mut self,
        archive: ArchiveHandoff<'_>,
        fence: u64,
    ) -> Result<ArchiveExecution, DriverError> {
        let work = ArchiveWork::capture_from_store(archive, &self.store)?;
        self.execute_archive_work(work, fence)
    }

    fn execute_archive_work(
        &mut self,
        work: ArchiveWork,
        fence: u64,
    ) -> Result<ArchiveExecution, DriverError> {
        let ArchiveWork {
            prepared,
            exact_author,
            legacy_owners,
            holdings,
            processing_custody,
        } = work;
        let protected = processing_custody.as_ref();
        let PreparedArchive {
            transaction: core,
            operation,
            airplane,
            mut facts,
            uploads,
            acceptance_placement,
            data_offers,
        } = prepared;
        if self.pending.is_some() || core <= self.last_core {
            return Err(DriverError::PersistenceProtocol);
        }
        // Do not publish a body or fact for a malformed dependent operation.
        match &operation {
            PersistOperation::CommitExact { scope, intent, .. }
                if self
                    .reservations
                    .get(intent)
                    .is_none_or(|(_, reserved)| reserved != scope) =>
            {
                return Err(DriverError::PersistenceProtocol);
            }
            PersistOperation::Erase { retain, .. }
                if retain
                    .iter()
                    .any(|token| !self.committed.contains_key(token)) =>
            {
                return Err(DriverError::PersistenceProtocol);
            }
            _ => {}
        }
        let image = match &operation {
            PersistOperation::ReserveIntent { state, .. }
            | PersistOperation::CommitExact { state, .. }
            | PersistOperation::Replace { state }
            | PersistOperation::EnqueueEmission { state }
            | PersistOperation::Erase { state, .. }
            | PersistOperation::ProcessMarker { state, .. } => state,
        };
        if data_offers.is_empty()
            && matches!(operation, PersistOperation::Replace { .. })
            && let Some(receipt) = self.try_app_ack(core, image, &uploads, &facts)?
        {
            return self
                .complete(core, receipt, airplane, fence)
                .map(|completion| ArchiveExecution::Durable(completion, Vec::new()));
        }
        let mut checkpoint = None;
        let operation = operation.map_state(|image| checkpoint = Some(image.into_eviction_parts()));
        let (checkpoint, drops) = checkpoint.expect("operation always contains an image");
        let checkpoint = to_store(checkpoint);
        let limit = ByteLimit(checkpoint.as_slice().len());
        let mut writes = Vec::new();
        let mut deposits = 0..0;
        let processing = if self.archive {
            deposits = plan_retained_boxes(&self.store, &uploads, &legacy_owners, &mut writes)?;
            self.plan_processing(&uploads.processing, &mut writes)
        } else {
            BTreeSet::new()
        };
        let new_processing = !processing.is_subset(&self.processing);
        if self.archive && !facts.fork_bodies().is_empty() {
            let journal_hash = match &operation {
                PersistOperation::CommitExact { exact, .. } => {
                    Some(airgraph_store::box_body_hash(exact.bytes.as_slice()))
                }
                _ => None,
            };
            let present = plan_fork_bodies(
                &self.store,
                &uploads.fork,
                facts.fork_bodies(),
                &mut writes,
                journal_hash,
            )?;
            facts.retain_piece_custody(|hash| present.contains(&hash));
        }
        let rows: Vec<_> = facts.encode().collect();
        let changes: Vec<_> = rows
            .iter()
            .map(|(key, value)| FactChange {
                key,
                value: value.as_ref().map(|v| v.as_slice()),
            })
            .collect();
        let update = if facts.compact {
            FactUpdate::Compact(&changes)
        } else if changes.is_empty() {
            FactUpdate::Unchanged
        } else {
            FactUpdate::Delta(&changes)
        };
        let deposit_admitted = if self.disk_space.is_some() && !deposits.is_empty() {
            if !data_offers.is_empty() || !matches!(operation, PersistOperation::Replace { .. }) {
                return Err(DriverError::PersistenceProtocol);
            }
            let fit = self
                .store
                .fit_replace_checkpoint(
                    &ArchiveCheckpoint {
                        state: checkpoint.clone(),
                        facts: update,
                        writes: &writes,
                        removals: &[],
                    },
                    &[],
                    self.checkpoint_limit()?,
                )?
                .is_some();
            if !fit {
                writes.drain(deposits);
            }
            Some(fit)
        } else {
            None
        };
        let required = writes.len();
        if !data_offers.is_empty() {
            if !self.archive
                || protected.is_none()
                || !matches!(operation, PersistOperation::Replace { .. })
            {
                return Err(DriverError::PersistenceProtocol);
            }
            plan_held_boxes(
                &self.store,
                &data_offers,
                &uploads.held_owners,
                &legacy_owners,
                &mut writes,
            )?;
        }
        let mut checkpoint = ArchiveCheckpoint {
            state: checkpoint,
            facts: update,
            writes: &writes,
            removals: &[],
        };
        // Exact reply cache writes are private overflow. The fixed shelf
        // line prices their later serving references, not the journal.
        if !uploads.acceptances.is_empty()
            && self.disk_space.is_some()
            && self
                .store
                .fit_replace_checkpoint(&checkpoint, &[], self.checkpoint_limit()?)?
                .is_none()
        {
            return Ok(ArchiveExecution::PublishRefused);
        }
        let mut evicted = Vec::new();
        let mut data_admitted = None;
        let receipt = match operation {
            PersistOperation::ReserveIntent { scope, intent, .. } => {
                let (reservation, receipt) = self
                    .store
                    .reserve_intent_checkpoint(to_store(intent), checkpoint)?;
                self.retire_processing(processing)?;
                if self
                    .reservations
                    .insert(core, (reservation, scope))
                    .is_some()
                {
                    return Err(DriverError::PersistenceProtocol);
                }
                return self
                    .complete(core, receipt, airplane, fence)
                    .map(|completion| ArchiveExecution::Durable(completion, Vec::new()));
            }
            PersistOperation::CommitExact {
                scope,
                intent,
                exact,
                ..
            } => {
                let (reservation, reserved_scope) = *self
                    .reservations
                    .get(&intent)
                    .ok_or(DriverError::PersistenceProtocol)?;
                if scope != reserved_scope {
                    return Err(DriverError::PersistenceProtocol);
                }
                let digest = airgraph_crypto::digest::hash_local(
                    airgraph_crypto::digest::LocalHashPurpose::ExactCommit,
                    exact.bytes.as_slice(),
                );
                let exact = to_store(exact);
                let proof = if let Some(blob_ref) = uploads.own_commit_blob_ref {
                    let (cert, stream) = exact_author.ok_or(DriverError::PersistenceProtocol)?;
                    if stream != scope.stream_index {
                        return Err(DriverError::PersistenceProtocol);
                    }
                    Some(airgraph_store::OwnCommit {
                        blob_ref,
                        conversation: scope.conv_id,
                        cert,
                        stream: scope.stream_index,
                        epoch: scope.position.epoch,
                        first_counter: scope.position.counter,
                        count: scope.count,
                    })
                } else {
                    // The generic opaque-operation harness bypasses the
                    // signing step and therefore has no proof to lend.
                    if !cfg!(test) {
                        return Err(DriverError::PersistenceProtocol);
                    }
                    None
                };
                let removals;
                if let Some(protected) = protected {
                    let limit = self.checkpoint_limit()?;
                    let fit = |checkpoint: &ArchiveCheckpoint<'_>, keys: &[BoxKey]| {
                        if let Some(proof) = proof {
                            self.store.fit_own_exact_checkpoint(
                                reservation,
                                (&exact, proof),
                                digest,
                                checkpoint,
                                keys,
                                limit,
                            )
                        } else {
                            self.store.fit_exact_checkpoint(
                                reservation,
                                &exact,
                                digest,
                                checkpoint,
                                keys,
                                limit,
                            )
                        }
                    };
                    let selected = if let CheckpointLimit::Logical(_) = limit {
                        let files = self.retention_candidates(
                            &holdings,
                            protected,
                            &writes,
                            Some(exact.as_slice()),
                        )?;
                        fit_with_evictions(&mut checkpoint, &drops, files, fit)?
                    } else {
                        fit(&checkpoint, &[])?.map(|_| Vec::new())
                    };
                    let Some(selected) = selected else {
                        return Ok(ArchiveExecution::PublishRefused);
                    };
                    evicted = selected;
                    removals = evicted.iter().map(|file| file.key).collect::<Vec<_>>();
                    checkpoint.removals = &removals;
                }
                let receipt = if let Some(proof) = proof {
                    self.store.commit_own_exact_checkpoint(
                        reservation,
                        (exact, proof),
                        digest,
                        checkpoint,
                    )?
                } else {
                    self.store
                        .commit_exact_checkpoint(reservation, exact, digest, checkpoint)?
                };
                self.reservations.remove(&intent);
                self.committed.insert(core, receipt.transaction);
                receipt
            }
            PersistOperation::Replace { .. } => {
                if acceptance_placement {
                    let protected = protected.ok_or(DriverError::PersistenceProtocol)?;
                    let limit = self.checkpoint_limit()?;
                    let fit = |checkpoint: &ArchiveCheckpoint<'_>, keys: &[BoxKey]| {
                        self.store.fit_replace_checkpoint(checkpoint, keys, limit)
                    };
                    let selected = if let CheckpointLimit::Logical(_) = limit {
                        let candidates =
                            self.retention_candidates(&holdings, protected, &writes, None)?;
                        fit_with_evictions(&mut checkpoint, &drops, candidates, fit)?
                    } else {
                        fit(&checkpoint, &[])?.map(|_| Vec::new())
                    };
                    let Some(selected) = selected else {
                        return Ok(ArchiveExecution::PublishRefused);
                    };
                    evicted = selected;
                } else if let Some(protected) = protected {
                    let has_data = !data_offers.is_empty();
                    if has_data || new_processing {
                        let selected = self.fit_replacement(
                            &mut checkpoint,
                            &drops,
                            required,
                            &holdings,
                            protected,
                        )?;
                        evicted = selected;
                        if has_data {
                            data_admitted = Some(checkpoint.writes.len() - required);
                        }
                    }
                }
                let removals: Vec<_> = evicted.iter().map(|file| file.key).collect();
                checkpoint.removals = &removals;
                self.store.replace_checkpoint(checkpoint)?
            }
            PersistOperation::EnqueueEmission { .. } => {
                if let Some(protected) = protected {
                    let limit = self.checkpoint_limit()?;
                    if self
                        .store
                        .fit_replace_checkpoint(&checkpoint, &[], limit)?
                        .is_none()
                    {
                        if let CheckpointLimit::Staging(_) = limit {
                            return Ok(ArchiveExecution::PublishRefused);
                        }
                        let candidates =
                            self.retention_candidates(&holdings, protected, &writes, None)?;
                        let Some(selected) = fit_with_evictions(
                            &mut checkpoint,
                            &drops,
                            candidates,
                            |checkpoint, keys| {
                                self.store.fit_replace_checkpoint(checkpoint, keys, limit)
                            },
                        )?
                        else {
                            return Ok(ArchiveExecution::PublishRefused);
                        };
                        evicted = selected;
                    }
                }
                let removals: Vec<_> = evicted.iter().map(|file| file.key).collect();
                checkpoint.removals = &removals;
                self.store.replace_checkpoint(checkpoint)?
            }
            PersistOperation::Erase { retain, .. } => {
                let mut records = Vec::new();
                for token in &retain {
                    records.push(
                        *self
                            .committed
                            .get(token)
                            .ok_or(DriverError::PersistenceProtocol)?,
                    );
                }
                let receipt = self.store.erase_expired_checkpoint(&records, checkpoint)?;
                if self.archive {
                    let checkpoint = recover_reference_snapshot(&self.store, limit)?;
                    self.remove_archive_boxes(|store| {
                        prune_evidence_references(store, &checkpoint)
                    })?;
                }
                self.committed.retain(|token, _| retain.contains(token));
                self.reservations.clear();
                receipt
            }
            PersistOperation::ProcessMarker { marker, .. } => self
                .store
                .write_process_marker_checkpoint(marker, checkpoint)?,
        };
        self.retire_processing(processing)?;
        self.removed_boxes |= !evicted.is_empty();
        self.complete(core, receipt, airplane, fence)
            .map(|mut completion| {
                completion.data_admitted = data_admitted;
                completion.deposit_admitted = deposit_admitted;
                ArchiveExecution::Durable(completion, evicted)
            })
    }

    /// Choose the largest offered DATA prefix and its oldest fitting victim
    /// prefix. If even required Processing custody will not fit, it still
    /// commits on its original terms, with no discretionary removals.
    fn fit_replacement<'a>(
        &self,
        checkpoint: &mut ArchiveCheckpoint<'a>,
        drops: &ReferenceDrops,
        required: usize,
        holdings: &BTreeSet<HoldingKey>,
        protected: &BTreeSet<[u8; 32]>,
    ) -> Result<Vec<BoxFile>, DriverError> {
        let limit = self.checkpoint_limit()?;
        if self
            .store
            .fit_replace_checkpoint(checkpoint, &[], limit)?
            .is_some()
        {
            return Ok(Vec::new());
        }
        let writes = checkpoint.writes;
        for length in (required..=writes.len()).rev() {
            checkpoint.writes = &writes[..length];
            // An ordinary image (e.g. census metadata) is not itself an
            // admission. Do not evict just to write the zero-offer branch.
            if length == required && length != writes.len() {
                break;
            }
            let selected = if let CheckpointLimit::Logical(_) = limit {
                let candidates =
                    self.retention_candidates(holdings, protected, checkpoint.writes, None)?;
                fit_with_evictions(checkpoint, drops, candidates, |checkpoint, keys| {
                    self.store.fit_replace_checkpoint(checkpoint, keys, limit)
                })?
            } else {
                self.store
                    .fit_replace_checkpoint(checkpoint, &[], limit)?
                    .map(|_| Vec::new())
            };
            if let Some(selected) = selected {
                return Ok(selected);
            }
        }
        Ok(Vec::new())
    }

    fn checkpoint_limit(&self) -> Result<CheckpointLimit, DriverError> {
        match &self.disk_space {
            Some(space) => Ok(CheckpointLimit::Staging(space.sample()?)),
            None => Ok(self.measuring_line.0.into()),
        }
    }

    fn retention_candidates(
        &self,
        holdings: &BTreeSet<HoldingKey>,
        protected: &BTreeSet<[u8; 32]>,
        writes: &[BoxWrite<'_>],
        exact: Option<&[u8]>,
    ) -> Result<Vec<BoxFile>, DriverError> {
        let mut protected = protected.clone();
        protected.extend(
            self.store
                .committed_journal()?
                .iter()
                .map(|entry| entry.body),
        );
        protected.extend(
            self.store
                .box_files()?
                .filter(|file| matches!(file.header.role, BoxRole::Fork | BoxRole::Processing))
                .map(|file| file.body),
        );
        protected.extend(exact.map(airgraph_store::box_body_hash));
        protected.extend(writes.iter().map(|write| match write.body {
            BoxBody::New(bytes) => airgraph_store::box_body_hash(bytes),
            BoxBody::Existing(hash) => hash,
        }));
        let mut candidates: Vec<_> = self
            .store
            .box_files()?
            .filter(|file| {
                matches!(file.header.role, BoxRole::Own | BoxRole::Tenant)
                    && !protected.contains(&file.body)
                    && holdings.contains(&(
                        file.header.shelf,
                        file.header.protocol_id,
                        file.body,
                        file.header.expires,
                    ))
            })
            .collect();
        candidates.sort_unstable_by_key(|file| file.admission);
        Ok(candidates)
    }

    fn complete(
        &mut self,
        core: TransactionId,
        receipt: DurableReceipt,
        airplane: bool,
        fence: u64,
    ) -> Result<DurableCompletion, DriverError> {
        if receipt.transaction <= self.last_store {
            return Err(DriverError::PersistenceProtocol);
        }
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or(DriverError::CounterExhausted)?;
        self.pending = Some((core, receipt.transaction, self.serial));
        self.last_store = receipt.transaction;
        Ok(DurableCompletion {
            core,
            store: receipt.transaction,
            serial: self.serial,
            airplane,
            fence,
            data_admitted: None,
            deposit_admitted: None,
        })
    }
    fn finish_durable(&mut self, completion: &DurableCompletion) -> bool {
        if self.pending != Some((completion.core, completion.store, completion.serial)) {
            return false;
        }
        self.pending = None;
        self.last_core = completion.core;
        true
    }
}

fn eviction_identity(file: &BoxFile) -> Result<(Shelf, [u8; 32], WallTime), DriverError> {
    let placement = airgraph_wire::schema::decode_placement(&file.header.placement)
        .map_err(|_| DriverError::PersistenceProtocol)?;
    Ok((
        Shelf::from_placement(placement),
        file.header.protocol_id,
        WallTime(Duration::from_secs(file.header.expires)),
    ))
}

/// Fit archive custody, then record that exact victim prefix in the image.
fn fit_with_evictions(
    checkpoint: &mut ArchiveCheckpoint<'_>,
    drops: &ReferenceDrops,
    candidates: Vec<BoxFile>,
    fit: impl Fn(&ArchiveCheckpoint<'_>, &[BoxKey]) -> Result<Option<Vec<BoxKey>>, StoreError>,
) -> Result<Option<Vec<BoxFile>>, DriverError> {
    let keys: Vec<_> = candidates.iter().map(|file| file.key).collect();
    let Some(fitting) = fit(checkpoint, &keys)? else {
        return Ok(None);
    };
    if !fitting.is_empty() {
        let evictions = candidates[..fitting.len()]
            .iter()
            .map(eviction_identity)
            .collect::<Result<Vec<_>, _>>()?;
        let Some(state) = drops.with_evictions(checkpoint.state.as_slice(), evictions) else {
            return Ok(None);
        };
        checkpoint.state = to_store(state);
    }
    Ok(Some(candidates.into_iter().take(fitting.len()).collect()))
}

#[derive(Debug)]
pub struct OpenOptions {
    pub path: PathBuf,
    pub create: bool,
    pub core: NodeConfig,
    pub store_limits: StoreLimits,
}

#[derive(Debug)]
pub struct OwnedEvent {
    pub command: Option<CommandId>,
    pub event: NodeEvent,
}

#[derive(Debug)]
pub enum Output {
    Event(OwnedEvent),
    Observation(Trace),
    PollWarning(SocketError),
    TransferAdmission(Box<TransferAdmission>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    Committed(PublicationResult),
    Full,
}

impl Output {
    fn is_poll_diagnostic(&self) -> bool {
        matches!(self, Self::PollWarning(_) | Self::TransferAdmission(_))
    }
    fn keep_before_fatal(&self) -> bool {
        self.is_poll_diagnostic()
            || matches!(
                self,
                Self::Observation(Trace::Request(_) | Trace::SessionSlots { .. })
            )
    }
}

struct ProducedEffects {
    input: CoreInput,
    step: u64,
    effects: Effects,
}

enum DriverFeedback {
    Completion(Box<NetworkCompletion>),
    ValidatedSession(GenerationContext, Peer, Option<[u8; 16]>),
    // Recovered paths were appended to the deferred queue only after all
    // synchronous session/completion facts (and their descendants) finished.
    DeferPathRecovered(RingKey),
}

impl DriverFeedback {
    fn from_mover(fact: MoverEvent) -> Option<Self> {
        match fact {
            MoverEvent::Completion(completion) => Some(Self::Completion(Box::new(completion))),
            MoverEvent::ValidatedSession {
                context,
                peer,
                session,
            } => Some(Self::ValidatedSession(context, peer, session)),
            _ => None,
        }
    }
}

struct PendingSend {
    envelope: Box<NetworkEnvelope>,
    origin: Producer,
    _work: Option<RequestWork>,
}

struct DrainFailure {
    transaction: TransactionId,
    error: DriverError,
    suspension_error: Option<MoverError>,
}

struct DrainFrame {
    input: CoreInput,
    step: u64,
    effects: VecDeque<(usize, Effect)>,
    // These references belong to the whole list, including its completions
    // and final sync. A pending send also retains its own reference across sync.
    _work: Vec<RequestWork>,
    pending_inputs: VecDeque<DriverFeedback>,
    end_completions: VecDeque<Box<NetworkCompletion>>,
    pending_send: Option<PendingSend>,
    failure: Option<DrainFailure>,
    sync_at_end: bool,
    prepare: bool,
}

enum DrainAction {
    Feedback(DriverFeedback),
    Send(PendingSend),
    Effect(usize, Effect),
    Fail(DrainFailure),
    Sync,
    Done,
}

impl DrainFrame {
    fn feedback(pending_inputs: VecDeque<DriverFeedback>) -> Self {
        Self {
            input: CoreInput::ClockAdvanced,
            step: 0,
            effects: VecDeque::new(),
            _work: Vec::new(),
            pending_inputs,
            end_completions: VecDeque::new(),
            pending_send: None,
            failure: None,
            sync_at_end: false,
            prepare: false,
        }
    }

    /// One frame's suspended continuation. The owner pushes a child's frame
    /// before asking its parent for another action, preserving depth first order.
    fn next_action(&mut self) -> DrainAction {
        if let Some(input) = self.pending_inputs.pop_front() {
            return DrainAction::Feedback(input);
        }
        if let Some(failure) = self.failure.take() {
            return DrainAction::Fail(failure);
        }
        if let Some(send) = self.pending_send.take() {
            return DrainAction::Send(send);
        }
        if let Some((index, effect)) = self.effects.pop_front() {
            return DrainAction::Effect(index, effect);
        }
        if let Some(completion) = self.end_completions.pop_front() {
            return DrainAction::Feedback(DriverFeedback::Completion(completion));
        }
        if std::mem::take(&mut self.sync_at_end) {
            return DrainAction::Sync;
        }
        DrainAction::Done
    }
}

enum PollState {
    Running,
    Draining(DriverError),
    Failed,
}

#[derive(Debug, Clone)]
pub struct NodeStatus {
    pub online: bool,
    pub airplane: bool,
    pub held_boxes: usize,
    pub evicted_holdings: u64,
    pub open_foreground: usize,
    pub distribution_centre: bool,
    pub distribution_centre_shelves: usize,
    pub peers: Vec<(RingKey, Peer)>,
    pub bound: Vec<(RingKey, std::net::SocketAddr)>,
}

#[derive(Debug, Clone, Copy)]
pub struct StoreStatus {
    pub usage: airgraph_store::StoreUsage,
    pub held_for_others: usize,
    pub shelf_limit: ShelfLimit,
    pub available_bytes: Option<u64>,
}

enum DeferredInput {
    Input(Box<Input>, CoreInput),
    ReobservePointer(GenerationContext),
    PathRecovered(RingKey),
    ServedGet(Box<NetworkMetadata>),
}

#[derive(Clone, Copy)]
enum ForegroundJob {
    Commit {
        transaction: TransactionId,
        fence: u64,
    },
    Expiry {
        through: u64,
    },
}

struct ReadyCommit {
    transaction: TransactionId,
    result: ArchiveExecution,
}

pub struct Node {
    core: CoreNode,
    worker: StoreWorker<Durability>,
    cut: Arc<StoreCut>,
    last_receipt: (Transaction, u64),
    foreground: Option<(ForegroundJob, StoreReply<ForegroundResult>)>,
    ready_commit: Option<ReadyCommit>,
    expiry_owed: Option<u64>,
    cleanup_reply: Option<StoreReply<Result<CleanupResult, DriverError>>>,
    cleanup_error: Option<DriverError>,
    cleanup_needed: bool,
    recognition_verified: bool,
    removal_proof: Option<RemovalProof>,
    deferred: VecDeque<DeferredInput>,
    parked: Option<(RingKey, NetworkMetadata, Option<RequestWork>)>,
    retired_request_ops: u64,
    finished_ingress: VecDeque<(RingKey, Option<GenerationContext>, MoverOutput)>,
    measuring_line: (u64, u64),
    disk_space: Option<Arc<DiskSpace>>,
    command_reclaim: Option<bool>,
    movers: HashMap<RingKey, UdpMover>,
    path_health: HashMap<RingKey, PathHealth>,
    deadlines: Deadlines,
    calendar_wave: Option<VecDeque<DeadlineToken>>,
    calendar_sample_pending: bool,
    events: VecDeque<Output>,
    observe: bool,
    activity: Option<crate::activity::Activity>,
    entropy: Box<dyn Entropy + Send>,
    clock: SystemClock,
    next_command: u64,
    step_sequence: u64,
    evicted_holdings: u64,
    running: bool,
    durable_airplane: bool,
    fenced: bool,
    fence: u64,
    socket_cursor: usize,
    poll_state: PollState,
    service_turn_owed: bool,
    #[cfg(test)]
    injected_datagram: Option<(RingKey, std::io::Error)>,
    #[cfg(test)]
    receive_fixture: Option<Box<dyn FnMut() -> Option<ReadyDatagram> + Send>>,
    #[cfg(test)]
    ingress_admitted: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    network_feedback_fixture: Option<Box<dyn FnMut() -> Vec<MoverEvent> + Send>>,
}

impl Node {
    pub fn publish_was_rejected(&self, command: CommandId) -> bool {
        self.events.iter().any(|output| {
            matches!(output, Output::Event(OwnedEvent {
            command: Some(id), event: NodeEvent::PublishFull { .. },
        }) if *id == command)
        })
    }

    /// Explicit create never falls back after an existing/corrupt store error.
    /// No network is bound until Start and its recovery/erase commit succeeds.
    pub fn open(options: OpenOptions) -> Result<Self, DriverError> {
        Self::open_with_shelf_limit(options, ShelfLimit::default())
    }

    pub fn open_with_shelf_limit(
        options: OpenOptions,
        shelf_limit: ShelfLimit,
    ) -> Result<Self, DriverError> {
        Self::open_with_clock_and_space(
            options,
            shelf_limit,
            SystemClock::default(),
            Box::new(OsEntropy),
            airgraph_store::platform::available_bytes,
        )
    }

    /// Override the production measuring line only in verification harnesses.
    #[doc(hidden)]
    pub fn open_with_measuring_line(options: OpenOptions, line: u64) -> Result<Self, DriverError> {
        Self::open_with_shelf_limit(options, ShelfLimit::Fixed(line))
    }

    /// Inject only calendar time for the retention harness. UDP retries and
    /// elapsed deadlines still use real monotonic time.
    #[doc(hidden)]
    pub fn open_with_wall_clock(
        options: OpenOptions,
        line: u64,
        wall: Arc<AtomicU64>,
    ) -> Result<Self, DriverError> {
        Self::open_with_test_entropy(options, line, wall, Box::new(OsEntropy))
    }

    /// Inject a wall clock and entropy for deterministic tests only. Production
    /// callers must use OS entropy; the monotonic clock remains real.
    #[doc(hidden)]
    pub fn open_with_test_entropy(
        options: OpenOptions,
        line: u64,
        wall: Arc<AtomicU64>,
        entropy: Box<dyn Entropy + Send>,
    ) -> Result<Self, DriverError> {
        Self::open_with_clock_and_space(
            options,
            ShelfLimit::Fixed(line),
            SystemClock {
                wall_override: Some(wall),
                ..SystemClock::default()
            },
            entropy,
            airgraph_store::platform::available_bytes,
        )
    }

    fn open_with_clock_and_space(
        options: OpenOptions,
        shelf_limit: ShelfLimit,
        clock: SystemClock,
        entropy: Box<dyn Entropy + Send>,
        available_bytes: impl Fn(&Path) -> std::io::Result<u64> + Send + Sync + 'static,
    ) -> Result<Self, DriverError> {
        Self::open_with_recovery(options, shelf_limit, clock, entropy, available_bytes, None)
    }

    pub(super) fn open_with_bound_ring(
        options: OpenOptions,
        shelf_limit: ShelfLimit,
        wall: Option<Arc<AtomicU64>>,
        bind: Option<std::net::SocketAddr>,
    ) -> Result<Self, DriverError> {
        let ring = options.core.rings.first().cloned();
        Self::open_with_recovery(
            options,
            shelf_limit,
            SystemClock {
                wall_override: wall,
                ..SystemClock::default()
            },
            Box::new(OsEntropy),
            airgraph_store::platform::available_bytes,
            Some(Box::new(move |_| Ok(ring.zip(bind)))),
        )
    }

    pub(super) fn open_with_ring_provider(
        options: OpenOptions,
        shelf_limit: ShelfLimit,
        provider: impl FnOnce(&Snapshot) -> std::io::Result<Option<(RingConfig, std::net::SocketAddr)>>
        + 'static,
    ) -> Result<Self, DriverError> {
        Self::open_with_recovery(
            options,
            shelf_limit,
            SystemClock::default(),
            Box::new(OsEntropy),
            airgraph_store::platform::available_bytes,
            Some(Box::new(provider)),
        )
    }

    fn prepare_core(
        config: NodeConfig,
        provided_bind: Option<std::net::SocketAddr>,
    ) -> Result<PreparedCore, DriverError> {
        let movers = config
            .rings
            .iter()
            .map(|ring| Ok((ring.key, Self::prepare_mover(ring, provided_bind)?)))
            .collect::<Result<HashMap<_, _>, DriverError>>()?;
        Ok((CoreNode::new(config)?, movers))
    }

    fn prepare_mover(
        ring: &RingConfig,
        provided_bind: Option<std::net::SocketAddr>,
    ) -> Result<UdpMover, DriverError> {
        let bind = provided_bind.unwrap_or(ring.pointer);
        if bind.is_ipv4() != ring.pointer.is_ipv4() || bind.port() != ring.pointer.port() {
            return Err(StepError::InvalidInput.into());
        }
        Ok(UdpMover::offline(bind)?)
    }

    fn open_with_recovery(
        options: OpenOptions,
        shelf_limit: ShelfLimit,
        clock: SystemClock,
        entropy: Box<dyn Entropy + Send>,
        available_bytes: impl Fn(&Path) -> std::io::Result<u64> + Send + Sync + 'static,
        provider: Option<Box<RecoveredRingProvider>>,
    ) -> Result<Self, DriverError> {
        let sample = clock.sample()?;
        let limit = options.core.state_limit;
        let (configured, deferred) = match provider {
            Some(provider) => (None, Some((options.core, provider))),
            None => (Some(Self::prepare_core(options.core, None)?), None),
        };
        let mode = if options.create {
            OpenMode::CreateWithOrdinalProof(to_store(
                Snapshot::default().encode_reference_state(limit)?,
            ))
        } else {
            OpenMode::Existing
        };
        let path = options.path;
        let (line, disk_space) = match shelf_limit {
            ShelfLimit::Fixed(line) => (line, None),
            ShelfLimit::Disk => (
                0,
                Some(Arc::new(DiskSpace {
                    path: path.clone(),
                    available_bytes: Box::new(available_bytes),
                    last_read: AtomicU64::new(0),
                })),
            ),
        };
        let worker_space = disk_space.clone();
        let initialize = move || -> Result<_, DriverError> {
            let mut prepared = None;
            let (mut store, mut boxes) = FileStore::open_for_schema_with_box_verifier(
                &path,
                mode,
                STATE_SCHEMA.0,
                |store| {
                    let snapshot = store
                        .recover_metadata()
                        .map_err(DriverError::from)
                        .and_then(|recovery| recover_snapshot(store, &recovery, limit))
                        .map(std::rc::Rc::new);
                    let trials = snapshot
                        .as_ref()
                        .map(|value| census_trials(value, sample.wall))
                        .unwrap_or_default();
                    let verification = snapshot.as_ref().ok().cloned();
                    prepared = Some(snapshot);
                    move |body, refs: &[BoxFile]| {
                        verify_open_body(body, refs, sample.wall, &trials, verification.as_deref())
                    }
                },
            )
            .map_err(|error| {
                if error.kind() == ErrorKind::UnsupportedVersion {
                    DriverError::UnsupportedStoreSchema
                } else {
                    error.into()
                }
            })?;
            let recovery = store.recover_metadata()?;
            let mut snapshot =
                std::rc::Rc::try_unwrap(prepared.expect("prepared snapshot on successful open")?)
                    .map_err(|_| DriverError::PersistenceProtocol)?;
            store.prune_reference_facts()?;
            let geometry = airgraph_wire::derive_box_geometry()
                .map_err(|_| DriverError::PersistenceProtocol)?;
            for warning in store.recover_boxes_sliced(sample.wall.0.as_secs())? {
                eprintln!("airgraph store box recovery: {warning:?}");
            }
            let processing =
                recover_processing_references(&mut store, &snapshot, sample.wall, &mut boxes)?;
            validate_open_acceptances(&store, &snapshot, sample.wall, &mut boxes)?;
            reconcile_piece_body_availability(&store, &mut snapshot)?;
            prune_evidence_references(&mut store, &snapshot)?;
            let verified = apply_open_box_verdicts(&store, &mut snapshot, sample.wall, boxes)?;
            let mut durable = Durability::open(store, &snapshot, &recovery)?;
            durable.archive = true;
            durable.processing = processing;
            durable.measuring_line = (
                line,
                (geometry.box_bytes + airgraph_store::BOX_FILE_HEADER_BYTES) as u64,
            );
            durable.disk_space = worker_space;
            if let Some(space) = &durable.disk_space {
                space.sample()?;
            }
            let recognition = verified
                .then(|| collect_recognition(&mut durable.store, true, None))
                .transpose()?;
            // Dropped IDs are committed with the eviction. They still arm
            // cleanup if the process stopped before the first tombstone sweep.
            if !snapshot.dropped_boxes.is_empty()
                || recognition
                    .as_ref()
                    .is_none_or(RecognitionUpdate::lacks_history)
            {
                durable.enable_legacy_compaction()?;
            }
            let cut = Arc::new(StoreCut::capture(&mut durable, None)?);
            let last_store = durable.last_store;
            let measuring_line = durable.measuring_line;
            Ok((
                durable,
                (
                    snapshot,
                    cut,
                    last_store,
                    verified,
                    recognition,
                    measuring_line,
                ),
            ))
        };
        #[cfg(not(test))]
        let (worker, boot) = StoreWorker::open(initialize)?;
        #[cfg(test)]
        let (worker, boot) = if airgraph_store::test_box_reads::recording() {
            let (worker, (boot, reads)) = StoreWorker::open(move || {
                let (result, reads) = airgraph_store::test_box_reads::observe(initialize);
                result.map(|(durable, boot)| (durable, (boot, reads)))
            })?;
            airgraph_store::test_box_reads::extend(reads);
            (worker, boot)
        } else {
            StoreWorker::open(initialize)?
        };
        let (snapshot, cut, last_store, recognition_verified, recognition, measuring_line) = boot;
        let (mut core, movers) = match deferred {
            Some((mut config, provider)) => {
                config.rings.clear();
                let bind = provider(&snapshot)?.map(|(ring, bind)| {
                    config.rings.push(ring);
                    bind
                });
                Self::prepare_core(config, bind)?
            }
            None => configured.expect("fixed ring configuration was prepared"),
        };
        let durable_airplane = snapshot.airplane;
        let cleanup_needed = cut.cleanup;
        core.defer_scope_settlement();
        core.restore_archive(snapshot, sample)?;
        core.enable_exact_data_admission();
        core.enable_committed_serving();
        if disk_space.is_some() {
            core.enable_disk_deposit_admission();
        }
        let mut node = Self {
            core,
            worker,
            cut,
            last_receipt: (last_store, 0),
            foreground: None,
            ready_commit: None,
            expiry_owed: None,
            cleanup_reply: None,
            cleanup_error: None,
            cleanup_needed,
            recognition_verified,
            removal_proof: None,
            deferred: VecDeque::new(),
            parked: None,
            retired_request_ops: 0,
            finished_ingress: VecDeque::new(),
            measuring_line,
            disk_space,
            command_reclaim: None,
            movers,
            path_health: HashMap::new(),
            deadlines: Deadlines::default(),
            calendar_wave: None,
            calendar_sample_pending: false,
            events: VecDeque::new(),
            observe: false,
            activity: None,
            entropy,
            clock,
            next_command: 0,
            step_sequence: 0,
            evicted_holdings: 0,
            running: false,
            durable_airplane,
            fenced: true,
            fence: 0,
            socket_cursor: 0,
            poll_state: PollState::Running,
            service_turn_owed: false,
            #[cfg(test)]
            injected_datagram: None,
            #[cfg(test)]
            receive_fixture: None,
            #[cfg(test)]
            ingress_admitted: None,
            #[cfg(test)]
            network_feedback_fixture: None,
        };
        if let Some(recognition) = recognition {
            node.install_recognition(recognition)?;
        }
        Ok(node)
    }
    fn allocate_command(&mut self) -> Result<CommandId, DriverError> {
        let id = CommandId(self.next_command);
        self.next_command = self
            .next_command
            .checked_add(1)
            .filter(|next| *next < u64::MAX)
            .ok_or(DriverError::CounterExhausted)?;
        Ok(id)
    }

    fn command(&mut self, command: Command) -> Result<CommandId, DriverError> {
        let id = self.allocate_command()?;
        self.input(command.encode(id)?)?;
        Ok(id)
    }
    fn input(&mut self, input: Input) -> Result<(), DriverError> {
        let origin = CoreInput::from(&input);
        self.input_adapter(input, origin)
    }
    #[cfg(test)]
    fn step(&mut self, input: Input) -> Result<ProducedEffects, DriverError> {
        let clock = self.clock.sample()?;
        if let Input::Network(envelope) = input {
            return self.step_ingress(envelope, clock);
        }
        let origin = CoreInput::from(&input);
        self.step_at(input, origin, clock)
    }

    fn step_ingress(
        &mut self,
        envelope: NetworkEnvelope,
        clock: ClockSample,
    ) -> Result<ProducedEffects, DriverError> {
        let origin = CoreInput::Network(envelope.metadata.request);
        if self.store_busy() {
            if self.expiry_owed.is_some() || self.expiry_due(clock) || self.ready_commit.is_some() {
                return Err(DriverError::PersistenceProtocol);
            }
            let reader = &self.cut.reader;
            let effects = self
                .core
                .serve_committed_get(&envelope, clock, self.entropy.as_mut(), &mut |hash| {
                    reader.read(hash).ok()
                })?
                .ok_or(DriverError::PersistenceProtocol)?;
            self.deferred
                .push_back(DeferredInput::ServedGet(Box::new(envelope.metadata)));
            self.step_sequence = self.step_sequence.saturating_add(1);
            return Ok(ProducedEffects {
                input: origin,
                step: self.step_sequence,
                effects,
            });
        }
        self.step_at(Input::Network(envelope), origin, clock)
    }
    fn input_adapter(&mut self, input: Input, origin: CoreInput) -> Result<(), DriverError> {
        if let Some(effects) = self.step_adapter_input(input, origin)? {
            self.drive_effects(effects)?;
        }
        Ok(())
    }

    fn step_adapter_input(
        &mut self,
        input: Input,
        origin: CoreInput,
    ) -> Result<Option<ProducedEffects>, DriverError> {
        let clock = self.clock.sample()?;
        self.schedule_expiry(clock);
        if self.store_busy() {
            self.deferred
                .push_back(DeferredInput::Input(Box::new(input), origin));
            return Ok(None);
        }
        self.step_at(input, origin, clock).map(Some)
    }
    fn step_at(
        &mut self,
        input: Input,
        origin: CoreInput,
        clock: ClockSample,
    ) -> Result<ProducedEffects, DriverError> {
        self.sync_helper_scopes(clock)?;
        let (line, cost) = self.measuring_line;
        let usage = self.cut.status.usage.shelf_bytes;
        let (room, emission_usage) = match &self.disk_space {
            Some(space) => {
                let available = space.sample()?;
                // The emission queue retries when pressure falls. In disk
                // mode that means free space grew, even without a store edit.
                (available, u64::MAX - available)
            }
            None => (line.saturating_sub(usage), usage),
        };
        self.core.set_store_room(room, cost);
        self.core.set_emission_store_usage(emission_usage);
        if matches!(&input, Input::Command(_))
            && let Some(can_reclaim) = self.command_reclaim.take()
        {
            self.core.allow_exact_prepare_under_pressure(can_reclaim);
        }
        // Local diagnostic ordering only; this never allocates a protocol ID.
        self.step_sequence = self.step_sequence.saturating_add(1);
        if self.observe
            && let Input::NetworkCompletion(completion) = &input
        {
            self.events
                .push_back(request_fact(RequestObservation::envelope(
                    "completion",
                    outcome_reason(completion.outcome),
                    completion.metadata,
                )));
        }
        let reader = &self.cut.reader;
        let forward_round = match &input {
            Input::Network(envelope) => self
                .movers
                .get(&envelope.metadata.request.context.ring)
                .and_then(|mover| mover.authenticated_forward_round(envelope.metadata)),
            _ => None,
        };
        let effects = self.core.step_with_forward_round(
            input,
            forward_round,
            clock,
            self.entropy.as_mut(),
            &mut |hash| match reader.read(hash) {
                Ok(bytes) => Some(bytes),
                Err(error) => {
                    eprintln!("airgraph: skipping unreadable archived body {hash:02x?}: {error}");
                    None
                }
            },
        );
        self.collect_policy(effects.is_ok());
        Ok(ProducedEffects {
            input: origin,
            step: self.step_sequence,
            effects: effects?,
        })
    }
    pub fn enable_activity(&mut self) {
        if self.activity.is_none() {
            let mut activity = crate::activity::Activity::default();
            activity.restored(self.core.activity_holdings());
            self.activity = Some(activity);
            self.core.enable_activity();
            for mover in self.movers.values_mut() {
                mover.enable_activity();
            }
        }
    }

    pub async fn activity(&mut self) -> Result<Option<crate::activity::Snapshot>, DriverError> {
        if self.activity.is_none() {
            return Ok(None);
        }
        self.wait_foreground().await?;
        Ok(self
            .activity
            .as_mut()
            .map(|activity| activity.snapshot(self.core.activity_holdings())))
    }

    pub fn enable_observations(&mut self) {
        self.observe = true;
        self.core.enable_request_observations();
        for mover in self.movers.values_mut() {
            mover.enable_observations();
        }
    }
    fn collect_policy(&mut self, successful: bool) {
        if let Some(activity) = &mut self.activity {
            let facts = self.core.take_activity();
            if successful {
                for fact in facts {
                    activity.record(fact);
                }
            }
        }
        if self.observe {
            let observations = self.core.take_observations();
            if successful {
                self.events.extend(
                    observations
                        .into_iter()
                        .map(|fact| Output::Observation(Trace::Policy(fact))),
                );
            }
        }
    }
    async fn collect_state(&mut self) -> Result<(), DriverError> {
        if !self.observe {
            return Ok(());
        }
        let facts = self
            .worker
            .submit(false, |durable| {
                let recovery = durable.store.recover_metadata().ok()?;
                let snapshot = recover_snapshot(
                    &durable.store,
                    &recovery,
                    ByteLimit(recovery.state.as_slice().len()),
                )
                .ok()?;
                Some(state_trace(&snapshot).collect::<Vec<_>>())
            })
            .await
            .map_err(std::io::Error::other)?;
        if let Some(facts) = facts {
            self.events
                .extend(facts.into_iter().map(Output::Observation));
        }
        Ok(())
    }
    /// Drain each effect list before feeding store or local network completions
    /// back to core, in the order they occurred.
    fn drive_effects(&mut self, effects: ProducedEffects) -> Result<(), DriverError> {
        self.drain_effects(effects, |_, prepared| prepared)
    }

    fn drain_effects(
        &mut self,
        effects: ProducedEffects,
        preparation: impl FnMut(
            TransactionId,
            Result<PreparedArchive, StepError>,
        ) -> Result<PreparedArchive, StepError>,
    ) -> Result<(), DriverError> {
        let frame = self.effect_frame(effects, true);
        self.run_effect_drain(frame, preparation)
    }

    fn effect_frame(&self, effects: ProducedEffects, prepare: bool) -> DrainFrame {
        let ProducedEffects {
            input,
            step,
            effects,
        } = effects;
        // The entire list is outstanding before its first effect can sync
        // the movers. Keep only exact work references through that transition.
        let work = effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Send(envelope) => self.retain_request_work(envelope.metadata),
                _ => None,
            })
            .collect();
        DrainFrame {
            input,
            step,
            effects: effects.into_iter().enumerate().collect(),
            _work: work,
            pending_inputs: VecDeque::new(),
            end_completions: VecDeque::new(),
            pending_send: None,
            failure: None,
            sync_at_end: true,
            prepare,
        }
    }

    fn step_feedback(
        &mut self,
        feedback: DriverFeedback,
    ) -> Result<Option<ProducedEffects>, DriverError> {
        let (input, origin) = match feedback {
            DriverFeedback::Completion(completion) => {
                let input = Input::NetworkCompletion(*completion);
                let origin = CoreInput::from(&input);
                (input, origin)
            }
            DriverFeedback::ValidatedSession(context, peer, session) => (
                validated_session_input(context, peer, session)?,
                CoreInput::ValidatedSession(context, peer.pointer, session),
            ),
            DriverFeedback::DeferPathRecovered(ring) => {
                self.deferred.push_back(DeferredInput::PathRecovered(ring));
                return Ok(None);
            }
        };
        self.step_adapter_input(input, origin)
    }

    fn run_effect_drain(
        &mut self,
        frame: DrainFrame,
        mut preparation: impl FnMut(
            TransactionId,
            Result<PreparedArchive, StepError>,
        ) -> Result<PreparedArchive, StepError>,
    ) -> Result<(), DriverError> {
        let mut frames = vec![frame];
        while let Some(frame) = frames.last_mut() {
            let (effect, work) = match frame.next_action() {
                DrainAction::Feedback(feedback) => {
                    if let Some(effects) = self.step_feedback(feedback)? {
                        // Even an empty child list has its own final sync.
                        // Nested lists never inherited the root's test preparer.
                        frames.push(self.effect_frame(effects, false));
                    }
                    continue;
                }
                DrainAction::Send(send) => {
                    if let Some(completion) = self.finish_queue_send(send)? {
                        frame.end_completions.push_back(completion);
                    }
                    continue;
                }
                DrainAction::Fail(failure) => {
                    if let Some(error) = failure.suspension_error {
                        return Err(error.into());
                    }
                    return self.finish_commit_failure(failure.transaction, failure.error);
                }
                DrainAction::Sync => {
                    frame.pending_inputs = self.sync_network()?;
                    continue;
                }
                DrainAction::Done => {
                    frames.pop();
                    continue;
                }
                DrainAction::Effect(effect, work) => (effect, work),
            };
            match work {
                Effect::Send(envelope) => {
                    if let Some(send) = self.begin_queue_send(
                        envelope,
                        Producer::Core {
                            input: frame.input,
                            step: frame.step,
                            effect,
                        },
                    )? {
                        frame.pending_send = Some(send);
                        frame.pending_inputs = self.sync_network()?;
                    }
                }
                Effect::ArmDeadline(deadline) => {
                    if let DeadlineScope::Ring(context) = deadline.token.scope
                        && self.core.context_for(context.ring) != Some(context)
                    {
                        continue;
                    }
                    self.deadlines.arm(deadline);
                }
                Effect::CancelDeadline(token) => self.deadlines.cancel(token),
                Effect::Emit(event) => {
                    let decoded = decode_event(&event)?;
                    if let NodeEvent::ConversationForgotten { conv_id } = decoded {
                        self.events.retain_mut(|output| {
                            if let Output::Event(OwnedEvent {
                                event:
                                    NodeEvent::Message {
                                        conv_id: owner,
                                        payload,
                                        ..
                                    },
                                ..
                            }) = output
                                && *owner == conv_id
                            {
                                zeroize::Zeroize::zeroize(payload);
                                return false;
                            }
                            true
                        });
                    }
                    self.events.push_back(Output::Event(OwnedEvent {
                        command: event.command,
                        event: decoded,
                    }));
                }
                Effect::Persist(persist) => {
                    if self.store_busy() {
                        return Err(DriverError::PersistenceProtocol);
                    }
                    let transaction = persist.transaction;
                    let mut archive = self.core.take_archive_checkpoint(transaction)?;
                    if frame.prepare {
                        archive.prepared = preparation(transaction, archive.prepared);
                    }
                    let before = Arc::clone(&self.cut);
                    let work = ArchiveWork::capture(archive, &before.journal, |hash| {
                        before.reader.read(hash).ok()
                    });
                    let work = match work {
                        Ok(work) => work,
                        Err(error) => {
                            let (feedback, suspension_error) = self.suspend_network_feedback()?;
                            frame.pending_inputs = feedback;
                            frame.failure = Some(DrainFailure {
                                transaction,
                                error,
                                suspension_error,
                            });
                            continue;
                        }
                    };
                    let fence = self.fence;
                    let recognition = self.recognition_verified;
                    let proof = self.removal_proof.take();
                    let receipt = self.worker.submit(false, move |durable| {
                        ForegroundResult::Commit(execute_commit(
                            durable,
                            work,
                            fence,
                            before,
                            recognition,
                            proof,
                        ))
                    });
                    self.foreground = Some((
                        ForegroundJob::Commit { transaction, fence },
                        StoreReply::new(receipt),
                    ));
                }
            }
        }
        Ok(())
    }

    fn fail_commit<T>(
        &mut self,
        transaction: TransactionId,
        error: DriverError,
    ) -> Result<T, DriverError> {
        self.suspend_network()?;
        self.finish_commit_failure(transaction, error)
    }

    fn finish_commit_failure<T>(
        &mut self,
        transaction: TransactionId,
        error: DriverError,
    ) -> Result<T, DriverError> {
        let failure = persistence_failure(&error);
        let clock = self.clock.sample()?;
        let failed = self.core.step(
            Input::PersistenceFailed {
                transaction,
                failure,
            },
            clock,
            self.entropy.as_mut(),
        )?;
        for effect in failed {
            if let Effect::CancelDeadline(token) = effect {
                self.deadlines.cancel(token);
            }
        }
        Err(error)
    }

    fn apply_retention_evictions(&mut self, evicted: Vec<BoxFile>) -> Result<(), DriverError> {
        for file in &evicted {
            let (paid, id, expires) = eviction_identity(file)?;
            let shelf = airgraph_wire::schema::decode_placement(&file.header.shelf)
                .map_err(|_| DriverError::PersistenceProtocol)?;
            self.core.retire_archived_holding(
                Shelf::from_placement(shelf),
                paid,
                id,
                file.body,
                expires,
            );
        }
        if !evicted.is_empty() {
            let count = evicted.len() as u64;
            self.evicted_holdings = self.evicted_holdings.saturating_add(count);
            if self.observe {
                self.events
                    .push_back(Output::Observation(Trace::EvictedHoldings { count }));
            }
        }
        Ok(())
    }
    #[cfg(test)]
    fn queue_send(
        &mut self,
        envelope: NetworkEnvelope,
        origin: Producer,
    ) -> Result<Option<Box<NetworkCompletion>>, DriverError> {
        let Some(send) = self.begin_queue_send(Box::new(envelope), origin)? else {
            return Ok(None);
        };
        self.sync_network_and_drain()?;
        self.finish_queue_send(send)
    }

    fn begin_queue_send(
        &mut self,
        envelope: Box<NetworkEnvelope>,
        origin: Producer,
    ) -> Result<Option<PendingSend>, DriverError> {
        let original = envelope.metadata;
        let context = original.request.context;
        let _work = self.retain_request_work(original);
        if self.skip_retired_request(original, "send") {
            self.core.settle_named_scope(original, false);
            return Ok(None);
        }
        let current = self.core.context_for(context.ring);
        if self.network_permitted() && current != Some(context) && original.reverse_path.is_some() {
            // This is the driver's generation fence, before mover enqueue.
            if self
                .parked
                .as_ref()
                .is_some_and(|(_, ingress, _)| ingress.reverse_path == original.reverse_path)
            {
                return Ok(None);
            }
            return Err(MoverError::UnknownRequest.into());
        }
        if !self.network_permitted() || current != Some(context) {
            self.core.settle_named_scope(envelope.metadata, false);
            if self.observe {
                let reason = if !self.network_permitted() {
                    "network_suspended"
                } else {
                    "stale_generation"
                };
                self.events
                    .push_back(request_fact(RequestObservation::envelope(
                        "driver_skipped",
                        reason,
                        envelope.metadata,
                    )));
            }
            return Ok(None);
        }
        Ok(Some(PendingSend {
            envelope,
            origin,
            _work,
        }))
    }

    fn finish_queue_send(
        &mut self,
        send: PendingSend,
    ) -> Result<Option<Box<NetworkCompletion>>, DriverError> {
        let PendingSend {
            envelope,
            origin,
            _work,
        } = send;
        let mut envelope = *envelope;
        let original = envelope.metadata;
        let context = original.request.context;
        if self
            .path_health
            .get(&context.ring)
            .is_some_and(PathHealth::socket_closed)
        {
            self.core.settle_named_scope(original, false);
            self.core.settle_relay_admission(original, false);
            return Ok(self.core.unsent_request_completion(original).map(Box::new));
        }
        if self.skip_retired_request(original, "send") {
            self.core.settle_named_scope(original, false);
            return Ok(None);
        }
        self.core.guard_named_scope_send(&mut envelope)?;
        let now = self.clock.sample()?.monotonic.0;
        let metadata = envelope.metadata;
        let predecessor = self.core.relay_predecessor(metadata);
        let final_peer = self.core.relay_final_peer(metadata);
        let mover = self
            .movers
            .get_mut(&context.ring)
            .ok_or(DriverError::PersistenceProtocol)?;
        if self.observe {
            self.events
                .push_back(request_fact(RequestObservation::envelope(
                    "driver_handoff",
                    "queue_effect",
                    metadata,
                )));
        }
        let admission = mover.queue_owned_effect(envelope, now, origin, predecessor, final_peer);
        if self.observe {
            collect_mover_observations(&mut self.events, context.ring, mover);
            if let Err(error) = &admission {
                self.events
                    .push_back(request_fact(RequestObservation::envelope(
                        "mover_rejected",
                        mover_reason(error),
                        metadata,
                    )));
            }
        }
        let admitted = matches!(&admission, Ok(QueueAdmission::Queued))
            || matches!(&admission, Ok(QueueAdmission::Reused(fact)) if fact.outcome == AdmissionOutcome::Duplicate);
        self.core.settle_named_scope(metadata, admitted);
        Ok(match admission {
            Ok(QueueAdmission::Queued) => {
                self.core.settle_relay_admission(metadata, true);
                None
            }
            Ok(QueueAdmission::AtCapacity(completion)) => completion,
            Ok(QueueAdmission::Reused(admission)) => {
                self.core.settle_relay_admission(
                    metadata,
                    admission.outcome == AdmissionOutcome::Duplicate,
                );
                self.events.push_back(Output::TransferAdmission(admission));
                None
            }
            Err(error) if enqueue_not_sent(&error) => {
                self.core.unsent_request_completion(metadata).map(Box::new)
            }
            Err(error) => return Err(error.into()),
        })
    }
    fn finish_durable(
        &mut self,
        completion: DurableCompletion,
    ) -> Result<ProducedEffects, DriverError> {
        if let Some(count) = completion.data_admitted {
            self.core.confirm_data_admission(completion.core, count)?;
        }
        if let Some(accepted) = completion.deposit_admitted {
            self.core.confirm_disk_deposit(completion.core, accepted)?;
        }
        self.durable_airplane = completion.airplane;
        if completion.fence == self.fence {
            self.fenced = false;
        }
        self.step_at(
            Input::Durable(completion.core),
            CoreInput::Durable(completion.core),
            self.clock.sample()?,
        )
    }

    fn store_busy(&self) -> bool {
        self.foreground.is_some() || self.ready_commit.is_some()
    }

    fn expiry_due(&self, clock: ClockSample) -> bool {
        self.cut
            .expiry
            .is_some_and(|at| at <= clock.wall.0.as_secs())
    }

    fn schedule_expiry(&mut self, clock: ClockSample) {
        if self.expiry_due(clock) {
            let through = clock.wall.0.as_secs();
            self.expiry_owed = Some(self.expiry_owed.map_or(through, |owed| owed.max(through)));
        }
        if self.foreground.is_some() {
            return;
        }
        // A busy worker delays the decision, not the observed due boundary.
        // Keep it owed even while its exact watermark job runs.
        let Some(through) = self.expiry_owed else {
            return;
        };
        let before = Arc::clone(&self.cut);
        let verified = self.recognition_verified;
        let receipt = self.worker.submit(false, move |durable| {
            ForegroundResult::Expiry(live_store::execute_expiry(
                durable, &before, through, verified,
            ))
        });
        self.foreground = Some((ForegroundJob::Expiry { through }, StoreReply::new(receipt)));
    }

    fn apply_expiry(
        &mut self,
        through: u64,
        expiry: live_store::ExpiryResult,
    ) -> Result<StoreUpdate, DriverError> {
        if let Some(decision) = expiry.decision {
            if decision.through != through
                || decision.fence != self.cut.sequence
                || decision.fence.0.checked_add(decision.retired.len() as u64)
                    != Some(expiry.update.cut.sequence.0)
            {
                return Err(DriverError::PersistenceProtocol);
            }
            let mut tenants = Vec::new();
            for file in decision.retired {
                // These references are already retired on disk. An undecodable
                // scope cannot name a live core owner; it cannot invalidate the
                // retirement of the other, authenticated references.
                let Ok(placement) = airgraph_wire::schema::decode_placement(&file.header.shelf)
                else {
                    continue;
                };
                let shelf = Shelf::from_placement(placement);
                match file.header.role {
                    BoxRole::Tenant | BoxRole::Own => {
                        tenants.push(airgraph_core::events::ExpiredTenantHolding {
                            shelf,
                            id: file.header.protocol_id,
                            body: file.body,
                            expiry: file.header.expires,
                        });
                    }
                    BoxRole::Indexer => {
                        let Some((ring, epoch)) = archived_deposit_scope(&file.header) else {
                            continue;
                        };
                        self.core.apply_archive_deposit_expiry(
                            ring,
                            shelf,
                            epoch,
                            file.header.protocol_id,
                            file.body,
                        );
                    }
                    _ => (),
                }
            }
            self.core.apply_archive_tenant_expiry(&tenants);
        } else if expiry.update.cut.sequence != self.cut.sequence {
            return Err(DriverError::PersistenceProtocol);
        }
        Ok(expiry.update)
    }

    fn install_recognition(&mut self, recognition: RecognitionUpdate) -> Result<(), DriverError> {
        use live_store::RecognitionChange;

        let RecognitionUpdate {
            change,
            compact_nonserving,
        } = recognition;
        match change {
            RecognitionChange::Replace {
                sequence,
                serving,
                removals_since,
            } => self
                .core
                .set_archive_recognition_cut(sequence.0, serving, removals_since),
            RecognitionChange::Delta(delta) => {
                self.core
                    .apply_archive_recognition_delta(&delta)
                    .map_err(|_| DriverError::PersistenceProtocol)?;
            }
        }
        if let Some(nonserving) = compact_nonserving {
            let serving = self.core.reclaimable_archive_removals();
            if !serving.is_empty() || !nonserving.is_empty() {
                self.removal_proof = Some(RemovalProof {
                    sequence: self.cut.sequence,
                    serving,
                    nonserving,
                });
            }
        }
        Ok(())
    }

    fn install_cut(&mut self, update: StoreUpdate) -> Result<(), DriverError> {
        self.cleanup_needed = update.cut.cleanup;
        self.cut = update.cut;
        if let Some(recognition) = update.recognition {
            self.install_recognition(recognition)?;
        }
        self.schedule_cleanup();
        Ok(())
    }

    fn apply_cleanup_result(&mut self, result: CleanupResult) -> Result<(), DriverError> {
        // A newer proof already covers any of these ordinals still retained.
        if self.removal_proof.is_none() {
            self.removal_proof = result.pending;
        }
        if result.sequence == self.cut.sequence {
            self.cleanup_needed = result.more;
            let cut = Arc::make_mut(&mut self.cut);
            cut.cleanup = result.more;
            cut.status.usage = result.usage;
            if let Some(recognition) = result.update {
                return self.install_recognition(recognition);
            }
        }
        self.core.discard_archive_removals(&result.retired);
        Ok(())
    }

    fn reap_cleanup(&mut self) {
        // A cleanup after a foreground write can be ready before the node
        // has installed that write's cut. Apply those receipts in store order.
        let awaiting_foreground = self.foreground.is_some();
        let sequence = self.cut.sequence;
        if let Some(reply) = self.cleanup_reply.as_mut().and_then(|reply| {
            reply.take_ready_when(|reply| {
                !awaiting_foreground
                    || !matches!(reply, Ok(Ok(result)) if result.sequence > sequence)
            })
        }) {
            self.cleanup_reply = None;
            if let Err(error) = reply
                .and_then(|result| result)
                .and_then(|result| self.apply_cleanup_result(result))
            {
                // A cleanup failure cannot take the foreground transaction's
                // place, or skip its ordered release.
                self.cleanup_error = Some(error);
            }
        }
    }

    fn fail_ready_cleanup(&mut self) -> Result<(), DriverError> {
        if !self.store_busy()
            && self.finished_ingress.is_empty()
            && let Some(error) = self.cleanup_error.take()
        {
            return Err(error);
        }
        Ok(())
    }

    fn reap_store(&mut self) -> Result<bool, DriverError> {
        self.reap_cleanup();
        let mut foreground_reaped = false;
        if let Some(reply) = self
            .foreground
            .as_mut()
            .and_then(|(_, reply)| reply.try_take())
        {
            foreground_reaped = true;
            let (job, _) = self.foreground.take().expect("ready foreground");
            match (job, reply) {
                (
                    ForegroundJob::Commit { transaction, fence },
                    Ok(ForegroundResult::Commit(result)),
                ) => {
                    let CommitResult {
                        execution,
                        update,
                        reclaimed,
                    } = match result {
                        Ok(value) => value,
                        Err(error) => return self.fail_commit(transaction, error),
                    };
                    if let Some(reclaimed) = reclaimed
                        && let Err(error) = self.apply_cleanup_result(*reclaimed)
                    {
                        return self.fail_commit(transaction, error);
                    }
                    match (&execution, update) {
                        (ArchiveExecution::Durable(receipt, _), Some(update))
                            if receipt.core == transaction
                                && receipt.fence == fence
                                && receipt.store > self.last_receipt.0
                                && Some(receipt.serial) == self.last_receipt.1.checked_add(1) =>
                        {
                            if let Err(error) = self.install_cut(update) {
                                return self.fail_commit(transaction, error);
                            }
                            self.last_receipt = (receipt.store, receipt.serial);
                        }
                        (ArchiveExecution::PublishRefused, None) => {}
                        _ => {
                            return self.fail_commit(transaction, DriverError::PersistenceProtocol);
                        }
                    }
                    self.ready_commit = Some(ReadyCommit {
                        transaction,
                        result: execution,
                    });
                }
                (ForegroundJob::Commit { transaction, .. }, Err(error)) => {
                    return self.fail_commit(transaction, error);
                }
                (ForegroundJob::Expiry { through }, Ok(ForegroundResult::Expiry(result))) => {
                    let update = match result.and_then(|expiry| self.apply_expiry(through, expiry))
                    {
                        Ok(update) => update,
                        Err(error) => {
                            if let Some(ready) = self.ready_commit.take() {
                                return self.fail_commit(ready.transaction, error);
                            }
                            return Err(error);
                        }
                    };
                    if let Err(error) = self.install_cut(update) {
                        if let Some(ready) = self.ready_commit.take() {
                            return self.fail_commit(ready.transaction, error);
                        }
                        return Err(error);
                    }
                    self.expiry_owed = self.expiry_owed.filter(|&owed| owed > through);
                }
                (_, Err(error)) => return Err(error),
                _ => return Err(DriverError::PersistenceProtocol),
            }
        }
        self.reap_cleanup();
        self.schedule_expiry(self.clock.sample()?);
        if self.foreground.is_some() {
            return Ok(foreground_reaped);
        }
        if let Some(ReadyCommit {
            transaction,
            result,
        }) = self.ready_commit.take()
        {
            let effects = match result {
                ArchiveExecution::Durable(receipt, evicted) => {
                    self.apply_retention_evictions(evicted)?;
                    self.finish_durable(receipt)?
                }
                ArchiveExecution::PublishRefused => ProducedEffects {
                    input: CoreInput::Durable(transaction),
                    step: self.step_sequence,
                    effects: self.core.refuse_exact_publication(transaction)?,
                },
            };
            self.drive_effects(effects)?;
        }
        if !self.store_busy() {
            self.finish_parked_ingress()?;
        }
        self.fail_ready_cleanup()?;
        Ok(foreground_reaped)
    }

    fn finish_parked_ingress(&mut self) -> Result<(), DriverError> {
        let Some((ring, metadata, _work)) = self.parked.take() else {
            return Ok(());
        };
        if self.skip_retired_request(metadata, "durable completion") {
            return Ok(());
        }
        if let Some(mover) = self.movers.get_mut(&ring) {
            let before = mover.active_context();
            match mover.finish_durable_ingress(metadata, self.clock.monotonic().0) {
                Ok(output) => self.finished_ingress.push_back((ring, before, output)),
                Err(MoverError::UnknownRequest | MoverError::Expired) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn replay_deferred(&mut self) -> Result<(), DriverError> {
        while !self.store_busy() {
            self.schedule_expiry(self.clock.sample()?);
            if self.store_busy() {
                break;
            }
            let Some(input) = self.deferred.pop_front() else {
                break;
            };
            match input {
                DeferredInput::Input(input, origin) => self.input_adapter(*input, origin)?,
                DeferredInput::ReobservePointer(context) => self.reobserve_pointer(context)?,
                DeferredInput::PathRecovered(ring) => self.input(Input::PathRecovered(ring))?,
                DeferredInput::ServedGet(metadata) => {
                    self.step_sequence = self.step_sequence.saturating_add(1);
                    let effects = self
                        .core
                        .observe_served_get(*metadata, self.entropy.as_mut())?;
                    self.drive_effects(ProducedEffects {
                        input: CoreInput::Network(metadata.request),
                        step: self.step_sequence,
                        effects,
                    })?;
                }
            }
        }
        Ok(())
    }

    fn input_observed_pointer(
        &mut self,
        context: GenerationContext,
        pointer: std::net::SocketAddr,
    ) -> Result<(), DriverError> {
        self.input_adapter(
            observed_pointer_input(context, pointer)?,
            CoreInput::ObservedPointer(context, pointer),
        )
    }

    fn reobserve_pointer(&mut self, context: GenerationContext) -> Result<(), DriverError> {
        if self.core.context_for(context.ring) != Some(context) {
            return Ok(());
        }
        // Resolve the observation again after the receipt. A newer preferred
        // session can supersede the one that queued this work.
        let pointer = self
            .movers
            .get(&context.ring)
            .filter(|mover| mover.active_context() == Some(context))
            .and_then(|mover| mover.observed_local_for_context(self.clock.monotonic().0));
        if let Some(pointer) = pointer
            && self
                .core
                .peer_for(context.ring)
                .is_some_and(|peer| peer.pointer != pointer)
        {
            self.input_observed_pointer(context, pointer)?;
        }
        Ok(())
    }

    fn schedule_cleanup(&mut self) {
        if self.cleanup_reply.is_some()
            || self.cleanup_error.is_some()
            || !(self.cleanup_needed || self.removal_proof.is_some())
        {
            return;
        }
        let proof = self.removal_proof.take();
        let ordinary = proof.is_none();
        let verified = self.recognition_verified;
        self.cleanup_reply = Some(StoreReply::new(
            self.worker.submit(ordinary, move |durable| {
                cleanup_slice(durable, proof, verified)
            }),
        ));
    }

    async fn wait_foreground(&mut self) -> Result<(), DriverError> {
        loop {
            self.settle_store().await?;
            if !self.store_busy() {
                return Ok(());
            }
            poll_fn(|cx| poll_store_ready(&mut self.foreground, &mut self.cleanup_reply, cx)).await;
        }
    }

    async fn settle_store(&mut self) -> Result<bool, DriverError> {
        let foreground_reaped = self.reap_store()?;
        while let Some((ring, before, output)) = self.finished_ingress.pop_front() {
            self.handle_output(ring, before, output).await?;
        }
        self.fail_ready_cleanup()?;
        self.replay_deferred()?;
        if !self.store_busy()
            && let Some(activity) = &mut self.activity
            && activity.needs_pruning()
        {
            activity.prune(self.core.activity_holdings());
        }
        Ok(foreground_reaped)
    }

    fn store_receipt_ready(&mut self) -> bool {
        self.foreground
            .as_mut()
            .is_some_and(|(_, reply)| reply.is_ready())
            || self
                .cleanup_reply
                .as_mut()
                .is_some_and(StoreReply::is_ready)
    }

    async fn command_boundary(
        &mut self,
        command: Command,
        wait: bool,
    ) -> Result<CommandId, DriverError> {
        let next = CommandId(self.next_command);
        if let Some(rejected) = self
            .core
            .reject_root_held_publication(&command, next, false)
        {
            let id = self.allocate_command()?;
            let effects = rejected?;
            self.step_sequence = self.step_sequence.saturating_add(1);
            self.drive_effects(ProducedEffects {
                input: CoreInput::Command(id),
                step: self.step_sequence,
                effects,
            })?;
            return Ok(id);
        }
        self.wait_foreground().await?;
        let line = self.measuring_line.0;
        if self.disk_space.is_none() && self.cut.status.usage.shelf_bytes >= line {
            let protected = self.core.processing_custody();
            let holdings = self
                .core
                .archive_holdings()
                .iter()
                .map(holding_key)
                .collect();
            let can_reclaim = self
                .worker
                .submit(false, move |durable| {
                    durable
                        .retention_candidates(&holdings, &protected, &[], None)
                        .map(|rows| !rows.is_empty())
                })
                .await
                .map_err(std::io::Error::other)??;
            self.command_reclaim = Some(can_reclaim);
        }
        let id = self.command(command)?;
        if wait {
            self.wait_foreground().await?;
        }
        Ok(id)
    }

    fn input_validated_session(
        &mut self,
        context: GenerationContext,
        peer: Peer,
        session: Option<[u8; 16]>,
    ) -> Result<(), DriverError> {
        self.input_adapter(
            validated_session_input(context, peer, session)?,
            CoreInput::ValidatedSession(context, peer.pointer, session),
        )
    }
    fn network_permitted(&self) -> bool {
        self.running && !self.durable_airplane && !self.fenced
    }
    fn retain_request_work(&self, metadata: NetworkMetadata) -> Option<RequestWork> {
        self.movers
            .get(&metadata.request.context.ring)?
            .retain_request_work(metadata)
    }

    fn skip_retired_request(&mut self, metadata: NetworkMetadata, operation: &str) -> bool {
        skip_retired_request(
            self.movers.get(&metadata.request.context.ring),
            &mut self.retired_request_ops,
            metadata,
            operation,
        )
    }

    fn sync_helper_scopes(&mut self, clock: ClockSample) -> Result<(), DriverError> {
        let now = clock.monotonic.0;
        for mover in self.movers.values_mut() {
            if let Some(context) = mover.active_context() {
                for retirement in
                    self.core
                        .retire_helper_owners(context, clock.wall, |session| {
                            mover.names_live_session(session, now)
                        })?
                {
                    let metadata = match &retirement {
                        HelperRelayRetirement::Refuse(reply) => reply.metadata,
                        HelperRelayRetirement::Discard(metadata) => **metadata,
                    };
                    if skip_retired_request(
                        Some(mover),
                        &mut self.retired_request_ops,
                        metadata,
                        "scope retirement",
                    ) {
                        continue;
                    }
                    match retirement {
                        HelperRelayRetirement::Refuse(reply) => {
                            mover.queue_scope_refusal(*reply, now)?
                        }
                        HelperRelayRetirement::Discard(ingress) => {
                            mover.retire_scope_ingress(*ingress)
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn sync_network_and_drain(&mut self) -> Result<(), DriverError> {
        let feedback = self.sync_network()?;
        self.run_effect_drain(DrainFrame::feedback(feedback), |_, prepared| prepared)
    }

    fn sync_network(&mut self) -> Result<VecDeque<DriverFeedback>, DriverError> {
        let permitted = self.network_permitted();
        let now = self.clock.monotonic().0;
        let mut facts = Vec::new();
        let mut recovered = Vec::new();
        for (ring, mover) in &mut self.movers {
            let health = self.path_health.entry(*ring).or_default();
            let context = self.core.context_for(*ring);
            let peer = self.core.peer_for(*ring);
            self.deadlines.retire_ring(*ring, context);
            if !permitted {
                health.on_network_suspended();
                if mover.local_addr().is_some() {
                    mover.suspend_network()?;
                }
                facts.extend(mover.take_session_events());
                if self.observe {
                    collect_mover_observations(&mut self.events, *ring, mover);
                }
                continue;
            }
            if let (Some(context), Some(peer)) = (context, peer) {
                let reopen = health.take_reopen_request();
                let retry = !reopen && health.retry_closed_socket(now);
                let start = mover.local_addr().is_none() && !health.socket_closed();
                if reopen || retry || start {
                    // Socket lifetime is distinct from outage state, which
                    // suspension resets. Initial binds still fail normally;
                    // unavailable addresses on an established mover can retry.
                    let resumed = mover.was_started();
                    let result = if reopen {
                        mover.reopen_socket()
                    } else {
                        mover.start()
                    };
                    facts.extend(mover.take_recovery_events());
                    match result {
                        Ok(_) => {
                            health.on_reopen_result(true);
                            // A fresh bind is not proof of reachability. Ask core
                            // to probe while health waits for actual successful IO.
                            if resumed {
                                recovered.push(*ring);
                            }
                        }
                        Err(MoverError::Socket(error))
                            if resumed
                                && error.operation == crate::udp::SocketOperation::Bind
                                && path_unavailable(&error.error) =>
                        {
                            if health.on_bind_failed(now, &error.error) {
                                self.events.push_back(Output::PollWarning(error));
                            }
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                if health.socket_closed() {
                    continue;
                }
                let previous = mover.active_context();
                mover.activate(context, peer.id)?;
                if previous != Some(context)
                    && mover
                        .observed_local_for_context(now)
                        .is_some_and(|pointer| pointer != peer.pointer)
                {
                    // The session outlives its old READY event. Reobserve it
                    // under the new owner once its generation is durable.
                    self.deferred
                        .push_back(DeferredInput::ReobservePointer(context));
                }
            }
            facts.extend(mover.take_session_events());
            if self.observe {
                collect_mover_observations(&mut self.events, *ring, mover);
            }
        }
        #[cfg(test)]
        if let Some(fixture) = &mut self.network_feedback_fixture {
            facts.extend(fixture());
        }
        self.sync_helper_scopes(self.clock.sample()?)?;
        Ok(facts
            .into_iter()
            .filter_map(DriverFeedback::from_mover)
            .chain(
                recovered
                    .into_iter()
                    .map(DriverFeedback::DeferPathRecovered),
            )
            .collect())
    }
    fn suspend_network(&mut self) -> Result<(), DriverError> {
        let (feedback, first) = self.suspend_network_feedback()?;
        self.run_effect_drain(DrainFrame::feedback(feedback), |_, prepared| prepared)?;
        if let Some(error) = first {
            return Err(error.into());
        }
        Ok(())
    }

    fn suspend_network_feedback(
        &mut self,
    ) -> Result<(VecDeque<DriverFeedback>, Option<MoverError>), DriverError> {
        self.fence = self
            .fence
            .checked_add(1)
            .ok_or(DriverError::CounterExhausted)?;
        self.fenced = true;
        // Drop ALL owned sockets before returning even if fresh cookie entropy fails.
        let mut first = None;
        let mut facts = Vec::new();
        for (&ring, mover) in &mut self.movers {
            self.path_health
                .entry(ring)
                .or_default()
                .on_network_suspended();
            if let Err(error) = mover.suspend_network()
                && first.is_none()
            {
                first = Some(error);
            }
            facts.extend(mover.take_session_events());
            if self.observe {
                collect_mover_observations(&mut self.events, ring, mover);
            }
        }
        let feedback = facts
            .into_iter()
            .filter(|fact| matches!(fact, MoverEvent::ValidatedSession { .. }))
            .filter_map(DriverFeedback::from_mover)
            .collect();
        Ok((feedback, first))
    }
    pub async fn start(&mut self) -> Result<CommandId, DriverError> {
        if !self.running {
            self.running = true;
            self.fenced = true;
        }
        self.command_boundary(Command::Start, true).await
    }
    pub(super) async fn configure_initial_ring(
        &mut self,
        ring: RingConfig,
        bind: std::net::SocketAddr,
    ) -> Result<(), DriverError> {
        self.wait_foreground().await?;
        if self.running || !self.movers.is_empty() {
            return Err(StepError::InvalidInput.into());
        }
        let mut mover = Self::prepare_mover(&ring, Some(bind))?;
        if self.observe {
            mover.enable_observations();
        }
        if self.activity.is_some() {
            mover.enable_activity();
        }
        if !self.durable_airplane {
            mover.reserve_bind()?;
        }
        let key = ring.key;
        self.core.configure_initial_ring(ring)?;
        self.movers.insert(key, mover);
        Ok(())
    }
    pub async fn stop(&mut self) -> Result<CommandId, DriverError> {
        self.running = false;
        self.suspend_network()?;
        self.command_boundary(Command::Stop, true).await
    }
    pub async fn set_airplane(&mut self, on: bool) -> Result<CommandId, DriverError> {
        self.suspend_network()?;
        if !on {
            self.running = true;
        }
        self.command_boundary(Command::Airplane(on), true).await
    }
    pub async fn add_seeds(
        &mut self,
        pointers: Vec<std::net::SocketAddr>,
    ) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::AddSeeds { pointers }, true)
            .await
    }
    pub async fn import_bundle(
        &mut self,
        bytes: Vec<u8>,
        author_fingerprint: [u8; 32],
    ) -> Result<CommandId, DriverError> {
        self.command_boundary(
            Command::ImportBundle {
                bytes,
                author_fingerprint,
            },
            true,
        )
        .await
    }
    pub async fn publish(
        &mut self,
        conv_id: [u8; 32],
        payload: Vec<u8>,
    ) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::PublishTo { conv_id, payload }, true)
            .await
    }

    pub async fn set_emission_policy(
        &mut self,
        conv_id: [u8; 32],
        policy: EmissionPolicy,
    ) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::SetEmissionPolicy { conv_id, policy }, true)
            .await
    }

    pub async fn flush_emission_queue(
        &mut self,
        conv_id: [u8; 32],
    ) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::FlushEmissionQueue { conv_id }, true)
            .await
    }

    /// Submit without waiting for the restore pull or the exact commit. Poll
    /// for the terminal result carrying the returned command ID.
    pub async fn publish_keyed(
        &mut self,
        conv_id: [u8; 32],
        key: u64,
        payload: Vec<u8>,
    ) -> Result<CommandId, DriverError> {
        self.command_boundary(
            Command::PublishKeyed {
                conv_id,
                key,
                payload,
            },
            false,
        )
        .await
    }

    pub(crate) async fn wait_for_publish(
        &mut self,
        command: CommandId,
        conv_id: [u8; 32],
        key: u64,
    ) -> Result<PublishOutcome, DriverError> {
        let mut searched = 0;
        let mut take = |events: &mut VecDeque<Output>| {
            let found = events.range(searched..).position(|output| {
                matches!(output, Output::Event(OwnedEvent {
                    command: Some(id),
                    event: NodeEvent::PublishCommitted { .. }
                        | NodeEvent::PublishRejected { .. }
                        | NodeEvent::PublishFull { .. },
                }) if *id == command)
            });
            if let Some(index) = found {
                events.remove(searched + index)
            } else {
                searched = events.len();
                None
            }
        };
        let output = match take(&mut self.events) {
            Some(output) => Some(output),
            None if !matches!(self.poll_state, PollState::Running) => {
                return Err(DriverError::PollStopped);
            }
            None => match self.drive_output(None, take).await {
                Ok(output) => output,
                Err(error) => {
                    // This call gets the fault. Normal polling can still drain
                    // every unrelated output, but cannot drive the failed node.
                    self.poll_state = PollState::Draining(DriverError::PollStopped);
                    return Err(error);
                }
            },
        };
        match output {
            Some(Output::Event(OwnedEvent {
                event:
                    NodeEvent::PublishCommitted {
                        conv_id: conversation,
                        key: committed_key,
                        entry_id,
                        position,
                    },
                ..
            })) if conversation == conv_id && committed_key == key => {
                Ok(PublishOutcome::Committed(PublicationResult {
                    entry_id,
                    position,
                }))
            }
            Some(Output::Event(OwnedEvent {
                event:
                    NodeEvent::PublishRejected {
                        conv_id: conversation,
                        rejection,
                    },
                ..
            })) if conversation == conv_id => Err(StepError::CommandRejected(rejection).into()),
            Some(Output::Event(OwnedEvent {
                event:
                    NodeEvent::PublishFull {
                        conv_id: conversation,
                    },
                ..
            })) if conversation == conv_id => Ok(PublishOutcome::Full),
            _ => Err(DriverError::PersistenceProtocol),
        }
    }

    /// Export only the public card and matching KEM public key.
    pub fn export_card(&self) -> Result<Option<String>, DriverError> {
        Ok(self.core.export_card()?)
    }

    pub fn export_compact_card(&self) -> Result<Option<String>, DriverError> {
        Ok(self.core.export_compact_card()?)
    }

    pub async fn send_knock(
        &mut self,
        card: String,
        terms: KnockTerms,
    ) -> Result<CommandId, DriverError> {
        self.request_knock(card, terms)
            .await
            .map(|(command, _)| command)
    }

    /// Return both the command and its durable local request, before placement.
    pub async fn request_knock(
        &mut self,
        card: String,
        terms: KnockTerms,
    ) -> Result<(CommandId, [u8; 32]), DriverError> {
        let id = self
            .command_boundary(Command::SendKnock { card, terms }, true)
            .await?;
        let index = self.events.iter().position(|event| matches!(
            event,
            Output::Event(OwnedEvent { command: Some(command), event: NodeEvent::KnockQueued { .. } })
                if *command == id
        )).ok_or(DriverError::PersistenceProtocol)?;
        match self.events.remove(index) {
            Some(Output::Event(OwnedEvent {
                event: NodeEvent::KnockQueued { request_id },
                ..
            })) => Ok((id, request_id)),
            _ => Err(DriverError::PersistenceProtocol),
        }
    }

    pub async fn cancel_knock(&mut self, request_id: [u8; 32]) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::CancelKnock { request_id }, true)
            .await
    }

    pub async fn accept_knock(&mut self, thread_id: [u8; 32]) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::AcceptKnock { thread_id }, true)
            .await
    }

    pub async fn list_knocks(&mut self) -> Result<Knocks, DriverError> {
        let id = self.command_boundary(Command::ListKnocks, true).await?;
        let index = self.events.iter().position(|event| matches!(
            event,
            Output::Event(OwnedEvent { command: Some(command), event: NodeEvent::Knocks(_) })
                if *command == id
        )).ok_or(DriverError::PersistenceProtocol)?;
        match self.events.remove(index) {
            Some(Output::Event(OwnedEvent {
                event: NodeEvent::Knocks(rows),
                ..
            })) => Ok(rows),
            _ => Err(DriverError::PersistenceProtocol),
        }
    }

    pub async fn list_conversations(&mut self) -> Result<Vec<ConversationInfo>, DriverError> {
        let id = self
            .command_boundary(Command::ListConversations, true)
            .await?;
        let index = self.events.iter().position(|event| matches!(event, Output::Event(OwnedEvent { command: Some(command), event: NodeEvent::Conversations(_) }) if *command == id)).ok_or(DriverError::PersistenceProtocol)?;
        match self.events.remove(index) {
            Some(Output::Event(OwnedEvent {
                event: NodeEvent::Conversations(rows),
                ..
            })) => Ok(rows),
            _ => Err(DriverError::PersistenceProtocol),
        }
    }

    pub async fn list_conversation_states(
        &mut self,
    ) -> Result<Vec<crate::ConversationState>, DriverError> {
        let id = self
            .command_boundary(Command::ListConversationStates, true)
            .await?;
        let index = self.events.iter().position(|output| matches!(
            output, Output::Event(OwnedEvent { command: Some(command), event: NodeEvent::ConversationStates(_) })
                if *command == id
        )).ok_or(DriverError::PersistenceProtocol)?;
        match self.events.remove(index) {
            Some(Output::Event(OwnedEvent {
                event: NodeEvent::ConversationStates(rows),
                ..
            })) => Ok(rows),
            _ => Err(DriverError::PersistenceProtocol),
        }
    }
    pub async fn acknowledge(&mut self, entry_id: [u8; 32]) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::Acknowledge { entry_id }, true)
            .await
    }

    pub async fn forget_conversation(
        &mut self,
        conv_id: [u8; 32],
    ) -> Result<CommandId, DriverError> {
        self.command_boundary(Command::ForgetConversation { conv_id }, true)
            .await
    }
    pub async fn status(&mut self) -> Result<NodeStatus, DriverError> {
        let id = self.command_boundary(Command::Status, true).await?;
        let index = self
            .events
            .iter()
            .position(|event| {
                matches!(event, Output::Event(OwnedEvent { command: Some(command), event: NodeEvent::Status { .. } }) if *command == id)
            })
            .ok_or(DriverError::PersistenceProtocol)?;
        let event = self
            .events
            .remove(index)
            .ok_or(DriverError::PersistenceProtocol)?;
        let Output::Event(OwnedEvent {
            event:
                NodeEvent::Status {
                    online,
                    airplane,
                    held_boxes,
                    open_foreground,
                },
            ..
        }) = event
        else {
            return Err(DriverError::PersistenceProtocol);
        };
        let peers = self
            .movers
            .keys()
            .filter_map(|ring| self.core.peer_for(*ring).map(|peer| (*ring, peer)))
            .collect();
        let bound = self
            .movers
            .iter()
            .filter_map(|(ring, mover)| mover.local_addr().map(|pointer| (*ring, pointer)))
            .collect();
        self.collect_state().await?;
        let distribution_centre_shelves = self.core.distribution_centre_shelf_count();
        Ok(NodeStatus {
            online,
            airplane,
            held_boxes,
            evicted_holdings: self.evicted_holdings,
            open_foreground,
            distribution_centre: distribution_centre_shelves != 0,
            distribution_centre_shelves,
            peers,
            bound,
        })
    }
    pub fn outbound_transfers(&self) -> usize {
        self.movers
            .values()
            .map(|mover| mover.outbound_transfers())
            .sum()
    }

    pub fn store_status(&self) -> Result<StoreStatus, DriverError> {
        let mut status = self.cut.status;
        if let Some(space) = &self.disk_space {
            status.available_bytes = Some(space.last_read.load(Ordering::Relaxed));
        }
        Ok(status)
    }

    /// Snapshot the current tables without issuing a core command, touching
    /// the event queue, or driving sockets or deadlines.
    pub fn session_slots(&self) -> Vec<(RingKey, SessionSlotsSnapshot)> {
        let now = self.clock.monotonic().0;
        let mut snapshots = self
            .movers
            .iter()
            .map(|(&ring, mover)| (ring, mover.session_slots(now)))
            .collect::<Vec<_>>();
        snapshots.sort_unstable_by_key(|(ring, _)| {
            (
                ring.connection.0,
                matches!(ring.family, AddressFamily::Ipv6),
            )
        });
        snapshots
    }
    #[cfg(test)]
    fn advance_calendar(&mut self) -> Result<(), DriverError> {
        self.service_calendar(true)
    }

    fn service_calendar(&mut self, begin: bool) -> Result<(), DriverError> {
        self.schedule_expiry(self.clock.sample()?);
        if self.store_busy() {
            return Ok(());
        }
        if begin && self.calendar_wave.is_none() && !self.calendar_sample_pending {
            self.calendar_sample_pending = true;
            self.input(Input::ClockAdvanced)?;
            if self.store_busy() {
                return Ok(());
            }
        }
        if std::mem::take(&mut self.calendar_sample_pending) {
            self.calendar_wave = Some(self.deadlines.due_tokens(self.clock.sample()?).into());
        }
        // Keep the original wave across a receipt. Newly armed scanner or
        // marker deadlines belong to another normal service turn, not the
        // post-timeout settlement of this wave.
        while let Some(deadline) = self.calendar_wave.as_mut().and_then(VecDeque::pop_front) {
            let clock = self.clock.sample()?;
            self.schedule_expiry(clock);
            if self.store_busy() {
                self.calendar_wave
                    .as_mut()
                    .expect("current wave")
                    .push_front(deadline);
                break;
            }
            if self
                .deadlines
                .entries
                .get(&deadline)
                .is_some_and(|&at| deadline_due(at, clock))
            {
                self.deadlines.cancel(deadline);
                self.step_at(
                    Input::Deadline(deadline),
                    CoreInput::Deadline(deadline),
                    clock,
                )
                .and_then(|effects| self.drive_effects(effects))?;
            }
            if self.store_busy() {
                break;
            }
        }
        if self.calendar_wave.as_ref().is_some_and(VecDeque::is_empty) {
            self.calendar_wave = None;
        }
        Ok(())
    }

    async fn handle_output(
        &mut self,
        ring: RingKey,
        before: Option<GenerationContext>,
        output: MoverOutput,
    ) -> Result<(), DriverError> {
        self.handle_output_at(ring, before, output, None).await
    }

    async fn handle_output_at(
        &mut self,
        ring: RingKey,
        before: Option<GenerationContext>,
        output: MoverOutput,
        ingress_clock: Option<ClockSample>,
    ) -> Result<(), DriverError> {
        let mut outputs = VecDeque::from([(ring, before, output)]);
        while let Some((
            ring,
            before,
            MoverOutput {
                mut datagrams,
                events,
            },
        )) = outputs.pop_front()
        {
            if let Some(activity) = &mut self.activity
                && let Some(mover) = self.movers.get_mut(&ring)
            {
                for reference in mover.take_served() {
                    activity.record(airgraph_core::events::ActivityFact::Sent(reference));
                }
            }
            if self.observe {
                self.events.extend(
                    datagrams
                        .iter()
                        .filter_map(|packet| {
                            datagram_observation("udp_prepared", before, packet.to, &packet.bytes)
                        })
                        .map(request_fact),
                );
            }
            for event in events {
                self.sync_helper_scopes(ingress_clock.unwrap_or(self.clock.sample()?))?;
                match event {
                    MoverEvent::ObservedPointer { context, pointer } => {
                        // Preserve the event's ORIGINAL generation; core alone
                        // decides whether it is current and orders the rejoin.
                        self.input_observed_pointer(context, pointer)?;
                    }
                    MoverEvent::Completion(completion) => {
                        if matches!(
                            completion.outcome,
                            NetworkOutcome::DirectUnreachable | NetworkOutcome::GaveUp
                        ) {
                            self.path_health
                                .entry(ring)
                                .or_default()
                                .on_request_failed_while_unavailable(self.clock.monotonic().0);
                        }
                        if self.skip_retired_request(completion.metadata, "network completion") {
                            continue;
                        }
                        if completion.outcome == airgraph_core::contract::NetworkOutcome::GaveUp
                            && self.movers.get(&ring).is_some_and(|mover| {
                                !mover.relay_ingress_present(completion.metadata)
                            })
                            && self.core.forget_closed_relay(completion.metadata)
                        {
                            continue;
                        }
                        self.input(Input::NetworkCompletion(completion))?
                    }
                    MoverEvent::ValidatedSession {
                        context,
                        peer,
                        session,
                    } => self.input_validated_session(context, peer, session)?,
                    MoverEvent::TransferAdmission(admission) => {
                        self.events.push_back(Output::TransferAdmission(admission));
                    }
                    MoverEvent::Network(envelope) => {
                        let metadata = envelope.metadata;
                        let work = self.retain_request_work(metadata);
                        if self.skip_retired_request(metadata, "ingress") {
                            continue;
                        }
                        if self.core.context_for(ring) != Some(metadata.request.context)
                            || !self.network_permitted()
                        {
                            continue;
                        }
                        if let Some(mover) = self.movers.get(&ring)
                            && mover.closed_result_dispatch(metadata)
                        {
                            continue;
                        }
                        if self.observe
                            && metadata.origin_validation == OriginValidation::ReturnRoutable
                        {
                            self.events
                                .push_back(Output::Observation(Trace::UdpReceived {
                                    token: metadata.request,
                                    from: metadata.origin.pointer,
                                }));
                        }
                        let committed = self.store_busy();
                        // Network events come only from the charged FIFO
                        // dispatch, which has already gated expiry and epoch.
                        let clock = ingress_clock.ok_or(DriverError::PersistenceProtocol)?;
                        let result = self
                            .step_ingress(envelope, clock)
                            .and_then(|effects| self.drive_effects(effects));
                        let accepted = match result {
                            Ok(()) => true,
                            Err(DriverError::Core(StepError::InvalidInput)) => false,
                            Err(error) => return Err(error),
                        };
                        if accepted && !committed && self.store_busy() {
                            if self.skip_retired_request(metadata, "park") {
                                continue;
                            }
                            let mover = self
                                .movers
                                .get_mut(&ring)
                                .ok_or(DriverError::PersistenceProtocol)?;
                            mover.hold_ingress_for_durable(metadata)?;
                            self.parked = Some((ring, metadata, work));
                            continue;
                        }
                        if self.skip_retired_request(metadata, "request completion") {
                            continue;
                        }
                        if let Some(mover) = self.movers.get_mut(&ring) {
                            let context = mover.active_context();
                            let now = self.clock.sample()?.monotonic.0;
                            match mover.finish_request(metadata, accepted, now) {
                                Ok(output) => outputs.push_back((ring, context, output)),
                                Err(MoverError::UnknownRequest | MoverError::Expired) => {}
                                Err(error) => return Err(error.into()),
                            }
                        }
                    }
                }
            }
            // A pointer/airplane/epoch transition during event handling retires
            // this output batch. Never send it stamped with the new owner.
            if self.network_permitted()
                && self.core.context_for(ring) == before
                && let Some(mover) = self.movers.get(&ring)
                && mover.local_addr().is_some()
            {
                let events = &mut self.events;
                let observe = self.observe;
                let health = self.path_health.entry(ring).or_default();
                let now = self.clock.monotonic().0;
                let mut recovered = false;
                datagrams.retain(|packet| mover.owns_prepared_datagram(packet));
                mover
                    .dispatch_poll(&datagrams, |result| {
                        recovered |=
                            record_datagram_sent(events, observe, before, result, health, now);
                    })
                    .await?;
                if recovered {
                    self.deferred.push_back(DeferredInput::PathRecovered(ring));
                }
            } else if self.observe {
                self.events.extend(
                    datagrams
                        .iter()
                        .filter_map(|packet| {
                            datagram_observation("udp_discarded", before, packet.to, &packet.bytes)
                        })
                        .map(request_fact),
                );
            }
        }
        Ok(())
    }
    async fn flush_movers(&mut self) -> Result<(), DriverError> {
        if !self.network_permitted() {
            return Ok(());
        }
        self.sync_network_and_drain()?;
        let clock = self.clock.sample()?;
        self.sync_helper_scopes(clock)?;
        let now = clock.monotonic.0;
        let rings = self.movers.keys().copied().collect::<Vec<_>>();
        for ring in rings {
            let mover = self
                .movers
                .get_mut(&ring)
                .ok_or(DriverError::PersistenceProtocol)?;
            let before = mover.active_context();
            if mover.local_addr().is_none() {
                continue;
            }
            let output = mover.tick(now);
            if self.observe {
                collect_mover_observations(&mut self.events, ring, mover);
            }
            self.handle_output(ring, before, output?).await?;
            self.dispatch_ingress(ring).await?;
        }
        Ok(())
    }

    async fn dispatch_ingress(&mut self, ring: RingKey) -> Result<(), DriverError> {
        loop {
            let clock = self.clock.sample()?;
            self.schedule_expiry(clock);
            let busy = self.store_busy();
            let expiry_blocked = self.expiry_owed.is_some() || self.ready_commit.is_some();
            let Some(mover) = self.movers.get_mut(&ring) else {
                return Ok(());
            };
            if expiry_blocked
                || (busy
                    && !mover.completed_get().is_some_and(|(metadata, _)| {
                        self.core.can_serve_committed_get(metadata, clock)
                    }))
            {
                return Ok(());
            }
            let before = mover.active_context();
            let now = clock.monotonic.0;
            let bound = mover.completed_request().map_or(0, |(metadata, bytes)| {
                self.core.request_reply_bytes(metadata, bytes)
            });
            match mover.dispatch_ingress(bound, now) {
                Ok(Some(output)) => {
                    #[cfg(test)]
                    if let Some(admitted) = self.ingress_admitted.take() {
                        admitted();
                    }
                    let result = self
                        .handle_output_at(ring, before, output, Some(clock))
                        .await;
                    if let Some(mover) = self.movers.get_mut(&ring) {
                        mover.finish_ingress_dispatch();
                    }
                    result?;
                }
                Ok(None) => return Ok(()),
                Err(error) if peer_rejection(&error) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
    fn ready_datagram(&mut self) -> Option<ReadyDatagram> {
        #[cfg(test)]
        if let Some(receive) = &mut self.receive_fixture {
            return receive();
        }
        #[cfg(test)]
        if let Some((ring, error)) = self.injected_datagram.take() {
            match DatagramRead::from_error(error) {
                Ok(Some(received)) => return Some((ring, Ok(received))),
                Err(error) => return Some((ring, Err(error))),
                Ok(None) => {}
            }
        }
        let count = self.movers.len();
        if count == 0 {
            return None;
        }
        let start = self.socket_cursor % count;
        for (offset, (ring, mover)) in self
            .movers
            .iter()
            .cycle()
            .skip(start)
            .take(count)
            .enumerate()
        {
            let result = match mover.try_datagram() {
                Ok(Some(received)) => Ok(received),
                Ok(None) => continue,
                Err(error) => Err(error),
            };
            self.socket_cursor = (start + offset + 1) % count;
            return Some((*ring, result));
        }
        None
    }
    async fn ingest_received(
        &mut self,
        ring: RingKey,
        received: Result<DatagramRead, MoverError>,
    ) -> Result<(), DriverError> {
        match received {
            Ok(DatagramRead::Received(bytes, observed)) => {
                if self.path_health.entry(ring).or_default().on_io_success() {
                    self.deferred.push_back(DeferredInput::PathRecovered(ring));
                }
                let clock = self.clock.sample()?;
                let mover = self
                    .movers
                    .get_mut(&ring)
                    .ok_or(DriverError::PersistenceProtocol)?;
                let before = mover.active_context();
                let ingested =
                    mover.ingest_ready(&bytes, observed, clock.wall.0.as_secs(), clock.monotonic.0);
                if self.observe {
                    collect_mover_observations(&mut self.events, ring, mover);
                }
                match ingested {
                    Ok(output) => {
                        self.handle_output(ring, before, output).await?;
                        self.dispatch_ingress(ring).await?;
                    }
                    Err(error) if peer_rejection(&error) => {
                        if self.observe
                            && let Some(fact) =
                                datagram_observation("inbound_rejected", before, observed, &bytes)
                        {
                            // Frame type is already identified on the sender's UDP rows.
                            self.events.push_back(request_fact(RequestObservation {
                                reason: mover_reason(&error),
                                ..fact
                            }));
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(DatagramRead::Warning(warning)) => {
                let health = self.path_health.entry(ring).or_default();
                if warning_visible(health, self.clock.monotonic().0, &warning) {
                    self.events.push_back(Output::PollWarning(warning));
                }
            }
            Err(MoverError::Limit) => {} // Oversized incoming datagram.
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
    /// Core events only. Use `poll_output` for poll warnings and observations.
    pub async fn poll_event(&mut self, wait: Duration) -> Result<Option<OwnedEvent>, DriverError> {
        let until = Instant::now().checked_add(wait).ok_or(DriverError::Clock)?;
        loop {
            match self
                .poll_output(until.saturating_duration_since(Instant::now()))
                .await?
            {
                Some(Output::Event(event)) => return Ok(Some(event)),
                Some(
                    Output::Observation(_) | Output::PollWarning(_) | Output::TransferAdmission(_),
                ) => continue,
                None => return Ok(None),
            }
        }
    }

    /// Return the FIFO head. A ready head can return before unrelated service;
    /// before another such return, a normal poll service turn must complete.
    pub async fn poll_output(&mut self, wait: Duration) -> Result<Option<Output>, DriverError> {
        self.poll_with(wait, Self::drive_poll).await
    }

    // Exactly one boundary owns the transition to fatal, irrespective of
    // which step (calendar/store/send/receive) returned the error.
    async fn poll_with(
        &mut self,
        wait: Duration,
        drive: impl AsyncFnOnce(&mut Self, Duration) -> Result<Option<Output>, DriverError>,
    ) -> Result<Option<Output>, DriverError> {
        match self.poll_state {
            PollState::Failed => return Err(DriverError::PollStopped),
            PollState::Draining(_) => {
                if let Some(output) = self.events.pop_front() {
                    return Ok(Some(output));
                }
                let PollState::Draining(error) =
                    std::mem::replace(&mut self.poll_state, PollState::Failed)
                else {
                    unreachable!()
                };
                return Err(error);
            }
            PollState::Running => {}
        }
        match drive(self, wait).await {
            Ok(output) => Ok(output),
            Err(error) => {
                if let Some(last) = self.events.iter().rposition(Output::keep_before_fatal) {
                    self.events.truncate(last + 1);
                    self.poll_state = PollState::Draining(error);
                    Ok(self.events.pop_front())
                } else {
                    self.poll_state = PollState::Failed;
                    Err(error)
                }
            }
        }
    }

    #[cfg(test)]
    async fn service_turn(&mut self, awakened: Option<ReadyDatagram>) -> Result<(), DriverError> {
        self.service_turn_inner(awakened, true, None, |_| None)
            .await?;
        Ok(())
    }

    async fn service_turn_inner(
        &mut self,
        awakened: Option<ReadyDatagram>,
        begin: bool,
        receive_until: Option<Instant>,
        mut take: impl FnMut(&mut VecDeque<Output>) -> Option<Output>,
    ) -> Result<Option<Output>, DriverError> {
        let receive_open = |received_count| {
            received_count < RECEIVE_TURN_CUT
                && begin
                && receive_until.is_none_or(|until| Instant::now() < until)
        };
        let mut receive_warnings = Vec::new();
        let result: Result<_, DriverError> = async {
            let mut received_count = 0usize;
            let mut foreground_reaped = self.settle_store().await?;
            if self.cleanup_error.is_some() {
                return Ok(None);
            }
            // An awakened datagram was already dequeued before the cut. A
            // settlement turn can apply it but cannot read another socket.
            let mut next = awakened.or_else(|| {
                receive_open(received_count)
                    .then(|| self.ready_datagram())
                    .flatten()
            });
            while let Some((ring, received)) = next {
                received_count += 1;
                match received {
                    Ok(DatagramRead::Warning(warning)) => {
                        let health = self.path_health.entry(ring).or_default();
                        if warning_visible(health, self.clock.monotonic().0, &warning) {
                            receive_warnings.push(Output::PollWarning(warning));
                        }
                    }
                    received => self.ingest_received(ring, received).await?,
                }
                if self.store_receipt_ready() {
                    foreground_reaped |= self.settle_store().await?;
                }
                if self.cleanup_error.is_some() {
                    return Ok(None);
                }
                // Yield a selectable output instead of waiting for sockets
                // to go idle. Do not run their deferred timers or pay the
                // normal turn debt while the receive phase is unfinished.
                if std::mem::take(&mut foreground_reaped)
                    && let Some(output) = take(&mut self.events)
                {
                    self.service_turn_owed = true;
                    return Ok(Some(output));
                }
                next = receive_open(received_count)
                    .then(|| self.ready_datagram())
                    .flatten();
            }
            // Flush even when ingress queued app output: this turn owns the
            // timer work deferred by ingest_ready.
            self.service_calendar(begin)?;
            self.flush_movers().await?;
            Ok(None)
        }
        .await;
        // Keep fresh socket advisories behind outputs from scheduled work,
        // and keep them available even if the turn hit a later fatal error.
        self.events.extend(receive_warnings);
        let output = result?;
        if output.is_some() || self.cleanup_error.is_some() {
            return Ok(output);
        }
        if begin {
            self.schedule_cleanup();
        }
        // Shared with the keyed wait: only a completed turn pays the debt.
        self.service_turn_owed = false;
        Ok(None)
    }

    async fn drive_poll(&mut self, wait: Duration) -> Result<Option<Output>, DriverError> {
        let until = Instant::now().checked_add(wait).ok_or(DriverError::Clock)?;
        if !self.service_turn_owed
            && let Some(head) = self.events.pop_front()
        {
            self.service_turn_owed = true;
            return Ok(Some(head));
        }
        self.drive_output(Some(until), VecDeque::pop_front).await
    }

    // Without a caller deadline, only the mover/calendar and socket readiness
    // wake the service. Unselected outputs stay in their original order.
    async fn drive_output(
        &mut self,
        until: Option<Instant>,
        mut take: impl FnMut(&mut VecDeque<Output>) -> Option<Output>,
    ) -> Result<Option<Output>, DriverError> {
        let mut awakened = None;
        let mut first = true;
        loop {
            let within_window = until.is_none_or(|deadline| Instant::now() < deadline);
            // A zero-wait poll still gets its first receive/calendar/mover
            // turn. Later turns can only settle the work already admitted.
            let begin = first || within_window;
            let receive_until = if first && !within_window { None } else { until };
            first = false;
            if let Some(output) = self
                .service_turn_inner(awakened.take(), begin, receive_until, &mut take)
                .await?
            {
                return Ok(Some(output));
            }
            if let Some(event) = take(&mut self.events) {
                return Ok(Some(event));
            }
            let remaining = until.map(|until| until.saturating_duration_since(Instant::now()));
            if remaining == Some(Duration::ZERO) || self.cleanup_error.is_some() {
                if self.foreground.is_some() || self.cleanup_reply.is_some() {
                    poll_fn(|cx| {
                        poll_store_ready(&mut self.foreground, &mut self.cleanup_reply, cx)
                    })
                    .await;
                } else if !self.store_busy()
                    && self.cleanup_error.is_none()
                    && self.deferred.is_empty()
                    && self.finished_ingress.is_empty()
                    && self.calendar_wave.is_none()
                    && !self.calendar_sample_pending
                {
                    return Ok(None);
                }
                continue;
            }
            let clock = self.clock.sample()?;
            self.schedule_expiry(clock);
            let deadline = (!self.store_busy())
                .then(|| self.deadlines.next_wait(clock))
                .flatten();
            let expiry = self
                .cut
                .expiry
                .filter(|_| !self.expiry_due(clock))
                .map(|at| Duration::from_secs(at).saturating_sub(clock.wall.0));
            let sleep = remaining
                .filter(|duration| !duration.is_zero())
                .into_iter()
                .chain(deadline)
                .chain(expiry)
                .chain(self.path_health.values().filter_map(|health| {
                    self.network_permitted()
                        .then(|| health.next_deadline(clock.monotonic.0))
                        .flatten()
                        .map(|at| at.saturating_sub(clock.monotonic.0))
                }))
                .chain(self.movers.values().filter_map(|mover| {
                    mover
                        .next_deadline(clock.monotonic.0)
                        .map(|at| at.saturating_sub(clock.monotonic.0))
                }))
                .min();
            let received = tokio::select! {
                received=receive_any(&self.movers,self.socket_cursor,until)=>Some(received),
                _=wait_for_deadline(sleep)=>None,
                _=poll_fn(|cx| poll_store_ready(&mut self.foreground, &mut self.cleanup_reply, cx))=>None,
            };
            if let Some((cursor, datagram)) = received {
                self.socket_cursor = cursor;
                awakened = Some(datagram);
            }
        }
    }
}

fn poll_store_ready(
    foreground: &mut Option<(ForegroundJob, StoreReply<ForegroundResult>)>,
    cleanup: &mut Option<StoreReply<Result<CleanupResult, DriverError>>>,
    cx: &mut std::task::Context<'_>,
) -> Poll<()> {
    if let Some((_, reply)) = foreground.as_mut()
        && reply.poll_ready(cx).is_ready()
    {
        return Poll::Ready(());
    }
    if let Some(reply) = cleanup.as_mut()
        && reply.poll_ready(cx).is_ready()
    {
        return Poll::Ready(());
    }
    Poll::Pending
}

async fn wait_for_deadline(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => pending().await,
    }
}

async fn receive_any(
    movers: &HashMap<RingKey, UdpMover>,
    start: usize,
    until: Option<Instant>,
) -> (usize, ReadyDatagram) {
    poll_fn(|cx| {
        if until.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Pending;
        }
        let count = movers.len();
        if count == 0 {
            return Poll::Pending;
        }
        let start = start % count;
        for (offset, (ring, mover)) in movers.iter().cycle().skip(start).take(count).enumerate() {
            if let Poll::Ready(result) = mover.poll_datagram(cx) {
                return Poll::Ready(((start + offset + 1) % count, (*ring, result)));
            }
        }
        Poll::Pending
    })
    .await
}

fn request_fact(fact: RequestObservation) -> Output {
    Output::Observation(Trace::Request(fact))
}

fn collect_mover_observations(events: &mut VecDeque<Output>, ring: RingKey, mover: &mut UdpMover) {
    events.extend(mover.take_observations().into_iter().map(request_fact));
    if let Some(snapshot) = mover.take_slot_refusal_snapshot() {
        events.push_back(Output::Observation(Trace::SessionSlots { ring, snapshot }));
    }
}

fn warning_visible(health: &mut PathHealth, now: Duration, warning: &SocketError) -> bool {
    crate::udp::classify_socket_fault(warning.operation, &warning.error)
        != FaultClass::PathUnavailable
        || health.on_path_fault(now, &warning.error).emit_warning
}

fn record_datagram_sent(
    events: &mut VecDeque<Output>,
    observe: bool,
    before: Option<GenerationContext>,
    result: DatagramSent<'_>,
    health: &mut PathHealth,
    now: Duration,
) -> bool {
    if observe {
        let (stage, datagram, os_error) = match &result {
            DatagramSent::Sent(datagram) => ("udp_sent", datagram, None),
            DatagramSent::Warning(datagram, error) => {
                ("udp_warning", datagram, error.error.raw_os_error())
            }
            DatagramSent::Failed(datagram, error) => {
                ("udp_failed", datagram, error.error.raw_os_error())
            }
        };
        if let Some(mut fact) = datagram_observation(stage, before, datagram.to, &datagram.bytes) {
            fact.os_error = os_error;
            events.push_back(request_fact(fact));
        }
    }
    let recovered = matches!(&result, DatagramSent::Sent(_)) && health.on_io_success();
    match result {
        DatagramSent::Sent(datagram) if observe => {
            events.extend(sent_trace(datagram).map(Output::Observation))
        }
        DatagramSent::Sent(_) => {}
        DatagramSent::Warning(_, warning) => {
            if warning_visible(health, now, &warning) {
                events.push_back(Output::PollWarning(warning));
            }
        }
        DatagramSent::Failed(_, _) => {}
    }
    recovered
}

fn skip_retired_request(
    mover: Option<&UdpMover>,
    counter: &mut u64,
    metadata: NetworkMetadata,
    operation: &str,
) -> bool {
    if !mover.is_some_and(|mover| mover.request_was_retired(metadata)) {
        return false;
    }
    *counter = counter.saturating_add(1);
    eprintln!(
        "airgraph: skipped {operation} for a generation-retired request (generation {}, retired_request_ops={counter})",
        metadata.request.context.generation.0
    );
    true
}

fn peer_rejection(error: &MoverError) -> bool {
    !matches!(
        error,
        MoverError::Socket(_) | MoverError::Offline | MoverError::Exhausted
    )
}

fn enqueue_not_sent(error: &MoverError) -> bool {
    match error {
        MoverError::UnknownRequest
        | MoverError::Expired
        | MoverError::Unvalidated
        | MoverError::WrongPeer
        | MoverError::Conflict => true,
        MoverError::Socket(_)
        | MoverError::Wire(_)
        | MoverError::Crypto(_)
        | MoverError::Replay
        | MoverError::Limit
        | MoverError::Exhausted
        | MoverError::Offline
        | MoverError::InvalidState => false,
    }
}

fn persistence_failure(error: &DriverError) -> PersistenceFailure {
    match error {
        DriverError::UnsupportedStoreSchema => PersistenceFailure::UnsupportedVersion,
        DriverError::Store(error) => match error.kind() {
            ErrorKind::Corrupt => PersistenceFailure::Corrupt,
            ErrorKind::UnsupportedVersion => PersistenceFailure::UnsupportedVersion,
            _ => PersistenceFailure::Io,
        },
        _ => PersistenceFailure::Corrupt,
    }
}

/// Restart consumes neither a fixture nor regenerated bytes: reopen the exact
/// current store. Explicit Start is still required after this no-bind open.
pub fn restart_node(mut options: OpenOptions) -> Result<Node, DriverError> {
    options.create = false;
    Node::open(options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use airgraph_store::{Boundary, CutPoint, Operation};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    mod drain_frames;
    mod fifo_poll;
    mod group_intent;
    mod path_recovery;
    mod processing_custody;
    mod receive_order;
    mod recognition_reopen;
    mod relay_succession;
    mod retired_handle;
    mod review_corrections;
    mod session_retirement;
    mod stack_depth;
    mod store_worker;

    #[test]
    fn mover_preparation_shares_socket_family_and_pointer_port_validation() {
        let ring = RingConfig {
            key: context(0).ring,
            pointer: "127.0.0.1:1700".parse().unwrap(),
            seeds: Vec::new(),
        };
        assert!(Node::prepare_mover(&ring, Some("0.0.0.0:1700".parse().unwrap())).is_ok());
        for bind in ["[::]:1700", "0.0.0.0:1701"] {
            assert!(matches!(
                Node::prepare_mover(&ring, Some(bind.parse().unwrap())),
                Err(DriverError::Core(StepError::InvalidInput))
            ));
        }
    }

    #[test]
    fn send_enqueue_classifier_only_recovers_request_and_route_disagreements() {
        use crate::udp::SocketOperation;

        let not_sent = [
            MoverError::UnknownRequest,
            MoverError::Expired,
            MoverError::Unvalidated,
            MoverError::WrongPeer,
            MoverError::Conflict,
        ];
        let fatal = [
            MoverError::Socket(SocketError {
                operation: SocketOperation::Send,
                error: std::io::ErrorKind::PermissionDenied.into(),
            }),
            MoverError::Wire(airgraph_wire::WireError::Truncated),
            MoverError::Crypto(airgraph_crypto::CryptoError::Entropy),
            MoverError::Replay,
            MoverError::Limit,
            MoverError::Exhausted,
            MoverError::Offline,
            MoverError::InvalidState,
        ];
        for error in not_sent {
            assert!(enqueue_not_sent(&error), "{error:?}");
        }
        for error in fatal {
            assert!(!enqueue_not_sent(&error), "{error:?}");
        }
    }

    // Inspect the image of the already-open store after the Census retry test
    // stops. This is not the startup route and does not reopen the locked store.
    fn load_retained_boxes(
        store: &FileStore,
        snapshot: &mut Snapshot,
        now: WallTime,
    ) -> Result<bool, DriverError> {
        let mut by_body = BTreeMap::<_, Vec<_>>::new();
        for file in store.box_files()? {
            by_body.entry(file.body).or_default().push(file);
        }
        let trials = census_trials(snapshot, now);
        let mut verdicts = BTreeMap::new();
        for (hash, refs) in by_body {
            let answers = verify_open_body(
                store.read_box_body(hash)?,
                &refs,
                now,
                &trials,
                Some(snapshot),
            );
            verdicts.extend(refs.iter().map(|file| file.key).zip(answers));
        }
        apply_open_box_verdicts(store, snapshot, now, verdicts)
    }

    fn limits() -> StoreLimits {
        StoreLimits {
            max_state_bytes: 1024 * 1024,
        }
    }
    fn state(transaction: u64) -> VersionedBytes {
        let snapshot = Snapshot {
            transaction: TransactionId(transaction),
            ..Snapshot::default()
        };
        snapshot.encode(ByteLimit(1024 * 1024)).unwrap()
    }
    fn author_intent(conversation: u8) -> airgraph_core::recovery::AuthorIntent {
        airgraph_core::recovery::AuthorIntent {
            conv_id: [conversation; 32],
            stream_index: [5; 16],
            position: airgraph_core::stream::Position {
                epoch: 10,
                counter: 0,
            },
            digest: [6; 32],
            count: 1,
        }
    }
    fn storage(path: &std::path::Path) -> Durability {
        let store = FileStore::open_exclusive(path, OpenMode::Create(to_store(state(0))), limits())
            .unwrap();
        let recovery = store.recover_metadata().unwrap();
        Durability::open(store, &Snapshot::default(), &recovery).unwrap()
    }

    #[test]
    fn group_commit_piece_evidence_pins_same_checkpoint_body_and_records_missing_hash() {
        use airgraph_wire::schema::{FragHeader, Piece};
        let root = tempfile::tempdir().unwrap();
        let mut storage = storage(&root.path().join("node"));
        storage.archive = true;
        let mut snapshot = Snapshot {
            transaction: TransactionId(1),
            ..Snapshot::default()
        };
        let boxed = airgraph_core::census::make_heartbeat(0, 1, &mut OsEntropy).unwrap();
        let body = boxed.body_hash();
        let missing = [53; 32];
        let mut piece = Piece {
            frag: FragHeader {
                blob_ref: [51; 32],
                index: 0,
                count: 1,
                kind: 0,
            },
            payload: vec![1],
            piece_sig: [0; 64],
        };
        snapshot
            .piece_history
            .observe([50; 32], [55; 32], 1, &piece, missing, |_| true)
            .unwrap();
        piece.payload[0] = 2;
        snapshot
            .piece_history
            .observe([50; 32], [56; 32], 2, &piece, body, |_| true)
            .unwrap();
        let exact = boxed.bytes().to_vec();
        // No Fork upload: the fork must find the verified tenant body planned
        // by this same checkpoint, not misclassify it as missing on disk.
        snapshot
            .held
            .push((boxed.placement(), boxed, WallTime(Duration::from_secs(10))));
        let done = storage
            .execute_operation(
                snapshot.transaction,
                PersistOperation::Replace {
                    state: snapshot.encode(ByteLimit(1024 * 1024)).unwrap(),
                },
                0,
            )
            .unwrap();
        assert!(storage.finish_durable(&done));
        let restored = recover_reference_snapshot(&storage.store, ByteLimit(8192)).unwrap();
        assert_eq!(restored.fork_body_references(), [body].into());
        assert!(
            restored
                .piece_history
                .evidence_bodies()
                .any(|record| record == (missing, false))
        );
        assert_eq!(storage.store.usage().unwrap().body_count, 1);
        assert_eq!(storage.store.usage().unwrap().reference_count, 2);
        assert_eq!(storage.store.read_box_body(body).unwrap(), exact);
        storage
            .store
            .expire_boxes(10 + airgraph_core::clock::TENANT_TTL.as_secs())
            .unwrap();
        let fork = storage.store.box_files().unwrap().next().unwrap();
        assert_eq!(fork.header.role, BoxRole::Fork);
        assert_eq!(storage.store.read_box(fork.key).unwrap(), exact);
        prune_evidence_references(&mut storage.store, &Snapshot::default()).unwrap();
        assert_eq!(storage.store.usage().unwrap().body_count, 0);
    }
    fn context(generation: u64) -> GenerationContext {
        GenerationContext {
            ring: RingKey {
                connection: ConnectionId(1),
                family: AddressFamily::Ipv4,
            },
            generation: Generation(generation),
        }
    }

    fn network_node(path: PathBuf, ring: RingConfig) -> Node {
        Node::open(network_options(path, ring)).unwrap()
    }

    fn network_options(path: PathBuf, ring: RingConfig) -> OpenOptions {
        OpenOptions {
            path,
            create: true,
            core: NodeConfig {
                rings: vec![ring],
                levers: ReaderLevers {
                    ask_while_discovering: true,
                    withhold: false,
                },
                read_depth: 4,
                minimum_depth: 4,
                distribution_centre: false,
                tenant_capacity: 1024 * 1024,
                deposit_capacity: 1024 * 1024,
                registration_capacity: 1024,
                state_limit: ByteLimit(1024 * 1024),
                max_derive_ahead_epochs: 128,
                max_counter_trials: 1024,
                prekey_policy: None,
            },
            store_limits: limits(),
        }
    }

    fn make_join_due(node: &mut Node, ring: RingKey) {
        let current = node.core.context_for(ring).unwrap();
        let token = *node
            .deadlines
            .entries
            .keys()
            .find(|token| token.scope == DeadlineScope::Ring(current))
            .unwrap();
        // Trigger the real join ask without a wall clock wait or any datagrams.
        node.deadlines.arm(Deadline {
            token,
            at: DeadlineAt::Monotonic(MonotonicTime(Duration::ZERO)),
        });
    }

    async fn request_path_nodes(
        trace: bool,
    ) -> (tempfile::TempDir, Node, UdpMover, GenerationContext, Peer) {
        let root = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = socket.local_addr().unwrap();
        drop(socket);
        let mut peer = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let remote = Peer {
            id: [0x43; 32],
            pointer: peer.start().unwrap(),
        };
        let mut node = network_node(
            root.path().join("trace"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![],
            },
        );
        node.start().await.unwrap();
        let ctx = node.core.context_for(ring).unwrap();
        peer.activate(ctx, remote.id).unwrap();
        node.events.clear();
        if trace {
            node.enable_observations();
        }
        (root, node, peer, ctx, remote)
    }

    fn request_path_queue(
        node: &mut Node,
        ctx: GenerationContext,
        remote: Peer,
    ) -> Option<Box<NetworkCompletion>> {
        use airgraph_wire::schema::Verb;
        let bytes = Verb::Ping.encode().unwrap();
        let length = bytes.len();
        node.queue_send(
            NetworkEnvelope {
                metadata: NetworkMetadata {
                    request: RequestToken {
                        context: ctx,
                        id: RequestId([0x32; 32]),
                    },
                    origin: node.core.peer_for(ctx.ring).unwrap(),
                    recipient: remote,
                    path: NetworkPath::Direct,
                    origin_validation: OriginValidation::Unvalidated,
                    reverse_path: None,
                },
                body: BoundedBytes::new(bytes, ByteLimit(length)).unwrap(),
            },
            Producer::MoverApi,
        )
        .unwrap()
    }

    fn request_path_facts(node: &Node) -> Vec<RequestObservation> {
        node.events
            .iter()
            .filter_map(|output| match output {
                Output::Observation(Trace::Request(fact)) => Some(*fact),
                _ => None,
            })
            .collect()
    }

    fn install_receive_cut_fixture(node: &mut Node, ring: RingKey) -> Arc<AtomicUsize> {
        let reads = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reads);
        let mut ready = 0..65;
        // Keep one datagram ready past the cut. The finite backlog lets the
        // unbounded implementation return so the regression fails cleanly.
        node.receive_fixture = Some(Box::new(move || {
            ready.next().map(|_| {
                count.fetch_add(1, Ordering::Relaxed);
                (ring, Err(MoverError::Limit))
            })
        }));
        reads
    }

    #[tokio::test(flavor = "current_thread")]
    async fn receive_cut_zero_wait_runs_calendar_and_mover_before_next_datagram() {
        use airgraph_wire::mover_frame::{FrameKind, decode_frame};

        let (_root, mut node, peer, ctx, remote) = request_path_nodes(false).await;
        make_join_due(&mut node, ctx.ring);
        assert!(request_path_queue(&mut node, ctx, remote).is_none());
        let reads = install_receive_cut_fixture(&mut node, ctx.ring);

        let output = node.poll_output(Duration::ZERO).await.unwrap();
        assert_eq!(reads.load(Ordering::Relaxed), 64);
        assert!(matches!(
            output,
            Some(Output::Event(OwnedEvent {
                event: NodeEvent::LocalReady { ring, .. },
                ..
            })) if ring == ctx.ring
        ));
        let (packet, _) = tokio::time::timeout(Duration::from_secs(5), peer.receive_datagram())
            .await
            .expect("mover tick must send the pending hello")
            .unwrap();
        assert_eq!(decode_frame(&packet).unwrap().kind, FrameKind::Hello);
        assert!(!node.service_turn_owed);

        let settled = node.poll_output(Duration::ZERO).await.unwrap().unwrap();
        assert!(matches!(
            settled,
            Output::Event(OwnedEvent {
                event: NodeEvent::NoContact,
                ..
            })
        ));
        assert_eq!(reads.load(Ordering::Relaxed), 64);
        assert!(node.service_turn_owed);

        let next = node.poll_output(Duration::ZERO).await.unwrap();
        assert!(next.is_none());
        assert_eq!(reads.load(Ordering::Relaxed), 65);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn receive_cut_keyed_wait_yields_with_a_datagram_and_receipt_outstanding() {
        use std::future::Future;

        let root = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let mut options = recognition_reopen::history_options(&root.path().join("node"), &[ring]);
        options.create = true;
        let mut node = Node::open_with_wall_clock(
            options,
            STORE_MEASURING_LINE,
            Arc::new(AtomicU64::new(1000)),
        )
        .unwrap();
        let unrelated = node.command(Command::Status).unwrap();
        let mut held = store_worker::HeldImage::on(&node);
        node.running = true;
        node.command(Command::Start).unwrap();
        (&mut held.entered).await.unwrap();
        let conv = [33; 32];
        let command = node
            .command(Command::PublishKeyed {
                conv_id: conv,
                key: 7,
                payload: b"missing conversation".to_vec(),
            })
            .unwrap();
        let reads = install_receive_cut_fixture(&mut node, ring);
        let read_before_receipt = {
            let mut publishing = std::pin::pin!(node.wait_for_publish(command, conv, 7));
            poll_fn(|cx| {
                assert!(publishing.as_mut().poll(cx).is_pending());
                Poll::Ready(reads.load(Ordering::Relaxed))
            })
            .await
        };
        held.observed.send(()).unwrap();
        assert!(held.join());
        assert_eq!(read_before_receipt, 64);

        assert!(matches!(
            node.wait_for_publish(command, conv, 7).await,
            Err(DriverError::Core(StepError::CommandRejected(
                CommandRejection::MissingKnowledge
            )))
        ));
        assert!(matches!(
            node.events.front(),
            Some(Output::Event(OwnedEvent { command: Some(id), .. })) if *id == unrelated
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_slots_reads_live_reservations_without_driving_the_node() {
        use crate::udp::SessionSlotState;
        use airgraph_wire::mover_frame::decode_frame;

        let (_root, mut node, peer, ctx, remote) = request_path_nodes(true).await;
        assert!(request_path_queue(&mut node, ctx, remote).is_none());
        let before_events = node.events.len();
        let before_step = node.step_sequence;
        let deadlines = node.deadlines.entries.clone();
        let snapshots = node.session_slots();
        assert_eq!(snapshots.len(), 1);
        let (ring, snapshot) = &snapshots[0];
        assert_eq!(*ring, ctx.ring);
        assert_eq!(snapshot.context, Some(ctx));
        assert_eq!(snapshot.slots.len(), 1);
        let slot = snapshot.slots[0];
        assert_eq!(slot.pointer, remote.pointer);
        assert_eq!(slot.state, SessionSlotState::Hello);
        let second = node.session_slots()[0].1.slots[0];
        assert_eq!(second.id, slot.id);
        assert_eq!(second.state, slot.state);
        assert!(second.age >= slot.age);
        assert_eq!(node.step_sequence, before_step);
        assert_eq!(node.events.len(), before_events);
        assert_eq!(node.deadlines.entries, deadlines);
        assert!(peer.try_datagram().unwrap().is_none());

        node.flush_movers().await.unwrap();
        let (packet, _) = peer.receive_datagram().await.unwrap();
        assert_eq!(decode_frame(&packet).unwrap().session, slot.id);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_path_driver_orders_handoff_handshake_open_first_part_and_completion() {
        use airgraph_wire::mover_frame::{FrameKind, decode_frame};
        for trace in [false, true] {
            let (_root, mut node, mut peer, ctx, remote) = request_path_nodes(trace).await;
            assert!(request_path_queue(&mut node, ctx, remote).is_none());
            let mut packets = vec![];
            node.service_turn(None).await.unwrap();
            for expected in [
                FrameKind::Hello,
                FrameKind::Confirm,
                FrameKind::RequestOpen,
                FrameKind::RequestPart,
            ] {
                // Socket receives only exact packets previously sent by handle_output.
                let (bytes, observed) = peer.receive_datagram().await.unwrap();
                let frame = decode_frame(&bytes).unwrap();
                packets.push(frame.kind);
                assert_eq!(frame.kind, expected);
                let now = node.clock.sample().unwrap();
                let mut output = peer
                    .ingest(&bytes, observed, now.wall.0.as_secs(), now.monotonic.0)
                    .unwrap();
                for event in output.events {
                    if let MoverEvent::Network(envelope) = event {
                        output.datagrams.extend(
                            peer.finish_request(envelope.metadata, true, now.monotonic.0)
                                .unwrap()
                                .datagrams,
                        );
                    }
                }
                peer.dispatch(&output.datagrams).await.unwrap();
                node.service_turn(None).await.unwrap();
            }
            assert_eq!(
                packets,
                [
                    FrameKind::Hello,
                    FrameKind::Confirm,
                    FrameKind::RequestOpen,
                    FrameKind::RequestPart
                ]
            );
            let facts = request_path_facts(&node);
            if !trace {
                assert!(facts.is_empty());
                continue;
            }
            let find = |stage, reason| {
                facts
                    .iter()
                    .position(|fact| fact.stage == stage && fact.reason == reason)
                    .unwrap_or_else(|| panic!("missing {stage}/{reason}: {facts:?}"))
            };
            let expected = [
                ("driver_handoff", "queue_effect"),
                ("mover_queued", "handshake_pending"),
                ("handshake_attempt", "hello"),
                ("udp_prepared", "hello"),
                ("udp_sent", "hello"),
                ("udp_prepared", "confirm"),
                ("udp_sent", "confirm"),
                ("session_established", "ready"),
                ("transfer_reserved", "session_available"),
                ("udp_prepared", "open"),
                ("udp_sent", "open"),
                ("remote_admitted", "message_admitted"),
                ("udp_prepared", "first_part"),
                ("udp_sent", "first_part"),
                ("completion", "final_delivered"),
            ];
            assert!(
                expected
                    .map(|(stage, reason)| find(stage, reason))
                    .windows(2)
                    .all(|i| i[0] < i[1])
            );
            let session = facts[find("session_established", "ready")].session;
            assert!(session.is_some());
            for (stage, reason) in &expected[8..14] {
                let fact = facts[find(stage, reason)];
                assert_eq!(
                    (fact.token, fact.session, fact.round),
                    (Some([0x32; 32]), session, Some(0))
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_path_driver_orders_capacity_refusal_and_unanswered_handshake() {
        let (_root, mut node, _silent, ctx, remote) = request_path_nodes(true).await;
        node.movers
            .get_mut(&ctx.ring)
            .unwrap()
            .fill_queue_byte_budget_for_test();
        let completion = request_path_queue(&mut node, ctx, remote).unwrap();
        node.input(Input::NetworkCompletion(*completion)).unwrap();
        let facts = request_path_facts(&node);
        assert_eq!(
            facts
                .iter()
                .map(|fact| (fact.stage, fact.reason))
                .collect::<Vec<_>>(),
            [
                ("driver_handoff", "queue_effect"),
                ("mover_refused", "queue_bytes"),
                ("completion", "gave_up"),
            ]
        );
        assert!(facts.iter().all(|fact| fact.token == Some([0x32; 32])));
        assert_eq!(facts[1].occupied, facts[1].bound);

        let (_root, mut node, _silent, ctx, remote) = request_path_nodes(true).await;
        assert!(request_path_queue(&mut node, ctx, remote).is_none());
        let attempts = u64::from(airgraph_wire::v0::MOVER_RETRIES) + 1;
        for tick in 0..=attempts {
            let mover = node.movers.get_mut(&ctx.ring).unwrap();
            let output = mover.tick(Duration::from_secs(10 * (tick + 1))).unwrap();
            collect_mover_observations(&mut node.events, ctx.ring, mover);
            node.handle_output(ctx.ring, Some(ctx), output)
                .await
                .unwrap();
        }
        let facts = request_path_facts(&node);
        let prefix = [
            ("driver_handoff", "queue_effect"),
            ("mover_queued", "handshake_pending"),
        ];
        let attempt = [
            ("handshake_attempt", "hello"),
            ("udp_prepared", "hello"),
            ("udp_sent", "hello"),
        ];
        let suffix = [
            ("handshake_expired", "retries"),
            ("mover_retired", "handshake_expired"),
            ("completion", "direct_unreachable"),
        ];
        let expected = prefix
            .into_iter()
            .chain(attempt.repeat(attempts as usize))
            .chain(suffix)
            .collect::<Vec<_>>();
        assert_eq!(
            facts
                .iter()
                .map(|fact| (fact.stage, fact.reason))
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(facts[1].session, facts[facts.len() - 2].session);
        assert_eq!(facts[facts.len() - 1].token, Some([0x32; 32]));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn transfer_admission_keeps_effect_order_and_real_failure_without_trace() {
        use crate::{
            provenance::AdmissionOutcome,
            udp::tests::{response, seed_reply_test},
        };
        use airgraph_wire::schema::Response;

        let root = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = socket.local_addr().unwrap();
        drop(socket);
        let mut node = network_node(
            root.path().join("node"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![],
            },
        );
        node.start().await.unwrap();
        node.events.clear();
        let now = node.clock.sample().unwrap().monotonic.0;
        let (ask, _) = seed_reply_test(node.movers.get_mut(&ring).unwrap(), now);

        let first_id = CommandId(70);
        let next_id = CommandId(71);
        let mut first = node
            .step(Command::Status.encode(first_id).unwrap())
            .unwrap();
        let first_step = first.step;
        let send = |body| Effect::Send(Box::new(response(ask, body)));
        let original_index = first.effects.len();
        first.effects.push(send(Response::Pong));
        node.drive_effects(first).unwrap();

        let mut next = node.step(Command::Status.encode(next_id).unwrap()).unwrap();
        let next_step = next.step;
        next.effects
            .splice(0..0, [send(Response::Pong), send(Response::Accepted)]);
        node.drive_effects(next).unwrap();
        assert!(!node.observe);
        assert!(
            matches!(node.poll_output(Duration::ZERO).await.unwrap(), Some(Output::Event(OwnedEvent {command: Some(id), ..})) if id == first_id)
        );

        // A later real failure does not erase already queued diagnostics.
        let mut result = node
            .poll_with(Duration::ZERO, async |_, _| {
                Err(DriverError::Mover(MoverError::WrongPeer))
            })
            .await
            .unwrap();
        for (effect, outcome) in [AdmissionOutcome::Duplicate, AdmissionOutcome::Conflict]
            .into_iter()
            .enumerate()
        {
            let Some(Output::TransferAdmission(fact)) = result else {
                panic!("expected admission before fatal error")
            };
            assert_eq!(fact.outcome, outcome);
            assert_eq!(
                fact.original.producer,
                Producer::Core {
                    input: CoreInput::Command(first_id),
                    step: first_step,
                    effect: original_index
                }
            );
            assert_eq!(
                fact.competing.producer,
                Producer::Core {
                    input: CoreInput::Command(next_id),
                    step: next_step,
                    effect
                }
            );
            let detail = fact.to_string();
            assert!(
                detail.contains("original {input=Command")
                    && detail.contains("competing {input=Command")
            );
            assert!(detail.contains("verb=PONG") && detail.contains("length="));
            if outcome == AdmissionOutcome::Duplicate {
                result = node.poll_output(Duration::ZERO).await.unwrap();
            } else {
                break;
            }
        }
        assert!(matches!(
            node.poll_output(Duration::ZERO).await,
            Err(DriverError::Mover(MoverError::WrongPeer))
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn outgoing_capacity_does_not_abort_poll() {
        let directory = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = socket.local_addr().unwrap();
        drop(socket);
        let mut node = network_node(
            directory.path().join("node"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec!["127.0.0.2:19000".parse().unwrap()],
            },
        );
        node.start().await.unwrap();
        make_join_due(&mut node, ring);
        node.movers
            .get_mut(&ring)
            .unwrap()
            .fill_queue_byte_budget_for_test();

        let ready = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
        assert!(matches!(ready.event, NodeEvent::LocalReady { ring: key, .. } if key == ring));
        let settled = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
        assert_eq!(settled.event, NodeEvent::NoContact);
        assert!(node.poll_event(Duration::ZERO).await.unwrap().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn repeated_path_faults_emit_one_warning_and_do_not_stop_polling() {
        let directory = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = socket.local_addr().unwrap();
        drop(socket);
        let mut node = network_node(
            directory.path().join("node"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![],
            },
        );
        node.start().await.unwrap();
        make_join_due(&mut node, ring);
        let mut warnings = 0;
        for _ in 0..50 {
            node.injected_datagram = Some((ring, std::io::ErrorKind::NetworkUnreachable.into()));
            while let Some(output) = node.poll_output(Duration::ZERO).await.unwrap() {
                warnings += usize::from(matches!(output, Output::PollWarning(_)));
            }
        }
        assert_eq!(warnings, 1);
        node.stop().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_receive_reset_is_advisory_but_other_io_aborts_poll() {
        use crate::udp::SocketOperation;
        use std::io::{Error, ErrorKind};

        let directory = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = socket.local_addr().unwrap();
        drop(socket);
        let mut node = network_node(
            directory.path().join("node"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![],
            },
        );
        node.start().await.unwrap();
        make_join_due(&mut node, ring);

        // Inject raw receive results into the real poll/ingest chain rather
        // than relying on the OS or timing to deliver an ICMP advisory.
        node.injected_datagram = Some((ring, Error::from(ErrorKind::ConnectionReset)));
        let ready = node
            .poll_event(Duration::ZERO)
            .await
            .expect("UDP receive reset must not abort poll")
            .expect("poll must still deliver the local join event");
        assert!(matches!(ready.event, NodeEvent::LocalReady { ring: key, .. } if key == ring));
        let settled = node.poll_output(Duration::ZERO).await.unwrap().unwrap();
        assert!(matches!(
            settled,
            Output::Event(OwnedEvent {
                event: NodeEvent::NoContact,
                ..
            })
        ));
        assert!(
            matches!(node.poll_output(Duration::ZERO).await.unwrap(), Some(Output::PollWarning(warning))
            if warning.operation == SocketOperation::Receive && warning.error.kind() == ErrorKind::ConnectionReset)
        );
        assert!(node.poll_output(Duration::ZERO).await.unwrap().is_none());

        node.injected_datagram = Some((ring, Error::from(ErrorKind::PermissionDenied)));
        let fatal = node.poll_event(Duration::ZERO).await;
        assert!(
            matches!(fatal, Err(DriverError::Mover(MoverError::Socket(SocketError { operation: SocketOperation::Receive, error })))
            if error.kind() == ErrorKind::PermissionDenied)
        );
        assert!(matches!(
            node.poll_output(Duration::ZERO).await,
            Err(DriverError::PollStopped)
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fatal_batch_drains_through_last_warning_without_further_poll_work() {
        use crate::udp::{Datagram, SocketOperation, dispatch_datagrams};
        use std::io::{Error, ErrorKind};

        let root = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let pointer = "127.0.0.1:16353".parse().unwrap();
        let mut node = network_node(
            root.path().join("node"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![],
            },
        );
        let mut attempts = Vec::new();
        let first = node
            .poll_with(Duration::ZERO, async |node, _| {
                node.events.push_back(Output::Event(OwnedEvent {
                    command: None,
                    event: NodeEvent::Offline { airplane: false },
                }));
                let batch: Vec<_> = (0..4)
                    .map(|index| Datagram {
                        to: pointer,
                        bytes: vec![index],
                    })
                    .collect();
                dispatch_datagrams(
                    &batch,
                    true,
                    async |datagram| {
                        let index = datagram.bytes[0];
                        attempts.push(index);
                        match index {
                            0 => Err(ErrorKind::NetworkUnreachable.into()),
                            1 => Err(ErrorKind::ConnectionReset.into()),
                            _ => Err(Error::new(
                                ErrorKind::PermissionDenied,
                                "original send failure",
                            )),
                        }
                    },
                    |result| {
                        record_datagram_sent(
                            &mut node.events,
                            false,
                            None,
                            result,
                            &mut PathHealth::default(),
                            Duration::ZERO,
                        );
                    },
                )
                .await?;
                unreachable!("fault must stop the send loop");
            })
            .await
            .unwrap();
        assert_eq!(attempts, [0, 1, 2]);
        assert!(matches!(
            first,
            Some(Output::Event(OwnedEvent {
                event: NodeEvent::Offline { .. },
                ..
            }))
        ));
        // The script would be consumed by ready_datagram if the driver ran again.
        node.injected_datagram = Some((ring, ErrorKind::PermissionDenied.into()));
        for kind in [ErrorKind::NetworkUnreachable, ErrorKind::ConnectionReset] {
            assert!(
                matches!(node.poll_output(Duration::ZERO).await, Ok(Some(Output::PollWarning(warning)))
                if warning.operation == SocketOperation::Send && warning.error.kind() == kind)
            );
        }
        assert!(matches!(node.poll_output(Duration::ZERO).await,
            Err(DriverError::Mover(MoverError::Socket(error)))
            if error.operation == SocketOperation::Send && error.error.to_string() == "original send failure"));
        assert!(matches!(
            node.poll_output(Duration::ZERO).await,
            Err(DriverError::PollStopped)
        ));
        assert!(node.injected_datagram.is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_receive_refusal_never_aborts_poll() {
        use std::io;
        let directory = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let pointer = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut node = network_node(
            directory.path().join("node"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![],
            },
        );
        node.start().await.unwrap();
        // Make the join event deterministic instead of racing startup jitter.
        make_join_due(&mut node, ring);
        node.injected_datagram = Some((ring, io::ErrorKind::ConnectionRefused.into()));
        let ready = node.poll_output(Duration::ZERO).await.unwrap().unwrap();
        assert!(matches!(
            ready,
            Output::Event(OwnedEvent {
                event: NodeEvent::LocalReady { ring: key, .. },
                ..
            }) if key == ring
        ));
        let settled = node.poll_output(Duration::ZERO).await.unwrap().unwrap();
        assert!(matches!(
            settled,
            Output::Event(OwnedEvent {
                event: NodeEvent::NoContact,
                ..
            })
        ));
        let warning = node.poll_output(Duration::ZERO).await.unwrap().unwrap();
        assert!(matches!(warning, Output::PollWarning(warning)
            if warning.operation == crate::udp::SocketOperation::Receive
                && warning.error.kind() == io::ErrorKind::ConnectionRefused));

        // A real Hello reaches the same bound socket, and the ensuing real
        // Challenge comes back on it without enabling trace or restarting.
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hello = crate::session::Initiator::begin(pointer, Duration::ZERO).unwrap();
        peer.send_to(&hello.hello().encode().unwrap(), pointer)
            .await
            .unwrap();
        let receive = async {
            let mut bytes = [0; 2048];
            let (len, from) = peer.recv_from(&mut bytes).await.unwrap();
            assert_eq!(from, pointer);
            assert_eq!(
                airgraph_wire::mover_frame::decode_frame(&bytes[..len])
                    .unwrap()
                    .kind,
                airgraph_wire::mover_frame::FrameKind::Challenge
            );
        };
        let (poll, result) = tokio::join!(
            node.poll_output(Duration::from_millis(50)),
            tokio::time::timeout(Duration::from_secs(5), receive)
        );
        result.unwrap();
        assert!(poll.unwrap().is_none());
        assert_eq!(node.movers[&ring].local_addr(), Some(pointer));
    }

    #[test]
    fn group_intent_reservation_and_commit_map_distinct_actual_tokens() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("node");
        drop(storage(&path));
        let installs = Arc::new(AtomicUsize::new(0));
        let seen = installs.clone();
        let store = FileStore::open_exclusive_with_faults(
            &path,
            OpenMode::Existing,
            limits(),
            Box::new(move |point: CutPoint| {
                if point.operation == Operation::Replace && point.boundary == Boundary::After {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }),
        )
        .unwrap();
        let recovery = store.recover_metadata().unwrap();
        let mut durable = Durability::open(store, &Snapshot::default(), &recovery).unwrap();
        // Storage executor contract probe, not a fabricated signed content entry.
        let reserve = durable
            .execute_operation(
                TransactionId(41),
                PersistOperation::ReserveIntent {
                    state: state(41),
                    intent: state(41),
                    scope: author_intent(1),
                },
                0,
            )
            .unwrap();
        assert_ne!(reserve.store.0, reserve.core.0);
        assert!(durable.store.recover_current().unwrap().outbox.is_empty());
        let wrong = DurableCompletion {
            core: TransactionId(99),
            store: reserve.store,
            serial: reserve.serial,
            airplane: false,
            fence: 0,
            data_admitted: None,
            deposit_admitted: None,
        };
        assert!(!durable.finish_durable(&wrong));
        assert_eq!(durable.last_core, TransactionId(0));
        assert_eq!(
            installs.load(Ordering::SeqCst),
            1,
            "pre-sign image installs"
        );
        assert_eq!(reserve.store.0, recovery.transaction_high_water.0 + 1);
        assert!(durable.finish_durable(&reserve));
        assert!(!durable.finish_durable(&reserve));
        let reserved = reserve.store;
        let crossed = durable.execute_operation(
            TransactionId(42),
            PersistOperation::CommitExact {
                intent: TransactionId(41),
                exact: state(42),
                state: state(42),
                scope: author_intent(2),
            },
            0,
        );
        assert!(matches!(crossed, Err(DriverError::PersistenceProtocol)));
        assert!(durable.store.recover_current().unwrap().outbox.is_empty());
        let exact = VersionedBytes {
            version: SchemaVersion(1),
            bytes: BoundedBytes::new(b"exact opaque bytes".to_vec(), ByteLimit(100)).unwrap(),
        };
        let committed = durable
            .execute_operation(
                TransactionId(42),
                PersistOperation::CommitExact {
                    intent: TransactionId(41),
                    exact,
                    state: state(42),
                    scope: author_intent(1),
                },
                0,
            )
            .unwrap();
        assert!(committed.store > reserved);
        assert_ne!(committed.store.0, committed.core.0);
        assert!(durable.finish_durable(&committed));
        assert_eq!(
            durable
                .store
                .placement_bytes(committed.store)
                .unwrap()
                .as_slice(),
            b"exact opaque bytes"
        );
        assert_eq!(
            durable.committed.get(&TransactionId(42)),
            Some(&committed.store)
        );
        let erased = durable
            .execute_operation(
                TransactionId(43),
                PersistOperation::Erase {
                    state: state(43),
                    retain: vec![],
                },
                0,
            )
            .unwrap();
        assert!(durable.finish_durable(&erased));
        assert!(durable.store.recover_current().unwrap().outbox.is_empty());
    }

    #[test]
    fn group_intent_interrupted_install_never_acknowledges_partial_authority() {
        for (operation, boundary, installed) in [
            (Operation::Replace, Boundary::Before, false),
            (Operation::Ack, Boundary::Before, true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("node");
            drop(storage(&path));
            let store = FileStore::open_exclusive_with_faults(
                &path,
                OpenMode::Existing,
                limits(),
                Box::new(move |point: CutPoint| {
                    if point
                        == (CutPoint {
                            operation,
                            boundary,
                        })
                    {
                        return Err(std::io::Error::other("interrupt reservation image"));
                    }
                    Ok(())
                }),
            )
            .unwrap();
            let recovery = store.recover_metadata().unwrap();
            let mut durable = Durability::open(store, &Snapshot::default(), &recovery).unwrap();
            let result = durable.execute_operation(
                TransactionId(41),
                PersistOperation::ReserveIntent {
                    state: state(41),
                    intent: state(41),
                    scope: author_intent(1),
                },
                0,
            );
            assert!(matches!(result, Err(DriverError::Store(_))));
            assert!(durable.pending.is_none());
            assert!(durable.reservations.is_empty());
            assert_eq!(durable.last_core, TransactionId(0));
            assert_eq!(durable.last_store, recovery.transaction_high_water);
            drop(durable);
            let reopened = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
            let recovered = reopened.recover_current().unwrap();
            let restored =
                snapshot_copy(&to_core(&recovered.state, ByteLimit(1024 * 1024)).unwrap()).unwrap();
            assert_eq!(
                restored.transaction,
                TransactionId(if installed { 41 } else { 0 })
            );
            assert_eq!(
                recovered.position_high_water.0,
                u64::from(installed),
                "checkpoint and store position must appear together"
            );
            if !installed {
                assert_eq!(recovered.state, recovery.state);
                assert_eq!(
                    recovered.transaction_high_water,
                    recovery.transaction_high_water
                );
            }
            assert!(recovered.outbox.is_empty());
        }
    }

    #[test]
    fn calendar_deadline_and_elapsed_clock_are_independent_and_fenced() {
        let mut deadlines = Deadlines::default();
        let calendar = DeadlineToken {
            scope: DeadlineScope::Node,
            id: DeadlineId(1),
        };
        let elapsed = DeadlineToken {
            scope: DeadlineScope::Ring(context(1)),
            id: DeadlineId(2),
        };
        deadlines.arm(Deadline {
            token: calendar,
            at: DeadlineAt::Calendar(WallTime(Duration::from_secs(10))),
        });
        deadlines.arm(Deadline {
            token: elapsed,
            at: DeadlineAt::Monotonic(MonotonicTime(Duration::from_secs(5))),
        });
        let clock = ClockSample {
            wall: WallTime(Duration::from_secs(20)),
            monotonic: MonotonicTime(Duration::from_secs(1)),
        };
        assert_eq!(deadlines.due(clock), vec![calendar]);
        assert_eq!(deadlines.next_wait(clock), Some(Duration::from_secs(4)));
        deadlines.retire_ring(context(1).ring, Some(context(2)));
        assert!(
            deadlines
                .due(ClockSample {
                    monotonic: MonotonicTime(Duration::from_secs(100)),
                    ..clock
                })
                .is_empty()
        );
        deadlines.arm(Deadline {
            token: calendar,
            at: DeadlineAt::Calendar(WallTime(Duration::from_secs(30))),
        });
        deadlines.cancel(calendar);
        assert_eq!(deadlines.next_wait(clock), None);
        assert!(deadline_due(
            DeadlineAt::Monotonic(MonotonicTime(Duration::from_secs(1))),
            clock
        ));
    }

    #[test]
    fn failed_store_operation_is_failure_not_a_durable_completion() {
        let directory = tempfile::tempdir().unwrap();
        let mut durable = storage(&directory.path().join("node"));
        let invalid = durable.execute_operation(
            TransactionId(1),
            PersistOperation::CommitExact {
                intent: TransactionId(0),
                exact: state(1),
                state: state(1),
                scope: author_intent(1),
            },
            0,
        );
        assert!(matches!(invalid, Err(DriverError::PersistenceProtocol)));
        assert!(durable.pending.is_none());
        assert_eq!(
            persistence_failure(&DriverError::PersistenceProtocol),
            PersistenceFailure::Corrupt
        );
        assert!(peer_rejection(&MoverError::Replay));
        assert!(!peer_rejection(&MoverError::Offline));
        let mut entropy = OsEntropy;
        assert!(entropy.fill(&mut []).is_ok());
        let clock = SystemClock::default().sample().unwrap();
        assert!(clock.wall.0 > Duration::ZERO);
    }

    #[test]
    fn stale_actual_receipt_cannot_undo_a_newer_offline_fence() {
        let directory = tempfile::tempdir().unwrap();
        let config = NodeConfig {
            rings: Vec::new(),
            levers: ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            read_depth: 4,
            minimum_depth: 4,
            distribution_centre: false,
            tenant_capacity: 1024,
            deposit_capacity: 1024,
            registration_capacity: 32,
            state_limit: ByteLimit(1024 * 1024),
            max_derive_ahead_epochs: 16,
            max_counter_trials: 16,
            prekey_policy: None,
        };
        let mut node = Node::open(OpenOptions {
            path: directory.path().join("node"),
            create: true,
            core: config,
            store_limits: limits(),
        })
        .unwrap();
        // A real store completion from before an offline fence. The receipt is
        // not synthesized and the core has no matching pending publication.
        let receipt = node
            .execute_fixture_operation(
                TransactionId(41),
                PersistOperation::Replace { state: state(41) },
                node.fence,
            )
            .unwrap();
        node.running = true;
        node.suspend_network().unwrap();
        let fence = node.fence;
        assert!(
            node.finish_fixture_receipt(receipt)
                .unwrap()
                .is_none_or(|batch| batch.effects.is_empty())
        );
        assert_eq!(node.fence, fence);
        assert!(node.fenced);
        assert!(!node.network_permitted());
        assert!(node.events.is_empty());
    }
}
