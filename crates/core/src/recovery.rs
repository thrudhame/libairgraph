//! Versioned owned state, finite durable processing markers and exact recovery.
use crate::author::{Author, CommittedEntry, LocalIdentity, WriterIdentity};
use crate::compact::{SortedMap, sorted_unique};
use crate::contract::*;
use crate::emission::EmissionQueue;
use crate::first_contact::{
    AcceptanceCandidate, AcceptedKnock, InboundKnock, OutboundKnock, PendingContact, TerminalKnock,
};
use crate::identity::{Knowledge, SelfIdentity, cert_digest};
use crate::piece_history::PieceHistory;
use crate::receiver::Reader;
use crate::stream::{Position, Tip, erase_value};
use crate::tenant::{BoxReadError, DroppedBoxes, Shelf, VerifiedBox};
use airgraph_crypto::Secret;
use airgraph_wire::codec::{Value, WireError, decode_strict, encode_canonical};
use airgraph_wire::schema::{Card, DeviceCert, b, tuple};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

pub type HeldBox = (Shelf, VerifiedBox, WallTime);

pub(crate) fn inbound_knock_prune_at(row: &InboundKnock) -> WallTime {
    // Keep the deduplication record while the last admitted card epoch
    // can still deliver the expired knock, including after reopen.
    let epoch_end = WallTime(Duration::from_secs(
        row.latest_admitted_epoch
            .saturating_add(1)
            .saturating_mul(airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600),
    ));
    row.accept_until().max(epoch_end)
}

/// Local image-authorized evidence for an exact archived commit, not wire
/// or reader PROCESS state. Indexed by exact body hash only during restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnCommitProof {
    pub conversation: [u8; 32],
    pub cert: [u8; 32],
    pub stream: [u8; 16],
    pub position: Position,
    pub count: u64,
    pub blob_ref: [u8; 32],
}

impl OwnCommitProof {
    pub(crate) fn last(self) -> Option<Position> {
        range_end(self.position, self.count)
    }

    pub(crate) fn positions(self) -> impl Iterator<Item = Position> {
        self.last().into_iter().flat_map(move |last| {
            (self.position.counter..=last.counter).map(move |counter| Position {
                epoch: last.epoch,
                counter,
            })
        })
    }
}

fn range_end(first: Position, count: u64) -> Option<Position> {
    Some(Position {
        epoch: first.epoch,
        counter: first.counter.checked_add(count.checked_sub(1)?)?,
    })
}

/// Archive write dependencies captured before in-core descriptor conversion.
pub struct ArchiveUploads {
    pub held: Vec<HeldBox>,
    pub deposits: Vec<ArchivedDeposit>,
    pub fork: Vec<VerifiedBox>,
    pub processing: Vec<(VerifiedBox, WallTime)>,
    pub census: Vec<crate::census::HeartbeatRecord>,
    pub acceptances: Vec<(VerifiedBox, WallTime)>,
    pub held_owners: BTreeMap<[u8; 32], [u8; 32]>,
    pub own_commit_blob_ref: Option<[u8; 32]>,
}

pub struct PreparedArchive {
    pub transaction: TransactionId,
    pub operation: PersistOperation<ReferenceImage>,
    pub airplane: bool,
    pub facts: ReferenceFactDelta,
    pub uploads: ArchiveUploads,
    /// Required serving reference of an already durable acceptance.
    pub acceptance_placement: bool,
    /// Optional tenant references in verified DATA order. Only the prefix
    /// chosen by the file owner becomes authoritative at this image.
    pub data_offers: Vec<HeldBox>,
}

pub struct ArchiveHandoff<'a> {
    pub prepared: Result<PreparedArchive, StepError>,
    pub conversations: &'a BTreeMap<[u8; 32], Conversation>,
    pub holdings: &'a [HeldBox],
    pub processing_custody: Option<BTreeSet<[u8; 32]>>,
}

/// Reference image encoded by core, at its live transaction.
#[derive(Debug)]
pub struct ReferenceImage {
    state: VersionedBytes,
    transaction: TransactionId,
    drops: ReferenceDrops,
}

/// Typed tail of the prepared image; the file owner supplies only the exact
/// eviction candidates. No other prepared fields are decoded or changed.
#[derive(Debug)]
pub struct ReferenceDrops {
    dropped: DroppedBoxes,
    offset: usize,
    limit: ByteLimit,
}

impl ReferenceDrops {
    pub fn with_evictions(
        &self,
        image: &[u8],
        evictions: impl IntoIterator<Item = (Shelf, [u8; 32], WallTime)>,
    ) -> Option<VersionedBytes> {
        let mut dropped = self.dropped.clone();
        for (paid, id, expires) in evictions {
            dropped.record_dropped(paid, id, expires);
        }
        let tail = encode_canonical(&dropped.value());
        let len = self.offset.checked_add(tail.len())?;
        if len > self.limit.0 {
            return None;
        }
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(image.get(..self.offset)?);
        bytes.extend(tail);
        Some(VersionedBytes {
            version: STATE_SCHEMA,
            bytes: BoundedBytes::new(bytes, self.limit).expect("checked projected image length"),
        })
    }
}

impl ReferenceImage {
    pub fn state(&self) -> &VersionedBytes {
        &self.state
    }

    pub fn into_state(self) -> VersionedBytes {
        self.state
    }

    pub fn into_eviction_parts(self) -> (VersionedBytes, ReferenceDrops) {
        (self.state, self.drops)
    }

    /// Validate the previously installed inline image as before. Only its
    /// canonical transaction field may differ, including changes of width.
    pub fn same_receipt_inline(&self, installed: VersionedBytes) -> Result<bool, StepError> {
        let old = snapshot_transaction(&installed)?;
        Ok(old < self.transaction
            && snapshot_inline_parts(installed.bytes.as_slice())?
                == snapshot_inline_parts(self.state.bytes.as_slice())?)
    }
}

#[derive(Debug)]
pub struct ArchivedDeposit {
    pub ring: RingKey,
    pub shelf: Shelf,
    pub boxed: VerifiedBox,
    pub epoch: u64,
}

impl ArchivedDeposit {
    fn value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.ring.connection.0),
            Value::Uint(if self.ring.family == AddressFamily::Ipv4 {
                4
            } else {
                6
            }),
            self.shelf.value(),
            self.boxed.transfer_value(),
            Value::Uint(self.epoch),
        ])
    }
    fn parse(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 5)?;
        let ring = RingKey {
            connection: ConnectionId(fields[0].uint()?),
            family: match fields[1].uint()? {
                4 => AddressFamily::Ipv4,
                6 => AddressFamily::Ipv6,
                _ => return Err(WireError::Schema("archive deposit ring")),
            },
        };
        let shelf = Shelf::from_value(&fields[2])?;
        let boxed = VerifiedBox::transfer_restore(&fields[3], shelf)?;
        Ok(Self {
            ring,
            shelf,
            boxed,
            epoch: fields[4].uint()?,
        })
    }
}

pub const STATE_SCHEMA: SchemaVersion = SchemaVersion(31);
const SNAPSHOT_FIELDS: usize = 26;
pub const PERSIST_SCHEMA: SchemaVersion = SchemaVersion(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorIntent {
    pub conv_id: [u8; 32],
    pub stream_index: [u8; 16],
    pub position: Position,
    pub count: u64,
    pub digest: [u8; 32],
}

impl AuthorIntent {
    fn value(self) -> Value {
        Value::Array(vec![
            b(&self.conv_id),
            b(&self.stream_index),
            self.position.value(),
            b(&self.digest),
            Value::Uint(self.count),
        ])
    }

    fn parse(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 5)?;
        let scope = Self {
            conv_id: fields[0].fixed()?,
            stream_index: fields[1].fixed()?,
            position: Position::from_value(&fields[2])?,
            digest: fields[3].fixed()?,
            count: fields[4].uint()?,
        };
        range_end(scope.position, scope.count).ok_or(WireError::Schema("intent range"))?;
        Ok(scope)
    }

    fn matches_entry(self, entry: &CommittedEntry) -> bool {
        entry.conv_id == self.conv_id
            && entry.stream_index == self.stream_index
            && entry.count() == self.count
            && Some(entry.position) == range_end(self.position, self.count)
    }
}

#[derive(Debug)]
pub enum PersistOperation<S = VersionedBytes> {
    /// Persist the state (including the protocol high-water) and reserve the
    /// opaque intent before acknowledging the original core token. The file
    /// driver installs both in one image.
    ReserveIntent {
        scope: AuthorIntent,
        state: S,
        intent: VersionedBytes,
    },
    CommitExact {
        scope: AuthorIntent,
        intent: TransactionId,
        exact: VersionedBytes,
        state: S,
    },
    Replace {
        state: S,
    },
    EnqueueEmission {
        state: S,
    },
    Erase {
        state: S,
        retain: Vec<TransactionId>,
    },
    ProcessMarker {
        marker: u64,
        state: S,
    },
}

impl<S> PersistOperation<S> {
    pub fn map_state<T>(self, map: impl FnOnce(S) -> T) -> PersistOperation<T> {
        match self {
            Self::ReserveIntent {
                scope,
                state,
                intent,
            } => PersistOperation::ReserveIntent {
                scope,
                state: map(state),
                intent,
            },
            Self::CommitExact {
                scope,
                intent,
                exact,
                state,
            } => PersistOperation::CommitExact {
                scope,
                intent,
                exact,
                state: map(state),
            },
            Self::Replace { state } => PersistOperation::Replace { state: map(state) },
            Self::EnqueueEmission { state } => {
                PersistOperation::EnqueueEmission { state: map(state) }
            }
            Self::Erase { state, retain } => PersistOperation::Erase {
                state: map(state),
                retain,
            },
            Self::ProcessMarker { marker, state } => PersistOperation::ProcessMarker {
                marker,
                state: map(state),
            },
        }
    }
}

pub(crate) enum PersistAction {
    ReserveIntent(AuthorIntent),
    CommitExact {
        scope: AuthorIntent,
        intent: TransactionId,
        exact: VersionedBytes,
    },
    Replace,
    EnqueueEmission,
    Erase {
        retain: Vec<TransactionId>,
    },
    ProcessMarker {
        marker: u64,
    },
}

impl PersistAction {
    pub(crate) fn operation<S>(
        self,
        transaction: TransactionId,
        state: S,
        snapshot: &Snapshot,
    ) -> Result<PersistOperation<S>, StepError> {
        if snapshot.transaction != transaction {
            return Err(StepError::InvalidInput);
        }
        Ok(match self {
            Self::ReserveIntent(scope) => {
                if snapshot
                    .conversations
                    .get(&scope.conv_id)
                    .and_then(|conv| conv.author.as_ref())
                    .filter(|author| author.identity.stream_index == scope.stream_index)
                    .and_then(Author::high_water)
                    != range_end(scope.position, scope.count)
                    || scope.count == 0
                {
                    return Err(StepError::InvalidInput);
                }
                PersistOperation::ReserveIntent {
                    scope,
                    state,
                    intent: opaque_operation_bytes(3, encode_canonical(&scope.value()))?,
                }
            }
            Self::CommitExact {
                scope,
                intent,
                exact,
            } => {
                if intent >= transaction
                    || !snapshot.checkpoint_outbox().any(|entry| {
                        scope.matches_entry(entry)
                            && entry.transaction == transaction
                            && !entry.boxed.is_archived()
                            && entry.boxed.bytes() == exact.bytes.as_slice()
                    })
                {
                    return Err(StepError::InvalidInput);
                }
                PersistOperation::CommitExact {
                    scope,
                    intent,
                    state,
                    exact,
                }
            }
            Self::Replace => PersistOperation::Replace { state },
            Self::EnqueueEmission => PersistOperation::EnqueueEmission { state },
            Self::Erase { retain } => PersistOperation::Erase { state, retain },
            Self::ProcessMarker { marker } => {
                if !snapshot.batch.marker_durable || snapshot.batch.number != marker {
                    return Err(StepError::InvalidInput);
                }
                PersistOperation::ProcessMarker { marker, state }
            }
        })
    }
}

fn opaque_operation_bytes(version: u32, bytes: Vec<u8>) -> Result<VersionedBytes, StepError> {
    let length = ByteLimit(bytes.len());
    Ok(VersionedBytes {
        version: SchemaVersion(version),
        bytes: BoundedBytes::new(bytes, length).map_err(|_| StepError::InvalidInput)?,
    })
}

pub(crate) fn exact_operation_bytes(bytes: &[u8]) -> Result<VersionedBytes, StepError> {
    opaque_operation_bytes(1, bytes.to_vec())
}

pub(crate) fn encode_persist(
    transaction: TransactionId,
    state: VersionedBytes,
    action: &PersistAction,
    limit: ByteLimit,
) -> Result<Persist, StepError> {
    let (opcode, arguments) = match action {
        PersistAction::ReserveIntent(scope) => (0, vec![scope.value()]),
        PersistAction::CommitExact {
            scope,
            intent,
            exact,
        } => (
            1,
            vec![
                scope.value(),
                Value::Uint(intent.0),
                b(exact.bytes.as_slice()),
            ],
        ),
        PersistAction::Replace => (2, vec![]),
        PersistAction::EnqueueEmission => (5, vec![]),
        PersistAction::Erase { retain } => (
            3,
            vec![Value::Array(
                retain.iter().map(|id| Value::Uint(id.0)).collect(),
            )],
        ),
        PersistAction::ProcessMarker { marker } => (4, vec![Value::Uint(*marker)]),
    };
    let mut fields = vec![
        Value::Uint(opcode),
        Value::Uint(u64::from(state.version.0)),
        b(state.bytes.as_slice()),
    ];
    fields.extend(arguments);
    let mut value = Value::Array(fields);
    let bytes = encode_canonical(&value);
    erase_value(&mut value);
    Ok(Persist {
        transaction,
        state: VersionedBytes {
            version: PERSIST_SCHEMA,
            bytes: BoundedBytes::new(bytes, limit).map_err(|_| StepError::InvalidInput)?,
        },
    })
}

/// Core owns the operation schema. The adapter never reverse-engineers runtime
/// snapshots to decide whether authoring requires a reservation/exact commit.
pub fn decode_persist(persist: &Persist) -> Result<PersistOperation, StepError> {
    if persist.state.version != PERSIST_SCHEMA {
        return Err(StepError::InvalidInput);
    }
    let mut value =
        decode_strict(persist.state.bytes.as_slice()).map_err(|_| StepError::InvalidInput)?;
    let operation = parse_persist_value(persist.transaction, &value);
    erase_value(&mut value);
    operation
}

fn parse_persist_value(
    transaction: TransactionId,
    value: &Value,
) -> Result<PersistOperation, StepError> {
    let bad = |_| StepError::InvalidInput;
    let fields = value.array().map_err(bad)?;
    if fields.len() < 3 {
        return Err(StepError::InvalidInput);
    }
    let version =
        u32::try_from(fields[1].uint().map_err(bad)?).map_err(|_| StepError::InvalidInput)?;
    let bytes = fields[2].bytes().map_err(bad)?.to_vec();
    let length = bytes.len();
    let state = VersionedBytes {
        version: SchemaVersion(version),
        bytes: BoundedBytes::new(bytes, ByteLimit(length)).map_err(|_| StepError::InvalidInput)?,
    };
    // Fail closed on inconsistent transaction or malformed inner state too.
    let snapshot = Snapshot::decode(VersionedBytes {
        version: state.version,
        bytes: BoundedBytes::new(state.bytes.as_slice().to_vec(), ByteLimit(length))
            .map_err(|_| StepError::InvalidInput)?,
    })?;
    let action = match (fields[0].uint().map_err(bad)?, fields.len()) {
        (0, 4) => PersistAction::ReserveIntent(AuthorIntent::parse(&fields[3]).map_err(bad)?),
        (1, 6) => PersistAction::CommitExact {
            scope: AuthorIntent::parse(&fields[3]).map_err(bad)?,
            intent: TransactionId(fields[4].uint().map_err(bad)?),
            exact: exact_operation_bytes(fields[5].bytes().map_err(bad)?)?,
        },
        (2, 3) => PersistAction::Replace,
        (5, 3) => PersistAction::EnqueueEmission,
        (3, 4) => PersistAction::Erase {
            retain: fields[3]
                .array()
                .map_err(bad)?
                .iter()
                .map(|id| id.uint().map(TransactionId).map_err(bad))
                .collect::<Result<_, _>>()?,
        },
        (4, 4) => PersistAction::ProcessMarker {
            marker: fields[3].uint().map_err(bad)?,
        },
        _ => return Err(StepError::InvalidInput),
    };
    action.operation(transaction, state, &snapshot)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedRing {
    pub context: GenerationContext,
    pub peer: Peer,
    pub epoch: u64,
    pub seeds: Vec<std::net::SocketAddr>,
}

#[derive(Debug, Default, Clone)]
pub struct ProcessingBatch {
    pub number: u64,
    /// Redundant entry IDs for active progress only; retired in the marker image.
    pub completed: BTreeSet<[u8; 32]>,
    pub marker_durable: bool,
    pub remaining: Option<BTreeSet<[u8; 32]>>,
    /// Exact bodies without stable holding custody, never served as holdings.
    pub processing: BTreeMap<[u8; 32], (VerifiedBox, WallTime)>,
    /// Wall authority for a completed recovery batch, at family-clock resolution.
    pub(crate) wipe_cutoff: Option<WallTime>,
}

impl ProcessingBatch {
    pub(crate) fn finish_at_marker(&mut self, wipe_cutoff: Option<WallTime>) -> bool {
        if self.remaining.take().is_none() {
            return false;
        }
        self.completed.clear();
        self.marker_durable = true;
        self.wipe_cutoff = wipe_cutoff;
        true
    }

    pub(crate) fn finish_body(&mut self, id: &[u8; 32]) -> bool {
        let remaining = self.remaining.as_mut().is_some_and(|ids| ids.remove(id));
        self.processing.remove(id).is_some() || remaining
    }

    fn erase_expired(&mut self, now: WallTime, ttl: Duration) -> bool {
        let before = self.processing.len();
        self.processing.retain(|id, (_, received)| {
            #[cfg(test)]
            crate::expiry_work::visit(|w| &mut w.processing);
            if crate::clock::receipt_expired(*received, ttl, now) {
                if let Some(remaining) = &mut self.remaining {
                    remaining.remove(id);
                }
                false
            } else {
                true
            }
        });
        self.processing.len() != before
    }

    fn processing_value(&self, references: bool) -> Value {
        Value::Array(
            self.processing
                .iter()
                .map(|(id, (boxed, received))| {
                    Value::Array(vec![
                        b(id),
                        boxed.placement().value(),
                        if references {
                            boxed.archive_descriptor().transfer_value()
                        } else {
                            boxed.transfer_value()
                        },
                        Value::Uint(received.0.as_secs()),
                    ])
                })
                .collect(),
        )
    }

    fn restore(value: &Value, blocked: &BTreeSet<[u8; 32]>) -> Result<Self, WireError> {
        let progress = tuple(value, 6)?;
        let Value::Bool(marker_durable) = progress[2] else {
            return Err(WireError::Schema("marker"));
        };
        let wipe_cutoff = match &progress[5] {
            Value::Null => None,
            cutoff if marker_durable => Some(WallTime(Duration::from_secs(cutoff.uint()?))),
            _ => return Err(WireError::Schema("wipe cutoff without marker")),
        };
        let mut remaining = None;
        if progress[3] != Value::Null {
            if marker_durable {
                return Err(WireError::Schema("complete batch has remaining work"));
            }
            let mut ids = BTreeSet::new();
            for id in progress[3].array()? {
                if !ids.insert(id.fixed()?) {
                    return Err(WireError::Schema("duplicate remaining box"));
                }
            }
            remaining = Some(ids);
        }
        let mut processing = BTreeMap::new();
        for row in progress[4].array()? {
            let row = tuple(row, 4)?;
            let id = row[0].fixed()?;
            let placement = Shelf::from_value(&row[1])?;
            let boxed = VerifiedBox::transfer_restore(&row[2], placement)?;
            if (remaining.as_ref().is_none_or(|ids| !ids.contains(&id)) && !blocked.contains(&id))
                || boxed.id() != id
                || boxed.placement() != placement
                || processing
                    .insert(id, (boxed, WallTime(Duration::from_secs(row[3].uint()?))))
                    .is_some()
            {
                return Err(WireError::Schema("invalid processing box"));
            }
        }
        Ok(Self {
            number: progress[0].uint()?,
            completed: progress[1]
                .array()?
                .iter()
                .map(Value::fixed)
                .collect::<Result<_, _>>()?,
            marker_durable,
            remaining,
            processing,
            wipe_cutoff,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumePhase {
    Process,
    Wipe,
}

pub fn resume_after_marker(batch: &ProcessingBatch) -> ResumePhase {
    if batch.marker_durable {
        ResumePhase::Wipe
    } else {
        ResumePhase::Process
    }
}

pub fn erase_behind_tip(
    states: &mut Vec<(Position, Secret<32>)>,
    tip: Position,
    marker_durable: bool,
) {
    if marker_durable {
        states.retain(|(position, _)| *position >= tip);
    }
}

pub struct ExpiringSecret {
    pub secret: Secret<32>,
    pub deadline: WallTime,
}

pub fn erase_expired_secrets(secrets: &mut Vec<ExpiringSecret>, now: WallTime) {
    secrets.retain(|secret| secret.deadline > now);
}

/// Local stream state for one verified conversation ID.
#[derive(Debug)]
pub struct Conversation {
    pub knowledge: Knowledge,
    pub author: Option<Author>,
    pub reader: Reader,
    publications: BTreeMap<u64, PublicationResult>,
    pub(crate) emission: EmissionQueue,
    pub(crate) opening: Option<crate::opening::Opening>,
    pub(crate) prekeys: crate::opening::Prekeys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationResult {
    pub entry_id: [u8; 32],
    pub position: Position,
}

impl Conversation {
    pub fn new(knowledge: Knowledge, author: Option<Author>) -> Self {
        Self {
            knowledge,
            author,
            reader: Reader::default(),
            publications: BTreeMap::new(),
            emission: EmissionQueue::default(),
            opening: None,
            prekeys: Default::default(),
        }
    }

    pub fn publication_result(&self, key: u64) -> Option<PublicationResult> {
        self.publications.get(&key).copied()
    }

    pub(crate) fn record_publication(&mut self, key: u64, entry: PublicationResult) {
        assert!(self.publications.insert(key, entry).is_none());
    }

    pub(crate) fn undo_publication(&mut self, key: u64) {
        self.publications.remove(&key);
    }

    fn prune_expired_publications(&mut self, floor: u64) -> bool {
        let before = self.publications.len();
        self.publications
            .retain(|_, result| result.position.epoch >= floor);
        self.publications.len() != before
    }

    fn value(&self, reference_facts: bool) -> Value {
        Value::Array(vec![
            self.knowledge.runtime_value(),
            self.author
                .as_ref()
                .map(author_value)
                .unwrap_or(Value::Null),
            self.reader.checkpoint_value(reference_facts),
            Value::Array(
                self.publications
                    .iter()
                    .map(|(&key, result)| {
                        Value::Array(vec![
                            Value::Uint(key),
                            b(&result.entry_id),
                            result.position.value(),
                        ])
                    })
                    .collect(),
            ),
            self.emission.value(),
            self.opening
                .as_ref()
                .map_or(Value::Null, crate::opening::Opening::value),
            self.prekeys.value(),
        ])
    }

    fn restore(value: &Value, local: Option<&Arc<LocalIdentity>>) -> Result<Self, WireError> {
        let fields = tuple(value, 7)?;
        let knowledge =
            Knowledge::restore_runtime(&fields[0]).map_err(|_| WireError::Schema("knowledge"))?;
        let author = if fields[1] == Value::Null {
            None
        } else {
            Some(parse_author(
                &fields[1],
                &knowledge,
                local.ok_or(WireError::Schema("local identity"))?,
            )?)
        };
        let reader = Reader::restore_in(&fields[2], Some(knowledge.conv_id))
            .map_err(|_| WireError::Schema("reader progress"))?;
        let mut publications = BTreeMap::new();
        for value in fields[3].array()? {
            let row = tuple(value, 3)?;
            let result = PublicationResult {
                entry_id: row[1].fixed()?,
                position: Position::from_value(&row[2])?,
            };
            if author
                .as_ref()
                .and_then(Author::head_position)
                .is_none_or(|head| head < result.position)
                || publications.insert(row[0].uint()?, result).is_some()
            {
                return Err(WireError::Schema("keyed publication"));
            }
        }
        let emission = EmissionQueue::restore(&fields[4], |key| publications.contains_key(&key))?;
        if author.is_none() && (!emission.items.is_empty() || emission.policy != Default::default())
        {
            return Err(WireError::Schema("listener emission"));
        }
        let opening = crate::opening::Opening::restore(&fields[5])?;
        let prekeys = crate::opening::Prekeys::restore(
            &fields[6],
            opening.as_ref(),
            &knowledge,
            author.as_ref().and_then(|author| {
                cert_digest(&author.identity.local.cert)
                    .ok()
                    .and_then(|digest| knowledge.row(&digest))
            }),
        )?;
        Ok(Self {
            knowledge,
            author,
            reader,
            publications,
            emission,
            opening,
            prekeys,
        })
    }
}

type ForkCuts = BTreeMap<[u8; 32], BTreeMap<[u8; 32], Position>>;

/// Durable local authority facts. A cert-wide fact outlives any particular
/// reader; its chain-position cut applies only to the stream that proved it.
#[derive(Debug, Default)]
pub struct CertificateBurns(ForkCuts);

impl CertificateBurns {
    pub(crate) fn record_fork(&mut self, cert: [u8; 32], conv: [u8; 32], pos: Position) {
        self.0
            .entry(cert)
            .or_default()
            .entry(conv)
            .and_modify(|cut| *cut = (*cut).min(pos))
            .or_insert(pos);
    }

    pub fn is_burned(&self, cert: &[u8; 32]) -> bool {
        self.0.contains_key(cert)
    }

    pub(crate) fn flags_new_content(
        &self,
        cert: &[u8; 32],
        conv: &[u8; 32],
        pos: Position,
    ) -> bool {
        self.0
            .get(cert)
            .is_some_and(|cuts| cuts.get(conv).is_none_or(|cut| pos >= *cut))
    }

    fn value(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .flat_map(|(cert, cuts)| {
                    cuts.iter()
                        .map(move |(conv, cut)| Value::Array(vec![b(cert), b(conv), cut.value()]))
                })
                .collect(),
        )
    }

    fn restore(value: &Value) -> Result<Self, WireError> {
        let mut burns = Self::default();
        for record in value.array()? {
            let row = tuple(record, 3)?;
            let cert = row[0].fixed()?;
            let conv = row[1].fixed()?;
            let cut = Position::from_value(&row[2])?;
            if burns.0.entry(cert).or_default().insert(conv, cut).is_some() {
                return Err(WireError::Schema("duplicate fork cut"));
            }
        }
        Ok(burns)
    }

    pub(crate) fn requires_membership_heal(&self, knowledge: &Knowledge) -> bool {
        knowledge.writers.iter().any(|row| {
            crate::identity::cert_digest(&row.cert).is_ok_and(|cert| self.is_burned(&cert))
        })
    }
}

#[test]
fn burn_roundtrip_keeps_earliest_cut_only_in_the_forked_stream() {
    let cert = [1; 32];
    let stream = [2; 32];
    let other = [3; 32];
    let pos = |counter| Position { epoch: 7, counter };
    let mut burns = CertificateBurns::default();
    assert!(!burns.is_burned(&cert));
    burns.record_fork(cert, stream, pos(4));
    burns.record_fork(cert, stream, pos(2));
    burns.record_fork(cert, stream, pos(6));
    let burns = CertificateBurns::restore(&burns.value()).unwrap();
    assert!(burns.is_burned(&cert));
    assert!(!burns.flags_new_content(&cert, &stream, pos(1)));
    assert!(burns.flags_new_content(&cert, &stream, pos(2)));
    assert!(burns.flags_new_content(&cert, &other, pos(0)));
    assert!(!burns.flags_new_content(&[9; 32], &stream, pos(9)));
}

/// Completed, authenticated PROCESS, never a body reference or receipt ACK.
#[derive(Debug, Default)]
pub struct ProcessCoverage(BTreeMap<[u8; 32], BodyProofs>, BTreeSet<CoverageKey>);

type BodyProofs = SortedMap<[u8; 32], ProcessProof>;
type CoverageKey = ([u8; 32], [u8; 32]);

type ReceiveRow = ([u8; 32], [u8; 16]);
pub(crate) type ExaminedScopes = SortedMap<[u8; 32], ExaminedScope>;
pub(crate) type ProcessCounters = Box<[u64]>;

/// A conclusive seal miss within one verified bundle, for the eligible rows
/// and epochs ruled out by placement or a seal trial. Contains no key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExaminedScope {
    generation: u64,
    first: u64,
    last: u64,
    rows: Box<[ReceiveRow]>,
}

impl ExaminedScope {
    pub(crate) fn live_for(&self, conv: Option<&Conversation>, now: WallTime) -> bool {
        conv.is_some_and(|state| {
            self.generation == state.knowledge.generation
                && self.last >= *state.knowledge.clock.recovery_epochs(now).start()
        })
    }

    fn rows(knowledge: &Knowledge) -> impl Iterator<Item = ReceiveRow> + '_ {
        knowledge
            .writers
            .iter()
            .filter(|row| row.current_writer())
            .map(|row| (row.cert.device_pub, row.stream_index))
    }

    pub(crate) fn examined(knowledge: &Knowledge, epochs: &std::ops::RangeInclusive<u64>) -> Self {
        Self {
            generation: knowledge.generation,
            first: *epochs.start(),
            last: *epochs.end(),
            rows: sorted_unique(Self::rows(knowledge).collect()),
        }
    }

    fn covers(&self, knowledge: &Knowledge, epochs: &std::ops::RangeInclusive<u64>) -> bool {
        self.generation == knowledge.generation
            && self.first <= *epochs.start()
            && self.last >= *epochs.end()
            && Self::rows(knowledge).all(|row| self.rows.binary_search(&row).is_ok())
    }

    fn value(&self, conv: &[u8; 32]) -> Value {
        Value::Array(vec![
            b(conv),
            Value::Uint(self.generation),
            Value::Uint(self.first),
            Value::Uint(self.last),
            Value::Array(
                self.rows
                    .iter()
                    .map(|(device, stream)| Value::Array(vec![b(device), b(stream)]))
                    .collect(),
            ),
        ])
    }

    fn restore(value: &Value) -> Result<([u8; 32], Self), WireError> {
        let row = tuple(value, 5)?;
        let first = row[2].uint()?;
        let last = row[3].uint()?;
        if first > last {
            return Err(WireError::Schema("invalid examined receive epochs"));
        }
        let rows = sorted_unique(
            row[4]
                .array()?
                .iter()
                .map(|value| {
                    let pair = tuple(value, 2)?;
                    Ok((pair[0].fixed()?, pair[1].fixed()?))
                })
                .collect::<Result<Vec<_>, WireError>>()?,
        );
        if rows.len() != row[4].array()?.len() {
            return Err(WireError::Schema("duplicate examined receive row"));
        }
        Ok((
            row[0].fixed()?,
            Self {
                generation: row[1].uint()?,
                first,
                last,
                rows,
            },
        ))
    }
}

#[derive(Debug)]
pub(crate) struct ProcessProof {
    pub generation: u64,
    pub received: WallTime,
    pub epoch: u64,
    pub piece: crate::piece_history::PieceId,
    pub cert: [u8; 32],
    pub stream: [u8; 16],
    pub counters: ProcessCounters,
    pub examined: ExaminedScopes,
}

#[cfg(test)]
pub(crate) fn ordinary_receive_collections(index: usize) -> impl Sized {
    use airgraph_wire::schema::{FragHeader, Piece};

    let mut examined = ExaminedScopes::new();
    examined.insert(
        [1; 32],
        ExaminedScope {
            generation: 1,
            first: 1,
            last: 2,
            rows: [([2; 32], [3; 16]), ([4; 32], [5; 16])]
                .into_iter()
                .collect(),
        },
    );
    let piece = Piece {
        frag: FragHeader {
            blob_ref: [6; 32],
            index: 0,
            count: 1,
            kind: 0,
        },
        payload: Vec::new(),
        piece_sig: [0; 64],
    };
    let mut proofs = BodyProofs::new();
    proofs.insert(
        [7; 32],
        ProcessProof {
            generation: 1,
            received: WallTime(Duration::from_secs(10)),
            epoch: 2,
            piece: crate::piece_history::PieceId::of([8; 32], &piece),
            cert: [9; 32],
            stream: [10; 16],
            counters: [index as u64].into_iter().collect(),
            examined,
        },
    );
    proofs
}

impl ProcessCoverage {
    pub(crate) fn matching(&self, body: &[u8; 32], knowledge: &Knowledge) -> Option<&ProcessProof> {
        self.0
            .get(body)?
            .get(&knowledge.conv_id)
            .filter(|proof| proof.generation == knowledge.generation)
    }

    pub(crate) fn record(&mut self, body: [u8; 32], conv: [u8; 32], proof: ProcessProof) {
        self.0.entry(body).or_default().insert(conv, proof);
        self.1.insert((body, conv));
    }

    pub(crate) fn covers(
        &self,
        body: &[u8; 32],
        knowledge: &Knowledge,
        epochs: &std::ops::RangeInclusive<u64>,
    ) -> bool {
        self.matching(body, knowledge).is_some()
            || self.0.get(body).is_some_and(|proofs| {
                proofs.values().any(|proof| {
                    proof
                        .examined
                        .get(&knowledge.conv_id)
                        .is_some_and(|examined| examined.covers(knowledge, epochs))
                })
            })
    }

    /// Extend observations for a previously completed body. Never create a
    /// durable record from unsuccessful or unmatched PROCESS alone.
    pub(crate) fn extend_examined(&mut self, body: &[u8; 32], examined: &ExaminedScopes) -> bool {
        let mut changed = false;
        if let Some(proofs) = self.0.get_mut(body) {
            for (&owner, proof) in proofs.iter_mut() {
                for (&conv, scope) in examined.iter() {
                    if proof.examined.get(&conv) != Some(scope) {
                        proof.examined.insert(conv, scope.clone());
                        self.1.insert((*body, owner));
                        changed = true;
                    }
                }
            }
        }
        changed
    }

    fn expire(
        &mut self,
        conversations: &BTreeMap<[u8; 32], Conversation>,
        now: WallTime,
        ttl: Duration,
        wall_due: bool,
        epoch_due: bool,
    ) -> bool {
        let mut changed = self.retain(|conv, proof| {
            #[cfg(test)]
            crate::expiry_work::visit(|w| &mut w.proof);
            (!wall_due || !crate::clock::receipt_expired(proof.received, ttl, now))
                && (!epoch_due
                    || conversations.get(conv).is_some_and(|state| {
                        proof.generation == state.knowledge.generation
                            && proof.epoch >= *state.knowledge.clock.recovery_epochs(now).start()
                    }))
        });
        if !epoch_due {
            return changed;
        }
        for (&body, proofs) in &mut self.0 {
            for (&owner, proof) in proofs.iter_mut() {
                let before = proof.examined.len();
                proof
                    .examined
                    .retain(|conv, scope| scope.live_for(conversations.get(conv), now));
                if before != proof.examined.len() {
                    self.1.insert((body, owner));
                    changed = true;
                }
            }
        }
        changed
    }

    fn next_expiry(&self, ttl: Duration) -> Option<WallTime> {
        self.0
            .values()
            .flat_map(SortedMap::values)
            .map(|proof| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.proof);
                WallTime(proof.received.0.saturating_add(ttl))
            })
            .min()
    }

    fn retain(&mut self, mut live: impl FnMut(&[u8; 32], &ProcessProof) -> bool) -> bool {
        let mut changed = false;
        self.0.retain(|body, contexts| {
            let before = contexts.len();
            contexts.retain(|conv, proof| {
                if live(conv, proof) {
                    true
                } else {
                    self.1.insert((*body, *conv));
                    false
                }
            });
            changed |= contexts.len() != before;
            !contexts.is_empty()
        });
        changed
    }

    pub(crate) fn dispute_piece(&mut self, piece: crate::piece_history::PieceId) {
        self.retain(|_, proof| proof.piece != piece);
    }

    fn forget_conversation(&mut self, conv_id: [u8; 32]) {
        self.retain(|conv, _| *conv != conv_id);
        for (&body, proofs) in &mut self.0 {
            for (&owner, proof) in proofs.iter_mut() {
                if proof.examined.remove(&conv_id).is_some() {
                    self.1.insert((body, owner));
                }
            }
        }
    }

    pub(crate) fn dispute_position(
        &mut self,
        conv: [u8; 32],
        (cert, stream, position): crate::receiver::EntryPosition,
    ) {
        self.retain(|id, proof| {
            *id != conv
                || proof.cert != cert
                || proof.stream != stream
                || proof.epoch != position.epoch
                || proof.counters.binary_search(&position.counter).is_err()
        });
    }

    fn value(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .flat_map(|(hash, proofs)| {
                    proofs
                        .iter()
                        .map(move |(conv, proof)| Self::proof_value(hash, conv, proof))
                })
                .collect(),
        )
    }

    fn proof_value(hash: &[u8; 32], conv: &[u8; 32], proof: &ProcessProof) -> Value {
        Value::Array(vec![
            b(hash),
            b(conv),
            Value::Uint(proof.generation),
            Value::Uint(proof.received.0.as_secs()),
            Value::Uint(proof.epoch),
            proof.piece.value(),
            b(&proof.cert),
            b(&proof.stream),
            Value::Array(proof.counters.iter().copied().map(Value::Uint).collect()),
            Value::Array(
                proof
                    .examined
                    .iter()
                    .map(|(conv, scope)| scope.value(conv))
                    .collect(),
            ),
        ])
    }

    fn restore(value: &Value) -> Result<Self, WireError> {
        let mut coverage = Self::default();
        for row in value.array()? {
            let row = tuple(row, 10)?;
            let counters = row[8].array()?;
            let unique = sorted_unique(
                counters
                    .iter()
                    .map(Value::uint)
                    .collect::<Result<Vec<_>, _>>()?,
            );
            if unique.is_empty() || unique.len() != counters.len() {
                return Err(WireError::Schema("invalid PROCESS members"));
            }
            let mut examined = ExaminedScopes::new();
            for value in row[9].array()? {
                let (conv, scope) = ExaminedScope::restore(value)?;
                if examined.insert(conv, scope).is_some() {
                    return Err(WireError::Schema("duplicate examined conversation"));
                }
            }
            let proof = ProcessProof {
                generation: row[2].uint()?,
                received: WallTime(Duration::from_secs(row[3].uint()?)),
                epoch: row[4].uint()?,
                piece: crate::piece_history::PieceId::restore(&row[5])?,
                cert: row[6].fixed()?,
                stream: row[7].fixed()?,
                counters: unique,
                examined,
            };
            if coverage
                .0
                .entry(row[0].fixed()?)
                .or_default()
                .insert(row[1].fixed()?, proof)
                .is_some()
            {
                return Err(WireError::Schema("duplicate PROCESS coverage"));
            }
        }
        Ok(coverage)
    }
}

#[derive(Debug)]
pub struct Snapshot {
    pub transaction: TransactionId,
    pub airplane: bool,
    pub self_identity: Option<SelfIdentity>,
    pub pending_contacts: Vec<PendingContact>,
    pub outbound_knocks: Vec<OutboundKnock>,
    pub terminal_knocks: Vec<TerminalKnock>,
    pub inbound_knocks: Vec<InboundKnock>,
    pub accepted_knocks: Vec<AcceptedKnock>,
    pub acceptance_candidates: Vec<AcceptanceCandidate>,
    pub conversations: BTreeMap<[u8; 32], Conversation>,
    pub rings: Vec<SavedRing>,
    pub held: Vec<HeldBox>,
    #[doc(hidden)]
    pub dropped_boxes: DroppedBoxes,
    pub outbox: Vec<CommittedEntry>,
    pub acknowledged: BTreeSet<[u8; 32]>,
    pub batch: ProcessingBatch,
    pub indexers: Vec<(RingKey, Value)>,
    pub census: crate::census::CensusState,
    pub deposit_uploads: Vec<ArchivedDeposit>,
    pub fork_uploads: Vec<VerifiedBox>,
    pub certificate_burns: CertificateBurns,
    pub membership_heals_armed: BTreeSet<[u8; 32]>,
    pub piece_history: PieceHistory,
    pub process_coverage: ProcessCoverage,
    #[doc(hidden)]
    pub depth_checkpoint: Option<crate::kcontrol::DepthCheckpoint>,
    #[doc(hidden)]
    pub own_commit_proofs: BTreeMap<[u8; 32], OwnCommitProof>,
    #[doc(hidden)]
    pub compact_reference_facts: bool,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            transaction: TransactionId(0),
            airplane: false,
            self_identity: None,
            pending_contacts: Vec::new(),
            outbound_knocks: Vec::new(),
            terminal_knocks: Vec::new(),
            inbound_knocks: Vec::new(),
            accepted_knocks: Vec::new(),
            acceptance_candidates: Vec::new(),
            conversations: BTreeMap::new(),
            rings: Vec::new(),
            held: Vec::new(),
            dropped_boxes: DroppedBoxes::default(),
            outbox: Vec::new(),
            acknowledged: BTreeSet::new(),
            batch: ProcessingBatch::default(),
            indexers: Vec::new(),
            census: crate::census::CensusState::default(),
            deposit_uploads: Vec::new(),
            fork_uploads: Vec::new(),
            certificate_burns: CertificateBurns::default(),
            membership_heals_armed: BTreeSet::new(),
            piece_history: PieceHistory::default(),
            process_coverage: ProcessCoverage::default(),
            depth_checkpoint: None,
            own_commit_proofs: BTreeMap::new(),
            compact_reference_facts: false,
        }
    }
}

/// A dependency of one core persistence request. Only touched typed records
/// are encoded. The store chooses and authenticates the linked group root.
#[derive(Default)]
pub struct ReferenceFactDelta {
    rows: BTreeMap<Vec<u8>, (ReferenceFactKind, Option<Value>)>,
    fork_bodies: BTreeSet<[u8; 32]>,
    receipt_before: Option<zeroize::Zeroizing<Vec<u8>>>,
    pub compact: bool,
}

pub type EncodedFactChange<'a> = (&'a [u8], Option<zeroize::Zeroizing<Vec<u8>>>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReferenceFactKind {
    Reader = 0,
    Coverage = 1,
    Piece = 2,
}

impl ReferenceFactDelta {
    pub fn fork_bodies(&self) -> &BTreeSet<[u8; 32]> {
        &self.fork_bodies
    }

    /// Only an eligible app ACK that dirtied one Reader flag, with no other
    /// fact, compaction, or evidence dependency in this persistence request.
    pub fn original_receipt_change(&self) -> Option<(&[u8], &[u8])> {
        if self.compact || !self.fork_bodies.is_empty() || self.rows.len() != 1 {
            return None;
        }
        let (key, (ReferenceFactKind::Reader, Some(_))) = self.rows.first_key_value()? else {
            return None;
        };
        Some((key, self.receipt_before.as_ref()?.as_slice()))
    }

    pub fn encode(&self) -> impl Iterator<Item = EncodedFactChange<'_>> {
        self.rows.iter().map(|(key, (_, row))| {
            (
                key.as_slice(),
                row.as_ref()
                    .map(|v| zeroize::Zeroizing::new(encode_canonical(v))),
            )
        })
    }

    /// A failed or missing prior body cannot confer available fork custody.
    pub fn retain_piece_custody(&mut self, mut pinned: impl FnMut([u8; 32]) -> bool) {
        for (kind, row) in self.rows.values_mut() {
            if *kind == ReferenceFactKind::Piece
                && let Some(Value::Array(fields)) = row
                && let Value::Array(evidence) = &mut fields[4]
            {
                for body in evidence {
                    if let Value::Array(fields) = body
                        && fields[1] == Value::Bool(true)
                    {
                        fields[1] =
                            Value::Bool(pinned(fields[0].fixed().expect("typed body hash")));
                    }
                }
            }
        }
    }
}

impl Drop for ReferenceFactDelta {
    fn drop(&mut self) {
        for (_, row) in self.rows.values_mut() {
            if let Some(row) = row {
                erase_value(row);
            }
        }
    }
}

fn reader_fact_key(
    conv: [u8; 32],
    (cert, stream, position): crate::receiver::EntryPosition,
) -> Value {
    Value::Array(vec![
        Value::Uint(ReferenceFactKind::Reader as u64),
        b(&conv),
        b(&cert),
        b(&stream),
        position.value(),
    ])
}

fn coverage_fact_key(body: [u8; 32], conv: [u8; 32]) -> Value {
    Value::Array(vec![
        Value::Uint(ReferenceFactKind::Coverage as u64),
        b(&body),
        b(&conv),
    ])
}

fn piece_fact_key(piece: crate::piece_history::PieceId) -> Value {
    Value::Array(vec![
        Value::Uint(ReferenceFactKind::Piece as u64),
        piece.value(),
    ])
}

impl ReferenceFactDelta {
    pub(crate) fn forget_reader(
        &mut self,
        conv_id: [u8; 32],
        positions: &[crate::receiver::EntryPosition],
    ) {
        for &position in positions {
            self.rows.insert(
                encode_canonical(&reader_fact_key(conv_id, position)),
                (ReferenceFactKind::Reader, None),
            );
        }
        self.compact = true;
    }

    fn reader(
        &mut self,
        conv: [u8; 32],
        reader: &Reader,
        pos: crate::receiver::EntryPosition,
        acknowledged: &BTreeSet<[u8; 32]>,
        receipt: Option<[u8; 32]>,
    ) {
        if let Some(receipt) = receipt {
            let mut changes = 0;
            let before = reader.position_fact(pos, |id| {
                let consumed = acknowledged.contains(id);
                if consumed && *id == receipt {
                    changes += 1;
                    false
                } else {
                    consumed
                }
            });
            if let Some(mut before) = before {
                if changes == 1 {
                    self.receipt_before = Some(zeroize::Zeroizing::new(encode_canonical(&before)));
                }
                erase_value(&mut before);
            }
        }
        self.fork_bodies.extend(reader.fork_bodies(pos));
        self.rows.insert(
            encode_canonical(&reader_fact_key(conv, pos)),
            (
                ReferenceFactKind::Reader,
                reader.position_fact(pos, |id| acknowledged.contains(id)),
            ),
        );
    }

    fn coverage(&mut self, coverage: &ProcessCoverage, (body, conv): CoverageKey) {
        self.rows.insert(
            encode_canonical(&coverage_fact_key(body, conv)),
            (
                ReferenceFactKind::Coverage,
                coverage
                    .0
                    .get(&body)
                    .and_then(|proofs| proofs.get(&conv))
                    .map(|proof| ProcessCoverage::proof_value(&body, &conv, proof)),
            ),
        );
    }

    fn piece(&mut self, history: &PieceHistory, piece: crate::piece_history::PieceId) {
        self.fork_bodies.extend(history.available_evidence(piece));
        self.rows.insert(
            encode_canonical(&piece_fact_key(piece)),
            (ReferenceFactKind::Piece, history.fact(piece)),
        );
    }
}

impl Snapshot {
    pub(crate) fn forget_listener(
        &mut self,
        conv_id: [u8; 32],
    ) -> Result<Option<Reader>, crate::contract::CommandRejection> {
        let Some(conv) = self.conversations.get(&conv_id) else {
            return Ok(None);
        };
        if conv.author.is_some() || conv.knowledge.is_established() {
            return Err(crate::contract::CommandRejection::ForgetRequiresListener);
        }
        let conv = self
            .conversations
            .remove(&conv_id)
            .expect("checked listener");
        for (id, installed) in conv.reader.audit_entry_ids() {
            if installed {
                self.batch.completed.remove(&id);
                self.acknowledged.remove(&id);
            }
        }
        self.process_coverage.forget_conversation(conv_id);
        self.piece_history.expire(|conv, _| conv != conv_id);
        Ok(Some(conv.reader))
    }

    pub(crate) fn take_reference_delta(&mut self, receipt: Option<[u8; 32]>) -> ReferenceFactDelta {
        let mut delta = ReferenceFactDelta::default();
        delta.compact = std::mem::take(&mut self.compact_reference_facts);
        for (&id, conv) in &mut self.conversations {
            for pos in conv.reader.take_dirty() {
                delta.reader(id, &conv.reader, pos, &self.acknowledged, receipt);
            }
        }
        for key in std::mem::take(&mut self.process_coverage.1) {
            delta.coverage(&self.process_coverage, key);
        }
        for piece in self.piece_history.take_dirty() {
            delta.piece(&self.piece_history, piece);
        }
        delta
    }

    /// Test fixture publication, not a runtime migration path.
    #[doc(hidden)]
    pub fn fixture_reference_facts(&self) -> ReferenceFactDelta {
        let mut delta = ReferenceFactDelta::default();
        for (&id, conv) in &self.conversations {
            for pos in conv.reader.fact_positions() {
                delta.reader(id, &conv.reader, pos, &self.acknowledged, None);
            }
        }
        for (&body, proofs) in &self.process_coverage.0 {
            for &conv in proofs.keys() {
                delta.coverage(&self.process_coverage, (body, conv));
            }
        }
        for id in self.piece_history.fact_ids() {
            delta.piece(&self.piece_history, id);
        }
        delta
    }

    pub(crate) fn consume_original_receipt(&mut self, id: [u8; 32], now: WallTime) -> bool {
        if self.acknowledged.contains(&id) || !self.has_live_receipt(&id, now) {
            return false;
        }
        self.acknowledged.insert(id);
        for conv in self.conversations.values_mut() {
            conv.reader.dirty_receipt(&id);
        }
        true
    }

    fn has_live_receipt(&self, id: &[u8; 32], now: WallTime) -> bool {
        self.conversations.values().any(|conv| {
            conv.reader
                .has_live_receipt(id, &conv.knowledge.clock.recovery_epochs(now), now)
        })
    }

    pub fn with_conversation(knowledge: Knowledge, author: Option<Author>) -> Self {
        Self {
            conversations: BTreeMap::from([(
                knowledge.conv_id,
                Conversation::new(knowledge, author),
            )]),
            ..Self::default()
        }
    }

    pub fn sole_conversation(&self) -> Option<&Conversation> {
        (self.conversations.len() == 1)
            .then(|| self.conversations.values().next())
            .flatten()
    }

    pub fn sole_conversation_mut(&mut self) -> Option<&mut Conversation> {
        if self.conversations.len() == 1 {
            self.conversations.values_mut().next()
        } else {
            None
        }
    }

    pub fn encode(&self, limit: ByteLimit) -> Result<VersionedBytes, StepError> {
        self.encode_state(limit, false, false, &self.held, false)
            .map(|(state, _)| state)
    }

    /// The adapter uses this form for disk: the archive owns exact pending
    /// bytes. The core checkpoint records only descriptors used to resolve them.
    pub fn encode_reference_state(&self, limit: ByteLimit) -> Result<VersionedBytes, StepError> {
        self.encode_state(limit, true, true, &[], false)
            .map(|(state, _)| state)
    }

    /// Compare the entire typed inline checkpoint at the installed inline
    /// transaction. Facts externalized by this encoding are proved separately.
    pub fn same_receipt_inline(&self, installed: VersionedBytes) -> Result<bool, StepError> {
        self.reference_image(ByteLimit(usize::MAX))?
            .same_receipt_inline(installed)
    }

    /// The exact durable projection of the transfer, without reading it back.
    #[doc(hidden)]
    pub fn reference_image(&self, limit: ByteLimit) -> Result<ReferenceImage, StepError> {
        self.reference_image_for_archive(limit, limit)
    }

    pub(crate) fn reference_image_for_archive(
        &self,
        limit: ByteLimit,
        eviction_limit: ByteLimit,
    ) -> Result<ReferenceImage, StepError> {
        let (state, offset) = self.encode_state(limit, true, true, &[], true)?;
        Ok(ReferenceImage {
            transaction: self.transaction,
            state,
            drops: ReferenceDrops {
                dropped: self.dropped_boxes.clone(),
                offset,
                limit: eviction_limit,
            },
        })
    }

    fn checkpoint_outbox(&self) -> impl Iterator<Item = &CommittedEntry> {
        self.outbox.iter().chain(
            self.conversations
                .values()
                .filter_map(|conv| conv.author.as_ref().and_then(Author::pending_committed)),
        )
    }

    #[doc(hidden)]
    pub fn take_archive_uploads(&mut self, held: Vec<HeldBox>) -> ArchiveUploads {
        let mut held_owners = BTreeMap::new();
        if !held.is_empty() {
            let bodies: BTreeSet<_> = held.iter().map(|(_, boxed, _)| boxed.body_hash()).collect();
            for entry in self.checkpoint_outbox() {
                let body = entry.boxed.body_hash();
                if bodies.contains(&body) {
                    held_owners.entry(body).or_insert(entry.conv_id);
                }
            }
        }
        ArchiveUploads {
            held,
            held_owners,
            own_commit_blob_ref: self
                .conversations
                .values()
                .filter_map(|conv| conv.author.as_ref()?.pending_committed())
                .find_map(CommittedEntry::own_blob_ref),
            deposits: std::mem::take(&mut self.deposit_uploads),
            fork: std::mem::take(&mut self.fork_uploads),
            processing: self.batch.processing.values().cloned().collect(),
            census: self
                .census
                .records
                .iter()
                .filter(|record| !record.boxed.is_archived())
                .cloned()
                .collect(),
            acceptances: self
                .accepted_knocks
                .iter()
                .flat_map(|row| {
                    row.drops()
                        .values()
                        .filter(|drop| !drop.boxed.is_archived())
                        .map(|drop| (drop.boxed.clone(), row.reanswer_until))
                })
                .collect(),
        }
    }

    pub(crate) fn encode_transaction(
        &self,
        limit: ByteLimit,
        new_boxes: &[HeldBox],
        reference_facts: bool,
    ) -> Result<VersionedBytes, StepError> {
        self.encode_state(limit, false, reference_facts, new_boxes, false)
            .map(|(state, _)| state)
    }

    fn encode_state(
        &self,
        limit: ByteLimit,
        journal_references: bool,
        reference_facts: bool,
        held: &[HeldBox],
        after_transfer: bool,
    ) -> Result<(VersionedBytes, usize), StepError> {
        let local = self.local_identity()?;
        if self
            .conversations
            .iter()
            .any(|(id, conv)| id != &conv.knowledge.conv_id)
        {
            return Err(StepError::InvalidInput);
        }
        let outbox: Vec<_> = self
            .checkpoint_outbox()
            .map(|entry| committed_value(entry, journal_references))
            .collect();
        let mut value = Value::Array(vec![
            Value::Uint(u64::from(STATE_SCHEMA.0)),
            Value::Uint(self.transaction.0),
            Value::Bool(self.airplane),
            Value::Array(
                self.conversations
                    .values()
                    .map(|conv| conv.value(reference_facts))
                    .collect(),
            ),
            Value::Array(self.rings.iter().map(saved_ring_value).collect()),
            Value::Array(
                held.iter()
                    .map(|(shelf, boxed, received)| {
                        Value::Array(vec![
                            shelf.value(),
                            boxed.transfer_value(),
                            Value::Uint(received.0.as_secs()),
                        ])
                    })
                    .collect(),
            ),
            Value::Array(outbox),
            Value::Array(if reference_facts {
                Vec::new()
            } else {
                self.acknowledged.iter().map(|id| b(id)).collect()
            }),
            Value::Array(vec![
                Value::Uint(self.batch.number),
                Value::Array(self.batch.completed.iter().map(|id| b(id)).collect()),
                Value::Bool(self.batch.marker_durable),
                self.batch
                    .remaining
                    .as_ref()
                    .map_or(Value::Null, |remaining| {
                        Value::Array(remaining.iter().map(|id| b(id)).collect())
                    }),
                self.batch.processing_value(journal_references),
                self.batch
                    .wipe_cutoff
                    .map_or(Value::Null, |wall| Value::Uint(wall.0.as_secs())),
            ]),
            Value::Array(
                self.indexers
                    .iter()
                    .map(|(ring, value)| {
                        Value::Array(vec![
                            Value::Uint(ring.connection.0),
                            Value::Uint(if ring.family == AddressFamily::Ipv4 {
                                4
                            } else {
                                6
                            }),
                            value.clone(),
                        ])
                    })
                    .collect(),
            ),
            self.census_checkpoint(journal_references, after_transfer),
            local.map(local_identity_value).unwrap_or(Value::Null),
            Value::Array(
                self.deposit_uploads
                    .iter()
                    .filter(|_| !journal_references)
                    .map(ArchivedDeposit::value)
                    .collect(),
            ),
            Value::Array(
                self.fork_uploads
                    .iter()
                    .filter(|_| !journal_references)
                    .map(|boxed| {
                        Value::Array(vec![boxed.placement().value(), boxed.transfer_value()])
                    })
                    .collect(),
            ),
            self.certificate_burns.value(),
            Value::Array(self.membership_heals_armed.iter().map(|id| b(id)).collect()),
            if reference_facts {
                Value::Array(Vec::new())
            } else {
                self.piece_history.value()
            },
            if reference_facts {
                Value::Array(Vec::new())
            } else {
                self.process_coverage.value()
            },
            self.depth_checkpoint
                .map_or(Value::Null, crate::kcontrol::DepthCheckpoint::value),
            self.self_identity
                .as_ref()
                .map_or(Value::Null, |identity| identity.card().value()),
            Value::Array(
                self.outbound_knocks
                    .iter()
                    .map(|row| Value::Array(vec![Value::Uint(0), row.value()]))
                    .chain(
                        self.terminal_knocks
                            .iter()
                            .map(|row| Value::Array(vec![Value::Uint(1), row.value()])),
                    )
                    .collect(),
            ),
            Value::Array(
                self.inbound_knocks
                    .iter()
                    .map(InboundKnock::value)
                    .collect(),
            ),
            Value::Array(
                self.accepted_knocks
                    .iter()
                    .map(|row| row.value(journal_references))
                    .collect(),
            ),
            Value::Array(
                self.acceptance_candidates
                    .iter()
                    .map(AcceptanceCandidate::value)
                    .collect(),
            ),
            Value::Array(
                self.pending_contacts
                    .iter()
                    .map(PendingContact::value)
                    .collect(),
            ),
            Value::Array(Vec::new()),
        ]);
        let mut bytes = encode_canonical(&value);
        erase_value(&mut value);
        // The final field is encoded separately so the file owner can price
        // the selected eviction prefix without decoding the prepared image.
        bytes.pop().expect("one-byte empty array tail");
        let offset = bytes.len();
        bytes.extend(encode_canonical(&self.dropped_boxes.value()));
        let state = VersionedBytes {
            version: STATE_SCHEMA,
            bytes: BoundedBytes::new(bytes, limit).map_err(|_| StepError::InvalidInput)?,
        };
        Ok((state, offset))
    }

    fn census_checkpoint(&self, journal_references: bool, after_transfer: bool) -> Value {
        let mut value = self.census.checkpoint(journal_references);
        // The strict transfer decoder groups exact records before descriptors.
        // Preserve that ordering in the installed image when both coexist.
        if after_transfer
            && let Value::Array(fields) = &mut value
            && let Value::Array(rows) = &mut fields[2]
            && self.census.records.iter().any(|r| !r.boxed.is_archived())
            && self.census.records.iter().any(|r| r.boxed.is_archived())
        {
            let mut previous = std::mem::take(rows).into_iter();
            let mut archived = Vec::new();
            for (row, record) in previous.by_ref().zip(&self.census.records) {
                if record.boxed.is_archived() {
                    archived.push(row);
                } else {
                    rows.push(row);
                }
            }
            rows.extend(archived);
            rows.extend(previous);
        }
        value
    }
    fn local_identity(&self) -> Result<Option<&LocalIdentity>, StepError> {
        let mut writers = self
            .conversations
            .values()
            .filter_map(|conv| conv.author.as_ref());
        let first = self
            .self_identity
            .as_ref()
            .map(SelfIdentity::local)
            .or_else(|| writers.next().map(|author| &author.identity.local));
        let Some(first) = first else {
            return Ok(None);
        };
        if writers.any(|author| !Arc::ptr_eq(first, &author.identity.local)) {
            return Err(StepError::InvalidInput);
        }
        Ok(Some(first))
    }
    pub fn decode(state: VersionedBytes) -> Result<Self, StepError> {
        Self::decode_state(state, None)
    }

    pub fn decode_reference_state(
        state: VersionedBytes,
        mut resolve: impl FnMut([u8; 32]) -> Option<Vec<u8>>,
    ) -> Result<Self, StepError> {
        Self::decode_state(state, Some(&mut resolve))
    }

    /// Exact non-serving archive pins selected by the installed image.
    pub fn acceptance_references(&self) -> BTreeSet<([u8; 32], u64)> {
        self.live_acceptance_references(WallTime(Duration::ZERO))
    }

    pub fn live_acceptance_references(&self, now: WallTime) -> BTreeSet<([u8; 32], u64)> {
        self.accepted_knocks
            .iter()
            .filter(|row| row.reanswer_until > now)
            .flat_map(|row| {
                row.drops()
                    .values()
                    .map(|drop| (drop.boxed.body_hash(), row.reanswer_until.0.as_secs()))
            })
            .collect()
    }

    /// Check the original reply while the archive lends its already verified
    /// body. A placed tenant copy does not substitute for a missing cache pin.
    pub fn validate_acceptance_body(&self, body: &VerifiedBox, expiry: u64) -> bool {
        let descriptor = body.archive_descriptor();
        self.accepted_knocks.iter().any(|row| {
            row.reanswer_until.0.as_secs() == expiry
                && row
                    .drops()
                    .values()
                    .any(|drop| drop.boxed.archive_descriptor() == descriptor)
                && self
                    .inbound_knocks
                    .iter()
                    .find(|knock| knock.opened.keys.thread_id == row.thread_id)
                    .is_some_and(|inbound| row.validate_body(inbound, body).is_ok())
        })
    }

    /// Hydrate precisely the fact projection selected by the same installed
    /// image. Call before any calendar policy, body repair or typed audit.
    pub fn restore_reference_facts<'a>(
        &mut self,
        rows: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<(), StepError> {
        self.parse_reference_facts(rows)
            .map_err(|_| StepError::InvalidInput)
    }

    fn parse_reference_facts<'a>(
        &mut self,
        rows: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<(), WireError> {
        const BAD: WireError = WireError::Schema("reference facts");
        if !self.acknowledged.is_empty()
            || !self.process_coverage.0.is_empty()
            || self.piece_history.fact_ids().next().is_some()
            || self
                .conversations
                .values()
                .any(|c| c.reader.fact_positions().next().is_some())
        {
            return Err(BAD);
        }
        let mut reader_rows = BTreeMap::<[u8; 32], Vec<Value>>::new();
        let mut proof_rows = Vec::new();
        let mut piece_rows = Vec::new();
        let mut receipt_flags = BTreeMap::new();
        for (key, row) in rows {
            let key = decode_strict(key)?;
            let fields = key.array()?;
            let mut row = decode_strict(row)?;
            let parsed = (|| {
                match fields.first().ok_or(BAD)?.uint()? {
                    0 => {
                        let fields = tuple(&key, 5)?;
                        let conv = fields[1].fixed()?;
                        if !self.conversations.contains_key(&conv) {
                            return Err(BAD);
                        }
                        let reader = tuple(&row, 2)?;
                        let position = tuple(&reader[0], 3)?;
                        if position[0] != fields[2] || position[1] != fields[4] {
                            return Err(BAD);
                        }
                        let branches = position[2].array()?;
                        let flags = reader[1].array()?;
                        if branches.len() != flags.len() {
                            return Err(BAD);
                        }
                        for (branch, flag) in branches.iter().zip(flags) {
                            let branch = tuple(branch, 7)?;
                            if branch[4] != fields[3] {
                                return Err(BAD);
                            }
                            let Value::Bool(consumed) = *flag else {
                                return Err(BAD);
                            };
                            if branch[3].uint()? != 0 && branch[6] != Value::Null {
                                let id = branch[1].fixed()?;
                                if receipt_flags
                                    .insert(id, consumed)
                                    .is_some_and(|flag| flag != consumed)
                                {
                                    return Err(BAD);
                                }
                            } else if consumed {
                                return Err(BAD);
                            }
                        }
                        reader_rows.entry(conv).or_default().push(reader[0].clone());
                    }
                    1 => {
                        let fields = tuple(&key, 3)?;
                        let proof = tuple(&row, 10)?;
                        if proof[..2] != fields[1..]
                            || !self.conversations.contains_key(&proof[1].fixed()?)
                        {
                            return Err(BAD);
                        }
                        proof_rows.push(std::mem::replace(&mut row, Value::Null));
                    }
                    2 => {
                        let fields = tuple(&key, 2)?;
                        let piece = tuple(&row, 5)?;
                        if tuple(&fields[1], 3)? != &piece[..3] {
                            return Err(BAD);
                        }
                        piece_rows.push(std::mem::replace(&mut row, Value::Null));
                    }
                    _ => return Err(BAD),
                }
                Ok(())
            })();
            erase_value(&mut row);
            parsed?;
        }
        for (id, records) in reader_rows {
            let conv = self
                .conversations
                .get_mut(&id)
                .expect("validated conversation");
            let Value::Array(mut parts) = conv.reader.checkpoint_value(true) else {
                unreachable!()
            };
            parts[0] = Value::Array(records);
            let mut value = Value::Array(parts);
            let restored = Reader::restore_in(&value, Some(id));
            erase_value(&mut value);
            conv.reader = restored.map_err(|_| BAD)?;
        }
        self.acknowledged = receipt_flags
            .into_iter()
            .filter_map(|(id, flag)| flag.then_some(id))
            .collect();
        self.process_coverage = ProcessCoverage::restore(&Value::Array(proof_rows))?;
        self.piece_history = PieceHistory::restore(&Value::Array(piece_rows))?;
        Ok(())
    }

    fn decode_state(
        state: VersionedBytes,
        resolve: Option<&mut dyn FnMut([u8; 32]) -> Option<Vec<u8>>>,
    ) -> Result<Self, StepError> {
        if state.version != STATE_SCHEMA {
            return Err(StepError::UnsupportedStoreSchema);
        }
        let mut value =
            decode_strict(state.bytes.as_slice()).map_err(|_| StepError::InvalidInput)?;
        let parsed = parse_snapshot(&value, resolve);
        erase_value(&mut value);
        parsed.map_err(|_| StepError::InvalidInput)
    }
    /// Erase policy runs before ordinary networking. Restored pending reservations
    /// are already absent but their high-water mark was encoded and survives.
    pub fn erase_expired(&mut self, now: WallTime, ttl: Duration) -> bool {
        self.erase_due(now, ttl, true, true, true, true)
    }

    pub(crate) fn outbox_expiry(&self, entry: &CommittedEntry, now: WallTime) -> WallTime {
        let Some(conv) = self.conversations.get(&entry.conv_id) else {
            return now;
        };
        let family = conv.knowledge.clock;
        if family.epoch(now) != entry.position.epoch {
            return now;
        }
        entry
            .position
            .epoch
            .checked_add(1)
            .and_then(|next| family.boundary(next))
            .map_or(entry.expires, |turn| entry.expires.min(turn))
    }

    fn accepted_knock_threads(&self) -> BTreeSet<[u8; 32]> {
        self.accepted_knocks
            .iter()
            .map(|row| row.thread_id)
            .collect()
    }

    fn next_inbound_knock_prune(&self) -> Option<WallTime> {
        let accepted = self.accepted_knock_threads();
        self.inbound_knocks
            .iter()
            .filter(|row| !accepted.contains(&row.opened.keys.thread_id))
            .map(inbound_knock_prune_at)
            .min()
    }

    fn prune_unaccepted_inbound_knocks(&mut self, now: WallTime) -> bool {
        let accepted = self.accepted_knock_threads();
        let before = self.inbound_knocks.len();
        self.inbound_knocks.retain(|row| {
            accepted.contains(&row.opened.keys.thread_id) || now < inbound_knock_prune_at(row)
        });
        self.inbound_knocks.len() != before
    }

    /// Derive from typed rows, on restore or after wall compaction only.
    pub(crate) fn next_expiry(&self, now: WallTime, ttl: Duration) -> Option<WallTime> {
        self.held
            .iter()
            .map(|(_, _, received)| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.held);
                *received
            })
            .chain(self.census.records.iter().map(|record| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.census);
                record.received
            }))
            .chain(self.batch.processing.values().map(|(_, received)| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.processing);
                *received
            }))
            .map(|received| WallTime(received.0.saturating_add(ttl)))
            .chain(self.outbox.iter().map(|entry| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.outbox);
                self.outbox_expiry(entry, now)
            }))
            .chain(
                self.accepted_knocks
                    .iter()
                    .filter(|row| row.cached())
                    .map(|row| row.reanswer_until),
            )
            .chain(self.conversations.values().flat_map(|conv| {
                conv.reader
                    .next_expiry()
                    .into_iter()
                    .chain(conv.prekeys.next_expiry())
            }))
            .chain(self.process_coverage.next_expiry(ttl))
            .chain(
                self.outbound_knocks
                    .iter()
                    .filter(|row| !row.window_closed)
                    .filter_map(OutboundKnock::post_until),
            )
            .chain(self.dropped_boxes.next_expiry())
            .chain(self.next_inbound_knock_prune())
            .min()
    }

    pub(crate) fn recovery_floor_changed(&self, previous: WallTime, now: WallTime) -> bool {
        previous != now
            && self.conversations.values().any(|conv| {
                let family = conv.knowledge.clock;
                family.recovery_epochs(previous).start() != family.recovery_epochs(now).start()
            })
    }

    pub(crate) fn erase_due(
        &mut self,
        now: WallTime,
        ttl: Duration,
        wall_due: bool,
        epoch_due: bool,
        backwards: bool,
        expire_held: bool,
    ) -> bool {
        // Outbox entries require exact current-family epoch, not just a
        // lower recovery floor. A backwards turn can invalidate one before its cut.
        let mut opening_changed = false;
        if wall_due || backwards {
            self.outbox.retain(|entry| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.outbox);
                let Some(conv) = self.conversations.get_mut(&entry.conv_id) else {
                    return false;
                };
                let live =
                    entry.expires > now && conv.knowledge.clock.epoch(now) == entry.position.epoch;
                if !live
                    && let Some(opening) = &mut conv.opening
                    && let crate::opening::LocalOpening::Committed(transaction, anchor) =
                        opening.local
                    && transaction == entry.transaction
                {
                    opening.local = crate::opening::LocalOpening::Failed(anchor);
                    opening_changed = true;
                }
                live
            });
        }
        if !wall_due && !epoch_due {
            return opening_changed;
        }
        if wall_due && expire_held {
            self.held.retain(|(_, _, received)| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.held);
                now.0 < received.0.saturating_add(ttl)
            });
        }
        let mut acceptance_changed = false;
        if wall_due {
            self.census.records.retain(|record| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.census);
                now.0 < record.received.0.saturating_add(ttl)
            });
            for row in &mut self.accepted_knocks {
                acceptance_changed |= row.expire(now);
            }
            for thread in &mut self.outbound_knocks {
                acceptance_changed |= thread.close_window(now);
            }
            acceptance_changed |= self.prune_unaccepted_inbound_knocks(now);
        }
        let expired_processing = wall_due && self.batch.erase_expired(now, ttl);
        let mut evidence_changed = false;
        let mut publications_changed = false;
        let mut expired_receipts = Vec::new();
        for conv in self.conversations.values_mut() {
            if wall_due {
                opening_changed |= conv.prekeys.erase_due(now);
            }
            let first = *conv.knowledge.clock.recovery_epochs(now).start();
            if let Some(opening) = &mut conv.opening {
                let before = opening.blocked.len();
                opening.blocked.retain(|(position, _), link| {
                    position.epoch >= first && self.batch.processing.contains_key(&link.box_id)
                });
                if before != opening.blocked.len() {
                    opening.peer.failed |= opening.peer.first_content.is_none();
                    opening_changed = true;
                }
            }
            let expired = conv
                .reader
                .expire_receipts(wall_due.then_some(now), epoch_due.then_some(first));
            evidence_changed |= !expired.is_empty();
            evidence_changed |= conv
                .reader
                .expire_missing_parents(wall_due.then_some(now), epoch_due.then_some(first));
            expired_receipts.extend(expired);
            if epoch_due {
                publications_changed |= conv.prune_expired_publications(first);
                let (changed, erased) = conv.reader.erase_before(first);
                evidence_changed |= changed;
                for id in erased {
                    expired_receipts.push(id);
                    self.batch.completed.remove(&id);
                }
            }
        }
        for id in expired_receipts {
            if self.acknowledged.contains(&id) && !self.has_live_receipt(&id, now) {
                self.acknowledged.remove(&id);
            }
        }
        if opening_changed {
            self.retire_unowned_processing();
        }
        let fact_expiry = evidence_changed
            | self
                .process_coverage
                .expire(&self.conversations, now, ttl, wall_due, epoch_due)
            | (epoch_due
                && self.piece_history.expire(|conv, epoch| {
                    self.conversations.get(&conv).is_some_and(|state| {
                        epoch >= *state.knowledge.clock.recovery_epochs(now).start()
                    })
                }));
        self.compact_reference_facts |= fact_expiry;
        expired_processing
            | (wall_due && self.dropped_boxes.prune_dropped(now))
            | fact_expiry
            | publications_changed
            | acceptance_changed
            | opening_changed
    }

    pub(crate) fn retire_placed(&mut self, placed: &BTreeSet<TransactionId>) {
        for exact in self
            .outbox
            .iter()
            .filter(|entry| placed.contains(&entry.transaction))
        {
            if let Some(opening) = self
                .conversations
                .get_mut(&exact.conv_id)
                .and_then(|conv| conv.opening.as_mut())
                && let crate::opening::LocalOpening::Committed(tx, entry) = opening.local
                && tx == exact.transaction
            {
                opening.local = crate::opening::LocalOpening::Placed(entry);
            }
        }
        self.outbox
            .retain(|entry| !placed.contains(&entry.transaction));
    }

    pub fn fork_body_references(&self) -> BTreeSet<[u8; 32]> {
        self.conversations
            .values()
            .flat_map(|conv| conv.reader.all_fork_bodies())
            .chain(
                self.piece_history
                    .evidence_bodies()
                    .filter_map(|(hash, present)| present.then_some(hash)),
            )
            .collect()
    }

    pub fn restore_archive_deposits(
        &mut self,
        deposits: Vec<ArchivedDeposit>,
    ) -> Result<(), StepError> {
        use crate::directory::{Admission, Directory};
        let mut dirs = std::collections::HashMap::new();
        for (ring, value) in &mut self.indexers {
            dirs.insert(
                *ring,
                Directory::restore(value, airgraph_wire::v0::N_IDX, usize::MAX, usize::MAX)
                    .map_err(|_| StepError::InvalidInput)?,
            );
        }
        for deposit in deposits {
            if let Some(dir) = dirs.get_mut(&deposit.ring)
                && dir.epoch() == deposit.epoch
                && !matches!(
                    dir.admit_deposit(deposit.shelf, deposit.epoch, deposit.boxed, &[]),
                    Admission::Accepted | Admission::Duplicate
                )
            {
                return Err(StepError::InvalidInput);
            }
        }
        for (ring, value) in &mut self.indexers {
            *value = dirs.remove(ring).expect("saved indexer").snapshot();
        }
        Ok(())
    }
}

fn saved_ring_value(ring: &SavedRing) -> Value {
    Value::Array(vec![
        Value::Uint(ring.context.ring.connection.0),
        Value::Uint(if ring.context.ring.family == AddressFamily::Ipv4 {
            4
        } else {
            6
        }),
        Value::Uint(ring.context.generation.0),
        b(&ring.peer.id),
        airgraph_wire::schema::pointer_value(ring.peer.pointer),
        Value::Uint(ring.epoch),
        Value::Array(
            ring.seeds
                .iter()
                .map(|pointer| airgraph_wire::schema::pointer_value(*pointer))
                .collect(),
        ),
    ])
}
fn author_value(author: &Author) -> Value {
    let parents = author
        .pending_committed()
        .map(|entry| vec![entry.entry_id])
        .unwrap_or_else(|| author.parents().to_vec());
    Value::Array(vec![
        b(&author.identity.stream_index),
        author.tip.value(),
        author
            .high_water()
            .map(Position::value)
            .unwrap_or(Value::Null),
        Value::Array(parents.iter().map(|id| b(id)).collect()),
        author
            .pending_committed()
            .map(|entry| entry.position)
            .or_else(|| author.head_position())
            .map_or(Value::Null, Position::value),
    ])
}
fn local_identity_value(identity: &LocalIdentity) -> Value {
    Value::Array(vec![
        b(identity.persona_seed.as_bytes()),
        b(identity.device_seed.as_bytes()),
        identity.cert.value(),
    ])
}

fn parse_local_identity(value: &Value) -> Result<Arc<LocalIdentity>, WireError> {
    let a = tuple(value, 3)?;
    let local = LocalIdentity {
        persona_seed: Secret::new(a[0].fixed()?),
        device_seed: Secret::new(a[1].fixed()?),
        cert: DeviceCert::from_value(&a[2])?,
    };
    local
        .validate()
        .map_err(|_| WireError::Schema("local identity"))?;
    Ok(Arc::new(local))
}

fn parse_author(
    value: &Value,
    knowledge: &Knowledge,
    local: &Arc<LocalIdentity>,
) -> Result<Author, WireError> {
    let a = tuple(value, 5)?;
    let identity = WriterIdentity {
        local: Arc::clone(local),
        stream_index: a[0].fixed()?,
    };
    identity
        .validate(knowledge)
        .map_err(|_| WireError::Schema("writer authority"))?;
    let position = |value: &Value| {
        (value != &Value::Null)
            .then(|| Position::from_value(value))
            .transpose()
    };
    let high_water = position(&a[2])?;
    let head_position = position(&a[4])?;
    let parents: Vec<_> = a[3]
        .array()?
        .iter()
        .map(Value::fixed)
        .collect::<Result<_, _>>()?;
    if head_position > high_water || head_position.is_none() != parents.is_empty() {
        return Err(WireError::Schema("writer head position"));
    }
    Ok(Author::restore(
        identity,
        Tip::from_value(&a[1])?,
        high_water,
        head_position,
        parents,
    ))
}
fn committed_value(entry: &CommittedEntry, journal_reference: bool) -> Value {
    let reference = if journal_reference {
        entry.boxed.clone().into_archive().transfer_value()
    } else {
        entry.boxed.transfer_value()
    };
    Value::Array(vec![
        entry.position.value(),
        b(&entry.entry_id),
        reference,
        Value::Uint(entry.received.0.as_secs()),
        Value::Uint(entry.expires.0.as_secs()),
        Value::Uint(entry.transaction.0),
        b(&entry.conv_id),
        b(&entry.stream_index),
        Value::Array(entry.preceding_ids.iter().map(|id| b(id)).collect()),
        Value::Array(
            entry
                .control_offsets
                .iter()
                .map(|&offset| Value::Uint(offset as u64))
                .collect(),
        ),
    ])
}

fn snapshot_transaction(state: &VersionedBytes) -> Result<TransactionId, StepError> {
    if state.version != STATE_SCHEMA {
        return Err(StepError::UnsupportedStoreSchema);
    }
    let mut value = decode_strict(state.bytes.as_slice()).map_err(|_| StepError::InvalidInput)?;
    let result = tuple(&value, SNAPSHOT_FIELDS).and_then(|fields| {
        if fields[0].uint()? != u64::from(STATE_SCHEMA.0) {
            return Err(WireError::Schema("state version"));
        }
        Ok(TransactionId(fields[1].uint()?))
    });
    erase_value(&mut value);
    result.map_err(|_| StepError::InvalidInput)
}

fn snapshot_inline_parts(bytes: &[u8]) -> Result<(&[u8], &[u8]), StepError> {
    let mut decoder = minicbor::Decoder::new(bytes);
    let bad = |_| StepError::InvalidInput;
    decoder.array().map_err(bad)?;
    decoder.u32().map_err(bad)?;
    let start = decoder.position();
    decoder.u64().map_err(bad)?;
    Ok((&bytes[..start], &bytes[decoder.position()..]))
}

fn parse_snapshot(
    value: &Value,
    mut resolve: Option<&mut dyn FnMut([u8; 32]) -> Option<Vec<u8>>>,
) -> Result<Snapshot, WireError> {
    let fields = tuple(value, SNAPSHOT_FIELDS)?;
    if fields[0].uint()? != u64::from(STATE_SCHEMA.0) {
        return Err(WireError::Schema("state version"));
    }
    let Value::Bool(airplane) = fields[2] else {
        return Err(WireError::Schema("airplane"));
    };
    let local = if fields[11] == Value::Null {
        None
    } else {
        Some(parse_local_identity(&fields[11])?)
    };
    let self_identity = if fields[19] == Value::Null {
        None
    } else {
        let bad = WireError::Schema("self identity");
        let local = Arc::clone(local.as_ref().ok_or(bad)?);
        Some(SelfIdentity::restore(Card::from_value(&fields[19])?, local).map_err(|_| bad)?)
    };
    let required_identity = || {
        self_identity
            .as_ref()
            .ok_or(WireError::Schema("knock identity"))
    };
    let mut outbound_knocks = Vec::new();
    let mut terminal_knocks = Vec::new();
    for row in fields[20].array()? {
        let fields = tuple(row, 2)?;
        match fields[0].uint()? {
            0 => outbound_knocks.push(OutboundKnock::restore(&fields[1], required_identity()?)?),
            1 => terminal_knocks.push(TerminalKnock::restore(&fields[1], required_identity()?)?),
            _ => return Err(WireError::Schema("outbound knock owner")),
        }
    }
    let inbound_knocks: Vec<InboundKnock> = fields[21]
        .array()?
        .iter()
        .map(|row| InboundKnock::restore(row, required_identity()?))
        .collect::<Result<_, _>>()?;
    let mut contact_ids = BTreeSet::new();
    let ids = outbound_knocks
        .iter()
        .map(|row| row.thread.keys.thread_id)
        .chain(terminal_knocks.iter().map(|row| row.thread_id))
        .chain(inbound_knocks.iter().map(|row| row.opened.keys.thread_id))
        .chain(outbound_knocks.iter().filter_map(|row| row.request_id))
        .chain(terminal_knocks.iter().filter_map(|row| row.request_id));
    for id in ids {
        if !contact_ids.insert(id) {
            return Err(WireError::Schema("duplicate contact identifier"));
        }
    }
    let accepted_knocks =
        restore_accepted_knocks(&fields[22], &inbound_knocks, self_identity.as_ref())?;
    let acceptance_candidates = restore_acceptance_candidates(
        &fields[23],
        &outbound_knocks,
        &terminal_knocks,
        self_identity.as_ref(),
    )?;
    for row in &terminal_knocks {
        row.check_binding(&acceptance_candidates)?;
    }
    let mut pending_contacts = Vec::new();
    for row in fields[24].array()? {
        let request = PendingContact::restore(row, required_identity()?)?;
        if !contact_ids.insert(request.request_id) {
            return Err(WireError::Schema("duplicate contact request"));
        }
        pending_contacts.push(request);
    }
    let mut conversations = BTreeMap::new();
    for value in fields[3].array()? {
        let conversation = Conversation::restore(value, local.as_ref())?;
        if conversations
            .insert(conversation.knowledge.conv_id, conversation)
            .is_some()
        {
            return Err(WireError::Schema("duplicate conversation id"));
        }
    }
    let mut rings = Vec::new();
    for ring in fields[4].array()? {
        let r = tuple(ring, 7)?;
        let family = match r[1].uint()? {
            4 => AddressFamily::Ipv4,
            6 => AddressFamily::Ipv6,
            _ => return Err(WireError::Schema("ring family")),
        };
        let pointer = airgraph_wire::schema::parse_pointer(&r[4])?;
        if pointer.is_ipv4() != (family == AddressFamily::Ipv4) {
            return Err(WireError::Schema("ring pointer family"));
        }
        let seeds = r[6]
            .array()?
            .iter()
            .map(airgraph_wire::schema::parse_pointer)
            .collect::<Result<Vec<_>, _>>()?;
        if seeds
            .iter()
            .any(|pointer| pointer.is_ipv4() != (family == AddressFamily::Ipv4))
        {
            return Err(WireError::Schema("seed family"));
        }
        rings.push(SavedRing {
            context: GenerationContext {
                ring: RingKey {
                    connection: ConnectionId(r[0].uint()?),
                    family,
                },
                generation: Generation(r[2].uint()?),
            },
            peer: Peer {
                id: r[3].fixed()?,
                pointer,
            },
            epoch: r[5].uint()?,
            seeds,
        });
    }
    let mut held = Vec::new();
    for item in fields[5].array()? {
        let item = tuple(item, 3)?;
        let shelf = Shelf::from_value(&item[0])?;
        let boxed = VerifiedBox::transfer_restore(&item[1], shelf)?;
        held.push((shelf, boxed, WallTime(Duration::from_secs(item[2].uint()?))));
    }
    let mut outbox = Vec::new();
    let mut committed_transactions = BTreeSet::new();
    for item in fields[6].array()? {
        let item = tuple(item, 10)?;
        let boxed = if let Value::Bytes(bytes) = &item[2] {
            let frame = airgraph_wire::schema::BoxFrame::decode(bytes)?;
            let placement = Shelf::from_placement(frame.placement);
            VerifiedBox::verify(bytes.clone(), placement)
                .map_err(|_| WireError::Schema("committed box"))?
        } else {
            let fields = tuple(&item[2], 4)?;
            let placement = Shelf::from_value(&fields[1])?;
            let archived = VerifiedBox::transfer_restore(&item[2], placement)?;
            if let Some(resolve) = resolve.as_deref_mut() {
                archived.materialize(resolve).map_err(|error| {
                    WireError::Schema(match error {
                        BoxReadError::Bytes => "missing committed box",
                        BoxReadError::Outer => "committed box",
                        BoxReadError::Metadata => "committed box metadata",
                    })
                })?
            } else {
                archived
            }
        };
        let entry = CommittedEntry {
            blob_ref: None,
            conv_id: item[6].fixed()?,
            stream_index: item[7].fixed()?,
            transaction: TransactionId(item[5].uint()?),
            position: Position::from_value(&item[0])?,
            control_offsets: item[9]
                .array()?
                .iter()
                .map(|offset| {
                    usize::try_from(offset.uint()?).map_err(|_| WireError::Schema("control offset"))
                })
                .collect::<Result<_, _>>()?,
            preceding_ids: item[8]
                .array()?
                .iter()
                .map(Value::fixed)
                .collect::<Result<_, _>>()?,
            entry_id: item[1].fixed()?,
            boxed,
            received: WallTime(Duration::from_secs(item[3].uint()?)),
            expires: WallTime(Duration::from_secs(item[4].uint()?)),
        };
        let owner = conversations
            .get(&entry.conv_id)
            .and_then(|conv| conv.author.as_ref());
        if entry.preceding_ids.len() as u64 > entry.position.counter
            || entry
                .control_offsets
                .iter()
                .any(|&offset| offset as u64 >= entry.count())
            || entry
                .control_offsets
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || owner.is_none_or(|author| {
                author.identity.stream_index != entry.stream_index
                    || author
                        .high_water()
                        .is_none_or(|position| position < entry.position)
            })
            || entry.transaction.0 > fields[1].uint()?
            || !committed_transactions.insert(entry.transaction)
        {
            return Err(WireError::Schema("committed stream"));
        }
        outbox.push(entry);
    }
    let mut indexers = Vec::new();
    for item in fields[9].array()? {
        let item = tuple(item, 3)?;
        let family = match item[1].uint()? {
            4 => AddressFamily::Ipv4,
            6 => AddressFamily::Ipv6,
            _ => return Err(WireError::Schema("indexer family")),
        };
        crate::directory::Directory::restore(
            &item[2],
            airgraph_wire::v0::N_IDX,
            usize::MAX,
            usize::MAX,
        )?;
        indexers.push((
            RingKey {
                connection: ConnectionId(item[0].uint()?),
                family,
            },
            item[2].clone(),
        ));
    }
    let blocked: BTreeSet<_> = conversations
        .values()
        .filter_map(|conv| conv.opening.as_ref())
        .flat_map(|opening| opening.blocked.values().map(|link| link.box_id))
        .collect();
    let snapshot = Snapshot {
        transaction: TransactionId(fields[1].uint()?),
        airplane,
        self_identity,
        outbound_knocks,
        terminal_knocks,
        inbound_knocks,
        accepted_knocks,
        acceptance_candidates,
        pending_contacts,
        conversations,
        rings,
        held,
        dropped_boxes: DroppedBoxes::restore(&fields[25])?,
        outbox,
        acknowledged: fields[7]
            .array()?
            .iter()
            .map(Value::fixed)
            .collect::<Result<_, _>>()?,
        batch: ProcessingBatch::restore(&fields[8], &blocked)?,
        indexers,
        deposit_uploads: fields[12]
            .array()?
            .iter()
            .map(ArchivedDeposit::parse)
            .collect::<Result<_, _>>()?,
        census: crate::census::CensusState::restore(&fields[10])?,
        fork_uploads: fields[13]
            .array()?
            .iter()
            .map(|item| {
                let fields = tuple(item, 2)?;
                VerifiedBox::transfer_restore(&fields[1], Shelf::from_value(&fields[0])?)
            })
            .collect::<Result<_, _>>()?,
        certificate_burns: CertificateBurns::restore(&fields[14])?,
        membership_heals_armed: fields[15]
            .array()?
            .iter()
            .map(Value::fixed)
            .collect::<Result<_, _>>()?,
        piece_history: PieceHistory::restore(&fields[16])?,
        process_coverage: ProcessCoverage::restore(&fields[17])?,
        depth_checkpoint: match &fields[18] {
            Value::Null => None,
            checkpoint => Some(crate::kcontrol::DepthCheckpoint::restore(checkpoint)?),
        },
        own_commit_proofs: BTreeMap::new(),
        compact_reference_facts: false,
    };
    snapshot.validate_openings()?;
    Ok(snapshot)
}

fn restore_accepted_knocks(
    value: &Value,
    threads: &[InboundKnock],
    identity: Option<&SelfIdentity>,
) -> Result<Vec<AcceptedKnock>, WireError> {
    let mut seen = BTreeSet::new();
    value
        .array()?
        .iter()
        .map(|row| {
            let id = tuple(row, 6)?[0].fixed()?;
            if !seen.insert(id) {
                return Err(WireError::Schema("duplicate accepted knock"));
            }
            let bad = WireError::Schema("accepted knock owner");
            let thread = threads
                .iter()
                .find(|thread| thread.opened.keys.thread_id == id)
                .ok_or(bad)?;
            AcceptedKnock::restore(row, identity.ok_or(bad)?, thread)
        })
        .collect()
}

fn restore_acceptance_candidates(
    value: &Value,
    threads: &[OutboundKnock],
    terminal: &[TerminalKnock],
    identity: Option<&SelfIdentity>,
) -> Result<Vec<AcceptanceCandidate>, WireError> {
    let mut candidates: Vec<AcceptanceCandidate> = Vec::new();
    for row in value.array()? {
        let id = tuple(row, 4)?[0].fixed()?;
        let bad = WireError::Schema("candidate knock owner");
        let candidate = if let Some(thread) = threads
            .iter()
            .find(|thread| thread.thread.keys.thread_id == id)
        {
            AcceptanceCandidate::restore(row, identity.ok_or(bad)?, thread)?
        } else {
            terminal
                .iter()
                .find(|owner| owner.thread_id == id)
                .ok_or(bad)?
                .restore_candidate(row)?
        };
        if candidates
            .iter()
            .any(|old| same_acceptance_candidate(old, &candidate))
        {
            return Err(WireError::Schema("duplicate acceptance candidate"));
        }
        candidates.push(candidate);
    }
    Ok(candidates)
}

pub(crate) fn same_acceptance_candidate(a: &AcceptanceCandidate, b: &AcceptanceCandidate) -> bool {
    let a = &a.accepted.binding;
    let b = &b.accepted.binding;
    a.ephemeral_public == b.ephemeral_public
        && airgraph_crypto::constant_time_eq(a.reply_entropy.as_bytes(), b.reply_entropy.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_uses_schema_31_and_refuses_earlier_schemas() {
        let limit = ByteLimit(4096);
        let empty = Snapshot::default();
        for image in [
            empty.encode(limit).unwrap(),
            empty.encode_reference_state(limit).unwrap(),
        ] {
            // Include the old encoder's actual bytes in the red-run output.
            assert_eq!(
                image.version,
                SchemaVersion(31),
                "{:02x?}",
                image.bytes.as_slice()
            );
            let value = decode_strict(image.bytes.as_slice()).unwrap();
            let rows = tuple(&value, 26).unwrap();
            assert_eq!(rows[0], Value::Uint(31));
            for row in &rows[22..] {
                assert_eq!(row, &Value::Array(Vec::new()));
            }
        }
        for version in [29, 30] {
            let mut old = empty.encode(limit).unwrap();
            old.version = SchemaVersion(version);
            assert!(matches!(
                Snapshot::decode(old),
                Err(StepError::UnsupportedStoreSchema)
            ));
        }
    }

    #[test]
    fn phase2_refuses_schema_26_before_decoding_its_contents() {
        let mut old = Snapshot::default().encode(ByteLimit(usize::MAX)).unwrap();
        old.version = SchemaVersion(26);
        assert!(matches!(
            Snapshot::decode(old),
            Err(StepError::UnsupportedStoreSchema)
        ));
    }

    #[test]
    fn f1_dropped_ids_are_snapshot_local_and_expire_at_the_original_cut() {
        let limit = ByteLimit(4096);
        let snapshot = Snapshot::default();
        let one = Shelf::cut(1, [0; 32]).unwrap();
        let two = Shelf::cut(1, [0xff; 32]).unwrap();
        let id = [1; 32];
        let cutoff = WallTime(Duration::from_secs(100));
        let later = WallTime(Duration::from_secs(101));
        let (state, projection) = snapshot
            .reference_image(limit)
            .unwrap()
            .into_eviction_parts();
        let updated = projection
            .with_evictions(
                state.bytes.as_slice(),
                [
                    (one, id, cutoff),
                    (two, id, later),
                    (one, id, WallTime(Duration::ZERO)),
                ],
            )
            .unwrap();
        let mut dropped = Snapshot::decode(updated).unwrap();
        assert_eq!(dropped.next_expiry(cutoff, Duration::ZERO), Some(cutoff));
        assert_eq!(
            dropped
                .dropped_boxes
                .live_under(one, WallTime(Duration::ZERO))
                .collect::<Vec<_>>(),
            [(id, cutoff)]
        );
        assert!(dropped.erase_expired(cutoff, Duration::ZERO));
        assert_eq!(dropped.dropped_boxes.live_under(one, cutoff).next(), None);
        assert_eq!(
            dropped.dropped_boxes.live_under(two, cutoff).next(),
            Some((id, later))
        );
        assert!(dropped.erase_expired(later, Duration::ZERO));
        assert!(dropped.dropped_boxes.next_expiry().is_none());
        assert_eq!(
            dropped
                .encode_reference_state(limit)
                .unwrap()
                .bytes
                .as_slice(),
            state.bytes.as_slice()
        );
    }

    #[test]
    fn c23_commit_exact_rejects_archived_outbox_descriptor() {
        struct Fixed;
        impl Entropy for Fixed {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                bytes.fill(9);
                Ok(())
            }
        }
        let boxed = crate::census::make_heartbeat(0, 1, &mut Fixed).unwrap();
        let tx = TransactionId(2);
        let scope = AuthorIntent {
            conv_id: [1; 32],
            stream_index: [2; 16],
            position: Position {
                epoch: 0,
                counter: 1,
            },
            digest: [3; 32],
            count: 1,
        };
        let commit = || PersistAction::CommitExact {
            scope,
            intent: TransactionId(1),
            exact: exact_operation_bytes(boxed.bytes()).unwrap(),
        };
        let mut snapshot = Snapshot {
            transaction: tx,
            outbox: vec![CommittedEntry {
                blob_ref: None,
                conv_id: scope.conv_id,
                stream_index: scope.stream_index,
                transaction: tx,
                position: scope.position,
                preceding_ids: Vec::new(),
                control_offsets: Vec::new(),
                entry_id: [4; 32],
                boxed: boxed.clone().into_archive(),
                received: WallTime(Duration::ZERO),
                expires: WallTime(Duration::from_secs(1)),
            }],
            ..Snapshot::default()
        };
        assert_eq!(
            commit().operation(tx, (), &snapshot).unwrap_err(),
            StepError::InvalidInput
        );
        snapshot.outbox[0].boxed = boxed.clone();
        assert!(matches!(
            commit().operation(tx, (), &snapshot),
            Ok(PersistOperation::CommitExact { .. })
        ));
    }

    #[test]
    fn r1_receipt_inline_equality_allows_only_advancing_transaction() {
        let limit = ByteLimit(1024);
        let mut snapshot = Snapshot {
            transaction: TransactionId(23),
            ..Snapshot::default()
        };
        let installed = || {
            Snapshot {
                transaction: TransactionId(23),
                ..Snapshot::default()
            }
            .encode_reference_state(limit)
            .unwrap()
        };
        assert!(!snapshot.same_receipt_inline(installed()).unwrap());
        snapshot.transaction = TransactionId(24); // CBOR uint width changes.
        assert!(snapshot.same_receipt_inline(installed()).unwrap());
        snapshot.batch.marker_durable = true;
        assert!(!snapshot.same_receipt_inline(installed()).unwrap());
    }

    #[test]
    fn processing_snapshot_roundtrips_exact_bytes_and_validates_batch_membership() {
        struct EntropySequence(u8);
        impl Entropy for EntropySequence {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                self.0 = self.0.wrapping_add(1);
                bytes.fill(self.0);
                Ok(())
            }
        }

        let boxed = crate::census::make_heartbeat(0, 1, &mut EntropySequence(0)).unwrap();
        let id = boxed.id();
        let received = WallTime(Duration::from_secs(42));
        let limit = ByteLimit(1 << 20);
        let mut state = Snapshot::default();
        state.batch.remaining = Some(BTreeSet::from([id]));
        state.batch.processing.insert(id, (boxed.clone(), received));

        let transfer = Snapshot::decode(state.encode(limit).unwrap()).unwrap();
        assert_eq!(transfer.batch.processing[&id], (boxed.clone(), received));
        let refs = Snapshot::decode(state.encode_reference_state(limit).unwrap()).unwrap();
        assert_eq!(
            refs.batch.processing[&id],
            (boxed.archive_descriptor(), received)
        );

        let encoded = state.encode(limit).unwrap();
        let mut value = decode_strict(encoded.bytes.as_slice()).unwrap();
        let Value::Array(fields) = &mut value else {
            unreachable!()
        };
        let Value::Array(batch) = &mut fields[8] else {
            unreachable!()
        };
        let Value::Array(rows) = &mut batch[4] else {
            unreachable!()
        };
        rows.push(rows[0].clone());
        assert!(parse_snapshot(&value, None).is_err());

        state.batch.remaining = Some(BTreeSet::new());
        assert!(Snapshot::decode(state.encode(limit).unwrap()).is_err());
        state.batch.remaining = Some(BTreeSet::from([[0; 32]]));
        state.batch.processing.clear();
        state.batch.processing.insert([0; 32], (boxed, received));
        assert!(Snapshot::decode(state.encode(limit).unwrap()).is_err());
    }

    #[test]
    fn c15_marker_retires_active_ids_without_changing_marker_authority() {
        let mut batch = ProcessingBatch {
            number: 23,
            completed: BTreeSet::from([[8; 32]]),
            remaining: Some(BTreeSet::new()),
            ..ProcessingBatch::default()
        };
        let cutoff = WallTime(Duration::from_secs(12345));
        assert!(batch.finish_at_marker(Some(cutoff)));
        assert!(batch.completed.is_empty());
        assert_eq!(batch.number, 23);
        assert!(batch.remaining.is_none());
        assert_eq!(resume_after_marker(&batch), ResumePhase::Wipe);
        assert!(!batch.finish_at_marker(None));
        assert_eq!(batch.wipe_cutoff, Some(cutoff));
    }

    #[test]
    fn private_wipe_cutoff_roundtrips_only_on_a_completed_marker() {
        let wall = WallTime(Duration::from_secs(12345));
        let mut snapshot = Snapshot::default();
        snapshot.batch.wipe_cutoff = Some(wall);
        let limit = ByteLimit(4096);
        assert!(Snapshot::decode(snapshot.encode(limit).unwrap()).is_err());
        snapshot.batch.marker_durable = true;
        let restored = Snapshot::decode(snapshot.encode_reference_state(limit).unwrap()).unwrap();
        assert_eq!(restored.batch.wipe_cutoff, Some(wall));
    }

    #[test]
    fn marker_replay_and_calendar_erasure_are_independent() {
        let mut batch = ProcessingBatch::default();
        assert_eq!(resume_after_marker(&batch), ResumePhase::Process);
        batch.marker_durable = true;
        assert_eq!(resume_after_marker(&batch), ResumePhase::Wipe);
        let position = Position {
            epoch: 2,
            counter: 0,
        };
        let mut keys = vec![
            (
                Position {
                    epoch: 1,
                    counter: 0,
                },
                Secret::new([1; 32]),
            ),
            (position, Secret::new([2; 32])),
        ];
        erase_behind_tip(&mut keys, position, false);
        assert_eq!(keys.len(), 2);
        erase_behind_tip(&mut keys, position, true);
        assert_eq!(keys.len(), 1);
        let mut expiry = vec![ExpiringSecret {
            secret: Secret::new([3; 32]),
            deadline: WallTime(Duration::from_secs(4)),
        }];
        erase_expired_secrets(&mut expiry, WallTime(Duration::from_secs(4)));
        assert!(expiry.is_empty());
        let snapshot = Snapshot::default();
        let bytes = snapshot.encode(ByteLimit(4096)).unwrap();
        assert_eq!(
            Snapshot::decode(bytes).unwrap().transaction,
            TransactionId(0)
        );
    }
}
