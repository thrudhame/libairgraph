//! Versioned owned state, finite durable processing markers and exact recovery.
use crate::author::{Author, CommittedEntry, WriterIdentity};
use crate::contract::*;
use crate::identity::Knowledge;
use crate::receiver::Reader;
use crate::stream::{Position, Tip, erase_value};
use crate::tenant::{Shelf, VerifiedBox};
use airgraph_crypto::Secret;
use airgraph_wire::codec::{Value, WireError, decode_strict, encode_canonical};
use airgraph_wire::schema::{DeviceCert, b, tuple};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const STATE_SCHEMA: SchemaVersion = SchemaVersion(2);
pub const PERSIST_SCHEMA: SchemaVersion = SchemaVersion(2);

#[derive(Debug)]
pub enum PersistOperation {
    /// Driver MUST replace_durable(state), then reserve_intent(intent). Both
    /// successes are required before acknowledging the original core token.
    ReserveIntent {
        state: VersionedBytes,
        intent: VersionedBytes,
    },
    CommitExact {
        intent: TransactionId,
        exact: VersionedBytes,
        state: VersionedBytes,
    },
    Replace {
        state: VersionedBytes,
    },
    Erase {
        state: VersionedBytes,
        retain: Vec<TransactionId>,
    },
    ProcessMarker {
        marker: u64,
        state: VersionedBytes,
    },
}

pub(crate) enum PersistAction {
    ReserveIntent {
        position: Position,
        digest: [u8; 32],
    },
    CommitExact {
        intent: TransactionId,
        exact: Vec<u8>,
    },
    Replace,
    Erase {
        retain: Vec<TransactionId>,
    },
    ProcessMarker {
        marker: u64,
    },
}

pub(crate) fn encode_persist(
    transaction: TransactionId,
    state: VersionedBytes,
    action: PersistAction,
    limit: ByteLimit,
) -> Result<Persist, StepError> {
    let (opcode, arguments) = match action {
        PersistAction::ReserveIntent { position, digest } => {
            (0, vec![position.value(), b(&digest)])
        }
        PersistAction::CommitExact { intent, exact } => {
            (1, vec![Value::Uint(intent.0), Value::Bytes(exact)])
        }
        PersistAction::Replace => (2, vec![]),
        PersistAction::Erase { retain } => (
            3,
            vec![Value::Array(
                retain.iter().map(|id| Value::Uint(id.0)).collect(),
            )],
        ),
        PersistAction::ProcessMarker { marker } => (4, vec![Value::Uint(marker)]),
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
    if snapshot.transaction != transaction {
        return Err(StepError::InvalidInput);
    }
    match (fields[0].uint().map_err(bad)?, fields.len()) {
        (0, 5) => {
            let position = Position::from_value(&fields[3]).map_err(bad)?;
            let digest: [u8; 32] = fields[4].fixed().map_err(bad)?;
            if snapshot
                .sole_conversation()
                .and_then(|conv| conv.author.as_ref())
                .and_then(Author::high_water)
                != Some(position)
            {
                return Err(StepError::InvalidInput);
            }
            let bytes = encode_canonical(&Value::Array(vec![position.value(), b(&digest)]));
            let length = bytes.len();
            Ok(PersistOperation::ReserveIntent {
                state,
                intent: VersionedBytes {
                    version: SchemaVersion(1),
                    bytes: BoundedBytes::new(bytes, ByteLimit(length))
                        .map_err(|_| StepError::InvalidInput)?,
                },
            })
        }
        (1, 5) => {
            let intent = TransactionId(fields[3].uint().map_err(bad)?);
            let bytes = fields[4].bytes().map_err(bad)?.to_vec();
            if intent >= transaction
                || !snapshot
                    .outbox
                    .iter()
                    .any(|entry| entry.boxed.bytes() == bytes)
            {
                return Err(StepError::InvalidInput);
            }
            let length = bytes.len();
            Ok(PersistOperation::CommitExact {
                intent,
                state,
                exact: VersionedBytes {
                    version: SchemaVersion(1),
                    bytes: BoundedBytes::new(bytes, ByteLimit(length))
                        .map_err(|_| StepError::InvalidInput)?,
                },
            })
        }
        (2, 3) => Ok(PersistOperation::Replace { state }),
        (3, 4) => Ok(PersistOperation::Erase {
            state,
            retain: fields[3]
                .array()
                .map_err(bad)?
                .iter()
                .map(|id| id.uint().map(TransactionId).map_err(bad))
                .collect::<Result<_, _>>()?,
        }),
        (4, 4) => {
            let marker = fields[3].uint().map_err(bad)?;
            if !snapshot.batch.marker_durable || snapshot.batch.number != marker {
                return Err(StepError::InvalidInput);
            }
            Ok(PersistOperation::ProcessMarker { marker, state })
        }
        _ => Err(StepError::InvalidInput),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedRing {
    pub context: GenerationContext,
    pub peer: Peer,
    pub epoch: u64,
    pub seeds: Vec<std::net::SocketAddr>,
}

#[derive(Debug, Default)]
pub struct ProcessingBatch {
    pub number: u64,
    pub completed: BTreeSet<[u8; 32]>,
    pub marker_durable: bool,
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
}

impl Conversation {
    pub fn new(knowledge: Knowledge, author: Option<Author>) -> Self {
        Self {
            knowledge,
            author,
            reader: Reader::default(),
        }
    }

    fn value(&self) -> Value {
        Value::Array(vec![
            self.knowledge.runtime_value(),
            self.author
                .as_ref()
                .map(author_value)
                .unwrap_or(Value::Null),
            self.reader.value(),
        ])
    }

    fn restore(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 3)?;
        let knowledge =
            Knowledge::restore_runtime(&fields[0]).map_err(|_| WireError::Schema("knowledge"))?;
        let author = if fields[1] == Value::Null {
            None
        } else {
            Some(parse_author(&fields[1], &knowledge)?)
        };
        let reader =
            Reader::restore(&fields[2]).map_err(|_| WireError::Schema("reader progress"))?;
        Ok(Self {
            knowledge,
            author,
            reader,
        })
    }
}

#[derive(Debug)]
pub struct Snapshot {
    pub transaction: TransactionId,
    pub airplane: bool,
    pub conversations: BTreeMap<[u8; 32], Conversation>,
    pub rings: Vec<SavedRing>,
    pub held: Vec<(Shelf, VerifiedBox, WallTime)>,
    pub outbox: Vec<CommittedEntry>,
    pub acknowledged: BTreeSet<[u8; 32]>,
    pub batch: ProcessingBatch,
    pub indexers: Vec<(RingKey, Value)>,
    pub census: crate::census::CensusState,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            transaction: TransactionId(0),
            airplane: false,
            conversations: BTreeMap::new(),
            rings: Vec::new(),
            held: Vec::new(),
            outbox: Vec::new(),
            acknowledged: BTreeSet::new(),
            batch: ProcessingBatch::default(),
            indexers: Vec::new(),
            census: crate::census::CensusState::default(),
        }
    }
}

impl Snapshot {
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
        let mut outbox: Vec<_> = self.outbox.iter().map(committed_value).collect();
        let mut conversations = Vec::with_capacity(self.conversations.len());
        for (id, conv) in &self.conversations {
            if id != &conv.knowledge.conv_id {
                return Err(StepError::InvalidInput);
            }
            if let Some(committed) = conv.author.as_ref().and_then(Author::pending_committed) {
                outbox.push(committed_value(committed));
            }
            conversations.push(conv.value());
        }
        let mut value = Value::Array(vec![
            Value::Uint(u64::from(STATE_SCHEMA.0)),
            Value::Uint(self.transaction.0),
            Value::Bool(self.airplane),
            Value::Array(conversations),
            Value::Array(self.rings.iter().map(saved_ring_value).collect()),
            Value::Array(
                self.held
                    .iter()
                    .map(|(shelf, boxed, received)| {
                        Value::Array(vec![
                            shelf.value(),
                            b(boxed.bytes()),
                            Value::Uint(received.0.as_secs()),
                        ])
                    })
                    .collect(),
            ),
            Value::Array(outbox),
            Value::Array(self.acknowledged.iter().map(|id| b(id)).collect()),
            Value::Array(vec![
                Value::Uint(self.batch.number),
                Value::Array(self.batch.completed.iter().map(|id| b(id)).collect()),
                Value::Bool(self.batch.marker_durable),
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
            self.census.value(),
        ]);
        let bytes = encode_canonical(&value);
        erase_value(&mut value);
        Ok(VersionedBytes {
            version: STATE_SCHEMA,
            bytes: BoundedBytes::new(bytes, limit).map_err(|_| StepError::InvalidInput)?,
        })
    }
    pub fn decode(state: VersionedBytes) -> Result<Self, StepError> {
        if state.version != STATE_SCHEMA {
            return Err(StepError::InvalidInput);
        }
        let mut value =
            decode_strict(state.bytes.as_slice()).map_err(|_| StepError::InvalidInput)?;
        let parsed = parse_snapshot(&value);
        erase_value(&mut value);
        parsed.map_err(|_| StepError::InvalidInput)
    }
    /// Erase policy runs before ordinary networking. Restored pending reservations
    /// are already absent but their high-water mark was encoded and survives.
    pub fn erase_expired(&mut self, now: WallTime, ttl: Duration) {
        self.held
            .retain(|(_, _, received)| now.0 < received.0.saturating_add(ttl));
        self.outbox.retain(|entry| entry.expires > now);
        self.census
            .records
            .retain(|record| now.0 < record.received.0.saturating_add(ttl));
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
        b(author.identity.persona_seed.as_bytes()),
        b(author.identity.device_seed.as_bytes()),
        author.identity.cert.value(),
        b(&author.identity.stream_index),
        author.tip.value(),
        author
            .high_water()
            .map(Position::value)
            .unwrap_or(Value::Null),
        Value::Array(parents.iter().map(|id| b(id)).collect()),
    ])
}
fn parse_author(value: &Value, knowledge: &Knowledge) -> Result<Author, WireError> {
    let a = tuple(value, 7)?;
    let identity = WriterIdentity {
        persona_seed: Secret::new(a[0].fixed()?),
        device_seed: Secret::new(a[1].fixed()?),
        cert: DeviceCert::from_value(&a[2])?,
        stream_index: a[3].fixed()?,
    };
    identity
        .validate(knowledge)
        .map_err(|_| WireError::Schema("writer authority"))?;
    Ok(Author::new(
        identity,
        Tip::from_value(&a[4])?,
        if a[5] == Value::Null {
            None
        } else {
            Some(Position::from_value(&a[5])?)
        },
        a[6].array()?
            .iter()
            .map(Value::fixed)
            .collect::<Result<_, _>>()?,
    ))
}
fn committed_value(entry: &CommittedEntry) -> Value {
    Value::Array(vec![
        entry.position.value(),
        b(&entry.entry_id),
        b(entry.boxed.bytes()),
        Value::Uint(entry.received.0.as_secs()),
        Value::Uint(entry.expires.0.as_secs()),
        Value::Uint(entry.transaction.0),
    ])
}

fn parse_snapshot(value: &Value) -> Result<Snapshot, WireError> {
    let fields = tuple(value, 11)?;
    if fields[0].uint()? != u64::from(STATE_SCHEMA.0) {
        return Err(WireError::Schema("state version"));
    }
    let Value::Bool(airplane) = fields[2] else {
        return Err(WireError::Schema("airplane"));
    };
    let mut conversations = BTreeMap::new();
    for value in fields[3].array()? {
        let conversation = Conversation::restore(value)?;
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
        let boxed = VerifiedBox::verify(item[1].bytes()?.to_vec(), shelf)
            .map_err(|_| WireError::Schema("held box"))?;
        held.push((shelf, boxed, WallTime(Duration::from_secs(item[2].uint()?))));
    }
    let mut outbox = Vec::new();
    for item in fields[6].array()? {
        let item = tuple(item, 6)?;
        let bytes = item[2].bytes()?.to_vec();
        let frame = airgraph_wire::schema::BoxFrame::decode(&bytes)?;
        let placement = Shelf::from_placement(frame.placement);
        let boxed = VerifiedBox::verify(bytes, placement)
            .map_err(|_| WireError::Schema("committed box"))?;
        outbox.push(CommittedEntry {
            transaction: TransactionId(item[5].uint()?),
            position: Position::from_value(&item[0])?,
            entry_id: item[1].fixed()?,
            boxed,
            received: WallTime(Duration::from_secs(item[3].uint()?)),
            expires: WallTime(Duration::from_secs(item[4].uint()?)),
        });
    }
    let progress = tuple(&fields[8], 3)?;
    let Value::Bool(marker_durable) = progress[2] else {
        return Err(WireError::Schema("marker"));
    };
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
    Ok(Snapshot {
        transaction: TransactionId(fields[1].uint()?),
        airplane,
        conversations,
        rings,
        held,
        outbox,
        acknowledged: fields[7]
            .array()?
            .iter()
            .map(Value::fixed)
            .collect::<Result<_, _>>()?,
        batch: ProcessingBatch {
            number: progress[0].uint()?,
            completed: progress[1]
                .array()?
                .iter()
                .map(Value::fixed)
                .collect::<Result<_, _>>()?,
            marker_durable,
        },
        indexers,
        census: crate::census::CensusState::restore(&fields[10])?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
