//! Single-owner production orchestration. All IO stays in the driver; every
//! durability-dependent transition waits for its exact later acknowledgement.
use crate::author::{AuthorError, CommitContext};
use crate::book::{Contact, MaintenanceResult, Observation, ProbeWitness};
use crate::census::{HeartbeatRecord, heartbeat_moment, make_heartbeat};
use crate::contract::*;
use crate::directory::{
    Admission, CopyCheck, Directory, Listing, ListingEntry, Mailbox, finish_copy_check,
    plan_ancestor_copies,
};
pub use crate::emission::EmissionPolicy;
use crate::emission::QueuedEmission;
use crate::first_contact::M1_CARD_DEPTH;
use crate::helper::{Helper, RequesterSession, ScopeOffer, ScopeOwner};
use crate::identity::{IdentityError, verify_import_bundle};
use crate::inventory_selection::InventoryCursor;
use crate::kcontrol::{KControl, MAX_READ_DEPTH};
use crate::piece_history::{PieceId, PieceSighting};
use crate::pull::{
    Ask, AskKind, AskPool, Pull, PullId, ReachProgress, ReaderLevers, Reservation, WaitingAsk,
    shuffle,
};
use crate::reach::{
    Next, Route, RouteEvidence, after_direct_failure, failed_path_peer, route_for, updated_route,
};
use crate::receive_batch::{BodyWork, ReconnectInventory};
use crate::receiver::{
    BodyProbe, EntryAdmission, EntryPosition, EntryScanner, Installation, ProcessScanner,
    ReceiptMember, VerifiedEntry, reopen_receipts,
};
use crate::recognition_history::{
    ArchiveHistory, OrderedIds, RecentSets, RecognitionDelta, ServingCut, ServingLifetime,
};
use crate::recovery::{
    ArchiveHandoff, AuthorIntent, ExaminedScope, ExaminedScopes, HeldBox, PersistAction,
    PreparedArchive, ProcessCounters, ProcessProof, PublicationResult, SavedRing, Snapshot,
    encode_persist, exact_operation_bytes,
};
use crate::registration::{Ladder, Registrations};
use crate::ring::{Lookup, NamedLookup, OwnIdWalk, PathObservation, Ring, RingPhase};
use crate::seats::{NodeId, class_of, seat_members, stripe_member};
use crate::stream::{Position, erase_value, stream_shelf};
use crate::stream_scan::{
    OpenKey, StreamKey, TrialCursors, after_scan_turn, next_receipt_retry, next_stream, next_trial,
};
use crate::tenant::{
    DroppedBoxes, MergeResult, ReadBoxBody, ReaderMembership, ReaderProjection, Shelf, Tenant,
    TenantOwner, VerifiedBox,
};
use crate::wake::Cascade;
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::codec::{Value, WireError, decode_strict, encode_canonical};
use airgraph_wire::recognition::{
    Bloom, Fingerprint, KnownIds, Recognition, RecognitionChallenge, SelectionBasis,
    bloom_bits_for, bloom_preimage, fingerprint_from_digest, set_fingerprint_preimage,
};
use airgraph_wire::schema::{NodeInfo, Response, Verb, b, tuple};
use airgraph_wire::v0;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Weak};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

mod activity;
mod depth_work;
mod discovery_pace;
mod emission_queue;
mod first_contact_opening;
pub use activity::{ActivityFact, BoxReference, PrimaryKind};
mod knocks;
mod opening_publication;
mod pull_schedule;
pub use depth_work::DepthObservation;
use depth_work::DepthWork;
use discovery_pace::DiscoveryPace;
use first_contact_opening::{
    CandidateBody, CandidatePull, CandidateReadCut, CandidateShelf, CandidateWitnesses,
};
pub use first_contact_opening::{
    ContactOriginInfo, ContactRole, ConversationCapability, ConversationState,
};
use pull_schedule::{PullPriority, PullScope, covering_read_shelf};

fn bloom_for_ids<'a>(
    salt: [u8; v0::BLOOM_SALT_BYTES],
    ids: impl Iterator<Item = &'a NodeId> + Clone,
) -> Result<Bloom, WireError> {
    let mut bloom = Bloom::empty(salt, bloom_bits_for(ids.clone().count())?)?;
    for id in ids {
        let hash = hash_canonical(&bloom_preimage(&salt, id))
            .map_err(|_| WireError::Schema("Bloom hash preimage"))?;
        bloom.insert_digest(&hash);
    }
    Ok(bloom)
}

pub const COMMAND_SCHEMA: SchemaVersion = SchemaVersion(4);
pub const EVENT_SCHEMA: SchemaVersion = SchemaVersion(4);
pub const LOCAL_ADAPTER_SCHEMA: SchemaVersion = SchemaVersion(2);

/// Trusted LOCAL adapter fact, not an app command or a peer-supplied address.
/// Node still checks original generation/family/online state before applying it.
pub fn observed_pointer_input(
    context: GenerationContext,
    pointer: SocketAddr,
) -> Result<Input, StepError> {
    if pointer.is_ipv4() != (context.ring.family == AddressFamily::Ipv4) {
        return Err(StepError::InvalidInput);
    }
    let bytes = encode_canonical(&Value::Array(vec![
        Value::Uint(0),
        ring_value(context.ring),
        Value::Uint(context.generation.0),
        airgraph_wire::schema::pointer_value(pointer),
    ]));
    let length = bytes.len();
    Ok(Input::Command(CommandEnvelope {
        id: CommandId(u64::MAX),
        body: VersionedBytes {
            version: LOCAL_ADAPTER_SCHEMA,
            bytes: BoundedBytes::new(bytes, ByteLimit(length))
                .map_err(|_| StepError::InvalidInput)?,
        },
    }))
}

/// The mover's actual validated session identity. Reverse-path tokens are per
/// request, not sessions, and MUST NOT be used to synthesize this fact.
pub fn validated_session_input(
    context: GenerationContext,
    peer: Peer,
    session: Option<[u8; 16]>,
) -> Result<Input, StepError> {
    if peer.pointer.is_ipv4() != (context.ring.family == AddressFamily::Ipv4) {
        return Err(StepError::InvalidInput);
    }
    let bytes = encode_canonical(&Value::Array(vec![
        Value::Uint(1),
        ring_value(context.ring),
        Value::Uint(context.generation.0),
        Value::Array(vec![
            b(&peer.id),
            airgraph_wire::schema::pointer_value(peer.pointer),
        ]),
        session.map(|session| b(&session)).unwrap_or(Value::Null),
    ]));
    let length = bytes.len();
    Ok(Input::Command(CommandEnvelope {
        id: CommandId(u64::MAX),
        body: VersionedBytes {
            version: LOCAL_ADAPTER_SCHEMA,
            bytes: BoundedBytes::new(bytes, ByteLimit(length))
                .map_err(|_| StepError::InvalidInput)?,
        },
    }))
}

#[derive(Debug, Clone)]
pub struct RingConfig {
    pub key: RingKey,
    pub pointer: SocketAddr,
    pub seeds: Vec<SocketAddr>,
}

#[derive(Debug)]
pub struct NodeConfig {
    pub rings: Vec<RingConfig>,
    pub levers: ReaderLevers,
    /// Initial conversation read depth; live depth belongs to k-control.
    pub read_depth: u16,
    pub minimum_depth: u16,
    /// Tenant every shelf at the configured floor, independently of conversations.
    pub distribution_centre: bool,
    pub tenant_capacity: usize,
    pub deposit_capacity: usize,
    pub registration_capacity: usize,
    pub state_limit: ByteLimit,
    pub max_derive_ahead_epochs: u64,
    pub max_counter_trials: u64,
    /// None does not authorize authoring first-contact prekeys.
    pub prekey_policy: Option<crate::opening::PrekeyPolicy>,
}

#[derive(Debug)]
pub enum Command {
    Start,
    Stop,
    Airplane(bool),
    AddSeeds {
        pointers: Vec<SocketAddr>,
    },
    Status,
    ImportBundle {
        bytes: Vec<u8>,
        author_fingerprint: [u8; 32],
    },
    ListConversations,
    ListConversationStates,
    SendKnock {
        card: String,
        terms: crate::first_contact::KnockTerms,
    },
    ListKnocks,
    CancelKnock {
        request_id: [u8; 32],
    },
    AcceptKnock {
        thread_id: [u8; 32],
    },
    PublishTo {
        conv_id: [u8; 32],
        payload: Vec<u8>,
    },
    /// Submit or replay an exact publication in this conversation.
    PublishKeyed {
        conv_id: [u8; 32],
        key: u64,
        payload: Vec<u8>,
    },
    Acknowledge {
        entry_id: [u8; 32],
    },
    ForgetConversation {
        conv_id: [u8; 32],
    },
    SetEmissionPolicy {
        conv_id: [u8; 32],
        policy: EmissionPolicy,
    },
    FlushEmissionQueue {
        conv_id: [u8; 32],
    },
}

impl Command {
    pub fn encode(self, id: CommandId) -> Result<Input, StepError> {
        let mut value = match self {
            Self::Start => Value::Array(vec![Value::Uint(0)]),
            Self::Stop => Value::Array(vec![Value::Uint(1)]),
            Self::Airplane(on) => Value::Array(vec![Value::Uint(2), Value::Bool(on)]),
            Self::AddSeeds { pointers } => Value::Array(vec![
                Value::Uint(16),
                Value::Array(
                    pointers
                        .into_iter()
                        .map(airgraph_wire::schema::pointer_value)
                        .collect(),
                ),
            ]),
            Self::Status => Value::Array(vec![Value::Uint(3)]),
            Self::ImportBundle {
                bytes,
                author_fingerprint,
            } => Value::Array(vec![
                Value::Uint(4),
                Value::Bytes(bytes),
                b(&author_fingerprint),
            ]),
            Self::ListConversations => Value::Array(vec![Value::Uint(7)]),
            Self::ListConversationStates => Value::Array(vec![Value::Uint(15)]),
            Self::SendKnock { card, terms } => Value::Array(vec![
                Value::Uint(12),
                Value::Text(card),
                Value::Uint(terms.epoch_hours),
                Value::Uint(terms.window_hours),
                terms.intro.map_or(Value::Null, Value::Bytes),
            ]),
            Self::ListKnocks => Value::Array(vec![Value::Uint(13)]),
            Self::CancelKnock { request_id } => Value::Array(vec![Value::Uint(17), b(&request_id)]),
            Self::AcceptKnock { thread_id } => Value::Array(vec![Value::Uint(14), b(&thread_id)]),
            Self::PublishTo { conv_id, payload } => {
                Value::Array(vec![Value::Uint(5), b(&conv_id), Value::Bytes(payload)])
            }
            Self::PublishKeyed {
                conv_id,
                key,
                payload,
            } => Value::Array(vec![
                Value::Uint(8),
                b(&conv_id),
                Value::Uint(key),
                Value::Bytes(payload),
            ]),
            Self::Acknowledge { entry_id } => Value::Array(vec![Value::Uint(6), b(&entry_id)]),
            Self::ForgetConversation { conv_id } => Value::Array(vec![Value::Uint(9), b(&conv_id)]),
            Self::SetEmissionPolicy { conv_id, policy } => {
                Value::Array(vec![Value::Uint(10), b(&conv_id), policy.value()])
            }
            Self::FlushEmissionQueue { conv_id } => {
                Value::Array(vec![Value::Uint(11), b(&conv_id)])
            }
        };
        let bytes = encode_canonical(&value);
        erase_value(&mut value);
        let length = bytes.len();
        Ok(Input::Command(CommandEnvelope {
            id,
            body: VersionedBytes {
                version: COMMAND_SCHEMA,
                bytes: BoundedBytes::new(bytes, ByteLimit(length))
                    .map_err(|_| StepError::InvalidInput)?,
            },
        }))
    }
    fn decode(envelope: &CommandEnvelope) -> Result<Self, StepError> {
        if envelope.body.version != COMMAND_SCHEMA {
            return Err(StepError::InvalidInput);
        }
        let mut value =
            decode_strict(envelope.body.bytes.as_slice()).map_err(|_| StepError::InvalidInput)?;
        let result = decode_command_value(&value);
        erase_value(&mut value);
        result
    }
}

fn decode_command_value(value: &Value) -> Result<Command, StepError> {
    let fields = value.array().map_err(|_| StepError::InvalidInput)?;
    let code = fields
        .first()
        .ok_or(StepError::InvalidInput)?
        .uint()
        .map_err(|_| StepError::InvalidInput)?;
    let bad = |_| StepError::InvalidInput;
    match (code, fields.len()) {
        (0, 1) => Ok(Command::Start),
        (1, 1) => Ok(Command::Stop),
        (2, 2) => {
            if let Value::Bool(on) = fields[1] {
                Ok(Command::Airplane(on))
            } else {
                Err(StepError::InvalidInput)
            }
        }
        (3, 1) => Ok(Command::Status),
        (16, 2) => Ok(Command::AddSeeds {
            pointers: fields[1]
                .array()
                .map_err(bad)?
                .iter()
                .map(|value| airgraph_wire::schema::parse_pointer(value).map_err(bad))
                .collect::<Result<_, _>>()?,
        }),
        (4, 3) => Ok(Command::ImportBundle {
            bytes: fields[1].bytes().map_err(bad)?.to_vec(),
            author_fingerprint: fields[2].fixed().map_err(bad)?,
        }),
        (7, 1) => Ok(Command::ListConversations),
        (15, 1) => Ok(Command::ListConversationStates),
        (5, 3) => Ok(Command::PublishTo {
            conv_id: fields[1].fixed().map_err(bad)?,
            payload: fields[2].bytes().map_err(bad)?.to_vec(),
        }),
        (8, 4) => Ok(Command::PublishKeyed {
            conv_id: fields[1].fixed().map_err(bad)?,
            key: fields[2].uint().map_err(bad)?,
            payload: fields[3].bytes().map_err(bad)?.to_vec(),
        }),
        (6, 2) => Ok(Command::Acknowledge {
            entry_id: fields[1].fixed().map_err(bad)?,
        }),
        (9, 2) => Ok(Command::ForgetConversation {
            conv_id: fields[1].fixed().map_err(bad)?,
        }),
        (10, 3) => Ok(Command::SetEmissionPolicy {
            conv_id: fields[1].fixed().map_err(bad)?,
            policy: EmissionPolicy::parse(&fields[2]).map_err(bad)?,
        }),
        (11, 2) => Ok(Command::FlushEmissionQueue {
            conv_id: fields[1].fixed().map_err(bad)?,
        }),
        (12, 5) => {
            let Value::Text(card) = &fields[1] else {
                return Err(StepError::InvalidInput);
            };
            Ok(Command::SendKnock {
                card: card.clone(),
                terms: crate::first_contact::KnockTerms {
                    epoch_hours: fields[2].uint().map_err(bad)?,
                    window_hours: fields[3].uint().map_err(bad)?,
                    intro: knocks::parse_intro(&fields[4])?,
                },
            })
        }
        (13, 1) => Ok(Command::ListKnocks),
        (14, 2) => Ok(Command::AcceptKnock {
            thread_id: fields[1].fixed().map_err(bad)?,
        }),
        // The one-field tag 15 is ListConversationStates.
        (17, 2) => Ok(Command::CancelKnock {
            request_id: fields[1].fixed().map_err(bad)?,
        }),
        _ => Err(StepError::InvalidInput),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationInfo {
    pub conv_id: [u8; 32],
    pub local_author: Option<[u8; 32]>,
}

pub use crate::first_contact::ContactStatus;
pub use knocks::{ContactLink, KnockDisposition, KnockInfo, Knocks, WaitingContact};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    ConversationChanged(ConversationState),
    ConversationStates(Vec<ConversationState>),
    Conversations(Vec<ConversationInfo>),
    Knocks(Knocks),
    KnockQueued {
        request_id: NodeId,
    },
    KnockReceived {
        thread_id: [u8; 32],
        persona_fingerprint: [u8; 32],
        intro: Option<Vec<u8>>,
    },
    AcceptanceCandidate {
        thread_id: [u8; 32],
        e_b: [u8; 32],
        conv_id: [u8; 32],
        found_epoch: u64,
    },
    LocalReady {
        ring: RingKey,
        id: [u8; 32],
        epoch: u64,
    },
    RemoteJoined {
        ring: RingKey,
        peer: Peer,
    },
    /// An own-ID walk ended with no remote contact in the routing book.
    NoContact,
    Imported {
        conv_id: [u8; 32],
    },
    ConversationForgotten {
        conv_id: [u8; 32],
    },
    ContentPlaced {
        conv_id: [u8; 32],
        entry_id: [u8; 32],
        blob_id: [u8; 32],
        position: Position,
    },
    PublishFull {
        conv_id: [u8; 32],
    },
    EmissionBlocked {
        conv_id: [u8; 32],
    },
    /// Exact local durability, not placement. Replay returns the same result.
    PublishCommitted {
        conv_id: [u8; 32],
        key: u64,
        entry_id: [u8; 32],
        position: Position,
    },
    /// A keyed or deferred publication failed without consuming a key.
    PublishRejected {
        conv_id: [u8; 32],
        rejection: CommandRejection,
    },
    Message {
        conv_id: [u8; 32],
        author_cert: [u8; 32],
        entry_id: [u8; 32],
        position: Position,
        payload: Vec<u8>,
    },
    Offline {
        airplane: bool,
    },
    Status {
        online: bool,
        airplane: bool,
        held_boxes: usize,
        open_foreground: usize,
    },
    PieceArrived {
        blob_ref: [u8; 32],
        index: u64,
        count: u64,
        kind: u8,
    },
    ContentFlagged {
        conv_id: [u8; 32],
        author_cert: [u8; 32],
    },
    PayloadConflict {
        blob_ref: [u8; 32],
        index: u64,
    },
    /// An ENTRIES payload was durably processed; not an app receipt.
    PayloadComplete {
        blob_ref: [u8; 32],
    },
    CensusPressure {
        cohort: u64,
        read_depth: u16,
        observed_heartbeats: u64,
        observed_shelves: u64,
        expected_numerator: Option<Vec<u8>>,
        expected_denominator: Option<u64>,
    },
    /// Informational content-address spacing operands from a closed cohort.
    CensusSpacing {
        cohort: u64,
        observed_heartbeats: u64,
        largest_id: [u8; 32],
    },
    /// Tenant registrations observed by the current pull, not a global census.
    RegistrantsPerShelf {
        ring: RingKey,
        epoch: u64,
        shelf: Shelf,
        count: usize,
    },
    KBand {
        conv_id: [u8; 32],
        author_cert: [u8; 32],
        local_depth: u16,
        peer_depth: u16,
    },
}

/// Optional nonsecret evidence read by the driver, never a core input or a
/// wire field. The driver drains observations after each core input.
#[derive(Debug, PartialEq, Eq)]
pub enum PolicyObservation {
    PrimaryAccepted {
        id: NodeId,
        shelf: Shelf,
        peer: NodeId,
        epoch: u64,
        kind: PrimaryKind,
    },
    /// A copy GET returned the exact verified primary, not a deposit receipt.
    PrimaryHeld {
        id: NodeId,
        shelf: Shelf,
        peer: NodeId,
        epoch: u64,
        kind: PrimaryKind,
    },
    AskPath(AskPath),
    JoinAccepted {
        token: RequestToken,
        peer: Peer,
    },
    DirectorySettled {
        pull: PullId,
        context: GenerationContext,
        shelf: Shelf,
        members: Vec<[u8; 32]>,
    },
    AskIssued {
        pull: PullId,
        ask: Ask,
        token: RequestToken,
    },
    PullFinished {
        pull: PullId,
        context: GenerationContext,
        shelf: Shelf,
    },
    RegisterAccepted {
        token: RequestToken,
        peer: Peer,
        shelf: Shelf,
        epoch: u64,
    },
    IndexAccepted {
        token: RequestToken,
        peer: Peer,
        shelf: Shelf,
        holders: Vec<[u8; 32]>,
    },
    DataVerified {
        token: RequestToken,
        peer: Peer,
        shelf: Shelf,
        boxes: Vec<[u8; 32]>,
    },
}

/// Identifier-only view: unlike `Ask`, this cannot carry recognition bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AskPath {
    pub context: GenerationContext,
    pub pull: PullId,
    pub shelf: Shelf,
    pub remote: NodeId,
    pub index: bool,
    pub copy: bool,
    pub decision: AskDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskDecision {
    Asked,
    RouteStarted,
    RouteWaiting,
    RouteFailed,
    RouteQuery(RequestToken, SocketAddr),
    Resolved(SocketAddr),
    Reserved(RequestToken),
    Shared(RequestToken),
    RemoteBusy(RequestToken),
    ForegroundFull { occupied: usize, bound: usize },
    Resumed,
    Stale,
    Retired(RequestToken),
    Answered(RequestToken),
    Failed(RequestToken),
}

fn event_value(event: &NodeEvent) -> Value {
    match event {
        NodeEvent::ConversationChanged(state) => Value::Array(vec![Value::Uint(23), state.value()]),
        NodeEvent::ConversationStates(rows) => Value::Array(vec![
            Value::Uint(24),
            Value::Array(rows.iter().map(ConversationState::value).collect()),
        ]),
        NodeEvent::Knocks(rows) => Value::Array(vec![
            Value::Uint(20),
            Value::Array(rows.outbound.iter().map(KnockInfo::value).collect()),
            Value::Array(rows.inbound.iter().map(KnockInfo::value).collect()),
            Value::Array(rows.waiting.iter().map(WaitingContact::value).collect()),
            Value::Array(rows.links.iter().map(ContactLink::value).collect()),
        ]),
        NodeEvent::KnockQueued { request_id } => Value::Array(vec![Value::Uint(27), b(request_id)]),
        NodeEvent::AcceptanceCandidate {
            thread_id,
            e_b,
            conv_id,
            found_epoch,
        } => Value::Array(vec![
            Value::Uint(22),
            b(thread_id),
            b(e_b),
            b(conv_id),
            Value::Uint(*found_epoch),
        ]),
        NodeEvent::KnockReceived {
            thread_id,
            persona_fingerprint,
            intro,
        } => Value::Array(vec![
            Value::Uint(21),
            b(thread_id),
            b(persona_fingerprint),
            intro.as_deref().map_or(Value::Null, b),
        ]),
        NodeEvent::Conversations(rows) => Value::Array(vec![
            Value::Uint(10),
            Value::Array(
                rows.iter()
                    .map(|row| {
                        Value::Array(vec![
                            b(&row.conv_id),
                            row.local_author.map(|id| b(&id)).unwrap_or(Value::Null),
                        ])
                    })
                    .collect(),
            ),
        ]),
        NodeEvent::LocalReady { ring, id, epoch } => Value::Array(vec![
            Value::Uint(0),
            ring_value(*ring),
            b(id),
            Value::Uint(*epoch),
        ]),
        NodeEvent::RemoteJoined { ring, peer } => Value::Array(vec![
            Value::Uint(1),
            ring_value(*ring),
            b(&peer.id),
            airgraph_wire::schema::pointer_value(peer.pointer),
        ]),
        NodeEvent::NoContact => Value::Array(vec![Value::Uint(26)]),
        NodeEvent::Imported { conv_id } => Value::Array(vec![Value::Uint(2), b(conv_id)]),
        NodeEvent::ConversationForgotten { conv_id } => {
            Value::Array(vec![Value::Uint(17), b(conv_id)])
        }
        NodeEvent::PublishFull { conv_id } => Value::Array(vec![Value::Uint(11), b(conv_id)]),
        NodeEvent::EmissionBlocked { conv_id } => Value::Array(vec![Value::Uint(18), b(conv_id)]),
        NodeEvent::PublishCommitted {
            conv_id,
            key,
            entry_id,
            position,
        } => Value::Array(vec![
            Value::Uint(13),
            b(conv_id),
            Value::Uint(*key),
            b(entry_id),
            position.value(),
        ]),
        NodeEvent::PublishRejected { conv_id, rejection } => Value::Array(vec![
            Value::Uint(14),
            b(conv_id),
            publish_rejection_value(*rejection),
        ]),
        NodeEvent::ContentPlaced {
            conv_id,
            entry_id,
            blob_id,
            position,
        } => Value::Array(vec![
            Value::Uint(3),
            b(entry_id),
            b(blob_id),
            position.value(),
            b(conv_id),
        ]),
        NodeEvent::Message {
            conv_id,
            author_cert,
            entry_id,
            position,
            payload,
        } => Value::Array(vec![
            Value::Uint(4),
            b(entry_id),
            position.value(),
            b(payload),
            b(conv_id),
            b(author_cert),
        ]),
        NodeEvent::Offline { airplane } => {
            Value::Array(vec![Value::Uint(5), Value::Bool(*airplane)])
        }
        NodeEvent::Status {
            online,
            airplane,
            held_boxes,
            open_foreground,
        } => Value::Array(vec![
            Value::Uint(6),
            Value::Bool(*online),
            Value::Bool(*airplane),
            Value::Uint(*held_boxes as u64),
            Value::Uint(*open_foreground as u64),
        ]),
        NodeEvent::PieceArrived {
            blob_ref,
            index,
            count,
            kind,
        } => Value::Array(vec![
            Value::Uint(7),
            b(blob_ref),
            Value::Uint(*index),
            Value::Uint(*count),
            Value::Uint(u64::from(*kind)),
        ]),
        NodeEvent::ContentFlagged {
            conv_id,
            author_cert,
        } => Value::Array(vec![Value::Uint(8), b(author_cert), b(conv_id)]),
        NodeEvent::PayloadConflict { blob_ref, index } => {
            Value::Array(vec![Value::Uint(12), b(blob_ref), Value::Uint(*index)])
        }
        NodeEvent::PayloadComplete { blob_ref } => Value::Array(vec![Value::Uint(16), b(blob_ref)]),
        NodeEvent::CensusPressure {
            cohort,
            read_depth,
            observed_heartbeats,
            observed_shelves,
            expected_numerator,
            expected_denominator,
        } => Value::Array(vec![
            Value::Uint(9),
            Value::Uint(*cohort),
            Value::Uint(u64::from(*read_depth)),
            Value::Uint(*observed_heartbeats),
            Value::Uint(*observed_shelves),
            expected_numerator.as_ref().map_or(Value::Null, |n| b(n)),
            expected_denominator.map_or(Value::Null, Value::Uint),
        ]),
        NodeEvent::CensusSpacing {
            cohort,
            observed_heartbeats,
            largest_id,
        } => Value::Array(vec![
            Value::Uint(25),
            Value::Uint(*cohort),
            Value::Uint(*observed_heartbeats),
            b(largest_id),
        ]),
        NodeEvent::RegistrantsPerShelf {
            ring,
            epoch,
            shelf,
            count,
        } => Value::Array(vec![
            Value::Uint(15),
            ring_value(*ring),
            Value::Uint(*epoch),
            Value::Uint(u64::from(shelf.depth())),
            b(&shelf.key()),
            Value::Uint(*count as u64),
        ]),
        NodeEvent::KBand {
            conv_id,
            author_cert,
            local_depth,
            peer_depth,
        } => Value::Array(vec![
            Value::Uint(19),
            b(conv_id),
            b(author_cert),
            Value::Uint(u64::from(*local_depth)),
            Value::Uint(u64::from(*peer_depth)),
        ]),
    }
}

pub fn decode_event(event: &EventEnvelope) -> Result<NodeEvent, StepError> {
    if event.body.version != EVENT_SCHEMA {
        return Err(StepError::InvalidInput);
    }
    let mut value =
        decode_strict(event.body.bytes.as_slice()).map_err(|_| StepError::InvalidInput)?;
    let result = decode_event_value(&value);
    erase_value(&mut value);
    result
}
fn decode_event_value(value: &Value) -> Result<NodeEvent, StepError> {
    let fields = value.array().map_err(|_| StepError::InvalidInput)?;
    let code = fields
        .first()
        .ok_or(StepError::InvalidInput)?
        .uint()
        .map_err(|_| StepError::InvalidInput)?;
    let bad = |_| StepError::InvalidInput;
    match (code, fields.len()) {
        (0, 4) => Ok(NodeEvent::LocalReady {
            ring: parse_ring(&fields[1])?,
            id: fields[2].fixed().map_err(bad)?,
            epoch: fields[3].uint().map_err(bad)?,
        }),
        (1, 4) => Ok(NodeEvent::RemoteJoined {
            ring: parse_ring(&fields[1])?,
            peer: Peer {
                id: fields[2].fixed().map_err(bad)?,
                pointer: airgraph_wire::schema::parse_pointer(&fields[3]).map_err(bad)?,
            },
        }),
        (26, 1) => Ok(NodeEvent::NoContact),
        (2, 2) => Ok(NodeEvent::Imported {
            conv_id: fields[1].fixed().map_err(bad)?,
        }),
        (3, 5) => Ok(NodeEvent::ContentPlaced {
            conv_id: fields[4].fixed().map_err(bad)?,
            entry_id: fields[1].fixed().map_err(bad)?,
            blob_id: fields[2].fixed().map_err(bad)?,
            position: Position::from_value(&fields[3]).map_err(bad)?,
        }),
        (4, 6) => Ok(NodeEvent::Message {
            entry_id: fields[1].fixed().map_err(bad)?,
            position: Position::from_value(&fields[2]).map_err(bad)?,
            payload: fields[3].bytes().map_err(bad)?.to_vec(),
            conv_id: fields[4].fixed().map_err(bad)?,
            author_cert: fields[5].fixed().map_err(bad)?,
        }),
        (5, 2) => {
            if let Value::Bool(airplane) = fields[1] {
                Ok(NodeEvent::Offline { airplane })
            } else {
                Err(StepError::InvalidInput)
            }
        }
        (6, 5) => {
            if let (Value::Bool(online), Value::Bool(airplane)) = (&fields[1], &fields[2]) {
                Ok(NodeEvent::Status {
                    online: *online,
                    airplane: *airplane,
                    held_boxes: usize::try_from(fields[3].uint().map_err(bad)?)
                        .map_err(|_| StepError::InvalidInput)?,
                    open_foreground: usize::try_from(fields[4].uint().map_err(bad)?)
                        .map_err(|_| StepError::InvalidInput)?,
                })
            } else {
                Err(StepError::InvalidInput)
            }
        }
        (7, 5) => Ok(NodeEvent::PieceArrived {
            blob_ref: fields[1].fixed().map_err(bad)?,
            index: fields[2].uint().map_err(bad)?,
            count: fields[3].uint().map_err(bad)?,
            kind: u8::try_from(fields[4].uint().map_err(bad)?)
                .map_err(|_| StepError::InvalidInput)?,
        }),
        (8, 3) => Ok(NodeEvent::ContentFlagged {
            author_cert: fields[1].fixed().map_err(bad)?,
            conv_id: fields[2].fixed().map_err(bad)?,
        }),
        (11, 2) => Ok(NodeEvent::PublishFull {
            conv_id: fields[1].fixed().map_err(bad)?,
        }),
        (12, 3) => Ok(NodeEvent::PayloadConflict {
            blob_ref: fields[1].fixed().map_err(bad)?,
            index: fields[2].uint().map_err(bad)?,
        }),
        (16, 2) => Ok(NodeEvent::PayloadComplete {
            blob_ref: fields[1].fixed().map_err(bad)?,
        }),
        (17, 2) => Ok(NodeEvent::ConversationForgotten {
            conv_id: fields[1].fixed().map_err(bad)?,
        }),
        (18, 2) => Ok(NodeEvent::EmissionBlocked {
            conv_id: fields[1].fixed().map_err(bad)?,
        }),
        (13, 5) => Ok(NodeEvent::PublishCommitted {
            conv_id: fields[1].fixed().map_err(bad)?,
            key: fields[2].uint().map_err(bad)?,
            entry_id: fields[3].fixed().map_err(bad)?,
            position: Position::from_value(&fields[4]).map_err(bad)?,
        }),
        (14, 3) => Ok(NodeEvent::PublishRejected {
            conv_id: fields[1].fixed().map_err(bad)?,
            rejection: parse_publish_rejection(&fields[2])?,
        }),
        (10, 2) => Ok(NodeEvent::Conversations(
            fields[1]
                .array()
                .map_err(bad)?
                .iter()
                .map(|row| {
                    let row = tuple(row, 2).map_err(bad)?;
                    Ok(ConversationInfo {
                        conv_id: row[0].fixed().map_err(bad)?,
                        local_author: if row[1] == Value::Null {
                            None
                        } else {
                            Some(row[1].fixed().map_err(bad)?)
                        },
                    })
                })
                .collect::<Result<_, StepError>>()?,
        )),
        (9, 7) => {
            let (expected_numerator, expected_denominator) = match (&fields[5], &fields[6]) {
                (Value::Null, Value::Null) => (None, None),
                (Value::Bytes(numerator), Value::Uint(denominator)) if *denominator != 0 => {
                    (Some(numerator.clone()), Some(*denominator))
                }
                _ => return Err(StepError::InvalidInput),
            };
            Ok(NodeEvent::CensusPressure {
                cohort: fields[1].uint().map_err(bad)?,
                read_depth: u16::try_from(fields[2].uint().map_err(bad)?)
                    .map_err(|_| StepError::InvalidInput)?,
                observed_heartbeats: fields[3].uint().map_err(bad)?,
                observed_shelves: fields[4].uint().map_err(bad)?,
                expected_numerator,
                expected_denominator,
            })
        }
        (15, 6) => Ok(NodeEvent::RegistrantsPerShelf {
            ring: parse_ring(&fields[1])?,
            epoch: fields[2].uint().map_err(bad)?,
            shelf: Shelf::new(
                u16::try_from(fields[3].uint().map_err(bad)?)
                    .map_err(|_| StepError::InvalidInput)?,
                fields[4].fixed().map_err(bad)?,
            )
            .ok_or(StepError::InvalidInput)?,
            count: usize::try_from(fields[5].uint().map_err(bad)?)
                .map_err(|_| StepError::InvalidInput)?,
        }),
        (19, 5) => Ok(NodeEvent::KBand {
            conv_id: fields[1].fixed().map_err(bad)?,
            author_cert: fields[2].fixed().map_err(bad)?,
            local_depth: u16::try_from(fields[3].uint().map_err(bad)?)
                .map_err(|_| StepError::InvalidInput)?,
            peer_depth: u16::try_from(fields[4].uint().map_err(bad)?)
                .map_err(|_| StepError::InvalidInput)?,
        }),
        (20, 5) => Ok(NodeEvent::Knocks(Knocks {
            outbound: knocks::parse_knocks(&fields[1], ContactRole::Requester)?,
            inbound: knocks::parse_knocks(&fields[2], ContactRole::Accepter)?,
            waiting: knocks::parse_waiting(&fields[3])?,
            links: fields[4]
                .array()
                .map_err(bad)?
                .iter()
                .map(ContactLink::parse)
                .collect::<Result<_, _>>()?,
        })),
        (27, 2) => Ok(NodeEvent::KnockQueued {
            request_id: fields[1].fixed().map_err(bad)?,
        }),
        (21, 4) => Ok(NodeEvent::KnockReceived {
            thread_id: fields[1].fixed().map_err(bad)?,
            persona_fingerprint: fields[2].fixed().map_err(bad)?,
            intro: knocks::parse_intro(&fields[3])?,
        }),
        (22, 5) => Ok(NodeEvent::AcceptanceCandidate {
            thread_id: fields[1].fixed().map_err(bad)?,
            e_b: fields[2].fixed().map_err(bad)?,
            conv_id: fields[3].fixed().map_err(bad)?,
            found_epoch: fields[4].uint().map_err(bad)?,
        }),
        (23, 2) => Ok(NodeEvent::ConversationChanged(ConversationState::parse(
            &fields[1],
        )?)),
        (24, 2) => Ok(NodeEvent::ConversationStates(
            fields[1]
                .array()
                .map_err(bad)?
                .iter()
                .map(ConversationState::parse)
                .collect::<Result<_, _>>()?,
        )),
        (25, 4) => Ok(NodeEvent::CensusSpacing {
            cohort: fields[1].uint().map_err(bad)?,
            observed_heartbeats: fields[2].uint().map_err(bad)?,
            largest_id: fields[3].fixed().map_err(bad)?,
        }),
        _ => Err(StepError::InvalidInput),
    }
}

const AUTHOR_ERRORS: [AuthorError; 7] = [
    AuthorError::Busy,
    AuthorError::Authority,
    AuthorError::Position,
    AuthorError::Entropy,
    AuthorError::Crypto,
    AuthorError::Size,
    AuthorError::WrongReceipt,
];

fn publish_rejection_value(rejection: CommandRejection) -> Value {
    let (code, author) = match rejection {
        CommandRejection::MissingKnowledge => (0, None),
        CommandRejection::MissingAuthor => (1, None),
        CommandRejection::TransactionExhausted => (2, None),
        CommandRejection::WriterIdentity(error) => (3, Some(error)),
        CommandRejection::ReservePosition(error) => (4, Some(error)),
        CommandRejection::CommitPublication(error) => (5, Some(error)),
        CommandRejection::OpeningPending => (6, None),
        CommandRejection::OpeningFailed => (7, None),
        CommandRejection::PrekeyPolicyRequired => (8, None),
        CommandRejection::Import(_)
        | CommandRejection::ForgetRequiresListener
        | CommandRejection::KnockRequiresIdentity
        | CommandRejection::KnockRejected
        | CommandRejection::UnknownKnockThread
        | CommandRejection::KnockLifetimeOver
        | CommandRejection::AcceptanceRejected
        | CommandRejection::AcceptanceFull
        | CommandRejection::UnsupportedContactEpoch => {
            unreachable!("not a publication rejection")
        }
    };
    Value::Array(vec![
        Value::Uint(code),
        author.map_or(Value::Null, |error| {
            Value::Uint(
                AUTHOR_ERRORS
                    .iter()
                    .position(|&item| item == error)
                    .expect("author error") as u64,
            )
        }),
    ])
}

fn parse_publish_rejection(value: &Value) -> Result<CommandRejection, StepError> {
    let bad = |_| StepError::InvalidInput;
    let row = tuple(value, 2).map_err(bad)?;
    let code = row[0].uint().map_err(bad)?;
    if row[1] == Value::Null {
        return match code {
            0 => Ok(CommandRejection::MissingKnowledge),
            1 => Ok(CommandRejection::MissingAuthor),
            2 => Ok(CommandRejection::TransactionExhausted),
            6 => Ok(CommandRejection::OpeningPending),
            7 => Ok(CommandRejection::OpeningFailed),
            8 => Ok(CommandRejection::PrekeyPolicyRequired),
            _ => Err(StepError::InvalidInput),
        };
    }
    let index =
        usize::try_from(row[1].uint().map_err(bad)?).map_err(|_| StepError::InvalidInput)?;
    let error = *AUTHOR_ERRORS.get(index).ok_or(StepError::InvalidInput)?;
    match code {
        3 => Ok(CommandRejection::WriterIdentity(error)),
        4 => Ok(CommandRejection::ReservePosition(error)),
        5 => Ok(CommandRejection::CommitPublication(error)),
        _ => Err(StepError::InvalidInput),
    }
}

fn ring_value(ring: RingKey) -> Value {
    Value::Array(vec![
        Value::Uint(ring.connection.0),
        Value::Uint(if ring.family == AddressFamily::Ipv4 {
            4
        } else {
            6
        }),
    ])
}
fn shelf_ring_key(ring: RingKey, shelf: Shelf) -> (u64, u8, Shelf) {
    (
        ring.connection.0,
        if ring.family == AddressFamily::Ipv4 {
            4
        } else {
            6
        },
        shelf,
    )
}
fn parse_ring(value: &Value) -> Result<RingKey, StepError> {
    let fields = tuple(value, 2).map_err(|_| StepError::InvalidInput)?;
    Ok(RingKey {
        connection: ConnectionId(fields[0].uint().map_err(|_| StepError::InvalidInput)?),
        family: match fields[1].uint().map_err(|_| StepError::InvalidInput)? {
            4 => AddressFamily::Ipv4,
            6 => AddressFamily::Ipv6,
            _ => return Err(StepError::InvalidInput),
        },
    })
}

#[derive(Debug)]
struct RingWork {
    ring: Ring,
    join: Option<OwnIdWalk>,
    recovery_bootstrap: bool,
    pending_path_recovery: bool,
    book_maintenance: Option<Deadline>,
    directory: Directory,
    histories: RingHistories,
    helper: Helper,
}

struct ReaderPullRing {
    context: GenerationContext,
    epoch: u64,
    candidates: Vec<Peer>,
}

#[derive(Debug, Default)]
struct RingHistory {
    sets: RecentSets,
    current: Option<ServingCut>,
    last_reader_cut: Option<Weak<()>>,
}

impl RingHistory {
    #[cfg(test)]
    fn remember(&mut self, fingerprint: Fingerprint, ids: impl IntoIterator<Item = NodeId>) {
        self.last_reader_cut = None;
        self.sets.remember(fingerprint, ids);
    }

    fn observe_serving(
        &mut self,
        archive: Option<&RecentSets>,
        build: impl FnOnce() -> OrderedIds,
    ) -> &ServingCut {
        let cut = self.current.get_or_insert_with(|| {
            #[cfg(test)]
            crate::tenant::get_serving_work::record(|work| work.serving_hashes += 1);
            let mut cut = ServingCut::new(build());
            self.sets.share(&mut cut);
            if let Some(archive) = archive {
                archive.share(&mut cut);
            }
            cut
        });
        self.last_reader_cut = None;
        self.sets.remember_cut(cut.clone());
        cut
    }

    fn invalidate_if_changed(&mut self, id: NodeId, visible: impl FnOnce() -> bool) {
        if self
            .current
            .as_ref()
            .is_some_and(|cut| cut.ids.binary_search(&id).is_ok() != visible())
        {
            self.current = None;
        }
    }

    fn remember_reader(&mut self, fingerprint: Fingerprint, projection: &mut ReaderProjection) {
        let cut = Arc::downgrade(&projection.observation());
        if !self
            .last_reader_cut
            .as_ref()
            .is_some_and(|last| last.ptr_eq(&cut))
        {
            self.sets.remember(fingerprint, projection.held_ids());
            self.last_reader_cut = Some(cut);
        }
    }
}

/// The existing ring observer, indexed by demanded depth and padded key
/// as in the reader observer. No entries are created by visibility changes.
#[derive(Debug, Default)]
struct RingHistories(BTreeMap<u16, BTreeMap<NodeId, RingHistory>>);

impl RingHistories {
    fn entry(
        &mut self,
        shelf: Shelf,
    ) -> std::collections::btree_map::Entry<'_, NodeId, RingHistory> {
        self.0.entry(shelf.depth()).or_default().entry(shelf.key())
    }

    fn get_mut(&mut self, shelf: &Shelf) -> Option<&mut RingHistory> {
        self.0.get_mut(&shelf.depth())?.get_mut(&shelf.key())
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn retain(&mut self, mut keep: impl FnMut(Shelf) -> bool) {
        self.0.retain(|&depth, by_key| {
            by_key.retain(|&key, _| keep(Shelf::new(depth, key).expect("observer key")));
            !by_key.is_empty()
        });
    }

    fn clear_current(&mut self) {
        for observer in self.0.values_mut().flat_map(|by_key| by_key.values_mut()) {
            observer.current = None;
        }
    }

    fn tenant_delta(
        &mut self,
        owner: TenantOwner,
        tenants: &BTreeMap<Shelf, Tenant>,
        directory: &Directory,
    ) {
        for (&depth, by_key) in &mut self.0 {
            let shelf = Shelf::cut(depth, owner.paid.key()).expect("observer depth");
            if let Some(observer) = by_key.get_mut(&shelf.key()) {
                observer.invalidate_if_changed(owner.id, || {
                    ServingView {
                        tenants,
                        mailbox: directory.mailbox(),
                        shelf,
                    }
                    .owner(&owner.id)
                    .is_some()
                });
            }
        }
    }
}

#[derive(Debug)]
struct RegistrationDiscovery {
    walk: NamedLookup,
    excluded: HashSet<Peer>,
    referrals: HashSet<NodeId>,
}
#[derive(Debug)]
struct Discovery {
    walk: NamedLookup,
    pull: Pull,
    failed: HashSet<NodeId>,
    priority: PullPriority,
}
impl Discovery {
    fn new(lookup: Lookup, pull: Pull) -> Self {
        Self {
            walk: NamedLookup::from_lookup(lookup),
            pull,
            failed: HashSet::new(),
            priority: PullPriority::Background,
        }
    }

    fn fail_lookup_peer(&mut self, peer: NodeId) {
        self.failed.insert(peer);
        self.walk.failed(peer);
    }

    fn feed_listed_contact(&mut self, contact: Contact) {
        // The listing names an ID, not a route or a seat. An independently
        // established same-ring contact is only a candidate for FIND_NODE.
        if self.pull.has_listed_holder(contact.peer.id) && !self.failed.contains(&contact.peer.id) {
            self.walk.add_contact(contact);
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ResolutionWaiter {
    consumer: PullId,
    shelf: Shelf,
    index: bool,
}

impl ResolutionWaiter {
    fn new(consumer: PullId, ask: Ask) -> Self {
        Self {
            consumer,
            shelf: ask.shelf,
            index: matches!(ask.kind, AskKind::Index { .. }),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct WakeIntent {
    held: Shelf,
    recipient: Shelf,
    fingerprint: Fingerprint,
}

#[derive(Debug, Clone, Copy)]
enum ResolutionConsumer {
    Reader(ResolutionWaiter),
    Wake(WakeIntent),
    Recover(RequestToken),
    Registration(Ladder),
}

#[derive(Debug)]
struct ContactResolution {
    walk: NamedLookup,
    consumers: Vec<ResolutionConsumer>,
    excluded: HashSet<Peer>,
    // A matching NODES reply can supply a path even if the old-wins book
    // has no room. Keep it for current consumers until reserved, not as a
    // second long-lived book.
    resolved: Option<Contact>,
}

impl ContactResolution {
    fn has_reader(&self, waiter: ResolutionWaiter) -> bool {
        self.consumers.iter().any(
            |consumer| matches!(consumer, ResolutionConsumer::Reader(entry) if *entry == waiter),
        )
    }
}

type AskTraceKey = (GenerationContext, NodeId, ResolutionWaiter);

type DirectoryQuery = (GenerationContext, Peer, NodeId);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectoryConsumer {
    Reader(PullId),
    Registration(Ladder),
}

#[derive(Debug, Clone, Copy)]
struct DirectorySubscriber {
    consumer: DirectoryConsumer,
    route: Route,
}

#[derive(Debug, Clone)]
struct DirectoryFlight {
    query: DirectoryQuery,
    priority: PullPriority,
    active: Vec<DirectorySubscriber>,
    // Different continuations cannot borrow one another's named routes. Run
    // them serially, after the one shared direct leg reported unreachable.
    fallbacks: Vec<DirectorySubscriber>,
    // Late arrivals that cannot use the current carrier still need their own
    // fresh direct observation when this flight is over.
    waiting: Vec<DirectorySubscriber>,
    // Failed groups re-resolve after the remaining exact carrier groups
    // have had their turn on this token.
    recover: Vec<DirectorySubscriber>,
}

impl DirectoryFlight {
    fn attach(&mut self, via: Option<(Peer, u8)>, subscriber: DirectorySubscriber) {
        let next = if via.is_none_or(|(carrier, _)| subscriber.route.namer == Some(carrier)) {
            &mut self.active
        } else {
            &mut self.waiting
        };
        next.push(subscriber);
    }

    fn next_carrier(&mut self) -> Option<Peer> {
        let carrier = self.fallbacks.first()?.route.namer.expect("named fallback");
        self.fallbacks.retain(|subscriber| {
            if subscriber.route.namer == Some(carrier) {
                self.active.push(*subscriber);
                false
            } else {
                true
            }
        });
        Some(carrier)
    }

    fn retain(&mut self, mut keep: impl FnMut(DirectoryConsumer) -> bool) -> bool {
        self.active.retain(|subscriber| keep(subscriber.consumer));
        self.fallbacks
            .retain(|subscriber| keep(subscriber.consumer));
        self.waiting.retain(|subscriber| keep(subscriber.consumer));
        self.recover.retain(|subscriber| keep(subscriber.consumer));
        !self.active.is_empty()
            || !self.fallbacks.is_empty()
            || !self.waiting.is_empty()
            || !self.recover.is_empty()
    }
}

#[derive(Debug, Clone)]
enum Pending {
    Join {
        bootstrap: bool,
    },
    Directory(Box<DirectoryFlight>),
    ResolveContact(NodeId),
    CopyFind(CopyKey, Shelf),
    PrimaryDeposit(PrimaryPost),
    Register,
    Reader,
    Probe(Box<crate::book::Probe>),
    BookMaintenance(ProbeWitness),
    HelperProbe(ScopeOwner, Peer),
    Carry,
    Wake {
        intent: WakeIntent,
    },
    Forward {
        upstream: Box<NetworkMetadata>,
        scope: Option<ScopeOwner>,
        hops_left: u8,
        round: Option<u64>,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PrimaryOwner {
    Knock(NodeId),
    OwnKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PrimaryPost {
    context: GenerationContext,
    epoch: u64,
    owner: PrimaryOwner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CopyKey {
    context: GenerationContext,
    blob: [u8; 32],
    // An accepted mailbox copy can have the same blob as a local primary.
    primary: Option<PrimaryOwner>,
}
impl CopyKey {
    fn post(self, epoch: u64) -> Option<PrimaryPost> {
        self.primary.map(|owner| PrimaryPost {
            context: self.context,
            epoch,
            owner,
        })
    }
}
struct CopyWork {
    consumer: PullId,
    epoch: u64,
    original: [u8; 32],
    boxed: VerifiedBox,
    lookups: BTreeMap<Shelf, NamedLookup>,
    checks: Vec<CopyCheck>,
    started: HashSet<(Shelf, [u8; 32])>,
}
impl CopyWork {
    fn needs_check(&self, ask: Ask) -> bool {
        matches!(ask.kind, AskKind::Get { .. })
            && !self.started.contains(&(ask.shelf, ask.remote))
            && self
                .checks
                .iter()
                .any(|check| check.shelf == ask.shelf && check.member.id == ask.remote)
    }
}
#[derive(Debug)]
struct Attempt {
    metadata: NetworkMetadata,
    verb: Verb,
    purpose: Pending,
    route: Contact,
    via: Option<(Peer, u8)>,
    carried_book_route: Option<ProbeWitness>,
    foreground: bool,
    delivered: bool,
    resolving: bool,
    failed_paths: HashSet<Peer>,
    // Only an empty-fingerprint ask can be shared by an ancestor copy
    // check. If inventory grew during negotiation, resolve that check over
    // the whole finite answer instead of declaring absence in a prefix.
    finite_copy_seen: Option<HashSet<NodeId>>,
    // Held only until the adapter admits the same-ask successor. A rejected
    // enqueue must not displace a transfer still owned by the mover.
    relay_predecessor: Option<Box<Attempt>>,
}

#[derive(Clone, Copy)]
struct AnsweredCopyCheck {
    ask: Ask,
    route: Route,
}

/// Local mover fact for an authenticated inbound FORWARD, not a wire object.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct ForwardRound {
    pub number: u64,
    pub session: [u8; 16],
}

/// Scope policy supplies the exact upstream owner; the mover owns its path.
#[doc(hidden)]
pub enum HelperRelayRetirement {
    Refuse(Box<NetworkEnvelope>),
    Discard(Box<NetworkMetadata>),
}

impl Attempt {
    fn replace_route(&mut self, route: Route) {
        self.route = updated_route(Some(self.route), RouteEvidence::Replace(route.contact()));
        self.metadata.recipient = self.route.peer;
        self.via = None;
        self.carried_book_route = None;
    }

    fn start_carried_leg(&mut self, carrier: Peer, hops_left: u8, book: &crate::book::Book) {
        self.via = Some((carrier, hops_left));
        self.carried_book_route = book.named_route_witness(self.route.peer, carrier);
    }

    fn answered_copy_check(&self, ask: Ask) -> AnsweredCopyCheck {
        AnsweredCopyCheck {
            ask,
            route: Route {
                peer: self.route.peer,
                namer: self.route.namer,
                carrier: self.via.map(|(carrier, _)| carrier),
            },
        }
    }

    fn owns_relay_handoff(&self, metadata: NetworkMetadata) -> bool {
        matches!(self.purpose, Pending::Forward { .. })
            && metadata.reverse_path.is_some()
            && self.completion_metadata() == metadata
    }

    fn finite_get(&self) -> bool {
        matches!(&self.verb, Verb::Get { recognition, .. } if high_risk_salt(recognition).is_some())
    }

    fn send_current_round(&self) -> Result<Effect, StepError> {
        let verb = if let Some((_, hops_left)) = self.via {
            Verb::Forward {
                to: self.metadata.recipient.pointer,
                hops_left,
                message: Box::new(self.verb.clone()),
            }
        } else {
            self.verb.clone()
        };
        let bytes = verb.encode().map_err(|_| StepError::InvalidInput)?;
        let limit = bytes.len();
        Ok(Effect::Send(Box::new(NetworkEnvelope {
            metadata: self.send_metadata(),
            body: BoundedBytes::new(bytes, ByteLimit(limit))
                .map_err(|_| StepError::InvalidInput)?,
        })))
    }

    fn send_metadata(&self) -> NetworkMetadata {
        NetworkMetadata {
            recipient: self.via.map_or(self.metadata.recipient, |(hop, _)| hop),
            ..self.metadata
        }
    }

    fn completion_metadata(&self) -> NetworkMetadata {
        let (recipient, path) = match (self.via, self.metadata.path) {
            // The mover retains the final recipient for a locally originated
            // FORWARD, and identifies the attempted hop in the carried path.
            (Some((carrier, _)), NetworkPath::Direct) => {
                (self.metadata.recipient, NetworkPath::Carried { carrier })
            }
            // When relaying someone else's request, the path identifies us
            // as carrier and the recipient is the peer actually dialled.
            (Some((hop, _)), path) => (hop, path),
            (None, path) => (self.metadata.recipient, path),
        };
        NetworkMetadata {
            recipient,
            path,
            ..self.metadata
        }
    }

    fn owns_completion(&self, metadata: NetworkMetadata) -> bool {
        if matches!(self.purpose, Pending::Forward { round: Some(_), .. })
            && matches!(self.verb, Verb::Get { .. })
            && self.metadata.reverse_path != metadata.reverse_path
        {
            return false;
        }
        let expected = self.completion_metadata();
        metadata.recipient == expected.recipient && metadata.path == expected.path
    }

    fn owns_failed_directory_expiry(&self, completion: NetworkCompletion) -> bool {
        let metadata = completion.metadata;
        self.resolving
            && matches!(self.purpose, Pending::Directory(_))
            && completion.outcome == NetworkOutcome::GaveUp
            && metadata.origin == self.metadata.origin
            && metadata.recipient == self.metadata.recipient
            && match metadata.path {
                NetworkPath::Direct => self.failed_paths.contains(&metadata.recipient),
                NetworkPath::Carried { carrier } => self.failed_paths.contains(&carrier),
            }
    }

    fn accepts_reply_ingress(&self, metadata: NetworkMetadata) -> bool {
        let peer = self.metadata.recipient;
        if self.resolving
            || metadata.origin.pointer != peer.pointer
            || (metadata.origin.id != peer.id
                && !matches!(self.purpose, Pending::Join { bootstrap: true }))
        {
            return false;
        }
        match self.purpose {
            Pending::Directory(_) => {
                metadata.recipient == self.metadata.origin
                    && self.owns_completion(NetworkMetadata {
                        recipient: metadata.origin,
                        ..metadata
                    })
            }
            Pending::Probe(_) | Pending::BookMaintenance(_) | Pending::HelperProbe(..) => {
                metadata.path == NetworkPath::Direct && metadata.recipient == self.metadata.origin
            }
            _ => true,
        }
    }

    // Called after the ingress check has matched the respondent. An unusable
    // answer can only settle the exact route this attempt still owns.
    fn is_current_reply_route(&self, metadata: NetworkMetadata) -> bool {
        metadata.recipient == self.metadata.origin
            && metadata.path == self.completion_metadata().path
    }

    fn can_use_reply(&self, response: &Response) -> bool {
        match (&self.purpose, &self.verb, response) {
            // A helper returns the exact semantic bytes; the requester owns
            // interpretation of the result.
            (Pending::Forward { .. }, _, _) => true,
            (Pending::Directory(flight), _, Response::Nodes(_)) => !flight.active.is_empty(),
            (
                Pending::Join { .. } | Pending::ResolveContact(_) | Pending::CopyFind(..),
                _,
                Response::Nodes(_),
            ) => true,
            (
                Pending::Register | Pending::Carry | Pending::PrimaryDeposit(_),
                _,
                Response::Accepted | Response::Refused { .. },
            ) => true,
            (
                Pending::Probe(_) | Pending::BookMaintenance(_) | Pending::HelperProbe(..),
                _,
                Response::Pong,
            ) => true,
            (Pending::Reader, Verb::Index { .. }, Response::Listing { .. }) => true,
            (
                Pending::Reader,
                Verb::Get {
                    recognition: Recognition::Fingerprint(_),
                    ..
                },
                Response::RecognitionChallenge { .. },
            ) => true,
            (
                Pending::Reader,
                Verb::Get { shelf, .. },
                Response::Data(Verb::Data { shelf: got, .. }),
            ) => shelf == got,
            _ => false,
        }
    }

    fn is_relay_predecessor(
        &self,
        incoming: NetworkMetadata,
        verb: &Verb,
        round: ForwardRound,
    ) -> bool {
        let Pending::Forward {
            upstream,
            scope: Some(scope),
            round: Some(previous),
            ..
        } = &self.purpose
        else {
            return false;
        };
        let Verb::Forward { to, message, .. } = verb else {
            return false;
        };
        let Verb::Get { shelf, recognition } = &self.verb else {
            return false;
        };
        let Verb::Get {
            shelf: next_shelf,
            recognition: Recognition::Bloom { bloom, .. },
        } = message.as_ref()
        else {
            return false;
        };
        self.relay_predecessor.is_none()
            && scope.matches_session(round.session)
            && round.number > *previous
            && incoming.request == upstream.request
            && incoming.origin == upstream.origin
            && incoming.recipient == upstream.recipient
            && incoming.path == upstream.path
            && incoming.reverse_path.is_some()
            && incoming.reverse_path != upstream.reverse_path
            && *to == self.metadata.recipient.pointer
            && next_shelf == shelf
            && match recognition {
                Recognition::Fingerprint(_) => true,
                Recognition::Bloom {
                    bloom: previous, ..
                } => previous.salt == bloom.salt,
            }
    }

    fn fallback(&self) -> Option<(Peer, u8)> {
        if self.via.is_some() {
            return None;
        }
        let hops_left = match self.purpose {
            Pending::Forward { hops_left, .. } => hops_left,
            _ => v0::MAX_HELPERS,
        };
        match after_direct_failure(Route {
            namer: self.route.namer,
            ..Route::direct(self.route.peer)
        }) {
            Next::Carry(namer) if hops_left > 0 => Some((namer, hops_left)),
            _ => None,
        }
    }
}
#[derive(Debug)]
struct ScheduledWake {
    cascade: Cascade,
    fingerprint: Fingerprint,
    deadline: DeadlineToken,
}

#[derive(Debug)]
enum Task {
    Join(RingKey),
    Pulls,
    ReaderIndex(PullId),
    Wake(RingKey, Shelf),
    Refresh(RingKey),
    BookMaintenance(RingKey),
    Registrations(RingKey),
    OpenEntries,
    CandidateWitness,
    ReportOpenFailure(StepError),
    VerifyOwnHistory,
    RetryReceipt(WallTime),
    Census(u64),
    Emission,
}

impl Task {
    fn is_receive_deadline(&self) -> bool {
        matches!(self, Self::OpenEntries | Self::RetryReceipt(_))
    }

    fn is_open_entries(&self) -> bool {
        matches!(self, Self::OpenEntries | Self::ReportOpenFailure(_))
    }

    fn receipt_retry_at(&self) -> Option<WallTime> {
        match self {
            Self::RetryReceipt(at) => Some(*at),
            _ => None,
        }
    }
}
struct ReceiveDeadlineCheckpoint {
    first_new: u64,
    pending: Option<TransactionId>,
    deferred: HashSet<DeadlineToken>,
}

enum StepDispatch {
    Early(Effects),
    Continue(Effects),
}

struct StepFrame {
    effects: Effects,
}

impl StepFrame {
    fn enter(
        frames: &mut Vec<Self>,
        dispatched: Result<StepDispatch, StepError>,
    ) -> Result<Option<Effects>, StepError> {
        match dispatched {
            Ok(StepDispatch::Early(effects)) => Ok(Self::resume(frames, effects)),
            Ok(StepDispatch::Continue(effects)) => {
                frames.push(Self { effects });
                Ok(None)
            }
            Err(error) => {
                frames.clear();
                Err(error)
            }
        }
    }

    /// Resume a suspended parent, or return the result of the root frame.
    fn resume(frames: &mut [Self], effects: Effects) -> Option<Effects> {
        if let Some(parent) = frames.last_mut() {
            parent.effects.extend(effects);
            None
        } else {
            Some(effects)
        }
    }
}

#[derive(Debug)]
enum AfterDurable {
    Start,
    AddedSeeds(Vec<(GenerationContext, Vec<SocketAddr>)>),
    Offline {
        sealed: bool,
    },
    Imported([u8; 32]),
    Forgotten {
        conv_id: [u8; 32],
        command: CommandId,
        positions: Vec<EntryPosition>,
        effects: Effects,
    },
    Intent(Publication),
    Commit(Publication),
    EmissionEnqueue(Publication),
    EmissionIntent(EmissionRelease),
    EmissionExact(EmissionRelease),
    OpeningIntent {
        conv_id: ConversationId,
        draft: Box<opening_publication::OpeningDraft>,
    },
    OpeningExact {
        conv_id: ConversationId,
    },
    CensusCommitted(Shelf),
    AcceptanceRecorded(Box<knocks::PendingAcceptance>),
    AcceptancePlaced(Box<knocks::PendingPlacement>),
    CandidateInstalled(ConversationId),
    AppAck([u8; 32]),
    KnockQueued,
    KnockDeposits(Vec<knocks::KnockDeposit>),
    ReaderData(Box<ReaderDataPage>),
    DiskDeposit(Box<PendingDiskDeposit>),
    Effects(Effects),
    BatchSealed(Effects),
    BatchMarker,
    Scrub(Effects),
}

/// Constructed only after accepting the exact store receipt.
pub(crate) struct AcceptanceReceipt(());

#[derive(Debug)]
struct PendingDiskDeposit {
    metadata: NetworkMetadata,
    shelf: Shelf,
    epoch: u64,
    boxes: Vec<VerifiedBox>,
    accepted: Option<bool>,
    effects: Effects,
}

#[derive(Debug, Clone, Copy)]
struct Publication {
    conv_id: [u8; 32],
    command: CommandId,
    key: Option<u64>,
    deferred: bool,
}

#[derive(Debug)]
struct EmissionRelease {
    conv_id: ConversationId,
    count: usize,
    target: usize,
    epoch: u64,
    wall: WallTime,
    usage: u64,
    blocked_at: Option<u64>,
}

impl Publication {
    fn committed(self, key: u64, result: PublicationResult) -> Effect {
        Node::emit(
            NodeEvent::PublishCommitted {
                conv_id: self.conv_id,
                key,
                entry_id: result.entry_id,
                position: result.position,
            },
            Some(self.command),
        )
    }

    fn rejected(self, rejection: CommandRejection) -> Result<Effects, StepError> {
        if self.deferred || self.key.is_some() {
            Ok(vec![Node::emit(
                NodeEvent::PublishRejected {
                    conv_id: self.conv_id,
                    rejection,
                },
                Some(self.command),
            )])
        } else {
            Err(StepError::CommandRejected(rejection))
        }
    }
}

struct PendingArchive {
    transaction: TransactionId,
    prepared: Result<PreparedArchive, StepError>,
}

struct PendingOpen {
    scanner: ProcessScanner,
    received: WallTime,
    source: VerifiedBox,
    replay: bool,
    generation: u64,
    examined: Arc<ExaminedScopes>,
}

type RecognitionKey = (RequestToken, Peer, Shelf);

struct ReaderDataDisposition {
    tenant_admitted: bool,
    copy_checked: bool,
}

#[derive(Debug)]
struct ReaderDataPage {
    attempt: Attempt,
    ask: Ask,
    consumers: Vec<PullId>,
    snapshot: Fingerprint,
    nonempty: bool,
    all_valid: bool,
    single_copy_checked: bool,
    process: bool,
    received: WallTime,
    offers: Vec<VerifiedBox>,
    read_only_overflow: Vec<VerifiedBox>,
    duplicates: Vec<NodeId>,
    accepted: Option<usize>,
    retired: BTreeSet<[u8; 32]>,
    copy_ids: Vec<NodeId>,
    knock_events: Effects,
}

struct LiveRecognition {
    expires: MonotonicTime,
    challenge: RecognitionChallenge,
    sweep: Option<ServingSweep>,
}

struct ServingSweep {
    snapshot: Fingerprint,
    cursor: InventoryCursor,
}

impl ServingSweep {
    fn read_batch(
        &mut self,
        visible: ServingView<'_>,
        read: &mut ReadBoxBody<'_>,
    ) -> Option<Vec<Vec<u8>>> {
        loop {
            let ids = self.cursor.next_batch();
            if ids.is_empty() {
                return Some(Vec::new());
            }
            let mut boxes = Vec::new();
            // A cut is only an order, not authority. Skipped expired or
            // withheld members must not look like exhaustion.
            for id in ids {
                if let Some(boxed) = visible.member(id) {
                    boxes.push(boxed.read_body(read)?);
                }
            }
            if !boxes.is_empty() {
                return Some(boxes);
            }
        }
    }
}

struct ServingView<'a> {
    tenants: &'a BTreeMap<Shelf, Tenant>,
    mailbox: &'a Mailbox,
    shelf: Shelf,
}

impl<'a> ServingView<'a> {
    fn visible_members(&self) -> impl Iterator<Item = &'a VerifiedBox> {
        // First covering tenant owner wins, in paid-shelf order, then only
        // this request ring's orphan mailbox may supply the remaining IDs.
        self.tenants
            .values()
            .flat_map(|tenant| tenant.visible_members(self.shelf))
            .chain(self.mailbox.deposited_members(self.shelf))
    }

    fn ids(&self) -> OrderedIds {
        let set: BTreeSet<_> = self.visible_members().map(VerifiedBox::id).collect();
        #[cfg(test)]
        crate::tenant::get_serving_work::record(|work| work.projected += set.len());
        set.into_iter().collect()
    }

    #[cfg(test)]
    fn visible_boxes(&self) -> BTreeMap<NodeId, &'a VerifiedBox> {
        let mut boxes = BTreeMap::new();
        for boxed in self.visible_members() {
            boxes.entry(boxed.id()).or_insert(boxed);
        }
        boxes
    }

    fn member(&self, id: &NodeId) -> Option<&'a VerifiedBox> {
        #[cfg(test)]
        crate::tenant::get_serving_work::record(|work| work.selected.push(*id));
        self.owner(id)
    }

    fn owner(&self, id: &NodeId) -> Option<&'a VerifiedBox> {
        self.tenants
            .values()
            .find_map(|tenant| tenant.visible_member(self.shelf, id))
            .or_else(|| self.mailbox.deposited_member(self.shelf, id))
    }
}

/// Uniform selection without shuffling or cloning the current shelf. The
/// reservoir holds at most BATCH missing IDs, then randomizes only its result.
fn sample_serving_difference(
    ids: &[NodeId],
    known: KnownIds<'_>,
    entropy: &mut dyn Entropy,
) -> Result<Vec<NodeId>, StepError> {
    let mut selected = Vec::new();
    let mut salted = |salt: &[u8; v0::BLOOM_SALT_BYTES], id: &NodeId| {
        hash_canonical(&bloom_preimage(salt, id)).expect("canonical array")
    };
    for (index, id) in ids
        .iter()
        .filter(|id| !known.contains(id, &mut salted))
        .enumerate()
    {
        if index < v0::BATCH {
            selected.push(*id);
        } else {
            let index = serving_index(index + 1, entropy)?;
            if let Some(slot) = selected.get_mut(index) {
                *slot = *id;
            }
        }
    }
    #[cfg(test)]
    if selected.len() > 1 {
        crate::tenant::get_serving_work::record(|work| work.shuffled_ids += selected.len());
    }
    for end in (1..selected.len()).rev() {
        selected.swap(end, serving_index(end + 1, entropy)?);
    }
    Ok(selected)
}

fn serving_index(bound: usize, entropy: &mut dyn Entropy) -> Result<usize, StepError> {
    // Reject the final incomplete interval instead of taking a biased modulo.
    let bound = bound as u64;
    let limit = u64::MAX - u64::MAX % bound;
    loop {
        let mut bytes = [0; 8];
        entropy.fill(&mut bytes).map_err(StepError::Entropy)?;
        let draw = u64::from_be_bytes(bytes);
        if draw < limit {
            return Ok((draw % bound) as usize);
        }
    }
}

fn high_risk_salt(recognition: &Recognition) -> Option<[u8; v0::BLOOM_SALT_BYTES]> {
    match recognition {
        Recognition::Bloom { bloom, .. } if bloom.has_high_false_positive_risk() => {
            Some(bloom.salt)
        }
        _ => None,
    }
}

type ConversationId = [u8; 32];

#[derive(Default)]
struct InitialOwnPulls {
    context: Option<GenerationContext>,
    pending: HashSet<PullId>,
}

struct RestoredWriter {
    cert: [u8; 32],
    stream: [u8; 16],
    generation: u64,
    rings: HashMap<RingKey, InitialOwnPulls>,
    candidates: BTreeMap<[u8; 32], OwnCandidate>,
    covered: BTreeMap<[u8; 32], crate::recovery::OwnCommitProof>,
    covered_by_piece: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    opened_covered: BTreeSet<[u8; 32]>,
    covered_by_position: BTreeMap<Position, Vec<[u8; 32]>>,
    pending_bodies: VecDeque<[u8; 32]>,
    scanner: Option<(EntryScanner, [u8; 32])>,
    observations: crate::receiver::OwnHistory,
    pieces: BTreeMap<PieceId, Vec<PieceSighting>>,
    oldest: Option<WallTime>,
}

struct OwnCandidate {
    boxed: VerifiedBox,
    received: WallTime,
}

impl RestoredWriter {
    fn pulls_terminal(&self) -> bool {
        self.rings
            .values()
            .all(|ring| ring.context.is_some() && ring.pending.is_empty())
    }

    fn observe_body(&mut self, boxed: &VerifiedBox, received: WallTime) {
        let hash = boxed.body_hash();
        if let std::collections::btree_map::Entry::Vacant(candidate) = self.candidates.entry(hash) {
            candidate.insert(OwnCandidate {
                boxed: boxed.clone(),
                received,
            });
            if !self.covered.contains_key(&hash) {
                self.pending_bodies.push_back(hash);
            }
            self.oldest = Some(self.oldest.map_or(received, |old| old.min(received)));
        }
    }

    fn expire_candidates(&mut self, now: WallTime) {
        if self
            .oldest
            .is_none_or(|first| !crate::clock::receipt_expired(first, Node::ttl(), now))
        {
            return;
        }
        self.candidates.retain(|_, candidate| {
            !crate::clock::receipt_expired(candidate.received, Node::ttl(), now)
        });
        self.pending_bodies
            .retain(|hash| self.candidates.contains_key(hash));
        self.pieces.retain(|_, sightings| {
            sightings.retain(|sighting| self.candidates.contains_key(&sighting.body));
            !sightings.is_empty()
        });
        // An authenticated entry witness can still prove a fork; its expired
        // body cannot supply a writer head or retain live receive keys.
        if self
            .scanner
            .as_ref()
            .is_some_and(|(_, hash)| !self.candidates.contains_key(hash))
        {
            self.scanner = None;
        }
        self.oldest = self
            .candidates
            .values()
            .map(|candidate| candidate.received)
            .min();
    }
}

/// Runtime keys over `Snapshot::held`; the vector alone owns the rows.
#[derive(Default)]
struct HoldingIndex {
    shelf_ids: HashSet<(Shelf, NodeId)>,
    first_exact: HashMap<(NodeId, [u8; 32]), usize>,
}

impl HoldingIndex {
    fn insert(&mut self, index: usize, shelf: Shelf, boxed: &VerifiedBox) {
        let id = boxed.id();
        self.shelf_ids.insert((shelf, id));
        // First vector row, not the minimum wall stamp; clocks can go back.
        self.first_exact
            .entry((id, boxed.body_hash()))
            .or_insert(index);
    }

    fn rebuild(&mut self, held: &[HeldBox]) {
        self.shelf_ids.clear();
        self.first_exact.clear();
        for (index, (shelf, boxed, _)) in held.iter().enumerate() {
            self.insert(index, *shelf, boxed);
        }
    }

    fn contains(&self, shelf: Shelf, id: NodeId) -> bool {
        self.shelf_ids.contains(&(shelf, id))
    }

    fn original<'a>(&self, held: &'a [HeldBox], id: NodeId, hash: [u8; 32]) -> Option<&'a HeldBox> {
        self.first_exact.get(&(id, hash)).map(|&index| &held[index])
    }
}

// Copies of the serving cut share descriptors, not a separate body cache.
// Mutations detach the policy tables, never the receipt's immutable view.
#[derive(Default)]
struct Tenants(Arc<BTreeMap<Shelf, Tenant>>);

impl Deref for Tenants {
    type Target = BTreeMap<Shelf, Tenant>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Tenants {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}

#[derive(Clone, Default)]
struct CommittedServing {
    tenants: Arc<BTreeMap<Shelf, Tenant>>,
    rings: HashMap<RingKey, CommittedServingRing>,
    epoch: u64,
}

#[derive(Clone)]
struct CommittedServingRing {
    context: GenerationContext,
    peer: Peer,
    ready: bool,
    mailbox: Arc<Mailbox>,
}

struct GetSelection {
    metadata: NetworkMetadata,
    recognition: Recognition,
    now: MonotonicTime,
    committed: bool,
}

/// One exact archive reference retired by its owning durable watermark.
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExpiredTenantHolding {
    pub shelf: Shelf,
    pub id: NodeId,
    pub body: [u8; 32],
    pub expiry: u64,
}

#[cfg(any(test, feature = "test-network-ownership"))]
#[doc(hidden)]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NetworkOwnership {
    pub attempts: BTreeMap<&'static str, usize>,
    pub foreground_asks: usize,
    pub directory_flights: usize,
}

pub struct Node {
    config: NodeConfig,
    kcontrol: KControl,
    depth_work: DepthWork,
    depth_observations: Option<Vec<DepthObservation>>,
    state: Snapshot,
    holding_index: HoldingIndex,
    rings: HashMap<RingKey, RingWork>,
    tenants: Tenants,
    committed_serving: Option<CommittedServing>,
    tenant_expiry: BTreeSet<(WallTime, Shelf)>,
    archive_held_compacted: bool,
    snapshot_expiry: Option<WallTime>,
    expiry_imported: bool,
    expiry_examined: bool,
    reader_membership: ReaderMembership,
    attempts: HashMap<RequestToken, Attempt>,
    directory_flights: HashMap<DirectoryQuery, RequestToken>,
    discovery_pace: DiscoveryPace,
    deadlines: HashMap<DeadlineToken, Task>,
    asks: AskPool,
    pulls: HashMap<PullId, Discovery>,
    contact_resolutions: HashMap<(GenerationContext, NodeId), ContactResolution>,
    registrations: Registrations,
    recognition: HashMap<RecognitionKey, LiveRecognition>,
    archive_history: ArchiveHistory,
    cascades: BTreeMap<(u64, u8, Shelf), ScheduledWake>,
    known_holders: BTreeMap<(u64, u8, Shelf), Vec<[u8; 32]>>,
    pending: Option<(TransactionId, AfterDurable)>,
    queued: VecDeque<(Input, Option<ForwardRound>)>,
    restored_writers: BTreeMap<ConversationId, RestoredWriter>,
    own_pull_consumers: HashMap<PullId, BTreeSet<ConversationId>>,
    own_history_turn: Option<ConversationId>,
    waiting_publications: VecDeque<(Publication, Zeroizing<Vec<u8>>)>,
    emission_waiters: BTreeMap<(ConversationId, u64), Vec<Publication>>,
    emission_drained: VecDeque<QueuedEmission>,
    emission_active: BTreeSet<ConversationId>,
    emission_retry: BTreeSet<ConversationId>,
    emission_deadline: Option<Deadline>,
    emission_store_usage: u64,
    online: bool,
    initial_configuration_open: bool,
    poisoned: bool,
    next_deadline: u64,
    next_pull: u64,
    next_request: u64,
    last_clock: ClockSample,
    registration_lookups: HashMap<(RingKey, Ladder), RegistrationDiscovery>,
    listings: BTreeMap<(u64, u8, Shelf), Vec<ListingEntry>>,
    registration_cancellations: Vec<DeadlineToken>,
    rejoin_pending: bool,
    scrub_pending: bool,
    placed_outbox: BTreeSet<TransactionId>,
    new_archive_boxes: Option<Vec<HeldBox>>,
    reference_fact_mode: bool,
    archive_checkpoint: Option<PendingArchive>,
    store_room: Option<(u64, u64)>,
    disk_deposit_admission: bool,
    store_can_reclaim: bool,
    exact_data_admission: bool,
    validated_sessions: HashMap<(GenerationContext, Peer), [u8; 16]>,
    driver_settles_scopes: bool,
    offered_scopes: HashMap<(RequestToken, ReversePathToken), ScopeOffer>,
    pending_open: BTreeMap<OpenKey, PendingOpen>,
    reconnect_inventory: Option<ReconnectInventory>,
    closed_reconnects: VecDeque<VecDeque<BodyWork>>,
    recovery_batch: bool,
    marker_wipe: Option<WallTime>,
    batch_bodies: VecDeque<BodyWork>,
    next_batch: BTreeMap<[u8; 32], BodyWork>,
    open_turn: usize,
    open_slice: Option<(StreamKey, u64)>,
    copy_work: HashMap<CopyKey, CopyWork>,
    copy_consumers: HashMap<PullId, CopyKey>,
    confirmed_posts: HashSet<PrimaryPost>,
    sealed_posts: HashMap<PrimaryPost, VerifiedBox>,
    card_read: Option<knocks::CardRead>,
    contact_gate: knocks::ContactGate,
    own_card_first_epoch: Option<u64>,
    own_card_last_epoch: Option<u64>,
    own_card_shelves: BTreeSet<Shelf>,
    knock_deposits: Vec<knocks::KnockDeposit>,
    reply_pulls: HashMap<PullId, Vec<knocks::ReplyOwner>>,
    reply_only_pulls: HashSet<PullId>,
    candidate_pulls: HashMap<PullId, CandidatePull>,
    candidate_read_cut: BTreeMap<ConversationId, CandidateReadCut>,
    candidate_bodies: BTreeMap<ConversationId, BTreeMap<[u8; 32], CandidateBody>>,
    candidate_retained: VecDeque<(ConversationId, BodyWork)>,
    candidate_witnesses: CandidateWitnesses,
    acceptance_ready: BTreeMap<([u8; 32], u64), GenerationContext>,
    acceptance_pulls: BTreeSet<Shelf>,
    acceptance_refused: BTreeSet<([u8; 32], u64)>,
    opening_refused: BTreeMap<ConversationId, (u64, u64)>,
    acceptance_write_gates: BTreeMap<([u8; 32], u64), PullId>,
    calendar_events: Vec<NodeEvent>,
    message_validity: HashMap<[u8; 32], WallTime>,
    receipt_retries: BTreeSet<[u8; 32]>,
    receipt_retry_ran_in_wave: bool,
    observations: Option<Vec<PolicyObservation>>,
    activity: Option<Vec<ActivityFact>>,
    ask_wait_trace: Option<HashMap<AskTraceKey, AskDecision>>,
}

impl Node {
    pub fn new(config: NodeConfig) -> Result<Self, StepError> {
        if config.distribution_centre && config.minimum_depth >= M1_CARD_DEPTH {
            return Err(StepError::DistributionCentreFloor {
                floor: config.minimum_depth,
                card_rung: M1_CARD_DEPTH,
            });
        }
        if config.minimum_depth > config.read_depth
            || config.read_depth > MAX_READ_DEPTH
            || config.max_counter_trials == 0
            || config
                .rings
                .iter()
                .any(|ring| ring.pointer.is_ipv4() != (ring.key.family == AddressFamily::Ipv4))
        {
            return Err(StepError::InvalidInput);
        }
        let mut keys = HashSet::new();
        if config.rings.iter().any(|ring| !keys.insert(ring.key)) {
            return Err(StepError::InvalidInput);
        }
        Ok(Self {
            kcontrol: KControl::new(config.read_depth, config.minimum_depth),
            depth_work: DepthWork::default(),
            depth_observations: None,
            config,
            state: Snapshot::default(),
            holding_index: HoldingIndex::default(),
            rings: HashMap::new(),
            tenants: Tenants::default(),
            committed_serving: None,
            tenant_expiry: BTreeSet::new(),
            archive_held_compacted: false,
            snapshot_expiry: None,
            expiry_imported: false,
            expiry_examined: false,
            reader_membership: ReaderMembership::default(),
            attempts: HashMap::new(),
            directory_flights: HashMap::new(),
            discovery_pace: DiscoveryPace::default(),
            deadlines: HashMap::new(),
            asks: AskPool::new(v0::DEVICE_CONNECTIONS),
            pulls: HashMap::new(),
            contact_resolutions: HashMap::new(),
            registrations: Registrations::default(),
            recognition: HashMap::new(),
            archive_history: ArchiveHistory::default(),
            cascades: BTreeMap::new(),
            known_holders: BTreeMap::new(),
            pending: None,
            queued: VecDeque::new(),
            restored_writers: BTreeMap::new(),
            own_pull_consumers: HashMap::new(),
            own_history_turn: None,
            waiting_publications: VecDeque::new(),
            emission_waiters: BTreeMap::new(),
            emission_drained: VecDeque::new(),
            emission_active: BTreeSet::new(),
            emission_retry: BTreeSet::new(),
            emission_deadline: None,
            emission_store_usage: 0,
            online: false,
            initial_configuration_open: true,
            poisoned: false,
            next_deadline: 0,
            next_pull: 0,
            next_request: 0,
            last_clock: ClockSample {
                wall: WallTime(Duration::ZERO),
                monotonic: MonotonicTime(Duration::ZERO),
            },
            registration_lookups: HashMap::new(),
            listings: BTreeMap::new(),
            registration_cancellations: Vec::new(),
            rejoin_pending: false,
            scrub_pending: false,
            placed_outbox: BTreeSet::new(),
            new_archive_boxes: None,
            reference_fact_mode: false,
            archive_checkpoint: None,
            store_room: None,
            disk_deposit_admission: false,
            store_can_reclaim: false,
            exact_data_admission: false,
            validated_sessions: HashMap::new(),
            driver_settles_scopes: false,
            offered_scopes: HashMap::new(),
            pending_open: BTreeMap::new(),
            reconnect_inventory: None,
            closed_reconnects: VecDeque::new(),
            recovery_batch: false,
            marker_wipe: None,
            batch_bodies: VecDeque::new(),
            next_batch: BTreeMap::new(),
            open_turn: 0,
            open_slice: None,
            copy_work: HashMap::new(),
            copy_consumers: HashMap::new(),
            confirmed_posts: HashSet::new(),
            sealed_posts: HashMap::new(),
            card_read: None,
            contact_gate: knocks::ContactGate::default(),
            own_card_first_epoch: None,
            own_card_last_epoch: None,
            own_card_shelves: BTreeSet::new(),
            knock_deposits: Vec::new(),
            reply_pulls: HashMap::new(),
            reply_only_pulls: HashSet::new(),
            candidate_pulls: HashMap::new(),
            candidate_read_cut: BTreeMap::new(),
            candidate_bodies: BTreeMap::new(),
            candidate_retained: VecDeque::new(),
            candidate_witnesses: CandidateWitnesses::default(),
            acceptance_ready: BTreeMap::new(),
            acceptance_pulls: BTreeSet::new(),
            acceptance_refused: BTreeSet::new(),
            opening_refused: BTreeMap::new(),
            acceptance_write_gates: BTreeMap::new(),
            calendar_events: Vec::new(),
            message_validity: HashMap::new(),
            receipt_retries: BTreeSet::new(),
            receipt_retry_ran_in_wave: false,
            observations: None,
            activity: None,
            ask_wait_trace: None,
        })
    }
    pub fn enable_observations(&mut self) {
        self.observations.get_or_insert_with(Vec::new);
    }
    /// Attach the first configured ring to an inactive, recovered local node.
    /// Saved ring history and reader state remain owned by this node.
    pub fn configure_initial_ring(&mut self, ring: RingConfig) -> Result<(), StepError> {
        if !self.initial_configuration_open
            || self.online
            || self.pending.is_some()
            || !self.config.rings.is_empty()
            || !self.rings.is_empty()
            || ring.pointer.is_ipv4() != (ring.key.family == AddressFamily::Ipv4)
            || ring.pointer.ip().to_canonical().is_unspecified()
            || ring.pointer.port() == 0
            || ring.seeds.iter().any(|seed| {
                seed.is_ipv4() != ring.pointer.is_ipv4()
                    || seed.port() == 0
                    || seed.ip().to_canonical().is_unspecified()
            })
        {
            return Err(StepError::InvalidInput);
        }
        for writer in self.restored_writers.values_mut() {
            writer.rings.insert(ring.key, InitialOwnPulls::default());
        }
        self.config.rings.push(ring);
        Ok(())
    }
    pub fn enable_request_observations(&mut self) {
        self.enable_observations();
        self.ask_wait_trace.get_or_insert_with(HashMap::new);
    }
    fn observe_ask(&mut self, pull: PullId, ask: Ask, decision: AskDecision) {
        let waiter = ResolutionWaiter::new(pull, ask);
        self.observe_ask_path(ask.context, ask.remote, waiter, decision);
    }
    fn observe_ask_path(
        &mut self,
        context: GenerationContext,
        remote: NodeId,
        waiter: ResolutionWaiter,
        decision: AskDecision,
    ) {
        let Some(waiting) = &mut self.ask_wait_trace else {
            return;
        };
        let key = (context, remote, waiter);
        match decision {
            AskDecision::Asked if waiting.contains_key(&key) => return,
            AskDecision::Resolved(_)
                if matches!(
                    waiting.get(&key),
                    Some(AskDecision::ForegroundFull { .. } | AskDecision::RemoteBusy(_))
                ) =>
            {
                return;
            }
            AskDecision::RouteStarted
            | AskDecision::RouteWaiting
            | AskDecision::RemoteBusy(_)
            | AskDecision::ForegroundFull { .. } => {
                if waiting.insert(key, decision) == Some(decision) {
                    return;
                }
            }
            AskDecision::RouteQuery(..) => {}
            _ => {
                waiting.remove(&key);
            }
        }
        let copy = self.copy_consumers.contains_key(&waiter.consumer);
        self.observe(|| {
            PolicyObservation::AskPath(AskPath {
                context,
                pull: waiter.consumer,
                shelf: waiter.shelf,
                remote,
                index: waiter.index,
                copy,
                decision,
            })
        });
    }
    fn prune_ask_observations(&mut self) {
        if let Some(waiting) = &mut self.ask_wait_trace {
            waiting.retain(|(_, _, waiter), _| {
                self.pulls.contains_key(&waiter.consumer)
                    || self.copy_consumers.contains_key(&waiter.consumer)
            });
        }
    }
    fn observe_retired_asks(&mut self, context: Option<GenerationContext>) {
        if self.ask_wait_trace.is_none() {
            return;
        }
        let owners: Vec<_> = self
            .asks
            .trace_owners()
            .filter(|(_, ask, _)| context.is_none_or(|ctx| ctx == ask.context))
            .collect();
        for (pull, ask, token) in owners {
            self.observe_ask(pull, ask, AskDecision::Retired(token));
        }
        if let Some(waiting) = &mut self.ask_wait_trace {
            waiting.retain(|(ctx, _, _), _| context.is_some_and(|retired| *ctx != retired));
        }
    }
    pub fn take_observations(&mut self) -> Vec<PolicyObservation> {
        self.observations
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }
    fn observe(&mut self, build: impl FnOnce() -> PolicyObservation) {
        if let Some(events) = &mut self.observations {
            events.push(build());
        }
    }

    pub fn context_for(&self, key: RingKey) -> Option<GenerationContext> {
        self.rings.get(&key).map(|work| work.ring.context())
    }
    pub fn peer_for(&self, key: RingKey) -> Option<Peer> {
        self.rings.get(&key).map(|work| work.ring.peer())
    }
    fn network_epoch(clock: ClockSample) -> u64 {
        Self::network_epoch_at(clock.wall)
    }
    fn network_epoch_at(wall: WallTime) -> u64 {
        crate::first_contact::wall_epoch(wall)
    }
    fn ttl() -> Duration {
        crate::clock::TENANT_TTL
    }

    fn note_snapshot_expiry(&mut self, expiry: WallTime) {
        self.snapshot_expiry = Some(self.snapshot_expiry.map_or(expiry, |old| old.min(expiry)));
    }

    fn note_custody_expiry(&mut self, received: WallTime) {
        self.note_snapshot_expiry(WallTime(received.0.saturating_add(Self::ttl())));
    }

    fn hold_census_record(&mut self, record: HeartbeatRecord) {
        self.note_custody_expiry(record.received);
        self.state.census.records.push(record);
    }
    fn emit(mut event: NodeEvent, command: Option<CommandId>) -> Effect {
        let kind = if matches!(event, NodeEvent::Message { .. }) {
            EventKind::Data
        } else {
            EventKind::Signal
        };
        let mut value = event_value(&event);
        let bytes = encode_canonical(&value);
        erase_value(&mut value);
        let length = bytes.len();
        if let NodeEvent::Message { payload, .. } = &mut event {
            payload.zeroize();
        }
        Effect::Emit(EventEnvelope {
            command,
            kind,
            body: VersionedBytes {
                version: EVENT_SCHEMA,
                bytes: BoundedBytes::new(bytes, ByteLimit(length))
                    .expect("exact local event length"),
            },
        })
    }
    fn pending_author_intent(
        &self,
        conv_id: [u8; 32],
    ) -> Result<(TransactionId, AuthorIntent), StepError> {
        let author = self
            .state
            .conversations
            .get(&conv_id)
            .and_then(|conv| conv.author.as_ref())
            .ok_or(StepError::InvalidInput)?;
        let (transaction, position, digest) =
            author.pending_intent().ok_or(StepError::InvalidInput)?;
        Ok((
            transaction,
            AuthorIntent {
                conv_id,
                stream_index: author.identity.stream_index,
                position,
                count: author.pending_count().ok_or(StepError::InvalidInput)?,
                digest,
            },
        ))
    }

    fn persist(&mut self, after: AfterDurable) -> Result<Effects, StepError> {
        if self.pending.is_some() {
            return Err(StepError::InvalidInput);
        }
        self.state.transaction = TransactionId(
            self.state
                .transaction
                .0
                .checked_add(1)
                .ok_or(StepError::InvalidInput)?,
        );
        self.save_rings();
        self.state.depth_checkpoint = Some(self.kcontrol.checkpoint());
        let transaction = self.state.transaction;
        let held = self.new_archive_boxes.as_mut().map(std::mem::take);
        let state = match &held {
            Some(new) => self.state.encode_transaction(
                self.config.state_limit,
                new,
                self.reference_fact_mode,
            )?,
            None => self.state.encode(self.config.state_limit)?,
        };
        let action = match &after {
            AfterDurable::Intent(Publication { conv_id, .. })
            | AfterDurable::EmissionIntent(EmissionRelease { conv_id, .. })
            | AfterDurable::OpeningIntent { conv_id, .. } => {
                let (intent, scope) = self.pending_author_intent(*conv_id)?;
                if intent != transaction {
                    return Err(StepError::InvalidInput);
                }
                PersistAction::ReserveIntent(scope)
            }
            AfterDurable::Commit(Publication { conv_id, .. })
            | AfterDurable::EmissionExact(EmissionRelease { conv_id, .. })
            | AfterDurable::OpeningExact { conv_id } => {
                let author = self
                    .state
                    .conversations
                    .get(conv_id)
                    .and_then(|conv| conv.author.as_ref())
                    .ok_or(StepError::InvalidInput)?;
                let (intent, scope) = self.pending_author_intent(*conv_id)?;
                PersistAction::CommitExact {
                    scope,
                    intent,
                    exact: exact_operation_bytes(
                        author
                            .pending_committed()
                            .ok_or(StepError::InvalidInput)?
                            .boxed
                            .bytes(),
                    )?,
                }
            }
            AfterDurable::EmissionEnqueue(_) => PersistAction::EnqueueEmission,
            AfterDurable::Start | AfterDurable::Scrub(_) | AfterDurable::Forgotten { .. } => {
                PersistAction::Erase {
                    retain: self
                        .state
                        .outbox
                        .iter()
                        .map(|entry| entry.transaction)
                        .collect(),
                }
            }
            AfterDurable::BatchMarker => PersistAction::ProcessMarker {
                marker: self.state.batch.number,
            },
            _ => PersistAction::Replace,
        };
        if matches!(after, AfterDurable::Start | AfterDurable::Scrub(_)) {
            self.scrub_pending = false;
        }
        let inner_limit = ByteLimit(state.bytes.len());
        let persist = encode_persist(transaction, state, &action, self.config.state_limit)?;
        if matches!(after, AfterDurable::Start) {
            self.rejoin_pending = false;
        }
        let mut archive_prepared = true;
        if self.reference_fact_mode {
            let receipt = match after {
                AfterDurable::AppAck(id)
                    if !self.scrub_pending
                        && !self.rejoin_pending
                        && self.marker_wipe.is_none()
                        && self.placed_outbox.is_empty()
                        && self.calendar_events.is_empty() =>
                {
                    Some(id)
                }
                _ => None,
            };
            // The byte envelope succeeded. Any moved preparation failure
            // now belongs to this token's ordinary driver failure path.
            let prepared = self
                .state
                .reference_image_for_archive(inner_limit, self.config.state_limit)
                .and_then(|reference| action.operation(transaction, reference, &self.state))
                .map(|operation| {
                    let mut facts = self.state.take_reference_delta(receipt);
                    if let AfterDurable::Forgotten {
                        conv_id, positions, ..
                    } = &after
                    {
                        facts.forget_reader(*conv_id, positions);
                    }
                    PreparedArchive {
                        transaction,
                        operation,
                        airplane: self.state.airplane,
                        facts,
                        uploads: self.state.take_archive_uploads(held.expect("archive mode")),
                        acceptance_placement: matches!(&after, AfterDurable::AcceptancePlaced(work) if work.new_holding().is_some()),
                        data_offers: match &after {
                            AfterDurable::ReaderData(page) => page
                                .offers
                                .iter()
                                .cloned()
                                .map(|boxed| (page.ask.shelf, boxed, page.received))
                                .collect(),
                            _ => Vec::new(),
                        },
                    }
                });
            archive_prepared = prepared.is_ok();
            self.archive_checkpoint = Some(PendingArchive {
                transaction,
                prepared,
            });
        }
        if archive_prepared {
            if self.new_archive_boxes.is_some()
                && matches!(
                    after,
                    AfterDurable::BatchSealed(_)
                        | AfterDurable::Offline { sealed: true }
                        | AfterDurable::CandidateInstalled(_)
                )
            {
                self.archive_processing_bodies();
            }
            self.state.deposit_uploads.clear();
            self.state.fork_uploads.clear();
        }
        self.pending = Some((transaction, after));
        Ok(vec![Effect::Persist(persist)])
    }
    fn save_rings(&mut self) {
        for (key, work) in &self.rings {
            self.state.rings.retain(|saved| saved.context.ring != *key);
            self.state.rings.push(SavedRing {
                context: work.ring.context(),
                peer: work.ring.peer(),
                epoch: work.ring.epoch(),
                seeds: work.ring.seed_pointers(),
            });
            self.state.indexers.retain(|(saved, _)| *saved != *key);
            let value = if self.new_archive_boxes.is_some() {
                work.directory.catalogless_snapshot()
            } else {
                work.directory.snapshot()
            };
            self.state.indexers.push((*key, value));
        }
    }

    pub fn export_compact_card(&self) -> Result<Option<String>, StepError> {
        self.state
            .self_identity
            .as_ref()
            .map(|identity| crate::identity::encode_compact_card(&identity.card()))
            .transpose()
            .map_err(|_| StepError::InvalidInput)
    }

    pub fn export_card(&self) -> Result<Option<String>, StepError> {
        self.state
            .self_identity
            .as_ref()
            .map(|identity| identity.export_card().map_err(|_| StepError::InvalidInput))
            .transpose()
    }

    /// Restore verified durable state supplied by the driver before networking.
    /// Subsequent persistence requests transfer only newly held boxes.
    pub fn restore_archive(
        &mut self,
        mut state: Snapshot,
        clock: ClockSample,
    ) -> Result<(), StepError> {
        if self.online || self.pending.is_some() || self.new_archive_boxes.is_some() {
            return Err(StepError::InvalidInput);
        }
        state.erase_expired(clock.wall, Self::ttl());
        if state
            .batch
            .processing
            .values()
            .any(|(boxed, _)| !boxed.is_archived())
        {
            return Err(StepError::InvalidInput);
        }
        self.last_clock = clock;
        self.install_restored(state);
        self.new_archive_boxes = Some(Vec::new());
        self.reference_fact_mode = true;
        Ok(())
    }

    /// Take the exact pending file checkpoint once while draining Persist.
    /// Conversation knowledge is lent for the journal-ownership fallback.
    pub fn take_archive_checkpoint(
        &mut self,
        id: TransactionId,
    ) -> Result<ArchiveHandoff<'_>, StepError> {
        if self.pending.as_ref().map(|(transaction, _)| *transaction) != Some(id)
            || self
                .archive_checkpoint
                .as_ref()
                .map(|request| request.transaction)
                != Some(id)
        {
            return Err(StepError::InvalidInput);
        }
        Ok(ArchiveHandoff {
            prepared: self
                .archive_checkpoint
                .take()
                .expect("matched dependency")
                .prepared,
            conversations: &self.state.conversations,
            holdings: &self.state.held,
            processing_custody: Some(self.processing_custody()),
        })
    }

    /// Exact unresolved parent IDs for an imported conversation, in byte order.
    pub fn missing_parents(&self, conv_id: [u8; 32]) -> Vec<[u8; 32]> {
        self.state
            .conversations
            .get(&conv_id)
            .into_iter()
            .flat_map(|conv| conv.reader.missing_parents())
            .collect()
    }

    pub fn archive_holdings(&self) -> &[HeldBox] {
        &self.state.held
    }

    pub fn enable_exact_data_admission(&mut self) {
        self.exact_data_admission = true;
    }

    pub fn enable_disk_deposit_admission(&mut self) {
        self.disk_deposit_admission = true;
    }

    /// Publish the admission verdict only for the image selected by the store.
    pub fn confirm_disk_deposit(
        &mut self,
        transaction: TransactionId,
        accepted: bool,
    ) -> Result<(), StepError> {
        let Some((token, AfterDurable::DiskDeposit(deposit))) = &mut self.pending else {
            return Err(StepError::InvalidInput);
        };
        if *token != transaction || deposit.accepted.is_some() {
            return Err(StepError::InvalidInput);
        }
        deposit.accepted = Some(accepted);
        Ok(())
    }

    /// The adapter reports the outcome only for the matching durable image.
    pub fn confirm_data_admission(
        &mut self,
        transaction: TransactionId,
        count: usize,
    ) -> Result<(), StepError> {
        let Some((token, AfterDurable::ReaderData(page))) = &mut self.pending else {
            return Err(StepError::InvalidInput);
        };
        if *token != transaction || page.accepted.is_some() || count > page.offers.len() {
            return Err(StepError::InvalidInput);
        }
        page.accepted = Some(count);
        Ok(())
    }

    /// Refresh metadata from the adapter's verified ordered archive. A gap
    /// supplies no exact historical authority; live observations are separate.
    pub fn set_archive_recognition(
        &mut self,
        facts: Option<Vec<ServingLifetime>>,
        removals_since: Option<u64>,
    ) {
        self.archive_history.replace(facts);
        if let Some(previous) = removals_since {
            for (&ring, work) in &mut self.rings {
                work.histories
                    .retain(|shelf| !self.archive_history.retired_since(ring, shelf, previous));
            }
        }
    }

    #[doc(hidden)]
    pub fn set_archive_recognition_cut(
        &mut self,
        sequence: u64,
        facts: Option<Vec<ServingLifetime>>,
        removals_since: Option<u64>,
    ) {
        self.set_archive_recognition(facts, removals_since);
        self.archive_history.set_sequence(sequence);
    }

    #[doc(hidden)]
    pub fn apply_archive_recognition_delta(
        &mut self,
        delta: &RecognitionDelta,
    ) -> Result<(), StepError> {
        if !self.archive_history.apply_delta(delta) {
            return Err(StepError::InvalidInput);
        }
        if !delta.removed.is_empty() {
            for (&ring, work) in &mut self.rings {
                work.histories.retain(|shelf| {
                    !delta
                        .removed
                        .iter()
                        .any(|fact| fact.projection.includes(ring, shelf))
                        || !self.archive_history.retired_since(ring, shelf, delta.from)
                });
            }
        }
        Ok(())
    }

    /// Only this policy owner can decide which serving lifetimes are older
    /// than every exact cut in their scope. The adapter commits the proof.
    pub fn reclaimable_archive_removals(&self) -> Vec<u64> {
        self.archive_history.reclaimable_removals()
    }

    /// Forget selected references only after the store publishes the proof.
    pub fn discard_archive_removals(&mut self, removals: &[u64]) {
        self.archive_history.discard(removals);
    }

    fn install_restored(&mut self, mut state: Snapshot) {
        if let Some(depth) = state.depth_checkpoint.take() {
            self.kcontrol.restore_checkpoint(depth);
        }
        self.emission_active = state
            .conversations
            .iter()
            .filter_map(|(&id, conv)| (!conv.emission.items.is_empty()).then_some(id))
            .collect();
        let mut proofs = BTreeMap::<_, BTreeMap<_, _>>::new();
        for (hash, proof) in std::mem::take(&mut state.own_commit_proofs) {
            proofs
                .entry(proof.conversation)
                .or_default()
                .insert(hash, proof);
        }
        self.recovery_batch = state.batch.remaining.is_some();
        self.marker_wipe = state.batch.wipe_cutoff;
        self.restored_writers = state
            .conversations
            .iter()
            .filter_map(|(&id, conv)| {
                let author = conv.author.as_ref()?;
                let cert = crate::identity::cert_digest(&author.identity.local.cert)
                    .expect("verified restored author certificate");
                let stream = author.identity.stream_index;
                let covered: BTreeMap<_, _> = proofs
                    .remove(&id)
                    .into_iter()
                    .flatten()
                    .filter(|(_, proof)| {
                        proof.cert == cert
                            && proof.stream == stream
                            && proof
                                .last()
                                .is_some_and(|last| Some(last) <= author.high_water())
                    })
                    .collect();
                let mut covered_by_position = BTreeMap::<_, Vec<_>>::new();
                let mut covered_by_piece = BTreeMap::<_, Vec<_>>::new();
                for (&hash, proof) in &covered {
                    covered_by_piece
                        .entry(proof.blob_ref)
                        .or_default()
                        .push(hash);
                    for position in proof.positions() {
                        covered_by_position.entry(position).or_default().push(hash);
                    }
                }
                Some((
                    id,
                    RestoredWriter {
                        cert,
                        stream,
                        generation: conv.knowledge.generation,
                        rings: self
                            .config
                            .rings
                            .iter()
                            .map(|ring| (ring.key, InitialOwnPulls::default()))
                            .collect(),
                        candidates: BTreeMap::new(),
                        covered,
                        covered_by_position,
                        covered_by_piece,
                        opened_covered: BTreeSet::new(),
                        pending_bodies: VecDeque::new(),
                        scanner: None,
                        observations: crate::receiver::OwnHistory::default(),
                        pieces: BTreeMap::new(),
                        oldest: None,
                    },
                ))
            })
            .collect();
        self.own_pull_consumers.clear();
        self.own_history_turn = None;
        self.candidate_pulls.clear();
        self.candidate_read_cut.clear();
        self.candidate_bodies.clear();
        self.candidate_retained.clear();
        self.candidate_witnesses = CandidateWitnesses::default();
        self.sealed_posts.clear();
        self.confirmed_posts.clear();
        if self
            .state
            .self_identity
            .as_ref()
            .map(|identity| identity.card())
            != state.self_identity.as_ref().map(|identity| identity.card())
        {
            self.own_card_first_epoch = None;
            self.own_card_last_epoch = None;
            self.own_card_shelves.clear();
        }
        self.state = state;
        if self.clamp_census_depth(self.census_depth_cap()) {
            self.scrub_pending = true;
        }
        self.refresh_own_card_shelves(Self::network_epoch(self.last_clock));
        self.holding_index.rebuild(&self.state.held);
        self.snapshot_expiry = self.state.next_expiry(self.current_wall(), Self::ttl());
        self.expiry_imported = false;
        self.expiry_examined = false;
        self.restore_tenants();
    }

    fn hold_box(&mut self, row: HeldBox) {
        let (shelf, boxed, received) = row;
        let boxed = if let Some(new) = &mut self.new_archive_boxes {
            if !boxed.is_archived() {
                new.push((shelf, boxed.clone(), received));
            }
            boxed.into_archive()
        } else {
            boxed
        };
        if boxed.is_archived() {
            let hash = boxed.body_hash();
            for bodies in self.candidate_bodies.values_mut() {
                if let Some(body) = bodies.get_mut(&hash) {
                    body.source.boxed = boxed.clone();
                    body.source.received = body.source.received.min(received);
                }
            }
            for writer in self.restored_writers.values_mut() {
                if let Some(candidate) = writer.candidates.get_mut(&hash) {
                    candidate.boxed = boxed.clone();
                }
            }
        }
        self.holding_index
            .insert(self.state.held.len(), shelf, &boxed);
        self.state.held.push((shelf, boxed, received));
        self.note_custody_expiry(received);
        self.note_own_card_receipt(received);
    }

    // Promotion from a durable custody pin still needs a serving reference.
    fn place_held_box(&mut self, row: HeldBox) {
        activity::created(&mut self.activity, row.0, &row.1);
        if row.1.is_archived()
            && let Some(new) = &mut self.new_archive_boxes
        {
            new.push(row.clone());
        }
        self.hold_box(row);
    }

    fn holding(&self, boxed: &VerifiedBox) -> VerifiedBox {
        let boxed = boxed.clone();
        if self.new_archive_boxes.is_some() {
            boxed.into_archive()
        } else {
            boxed
        }
    }

    pub fn set_store_room(&mut self, remaining_below_line: u64, box_cost: u64) {
        self.store_room = Some((remaining_below_line, box_cost));
        self.store_can_reclaim = false;
    }

    pub fn set_emission_store_usage(&mut self, logical_bytes: u64) {
        self.emission_store_usage = logical_bytes;
    }

    pub fn allow_exact_prepare_under_pressure(&mut self, can_reclaim: bool) {
        self.store_can_reclaim = can_reclaim;
    }

    /// Protect exact bodies still needed by unfinished reader work, including
    /// sealed work which deliberately borrows an ordinary serving holding.
    pub fn processing_custody(&self) -> BTreeSet<[u8; 32]> {
        self.state
            .batch
            .processing
            .values()
            .map(|(boxed, _)| boxed.body_hash())
            .chain(self.batch_bodies.iter().map(|work| work.boxed.body_hash()))
            .chain(self.next_batch.values().map(|work| work.boxed.body_hash()))
            .chain(
                self.reconnect_inventory
                    .iter()
                    .flat_map(ReconnectInventory::custody_hashes),
            )
            .chain(
                self.pending
                    .iter()
                    .filter_map(|(_, after)| match after {
                        AfterDurable::ReaderData(page) if page.process => Some(page),
                        _ => None,
                    })
                    .flat_map(|page| page.offers.iter().chain(&page.read_only_overflow))
                    .map(VerifiedBox::body_hash)
                    .filter(|hash| self.requires_process(hash)),
            )
            .chain(
                self.closed_reconnects
                    .iter()
                    .flatten()
                    .map(|work| work.boxed.body_hash()),
            )
            .chain(
                self.pending_open
                    .values()
                    .map(|work| work.source.body_hash()),
            )
            .collect()
    }

    /// Called by the single owner only once the same archive image has made
    /// the removal durable. No expired or duplicate owner is substituted.
    pub fn retire_archived_holding(
        &mut self,
        shelf: Shelf,
        paid: Shelf,
        id: NodeId,
        hash: [u8; 32],
        expiry: WallTime,
    ) {
        self.state.dropped_boxes.record_dropped(paid, id, expiry);
        self.note_snapshot_expiry(expiry);
        let Some(index) = self.state.held.iter().position(|(held, boxed, received)| {
            *held == shelf
                && boxed.id() == id
                && boxed.body_hash() == hash
                && received.0.saturating_add(Self::ttl()).as_secs() == expiry.0.as_secs()
        }) else {
            return;
        };
        let expiry = WallTime(self.state.held[index].2.0.saturating_add(Self::ttl()));
        let Some(tenant) = self.tenants.get_mut(&shelf) else {
            return;
        };
        let previous = tenant.next_expiry();
        let mut removed = Vec::new();
        if !tenant.remove_exact_owner(id, hash, expiry, |owner| removed.push(owner)) {
            return;
        }
        if let Some(previous) = previous {
            self.tenant_expiry.remove(&(previous, shelf));
        }
        if let Some(next) = tenant.next_expiry() {
            self.tenant_expiry.insert((next, shelf));
        }
        self.state.held.remove(index);
        self.holding_index.rebuild(&self.state.held);
        for &owner in &removed {
            self.reader_membership.expire(owner);
        }
        self.tenant_serving_deltas(removed);
    }

    /// Apply only the exact retired holdings, even when wall time has rolled
    /// back. Updating the committed projection must not publish other live
    /// state from an as-yet-unreleased image.
    #[doc(hidden)]
    pub fn apply_archive_tenant_expiry(&mut self, retired: &[ExpiredTenantHolding]) {
        if retired.is_empty() {
            return;
        }
        let mut rows = BTreeMap::<_, usize>::new();
        let mut removed = Vec::new();
        for &holding @ ExpiredTenantHolding {
            shelf,
            id,
            body,
            expiry,
        } in retired
        {
            *rows.entry(holding).or_default() += 1;
            if let Some(tenant) = self.tenants.get_mut(&shelf) {
                let previous = tenant.next_expiry();
                if tenant.remove_archive_owner(id, body, expiry, |owner| removed.push(owner)) {
                    if let Some(previous) = previous {
                        self.tenant_expiry.remove(&(previous, shelf));
                    }
                    if let Some(next) = tenant.next_expiry() {
                        self.tenant_expiry.insert((next, shelf));
                    }
                }
            }
            if let Some(cut) = &mut self.committed_serving
                && let Some(tenant) = Arc::make_mut(&mut cut.tenants).get_mut(&shelf)
            {
                tenant.remove_archive_owner(id, body, expiry, |_| {});
            }
            // A physically committed DATA prefix can reach the watermark
            // before its admission continuation runs. Keep its receipt count
            // and suppress only the retired offers when the prefix is applied.
            if let Some((_, AfterDurable::ReaderData(page))) = &mut self.pending
                && page.ask.shelf == shelf
                && page
                    .received
                    .0
                    .as_secs()
                    .saturating_add(Self::ttl().as_secs())
                    == expiry
                && page
                    .offers
                    .iter()
                    .any(|boxed| boxed.id() == id && boxed.body_hash() == body)
            {
                page.retired.insert(body);
            }
        }
        let before = self.state.held.len();
        self.state.held.retain(|(shelf, boxed, received)| {
            let key = ExpiredTenantHolding {
                shelf: *shelf,
                id: boxed.id(),
                body: boxed.body_hash(),
                expiry: received.0.saturating_add(Self::ttl()).as_secs(),
            };
            let Some(left) = rows.get_mut(&key).filter(|left| **left > 0) else {
                return true;
            };
            *left -= 1;
            false
        });
        if self.state.held.len() != before {
            self.archive_held_compacted = true;
            self.holding_index.rebuild(&self.state.held);
        }
        for &owner in &removed {
            self.reader_membership.expire(owner);
        }
        self.tenant_serving_deltas(removed);
    }

    /// The ended edition's durable retirement removes its exact orphan
    /// reference, not another prefix backed by the same body or an admission
    /// in a later edition. The committed mailbox may be an older snapshot.
    #[doc(hidden)]
    pub fn apply_archive_deposit_expiry(
        &mut self,
        ring: RingKey,
        shelf: Shelf,
        epoch: u64,
        id: NodeId,
        body: [u8; 32],
    ) {
        self.retire_live_deposit(ring, shelf, epoch, id, body);
        if let Some(cut) = &mut self.committed_serving
            && cut.epoch == epoch
            && let Some(owner) = cut.rings.get_mut(&ring)
        {
            Arc::make_mut(&mut owner.mailbox).retire_reference(shelf, id, body);
        }
    }

    fn retire_live_deposit(
        &mut self,
        ring: RingKey,
        shelf: Shelf,
        epoch: u64,
        id: NodeId,
        body: [u8; 32],
    ) {
        if let Some(work) = self.rings.get_mut(&ring)
            && work.directory.retire_deposit(shelf, epoch, id, body)
            && let Some(observer) = work.histories.get_mut(&shelf)
        {
            observer.invalidate_if_changed(id, || {
                self.tenants
                    .values()
                    .any(|t| t.visible_member(shelf, &id).is_some())
            });
        }
    }

    /// The last admission may cross the measuring line. Existing holdings
    /// and already committed writes never depend on remaining headroom.
    fn archive_tenant_slots(&self) -> usize {
        self.store_room.map_or(usize::MAX, |(available, cost)| {
            let pending = self.new_archive_boxes.as_ref().map_or(0, Vec::len);
            usize::try_from(available.div_ceil(cost.max(1)))
                .unwrap_or(usize::MAX)
                .saturating_sub(pending.saturating_add(self.state.deposit_uploads.len()))
        })
    }
    fn arm(
        &mut self,
        scope: DeadlineScope,
        wall: WallTime,
        task: Task,
    ) -> Result<Effect, StepError> {
        Ok(Effect::ArmDeadline(self.arm_at(
            scope,
            DeadlineAt::Calendar(wall),
            task,
        )?))
    }
    fn arm_at(
        &mut self,
        scope: DeadlineScope,
        at: DeadlineAt,
        task: Task,
    ) -> Result<Deadline, StepError> {
        let token = DeadlineToken {
            scope,
            id: DeadlineId(self.next_deadline),
        };
        self.next_deadline = self
            .next_deadline
            .checked_add(1)
            .ok_or(StepError::InvalidInput)?;
        self.deadlines.insert(token, task);
        Ok(Deadline { token, at })
    }
    fn token(
        next_request: &mut u64,
        context: GenerationContext,
        entropy: &mut dyn Entropy,
    ) -> Result<RequestToken, StepError> {
        let mut id = [0; 32];
        entropy.fill(&mut id).map_err(StepError::Entropy)?;
        let serial = next_request.to_be_bytes();
        *next_request = next_request.checked_add(1).ok_or(StepError::InvalidInput)?;
        // The random prefix preserves unpredictability; the non-wrapping
        // serial makes uniqueness independent of the returned entropy.
        id[24..].copy_from_slice(&serial);
        Ok(RequestToken {
            context,
            id: RequestId(id),
        })
    }
    fn route_for(
        &self,
        context: GenerationContext,
        peer: NodeId,
        exact: Option<Route>,
    ) -> Option<Route> {
        let work = self
            .rings
            .get(&context.ring)
            .filter(|work| work.ring.accepts(context))?;
        let resolved = self
            .contact_resolutions
            .get(&(context, peer))
            .and_then(|work| work.resolved);
        route_for(work.ring.book(), resolved, work.ring.peer(), peer, exact)
    }

    fn send_request(
        &mut self,
        key: RingKey,
        route: Route,
        verb: Verb,
        purpose: Pending,
        entropy: &mut dyn Entropy,
    ) -> Result<Effect, StepError> {
        let work = self.rings.get(&key).ok_or(StepError::InvalidInput)?;
        let context = work.ring.context();
        let origin = work.ring.peer();
        if !self.online || self.state.airplane || work.ring.phase() == RingPhase::Offline {
            return Err(StepError::InvalidInput);
        }
        let token = Self::token(&mut self.next_request, context, entropy)?;
        let metadata = NetworkMetadata {
            request: token,
            origin,
            recipient: route.peer,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        };
        self.send_attempt(metadata, verb, purpose, route)
    }
    fn send_attempt(
        &mut self,
        metadata: NetworkMetadata,
        verb: Verb,
        purpose: Pending,
        route: Route,
    ) -> Result<Effect, StepError> {
        debug_assert_eq!(metadata.recipient, route.peer);
        let mut attempt = Attempt {
            metadata,
            verb,
            purpose,
            route: updated_route(None, RouteEvidence::Replace(route.contact())),
            via: None,
            carried_book_route: None,
            foreground: true,
            delivered: false,
            resolving: false,
            failed_paths: HashSet::new(),
            finite_copy_seen: None,
            relay_predecessor: None,
        };
        if let Some(carrier) = route.carrier {
            let book = self.rings[&metadata.request.context.ring].ring.book();
            attempt.start_carried_leg(carrier, v0::MAX_HELPERS, book);
        }
        let effect = attempt.send_current_round()?;
        self.attempts.insert(metadata.request, attempt);
        Ok(effect)
    }
    fn reply(&self, metadata: NetworkMetadata, response: Response) -> Result<Effect, StepError> {
        Self::make_reply(metadata, response)
    }
    fn make_reply(metadata: NetworkMetadata, response: Response) -> Result<Effect, StepError> {
        Ok(Effect::Send(Box::new(Self::reply_envelope(
            metadata, response,
        )?)))
    }

    fn reply_envelope(
        metadata: NetworkMetadata,
        response: Response,
    ) -> Result<NetworkEnvelope, StepError> {
        let bytes = response.encode().map_err(|_| StepError::InvalidInput)?;
        let length = bytes.len();
        Ok(NetworkEnvelope {
            metadata: NetworkMetadata {
                origin: metadata.recipient,
                recipient: metadata.origin,
                ..metadata
            },
            body: BoundedBytes::new(bytes, ByteLimit(length))
                .map_err(|_| StepError::InvalidInput)?,
        })
    }
    fn loopback_effects(&mut self, effects: Effects) -> Effects {
        let mut external = Vec::new();
        for effect in effects {
            match effect {
                Effect::Send(mut envelope)
                    if envelope.metadata.origin == envelope.metadata.recipient
                        && self
                            .rings
                            .get(&envelope.metadata.request.context.ring)
                            .is_some_and(|work| {
                                work.ring.accepts(envelope.metadata.request.context)
                                    && work.ring.peer().id == envelope.metadata.origin.id
                            }) =>
                {
                    envelope.metadata.origin_validation = OriginValidation::ReturnRoutable;
                    envelope.metadata.reverse_path =
                        Some(ReversePathToken(envelope.metadata.request.id.0));
                    self.queued.push_back((Input::Network(*envelope), None));
                }
                effect => external.push(effect),
            }
        }
        external
    }
}

fn jitter(entropy: &mut dyn Entropy, maximum: u64) -> Result<Duration, StepError> {
    let mut bytes = [0; 8];
    entropy.fill(&mut bytes).map_err(StepError::Entropy)?;
    Ok(Duration::from_secs(
        u64::from_be_bytes(bytes) % (maximum + 1),
    ))
}

impl Node {
    fn initialize_rings(
        &mut self,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
    ) -> Result<(), StepError> {
        let epoch = Self::network_epoch(clock);
        self.refresh_own_card_shelves(epoch);
        let configs = self.config.rings.clone();
        for config in configs {
            let mut seeds = config.seeds.clone();
            let saved = self
                .state
                .rings
                .iter()
                .find(|saved| saved.context.ring == config.key);
            if let Some(saved) = saved {
                for pointer in &saved.seeds {
                    if !seeds.contains(pointer) {
                        seeds.push(*pointer);
                    }
                }
            }
            let ring = if let Some(saved) = saved.filter(|saved| saved.epoch == epoch) {
                let mut peer = saved.peer;
                if peer.pointer.ip().to_canonical().is_unspecified() {
                    peer.pointer = config.pointer;
                }
                // A warm resume still has the observation state. On a
                // process restart the configured pointer is the initial address.
                let observed = self
                    .rings
                    .get(&config.key)
                    .filter(|work| work.ring.context() == saved.context && work.ring.peer() == peer)
                    .map_or_else(
                        || peer.pointer != config.pointer,
                        |work| work.ring.pointer_observed(),
                    );
                Ring::restore(saved.context, peer, epoch, seeds, v0::K_REPLY, observed)
            } else {
                let mut ring = Ring::own_id_join(
                    config.key,
                    config.pointer,
                    epoch,
                    seeds,
                    v0::K_REPLY,
                    entropy,
                )
                .map_err(StepError::Entropy)?;
                if let Some(retired) = saved {
                    // A restored invalid identity must not recycle its generation.
                    ring = Ring::restore(
                        GenerationContext {
                            ring: config.key,
                            generation: Generation(
                                retired
                                    .context
                                    .generation
                                    .0
                                    .checked_add(1)
                                    .ok_or(StepError::InvalidInput)?,
                            ),
                        },
                        ring.peer(),
                        epoch,
                        ring.seeds().to_vec(),
                        v0::K_REPLY,
                        false,
                    );
                }
                ring
            };
            let own = ring.peer();
            let context = ring.context();
            let mut directory = Directory::new(
                epoch,
                own,
                v0::N_IDX,
                self.config.registration_capacity,
                self.config.deposit_capacity,
            );
            if let Some((_, saved)) = self
                .state
                .indexers
                .iter()
                .find(|(key, _)| *key == config.key)
            {
                let restored = Directory::restore(
                    saved,
                    v0::N_IDX,
                    self.config.registration_capacity,
                    self.config.deposit_capacity,
                )
                .map_err(|_| StepError::InvalidInput)?;
                if restored.epoch() == epoch {
                    directory = restored;
                    directory.replace_identity(own);
                }
            }
            let helper = Helper::new(
                context,
                own,
                v0::HELPER_PAIRS,
                Duration::from_secs(v0::HELPER_ABSOLUTE_SECS),
                None,
            );
            self.rings.insert(
                config.key,
                RingWork {
                    join: None,
                    recovery_bootstrap: false,
                    pending_path_recovery: false,
                    book_maintenance: None,
                    ring,
                    directory,
                    histories: RingHistories::default(),
                    helper,
                },
            );
        }
        self.restore_tenants();
        self.clamp_census_depth(self.census_depth_cap());
        Ok(())
    }
    fn restore_tenants(&mut self) {
        for work in self.rings.values_mut() {
            work.histories.clear_current();
        }
        self.tenants.clear();
        self.tenant_expiry.clear();
        self.reader_membership = ReaderMembership::default();
        for (shelf, boxed, received) in &self.state.held {
            self.tenants
                .entry(*shelf)
                .or_insert_with(|| Tenant::new(*shelf, Self::ttl(), self.config.tenant_capacity))
                .restore_owner(boxed.clone(), *received, |owner| {
                    self.reader_membership.admit(owner)
                });
        }
        self.tenant_expiry.extend(
            self.tenants
                .iter()
                .filter_map(|(&shelf, tenant)| tenant.next_expiry().map(|expiry| (expiry, shelf))),
        );
        self.cascades.retain(|(_, _, shelf), wake| {
            if self.tenants.contains_key(shelf) {
                true
            } else {
                self.deadlines.remove(&wake.deadline);
                false
            }
        });
        self.retire_unheld_wakes();
        // Census descriptors retain custody and the posted marker, not
        // serving authority. An admitted heartbeat is restored from held.
    }
    fn start_after_durable(
        &mut self,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        // Only entering online state starts a new cadence. Durable ring
        // identity work can come through here again without going offline.
        let initial_phase = if !self.online && !self.state.airplane {
            Some(jitter(entropy, v0::PULL_SECS - 1)?)
        } else {
            None
        };
        self.online = !self.state.airplane;
        if initial_phase.is_some() {
            self.reconnect_inventory = Some(ReconnectInventory::new(self.rings.keys().copied()));
            self.stage_own_retained(read);
        }
        let mut effects = Vec::new();
        if initial_phase.is_some() || !self.online && self.state.batch.remaining.is_some() {
            effects.extend(self.stage_retained_entries(initial_phase.is_some(), None, read)?);
        }
        effects.extend(self.schedule_open_entries()?);
        effects.extend(self.schedule_receipt_retry()?);
        effects.extend(
            std::mem::take(&mut self.calendar_events)
                .into_iter()
                .map(|event| Self::emit(event, None)),
        );
        if !self.online {
            effects.push(Self::emit(NodeEvent::Offline { airplane: true }, None));
            return Ok(effects);
        }
        let rings: Vec<_> = self
            .rings
            .iter()
            .map(|(key, work)| (*key, work.ring.context()))
            .collect();
        for (key, context) in rings {
            let at = WallTime(
                clock
                    .wall
                    .0
                    .saturating_add(jitter(entropy, v0::REJOIN_JITTER_SECS)?),
            );
            effects.push(self.arm(DeadlineScope::Ring(context), at, Task::Join(key))?);
        }
        if let Some(phase) = initial_phase {
            effects.push(self.arm_pull_cadence(phase)?);
        }
        Ok(effects)
    }
    fn arm_pull_cadence(&mut self, delay: Duration) -> Result<Effect, StepError> {
        self.arm(
            DeadlineScope::Node,
            WallTime(self.current_wall().0.saturating_add(delay)),
            Task::Pulls,
        )
    }
    fn begin_join(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let work = self.rings.get_mut(&key).ok_or(StepError::InvalidInput)?;
        if work.ring.phase() != RingPhase::Joining || work.join.is_some() {
            return Ok(Vec::new());
        }
        work.join = Some(OwnIdWalk::bootstrap(work.ring.peer(), work.ring.seeds()));
        self.advance_join(key, entropy)
    }

    fn has_remote_contacts(&self, key: RingKey) -> bool {
        let ring = &self.rings[&key].ring;
        ring.book()
            .contacts()
            .iter()
            .any(|contact| contact.peer.pointer != ring.peer().pointer)
    }

    fn path_recovered(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if !self.online || self.state.airplane || self.rejoin_pending {
            if let Some(work) = self.rings.get_mut(&key) {
                work.pending_path_recovery = false;
            }
            return Ok(Vec::new());
        }
        let Some(work) = self.rings.get_mut(&key) else {
            return Ok(Vec::new());
        };
        if work.join.is_some() {
            work.pending_path_recovery = true;
            return Ok(Vec::new());
        }
        if work.ring.phase() != RingPhase::Ready {
            if work.ring.phase() == RingPhase::Registering {
                work.pending_path_recovery = true;
            }
            return Ok(Vec::new());
        }
        work.pending_path_recovery = false;
        let own = work.ring.peer();
        let contacts = work
            .ring
            .book()
            .contacts()
            .into_iter()
            .filter(|contact| contact.peer.id != own.id && contact.peer.pointer != own.pointer)
            .collect();
        work.recovery_bootstrap = true;
        work.join = Some(OwnIdWalk::reconnect(own, contacts, work.ring.seeds()));
        self.advance_join(key, entropy)
    }

    fn resume_pending_path_recovery(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let work = self.rings.get_mut(&key).ok_or(StepError::InvalidInput)?;
        if !self.online || self.state.airplane || self.rejoin_pending {
            work.pending_path_recovery = false;
            return Ok(Vec::new());
        }
        if work.pending_path_recovery
            && work.join.is_none()
            && work.ring.phase() == RingPhase::Ready
        {
            return self.path_recovered(key, entropy);
        }
        Ok(Vec::new())
    }

    fn add_seeds(&mut self, pointers: &[SocketAddr]) -> Result<Effects, StepError> {
        if !self.online || self.state.airplane {
            return Err(StepError::InvalidInput);
        }
        let mut trials = Vec::new();
        for work in self.rings.values_mut() {
            let eligible = work.ring.add_seeds(pointers);
            if !eligible.is_empty() {
                trials.push((work.ring.context(), eligible));
            }
        }
        if trials.is_empty() {
            return Ok(Vec::new());
        }
        self.persist(AfterDurable::AddedSeeds(trials))
    }

    fn join_added_seeds(
        &mut self,
        trials: Vec<(GenerationContext, Vec<SocketAddr>)>,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if !self.online || self.state.airplane || self.rejoin_pending {
            return Ok(Vec::new());
        }
        let mut effects = Vec::new();
        for (context, pointers) in trials {
            let Some(work) = self.rings.get_mut(&context.ring) else {
                continue;
            };
            if !work.ring.accepts(context) {
                continue;
            }
            let own = work.ring.peer();
            if let Some(walk) = &mut work.join {
                walk.add_seeds(own.pointer, &pointers);
            } else {
                work.recovery_bootstrap = work.ring.phase() == RingPhase::Ready;
                work.join = Some(OwnIdWalk::bootstrap(own, &pointers));
            }
            effects.extend(self.advance_join(context.ring, entropy)?);
        }
        Ok(effects)
    }

    fn recover_empty_book_bootstrap(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let work = self.rings.get(&key).ok_or(StepError::InvalidInput)?;
        if work.ring.phase() != RingPhase::Ready
            || work.join.is_some()
            || self.has_remote_contacts(key)
        {
            return Ok(Vec::new());
        }
        let work = self.rings.get_mut(&key).expect("ring");
        work.recovery_bootstrap = true;
        work.join = Some(OwnIdWalk::bootstrap(work.ring.peer(), work.ring.seeds()));
        self.advance_join(key, entropy)
    }

    fn advance_join(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let work = self.rings.get_mut(&key).ok_or(StepError::InvalidInput)?;
        let Some(walk) = &mut work.join else {
            return Ok(Vec::new());
        };
        let own = work.ring.peer();
        let (seeds, peers) = walk.advance(v0::LOOKUP_ALPHA, v0::K_REPLY);
        let context = work.ring.context();
        let peers: Vec<_> = peers
            .into_iter()
            .map(|peer| (peer, walk.named.namer(peer, own)))
            .collect();
        let done = walk.settled();
        let answered_remote = walk.answered_remote();
        if done {
            work.join = None;
            work.recovery_bootstrap &= answered_remote;
        }
        let mut effects = Vec::new();
        for pointer in seeds {
            effects.push(self.send_request(
                key,
                Route::direct(Peer {
                    id: [0; 32],
                    pointer,
                }),
                Verb::FindNode { target: own.id },
                Pending::Join { bootstrap: true },
                entropy,
            )?);
        }
        for (peer, namer) in peers {
            let route = self
                .route_for(
                    context,
                    peer.id,
                    Some(Route {
                        namer,
                        ..Route::direct(peer)
                    }),
                )
                .expect("live join route");
            effects.push(self.send_request(
                key,
                route,
                Verb::FindNode { target: own.id },
                Pending::Join { bootstrap: false },
                entropy,
            )?);
        }
        if done {
            effects.extend(self.finish_join(key, entropy)?);
            effects.extend(self.resume_pending_path_recovery(key, entropy)?);
            if !self.has_remote_contacts(key) || !answered_remote {
                effects.push(Self::emit(NodeEvent::NoContact, None));
            }
        }
        Ok(effects)
    }
    fn finish_join(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let work = self.rings.get_mut(&key).ok_or(StepError::InvalidInput)?;
        let context = work.ring.context();
        if work.ring.joined(context) {
            return self.schedule_pulls(key, PullScope::RejoinRegistrations, entropy);
        }
        if std::mem::take(&mut work.recovery_bootstrap)
            && work.ring.phase() == RingPhase::Ready
            && self.has_remote_contacts(key)
        {
            return self.service_ring_pulls(key, entropy);
        }
        Ok(Vec::new())
    }

    fn service_ring_pulls(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        self.contact_gate.retry();
        let mut effects = self.send_registration_jobs(key, None, entropy)?;
        effects.extend(self.schedule_pulls(key, PullScope::AllHeld, entropy)?);
        effects.extend(self.schedule_card_posts(key, entropy)?);
        Ok(effects)
    }

    fn finish_registration_schedule(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if self
            .registration_lookups
            .keys()
            .any(|(ring, _)| *ring == key)
        {
            return Ok(Vec::new());
        }
        let work = self.rings.get_mut(&key).ok_or(StepError::InvalidInput)?;
        let context = work.ring.context();
        if !work.ring.registrations_scheduled(context) {
            return Ok(Vec::new());
        }
        let own = work.ring.peer();
        let epoch = work.ring.epoch();
        let mut effects = vec![Self::emit(
            NodeEvent::LocalReady {
                ring: key,
                id: own.id,
                epoch,
            },
            None,
        )];
        effects.extend(self.schedule_pulls(key, PullScope::RejoinReaders, entropy)?);
        effects.extend(self.schedule_card_posts(key, entropy)?);
        effects.extend(self.schedule_census(entropy)?);
        effects.push(
            self.arm(
                DeadlineScope::Ring(context),
                WallTime(
                    self.current_wall()
                        .0
                        .saturating_add(Duration::from_secs(v0::REFRESH_SECS)),
                ),
                Task::Refresh(key),
            )?,
        );
        effects.extend(self.resume_pending_path_recovery(key, entropy)?);
        Ok(effects)
    }
    fn reader_pull_ring(&self, key: RingKey) -> Option<ReaderPullRing> {
        let ring = &self.rings.get(&key)?.ring;
        if !self.online || self.state.airplane || ring.phase() != RingPhase::Ready {
            return None;
        }
        let own = ring.peer();
        Some(ReaderPullRing {
            context: ring.context(),
            epoch: ring.epoch(),
            candidates: ring
                .book()
                .nearest(&[0; 32], usize::MAX)
                .into_iter()
                .filter(|peer| peer.id != own.id)
                .collect(),
        })
    }

    fn active_reader_pull(&self, context: GenerationContext, shelf: Shelf) -> Option<PullId> {
        self.pulls.iter().find_map(|(&id, discovery)| {
            (discovery.pull.context == context
                && discovery.pull.shelf == shelf
                && !discovery.pull.is_measurement()
                && discovery.pull.phase() != crate::pull::PullPhase::Complete)
                .then_some(id)
        })
    }

    fn allocate_pull_id(&mut self) -> Result<PullId, StepError> {
        let id = PullId(self.next_pull);
        self.next_pull = self
            .next_pull
            .checked_add(1)
            .ok_or(StepError::InvalidInput)?;
        Ok(id)
    }

    fn current_wall(&self) -> WallTime {
        self.last_clock.wall
    }
    fn tracks_reader_projection(&self, shelf: Shelf) -> bool {
        self.tenants.contains_key(&shelf)
            || self.pulls.values().any(|discovery| {
                discovery.pull.shelf == shelf
                    && discovery.pull.phase() != crate::pull::PullPhase::Complete
            })
    }

    fn fingerprint(&mut self, ring: RingKey, shelf: Shelf) -> Result<Fingerprint, StepError> {
        let candidate = self.inventory_pull_on(ring, shelf);
        if let Some(fingerprint) = self.read_only_fingerprint(candidate, shelf)? {
            return Ok(fingerprint);
        }
        let tracked = self.tracks_reader_projection(shelf);
        let now = self.current_wall();
        Self::reader_fingerprint(
            &mut self.reader_membership,
            self.rings.get_mut(&ring).expect("reader ring"),
            (&self.state.dropped_boxes, now),
            self.new_archive_boxes.is_none(),
            shelf,
            tracked,
        )
    }

    fn inventory_pull_on(&self, ring: RingKey, shelf: Shelf) -> Option<PullId> {
        if self.candidate_pulls.is_empty() && !self.contact_gate.has_pulls() {
            return None;
        }
        self.active_reader_pull(self.context_for(ring)?, shelf)
    }

    fn candidate_known_ids(&mut self, id: PullId, shelf: Shelf) -> Option<BTreeSet<NodeId>> {
        let seen = self.candidate_pulls.get(&id)?.seen.as_ref()?;
        let mut ids = seen.clone();
        if let Some(card) = self.read_only_card(shelf) {
            ids.extend(&card.seen);
        }
        let now = self.current_wall();
        self.reader_membership.read(shelf, true, |projection| {
            ids.extend(
                projection
                    .known_ids(shelf, &self.state.dropped_boxes, now)
                    .keys(),
            );
        });
        Some(ids)
    }

    fn read_only_fingerprint(
        &mut self,
        candidate: Option<PullId>,
        shelf: Shelf,
    ) -> Result<Option<Fingerprint>, StepError> {
        if let Some(ids) = candidate.and_then(|id| self.contact_gate.inventory(id)) {
            return hash_canonical(&set_fingerprint_preimage(ids.iter().copied()))
                .map(fingerprint_from_digest)
                .map(Some)
                .map_err(|_| StepError::InvalidInput);
        }
        if let Some(ids) = candidate.and_then(|id| self.candidate_known_ids(id, shelf)) {
            return hash_canonical(&set_fingerprint_preimage(ids))
                .map(fingerprint_from_digest)
                .map(Some)
                .map_err(|_| StepError::InvalidInput);
        }
        self.read_only_card(shelf)
            .map(knocks::CardRead::fingerprint)
            .transpose()
    }

    fn reader_fingerprint(
        membership: &mut ReaderMembership,
        ring: &mut RingWork,
        (dropped, now): (&DroppedBoxes, WallTime),
        observe: bool,
        shelf: Shelf,
        tracked: bool,
    ) -> Result<Fingerprint, StepError> {
        // Inline nodes can remember their previously held cuts. Reader-only
        // drop memory must never become part of that serving history.
        membership.read(shelf, tracked, |projection| {
            if observe {
                let held = projection.held_digest()?;
                ring.histories
                    .entry(shelf)
                    .or_default()
                    .remember_reader(held, projection);
            }
            projection.known_digest(shelf, dropped, now)
        })
    }

    fn wake_fingerprint(&mut self, ring: RingKey, shelf: Shelf) -> Result<Fingerprint, StepError> {
        let tracked = self.tracks_reader_projection(shelf);
        self.reader_membership.read(shelf, tracked, |projection| {
            let held = projection.held_digest()?;
            if self.new_archive_boxes.is_none() {
                self.rings
                    .get_mut(&ring)
                    .expect("wake ring")
                    .histories
                    .entry(shelf)
                    .or_default()
                    .remember_reader(held, projection);
            }
            Ok(held)
        })
    }

    fn prune_reader_projections(&mut self) {
        let live: HashSet<_> = self
            .pulls
            .values()
            .map(|discovery| discovery.pull.shelf)
            .collect();
        self.reader_membership
            .retain(|shelf| self.tenants.contains_key(&shelf) || live.contains(&shelf));
    }

    fn merge_tenant(
        &mut self,
        shelf: Shelf,
        boxes: Vec<VerifiedBox>,
        received: WallTime,
    ) -> MergeResult {
        let tenant = self
            .tenants
            .entry(shelf)
            .or_insert_with(|| Tenant::new(shelf, Self::ttl(), self.config.tenant_capacity));
        let previous = tenant.next_expiry();
        let mut admitted = Vec::new();
        let result = tenant.merge_with_owners(boxes, received, |owner| {
            self.reader_membership.admit(owner);
            admitted.push(owner);
        });
        let next = tenant.next_expiry();
        if next != previous {
            if let Some(previous) = previous {
                self.tenant_expiry.remove(&(previous, shelf));
            }
            if let Some(next) = next {
                self.tenant_expiry.insert((next, shelf));
            }
        }
        self.tenant_serving_deltas(admitted);
        result
    }

    fn expire_tenants(&mut self, now: WallTime) {
        let mut due = BTreeSet::new();
        while self
            .tenant_expiry
            .first()
            .is_some_and(|&(expiry, _)| expiry <= now)
        {
            let (expiry, shelf) = self.tenant_expiry.pop_first().expect("due tenant");
            if self.tenants.get(&shelf).and_then(Tenant::next_expiry) == Some(expiry) {
                due.insert(shelf);
            }
        }
        // Keep B25's per-shelf observer order as well as per-ID owner order.
        let mut removed = Vec::new();
        for shelf in due {
            let tenant = self.tenants.get_mut(&shelf).expect("due tenant");
            tenant.expire_with_owners(now, |owner| {
                self.reader_membership.expire(owner);
                removed.push(owner);
            });
            if let Some(expiry) = tenant.next_expiry() {
                self.tenant_expiry.insert((expiry, shelf));
            }
        }
        self.tenant_serving_deltas(removed);
    }

    fn tenant_serving_deltas(&mut self, owners: Vec<TenantOwner>) {
        for owner in owners {
            for work in self.rings.values_mut() {
                work.histories
                    .tenant_delta(owner, &self.tenants, &work.directory);
            }
        }
    }

    fn query_directory(
        &mut self,
        key: RingKey,
        peer: Peer,
        target: NodeId,
        subscriber: DirectorySubscriber,
        priority: PullPriority,
        entropy: &mut dyn Entropy,
    ) -> Result<Option<Effect>, StepError> {
        let context = self.context_for(key).ok_or(StepError::InvalidInput)?;
        let query = (context, peer, target);
        if let Some(token) = self.directory_flights.get(&query) {
            let attempt = self.attempts.get_mut(token).expect("live directory flight");
            let Pending::Directory(flight) = &mut attempt.purpose else {
                unreachable!();
            };
            flight.attach(attempt.via, subscriber);
            return Ok(None);
        }
        self.start_directory_query(query, vec![subscriber], priority, entropy)
            .map(Some)
    }

    fn start_directory_query(
        &mut self,
        query @ (context, peer, target): DirectoryQuery,
        active: Vec<DirectorySubscriber>,
        priority: PullPriority,
        entropy: &mut dyn Entropy,
    ) -> Result<Effect, StepError> {
        let effect = self.send_request(
            context.ring,
            // Each subscriber owns its own namer; sharing the dial must not
            // give another subscriber authority to use it.
            Route::direct(peer),
            Verb::FindNode { target },
            Pending::Directory(Box::new(DirectoryFlight {
                query,
                priority,
                active,
                fallbacks: Vec::new(),
                waiting: Vec::new(),
                recover: Vec::new(),
            })),
            entropy,
        )?;
        let Effect::Send(send) = &effect else {
            unreachable!()
        };
        self.directory_flights.insert(query, send.metadata.request);
        Ok(effect)
    }

    fn prune_directory_owners(&mut self) {
        self.directory_flights.retain(|&(context, peer, _), token| {
            let attempt = self.attempts.get_mut(token).expect("live directory flight");
            let Pending::Directory(flight) = &mut attempt.purpose else {
                unreachable!()
            };
            let live = flight.retain(|consumer| match consumer {
                DirectoryConsumer::Reader(id) => self.pulls.contains_key(&id),
                DirectoryConsumer::Registration(ladder) => self
                    .registration_lookups
                    .get(&(context.ring, ladder))
                    .is_some_and(|work| !work.excluded.contains(&peer)),
            });
            if !live {
                self.attempts.remove(token);
            }
            live
        });
    }

    fn advance_pulls(&mut self, entropy: &mut dyn Entropy) -> Result<Effects, StepError> {
        let (ordinary, measurements): (Vec<_>, Vec<_>) = self
            .pulls
            .keys()
            .copied()
            .partition(|&id| !self.is_measurement_pull(id));
        let mut effects = self.resume_waiters(false, entropy)?;
        effects.extend(self.refill_directory(entropy)?);
        let mut repeat = HashSet::new();
        self.advance_pull_group(ordinary, entropy, &mut effects, &mut repeat)?;
        // Even a new ordinary ask gets a turn before a queued measurement.
        effects.extend(self.resume_waiters(true, entropy)?);
        self.advance_pull_group(measurements, entropy, &mut effects, &mut repeat)?;
        // Exact-commit acknowledgements reach this pass through BeforeWrite,
        // even if they reuse a pull whose gate is already open.
        // Keep terminal pulls here until their final placement opportunity.
        let (placement, custody) = self.reconcile_outbox(entropy)?;
        effects.extend(placement);
        effects.extend(self.ensure_write_ladder_for_custody(custody, entropy)?);
        let count = self.pulls.len();
        self.pulls
            .retain(|_, discovery| discovery.pull.phase() != crate::pull::PullPhase::Complete);
        if self.pulls.len() != count {
            self.prune_reply_pulls();
            self.prune_directory_owners();
            effects.extend(self.refill_directory(entropy)?);
            self.prune_reader_projections();
        }
        self.prune_ask_observations();
        for (key, shelf) in repeat {
            effects.extend(self.schedule_pulls(key, PullScope::Wake(shelf), entropy)?);
        }
        effects.extend(self.schedule_open_entries()?);
        Ok(effects)
    }

    fn advance_pull_group(
        &mut self,
        mut ids: Vec<PullId>,
        entropy: &mut dyn Entropy,
        effects: &mut Effects,
        repeat: &mut HashSet<(RingKey, Shelf)>,
    ) -> Result<(), StepError> {
        ids.sort_by_key(|id| id.0);
        if !ids.is_empty() {
            let rotate = (self.next_request as usize) % ids.len();
            ids.rotate_left(rotate);
        }
        for id in ids {
            let discovery = &self.pulls[&id];
            let context = discovery.pull.context;
            let key = context.ring;
            let target = discovery.pull.shelf;
            let was_settled = discovery.walk.lookup.settled();
            effects.extend(self.advance_directory(
                context,
                DirectoryConsumer::Reader(id),
                entropy,
            )?);
            let discovery = &self.pulls[&id];
            let settled = discovery.walk.lookup.settled();
            if settled {
                let own = self.peer_for(key).ok_or(StepError::InvalidInput)?;
                let mut candidates = discovery.walk.lookup.members().to_vec();
                candidates.push(own);
                let seats = seat_members(&target.key(), &candidates, v0::N_IDX);
                let members: Vec<_> = seats
                    .iter()
                    .flat_map(|seat| seat.members.iter().map(|member| member.id))
                    .collect();
                let context = self.context_for(key).ok_or(StepError::InvalidInput)?;
                self.pulls
                    .get_mut(&id)
                    .expect("pull")
                    .pull
                    .shuffle_discovered_members(&members, entropy)?;
                if !was_settled {
                    self.observe(|| PolicyObservation::DirectorySettled {
                        pull: id,
                        context,
                        shelf: target,
                        members,
                    });
                }
            } else {
                self.pulls
                    .get_mut(&id)
                    .expect("pull")
                    .pull
                    .discover_members(&[], false);
            }
            let read_only_fingerprint = if self.pulls[&id].pull.is_measurement() {
                None
            } else {
                self.read_only_fingerprint(Some(id), target)?
            };
            let now = self.current_wall();
            let mut examined = HashSet::new();
            loop {
                let asks = self.pulls[&id].pull.resume_pull_with(|| {
                    if let Some(ids) = self.pulls[&id].pull.measurement_ids() {
                        return depth_work::measurement_fingerprint(ids);
                    }
                    if let Some(fingerprint) = read_only_fingerprint {
                        return Ok(fingerprint);
                    }
                    Self::reader_fingerprint(
                        &mut self.reader_membership,
                        self.rings.get_mut(&key).expect("reader ring"),
                        (&self.state.dropped_boxes, now),
                        self.new_archive_boxes.is_none(),
                        target,
                        true,
                    )
                })?;
                let mut missed = false;
                for ask in asks {
                    // Queued intents in this group already had their FIFO turn.
                    // A retry after a failed route may newly enable GET, but
                    // doesn't revisit candidates already examined this pass.
                    if !examined.insert(ask)
                        || !self.pulls[&id].pull.needs_ask(ask)
                        || self
                            .asks
                            .has_waiting_intent(WaitingAsk { consumer: id, ask })
                    {
                        continue;
                    }
                    missed |= self.schedule_ask(id, ask, entropy, effects)?;
                }
                if !missed {
                    break;
                }
            }
            let terminal = self
                .pulls
                .get_mut(&id)
                .expect("pull")
                .pull
                .finish_if_terminal(&self.asks);
            if let Some(inventory) = &mut self.reconnect_inventory
                && let Some((holders, complete)) = self
                    .pulls
                    .get_mut(&id)
                    .expect("pull")
                    .pull
                    .reconnect_progress()
            {
                inventory.progress(id, holders, complete || terminal);
            }
            if terminal {
                let pull = &self.pulls[&id].pull;
                if pull.is_measurement() {
                    self.depth_work.finish_measurement(pull);
                }
                if let Some(deadline) = self.pulls[&id].pull.index_pause() {
                    self.deadlines.remove(&deadline.token);
                    effects.push(Effect::CancelDeadline(deadline.token));
                }
                let context = self.pulls[&id].pull.context;
                self.contact_gate.terminal(id);
                self.finish_own_pull(id, context);
                self.observe(|| PolicyObservation::PullFinished {
                    pull: id,
                    context,
                    shelf: target,
                });
            }
            if terminal
                && !self.pulls[&id].pull.is_measurement()
                && self
                    .tenants
                    .get_mut(&target)
                    .is_some_and(Tenant::finish_pull)
            {
                repeat.insert((key, target));
            }
        }
        Ok(())
    }
    fn fits_pull_width(&self, id: PullId, ask: Ask) -> bool {
        !matches!(ask.kind, AskKind::Get { .. })
            || self
                .pulls
                .get(&id)
                .is_none_or(|work| work.pull.has_holder_slot())
            || matches!(
                self.asks
                    .matching_owner(ask, self.measurement_ask_owner(id, ask)),
                Some((_, false))
            )
    }

    fn is_measurement_pull(&self, id: PullId) -> bool {
        self.pulls
            .get(&id)
            .is_some_and(|work| work.pull.is_measurement())
    }

    fn measurement_ask_owner(&self, id: PullId, ask: Ask) -> Option<PullId> {
        (matches!(ask.kind, AskKind::Get { .. }) && self.is_measurement_pull(id)).then_some(id)
    }

    /// True when an immediate non-answer opens another slot in this pull's walk.
    fn schedule_ask(
        &mut self,
        id: PullId,
        ask: Ask,
        entropy: &mut dyn Entropy,
        effects: &mut Effects,
    ) -> Result<bool, StepError> {
        if self.index_paused(id, ask) || !self.fits_pull_width(id, ask) {
            return Ok(false);
        }
        self.observe_ask(id, ask, AskDecision::Asked);
        let key = ask.context.ring;
        let Some(work) = self
            .rings
            .get(&key)
            .filter(|work| work.ring.accepts(ask.context))
        else {
            self.observe_ask(id, ask, AskDecision::Stale);
            return Ok(false);
        };
        // An exact open ask already owns the route. Joining it needs neither
        // another lookup, fresh request identity, nor a device-budget slot.
        let measurement = self.measurement_ask_owner(id, ask);
        if let Some((token, _)) = self.asks.matching_owner(ask, measurement) {
            let pause = Self::next_index_pause(self.pulls.get(&id), ask, entropy)?;
            if let Some(attempt) = self.attempts.get(&token) {
                self.observe_ask(
                    id,
                    ask,
                    AskDecision::Resolved(attempt.metadata.recipient.pointer),
                );
            }
            let reservation = self
                .asks
                .reserve_scoped_ask_with(id, ask, measurement, || Ok::<_, StepError>(token))?;
            debug_assert_eq!(reservation, Reservation::Shared(token));
            self.observe_ask(id, ask, AskDecision::Shared(token));
            self.mark_ask_issued(id, ask, token, pause, effects)?;
            return Ok(false);
        }
        let resolution = self.contact_resolutions.get(&(ask.context, ask.remote));
        if resolution.is_some_and(|work| {
            work.resolved.is_none() && work.has_reader(ResolutionWaiter::new(id, ask))
        }) {
            return Ok(false);
        }
        let own = work.ring.peer();
        let copy_route = self
            .copy_consumers
            .get(&id)
            .and_then(|key| self.copy_work.get(key))
            .and_then(|work| {
                work.checks
                    .iter()
                    .find(|check| check.shelf == ask.shelf && check.member.id == ask.remote)
                    .map(|check| {
                        let peer = check.member;
                        Route {
                            namer: work
                                .lookups
                                .get(&ask.shelf)
                                .and_then(|walk| walk.namer(peer, own)),
                            ..Route::direct(peer)
                        }
                    })
            });
        let scoped_route = copy_route.or_else(|| {
            let walk = &self.pulls.get(&id)?.walk;
            let peer = walk
                .lookup
                .members()
                .iter()
                .find(|peer| peer.id == ask.remote)
                .copied()?;
            Some(Route {
                namer: walk.namer(peer, own),
                ..Route::direct(peer)
            })
        });
        let route = resolution
            .and_then(|work| work.resolved)
            .map(|contact| Route::from_contact(contact, own))
            .or(scoped_route.filter(|route| route.namer.is_some()))
            .or_else(|| self.route_for(ask.context, ask.remote, None))
            .or(scoped_route);
        let Some(route) = route else {
            return self.resolve_holder(id, ask, entropy, effects);
        };
        self.observe_ask(id, ask, AskDecision::Resolved(route.peer.pointer));
        let mut pause = None;
        let next_request = &mut self.next_request;
        let pulls = &self.pulls;
        let reservation = self
            .asks
            .reserve_scoped_ask_with(id, ask, measurement, || {
                let token = Self::token(next_request, ask.context, entropy)?;
                pause = Self::next_index_pause(pulls.get(&id), ask, entropy)?;
                Ok::<_, StepError>(token)
            })?;
        match reservation {
            Reservation::Started(token) => {
                self.observe_ask(id, ask, AskDecision::Reserved(token));
                let verb = match ask.kind {
                    AskKind::Index { epoch } => Verb::Index {
                        shelf: ask.shelf.placement(),
                        epoch,
                    },
                    AskKind::Get { fingerprint } => Verb::Get {
                        shelf: ask.shelf.placement(),
                        recognition: Recognition::Fingerprint(fingerprint),
                    },
                };
                let metadata = NetworkMetadata {
                    request: token,
                    origin: own,
                    recipient: route.peer,
                    path: NetworkPath::Direct,
                    origin_validation: OriginValidation::Unvalidated,
                    reverse_path: None,
                };
                effects.push(self.send_attempt(metadata, verb, Pending::Reader, route)?);
                self.mark_ask_issued(id, ask, token, pause, effects)?;
            }
            Reservation::Shared(_) => unreachable!("exact shares are admitted before routing"),
            Reservation::Waiting => {
                if self.ask_wait_trace.is_some()
                    && let Some(owner) = self.asks.remote_owner(ask)
                {
                    self.observe_ask(id, ask, AskDecision::RemoteBusy(owner));
                }
            }
            Reservation::Budget => {
                if self.ask_wait_trace.is_some() {
                    self.observe_ask(
                        id,
                        ask,
                        AskDecision::ForegroundFull {
                            occupied: self.asks.foreground(),
                            bound: self.asks.foreground_budget(),
                        },
                    );
                }
            }
        }
        Ok(false)
    }
    fn index_paused(&self, id: PullId, ask: Ask) -> bool {
        matches!(ask.kind, AskKind::Index { .. })
            && self
                .pulls
                .get(&id)
                .is_some_and(|work| work.pull.index_pause().is_some())
    }

    fn next_index_pause(
        work: Option<&Discovery>,
        ask: Ask,
        entropy: &mut dyn Entropy,
    ) -> Result<Option<Duration>, StepError> {
        if let AskKind::Index { .. } = ask.kind
            && let Some(work) = work
        {
            return work.pull.next_index_pause(entropy);
        }
        Ok(None)
    }

    fn mark_ask_issued(
        &mut self,
        id: PullId,
        ask: Ask,
        token: RequestToken,
        pause: Option<Duration>,
        effects: &mut Effects,
    ) -> Result<(), StepError> {
        let deadline = if let Some(delay) = pause {
            let at = MonotonicTime(self.last_clock.monotonic.0.saturating_add(delay));
            let deadline = self.arm_at(
                DeadlineScope::Ring(ask.context),
                DeadlineAt::Monotonic(at),
                Task::ReaderIndex(id),
            )?;
            effects.push(Effect::ArmDeadline(deadline));
            Some(deadline)
        } else {
            None
        };
        let foreground = matches!(
            self.asks
                .matching_owner(ask, self.measurement_ask_owner(id, ask)),
            Some((_, true))
        );
        let key = (ask.context, ask.remote);
        if let Some(resolution) = self.contact_resolutions.get_mut(&key) {
            let waiter = ResolutionWaiter::new(id, ask);
            resolution.consumers.retain(
                |consumer| !matches!(consumer, ResolutionConsumer::Reader(entry) if *entry == waiter),
            );
            if resolution.consumers.is_empty() {
                let _ = self.retire_contact_resolution(key);
            }
        }
        if let Some(discovery) = self.pulls.get_mut(&id) {
            match ask.kind {
                AskKind::Index { .. } => discovery.pull.record_index_issue(ask.remote, deadline),
                AskKind::Get { fingerprint } => {
                    // A consumer can join an open ask after its same-token
                    // Bloom round has already replaced the initial GET.
                    let sent = match self.attempts.get(&token).map(|attempt| &attempt.verb) {
                        Some(Verb::Get {
                            recognition: Recognition::Bloom { fingerprint, .. },
                            ..
                        }) => *fingerprint,
                        _ => fingerprint,
                    };
                    discovery.pull.holder_issued(ask.remote, sent);
                    if !foreground {
                        discovery.pull.holder_moved_background(ask.remote);
                    }
                }
            }
            self.observe(|| PolicyObservation::AskIssued {
                pull: id,
                ask,
                token,
            });
        }
        if let Some(copy) = self.copy_consumers.get(&id)
            && let Some(work) = self.copy_work.get_mut(copy)
        {
            work.started.insert((ask.shelf, ask.remote));
        }
        Ok(())
    }

    fn resolve_holder(
        &mut self,
        id: PullId,
        ask: Ask,
        entropy: &mut dyn Entropy,
        effects: &mut Effects,
    ) -> Result<bool, StepError> {
        let key = (ask.context, ask.remote);
        let waiter = ResolutionWaiter::new(id, ask);
        let decision = if self.contact_resolutions.contains_key(&key) {
            AskDecision::RouteWaiting
        } else {
            AskDecision::RouteStarted
        };
        self.observe_ask(id, ask, decision);
        effects.extend(self.resolve_contact(key, ResolutionConsumer::Reader(waiter), entropy)?);
        Ok(!self.contact_resolutions.contains_key(&key))
    }

    fn resolve_contact(
        &mut self,
        key @ (context, target): (GenerationContext, NodeId),
        consumer: ResolutionConsumer,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let excluded = match consumer {
            ResolutionConsumer::Recover(token) => self.attempts[&token].failed_paths.clone(),
            _ => HashSet::new(),
        };
        if let Some(resolution) = self.contact_resolutions.get_mut(&key) {
            if !matches!(consumer, ResolutionConsumer::Reader(waiter) if resolution.has_reader(waiter))
            {
                resolution.consumers.push(consumer);
            }
            let restart = resolution
                .resolved
                .is_some_and(|contact| excluded.contains(&contact.peer));
            for peer in &excluded {
                resolution.walk.forget_peer(*peer);
            }
            resolution.excluded.extend(excluded.iter().copied());
            if !excluded.is_empty() {
                self.attempts.retain(|token, attempt| {
                    token.context != context
                        || !matches!(attempt.purpose, Pending::ResolveContact(id) if id == target)
                        || !excluded.contains(&attempt.metadata.recipient)
                });
            }
            if restart {
                self.restart_contact_walk(key);
            }
            if self.contact_resolutions[&key].resolved.is_some() {
                return self.send_resolved_contacts(key, entropy);
            }
            return self.advance_contact_resolution(key, entropy);
        }
        let walk = self.contact_frontier(key, &excluded);
        self.contact_resolutions.insert(
            key,
            ContactResolution {
                walk,
                consumers: vec![consumer],
                excluded,
                resolved: None,
            },
        );
        self.advance_contact_resolution(key, entropy)
    }

    fn contact_frontier(
        &self,
        (context, target): (GenerationContext, NodeId),
        excluded: &HashSet<Peer>,
    ) -> NamedLookup {
        let ring = &self.rings[&context.ring].ring;
        let book = ring.book();
        let seeds = book
            .nearest(&target, usize::MAX)
            .into_iter()
            .filter(|peer| !excluded.contains(peer))
            .take(v0::K_REPLY)
            .collect::<Vec<_>>();
        NamedLookup::new(
            target,
            book.contacts()
                .into_iter()
                .filter(|contact| seeds.contains(&contact.peer)),
        )
    }

    fn restart_contact_walk(&mut self, key: (GenerationContext, NodeId)) {
        // Resolving a pointer canceled all outstanding queries. On retiring
        // that temporary route, none of the old pending slots can answer.
        let walk = self.contact_frontier(key, &self.contact_resolutions[&key].excluded);
        let resolution = self
            .contact_resolutions
            .get_mut(&key)
            .expect("live resolution");
        resolution.resolved = None;
        resolution.walk = walk;
    }

    fn advance_contact_resolution(
        &mut self,
        key @ (context, target): (GenerationContext, NodeId),
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let Some(resolution) = self.contact_resolutions.get_mut(&key) else {
            return Ok(Vec::new());
        };
        let own = self.rings[&context.ring].ring.peer();
        let next = resolution
            .walk
            .lookup
            .advance_nearest(v0::LOOKUP_ALPHA, v0::K_REPLY);
        if resolution.walk.lookup.settled() {
            return self.fail_contact_resolution(key, entropy);
        }
        let queries: Vec<_> = next
            .into_iter()
            .map(|peer| (peer, resolution.walk.namer(peer, own)))
            .collect();
        queries
            .into_iter()
            .map(|(peer, namer)| {
                let route = self
                    .route_for(
                        context,
                        peer.id,
                        Some(Route {
                            namer,
                            ..Route::direct(peer)
                        }),
                    )
                    .expect("live resolution route");
                let effect = self.send_request(
                    context.ring,
                    route,
                    Verb::FindNode { target },
                    Pending::ResolveContact(target),
                    entropy,
                )?;
                if self.ask_wait_trace.is_some()
                    && let Effect::Send(envelope) = &effect
                {
                    let count = self.contact_resolutions[&key].consumers.len();
                    for index in 0..count {
                        if let ResolutionConsumer::Reader(waiter) =
                            self.contact_resolutions[&key].consumers[index]
                        {
                            self.observe_ask_path(
                                context,
                                target,
                                waiter,
                                AskDecision::RouteQuery(envelope.metadata.request, peer.pointer),
                            );
                        }
                    }
                }
                Ok(effect)
            })
            .collect()
    }

    fn cancel_contact_queries(&mut self, (context, target): (GenerationContext, NodeId)) {
        self.attempts.retain(|token, attempt| {
            token.context != context
                || !matches!(attempt.purpose, Pending::ResolveContact(id) if id == target)
        });
    }

    fn fail_contact_resolution(
        &mut self,
        key @ (context, target): (GenerationContext, NodeId),
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let Some(resolution) = self.retire_contact_resolution(key) else {
            return Ok(Vec::new());
        };
        let mut registration = false;
        let mut effects = Vec::new();
        for consumer in resolution.consumers {
            if let ResolutionConsumer::Registration(ladder) = consumer {
                self.finish_registration_referral(key, ladder, None);
                registration = true;
                continue;
            }
            if let ResolutionConsumer::Recover(token) = consumer {
                if let Some(mut attempt) = self.attempts.remove(&token) {
                    match std::mem::replace(&mut attempt.purpose, Pending::Carry) {
                        Pending::Directory(flight) => {
                            self.apply_directory_result(flight.query, &flight.active, None);
                            effects.extend(
                                self.continue_directory_attempt(attempt, *flight, entropy)?,
                            );
                        }
                        purpose => {
                            effects.extend(self.fail_purpose(
                                purpose,
                                attempt.metadata,
                                entropy,
                            )?);
                        }
                    }
                }
                continue;
            }
            let ResolutionConsumer::Reader(waiter) = consumer else {
                continue; // WAKE has no semantic caller to notify about a non-answer.
            };
            self.observe_ask_path(key.0, target, waiter, AskDecision::RouteFailed);
            self.asks.retain_waiters(|pending| {
                pending.ask.context != key.0
                    || pending.ask.remote != target
                    || ResolutionWaiter::new(pending.consumer, pending.ask) != waiter
            });
            if let Some(discovery) = self.pulls.get_mut(&waiter.consumer) {
                if waiter.index {
                    discovery.pull.index_issued(target);
                    discovery.pull.finish_index(target);
                } else {
                    discovery.pull.holder_failed(target);
                }
            }
            if let Some(copy) = self.copy_consumers.get(&waiter.consumer)
                && let Some(work) = self.copy_work.get_mut(copy)
            {
                // A copy check can only deposit on an actual DATA answer.
                work.started.insert((waiter.shelf, target));
            }
        }
        if registration {
            effects.extend(self.advance_registrations(context.ring, entropy)?);
        }
        Ok(effects)
    }

    fn retire_contact_resolution(
        &mut self,
        key: (GenerationContext, NodeId),
    ) -> Option<ContactResolution> {
        self.cancel_contact_queries(key);
        self.contact_resolutions.remove(&key)
    }
}

impl Node {
    fn begin_ancestor_copies(
        &mut self,
        key: RingKey,
        original: [u8; 32],
        destination: Shelf,
        epoch: u64,
        boxed: VerifiedBox,
    ) -> Result<(), StepError> {
        // R names the originating placement. A copy at another paid prefix is
        // admitted unchanged but does not recursively start another fanout.
        // This is NOT an admission depth comparison: verify/admit ran first.
        if destination != boxed.placement() {
            return Ok(());
        }
        self.begin_deposit_work(key, original, epoch, boxed, None)
    }

    fn begin_deposit_work(
        &mut self,
        key: RingKey,
        original: NodeId,
        epoch: u64,
        boxed: VerifiedBox,
        primary: Option<PrimaryOwner>,
    ) -> Result<(), StepError> {
        let copy = CopyKey {
            context: self.context_for(key).ok_or(StepError::InvalidInput)?,
            blob: boxed.id(),
            primary,
        };
        if self.copy_work.contains_key(&copy) {
            return Ok(());
        }
        let consumer = PullId(self.next_pull);
        self.next_pull = self
            .next_pull
            .checked_add(1)
            .ok_or(StepError::InvalidInput)?;
        let own = self.peer_for(key).ok_or(StepError::InvalidInput)?;
        let book: Vec<_> = self.rings[&key]
            .ring
            .book()
            .contacts()
            .into_iter()
            .filter(|contact| contact.peer.id != own.id)
            .collect();
        let destination = boxed.placement();
        let destinations = if primary.is_some() {
            vec![destination]
        } else {
            destination
                .ancestors(self.kcontrol.minimum_depth())
                .into_iter()
                .skip(1)
                .collect()
        };
        let lookups = destinations
            .into_iter()
            .map(|shelf| (shelf, NamedLookup::new(shelf.key(), book.iter().copied())))
            .collect();
        self.copy_consumers.insert(consumer, copy);
        self.copy_work.insert(
            copy,
            CopyWork {
                consumer,
                epoch,
                original,
                boxed,
                lookups,
                checks: Vec::new(),
                started: HashSet::new(),
            },
        );
        Ok(())
    }

    fn primary_post_pending(&self, post: PrimaryPost) -> bool {
        self.confirmed_posts.contains(&post)
            || self.copy_work.iter().any(|(copy, work)| copy.post(work.epoch) == Some(post))
            || self.knock_deposits.iter().any(|deposit| deposit.post() == post)
            || matches!(&self.pending, Some((_, AfterDurable::KnockDeposits(deposits)))
                if deposits.iter().any(|deposit| deposit.post() == post))
            || self.attempts.values().any(|attempt| {
                matches!(attempt.purpose, Pending::PrimaryDeposit(owner) if owner == post)
            })
    }

    fn advance_copies(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let copies: Vec<_> = self
            .copy_work
            .keys()
            .filter(|copy| copy.context.ring == key)
            .copied()
            .collect();
        let mut effects = Vec::new();
        for copy in copies {
            let mut queries = Vec::new();
            let own = self.peer_for(key).ok_or(StepError::InvalidInput)?;
            let context = self.rings[&key].ring.context();
            {
                let work = self.copy_work.get_mut(&copy).expect("copy pass");
                for (shelf, walk) in &mut work.lookups {
                    for peer in walk.lookup.advance_lookup(v0::LOOKUP_ALPHA) {
                        queries.push((
                            *shelf,
                            Route {
                                namer: walk.namer(peer, own),
                                ..Route::direct(peer)
                            },
                        ));
                    }
                }
            }
            for (shelf, candidate) in queries {
                let route = self
                    .route_for(context, candidate.peer.id, Some(candidate))
                    .expect("live copy route");
                effects.push(self.send_request(
                    key,
                    route,
                    Verb::FindNode {
                        target: shelf.key(),
                    },
                    Pending::CopyFind(copy, shelf),
                    entropy,
                )?);
            }
            let work = self.copy_work.get_mut(&copy).expect("copy pass");
            if work.checks.is_empty() && work.lookups.values().all(|walk| walk.lookup.settled()) {
                work.checks = if copy.primary.is_some() {
                    let shelf = work.boxed.placement();
                    seat_members(
                        &shelf.key(),
                        work.lookups[&shelf].lookup.members(),
                        v0::N_IDX,
                    )
                    .iter()
                    .filter_map(|seat| stripe_member(seat, &work.original))
                    .map(|member| CopyCheck {
                        shelf,
                        member,
                        blob_id: copy.blob,
                    })
                    .collect()
                } else {
                    plan_ancestor_copies(
                        work.original,
                        work.boxed.placement(),
                        self.kcontrol.minimum_depth(),
                        copy.blob,
                        |shelf| {
                            let mut peers = work
                                .lookups
                                .get(&shelf)
                                .map(|walk| walk.lookup.members().to_vec())
                                .unwrap_or_default();
                            peers.push(own);
                            seat_members(&shelf.key(), &peers, v0::N_IDX)
                        },
                    )
                };
                shuffle(&mut work.checks, entropy)?;
            }
            let consumer = work.consumer;
            let checks: Vec<_> = work
                .checks
                .iter()
                .filter(|check| !work.started.contains(&(check.shelf, check.member.id)))
                .cloned()
                .collect();
            for check in checks {
                let ask = Ask {
                    context: self.context_for(key).ok_or(StepError::InvalidInput)?,
                    remote: check.member.id,
                    shelf: check.shelf,
                    kind: AskKind::Get {
                        fingerprint: empty_fingerprint()?,
                    },
                };
                self.schedule_ask(consumer, ask, entropy, &mut effects)?;
            }
        }
        self.prune_finished_copy_work(key);
        self.prune_ask_observations();
        Ok(effects)
    }

    fn prune_finished_copy_work(&mut self, key: RingKey) {
        let finished: Vec<_> = self
            .copy_work
            .iter()
            .filter(|(copy, work)| {
                copy.context.ring == key
                    && work.lookups.values().all(|walk| walk.lookup.settled())
                    && work
                        .checks
                        .iter()
                        .all(|check| work.started.contains(&(check.shelf, check.member.id)))
                    && !self.asks.owns(work.consumer)
            })
            .map(|(copy, _)| *copy)
            .collect();
        for copy in finished {
            if let Some(work) = self.copy_work.remove(&copy) {
                self.copy_consumers.remove(&work.consumer);
            }
        }
    }
    fn finish_copy_consumers(
        &mut self,
        consumers: &[PullId],
        answered: AnsweredCopyCheck,
        verified: &[VerifiedBox],
        snapshot: Fingerprint,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let held_ids: Vec<_> = verified.iter().map(VerifiedBox::id).collect();
        self.finish_copy_consumers_for_ids(consumers, answered, &held_ids, snapshot, entropy, read)
    }

    fn finish_copy_consumers_for_ids(
        &mut self,
        consumers: &[PullId],
        AnsweredCopyCheck { ask, route }: AnsweredCopyCheck,
        held_ids: &[NodeId],
        snapshot: Fingerprint,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let mut effects = Vec::new();
        for consumer in consumers {
            let Some(copy) = self.copy_consumers.get(consumer).copied() else {
                continue;
            };
            let Some(work) = self.copy_work.get(&copy) else {
                continue;
            };
            let primary = copy.post(work.epoch);
            if copy.context != ask.context
                || work.epoch != self.rings[&copy.context.ring].ring.epoch()
                || primary.is_some_and(|post| !self.primary_post_is_live(post))
            {
                continue;
            }
            let Some(check) = work
                .checks
                .iter()
                .find(|check| check.shelf == ask.shelf && check.member.id == ask.remote)
                .cloned()
            else {
                continue;
            };
            let own_set = fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([copy.blob]))
                    .map_err(|_| StepError::InvalidInput)?,
            );
            let epoch = work.epoch;
            let exact = !finish_copy_check(&check, held_ids);
            if snapshot == own_set || exact {
                if let Some(post) = primary {
                    self.confirmed_posts.insert(post);
                    // A matching snapshot stops retries but cannot identify a box.
                    if exact
                        && self.observations.is_some()
                        && self.sealed_posts.get(&post).is_some_and(|boxed| {
                            boxed.id() == check.blob_id && boxed.placement() == ask.shelf
                        })
                    {
                        self.observe(|| PolicyObservation::PrimaryHeld {
                            id: check.blob_id,
                            shelf: ask.shelf,
                            peer: ask.remote,
                            epoch,
                            kind: post.owner.kind(),
                        });
                    }
                }
                continue;
            }
            if let Some(PrimaryOwner::Knock(thread)) = copy.primary {
                self.knock_deposits.push(knocks::KnockDeposit {
                    thread,
                    context: ask.context,
                    route,
                    epoch,
                    boxed: work.boxed.clone(),
                });
                continue;
            }
            let Some(bytes) = work.boxed.read_body(read) else {
                continue;
            };
            effects.push(self.send_request(
                copy.context.ring,
                route,
                Verb::Deposit {
                    shelf: check.shelf.placement(),
                    snapshot: own_set,
                    epoch,
                    boxes: vec![bytes],
                },
                primary.map_or(Pending::Carry, Pending::PrimaryDeposit),
                entropy,
            )?);
        }
        Ok(effects)
    }
}

fn empty_fingerprint() -> Result<Fingerprint, StepError> {
    Ok(fingerprint_from_digest(
        hash_canonical(&set_fingerprint_preimage([])).map_err(|_| StepError::InvalidInput)?,
    ))
}

impl Node {
    /// Held tenant boxes are shared across rings. The reader's local view
    /// does not borrow content from an indexer's separate mailbox.
    #[cfg(test)]
    fn shelf_boxes(&self, shelf: Shelf) -> Vec<VerifiedBox> {
        let mut boxes = BTreeMap::new();
        for tenant in self.tenants.values() {
            for boxed in tenant.serve_prefix(shelf) {
                boxes.entry(boxed.id()).or_insert_with(|| boxed.clone());
            }
        }
        boxes.into_values().collect()
    }
    #[cfg(test)]
    fn serving_view(&self, ring: RingKey, shelf: Shelf) -> ServingView<'_> {
        ServingView {
            tenants: &self.tenants,
            mailbox: self.rings[&ring].directory.mailbox(),
            shelf,
        }
    }
    #[cfg(test)]
    fn visible_boxes(&self, ring: RingKey, shelf: Shelf) -> BTreeMap<NodeId, &VerifiedBox> {
        self.serving_view(ring, shelf).visible_boxes()
    }
    fn withhold_merge(
        &mut self,
        shelf: Shelf,
        ids: &[[u8; 32]],
        entropy: &mut dyn Entropy,
    ) -> Result<(), StepError> {
        if !self.config.levers.withhold {
            return Ok(());
        }
        let mut selected = Vec::new();
        for id in ids {
            let mut choice = [0; 1];
            entropy.fill(&mut choice).map_err(StepError::Entropy)?;
            if choice[0] & 1 != 0 {
                selected.push(*id);
            }
        }
        self.withhold_tenant_boxes(shelf, &selected);
        Ok(())
    }

    fn withhold_tenant_boxes(&mut self, shelf: Shelf, ids: &[NodeId]) {
        if let Some(tenant) = self.tenants.get_mut(&shelf) {
            let mut hidden = Vec::new();
            tenant.withhold_with_owners(ids, |owner| hidden.push(owner));
            self.tenant_serving_deltas(hidden);
        }
    }

    fn release_serving_withhold(&mut self) {
        let mut shown = Vec::new();
        for tenant in self.tenants.values_mut() {
            tenant.release_with_owners(|owner| shown.push(owner));
        }
        self.tenant_serving_deltas(shown);
    }
    fn registration_ladders(&self) -> Result<BTreeSet<Ladder>, StepError> {
        let mut ladders = BTreeSet::new();
        let mut hold = |write: Shelf| -> Result<(), StepError> {
            ladders.extend(
                self.registration_rungs(write)?
                    .into_iter()
                    .map(|shelf| (shelf, write.depth())),
            );
            Ok(())
        };
        for conv in self.state.conversations.values() {
            let knowledge = &conv.knowledge;
            for row in &knowledge.writers {
                for epoch in knowledge.clock.held_epochs(self.current_wall()) {
                    hold(
                        stream_shelf(
                            &knowledge.secret,
                            &row.stream_index,
                            epoch,
                            self.kcontrol.read_depth() + 1,
                        )
                        .map_err(|_| StepError::InvalidInput)?,
                    )?;
                }
            }
        }
        for record in &self.state.census.records {
            hold(record.boxed.placement())?;
        }
        for (_, boxed, _) in &self.state.held {
            hold(boxed.placement())?;
        }
        // A floor tenant declares the write rung readers use to infer its
        // held rung. It does not claim either child shelf without custody.
        ladders.extend(
            self.distribution_centre_shelves()
                .map(|shelf| (shelf, shelf.depth() + 1)),
        );
        Ok(ladders)
    }

    fn registration_discovery(
        &mut self,
        key: RingKey,
        ladder: Ladder,
    ) -> &mut RegistrationDiscovery {
        self.registration_lookups
            .entry((key, ladder))
            .or_insert_with(|| RegistrationDiscovery {
                walk: NamedLookup::new(ladder.0.key(), self.rings[&key].ring.book().contacts()),
                excluded: HashSet::new(),
                referrals: HashSet::new(),
            })
    }

    fn retain_registration_ladders(&mut self, ladders: &BTreeSet<Ladder>) {
        self.registration_lookups
            .retain(|(_, ladder), _| ladders.contains(ladder));
        self.registrations.retain_ladders(ladders);
        self.prune_registration_owners();
    }

    fn prune_registration_owners(&mut self) {
        self.prune_directory_owners();
        self.attempts.retain(|token, attempt| {
            !matches!(attempt.purpose, Pending::Register) || self.registrations.has_attempt(*token)
        });
        self.deadlines.retain(|token, task| {
            if matches!(task, Task::Registrations(_)) && !self.registrations.has_initial(*token) {
                self.registration_cancellations.push(*token);
                false
            } else {
                true
            }
        });
        let mut empty = Vec::new();
        for (key, resolution) in &mut self.contact_resolutions {
            resolution.consumers.retain(|consumer| {
                !matches!(consumer, ResolutionConsumer::Registration(ladder)
                if !self.registration_lookups.contains_key(&(key.0.ring, *ladder)))
            });
            if resolution.consumers.is_empty() {
                empty.push(*key);
            }
        }
        for key in empty {
            self.retire_contact_resolution(key);
        }
    }

    fn advance_registrations(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let mut effects = self.refill_directory(entropy)?;
        let mut destinations: Vec<_> = self
            .registration_lookups
            .keys()
            .filter(|(ring, _)| *ring == key)
            .map(|(_, ladder)| *ladder)
            .collect();
        destinations.sort_unstable();
        let own = self.rings[&key].ring.peer();
        let context = self.rings[&key].ring.context();
        for ladder @ (shelf, _) in destinations {
            effects.extend(self.advance_directory(
                context,
                DirectoryConsumer::Registration(ladder),
                entropy,
            )?);
            let work = &self.registration_lookups[&(key, ladder)];
            let settled = work.walk.lookup.settled() && work.referrals.is_empty();
            if settled {
                let work = &self.rings[&key];
                let context = work.ring.context();
                let epoch = work.ring.epoch();
                let discovery = self
                    .registration_lookups
                    .remove(&(key, ladder))
                    .expect("settled lookup");
                let mut peers = discovery.walk.lookup.members().to_vec();
                peers.push(own);
                let seats = seat_members(&shelf.key(), &peers, v0::N_IDX);
                let members = seats.iter().filter_map(|seat| {
                    let peer = stripe_member(seat, &own.id)?;
                    Some((peer, discovery.walk.namer(peer, own)))
                });
                self.registrations
                    .select_current(context, epoch, ladder, members);
                self.prune_registration_owners();
            }
        }
        effects.extend(self.refill_directory(entropy)?);
        let work = &self.rings[&key];
        if work.ring.phase() == RingPhase::Ready
            || !self
                .registration_lookups
                .keys()
                .any(|(ring, _)| *ring == key)
        {
            let context = work.ring.context();
            for ladder in self.registrations.unscheduled(context) {
                let at = WallTime(
                    self.current_wall()
                        .0
                        .saturating_add(jitter(entropy, v0::REGISTRATION_JITTER_SECS)?),
                );
                let deadline = self.arm_at(
                    DeadlineScope::Ring(context),
                    DeadlineAt::Calendar(at),
                    Task::Registrations(key),
                )?;
                self.registrations
                    .arm_initial(context, ladder, deadline.token);
                effects.push(Effect::ArmDeadline(deadline));
            }
        }
        effects.extend(self.finish_registration_schedule(key, entropy)?);
        Ok(effects)
    }
    fn send_registration_jobs(
        &mut self,
        key: RingKey,
        initial: Option<DeadlineToken>,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let work = &self.rings[&key];
        if work.ring.phase() != RingPhase::Ready {
            return Ok(Vec::new());
        }
        let jobs = self.registrations.eligible(work.ring.context(), initial);
        let context = work.ring.context();
        let mut effects = Vec::new();
        for (job, namer) in jobs {
            let route = self
                .route_for(
                    context,
                    job.member.id,
                    Some(Route {
                        namer,
                        ..Route::direct(job.member)
                    }),
                )
                .expect("scheduled registration route");
            let effect = self.send_request(
                key,
                route,
                Verb::Register {
                    shelf: job.shelf.placement(),
                    write_depth: job.write_depth,
                    epoch: job.epoch,
                },
                Pending::Register,
                entropy,
            )?;
            let Effect::Send(envelope) = &effect else {
                unreachable!()
            };
            self.registrations
                .begin_scheduled(job, initial, envelope.metadata.request);
            effects.push(effect);
        }
        Ok(effects)
    }

    fn registration_failed(
        &mut self,
        token: RequestToken,
        closer: Option<Vec<NodeId>>,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let Some(job) = self.registrations.observe_result(token, false) else {
            return Ok(Vec::new());
        };
        let key = token.context.ring;
        let ladder = (job.shelf, job.write_depth);
        if closer.is_none() {
            let work = self.registration_discovery(key, ladder);
            work.excluded.insert(job.member);
            work.walk.forget_peer(job.member);
            self.prune_directory_owners();
        }
        let own = self.rings[&key].ring.peer();
        let contacts = self.rings[&key].ring.book().contacts();
        let work = self.registration_discovery(key, ladder);
        let mut points = Vec::new();
        for target in closer
            .into_iter()
            .flatten()
            .filter(|target| *target != own.id)
        {
            if let Some(contact) = contacts
                .iter()
                .find(|contact| contact.peer.id == target && !work.excluded.contains(&contact.peer))
            {
                work.walk.add_contact(*contact);
            } else if work.referrals.insert(target) {
                points.push(target);
            }
        }
        let mut effects = Vec::new();
        for target in points {
            effects.extend(self.resolve_contact(
                (token.context, target),
                ResolutionConsumer::Registration(ladder),
                entropy,
            )?);
        }
        effects.extend(self.advance_registrations(key, entropy)?);
        Ok(effects)
    }

    fn finish_registration_referral(
        &mut self,
        (context, target): (GenerationContext, NodeId),
        ladder: Ladder,
        contact: Option<Contact>,
    ) {
        if let Some(work) = self.registration_lookups.get_mut(&(context.ring, ladder))
            && work.referrals.remove(&target)
            && let Some(contact) = contact.filter(|contact| !work.excluded.contains(&contact.peer))
        {
            work.walk.add_contact(contact);
        }
    }
    fn outbox_entry_is_current(&self, entry: &crate::author::CommittedEntry) -> bool {
        let now = self.current_wall();
        !self.placed_outbox.contains(&entry.transaction)
            && self.state.outbox_expiry(entry, now) > now
    }

    fn write_gate_open(&self, shelf: Shelf) -> bool {
        self.write_gate(shelf).is_some()
    }

    fn write_gate(&self, shelf: Shelf) -> Option<PullId> {
        self.pulls.iter().find_map(|(&id, discovery)| {
            (discovery.pull.writes_released() && discovery.pull.shelf == shelf).then_some(id)
        })
    }

    fn reconcile_outbox(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<(Effects, BTreeSet<Shelf>), StepError> {
        if !self.online
            || self.state.airplane
            || !self
                .rings
                .values()
                .any(|work| work.ring.phase() == RingPhase::Ready)
        {
            return Ok((Vec::new(), BTreeSet::new()));
        }
        self.collect_ready_acceptances();
        let mut effects = Vec::new();
        let mut custody = BTreeSet::new();
        let mut entries = Vec::new();
        for entry in self
            .state
            .outbox
            .iter()
            .filter(|entry| self.outbox_entry_is_current(entry))
        {
            let shelf = covering_read_shelf(entry.boxed.placement())?;
            if self.write_gate_open(shelf) {
                entries.push((shelf, entry.clone()));
            }
        }
        for (shelf, entry) in entries {
            let placement = entry.boxed.placement();
            let holding = self.holding(&entry.boxed);
            let result = self.merge_tenant(shelf, vec![holding.clone()], entry.received);
            if result.new_boxes > 0 {
                self.place_held_box((shelf, entry.boxed.clone(), entry.received));
                self.withhold_merge(shelf, &[entry.boxed.id()], entropy)?;
                effects.extend(entry.content_members().map(|(position, entry_id)| {
                    Self::emit(
                        NodeEvent::ContentPlaced {
                            conv_id: entry.conv_id,
                            entry_id,
                            blob_id: entry.boxed.id(),
                            position,
                        },
                        None,
                    )
                }));
                effects.extend(self.cascade_merge(shelf, result.new_boxes, true, entropy)?);
            }
            if self.tenants[&shelf].primary_is(&holding) {
                self.placed_outbox.insert(entry.transaction);
                custody.insert(placement);
            }
        }
        let records: Vec<_> = self
            .state
            .census
            .records
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                !record.released
                    && record
                        .read_shelf()
                        .is_some_and(|shelf| self.write_gate_open(shelf))
            })
            .map(|(index, record)| (index, record.clone()))
            .collect();
        for (index, record) in records {
            let shelf = record.read_shelf().ok_or(StepError::InvalidInput)?;
            let placement = record.boxed.placement();
            if self
                .tenants
                .values()
                .any(|tenant| tenant.holds_exact(&record.boxed))
            {
                self.state.census.records[index].released = true;
                custody.insert(placement);
                continue;
            }
            let result = self.merge_tenant(shelf, vec![record.boxed.clone()], record.received);
            if result.new_boxes > 0 {
                let id = record.boxed.id();
                self.place_held_box((shelf, record.boxed, record.received));
                self.state.census.records[index].released = true;
                custody.insert(placement);
                self.withhold_merge(shelf, &[id], entropy)?;
                effects.extend(self.cascade_merge(shelf, result.new_boxes, true, entropy)?);
            }
        }
        Ok((effects, custody))
    }
    fn schedule_census(&mut self, entropy: &mut dyn Entropy) -> Result<Effects, StepError> {
        let cohort = Self::network_epoch(self.last_clock);
        if !self.online
            || self.state.airplane
            || self.state.census.memory.blocks_post(cohort)
            || self
                .deadlines
                .values()
                .any(|task| matches!(task,Task::Census(epoch) if *epoch==cohort))
        {
            return Ok(Vec::new());
        }
        let Some(moment) = heartbeat_moment(self.current_wall(), cohort, entropy)? else {
            return Ok(Vec::new());
        };
        Ok(vec![self.arm(
            DeadlineScope::Node,
            moment,
            Task::Census(cohort),
        )?])
    }
    fn commit_census(
        &mut self,
        cohort: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if cohort != Self::network_epoch(self.last_clock)
            || self.state.census.memory.blocks_post(cohort)
            || !self
                .rings
                .values()
                .any(|work| work.ring.phase() == RingPhase::Ready)
        {
            return Ok(Vec::new());
        }
        // The chosen moment is strictly inside the cohort; a delayed stale
        // deadline never posts into a newer edition or at a boundary.
        let span = v0::NETWORK_EPOCH_HOURS * 3600;
        if self.current_wall().0 == Duration::from_secs(cohort * span) {
            return self.schedule_census(entropy);
        }
        let read_depth = if self.state.census.latest().is_some() {
            self.kcontrol.read_depth()
        } else {
            self.kcontrol.minimum_depth()
        };
        let boxed =
            make_heartbeat(cohort, read_depth + 1, entropy).map_err(|_| StepError::InvalidInput)?;
        let read_shelf = covering_read_shelf(boxed.placement())?;
        self.hold_census_record(HeartbeatRecord {
            cohort,
            boxed,
            received: self.current_wall(),
            released: false,
        });
        self.state.census.memory.record_committed(cohort);
        self.persist(AfterDurable::CensusCommitted(read_shelf))
    }
    fn cascade_merge(
        &mut self,
        shelf: Shelf,
        new_boxes: usize,
        writer: bool,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if new_boxes == 0 {
            return Ok(Vec::new());
        }
        let rings: Vec<_> = self
            .rings
            .iter()
            .filter(|(_, work)| work.ring.phase() == RingPhase::Ready)
            .map(|(key, work)| (*key, work.ring.peer().id))
            .collect();
        let mut effects = Vec::new();
        for (key, own) in rings {
            let held = shelf_ring_key(key, shelf);
            let mut listing = self.listings.get(&held).cloned().unwrap_or_default();
            shuffle(&mut listing, entropy)?;
            if self.cascades.contains_key(&held) {
                let fingerprint = self.wake_fingerprint(key, shelf)?;
                let wake = self.cascades.get_mut(&held).expect("live cascade");
                wake.fingerprint = fingerprint;
                wake.cascade.coalesce(&listing, writer);
            } else if let Some(cascade) = Cascade::on_merge(new_boxes, own, shelf, &listing, writer)
            {
                let fingerprint = self.wake_fingerprint(key, shelf)?;
                effects.extend(self.send_wake_batch(key, shelf, cascade, fingerprint, entropy)?);
            }
        }
        Ok(effects)
    }
    fn send_wake_batch(
        &mut self,
        key: RingKey,
        shelf: Shelf,
        mut cascade: Cascade,
        fingerprint: Fingerprint,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let mut effects = Vec::new();
        let Some(context) = self
            .context_for(key)
            .filter(|_| self.rings[&key].ring.phase() == RingPhase::Ready)
        else {
            return Ok(effects);
        };
        for target in cascade.schedule_wake_batch() {
            let intent = WakeIntent {
                held: shelf,
                recipient: target.shelf,
                fingerprint,
            };
            let resolution = (context, target.id);
            if let Some(route) = self
                .route_for(context, target.id, None)
                .filter(|_| !self.contact_resolutions.contains_key(&resolution))
            {
                effects.extend(self.dial_wake(context, intent, route, entropy)?);
            } else {
                effects.extend(self.resolve_contact(
                    resolution,
                    ResolutionConsumer::Wake(intent),
                    entropy,
                )?);
            }
        }
        if cascade.pending() {
            let delay = Duration::from_secs(v0::WAKE_JITTER_MIN_SECS).saturating_add(jitter(
                entropy,
                v0::WAKE_JITTER_MAX_SECS - v0::WAKE_JITTER_MIN_SECS,
            )?);
            let effect = self.arm(
                DeadlineScope::Ring(context),
                WallTime(self.current_wall().0.saturating_add(delay)),
                Task::Wake(key, shelf),
            )?;
            let Effect::ArmDeadline(deadline) = &effect else {
                unreachable!("arm returns a deadline");
            };
            self.cascades.insert(
                shelf_ring_key(key, shelf),
                ScheduledWake {
                    cascade,
                    fingerprint,
                    deadline: deadline.token,
                },
            );
            effects.push(effect);
        }
        Ok(effects)
    }

    fn dial_wake(
        &mut self,
        context: GenerationContext,
        intent: WakeIntent,
        route: Route,
        entropy: &mut dyn Entropy,
    ) -> Result<Option<Effect>, StepError> {
        if !self
            .rings
            .get(&context.ring)
            .is_some_and(|work| work.ring.accepts(context) && work.ring.phase() == RingPhase::Ready)
        {
            return Ok(None);
        };
        if !self.tenants.contains_key(&intent.held) {
            return Ok(None);
        }
        self.send_request(
            context.ring,
            route,
            Verb::Wake {
                shelf: intent.recipient.placement(),
                fingerprint: intent.fingerprint,
            },
            Pending::Wake { intent },
            entropy,
        )
        .map(Some)
    }

    fn send_resolved_contacts(
        &mut self,
        key: (GenerationContext, NodeId),
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let resolution = self
            .contact_resolutions
            .get_mut(&key)
            .expect("live resolution");
        let Some(contact) = resolution.resolved else {
            return Ok(Vec::new());
        };
        let mut wakes = Vec::new();
        let mut recoveries = Vec::new();
        let mut registrations = Vec::new();
        resolution.consumers.retain(|consumer| match consumer {
            ResolutionConsumer::Reader(_) => true,
            ResolutionConsumer::Wake(intent) => {
                wakes.push(*intent);
                false
            }
            ResolutionConsumer::Recover(token) => {
                recoveries.push(*token);
                false
            }
            ResolutionConsumer::Registration(ladder) => {
                registrations.push(*ladder);
                false
            }
        });
        if resolution.consumers.is_empty() {
            self.retire_contact_resolution(key);
        }
        let own = self.rings[&key.0.ring].ring.peer();
        let route = Route::from_contact(contact, own);
        let mut effects = Vec::new();
        for intent in wakes {
            effects.extend(self.dial_wake(key.0, intent, route, entropy)?);
        }
        for token in recoveries {
            if let Some(attempt) = self
                .attempts
                .get_mut(&token)
                .filter(|attempt| attempt.resolving)
            {
                attempt.resolving = false;
                let previous = attempt.route.peer;
                attempt.replace_route(route);
                match &mut attempt.purpose {
                    Pending::Reader => {
                        for id in self.asks.consumers(token) {
                            if let Some(work) = self.pulls.get_mut(&id) {
                                work.walk.replace_idle_route(previous, route.contact());
                            }
                        }
                    }
                    Pending::CopyFind(copy, shelf) => {
                        if let Some(walk) = self
                            .copy_work
                            .get_mut(copy)
                            .and_then(|work| work.lookups.get_mut(shelf))
                        {
                            walk.replace_pending_route(route.contact());
                        }
                    }
                    Pending::Directory(flight) => {
                        for subscriber in &mut flight.active {
                            subscriber.route = route;
                            match subscriber.consumer {
                                DirectoryConsumer::Reader(id) => {
                                    if let Some(work) = self.pulls.get_mut(&id) {
                                        work.walk.replace_pending_route(route.contact());
                                    }
                                }
                                DirectoryConsumer::Registration(ladder) => {
                                    if let Some(work) =
                                        self.registration_lookups.get_mut(&(key.0.ring, ladder))
                                    {
                                        work.walk.replace_pending_route(route.contact());
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
                effects.push(attempt.send_current_round()?);
            }
        }
        if !registrations.is_empty() {
            for ladder in registrations {
                self.finish_registration_referral(key, ladder, Some(contact));
            }
            effects.extend(self.advance_registrations(key.0.ring, entropy)?);
        }
        Ok(effects)
    }

    fn retire_unheld_wakes(&mut self) {
        let held = &self.tenants;
        self.attempts.retain(|_, attempt| {
            !matches!(attempt.purpose, Pending::Wake { intent, .. } if !held.contains_key(&intent.held))
        });
        let mut empty = Vec::new();
        for (key, resolution) in &mut self.contact_resolutions {
            resolution.consumers.retain(|consumer| match consumer {
                ResolutionConsumer::Wake(intent) => held.contains_key(&intent.held),
                ResolutionConsumer::Recover(token) => self.attempts.contains_key(token),
                ResolutionConsumer::Reader(_) | ResolutionConsumer::Registration(_) => true,
            });
            if resolution.consumers.is_empty() {
                empty.push(*key);
            }
        }
        for key in empty {
            self.retire_contact_resolution(key);
        }
    }

    fn advance_wake_group(
        &mut self,
        key: RingKey,
        shelf: Shelf,
        token: DeadlineToken,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let held = shelf_ring_key(key, shelf);
        if self
            .cascades
            .get(&held)
            .is_none_or(|wake| wake.deadline != token)
        {
            return Ok(Vec::new());
        }
        let wake = self.cascades.remove(&held).expect("exact deadline owner");
        if !self.tenants.contains_key(&shelf) {
            return Ok(Vec::new());
        }
        self.send_wake_batch(key, shelf, wake.cascade, wake.fingerprint, entropy)
    }
    fn serve_get(
        &mut self,
        metadata: NetworkMetadata,
        shelf: Shelf,
        recognition: Recognition,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let ring = metadata.request.context.ring;
        let work = self.rings.get_mut(&ring).expect("request ring");
        let effects = GetSelection {
            metadata,
            recognition,
            now: self.last_clock.monotonic,
            committed: false,
        }
        .select(
            ServingView {
                tenants: &self.tenants,
                mailbox: work.directory.mailbox(),
                shelf,
            },
            work.histories.entry(shelf).or_default(),
            &mut self.recognition,
            &mut self.archive_history,
            entropy,
            read,
        )?;
        if effects.is_empty() && metadata.origin == metadata.recipient {
            // A local interrupted sweep closes its existing reader; the
            // remote case leaves the exact mover give-up with its requester.
            self.attempts.remove(&metadata.request);
            self.close_failed_reader(metadata.request);
            let mut effects = self.advance_pulls(entropy)?;
            effects.extend(self.advance_copies(ring, entropy)?);
            return Ok(effects);
        }
        Ok(effects)
    }

    /// Enable the driver-only cut after restore. Core-only users do not
    /// duplicate archive membership and still use the same GET selection.
    #[doc(hidden)]
    pub fn enable_committed_serving(&mut self) {
        self.committed_serving = Some(CommittedServing::default());
        self.capture_committed_serving();
    }

    fn capture_committed_serving(&mut self) {
        let epoch = Self::network_epoch(self.last_clock);
        if let Some(cut) = self.committed_serving.as_mut() {
            cut.epoch = epoch;
            cut.tenants = Arc::clone(&self.tenants.0);
            cut.rings.clear();
            if self.online && !self.state.airplane {
                cut.rings.extend(self.rings.iter().map(|(&key, work)| {
                    (
                        key,
                        CommittedServingRing {
                            peer: work.ring.peer(),
                            context: work.ring.context(),
                            ready: work.ring.phase() == RingPhase::Ready,
                            mailbox: Arc::clone(work.directory.mailbox()),
                        },
                    )
                }));
            }
        }
    }

    /// Preflight a possibly fast-served ingress before taking its FIFO charge.
    #[doc(hidden)]
    pub fn can_serve_committed_get(&self, metadata: NetworkMetadata, clock: ClockSample) -> bool {
        let ring = metadata.request.context.ring;
        let Some(cut) = self.committed_serving.as_ref() else {
            return false;
        };
        let Some(owner) = cut.rings.get(&ring) else {
            return false;
        };
        self.pending.is_some()
            && Self::network_epoch(clock) == cut.epoch
            && self.context_for(ring) == Some(owner.context)
            && metadata.request.context == owner.context
            && metadata.origin_validation == OriginValidation::ReturnRoutable
            && metadata.reverse_path.is_some()
            && metadata.origin != owner.peer
            && (metadata.recipient.id == [0; 32] || metadata.recipient.id == owner.peer.id)
            && !self.attempts.contains_key(&metadata.request)
    }

    /// Serve only an adapter-admitted remote GET from the committed inventory.
    /// The existing GET owner still runs recognition and encodes the reply.
    /// This does not step live core or observe the contact speculatively.
    #[doc(hidden)]
    pub fn serve_committed_get(
        &mut self,
        envelope: &NetworkEnvelope,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Option<Effects>, StepError> {
        let mut metadata = envelope.metadata;
        let ring = metadata.request.context.ring;
        let Some(cut) = self.committed_serving.as_ref() else {
            return Ok(None);
        };
        let Some(owner) = cut.rings.get(&ring) else {
            return Ok(None);
        };
        if !self.can_serve_committed_get(metadata, clock) {
            return Ok(None);
        }
        let Ok(Verb::Get { shelf, recognition }) =
            airgraph_wire::schema::decode_verb(envelope.body.as_slice())
        else {
            return Ok(None);
        };
        metadata.recipient = owner.peer;
        if !owner.ready {
            return Ok(Some(vec![Self::make_reply(
                metadata,
                Response::Refused { closer: Vec::new() },
            )?]));
        }
        let shelf = Shelf::from_placement(shelf);
        let work = self.rings.get_mut(&ring).expect("matching live context");
        let effects = GetSelection {
            metadata,
            recognition,
            now: clock.monotonic,
            committed: true,
        }
        .select(
            ServingView {
                tenants: &cut.tenants,
                mailbox: &owner.mailbox,
                shelf,
            },
            work.histories.entry(shelf).or_default(),
            &mut self.recognition,
            &mut self.archive_history,
            entropy,
            read,
        )?;
        Ok(Some(effects))
    }
}

impl GetSelection {
    fn select(
        self,
        view: ServingView<'_>,
        history: &mut RingHistory,
        recognitions: &mut HashMap<RecognitionKey, LiveRecognition>,
        archive_history: &mut ArchiveHistory,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let Self {
            metadata,
            recognition,
            now,
            committed,
        } = self;
        let ring = metadata.request.context.ring;
        let shelf = view.shelf;
        let key = (metadata.request, metadata.origin, shelf);
        let token = metadata.request.id.0;
        if let Some(live) = recognitions.get(&key) {
            if now >= live.expires {
                recognitions.remove(&key);
            } else if live.sweep.is_some() {
                // Only the recognized same-ask repeat can take the existing cut.
                if matches!(&recognition, Recognition::Bloom { bloom, .. } if live.challenge.accepts_bloom(bloom))
                {
                    let live = recognitions.remove(&key).expect("matching sweep owner");
                    return Self::sweep(recognitions, key, live, metadata, view, read);
                }
                return Ok(vec![Node::make_reply(
                    metadata,
                    Response::Refused { closer: Vec::new() },
                )?]);
            }
        }
        let archive = archive_history.for_observer(ring, shelf, &history.sets);
        // Speculative changes may already have invalidated the live current
        // memo. Remember the observed IDs but don't replace that live memo.
        let cut = if committed {
            let old = history.current.take();
            let observed = history.observe_serving(archive, || view.ids()).clone();
            history.current = old;
            observed
        } else {
            history.observe_serving(archive, || view.ids()).clone()
        };
        let snapshot = cut.fingerprint;

        let mut fresh_challenge = RecognitionChallenge::new(token);
        let live = recognitions.get_mut(&key);
        if let Recognition::Bloom { bloom, .. } = &recognition
            && bloom.has_high_false_positive_risk()
        {
            // Validate before taking the challenge. The finite cursor, not a
            // discarded ordinary Bloom selection, owns the exact progress.
            if let Some(live) = live
                && live
                    .challenge
                    .validate_bloom(token, cut.ids.len(), bloom)
                    .is_ok()
            {
                let mut ids = cut.ids.to_vec();
                #[cfg(test)]
                crate::tenant::get_serving_work::record(|work| work.shuffled_ids += ids.len());
                shuffle(&mut ids, entropy)?;
                archive_history.order_for_sweep(ring, shelf, &mut ids);
                live.sweep = Some(ServingSweep {
                    snapshot,
                    cursor: InventoryCursor::from_shuffled_ids(ids),
                });
                let live = recognitions.remove(&key).expect("validated sweep owner");
                return Self::sweep(recognitions, key, live, metadata, view, read);
            }
            return Ok(vec![Node::make_reply(
                metadata,
                Response::Refused { closer: Vec::new() },
            )?]);
        }
        let selection = live.map_or(&fresh_challenge, |live| &live.challenge).basis(
            token,
            &recognition,
            cut.ids.len(),
            snapshot,
            |fp| history.sets.matching(archive, *fp).map(KnownIds::Sorted),
        );
        let response = match selection {
            Ok(SelectionBasis::Challenge(previous)) => {
                let salt = if let Some(salt) = previous {
                    salt
                } else {
                    if recognitions.len() >= v0::MAX_SESSIONS * v0::MAX_SESSION_MESSAGES {
                        return Ok(vec![Node::make_reply(
                            metadata,
                            Response::Refused { closer: Vec::new() },
                        )?]);
                    }
                    let mut salt = [0; v0::BLOOM_SALT_BYTES];
                    entropy.fill(&mut salt).map_err(StepError::Entropy)?;
                    fresh_challenge.issue_salt(salt);
                    recognitions.insert(
                        key,
                        LiveRecognition {
                            expires: MonotonicTime(
                                now.0
                                    .saturating_add(Duration::from_secs(v0::REQUEST_LIFETIME_SECS)),
                            ),
                            challenge: fresh_challenge,
                            sweep: None,
                        },
                    );
                    salt
                };
                Response::RecognitionChallenge { salt }
            }
            Ok(SelectionBasis::Matching) => Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot,
                boxes: Vec::new(),
            }),
            Ok(SelectionBasis::Difference(known)) => Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot,
                boxes: sample_serving_difference(&cut.ids, known, entropy)?
                    .iter()
                    .filter_map(|id| view.member(id).and_then(|boxed| boxed.read_body(read)))
                    .collect(),
            }),
            _ => Response::Refused { closer: Vec::new() },
        };
        let terminal = matches!(response, Response::Data(_));
        let send = Node::make_reply(metadata, response)?;
        if terminal {
            recognitions.remove(&key);
        }
        Ok(vec![send])
    }

    fn sweep(
        recognitions: &mut HashMap<RecognitionKey, LiveRecognition>,
        key: RecognitionKey,
        mut live: LiveRecognition,
        metadata: NetworkMetadata,
        view: ServingView<'_>,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let sweep = live.sweep.as_mut().expect("negotiated sweep");
        let Some(boxes) = sweep.read_batch(view, read) else {
            // A live descriptor with no verified body interrupts this ask.
            // No successful DATA (including an empty one) or new wire refusal.
            // A remote requester still owns its ordinary mover give-up.
            return Ok(Vec::new());
        };
        let more = !boxes.is_empty();
        let send = Node::make_reply(
            metadata,
            Response::Data(Verb::Data {
                shelf: key.2.placement(),
                snapshot: sweep.snapshot,
                boxes,
            }),
        )?;
        if more {
            recognitions.insert(key, live);
        }
        Ok(vec![send])
    }
}

impl Node {
    #[cfg(any(test, feature = "test-network-ownership"))]
    #[doc(hidden)]
    pub fn network_ownership_for_test(&self) -> NetworkOwnership {
        let durable_attempt = self.pending.as_ref().and_then(|(_, work)| match work {
            AfterDurable::ReaderData(page) => Some(&page.attempt),
            _ => None,
        });
        let mut attempts = BTreeMap::new();
        for attempt in self.attempts.values().chain(durable_attempt) {
            let kind = match attempt.verb {
                Verb::Get { .. } => "GET",
                Verb::Data { .. } => "DATA",
                Verb::Deposit { .. } => "DEPOSIT",
                Verb::Register { .. } => "REGISTER",
                Verb::Index { .. } => "INDEX",
                Verb::Wake { .. } => "WAKE",
                Verb::FindNode { .. } => "FIND_NODE",
                Verb::Ping => "PING",
                Verb::Forward { .. } => "FORWARD",
            };
            *attempts.entry(kind).or_default() += 1;
        }
        NetworkOwnership {
            attempts,
            foreground_asks: self.asks.foreground(),
            directory_flights: self.directory_flights.len(),
        }
    }

    #[cfg(feature = "test-network-ownership")]
    #[doc(hidden)]
    pub fn issue_index_reach_for_test(
        &mut self,
        ring: RingKey,
        target: Peer,
        carrier: Peer,
        seed: Peer,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let work = &self.rings[&ring];
        assert_eq!(work.ring.phase(), RingPhase::Ready);
        let context = work.ring.context();
        let epoch = work.ring.epoch();
        let own = work.ring.peer();
        let shelf = Shelf::cut(4, [0; 32]).unwrap();
        let id = PullId(self.next_pull);
        self.next_pull += 1;
        self.tenants.insert(
            shelf,
            Tenant::new(shelf, Self::ttl(), self.config.tenant_capacity),
        );
        let mut pull = Pull::new(id, context, shelf, epoch, self.config.levers, vec![]);
        pull.discover_members(&[target.id], true);
        pull.index_issued(own.id);
        self.pulls
            .insert(id, Discovery::new(Lookup::new(shelf.key(), vec![]), pull));
        self.observe_book_contact(context, RouteEvidence::Named(target, carrier));
        let effects = self.advance_pulls(entropy)?;
        self.observe_book_contact(context, RouteEvidence::Exchange(seed, NetworkPath::Direct));
        Ok(effects)
    }

    fn network_input(
        &mut self,
        envelope: NetworkEnvelope,
        forward_round: Option<ForwardRound>,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let metadata = envelope.metadata;
        let key = metadata.request.context.ring;
        if !self.online
            || self.state.airplane
            || self
                .rings
                .get(&key)
                .is_none_or(|work| !work.ring.accepts(metadata.request.context))
        {
            return Ok(Vec::new());
        }
        if metadata.origin_validation != OriginValidation::ReturnRoutable {
            return Ok(Vec::new());
        }
        if let Some(attempt) = self.attempts.get(&metadata.request) {
            if let Some(round) = forward_round
                && let Ok(verb) = airgraph_wire::schema::decode_verb(envelope.body.as_slice())
                && attempt.is_relay_predecessor(metadata, &verb, round)
            {
                return self.dispatch_request(metadata, verb, Some(round), true, entropy, read);
            }
            if !attempt.accepts_reply_ingress(metadata) {
                return Ok(Vec::new());
            }
            if let Ok(response) = Response::decode(envelope.body.as_slice()) {
                if attempt.can_use_reply(&response) {
                    if matches!(attempt.purpose, Pending::Forward { .. }) {
                        return self.relay_response(metadata, response, envelope.body, entropy);
                    }
                    return self.network_response(metadata, response, entropy, read);
                }
                if !attempt.is_current_reply_route(metadata) {
                    return Ok(Vec::new());
                }
                return self.completion(
                    NetworkCompletion {
                        metadata: attempt.completion_metadata(),
                        outcome: NetworkOutcome::GaveUp,
                    },
                    entropy,
                );
            }
            // Self-owned INDEX/GET still use the same request/reply machinery,
            // but are a local loop, not a second remote authority.
            if metadata.origin != metadata.recipient {
                return Err(StepError::InvalidInput);
            }
            if metadata.origin != attempt.metadata.origin {
                return Ok(Vec::new());
            }
            // Keep the exact peer pair of an already queued loopback even if
            // the ring adopted its first observed pointer while it waited.
            let verb = airgraph_wire::schema::decode_verb(envelope.body.as_slice())
                .map_err(|_| StepError::InvalidInput)?;
            return self.dispatch_request(metadata, verb, forward_round, false, entropy, read);
        }
        let body = envelope.body.as_slice();
        let verb = match airgraph_wire::schema::decode_verb(body) {
            Ok(verb) => verb,
            // A response with no live owner cannot affect policy. Working v0
            // requests and responses have disjoint shapes.
            Err(_) if Response::decode(body).is_ok() => return Ok(Vec::new()),
            Err(_) => return Err(StepError::InvalidInput),
        };
        let own = self.peer_for(key).ok_or(StepError::InvalidInput)?;
        if metadata.recipient.id != [0; 32] && metadata.recipient.id != own.id {
            return Ok(Vec::new());
        }
        let metadata = NetworkMetadata {
            recipient: own,
            ..metadata
        };
        self.dispatch_request(metadata, verb, forward_round, false, entropy, read)
    }
    fn admit_deposit_batch(
        &mut self,
        key: RingKey,
        depositor: [u8; 32],
        shelf: Shelf,
        epoch: u64,
        boxes: Vec<Vec<u8>>,
    ) -> Result<(Option<Response>, bool), StepError> {
        let book = self.rings[&key]
            .ring
            .book()
            .nearest(&shelf.key(), usize::MAX);
        let mut response = None;
        let mut changed = false;
        for bytes in boxes {
            let Ok(boxed) = VerifiedBox::verify(bytes, shelf) else {
                continue;
            };
            let holding = self.holding(&boxed);
            let result = self.admit_serving_deposit(key, shelf, epoch, holding.clone(), &book);
            match result {
                Admission::Accepted => {
                    changed = true;
                    if self.new_archive_boxes.is_some() {
                        let durable_box = self.rings[&key]
                            .directory
                            .held_deposits(shelf)
                            .into_iter()
                            .find(|held| held.id() == boxed.id())
                            .expect("admitted deposit")
                            .clone();
                        self.state
                            .deposit_uploads
                            .push(crate::recovery::ArchivedDeposit {
                                ring: key,
                                shelf,
                                boxed: if durable_box == holding {
                                    boxed
                                } else {
                                    durable_box
                                },
                                epoch,
                            });
                    }
                    if !self.disk_deposit_admission {
                        activity::received(&mut self.activity, shelf, &holding);
                        self.begin_ancestor_copies(key, depositor, shelf, epoch, holding)?;
                    }
                    response.get_or_insert(Response::Accepted);
                }
                Admission::Duplicate => {
                    response.get_or_insert(Response::Accepted);
                }
                // Proximity depends on the shared shelf and book, not the box.
                Admission::Refused(closer) => response = Some(Response::Refused { closer }),
                _ => {}
            }
        }
        Ok((response, changed))
    }

    fn admit_serving_deposit(
        &mut self,
        key: RingKey,
        shelf: Shelf,
        epoch: u64,
        boxed: VerifiedBox,
        book: &[Peer],
    ) -> Admission {
        let id = boxed.id();
        let work = self.rings.get_mut(&key).expect("ring");
        let admission = work.directory.admit_deposit(shelf, epoch, boxed, book);
        if admission == Admission::Accepted
            && let Some(observer) = work.histories.get_mut(&shelf)
        {
            observer.invalidate_if_changed(id, || true);
        }
        admission
    }

    fn finish_disk_deposit(
        &mut self,
        deposit: PendingDiskDeposit,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let PendingDiskDeposit {
            metadata,
            shelf,
            epoch,
            boxes,
            accepted,
            mut effects,
        } = deposit;
        let key = metadata.request.context.ring;
        if accepted.ok_or(StepError::InvalidInput)? {
            effects.push(self.reply(metadata, Response::Accepted)?);
            if self.context_for(key) == Some(metadata.request.context)
                && Self::network_epoch(self.last_clock) == epoch
            {
                for boxed in boxes {
                    activity::received(&mut self.activity, shelf, &boxed);
                    self.begin_ancestor_copies(key, metadata.origin.id, shelf, epoch, boxed)?;
                }
                effects.extend(self.advance_copies(key, entropy)?);
            }
        } else {
            for boxed in boxes {
                self.retire_live_deposit(key, shelf, epoch, boxed.id(), boxed.body_hash());
            }
            // The original admission already passed the proximity check.
            effects.push(self.reply(metadata, Response::Refused { closer: Vec::new() })?);
        }
        Ok(effects)
    }

    /// Apply the same book observation after the owner resumes normal input.
    #[doc(hidden)]
    pub fn observe_served_get(
        &mut self,
        metadata: NetworkMetadata,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if !self.online
            || self.state.airplane
            || self.context_for(metadata.request.context.ring) != Some(metadata.request.context)
        {
            return Ok(Vec::new());
        }
        self.observe_request_contact(metadata, entropy)
    }

    fn observe_request_contact(
        &mut self,
        metadata: NetworkMetadata,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let key = metadata.request.context.ring;
        let mut effects = Vec::new();
        let observed = self.observe_book_contact(
            metadata.request.context,
            RouteEvidence::Exchange(metadata.origin, metadata.path),
        );
        if let Observation::Probe(probe) = observed {
            effects.push(self.send_request(
                key,
                Route::direct(probe.incumbent()),
                Verb::Ping,
                Pending::Probe(probe),
                entropy,
            )?);
        }
        Ok(effects)
    }

    fn dispatch_request(
        &mut self,
        metadata: NetworkMetadata,
        verb: Verb,
        forward_round: Option<ForwardRound>,
        replacing_relay: bool,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let key = metadata.request.context.ring;
        let own = self.peer_for(key).ok_or(StepError::InvalidInput)?;
        let ready = self.rings[&key].ring.phase() == RingPhase::Ready;
        let mut effects = Vec::new();
        effects.extend(self.observe_request_contact(metadata, entropy)?);
        match verb {
            Verb::FindNode { target } => {
                let nodes = self.rings[&key].ring.book().nearest(&target, v0::K_REPLY);
                if let Some(session) = forward_round.map(|round| round.session).or_else(|| {
                    self.validated_sessions
                        .get(&(metadata.request.context, metadata.origin))
                        .copied()
                }) {
                    let offer = self
                        .rings
                        .get_mut(&key)
                        .expect("ring")
                        .helper
                        .prepare_find_node(
                            RequesterSession {
                                requester: metadata.origin,
                                session,
                            },
                            target,
                            &nodes,
                            self.last_clock.wall,
                        );
                    if !self.offer_scope(metadata, offer, entropy, &mut effects)? {
                        effects.push(self.reply(metadata, Response::Refused { closer: vec![] })?);
                        return Ok(effects);
                    }
                } else if self.driver_settles_scopes && metadata.origin != own {
                    effects.push(self.reply(metadata, Response::Refused { closer: vec![] })?);
                    return Ok(effects);
                }
                effects.push(
                    self.reply(
                        metadata,
                        Response::Nodes(
                            nodes
                                .into_iter()
                                .map(|peer| NodeInfo {
                                    id: peer.id,
                                    pointer: peer.pointer,
                                })
                                .collect(),
                        ),
                    )?,
                );
            }
            Verb::Ping => effects.push(self.reply(metadata, Response::Pong)?),
            Verb::Get { .. }
            | Verb::Index { .. }
            | Verb::Register { .. }
            | Verb::Deposit { .. }
            | Verb::Forward { .. }
                if !ready =>
            {
                // A mover delivery is not a semantic reply. If rejoin fences
                // serving, close the remote attempt explicitly; silence would
                // leave its background request owning the next pull.
                effects.push(self.reply(metadata, Response::Refused { closer: Vec::new() })?);
            }
            _ if !ready => {}
            Verb::Index { shelf, epoch } => {
                if let Some(listing) = self.rings[&key]
                    .directory
                    .index(Shelf::from_placement(shelf), epoch)
                {
                    effects.push(
                        self.reply(
                            metadata,
                            Response::Listing {
                                entries: listing
                                    .entries
                                    .into_iter()
                                    .map(|entry| airgraph_wire::schema::ListingEntry {
                                        id: entry.id,
                                        write_depth: entry.write_depth,
                                    })
                                    .collect(),
                                holder: listing.holder,
                            },
                        )?,
                    );
                }
            }
            Verb::Register {
                shelf,
                write_depth,
                epoch,
            } => {
                let book = self.rings[&key]
                    .ring
                    .book()
                    .nearest(shelf.key(), usize::MAX);
                let result = self
                    .rings
                    .get_mut(&key)
                    .expect("ring")
                    .directory
                    .register_validated_sender(
                        Shelf::from_placement(shelf),
                        epoch,
                        metadata.origin,
                        metadata.origin_validation,
                        write_depth,
                        &book,
                    );
                match result {
                    Admission::Accepted => {
                        effects.push(self.reply(metadata, Response::Accepted)?);
                        return self.persist(AfterDurable::Effects(effects));
                    }
                    Admission::Duplicate => effects.push(self.reply(metadata, Response::Accepted)?),
                    Admission::Refused(closer) => {
                        effects.push(self.reply(metadata, Response::Refused { closer })?)
                    }
                    _ => {}
                }
            }
            Verb::Get { shelf, recognition } => {
                if metadata.reverse_path.is_none() {
                    return Ok(effects);
                }
                effects.extend(self.serve_get(
                    metadata,
                    Shelf::from_placement(shelf),
                    recognition,
                    entropy,
                    read,
                )?);
            }
            Verb::Deposit {
                shelf,
                epoch,
                boxes,
                ..
            } => {
                let shelf = Shelf::from_placement(shelf);
                let (response, changed) =
                    self.admit_deposit_batch(key, metadata.origin.id, shelf, epoch, boxes)?;
                if changed && self.disk_deposit_admission {
                    return self.persist(AfterDurable::DiskDeposit(Box::new(PendingDiskDeposit {
                        metadata,
                        shelf,
                        epoch,
                        boxes: self
                            .state
                            .deposit_uploads
                            .iter()
                            .map(|deposit| deposit.boxed.archive_descriptor())
                            .collect(),
                        accepted: None,
                        effects,
                    })));
                }
                if let Some(response) = response {
                    effects.push(self.reply(metadata, response)?);
                }
                if changed {
                    effects.extend(self.advance_copies(key, entropy)?);
                    return self.persist(AfterDurable::Effects(effects));
                }
            }
            Verb::Wake { shelf, fingerprint } => {
                let shelf = Shelf::from_placement(shelf);
                self.contact_gate.wake(shelf);
                if let Some(tenant) = self.tenants.get_mut(&shelf)
                    && (tenant.offer_wake(shelf, fingerprint)
                        || self
                            .active_reader_pull(metadata.request.context, shelf)
                            .is_some())
                {
                    effects.extend(self.schedule_pulls(key, PullScope::Wake(shelf), entropy)?);
                }
            }
            Verb::Forward {
                to,
                hops_left,
                message,
            } => {
                // At a transitive hop, THIS carrier's namer scoped the lookup to
                // the previous carrier, not to a stranger's bare original id.
                let scoped_requester = match metadata.path {
                    NetworkPath::Direct => metadata.origin,
                    NetworkPath::Carried { carrier } => carrier,
                };
                let Some(session) = forward_round.map(|round| round.session).or_else(|| {
                    self.validated_sessions
                        .get(&(metadata.request.context, scoped_requester))
                        .copied()
                }) else {
                    effects.push(self.reply(metadata, Response::Refused { closer: Vec::new() })?);
                    return Ok(effects);
                };
                let session = RequesterSession {
                    requester: scoped_requester,
                    session,
                };
                let occupied = self
                    .attempts
                    .values()
                    .filter(|attempt| matches!(attempt.purpose, Pending::Forward { .. }))
                    .count();
                let admission = self
                    .rings
                    .get_mut(&key)
                    .expect("ring")
                    .helper
                    .admit_forward(
                        session,
                        metadata.origin_validation,
                        to,
                        hops_left,
                        occupied - usize::from(replacing_relay) < v0::HELPER_PAIRS,
                        self.last_clock.wall,
                    );
                if let Ok(admission) = admission
                    && (!replacing_relay
                        || (self.attempts[&metadata.request].metadata.recipient
                            == admission.target
                            && matches!(self.attempts[&metadata.request].purpose, Pending::Forward { scope, .. }
                                if scope == self.rings[&key].helper.scope_owner(session))))
                {
                    let scope = self.rings[&key]
                        .helper
                        .scope_owner(session)
                        .expect("admitted scope");
                    // One flat carrying hop; the mover preserves original origin,
                    // validates forwarded_for and reports final receipt, not ACK.
                    let carried = NetworkMetadata {
                        recipient: admission.target,
                        path: NetworkPath::Carried { carrier: own },
                        origin_validation: OriginValidation::Unvalidated,
                        reverse_path: metadata.reverse_path,
                        ..metadata
                    };
                    let route = self
                        .route_for(
                            metadata.request.context,
                            admission.target.id,
                            Some(Route::direct(admission.target)),
                        )
                        .expect("admitted relay route");
                    let predecessor = replacing_relay.then(|| {
                        Box::new(
                            self.attempts
                                .remove(&metadata.request)
                                .expect("relay owner"),
                        )
                    });
                    let sent = self.send_attempt(
                        carried,
                        *message,
                        Pending::Forward {
                            upstream: Box::new(metadata),
                            scope: Some(scope),
                            hops_left: admission.hops_left,
                            round: forward_round
                                .filter(|round| round.session == session.session)
                                .map(|round| round.number),
                        },
                        route,
                    );
                    if let Some(previous) = predecessor {
                        if sent.is_ok() {
                            self.attempts
                                .get_mut(&metadata.request)
                                .expect("relay successor")
                                .relay_predecessor = Some(previous);
                        } else {
                            self.attempts.insert(metadata.request, *previous);
                        }
                    }
                    effects.push(sent?);
                } else {
                    effects.push(self.reply(metadata, Response::Refused { closer: Vec::new() })?);
                }
            }
            Verb::Data { .. } => {} // no unsolicited conversation push
        }
        Ok(effects)
    }
    fn relay_response(
        &mut self,
        metadata: NetworkMetadata,
        response: Response,
        body: BoundedBytes,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let token = metadata.request;
        let attempt = self.attempts.remove(&token).expect("matched relay owner");
        let Pending::Forward {
            upstream, scope, ..
        } = attempt.purpose
        else {
            unreachable!()
        };
        if self.driver_settles_scopes {
            let helper = &self.rings[&token.context.ring].helper;
            if !scope.is_some_and(|owner| helper.owns(owner)) {
                return Ok(Vec::new());
            }
        }
        // Ordinary semantic results transit unchanged. Only a valid FIND_NODE
        // result can name pairs for the precise scope that carried it.
        if let Response::Nodes(nodes) = response {
            let peers: Vec<_> = nodes
                .into_iter()
                .map(|node| Peer {
                    id: node.id,
                    pointer: node.pointer,
                })
                .collect();
            let offer = if matches!(attempt.verb, Verb::FindNode { .. }) {
                scope.map_or(Err(None), |owner| {
                    self.rings
                        .get_mut(&token.context.ring)
                        .expect("live relay ring")
                        .helper
                        .prepare_carried_nodes(owner, &peers, self.last_clock.wall)
                })
            } else {
                Err(None)
            };
            let mut effects = Vec::new();
            if !self.offer_scope(*upstream, offer, entropy, &mut effects)? {
                effects.push(self.reply(*upstream, Response::Refused { closer: vec![] })?);
                return Ok(effects);
            }
        }
        let reply = Effect::Send(Box::new(NetworkEnvelope {
            metadata: NetworkMetadata {
                origin: upstream.recipient,
                recipient: upstream.origin,
                ..*upstream
            },
            body,
        }));
        let mut effects = vec![reply];
        effects.extend(self.advance_copies(token.context.ring, entropy)?);
        Ok(effects)
    }

    fn offer_scope(
        &mut self,
        ingress: NetworkMetadata,
        offer: Result<ScopeOffer, Option<ScopeOwner>>,
        entropy: &mut dyn Entropy,
        effects: &mut Effects,
    ) -> Result<bool, StepError> {
        let ring = ingress.request.context.ring;
        match offer {
            Ok(offer) => {
                if self.driver_settles_scopes {
                    let Some(reverse) = ingress.reverse_path else {
                        return Ok(false);
                    };
                    self.offered_scopes
                        .insert((ingress.request, reverse), offer);
                } else {
                    let replaced = self
                        .rings
                        .get_mut(&ring)
                        .expect("ring")
                        .helper
                        .settle_offer(offer);
                    if replaced {
                        effects.extend(self.refuse_unowned_relays(ingress.request.context)?);
                    }
                }
                Ok(true)
            }
            Err(Some(owner)) => {
                if !self.attempts.values().any(|attempt| attempt.metadata.request.context == ingress.request.context
                    && matches!(attempt.purpose, Pending::HelperProbe(scope, _) if scope == owner))
                    && let Some(peer) = self.rings[&ring].helper.oldest_incumbent(owner) {
                    effects.push(self.send_request(ring, Route::direct(peer), Verb::Ping, Pending::HelperProbe(owner, peer), entropy)?);
                }
                Ok(false)
            }
            Err(None) => Ok(false),
        }
    }

    #[doc(hidden)]
    pub fn defer_scope_settlement(&mut self) {
        self.driver_settles_scopes = true;
    }

    #[doc(hidden)]
    pub fn settle_named_scope(&mut self, send: NetworkMetadata, admitted: bool) {
        let Some(reverse) = send.reverse_path else {
            return;
        };
        let Some(offer) = self.offered_scopes.remove(&(send.request, reverse)) else {
            return;
        };
        if admitted
            && let Some(work) = self
                .rings
                .get_mut(&send.request.context.ring)
                .filter(|work| work.ring.accepts(send.request.context))
        {
            work.helper.settle_offer(offer);
        }
    }

    /// The driver is draining an exact reply now. Recheck if earlier
    /// effects from this same turn have already filled or replaced its root.
    #[doc(hidden)]
    pub fn guard_named_scope_send(&mut self, send: &mut NetworkEnvelope) -> Result<(), StepError> {
        let Some(reverse) = send.metadata.reverse_path else {
            return Ok(());
        };
        let key = (send.metadata.request, reverse);
        if let Some(offer) = self.offered_scopes.get(&key)
            && !self
                .rings
                .get(&send.metadata.request.context.ring)
                .is_some_and(|work| work.helper.can_settle_offer(offer))
        {
            self.offered_scopes.remove(&key);
            let bytes = Response::Refused { closer: vec![] }
                .encode()
                .map_err(|_| StepError::InvalidInput)?;
            let length = bytes.len();
            send.body =
                BoundedBytes::new(bytes, ByteLimit(length)).map_err(|_| StepError::InvalidInput)?;
        }
        Ok(())
    }
    fn network_response(
        &mut self,
        metadata: NetworkMetadata,
        response: Response,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let token = metadata.request;
        let key = token.context.ring;
        let Some(attempt) = self.attempts.get(&token) else {
            return Ok(Vec::new());
        };
        let book_probe = matches!(
            attempt.purpose,
            Pending::Probe(_) | Pending::BookMaintenance(_) | Pending::HelperProbe(..)
        );
        let directory = matches!(attempt.purpose, Pending::Directory(_));
        let is_challenge = matches!(response, Response::RecognitionChallenge { .. })
            && !book_probe
            && !directory
            && !matches!(attempt.purpose, Pending::ResolveContact(_));
        let origin = metadata.origin;
        let namer = match metadata.path {
            NetworkPath::Direct => origin,
            NetworkPath::Carried { carrier } => carrier,
        };
        let mut effects = Vec::new();
        // A probe may only settle its own filed entry, never observe its
        // response as a fresh candidate after the entry has left the book.
        if !book_probe
            && !matches!(&attempt.purpose, Pending::Directory(flight) if flight.active.is_empty())
        {
            self.observe_book_contact(
                token.context,
                RouteEvidence::Exchange(origin, metadata.path),
            );
        }
        if is_challenge {
            effects.extend(self.recognition_challenge(metadata, response, entropy)?);
            return Ok(effects);
        }
        let mut attempt = self.attempts.remove(&token).expect("owned response");
        if directory {
            let Pending::Directory(flight) =
                std::mem::replace(&mut attempt.purpose, Pending::Carry)
            else {
                unreachable!();
            };
            let results = match response {
                Response::Nodes(nodes) if !flight.active.is_empty() => {
                    Some(self.file_nodes(key, namer, &nodes))
                }
                _ => None,
            };
            let (reader, registration) = self.apply_directory_result(
                flight.query,
                &flight.active,
                results
                    .as_ref()
                    .map(|peers| (metadata, peers.as_slice(), namer)),
            );
            effects.extend(self.continue_directory_attempt(attempt, *flight, entropy)?);
            effects.extend(self.refill_directory(entropy)?);
            if reader {
                effects.extend(self.advance_pulls(entropy)?);
            }
            if registration {
                effects.extend(self.advance_registrations(key, entropy)?);
            }
            effects.extend(self.advance_copies(key, entropy)?);
            return Ok(effects);
        }
        let finite_get = attempt.finite_get();
        match (attempt.purpose, response) {
            (Pending::Join { bootstrap }, Response::Nodes(nodes)) => {
                let peers = self.file_nodes(key, namer, &nodes);
                let work = self.rings.get_mut(&key).expect("ring");
                let Some(walk) = &mut work.join else {
                    return Ok(effects);
                };
                if origin.pointer != work.ring.peer().pointer {
                    walk.note_remote_answer(origin.pointer);
                }
                if bootstrap {
                    walk.named.learn(&peers, namer);
                    walk.seed_result(attempt.metadata.recipient.pointer, &peers);
                } else {
                    walk.named
                        .observe_answer(origin, metadata.path, &peers, namer);
                }
                self.observe(|| PolicyObservation::JoinAccepted {
                    token,
                    peer: origin,
                });
                effects.push(Self::emit(
                    NodeEvent::RemoteJoined {
                        ring: key,
                        peer: origin,
                    },
                    None,
                ));
                effects.extend(self.advance_join(key, entropy)?);
            }
            (Pending::ResolveContact(target), Response::Nodes(nodes)) => {
                effects.extend(self.observe_resolution_nodes(
                    (token.context, target),
                    metadata,
                    namer,
                    &nodes,
                    entropy,
                )?);
                effects.extend(self.advance_pulls(entropy)?);
            }
            (purpose @ Pending::ResolveContact(_), _) => {
                effects.extend(self.fail_purpose(purpose, attempt.metadata, entropy)?);
                effects.extend(self.advance_pulls(entropy)?);
            }
            (Pending::CopyFind(copy, shelf), Response::Nodes(nodes)) => {
                let peers = self.file_nodes(key, namer, &nodes);
                if let Some(work) = self.copy_work.get_mut(&copy)
                    && let Some(walk) = work.lookups.get_mut(&shelf)
                {
                    walk.observe_answer(origin, metadata.path, &peers, namer);
                }
                effects.extend(self.advance_copies(key, entropy)?);
            }
            (Pending::Register, Response::Accepted) => {
                if self.registrations.observe_confirmation(token, true)
                    && let Verb::Register { shelf, epoch, .. } = attempt.verb
                {
                    self.observe(|| PolicyObservation::RegisterAccepted {
                        token,
                        peer: origin,
                        shelf: Shelf::from_placement(shelf),
                        epoch,
                    });
                }
            }
            (Pending::Register, Response::Refused { closer }) => {
                effects.extend(self.registration_failed(token, Some(closer), entropy)?);
            }
            (Pending::PrimaryDeposit(post), Response::Accepted) => {
                if token.context == post.context && self.primary_post_is_live(post) {
                    self.observe_accepted_deposit(&attempt.verb, origin.id, Some(post));
                    self.confirmed_posts.insert(post);
                }
            }
            (Pending::Carry, Response::Accepted) => {
                self.observe_accepted_deposit(&attempt.verb, origin.id, None);
            }
            (Pending::PrimaryDeposit(_), Response::Refused { .. }) => {}
            (Pending::Probe(probe), Response::Pong) => {
                let now = self.current_wall();
                self.rings
                    .get_mut(&key)
                    .expect("ring")
                    .ring
                    .finish_admission(token.context, *probe, true, now);
            }
            (Pending::BookMaintenance(probe), response) => {
                let result = if response == Response::Pong {
                    MaintenanceResult::Pong
                } else {
                    MaintenanceResult::Inconclusive
                };
                self.finish_book_maintenance(token.context, probe, result);
            }
            (Pending::HelperProbe(..), _) => {}
            (Pending::Reader, Response::Listing { entries, holder }) => {
                let Some(ask) = self.asks.ask(token) else {
                    return Ok(effects);
                };
                let AskKind::Index { epoch } = ask.kind else {
                    self.close_failed_reader(token);
                    effects.extend(self.advance_pulls(entropy)?);
                    return Ok(effects);
                };
                let listing = Listing {
                    entries: entries
                        .into_iter()
                        .map(|entry| ListingEntry {
                            id: entry.id,
                            write_depth: entry.write_depth,
                        })
                        .collect(),
                    holder,
                };
                self.observe(|| PolicyObservation::IndexAccepted {
                    token,
                    peer: origin,
                    shelf: ask.shelf,
                    holders: listing
                        .entries
                        .iter()
                        .map(|entry| entry.id)
                        .chain(listing.holder)
                        .collect(),
                });
                let held = self
                    .listings
                    .entry(shelf_ring_key(key, ask.shelf))
                    .or_default();
                for entry in &listing.entries {
                    if !held.contains(entry) {
                        held.push(*entry);
                    }
                }
                let known = self
                    .known_holders
                    .entry(shelf_ring_key(key, ask.shelf))
                    .or_default();
                for id in listing
                    .entries
                    .iter()
                    .map(|entry| entry.id)
                    .chain(listing.holder)
                {
                    if !known.contains(&id) {
                        known.push(id);
                    }
                }
                for consumer in self.asks.close(token) {
                    self.observe_ask(consumer, ask, AskDecision::Answered(token));
                    self.contact_response(consumer, key, origin);
                    if let Some(discovery) = self.pulls.get_mut(&consumer) {
                        discovery.pull.shuffle_listing_holders(
                            listing.clone(),
                            |remote| {
                                let ask = Ask {
                                    remote,
                                    kind: AskKind::Get {
                                        fingerprint: [0; 16],
                                    },
                                    ..ask
                                };
                                let intent = WaitingAsk { consumer, ask };
                                self.asks.has_waiting_intent(intent)
                                    || self
                                        .contact_resolutions
                                        .get(&(ask.context, remote))
                                        .is_some_and(|resolution| {
                                            resolution
                                                .has_reader(ResolutionWaiter::new(consumer, ask))
                                        })
                            },
                            entropy,
                        )?;
                        for contact in self.rings[&key].ring.book().contacts() {
                            discovery.feed_listed_contact(contact);
                        }
                        discovery.pull.finish_index(ask.remote);
                        effects.push(Self::emit(
                            NodeEvent::RegistrantsPerShelf {
                                ring: key,
                                epoch,
                                shelf: ask.shelf,
                                count: discovery.pull.listing().len(),
                            },
                            None,
                        ));
                    }
                }
                effects.extend(self.advance_pulls(entropy)?);
            }
            (
                Pending::Reader,
                Response::Data(Verb::Data {
                    shelf,
                    snapshot,
                    boxes,
                }),
            ) => {
                let Some(ask) = self.asks.ask(token) else {
                    return Ok(effects);
                };
                if !matches!(ask.kind, AskKind::Get { .. })
                    || ask.shelf != Shelf::from_placement(shelf)
                {
                    self.close_failed_reader(token);
                    effects.extend(self.advance_pulls(entropy)?);
                    return Ok(effects);
                }
                let consumers = self.asks.consumers(token);
                let nonempty = !boxes.is_empty();
                attempt.purpose = Pending::Reader;
                let mut verified = Vec::new();
                let mut all_valid = true;
                for bytes in boxes {
                    match VerifiedBox::verify(bytes, ask.shelf) {
                        Ok(boxed) => verified.push(boxed),
                        Err(_) => all_valid = false,
                    }
                }
                // A measurement owns a shelf pull too. An ask serving only a
                // copy consumer has no shelf walk to contribute to the census.
                let real_pull = consumers
                    .iter()
                    .any(|consumer| self.pulls.contains_key(consumer));
                let census_changed = real_pull && self.observe_shelf_census(ask.shelf, &verified);
                if let Some(id) = self.asks.measurement(token) {
                    self.observe(|| PolicyObservation::DataVerified {
                        token,
                        peer: origin,
                        shelf: ask.shelf,
                        boxes: verified.iter().map(VerifiedBox::id).collect(),
                    });
                    effects.extend(self.finish_measurement_page(
                        id,
                        depth_work::MeasurementPage {
                            attempt,
                            ask,
                            snapshot,
                            nonempty,
                            all_valid,
                            verified,
                        },
                        entropy,
                    )?);
                    return if census_changed {
                        self.persist(AfterDurable::Effects(effects))
                    } else {
                        Ok(effects)
                    };
                }
                let single_copy_checked = !finite_get && all_valid;
                let process = consumers.iter().any(|consumer| {
                    self.pulls.contains_key(consumer)
                        && self
                            .candidate_pulls
                            .get(consumer)
                            .is_none_or(|work| !work.exclusive)
                });
                let candidate_only_read = consumers.iter().any(|consumer| {
                    self.candidate_pulls
                        .get(consumer)
                        .is_some_and(|work| work.seen.is_some())
                });
                let reply_events = self.read_reply_boxes(&consumers, ask.shelf, &verified)?;
                if !reply_events.is_empty() {
                    // The same verified page can carry ACCEPT and B's
                    // stream at a shared prefix, even without tenant room.
                    for &consumer in &consumers {
                        if self.pulls.contains_key(&consumer) {
                            self.attach_candidate_owners(consumer, ask.shelf);
                        }
                    }
                }
                let candidate_fits = self.observe_candidate_data(ask, &consumers, &verified, read);
                for &consumer in &consumers {
                    self.contact_response(consumer, key, origin);
                    self.contact_gate.observe_page(consumer, &verified);
                }
                let read_only = real_pull
                    && (candidate_only_read
                        || self.read_only_card(ask.shelf).is_some()
                        || consumers.iter().any(|&id| self.contact_gate.exclusive(id)));
                let exact_admission = self.exact_data_admission && real_pull && !read_only;
                let exact_data = exact_admission
                    .then(|| self.offer_verified_data(ask.shelf, &verified, usize::MAX));
                if single_copy_checked
                    && exact_data
                        .as_ref()
                        .is_none_or(|(offers, ..)| offers.is_empty())
                {
                    effects.extend(self.finish_copy_consumers(
                        &consumers,
                        attempt.answered_copy_check(ask),
                        &verified,
                        snapshot,
                        entropy,
                        read,
                    )?);
                }
                // A mailbox single-check reads no tenancy and stores no other
                // shelf content. Shared real pull consumers retain their own duty.
                if !real_pull {
                    self.finish_reader_data(
                        token,
                        ask,
                        &consumers,
                        ReaderDataDisposition {
                            tenant_admitted: false,
                            copy_checked: single_copy_checked,
                        },
                    );
                    effects.extend(self.advance_pulls(entropy)?);
                    effects.extend(self.advance_copies(key, entropy)?);
                    return Ok(effects);
                }
                self.observe(|| PolicyObservation::DataVerified {
                    token,
                    peer: origin,
                    shelf: ask.shelf,
                    boxes: verified.iter().map(VerifiedBox::id).collect(),
                });
                if self.activity.is_some() {
                    for boxed in &verified {
                        activity::received(&mut self.activity, ask.shelf, boxed);
                    }
                }
                let card_page = self.read_card_boxes(ask.shelf, &verified)?;
                let knock_changed = card_page.changed || !reply_events.is_empty();
                let mut knock_events = card_page.effects;
                knock_events.extend(reply_events);
                if let Some(seen) = &mut attempt.finite_copy_seen {
                    seen.extend(verified.iter().map(VerifiedBox::id));
                }
                if read_only {
                    effects.extend(knock_events);
                    let page = ReaderDataPage {
                        attempt,
                        ask,
                        consumers,
                        snapshot,
                        nonempty,
                        all_valid,
                        single_copy_checked,
                        process: false,
                        received: self.current_wall(),
                        offers: Vec::new(),
                        read_only_overflow: Vec::new(),
                        duplicates: Vec::new(),
                        accepted: None,
                        retired: BTreeSet::new(),
                        copy_ids: Vec::new(),
                        knock_events: Vec::new(),
                    };
                    let effects = self.finish_reader_page(
                        page,
                        effects,
                        all_valid && candidate_fits,
                        0,
                        entropy,
                        read,
                    )?;
                    return if census_changed || knock_changed {
                        self.persist(AfterDurable::Effects(effects))
                    } else {
                        Ok(effects)
                    };
                }
                let now = self.current_wall();
                // Tag every exact verified answer, including read-only DATA,
                // recognition continuations and already-held protocol IDs.
                for &consumer in &consumers {
                    if let Some(owners) = self.own_pull_consumers.get(&consumer) {
                        for owner in owners {
                            if let Some(writer) = self.restored_writers.get_mut(owner) {
                                for boxed in &verified {
                                    writer.observe_body(boxed, now);
                                }
                            }
                        }
                    }
                }
                let (offers, duplicates, mut read_only_overflow, rejected) = exact_data
                    .unwrap_or_else(|| {
                        self.offer_verified_data(ask.shelf, &verified, self.archive_tenant_slots())
                    });
                if exact_admission && !offers.is_empty() {
                    return self.persist(AfterDurable::ReaderData(Box::new(ReaderDataPage {
                        attempt,
                        ask,
                        consumers,
                        snapshot,
                        nonempty,
                        all_valid,
                        single_copy_checked,
                        process,
                        received: now,
                        offers,
                        read_only_overflow,
                        duplicates,
                        accepted: None,
                        retired: BTreeSet::new(),
                        copy_ids: verified.iter().map(VerifiedBox::id).collect(),
                        knock_events,
                    })));
                }
                let merged = if offers.is_empty() {
                    MergeResult {
                        new_boxes: 0,
                        rejected: 0,
                    }
                } else {
                    let admission = offers.iter().map(|boxed| self.holding(boxed)).collect();
                    self.merge_tenant(ask.shelf, admission, now)
                };
                let all_admitted = all_valid && !rejected && merged.rejected == 0;
                let mut new = Vec::new();
                for boxed in offers {
                    if self.tenants[&ask.shelf].contains_id(&boxed.id()) {
                        self.hold_box((ask.shelf, boxed.clone(), now));
                        new.push(boxed);
                    } else {
                        read_only_overflow.push(boxed);
                    }
                }
                self.withhold_merge(
                    ask.shelf,
                    &new.iter().map(VerifiedBox::id).collect::<Vec<_>>(),
                    entropy,
                )?;
                if process {
                    for boxed in new.iter().chain(&read_only_overflow) {
                        self.queue_received_box(boxed, &consumers, ask.remote);
                    }
                }
                let page = ReaderDataPage {
                    attempt,
                    ask,
                    consumers,
                    snapshot,
                    nonempty,
                    all_valid,
                    single_copy_checked,
                    process,
                    received: now,
                    offers: Vec::new(),
                    read_only_overflow: Vec::new(),
                    duplicates: Vec::new(),
                    accepted: None,
                    retired: BTreeSet::new(),
                    copy_ids: Vec::new(),
                    knock_events: Vec::new(),
                };
                effects.extend(knock_events);
                effects = self.finish_reader_page(
                    page,
                    effects,
                    all_admitted,
                    merged.new_boxes,
                    entropy,
                    read,
                )?;
                if !new.is_empty()
                    || process && !read_only_overflow.is_empty()
                    || census_changed
                    || knock_changed
                {
                    return self.persist(AfterDurable::Effects(effects));
                }
            }
            (Pending::Reader, _) => {
                self.close_failed_reader(token);
                effects.extend(self.advance_pulls(entropy)?);
            }
            (Pending::Forward { .. }, _) => {
                unreachable!("relay response uses its exact wire bytes")
            }
            (purpose, _) => {
                effects.extend(self.fail_purpose(purpose, attempt.metadata, entropy)?);
            }
        }
        effects.extend(self.advance_copies(key, entropy)?);
        Ok(effects)
    }

    fn observe_shelf_census(&mut self, shelf: Shelf, verified: &[VerifiedBox]) -> bool {
        // Census trials use fetched envelopes before stream processing or
        // admission. A cohort keeps its original depth once it has a sample.
        let epoch = Self::network_epoch(self.last_clock);
        let sample_depth = self
            .state
            .census
            .read_depth(epoch)
            .unwrap_or(self.kcontrol.read_depth());
        shelf.depth() == sample_depth
            && self
                .state
                .census
                .observe_data(epoch, shelf, v0::CENSUS_GAP_CAP, verified)
    }

    fn offer_verified_data(
        &mut self,
        shelf: Shelf,
        verified: &[VerifiedBox],
        mut slots: usize,
    ) -> (Vec<VerifiedBox>, Vec<NodeId>, Vec<VerifiedBox>, bool) {
        let mut available = self
            .tenants
            .get(&shelf)
            .map_or(self.config.tenant_capacity, Tenant::available_bytes);
        let mut seen = BTreeSet::new();
        let mut offers = Vec::new();
        let mut duplicates = Vec::new();
        let mut read_only_overflow = Vec::new();
        if !verified.is_empty() {
            let now = self.current_wall();
            self.reader_membership.read(shelf, true, |projection| {
                let known = projection.known_ids(shelf, &self.state.dropped_boxes, now);
                for boxed in verified {
                    let id = boxed.id();
                    if !seen.insert(id) {
                        continue;
                    }
                    if known.contains_key(&id) {
                        if self.holding_index.contains(shelf, id) {
                            duplicates.push(id);
                        }
                    } else if slots != 0 && boxed.byte_len() <= available {
                        slots -= 1;
                        available -= boxed.byte_len();
                        offers.push(boxed.clone());
                    } else {
                        read_only_overflow.push(boxed.clone());
                    }
                }
            });
        }
        let rejected = !read_only_overflow.is_empty();
        (offers, duplicates, read_only_overflow, rejected)
    }

    fn reader_bloom(
        &mut self,
        shelf: Shelf,
        salt: [u8; v0::BLOOM_SALT_BYTES],
    ) -> Result<Bloom, WireError> {
        let now = self.current_wall();
        let tracked = self.tracks_reader_projection(shelf);
        let card =
            knocks::CardRead::read_only(&self.card_read, shelf, self.tenants.contains_key(&shelf));
        self.reader_membership.read(shelf, tracked, |projection| {
            let known = projection.known_ids(shelf, &self.state.dropped_boxes, now);
            let card_only = card
                .into_iter()
                .flat_map(|read| &read.seen)
                .filter(|id| !known.contains_key(*id));
            bloom_for_ids(salt, known.keys().chain(card_only))
        })
    }

    fn finish_admitted_data(
        &mut self,
        mut page: ReaderDataPage,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let accepted = page.accepted.ok_or(StepError::InvalidInput)?;
        let shelf = page.ask.shelf;
        let live = !crate::clock::receipt_expired(page.received, Self::ttl(), self.current_wall());
        let mut admitted = Vec::new();
        if self.committed_serving.is_some() || live {
            let held: Vec<_> = page.offers[..accepted]
                .iter()
                .filter(|boxed| !page.retired.contains(&boxed.body_hash()))
                .cloned()
                .map(VerifiedBox::into_archive)
                .collect();
            admitted.extend(held.iter().map(VerifiedBox::id));
            let merged = self.merge_tenant(shelf, held.clone(), page.received);
            if merged.new_boxes != admitted.len() || merged.rejected != 0 {
                return Err(StepError::InvalidInput);
            }
            for boxed in held {
                self.hold_box((shelf, boxed, page.received));
            }
        }
        let added = admitted.len();
        let mut effects = std::mem::take(&mut page.knock_events);
        if self.context_for(page.ask.context.ring) != Some(page.ask.context) || !self.online {
            self.capture_committed_serving();
            return Ok(effects);
        }
        self.withhold_merge(shelf, &admitted, entropy)?;
        self.capture_committed_serving();
        if page.single_copy_checked {
            effects.extend(self.finish_copy_consumers_for_ids(
                &page.consumers,
                page.attempt.answered_copy_check(page.ask),
                &page.copy_ids,
                page.snapshot,
                entropy,
                read,
            )?);
        }
        let all_admitted = page.all_valid
            && page.read_only_overflow.is_empty()
            && added == page.offers.len()
            && page
                .duplicates
                .iter()
                .all(|id| self.holding_index.contains(shelf, *id));
        if live && page.process {
            for boxed in page.offers.iter().chain(&page.read_only_overflow) {
                if !page.retired.contains(&boxed.body_hash()) {
                    self.queue_received_box_at(
                        boxed,
                        &page.consumers,
                        page.ask.remote,
                        page.received,
                    );
                }
            }
        }
        self.finish_reader_page(page, effects, all_admitted, added, entropy, read)
    }

    fn finish_reader_page(
        &mut self,
        page: ReaderDataPage,
        mut effects: Effects,
        all_admitted: bool,
        new_boxes: usize,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let ReaderDataPage {
            mut attempt,
            ask,
            consumers,
            snapshot,
            nonempty,
            all_valid: page_valid,
            single_copy_checked,
            ..
        } = page;
        let token = attempt.metadata.request;
        let key = token.context.ring;
        let finite_get = attempt.finite_get();
        let current = self.fingerprint(key, ask.shelf)?;
        // A shared tenant may have no room. The gate still observed every
        // verified box and can continue with its own recognition cut.
        let acquired = all_admitted
            || (page_valid
                && consumers
                    .iter()
                    .any(|&id| self.contact_gate.inventory(id).is_some()));
        let equal = current == snapshot && acquired;
        // A negotiated finite cut ends on valid empty DATA. Local custody
        // refusal does not end acquisition; invalid wire data still does.
        let continues = finite_get && nonempty && page_valid;
        let finished_valid_sweep = finite_get && !nonempty && page_valid;
        let holder_answered = acquired || finished_valid_sweep;
        if continues {
            attempt.purpose = Pending::Reader;
            attempt.delivered = false;
            effects.push(attempt.send_current_round()?);
            self.attempts.insert(token, attempt);
        } else {
            // A failed nonempty page ends the walk, but cannot prove
            // absence for a copy consumer on an incomplete finite cut.
            let finite_copy_seen = if finished_valid_sweep {
                attempt.finite_copy_seen.take()
            } else {
                None
            };
            self.finish_reader_data(
                token,
                ask,
                &consumers,
                ReaderDataDisposition {
                    tenant_admitted: holder_answered,
                    copy_checked: single_copy_checked || finite_copy_seen.is_some(),
                },
            );
            if let Some(seen) = finite_copy_seen {
                effects.extend(self.finish_copy_consumers_for_ids(
                    &consumers,
                    attempt.answered_copy_check(ask),
                    &seen.into_iter().collect::<Vec<_>>(),
                    snapshot,
                    entropy,
                    read,
                )?);
            }
        }
        let mut released = false;
        for consumer in consumers {
            if let Some(discovery) = self.pulls.get_mut(&consumer) {
                if continues {
                    discovery.pull.observe_continued_data(equal);
                } else {
                    released |= discovery.pull.observe_data(
                        ask.remote,
                        nonempty,
                        equal,
                        holder_answered,
                        current,
                    );
                }
            }
        }
        effects.extend(self.schedule_open_entries()?);
        if released {
            // On DATA, preserve the write merge before the read
            // cascade and any waiter fingerprint. The pull pass
            // below also reconciles without relying on this edge.
            let (placement, custody) = self.reconcile_outbox(entropy)?;
            effects.extend(placement);
            effects.extend(self.ensure_write_ladder_for_custody(custody, entropy)?);
        }
        effects.extend(self.cascade_merge(ask.shelf, new_boxes, false, entropy)?);
        effects.extend(self.advance_pulls(entropy)?);
        effects.extend(self.advance_copies(key, entropy)?);
        Ok(effects)
    }
    fn observe_resolution_nodes(
        &mut self,
        key @ (context, target): (GenerationContext, NodeId),
        metadata: NetworkMetadata,
        namer: Peer,
        nodes: &[NodeInfo],
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let own = self.rings[&context.ring].ring.peer();
        let nodes: Vec<_> = nodes
            .iter()
            .copied()
            .filter(|node| {
                node.pointer != own.pointer
                    && !self.contact_resolutions[&key].excluded.contains(&Peer {
                        id: node.id,
                        pointer: node.pointer,
                    })
            })
            .collect();
        let peers = self.file_nodes(context.ring, namer, &nodes);
        let resolution = self
            .contact_resolutions
            .get_mut(&key)
            .expect("owned point query");
        if let Some(peer) = peers.iter().copied().find(|peer| peer.id == target) {
            let contact = updated_route(None, RouteEvidence::Named(peer, namer));
            resolution.resolved = Some(updated_route(
                resolution.resolved,
                RouteEvidence::Replace(contact),
            ));
            for consumer in &resolution.consumers {
                if let ResolutionConsumer::Reader(waiter) = consumer
                    && let Some(discovery) = self.pulls.get_mut(&waiter.consumer)
                    && discovery.pull.context == context
                {
                    discovery.feed_listed_contact(contact);
                }
            }
            self.cancel_contact_queries(key);
            return self.send_resolved_contacts(key, entropy);
        }
        resolution
            .walk
            .observe_answer(metadata.origin, metadata.path, &peers, namer);
        self.advance_contact_resolution(key, entropy)
    }

    fn observe_book_contact(
        &mut self,
        context: GenerationContext,
        evidence: RouteEvidence,
    ) -> Observation {
        let now = self.current_wall();
        self.rings
            .get_mut(&context.ring)
            .expect("ring")
            .ring
            .observe_book_contact(context, evidence, now)
    }

    fn file_nodes(&mut self, key: RingKey, namer: Peer, nodes: &[NodeInfo]) -> Vec<Peer> {
        let context = self.rings[&key].ring.context();
        let own = self.rings[&key].ring.peer();
        let mut peers = Vec::new();
        for node in nodes {
            if node.id == own.id
                || node.pointer.is_ipv4() != (key.family == AddressFamily::Ipv4)
                || class_of(node.pointer.ip()).is_none()
            {
                continue;
            }
            let peer = Peer {
                id: node.id,
                pointer: node.pointer,
            };
            // A named route is useful to its current lookup even if it
            // cannot be filed. Only the live request path starts admission.
            self.observe_book_contact(context, RouteEvidence::Named(peer, namer));
            peers.push(peer);
        }
        peers
    }
    fn close_failed_reader(&mut self, token: RequestToken) {
        if let Some(ask) = self.asks.ask(token) {
            for consumer in self.asks.close(token) {
                self.observe_ask(consumer, ask, AskDecision::Failed(token));
                if let Some(discovery) = self.pulls.get_mut(&consumer) {
                    match ask.kind {
                        AskKind::Get { .. } => discovery.pull.holder_failed(ask.remote),
                        AskKind::Index { .. } => discovery.pull.finish_index(ask.remote),
                    }
                }
            }
            self.prune_finished_copy_work(ask.context.ring);
        }
    }

    fn finish_reader_data(
        &mut self,
        token: RequestToken,
        ask: Ask,
        consumers: &[PullId],
        disposition: ReaderDataDisposition,
    ) {
        self.asks.close(token);
        for &consumer in consumers {
            let answered = if self.copy_consumers.contains_key(&consumer) {
                disposition.copy_checked
            } else {
                disposition.tenant_admitted
            };
            let decision = if answered {
                AskDecision::Answered(token)
            } else {
                AskDecision::Failed(token)
            };
            self.observe_ask(consumer, ask, decision);
        }
    }
    fn fail_purpose(
        &mut self,
        purpose: Pending,
        metadata: NetworkMetadata,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let key = metadata.request.context.ring;
        let mut effects = Vec::new();
        match purpose {
            Pending::Join { bootstrap } => {
                let work = self.rings.get_mut(&key).expect("ring");
                let own = work.ring.peer().pointer;
                if let Some(walk) = &mut work.join {
                    if bootstrap {
                        walk.seed_result(metadata.recipient.pointer, &[]);
                    } else {
                        walk.peer_failed(own, metadata.recipient);
                    }
                }
                effects.extend(self.advance_join(key, entropy)?);
            }
            Pending::Directory(_) => unreachable!("directory result keeps its flight owner"),
            Pending::ResolveContact(target) => {
                let resolution = (metadata.request.context, target);
                if let Some(work) = self.contact_resolutions.get_mut(&resolution) {
                    work.walk.failed(metadata.recipient.id);
                }
                effects.extend(self.advance_contact_resolution(resolution, entropy)?);
            }
            Pending::CopyFind(copy, shelf) => {
                if let Some(work) = self.copy_work.get_mut(&copy)
                    && let Some(walk) = work.lookups.get_mut(&shelf)
                {
                    walk.failed(metadata.recipient.id);
                }
                effects.extend(self.advance_copies(key, entropy)?);
            }
            Pending::Register => {
                effects.extend(self.registration_failed(metadata.request, None, entropy)?);
            }
            Pending::Probe(probe) => {
                let now = self.current_wall();
                self.rings
                    .get_mut(&key)
                    .expect("ring")
                    .ring
                    .finish_admission(metadata.request.context, *probe, false, now);
            }
            Pending::BookMaintenance(probe) => self.finish_book_maintenance(
                metadata.request.context,
                probe,
                MaintenanceResult::Inconclusive,
            ),
            Pending::HelperProbe(..) => {}
            Pending::Reader => self.close_failed_reader(metadata.request),
            Pending::Carry | Pending::PrimaryDeposit(_) | Pending::Wake { .. } => {}
            Pending::Forward {
                upstream, scope, ..
            } => {
                if let Some(owner) = scope {
                    self.rings
                        .get_mut(&key)
                        .expect("ring")
                        .helper
                        .retire_failed_owned_pair(owner, metadata.recipient);
                }
                effects.push(self.reply(*upstream, Response::Refused { closer: Vec::new() })?);
            }
        }
        Ok(effects)
    }
    fn needs_reader_waiter(&self, consumer: PullId, ask: Ask) -> bool {
        let Some(work) = self
            .rings
            .get(&ask.context.ring)
            .filter(|work| work.ring.accepts(ask.context))
        else {
            return false;
        };
        if let Some(copy) = self.copy_consumers.get(&consumer) {
            copy.context == ask.context
                && self.copy_work.get(copy).is_some_and(|copy_work| {
                    copy_work.consumer == consumer
                        && copy_work.epoch == work.ring.epoch()
                        && copy_work.needs_check(ask)
                })
        } else {
            self.pulls
                .get(&consumer)
                .is_some_and(|discovery| discovery.pull.needs_ask(ask))
        }
    }
    fn resume_waiters(
        &mut self,
        measurements: bool,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let mut effects = Vec::new();
        // Each group keeps FIFO order. Leave blocked waiters in place so one
        // width-blocked intent does not lose its turn when it becomes eligible.
        for wait in self.asks.waiting_intents() {
            if self.is_measurement_pull(wait.consumer) != measurements
                || !self.asks.has_waiting_intent(wait)
            {
                continue;
            }
            let mut ask = wait.ask;
            if !self.needs_reader_waiter(wait.consumer, ask) {
                self.asks.remove_waiting_intent(wait);
                self.observe_ask(wait.consumer, ask, AskDecision::Stale);
                continue;
            }
            if matches!(ask.kind, AskKind::Get { .. }) {
                ask.kind = AskKind::Get {
                    fingerprint: if self.copy_consumers.contains_key(&wait.consumer) {
                        empty_fingerprint()?
                    } else if let Some(ids) = self.pulls[&wait.consumer].pull.measurement_ids() {
                        depth_work::measurement_fingerprint(ids)?
                    } else {
                        self.fingerprint(ask.context.ring, ask.shelf)?
                    },
                };
            }
            if self.index_paused(wait.consumer, ask)
                || !self.fits_pull_width(wait.consumer, ask)
                || (self
                    .asks
                    .matching_owner(ask, self.measurement_ask_owner(wait.consumer, ask))
                    .is_none()
                    && (self.asks.remote_owner(ask).is_some()
                        || self.asks.foreground() >= self.asks.foreground_budget()))
            {
                continue;
            }
            self.observe_ask(wait.consumer, ask, AskDecision::Resumed);
            self.schedule_ask(wait.consumer, ask, entropy, &mut effects)?;
        }
        Ok(effects)
    }
    fn recognition_challenge(
        &mut self,
        metadata: NetworkMetadata,
        response: Response,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let Response::RecognitionChallenge { salt } = response else {
            return Ok(Vec::new());
        };
        let token = metadata.request;
        if !self.attempts.get(&token).is_some_and(|attempt| {
            matches!(
                attempt.verb,
                Verb::Get {
                    recognition: Recognition::Fingerprint(_),
                    ..
                }
            ) && matches!(attempt.purpose, Pending::Reader)
        }) || !self.asks.advance_recognition(token)
        {
            if let Some(attempt) = self.attempts.remove(&token) {
                let mut effects = self.fail_purpose(attempt.purpose, attempt.metadata, entropy)?;
                effects.extend(self.advance_pulls(entropy)?);
                return Ok(effects);
            }
            return Ok(Vec::new());
        }
        let Some(ask) = self.asks.ask(token) else {
            return Ok(Vec::new());
        };
        let copy_only = self
            .asks
            .consumers(token)
            .iter()
            .all(|consumer| self.copy_consumers.contains_key(consumer));
        let measurement = self.asks.measurement(token);
        let fingerprint = if let Some(id) = measurement {
            depth_work::measurement_fingerprint(
                self.pulls[&id]
                    .pull
                    .measurement_ids()
                    .expect("measurement owner"),
            )?
        } else if copy_only {
            empty_fingerprint()?
        } else {
            self.fingerprint(ask.context.ring, ask.shelf)?
        };
        let bloom = if let Some(id) = measurement {
            bloom_for_ids(
                salt,
                self.pulls[&id]
                    .pull
                    .measurement_ids()
                    .expect("measurement owner")
                    .iter(),
            )
        } else if copy_only {
            Bloom::empty(salt, v0::MIN_BLOOM_BITS)
        } else if let Some(ids) = self
            .inventory_pull_on(ask.context.ring, ask.shelf)
            .and_then(|id| self.contact_gate.inventory(id))
        {
            bloom_for_ids(salt, ids.iter())
        } else if let Some(ids) = self
            .inventory_pull_on(ask.context.ring, ask.shelf)
            .and_then(|id| self.candidate_known_ids(id, ask.shelf))
        {
            bloom_for_ids(salt, ids.iter())
        } else {
            self.reader_bloom(ask.shelf, salt)
        };
        let bloom = match bloom {
            Ok(bloom) => bloom,
            Err(WireError::ResourceLimit) => {
                // Close this attempt the same way as a request that exceeds
                // the mover's message budget.
                let attempt = self.attempts.get(&token).expect("validated reader attempt");
                return self.completion(
                    NetworkCompletion {
                        metadata: attempt.completion_metadata(),
                        outcome: NetworkOutcome::GaveUp,
                    },
                    entropy,
                );
            }
            Err(_) => return Err(StepError::InvalidInput),
        };
        let copy_may_share = measurement.is_none()
            && matches!(ask.kind, AskKind::Get { fingerprint } if fingerprint == empty_fingerprint()?);
        let Some(attempt) = self.attempts.get_mut(&token) else {
            return Ok(Vec::new());
        };
        if copy_may_share && bloom.has_high_false_positive_risk() {
            attempt.finite_copy_seen = Some(HashSet::new());
        }
        attempt.verb = Verb::Get {
            shelf: ask.shelf.placement(),
            recognition: Recognition::Bloom {
                fingerprint,
                bloom: Box::new(bloom),
            },
        };
        attempt.delivered = false;
        let send = attempt.send_current_round()?;
        for consumer in self.asks.consumers(token) {
            if let Some(discovery) = self.pulls.get_mut(&consumer) {
                discovery
                    .pull
                    .holder_recognition_sent(ask.remote, fingerprint);
            }
        }
        Ok(vec![send])
    }
    fn queue_received_box(&mut self, boxed: &VerifiedBox, consumers: &[PullId], holder: NodeId) {
        self.queue_received_box_at(boxed, consumers, holder, self.current_wall());
    }

    fn queue_received_box_at(
        &mut self,
        boxed: &VerifiedBox,
        consumers: &[PullId],
        holder: NodeId,
        received: WallTime,
    ) {
        let blob = boxed.id();
        let hash = boxed.body_hash();
        if self.opening_body_blocked(blob)
            || self.candidate_body_only(boxed)
            || !self.requires_process(&hash)
        {
            return;
        }
        let held = self.holding_index.original(&self.state.held, blob, hash);
        let received = held.map_or(received, |(_, _, received)| *received);
        let work = BodyWork {
            // Archive holdings already defer custody to the body lane. Keep
            // their descriptors in inventory; inline work retains its proof
            // with the immutable bytes it already had to keep.
            boxed: held.map_or_else(|| boxed.clone(), |(_, held, _)| held.clone()),
            received,
            replay: false,
        };
        let candidates = consumers.iter().copied().filter(|id| {
            self.pulls
                .get(id)
                .is_some_and(|discovery| discovery.pull.reconnect_may_include(holder))
        });
        let later = if let Some(inventory) = &mut self.reconnect_inventory {
            inventory.record_answer(work, candidates, holder)
        } else {
            Some(work)
        };
        if let Some(later) = later {
            self.next_batch.entry(blob).or_insert(later);
        }
    }

    fn open_box_at(
        &mut self,
        received: WallTime,
        source: VerifiedBox,
        replay: bool,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<(bool, Vec<NodeEvent>), StepError> {
        let frame = source
            .open_frame(read)
            .map_err(|_| StepError::InvalidInput)?;
        let wall = self.current_wall();
        let private_live = self.private_receive_is_live();
        let blob = source.id();
        let body = source.body_hash();
        let mut examined = ExaminedScopes::new();
        let mut staged = Vec::new();
        // Select at the original paid placement, not the transport/holding
        // shelf. Shared paid prefixes can still yield several open contexts.
        for (&conv_id, conv) in &self.state.conversations {
            let key = OpenKey {
                blob,
                conversation: conv_id,
            };
            let knowledge = &conv.knowledge;
            let eligible = conv.receive_epochs(wall, private_live);
            if self.pending_open.contains_key(&key)
                || self
                    .state
                    .process_coverage
                    .covers(&body, knowledge, &eligible)
            {
                continue;
            }
            let recovery = knowledge.clock.recovery_epochs(wall);
            // Keep the existing bounded derivation allowance even while the
            // receive base is catching up in calendar slices. Eligible epochs
            // need not include that base.
            let archive_span = recovery.end() - recovery.start();
            let epochs: Vec<_> = eligible.clone().rev().collect();
            let probe = EntryScanner::probe_placement(
                knowledge,
                &frame,
                source.placement(),
                &epochs,
                self.config.max_derive_ahead_epochs.max(archive_span),
            );
            let piece = match &probe {
                BodyProbe::Authenticated(piece) => piece.as_ref(),
                BodyProbe::Ready(scanner) => scanner.authenticated(),
                BodyProbe::NoSeal => {
                    examined.insert(conv_id, ExaminedScope::examined(knowledge, &eligible));
                    continue;
                }
                BodyProbe::Rejected => continue,
            };
            let sighting = PieceSighting::new(piece.signer(), piece.epoch, &piece.piece, body)
                .map_err(|_| StepError::InvalidInput)?;
            let cert = piece.cert;
            let frag = piece.piece.frag;
            let scanner = match probe {
                BodyProbe::Ready(scanner) => Some(scanner),
                _ => None,
            };
            staged.push((key, scanner, knowledge.generation, sighting, cert, frag));
        }

        // Prepare every fallible observation before applying any facts for this
        // exact body. A failed probe leaves the body at the head of its lane.
        let mut changed = false;
        let mut events = Vec::new();
        let examined = Arc::new(examined);
        if !staged.is_empty()
            && let Some(facts) = &mut self.activity
        {
            facts.push(ActivityFact::Recognized(body));
        }
        for (key, scanner, generation, sighting, cert, frag) in staged {
            let conv_id = key.conversation;
            let held = &self.state.held;
            let observation =
                self.state
                    .piece_history
                    .record_sighting(conv_id, &sighting, |hash| {
                        hash == body || held.iter().any(|(_, boxed, _)| boxed.body_hash() == hash)
                    });
            changed |= observation.changed;
            if observation.first_sighting {
                events.push(NodeEvent::PieceArrived {
                    blob_ref: frag.blob_ref,
                    index: frag.index,
                    count: frag.count,
                    kind: frag.kind,
                });
            }
            if observation.new_conflict {
                self.state.process_coverage.dispute_piece(sighting.id);
                events.push(NodeEvent::PayloadConflict {
                    blob_ref: frag.blob_ref,
                    index: frag.index,
                });
                events.push(NodeEvent::ContentFlagged {
                    conv_id,
                    author_cert: cert,
                });
            }
            if self.state.piece_history.conflicted(sighting.id)
                && self.new_archive_boxes.is_some()
                && !source.is_archived()
                && !self
                    .state
                    .fork_uploads
                    .iter()
                    .any(|existing| existing.body_hash() == body)
            {
                self.state.fork_uploads.push(source.clone());
                changed = true;
            }
            if let Some(scanner) = scanner {
                self.pending_open.insert(
                    key,
                    PendingOpen {
                        scanner,
                        received,
                        source: source.clone(),
                        replay,
                        generation,
                        examined: Arc::clone(&examined),
                    },
                );
            }
        }
        changed |= self
            .state
            .process_coverage
            .extend_examined(&body, &examined);
        Ok((changed, events))
    }
    fn accept_opened(
        &mut self,
        scanner: &ProcessScanner,
        entry: Option<VerifiedEntry>,
        source: &VerifiedBox,
        replay: bool,
        expires: WallTime,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<(Vec<NodeEvent>, Option<ProcessCounters>), StepError> {
        use crate::opening::{BlockedOpening, OpeningEntry};
        use first_contact_opening::{OpeningAction, classify_contact_entry};
        let wall = self.current_wall();
        let private_live = self.private_receive_is_live();
        let conv_id = scanner.conv_id();
        let authenticated = scanner.authenticated();
        let piece_id = PieceId::of(authenticated.signer(), &authenticated.piece);
        let acceptance = self
            .state
            .accepted_knocks
            .iter()
            .find(|row| row.accepted.keys.conv_id == conv_id)
            .map(|row| &row.accepted);
        let conv = self
            .state
            .conversations
            .get_mut(&conv_id)
            .ok_or(StepError::InvalidInput)?;
        let mut events = Vec::new();
        let piece_conflict = self.state.piece_history.conflicted(piece_id);
        let mut pin_source = false;
        let mut opened_receipt = false;
        let mut released_processing = false;
        let hash = source.body_hash();
        let admission = if piece_conflict {
            EntryAdmission::EvidenceOnly
        } else {
            EntryAdmission::Install
        };
        let local_depth = self.kcontrol.read_depth();
        let peer = conv
            .author
            .as_ref()
            .is_none_or(|author| author.identity.local.cert.device_pub != authenticated.signer());
        if let Some(entry) = entry {
            let mut action = if peer && !piece_conflict {
                classify_contact_entry(conv.opening.as_ref(), acceptance, &entry)
            } else {
                OpeningAction::Ordinary
            };
            let entry_admission = if !action.installs() {
                EntryAdmission::EvidenceOnly
            } else {
                admission
            };
            let installation = conv
                .reader
                .record_received(&entry, hash, entry_admission, expires);
            if peer
                && !piece_conflict
                && let Some(opening) = &mut conv.opening
            {
                let key = (entry.position, entry.entry_id);
                if let OpeningAction::Wait(parent, predecessor) = action
                    && installation == Installation::EvidenceOnly
                {
                    let box_id = source.id();
                    if let std::collections::btree_map::Entry::Vacant(link) =
                        opening.blocked.entry(key)
                    {
                        link.insert(BlockedOpening {
                            parent,
                            box_id,
                            predecessor,
                        });
                        self.state
                            .batch
                            .processing
                            .entry(box_id)
                            .or_insert_with(|| {
                                (
                                    source.clone(),
                                    WallTime(expires.0.saturating_sub(Self::ttl())),
                                )
                            });
                    }
                    action = OpeningAction::Reject;
                } else {
                    released_processing |= opening.blocked.remove(&key).is_some();
                }
                let opening_disputed = installation == Installation::Fork
                    && [
                        opening.peer.fate,
                        opening.peer.genesis,
                        opening.peer.first_content,
                    ]
                    .into_iter()
                    .flatten()
                    .any(|point| point.position == entry.position);
                if opening_disputed {
                    action = OpeningAction::Fail;
                }
                let apply = matches!(installation, Installation::New | Installation::Older)
                    || opening_disputed
                    || matches!(action, OpeningAction::Fail)
                        && installation == Installation::EvidenceOnly;
                if apply {
                    let before = ConversationState::installed(conv);
                    let point = OpeningEntry {
                        position: entry.position,
                        entry_id: entry.entry_id,
                    };
                    action.apply(conv, point);
                    let after = ConversationState::installed(conv);
                    if before != after {
                        events.push(NodeEvent::ConversationChanged(after));
                    }
                    if let Some(row) = self
                        .state
                        .acceptance_candidates
                        .iter_mut()
                        .find(|row| row.accepted.keys.conv_id == conv_id)
                        && let crate::first_contact::CandidateRoot::Settled { witness, .. } =
                            &mut row.root
                        && entry_admission == EntryAdmission::Install
                        && witness.is_none()
                    {
                        *witness = Some(point);
                        let thread_id = row.thread_id;
                        if let Some(receipt) = self
                            .state
                            .terminal_knocks
                            .iter_mut()
                            .find(|receipt| receipt.thread_id == thread_id)
                        {
                            receipt
                                .bind_late_witness(&self.state.acceptance_candidates)
                                .map_err(|_| StepError::InvalidInput)?;
                        }
                    }
                }
            }
            if peer {
                conv.reader.record_attestation(&entry);
                if installation != Installation::Duplicate
                    && local_depth.abs_diff(entry.k_attested) > 1
                {
                    events.push(NodeEvent::KBand {
                        conv_id,
                        author_cert: entry.author_cert,
                        local_depth,
                        peer_depth: entry.k_attested,
                    });
                }
            }
            match (installation, entry.content()) {
                (Installation::Fork, _) => {
                    self.state
                        .process_coverage
                        .dispute_position(conv_id, entry.stream_position());
                    let archive = conv.knowledge.clock.recovery_epochs(wall);
                    let epochs = conv.receive_epochs(wall, private_live);
                    let maximum_derive = self
                        .config
                        .max_derive_ahead_epochs
                        .max(archive.end() - archive.start());
                    conv.reader.recover_fork_branches(
                        entry.stream_position(),
                        &conv.knowledge,
                        &epochs,
                        maximum_derive,
                        &mut |previous| {
                            read(previous).or_else(|| {
                                // Standalone core can retain inline ciphertext.
                                // Production holdings have already reached the archive.
                                self.new_archive_boxes
                                    .is_none()
                                    .then(|| {
                                        self.state
                                            .held
                                            .iter()
                                            .map(|(_, boxed, _)| boxed)
                                            .chain(
                                                self.state
                                                    .batch
                                                    .processing
                                                    .values()
                                                    .map(|(boxed, _)| boxed),
                                            )
                                            .chain(
                                                self.state
                                                    .outbox
                                                    .iter()
                                                    .map(|journal| &journal.boxed),
                                            )
                                            .find(|boxed| {
                                                !boxed.is_archived()
                                                    && boxed.body_hash() == previous
                                            })
                                            .map(|boxed| boxed.bytes().to_vec())
                                    })
                                    .flatten()
                            })
                        },
                    );
                    self.state.certificate_burns.record_fork(
                        entry.author_cert,
                        conv_id,
                        entry.position,
                    );
                    pin_source |= conv
                        .reader
                        .fork_bodies(entry.stream_position())
                        .contains(&hash);
                    events.push(NodeEvent::ContentFlagged {
                        conv_id,
                        author_cert: entry.author_cert,
                    });
                }
                (
                    Installation::New | Installation::Older | Installation::Duplicate,
                    Some(content),
                ) if entry_admission == EntryAdmission::Install
                    && !self.state.acknowledged.contains(&entry.entry_id)
                    && (installation != Installation::Duplicate
                        || replay && conv.reader.is_original_unforked_receipt(&entry)) =>
                {
                    if installation != Installation::Duplicate {
                        conv.reader.open_original_receipt(&entry, expires);
                        opened_receipt = true;
                    }
                    let flag_now = installation != Installation::Duplicate
                        && self.state.certificate_burns.flags_new_content(
                            &entry.author_cert,
                            &conv_id,
                            entry.position,
                        );
                    if conv.reader.receipt_flag(&entry, flag_now) {
                        events.push(NodeEvent::ContentFlagged {
                            conv_id,
                            author_cert: entry.author_cert,
                        });
                    }
                    events.push(NodeEvent::Message {
                        conv_id,
                        author_cert: entry.author_cert,
                        entry_id: entry.entry_id,
                        position: entry.position,
                        payload: content.to_vec(),
                    })
                }
                _ => {}
            }
            if installation != Installation::Duplicate
                && (conv.opening.is_none() || entry_admission == EntryAdmission::Install)
            {
                self.state.batch.completed.insert(entry.entry_id);
            }
        }
        let complete = scanner.completed_positions().filter(|(positions, _)| {
            !piece_conflict
                && (conv.opening.is_none()
                    || !peer
                    || positions.iter().all(|&position| {
                        conv.reader
                            .has_install_at((authenticated.cert, scanner.stream(), position))
                    }))
        });
        let coverage = complete.and_then(|(positions, all_verified)| {
            (all_verified
                && positions.iter().all(|&position| {
                    !conv
                        .reader
                        .has_dispute_at((authenticated.cert, scanner.stream(), position))
                }))
            .then(|| positions.iter().map(|position| position.counter).collect())
        });
        if opened_receipt {
            self.note_snapshot_expiry(expires);
        }
        if pin_source && self.new_archive_boxes.is_some() && !source.is_archived() {
            self.state.fork_uploads.push(source.clone());
        }
        // Completion of the piece and exact coverage of every member are
        // separate: garbage and disputed entries cannot supply coverage.
        if complete.is_some()
            && self
                .state
                .piece_history
                .record_completion(piece_id, conv_id)
        {
            events.push(NodeEvent::PayloadComplete {
                blob_ref: authenticated.piece.frag.blob_ref,
            });
        }
        if released_processing {
            self.state.retire_unowned_processing();
        }
        Ok((events, coverage))
    }

    fn requires_process(&self, hash: &[u8; 32]) -> bool {
        self.requires_process_in_phase(hash, self.private_receive_is_live())
    }

    fn requires_process_in_phase(&self, hash: &[u8; 32], private_live: bool) -> bool {
        self.state.conversations.is_empty()
            || self.state.conversations.values().any(|conv| {
                let epochs = conv.receive_epochs(self.current_wall(), private_live);
                !self
                    .state
                    .process_coverage
                    .covers(hash, &conv.knowledge, &epochs)
            })
    }

    fn context_covered(&self, hash: &[u8; 32], knowledge: &crate::identity::Knowledge) -> bool {
        let now = self.current_wall();
        let private_live = self.private_receive_is_live();
        let epochs = self
            .state
            .conversations
            .get(&knowledge.conv_id)
            .map_or_else(
                || knowledge.receive_epochs(now, private_live),
                |conv| conv.receive_epochs(now, private_live),
            );
        self.state.process_coverage.covers(hash, knowledge, &epochs)
    }

    fn retry_members<'a>(
        &'a self,
        hash: [u8; 32],
        conv: &'a crate::recovery::Conversation,
        proof: &'a ProcessProof,
    ) -> impl Iterator<Item = ReceiptMember> + 'a {
        let knowledge = &conv.knowledge;
        let eligible = conv
            .receive_epochs(self.current_wall(), self.private_receive_is_live())
            .contains(&proof.epoch)
            && !self.state.piece_history.conflicted(proof.piece)
            && knowledge
                .row(&proof.cert)
                .is_some_and(|row| row.current_writer() && row.stream_index == proof.stream);
        proof
            .counters
            .iter()
            .filter(move |_| eligible)
            .filter_map(move |&counter| {
                let member = conv.reader.original_receipt(
                    hash,
                    proof.cert,
                    proof.stream,
                    Position {
                        epoch: proof.epoch,
                        counter,
                    },
                )?;
                (!self.state.acknowledged.contains(&member.entry_id)).then_some(member)
            })
    }

    fn receipt_retry_positions(
        &self,
        hash: [u8; 32],
    ) -> impl Iterator<Item = (StreamKey, Position)> + '_ {
        self.state
            .conversations
            .iter()
            .filter_map(move |(&conversation, conv)| {
                let proof = self
                    .state
                    .process_coverage
                    .matching(&hash, &conv.knowledge)?;
                self.retry_members(hash, conv, proof).next()?;
                Some((
                    StreamKey {
                        conversation,
                        stream: proof.stream,
                    },
                    Position {
                        epoch: proof.epoch,
                        counter: *proof.counters.first()?,
                    },
                ))
            })
    }

    fn schedule_receipt_retry(&mut self) -> Result<Effects, StepError> {
        if self.receipt_retries.is_empty()
            || self
                .deadlines
                .values()
                .any(|task| task.receipt_retry_at().is_some())
        {
            return Ok(Vec::new());
        }
        let at = self.current_wall();
        Ok(vec![self.arm(
            DeadlineScope::Node,
            at,
            Task::RetryReceipt(at),
        )?])
    }

    fn receipt_retry_competes(&self) -> bool {
        // The driver's due-token snapshot can dispatch either lane first.
        // If retry already ran, its replacement is for the next snapshot
        // (and its final turn has no replacement at all).
        self.receipt_retry_ran_in_wave
            || self.deadlines.values().any(|task| {
                task.receipt_retry_at()
                    .is_some_and(|at| at <= self.current_wall())
            })
    }

    fn resume_receipt_retry(&mut self, read: &mut ReadBoxBody<'_>) -> Result<Effects, StepError> {
        let candidates = self
            .receipt_retries
            .iter()
            .map(|&hash| (hash, self.receipt_retry_positions(hash).min()));
        let Some(hash) = next_receipt_retry(candidates) else {
            return self.schedule_open_entries();
        };
        self.receipt_retries.remove(&hash);
        self.receipt_retry_ran_in_wave = true;
        let mut effects = self.schedule_receipt_retry()?;
        // A scanner turn with only retry-blocked streams stays parked.
        // Reconsider those streams after retiring this re-offer, even if
        // its original body is no longer available.
        if !self.pending_open.is_empty() {
            effects.extend(self.schedule_open_entries()?);
        }
        let now = self.current_wall();
        let Some((source, received)) = self
            .state
            .held
            .iter()
            .map(|(_, boxed, received)| (boxed, *received))
            .chain(
                self.state
                    .outbox
                    .iter()
                    .map(|entry| (&entry.boxed, entry.received)),
            )
            .find(|(boxed, received)| {
                boxed.body_hash() == hash
                    && !crate::clock::receipt_expired(*received, Self::ttl(), now)
            })
        else {
            return Ok(effects);
        };
        let mut frame = None;
        for (&conv_id, conv) in &self.state.conversations {
            let Some(proof) = self.state.process_coverage.matching(&hash, &conv.knowledge) else {
                continue;
            };
            let members: Vec<_> = self.retry_members(hash, conv, proof).collect();
            if members.is_empty() {
                continue;
            }
            if frame.is_none() {
                frame = source.open_frame(read).ok();
            }
            let Some(frame) = &frame else { break };
            let recovery = conv.knowledge.clock.recovery_epochs(now);
            let maximum_derive = self
                .config
                .max_derive_ahead_epochs
                .max(recovery.end() - recovery.start());
            let Ok(entries) = reopen_receipts(
                &conv.knowledge,
                frame,
                proof.cert,
                proof.stream,
                proof.epoch,
                maximum_derive,
                &members,
            ) else {
                continue;
            };
            for (entry, flagged) in entries {
                let Some(content) = entry.content() else {
                    continue;
                };
                if flagged {
                    effects.push(Self::emit(
                        NodeEvent::ContentFlagged {
                            conv_id,
                            author_cert: entry.author_cert,
                        },
                        None,
                    ));
                }
                let expires = WallTime(received.0.saturating_add(Self::ttl()));
                self.message_validity.insert(entry.entry_id, expires);
                effects.push(Self::emit(
                    NodeEvent::Message {
                        conv_id,
                        author_cert: entry.author_cert,
                        entry_id: entry.entry_id,
                        position: entry.position,
                        payload: content.to_vec(),
                    },
                    None,
                ));
            }
        }
        Ok(effects)
    }

    fn stage_receipt_retries(&mut self) -> Result<Effects, StepError> {
        let now = self.current_wall();
        let retries: BTreeSet<_> = self
            .state
            .held
            .iter()
            .map(|(_, boxed, received)| (boxed, *received))
            .chain(
                self.state
                    .outbox
                    .iter()
                    .map(|entry| (&entry.boxed, entry.received)),
            )
            .filter(|(_, received)| !crate::clock::receipt_expired(*received, Self::ttl(), now))
            .map(|(boxed, _)| boxed.body_hash())
            .filter(|&hash| self.receipt_retry_positions(hash).next().is_some())
            .collect();
        self.receipt_retries.extend(retries);
        // The owner that fills this lane also owns its runnable task.
        self.schedule_receipt_retry()
    }
    fn stage_retained_entries(
        &mut self,
        include_replay: bool,
        imported: Option<[u8; 32]>,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let needs_body = |boxed: &VerifiedBox| {
            let id = boxed.id();
            let hash = boxed.body_hash();
            if self.opening_body_blocked(id) {
                return false;
            }
            if self
                .state
                .batch
                .remaining
                .as_ref()
                .is_some_and(|ids| ids.contains(&id))
            {
                !self
                    .batch_bodies
                    .iter()
                    .any(|queued| queued.boxed.id() == id)
                    && if let Some(conversation) = imported {
                        !self.context_covered(
                            &hash,
                            &self.state.conversations[&conversation].knowledge,
                        ) && !self.pending_open.contains_key(&OpenKey {
                            blob: id,
                            conversation,
                        })
                    } else {
                        !self.has_pending_body(id)
                    }
            } else {
                include_replay
                    && !self.candidate_body_only(boxed)
                    && if let Some(conversation) = imported {
                        !self.context_covered(
                            &hash,
                            &self.state.conversations[&conversation].knowledge,
                        )
                    } else {
                        self.requires_process(&hash)
                    }
            }
        };
        let mut boxes: BTreeMap<_, _> = self
            .state
            .batch
            .processing
            .iter()
            .filter(|(_, (boxed, _))| needs_body(boxed))
            .map(|(&id, (boxed, received))| {
                (
                    id,
                    BodyWork {
                        boxed: boxed.clone(),
                        received: *received,
                        replay: include_replay && imported.is_none(),
                    },
                )
            })
            .collect();
        for (_, boxed, received) in &self.state.held {
            if !needs_body(boxed) {
                continue;
            }
            boxes.entry(boxed.id()).or_insert_with(|| BodyWork {
                boxed: boxed.clone(),
                received: *received,
                replay: true,
            });
        }
        for entry in &self.state.outbox {
            let id = entry.boxed.id();
            if needs_body(&entry.boxed)
                && let std::collections::btree_map::Entry::Vacant(slot) = boxes.entry(id)
            {
                // The journal can retire (including on an epoch turn) before
                // this inventory seals. Keep its exact bytes until the seal
                // can establish independent Processing or holding custody.
                let boxed = entry
                    .boxed
                    .materialize(read)
                    .map_err(|_| StepError::InvalidInput)?;
                slot.insert(BodyWork {
                    boxed,
                    received: entry.received,
                    replay: true,
                });
            }
        }
        for (id, body) in boxes {
            if self
                .state
                .batch
                .remaining
                .as_ref()
                .is_some_and(|remaining| remaining.contains(&id))
            {
                self.batch_bodies.push_back(body);
            } else if let Some(inventory) = &mut self.reconnect_inventory {
                inventory.retain_body(body);
            } else {
                self.next_batch.entry(id).or_insert(body);
            }
        }
        // A failed materialization must not strand the retry task's arming
        // effect. Gather every body before filling and scheduling that lane.
        if include_replay {
            self.stage_receipt_retries()
        } else {
            Ok(Vec::new())
        }
    }

    fn reconnect_inventory_ready(&self) -> bool {
        self.reconnect_inventory
            .as_ref()
            .is_some_and(|inventory| inventory.ready(|id| self.pulls.contains_key(&id)))
    }

    fn take_reconnect_selection(&mut self) -> Option<VecDeque<BodyWork>> {
        let (initial, later) = self.reconnect_inventory.take()?.finish();
        for body in later {
            self.next_batch.entry(body.boxed.id()).or_insert(body);
        }
        Some(initial)
    }

    fn close_reconnect_inventory(&mut self) {
        if let Some(selection) = self.take_reconnect_selection()
            && (!selection.is_empty() || self.private_wipe_needed(self.current_wall()))
        {
            self.closed_reconnects.push_back(selection);
        }
    }

    fn private_wipe_needed(&self, cutoff: WallTime) -> bool {
        self.state
            .conversations
            .values()
            .any(|conv| !conv.opening_needs_history() && conv.knowledge.needs_private_wipe(cutoff))
    }

    // Called only with no write in flight. The authority comes from the
    // matching marker receipt or a reopened durable image, never the live clock.
    fn advance_marker_wipe(&mut self) -> Result<bool, StepError> {
        let Some(cutoff) = self.marker_wipe else {
            return Ok(false);
        };
        let mut changed = false;
        for conv in self.state.conversations.values_mut() {
            if conv.opening_needs_history() {
                continue;
            }
            changed |= conv
                .knowledge
                .wipe_private_slice(cutoff, self.config.max_derive_ahead_epochs)
                .map_err(|_| StepError::InvalidInput)?;
        }
        if !changed {
            self.marker_wipe = None;
        }
        Ok(changed)
    }

    fn schedule_open_entries(&mut self) -> Result<Effects, StepError> {
        if self.reconnect_inventory_ready()
            && self
                .reconnect_inventory
                .as_ref()
                .is_some_and(|inventory| !inventory.has_work())
            && !self.private_wipe_needed(self.current_wall())
        {
            self.reconnect_inventory = None;
        }
        let ready = self.state.batch.remaining.is_some()
            || !self.closed_reconnects.is_empty()
            || self.reconnect_inventory_ready()
            || self.reconnect_inventory.is_none() && !self.next_batch.is_empty();
        if !ready || self.deadlines.values().any(Task::is_open_entries) {
            return Ok(Vec::new());
        }
        Ok(vec![self.arm(
            DeadlineScope::Node,
            self.current_wall(),
            Task::OpenEntries,
        )?])
    }

    fn seal_receive_batch(&mut self) -> Result<bool, StepError> {
        if self.state.batch.remaining.is_some() {
            return Ok(false);
        }
        let closed = self.closed_reconnects.pop_front();
        let reconnect = closed.is_some() || self.reconnect_inventory_ready();
        let selection = if let Some(selection) = closed {
            selection
        } else if reconnect {
            self.take_reconnect_selection().expect("ready inventory")
        } else if self.reconnect_inventory.is_none() {
            std::mem::take(&mut self.next_batch).into_values().collect()
        } else {
            return Ok(false);
        };
        let now = self.current_wall();
        // Taking the inventory clears its owner before the new recovery batch
        // is marked active. Evaluate coverage under the incoming phase, not
        // under the momentary narrower private live receive scope.
        let private_live = !reconnect && self.private_receive_is_live();
        self.batch_bodies = selection
            .into_iter()
            .filter(|body| {
                !crate::clock::receipt_expired(body.received, Self::ttl(), now)
                    && self.requires_process_in_phase(&body.boxed.body_hash(), private_live)
            })
            .collect();
        if self.batch_bodies.is_empty() && !(reconnect && self.private_wipe_needed(now)) {
            return Ok(false);
        }
        self.state.batch.number = self
            .state
            .batch
            .number
            .checked_add(1)
            .ok_or(StepError::InvalidInput)?;
        self.state.batch.marker_durable = false;
        self.state.batch.wipe_cutoff = None;
        self.recovery_batch = reconnect;
        self.state.batch.remaining = Some(
            self.batch_bodies
                .iter()
                .map(|body| body.boxed.id())
                .collect(),
        );
        self.retain_processing_bodies_from(0);
        Ok(true)
    }

    fn retain_processing_bodies_from(&mut self, first: usize) {
        // Use the same first holding per ID as restart. A shorter-lived or
        // differently framed holding cannot stand in for this exact work.
        let mut holdings = BTreeMap::new();
        for (_, boxed, received) in &self.state.held {
            holdings.entry(boxed.id()).or_insert((boxed, *received));
        }
        let journal: BTreeSet<_> = self
            .state
            .outbox
            .iter()
            .map(|entry| entry.boxed.body_hash())
            .collect();
        let mut first_receipt = None::<WallTime>;
        for work in self.batch_bodies.iter().skip(first) {
            let id = work.boxed.id();
            let hash = work.boxed.body_hash();
            if holdings.get(&id).is_some_and(|(boxed, received)| {
                *received == work.received && boxed.body_hash() == hash
            }) {
                continue;
            }
            let mut boxed = work.boxed.clone();
            if self.new_archive_boxes.is_some() && journal.contains(&hash) {
                // The adapter can attach the Processing reference to the
                // existing body before committing the seal image.
                boxed = boxed.into_archive();
            }
            self.state
                .batch
                .processing
                .insert(id, (boxed, work.received));
            first_receipt = Some(first_receipt.map_or(work.received, |old| old.min(work.received)));
        }
        if let Some(received) = first_receipt {
            self.note_custody_expiry(received);
        }
    }

    fn archive_processing_bodies(&mut self) {
        for work in &mut self.batch_bodies {
            if let Some((boxed, _)) = self.state.batch.processing.get_mut(&work.boxed.id()) {
                *boxed = boxed.archive_descriptor();
                work.boxed = boxed.clone();
                let hash = boxed.body_hash();
                for writer in self.restored_writers.values_mut() {
                    if let Some(candidate) = writer.candidates.get_mut(&hash) {
                        candidate.boxed = boxed.clone();
                    }
                }
            }
        }
    }

    fn has_pending_body(&self, blob: [u8; 32]) -> bool {
        let first = OpenKey {
            blob,
            conversation: [0; 32],
        };
        self.pending_open
            .range(first..)
            .next()
            .is_some_and(|(key, _)| key.blob == blob)
    }

    fn complete_body_when_idle(&mut self, id: [u8; 32]) -> bool {
        if self.has_pending_body(id) {
            return false;
        }
        if self.opening_body_blocked(id) {
            return self
                .state
                .batch
                .remaining
                .as_mut()
                .is_some_and(|ids| ids.remove(&id));
        }
        self.state.batch.finish_body(&id)
    }

    fn expire_batch_work(&mut self, now: WallTime, private_live: bool) {
        if self
            .batch_bodies
            .front()
            .is_some_and(|work| crate::clock::receipt_expired(work.received, Self::ttl(), now))
            || self.scrub_pending
        {
            self.batch_bodies
                .retain(|work| !crate::clock::receipt_expired(work.received, Self::ttl(), now));
        }
        let mut revisit = BTreeSet::new();
        let conversations = &self.state.conversations;
        self.pending_open.retain(
            |key,
             PendingOpen {
                 scanner, received, ..
             }| {
                let live = conversations.get(&scanner.conv_id()).is_some_and(|conv| {
                    conv.receive_epochs(now, private_live)
                        .contains(&scanner.epoch())
                }) && !crate::clock::receipt_expired(*received, Self::ttl(), now);
                if !live && self.state.batch.processing.contains_key(&key.blob) {
                    revisit.insert(key.blob);
                }
                live
            },
        );
        // A conversation epoch can turn before the body expires. Drop the
        // stale scanner immediately, then re-evaluate any still-live work
        // rather than completing it at the marker without a PROCESS result.
        for id in revisit {
            if !self.has_pending_body(id) {
                let (boxed, received) = &self.state.batch.processing[&id];
                self.batch_bodies.push_back(BodyWork {
                    boxed: boxed.clone(),
                    received: *received,
                    replay: false,
                });
            }
        }
    }

    fn probe_batch_head(
        &mut self,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<(bool, Vec<NodeEvent>), StepError> {
        let work = self.batch_bodies.front().expect("nonempty body lane");
        let id = work.boxed.id();
        let live = !crate::clock::receipt_expired(work.received, Self::ttl(), self.current_wall());
        let (changed, events) = if live && self.requires_process(&work.boxed.body_hash()) {
            // A failed read of staged live work is not PROCESS progress. Missing
            // holdings on restore never enter this queue in the first place.
            self.open_box_at(work.received, work.boxed.clone(), work.replay, read)?
        } else {
            (false, Vec::new())
        };
        self.batch_bodies.pop_front();
        Ok((self.complete_body_when_idle(id) || changed, events))
    }

    fn probe_receive_bodies(&mut self, read: &mut ReadBoxBody<'_>) -> Result<Effects, StepError> {
        let mut changed = false;
        let mut effects = Vec::new();
        // A cooperative input quantum, not a batch size or a work limit.
        for _ in 0..self.batch_bodies.len().min(v0::BATCH) {
            match self.probe_batch_head(read) {
                Ok((progress, events)) => {
                    changed |= progress;
                    effects.extend(events.into_iter().map(|event| Self::emit(event, None)));
                }
                Err(error) if changed => {
                    // A step returning an error cannot return successful effects.
                    // Publish the prefix and its signals first; then report the
                    // original failure without retrying or completing that body.
                    effects.push(self.arm(
                        DeadlineScope::Node,
                        self.current_wall(),
                        Task::ReportOpenFailure(error),
                    )?);
                    return self.persist(AfterDurable::Effects(effects));
                }
                Err(error) => return Err(error),
            }
        }
        effects.extend(self.schedule_open_entries()?);
        if changed {
            self.persist(AfterDurable::Effects(effects))
        } else {
            Ok(effects)
        }
    }

    fn resume_open_entries(&mut self, read: &mut ReadBoxBody<'_>) -> Result<Effects, StepError> {
        if self.seal_receive_batch()? && !self.batch_bodies.is_empty() {
            let effects = self.schedule_open_entries()?;
            return self.persist(AfterDurable::BatchSealed(effects));
        }
        if !self.batch_bodies.is_empty() {
            return self.probe_receive_bodies(read);
        }
        if self.pending_open.is_empty() {
            if self
                .state
                .batch
                .processing
                .keys()
                .any(|&id| !self.opening_body_blocked(id))
            {
                return Err(StepError::InvalidInput);
            }
            // All available work was processed or expired. Restored missing
            // bodies cannot prolong the old batch.
            let wipe_cutoff = self.recovery_batch.then(|| self.current_wall());
            if self.state.batch.finish_at_marker(wipe_cutoff) {
                return self.persist(AfterDurable::BatchMarker);
            }
            return self.schedule_open_entries();
        }
        self.advance_receive_scanners(read)
    }

    fn advance_receive_scanners(
        &mut self,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let mut budget = self.config.max_counter_trials;
        let mut changed = false;
        let mut effects = Vec::new();
        let yield_to_retry = self.receipt_retry_competes();
        let retrying: BTreeSet<_> = self
            .receipt_retries
            .iter()
            .flat_map(|&hash| self.receipt_retry_positions(hash).map(|(stream, _)| stream))
            .collect();
        let mut streams = BTreeMap::<_, Vec<_>>::new();
        let mut excluded = false;
        for (&key, work) in &self.pending_open {
            let stream = StreamKey {
                conversation: key.conversation,
                stream: work.scanner.stream(),
            };
            if !retrying.contains(&stream) {
                streams.entry(stream).or_default().push(key);
            } else {
                excluded = true;
            }
        }
        let had_eligible_stream = !streams.is_empty();
        while budget != 0 && !streams.is_empty() {
            // Finish an interrupted stream slice before rotating again.
            let (key, slice) = match self.open_slice.take() {
                Some((key, slice)) if streams.contains_key(&key) => (key, slice),
                _ => {
                    let key = next_stream(streams.keys().copied(), self.open_turn);
                    self.open_turn = self.open_turn.wrapping_add(1);
                    (key, self.config.max_counter_trials)
                }
            };
            let offered = slice.min(budget);
            let mut unused = offered;
            let (progress, pending) =
                self.advance_receive_stream(&streams[&key], &mut unused, &mut effects, read)?;
            changed |= progress;
            let spent = offered - unused;
            budget -= spent;
            if !pending {
                streams.remove(&key);
            } else if spent < slice {
                self.open_slice = Some((key, slice - spent));
            }
            if yield_to_retry {
                // One logical slice, even if it finished early or produced
                // no output. The existing scheduler will run the next token.
                break;
            }
        }
        // All successful scan turns share this handoff. Keep R2 without
        // spinning OpenEntries ahead of the retry token it is waiting for.
        let continuation = after_scan_turn(
            self.state.batch.remaining.is_some(),
            excluded,
            had_eligible_stream,
            self.deadlines
                .values()
                .any(|task| task.receipt_retry_at().is_some()),
        );
        if continuation.retry {
            effects.extend(self.schedule_receipt_retry()?);
        }
        if continuation.scan {
            effects.extend(self.schedule_open_entries()?);
        }
        if changed {
            // The existing image contains each verified member's
            // reader/conflict and PROCESS progress. Only its receipt releases
            // these ordered effects; the owning batch marker is a later write.
            self.persist(AfterDurable::Effects(effects))
        } else {
            Ok(effects)
        }
    }

    fn advance_receive_stream(
        &mut self,
        scanners: &[OpenKey],
        budget: &mut u64,
        effects: &mut Effects,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<(bool, bool), StepError> {
        let now = self.current_wall();
        let mut changed = false;
        let mut cursors = TrialCursors::new();
        for &key in scanners {
            let Some(work) = self.pending_open.get(&key) else {
                continue;
            };
            if crate::clock::receipt_expired(work.received, Self::ttl(), now)
                || work.scanner.finished()
            {
                self.pending_open.remove(&key);
                changed |= self.complete_body_when_idle(key.blob);
            } else {
                cursors.extend(
                    work.scanner
                        .next_positions()
                        .map(|(position, slot)| (position, key, slot)),
                );
            }
        }

        // Every hit is at or above every previous hit among slots already
        // in hand for this stream: each remaining cursor is at least that
        // high. A later arrival starts at zero and catches up independently.
        while *budget != 0 {
            let Some((key, slot)) = next_trial(&cursors) else {
                break;
            };
            cursors.pop_first();
            let (progress, next) =
                self.advance_receive_scanner(key, slot, budget, effects, read)?;
            changed |= progress;
            if let Some(position) = next {
                cursors.insert((position, key, slot));
            }
        }
        Ok((changed, !cursors.is_empty()))
    }

    fn advance_receive_scanner(
        &mut self,
        id: OpenKey,
        slot: usize,
        budget: &mut u64,
        effects: &mut Effects,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<(bool, Option<Position>), StepError> {
        let scanner = &mut self
            .pending_open
            .get_mut(&id)
            .expect("scanner selected")
            .scanner;
        let entry = scanner.trial_slot(slot, budget);
        let next = scanner.next_position(slot);
        let finished = scanner.finished();
        let mut changed = entry.is_some();
        if !changed && !finished {
            return Ok((false, next));
        }

        let work = self.pending_open.remove(&id).expect("scanner selected");
        let expires = WallTime(work.received.0.saturating_add(Self::ttl()));
        if let Some(entry) = entry.as_ref().filter(|entry| entry.content().is_some()) {
            self.message_validity
                .entry(entry.entry_id)
                .and_modify(|until| *until = (*until).max(expires))
                .or_insert(expires);
        }
        let (events, coverage) = self.accept_opened(
            &work.scanner,
            entry,
            &work.source,
            work.replay,
            expires,
            read,
        )?;
        if let Some(counters) = coverage {
            let authenticated = work.scanner.authenticated();
            // Another family's examined window may have turned while
            // this scanner was live. Retire it on the next calendar step.
            self.expiry_examined |= work.examined.iter().any(|(conv, scope)| {
                !scope.live_for(self.state.conversations.get(conv), self.current_wall())
            });
            self.state.process_coverage.record(
                work.source.body_hash(),
                id.conversation,
                ProcessProof {
                    generation: work.generation,
                    received: work.received,
                    epoch: work.scanner.epoch(),
                    piece: PieceId::of(authenticated.signer(), &authenticated.piece),
                    cert: authenticated.cert,
                    stream: work.scanner.stream(),
                    counters,
                    examined: (*work.examined).clone(),
                },
            );
            self.note_snapshot_expiry(expires);
        }
        changed |= !events.is_empty();
        effects.extend(events.into_iter().map(|event| Self::emit(event, None)));
        if finished {
            changed |= self.complete_body_when_idle(id.blob);
        } else {
            self.pending_open.insert(id, work);
        }
        Ok((changed, next))
    }
}

impl Node {
    fn suspend_network(&mut self) -> Result<Effects, StepError> {
        self.online = false;
        self.close_reconnect_inventory();
        let mut effects = self.cancel_network();
        // Checkpoint the oldest closed selection in the existing offline
        // write if it can own PROCESS now. Otherwise keep it separate and
        // let the earlier marker receipt release it.
        let sealed = !self.closed_reconnects.is_empty() && self.seal_receive_batch()?;
        effects.extend(self.persist(AfterDurable::Offline { sealed })?);
        Ok(effects)
    }

    fn cancel_network(&mut self) -> Effects {
        self.observe_retired_asks(None);
        self.depth_work = DepthWork::default();
        self.attempts.clear();
        self.directory_flights.clear();
        self.discovery_pace = DiscoveryPace::default();
        self.pulls.clear();
        self.acceptance_ready.clear();
        self.acceptance_write_gates.clear();
        self.reply_pulls.clear();
        self.reply_only_pulls.clear();
        self.candidate_pulls.clear();
        self.knock_deposits.clear();
        self.prune_reader_projections();
        self.own_pull_consumers.clear();
        for writer in self.restored_writers.values_mut() {
            for pass in writer.rings.values_mut() {
                if !pass.pending.is_empty() {
                    *pass = InitialOwnPulls::default();
                }
            }
        }
        self.contact_resolutions.clear();
        self.registrations.retire();
        self.registration_lookups.clear();
        self.cascades.clear();
        self.recognition.clear();
        self.validated_sessions.clear();
        self.copy_work.clear();
        self.copy_consumers.clear();
        self.confirmed_posts.clear();
        self.sealed_posts.clear();
        self.card_read = None;
        self.contact_gate = knocks::ContactGate::default();
        self.asks = AskPool::new(v0::DEVICE_CONNECTIONS);
        for work in self.rings.values_mut() {
            work.pending_path_recovery = false;
            work.ring.suspend();
            work.histories.clear_current();
            work.helper.invalidate();
            work.book_maintenance = None;
        }
        for tenant in self.tenants.values_mut() {
            tenant.retire_identity();
        }
        let network: Vec<_> = self
            .deadlines
            .iter()
            .filter(|(_, task)| {
                !task.is_open_entries() && !matches!(task, Task::Emission | Task::CandidateWitness)
            })
            .map(|(token, _)| *token)
            .collect();
        for token in &network {
            self.deadlines.remove(token);
        }
        network.into_iter().map(Effect::CancelDeadline).collect()
    }

    fn retire_pull_context(&mut self, context: GenerationContext) {
        self.acceptance_ready.retain(|_, owner| *owner != context);
        self.depth_work.retire(context, &self.pulls);
        self.asks.retire(context);
        self.attempts.retain(|token, _| token.context != context);
        self.directory_flights
            .retain(|(ctx, _, _), _| *ctx != context);
        self.discovery_pace.retire(context);
        if let Some(work) = self.rings.get_mut(&context.ring) {
            work.pending_path_recovery = false;
            work.recovery_bootstrap = false;
            if let Some(deadline) = work.book_maintenance.take() {
                self.deadlines.remove(&deadline.token);
            }
        }
        for writer in self.restored_writers.values_mut() {
            if let Some(pass) = writer.rings.get_mut(&context.ring)
                && pass.context == Some(context)
                && !pass.pending.is_empty()
            {
                for pull in &pass.pending {
                    self.own_pull_consumers.remove(pull);
                }
                *pass = InitialOwnPulls::default();
            }
        }
        self.pulls
            .retain(|_, discovery| discovery.pull.context != context);
        self.prune_reply_pulls();
        self.prune_reader_projections();
        if let Some(inventory) = &mut self.reconnect_inventory {
            inventory.retire_ring(context.ring);
        }
        if self.reconnect_inventory_ready() {
            self.close_reconnect_inventory();
        }
    }

    fn retire_copy_ring(&mut self, key: RingKey) {
        self.confirmed_posts.retain(|post| post.context.ring != key);
        self.sealed_posts.retain(|post, _| post.context.ring != key);
        let consumers: Vec<_> = self
            .copy_work
            .iter()
            .filter(|(copy, _)| copy.context.ring == key)
            .map(|(_, work)| work.consumer)
            .collect();
        for consumer in consumers {
            self.asks.cancel_pull(consumer);
            self.copy_consumers.remove(&consumer);
        }
        self.copy_work.retain(|copy, _| copy.context.ring != key);
        self.contact_resolutions
            .retain(|(context, _), _| context.ring != key);
        self.validated_sessions
            .retain(|(context, _), _| context.ring != key);
        let (connection, family, _) =
            shelf_ring_key(key, Shelf::new(0, [0; 32]).expect("zero shelf"));
        self.listings
            .retain(|(held_connection, held_family, _), _| {
                (*held_connection, *held_family) != (connection, family)
            });
        self.known_holders
            .retain(|(held_connection, held_family, _), _| {
                (*held_connection, *held_family) != (connection, family)
            });
        self.cascades
            .retain(|(held_connection, held_family, _), _| {
                (*held_connection, *held_family) != (connection, family)
            });
        self.recognition
            .retain(|(token, _, _), _| token.context.ring != key);
        self.deadlines.retain(
            |token, _| !matches!(token.scope,DeadlineScope::Ring(context) if context.ring==key),
        );
    }
    fn private_receive_is_live(&self) -> bool {
        // Online transport alone does not own erase-behind. C16 owns it
        // through discovery, closed selections waiting to seal, PROCESS,
        // and the last scrub of the matching durable marker's fixed cutoff.
        self.online
            && self.reconnect_inventory.is_none()
            && self.closed_reconnects.is_empty()
            && !self.recovery_batch
            && self.marker_wipe.is_none()
    }

    fn calendar(
        &mut self,
        previous_wall: WallTime,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
    ) -> Result<(), StepError> {
        let epoch = Self::network_epoch(clock);
        if epoch != Self::network_epoch_at(previous_wall)
            || self.own_card_first_epoch.is_none() && self.state.self_identity.is_some()
        {
            self.refresh_own_card_shelves(epoch);
        }
        self.record_completed_epochs(previous_wall, clock.wall)?;
        self.observe_contact_epoch();
        let private_live = self.private_receive_is_live();
        for (id, writer) in &mut self.restored_writers {
            writer.expire_candidates(clock.wall);
            if writer.scanner.as_ref().is_some_and(|(scanner, _)| {
                !self.state.conversations[id]
                    .knowledge
                    .receive_epochs(clock.wall, private_live)
                    .contains(&scanner.epoch())
            }) {
                writer.scanner = None;
            }
        }
        self.recognition
            .retain(|_, live| clock.monotonic < live.expires);
        let before = (
            self.state.held.len(),
            self.state.outbox.len(),
            self.state.census.records.len(),
        );
        let imported = std::mem::take(&mut self.expiry_imported);
        let examined = std::mem::take(&mut self.expiry_examined);
        let backwards = clock.wall < previous_wall;
        let wall_due = self
            .snapshot_expiry
            .is_some_and(|expiry| expiry <= clock.wall);
        let epoch_due = backwards
            || imported
            || examined
            || self.state.recovery_floor_changed(previous_wall, clock.wall);
        let archive_managed = self.committed_serving.is_some();
        let at_risk: Vec<_> = if wall_due || epoch_due {
            self.state
                .conversations
                .iter()
                .filter_map(|(&id, conv)| {
                    let opening = conv.opening.as_ref()?;
                    (!opening.peer.failed
                        && (matches!(opening.local, crate::opening::LocalOpening::Committed(..))
                            || !opening.blocked.is_empty()))
                    .then_some(id)
                })
                .collect()
        } else {
            Vec::new()
        };
        self.scrub_pending |= self.state.erase_due(
            clock.wall,
            Self::ttl(),
            wall_due,
            epoch_due,
            backwards,
            !archive_managed,
        );
        let failed: Vec<_> = at_risk
            .into_iter()
            .filter_map(|id| {
                let state = self.conversation_state(id);
                let opening = self.state.conversations[&id].opening.as_ref().unwrap();
                (opening.peer.failed
                    || matches!(opening.local, crate::opening::LocalOpening::Failed(_)))
                .then_some(NodeEvent::ConversationChanged(state))
            })
            .collect();
        self.calendar_events.extend(failed);
        if wall_due {
            // Early removal can leave a stale lower bound, but a sweep always
            // replaces it, so that stale bound cannot trigger another sweep.
            self.snapshot_expiry = self.state.next_expiry(clock.wall, Self::ttl());
        }
        let held_compacted = before.0 != self.state.held.len();
        if held_compacted {
            self.holding_index.rebuild(&self.state.held);
        }
        if !archive_managed {
            self.expire_tenants(clock.wall);
        }
        if (std::mem::take(&mut self.archive_held_compacted)
            || held_compacted
            || before.2 != self.state.census.records.len()
            || (previous_wall != clock.wall
                && self.state.conversations.values().any(|conv| {
                    let family = &conv.knowledge.clock;
                    family.held_epochs(previous_wall) != family.held_epochs(clock.wall)
                })))
            && (!self.registration_lookups.is_empty() || !self.registrations.is_empty())
        {
            let held = self.registration_ladders()?;
            self.retain_registration_ladders(&held);
        }
        self.scrub_pending |= before
            != (
                self.state.held.len(),
                self.state.outbox.len(),
                self.state.census.records.len(),
            );
        let private_live = self.private_receive_is_live();
        for conv in self.state.conversations.values_mut() {
            let private_live = conv.private_live_receive(private_live);
            let knowledge = &mut conv.knowledge;
            self.scrub_pending |= knowledge
                .advance_receive_clock(
                    clock.wall,
                    self.config.max_derive_ahead_epochs,
                    private_live,
                )
                .map_err(|_| StepError::InvalidInput)?;
            if let Some(author) = conv.author.as_mut() {
                self.scrub_pending |= author
                    .advance_clock(
                        knowledge.clock.epoch(clock.wall),
                        self.config.max_derive_ahead_epochs,
                    )
                    .map_err(|_| StepError::InvalidInput)?;
            }
        }
        self.expire_batch_work(clock.wall, private_live);
        self.message_validity.retain(|_, until| *until > clock.wall);
        if private_live {
            self.retire_pending_plaintext(clock.wall);
        }
        self.sealed_posts.retain(|post, _| {
            post.epoch == epoch
                && match post.owner {
                    PrimaryOwner::OwnKey => self.state.self_identity.is_some(),
                    PrimaryOwner::Knock(thread) => self
                        .state
                        .outbound_knocks
                        .iter()
                        .any(|row| row.thread.keys.thread_id == thread && !row.window_closed),
                }
        });
        self.confirmed_posts
            .retain(|post| self.sealed_posts.contains_key(post));
        self.retire_inactive_reply_reads()?;
        if self
            .card_read
            .as_ref()
            .is_some_and(|read| read.epoch != epoch)
        {
            self.card_read = None;
        }
        self.acceptance_write_gates.retain(|&(id, edition), _| {
            edition == epoch
                && self
                    .state
                    .accepted_knocks
                    .iter()
                    .any(|row| row.thread_id == id && row.cached())
        });
        self.acceptance_refused
            .retain(|&(_, edition)| edition == epoch);
        if let Some((result, spacing)) = self.state.census.finalize_with_spacing(epoch) {
            let cohort = result.cohort;
            if self.clamp_census_depth(self.census_depth_cap()) {
                // The calendar checkpoint already owns the new depth. Ready
                // rings refresh after that receipt; a rejoin opens its own reads.
                self.depth_work.refresh_after_checkpoint = true;
            }
            self.scrub_pending = true;
            if let Some(pressure) = self.state.census.pressure() {
                let (expected_numerator, expected_denominator) = pressure.expected.unzip();
                self.calendar_events.push(NodeEvent::CensusPressure {
                    cohort: pressure.cohort,
                    read_depth: pressure.read_depth,
                    observed_heartbeats: pressure.observed_heartbeats,
                    observed_shelves: pressure.observed_shelves,
                    expected_numerator,
                    expected_denominator,
                });
            }
            if let Some((observed_heartbeats, largest_id)) = spacing {
                self.calendar_events.push(NodeEvent::CensusSpacing {
                    cohort,
                    observed_heartbeats,
                    largest_id,
                });
            }
        }
        let changed: Vec<_> = self
            .rings
            .iter()
            .filter(|(_, work)| work.ring.epoch() != epoch)
            .map(|(key, _)| *key)
            .collect();
        for key in changed {
            let old = self.rings[&key].ring.context();
            self.observe_retired_asks(Some(old));
            self.retire_copy_ring(key);
            self.retire_pull_context(old);
            let work = self.rings.get_mut(&key).expect("ring");
            let pointer = work.ring.peer().pointer;
            work.directory.turn_with_references(epoch, |shelf, id| {
                if let Some(observer) = work.histories.get_mut(&shelf) {
                    observer.invalidate_if_changed(id, || {
                        self.tenants
                            .values()
                            .any(|tenant| tenant.visible_member(shelf, &id).is_some())
                    });
                }
            });
            work.helper.invalidate();
            self.registration_lookups
                .retain(|(ring, _), _| *ring != key);
            self.registrations.retire_context(old);
            if self.online && !self.state.airplane {
                work.ring
                    .start_rejoin_fence(pointer, epoch, entropy)
                    .map_err(StepError::Entropy)?;
                work.join = None;
                work.directory.replace_identity(work.ring.peer());
                work.helper = Helper::new(
                    work.ring.context(),
                    work.ring.peer(),
                    v0::HELPER_PAIRS,
                    Duration::from_secs(v0::HELPER_ABSOLUTE_SECS),
                    None,
                );
                self.rejoin_pending = true;
            }
        }
        Ok(())
    }
    fn status_effect(&self, command: CommandId) -> Effect {
        Self::emit(
            NodeEvent::Status {
                online: self.online,
                airplane: self.state.airplane,
                held_boxes: self.state.held.len(),
                open_foreground: self.asks.foreground(),
            },
            Some(command),
        )
    }
    fn handle_command(
        &mut self,
        envelope: CommandEnvelope,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        deferred: bool,
    ) -> Result<Effects, StepError> {
        if envelope.body.version == LOCAL_ADAPTER_SCHEMA {
            return self.local_adapter_input(envelope, clock, entropy);
        }
        let command = Command::decode(&envelope)?;
        match command {
            Command::Start => {
                self.initial_configuration_open = false;
                if self.online {
                    return Ok(Vec::new());
                }
                self.initialize_rings(clock, entropy)?;
                self.persist(AfterDurable::Start)
            }
            Command::Stop => self.suspend_network(),
            Command::AddSeeds { pointers } => self.add_seeds(&pointers),
            Command::Airplane(on) => {
                self.state.airplane = on;
                if on {
                    self.suspend_network()
                } else {
                    self.initial_configuration_open = false;
                    self.initialize_rings(clock, entropy)?;
                    self.persist(AfterDurable::Start)
                }
            }
            Command::Status => Ok(vec![self.status_effect(envelope.id)]),
            Command::ImportBundle {
                bytes,
                author_fingerprint,
            } => {
                let verified =
                    verify_import_bundle(&bytes, author_fingerprint, None).and_then(|knowledge| {
                        if let Some(held) = self.state.conversations.get(&knowledge.conv_id) {
                            knowledge.check_bundle_replacement(&held.knowledge)?;
                        }
                        Ok(knowledge)
                    });
                match verified {
                    Ok(knowledge) => {
                        let conv = knowledge.conv_id;
                        if self.requester_root_held(conv) {
                            return Err(StepError::CommandRejected(
                                CommandRejection::OpeningPending,
                            ));
                        }
                        if let Some(held) = self.state.conversations.get_mut(&conv) {
                            held.knowledge = knowledge;
                        } else {
                            self.state
                                .conversations
                                .insert(conv, crate::recovery::Conversation::new(knowledge, None));
                        }
                        self.expiry_imported = true;
                        self.persist(AfterDurable::Imported(conv))
                    }
                    Err(IdentityError::Stale) => Ok(Vec::new()),
                    Err(error) => Err(StepError::CommandRejected(CommandRejection::Import(error))),
                }
            }
            Command::ListConversations => self.conversation_output(envelope.id),
            Command::ListConversationStates => Ok(self.conversation_states_output(envelope.id)),
            Command::SendKnock { card, terms } => {
                self.queue_knock(envelope.id, &card, terms, entropy)
            }
            Command::CancelKnock { request_id } => self.cancel_knock(request_id),
            Command::AcceptKnock { thread_id } => self.accept_knock(thread_id, entropy),
            Command::ListKnocks => self.knock_output(envelope.id),
            Command::PublishTo { conv_id, payload } => self.submit_publication(
                Publication {
                    conv_id,
                    command: envelope.id,
                    key: None,
                    deferred,
                },
                Zeroizing::new(payload),
                true,
            ),
            Command::PublishKeyed {
                conv_id,
                key,
                payload,
            } => self.submit_publication(
                Publication {
                    conv_id,
                    command: envelope.id,
                    key: Some(key),
                    deferred,
                },
                Zeroizing::new(payload),
                true,
            ),
            Command::Acknowledge { entry_id } => {
                if self
                    .state
                    .consume_original_receipt(entry_id, self.last_clock.wall)
                {
                    self.persist(AfterDurable::AppAck(entry_id))
                } else {
                    Ok(Vec::new())
                }
            }
            Command::ForgetConversation { conv_id } => {
                self.forget_conversation(conv_id, envelope.id)
            }
            Command::SetEmissionPolicy { conv_id, policy } => {
                self.set_emission_policy(conv_id, policy)
            }
            Command::FlushEmissionQueue { conv_id } => self.flush_emission(conv_id),
        }
    }

    fn forget_conversation(
        &mut self,
        conv_id: [u8; 32],
        command: CommandId,
    ) -> Result<Effects, StepError> {
        let Some(reader) = self
            .state
            .forget_listener(conv_id)
            .map_err(StepError::CommandRejected)?
        else {
            return Ok(Vec::new());
        };
        for (entry_id, _) in reader.audit_entry_ids() {
            self.message_validity.remove(&entry_id);
        }
        let mut affected_bodies = BTreeSet::new();
        self.pending_open.retain(|key, _| {
            if key.conversation == conv_id {
                affected_bodies.insert(key.blob);
                false
            } else {
                true
            }
        });
        if self
            .open_slice
            .is_some_and(|(key, _)| key.conversation == conv_id)
        {
            self.open_slice = None;
        }
        for body in affected_bodies {
            self.complete_body_when_idle(body);
        }
        self.receipt_retries.clear();
        let effects = self.stage_receipt_retries()?;
        self.persist(AfterDurable::Forgotten {
            conv_id,
            command,
            positions: reader.fact_positions().collect(),
            effects,
        })
    }

    fn conversation_output(&self, id: CommandId) -> Result<Effects, StepError> {
        let installing = self
            .pending
            .as_ref()
            .and_then(|(_, pending)| match pending {
                AfterDurable::AcceptanceRecorded(work) => work.installing_thread(),
                _ => None,
            });
        let provisional = self
            .pending
            .as_ref()
            .and_then(|(_, pending)| match pending {
                AfterDurable::CandidateInstalled(conv_id) => Some(*conv_id),
                _ => None,
            });
        let rows = self
            .state
            .conversations
            .iter()
            .filter(|&(&conv_id, conv)| {
                Some(conv_id) != provisional
                    && !matches!(conv.opening.as_ref().map(|opening| opening.origin),
                    Some(crate::opening::ContactOrigin::Accepter { thread_id })
                        if Some(thread_id) == installing)
            })
            .map(|(&conv_id, conv)| {
                let local_author = conv
                    .author
                    .as_ref()
                    .map(|author| crate::identity::cert_digest(&author.identity.local.cert))
                    .transpose()
                    .map_err(|_| StepError::InvalidInput)?;
                Ok(ConversationInfo {
                    conv_id,
                    local_author,
                })
            })
            .collect::<Result<_, StepError>>()?;
        Ok(vec![Self::emit(NodeEvent::Conversations(rows), Some(id))])
    }

    fn conversation_states_output(&self, id: CommandId) -> Effects {
        vec![Self::emit(
            NodeEvent::ConversationStates(self.conversation_states()),
            Some(id),
        )]
    }

    /// Check capability at first command admission, before the driver can
    /// wait for a store receipt or the core can queue a deferred command.
    #[doc(hidden)]
    pub fn reject_root_held_publication(
        &self,
        command: &Command,
        id: CommandId,
        deferred: bool,
    ) -> Option<Result<Effects, StepError>> {
        let (conv_id, key) = match command {
            Command::PublishTo { conv_id, .. } => (*conv_id, None),
            Command::PublishKeyed { conv_id, key, .. } => (*conv_id, Some(*key)),
            _ => return None,
        };
        (self.requester_root_held(conv_id) && !self.poisoned).then(|| {
            Publication {
                conv_id,
                command: id,
                key,
                deferred,
            }
            .rejected(CommandRejection::OpeningPending)
        })
    }

    fn track_own_pull(&mut self, ring: RingKey, pull: PullId, owners: BTreeSet<ConversationId>) {
        if !owners.is_empty() {
            for owner in &owners {
                self.restored_writers
                    .get_mut(owner)
                    .expect("mapped writer")
                    .rings
                    .get_mut(&ring)
                    .expect("configured ring")
                    .pending
                    .insert(pull);
            }
            self.own_pull_consumers
                .entry(pull)
                .or_default()
                .extend(owners);
        }
    }

    fn finish_own_pull(&mut self, id: PullId, context: GenerationContext) {
        for owner in self.own_pull_consumers.remove(&id).into_iter().flatten() {
            if let Some(pass) = self
                .restored_writers
                .get_mut(&owner)
                .and_then(|writer| writer.rings.get_mut(&context.ring))
                && pass.context == Some(context)
            {
                pass.pending.remove(&id);
            }
        }
    }

    fn stage_own_retained(&mut self, read: &mut ReadBoxBody<'_>) {
        if self.restored_writers.is_empty() || self.rings.is_empty() {
            return;
        }
        let retained = self
            .state
            .held
            .iter()
            .map(|(_, boxed, received)| (boxed, *received))
            .chain(
                self.state
                    .batch
                    .processing
                    .values()
                    .map(|(boxed, received)| (boxed, *received)),
            );
        for (boxed, received) in retained {
            for writer in self.restored_writers.values_mut() {
                writer.observe_body(boxed, received);
            }
        }
        for entry in &self.state.outbox {
            if let Some(writer) = self.restored_writers.get_mut(&entry.conv_id)
            // A retiring journal can lose its archive reference before the
            // pull ends. Share its exact bytes until C19 is done with it.
            {
                if writer.covered.contains_key(&entry.boxed.body_hash()) {
                    writer.observe_body(&entry.boxed, entry.received);
                } else if let Ok(boxed) = entry.boxed.materialize(read) {
                    writer.observe_body(&boxed, entry.received);
                }
            }
        }
    }

    fn ready_own_writer(&self) -> Option<ConversationId> {
        if !self.online || self.rings.is_empty() {
            return None;
        }
        let mut ready = self
            .waiting_publications
            .iter()
            .map(|(publication, _)| publication.conv_id)
            .chain(self.emission_active.iter().copied())
            .chain(
                self.restored_writers
                    .keys()
                    .copied()
                    .filter(|&id| self.accepter_genesis_due(id)),
            )
            .filter(|id| {
                self.restored_writers
                    .get(id)
                    .is_some_and(RestoredWriter::pulls_terminal)
            });
        // A scanner can take many existing work slices. Round-robin by
        // writer, not by command, so another ready stream can finish first.
        if let Some(previous) = self.own_history_turn {
            ready.min_by_key(|&writer| (writer <= previous, writer))
        } else {
            ready.next()
        }
    }

    fn schedule_own_history(&mut self) -> Result<Effects, StepError> {
        if self.ready_own_writer().is_none()
            || self
                .deadlines
                .values()
                .any(|task| matches!(task, Task::VerifyOwnHistory))
        {
            return Ok(Vec::new());
        }
        Ok(vec![self.arm(
            DeadlineScope::Node,
            self.current_wall(),
            Task::VerifyOwnHistory,
        )?])
    }

    fn own_body_covered(
        &self,
        conv: &crate::recovery::Conversation,
        writer: &RestoredWriter,
        hash: [u8; 32],
        epochs: &std::ops::RangeInclusive<u64>,
    ) -> bool {
        let coverage = &self.state.process_coverage;
        if let Some(proof) = coverage.matching(&hash, &conv.knowledge) {
            // An exact authenticated foreign piece has no own inner entries.
            // Own coverage also needs the durable original receipt facts.
            return proof.cert != writer.cert
                || proof.stream != writer.stream
                || epochs.contains(&proof.epoch)
                    && proof.counters.iter().all(|&counter| {
                        conv.reader
                            .original_receipt(
                                hash,
                                writer.cert,
                                writer.stream,
                                Position {
                                    epoch: proof.epoch,
                                    counter,
                                },
                            )
                            .is_some()
                    });
        }
        coverage.covers(&hash, &conv.knowledge, epochs)
    }

    fn verify_own_history(&mut self, read: &mut ReadBoxBody<'_>) -> Result<Effects, StepError> {
        let Some(id) = self.ready_own_writer() else {
            return Ok(Vec::new());
        };
        self.own_history_turn = Some(id);
        let mut writer = self
            .restored_writers
            .remove(&id)
            .expect("ready restored writer");
        if self.validate_publication(id).is_err() {
            // The deferred command takes its normal correlated authority error.
            return Ok(Vec::new());
        }
        let now = self.current_wall();
        let conv = &self.state.conversations[&id];
        let epochs = conv
            .knowledge
            .receive_epochs(now, self.private_receive_is_live());
        let archive = conv.knowledge.clock.recovery_epochs(now);
        let max_derive = self
            .config
            .max_derive_ahead_epochs
            .max(archive.end() - archive.start());
        if writer
            .scanner
            .as_ref()
            .is_some_and(|(scan, _)| !epochs.contains(&scan.epoch()))
        {
            writer.scanner = None;
        }
        let eligible: Vec<_> = epochs.clone().rev().collect();
        let mut probes = self.config.max_counter_trials;
        while probes != 0
            && writer.scanner.is_none()
            && let Some(hash) = writer.pending_bodies.pop_front()
        {
            probes -= 1;
            if self.own_body_covered(conv, &writer, hash, &epochs) {
                continue;
            }
            let candidate = &writer.candidates[&hash];
            let Ok(frame) = candidate.boxed.open_frame(read) else {
                continue;
            };
            if let Ok(Some(scanner)) = EntryScanner::probe_row(
                &conv.knowledge,
                writer.cert,
                writer.stream,
                &frame,
                &eligible,
                max_derive,
            ) {
                let (_, piece) = scanner.authenticated_piece();
                let sighting = PieceSighting::new(
                    scanner.authenticated_signer(),
                    scanner.epoch(),
                    piece,
                    hash,
                )
                .map_err(|_| StepError::InvalidInput)?;
                if let Some(hashes) = writer.covered_by_piece.remove(&piece.frag.blob_ref) {
                    Self::observe_covered_candidates(
                        conv,
                        &mut writer,
                        hashes,
                        &epochs,
                        max_derive,
                        read,
                    )?;
                }
                writer.pieces.entry(sighting.id).or_default().push(sighting);
                writer.scanner = Some((scanner, hash));
            }
        }
        let mut effects = Vec::new();
        if let Some((mut scanner, hash)) = writer.scanner.take() {
            match scanner.advance(self.config.max_counter_trials) {
                Ok(Some(opened)) => {
                    let piece = PieceId::of(opened.signer, &opened.piece);
                    for entry in &opened.entries {
                        if let Some(hashes) = writer.covered_by_position.remove(&entry.position) {
                            Self::observe_covered_candidates(
                                conv,
                                &mut writer,
                                hashes,
                                &epochs,
                                max_derive,
                                read,
                            )?;
                        }
                        writer.observations.observe(entry, hash, piece);
                    }
                    effects = self.establish_own_forks(
                        id,
                        &writer,
                        opened.entries.iter().map(|entry| entry.stream_position()),
                        &epochs,
                        max_derive,
                        read,
                    );
                }
                Ok(None) => writer.scanner = Some((scanner, hash)),
                Err(_) => {}
            }
            if !effects.is_empty() {
                return self.reconcile_own_history(id, writer, &epochs, effects);
            }
            self.restored_writers.insert(id, writer);
            return Ok(effects);
        }
        if !writer.pending_bodies.is_empty() {
            self.restored_writers.insert(id, writer);
            return Ok(Vec::new());
        }
        let effects = self.establish_own_forks(
            id,
            &writer,
            writer.observations.positions(),
            &epochs,
            max_derive,
            read,
        );
        self.reconcile_own_history(id, writer, &epochs, effects)
    }

    // A newly verified candidate naming a known position or fragment may
    // conflict. Open just the exact local witnesses, never the old history.
    fn observe_covered_candidates(
        conv: &crate::recovery::Conversation,
        writer: &mut RestoredWriter,
        hashes: Vec<[u8; 32]>,
        epochs: &std::ops::RangeInclusive<u64>,
        max_derive: u64,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<(), StepError> {
        for hash in hashes {
            let proof = writer.covered[&hash];
            let position = proof.position;
            if !epochs.contains(&position.epoch) || writer.opened_covered.contains(&hash) {
                continue;
            }
            let Some(candidate) = writer.candidates.get(&hash) else {
                continue;
            };
            let Ok(frame) = candidate.boxed.open_frame(read) else {
                continue;
            };
            let Ok(Some(scanner)) = EntryScanner::probe_row(
                &conv.knowledge,
                writer.cert,
                writer.stream,
                &frame,
                &[position.epoch],
                max_derive,
            ) else {
                continue;
            };
            let Ok(opened) = scanner.open_own_commit_at(position.counter, proof.count) else {
                continue;
            };
            let piece = PieceId::of(opened.signer, &opened.piece);
            let sighting = PieceSighting::new(opened.signer, opened.epoch, &opened.piece, hash)
                .map_err(|_| StepError::InvalidInput)?;
            writer.pieces.entry(piece).or_default().push(sighting);
            writer.opened_covered.insert(hash);
            for entry in &opened.entries {
                writer.observations.observe(entry, hash, piece);
            }
        }
        Ok(())
    }

    fn establish_own_forks(
        &mut self,
        id: ConversationId,
        writer: &RestoredWriter,
        positions: impl IntoIterator<Item = EntryPosition>,
        epochs: &std::ops::RangeInclusive<u64>,
        max_derive: u64,
        read: &mut ReadBoxBody<'_>,
    ) -> Effects {
        let conv = self.state.conversations.get_mut(&id).expect("ready writer");
        let mut effects = Vec::new();
        for branch @ (cert, _, position) in positions {
            if !conv
                .reader
                .merge_own_fork(branch, &writer.observations, |hash| {
                    writer.candidates.contains_key(&hash)
                })
            {
                continue;
            }
            conv.reader.recover_fork_branches(
                branch,
                &conv.knowledge,
                epochs,
                max_derive,
                &mut |previous| {
                    read(previous).or_else(|| {
                        writer.candidates.get(&previous).and_then(|candidate| {
                            (!candidate.boxed.is_archived())
                                .then(|| candidate.boxed.bytes().to_vec())
                        })
                    })
                },
            );
            self.state.process_coverage.dispute_position(id, branch);
            self.state.certificate_burns.record_fork(cert, id, position);
            if self.new_archive_boxes.is_some() {
                for hash in conv.reader.fork_bodies(branch) {
                    if let Some(candidate) = writer
                        .candidates
                        .get(&hash)
                        .filter(|candidate| !candidate.boxed.is_archived())
                    {
                        self.state.fork_uploads.push(candidate.boxed.clone());
                    }
                }
            }
            effects.push(Self::emit(
                NodeEvent::ContentFlagged {
                    conv_id: id,
                    author_cert: cert,
                },
                None,
            ));
        }
        effects
    }

    fn reconcile_own_history(
        &mut self,
        id: ConversationId,
        writer: RestoredWriter,
        epochs: &std::ops::RangeInclusive<u64>,
        mut effects: Effects,
    ) -> Result<Effects, StepError> {
        let held: BTreeSet<_> = self
            .state
            .held
            .iter()
            .map(|(_, boxed, _)| boxed.body_hash())
            .collect();
        let (changed_pieces, new_conflicts) = self.state.piece_history.observe_own(
            id,
            &writer.pieces,
            |sighting| {
                epochs.contains(&sighting.epoch) && writer.candidates.contains_key(&sighting.body)
            },
            |hash| held.contains(&hash) || writer.candidates.contains_key(&hash),
        );
        for piece in new_conflicts {
            let (blob_ref, index) = piece.fragment();
            effects.push(Self::emit(
                NodeEvent::PayloadConflict { blob_ref, index },
                None,
            ));
            effects.push(Self::emit(
                NodeEvent::ContentFlagged {
                    conv_id: id,
                    author_cert: writer.cert,
                },
                None,
            ));
        }
        for piece in &changed_pieces {
            self.state.process_coverage.dispute_piece(*piece);
            if self.new_archive_boxes.is_some() {
                for sighting in &writer.pieces[piece] {
                    if let Some(candidate) = writer
                        .candidates
                        .get(&sighting.body)
                        .filter(|candidate| !candidate.boxed.is_archived())
                    {
                        self.state.fork_uploads.push(candidate.boxed.clone());
                    }
                }
            }
        }
        let conv = self.state.conversations.get_mut(&id).expect("ready writer");
        let conflicted_bodies: BTreeSet<_> = self
            .state
            .piece_history
            .evidence_bodies()
            .map(|(hash, _)| hash)
            .collect();
        let installed = conv
            .reader
            .undisputed_head(writer.cert, writer.stream, |body| {
                body.is_none_or(|hash| !conflicted_bodies.contains(&hash))
            });
        let observed = writer.observations.head(|hash, position, piece| {
            writer.candidates.contains_key(&hash)
                && epochs.contains(&position.epoch)
                && !self.state.piece_history.conflicted(piece)
        });
        let head = [observed, installed]
            .into_iter()
            .flatten()
            .max_by_key(|(position, _)| *position);
        let reconciled = !self.state.certificate_burns.is_burned(&writer.cert)
            && head.is_some_and(|(position, entry_id)| {
                conv.author
                    .as_mut()
                    .expect("ready author")
                    .reconcile_verified_head(position, entry_id)
            });
        // Removal makes the writer eligible only after the normal receipt
        // fence (step_owned never drains deferred commands while pending).
        if reconciled || !changed_pieces.is_empty() || !effects.is_empty() {
            self.persist(AfterDurable::Effects(effects))
        } else {
            Ok(effects)
        }
    }

    fn publication_waits(&self, conv_id: &[u8; 32]) -> bool {
        self.online
            && !self.rings.is_empty()
            && self
                .restored_writers
                .get(conv_id)
                .is_some_and(|writer| !self.state.certificate_burns.is_burned(&writer.cert))
    }

    fn submit_publication(
        &mut self,
        mut publication: Publication,
        mut payload: Zeroizing<Vec<u8>>,
        use_emission_policy: bool,
    ) -> Result<Effects, StepError> {
        let conv_id = publication.conv_id;
        if let Some(key) = publication.key
            && let Some(result) = self
                .state
                .conversations
                .get(&conv_id)
                .and_then(|conv| conv.publication_result(key))
        {
            return Ok(vec![publication.committed(key, result)]);
        }
        let opening_queue = match self.opening_queues_publication(conv_id) {
            Ok(queue) => queue,
            Err(rejection) => return publication.rejected(rejection),
        };
        let delayed = opening_queue
            || use_emission_policy
                && self.state.conversations.get(&conv_id).is_some_and(|conv| {
                    conv.emission.policy != EmissionPolicy::Now || !conv.emission.items.is_empty()
                });
        if !delayed
            && !self.store_can_reclaim
            && self.store_room.is_some_and(|(remaining, _)| remaining == 0)
        {
            return Ok(vec![Self::emit(
                NodeEvent::PublishFull { conv_id },
                Some(publication.command),
            )]);
        }
        if let Err(rejection) = self.validate_publication(conv_id) {
            return publication.rejected(rejection);
        }
        if delayed {
            if publication.key.is_some()
                && self.waiting_publications.iter().any(|(waiting, _)| {
                    waiting.conv_id == conv_id && waiting.key == publication.key
                })
            {
                publication.deferred = true;
                self.waiting_publications.push_back((publication, payload));
                return Ok(Vec::new());
            }
            return self.enqueue_emission(publication, payload);
        }
        if self.publication_waits(&conv_id) {
            publication.deferred = true;
            self.waiting_publications.push_back((publication, payload));
            return Ok(Vec::new());
        }

        let now = self.current_wall();
        let Some(next) = self.state.transaction.0.checked_add(1) else {
            return publication.rejected(CommandRejection::TransactionExhausted);
        };
        let conv = self
            .state
            .conversations
            .get_mut(&conv_id)
            .expect("validated conversation");
        let author = conv.author.as_mut().expect("validated author");
        let transaction = TransactionId(next);
        if let Err(error) = author.reserve_position(
            std::mem::take(&mut *payload),
            conv.knowledge.clock.epoch(now),
            transaction,
        ) {
            return publication.rejected(CommandRejection::ReservePosition(error));
        }
        if self
            .state
            .certificate_burns
            .requires_membership_heal(&conv.knowledge)
        {
            self.state.membership_heals_armed.insert(conv_id);
        }
        let result = self.persist(AfterDurable::Intent(publication));
        if result.is_ok() {
            self.restored_writers.remove(&conv_id);
        } else {
            self.state
                .conversations
                .get_mut(&conv_id)
                .unwrap()
                .author
                .as_mut()
                .unwrap()
                .abandon_uncommitted();
        }
        result
    }

    fn validate_publication(&self, conv_id: [u8; 32]) -> Result<(), CommandRejection> {
        let conv = self
            .state
            .conversations
            .get(&conv_id)
            .ok_or(CommandRejection::MissingKnowledge)?;
        let author = conv
            .author
            .as_ref()
            .ok_or(CommandRejection::MissingAuthor)?;
        author
            .identity
            .validate(&conv.knowledge)
            .map_err(CommandRejection::WriterIdentity)?;
        let cert = crate::identity::cert_digest(&author.identity.local.cert)
            .map_err(|_| CommandRejection::WriterIdentity(AuthorError::Authority))?;
        if self.state.certificate_burns.is_burned(&cert) {
            return Err(CommandRejection::WriterIdentity(AuthorError::Authority));
        }
        Ok(())
    }
    fn local_adapter_input(
        &mut self,
        envelope: CommandEnvelope,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let value =
            decode_strict(envelope.body.bytes.as_slice()).map_err(|_| StepError::InvalidInput)?;
        if value
            .array()
            .map_err(|_| StepError::InvalidInput)?
            .first()
            .and_then(|value| value.uint().ok())
            == Some(1)
        {
            return self.local_session_input(&value);
        }
        let fields = tuple(&value, 4).map_err(|_| StepError::InvalidInput)?;
        if fields[0].uint().map_err(|_| StepError::InvalidInput)? != 0 {
            return Err(StepError::InvalidInput);
        }
        let context = GenerationContext {
            ring: parse_ring(&fields[1])?,
            generation: Generation(fields[2].uint().map_err(|_| StepError::InvalidInput)?),
        };
        let pointer = airgraph_wire::schema::parse_pointer(&fields[3])
            .map_err(|_| StepError::InvalidInput)?;
        if pointer.is_ipv4() != (context.ring.family == AddressFamily::Ipv4) {
            return Err(StepError::InvalidInput);
        }
        if !self.online
            || self.state.airplane
            || self
                .rings
                .get(&context.ring)
                .is_none_or(|work| !work.ring.accepts(context))
        {
            return Ok(Vec::new());
        }
        let work = self.rings.get_mut(&context.ring).expect("ring");
        let observation = work
            .ring
            .apply_validated_path(pointer, Self::network_epoch(clock), entropy)
            .map_err(StepError::Entropy)?;
        if observation == PathObservation::Unchanged {
            return Ok(Vec::new());
        }
        let own = work.ring.peer();
        work.directory.replace_identity(own);
        for config in &mut self.config.rings {
            if config.key == context.ring {
                config.pointer = pointer;
            }
        }
        if observation == PathObservation::Adopted {
            work.helper.adopt_own_pointer(pointer);
            self.registrations.update_local_member(context, own);
            return self.persist(AfterDurable::Effects(Vec::new()));
        }
        work.helper = Helper::new(
            work.ring.context(),
            own,
            v0::HELPER_PAIRS,
            Duration::from_secs(v0::HELPER_ABSOLUTE_SECS),
            None,
        );
        work.histories.clear_current();
        work.join = None;
        self.observe_retired_asks(Some(context));
        self.retire_pull_context(context);
        self.retire_copy_ring(context.ring);
        self.registration_lookups
            .retain(|(ring, _), _| *ring != context.ring);
        self.registrations.retire_context(context);
        self.persist(AfterDurable::Start)
    }
    fn local_session_input(&mut self, value: &Value) -> Result<Effects, StepError> {
        let fields = tuple(value, 5).map_err(|_| StepError::InvalidInput)?;
        let context = GenerationContext {
            ring: parse_ring(&fields[1])?,
            generation: Generation(fields[2].uint().map_err(|_| StepError::InvalidInput)?),
        };
        let pair = tuple(&fields[3], 2).map_err(|_| StepError::InvalidInput)?;
        let peer = Peer {
            id: pair[0].fixed().map_err(|_| StepError::InvalidInput)?,
            pointer: airgraph_wire::schema::parse_pointer(&pair[1])
                .map_err(|_| StepError::InvalidInput)?,
        };
        if peer.pointer.is_ipv4() != (context.ring.family == AddressFamily::Ipv4) {
            return Err(StepError::InvalidInput);
        }
        if !self.online
            || self.state.airplane
            || self
                .rings
                .get(&context.ring)
                .is_none_or(|work| !work.ring.accepts(context))
        {
            return Ok(Vec::new());
        }
        let session = if fields[4] == Value::Null {
            None
        } else {
            Some(fields[4].fixed().map_err(|_| StepError::InvalidInput)?)
        };
        if self.validated_sessions.get(&(context, peer)).copied() == session {
            return Ok(Vec::new());
        }
        if session.is_none()
            && let Some(previous) = self.validated_sessions.remove(&(context, peer))
            && !self.driver_settles_scopes
        {
            self.rings
                .get_mut(&context.ring)
                .expect("ring")
                .helper
                .invalidate_session(RequesterSession {
                    requester: peer,
                    session: previous,
                });
            self.retire_unowned_relays(context);
        }
        if let Some(session) = session {
            self.validated_sessions.insert((context, peer), session);
        }
        Ok(Vec::new())
    }
    fn finish_durable(
        &mut self,
        transaction: TransactionId,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        if self.pending.as_ref().map(|(pending, _)| *pending) != Some(transaction) {
            return Ok(Vec::new());
        }
        let (_, after) = self.pending.take().expect("matching transaction");
        self.archive_checkpoint = None;
        let batch_finished =
            matches!(after, AfterDurable::BatchMarker) || self.marker_wipe.is_some();
        let data = matches!(&after, AfterDurable::ReaderData(_));
        let effects = match after {
            // An epoch turn after image preparation still needs its own Start
            // checkpoint. Let the durable tail persist it before arming Join.
            AfterDurable::Start if self.rejoin_pending => Vec::new(),
            AfterDurable::Start => self.start_after_durable(clock, entropy, read)?,
            AfterDurable::AddedSeeds(trials) => self.join_added_seeds(trials, entropy)?,
            AfterDurable::Offline { .. } => {
                let mut effects = self.schedule_open_entries()?;
                effects.push(Self::emit(
                    NodeEvent::Offline {
                        airplane: self.state.airplane,
                    },
                    None,
                ));
                effects
            }
            AfterDurable::Imported(conv_id) => {
                let generation = self.state.conversations[&conv_id].knowledge.generation;
                if let Some(writer) = self.restored_writers.get_mut(&conv_id)
                    && writer.generation != generation
                {
                    writer.generation = generation;
                    for pass in writer.rings.values_mut() {
                        for id in &pass.pending {
                            if let Some(owners) = self.own_pull_consumers.get_mut(id) {
                                owners.remove(&conv_id);
                            }
                        }
                        *pass = InitialOwnPulls::default();
                    }
                    self.own_pull_consumers
                        .retain(|_, owners| !owners.is_empty());
                    writer.pending_bodies = writer
                        .candidates
                        .keys()
                        .copied()
                        .filter(|hash| !writer.covered.contains_key(hash))
                        .collect();
                    writer.opened_covered.clear();
                    for (&hash, proof) in &writer.covered {
                        for position in proof.positions() {
                            let by_position =
                                writer.covered_by_position.entry(position).or_default();
                            if !by_position.contains(&hash) {
                                by_position.push(hash);
                            }
                        }
                        let by_piece = writer.covered_by_piece.entry(proof.blob_ref).or_default();
                        if !by_piece.contains(&hash) {
                            by_piece.push(hash);
                        }
                    }
                    writer.scanner = None;
                    writer.observations = crate::receiver::OwnHistory::default();
                    writer.pieces.clear();
                }
                self.pending_open.retain(|key, work| {
                    key.conversation != conv_id || work.generation == generation
                });
                let mut effects = vec![Self::emit(NodeEvent::Imported { conv_id }, None)];
                effects.extend(self.stage_retained_entries(true, Some(conv_id), read)?);
                effects.extend(
                    std::mem::take(&mut self.calendar_events)
                        .into_iter()
                        .map(|event| Self::emit(event, None)),
                );
                effects.extend(self.schedule_open_entries()?);
                effects.extend(self.schedule_receipt_retry()?);
                let rings: Vec<_> = self.rings.keys().copied().collect();
                for key in rings {
                    effects.extend(self.schedule_pulls(key, PullScope::AllHeld, entropy)?);
                }
                self.persist(AfterDurable::Effects(effects))?
            }
            AfterDurable::Intent(publication) => {
                let commit = TransactionId(
                    self.state
                        .transaction
                        .0
                        .checked_add(1)
                        .ok_or(StepError::InvalidInput)?,
                );
                let conv = self
                    .state
                    .conversations
                    .get_mut(&publication.conv_id)
                    .ok_or(StepError::InvalidInput)?;
                let author = conv.author.as_mut().ok_or(StepError::InvalidInput)?;
                if let Err(error) = author.commit_entry(
                    transaction,
                    commit,
                    &conv.knowledge,
                    CommitContext {
                        read_depth: self.kcontrol.read_depth(),
                        timestamp: clock.wall.0.as_secs(),
                        now: clock.wall,
                        ttl: Self::ttl(),
                        maximum_derive: self.config.max_derive_ahead_epochs,
                    },
                    entropy,
                ) {
                    if publication.key.is_none() && !publication.deferred {
                        return Err(StepError::InvalidInput);
                    }
                    author.abandon_uncommitted();
                    // Erase already cancels the store's pending reservation
                    // without returning either high-water mark to the pool.
                    let effects =
                        publication.rejected(CommandRejection::CommitPublication(error))?;
                    return self.persist_scrub(effects);
                }
                self.persist_exact_publication(publication)?
            }
            AfterDurable::Commit(publication) => {
                let mut entry = self
                    .state
                    .conversations
                    .get_mut(&publication.conv_id)
                    .and_then(|conv| conv.author.as_mut())
                    .and_then(|author| author.place_committed(transaction))
                    .ok_or(StepError::InvalidInput)?;
                if self.new_archive_boxes.is_some() {
                    entry.boxed = entry.boxed.into_archive();
                }
                let mut effects = Vec::new();
                if let Some(key) = publication.key {
                    let result = self.state.conversations[&publication.conv_id]
                        .publication_result(key)
                        .expect("keyed exact commit owns a result");
                    effects.push(publication.committed(key, result));
                }
                let read_shelf = covering_read_shelf(entry.boxed.placement())?;
                self.note_snapshot_expiry(self.state.outbox_expiry(&entry, clock.wall));
                self.state.outbox.push(entry);
                let rings: Vec<_> = self.rings.keys().copied().collect();
                for key in rings {
                    effects.extend(self.schedule_pulls(
                        key,
                        PullScope::BeforeWrite(read_shelf),
                        entropy,
                    )?);
                }
                effects
            }
            AfterDurable::EmissionEnqueue(publication) => {
                self.emission_active.insert(publication.conv_id);
                self.wait_for_emission_key(publication);
                Vec::new()
            }
            AfterDurable::EmissionIntent(release) => {
                self.commit_emission(release, transaction, entropy)?
            }
            AfterDurable::EmissionExact(release) => {
                self.finish_emission(release, transaction, entropy)?
            }
            AfterDurable::OpeningIntent { conv_id, draft } => {
                self.commit_opening(conv_id, *draft, transaction, entropy)?
            }
            AfterDurable::OpeningExact { conv_id } => {
                self.finish_opening_exact(conv_id, transaction, entropy)?
            }
            AfterDurable::CensusCommitted(read_shelf) => {
                if self.new_archive_boxes.is_some() {
                    self.state.census.archive_committed_bodies();
                }
                let mut effects = Vec::new();
                let rings: Vec<_> = self.rings.keys().copied().collect();
                for key in rings {
                    effects.extend(self.schedule_pulls(
                        key,
                        PullScope::BeforeWrite(read_shelf),
                        entropy,
                    )?);
                }
                effects
            }
            AfterDurable::AcceptanceRecorded(work) => {
                let new = work.installing_thread();
                self.finish_acceptance_record(*work, AcceptanceReceipt(()))?;
                if let Some(thread) = new {
                    let id = self
                        .state
                        .accepted_knocks
                        .iter()
                        .find(|row| row.thread_id == thread)
                        .ok_or(StepError::InvalidInput)?
                        .accepted
                        .keys
                        .conv_id;
                    self.finish_contact_install(id, entropy, read)?
                } else {
                    Vec::new()
                }
            }
            AfterDurable::AcceptancePlaced(work) => {
                self.finish_acceptance_placement(*work, entropy)?
            }
            AfterDurable::CandidateInstalled(id) => {
                self.finish_contact_install(id, entropy, read)?
            }
            AfterDurable::AppAck(_) => Vec::new(),
            AfterDurable::KnockQueued => self.schedule_all_knock_posts(entropy)?,
            AfterDurable::KnockDeposits(deposits) => {
                // Cross the same terminal-observation fence as new deposits.
                // record_release is idempotent for the now-durable edition.
                self.knock_deposits.extend(deposits);
                Vec::new()
            }
            AfterDurable::Forgotten {
                conv_id,
                command,
                mut effects,
                ..
            } => {
                effects.push(Self::emit(
                    NodeEvent::ConversationForgotten { conv_id },
                    Some(command),
                ));
                effects.extend(self.schedule_open_entries()?);
                effects.extend(self.schedule_receipt_retry()?);
                effects
            }
            AfterDurable::ReaderData(page) => self.finish_admitted_data(*page, entropy, read)?,
            AfterDurable::DiskDeposit(deposit) => self.finish_disk_deposit(*deposit, entropy)?,
            AfterDurable::Effects(effects) | AfterDurable::BatchSealed(effects) => effects,
            AfterDurable::BatchMarker => {
                self.recovery_batch = false;
                self.marker_wipe = self.state.batch.wipe_cutoff;
                Vec::new()
            }
            AfterDurable::Scrub(effects) => effects,
        };
        if !data {
            self.capture_committed_serving();
        }
        // A durable disk result cannot revive an offline or retired network context.
        let mut effects = self.filter_current_effects(effects);
        if self.pending.is_none() && self.advance_marker_wipe()? {
            return self.persist_scrub(effects);
        }
        if self.rejoin_pending && self.pending.is_none() {
            effects.extend(self.persist(AfterDurable::Start)?);
            return Ok(effects);
        }
        self.queue_ready_opening_bodies();
        if batch_finished || !self.next_batch.is_empty() {
            effects.extend(self.schedule_open_entries()?);
        }
        if !self.placed_outbox.is_empty() && self.pending.is_none() {
            return self.checkpoint_placement(effects);
        }
        if self.scrub_pending && self.pending.is_none() {
            return self.persist_scrub(effects);
        }
        if self.pending.is_none() {
            effects.extend(self.release_failed_opening_waiters()?);
        }
        Ok(effects)
    }

    fn persist_exact_publication(
        &mut self,
        publication: Publication,
    ) -> Result<Effects, StepError> {
        let conv = self
            .state
            .conversations
            .get_mut(&publication.conv_id)
            .expect("validated writer");
        if let Some(key) = publication.key {
            let exact = conv
                .author
                .as_ref()
                .and_then(|author| author.pending_committed())
                .ok_or(StepError::InvalidInput)?;
            conv.record_publication(
                key,
                PublicationResult {
                    entry_id: exact.entry_id,
                    position: exact.position,
                },
            );
        }
        // No command reads this map until the single owner receives the exact
        // checkpoint's receipt. If constructing the write fails, do not leave
        // proof in memory for a later Replace to accidentally persist.
        let effects = self.persist(AfterDurable::Commit(publication));
        if effects.is_err() {
            let conv = self
                .state
                .conversations
                .get_mut(&publication.conv_id)
                .unwrap();
            if let Some(key) = publication.key {
                conv.undo_publication(key);
            }
            conv.author.as_mut().unwrap().abandon_uncommitted();
        }
        effects
    }

    /// An exact prepare refusal is neither a durability receipt nor an IO
    /// failure. Cancel the pending reservation durably before reporting Full.
    pub fn refuse_exact_publication(&mut self, id: TransactionId) -> Result<Effects, StepError> {
        if self.pending.as_ref().is_some_and(|(token, after)| {
            *token == id && matches!(after, AfterDurable::OpeningExact { .. })
        }) {
            return self.refuse_opening_exact();
        }
        if self.pending.as_ref().is_some_and(|(token, after)| {
            *token == id
                && matches!(
                    after,
                    AfterDurable::AcceptanceRecorded(_) | AfterDurable::AcceptancePlaced(_)
                )
        }) {
            let (_, after) = self.pending.take().expect("matched acceptance reservation");
            return self.refuse_acceptance(after);
        }
        if self.pending.as_ref().is_some_and(|(_, after)| {
            matches!(
                after,
                AfterDurable::EmissionEnqueue(_) | AfterDurable::EmissionExact(_)
            )
        }) {
            return self.refuse_emission(id);
        }
        let Some((token, AfterDurable::Commit(publication))) = self.pending.take() else {
            return Err(StepError::InvalidInput);
        };
        if id != token || self.archive_checkpoint.is_some() {
            return Err(StepError::InvalidInput);
        }
        let conv = self
            .state
            .conversations
            .get_mut(&publication.conv_id)
            .ok_or(StepError::InvalidInput)?;
        if let Some(key) = publication.key {
            conv.undo_publication(key);
        }
        conv.author
            .as_mut()
            .ok_or(StepError::InvalidInput)?
            .abandon_uncommitted();
        self.persist_scrub(vec![Self::emit(
            NodeEvent::PublishFull {
                conv_id: publication.conv_id,
            },
            Some(publication.command),
        )])
    }
    fn checkpoint_placement(&mut self, mut effects: Effects) -> Result<Effects, StepError> {
        let openings: Vec<_> = self
            .state
            .outbox
            .iter()
            .filter(|entry| {
                self.placed_outbox.contains(&entry.transaction) && !entry.control_offsets.is_empty()
            })
            .map(|entry| entry.conv_id)
            .collect();
        self.state
            .retire_placed(&std::mem::take(&mut self.placed_outbox));
        effects.extend(openings.into_iter().map(|id| {
            Self::emit(
                NodeEvent::ConversationChanged(self.conversation_state(id)),
                None,
            )
        }));
        self.persist_scrub(effects)
    }
    fn persist_scrub(&mut self, mut effects: Effects) -> Result<Effects, StepError> {
        effects.extend(
            std::mem::take(&mut self.calendar_events)
                .into_iter()
                .map(|event| Self::emit(event, None)),
        );
        self.persist(AfterDurable::Scrub(effects))
    }

    fn retire_pending_plaintext(&mut self, now: WallTime) {
        let Some((_, after)) = &mut self.pending else {
            return;
        };
        let effects = match after {
            AfterDurable::Effects(effects)
            | AfterDurable::BatchSealed(effects)
            | AfterDurable::Scrub(effects) => effects,
            _ => return,
        };
        // Drop the zeroizing plaintext envelopes at the family turn, even
        // if no receipt has arrived to release this transaction's effects.
        effects.retain(|effect| match effect {
            Effect::Emit(event) if event.kind == EventKind::Data => {
                Self::message_is_current(event, &self.state, &self.message_validity, now, true)
            }
            _ => true,
        });
    }

    fn message_is_current(
        event: &EventEnvelope,
        state: &Snapshot,
        validity: &HashMap<[u8; 32], WallTime>,
        now: WallTime,
        private_live: bool,
    ) -> bool {
        let Ok(NodeEvent::Message {
            conv_id,
            entry_id,
            position,
            mut payload,
            ..
        }) = decode_event(event)
        else {
            return false;
        };
        payload.zeroize();
        validity.get(&entry_id).is_some_and(|until| *until > now)
            && state.conversations.get(&conv_id).is_some_and(|conv| {
                conv.receive_epochs(now, private_live)
                    .contains(&position.epoch)
                    || conv.opening.as_ref().is_some_and(|opening| {
                        opening.peer.first_content.is_some_and(|entry| {
                            entry.entry_id == entry_id
                                && entry.position == position
                                && conv
                                    .knowledge
                                    .clock
                                    .recovery_epochs(now)
                                    .contains(&position.epoch)
                        })
                    })
            })
    }

    fn filter_current_effects(&self, effects: Effects) -> Effects {
        effects
            .into_iter()
            .filter(|effect| match effect {
                Effect::Send(envelope) => {
                    self.online
                        && !self.state.airplane
                        && self
                            .rings
                            .get(&envelope.metadata.request.context.ring)
                            .is_some_and(|work| {
                                work.ring.accepts(envelope.metadata.request.context)
                            })
                        && self.owns_live_send(envelope)
                }
                Effect::ArmDeadline(Deadline {
                    token:
                        DeadlineToken {
                            scope: DeadlineScope::Ring(context),
                            ..
                        },
                    ..
                }) => self
                    .rings
                    .get(&context.ring)
                    .is_some_and(|work| work.ring.accepts(*context)),
                Effect::Emit(event) if event.kind == EventKind::Data => Self::message_is_current(
                    event,
                    &self.state,
                    &self.message_validity,
                    self.current_wall(),
                    self.private_receive_is_live(),
                ),
                _ => true,
            })
            .collect()
    }

    fn owns_live_send(&self, envelope: &NetworkEnvelope) -> bool {
        if envelope.metadata.reverse_path.is_some() {
            return true;
        }
        if let Some(attempt) = self.attempts.get(&envelope.metadata.request) {
            return !attempt.resolving
                && envelope.metadata.recipient
                    == attempt
                        .via
                        .map_or(attempt.metadata.recipient, |(peer, _)| peer);
        }
        // A deferred send must not revive a retired query, signal or GET
        // continuation when its holding write becomes durable.
        let Ok(verb) = airgraph_wire::decode_verb(envelope.body.as_slice()) else {
            return true;
        };
        let inner = match &verb {
            Verb::Forward { message, .. } => message.as_ref(),
            _ => &verb,
        };
        !matches!(
            inner,
            Verb::Get {
                recognition: Recognition::Bloom { .. },
                ..
            } | Verb::Deposit { .. }
                | Verb::Wake { .. }
                | Verb::FindNode { .. }
                | Verb::Ping
        )
    }
    fn retire_reader_path(&mut self, context: GenerationContext, peer: Peer, direct_failure: bool) {
        let ring = &mut self.rings.get_mut(&context.ring).expect("ring").ring;
        if direct_failure {
            ring.note_direct_failure(context, peer);
        } else {
            ring.forget_contact(context, peer);
        }
        for discovery in self
            .pulls
            .values_mut()
            .filter(|work| work.pull.context == context)
        {
            discovery.walk.forget_idle_peer(peer, direct_failure);
        }
        let key = (context, peer.id);
        if let Some(resolution) = self.contact_resolutions.get_mut(&key)
            && resolution
                .resolved
                .is_some_and(|contact| contact.peer == peer)
        {
            resolution.excluded.insert(peer);
            self.restart_contact_walk(key);
        }
    }

    fn retire_carried_book_route(
        &mut self,
        context: GenerationContext,
        witness: Option<ProbeWitness>,
    ) {
        if let Some(witness) = witness {
            // The failed leg can retire only the naming evidence it used.
            // A newer observation of this exact pair still belongs to the book.
            self.rings
                .get_mut(&context.ring)
                .expect("ring")
                .ring
                .retire_named_route(context, witness);
        }
    }

    fn cancel_reach_resolution(&mut self, token: RequestToken, target: NodeId) {
        let key = (token.context, target);
        if let Some(resolution) = self.contact_resolutions.get_mut(&key) {
            resolution.consumers.retain(|consumer| !matches!(consumer, ResolutionConsumer::Recover(owner) if *owner == token));
            if resolution.consumers.is_empty() {
                self.retire_contact_resolution(key);
            }
        }
    }

    fn release_attempt_foreground(&mut self, token: RequestToken, outcome: NetworkOutcome) {
        let progress = self.asks.offer_reach_event(token, outcome);
        if matches!(
            progress,
            ReachProgress::Advance | ReachProgress::CarryAndAdvance
        ) && let Some(ask) = self.asks.ask(token)
            && matches!(ask.kind, AskKind::Get { .. })
        {
            for consumer in self.asks.consumers(token) {
                if let Some(discovery) = self.pulls.get_mut(&consumer) {
                    discovery.pull.holder_moved_background(ask.remote);
                }
            }
        }
        self.attempts.get_mut(&token).expect("attempt").foreground = false;
    }

    fn apply_directory_result(
        &mut self,
        (context, peer, _): DirectoryQuery,
        active: &[DirectorySubscriber],
        nodes: Option<(NetworkMetadata, &[Peer], Peer)>,
    ) -> (bool, bool) {
        let mut reader = false;
        let mut registration = false;
        for subscriber in active {
            match subscriber.consumer {
                DirectoryConsumer::Reader(id) => {
                    if let Some((answer, ..)) = nodes {
                        self.contact_response(id, context.ring, answer.origin);
                    }
                    if let Some(work) = self.pulls.get_mut(&id) {
                        if let Some((answer, peers, namer)) = nodes {
                            work.walk
                                .observe_answer(answer.origin, answer.path, peers, namer);
                            work.walk.lookup.add_candidates(peers);
                        } else {
                            work.fail_lookup_peer(peer.id);
                        }
                        reader = true;
                    }
                }
                DirectoryConsumer::Registration(ladder) => {
                    if let Some(work) = self.registration_lookups.get_mut(&(context.ring, ladder)) {
                        if let Some((answer, peers, namer)) = nodes {
                            let peers: Vec<_> = peers
                                .iter()
                                .copied()
                                .filter(|peer| !work.excluded.contains(peer))
                                .collect();
                            work.walk
                                .observe_answer(answer.origin, answer.path, &peers, namer);
                        } else {
                            work.excluded.insert(peer);
                            work.walk.failed(peer.id);
                        }
                        registration = true;
                    }
                }
            }
        }
        (reader, registration)
    }

    fn continue_directory_attempt(
        &mut self,
        mut attempt: Attempt,
        mut flight: DirectoryFlight,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let query = flight.query;
        flight.active.clear();
        if let Some(carrier) = flight.next_carrier() {
            // Keep the original token so that the mover can bind the FORWARD
            // to the originally dialled destination; it owns the wire round.
            let book = self.rings[&query.0.ring].ring.book();
            attempt.start_carried_leg(carrier, v0::MAX_HELPERS, book);
            attempt.delivered = false;
            attempt.foreground = true;
            attempt.purpose = Pending::Directory(Box::new(flight));
            let effect = attempt.send_current_round().inspect_err(|_| {
                self.directory_flights.remove(&query);
            })?;
            self.attempts.insert(attempt.metadata.request, attempt);
            return Ok(vec![effect]);
        }
        if !flight.recover.is_empty() {
            flight.active = std::mem::take(&mut flight.recover);
            let token = attempt.metadata.request;
            attempt.delivered = false;
            attempt.foreground = false;
            attempt.resolving = true;
            attempt.purpose = Pending::Directory(Box::new(flight));
            self.attempts.insert(token, attempt);
            return self.resolve_contact(
                (query.0, query.1.id),
                ResolutionConsumer::Recover(token),
                entropy,
            );
        }
        if flight.waiting.is_empty() {
            self.directory_flights.remove(&query);
            Ok(Vec::new())
        } else {
            self.start_directory_query(query, flight.waiting, flight.priority, entropy)
                .map(|effect| vec![effect])
                .inspect_err(|_| {
                    self.directory_flights.remove(&query);
                })
        }
    }

    fn directory_completion(
        &mut self,
        completion: NetworkCompletion,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let token = completion.metadata.request;
        let outcome = completion.outcome;
        let path_failed = outcome == NetworkOutcome::DirectUnreachable;
        let attempt = self
            .attempts
            .get_mut(&token)
            .expect("owned directory flight");
        if completion.metadata.origin != attempt.metadata.origin {
            return Ok(Vec::new());
        }
        if attempt.resolving && outcome != NetworkOutcome::GaveUp {
            return Ok(Vec::new());
        }
        match outcome {
            NetworkOutcome::FinalDelivered => {
                attempt.delivered = true;
                attempt.foreground = false;
            }
            NetworkOutcome::DirectUnreachable if !attempt.delivered => {}
            NetworkOutcome::Refused | NetworkOutcome::GaveUp => {}
            NetworkOutcome::CarrierRefused { by } if matches!(completion.metadata.path, NetworkPath::Carried { carrier } if carrier == by) =>
                {}
            _ => return Ok(Vec::new()),
        }
        if path_failed || outcome == NetworkOutcome::FinalDelivered {
            let Pending::Directory(flight) = &attempt.purpose else {
                unreachable!("owned directory flight");
            };
            for entry in &flight.active {
                if let DirectoryConsumer::Reader(id) = entry.consumer
                    && let Some(work) = self.pulls.get_mut(&id)
                {
                    work.walk.lookup.move_to_background(flight.query.1.id);
                }
            }
        }
        let mut effects = Vec::new();
        if outcome != NetworkOutcome::FinalDelivered {
            let mut attempt = self
                .attempts
                .remove(&token)
                .expect("owned directory flight");
            let Pending::Directory(mut flight) =
                std::mem::replace(&mut attempt.purpose, Pending::Carry)
            else {
                unreachable!();
            };
            if outcome == NetworkOutcome::Refused && completion.metadata.path == NetworkPath::Direct
            {
                self.retire_reader_path(token.context, attempt.metadata.recipient, false);
            }
            if attempt.resolving {
                self.cancel_reach_resolution(token, attempt.metadata.recipient.id);
            }
            let failed_route =
                path_failed || matches!(outcome, NetworkOutcome::CarrierRefused { .. });
            let recipient = attempt.metadata.recipient;
            if failed_route {
                if flight
                    .active
                    .iter()
                    .any(|entry| matches!(entry.consumer, DirectoryConsumer::Reader(_)))
                {
                    if attempt.via.is_some() {
                        self.retire_carried_book_route(token.context, attempt.carried_book_route);
                    } else {
                        self.retire_reader_path(token.context, recipient, true);
                    }
                }
                attempt.failed_paths.insert(failed_path_peer(
                    recipient,
                    attempt.via.map(|(carrier, _)| carrier),
                ));
            }
            if path_failed && attempt.via.is_none() {
                attempt.route =
                    updated_route(Some(attempt.route), RouteEvidence::DirectFailure(recipient));
                flight.active.retain(|subscriber| {
                    if let Next::Carry(_) = after_direct_failure(subscriber.route) {
                        flight.fallbacks.push(*subscriber);
                        false
                    } else {
                        true
                    }
                });
            }
            if failed_route {
                flight.active.retain(|subscriber| {
                    if matches!(subscriber.consumer, DirectoryConsumer::Reader(_)) {
                        flight.recover.push(*subscriber);
                        false
                    } else {
                        true
                    }
                });
            }
            if matches!(outcome, NetworkOutcome::GaveUp | NetworkOutcome::Refused) {
                // A terminal result closes the token, including the named
                // fallbacks that still depend on its original mover owner.
                flight.active.append(&mut flight.fallbacks);
                flight.active.append(&mut flight.recover);
            }
            let (_, registration) = self.apply_directory_result(flight.query, &flight.active, None);
            effects.extend(self.continue_directory_attempt(attempt, *flight, entropy)?);
            effects.extend(self.refill_directory(entropy)?);
            if registration {
                effects.extend(self.advance_registrations(token.context.ring, entropy)?);
            }
        }
        effects.extend(self.advance_pulls(entropy)?);
        effects.extend(self.advance_copies(token.context.ring, entropy)?);
        Ok(effects)
    }

    /// An enqueue can fail before the mover translates a FORWARD's immediate
    /// hop into the final recipient and carried path used for completions.
    #[doc(hidden)]
    pub fn unsent_request_completion(&self, send: NetworkMetadata) -> Option<NetworkCompletion> {
        let metadata = if let Some(attempt) = self.attempts.get(&send.request)
            && attempt.send_metadata() == send
        {
            attempt.completion_metadata()
        } else if send.reverse_path.is_none()
            && self.peer_for(send.request.context.ring) == Some(send.origin)
        {
            send
        } else {
            return None;
        };
        Some(NetworkCompletion {
            metadata,
            outcome: NetworkOutcome::GaveUp,
        })
    }

    fn completion(
        &mut self,
        completion: NetworkCompletion,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let token = completion.metadata.request;
        let Some(attempt) = self.attempts.get(&token) else {
            return Ok(Vec::new());
        };
        if !attempt.owns_completion(completion.metadata)
            && !attempt.owns_failed_directory_expiry(completion)
        {
            return Ok(Vec::new());
        }
        if self
            .rings
            .get(&token.context.ring)
            .is_none_or(|work| !work.ring.accepts(token.context))
        {
            return Ok(Vec::new());
        }
        if matches!(attempt.purpose, Pending::Directory(_)) {
            return self.directory_completion(completion, entropy);
        }
        if completion.outcome == NetworkOutcome::RelayHopHandedOff {
            if attempt.owns_relay_handoff(completion.metadata)
                && matches!(attempt.verb, Verb::Wake { .. })
            {
                self.attempts.remove(&token);
            }
            return Ok(Vec::new());
        }
        let outcome = completion.outcome;
        let path_failed = outcome == NetworkOutcome::DirectUnreachable;
        let carrier_refused = if let NetworkOutcome::CarrierRefused { by } = outcome {
            if !matches!(completion.metadata.path, NetworkPath::Carried { carrier } if carrier == by)
            {
                return Ok(Vec::new());
            }
            true
        } else {
            false
        };
        if (attempt.resolving && outcome != NetworkOutcome::GaveUp)
            || (attempt.delivered && path_failed)
        {
            return Ok(Vec::new());
        }
        let fallback = if path_failed {
            attempt.fallback()
        } else {
            None
        };
        let wake = matches!(attempt.purpose, Pending::Wake { .. });
        let purpose = &attempt.purpose;
        let reach =
            wake || matches!(
                purpose,
                Pending::Reader | Pending::CopyFind(..) | Pending::PrimaryDeposit(_)
            ) || matches!(
                (&attempt.verb, purpose),
                (Verb::Deposit { .. }, Pending::Carry)
            );
        let recipient = attempt.metadata.recipient;
        let hop = failed_path_peer(recipient, attempt.via.map(|(peer, _)| peer));
        let carried_book_route = attempt.carried_book_route;
        let recover =
            reach && !attempt.delivered && fallback.is_none() && (path_failed || carrier_refused);
        let retire_path = path_failed && (reach || matches!(purpose, Pending::ResolveContact(_)));
        let refused_direct =
            outcome == NetworkOutcome::Refused && completion.metadata.path == NetworkPath::Direct;
        let mut effects = Vec::new();
        if refused_direct {
            self.retire_reader_path(token.context, recipient, false);
        }
        if retire_path {
            self.retire_reader_path(token.context, hop, true);
            if reach {
                let attempt = self.attempts.get_mut(&token).expect("attempt");
                attempt.route =
                    updated_route(Some(attempt.route), RouteEvidence::DirectFailure(hop));
                attempt.failed_paths.insert(hop);
            }
        }
        if wake && outcome == NetworkOutcome::FinalDelivered {
            self.observe_book_contact(
                token.context,
                RouteEvidence::Exchange(recipient, completion.metadata.path),
            );
            self.attempts.remove(&token);
        } else if recover {
            if hop != recipient {
                self.retire_carried_book_route(token.context, carried_book_route);
            }
            self.attempts
                .get_mut(&token)
                .expect("attempt")
                .failed_paths
                .insert(hop);
            self.release_attempt_foreground(token, NetworkOutcome::DirectUnreachable);
            self.attempts.get_mut(&token).expect("attempt").resolving = true;
            effects.extend(self.resolve_contact(
                (token.context, recipient.id),
                ResolutionConsumer::Recover(token),
                entropy,
            )?);
        } else if (path_failed && fallback.is_none())
            || carrier_refused
            || matches!(outcome, NetworkOutcome::Refused | NetworkOutcome::GaveUp)
        {
            // Close via the owning purpose while the reader ask and all its
            // consumers are still available to the failure transition.
            let mut attempt = self.attempts.remove(&token).expect("attempt");
            if attempt.resolving {
                self.cancel_reach_resolution(token, recipient.id);
            }
            match attempt.purpose {
                Pending::HelperProbe(scope, peer) => {
                    if path_failed || (attempt.delivered && outcome == NetworkOutcome::GaveUp) {
                        let work = self.rings.get_mut(&token.context.ring).expect("ring");
                        if work.helper.owns(scope) {
                            work.helper.retire_failed_owned_pair(scope, peer);
                            work.ring.forget_contact(token.context, peer);
                        }
                    }
                }
                Pending::BookMaintenance(probe) => {
                    // Queue refusal can also be GaveUp. It does not prove
                    // non-answer unless this PING actually reached its peer.
                    let result = if path_failed
                        || (attempt.delivered && outcome == NetworkOutcome::GaveUp)
                    {
                        MaintenanceResult::NonAnswer
                    } else {
                        MaintenanceResult::Inconclusive
                    };
                    self.finish_book_maintenance(token.context, probe, result);
                }
                purpose => effects.extend(self.fail_purpose(purpose, attempt.metadata, entropy)?),
            }
            if let Some(previous) = attempt.relay_predecessor.take() {
                // The mover declined this enqueue; only its ordinary failure
                // is reported upstream. The old transfer was not replaced.
                self.attempts.insert(token, *previous);
            }
        } else {
            if path_failed || outcome == NetworkOutcome::FinalDelivered {
                self.release_attempt_foreground(token, outcome);
            }
            let attempt = self.attempts.get_mut(&token).expect("attempt");
            attempt.delivered |= outcome == NetworkOutcome::FinalDelivered;
            if let Some((namer, hops_left)) = fallback {
                let book = self.rings[&token.context.ring].ring.book();
                attempt.start_carried_leg(namer, hops_left, book);
                effects.push(attempt.send_current_round()?);
            }
        }
        effects.extend(self.advance_pulls(entropy)?);
        effects.extend(self.advance_copies(token.context.ring, entropy)?);
        Ok(effects)
    }

    fn finish_book_maintenance(
        &mut self,
        context: GenerationContext,
        probe: ProbeWitness,
        result: MaintenanceResult,
    ) {
        let now = self.current_wall();
        self.rings
            .get_mut(&context.ring)
            .expect("ring")
            .ring
            .finish_book_maintenance(context, probe, now, result);
    }

    fn book_calendar(&mut self) -> Result<Effects, StepError> {
        if !self.online || self.state.airplane {
            return Ok(Vec::new());
        }
        // The driver calls ClockAdvanced after its readable datagrams and
        // before the due snapshot. Ingress only updates the book evidence.
        let contexts: Vec<_> = self
            .rings
            .values()
            .map(|work| work.ring.context())
            .collect();
        let mut effects = Vec::new();
        for context in contexts {
            effects.extend(self.arm_book_maintenance(context)?);
        }
        Ok(effects)
    }

    fn arm_book_maintenance(&mut self, context: GenerationContext) -> Result<Effects, StepError> {
        let Some(work) = self
            .rings
            .get(&context.ring)
            .filter(|work| work.ring.accepts(context))
        else {
            return Ok(Vec::new());
        };
        let Some(at) = work.ring.book().next_maintenance() else {
            return Ok(Vec::new());
        };
        let previous = work.book_maintenance;
        if previous.is_some_and(
            |deadline| matches!(deadline.at, DeadlineAt::Calendar(earlier) if earlier <= at),
        ) {
            return Ok(Vec::new());
        }
        let next = self.arm_at(
            DeadlineScope::Ring(context),
            DeadlineAt::Calendar(at),
            Task::BookMaintenance(context.ring),
        )?;
        self.rings
            .get_mut(&context.ring)
            .expect("ring")
            .book_maintenance = Some(next);
        let mut effects = Vec::new();
        if let Some(previous) = previous {
            self.deadlines.remove(&previous.token);
            effects.push(Effect::CancelDeadline(previous.token));
        }
        effects.push(Effect::ArmDeadline(next));
        Ok(effects)
    }

    fn maintain_book(
        &mut self,
        key: RingKey,
        token: DeadlineToken,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let now = self.current_wall();
        let work = self.rings.get_mut(&key).expect("ring");
        let Some(owned) = work
            .book_maintenance
            .filter(|deadline| deadline.token == token)
        else {
            return Ok(Vec::new());
        };
        if matches!(owned.at, DeadlineAt::Calendar(at) if now < at) {
            self.deadlines.insert(token, Task::BookMaintenance(key));
            return Ok(vec![Effect::ArmDeadline(owned)]);
        }
        work.book_maintenance = None;
        let context = work.ring.context();
        let probes = work.ring.book().due_probes(now);
        let mut effects = Vec::new();
        for probe in probes {
            match self.send_request(
                key,
                Route::direct(probe.peer),
                Verb::Ping,
                Pending::BookMaintenance(probe),
                entropy,
            ) {
                Ok(effect) => effects.push(effect),
                Err(error) => {
                    // A failed step cannot release its partially built batch.
                    for effect in effects {
                        if let Effect::Send(envelope) = effect {
                            self.attempts.remove(&envelope.metadata.request);
                        }
                    }
                    return Err(error);
                }
            }
        }
        self.rings
            .get_mut(&key)
            .expect("ring")
            .ring
            .start_due_probes(now);
        effects.extend(self.arm_book_maintenance(context)?);
        Ok(effects)
    }

    fn deadline(
        &mut self,
        token: DeadlineToken,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        if let DeadlineScope::Ring(context) = token.scope
            && self
                .rings
                .get(&context.ring)
                .is_none_or(|work| !work.ring.accepts(context))
        {
            self.deadlines.remove(&token);
            return Ok(Vec::new());
        }
        let Some(task) = self.deadlines.remove(&token) else {
            return Ok(Vec::new());
        };
        match task {
            Task::OpenEntries => return self.resume_open_entries(read),
            Task::CandidateWitness => return self.advance_candidate_witness(read),
            Task::ReportOpenFailure(error) => return Err(error),
            Task::RetryReceipt(_) => return self.resume_receipt_retry(read),
            Task::Emission => {
                self.emission_deadline = None;
                return Ok(Vec::new());
            }
            _ => {}
        }
        if !self.online || self.state.airplane {
            return Ok(Vec::new());
        }
        match task {
            Task::Join(key) => self.begin_join(key, entropy),
            Task::VerifyOwnHistory => self.verify_own_history(read),
            Task::OpenEntries
            | Task::CandidateWitness
            | Task::ReportOpenFailure(_)
            | Task::RetryReceipt(_)
            | Task::Emission => {
                unreachable!("local processing was dispatched before the online gate")
            }
            Task::Registrations(key) => self.send_registration_jobs(key, Some(token), entropy),
            Task::Census(cohort) => self.commit_census(cohort, entropy),
            Task::Wake(key, shelf) => self.advance_wake_group(key, shelf, token, entropy),
            Task::ReaderIndex(id) => self.resume_index_burst(id, token, entropy),
            Task::BookMaintenance(key) => self.maintain_book(key, token, entropy),
            Task::Refresh(key) => {
                let work = self.rings.get(&key).ok_or(StepError::InvalidInput)?;
                let context = work.ring.context();
                let mut effects = Vec::new();
                if work.ring.phase() == RingPhase::Ready && work.join.is_none() {
                    if self.has_remote_contacts(key) {
                        let work = self.rings.get_mut(&key).expect("ring");
                        let own = work.ring.peer();
                        let mut contacts = work.ring.book().contacts();
                        contacts.retain(|contact| contact.peer.pointer != own.pointer);
                        work.join = Some(OwnIdWalk::refresh(own, contacts));
                        effects.extend(self.advance_join(key, entropy)?);
                    } else {
                        effects.extend(self.recover_empty_book_bootstrap(key, entropy)?);
                    }
                }
                effects.push(
                    self.arm(
                        DeadlineScope::Ring(context),
                        WallTime(
                            self.current_wall()
                                .0
                                .saturating_add(Duration::from_secs(v0::REFRESH_SECS)),
                        ),
                        Task::Refresh(key),
                    )?,
                );
                Ok(effects)
            }
            Task::Pulls => {
                let mut effects = Vec::new();
                let keys: Vec<_> = self.rings.keys().copied().collect();
                for key in keys {
                    effects.extend(self.recover_empty_book_bootstrap(key, entropy)?);
                    effects.extend(self.service_ring_pulls(key, entropy)?);
                }
                effects.push(self.arm_pull_cadence(Duration::from_secs(v0::PULL_SECS))?);
                Ok(effects)
            }
        }
    }

    fn resume_index_burst(
        &mut self,
        id: PullId,
        token: DeadlineToken,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let Some(discovery) = self.pulls.get_mut(&id) else {
            return Ok(Vec::new());
        };
        let Some(deadline) = discovery
            .pull
            .index_pause()
            .filter(|deadline| deadline.token == token)
        else {
            return Ok(Vec::new());
        };
        if matches!(deadline.at, DeadlineAt::Monotonic(at) if self.last_clock.monotonic < at) {
            self.deadlines.insert(token, Task::ReaderIndex(id));
            return Ok(vec![Effect::ArmDeadline(deadline)]);
        }
        discovery.pull.end_index_pause();
        self.advance_pulls(entropy)
    }
}

impl CoreStep for Node {
    fn step(
        &mut self,
        input: Input,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        self.step_with_archive(input, clock, entropy, &mut |_| None)
    }
}

impl Node {
    /// Size before dispatch, without reading archive bodies or constructing a
    /// response. Adapter supplies only exact authenticated request ingress.
    #[doc(hidden)]
    pub fn request_reply_bytes(&self, metadata: NetworkMetadata, bytes: &[u8]) -> usize {
        let Ok(verb) = airgraph_wire::schema::decode_verb(bytes) else {
            return 0;
        };
        if let Verb::Index { shelf, epoch } = verb
            && let Some(work) = self.rings.get(&metadata.request.context.ring)
        {
            // A calendar boundary can clear a listing (or make the empty
            // next edition current), but does not add directory entries.
            return work
                .directory
                .index_reply_bytes(Shelf::from_placement(shelf), epoch);
        }
        Response::reply_bound(&verb)
    }

    /// The driver lends a hash resolver only for the current step. The core
    /// retains no storage handle or body cache.
    pub fn step_with_archive(
        &mut self,
        input: Input,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        self.step_with_forward_round(input, None, clock, entropy, read)
    }

    /// Local adapter seam. The round is supplied only from the mover's exact
    /// authenticated FORWARD ingress lookup, not decoded by core from its verb.
    #[doc(hidden)]
    pub fn step_with_forward_round(
        &mut self,
        input: Input,
        round: Option<ForwardRound>,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let checkpoint = self.receive_deadline_checkpoint();
        let effects = match self.step_owned(input, round, clock, entropy, read, false) {
            Ok(effects) => effects,
            Err(error) => {
                self.rollback_receive_deadlines(checkpoint);
                return Err(error);
            }
        };
        if self.pending.is_none() {
            self.capture_committed_serving();
        }
        let cancellations = std::mem::take(&mut self.registration_cancellations);
        let current = effects.into_iter().filter(
            |effect| !matches!(effect, Effect::ArmDeadline(d) if cancellations.contains(&d.token)),
        );
        Ok(cancellations
            .iter()
            .copied()
            .map(Effect::CancelDeadline)
            .chain(current)
            .collect())
    }

    fn receive_deadline_checkpoint(&self) -> ReceiveDeadlineCheckpoint {
        let effects: &[Effect] = match &self.pending {
            Some((
                _,
                AfterDurable::Effects(effects)
                | AfterDurable::BatchSealed(effects)
                | AfterDurable::Scrub(effects)
                | AfterDurable::Forgotten { effects, .. },
            )) => effects,
            Some((_, AfterDurable::DiskDeposit(deposit))) => &deposit.effects,
            Some((_, AfterDurable::ReaderData(page))) => &page.knock_events,
            _ => &[],
        };
        ReceiveDeadlineCheckpoint {
            first_new: self.next_deadline,
            pending: self.pending.as_ref().map(|(transaction, _)| *transaction),
            deferred: effects
                .iter()
                .filter_map(|effect| match effect {
                    Effect::ArmDeadline(deadline)
                        if self
                            .deadlines
                            .get(&deadline.token)
                            .is_some_and(Task::is_receive_deadline) =>
                    {
                        Some(deadline.token)
                    }
                    _ => None,
                })
                .collect(),
        }
    }

    fn rollback_receive_deadlines(&mut self, checkpoint: ReceiveDeadlineCheckpoint) {
        let still_pending = checkpoint.pending.is_some()
            && self.pending.as_ref().map(|(transaction, _)| *transaction) == checkpoint.pending;
        // An error returns no effects, even when it follows queued recursion.
        // Retire new arms and arms released by a consumed durable owner; keep
        // published tokens and effects still held by their original write.
        // Never rewind the allocation counter or alter another task kind.
        self.deadlines.retain(|token, task| {
            !task.is_receive_deadline()
                || token.id.0 < checkpoint.first_new
                    && (!checkpoint.deferred.contains(token) || still_pending)
        });
    }

    /// Exact older transport handle, available only while admitting this send.
    #[doc(hidden)]
    pub fn relay_predecessor(&self, next: NetworkMetadata) -> Option<ReversePathToken> {
        let attempt = self.attempts.get(&next.request)?;
        if attempt.metadata != next {
            return None;
        }
        attempt.relay_predecessor.as_ref()?.metadata.reverse_path
    }

    #[doc(hidden)]
    pub fn relay_final_peer(&self, next: NetworkMetadata) -> Option<Peer> {
        let attempt = self.attempts.get(&next.request)?;
        let relayed =
            matches!(attempt.purpose, Pending::Forward { .. }) && attempt.owns_completion(next);
        let carried_deposit = matches!(attempt.verb, Verb::Deposit { .. })
            && attempt.via.is_some()
            && attempt.send_metadata() == next;
        (relayed || carried_deposit).then_some(attempt.metadata.recipient)
    }

    /// Driver supplies actual still-installed sessions, never send preference.
    #[doc(hidden)]
    pub fn retire_helper_owners(
        &mut self,
        context: GenerationContext,
        now: WallTime,
        live: impl Fn([u8; 16]) -> bool,
    ) -> Result<Vec<HelperRelayRetirement>, StepError> {
        let Some(work) = self
            .rings
            .get_mut(&context.ring)
            .filter(|work| work.ring.accepts(context))
        else {
            return Ok(Vec::new());
        };
        work.helper.expire(now);
        work.helper.retain_live_sessions(&live);
        self.retire_unowned_relays(context)
            .into_iter()
            .map(|(scope, upstream)| {
                if live(scope.session_id()) {
                    Ok(HelperRelayRetirement::Refuse(Box::new(
                        Self::reply_envelope(upstream, Response::Refused { closer: vec![] })?,
                    )))
                } else {
                    Ok(HelperRelayRetirement::Discard(Box::new(upstream)))
                }
            })
            .collect()
    }

    fn expire_inline_helper_scopes(&mut self) -> Result<Effects, StepError> {
        let now = self.last_clock.wall;
        let expired: Vec<_> = self
            .rings
            .values_mut()
            .filter_map(|work| {
                work.helper
                    .expire_roots(now)
                    .then_some(work.helper.context())
            })
            .collect();
        let mut effects = Vec::new();
        for context in expired {
            effects.extend(self.refuse_unowned_relays(context)?);
        }
        Ok(effects)
    }

    fn refuse_unowned_relays(&mut self, context: GenerationContext) -> Result<Effects, StepError> {
        self.retire_unowned_relays(context)
            .into_iter()
            .map(|(_, upstream)| self.reply(upstream, Response::Refused { closer: vec![] }))
            .collect()
    }

    fn retire_unowned_relays(
        &mut self,
        context: GenerationContext,
    ) -> Vec<(ScopeOwner, NetworkMetadata)> {
        let helper = &self.rings[&context.ring].helper;
        let mut retired = Vec::new();
        self.attempts.retain(|request, attempt| {
            if request.context == context
                && let Pending::Forward {
                    scope: Some(scope),
                    upstream,
                    ..
                } = &attempt.purpose
                && !helper.owns(*scope)
            {
                retired.push((*scope, **upstream));
                if let Some(previous) = &attempt.relay_predecessor
                    && let Pending::Forward {
                        scope: Some(owner),
                        upstream,
                        ..
                    } = &previous.purpose
                {
                    retired.push((*owner, **upstream));
                }
                false
            } else {
                true
            }
        });
        retired
    }

    #[doc(hidden)]
    pub fn forget_closed_relay(&mut self, metadata: NetworkMetadata) -> bool {
        if self.attempts.get(&metadata.request).is_some_and(|attempt| {
            matches!(attempt.purpose, Pending::Forward { .. })
                && attempt.metadata.reverse_path == metadata.reverse_path
                && attempt.owns_completion(metadata)
        }) {
            self.attempts.remove(&metadata.request);
            true
        } else {
            false
        }
    }

    /// Settle local relay bookkeeping, without creating a reach event.
    #[doc(hidden)]
    pub fn settle_relay_admission(&mut self, next: NetworkMetadata, admitted: bool) {
        if let Some(attempt) = self.attempts.get_mut(&next.request)
            && attempt.metadata == next
            && let Some(previous) = attempt.relay_predecessor.take()
            && !admitted
        {
            *attempt = *previous;
        }
    }

    fn step_owned(
        &mut self,
        input: Input,
        forward_round: Option<ForwardRound>,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
        deferred: bool,
    ) -> Result<Effects, StepError> {
        // Heap continuations retain each parent's prefix and epilogue. Errors
        // drop the entire stack and reach the single public rollback boundary.
        let mut frames = Vec::new();
        let dispatched =
            self.dispatch_one_input(input, forward_round, clock, entropy, read, deferred);
        if let Some(effects) = StepFrame::enter(&mut frames, dispatched)? {
            return Ok(effects);
        }
        loop {
            let frame = frames.last_mut().expect("active step frame");
            if let Some((queued, round)) =
                self.drain_step_frame(&mut frame.effects, entropy, read)?
            {
                let dispatched = self.dispatch_one_input(queued, round, clock, entropy, read, true);
                let _ = StepFrame::enter(&mut frames, dispatched)?;
                continue;
            }
            let mut finished = frames.pop().expect("active step frame");
            if self.pending.is_none() && !self.poisoned {
                finished.effects.extend(self.schedule_emission()?);
                finished.effects.extend(self.schedule_candidate_witness()?);
            }
            let filtered = self.filter_current_effects(finished.effects);
            if let Some(effects) = StepFrame::resume(&mut frames, filtered) {
                return Ok(effects);
            }
        }
    }

    // Keep Snapshot's by-value decode/install temporaries out of the active
    // input owner even when release builds inline ordinary dispatch helpers.
    #[inline(never)]
    fn step_restore(
        &mut self,
        state: VersionedBytes,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        if self.online || self.pending.is_some() {
            return Err(StepError::InvalidInput);
        }
        let mut state = Snapshot::decode(state)?;
        state.erase_expired(clock.wall, Self::ttl());
        self.install_restored(state);
        self.observe_contact_epoch();
        if self.scrub_pending {
            return self.persist_scrub(Vec::new());
        }
        if let Some(install) = self.install_candidate()? {
            return Ok(install);
        }
        let mut effects = self.refresh_candidate_reads(entropy, read)?;
        effects.extend(self.schedule_candidate_witness()?);
        Ok(effects)
    }

    fn dispatch_one_input(
        &mut self,
        input: Input,
        forward_round: Option<ForwardRound>,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
        deferred: bool,
    ) -> Result<StepDispatch, StepError> {
        if self.poisoned {
            return Err(StepError::InvalidInput);
        }
        // Diagnostics observe the current owner, including a pending durable
        // transition. Sampling must not run calendar work or queue a command.
        if let Input::Command(envelope) = &input
            && let Ok(command) = Command::decode(envelope)
        {
            match command {
                Command::Status => {
                    return Ok(StepDispatch::Early(vec![self.status_effect(envelope.id)]));
                }
                Command::ListConversations => {
                    return self
                        .conversation_output(envelope.id)
                        .map(StepDispatch::Early);
                }
                Command::ListConversationStates => {
                    return Ok(StepDispatch::Early(
                        self.conversation_states_output(envelope.id),
                    ));
                }
                _ => {}
            }
            if let Some(rejected) =
                self.reject_root_held_publication(&command, envelope.id, deferred)
            {
                return rejected.map(StepDispatch::Early);
            }
        }
        let previous_wall = self.last_clock.wall;
        self.last_clock = clock;
        self.calendar(previous_wall, clock, entropy)?;
        if matches!(input, Input::ClockAdvanced) {
            // This input precedes each driver deadline snapshot, including
            // repeated snapshots at the same wall and monotonic readings.
            self.receipt_retry_ran_in_wave = false;
        }
        if self.pending.is_some()
            && !matches!(
                input,
                Input::Durable(_) | Input::PersistenceFailed { .. } | Input::ClockAdvanced
            )
        {
            self.queued.push_back((input, forward_round));
            return Ok(StepDispatch::Early(Vec::new()));
        }
        if self.pending.is_none()
            && !matches!(input, Input::Durable(_) | Input::Restore(_))
            && self.advance_marker_wipe()?
        {
            self.queued.push_back((input, forward_round));
            return self.persist_scrub(Vec::new()).map(StepDispatch::Early);
        }
        if self.rejoin_pending && self.pending.is_none() && !matches!(input, Input::Durable(_)) {
            self.queued.push_back((input, forward_round));
            return self.persist(AfterDurable::Start).map(StepDispatch::Early);
        }
        if self.scrub_pending && self.pending.is_none() && !matches!(input, Input::Durable(_)) {
            self.queued.push_back((input, forward_round));
            return self.persist_scrub(Vec::new()).map(StepDispatch::Early);
        }
        let mut effects = if !self.driver_settles_scopes
            && matches!(
                input,
                Input::Network(_)
                    | Input::NetworkCompletion(_)
                    | Input::ClockAdvanced
                    | Input::Deadline(_)
            ) {
            self.expire_inline_helper_scopes()?
        } else {
            Vec::new()
        };
        effects.extend(match input {
            Input::Restore(state) => {
                return self
                    .step_restore(state, clock, entropy, read)
                    .map(StepDispatch::Early);
            }
            Input::Command(envelope) => self.handle_command(envelope, clock, entropy, deferred)?,
            Input::Network(envelope) => {
                self.network_input(envelope, forward_round, entropy, read)?
            }
            Input::NetworkCompletion(completion) => self.completion(completion, entropy)?,
            Input::PathRecovered(key) => self.path_recovered(key, entropy)?,
            Input::Deadline(token) => self.deadline(token, entropy, read)?,
            Input::ClockAdvanced => self.book_calendar()?,
            Input::Durable(transaction) => {
                self.finish_durable(transaction, clock, entropy, read)?
            }
            Input::PersistenceFailed { transaction, .. } => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|(pending, _)| *pending == transaction)
                {
                    self.pending = None;
                    self.archive_checkpoint = None;
                    self.waiting_publications.clear();
                    self.online = false;
                    self.poisoned = true;
                    self.cancel_network()
                } else {
                    Vec::new()
                }
            }
        });
        if self.pending.is_none() && !self.placed_outbox.is_empty() && !self.poisoned {
            effects = self.checkpoint_placement(effects)?;
        }
        if self.pending.is_none() && self.online && !self.state.airplane {
            effects.extend(self.refill_directory(entropy)?);
            let completed: Vec<_> = self
                .rings
                .iter()
                .filter(|(key, work)| {
                    work.ring.phase() == RingPhase::Registering
                        && !self
                            .registration_lookups
                            .keys()
                            .any(|(ring, _)| ring == *key)
                })
                .map(|(key, _)| *key)
                .collect();
            for key in completed {
                effects.extend(self.advance_registrations(key, entropy)?);
            }
            let before = self.kcontrol.checkpoint();
            let depth_effects = self.advance_depth_work(entropy)?;
            if self.kcontrol.checkpoint() == before {
                effects.extend(depth_effects);
            } else {
                effects.extend(self.persist(AfterDurable::Effects(depth_effects))?);
            }
        }
        Ok(StepDispatch::Continue(self.loopback_effects(effects)))
    }

    /// Run one parent's local-priority pass up to its next child or epilogue.
    fn drain_step_frame(
        &mut self,
        effects: &mut Effects,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Option<(Input, Option<ForwardRound>)>, StepError> {
        while self.pending.is_none() && !self.poisoned {
            let gate = self.drain_contact_gate(entropy, read)?;
            effects.extend(self.loopback_effects(gate));
            if self.pending.is_some() {
                break;
            }
            if let Some(install) = self.install_candidate()? {
                effects.extend(install);
                break;
            }
            let candidate_reads = self.refresh_candidate_reads(entropy, read)?;
            effects.extend(self.loopback_effects(candidate_reads));
            if self.pending.is_some() {
                break;
            }
            let posting = self.advance_knock_deposits(entropy)?;
            effects.extend(self.loopback_effects(posting));
            if self.pending.is_some() {
                break;
            }
            let acceptance = self.advance_acceptances(entropy)?;
            effects.extend(self.loopback_effects(acceptance));
            if self.pending.is_some() {
                break;
            }
            // Empty or already examined history needs no calendar turn. It
            // still reconciles installed receipts through the same fence.
            let immediate = self.ready_own_writer().is_some_and(|id| {
                let writer = &self.restored_writers[&id];
                writer.scanner.is_none() && writer.pending_bodies.is_empty()
            });
            if immediate {
                effects.extend(self.verify_own_history(read)?);
                if self.pending.is_some() {
                    break;
                }
            } else {
                effects.extend(self.schedule_own_history()?);
            }
            if let Some(opening) = self.advance_openings(entropy)? {
                effects.extend(opening);
                break;
            }
            if let Some(index) = self
                .waiting_publications
                .iter()
                .position(|(publication, _)| !self.publication_waits(&publication.conv_id))
            {
                let (publication, payload) = self
                    .waiting_publications
                    .remove(index)
                    .expect("ready publication");
                // These arrived on the immediate path before C19 finished.
                // A policy change while that fence was open cannot reorder
                // a later durable batch ahead of them.
                effects.extend(self.submit_publication(publication, payload, false)?);
                continue;
            }
            if let Some(release) = self.ready_emission()? {
                effects.extend(self.reserve_emission(release, entropy)?);
                break;
            }
            let Some((queued, round)) = self.queued.pop_front() else {
                if immediate {
                    continue;
                }
                break;
            };
            return Ok(Some((queued, round)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;
    use crate::recovery::{PersistOperation, decode_persist};

    mod directory_pacing;
    mod distribution_centre;
    mod field_scope_requester;
    mod intent;
    mod p3_bundle_generation;
    mod p3_directory_discovery_reuse;
    mod p3_seal_candidates;
    mod pull_scoping;
    mod receive_stall;
    mod reply_reader;
    mod request_end_ownership;
    mod stack_depth;
    mod step_frames;

    #[test]
    fn late_initial_ring_preserves_recovery_and_tracks_restored_writers() {
        let (configured, mut entropy, _, _) = pull_input();
        let mut config = configured.config;
        let ring = config.rings.pop().unwrap();
        let mut node = Node::new(config).unwrap();
        let knowledge = private_receive_fixture();
        let id = knowledge.conv_id;
        let author = fixture_stream_author(&knowledge, 10);
        let mut snapshot = Snapshot::with_conversation(knowledge, Some(author));
        let saved = SavedRing {
            context: GenerationContext {
                ring: ring.key,
                generation: Generation(7),
            },
            peer: holder_peer(5),
            epoch: Node::network_epoch(node.last_clock),
            seeds: vec![holder_peer(6).pointer],
        };
        let restored_context = saved.context;
        let restored_peer = saved.peer;
        snapshot.rings.push(saved);
        node.install_restored(snapshot);
        let before = node.state.encode(ByteLimit(usize::MAX)).unwrap();
        assert!(!node.restored_writers.is_empty());
        assert!(node.restored_writers[&id].rings.is_empty());
        node.configure_initial_ring(ring.clone()).unwrap();
        let after = node.state.encode(ByteLimit(usize::MAX)).unwrap();
        assert_eq!(before.bytes.as_slice(), after.bytes.as_slice());
        for writer in node.restored_writers.values() {
            let pass = &writer.rings[&ring.key];
            assert!(pass.context.is_none());
            assert!(pass.pending.is_empty());
            assert!(!writer.pulls_terminal());
        }
        assert!(node.configure_initial_ring(ring.clone()).is_err());
        let effects = node
            .step(
                Command::Start.encode(CommandId(0)).unwrap(),
                node.last_clock,
                &mut entropy,
            )
            .unwrap();
        node.step(persistence_receipt(effects), node.last_clock, &mut entropy)
            .unwrap();
        assert_eq!(node.context_for(ring.key), Some(restored_context));
        assert_eq!(node.peer_for(ring.key), Some(restored_peer));
    }

    #[test]
    fn initial_configuration_rejects_invalid_ring_and_start_even_offline() {
        let (configured, mut entropy, _, _) = pull_input();
        let mut config = configured.config;
        let ring = config.rings.pop().unwrap();
        let mut node = Node::new(config).unwrap();
        let mut wrong = ring.clone();
        wrong.pointer = "[::1]:1700".parse().unwrap();
        assert!(node.configure_initial_ring(wrong).is_err());
        assert!(node.config.rings.is_empty());
        node.state.airplane = true;
        let effects = node
            .step(
                Command::Start.encode(CommandId(0)).unwrap(),
                node.last_clock,
                &mut entropy,
            )
            .unwrap();
        assert!(node.configure_initial_ring(ring.clone()).is_err());
        node.step(persistence_receipt(effects), node.last_clock, &mut entropy)
            .unwrap();
        assert!(node.pending.is_none());
        assert!(!node.online);
        assert!(node.config.rings.is_empty());
        assert!(node.rings.is_empty());
        assert!(node.configure_initial_ring(ring).is_err());
    }

    mod p2_registration_join {
        use super::*;
        include!("p2_registration_join.rs");
    }

    mod p2_book_maintenance {
        use super::*;
        include!("p2_book_maintenance.rs");
    }

    #[test]
    fn p3_verify_box_data_opens_all_live_scopes_once_per_exact_body() {
        use crate::tenant::verify_box_work;

        let (mut node, mut entropy, pull, _) = pull_input();
        let mut first = private_receive_fixture();
        let mut second = private_receive_fixture();
        first.conv_id = [1; 32];
        second.conv_id = [2; 32];
        second.secret = airgraph_crypto::Secret::new([2; 32]);
        let wall = first.clock.boundary(1).unwrap();
        // The first body was authored in the older eligible epoch. The
        // second was authored in the current epoch of another conversation.
        let a = r1_authored_entries(
            &first,
            first.clock.boundary(0).unwrap(),
            10,
            1,
            &mut entropy,
        )
        .pop()
        .unwrap();
        let b = r1_authored_entries(&second, wall, 20, 1, &mut entropy)
            .pop()
            .unwrap();
        let other = Snapshot::with_conversation(second, None);
        node.state = Snapshot::with_conversation(first, None);
        node.state.conversations.extend(other.conversations);
        node.last_clock.wall = wall;
        node.online = true;
        node.config.max_counter_trials = 32;
        node.config.tenant_capacity = 1024 * 1024;
        node.config.state_limit = ByteLimit(1024 * 1024);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let key = node.config.rings[0].key;
        let context = node.context_for(key).unwrap();
        let peer = holder_peer(9);
        node.rings.get_mut(&key).unwrap().ring.observe_contact(
            context,
            Contact {
                peer,
                namer: None,
                first_hand: true,
            },
        );
        let mut discovery = Pull::new(pull, context, shelf, 0, node.config.levers, vec![]);
        discovery.discover_members(&[peer.id], true);
        node.pulls.insert(
            pull,
            Discovery::new(Lookup::new(shelf.key(), vec![]), discovery),
        );
        let fingerprint = fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage(BTreeSet::from([
                a.boxed.id(),
                b.boxed.id(),
            ])))
            .unwrap(),
        );
        let mut issued = Vec::new();
        node.schedule_ask(
            pull,
            Ask {
                context,
                remote: peer.id,
                shelf,
                kind: AskKind::Get {
                    fingerprint: empty_fingerprint().unwrap(),
                },
            },
            &mut entropy,
            &mut issued,
        )
        .unwrap();
        let sent = only_send(&issued).metadata;
        let now = node.last_clock;
        verify_box_work::take();
        let data = receive_answer(
            &mut node,
            sent,
            Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot: fingerprint,
                boxes: vec![a.boxed.bytes().to_vec(), b.boxed.bytes().to_vec()],
            }),
            &mut entropy,
        );
        let ingress = verify_box_work::take();
        node.step(persistence_receipt(data), now, &mut entropy)
            .unwrap();
        let seal = c16_open_entries(&mut node, &mut entropy);
        node.step(persistence_receipt(seal), now, &mut entropy)
            .unwrap();
        let probes = c16_open_entries(&mut node, &mut entropy);
        let probe = verify_box_work::take();
        assert_eq!(node.pending_open.len(), 2);
        node.step(persistence_receipt(probes), now, &mut entropy)
            .unwrap();
        let processed = c16_open_entries(&mut node, &mut entropy);
        assert!(p3_messages(&processed).is_empty());
        let durable = node
            .step(persistence_receipt(processed), now, &mut entropy)
            .unwrap();
        let mut expected = vec![&a, &b];
        expected.sort_by_key(|entry| (entry.conv_id, entry.stream_index));
        assert_eq!(
            p3_messages(&durable),
            expected
                .into_iter()
                .map(|entry| (
                    entry.conv_id,
                    entry.entry_id,
                    entry.position,
                    r1_payload(entry.stream_index[0], 0),
                ))
                .collect::<Vec<_>>()
        );
        assert_eq!((ingress.outer, probe.outer, probe.seals), (2, 0, 2));

        // The original unacknowledged receipt still reopens at its known
        // position. It must not restart PROCESS or re-verify checked bytes.
        let hash = a.boxed.body_hash();
        let expected = vec![(a.conv_id, a.entry_id, a.position, r1_payload(10, 0))];
        node.stage_receipt_retries().unwrap();
        assert!(node.receipt_retries.contains(&hash));
        node.receipt_retries.retain(|&entry| entry == hash);
        let retry = node
            .resume_receipt_retry(&mut |_| panic!("inline receipt read disk"))
            .unwrap();
        let inline = verify_box_work::take();
        assert_eq!((inline.outer, inline.seals), (0, 1));
        assert_eq!(p3_messages(&retry), expected);

        // The same receipt after transfer as an archive descriptor has no
        // process-local proof: read and check its original hash once.
        let held = node
            .state
            .held
            .iter_mut()
            .find(|(_, boxed, _)| boxed.body_hash() == hash)
            .unwrap();
        held.1 =
            VerifiedBox::transfer_restore(&held.1.archive_descriptor().transfer_value(), shelf)
                .unwrap();
        node.receipt_retries.insert(hash);
        let mut reads = Vec::new();
        let retry = node
            .resume_receipt_retry(&mut |requested| {
                reads.push(requested);
                Some(a.boxed.bytes().to_vec())
            })
            .unwrap();
        let retained = verify_box_work::take();
        assert_eq!((retained.outer, retained.seals, reads), (1, 1, vec![hash]));
        assert_eq!(p3_messages(&retry), expected);

        node.receipt_retries.insert(hash);
        let retry = node
            .resume_receipt_retry(&mut |_| Some(b.boxed.bytes().to_vec()))
            .unwrap();
        let corrupt = verify_box_work::take();
        assert_eq!((corrupt.outer, corrupt.seals), (0, 0));
        assert!(p3_messages(&retry).is_empty());
    }

    #[test]
    fn p3_verify_box_cold_archive_checks_once_for_multiple_stream_scopes() {
        use crate::tenant::verify_box_work;

        let (mut node, mut entropy, _, _) = pull_input();
        let first = private_receive_fixture();
        let mut second = private_receive_fixture();
        second.conv_id = [2; 32];
        second.secret = airgraph_crypto::Secret::new([2; 32]);
        let wall = first.clock.boundary(1).unwrap();
        let a = r1_authored_entries(
            &first,
            first.clock.boundary(0).unwrap(),
            10,
            1,
            &mut entropy,
        )
        .pop()
        .unwrap();
        node.state = Snapshot::with_conversation(first, None);
        node.state
            .conversations
            .extend(Snapshot::with_conversation(second, None).conversations);
        node.last_clock.wall = wall;
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let descriptor =
            VerifiedBox::transfer_restore(&a.boxed.archive_descriptor().transfer_value(), shelf)
                .unwrap();
        let hash = descriptor.body_hash();
        let id = descriptor.id();
        node.state.batch.remaining = Some(BTreeSet::from([id]));
        node.batch_bodies.push_back(BodyWork {
            boxed: descriptor,
            received: wall,
            replay: true,
        });

        verify_box_work::take();
        let mut changed_body = a.boxed.bytes().to_vec();
        changed_body[10] ^= 1;
        assert!(matches!(
            node.probe_batch_head(&mut |requested| {
                assert_eq!(requested, hash);
                Some(changed_body.clone())
            }),
            Err(StepError::InvalidInput)
        ));
        assert!(node.pending_open.is_empty());
        assert!(node.state.batch.remaining.as_ref().unwrap().contains(&id));
        let failed = verify_box_work::take();
        assert_eq!((failed.outer, failed.seals), (0, 0));

        let mut reads = Vec::new();
        node.probe_batch_head(&mut |requested| {
            reads.push(requested);
            Some(a.boxed.bytes().to_vec())
        })
        .unwrap();
        let cold = verify_box_work::take();
        assert_eq!((cold.outer, cold.seals, reads), (1, 1, vec![hash]));
        assert_eq!(node.pending_open.len(), 1);
        assert!(node.pending_open.contains_key(&OpenKey {
            blob: id,
            conversation: a.conv_id
        }));
        assert!(
            node.pending_open
                .values()
                .all(|work| work.source.is_archived())
        );
    }

    #[test]
    fn p3_verify_box_old_fork_revalidates_original_raw_body() {
        use crate::receiver::verify_open_entry;
        use crate::tenant::verify_box_work;
        use airgraph_wire::schema::BoxFrame;

        let (_, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let now = knowledge.clock.boundary(1).unwrap();
        let make = |time, entropy: &mut Sequence| {
            r1_authored_entries(&knowledge, time, 10, 1, entropy)
                .pop()
                .unwrap()
        };
        let first = make(now, &mut entropy);
        let second = make(WallTime(now.0 + Duration::from_secs(1)), &mut entropy);
        let open = |entry: &crate::author::CommittedEntry| {
            verify_open_entry(&knowledge, &entry.boxed, &[1], 0..1, 2)
                .unwrap()
                .entries
                .pop()
                .unwrap()
        };
        let first_entry = open(&first);
        let second_entry = open(&second);
        let position = first_entry.stream_position();
        let mut bad_outer = BoxFrame::decode(first.boxed.bytes()).unwrap();
        bad_outer.outer_sig[0] ^= 1;
        let bad_outer = bad_outer.encode();
        for (previous_hash, raw, outer, seals, readable) in [
            (first.boxed.body_hash(), second.boxed.bytes(), 0, 0, 1),
            (
                airgraph_crypto::digest::body_hash(&bad_outer),
                bad_outer.as_slice(),
                1,
                0,
                1,
            ),
            (first.boxed.body_hash(), first.boxed.bytes(), 1, 1, 2),
        ] {
            let mut reader = crate::receiver::Reader::default();
            assert_eq!(
                reader.record_verified_body(
                    &first_entry,
                    Some(previous_hash),
                    EntryAdmission::Install
                ),
                Installation::New
            );
            assert_eq!(
                reader.record_verified_body(
                    &second_entry,
                    Some(second.boxed.body_hash()),
                    EntryAdmission::Install
                ),
                Installation::Fork
            );
            let mut reads = Vec::new();
            verify_box_work::take();
            reader.recover_fork_branches(position, &knowledge, &(0..=1), 2, &mut |requested| {
                reads.push(requested);
                Some(raw.to_vec())
            });
            let work = verify_box_work::take();
            assert_eq!(
                (work.outer, work.seals, reads),
                (outer, seals, vec![previous_hash])
            );
            let saved = reader.value();
            let restored = crate::receiver::Reader::restore(&saved).unwrap();
            assert_eq!(restored.entry_forks(), 1);
            assert_eq!(restored.value(), saved);
            let rows = saved.array().unwrap()[0].array().unwrap()[0]
                .array()
                .unwrap()[2]
                .array()
                .unwrap();
            assert_eq!(
                rows.iter()
                    .filter(|row| row.array().unwrap()[5].array().is_ok())
                    .count(),
                readable
            );
        }
    }

    type P3Message = ([u8; 32], [u8; 32], Position, Vec<u8>);

    fn p3_messages(effects: &Effects) -> Vec<P3Message> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Emit(event) => match decode_event(event).unwrap() {
                    NodeEvent::Message {
                        conv_id,
                        entry_id,
                        position,
                        payload,
                        ..
                    } => Some((conv_id, entry_id, position, payload)),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    fn c16_interrupted_inventory(
        backlog: bool,
        waiting_ring: bool,
    ) -> (Node, Sequence, VerifiedBox, NetworkMetadata, Response) {
        let (mut node, mut entropy, id, _) = pull_input();
        let key = node.config.rings[0].key;
        if waiting_ring {
            node.config.rings.push(RingConfig {
                key: RingKey {
                    connection: ConnectionId(2),
                    ..key
                },
                ..node.config.rings[0].clone()
            });
            node.initialize_rings(node.last_clock, &mut entropy)
                .unwrap();
        }
        if backlog {
            let boxed = make_heartbeat(0, 1, &mut entropy).unwrap();
            node.next_batch.insert(
                boxed.id(),
                BodyWork {
                    boxed,
                    received: node.current_wall(),
                    replay: false,
                },
            );
            let effects = node.resume_open_entries(&mut |_| None).unwrap();
            node.step(persistence_receipt(effects), node.last_clock, &mut entropy)
                .unwrap();
        } else {
            node.new_archive_boxes = Some(Vec::new());
        }
        node.online = true;
        node.kcontrol = KControl::new(0, 0);
        node.set_store_room(0, 1);
        node.enable_observations();
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        let context = ring.context();
        let first = holder_peer(9);
        let second = holder_peer(190);
        for peer in [first, second] {
            ring.observe_contact(
                context,
                Contact {
                    peer,
                    namer: None,
                    first_hand: true,
                },
            );
        }
        let mut pull = Pull::new(id, context, shelf, 0, node.config.levers, vec![]);
        pull.track_reconnect();
        pull.discover_members(&[first.id], true);
        pull.index_issued(first.id);
        pull.observe_listing(Listing {
            entries: vec![ListingEntry {
                id: first.id,
                write_depth: 0,
            }],
            holder: Some(second.id),
        });
        pull.finish_index(first.id);
        let mut inventory = ReconnectInventory::new(node.rings.keys().copied());
        assert!(inventory.begin_ring(key));
        inventory.track(id);
        let (holders, done) = pull.reconnect_progress().unwrap();
        inventory.progress(id, holders, done);
        node.reconnect_inventory = Some(inventory);
        node.pulls
            .insert(id, Discovery::new(Lookup::new(shelf.key(), vec![]), pull));
        let get = |effects: &Effects| {
            effects
                .iter()
                .find_map(|effect| match effect {
                    Effect::Send(send)
                        if matches!(
                            airgraph_wire::decode_verb(send.body.as_slice()),
                            Ok(Verb::Get { .. })
                        ) =>
                    {
                        Some(send.metadata)
                    }
                    _ => None,
                })
                .expect("open holder GET")
        };
        let issued = get(&node.advance_pulls(&mut entropy).unwrap());
        let boxed = make_heartbeat(0, 1, &mut entropy).unwrap();
        let retired = make_heartbeat(0, 1, &mut entropy).unwrap();
        let response = |boxed: &VerifiedBox| {
            Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot: [0; 16],
                boxes: vec![boxed.bytes().to_vec()],
            })
        };
        let effects = receive_answer(&mut node, issued, response(&boxed), &mut entropy);
        let released = node
            .step(persistence_receipt(effects), node.last_clock, &mut entropy)
            .unwrap();
        let pending = get(&released);
        assert_ne!(issued.recipient, pending.recipient);
        assert!(node.state.held.is_empty());
        assert!(!node.reconnect_inventory_ready());
        assert!(node.take_observations().iter().any(|event| matches!(event,
            PolicyObservation::DataVerified { boxes, .. } if boxes == &[boxed.id()]
        )));
        (node, entropy, boxed, pending, response(&retired))
    }

    fn c16_checkpoint(effects: &Effects) -> (Snapshot, Input) {
        let persist = effects
            .iter()
            .find_map(|effect| match effect {
                Effect::Persist(persist) => Some(persist),
                _ => None,
            })
            .expect("expected checkpoint");
        let state = match decode_persist(persist).unwrap() {
            PersistOperation::Replace { state }
            | PersistOperation::EnqueueEmission { state }
            | PersistOperation::Erase { state, .. }
            | PersistOperation::ProcessMarker { state, .. } => state,
            _ => panic!("not a batch or lifecycle checkpoint"),
        };
        (
            Snapshot::decode(state).unwrap(),
            Input::Durable(persist.transaction),
        )
    }

    fn c16_open_entries(node: &mut Node, entropy: &mut Sequence) -> Effects {
        let token = *node
            .deadlines
            .iter()
            .find(|(_, task)| matches!(task, Task::OpenEntries))
            .expect("closed inventory must be runnable ahead of any new discovery")
            .0;
        node.step(Input::Deadline(token), node.last_clock, entropy)
            .unwrap()
    }

    fn c16_assert_exact_batch(state: &Snapshot, boxed: &VerifiedBox) {
        assert_eq!(
            state.batch.remaining,
            Some(BTreeSet::from([boxed.id()])),
            "the old finite selection must contain exactly the verified read-only DATA"
        );
        assert_eq!(state.batch.processing[&boxed.id()].0.bytes(), boxed.bytes());
    }

    fn c16_sleep_and_wake(airplane: bool, backlog: bool) {
        let (mut node, mut entropy, boxed, pending, late) =
            c16_interrupted_inventory(backlog, false);
        let now = node.last_clock;
        let old_batch = node.state.batch.number;
        let command = if airplane {
            Command::Airplane(true)
        } else {
            Command::Stop
        };
        let effects = node
            .step(command.encode(CommandId(1)).unwrap(), now, &mut entropy)
            .unwrap();
        let (offline, receipt) = c16_checkpoint(&effects);
        let effects = node.step(receipt, now, &mut entropy).unwrap();
        assert!(effects.iter().any(|effect| matches!(effect,
            Effect::Emit(event) if decode_event(event) == Ok(NodeEvent::Offline { airplane })
        )));
        if airplane {
            let effects = node
                .step(
                    Command::Start.encode(CommandId(2)).unwrap(),
                    now,
                    &mut entropy,
                )
                .unwrap();
            let (_, receipt) = c16_checkpoint(&effects);
            node.step(receipt, now, &mut entropy).unwrap();
            assert!(!node.online, "Start does not clear Airplane mode");
        }
        let command = if airplane {
            Command::Airplane(false)
        } else {
            Command::Start
        };
        let effects = node
            .step(command.encode(CommandId(3)).unwrap(), now, &mut entropy)
            .unwrap();
        let (started, receipt) = c16_checkpoint(&effects);
        let effects = node.step(receipt, now, &mut entropy).unwrap();
        assert!(node.online);
        assert!(!node.attempts.contains_key(&pending.request));
        assert!(effects.iter().any(|effect| matches!(effect,
            Effect::ArmDeadline(deadline) if matches!(node.deadlines[&deadline.token], Task::Join(_))
        )), "new network scheduling must not await processing");
        assert!(receive_answer(&mut node, pending, late, &mut entropy).is_empty());
        if backlog {
            assert_eq!(offline.batch.number, old_batch);
            assert_eq!(started.batch.remaining, offline.batch.remaining);
            for _ in 0..2 {
                let effects = c16_open_entries(&mut node, &mut entropy);
                let (_, receipt) = c16_checkpoint(&effects);
                node.step(receipt, now, &mut entropy).unwrap();
            }
            assert!(node.state.batch.marker_durable);
            let effects = c16_open_entries(&mut node, &mut entropy);
            let (sealed, _) = c16_checkpoint(&effects);
            assert_eq!(sealed.batch.number, old_batch + 1);
            c16_assert_exact_batch(&sealed, &boxed);
        } else {
            c16_assert_exact_batch(&offline, &boxed);
            assert_eq!(started.batch.remaining, offline.batch.remaining);
        }
    }

    #[test]
    fn private_live_receive_waits_for_each_reconnect_owner() {
        let (mut node, _, _, _) = pull_input();
        assert!(!node.private_receive_is_live());
        node.online = true;
        assert!(node.private_receive_is_live());
        node.reconnect_inventory = Some(ReconnectInventory::new(node.rings.keys().copied()));
        assert!(!node.private_receive_is_live());
        let selection = node.take_reconnect_selection().unwrap();
        node.closed_reconnects.push_back(selection);
        assert!(!node.private_receive_is_live());
        node.closed_reconnects.clear();
        node.recovery_batch = true;
        assert!(!node.private_receive_is_live());
        node.recovery_batch = false;
        node.marker_wipe = Some(node.current_wall());
        assert!(!node.private_receive_is_live());
        assert!(!node.advance_marker_wipe().unwrap());
        assert!(node.private_receive_is_live());
    }

    pub(super) fn private_receive_fixture() -> crate::identity::Knowledge {
        use crate::identity::{Knowledge, WriterRow, mint_device_cert};
        use airgraph_crypto::{Secret, sign::public_key};
        use airgraph_wire::schema::Card;

        let rows = [10, 20].map(|n| {
            let cert =
                mint_device_cert(&Secret::new([n; 32]), public_key(&Secret::new([n + 1; 32])))
                    .unwrap();
            WriterRow {
                card: Card {
                    persona_pub: cert.persona_pub,
                    h_next: [n; 32],
                    pq_fp: [n; 32],
                },
                generation: 1,
                cert,
                stream_index: [n; 16],
                status: 0,
                tip: Some(crate::stream::Tip {
                    epoch: 0,
                    chain: Secret::new([n; 32]),
                }),
            }
        });
        let family = crate::clock::FamilyClock::new(2, 2, 8192).unwrap();
        Knowledge::established([3; 32], Secret::new([3; 32]), family, rows).unwrap()
    }

    #[test]
    fn c14_covered_archive_is_not_staged_or_read_and_proof_expires_at_recovery_floors() {
        let (mut node, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let conv_id = knowledge.conv_id;
        let boxed = make_heartbeat(0, 1, &mut entropy).unwrap().into_archive();
        let hash = boxed.body_hash();
        let received = node.current_wall();
        node.state = Snapshot::with_conversation(knowledge, None);
        let piece = PieceId::restore(&Value::Array(vec![
            b(&[3; 32]),
            b(&[4; 32]),
            Value::Uint(0),
        ]))
        .unwrap();
        let proof = |received| ProcessProof {
            generation: 0,
            received,
            epoch: 0,
            piece,
            cert: [5; 32],
            stream: [6; 16],
            counters: Box::new([0]),
            examined: ExaminedScopes::new(),
        };
        node.state
            .process_coverage
            .record(hash, conv_id, proof(received));
        node.hold_box((boxed.placement(), boxed, received));
        for imported in [None, Some(conv_id)] {
            node.stage_retained_entries(true, imported, &mut |_| {
                panic!("covered body must not be read")
            })
            .unwrap();
            assert!(node.next_batch.is_empty());
            assert!(node.receipt_retries.is_empty());
        }
        let expired = WallTime(received.0 + Node::ttl());
        assert!(node.state.erase_expired(expired, Node::ttl()));
        assert!(node.requires_process(&hash));
        // Independently cross the conversation floor with a still-live body receipt.
        let after_epoch_zero = WallTime(Node::ttl() + Duration::from_secs(7200));
        node.state
            .process_coverage
            .record(hash, conv_id, proof(after_epoch_zero));
        assert!(!node.requires_process(&hash));
        assert!(node.state.erase_expired(after_epoch_zero, Node::ttl()));
        assert!(node.requires_process(&hash));
    }

    #[test]
    fn c14_conclusive_miss_only_covers_subsets_and_needs_a_positive_anchor() {
        let mut knowledge = private_receive_fixture();
        let new_row = knowledge.writers.pop().unwrap();
        let body = [1; 32];
        let positive = [2; 32];
        let mut examined = ExaminedScopes::new();
        examined.insert(
            knowledge.conv_id,
            ExaminedScope::examined(&knowledge, &(1..=4)),
        );
        let mut coverage = crate::recovery::ProcessCoverage::default();
        coverage.extend_examined(&body, &examined);
        assert!(!coverage.covers(&body, &knowledge, &(2..=3)));
        let piece = PieceId::restore(&Value::Array(vec![
            b(&[3; 32]),
            b(&[4; 32]),
            Value::Uint(0),
        ]))
        .unwrap();
        coverage.record(
            body,
            positive,
            ProcessProof {
                generation: 0,
                received: WallTime(Duration::ZERO),
                epoch: 0,
                piece,
                cert: [5; 32],
                stream: [6; 16],
                counters: Box::new([0]),
                examined,
            },
        );
        assert!(coverage.covers(&body, &knowledge, &(2..=3)));
        assert!(
            coverage.matching(&body, &knowledge).is_none(),
            "a miss is not a receipt"
        );
        assert!(!coverage.covers(&body, &knowledge, &(0..=4)));
        assert!(!coverage.covers(&body, &knowledge, &(1..=5)));
        knowledge.writers.push(new_row);
        assert!(!coverage.covers(&body, &knowledge, &(2..=3)));
        knowledge.writers.pop();
        knowledge.generation += 1;
        assert!(!coverage.covers(&body, &knowledge, &(2..=3)));
    }

    #[test]
    fn private_calendar_retires_pending_plaintext_before_receipt() {
        let (mut node, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let family = knowledge.clock;
        let conv_id = knowledge.conv_id;
        let entry_id = [4; 32];
        node.state = Snapshot::with_conversation(knowledge, None);
        node.online = true;
        node.message_validity
            .insert(entry_id, family.boundary(3).unwrap());
        let emit = Node::emit(
            NodeEvent::Message {
                conv_id,
                author_cert: [5; 32],
                entry_id,
                position: Position {
                    epoch: 0,
                    counter: 0,
                },
                payload: b"pending private data".to_vec(),
            },
            None,
        );
        node.persist(AfterDurable::Effects(vec![emit])).unwrap();
        let awaiting = |node: &Node| match &node.pending {
            Some((_, AfterDurable::Effects(effects))) => effects.len(),
            _ => panic!("durable receipt must still be pending"),
        };
        let mut sample = node.last_clock;
        sample.wall = family.boundary(1).unwrap();
        node.step(Input::ClockAdvanced, sample, &mut entropy)
            .unwrap();
        assert_eq!(awaiting(&node), 1);
        sample.wall = family.boundary(2).unwrap();
        node.step(Input::ClockAdvanced, sample, &mut entropy)
            .unwrap();
        assert_eq!(awaiting(&node), 0);
        assert!(node.scrub_pending);
        assert_eq!(
            node.state.conversations[&conv_id]
                .knowledge
                .receive_epochs(sample.wall, true),
            1..=2
        );
    }

    #[test]
    fn c16_suspend_stop_seals_before_immediate_start() {
        c16_sleep_and_wake(false, false);
    }

    #[test]
    fn c16_suspend_airplane_seals_before_immediate_wake() {
        c16_sleep_and_wake(true, false);
    }

    #[test]
    fn c16_suspend_preserves_a_separate_batch_behind_sealed_work() {
        c16_sleep_and_wake(false, true);
    }

    #[test]
    fn c16_suspend_epoch_closes_old_contributors_and_excludes_retired_reply() {
        let (mut node, mut entropy, boxed, pending, late) = c16_interrupted_inventory(false, true);
        let now = ClockSample {
            wall: WallTime(Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600)),
            ..node.last_clock
        };
        let effects = node.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
        let (_, receipt) = c16_checkpoint(&effects);
        node.step(receipt, now, &mut entropy).unwrap();
        assert_ne!(
            node.context_for(pending.request.context.ring),
            Some(pending.request.context)
        );
        assert!(receive_answer(&mut node, pending, late, &mut entropy).is_empty());
        assert!(node.next_batch.is_empty());
        let effects = c16_open_entries(&mut node, &mut entropy);
        c16_assert_exact_batch(&c16_checkpoint(&effects).0, &boxed);
    }

    fn checkpoint(effects: &Effects) -> PersistOperation {
        let [Effect::Persist(persist)] = effects.as_slice() else {
            panic!("expected one checkpoint: {effects:?}");
        };
        decode_persist(persist).unwrap()
    }

    #[test]
    fn f1_retention_finite_data_waits_for_exact_admission() {
        for (admitted, invalid_last) in [(false, false), (true, false), (true, true)] {
            let (mut node, mut entropy, pull, _) = pull_input();
            node.online = true;
            node.enable_request_observations();
            node.config.tenant_capacity = usize::MAX;
            node.new_archive_boxes = Some(Vec::new());
            node.reference_fact_mode = true;
            node.enable_exact_data_admission();
            let ring = *node.rings.keys().next().unwrap();
            let context = node.context_for(ring).unwrap();
            let target = holder_peer(9);
            let shelf = Shelf::cut(0, [0; 32]).unwrap();
            let recognition = Recognition::Bloom {
                fingerprint: [0; 16],
                bloom: Box::new(
                    Bloom::from_bits([12; v0::BLOOM_SALT_BYTES], &[255; v0::MIN_BLOOM_BITS / 8])
                        .unwrap(),
                ),
            };
            assert!(high_risk_salt(&recognition).is_some());
            let Effect::Send(sent) = node
                .send_request(
                    ring,
                    Route::direct(target),
                    Verb::Get {
                        shelf: shelf.placement(),
                        recognition,
                    },
                    Pending::Reader,
                    &mut entropy,
                )
                .unwrap()
            else {
                panic!("reader send")
            };
            let token = sent.metadata.request;
            assert_eq!(
                node.asks.reserve_remote_ask(
                    pull,
                    Ask {
                        context,
                        shelf,
                        remote: target.id,
                        kind: AskKind::Get {
                            fingerprint: [0; 16]
                        },
                    },
                    token
                ),
                Reservation::Started(token)
            );
            let boxed = make_heartbeat(0, 1, &mut entropy).unwrap();
            let effects = receive_answer(
                &mut node,
                sent.metadata,
                Response::Data(Verb::Data {
                    shelf: shelf.placement(),
                    snapshot: [0; 16],
                    boxes: vec![boxed.bytes().to_vec()],
                }),
                &mut entropy,
            );
            let [Effect::Persist(persist)] = effects.as_slice() else {
                panic!("DATA must wait for its image")
            };
            assert!(!node.holding_index.contains(shelf, boxed.id()));
            node.confirm_data_admission(persist.transaction, usize::from(admitted))
                .unwrap();
            let released = node
                .finish_durable(
                    persist.transaction,
                    node.last_clock,
                    &mut entropy,
                    &mut |_| None,
                )
                .unwrap();
            assert_eq!(node.holding_index.contains(shelf, boxed.id()), admitted);
            assert!(released.iter().any(|effect| matches!(effect, Effect::Send(network) if network.metadata.request == token)));
            assert!(node.asks.ask(token).is_some());

            let later = make_heartbeat(0, 1, &mut entropy).unwrap();
            let effects = receive_answer(
                &mut node,
                sent.metadata,
                Response::Data(Verb::Data {
                    shelf: shelf.placement(),
                    snapshot: [0; 16],
                    boxes: vec![later.bytes().to_vec()],
                }),
                &mut entropy,
            );
            let [Effect::Persist(persist)] = effects.as_slice() else {
                panic!("later DATA must wait for its image");
            };
            node.confirm_data_admission(persist.transaction, 0).unwrap();
            let released = node
                .finish_durable(
                    persist.transaction,
                    node.last_clock,
                    &mut entropy,
                    &mut |_| None,
                )
                .unwrap();
            assert!(released.iter().any(|effect| matches!(effect, Effect::Send(network) if network.metadata.request == token)));
            assert!(node.next_batch.contains_key(&later.id()));
            assert!(!node.holding_index.contains(shelf, later.id()));

            let boxes = if invalid_last {
                vec![vec![0; later.byte_len()]]
            } else {
                Vec::new()
            };
            let terminal = receive_answer(
                &mut node,
                sent.metadata,
                Response::Data(Verb::Data {
                    shelf: shelf.placement(),
                    snapshot: [0; 16],
                    boxes,
                }),
                &mut entropy,
            );
            assert!(!terminal.iter().any(|effect| matches!(effect, Effect::Send(network) if network.metadata.request == token)));
            assert!(node.asks.ask(token).is_none());
            let expected = if invalid_last {
                AskDecision::Failed(token)
            } else {
                AskDecision::Answered(token)
            };
            assert!(node.take_observations().iter().any(|observation| {
                matches!(observation, PolicyObservation::AskPath(path) if path.decision == expected)
            }));
        }
    }

    fn c23_archive_node() -> Node {
        let (mut node, mut entropy, _, _) = pull_input();
        node.new_archive_boxes = Some(Vec::new());
        node.reference_fact_mode = true;
        node.state.transaction = TransactionId(23);
        let received = node.current_wall();
        // The transfer decoder groups inline Census records before descriptors.
        for cohort in 0..=1 {
            assert!(node.state.census.memory.record_committed(cohort));
            let boxed = make_heartbeat(cohort, 1, &mut entropy).unwrap();
            node.state.census.records.push(HeartbeatRecord {
                cohort,
                boxed: if cohort == 0 {
                    boxed.into_archive()
                } else {
                    boxed
                },
                received,
                released: false,
            });
        }
        node
    }

    #[test]
    fn c23_prepared_checkpoint_matches_strict_transfer_and_full_envelope_limit() {
        let replace = || AfterDurable::Effects(Vec::new());
        let mut sizing = c23_archive_node();
        let effects = sizing.persist(replace()).unwrap();
        let [Effect::Persist(sized)] = effects.as_slice() else {
            panic!("sizing persist");
        };
        let boundary = sized.state.bytes.len();
        let mut rejected = c23_archive_node();
        rejected.config.state_limit = ByteLimit(boundary - 1);
        assert_eq!(
            rejected.persist(replace()).unwrap_err(),
            StepError::InvalidInput
        );
        assert!(rejected.take_archive_checkpoint(sized.transaction).is_err());

        let mut node = c23_archive_node();
        node.config.state_limit = ByteLimit(boundary);
        let effects = node.persist(replace()).unwrap();
        let [Effect::Persist(persist)] = effects.as_slice() else {
            panic!("bounded persist");
        };
        let transaction = persist.transaction;
        let PersistOperation::Replace { state } = decode_persist(persist).unwrap() else {
            panic!("replace");
        };
        assert!(
            state.bytes.len() < boundary - 1,
            "failure was the outer envelope, not inner state"
        );
        let inner_limit = ByteLimit(state.bytes.len());
        let checked = Snapshot::decode(state)
            .unwrap()
            .encode_reference_state(inner_limit)
            .unwrap();
        assert!(
            node.take_archive_checkpoint(TransactionId(transaction.0 - 1))
                .is_err()
        );
        let handoff = node.take_archive_checkpoint(transaction).unwrap();
        let prepared = handoff.prepared.unwrap();
        let PersistOperation::Replace { state: image } = prepared.operation else {
            panic!("prepared replace");
        };
        assert_eq!(image.state().version, checked.version);
        assert_eq!(image.state().bytes.as_slice(), checked.bytes.as_slice());
        assert_eq!(prepared.uploads.census.len(), 1);
        assert_eq!(prepared.uploads.census[0].cohort, 1);
        assert!(node.take_archive_checkpoint(transaction).is_err());

        let mut invalid = persist.state.bytes.as_slice().to_vec();
        invalid.push(0);
        let invalid = Persist {
            transaction,
            state: VersionedBytes {
                version: persist.state.version,
                bytes: BoundedBytes::new(invalid, ByteLimit(boundary + 1)).unwrap(),
            },
        };
        assert_eq!(
            decode_persist(&invalid).unwrap_err(),
            StepError::InvalidInput
        );

        // A valid envelope for an inconsistent marker must carry the typed
        // error to the drain, not return early like an over-limit envelope.
        let mut failed = c23_archive_node();
        failed.state.compact_reference_facts = true;
        let effects = failed.persist(AfterDurable::BatchMarker).unwrap();
        let [Effect::Persist(persist)] = effects.as_slice() else {
            panic!("failed preparation must emit its exact request");
        };
        let tx = persist.transaction;
        assert_eq!(
            decode_persist(persist).unwrap_err(),
            StepError::InvalidInput
        );
        assert!(
            failed.state.compact_reference_facts,
            "failed preparation must not take facts"
        );
        assert!(
            failed
                .take_archive_checkpoint(TransactionId(tx.0 + 1))
                .is_err()
        );
        assert!(matches!(
            failed.take_archive_checkpoint(tx).unwrap().prepared,
            Err(StepError::InvalidInput)
        ));
        assert!(failed.take_archive_checkpoint(tx).is_err());
    }

    #[test]
    fn r1_one_probe_quantum_checkpoints_each_exact_body_before_the_marker() {
        let (mut node, mut entropy, _, _) = pull_input();
        node.config.state_limit = ByteLimit(16 * 1024 * 1024);
        let now = node.last_clock;
        let bodies: Vec<_> = (0..=v0::BATCH)
            .map(|_| make_heartbeat(0, 1, &mut entropy).unwrap())
            .collect();
        let ids: BTreeSet<_> = bodies.iter().map(VerifiedBox::id).collect();
        assert_eq!(ids.len(), v0::BATCH + 1);
        for boxed in bodies {
            node.queue_received_box(&boxed, &[], [0; 32]);
        }
        let sealed = node.resume_open_entries(&mut |_| None).unwrap();
        let PersistOperation::Replace { state: before } = checkpoint(&sealed) else {
            panic!("not a seal");
        };
        let (_, receipt) = c16_checkpoint(&sealed);
        node.step(receipt, now, &mut entropy).unwrap();
        let earlier = Snapshot::decode(before).unwrap();
        assert_eq!(earlier.batch.remaining.as_ref(), Some(&ids));
        let (mut before_cut, _, _, _) = pull_input();
        before_cut.install_restored(earlier);
        before_cut.last_clock = now;
        before_cut
            .stage_retained_entries(false, None, &mut |_| None)
            .unwrap();
        assert_eq!(before_cut.batch_bodies.len(), ids.len());

        let progress = c16_open_entries(&mut node, &mut entropy);
        let PersistOperation::Replace { state: after } = checkpoint(&progress) else {
            panic!("not body progress");
        };
        let progress_state = Snapshot::decode(after).unwrap();
        let last = *ids.last().unwrap();
        let remaining = BTreeSet::from([last]);
        assert_eq!(progress_state.batch.remaining.as_ref(), Some(&remaining));
        assert_eq!(
            progress_state
                .batch
                .processing
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            remaining
        );
        assert_eq!(
            progress_state.transaction.0,
            before_cut.state.transaction.0 + 1
        );
        assert!(!progress_state.batch.marker_durable);
        let (mut after_cut, _, _, _) = pull_input();
        after_cut.install_restored(progress_state);
        after_cut.last_clock = now;
        after_cut
            .stage_retained_entries(false, None, &mut |_| None)
            .unwrap();
        assert_eq!(
            after_cut
                .batch_bodies
                .iter()
                .map(|work| work.boxed.id())
                .collect::<Vec<_>>(),
            [last]
        );

        let later = make_heartbeat(0, 1, &mut entropy).unwrap();
        node.queue_received_box(&later, &[], [0; 32]);
        let wrong = Input::Durable(TransactionId(node.state.transaction.0 + 1));
        assert!(node.step(wrong, now, &mut entropy).unwrap().is_empty());
        assert_eq!(node.batch_bodies.len(), 1);
        assert_eq!(node.batch_bodies[0].boxed.id(), last);
        assert!(node.pending_open.is_empty());
        assert_eq!(
            node.next_batch.keys().copied().collect::<Vec<_>>(),
            [later.id()]
        );
        let (_, receipt) = c16_checkpoint(&progress);
        node.step(receipt, now, &mut entropy).unwrap();
        let done = c16_open_entries(&mut node, &mut entropy);
        let (done, receipt) = c16_checkpoint(&done);
        assert_eq!(done.batch.remaining, Some(BTreeSet::new()));
        assert!(!done.batch.marker_durable);
        node.step(receipt, now, &mut entropy).unwrap();
        let marker = c16_open_entries(&mut node, &mut entropy);
        assert!(matches!(
            checkpoint(&marker),
            PersistOperation::ProcessMarker { .. }
        ));
        assert_eq!(node.next_batch.len(), 1);
        let (_, receipt) = c16_checkpoint(&marker);
        node.step(receipt, now, &mut entropy).unwrap();
        let next = c16_open_entries(&mut node, &mut entropy);
        c16_assert_exact_batch(&c16_checkpoint(&next).0, &later);
    }

    fn r1_authored_entries(
        knowledge: &crate::identity::Knowledge,
        now: WallTime,
        seed: u8,
        count: u64,
        entropy: &mut Sequence,
    ) -> Vec<crate::author::CommittedEntry> {
        let mut author = fixture_stream_author(knowledge, seed);
        (0..count)
            .map(|counter| {
                let reserve = TransactionId(2 * counter + 1);
                let commit = TransactionId(reserve.0 + 1);
                author
                    .reserve_position(
                        r1_payload(seed, counter),
                        knowledge.clock.epoch(now),
                        reserve,
                    )
                    .unwrap();
                author
                    .commit_entry(
                        reserve,
                        commit,
                        knowledge,
                        CommitContext {
                            read_depth: 4,
                            timestamp: now.0.as_secs(),
                            now,
                            ttl: Node::ttl(),
                            maximum_derive: 2,
                        },
                        entropy,
                    )
                    .unwrap();
                author.place_committed(commit).unwrap()
            })
            .collect()
    }

    fn fixture_stream_author(
        knowledge: &crate::identity::Knowledge,
        seed: u8,
    ) -> crate::author::Author {
        use crate::author::{Author, LocalIdentity, WriterIdentity};
        use airgraph_crypto::Secret;
        let row = knowledge
            .writers
            .iter()
            .find(|row| row.stream_index == [seed; 16])
            .unwrap();
        Author::new(
            WriterIdentity {
                local: Arc::new(LocalIdentity {
                    persona_seed: Secret::new([seed; 32]),
                    device_seed: Secret::new([seed + 1; 32]),
                    cert: row.cert,
                }),
                stream_index: row.stream_index,
            },
            crate::stream::Tip {
                epoch: row.tip.as_ref().unwrap().epoch,
                chain: Secret::new([seed; 32]),
            },
            None,
            vec![],
        )
    }

    #[test]
    fn author_signs_live_depth_even_when_it_differs_from_initial_depth() {
        let (mut node, mut entropy, _) = wake_node(1);
        let knowledge = private_receive_fixture();
        let conv_id = knowledge.conv_id;
        let author = fixture_stream_author(&knowledge, 10);
        node.state = Snapshot::with_conversation(knowledge, Some(author));
        node.kcontrol = KControl::new(2, 0);
        let request = Command::PublishTo {
            conv_id,
            payload: b"live depth".to_vec(),
        }
        .encode(CommandId(1))
        .unwrap();
        let clock = node.last_clock;
        let intent = node.step(request, clock, &mut entropy).unwrap();
        let commit = node
            .step(persistence_receipt(intent), clock, &mut entropy)
            .unwrap();
        assert!(matches!(
            checkpoint(&commit),
            PersistOperation::CommitExact { .. }
        ));
        let pending = node.state.conversations[&conv_id]
            .author
            .as_ref()
            .unwrap()
            .pending_committed()
            .unwrap();
        let opened = crate::receiver::verify_open_entry(
            &private_receive_fixture(),
            &pending.boxed,
            &[0],
            0..1,
            2,
        )
        .unwrap();
        assert_eq!(opened.entries[0].k_attested, 2);
        assert_eq!(pending.boxed.placement().depth(), 3);
    }

    #[test]
    fn ea4_c19_skips_covered_batch_until_middle_member_conflicts() {
        for conflict in [false, true] {
            let (mut node, mut entropy, _, _) = pull_input();
            let knowledge = private_receive_fixture();
            let conv_id = knowledge.conv_id;
            let now = knowledge.clock.boundary(0).unwrap();
            let mut author = fixture_stream_author(&knowledge, 10);
            let cert = crate::identity::cert_digest(&author.identity.local.cert).unwrap();
            author
                .reserve_batch(
                    [b"a", b"b", b"c"]
                        .map(|p| Zeroizing::new(p.to_vec()))
                        .into(),
                    0,
                    TransactionId(1),
                )
                .unwrap();
            let context = || CommitContext {
                read_depth: 4,
                timestamp: 0,
                now,
                ttl: Node::ttl(),
                maximum_derive: 2,
            };
            author
                .commit_entry(
                    TransactionId(1),
                    TransactionId(2),
                    &knowledge,
                    context(),
                    &mut entropy,
                )
                .unwrap();
            let batch = author.place_committed(TransactionId(2)).unwrap();
            let hash = batch.boxed.body_hash();
            let offered = conflict.then(|| {
                let mut fork = fixture_stream_author(&knowledge, 10);
                fork.reserve_position(Vec::new(), 0, TransactionId(1))
                    .unwrap();
                fork.abandon_uncommitted();
                fork.reserve_position(b"conflicting middle".to_vec(), 0, TransactionId(2))
                    .unwrap();
                fork.commit_entry(
                    TransactionId(2),
                    TransactionId(3),
                    &knowledge,
                    context(),
                    &mut entropy,
                )
                .unwrap();
                fork.place_committed(TransactionId(3)).unwrap()
            });
            let mut state = Snapshot::with_conversation(knowledge, Some(author));
            let conv = state.conversations.get_mut(&conv_id).unwrap();
            conv.emission.items.push_back(QueuedEmission {
                key: None,
                wall: now,
                payload: Zeroizing::new(vec![4]),
            });
            state.own_commit_proofs.insert(
                hash,
                crate::recovery::OwnCommitProof {
                    conversation: conv_id,
                    cert,
                    stream: batch.stream_index,
                    position: Position {
                        epoch: 0,
                        counter: 0,
                    },
                    count: batch.count(),
                    blob_ref: batch.own_blob_ref().unwrap(),
                },
            );
            node.last_clock.wall = now;
            node.install_restored(state);
            node.online = true;
            let writer = node.restored_writers.get_mut(&conv_id).unwrap();
            for (key, pass) in &mut writer.rings {
                pass.context = Some(node.rings[key].ring.context());
            }
            writer.observe_body(&batch.boxed.clone().into_archive(), now);
            assert!(writer.pending_bodies.is_empty());
            if let Some(offered) = &offered {
                writer.observe_body(&offered.boxed, now);
            }
            let mut opens = 0;
            node.verify_own_history(&mut |requested| {
                if requested == hash {
                    opens += 1;
                    Some(batch.boxed.bytes().to_vec())
                } else {
                    offered
                        .as_ref()
                        .filter(|entry| requested == entry.boxed.body_hash())
                        .map(|entry| entry.boxed.bytes().to_vec())
                }
            })
            .unwrap();
            assert_eq!(opens > 0, conflict);
            assert_eq!(node.state.certificate_burns.is_burned(&cert), conflict);
            assert_eq!(
                node.state.conversations[&conv_id].reader.entry_forks(),
                usize::from(conflict)
            );
        }
    }

    #[test]
    fn ea4_queue_admission_accounts_for_future_envelope_width() {
        let (mut node, _, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let conv_id = knowledge.conv_id;
        let author = fixture_stream_author(&knowledge, 10);
        let now = knowledge.clock.boundary(0).unwrap();
        let capacity = airgraph_wire::derive_box_geometry().unwrap().piece_bytes;
        let content = vec![9; capacity];
        let actual = (0..=capacity)
            .rev()
            .find(|&len| {
                author
                    .fitting_prefix(conv_id, 0, now, 4, [&content[..len]])
                    .unwrap()
                    == 1
            })
            .unwrap();
        let worst = (0..=actual)
            .rev()
            .find(|&len| author.can_queue(&content[..len]).unwrap())
            .unwrap();
        assert!(worst < actual);
        assert!(author.can_queue(&content[..worst]).unwrap());
        assert!(!author.can_queue(&content[..worst + 1]).unwrap());
        node.state = Snapshot::with_conversation(knowledge, Some(author));
        node.state
            .conversations
            .get_mut(&conv_id)
            .unwrap()
            .emission
            .policy = EmissionPolicy::Quiet { window_secs: 10 };
        assert!(matches!(
            node.submit_publication(
                Publication {
                    conv_id,
                    command: CommandId(1),
                    key: None,
                    deferred: false,
                },
                Zeroizing::new(content[..actual].to_vec()),
                true
            ),
            Err(StepError::CommandRejected(
                CommandRejection::CommitPublication(AuthorError::Size)
            ))
        ));
        assert!(node.state.conversations[&conv_id].emission.items.is_empty());
        assert!(
            node.state.conversations[&conv_id]
                .author
                .as_ref()
                .unwrap()
                .high_water()
                .is_none()
        );
    }

    fn r1_payload(seed: u8, counter: u64) -> Vec<u8> {
        format!("R1 terminal scanner payload for writer {seed}, counter {counter}").into_bytes()
    }

    fn r1_messages(effects: Effects) -> Vec<([u8; 32], Position, Vec<u8>)> {
        effects
            .into_iter()
            .filter_map(|effect| match effect {
                Effect::Emit(event) => match decode_event(&event).unwrap() {
                    NodeEvent::Message {
                        entry_id,
                        position,
                        payload,
                        ..
                    } => Some((entry_id, position, payload)),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    fn r1_stage_scanners(node: &mut Node, entropy: &mut Sequence) -> Snapshot {
        let now = node.last_clock;
        let seal = node.resume_open_entries(&mut |_| None).unwrap();
        node.step(persistence_receipt(seal), now, entropy).unwrap();
        let probes = c16_open_entries(node, entropy);
        let (before, body_receipt) = c16_checkpoint(&probes);
        node.step(body_receipt, now, entropy).unwrap();
        before
    }

    fn message_order_scan_turn(
        node: &mut Node,
        entropy: &mut Sequence,
    ) -> Vec<([u8; 32], Position, Vec<u8>)> {
        let effects = c16_open_entries(node, entropy);
        if effects
            .iter()
            .any(|effect| matches!(effect, Effect::Persist(_)))
        {
            r1_messages(
                node.step(persistence_receipt(effects), node.last_clock, entropy)
                    .unwrap(),
            )
        } else {
            assert!(matches!(effects.as_slice(), [] | [Effect::ArmDeadline(_)]));
            Vec::new()
        }
    }

    #[test]
    fn message_order_earlier_epoch_precedes_new_epoch_in_the_same_batch() {
        let (mut node, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let [earlier, later] = [0, 1].map(|epoch| {
            let wall = knowledge.clock.boundary(epoch).unwrap();
            (1..=100)
                .find_map(|seed| {
                    let mut entries =
                        r1_authored_entries(&knowledge, wall, 10, 2, &mut Sequence(seed));
                    let entry = entries.pop().unwrap();
                    ((entry.boxed.id()[0] < 128) == (epoch == 1)).then_some(entry)
                })
                .expect("a deterministic box for this epoch's fixture ID band")
        });
        node.last_clock.wall = knowledge.clock.boundary(1).unwrap();
        node.config.max_counter_trials = 2;
        node.state = Snapshot::with_conversation(knowledge, None);
        for entry in [&earlier, &later] {
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
        }
        r1_stage_scanners(&mut node, &mut entropy);
        assert_eq!(node.pending_open.len(), 2);
        let observed: Vec<_> = (0..2)
            .flat_map(|_| message_order_scan_turn(&mut node, &mut entropy))
            .map(|(_, position, _)| position)
            .collect();
        assert_eq!(observed, [earlier.position, later.position]);
    }

    #[test]
    fn message_order_late_box_is_delivered_without_moving_the_reader_tip() {
        let (mut node, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let conv = knowledge.conv_id;
        let entries = r1_authored_entries(&knowledge, node.last_clock.wall, 10, 4, &mut entropy);
        let stream = entries[3].stream_index;
        let row = knowledge
            .writers
            .iter()
            .find(|row| row.stream_index == stream)
            .unwrap();
        let cert = crate::identity::cert_digest(&row.cert).unwrap();
        node.state = Snapshot::with_conversation(knowledge, None);
        node.config.max_counter_trials = 4;
        for entry in [&entries[3], &entries[1]] {
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
            r1_stage_scanners(&mut node, &mut entropy);
            let messages = message_order_scan_turn(&mut node, &mut entropy);
            assert_eq!(
                messages.as_slice(),
                [(
                    entry.entry_id,
                    entry.position,
                    r1_payload(10, entry.position.counter)
                )]
            );
            let marker = c16_open_entries(&mut node, &mut entropy);
            let (saved, receipt) = c16_checkpoint(&marker);
            assert_eq!(
                saved.conversations[&conv]
                    .reader
                    .undisputed_head(cert, stream, |_| true),
                Some((entries[3].position, entries[3].entry_id)),
            );
            assert!(
                r1_messages(node.step(receipt, node.last_clock, &mut entropy).unwrap()).is_empty()
            );
        }
    }

    #[test]
    fn message_order_restart_reoffers_by_position_before_fresh_work() {
        let (mut node, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let now = node.last_clock;
        let entries = (1..=100)
            .map(|seed| r1_authored_entries(&knowledge, now.wall, 10, 3, &mut Sequence(seed)))
            .find(|entries| entries[0].boxed.body_hash() > entries[1].boxed.body_hash())
            .expect("a deterministic fixture whose receipt hashes reverse chain order");
        node.state = Snapshot::with_conversation(knowledge, None);
        node.config.max_counter_trials = 8;
        for entry in &entries[..2] {
            node.hold_box((entry.boxed.placement(), entry.boxed.clone(), now.wall));
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
        }
        r1_stage_scanners(&mut node, &mut entropy);
        assert_eq!(message_order_scan_turn(&mut node, &mut entropy).len(), 2);
        let marker = c16_open_entries(&mut node, &mut entropy);
        let (saved, _) = c16_checkpoint(&marker);

        let (mut restarted, mut entropy, _, _) = pull_input();
        restarted.last_clock = now;
        restarted.config.max_counter_trials = 8;
        restarted.install_restored(saved);
        restarted.stage_receipt_retries().unwrap();
        restarted.queue_received_box(&entries[2].boxed, &[], [0; 32]);
        r1_stage_scanners(&mut restarted, &mut entropy);
        restarted.schedule_receipt_retry().unwrap();
        let mut observed = Vec::new();
        for _ in &entries[..2] {
            observed.extend(message_order_scan_turn(&mut restarted, &mut entropy));
            let retry = *restarted
                .deadlines
                .iter()
                .find(|(_, task)| matches!(task, Task::RetryReceipt(_)))
                .expect("retry remains armed")
                .0;
            observed.extend(r1_messages(
                restarted
                    .step(Input::Deadline(retry), now, &mut entropy)
                    .unwrap(),
            ));
        }
        if !restarted.pending_open.is_empty() {
            observed.extend(message_order_scan_turn(&mut restarted, &mut entropy));
        }
        assert_eq!(
            observed
                .into_iter()
                .map(|(id, _, _)| id)
                .collect::<Vec<_>>(),
            entries
                .iter()
                .map(|entry| entry.entry_id)
                .collect::<Vec<_>>(),
        );
    }

    fn r1_retry_order(retry_first: bool) {
        let (mut node, mut entropy, _, _) = pull_input();
        let now = node.last_clock;
        node.config.max_counter_trials = 16;
        node.config.state_limit = ByteLimit(1024 * 1024);
        let knowledge = private_receive_fixture();
        let conv_id = knowledge.conv_id;
        let certs: BTreeMap<_, _> = knowledge
            .writers
            .iter()
            .map(|row| {
                (
                    row.stream_index,
                    crate::identity::cert_digest(&row.cert).unwrap(),
                )
            })
            .collect();
        let a = r1_authored_entries(&knowledge, now.wall, 10, 3, &mut entropy);
        let b = r1_authored_entries(&knowledge, now.wall, 20, 4, &mut entropy);
        let app_events = |entry: &crate::author::CommittedEntry| {
            let author_cert = certs[&entry.stream_index];
            let mut events = Vec::new();
            if entry.stream_index == [10; 16] && entry.position.counter >= 1 {
                events.push(NodeEvent::ContentFlagged {
                    conv_id,
                    author_cert,
                });
            }
            events.push(NodeEvent::Message {
                conv_id,
                author_cert,
                entry_id: entry.entry_id,
                position: entry.position,
                payload: r1_payload(entry.stream_index[0], entry.position.counter),
            });
            events
        };
        let messages_and_flags = |effects: Effects| {
            effects
                .into_iter()
                .filter_map(|effect| match effect {
                    Effect::Emit(envelope) => match decode_event(&envelope).unwrap() {
                        event @ (NodeEvent::ContentFlagged { .. } | NodeEvent::Message { .. }) => {
                            Some(event)
                        }
                        _ => None,
                    },
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        node.state = Snapshot::with_conversation(knowledge, None);
        node.state
            .certificate_burns
            .record_fork(certs[&a[1].stream_index], conv_id, a[1].position);
        for entry in [&a[0], &a[1], &b[0]] {
            node.hold_box((entry.boxed.placement(), entry.boxed.clone(), now.wall));
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
        }
        r1_stage_scanners(&mut node, &mut entropy);
        while !node.pending_open.is_empty() {
            let progress = c16_open_entries(&mut node, &mut entropy);
            node.step(persistence_receipt(progress), now, &mut entropy)
                .unwrap();
        }
        let marker = c16_open_entries(&mut node, &mut entropy);
        node.step(persistence_receipt(marker), now, &mut entropy)
            .unwrap();
        let ack = Command::Acknowledge {
            entry_id: b[0].entry_id,
        }
        .encode(CommandId(1))
        .unwrap();
        let ack = node.step(ack, now, &mut entropy).unwrap();
        node.step(persistence_receipt(ack), now, &mut entropy)
            .unwrap();

        let old = [&a[0], &a[1]];
        node.stage_receipt_retries().unwrap();
        assert_eq!(
            node.receipt_retries,
            old.iter().map(|entry| entry.boxed.body_hash()).collect()
        );
        if retry_first {
            node.schedule_receipt_retry().unwrap();
        } else {
            // Staging now owns its task. Preserve this fixture's explicit
            // scanner-first dispatch order by rearming retry after the scan.
            node.deadlines
                .retain(|_, task| !matches!(task, Task::RetryReceipt(_)));
        }
        let mut fresh = [&a[2], &b[1], &b[2], &b[3]].to_vec();
        for entry in &fresh {
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
        }
        r1_stage_scanners(&mut node, &mut entropy);
        if !retry_first {
            node.schedule_receipt_retry().unwrap();
        }

        let waves = old
            .into_iter()
            .map(Some)
            .chain((!retry_first).then_some(None));
        for (wave, retry) in waves.enumerate() {
            // Snapshot before delivering either token, as the driver does.
            // Rearms are not serviced until the next wave, even at this same clock.
            node.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
            let mut due: Vec<_> = node
                .deadlines
                .iter()
                .filter_map(|(token, task)| match task {
                    Task::OpenEntries => Some((*token, false)),
                    Task::RetryReceipt(_) => Some((*token, true)),
                    _ => None,
                })
                .collect();
            due.sort_by_key(|(token, _)| token.id.0);
            let expected_order = if retry.is_none() {
                &[false][..]
            } else if retry_first {
                &[true, false]
            } else {
                &[false, true]
            };
            assert_eq!(
                due.iter().map(|(_, retry)| *retry).collect::<Vec<_>>(),
                expected_order
            );

            let mut actual = Vec::new();
            let mut remaining = None;
            for (token, retry) in due {
                let effects = node
                    .step(Input::Deadline(token), now, &mut entropy)
                    .unwrap();
                if retry {
                    assert!(
                        !effects
                            .iter()
                            .any(|effect| matches!(effect, Effect::Persist(_)))
                    );
                    actual.extend(messages_and_flags(effects));
                } else {
                    if wave == 1 && !retry_first {
                        // The only scanner left belongs to A, whose final
                        // re-offer has not run yet. Leave the scan parked
                        // until the retry turn can unblock it.
                        assert!(effects.is_empty());
                        remaining = node.state.batch.remaining.clone();
                    } else {
                        let (saved, receipt) = c16_checkpoint(&effects);
                        assert!(messages_and_flags(effects).is_empty());
                        remaining = saved.batch.remaining;
                        actual.extend(messages_and_flags(
                            node.step(receipt, now, &mut entropy).unwrap(),
                        ));
                    }
                }
            }
            let mut expected = Vec::new();
            for &is_retry in expected_order {
                if is_retry {
                    expected.extend(app_events(retry.unwrap()));
                } else if wave == 0 {
                    // B uses one logical slice, installing all of its boxes
                    // in position order while the retry lane holds back A.
                    expected.extend(fresh.drain(1..).flat_map(app_events));
                } else if wave == 2 || retry_first {
                    expected.extend(app_events(fresh.remove(0)));
                }
            }
            assert_eq!(
                actual, expected,
                "scanner/retry FIFO changed in wave {wave} (retry_first={retry_first})"
            );
            assert_eq!(
                remaining,
                Some(fresh.iter().map(|entry| entry.boxed.id()).collect())
            );
        }
        assert!(node.receipt_retries.is_empty());
        let marker = c16_open_entries(&mut node, &mut entropy);
        assert!(
            messages_and_flags(
                node.step(persistence_receipt(marker), now, &mut entropy)
                    .unwrap()
            )
            .is_empty()
        );
    }

    #[test]
    fn r1_terminal_retry_scanner_first() {
        r1_retry_order(false);
    }

    #[test]
    fn r1_terminal_retry_retry_first() {
        r1_retry_order(true);
    }

    #[test]
    fn r1_one_terminal_receipt_checkpoints_each_exact_entry_in_order() {
        let (mut node, mut entropy, _, _) = pull_input();
        let now = node.last_clock;
        let knowledge = private_receive_fixture();
        let conv = knowledge.conv_id;
        let mut entries = [10, 20].map(|seed| {
            r1_authored_entries(&knowledge, now.wall, seed, 1, &mut entropy)
                .pop()
                .unwrap()
        });
        entries.sort_by_key(|entry| entry.stream_index);
        node.state = Snapshot::with_conversation(knowledge, None);
        for entry in &entries {
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
        }
        let before = r1_stage_scanners(&mut node, &mut entropy);
        assert_eq!(
            before.batch.remaining,
            Some(entries.iter().map(|entry| entry.boxed.id()).collect())
        );
        assert_eq!(node.pending_open.len(), 2);
        let next = make_heartbeat(0, 1, &mut entropy).unwrap();
        node.queue_received_box(&next, &[], [0; 32]);

        let progress = c16_open_entries(&mut node, &mut entropy);
        let PersistOperation::Replace { state } = checkpoint(&progress) else {
            panic!("terminal turn must propose one replacement and no outputs");
        };
        for entry in &entries {
            let payload = r1_payload(entry.stream_index[0], entry.position.counter);
            assert!(
                !state
                    .bytes
                    .as_slice()
                    .windows(payload.len())
                    .any(|window| window == payload)
            );
        }
        let saved = Snapshot::decode(state).unwrap();
        assert_eq!(
            saved.batch.remaining,
            Some(BTreeSet::new()),
            "both terminal bodies must share one checkpoint"
        );
        assert_eq!(saved.transaction.0, before.transaction.0 + 1);
        assert_eq!(saved.batch.number, before.batch.number);
        assert!(!saved.batch.marker_durable);
        assert!(saved.batch.processing.is_empty());
        let reader = &saved.conversations[&conv];
        let mut expected = Vec::new();
        for entry in entries {
            let hash = entry.boxed.body_hash();
            let proof = saved
                .process_coverage
                .matching(&hash, &reader.knowledge)
                .expect("this exact body needs its own PROCESS result");
            assert_eq!(proof.counters.as_ref(), &[entry.position.counter]);
            assert_eq!(proof.stream, entry.stream_index);
            let receipt = reader
                .reader
                .original_receipt(hash, proof.cert, proof.stream, entry.position)
                .expect("this exact body needs its own authenticated reader receipt");
            assert_eq!(receipt.entry_id, entry.entry_id);
            expected.push((
                entry.entry_id,
                entry.position,
                r1_payload(entry.stream_index[0], entry.position.counter),
            ));
        }
        let wrong = TransactionId(saved.transaction.0 + 1);
        assert!(
            node.step(Input::Durable(wrong), now, &mut entropy)
                .unwrap()
                .is_empty()
        );
        assert_eq!(node.next_batch.len(), 1);

        // A stopped owner with only the earlier image has neither Message
        // available and must redo both genuine scans, not invent a marker.
        let (mut restarted, mut restart_entropy, _, _) = pull_input();
        restarted.install_restored(before);
        restarted.last_clock = now;
        restarted
            .stage_retained_entries(false, None, &mut |_| None)
            .unwrap();
        assert_eq!(restarted.batch_bodies.len(), 2);
        assert!(
            restarted
                .step(Input::Durable(saved.transaction), now, &mut restart_entropy)
                .unwrap()
                .is_empty()
        );
        let staged = restarted.resume_open_entries(&mut |_| None).unwrap();
        assert!(
            staged
                .iter()
                .all(|effect| matches!(effect, Effect::ArmDeadline(_)))
        );
        assert_eq!(restarted.pending_open.len(), 2);
        let attempt = c16_open_entries(&mut restarted, &mut restart_entropy);
        let (_, Input::Durable(failed)) = c16_checkpoint(&attempt) else {
            unreachable!()
        };
        assert!(
            r1_messages(
                restarted
                    .step(
                        Input::PersistenceFailed {
                            transaction: failed,
                            failure: crate::contract::PersistenceFailure::Io,
                        },
                        now,
                        &mut restart_entropy
                    )
                    .unwrap()
            )
            .is_empty()
        );
        assert_eq!(
            restarted
                .step(Input::Durable(failed), now, &mut restart_entropy)
                .unwrap_err(),
            StepError::InvalidInput
        );

        assert_eq!(
            r1_messages(
                node.step(Input::Durable(saved.transaction), now, &mut entropy)
                    .unwrap()
            ),
            expected
        );
        assert!(
            node.step(Input::Durable(saved.transaction), now, &mut entropy)
                .unwrap()
                .is_empty()
        );
        let marker = c16_open_entries(&mut node, &mut entropy);
        assert!(
            matches!(checkpoint(&marker), PersistOperation::ProcessMarker { marker, .. } if marker == saved.batch.number)
        );
        assert_eq!(node.next_batch.len(), 1);
        assert!(
            node.step(Input::Durable(saved.transaction), now, &mut entropy)
                .unwrap()
                .is_empty()
        );
        assert!(
            r1_messages(
                node.step(persistence_receipt(marker), now, &mut entropy)
                    .unwrap()
            )
            .is_empty()
        );
        let later_seal = c16_open_entries(&mut node, &mut entropy);
        let (later, _) = c16_checkpoint(&later_seal);
        assert_eq!(later.batch.number, saved.batch.number + 1);
        c16_assert_exact_batch(&later, &next);
    }

    #[test]
    fn r1_terminal_turn_shares_two_trials_and_rotates_incomplete_streams() {
        let (mut node, mut entropy, _, _) = pull_input();
        let now = node.last_clock;
        let knowledge = private_receive_fixture();
        let a = r1_authored_entries(&knowledge, now.wall, 10, 3, &mut entropy);
        let b = r1_authored_entries(&knowledge, now.wall, 20, 3, &mut entropy);
        node.state = Snapshot::with_conversation(knowledge, None);
        let fast = &a[0];
        let slow = [&a[2], &b[2]];
        for entry in [fast, slow[0], slow[1]] {
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
        }
        let before = r1_stage_scanners(&mut node, &mut entropy);
        assert_eq!(node.config.max_counter_trials, 2);
        assert_eq!(node.pending_open.len(), 3);
        let ids = || {
            slow.iter()
                .map(|entry| entry.boxed.id())
                .collect::<BTreeSet<_>>()
        };

        // A shares its two trials across the two slots at counter zero.
        // Both genuine slow bodies remain in the durable image.
        let progress = c16_open_entries(&mut node, &mut entropy);
        let (current, receipt) = c16_checkpoint(&progress);
        assert_eq!(current.transaction.0, before.transaction.0 + 1);
        assert_eq!(current.batch.remaining, Some(ids()));
        let effects = node.step(receipt, now, &mut entropy).unwrap();
        assert_eq!(r1_messages(effects)[0].0, fast.entry_id);

        // B now uses two trials without a hit, so there is no replacement
        // or progress to recover.
        let volatile = c16_open_entries(&mut node, &mut entropy);
        assert!(matches!(volatile.as_slice(), [Effect::ArmDeadline(_)]));
        assert_eq!(node.state.transaction, current.transaction);
        assert_eq!(node.state.batch.remaining, Some(ids()));

        for (index, remaining) in [
            (0, BTreeSet::from([slow[1].boxed.id()])),
            (1, BTreeSet::new()),
        ] {
            let progress = c16_open_entries(&mut node, &mut entropy);
            let (current, receipt) = c16_checkpoint(&progress);
            assert_eq!(current.batch.remaining, Some(remaining));
            let effects = r1_messages(node.step(receipt, now, &mut entropy).unwrap());
            assert_eq!(
                effects,
                [(
                    slow[index].entry_id,
                    slow[index].position,
                    r1_payload(slow[index].stream_index[0], 2)
                )]
            );
        }
    }

    #[test]
    fn r1_terminal_receipt_does_not_release_an_expired_group_member() {
        let (mut node, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let second = Duration::from_secs(1);
        node.last_clock.wall = WallTime(second);
        let now = node.last_clock;
        let first = r1_authored_entries(&knowledge, now.wall, 10, 1, &mut entropy)
            .pop()
            .unwrap();
        let second_entry = r1_authored_entries(&knowledge, now.wall, 20, 1, &mut entropy)
            .pop()
            .unwrap();
        node.state = Snapshot::with_conversation(knowledge, None);
        node.queue_received_box(&first.boxed, &[], [0; 32]);
        node.queue_received_box(&second_entry.boxed, &[], [0; 32]);
        node.next_batch.get_mut(&first.boxed.id()).unwrap().received = WallTime(Duration::ZERO);
        r1_stage_scanners(&mut node, &mut entropy);
        let progress = c16_open_entries(&mut node, &mut entropy);
        let (saved, receipt) = c16_checkpoint(&progress);
        assert_eq!(saved.batch.remaining, Some(BTreeSet::new()));

        let cutoff = ClockSample {
            wall: WallTime(Node::ttl()),
            ..now
        };
        assert!(
            node.step(Input::ClockAdvanced, cutoff, &mut entropy)
                .unwrap()
                .is_empty()
        );
        let mut effects = node.step(receipt, cutoff, &mut entropy).unwrap();
        if matches!(effects.as_slice(), [Effect::Persist(_)]) {
            // A calendar scrub may publish first, but cannot revive the
            // expired member of the earlier matching progress receipt.
            effects = node
                .step(persistence_receipt(effects), cutoff, &mut entropy)
                .unwrap();
        }
        assert_eq!(
            r1_messages(effects),
            [(
                second_entry.entry_id,
                second_entry.position,
                r1_payload(20, 0)
            )]
        );
    }

    #[test]
    fn r1_live_read_failure_checkpoints_the_prefix_then_reports_the_fault() {
        let (mut node, mut entropy, _, _) = pull_input();
        node.config.state_limit = ByteLimit(1024 * 1024);
        node.new_archive_boxes = Some(Vec::new());
        let now = node.last_clock;
        let bodies: BTreeMap<_, _> = (0..3)
            .map(|_| make_heartbeat(0, 1, &mut entropy).unwrap())
            .map(|boxed| (boxed.id(), boxed))
            .collect();
        for boxed in bodies.values() {
            node.queue_received_box(boxed, &[], [0; 32]);
        }
        let sealed = node
            .resume_open_entries(&mut |_| panic!("seal must not read"))
            .unwrap();
        let (_, receipt) = c16_checkpoint(&sealed);
        node.step(receipt, now, &mut entropy).unwrap();

        let [good, failed, unread] = bodies.values().collect::<Vec<_>>().try_into().unwrap();
        let mut reads = Vec::new();
        let token = *node
            .deadlines
            .iter()
            .find(|(_, task)| task.is_open_entries())
            .unwrap()
            .0;
        let checkpoint = node
            .step_with_archive(Input::Deadline(token), now, &mut entropy, &mut |hash| {
                reads.push(hash);
                (hash == good.body_hash()).then(|| good.bytes().to_vec())
            })
            .unwrap();
        assert_eq!(reads, [good.body_hash(), failed.body_hash()]);
        let (saved, receipt) = c16_checkpoint(&checkpoint);
        let remaining = BTreeSet::from([failed.id(), unread.id()]);
        assert_eq!(saved.batch.remaining, Some(remaining.clone()));
        assert_eq!(
            saved
                .batch
                .processing
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            remaining
        );
        assert!(!saved.batch.marker_durable);
        let effects = node.step(receipt, now, &mut entropy).unwrap();
        let [Effect::ArmDeadline(report)] = effects.as_slice() else {
            panic!("expected deferred failure only")
        };
        assert_eq!(
            node.step_with_archive(
                Input::Deadline(report.token),
                now,
                &mut entropy,
                &mut |_| panic!("must not retry the reported read")
            )
            .unwrap_err(),
            StepError::InvalidInput
        );
        assert_eq!(node.state.batch.remaining, Some(remaining));
        assert_eq!(node.batch_bodies[0].boxed.id(), failed.id());
    }

    #[test]
    fn processing_ciphertext_is_transferred_only_at_seal_and_unreadable_is_not_done() {
        let (mut node, mut entropy, _, _) = pull_input();
        node.new_archive_boxes = Some(Vec::new());
        let boxed = make_heartbeat(0, 1, &mut entropy).unwrap();
        let id = boxed.id();
        let received = node.current_wall();
        node.next_batch.insert(
            id,
            BodyWork {
                boxed: boxed.clone(),
                received,
                replay: false,
            },
        );

        let effects = node
            .resume_open_entries(&mut |_| panic!("the seal must not read"))
            .unwrap();
        let PersistOperation::Replace { state } = checkpoint(&effects) else {
            panic!("not a seal")
        };
        let transfer = Snapshot::decode(state).unwrap();
        assert_eq!(transfer.batch.processing[&id], (boxed.clone(), received));
        assert!(node.state.batch.processing[&id].0.is_archived());
        assert!(node.batch_bodies[0].boxed.is_archived());
        assert!(node.shelf_boxes(boxed.placement()).is_empty());

        node.pending.take();
        let effects = node.persist(AfterDurable::Effects(Vec::new())).unwrap();
        let PersistOperation::Replace { state } = checkpoint(&effects) else {
            panic!("not a progress checkpoint")
        };
        assert!(
            Snapshot::decode(state).unwrap().batch.processing[&id]
                .0
                .is_archived()
        );
        node.pending.take();

        assert!(matches!(
            node.resume_open_entries(&mut |_| None),
            Err(StepError::InvalidInput)
        ));
        assert_eq!(node.state.batch.remaining, Some(BTreeSet::from([id])));
        assert!(!node.state.batch.marker_durable);
        assert!(node.pending.is_none());
        let effects = node
            .resume_open_entries(&mut |hash| {
                assert_eq!(hash, boxed.body_hash());
                Some(boxed.bytes().to_vec())
            })
            .unwrap();
        let PersistOperation::Replace { state } = checkpoint(&effects) else {
            panic!("no PROCESS checkpoint")
        };
        let done = Snapshot::decode(state).unwrap();
        assert_eq!(done.batch.remaining, Some(BTreeSet::new()));
        assert!(done.batch.processing.is_empty());
        assert!(!done.batch.marker_durable);
    }

    #[test]
    fn retired_outbox_body_can_be_sealed_without_its_journal_reference() {
        let (mut node, mut entropy, _, _) = pull_input();
        node.new_archive_boxes = Some(Vec::new());
        let boxed = make_heartbeat(0, 1, &mut entropy).unwrap();
        let received = node.current_wall();
        node.state.outbox.push(crate::author::CommittedEntry {
            blob_ref: None,
            conv_id: [0; 32],
            stream_index: [0; 16],
            transaction: TransactionId(1),
            position: Position {
                epoch: 0,
                counter: 0,
            },
            preceding_ids: Vec::new(),
            control_offsets: Vec::new(),
            entry_id: [0; 32],
            boxed: boxed.archive_descriptor(),
            received,
            expires: WallTime(received.0 + Node::ttl()),
        });
        node.stage_retained_entries(true, None, &mut |hash| {
            assert_eq!(hash, boxed.body_hash());
            Some(boxed.bytes().to_vec())
        })
        .unwrap();
        node.state
            .retire_placed(&BTreeSet::from([TransactionId(1)]));
        let effects = node
            .resume_open_entries(&mut |_| panic!("journal is no longer present"))
            .unwrap();
        let PersistOperation::Replace { state } = checkpoint(&effects) else {
            panic!("not a seal")
        };
        assert_eq!(
            Snapshot::decode(state).unwrap().batch.processing[&boxed.id()],
            (boxed, received)
        );
    }

    #[test]
    fn processing_custody_expires_at_ttl_in_an_erase_checkpoint_without_body_io() {
        let (mut node, mut entropy, _, _) = pull_input();
        let boxed = make_heartbeat(0, 1, &mut entropy).unwrap().into_archive();
        let received = node.current_wall();
        let id = boxed.id();
        node.state.batch.remaining = Some(BTreeSet::from([id]));
        node.state.batch.processing.insert(id, (boxed, received));
        node.note_custody_expiry(received);
        node.stage_retained_entries(false, None, &mut |_| panic!("only stage reference"))
            .unwrap();
        assert!(!node.batch_bodies[0].replay);
        let at_cutoff = ClockSample {
            wall: WallTime(received.0 + Node::ttl()),
            ..node.last_clock
        };
        let effects = node
            .step_with_archive(Input::ClockAdvanced, at_cutoff, &mut entropy, &mut |_| {
                panic!("never read a body at its cutoff")
            })
            .unwrap();
        let PersistOperation::Erase { state, .. } = checkpoint(&effects) else {
            panic!("no calendar scrub")
        };
        let expired = Snapshot::decode(state).unwrap();
        assert!(expired.batch.processing.is_empty());
        assert_eq!(expired.batch.remaining, Some(BTreeSet::new()));
        assert!(!expired.batch.marker_durable);
        assert!(node.batch_bodies.is_empty());
    }

    #[test]
    fn get_serves_only_its_rings_deposits_and_shares_tenant_boxes() {
        let (mut node, mut entropy, _, _) = pull_input();
        let first = node.config.rings[0].key;
        let second = RingKey {
            connection: ConnectionId(2),
            ..first
        };
        node.config.rings.push(RingConfig {
            key: second,
            pointer: "192.0.2.2:1700".parse().unwrap(),
            seeds: vec![],
        });
        node.config.deposit_capacity = usize::MAX;
        node.initialize_rings(node.last_clock, &mut entropy)
            .unwrap();

        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let orphan = make_heartbeat(0, 1, &mut entropy).unwrap();
        let ordinary = make_heartbeat(0, 1, &mut entropy).unwrap();
        node.config.tenant_capacity = usize::MAX;
        node.merge_tenant(shelf, vec![ordinary.clone()], node.current_wall());
        assert_eq!(
            node.admit_deposit_batch(first, [3; 32], shelf, 0, vec![orphan.bytes().to_vec()]),
            Ok((Some(Response::Accepted), true)),
        );

        let mut snapshots = Vec::new();
        for (i, ring) in [first, second].into_iter().enumerate() {
            let metadata = NetworkMetadata {
                request: RequestToken {
                    context: node.context_for(ring).unwrap(),
                    id: RequestId([i as u8; 32]),
                },
                origin: holder_peer(90),
                recipient: node.peer_for(ring).unwrap(),
                path: NetworkPath::Direct,
                origin_validation: OriginValidation::ReturnRoutable,
                reverse_path: Some(ReversePathToken([i as u8; 32])),
            };
            let fingerprint = empty_fingerprint().unwrap();
            let mut ask = |recognition| {
                let effects = node
                    .serve_get(metadata, shelf, recognition, &mut entropy, &mut |_| None)
                    .unwrap();
                Response::decode(only_send(&effects).body.as_slice()).unwrap()
            };
            let Response::RecognitionChallenge { salt } =
                ask(Recognition::Fingerprint(fingerprint))
            else {
                panic!("the empty set is not in recognition history");
            };
            let Response::Data(Verb::Data {
                boxes, snapshot, ..
            }) = ask(Recognition::Bloom {
                fingerprint,
                bloom: Box::new(Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap()),
            })
            else {
                panic!("a valid same-ask Bloom must return DATA");
            };
            let received: BTreeSet<_> = boxes
                .into_iter()
                .map(|bytes| VerifiedBox::verify(bytes, shelf).unwrap().id())
                .collect();
            let mut expected = BTreeSet::from([ordinary.id()]);
            if ring == first {
                expected.insert(orphan.id());
            }
            assert_eq!(received, expected, "the deposit belongs only to {first:?}");
            assert_eq!(
                snapshot,
                fingerprint_from_digest(
                    hash_canonical(&set_fingerprint_preimage(expected)).unwrap()
                ),
            );
            snapshots.push(snapshot);
        }
        assert_ne!(snapshots[0], snapshots[1]);
        assert_eq!(
            node.shelf_boxes(shelf)
                .iter()
                .map(VerifiedBox::id)
                .collect::<Vec<_>>(),
            vec![ordinary.id()],
            "a tenant's local view never includes indexer holdings",
        );
    }

    #[test]
    fn full_tenant_still_serves_using_the_current_file_read() {
        let (mut node, mut entropy, _, shelf) = pull_input();
        let inline = make_heartbeat(0, shelf.depth() + 1, &mut entropy).unwrap();
        let shelf = Shelf::cut(shelf.depth(), inline.placement().key()).unwrap();
        let ring = node.config.rings[0].key;
        let own = node.peer_for(ring).unwrap();
        let metadata = |id| NetworkMetadata {
            request: RequestToken {
                context: node.context_for(ring).unwrap(),
                id: RequestId([id; 32]),
            },
            origin: holder_peer(90),
            recipient: own,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: None,
        };
        let [first, second] = [metadata(50), metadata(51)];
        let exact = inline.bytes().to_vec();
        let digest = inline.body_hash();
        let received = node.current_wall();
        node.config.tenant_capacity = usize::MAX;
        node.merge_tenant(shelf, vec![inline.into_archive()], received);
        let absent = empty_fingerprint().unwrap();
        node.rings
            .get_mut(&ring)
            .unwrap()
            .histories
            .entry(shelf)
            .or_default()
            .remember(absent, []);
        node.set_store_room(0, 1);
        assert_eq!(node.archive_tenant_slots(), 0);
        let reply = node
            .serve_get(
                first,
                shelf,
                Recognition::Fingerprint(absent),
                &mut entropy,
                &mut |hash| {
                    assert_eq!(hash, digest);
                    Some(exact.clone())
                },
            )
            .unwrap();
        assert!(
            matches!(Response::decode(only_send(&reply).body.as_slice()).unwrap(),
            Response::Data(Verb::Data { boxes, .. }) if boxes == vec![exact])
        );
        let reply = node
            .serve_get(
                second,
                shelf,
                Recognition::Fingerprint(absent),
                &mut entropy,
                &mut |_| None,
            )
            .unwrap();
        assert!(
            matches!(Response::decode(only_send(&reply).body.as_slice()).unwrap(),
            Response::Data(Verb::Data { boxes, .. }) if boxes.is_empty())
        );
    }

    #[test]
    fn completed_gets_release_recognition_state() {
        let (mut node, mut entropy, _, shelf) = pull_input();
        let ring = node.config.rings[0].key;
        let context = node.context_for(ring).unwrap();
        let holder = node.peer_for(ring).unwrap();
        for i in 1..=48_u8 {
            let metadata = NetworkMetadata {
                request: RequestToken {
                    context,
                    id: RequestId([i; 32]),
                },
                origin: holder_peer(90),
                recipient: holder,
                path: NetworkPath::Direct,
                origin_validation: OriginValidation::ReturnRoutable,
                reverse_path: Some(ReversePathToken([i; 32])),
            };
            let fingerprint = [200; 16];
            let challenge = node
                .serve_get(
                    metadata,
                    shelf,
                    Recognition::Fingerprint(fingerprint),
                    &mut entropy,
                    &mut |_| None,
                )
                .unwrap();
            let Response::RecognitionChallenge { salt } =
                Response::decode(only_send(&challenge).body.as_slice()).unwrap()
            else {
                panic!("unknown fingerprint must challenge");
            };
            let reply = node
                .serve_get(
                    metadata,
                    shelf,
                    Recognition::Bloom {
                        fingerprint,
                        bloom: Box::new(Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap()),
                    },
                    &mut entropy,
                    &mut |_| None,
                )
                .unwrap();
            assert!(matches!(
                Response::decode(only_send(&reply).body.as_slice()).unwrap(),
                Response::Data(_)
            ));
            assert!(node.recognition.is_empty(), "DATA ended the ask");
        }
    }

    #[test]
    fn abandoned_recognition_expires_with_its_exchange() {
        let (mut node, mut entropy, _, shelf) = pull_input();
        let ring = node.config.rings[0].key;
        let context = node.context_for(ring).unwrap();
        let metadata = NetworkMetadata {
            request: RequestToken {
                context,
                id: RequestId([42; 32]),
            },
            origin: holder_peer(90),
            recipient: node.peer_for(ring).unwrap(),
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(ReversePathToken([42; 32])),
        };
        let fingerprint = [200; 16];
        let first = node
            .serve_get(
                metadata,
                shelf,
                Recognition::Fingerprint(fingerprint),
                &mut entropy,
                &mut |_| None,
            )
            .unwrap();
        let Response::RecognitionChallenge { salt } =
            Response::decode(only_send(&first).body.as_slice()).unwrap()
        else {
            panic!("expected a challenge");
        };
        assert_eq!(node.recognition.len(), 1);
        let repeated = node
            .serve_get(
                metadata,
                shelf,
                Recognition::Fingerprint(fingerprint),
                &mut entropy,
                &mut |_| None,
            )
            .unwrap();
        assert_eq!(first.len(), repeated.len());
        assert_eq!(
            only_send(&first).body.as_slice(),
            only_send(&repeated).body.as_slice()
        );
        assert_eq!(node.recognition.len(), 1);

        let clock = ClockSample {
            monotonic: MonotonicTime(
                node.last_clock.monotonic.0 + Duration::from_secs(v0::REQUEST_LIFETIME_SECS),
            ),
            ..node.last_clock
        };
        node.step(Input::ClockAdvanced, clock, &mut entropy)
            .unwrap();
        assert!(
            node.recognition.is_empty(),
            "abandoned challenge had no remaining owner"
        );
        let reply = node
            .serve_get(
                metadata,
                shelf,
                Recognition::Bloom {
                    fingerprint,
                    bloom: Box::new(Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap()),
                },
                &mut entropy,
                &mut |_| None,
            )
            .unwrap();
        assert_eq!(
            Response::decode(only_send(&reply).body.as_slice()).unwrap(),
            Response::Refused { closer: vec![] }
        );
    }

    #[test]
    fn local_token_serial_guarantees_uniqueness_without_remembering_issued_ids() {
        struct SamePrefix(u8);
        impl Entropy for SamePrefix {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                bytes.fill(42);
                bytes[24..].copy_from_slice(&u64::from(self.0).to_be_bytes());
                self.0 += 1;
                Ok(())
            }
        }
        let (mut node, _, _, _) = pull_input();
        let context = node.context_for(node.config.rings[0].key).unwrap();
        let mut entropy = SamePrefix(0);
        let mut issued = HashSet::new();
        for _ in 0..64 {
            assert!(
                issued.insert(Node::token(&mut node.next_request, context, &mut entropy).unwrap())
            );
        }
        assert!(
            node.attempts.is_empty(),
            "issuing IDs does not start attempts"
        );
    }

    #[test]
    fn status_only_emits_even_during_a_pending_durable_transition() {
        let mut node = Node::new(pull_input().0.config).unwrap();
        let mut entropy = Sequence(0);
        let now = ClockSample {
            wall: WallTime(Duration::from_secs(72000)),
            monotonic: MonotonicTime(Duration::ZERO),
        };
        node.step(
            Command::Start.encode(CommandId(1)).unwrap(),
            now,
            &mut entropy,
        )
        .unwrap();
        assert!(node.pending.is_some());
        let state = node.state.encode(ByteLimit(usize::MAX)).unwrap();
        let pending = node.pending.as_ref().map(|(id, _)| *id);
        let queued = node.queued.len();
        let last_clock = node.last_clock;
        let effects = node
            .step(
                Command::Status.encode(CommandId(2)).unwrap(),
                ClockSample {
                    wall: WallTime(Duration::from_secs(72000 * 100)),
                    monotonic: MonotonicTime(Duration::from_secs(72000)),
                },
                &mut PhaseEntropy(None),
            )
            .unwrap();
        let [Effect::Emit(event)] = effects.as_slice() else {
            panic!("status emitted non-diagnostic work")
        };
        assert!(matches!(
            decode_event(event).unwrap(),
            NodeEvent::Status { .. }
        ));
        assert_eq!(
            node.state
                .encode(ByteLimit(usize::MAX))
                .unwrap()
                .bytes
                .as_slice(),
            state.bytes.as_slice()
        );
        assert_eq!(node.pending.as_ref().map(|(id, _)| *id), pending);
        assert_eq!(node.queued.len(), queued);
        assert_eq!(node.last_clock, last_clock);
    }

    pub(super) struct BoxEntropy(pub(super) u64);

    impl Entropy for BoxEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            for chunk in bytes.chunks_mut(32) {
                self.0 += 1;
                let hash = airgraph_crypto::digest::hash_raw(&self.0.to_be_bytes());
                chunk.copy_from_slice(&hash[..chunk.len()]);
            }
            Ok(())
        }
    }

    pub(super) struct Sequence(u8);

    impl Entropy for Sequence {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            self.0 = self.0.checked_add(1).unwrap();
            bytes.fill(self.0);
            Ok(())
        }
    }

    struct PhaseEntropy(Option<u64>);

    impl Entropy for PhaseEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            let phase = self.0.take().ok_or(EntropyError::Unavailable)?;
            bytes.copy_from_slice(&phase.to_be_bytes());
            Ok(())
        }
    }

    fn persistence_receipt(effects: Effects) -> Input {
        let [Effect::Persist(persist)] = effects.as_slice() else {
            panic!("expected only a durable-state request: {effects:?}");
        };
        Input::Durable(persist.transaction)
    }

    fn start_identity_ring(
        config: NodeConfig,
        snapshot: Snapshot,
        clock: ClockSample,
        entropy: &mut Sequence,
    ) -> (Node, Snapshot) {
        let mut node = Node::new(config).unwrap();
        node.install_restored(snapshot);
        let effects = node
            .step(Command::Start.encode(CommandId(1)).unwrap(), clock, entropy)
            .unwrap();
        let PersistOperation::Erase { state, .. } = checkpoint(&effects) else {
            panic!("startup checkpoint must retain the existing erase boundary");
        };
        let saved = Snapshot::decode(state).unwrap();
        node.step(persistence_receipt(effects), clock, entropy)
            .unwrap();
        (node, saved)
    }

    fn identity_fixture() -> (NodeConfig, ClockSample, SavedRing) {
        let mut config = pull_input().0.config;
        config.rings[0].pointer = "10.0.0.1:1700".parse().unwrap();
        let clock = ClockSample {
            wall: WallTime(Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600 + 1)),
            monotonic: MonotonicTime(Duration::ZERO),
        };
        let saved = SavedRing {
            context: GenerationContext {
                ring: config.rings[0].key,
                generation: Generation(7),
            },
            peer: holder_peer(5),
            epoch: Node::network_epoch(clock),
            seeds: vec![holder_peer(6).pointer],
        };
        (config, clock, saved)
    }

    fn observe_own_pointer(
        node: &mut Node,
        context: GenerationContext,
        pointer: SocketAddr,
        entropy: &mut dyn Entropy,
    ) -> Effects {
        node.step(
            observed_pointer_input(context, pointer).unwrap(),
            node.last_clock,
            entropy,
        )
        .unwrap()
    }

    fn confirm_current_pointer(
        node: &mut Node,
        context: GenerationContext,
        entropy: &mut dyn Entropy,
    ) {
        let pointer = node.peer_for(context.ring).unwrap().pointer;
        assert!(observe_own_pointer(node, context, pointer, entropy).is_empty());
    }

    #[test]
    fn identity_stability_reopen_keeps_public_identity_on_a_private_bind() {
        let (config, clock, saved) = identity_fixture();
        let context = saved.context;
        let peer = saved.peer;
        let mut entropy = Sequence(0);
        let (mut node, reopened) = start_identity_ring(
            config,
            Snapshot {
                rings: vec![saved],
                ..Snapshot::default()
            },
            clock,
            &mut entropy,
        );
        assert_eq!(reopened.rings[0].context, context);
        assert_eq!(reopened.rings[0].peer, peer);
        assert_eq!(node.context_for(context.ring), Some(context));
        assert_eq!(node.peer_for(context.ring), Some(peer));

        confirm_current_pointer(&mut node, context, &mut entropy);
        assert_eq!(node.peer_for(context.ring), Some(peer));
        let moved = holder_peer(6).pointer;
        let effects = observe_own_pointer(&mut node, context, moved, &mut entropy);
        assert!(matches!(
            checkpoint(&effects),
            PersistOperation::Erase { .. }
        ));
        assert_eq!(
            node.context_for(context.ring).unwrap().generation,
            Generation(context.generation.0 + 1)
        );
        let replacement = node.peer_for(context.ring).unwrap();
        assert_ne!(replacement.id, peer.id);
        assert_eq!(replacement.pointer, moved);
    }

    #[test]
    fn identity_stability_adoption_updates_live_authority_and_the_checkpoint() {
        use crate::helper::{ForwardRefusal, ScopeUpdate};

        let (config, clock, saved) = identity_fixture();
        let mut entropy = Sequence(0);
        let (mut node, _) = start_identity_ring(config, Snapshot::default(), clock, &mut entropy);
        let key = saved.context.ring;
        let context = node.context_for(key).unwrap();
        let own = node.peer_for(key).unwrap();
        let observed = saved.peer.pointer;
        let requester = RequesterSession {
            requester: holder_peer(6),
            session: [1; 16],
        };
        let target = holder_peer(7);
        let helper = &mut node.rings.get_mut(&key).unwrap().helper;
        assert_eq!(
            helper.observe_find_node(
                requester,
                OriginValidation::ReturnRoutable,
                target.id,
                &[target],
                clock.wall,
            ),
            ScopeUpdate::Replaced
        );
        let deadline_count = node.deadlines.len();
        let effects = observe_own_pointer(&mut node, context, observed, &mut entropy);
        let PersistOperation::Replace { state } = checkpoint(&effects) else {
            panic!("adoption is an ordinary replacement, not a rejoin checkpoint");
        };
        let snapshot = Snapshot::decode(state).unwrap();
        assert_eq!(node.context_for(key), Some(context));
        let adopted = Peer {
            pointer: observed,
            ..own
        };
        assert_eq!(node.peer_for(key), Some(adopted));
        assert_eq!(node.config.rings[0].pointer, observed);
        assert_eq!(snapshot.rings[0].context, context);
        assert_eq!(snapshot.rings[0].peer, adopted);
        let work = node.rings.get_mut(&key).unwrap();
        let directory = work.directory.snapshot();
        assert_eq!(
            directory.array().unwrap()[2],
            airgraph_wire::schema::pointer_value(observed)
        );
        assert_eq!(
            work.helper.admit_forward(
                requester,
                OriginValidation::ReturnRoutable,
                observed,
                1,
                true,
                clock.wall,
            ),
            Err(ForwardRefusal::Loop)
        );
        assert_eq!(
            work.helper
                .admit_forward(
                    requester,
                    OriginValidation::ReturnRoutable,
                    target.pointer,
                    1,
                    true,
                    clock.wall,
                )
                .unwrap()
                .target,
            target
        );

        let durable_effects = node
            .step(persistence_receipt(effects), clock, &mut entropy)
            .unwrap();
        assert!(!durable_effects.iter().any(|effect| matches!(
            effect, Effect::ArmDeadline(deadline) if matches!(deadline.token.scope, DeadlineScope::Ring(_))
        )));
        assert_eq!(node.deadlines.len(), deadline_count);
        let (reopened, _) =
            start_identity_ring(identity_fixture().0, snapshot, clock, &mut entropy);
        assert_eq!(reopened.peer_for(key), Some(adopted));
        assert_eq!(reopened.context_for(key), Some(context));

        let changed = holder_peer(8).pointer;
        let effects = observe_own_pointer(&mut node, context, changed, &mut entropy);
        assert!(matches!(
            checkpoint(&effects),
            PersistOperation::Erase { .. }
        ));
        assert_eq!(
            node.context_for(key).unwrap().generation,
            Generation(context.generation.0 + 1)
        );
        assert_ne!(node.peer_for(key).unwrap().id, own.id);
    }

    #[test]
    fn identity_stability_reopen_fences_a_moved_public_node_on_observation() {
        let (mut config, clock, saved) = identity_fixture();
        let context = saved.context;
        let previous = saved.peer;
        let moved = holder_peer(8).pointer;
        config.rings[0].pointer = moved;
        let mut entropy = Sequence(0);
        let (mut node, _) = start_identity_ring(
            config,
            Snapshot {
                rings: vec![saved],
                ..Snapshot::default()
            },
            clock,
            &mut entropy,
        );
        assert_eq!(node.peer_for(context.ring), Some(previous));
        assert_eq!(node.context_for(context.ring), Some(context));
        let effects = observe_own_pointer(&mut node, context, moved, &mut entropy);
        assert!(matches!(
            checkpoint(&effects),
            PersistOperation::Erase { .. }
        ));
        assert_eq!(
            node.context_for(context.ring).unwrap().generation,
            Generation(context.generation.0 + 1)
        );
        let replacement = node.peer_for(context.ring).unwrap();
        assert_ne!(replacement.id, previous.id);
        assert_eq!(replacement.pointer, moved);
    }

    #[test]
    fn identity_stability_previous_network_epoch_still_draws_a_fresh_identity() {
        let (config, clock, mut saved) = identity_fixture();
        let key = saved.context.ring;
        let generation = saved.context.generation;
        let previous = saved.peer;
        saved.epoch -= 1;
        let bind = config.rings[0].pointer;
        let (node, _) = start_identity_ring(
            config,
            Snapshot {
                rings: vec![saved],
                ..Snapshot::default()
            },
            clock,
            &mut Sequence(0),
        );
        assert_eq!(
            node.context_for(key).unwrap().generation,
            Generation(generation.0 + 1)
        );
        let replacement = node.peer_for(key).unwrap();
        assert_ne!(replacement.id, previous.id);
        assert_eq!(replacement.pointer, bind);
    }

    fn node_deadlines(effects: &[Effect]) -> Vec<Deadline> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::ArmDeadline(deadline) if deadline.token.scope == DeadlineScope::Node => {
                    Some(*deadline)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn cadence_initial_phase_uses_fallible_entropy_and_recurrence_uses_the_period() {
        let config = || {
            let mut config = pull_input().0.config;
            config.rings.clear();
            config
        };
        let now = ClockSample {
            wall: WallTime(Duration::from_secs(72000)),
            monotonic: MonotonicTime(Duration::ZERO),
        };
        let start = || Command::Start.encode(CommandId(1)).unwrap();
        let mut node = Node::new(config()).unwrap();
        let mut unavailable = PhaseEntropy(None);
        let receipt = persistence_receipt(node.step(start(), now, &mut unavailable).unwrap());
        assert!(matches!(
            node.step(receipt, now, &mut unavailable),
            Err(StepError::Entropy(EntropyError::Unavailable))
        ));

        for phase in [0, v0::PULL_SECS - 1] {
            let mut entropy = PhaseEntropy(Some(phase));
            let mut node = Node::new(config()).unwrap();
            let receipt = persistence_receipt(node.step(start(), now, &mut entropy).unwrap());
            let initial = node.step(receipt, now, &mut entropy).unwrap();
            let [first] = node_deadlines(&initial)
                .try_into()
                .expect("one initial cadence");
            let at = WallTime(now.wall.0 + Duration::from_secs(phase));
            assert_eq!(first.at, DeadlineAt::Calendar(at));
            let tick = ClockSample { wall: at, ..now };
            let effects = node
                .step(Input::Deadline(first.token), tick, &mut entropy)
                .unwrap();
            let [next] = node_deadlines(&effects)
                .try_into()
                .expect("one recurring cadence");
            assert_eq!(
                next.at,
                DeadlineAt::Calendar(WallTime(at.0 + Duration::from_secs(v0::PULL_SECS)))
            );
            assert_ne!(first.token, next.token);
            assert!(
                node.step(Input::Deadline(first.token), tick, &mut entropy)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn cadence_owner_survives_durable_ring_rejoin_and_is_canceled_offline() {
        let config = pull_input().0.config;
        let ring = config.rings[0].key;
        let changed = holder_peer(3).pointer;
        let mut node = Node::new(config).unwrap();
        let now = ClockSample {
            wall: WallTime(Duration::from_secs(72000)),
            monotonic: MonotonicTime(Duration::ZERO),
        };
        let mut entropy = Sequence(0);
        let start = Command::Start.encode(CommandId(1)).unwrap();
        let receipt = persistence_receipt(node.step(start, now, &mut entropy).unwrap());
        let initial = node.step(receipt, now, &mut entropy).unwrap();
        let [tick] = node_deadlines(&initial)
            .try_into()
            .expect("one initial cadence");
        let context = node.context_for(ring).unwrap();
        confirm_current_pointer(&mut node, context, &mut entropy);
        let rejoin = observed_pointer_input(context, changed).unwrap();
        let receipt = persistence_receipt(node.step(rejoin, now, &mut entropy).unwrap());
        let effects = node.step(receipt, now, &mut entropy).unwrap();
        assert_ne!(node.context_for(ring), Some(context));
        assert!(
            node_deadlines(&effects).is_empty(),
            "rejoin must not duplicate or rephase cadence"
        );
        assert!(effects.iter().any(|effect| matches!(effect, Effect::ArmDeadline(deadline) if matches!(deadline.token.scope, DeadlineScope::Ring(_)))));

        let DeadlineAt::Calendar(at) = tick.at else {
            panic!("calendar cadence")
        };
        let now = ClockSample { wall: at, ..now };
        let effects = node
            .step(Input::Deadline(tick.token), now, &mut entropy)
            .unwrap();
        let [next] = node_deadlines(&effects)
            .try_into()
            .expect("original cadence still owns recurrence");
        let offline = Command::Airplane(true).encode(CommandId(2)).unwrap();
        let effects = node.step(offline, now, &mut entropy).unwrap();
        assert!(
            effects.iter().any(
                |effect| matches!(effect, Effect::CancelDeadline(token) if *token == next.token)
            )
        );
        let last = effects.into_iter().last().unwrap();
        let receipt = persistence_receipt(vec![last]);
        assert!(node_deadlines(&node.step(receipt, now, &mut entropy).unwrap()).is_empty());
        assert!(
            node.step(Input::Deadline(next.token), now, &mut entropy)
                .unwrap()
                .is_empty()
        );

        let resume = Command::Airplane(false).encode(CommandId(3)).unwrap();
        let receipt = persistence_receipt(node.step(resume, now, &mut entropy).unwrap());
        let effects = node.step(receipt, now, &mut entropy).unwrap();
        let [fresh] = node_deadlines(&effects)
            .try_into()
            .expect("one new online cadence");
        assert_ne!(fresh.token, next.token);
        assert!(
            matches!(fresh.at, DeadlineAt::Calendar(at) if at.0 < now.wall.0 + Duration::from_secs(v0::PULL_SECS))
        );
    }

    fn pull_input() -> (Node, Sequence, PullId, Shelf) {
        let ring = RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        };
        let levers = ReaderLevers {
            ask_while_discovering: false,
            withhold: false,
        };
        let mut node = Node::new(NodeConfig {
            rings: vec![RingConfig {
                key: ring,
                pointer: "192.0.2.1:1700".parse().unwrap(),
                seeds: vec![],
            }],
            levers,
            read_depth: 4,
            minimum_depth: 4,
            distribution_centre: false,
            tenant_capacity: 1024,
            deposit_capacity: 1024,
            registration_capacity: 32,
            state_limit: ByteLimit(64 * 1024),
            max_derive_ahead_epochs: 2,
            max_counter_trials: 2,
            prekey_policy: None,
        })
        .unwrap();
        let mut entropy = Sequence(0);
        node.initialize_rings(node.last_clock, &mut entropy)
            .unwrap();
        let own = node.peer_for(ring).unwrap();
        let shelf = Shelf::cut(4, [0; 32]).unwrap();
        let id = PullId(0);
        let context = node.context_for(ring).unwrap();
        node.pulls.insert(
            id,
            Discovery::new(
                Lookup::new(shelf.key(), vec![]),
                Pull::new(id, context, shelf, 0, levers, vec![own.id]),
            ),
        );
        (node, entropy, id, shelf)
    }

    fn only_send(effects: &Effects) -> &NetworkEnvelope {
        let [Effect::Send(send)] = effects.as_slice() else {
            panic!("expected one send: {effects:?}")
        };
        send
    }

    fn assert_local_knock_admission(
        node: &Node,
        effects: &[Effect],
        command: CommandId,
        request_id: NodeId,
    ) -> NodeEvent {
        let [Effect::Emit(reply)] = effects else {
            panic!("expected only a durable request acknowledgement: {effects:?}")
        };
        assert_eq!(reply.command, Some(command));
        let event = decode_event(reply).unwrap();
        assert_eq!(event, NodeEvent::KnockQueued { request_id });
        assert!(node.copy_work.is_empty());
        assert!(node.state.outbound_knocks.is_empty());
        event
    }

    #[test]
    fn phase2_knock_creates_a_durable_intent_before_sending() {
        let (mut node, mut entropy, _, _) = pull_input();
        let alice = crate::identity::provision_fresh_identity(
            &airgraph_crypto::Secret::new([1; 32]),
            airgraph_crypto::Secret::new([2; 32]),
        )
        .unwrap();
        let bob = crate::identity::provision_fresh_identity(
            &airgraph_crypto::Secret::new([3; 32]),
            airgraph_crypto::Secret::new([4; 32]),
        )
        .unwrap();
        node.state.self_identity = Some(alice);
        let command = Input::Command(CommandEnvelope {
            id: CommandId(42),
            body: VersionedBytes {
                version: COMMAND_SCHEMA,
                bytes: BoundedBytes::new(
                    encode_canonical(&Value::Array(vec![
                        Value::Uint(12),
                        Value::Text(bob.export_card().unwrap()),
                        Value::Uint(8),
                        Value::Uint(96),
                        b(b"hello"),
                    ])),
                    ByteLimit(4096),
                )
                .unwrap(),
            },
        });
        let clock = node.last_clock;
        let effects = node.step(command, clock, &mut entropy).unwrap();
        let [Effect::Persist(persist)] = effects.as_slice() else {
            panic!("a knock must first issue only a WAL request: {effects:?}");
        };
        let admission = persist.transaction;
        let saved = phase2_checkpoint(&effects);
        assert!(saved.outbound_knocks.is_empty());
        let request = &saved.pending_contacts[0];
        assert_eq!(request.status(), ContactStatus::Checking);
        assert_eq!(request.path.card(), bob.card());
        let wrong = TransactionId(admission.0 + 1);
        assert!(
            node.step(Input::Durable(wrong), clock, &mut entropy)
                .unwrap()
                .is_empty()
        );
        assert!(node.copy_work.is_empty());
        let durable = node
            .step(Input::Durable(admission), clock, &mut entropy)
            .unwrap();
        assert_local_knock_admission(&node, &durable, CommandId(42), request.request_id);
        // Even the with-key profile needs a completed forwarding sweep.
        let sweep = request.sweep(Node::network_epoch(clock)).unwrap();
        let effects = node
            .finish_pending_contact(request.request_id, sweep, &mut entropy)
            .unwrap();
        let [Effect::Persist(persist)] = effects.as_slice() else {
            panic!("promotion must only persist");
        };
        let transaction = persist.transaction;
        let saved = phase2_checkpoint(&effects);
        assert!(saved.pending_contacts.is_empty());
        assert_eq!(saved.outbound_knocks.len(), 1);
        let thread = &saved.outbound_knocks[0].thread;
        assert_eq!(thread.recipient, bob.card());
        assert_eq!(
            thread.offer.terms.intro.as_deref(),
            Some(b"hello".as_slice())
        );
        let key = phase2_join_with_peer(&mut node, holder_peer(6));
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        assert!(ring.registrations_scheduled(ring.context()));
        let wrong = TransactionId(persist.transaction.0 + 1);
        let effects = node
            .step(Input::Durable(wrong), clock, &mut entropy)
            .unwrap();
        assert!(effects.is_empty(), "the wrong receipt released work");
        assert!(node.copy_work.is_empty());
        let effects = node
            .step(Input::Durable(transaction), clock, &mut entropy)
            .unwrap();
        let target = crate::first_contact::card_shelf(
            &bob.card(),
            Node::network_epoch(clock),
            crate::first_contact::M1_CARD_DEPTH,
        )
        .unwrap();
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Send(send)
                if send.metadata.request.context.ring == key
                    && airgraph_wire::schema::decode_verb(send.body.as_slice()) == Ok(Verb::FindNode { target: target.key() })
        )));
        assert!(
            node.copy_work
                .values()
                .any(|work| work.boxed.placement() == target)
        );
    }

    fn phase2_checkpoint(effects: &Effects) -> Snapshot {
        let crate::recovery::PersistOperation::Replace { state } = checkpoint(effects) else {
            panic!("expected replacement snapshot");
        };
        Snapshot::decode(state).unwrap()
    }

    fn phase2_join_with_peer(node: &mut Node, peer: Peer) -> RingKey {
        let key = node.config.rings[0].key;
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        let context = ring.context();
        ring.observe_contact(
            context,
            Contact {
                peer,
                namer: None,
                first_hand: true,
            },
        );
        assert!(ring.joined(context));
        node.online = true;
        key
    }

    #[test]
    fn phase2_turn_and_reopen_redrop_the_same_thread_and_deduplicate_the_recipient() {
        use crate::first_contact::{KnockTerms, M1_CARD_DEPTH, open_knock_drop};
        use crate::identity::provision_fresh_identity;
        use airgraph_crypto::Secret;
        let (mut alice, mut entropy, _, _) = pull_input();
        alice.state.self_identity =
            Some(provision_fresh_identity(&Secret::new([11; 32]), Secret::new([12; 32])).unwrap());
        let (mut bob, mut bob_entropy, _, _) = pull_input();
        bob.state.self_identity =
            Some(provision_fresh_identity(&Secret::new([13; 32]), Secret::new([14; 32])).unwrap());
        let card = bob.export_card().unwrap().unwrap();
        let key = phase2_join_with_peer(&mut alice, holder_peer(6));
        let ring = &mut alice.rings.get_mut(&key).unwrap().ring;
        assert!(ring.registrations_scheduled(ring.context()));
        let clock = alice.last_clock;
        let write = intent::promoted_knock(
            &mut alice,
            &card,
            KnockTerms {
                epoch_hours: 8,
                window_hours: 96,
                intro: Some(b"one thread".to_vec()),
            },
            &mut entropy,
        );
        let saved_alice = phase2_checkpoint(&write);
        alice
            .step(persistence_receipt(write), clock, &mut entropy)
            .unwrap();
        let first = alice.copy_work.values().next().unwrap().boxed.clone();
        assert!(
            alice
                .schedule_knock_posts(key, &mut entropy)
                .unwrap()
                .is_empty()
        );

        let first_shelf = bob.prepare_card_read(0).unwrap().unwrap();
        let notices = bob
            .read_card_boxes(first_shelf, std::slice::from_ref(&first))
            .unwrap()
            .effects;
        assert_eq!(notices.len(), 1);
        let write = bob.persist(AfterDurable::Effects(notices)).unwrap();
        let saved_bob = phase2_checkpoint(&write);
        let received = bob
            .step(persistence_receipt(write), clock, &mut bob_entropy)
            .unwrap();
        assert!(received.iter().any(|effect| matches!(
            effect,
            Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::KnockReceived { .. }))
        )));

        let (mut reopened, _, _, _) = pull_input();
        reopened.install_restored(saved_alice);
        let turn = ClockSample {
            wall: WallTime(Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600)),
            ..clock
        };
        reopened.last_clock = turn;
        reopened.rings.clear();
        reopened.pulls.clear();
        reopened.initialize_rings(turn, &mut entropy).unwrap();
        let key = phase2_join_with_peer(&mut reopened, holder_peer(6));
        assert!(
            !reopened
                .finish_registration_schedule(key, &mut entropy)
                .unwrap()
                .is_empty()
        );
        let second = reopened
            .copy_work
            .iter()
            .find(|(copy, _)| matches!(copy.primary, Some(PrimaryOwner::Knock(_))))
            .unwrap()
            .1
            .boxed
            .clone();
        assert_ne!(first.id(), second.id());
        assert_ne!(first.placement(), second.placement());
        let local = saved_bob.self_identity.as_ref().unwrap();
        let next = open_knock_drop(local, 1, M1_CARD_DEPTH, &second).unwrap();
        let original = &saved_bob.inbound_knocks[0].opened;
        assert_eq!(next.keys.thread_id, original.keys.thread_id);
        assert_eq!(next.keys.transcript_hash, original.keys.transcript_hash);
        assert_eq!(next.keys.knock.as_bytes(), original.keys.knock.as_bytes());

        let (mut recipient, _, _, _) = pull_input();
        recipient.install_restored(saved_bob);
        recipient.last_clock = turn;
        let shelf = recipient.prepare_card_read(1).unwrap().unwrap();
        assert!(
            recipient
                .read_card_boxes(shelf, &[first, second])
                .unwrap()
                .effects
                .is_empty()
        );
        assert_eq!(recipient.state.inbound_knocks.len(), 1);
        assert!(!recipient.tenants.contains_key(&shelf));
        let queued = &reopened.state.outbound_knocks[0];
        assert_eq!(queued.first_drop, None);
        assert!(queued.posted_epochs.is_empty());
        assert!(!queued.window_closed);
        assert!(queued.in_window(WallTime(Duration::from_secs(96 * 3600))));
    }

    fn satisfy_fixture_ladder(node: &mut Node, key: RingKey, placement: Shelf) {
        let ring = &node.rings[&key].ring;
        let (context, epoch) = (ring.context(), ring.epoch());
        for shelf in placement.ancestors(node.kcontrol.minimum_depth()) {
            node.registrations.select_current(
                context,
                epoch,
                (shelf, placement.depth()),
                [(ring.peer(), None)].into_iter(),
            );
        }
    }

    fn reconcile_fixture_placement(node: &mut Node, entropy: &mut Sequence) -> Effects {
        let (mut effects, custody) = node.reconcile_outbox(entropy).unwrap();
        effects.extend(
            node.ensure_write_ladder_for_custody(custody, entropy)
                .unwrap(),
        );
        effects
    }

    mod p3_merge_membership;

    mod p3_recovery_shelves {
        use super::*;
        use airgraph_crypto::Secret;

        const REMOTE: u8 = 61;

        fn node() -> (Node, Sequence, RingKey) {
            let (mut node, entropy, key) = wake_node(1);
            node.last_clock.wall = WallTime(Duration::from_secs(3 * 7200));
            node.kcontrol = KControl::new(16, 16);
            wake_contact(&mut node, key, holder_peer(REMOTE));
            assert_eq!(
                node.rings[&key].ring.book().nearest(&[0; 32], 1),
                [holder_peer(REMOTE)]
            );
            (node, entropy, key)
        }

        fn shelf(knowledge: &crate::identity::Knowledge, writer: u8, epoch: u64) -> Shelf {
            stream_shelf(&knowledge.secret, &[writer; 16], epoch, 16).unwrap()
        }

        // Published grants retain old receive roots in steady state. This
        // isolates shelf discovery from the separate private-root wipe.
        fn published(seed: u8) -> crate::identity::Knowledge {
            use crate::identity::{author_fingerprint, sign_knowledge_bundle};

            let fixture = private_receive_fixture();
            let bytes = sign_knowledge_bundle(
                [seed; 32],
                1,
                &Secret::new([seed; 32]),
                fixture.clock,
                &fixture.writers,
                &Secret::new([11; 32]),
                0,
            )
            .unwrap();
            let fingerprint = author_fingerprint(&fixture.writers[0].card.persona_pub).unwrap();
            verify_import_bundle(&bytes, fingerprint, None).unwrap()
        }

        fn cadence(node: &mut Node, entropy: &mut Sequence) -> Effects {
            let Effect::ArmDeadline(deadline) = node.arm_pull_cadence(Duration::ZERO).unwrap()
            else {
                panic!("pull deadline");
            };
            node.step(Input::Deadline(deadline.token), node.last_clock, entropy)
                .unwrap()
        }

        fn queries(node: &Node, effects: &Effects) -> BTreeMap<Shelf, (PullId, NetworkMetadata)> {
            wake_requests(effects)
                .filter_map(|(send, verb)| {
                    let Pending::Directory(flight) =
                        &node.attempts.get(&send.metadata.request)?.purpose
                    else {
                        return None;
                    };
                    let id =
                        flight
                            .active
                            .iter()
                            .find_map(|subscriber| match subscriber.consumer {
                                DirectoryConsumer::Reader(id) => Some(id),
                                DirectoryConsumer::Registration(_) => None,
                            })?;
                    let shelf = node.pulls[&id].pull.shelf;
                    assert_eq!(
                        verb,
                        Verb::FindNode {
                            target: shelf.key()
                        }
                    );
                    Some((shelf, (id, send.metadata)))
                })
                .collect()
        }

        #[test]
        fn cadence_pulls_only_live_pair_and_exact_custody_but_reconnect_adds_history() {
            for reconnect in [false, true] {
                let (mut node, mut entropy, key) = node();
                let knowledge = published(3);
                let retained = shelf(&knowledge, 10, 1);
                let empty = shelf(&knowledge, 10, 0);
                let old_unheld = shelf(&knowledge, 20, 1);
                let live =
                    [10, 20].map(|writer| [2, 3].map(|epoch| shelf(&knowledge, writer, epoch)));
                let expected: BTreeSet<_> = if reconnect {
                    [10, 20]
                        .into_iter()
                        .flat_map(|writer| {
                            (0..=3)
                                .map(|epoch| shelf(&knowledge, writer, epoch))
                                .collect::<Vec<_>>()
                        })
                        .collect()
                } else {
                    live.into_iter().flatten().chain([retained]).collect()
                };
                let mut snapshot = Snapshot::with_conversation(knowledge, None);
                // An exact persisted tenant owner and an empty tenant left by a past live pair.
                snapshot.held.push((
                    retained,
                    VerifiedBox::inline([90; 32], retained, vec![90]),
                    node.current_wall(),
                ));
                node.install_restored(snapshot);
                node.tenants.insert(
                    empty,
                    Tenant::new(empty, Node::ttl(), node.config.tenant_capacity),
                );
                if reconnect {
                    node.reconnect_inventory = Some(ReconnectInventory::new([key]));
                }

                let effects = cadence(&mut node, &mut entropy);
                let sent = queries(&node, &effects);
                assert_eq!(
                    sent.keys().copied().collect::<BTreeSet<_>>(),
                    expected,
                    "exact shelf lookups on cadence (reconnect={reconnect})"
                );
                assert_eq!(node.next_pull as usize, expected.len());
                assert!(node.tenants[&retained].contains_id(&[90; 32]));
                if reconnect {
                    assert!(!node.tenants.contains_key(&old_unheld));
                    let (old_id, old_query) = sent[&old_unheld];
                    let count = node.next_pull;
                    assert!(!node.reconnect_inventory_ready());
                    let tick = cadence(&mut node, &mut entropy);
                    assert!(queries(&node, &tick).is_empty());
                    assert_eq!(node.next_pull, count);
                    assert!(node.attempts.contains_key(&old_query.request));
                    let reply =
                        receive_answer(&mut node, old_query, Response::Nodes(vec![]), &mut entropy);
                    assert!(
                        wake_requests(&reply).any(|(_, verb)| matches!(verb,
                            Verb::Index { shelf, .. } if shelf == old_unheld.placement()
                        )),
                        "the original historical discovery must still reach INDEX"
                    );
                    assert_eq!(node.pulls[&old_id].pull.shelf, old_unheld);
                    assert!(!node.reconnect_inventory_ready());
                }
            }
        }

        #[test]
        fn rejoin_remaps_only_the_unfinished_own_writer_without_a_second_inventory() {
            use crate::author::{Author, LocalIdentity, WriterIdentity};
            let (mut node, mut entropy, key) = node();
            let knowledge = published(3);
            let owner = knowledge.conv_id;
            let row = &knowledge.writers[0];
            assert_eq!(row.stream_index, [10; 16]);
            let author = Author::new(
                WriterIdentity {
                    local: Arc::new(LocalIdentity {
                        persona_seed: Secret::new([10; 32]),
                        device_seed: Secret::new([11; 32]),
                        cert: row.cert,
                    }),
                    stream_index: row.stream_index,
                },
                row.tip.as_ref().unwrap().advance(3, 3).unwrap(),
                None,
                vec![],
            );
            let other = published(4);
            let live: BTreeSet<_> = [&knowledge, &other]
                .into_iter()
                .flat_map(|knowledge| {
                    [10, 20]
                        .into_iter()
                        .flat_map(move |writer| [2, 3].map(|epoch| shelf(knowledge, writer, epoch)))
                })
                .collect();
            let own_old = [0, 1].map(|epoch| shelf(&knowledge, 10, epoch));
            let own_shelves = [0, 1, 2, 3].map(|epoch| shelf(&knowledge, 10, epoch));
            let mut snapshot = Snapshot::with_conversation(knowledge, Some(author));
            snapshot.conversations.insert(
                other.conv_id,
                crate::recovery::Conversation::new(other, None),
            );
            node.install_restored(snapshot);
            node.reconnect_inventory = Some(ReconnectInventory::new([key]));
            let old_context = node.context_for(key).unwrap();
            confirm_current_pointer(&mut node, old_context, &mut entropy);
            let first = cadence(&mut node, &mut entropy);
            let sent = queries(&node, &first);
            let original = &node.restored_writers[&owner].rings[&key];
            assert_eq!(original.context, Some(old_context));
            assert_eq!(
                original.pending,
                own_shelves.map(|shelf| sent[&shelf].0).into()
            );
            assert!(!node.reconnect_inventory_ready());
            let batch = (node.state.batch.number, node.state.batch.marker_durable);

            let effects = node
                .step(
                    observed_pointer_input(old_context, holder_peer(3).pointer).unwrap(),
                    node.last_clock,
                    &mut entropy,
                )
                .unwrap();
            assert!(node.reconnect_inventory.is_none());
            assert!(node.restored_writers[&owner].rings[&key].pending.is_empty());
            let effects = node
                .step(persistence_receipt(effects), node.last_clock, &mut entropy)
                .unwrap();
            assert!(effects.iter().any(|effect| matches!(effect, Effect::ArmDeadline(deadline) if matches!(node.deadlines[&deadline.token], Task::Join(_)))));
            let new_context = node.context_for(key).unwrap();
            assert_ne!(new_context, old_context);
            let ring = &mut node.rings.get_mut(&key).unwrap().ring;
            assert!(ring.joined(new_context));
            assert!(ring.registrations_scheduled(new_context));
            wake_contact(&mut node, key, holder_peer(REMOTE));

            let effects = cadence(&mut node, &mut entropy);
            let remapped = queries(&node, &effects);
            assert_eq!(
                remapped.keys().copied().collect::<BTreeSet<_>>(),
                live.into_iter().chain(own_old).collect(),
                "only the exact restored writer row may add historical lookups on rejoin"
            );
            let pass = &node.restored_writers[&owner].rings[&key];
            assert_eq!(pass.context, Some(new_context));
            assert_eq!(
                pass.pending,
                own_shelves.map(|shelf| remapped[&shelf].0).into()
            );
            assert!(pass.pending.iter().all(|id| {
                !node.pulls[id]
                    .pull
                    .reconnect_may_include(holder_peer(REMOTE).id)
            }));
            assert!(!node.restored_writers[&owner].pulls_terminal());
            assert!(node.reconnect_inventory.is_none());
            assert_eq!(
                (node.state.batch.number, node.state.batch.marker_durable),
                batch
            );
        }
    }

    mod p3_ordered_expiry {
        use super::*;
        use crate::expiry_work;

        fn sample(wall: Duration) -> ClockSample {
            ClockSample {
                wall: WallTime(wall),
                monotonic: MonotonicTime(Duration::ZERO),
            }
        }

        fn offline() -> (Node, Sequence) {
            let (node, entropy, _, _) = pull_input();
            let mut config = node.config;
            config.rings.clear();
            (Node::new(config).unwrap(), entropy)
        }

        fn proof(received: WallTime, generation: u64, epoch: u64) -> ProcessProof {
            ProcessProof {
                generation,
                received,
                epoch,
                piece: PieceId::restore(&Value::Array(vec![
                    b(&[3; 32]),
                    b(&[4; 32]),
                    Value::Uint(0),
                ]))
                .unwrap(),
                cert: [5; 32],
                stream: [6; 16],
                counters: Box::new([0]),
                examined: ExaminedScopes::new(),
            }
        }

        #[test]
        fn restored_future_custody_is_not_visited_by_offline_calendar() {
            let (mut node, mut entropy, _, shelf) = pull_input();
            let mut clock = node.last_clock;
            let mut state = Snapshot::default();
            for byte in 1..=32 {
                let boxed = VerifiedBox::inline([byte; 32], shelf, vec![byte]).into_archive();
                state.held.push((shelf, boxed.clone(), clock.wall));
                state
                    .batch
                    .processing
                    .insert(boxed.body_hash(), (boxed, clock.wall));
            }
            node.restore_archive(state, clock).unwrap();
            assert!(!node.online);
            assert_eq!(node.state.held.len(), 32);
            assert_eq!(node.state.batch.processing.len(), 32);
            assert_eq!(node.tenants[&shelf].ids().len(), 32);
            clock.wall.0 += Duration::from_secs(1);
            expiry_work::take();
            node.step(Input::ClockAdvanced, clock, &mut entropy)
                .unwrap();
            let visits = expiry_work::take();
            eprintln!("before first custody cut: {visits:?}");
            assert_eq!(visits, expiry_work::Visits::default());
        }

        #[test]
        fn populated_online_input_skips_all_snapshot_candidates() {
            let (mut node, mut entropy) = offline();
            let start = sample(Duration::from_secs(1));
            let received = start.wall;
            let expiry = WallTime(received.0 + Node::ttl());
            let knowledge = private_receive_fixture();
            let conv = knowledge.conv_id;
            let entry = r1_authored_entries(&knowledge, received, 10, 1, &mut entropy)
                .pop()
                .unwrap();
            let boxed = entry.boxed.archive_descriptor();
            let shelf = boxed.placement();
            let mut state = Snapshot::with_conversation(knowledge, None);
            state.held.push((shelf, boxed.clone(), received));
            state.outbox.push(entry);
            state.batch.processing.insert(boxed.id(), (boxed, received));
            state.census.records.push(HeartbeatRecord {
                cohort: 0,
                boxed: make_heartbeat(0, 1, &mut entropy).unwrap().into_archive(),
                received,
                released: false,
            });
            let reader = &mut state.conversations.get_mut(&conv).unwrap().reader;
            crate::receiver::seed_expiry_receipt(
                reader,
                Position {
                    epoch: 0,
                    counter: 0,
                },
                expiry,
            );
            state
                .process_coverage
                .record([4; 32], conv, proof(received, 0, 0));
            node.restore_archive(state, start).unwrap();
            assert_eq!(
                node.snapshot_expiry,
                Some(sample(Duration::from_secs(7200)).wall)
            );
            assert_eq!(node.state.held.len(), 1);
            assert_eq!(node.state.outbox.len(), 1);
            assert_eq!(node.state.census.records.len(), 1);
            assert_eq!(node.state.batch.processing.len(), 1);
            assert_eq!(
                node.state.conversations[&conv].reader.next_expiry(),
                Some(expiry)
            );
            assert!(
                node.state
                    .process_coverage
                    .matching(&[4; 32], &node.state.conversations[&conv].knowledge)
                    .is_some()
            );
            node.online = true;
            expiry_work::take();
            let effects = node
                .step(
                    Input::Durable(TransactionId(u64::MAX)),
                    sample(Duration::from_secs(2)),
                    &mut entropy,
                )
                .unwrap();
            assert!(effects.is_empty());
            let visits = expiry_work::take();
            eprintln!("populated online before family turn: {visits:?}");
            assert_eq!(visits, expiry_work::Visits::default());
        }

        #[test]
        fn family_floor_retires_ack_and_proof_while_processing_remains_live() {
            let (mut node, mut entropy) = offline();
            let cut = Node::ttl() + Duration::from_secs(7200);
            let before = sample(cut - Duration::from_secs(1));
            let received = before.wall;
            let mut state = Snapshot::with_conversation(private_receive_fixture(), None);
            let conv = *state.conversations.keys().next().unwrap();
            let reader = &mut state.conversations.get_mut(&conv).unwrap().reader;
            let acknowledged = crate::receiver::seed_expiry_receipt(
                reader,
                Position {
                    epoch: 0,
                    counter: 0,
                },
                WallTime(received.0 + Node::ttl()),
            );
            assert!(state.consume_original_receipt(acknowledged, received));
            state.batch.completed.insert(acknowledged);
            state
                .process_coverage
                .record([4; 32], conv, proof(received, 0, 0));
            let boxed = make_heartbeat(0, 1, &mut entropy).unwrap().into_archive();
            let id = boxed.id();
            state
                .held
                .push((boxed.placement(), boxed.clone(), received));
            state.batch.processing.insert(id, (boxed, received));
            state.batch.remaining = Some(BTreeSet::from([id]));
            let mut oracle =
                Snapshot::decode(state.encode(node.config.state_limit).unwrap()).unwrap();
            assert!(oracle.erase_expired(sample(cut).wall, Node::ttl()));
            node.restore_archive(state, before).unwrap();
            node.online = true;
            assert!(!node.private_receive_is_live());
            expiry_work::take();
            let effects = node
                .step_with_archive(Input::ClockAdvanced, sample(cut), &mut entropy, &mut |_| {
                    panic!("calendar must not read PROCESS bodies")
                })
                .unwrap();
            assert!(matches!(
                checkpoint(&effects),
                PersistOperation::Erase { .. }
            ));
            let visits = expiry_work::take();
            eprintln!("family floor during PROCESS: {visits:?}");
            assert_eq!(
                (visits.held, visits.outbox, visits.processing, visits.tenant),
                (0, 0, 0, 0)
            );
            assert_eq!((visits.receipt, visits.proof), (1, 1));
            assert_eq!(node.state.acknowledged, oracle.acknowledged);
            assert!(node.state.acknowledged.is_empty());
            let conv = &node.state.conversations[&conv];
            assert_eq!(conv.reader.audit_entry_ids().count(), 0);
            assert!(
                node.state
                    .process_coverage
                    .matching(&[4; 32], &conv.knowledge)
                    .is_none()
            );
            assert_eq!(node.state.batch.processing, oracle.batch.processing);
            assert_eq!(node.state.batch.completed, oracle.batch.completed);
            assert_eq!(node.state.batch.remaining, Some(BTreeSet::from([id])));
            assert!(!node.state.batch.marker_durable);
            assert!(!node.private_receive_is_live());
        }

        #[test]
        fn qualified_import_retires_proof_and_examined_scope_before_wall_cut() {
            use crate::identity::{author_fingerprint, sign_knowledge_bundle};
            use airgraph_crypto::Secret;

            let (mut node, mut entropy) = offline();
            let now = sample(Duration::from_secs(1));
            let established = private_receive_fixture();
            let id = established.conv_id;
            let fingerprint = author_fingerprint(&established.writers[0].card.persona_pub).unwrap();
            let bundle = |conv, generation| {
                sign_knowledge_bundle(
                    conv,
                    generation,
                    &Secret::new([3; 32]),
                    established.clock,
                    &established.writers,
                    &Secret::new([11; 32]),
                    now.wall.0.as_secs(),
                )
                .unwrap()
            };
            let old = verify_import_bundle(&bundle(id, 1), fingerprint, None).unwrap();
            let other_id = [9; 32];
            let other = verify_import_bundle(&bundle(other_id, 1), fingerprint, None).unwrap();
            let mut p = proof(now.wall, 1, 0);
            p.examined
                .insert(id, ExaminedScope::examined(&old, &(0..=0)));
            let mut state = Snapshot::with_conversation(old, None);
            state
                .conversations
                .insert(other_id, crate::recovery::Conversation::new(other, None));
            state
                .process_coverage
                .record([4; 32], id, proof(now.wall, 1, 0));
            state.process_coverage.record([5; 32], other_id, p);
            let boxed = make_heartbeat(0, 1, &mut entropy).unwrap().into_archive();
            state.held.push((boxed.placement(), boxed, now.wall));
            node.restore_archive(state, now).unwrap();
            let import = node
                .step(
                    Command::ImportBundle {
                        bytes: bundle(id, 2),
                        author_fingerprint: fingerprint,
                    }
                    .encode(CommandId(1))
                    .unwrap(),
                    now,
                    &mut entropy,
                )
                .unwrap();
            assert_eq!(node.state.conversations[&id].knowledge.generation, 2);
            expiry_work::take();
            node.step(persistence_receipt(import), now, &mut entropy)
                .unwrap();
            let visits = expiry_work::take();
            eprintln!("same-wall import: {visits:?}");
            assert_eq!(
                visits,
                expiry_work::Visits {
                    proof: 2,
                    ..Default::default()
                }
            );
            let old = verify_import_bundle(&bundle(id, 1), fingerprint, None).unwrap();
            assert!(
                node.state
                    .process_coverage
                    .matching(&[4; 32], &old)
                    .is_none()
            );
            let live = node
                .state
                .process_coverage
                .matching(&[5; 32], &node.state.conversations[&other_id].knowledge)
                .unwrap();
            assert!(live.examined.is_empty());
            assert_eq!(node.state.held.len(), 1);
        }

        #[test]
        fn skipped_window_and_saturated_boundary_match_offline_reopen() {
            let (mut node, mut entropy) = offline();
            let start = sample(Duration::from_secs(1));
            let keep = sample(Duration::MAX - Duration::from_secs(1));
            let mut state = Snapshot::default();
            let shelf = Shelf::new(0, [0; 32]).unwrap();
            for (id, received) in [(1, start.wall), (2, keep.wall)] {
                let boxed = VerifiedBox::inline([id; 32], shelf, vec![id]).into_archive();
                state.held.push((shelf, boxed.clone(), received));
                state.batch.processing.insert(boxed.id(), (boxed, received));
            }
            node.restore_archive(state, start).unwrap();
            let skipped = sample(Node::ttl() + Duration::from_secs(31));
            let at_cut = sample(Duration::MAX);
            let mut oracle = Snapshot::default();
            oracle.held.clone_from(&node.state.held);
            oracle
                .batch
                .processing
                .clone_from(&node.state.batch.processing);
            for clock in [skipped, start, keep, at_cut] {
                oracle.erase_expired(clock.wall, Node::ttl());
                expiry_work::take();
                let _ = node
                    .step(Input::ClockAdvanced, clock, &mut entropy)
                    .unwrap();
                assert_eq!(node.state.held, oracle.held);
                assert_eq!(node.state.batch.processing, oracle.batch.processing);
                let ids: Vec<_> = oracle.held.iter().map(|(_, boxed, _)| boxed.id()).collect();
                assert_eq!(node.tenants[&shelf].ids(), ids);
                let visits = expiry_work::take();
                eprintln!("skip/backwards/saturation at {:?}: {visits:?}", clock.wall);
                if clock == start || clock == keep {
                    assert_eq!(visits, expiry_work::Visits::default());
                }
            }
            assert!(node.state.held.is_empty());
            let (mut reopened, _) = offline();
            reopened.restore_archive(oracle, at_cut).unwrap();
            assert!(reopened.state.batch.processing.is_empty());
            assert!(reopened.tenants.is_empty());
        }

        #[test]
        fn stale_early_processing_cut_is_replaced_by_survivor() {
            let (mut node, mut entropy) = offline();
            let first = sample(Duration::from_secs(1));
            let second = sample(Duration::from_secs(100));
            let mut state = Snapshot::default();
            let shelf = Shelf::new(0, [0; 32]).unwrap();
            for (id, received) in [(1, first.wall), (2, second.wall)] {
                let boxed = VerifiedBox::inline([id; 32], shelf, vec![id]).into_archive();
                state.batch.processing.insert(boxed.id(), (boxed, received));
            }
            node.restore_archive(state, first).unwrap();
            assert!(node.complete_body_when_idle([1; 32]));
            let stale = sample(first.wall.0 + Node::ttl());
            let live = sample(second.wall.0 + Node::ttl());
            expiry_work::take();
            assert!(
                node.step(Input::ClockAdvanced, stale, &mut entropy)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                expiry_work::take().processing,
                2,
                "one surviving row, one rebuilt deadline"
            );
            assert_eq!(node.snapshot_expiry, Some(live.wall));
            assert!(
                node.step(Input::ClockAdvanced, stale, &mut entropy)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(expiry_work::take(), expiry_work::Visits::default());
            let effects = node.step(Input::ClockAdvanced, live, &mut entropy).unwrap();
            assert!(matches!(
                checkpoint(&effects),
                PersistOperation::Erase { .. }
            ));
            assert_eq!(expiry_work::take().processing, 1);
            assert!(node.state.batch.processing.is_empty());
        }

        #[test]
        fn outbox_family_turn_and_backwards_sample_match_full_erase() {
            for (start_sec, end_sec) in [(7199, 7200), (7200, 7199)] {
                let (mut node, mut entropy) = offline();
                let start = sample(Duration::from_secs(start_sec));
                let end = sample(Duration::from_secs(end_sec));
                let knowledge = private_receive_fixture();
                let entry = r1_authored_entries(&knowledge, start.wall, 10, 1, &mut entropy)
                    .pop()
                    .unwrap();
                assert!(entry.expires > end.wall);
                let mut state = Snapshot::with_conversation(knowledge, None);
                state.transaction = entry.transaction;
                // Compare the typed authority directly. Encoding this fixture
                // would require the original writer's durable high-water too.
                let mut oracle = Snapshot::with_conversation(private_receive_fixture(), None);
                oracle.outbox.push(entry.clone());
                state.outbox.push(entry);
                oracle.erase_expired(end.wall, Node::ttl());
                node.restore_archive(state, start).unwrap();
                assert_eq!(node.state.outbox.len(), 1);
                expiry_work::take();
                let effects = node.step(Input::ClockAdvanced, end, &mut entropy).unwrap();
                assert!(matches!(
                    checkpoint(&effects),
                    PersistOperation::Erase { .. }
                ));
                assert_eq!(node.state.outbox.len(), oracle.outbox.len());
                assert!(node.state.outbox.is_empty());
                assert_eq!(
                    expiry_work::take(),
                    expiry_work::Visits {
                        outbox: 1,
                        ..Default::default()
                    }
                );
            }
        }
    }

    mod p3_shelf_fingerprint {
        use super::*;
        use crate::tenant::shelf_fingerprint_work as work;

        fn recognition(ids: impl IntoIterator<Item = NodeId>) -> Fingerprint {
            fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(ids)).unwrap())
        }

        fn legacy(node: &Node, shelf: Shelf) -> Fingerprint {
            recognition(node.shelf_boxes(shelf).iter().map(VerifiedBox::id))
        }

        #[test]
        fn eviction_preserves_reader_recognition_on_every_covering_prefix() {
            let (mut node, _, _, shelf) = pull_input();
            let ring = node.config.rings[0].key;
            let paid = Shelf::cut(8, [0x0b; 32]).unwrap();
            let child = Shelf::cut(7, paid.key()).unwrap();
            let boxed = VerifiedBox::inline([7; 32], paid, vec![7]).into_archive();
            let now = node.current_wall();
            node.hold_box((shelf, boxed.clone(), now));
            node.restore_tenants();
            let digest = recognition([boxed.id()]);
            for target in [shelf, child] {
                assert_eq!(node.fingerprint(ring, target).unwrap(), digest);
            }

            node.retire_archived_holding(
                shelf,
                boxed.placement(),
                boxed.id(),
                boxed.body_hash(),
                WallTime(now.0 + Node::ttl()),
            );

            assert!(node.archive_holdings().is_empty());
            assert!(node.visible_boxes(ring, shelf).is_empty());
            for target in [shelf, child] {
                assert_eq!(node.fingerprint(ring, target).unwrap(), digest);
            }
            assert!(
                node.rings
                    .get_mut(&ring)
                    .unwrap()
                    .histories
                    .entry(shelf)
                    .or_default()
                    .sets
                    .matching(None, digest)
                    .is_some(),
                "the prior held cut is still retained"
            );
        }

        #[test]
        fn reader_recognition_loses_a_remembered_id_at_its_original_expiry() {
            let (mut node, mut entropy, _, shelf) = pull_input();
            let ring = node.config.rings[0].key;
            let expiry = WallTime(Duration::from_secs(2));
            let dropped = [7; 32];
            node.state
                .dropped_boxes
                .record_dropped(shelf, dropped, expiry);
            node.note_snapshot_expiry(expiry);
            let before = node.fingerprint(ring, shelf).unwrap();
            let mut clock = node.last_clock;
            let previous = clock.wall;
            clock.wall = expiry;
            node.last_clock = clock;
            node.calendar(previous, clock, &mut entropy).unwrap();
            assert_ne!(node.fingerprint(ring, shelf).unwrap(), before);
            assert_eq!(before, recognition([dropped]));
            assert_eq!(node.fingerprint(ring, shelf).unwrap(), recognition([]));
        }

        #[test]
        fn reader_fingerprint_bloom_and_admission_use_the_same_prefix_membership() {
            let (mut node, mut entropy, id, shelf) = pull_input();
            let ring = node.config.rings[0].key;
            let paid = Shelf::cut(8, [0x0b; 32]).unwrap();
            let held = VerifiedBox::inline([1; 32], paid, vec![1]);
            let withheld = VerifiedBox::inline([2; 32], paid, vec![2]);
            let removed = VerifiedBox::inline([3; 32], paid, vec![3]);
            let expired = VerifiedBox::inline([4; 32], paid, vec![4]);
            let unrelated = Shelf::cut(8, [0x90; 32]).unwrap();
            let wall = node.current_wall();
            let until = WallTime(wall.0 + Duration::from_secs(10));
            node.merge_tenant(paid, vec![held.clone(), withheld.clone()], wall);
            node.tenants
                .get_mut(&paid)
                .unwrap()
                .withhold_boxes(&[withheld.id()]);
            for (record, id, expiry) in [
                (paid, removed.id(), until),
                (shelf, removed.id(), until),
                (paid, expired.id(), wall),
                (unrelated, [5; 32], until),
            ] {
                node.state.dropped_boxes.record_dropped(record, id, expiry);
            }
            let short = node.fingerprint(ring, shelf).unwrap();
            let pull = &mut node.pulls.get_mut(&id).unwrap().pull;
            pull.discover_members(&[], true);
            let ask = pull.resume_pull(short)[0];
            let mut first = Vec::new();
            node.schedule_ask(id, ask, &mut entropy, &mut first)
                .unwrap();
            let salt = [17; v0::BLOOM_SALT_BYTES];
            let effects = node
                .recognition_challenge(
                    only_send(&first).metadata,
                    Response::RecognitionChallenge { salt },
                    &mut entropy,
                )
                .unwrap();
            let expected = [held.id(), withheld.id(), removed.id()];
            let mut expected_bloom = Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap();
            for id in expected {
                expected_bloom.insert_digest(&hash_canonical(&bloom_preimage(&salt, &id)).unwrap());
            }
            assert_eq!(
                airgraph_wire::decode_verb(only_send(&effects).body.as_slice()).unwrap(),
                Verb::Get {
                    shelf: shelf.placement(),
                    recognition: Recognition::Bloom {
                        fingerprint: recognition(expected),
                        bloom: Box::new(expected_bloom),
                    },
                }
            );
            assert_eq!(
                node.fingerprint(ring, shelf).unwrap(),
                recognition(expected)
            );
            assert_eq!(
                node.wake_fingerprint(ring, shelf).unwrap(),
                recognition([held.id(), withheld.id()])
            );
            assert!(
                node.rings
                    .get_mut(&ring)
                    .unwrap()
                    .histories
                    .entry(shelf)
                    .or_default()
                    .sets
                    .matching(None, recognition(expected))
                    .is_none(),
                "drop memory must not become a serving cut"
            );
            node.reader_membership.read(shelf, true, |projection| {
                assert_eq!(
                    projection
                        .known_ids(shelf, &node.state.dropped_boxes, wall)
                        .keys()
                        .copied()
                        .collect::<Vec<_>>(),
                    expected
                );
            });
            let page = [held, withheld, removed, expired.clone()];
            let (offers, _, overflow, rejected) =
                node.offer_verified_data(shelf, &page, usize::MAX);
            assert_eq!(offers.as_slice(), std::slice::from_ref(&expired));
            assert!(overflow.is_empty());
            assert!(!rejected);
            let (offers, _, overflow, rejected) = node.offer_verified_data(shelf, &page, 0);
            assert!(offers.is_empty());
            assert_eq!(overflow, [expired]);
            assert!(rejected);
        }

        #[test]
        fn index_only_advance_has_no_fingerprint_input() {
            let (mut node, mut entropy, _, _) = pull_input();
            work::take();
            let effects = node.advance_pulls(&mut entropy).unwrap();
            assert!(matches!(
                airgraph_wire::decode_verb(only_send(&effects).body.as_slice()).unwrap(),
                Verb::Index { .. }
            ));
            assert_eq!(work::take(), [0, 0, 0]);
        }

        #[test]
        fn terminal_advance_has_no_fingerprint_input() {
            let (mut node, mut entropy, id, _) = pull_input();
            let own = node.peer_for(node.config.rings[0].key).unwrap().id;
            let pull = &mut node.pulls.get_mut(&id).unwrap().pull;
            pull.index_issued(own);
            pull.holder_failed(own);
            work::take();
            assert!(node.advance_pulls(&mut entropy).unwrap().is_empty());
            assert!(!node.pulls.contains_key(&id));
            assert_eq!(work::take(), [0, 0, 0]);
        }

        #[test]
        fn unchanged_reader_digest_does_not_project_or_hash_again() {
            let (mut node, _, _, shelf) = pull_input();
            let ring = node.config.rings[0].key;
            work::take();
            let digest = node.fingerprint(ring, shelf).unwrap();
            assert_eq!(digest, empty_fingerprint().unwrap());
            assert_eq!(work::take(), [1, 1, 0]);
            assert_eq!(node.fingerprint(ring, shelf).unwrap(), digest);
            assert_eq!(work::take(), [0, 0, 0]);
        }

        #[test]
        fn get_uses_one_lazy_hash_after_a_matching_admission() {
            let (mut node, mut entropy, id, shelf) = pull_input();
            let ring = node.config.rings[0].key;
            let own = node.peer_for(ring).unwrap().id;
            let original = node.fingerprint(ring, shelf).unwrap();
            work::take();
            let unrelated = Shelf::cut(4, [0x90; 32]).unwrap();
            let rejector = Shelf::cut(10, shelf.key()).unwrap();
            let nonmember = VerifiedBox::inline([3; 32], unrelated, vec![3]);
            let now = node.current_wall();
            assert_eq!(
                node.merge_tenant(rejector, vec![nonmember.clone()], now)
                    .rejected,
                1
            );
            assert_eq!(
                node.merge_tenant(unrelated, vec![nonmember], now).new_boxes,
                1
            );
            assert_eq!(node.fingerprint(ring, shelf).unwrap(), original);
            assert_eq!(work::take(), [0, 0, 0]);

            let paid = Shelf::cut(2, shelf.key()).unwrap();
            let member = VerifiedBox::inline([2; 32], paid, vec![2]);
            assert_eq!(
                node.merge_tenant(paid, vec![member.clone(), member], now)
                    .new_boxes,
                1
            );
            node.tenants
                .get_mut(&paid)
                .unwrap()
                .withhold_boxes(&[[2; 32]]);
            assert!(node.visible_boxes(ring, shelf).is_empty());
            assert_eq!(work::take(), [0, 0, 1]);
            let expected = legacy(&node, shelf);
            assert_ne!(expected, original);
            node.pulls.get_mut(&id).unwrap().pull.index_issued(own);
            let effects = node.advance_pulls(&mut entropy).unwrap();
            assert!(matches!(
                airgraph_wire::decode_verb(only_send(&effects).body.as_slice()).unwrap(),
                Verb::Get { shelf: target, recognition: Recognition::Fingerprint(digest) }
                if target == shelf.placement() && digest == expected
            ));
            assert_eq!(work::take(), [0, 1, 0]);
            assert_eq!(node.fingerprint(ring, shelf).unwrap(), expected);
            assert_eq!(work::take(), [0, 0, 0]);
            // Cached membership must not survive loss of the only local pull.
            node.cancel_network();
            assert_eq!(node.fingerprint(ring, shelf).unwrap(), expected);
            assert_eq!(work::take(), [1, 1, 0]);
            assert_eq!(node.fingerprint(ring, shelf).unwrap(), expected);
            assert_eq!(work::take(), [1, 1, 0]);
        }

        #[test]
        fn reopened_additional_owners_age_out_independently() {
            let (mut node, mut entropy, _, _) = pull_input();
            let ring = node.config.rings[0].key;
            let shorter = Shelf::cut(3, [0; 32]).unwrap();
            let longer = Shelf::cut(12, [0; 32]).unwrap();
            let paid = Shelf::cut(4, [0; 32]).unwrap();
            let other_paid = Shelf::cut(8, [1; 32]).unwrap();
            let id = [7; 32];
            let a = VerifiedBox::inline(id, paid, vec![7]).into_archive();
            let b = VerifiedBox::inline(id, other_paid, vec![8]).into_archive();
            let wall = |second| WallTime(Duration::from_secs(second));
            let mut state = Snapshot::default();
            state.held.extend([
                (shorter, a.clone(), wall(1)),
                (shorter, a, wall(2)),
                (shorter, b, wall(3)),
            ]);
            node.restore_archive(state, node.last_clock).unwrap();
            node.tenants
                .insert(longer, Tenant::new(longer, Node::ttl(), 1024));
            work::take();
            let single = legacy(&node, shorter);
            let empty = empty_fingerprint().unwrap();
            assert_ne!(single, empty);
            assert_eq!(legacy(&node, longer), single);
            assert_eq!(node.fingerprint(ring, shorter).unwrap(), single);
            assert_eq!(node.fingerprint(ring, longer).unwrap(), single);
            assert_eq!(work::take(), [2, 2, 0]);

            let mut clock = node.last_clock;
            for (sec, expected, updates, hashes) in [
                (1, [single, single], 2, 0),
                (2, [single, empty], 2, 1),
                (3, [empty, empty], 1, 1),
            ] {
                let previous = clock.wall;
                clock.wall = WallTime(wall(sec).0 + Node::ttl());
                node.calendar(previous, clock, &mut entropy).unwrap();
                assert_eq!(work::take(), [0, 0, updates]);
                for (target, digest) in [shorter, longer].into_iter().zip(expected) {
                    assert_eq!(legacy(&node, target), digest);
                    assert_eq!(node.fingerprint(ring, target).unwrap(), digest);
                }
                assert_eq!(work::take(), [0, hashes, 0]);
            }
            assert!(
                node.rings[&ring].histories.is_empty(),
                "reader cuts are not serving history"
            );
        }

        #[test]
        fn ring_mailbox_is_not_reader_membership() {
            let (mut node, mut entropy, _, _) = pull_input();
            let ring = node.config.rings[0].key;
            node.config.deposit_capacity = usize::MAX;
            node.config.tenant_capacity = usize::MAX;
            node.initialize_rings(node.last_clock, &mut entropy)
                .unwrap();
            let shelf = Shelf::cut(0, [0; 32]).unwrap();
            let orphan = make_heartbeat(0, 1, &mut entropy).unwrap();
            let held = make_heartbeat(0, 1, &mut entropy).unwrap();
            node.merge_tenant(shelf, vec![held], node.current_wall());
            let digest = node.fingerprint(ring, shelf).unwrap();
            work::take();
            assert_eq!(
                node.admit_deposit_batch(ring, [3; 32], shelf, 0, vec![orphan.bytes().to_vec()]),
                Ok((Some(Response::Accepted), true)),
            );
            assert_eq!(node.visible_boxes(ring, shelf).len(), 2);
            assert_eq!(node.fingerprint(ring, shelf).unwrap(), digest);
            assert_eq!(digest, legacy(&node, shelf));
            assert_eq!(work::take(), [0, 0, 0]);
        }
    }

    fn split_index_indicator(mut effects: Effects) -> (NodeEvent, Effects) {
        let mut indicator = None;
        effects.retain(|effect| {
            let Effect::Emit(event) = effect else {
                return true;
            };
            let decoded = decode_event(event).unwrap();
            if !matches!(decoded, NodeEvent::RegistrantsPerShelf { .. }) {
                return true;
            }
            assert_eq!(event.kind, EventKind::Signal);
            assert!(event.command.is_none());
            assert!(
                indicator.replace(decoded).is_none(),
                "one signal per accepted INDEX"
            );
            false
        });
        (indicator.expect("accepted INDEX indicator"), effects)
    }

    fn holder_peer(id: u8) -> Peer {
        Peer {
            id: [id; 32],
            pointer: std::net::SocketAddr::from(([192, 0, 2, id], 1700)),
        }
    }

    pub(super) fn wake_node(id: u8) -> (Node, Sequence, RingKey) {
        let (mut node, _, _, _) = pull_input();
        node.config.rings[0].pointer = holder_peer(id).pointer;
        node.config.tenant_capacity = usize::MAX;
        node.kcontrol = KControl::new(4, 0);
        node.pulls.clear();
        let mut entropy = Sequence(id);
        node.initialize_rings(node.last_clock, &mut entropy)
            .unwrap();
        let key = node.config.rings[0].key;
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        let context = ring.context();
        assert!(ring.joined(context));
        assert!(ring.registrations_scheduled(context));
        node.online = true;
        (node, entropy, key)
    }

    fn wake_contact(node: &mut Node, key: RingKey, peer: Peer) {
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        ring.observe_contact(
            ring.context(),
            Contact {
                peer,
                namer: None,
                first_hand: true,
            },
        );
    }

    #[test]
    fn field_delivery_direct_refusal_forgets_only_the_failed_pair() {
        let (mut node, mut entropy, ring) = wake_node(2);
        let stale = holder_peer(44);
        let other = holder_peer(45);
        wake_contact(&mut node, ring, stale);
        wake_contact(&mut node, ring, other);
        let send = node
            .send_request(
                ring,
                Route::direct(stale),
                Verb::Ping,
                Pending::Carry,
                &mut entropy,
            )
            .unwrap();
        let Effect::Send(send) = send else {
            panic!("expected a direct request");
        };
        let metadata = send.metadata;
        step_completion(
            &mut node,
            &mut entropy,
            NetworkCompletion {
                metadata,
                outcome: NetworkOutcome::Refused,
            },
        );
        let contacts = node.rings[&ring].ring.book().contacts();
        assert!(!contacts.iter().any(|contact| contact.peer == stale));
        assert!(contacts.iter().any(|contact| contact.peer == other));
        assert!(!node.attempts.contains_key(&metadata.request));
    }

    fn wake_deliver(node: &mut Node, entropy: &mut dyn Entropy, send: &NetworkEnvelope) -> Effects {
        let mut metadata = send.metadata;
        metadata.request.context = node.context_for(metadata.request.context.ring).unwrap();
        metadata.origin_validation = OriginValidation::ReturnRoutable;
        metadata.reverse_path = Some(ReversePathToken(metadata.request.id.0));
        node.step(
            Input::Network(NetworkEnvelope {
                metadata,
                body: BoundedBytes::new(send.body.as_slice().to_vec(), ByteLimit(send.body.len()))
                    .unwrap(),
            }),
            node.last_clock,
            entropy,
        )
        .unwrap()
    }

    fn wake_requests(effects: &Effects) -> impl Iterator<Item = (&NetworkEnvelope, Verb)> {
        effects.iter().filter_map(|effect| {
            let Effect::Send(send) = effect else {
                return None;
            };
            airgraph_wire::decode_verb(send.body.as_slice())
                .ok()
                .map(|verb| (send.as_ref(), verb))
        })
    }

    fn b03_merge(
        node: &mut Node,
        entropy: &mut Sequence,
        key: RingKey,
        target: Peer,
    ) -> (Shelf, Verb, Effects) {
        let boxed = make_heartbeat(0, 5, entropy).unwrap();
        let shelf = Shelf::cut(4, boxed.placement().key()).unwrap();
        node.listings.insert(
            shelf_ring_key(key, shelf),
            vec![ListingEntry {
                id: target.id,
                write_depth: 5,
            }],
        );
        let context = node.context_for(key).unwrap();
        let mut pull = Pull::new(PullId(0), context, shelf, 0, node.config.levers, vec![]);
        assert!(pull.release_own_writes(false, true));
        node.pulls.insert(
            PullId(0),
            Discovery::new(Lookup::new(shelf.key(), vec![]), pull),
        );
        node.state.census.records.push(HeartbeatRecord {
            cohort: 0,
            boxed: boxed.clone(),
            received: node.current_wall(),
            released: false,
        });
        satisfy_fixture_ladder(node, key, boxed.placement());
        let effects = reconcile_fixture_placement(node, entropy);
        assert!(node.tenants[&shelf].holds_exact(&boxed));
        assert!(
            node.cascades.is_empty(),
            "the selected name exhausts the group"
        );
        // Finish the fixture's pull, independently of WAKE route and completion.
        node.pulls.clear();
        let wake = Verb::Wake {
            shelf: shelf.placement(),
            fingerprint: node.fingerprint(key, shelf).unwrap(),
        };
        (shelf, wake, effects)
    }

    fn b03_nodes(peer: Peer) -> Response {
        Response::Nodes(vec![NodeInfo {
            id: peer.id,
            pointer: peer.pointer,
        }])
    }

    fn b03_complete(
        node: &mut Node,
        entropy: &mut Sequence,
        metadata: NetworkMetadata,
        outcome: NetworkOutcome,
    ) -> Effects {
        step_completion(node, entropy, NetworkCompletion { metadata, outcome })
    }

    fn b03_expect_forward(
        node: &mut Node,
        entropy: &mut Sequence,
        direct: NetworkMetadata,
        namer: Peer,
        wake: Verb,
    ) -> NetworkMetadata {
        let effects = b03_complete(node, entropy, direct, NetworkOutcome::DirectUnreachable);
        let send = only_send(&effects);
        assert_eq!(
            send.metadata,
            NetworkMetadata {
                recipient: namer,
                ..direct
            }
        );
        assert_eq!(
            airgraph_wire::decode_verb(send.body.as_slice()).unwrap(),
            Verb::Forward {
                to: direct.recipient.pointer,
                hops_left: v0::MAX_HELPERS,
                message: Box::new(wake),
            }
        );
        NetworkMetadata {
            path: NetworkPath::Carried { carrier: namer },
            ..direct
        }
    }

    #[test]
    fn b03_cache_miss_walks_the_ring_then_dials_and_carries_the_exact_wake() {
        let (mut node, mut entropy, key) = wake_node(10);
        let seed = holder_peer(2);
        let namer = holder_peer(8);
        let target = holder_peer(9);
        let own = node.peer_for(key).unwrap();
        let context = node.context_for(key).unwrap();
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        *ring = Ring::restore(context, own, 0, vec![], 1, false);
        assert!(ring.joined(context));
        assert!(ring.registrations_scheduled(context));
        wake_contact(&mut node, key, seed);
        let (_, wake, effects) = b03_merge(&mut node, &mut entropy, key, target);
        let query = holder_query(&effects, seed, target);
        assert_eq!(query.request.context, context);
        assert_eq!(query.origin, own);
        assert_eq!(query.path, NetworkPath::Direct);
        let mut wrong = query;
        wrong.recipient.pointer.set_port(9001);
        assert!(receive_answer(&mut node, wrong, b03_nodes(target), &mut entropy).is_empty());

        let next = receive_answer(&mut node, query, b03_nodes(namer), &mut entropy);
        let second = holder_query(&next, namer, target);
        assert_eq!(second.request.context, context);
        assert_ne!(second.request, query.request);
        let found = receive_answer(&mut node, second, b03_nodes(target), &mut entropy);
        let send = only_send(&found);
        assert_eq!(send.metadata.recipient, target);
        assert!(
            !node.rings[&key]
                .ring
                .book()
                .contacts()
                .iter()
                .any(|contact| contact.peer == target),
            "the WAKE must use the exact NODES pair even when the old-wins book rejects it"
        );
        assert_eq!(send.metadata.origin, own);
        assert_eq!(send.metadata.request.context, context);
        assert_eq!(send.metadata.path, NetworkPath::Direct);
        assert_eq!(
            airgraph_wire::decode_verb(send.body.as_slice()).unwrap(),
            wake
        );
        let carried = b03_expect_forward(&mut node, &mut entropy, send.metadata, namer, wake);
        assert!(b03_complete(&mut node, &mut entropy, carried, NetworkOutcome::GaveUp).is_empty());
        assert!(node.attempts.is_empty());
        assert!(receive_answer(&mut node, second, b03_nodes(target), &mut entropy).is_empty());
    }

    #[test]
    fn b03_unexpected_carried_wake_reply_closes_before_delivery() {
        let (mut node, mut entropy, key) = wake_node(10);
        let (mut recipient, mut recipient_entropy, _) = wake_node(40);
        let target = recipient.peer_for(key).unwrap();
        let namer = holder_peer(2);
        wake_contact(&mut node, key, namer);
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        let context = ring.context();
        ring.observe_contact(
            context,
            Contact {
                peer: target,
                namer: Some(namer),
                first_hand: false,
            },
        );
        let (shelf, wake, effects) = b03_merge(&mut node, &mut entropy, key, target);
        let send = only_send(&effects);
        assert_eq!(send.metadata.request.context, context);
        assert_eq!(send.metadata.recipient, target);
        assert_eq!(
            airgraph_wire::decode_verb(send.body.as_slice()).unwrap(),
            wake
        );
        let mut held = Tenant::new(shelf, Node::ttl(), usize::MAX);
        held.begin_pull();
        recipient.tenants.insert(shelf, held);
        assert!(wake_deliver(&mut recipient, &mut recipient_entropy, send).is_empty());
        assert!(recipient.tenants.get_mut(&shelf).unwrap().finish_pull());

        let carried = b03_expect_forward(&mut node, &mut entropy, send.metadata, namer, wake);
        for (metadata, outcome) in [
            (send.metadata, NetworkOutcome::FinalDelivered),
            (carried, NetworkOutcome::IntermediateAccepted { by: namer }),
        ] {
            assert!(b03_complete(&mut node, &mut entropy, metadata, outcome).is_empty());
            assert!(node.attempts.contains_key(&carried.request));
        }
        assert!(receive_answer(&mut node, carried, Response::Accepted, &mut entropy).is_empty());
        request_end_ownership::assert_closed(&mut node, &mut entropy);
        assert!(
            b03_complete(
                &mut node,
                &mut entropy,
                carried,
                NetworkOutcome::FinalDelivered
            )
            .is_empty()
        );
        assert!(node.attempts.is_empty());
        assert!(b03_complete(&mut node, &mut entropy, carried, NetworkOutcome::GaveUp).is_empty());
    }

    #[test]
    fn b03_unreachable_direct_route_without_namer_uses_fresh_resolution() {
        let (mut node, mut entropy, key) = wake_node(10);
        let old = holder_peer(9);
        let mut target = old;
        target.pointer.set_port(9001);
        let seed = holder_peer(2);
        wake_contact(&mut node, key, seed);
        wake_contact(&mut node, key, old);
        let (_, wake, effects) = b03_merge(&mut node, &mut entropy, key, old);
        let direct = only_send(&effects).metadata;
        assert_eq!(direct.recipient, old);
        let lookup = b03_complete(
            &mut node,
            &mut entropy,
            direct,
            NetworkOutcome::DirectUnreachable,
        );
        let query = holder_query(&lookup, seed, target);
        assert_eq!(query.request.context, direct.request.context);
        let found = receive_answer(&mut node, query, b03_nodes(target), &mut entropy);
        let retry = only_send(&found);
        assert_eq!(retry.metadata.recipient, target);
        assert_eq!(retry.metadata.request, direct.request);
        assert_eq!(retry.metadata.request.context, direct.request.context);
        assert_eq!(
            airgraph_wire::decode_verb(retry.body.as_slice()).unwrap(),
            wake
        );
        assert!(
            b03_complete(
                &mut node,
                &mut entropy,
                direct,
                NetworkOutcome::DirectUnreachable
            )
            .is_empty()
        );
        assert!(
            b03_complete(
                &mut node,
                &mut entropy,
                retry.metadata,
                NetworkOutcome::FinalDelivered
            )
            .is_empty()
        );
        assert!(node.attempts.is_empty());
    }

    #[test]
    fn b03_shared_resolution_does_not_share_wake_and_reader_completion() {
        let target = holder_peer(9);
        let (mut node, mut entropy, reader, _, query) = listed_holder(target);
        // The reader fixture's 1024-byte tenant cannot hold a full Census box.
        node.config.tenant_capacity = usize::MAX;
        let context = query.request.context;
        let key = context.ring;
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        assert!(ring.joined(context));
        assert!(ring.registrations_scheduled(context));
        let reader_work = node.pulls.remove(&reader).unwrap();
        let (_, wake, merge) = b03_merge(&mut node, &mut entropy, key, target);
        assert!(
            merge.is_empty(),
            "the reader's FIND_NODE is already in flight"
        );
        node.pulls.insert(reader, reader_work);
        let found = receive_answer(&mut node, query, b03_nodes(target), &mut entropy);
        let sends: Vec<_> = wake_requests(&found).collect();
        let [
            (wake_send, wake_verb),
            (lookup, lookup_verb),
            (get_send, get_verb),
        ] = sends.as_slice()
        else {
            panic!("the one resolved contact must reach both consumers: {sends:?}");
        };
        assert_eq!(*wake_verb, wake);
        assert_eq!(
            *lookup_verb,
            Verb::FindNode {
                target: node.pulls[&reader].pull.shelf.key()
            }
        );
        assert_eq!(lookup.metadata.recipient, target);
        assert!(matches!(get_verb, Verb::Get { .. }));
        assert_eq!(wake_send.metadata.recipient, target);
        assert_eq!(get_send.metadata.recipient, target);
        assert_ne!(wake_send.metadata.request, get_send.metadata.request);
        assert!(
            b03_complete(
                &mut node,
                &mut entropy,
                wake_send.metadata,
                NetworkOutcome::FinalDelivered
            )
            .is_empty()
        );
        assert!(!node.attempts.contains_key(&wake_send.metadata.request));
        assert!(node.attempts.contains_key(&get_send.metadata.request));
        assert!(node.asks.owns(reader));
    }

    #[test]
    fn b03_retirement_or_shelf_release_cannot_send_a_resolved_wake() {
        for relinquish in [false, true] {
            let (mut node, mut entropy, key) = wake_node(10);
            let seed = holder_peer(2);
            let target = holder_peer(9);
            wake_contact(&mut node, key, seed);
            let (shelf, _, start) = b03_merge(&mut node, &mut entropy, key, target);
            let query = holder_query(&start, seed, target);
            if relinquish {
                let held = std::mem::take(&mut node.state.held);
                node.holding_index.rebuild(&node.state.held);
                node.restore_tenants();
                assert!(!node.tenants.contains_key(&shelf));
                for row in held {
                    node.hold_box(row);
                }
                node.restore_tenants();
                assert!(node.tenants.contains_key(&shelf));
            } else {
                confirm_current_pointer(&mut node, query.request.context, &mut entropy);
                let pointer = holder_peer(8).pointer;
                let changed = observed_pointer_input(query.request.context, pointer).unwrap();
                let effects = node.step(changed, node.last_clock, &mut entropy).unwrap();
                assert!(matches!(effects.as_slice(), [Effect::Persist(_)]));
                assert_ne!(node.context_for(key), Some(query.request.context));
            }
            assert!(!node.attempts.contains_key(&query.request));
            assert!(receive_answer(&mut node, query, b03_nodes(target), &mut entropy).is_empty());
        }
    }

    fn set_up_followed_shelf(node: &mut Node, key: RingKey, shelf: Shelf, peer: Peer) {
        use crate::identity::{author_fingerprint, sign_knowledge_bundle};
        use airgraph_crypto::Secret;

        let fixture = private_receive_fixture();
        let row = &fixture.writers[0];
        let epoch = fixture.clock.epoch(node.current_wall());
        // Follow a genuine stream at the exact existing test prefix, without
        // preloading a box that would change recognition or the no-merge case.
        let secret = (0..=u16::MAX)
            .map(|seed| {
                let mut bytes = [3; 32];
                bytes[..2].copy_from_slice(&seed.to_le_bytes());
                Secret::new(bytes)
            })
            .find(|secret| {
                stream_shelf(secret, &row.stream_index, epoch, shelf.depth()).unwrap() == shelf
            })
            .expect("test grant matching the fixture shelf");
        let grant = sign_knowledge_bundle(
            fixture.conv_id,
            1,
            &secret,
            fixture.clock,
            std::slice::from_ref(row),
            &Secret::new([11; 32]),
            0,
        )
        .unwrap();
        let knowledge = verify_import_bundle(
            &grant,
            author_fingerprint(&row.card.persona_pub).unwrap(),
            None,
        )
        .unwrap();
        node.kcontrol = KControl::new(shelf.depth(), node.kcontrol.minimum_depth());
        node.state.conversations.insert(
            knowledge.conv_id,
            crate::recovery::Conversation::new(knowledge, None),
        );
        wake_contact(node, key, peer);
    }

    fn follow_fixture_shelf(
        node: &mut Node,
        key: RingKey,
        shelf: Shelf,
        peer: Peer,
        entropy: &mut Sequence,
    ) -> Effects {
        set_up_followed_shelf(node, key, shelf, peer);
        let registration = node
            .schedule_pulls(key, PullScope::RejoinRegistrations, entropy)
            .unwrap();
        assert!(wake_requests(&registration).any(|(send, _)| matches!(
            &node.attempts[&send.metadata.request].purpose,
            Pending::Directory(flight) if flight.active.iter().any(|subscriber|
                matches!(subscriber.consumer, DirectoryConsumer::Registration(_)))
        )));
        registration
    }

    fn fixture_directory_query(effects: &Effects, shelf: Shelf, peer: Peer) -> &NetworkEnvelope {
        wake_requests(effects)
            .find(|(send, verb)| {
                send.metadata.recipient == peer
                    && *verb
                        == (Verb::FindNode {
                            target: shelf.key(),
                        })
            })
            .expect("the fixture has an in-flight query for this shelf")
            .0
    }

    fn fixture_reader_index(node: &Node, mut effects: Effects) -> Effects {
        // A shared observation can also finish previously started registration.
        // Keep the exact reader Send assertion separate from its jitter timers.
        effects.retain(|effect| {
            !matches!(effect,
            Effect::ArmDeadline(deadline)
                if matches!(node.deadlines.get(&deadline.token), Some(Task::Registrations(_))))
        });
        split_index_indicator(effects).1
    }

    #[test]
    fn b04_ancestor_only_wake_pulls_held_prefix_from_deeper_writer() {
        let (mut writer, mut writer_entropy, key) = wake_node(10);
        let (mut reader, mut reader_entropy, _) = wake_node(40);
        let writer_peer = writer.peer_for(key).unwrap();
        let reader_peer = reader.peer_for(key).unwrap();
        wake_contact(&mut writer, key, reader_peer);
        let boxed = (0..20)
            .map(|_| make_heartbeat(0, 5, &mut writer_entropy).unwrap())
            .find(|boxed| boxed.placement().key()[0] & 0x10 != 0)
            .expect("child has a different nonzero key from its parent");
        let child = Shelf::cut(4, boxed.placement().key()).unwrap();
        let parent = Shelf::cut(3, child.key()).unwrap();
        assert_ne!(child.key(), parent.key());
        reader
            .tenants
            .insert(parent, Tenant::new(parent, Node::ttl(), usize::MAX));
        let registration =
            follow_fixture_shelf(&mut reader, key, parent, writer_peer, &mut reader_entropy);
        let directory = &mut writer.rings.get_mut(&key).unwrap().directory;
        assert_eq!(
            directory.register_validated_sender(
                parent,
                0,
                writer_peer,
                OriginValidation::ReturnRoutable,
                boxed.placement().depth(),
                &[],
            ),
            Admission::Accepted
        );
        writer.listings.insert(
            shelf_ring_key(key, child),
            vec![ListingEntry {
                id: reader_peer.id,
                write_depth: child.depth(),
            }],
        );
        let context = writer.context_for(key).unwrap();
        let mut pull = Pull::new(PullId(0), context, child, 0, writer.config.levers, vec![]);
        assert!(pull.release_own_writes(false, true));
        writer.pulls.insert(
            PullId(0),
            Discovery::new(Lookup::new(child.key(), vec![]), pull),
        );
        writer.state.census.records.push(HeartbeatRecord {
            cohort: 0,
            boxed: boxed.clone(),
            received: writer.current_wall(),
            released: false,
        });
        satisfy_fixture_ladder(&mut writer, key, boxed.placement());
        let merge = reconcile_fixture_placement(&mut writer, &mut writer_entropy);
        assert!(writer.tenants[&child].holds_exact(&boxed));
        assert!(!writer.tenants.contains_key(&parent));
        let wake = only_send(&merge);
        let digest = writer.fingerprint(key, child).unwrap();
        assert_eq!(wake.metadata.recipient, reader_peer);
        let start = wake_deliver(&mut reader, &mut reader_entropy, wake);
        assert_eq!(
            airgraph_wire::decode_verb(wake.body.as_slice()).unwrap(),
            Verb::Wake {
                shelf: parent.placement(),
                fingerprint: digest
            },
            "ancestor WAKE must name the exact held prefix"
        );
        assert!(reader.pulls.values().map(|d| d.pull.shelf).eq([parent]));
        assert!(start.is_empty(), "WAKE attaches without another send");
        let find = fixture_directory_query(&registration, parent, writer_peer);
        assert_eq!(find.metadata.recipient, writer_peer);
        assert_eq!(
            airgraph_wire::decode_verb(find.body.as_slice()).unwrap(),
            Verb::FindNode {
                target: parent.key()
            }
        );
        let nodes = wake_deliver(&mut writer, &mut writer_entropy, find);
        let start = wake_deliver(&mut reader, &mut reader_entropy, only_send(&nodes));
        let start = fixture_reader_index(&reader, start);
        let index = only_send(&start);
        assert_eq!(index.metadata.recipient, writer_peer);
        assert_eq!(
            airgraph_wire::decode_verb(index.body.as_slice()).unwrap(),
            Verb::Index {
                shelf: parent.placement(),
                epoch: 0
            }
        );
        let listing = wake_deliver(&mut writer, &mut writer_entropy, index);
        let next = wake_deliver(&mut reader, &mut reader_entropy, only_send(&listing));
        let (_, next) = split_index_indicator(next);
        let get = only_send(&next);
        assert_eq!(get.metadata.recipient, writer_peer);
        assert!(
            matches!(airgraph_wire::decode_verb(get.body.as_slice()).unwrap(),
            Verb::Get { shelf, recognition: Recognition::Fingerprint(_) } if shelf == parent.placement())
        );
        let challenge = wake_deliver(&mut writer, &mut writer_entropy, get);
        assert!(matches!(
            Response::decode(only_send(&challenge).body.as_slice()).unwrap(),
            Response::RecognitionChallenge { .. }
        ));
        let retry = wake_deliver(&mut reader, &mut reader_entropy, only_send(&challenge));
        let retry = only_send(&retry);
        assert_eq!(retry.metadata.request, get.metadata.request);
        assert!(
            matches!(airgraph_wire::decode_verb(retry.body.as_slice()).unwrap(),
            Verb::Get { shelf, recognition: Recognition::Bloom { .. } } if shelf == parent.placement())
        );
        let data = wake_deliver(&mut writer, &mut writer_entropy, retry);
        let send = only_send(&data);
        let Response::Data(Verb::Data { shelf, boxes, .. }) =
            Response::decode(send.body.as_slice()).unwrap()
        else {
            panic!("writer did not serve exact DATA");
        };
        assert_eq!(shelf, parent.placement());
        assert_eq!(boxes, vec![boxed.bytes()]);
        let persist = wake_deliver(&mut reader, &mut reader_entropy, send);
        let receipt = persistence_receipt(persist);
        reader
            .step(receipt, reader.last_clock, &mut reader_entropy)
            .unwrap();
        assert!(reader.tenants[&parent].holds_exact(&boxed));
        assert!(!reader.tenants.contains_key(&child));
        assert!(reader.pulls.is_empty());
        assert!(wake_deliver(&mut reader, &mut reader_entropy, wake).is_empty());
        assert!(
            reader.pulls.is_empty(),
            "repeat fingerprint must not start a pull"
        );
    }

    struct WakeEntropy;

    impl Entropy for WakeEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            bytes.fill(0);
            Ok(())
        }
    }

    fn wake_merge_fixture(node: &mut Node, shelf: Shelf, serial: u8, writer: bool) -> Effects {
        let now = node.current_wall();
        let boxed = VerifiedBox::inline([serial; 32], shelf, vec![serial]);
        let added = node.merge_tenant(shelf, vec![boxed], now).new_boxes;
        node.cascade_merge(shelf, added, writer, &mut WakeEntropy)
            .unwrap()
    }

    fn wake_group(
        node: &Node,
        effects: &Effects,
        shelf: Shelf,
        fingerprint: Fingerprint,
    ) -> (Vec<NodeId>, Option<Deadline>) {
        let targets = wake_requests(effects)
            .map(|(send, verb)| {
                assert_eq!(
                    verb,
                    Verb::Wake {
                        shelf: shelf.placement(),
                        fingerprint
                    }
                );
                send.metadata.recipient.id
            })
            .collect();
        let deadlines: Vec<_> = effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::ArmDeadline(deadline)
                    if matches!(node.deadlines[&deadline.token], Task::Wake(..)) =>
                {
                    Some(*deadline)
                }
                _ => None,
            })
            .collect();
        assert!(deadlines.len() <= 1);
        (targets, deadlines.first().copied())
    }

    fn wake_tick(node: &mut Node, deadline: Deadline) -> Effects {
        let DeadlineAt::Calendar(wall) = deadline.at else {
            panic!("calendar jitter")
        };
        let clock = ClockSample {
            wall: wall.max(node.current_wall()),
            ..node.last_clock
        };
        node.step(Input::Deadline(deadline.token), clock, &mut WakeEntropy)
            .unwrap()
    }

    #[test]
    fn b04_exact_co_tenant_takes_precedence_even_when_recipient_holds_both_rungs() {
        let (mut writer, _, key) = wake_node(10);
        let (mut reader, mut reader_entropy, _) = wake_node(40);
        let recipient = reader.peer_for(key).unwrap();
        wake_contact(&mut writer, key, recipient);
        let child = Shelf::cut(4, [0xf9; 32]).unwrap();
        let parent = Shelf::cut(3, child.key()).unwrap();
        for shelf in [child, parent] {
            let mut tenant = Tenant::new(shelf, Node::ttl(), usize::MAX);
            tenant.begin_pull();
            reader.tenants.insert(shelf, tenant);
        }
        writer.listings.insert(
            shelf_ring_key(key, child),
            vec![
                ListingEntry {
                    id: recipient.id,
                    write_depth: child.depth() + 1,
                },
                ListingEntry {
                    id: recipient.id,
                    write_depth: child.depth(),
                },
            ],
        );
        let merge = wake_merge_fixture(&mut writer, child, 1, true);
        let wake = only_send(&merge);
        assert_eq!(wake.metadata.recipient, recipient);
        assert_eq!(
            airgraph_wire::decode_verb(wake.body.as_slice()).unwrap(),
            Verb::Wake {
                shelf: child.placement(),
                fingerprint: writer.fingerprint(key, child).unwrap(),
            }
        );
        assert!(wake_deliver(&mut reader, &mut reader_entropy, wake).is_empty());
        // Another prefix at the same rung must not dirty either held shelf.
        let Effect::Send(nonmatch) = writer
            .send_request(
                key,
                Route::direct(recipient),
                Verb::Wake {
                    shelf: Shelf::cut(child.depth(), [0; 32]).unwrap().placement(),
                    fingerprint: [20; 16],
                },
                Pending::Carry,
                &mut WakeEntropy,
            )
            .unwrap()
        else {
            panic!("WAKE send")
        };
        assert!(wake_deliver(&mut reader, &mut reader_entropy, &nonmatch).is_empty());
        assert!(!reader.tenants.get_mut(&parent).unwrap().finish_pull());
        let exact = reader.tenants.get_mut(&child).unwrap();
        assert!(exact.finish_pull());
        assert!(!exact.finish_pull());
        assert!(wake_deliver(&mut reader, &mut reader_entropy, wake).is_empty());
        assert!(reader.pulls.is_empty());
    }

    #[test]
    fn b04_pending_fingerprints_coalesce_to_one_exact_repeat_after_no_merge() {
        let (mut writer, mut writer_entropy, key) = wake_node(10);
        let (mut reader, mut reader_entropy, _) = wake_node(40);
        let recipient = reader.peer_for(key).unwrap();
        wake_contact(&mut writer, key, recipient);
        let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
        reader
            .tenants
            .insert(shelf, Tenant::new(shelf, Node::ttl(), usize::MAX));
        let registration = follow_fixture_shelf(
            &mut reader,
            key,
            shelf,
            writer.peer_for(key).unwrap(),
            &mut reader_entropy,
        );
        let mut signal = |fingerprint| {
            let Effect::Send(send) = writer
                .send_request(
                    key,
                    Route::direct(recipient),
                    Verb::Wake {
                        shelf: shelf.placement(),
                        fingerprint: [fingerprint; 16],
                    },
                    Pending::Carry,
                    &mut WakeEntropy,
                )
                .unwrap()
            else {
                panic!("WAKE send")
            };
            send
        };
        let original = signal(1);
        let pending = signal(2);
        let coalesced = signal(3);
        let mut start = wake_deliver(&mut reader, &mut reader_entropy, &original);
        assert!(
            start.is_empty(),
            "initial WAKE attaches without another send"
        );
        let first = reader.pulls.keys().copied().next().unwrap();
        for wake in [&pending, &pending, &coalesced] {
            assert!(wake_deliver(&mut reader, &mut reader_entropy, wake).is_empty());
            assert!(reader.pulls.keys().copied().eq([first]));
        }
        for expected_repeat in [true, false] {
            let find = if expected_repeat {
                fixture_directory_query(&registration, shelf, writer.peer_for(key).unwrap())
            } else {
                only_send(&start)
            };
            assert_eq!(
                airgraph_wire::decode_verb(find.body.as_slice()).unwrap(),
                Verb::FindNode {
                    target: shelf.key()
                }
            );
            let nodes = wake_deliver(&mut writer, &mut writer_entropy, find);
            let next = wake_deliver(&mut reader, &mut reader_entropy, only_send(&nodes));
            let next = fixture_reader_index(&reader, next);
            let index = only_send(&next);
            assert_eq!(
                airgraph_wire::decode_verb(index.body.as_slice()).unwrap(),
                Verb::Index {
                    shelf: shelf.placement(),
                    epoch: 0
                }
            );
            let empty = wake_deliver(&mut writer, &mut writer_entropy, index);
            assert_eq!(
                Response::decode(only_send(&empty).body.as_slice()).unwrap(),
                Response::Listing {
                    entries: vec![],
                    holder: None,
                }
            );
            let (_, next) = split_index_indicator(wake_deliver(
                &mut reader,
                &mut reader_entropy,
                only_send(&empty),
            ));
            start = next;
            assert!(!reader.pulls.contains_key(&first));
            assert_eq!(reader.pulls.len(), usize::from(expected_repeat));
        }
        assert!(start.is_empty());
        assert!(reader.tenants[&shelf].is_empty());
        for wake in [&original, &pending, &coalesced] {
            assert!(wake_deliver(&mut reader, &mut reader_entropy, wake).is_empty());
        }
    }

    fn b06_hold(node: &mut Node, shelf: Shelf, serial: u8) -> NodeId {
        let id = [serial; 32];
        let loaded = VerifiedBox::inline(id, shelf, vec![serial]);
        assert_eq!(
            node.merge_tenant(shelf, vec![loaded], node.current_wall())
                .new_boxes,
            1
        );
        id
    }

    fn b06_other_shelves(shelf: Shelf) -> [Shelf; 2] {
        [0x40, 0x80].map(|bit| {
            let mut different = shelf.key();
            different[0] ^= bit;
            Shelf::cut(shelf.depth(), different).unwrap()
        })
    }

    fn b06_registration_retry(node: &mut Node, key: RingKey, shelf: Shelf, peer: Peer) {
        let context = node.context_for(key).unwrap();
        let seats = seat_members(&shelf.key(), &[peer], v0::N_IDX);
        node.registrations
            .refresh_seats(context, 0, shelf, shelf.depth() + 1, peer.id, &seats);
        assert_eq!(node.registrations.eligible(context, None).len(), 1);
    }

    fn b06_send_wake(
        writer: &mut Node,
        key: RingKey,
        recipient: Peer,
        shelf: Shelf,
        serial: u8,
    ) -> Box<NetworkEnvelope> {
        let Effect::Send(send) = writer
            .send_request(
                key,
                Route::direct(recipient),
                Verb::Wake {
                    shelf: shelf.placement(),
                    fingerprint: [serial; 16],
                },
                Pending::Carry,
                &mut WakeEntropy,
            )
            .unwrap()
        else {
            panic!("WAKE send");
        };
        send
    }

    fn b06_assert_one_pull(
        reader: &Node,
        effects: &Effects,
        key: RingKey,
        shelf: Shelf,
        allocated: u64,
    ) {
        let lookups: Vec<_> = wake_requests(effects)
            .filter_map(|(_, verb)| match verb {
                Verb::FindNode { target } => Some(target),
                _ => None,
            })
            .collect();
        let registrations = wake_requests(effects)
            .filter(|(_, verb)| matches!(verb, Verb::Register { .. }))
            .count();
        let mut pulls: Vec<_> = reader
            .pulls
            .values()
            .map(|discovery| (discovery.pull.context, discovery.pull.shelf))
            .collect();
        pulls.sort_by_key(|(_, shelf)| *shelf);
        assert_eq!(
            (reader.next_pull, pulls, lookups, registrations),
            (
                allocated,
                vec![(reader.context_for(key).unwrap(), shelf)],
                vec![shelf.key()],
                0
            ),
            "WAKE must create only its exact shelf pull and send no registration",
        );
        assert_eq!(
            reader
                .registrations
                .eligible(reader.context_for(key).unwrap(), None)
                .len(),
            1
        );
    }

    #[test]
    fn b06_wake_starts_only_the_named_held_shelf_without_registration() {
        let (mut writer, _, key) = wake_node(10);
        let (mut reader, mut entropy, _) = wake_node(40);
        let peer = writer.peer_for(key).unwrap();
        let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
        let [other, third] = b06_other_shelves(shelf);
        b06_hold(&mut reader, shelf, 1);
        b06_hold(&mut reader, other, 2);
        b06_hold(&mut reader, third, 3);
        b06_registration_retry(&mut reader, key, other, peer);
        let wake = b06_send_wake(&mut writer, key, reader.peer_for(key).unwrap(), shelf, 1);
        let next = reader.next_pull;
        let effects = wake_deliver(&mut reader, &mut entropy, &wake);
        b06_assert_one_pull(&reader, &effects, key, shelf, next + 1);
    }

    fn b06_coalesced_wake(merge: bool) {
        let (mut writer, mut writer_entropy, key) = wake_node(10);
        let (mut reader, mut entropy, _) = wake_node(40);
        let peer = writer.peer_for(key).unwrap();
        let recipient = reader.peer_for(key).unwrap();
        let boxed = make_heartbeat(0, 5, &mut writer_entropy).unwrap();
        let shelf = Shelf::cut(3, boxed.placement().key()).unwrap();
        let [other, third] = b06_other_shelves(shelf);
        let kept = b06_hold(&mut reader, shelf, 1);
        let original = b06_send_wake(&mut writer, key, recipient, shelf, 1);
        let effects = wake_deliver(&mut reader, &mut entropy, &original);
        let first = *reader.pulls.keys().next().unwrap();
        let allocated = reader.next_pull;
        let find = wake_requests(&effects)
            .find_map(|(send, verb)| {
                (verb
                    == Verb::FindNode {
                        target: shelf.key(),
                    })
                .then_some(send.metadata)
            })
            .expect("first exact lookup");
        let index = receive_answer(&mut reader, find, Response::Nodes(vec![]), &mut entropy);
        let index = wake_requests(&index)
            .find_map(|(send, verb)| {
                (verb
                    == Verb::Index {
                        shelf: shelf.placement(),
                        epoch: 0,
                    })
                .then_some(send.metadata)
            })
            .expect("first exact index request");
        let get = receive_answer(
            &mut reader,
            index,
            Response::Listing {
                entries: vec![],
                holder: Some(peer.id),
            },
            &mut entropy,
        );
        let get = wake_requests(&get)
            .find_map(|(send, verb)| {
                matches!(verb, Verb::Get { shelf: target, .. } if target == shelf.placement())
                    .then_some(send.metadata)
            })
            .expect("first exact get request");

        // Make the other shelves and retry eligible only after the first pull
        // starts, so this test can expose the repeat bug on its own.
        b06_hold(&mut reader, other, 2);
        b06_hold(&mut reader, third, 3);
        b06_registration_retry(&mut reader, key, other, peer);
        for serial in [2, 3, 3] {
            let pending = b06_send_wake(&mut writer, key, recipient, shelf, serial);
            assert!(wake_deliver(&mut reader, &mut entropy, &pending).is_empty());
            assert!(reader.pulls.keys().copied().eq([first]));
            assert_eq!(reader.next_pull, allocated);
        }

        let ids = std::iter::once(kept).chain(merge.then_some(boxed.id()));
        let snapshot =
            fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(ids)).unwrap());
        let effects = receive_answer(
            &mut reader,
            get,
            Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot,
                boxes: if merge {
                    vec![boxed.bytes().to_vec()]
                } else {
                    vec![]
                },
            }),
            &mut entropy,
        );
        let effects = if merge {
            let receipt = persistence_receipt(effects);
            reader
                .step(receipt, reader.last_clock, &mut entropy)
                .unwrap()
        } else {
            effects
        };
        assert_eq!(reader.tenants[&shelf].contains_id(&boxed.id()), merge);
        assert!(!reader.pulls.contains_key(&first));
        b06_assert_one_pull(&reader, &effects, key, shelf, allocated + 1);
    }

    #[test]
    fn b06_coalesced_wake_repeats_the_same_shelf_without_merge() {
        b06_coalesced_wake(false);
    }

    #[test]
    fn b06_coalesced_wake_repeats_the_same_shelf_with_merge() {
        b06_coalesced_wake(true);
    }

    #[test]
    fn b07_overlapping_actual_merges_keep_one_owned_group_and_promote_writer() {
        let (mut node, _, key) = wake_node(10);
        let shelf = Shelf::cut(4, [0xab; 32]).unwrap();
        let held = shelf_ring_key(key, shelf);
        let peers: Vec<_> = (30..38).map(holder_peer).collect();
        for peer in &peers {
            wake_contact(&mut node, key, *peer);
        }
        let listed = |peer: &Peer| ListingEntry {
            id: peer.id,
            write_depth: 5,
        };
        node.listings
            .insert(held, peers[..7].iter().map(listed).collect());
        let first = wake_merge_fixture(&mut node, shelf, 1, false);
        let first_hint = node.fingerprint(key, shelf).unwrap();
        let (targets, timer) = wake_group(&node, &first, shelf, first_hint);
        let [immediate]: [NodeId; 1] = targets.try_into().unwrap();
        let timer = timer.expect("one live delayed group");
        let jitter = Duration::from_secs(v0::WAKE_JITTER_MIN_SECS);
        assert_eq!(
            timer.at,
            DeadlineAt::Calendar(WallTime(node.current_wall().0 + jitter))
        );
        assert_eq!(
            timer.token.scope,
            DeadlineScope::Ring(node.context_for(key).unwrap())
        );

        // Only a new listing member is visible in the next merge. The
        // existing group's unsent names must not be replaced or forgotten.
        node.listings.insert(held, vec![listed(&peers[7])]);
        assert!(
            wake_merge_fixture(&mut node, shelf, 2, true).is_empty(),
            "active merge must not send a second immediate group or replace its deadline"
        );
        let hint = node.fingerprint(key, shelf).unwrap();
        assert_ne!(hint, first_hint);
        assert!(
            wake_merge_fixture(&mut node, shelf, 2, true).is_empty(),
            "duplicate did not merge"
        );
        let mut seen = BTreeSet::from([immediate]);
        let mut current = timer;
        for count in [3, 3, 1] {
            let effects = wake_tick(&mut node, current);
            let (targets, next) = wake_group(&node, &effects, shelf, hint);
            assert_eq!(targets.len(), count);
            assert!(
                targets.into_iter().all(|id| seen.insert(id)),
                "one send per selected ID"
            );
            assert!(
                wake_tick(&mut node, current).is_empty(),
                "duplicate deadline does not drain the next group"
            );
            if count == 1 {
                assert!(next.is_none());
            } else {
                let next = next.expect("promoted writer continues after its own jitter");
                assert_ne!(next.token, current.token);
                assert_eq!(
                    next.at,
                    DeadlineAt::Calendar(WallTime(node.current_wall().0 + jitter))
                );
                current = next;
            }
        }
        assert_eq!(seen, peers.iter().map(|peer| peer.id).collect());
        node.listings
            .insert(held, peers.iter().map(listed).collect());
        let fresh = wake_merge_fixture(&mut node, shelf, 3, false);
        let fresh_hint = node.fingerprint(key, shelf).unwrap();
        let (targets, next) = wake_group(&node, &fresh, shelf, fresh_hint);
        assert_eq!(targets.len(), 1);
        let next = next.unwrap();
        assert!(
            wake_tick(&mut node, timer).is_empty(),
            "completed timer cannot drain a new cascade"
        );
        // A task naming the same live ring and shelf is insufficient
        // even if it reaches dispatch with another registered token.
        node.deadlines.insert(timer.token, Task::Wake(key, shelf));
        assert!(
            wake_tick(&mut node, timer).is_empty(),
            "task must belong to the current group"
        );
        let effects = wake_tick(&mut node, next);
        let (targets, remaining) = wake_group(&node, &effects, shelf, fresh_hint);
        assert_eq!(targets.len(), 3);
        assert!(
            remaining.is_none(),
            "non-writer stops after its only delayed group"
        );
    }

    #[test]
    fn b07_retired_ring_and_relinquished_shelf_drop_their_owned_groups() {
        for relinquish in [false, true] {
            let (mut node, _, key) = wake_node(10);
            let shelf = Shelf::cut(4, [0xab; 32]).unwrap();
            let held = shelf_ring_key(key, shelf);
            let peers: Vec<_> = (30..32).map(holder_peer).collect();
            for peer in &peers {
                wake_contact(&mut node, key, *peer);
            }
            node.listings.insert(
                held,
                peers
                    .iter()
                    .map(|peer| ListingEntry {
                        id: peer.id,
                        write_depth: 5,
                    })
                    .collect(),
            );
            let first = wake_merge_fixture(&mut node, shelf, 1, true);
            let hint = node.fingerprint(key, shelf).unwrap();
            let (targets, deadline) = wake_group(&node, &first, shelf, hint);
            assert_eq!(targets.len(), 1);
            let deadline = deadline.expect("one waiting target");
            if relinquish {
                // The rebuilt held set no longer contains this fixture shelf.
                node.restore_tenants();
                assert!(!node.tenants.contains_key(&shelf));
            } else {
                let context = node.context_for(key).unwrap();
                confirm_current_pointer(&mut node, context, &mut WakeEntropy);
                let pointer = holder_peer(11).pointer;
                let effects = node
                    .step(
                        observed_pointer_input(context, pointer).unwrap(),
                        node.last_clock,
                        &mut WakeEntropy,
                    )
                    .unwrap();
                let durable = persistence_receipt(effects);
                node.step(durable, node.last_clock, &mut WakeEntropy)
                    .unwrap();
                assert_ne!(node.context_for(key), Some(context));
            }
            assert!(!node.cascades.contains_key(&held));
            assert!(!node.deadlines.contains_key(&deadline.token));
            assert!(wake_tick(&mut node, deadline).is_empty());
        }
    }

    #[test]
    fn stale_reader_waiter_unchanged_fingerprint_control() {
        exercise_stale_reader_waiter(false);
    }

    #[test]
    fn stale_reader_waiter_must_not_strand_a_finished_holder() {
        exercise_stale_reader_waiter(true);
    }

    fn exercise_stale_reader_waiter(fingerprint_changes: bool) {
        let (mut node, mut entropy, id, shelf) = pull_input();
        let ring = node.config.rings[0].key;
        let context = node.context_for(ring).unwrap();
        let peer = holder_peer(9);
        node.rings.get_mut(&ring).unwrap().ring.observe_contact(
            context,
            Contact {
                peer,
                namer: None,
                first_hand: true,
            },
        );
        let levers = ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        };
        let mut pull = Pull::new(id, context, shelf, 0, levers, vec![peer.id]);
        pull.discover_members(&[peer.id], true);
        node.pulls.get_mut(&id).unwrap().pull = pull;
        let before = node.fingerprint(ring, shelf).unwrap();
        let asks = node.pulls[&id].pull.resume_pull(before);
        assert!(matches!(
            asks.as_slice(),
            [
                Ask {
                    kind: AskKind::Index { .. },
                    ..
                },
                Ask {
                    kind: AskKind::Get { .. },
                    ..
                }
            ]
        ));
        let mut sends = Vec::new();
        for ask in asks {
            node.schedule_ask(id, ask, &mut entropy, &mut sends)
                .unwrap();
        }
        let index = only_send(&sends).metadata.request;
        assert_eq!(node.asks.waiter_count(id), 1);
        if fingerprint_changes {
            node.merge_tenant(
                shelf,
                vec![VerifiedBox::inline([91; 32], shelf, vec![1])],
                node.current_wall(),
            );
        }
        let current = node.fingerprint(ring, shelf).unwrap();
        assert_eq!(current != before, fingerprint_changes);
        let asks = node.pulls[&id].pull.resume_pull(current);
        let [get] = asks.as_slice() else {
            panic!("expected another scheduling pass for the same GET intent");
        };
        assert_eq!(get.remote, peer.id);
        let mut blocked = Vec::new();
        node.schedule_ask(id, *get, &mut entropy, &mut blocked)
            .unwrap();
        assert!(blocked.is_empty());
        let queued = node.asks.waiter_count(id);

        // Model semantic replies at the ownership handoff without transport.
        assert!(node.attempts.remove(&index).is_some());
        assert_eq!(node.asks.close(index), vec![id]);
        let first = node.resume_waiters(false, &mut entropy).unwrap();
        let first = only_send(&first);
        let first_token = first.metadata.request;
        assert!(matches!(
            airgraph_wire::schema::decode_verb(first.body.as_slice()).unwrap(),
            Verb::Get { recognition: Recognition::Fingerprint(fp), .. } if fp == current
        ));
        assert!(node.attempts.remove(&first_token).is_some());
        assert_eq!(node.asks.close(first_token), vec![id]);
        let pull = &mut node.pulls.get_mut(&id).unwrap().pull;
        assert!(pull.observe_data(peer.id, false, false, true, current));
        assert_eq!(pull.holder_membership(peer.id), (false, false, true));

        let second = node.resume_waiters(false, &mut entropy).unwrap();
        if !second.is_empty() {
            let second = only_send(&second).metadata.request;
            assert_ne!(second, first_token);
            assert!(node.attempts.remove(&second).is_some());
            assert_eq!(node.asks.close(second), vec![id]);
            // A stale second GET receives admitted, unequal, nonempty DATA.
            node.pulls
                .get_mut(&id)
                .unwrap()
                .pull
                .observe_data(peer.id, true, false, true, current);
        }
        let pull = &mut node.pulls.get_mut(&id).unwrap().pull;
        let residual = pull.holder_membership(peer.id);
        let schedulable = pull.resume_pull(current).len();
        assert!(!node.asks.owns(id));
        assert!(node.attempts.is_empty());
        let retired = pull.finish_if_terminal(&node.asks);
        assert!(
            retired,
            "settled pull suppresses cadence: queued={queued}, stale sends={}, \
             holders/in-flight/finished={residual:?}, schedulable={schedulable}",
            second.len(),
        );
        assert_eq!(queued, 1);
        assert!(second.is_empty());
    }

    #[test]
    fn stale_reader_waiter_is_discarded_if_pull_no_longer_needs_holder() {
        let (mut node, mut entropy, id, _) = pull_input();
        let context = node.pulls[&id].pull.context;
        let remote = node.peer_for(context.ring).unwrap().id;
        let pull = &mut node.pulls.get_mut(&id).unwrap().pull;
        pull.discover_members(&[remote], true);
        let mut sends = Vec::new();
        let index = pull.resume_pull([0; 16])[0];
        node.schedule_ask(id, index, &mut entropy, &mut sends)
            .unwrap();
        let index_token = only_send(&sends).metadata.request;
        let get = node.pulls[&id].pull.resume_pull([0; 16])[0];
        node.schedule_ask(id, get, &mut entropy, &mut Vec::new())
            .unwrap();
        assert_eq!(node.asks.waiter_count(id), 1);

        node.pulls
            .get_mut(&id)
            .unwrap()
            .pull
            .observe_data(remote, false, false, true, [0; 16]);
        node.close_failed_reader(index_token);
        assert!(node.resume_waiters(false, &mut entropy).unwrap().is_empty());
        assert!(!node.asks.owns(id));
        assert!(
            node.pulls
                .get_mut(&id)
                .unwrap()
                .pull
                .finish_if_terminal(&node.asks)
        );
    }

    #[test]
    fn stale_reader_waiter_copy_uses_empty_recognition_only_for_unstarted_check() {
        for already_started in [false, true] {
            let (mut node, mut entropy, id, shelf) = pull_input();
            let context = node.pulls[&id].pull.context;
            let member = node.peer_for(context.ring).unwrap();
            let consumer = PullId(1);
            let placement = Shelf::cut(shelf.depth() + 1, shelf.key()).unwrap();
            let boxed = VerifiedBox::inline([91; 32], placement, vec![1]);
            let copy = CopyKey {
                context,
                blob: boxed.id(),
                primary: None,
            };
            node.copy_consumers.insert(consumer, copy);
            node.copy_work.insert(
                copy,
                CopyWork {
                    consumer,
                    epoch: node.rings[&context.ring].ring.epoch(),
                    original: [8; 32],
                    boxed,
                    lookups: BTreeMap::new(),
                    checks: vec![CopyCheck {
                        shelf,
                        member,
                        blob_id: copy.blob,
                    }],
                    started: HashSet::new(),
                },
            );
            node.merge_tenant(
                shelf,
                vec![VerifiedBox::inline([92; 32], shelf, vec![1])],
                node.current_wall(),
            );
            let empty = empty_fingerprint().unwrap();
            assert_ne!(node.fingerprint(context.ring, shelf).unwrap(), empty);
            let index = Ask {
                context,
                shelf,
                remote: member.id,
                kind: AskKind::Index { epoch: 0 },
            };
            let mut sends = Vec::new();
            node.schedule_ask(id, index, &mut entropy, &mut sends)
                .unwrap();
            node.schedule_ask(
                consumer,
                Ask {
                    kind: AskKind::Get { fingerprint: empty },
                    ..index
                },
                &mut entropy,
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(node.asks.waiter_count(consumer), 1);

            if already_started {
                node.copy_work
                    .get_mut(&copy)
                    .unwrap()
                    .started
                    .insert((shelf, member.id));
            }
            node.close_failed_reader(only_send(&sends).metadata.request);
            let resumed = node.resume_waiters(false, &mut entropy).unwrap();
            if already_started {
                assert!(resumed.is_empty());
                assert!(!node.asks.owns(consumer));
            } else {
                let request = only_send(&resumed);
                assert!(matches!(
                    airgraph_wire::schema::decode_verb(request.body.as_slice()).unwrap(),
                    Verb::Get { recognition: Recognition::Fingerprint(fp), .. } if fp == empty
                ));
                assert_eq!(
                    node.asks.consumers(request.metadata.request),
                    vec![consumer]
                );
                assert!(node.copy_work[&copy].started.contains(&(shelf, member.id)));
            }
        }
    }

    #[test]
    fn joining_ring_closes_validated_requests_without_serving_state() {
        let (mut node, mut entropy, _, shelf) = pull_input();
        let ring = node.config.rings[0].key;
        let recipient = node.peer_for(ring).unwrap();
        let context = node.context_for(ring).unwrap();
        node.online = true;
        assert_eq!(node.rings[&ring].ring.phase(), RingPhase::Joining);
        let origin = holder_peer(44);
        for (serial, verb) in [
            Verb::Get {
                shelf: shelf.placement(),
                recognition: Recognition::Fingerprint([0; 16]),
            },
            Verb::Index {
                shelf: shelf.placement(),
                epoch: 0,
            },
            Verb::Wake {
                shelf: shelf.placement(),
                fingerprint: [0; 16],
            },
        ]
        .into_iter()
        .enumerate()
        {
            let request = RequestToken {
                context,
                id: RequestId([serial as u8; 32]),
            };
            let bytes = verb.encode().unwrap();
            let limit = ByteLimit(bytes.len());
            let effects = node
                .network_input(
                    NetworkEnvelope {
                        metadata: NetworkMetadata {
                            request,
                            origin,
                            recipient,
                            path: NetworkPath::Direct,
                            origin_validation: OriginValidation::ReturnRoutable,
                            reverse_path: Some(ReversePathToken([1; 32])),
                        },
                        body: BoundedBytes::new(bytes, limit).unwrap(),
                    },
                    None,
                    &mut entropy,
                    &mut |_| None,
                )
                .unwrap();
            if serial == 2 {
                assert!(effects.is_empty());
            } else {
                let response = only_send(&effects);
                assert_eq!(response.metadata.request, request);
                assert_eq!(response.metadata.recipient, origin);
                assert_eq!(
                    Response::decode(response.body.as_slice()).unwrap(),
                    Response::Refused { closer: vec![] }
                );
            }
        }
    }

    mod p3_ask_token {
        use super::*;

        #[derive(Default)]
        struct Draws {
            lengths: Vec<usize>,
            fail: Option<usize>,
        }

        impl Entropy for Draws {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                self.lengths.push(bytes.len());
                bytes.fill(u8::try_from(self.lengths.len()).unwrap());
                if self.fail == Some(bytes.len()) {
                    return Err(EntropyError::Unavailable);
                }
                Ok(())
            }
        }

        fn fixture(budget: usize) -> (Node, GenerationContext, Shelf, [Peer; 3]) {
            let (mut node, _, _, shelf) = pull_input();
            let ring = node.config.rings[0].key;
            let context = node.context_for(ring).unwrap();
            let peers = [9, 10, 11].map(holder_peer);
            for peer in peers {
                node.rings.get_mut(&ring).unwrap().ring.observe_contact(
                    context,
                    Contact {
                        peer,
                        namer: None,
                        first_hand: true,
                    },
                );
            }
            node.asks = AskPool::new(budget);
            (node, context, shelf, peers)
        }

        fn add_pull(node: &mut Node, id: PullId, ask: Ask, peers: &[Peer]) {
            let remotes: Vec<_> = peers.iter().map(|peer| peer.id).collect();
            let mut pull = Pull::new(
                id,
                ask.context,
                ask.shelf,
                0,
                ReaderLevers {
                    ask_while_discovering: true,
                    withhold: false,
                },
                remotes.clone(),
            );
            pull.discover_members(&remotes, true);
            node.pulls.insert(
                id,
                Discovery::new(Lookup::new(ask.shelf.key(), vec![]), pull),
            );
        }

        fn token(context: GenerationContext, fill: u8, serial: u64) -> RequestToken {
            let mut bytes = [fill; 32];
            bytes[24..].copy_from_slice(&serial.to_be_bytes());
            RequestToken {
                context,
                id: RequestId(bytes),
            }
        }

        fn release(node: &mut Node, token: RequestToken) {
            assert!(node.attempts.remove(&token).is_some());
            node.close_failed_reader(token);
        }

        #[test]
        fn started_shared_busy_and_full_keep_fifo_and_current_recognition() {
            let (mut node, context, shelf, [a, b, c]) = fixture(2);
            let mut entropy = Draws::default();
            let serial = node.next_request;
            let current = node.fingerprint(context.ring, shelf).unwrap();
            let [index_a, index_b, index_c] = [a, b, c].map(|peer| Ask {
                context,
                remote: peer.id,
                shelf,
                kind: AskKind::Index { epoch: 0 },
            });
            let mut owners = Vec::new();
            for (i, (peer, ask)) in [(a, index_a), (b, index_b)].into_iter().enumerate() {
                let consumer = PullId(i as u64);
                add_pull(&mut node, consumer, ask, &[peer]);
                let mut effects = Vec::new();
                node.schedule_ask(consumer, ask, &mut entropy, &mut effects)
                    .unwrap();
                let send = only_send(&effects);
                assert_eq!(send.metadata.recipient, peer);
                assert_eq!(
                    send.metadata.request,
                    token(context, i as u8 + 1, serial + i as u64)
                );
                owners.push(send.metadata.request);
            }
            let mut effects = Vec::new();
            let shared = PullId(2);
            add_pull(&mut node, shared, index_a, &[a]);
            node.schedule_ask(shared, index_a, &mut entropy, &mut effects)
                .unwrap();
            assert!(effects.is_empty());
            assert_eq!(
                (node.next_request, entropy.lengths.as_slice()),
                (serial + 2, &[32, 32][..])
            );
            assert_eq!(
                node.asks
                    .consumers(owners[0])
                    .into_iter()
                    .collect::<HashSet<_>>(),
                HashSet::from([PullId(0), shared])
            );

            let mut checkpoints = Vec::new();
            // Queue B first, then A. Freeing A first must not reorder the sends.
            for (id, peer, index) in [(PullId(3), b, index_b), (PullId(4), a, index_a)] {
                let get = Ask {
                    kind: AskKind::Get {
                        fingerprint: current,
                    },
                    ..index
                };
                add_pull(&mut node, id, get, &[peer]);
                node.schedule_ask(id, get, &mut entropy, &mut effects)
                    .unwrap();
                assert_eq!(node.asks.waiter_count(id), 1);
                checkpoints.push((node.next_request - serial, entropy.lengths.len()));
            }
            let full = PullId(5);
            add_pull(&mut node, full, index_c, &[c]);
            node.schedule_ask(full, index_c, &mut entropy, &mut effects)
                .unwrap();
            assert!(effects.is_empty());
            assert!(!node.asks.owns(full));
            assert_eq!(node.asks.foreground(), 2);
            assert_eq!(node.asks.remote_owner(index_a), Some(owners[0]));
            assert_eq!(node.asks.remote_owner(index_b), Some(owners[1]));
            checkpoints.push((node.next_request - serial, entropy.lengths.len()));
            assert_eq!(
                checkpoints,
                [(2, 2); 3],
                "busy B, busy A, then full budget: (serial, entropy draws)"
            );

            node.merge_tenant(
                shelf,
                vec![VerifiedBox::inline([91; 32], shelf, vec![1])],
                node.current_wall(),
            );
            let updated = node.fingerprint(context.ring, shelf).unwrap();
            assert_ne!(updated, current);
            for owner in owners {
                release(&mut node, owner);
            }
            let effects = node.resume_waiters(false, &mut entropy).unwrap();
            let [Effect::Send(first), Effect::Send(second)] = effects.as_slice() else {
                panic!("expected only two FIFO GET sends: {effects:?}");
            };
            for (i, (send, peer, id)) in [(first, b, PullId(3)), (second, a, PullId(4))]
                .into_iter()
                .enumerate()
            {
                let expected = token(context, i as u8 + 3, serial + i as u64 + 2);
                assert_eq!(send.metadata.recipient, peer);
                assert_eq!(send.metadata.request, expected);
                assert_eq!(node.asks.consumers(expected), vec![id]);
                assert_eq!(node.asks.waiter_count(id), 0);
                assert_eq!(
                    airgraph_wire::schema::decode_verb(send.body.as_slice()).unwrap(),
                    Verb::Get {
                        shelf: shelf.placement(),
                        recognition: Recognition::Fingerprint(updated),
                    }
                );
            }
            assert_eq!(node.next_request, serial + 4);
            assert_eq!(entropy.lengths, [32; 4]);
        }

        #[test]
        fn allocation_and_pause_failures_leave_owners_and_waiter_in_place() {
            let (mut node, context, shelf, peers) = fixture(3);
            let [a, b, c] = peers;
            let [first, second, third] = peers.map(|peer| Ask {
                context,
                remote: peer.id,
                shelf,
                kind: AskKind::Index { epoch: 0 },
            });
            let mut setup = Draws::default();
            let owner = PullId(0);
            let shared = PullId(1);
            let blocker = PullId(2);
            add_pull(&mut node, owner, first, &peers);
            add_pull(&mut node, shared, first, &peers);
            add_pull(&mut node, blocker, third, &[c]);
            let mut effects = Vec::new();
            for ask in [first, second] {
                node.schedule_ask(owner, ask, &mut setup, &mut effects)
                    .unwrap();
                node.schedule_ask(shared, ask, &mut setup, &mut effects)
                    .unwrap();
            }
            let [Effect::Send(send_a), Effect::Send(send_b)] = effects.as_slice() else {
                panic!("expected the first two INDEX sends: {effects:?}");
            };
            assert_eq!(send_a.metadata.recipient, a);
            assert_eq!(send_b.metadata.recipient, b);
            let existing = [send_a.metadata.request, send_b.metadata.request];
            let conflict = Ask {
                kind: AskKind::Index { epoch: 1 },
                ..third
            };
            effects.clear();
            node.schedule_ask(blocker, conflict, &mut setup, &mut effects)
                .unwrap();
            let blocking = only_send(&effects).metadata.request;
            effects.clear();
            node.schedule_ask(owner, third, &mut setup, &mut effects)
                .unwrap();
            assert!(effects.is_empty());
            assert_eq!(node.asks.waiter_count(owner), 1);
            release(&mut node, blocking);

            for (failure, draws, spent) in [(32, &[32][..], 0), (8, &[32, 8][..], 1)] {
                let serial = node.next_request;
                let mut entropy = Draws {
                    fail: Some(failure),
                    ..Draws::default()
                };
                assert!(matches!(
                    node.resume_waiters(false, &mut entropy),
                    Err(StepError::Entropy(EntropyError::Unavailable))
                ));
                assert_eq!(entropy.lengths, draws);
                assert_eq!(node.next_request, serial + spent);
                assert_eq!(node.asks.waiter_count(owner), 1);
                assert_eq!(node.asks.remote_owner(first), Some(existing[0]));
                assert_eq!(node.asks.remote_owner(second), Some(existing[1]));
                assert_eq!(node.asks.remote_owner(third), None);
                assert_eq!(node.attempts.len(), 2);
                assert!(node.pulls[&owner].pull.index_pause().is_none());
            }

            let serial = node.next_request;
            let mut entropy = Draws::default();
            let effects = node.resume_waiters(false, &mut entropy).unwrap();
            let [Effect::Send(send), Effect::ArmDeadline(pause)] = effects.as_slice() else {
                panic!("INDEX send must precede its pause: {effects:?}");
            };
            assert_eq!(send.metadata.recipient, c);
            assert_eq!(send.metadata.request, token(context, 1, serial));
            assert_eq!(node.pulls[&owner].pull.index_pause(), Some(*pause));
            assert_eq!(node.asks.waiter_count(owner), 0);
            assert_eq!(entropy.lengths, [32, 8]);
            assert_eq!(node.next_request, serial + 1);

            let mut shared_effects = Vec::new();
            node.schedule_ask(shared, third, &mut entropy, &mut shared_effects)
                .unwrap();
            let [Effect::ArmDeadline(pause)] = shared_effects.as_slice() else {
                panic!("share must arm its own pause without sending: {shared_effects:?}");
            };
            assert_eq!(node.pulls[&shared].pull.index_pause(), Some(*pause));
            assert_eq!(
                node.asks
                    .consumers(send.metadata.request)
                    .into_iter()
                    .collect::<HashSet<_>>(),
                HashSet::from([owner, shared])
            );
            assert_eq!(entropy.lengths, [32, 8, 8]);
            assert_eq!(node.next_request, serial + 1);
        }
    }

    #[test]
    fn request_path_core_waits_for_actual_owner_and_preserves_entropy() {
        let run = |trace| {
            let (mut node, mut entropy, pull, shelf) = pull_input();
            let ring = node.config.rings[0].key;
            let context = node.context_for(ring).unwrap();
            let remote = node.peer_for(ring).unwrap().id;
            if trace {
                node.enable_request_observations();
            }
            let ask = Ask {
                context,
                remote,
                shelf,
                kind: AskKind::Index { epoch: 0 },
            };
            let mut effects = vec![];
            node.schedule_ask(pull, ask, &mut entropy, &mut effects)
                .unwrap();
            let first = only_send(&effects).metadata.request;
            node.schedule_ask(PullId(1), ask, &mut entropy, &mut effects)
                .unwrap();
            let conflict = Ask {
                kind: AskKind::Get {
                    fingerprint: [0x99; 16],
                },
                ..ask
            };
            let waiter = PullId(2);
            node.pulls.insert(
                waiter,
                Discovery::new(
                    Lookup::new(shelf.key(), vec![]),
                    Pull::new(
                        waiter,
                        context,
                        shelf,
                        0,
                        ReaderLevers {
                            ask_while_discovering: true,
                            withhold: false,
                        },
                        vec![remote],
                    ),
                ),
            );
            node.schedule_ask(waiter, conflict, &mut entropy, &mut effects)
                .unwrap();
            let before = node.take_observations();
            node.schedule_ask(waiter, conflict, &mut entropy, &mut effects)
                .unwrap();
            assert!(
                node.take_observations().is_empty(),
                "unchanged wait must not flood"
            );
            node.close_failed_reader(first);
            let next = node.resume_waiters(false, &mut entropy).unwrap();
            let second = only_send(&next).metadata.request;
            let rows = before
                .into_iter()
                .chain(node.take_observations())
                .filter_map(|fact| match fact {
                    PolicyObservation::AskPath(fact) => Some((fact.pull, fact.decision)),
                    _ => None,
                })
                .collect::<Vec<_>>();
            if trace {
                let decisions = |pull| {
                    rows.iter()
                        .filter(|(owner, _)| *owner == pull)
                        .map(|(_, decision)| *decision)
                        .collect::<Vec<_>>()
                };
                assert!(
                    matches!(decisions(pull).as_slice(), [AskDecision::Asked, AskDecision::Resolved(_), AskDecision::Reserved(t), AskDecision::Failed(f)] if *t == first && t == f)
                );
                assert!(
                    matches!(decisions(PullId(1)).as_slice(), [AskDecision::Asked, AskDecision::Resolved(_), AskDecision::Shared(t), AskDecision::Failed(f)] if *t == first && t == f)
                );
                assert!(
                    matches!(decisions(PullId(2)).as_slice(), [AskDecision::Asked, AskDecision::Resolved(_), AskDecision::RemoteBusy(t), AskDecision::Resumed, AskDecision::Asked, AskDecision::Resolved(_), AskDecision::Reserved(n)] if *t == first && *n == second)
                );
            } else {
                assert!(rows.is_empty());
            }
            let sends = [only_send(&effects), only_send(&next)]
                .map(|envelope| (envelope.metadata, envelope.body.as_slice().to_vec()));
            (sends, entropy.0)
        };
        assert_eq!(run(false), run(true));
    }

    #[test]
    fn request_path_core_names_foreground_budget_and_route_failure() {
        let (mut node, mut entropy, pull, shelf) = pull_input();
        node.enable_request_observations();
        node.asks = AskPool::new(0);
        let ring = node.config.rings[0].key;
        let context = node.context_for(ring).unwrap();
        let own = node.peer_for(ring).unwrap().id;
        let ask = Ask {
            context,
            remote: own,
            shelf,
            kind: AskKind::Index { epoch: 0 },
        };
        let mut effects = vec![];
        node.schedule_ask(pull, ask, &mut entropy, &mut effects)
            .unwrap();
        node.schedule_ask(pull, ask, &mut entropy, &mut effects)
            .unwrap();
        node.schedule_ask(
            pull,
            Ask {
                remote: [0x99; 32],
                ..ask
            },
            &mut entropy,
            &mut effects,
        )
        .unwrap();
        assert!(effects.is_empty());
        let decisions = node
            .take_observations()
            .into_iter()
            .filter_map(|fact| match fact {
                PolicyObservation::AskPath(fact) => Some(fact.decision),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            decisions.as_slice(),
            [
                AskDecision::Asked,
                AskDecision::Resolved(_),
                AskDecision::ForegroundFull {
                    occupied: 0,
                    bound: 0
                },
                AskDecision::Asked,
                AskDecision::RouteStarted,
                AskDecision::RouteFailed
            ]
        ));
    }

    #[test]
    fn orphan_deposit_refuses_with_closer_at_the_store_line() {
        let (mut node, mut entropy, _, _) = pull_input();
        let key = node.config.rings[0].key;
        let context = node.context_for(key).unwrap();
        let own = node.peer_for(key).unwrap();
        let closer = holder_peer(0);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let boxed = make_heartbeat(0, 1, &mut entropy).unwrap();
        let ring = node.rings.get_mut(&key).unwrap();
        ring.directory = Directory::new(0, own, 1, 32, boxed.byte_len());
        ring.ring.observe_contact(
            context,
            Contact {
                peer: closer,
                namer: None,
                first_hand: true,
            },
        );
        node.set_store_room(0, 1);

        assert_eq!(
            node.admit_deposit_batch(key, closer.id, shelf, 0, vec![boxed.bytes().to_vec()])
                .unwrap(),
            (
                Some(Response::Refused {
                    closer: vec![closer.id]
                }),
                false
            )
        );
        assert_eq!(node.rings[&key].directory.used(), 0);
    }

    #[test]
    fn orphan_deposit_uses_its_own_budget_at_the_store_line() {
        let (mut node, mut entropy, _, _) = pull_input();
        let key = node.config.rings[0].key;
        let own = node.peer_for(key).unwrap();
        let first = make_heartbeat(0, 1, &mut entropy).unwrap();
        let second = make_heartbeat(0, 1, &mut entropy).unwrap();
        assert_ne!(first.id(), second.id());
        let shelf = first.placement();
        let ancestor = Shelf::cut(0, shelf.key()).unwrap();
        node.rings.get_mut(&key).unwrap().directory =
            Directory::new(0, own, 1, 32, first.byte_len());
        node.new_archive_boxes = Some(Vec::new());
        node.set_store_room(0, 1);

        let mut admit = |shelf, boxed: &VerifiedBox| {
            node.admit_deposit_batch(key, [3; 32], shelf, 0, vec![boxed.bytes().to_vec()])
                .unwrap()
        };
        assert_eq!(admit(shelf, &first), (Some(Response::Accepted), true));
        assert_eq!(admit(ancestor, &second), (None, false));
        assert_eq!(admit(ancestor, &first), (Some(Response::Accepted), true));
        assert_eq!(admit(ancestor, &first), (Some(Response::Accepted), false));

        let directory = &node.rings[&key].directory;
        assert_eq!(directory.used(), first.byte_len());
        for destination in [shelf, ancestor] {
            let held = directory.held_deposits(destination);
            assert_eq!(held.len(), 1);
            assert_eq!(held[0].id(), first.id());
        }
        assert_eq!(node.state.deposit_uploads.len(), 2);
        for (upload, destination) in node.state.deposit_uploads.iter().zip([shelf, ancestor]) {
            assert_eq!(upload.shelf, destination);
            assert_eq!(upload.boxed.body_hash(), first.body_hash());
        }
    }

    #[test]
    fn deposit_batch_admission_preserves_partial_fit_and_proximity() {
        let (mut node, mut entropy, _, _) = pull_input();
        let key = node.config.rings[0].key;
        let context = node.context_for(key).unwrap();
        let own = node.peer_for(key).unwrap();
        let closer = holder_peer(0);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let first = make_heartbeat(0, 1, &mut entropy).unwrap();
        let second = make_heartbeat(0, 1, &mut entropy).unwrap();
        assert_ne!(first.id(), second.id());
        let first_bytes = first.bytes().to_vec();
        let second_bytes = second.bytes().to_vec();
        node.rings.get_mut(&key).unwrap().directory =
            Directory::new(0, own, 1, 32, first_bytes.len());

        let mut admit = |boxes| {
            node.admit_deposit_batch(key, closer.id, shelf, 0, boxes)
                .unwrap()
        };
        assert_eq!(
            admit(vec![first_bytes.clone(), second_bytes.clone()]),
            (Some(Response::Accepted), true)
        );
        assert_eq!(
            admit(vec![second_bytes.clone(), Vec::new()]),
            (None, false),
            "capacity and invalid boxes by themselves stay silent"
        );
        assert_eq!(
            admit(vec![first_bytes.clone(), second_bytes.clone()]),
            (Some(Response::Accepted), false),
            "already held bytes still count as accepted at capacity"
        );
        let ring = node.rings.get_mut(&key).unwrap();
        assert_eq!(ring.directory.held_deposits(shelf), vec![&first]);
        ring.ring.observe_contact(
            context,
            Contact {
                peer: closer,
                namer: None,
                first_hand: true,
            },
        );
        assert_eq!(
            node.admit_deposit_batch(key, closer.id, shelf, 0, vec![first_bytes, second_bytes])
                .unwrap(),
            (
                Some(Response::Refused {
                    closer: vec![closer.id]
                }),
                false
            )
        );
        assert_eq!(
            node.rings[&key].directory.held_deposits(shelf),
            vec![&first]
        );
    }

    pub(super) fn receive_answer(
        node: &mut Node,
        sent: NetworkMetadata,
        answer: Response,
        entropy: &mut dyn Entropy,
    ) -> Effects {
        let bytes = answer.encode().unwrap();
        let len = bytes.len();
        node.step(
            Input::Network(NetworkEnvelope {
                metadata: NetworkMetadata {
                    origin: sent.recipient,
                    recipient: sent.origin,
                    origin_validation: OriginValidation::ReturnRoutable,
                    ..sent
                },
                body: BoundedBytes::new(bytes, ByteLimit(len)).unwrap(),
            }),
            node.last_clock,
            entropy,
        )
        .unwrap()
    }

    fn holder_query(effects: &Effects, via: Peer, target: Peer) -> NetworkMetadata {
        let send = only_send(effects);
        assert_eq!(send.metadata.recipient, via);
        assert!(matches!(
            airgraph_wire::schema::decode_verb(send.body.as_slice()).unwrap(),
            Verb::FindNode { target: id } if id == target.id
        ));
        send.metadata
    }

    mod census_data {
        use super::*;

        const COHORT: u64 = 3;

        struct Reader {
            node: Node,
            entropy: Sequence,
            shelf: Shelf,
            bodies: BTreeMap<[u8; 32], Vec<u8>>,
        }

        impl Reader {
            fn new() -> Self {
                Self::on_shelf(Shelf::cut(1, [0; 32]).unwrap())
            }

            fn on_shelf(shelf: Shelf) -> Self {
                let mut fixture = Self::empty(shelf);
                for _ in 0..2 {
                    let held = fixture.heartbeat(COHORT);
                    fixture.node.hold_box((
                        shelf,
                        held.archive_descriptor(),
                        fixture.node.current_wall(),
                    ));
                    assert!(
                        fixture
                            .bodies
                            .insert(held.body_hash(), held.into_bytes())
                            .is_none()
                    );
                }
                fixture.node.restore_tenants();
                let held = fixture.node.shelf_boxes(shelf);
                assert_eq!(held.len(), fixture.bodies.len());
                assert!(held.iter().all(VerifiedBox::is_archived));
                fixture
            }

            fn empty(shelf: Shelf) -> Self {
                let (mut node, mut entropy, _, _) = pull_input();
                node.kcontrol = KControl::new(1, 1);
                node.config.tenant_capacity = 1024 * 1024;
                node.last_clock.wall = WallTime(Duration::from_secs(
                    (COHORT + 1) * v0::NETWORK_EPOCH_HOURS * 3600 + 1,
                ));
                node.rings.clear();
                node.initialize_rings(node.last_clock, &mut entropy)
                    .unwrap();
                node.pulls.clear();
                node.online = true;
                node.new_archive_boxes = Some(Vec::new());
                node.enable_observations();
                let ring = &mut node.rings.values_mut().next().unwrap().ring;
                assert!(ring.joined(ring.context()));
                assert!(ring.registrations_scheduled(ring.context()));
                Self {
                    node,
                    entropy,
                    shelf,
                    bodies: BTreeMap::new(),
                }
            }

            fn heartbeat(&mut self, cohort: u64) -> VerifiedBox {
                // At write depth 2 the exact-key opening at our read depth 1
                // is possible when the extra bit is zero.
                (0..32)
                    .map(|_| make_heartbeat(cohort, 2, &mut self.entropy).unwrap())
                    .find(|boxed| boxed.placement().key() == self.shelf.key())
                    .expect("fixture heartbeat on the exact read key")
            }

            fn first_get(&mut self, shelf: Shelf) -> NetworkMetadata {
                self.first_get_with_owner(shelf, |_, _| {})
            }

            fn first_get_with_owner(
                &mut self,
                shelf: Shelf,
                install_owner: impl FnOnce(&mut Node, PullId),
            ) -> NetworkMetadata {
                let node = &mut self.node;
                let key = node.config.rings[0].key;
                let context = node.context_for(key).unwrap();
                let holder = holder_peer(9);
                node.rings.get_mut(&key).unwrap().ring.observe_contact(
                    context,
                    Contact {
                        peer: holder,
                        namer: None,
                        first_hand: true,
                    },
                );
                let id = PullId(node.next_pull);
                node.next_pull += 1;
                let mut pull =
                    Pull::new(id, context, shelf, COHORT + 1, node.config.levers, vec![]);
                pull.discover_members(&[holder.id], true);
                // The local INDEX has already been issued; test one remote holder.
                pull.index_issued(node.peer_for(key).unwrap().id);
                // The remote was already consulted by this shelf lookup, not
                // newly discovered via the listing this census test injects.
                let mut lookup = Lookup::new(shelf.key(), vec![holder]);
                assert_eq!(lookup.advance_lookup(1), [holder]);
                lookup.observe_reply(holder.id, &[]);
                assert!(lookup.advance_lookup(1).is_empty() && lookup.settled());
                node.pulls.insert(id, Discovery::new(lookup, pull));
                install_owner(node, id);
                let issued = node.advance_pulls(&mut self.entropy).unwrap();
                let index = only_send(&issued);
                assert_eq!(index.metadata.recipient, holder);
                assert!(matches!(
                    airgraph_wire::decode_verb(index.body.as_slice()).unwrap(),
                    Verb::Index { .. }
                ));
                let effects = receive_answer(
                    node,
                    index.metadata,
                    Response::Listing {
                        entries: vec![],
                        holder: Some(holder.id),
                    },
                    &mut self.entropy,
                );
                let (_, effects) = split_index_indicator(effects);
                let get = only_send(&effects);
                assert_eq!(get.metadata.recipient, holder);
                assert!(
                    matches!(airgraph_wire::decode_verb(get.body.as_slice()).unwrap(),
                    Verb::Get { shelf: requested, recognition: Recognition::Fingerprint(_) }
                    if requested == shelf.placement())
                );
                get.metadata
            }

            fn data(&mut self, shelf: Shelf, boxes: &[VerifiedBox]) -> (Effects, usize) {
                self.data_with_bad_outer(shelf, boxes, None)
            }

            fn data_with_bad_outer(
                &mut self,
                shelf: Shelf,
                boxes: &[VerifiedBox],
                bad_outer: Option<&VerifiedBox>,
            ) -> (Effects, usize) {
                let sent = self.first_get(shelf);
                let ids: BTreeSet<_> = self
                    .node
                    .shelf_boxes(shelf)
                    .iter()
                    .chain(boxes)
                    .map(VerifiedBox::id)
                    .collect();
                let snapshot = fingerprint_from_digest(
                    hash_canonical(&set_fingerprint_preimage(ids)).unwrap(),
                );
                let mut received: Vec<_> =
                    boxes.iter().map(|boxed| boxed.bytes().to_vec()).collect();
                if let Some(boxed) = bad_outer {
                    let mut frame = airgraph_wire::schema::BoxFrame::decode(boxed.bytes()).unwrap();
                    frame.outer_sig[0] ^= 1;
                    received.push(frame.encode());
                }
                let answer = Response::Data(Verb::Data {
                    shelf: shelf.placement(),
                    snapshot,
                    boxes: received,
                })
                .encode()
                .unwrap();
                let len = answer.len();
                let mut reads = 0;
                crate::census::page_work::take();
                let effects = self
                    .node
                    .step_with_archive(
                        Input::Network(NetworkEnvelope {
                            metadata: NetworkMetadata {
                                origin: sent.recipient,
                                recipient: sent.origin,
                                origin_validation: OriginValidation::ReturnRoutable,
                                ..sent
                            },
                            body: BoundedBytes::new(answer, ByteLimit(len)).unwrap(),
                        }),
                        self.node.last_clock,
                        &mut self.entropy,
                        &mut |hash| {
                            reads += 1;
                            Some(self.bodies.get(&hash).expect("retained body").clone())
                        },
                    )
                    .unwrap();
                assert!(self.node.take_observations().iter().any(|observation| {
                    matches!(observation, PolicyObservation::DataVerified { token, boxes: verified, .. }
                        if *token == sent.request && verified.iter().copied().eq(boxes.iter().map(VerifiedBox::id)))
                }));
                assert!(
                    self.node.asks.ask(sent.request).is_none(),
                    "ordinary first-round DATA is terminal"
                );
                (effects, reads)
            }

            fn acknowledge_checkpoint(&mut self, effects: Effects) -> Snapshot {
                let PersistOperation::Replace { state } = checkpoint(&effects) else {
                    panic!("expected a DATA replacement checkpoint");
                };
                let saved = Snapshot::decode(state).unwrap();
                self.node
                    .step(
                        persistence_receipt(effects),
                        self.node.last_clock,
                        &mut self.entropy,
                    )
                    .unwrap();
                assert!(self.node.pending.is_none());
                saved
            }
        }

        fn own_card_reader(depth: u16) -> Reader {
            let mut reader = Reader::empty(Shelf::cut(depth, [0; 32]).unwrap());
            let node = &mut reader.node;
            node.kcontrol = KControl::new(depth, 0);
            node.state.self_identity = Some(
                crate::identity::provision_fresh_identity(
                    &airgraph_crypto::Secret::new([1; 32]),
                    airgraph_crypto::Secret::new([2; 32]),
                )
                .unwrap(),
            );
            assert!(node.state.conversations.is_empty());
            reader.shelf = node.prepare_card_read(COHORT + 1).unwrap().unwrap();
            assert!(node.read_only_card(reader.shelf).is_some());
            reader
        }

        #[test]
        fn card_read_at_the_estimates_depth_counts_toward_the_census() {
            let mut reader = own_card_reader(M1_CARD_DEPTH);
            let mut entropy = BoxEntropy(0);
            let heartbeat = std::iter::from_fn(|| {
                Some(make_heartbeat(COHORT, M1_CARD_DEPTH, &mut entropy).unwrap())
            })
            .find(|boxed| boxed.placement() == reader.shelf)
            .unwrap();
            let id = heartbeat.id();
            reader.data(reader.shelf, &[heartbeat]);
            assert!(reader.node.card_read.as_ref().unwrap().seen.contains(&id));
            assert!(reader.node.tenants.is_empty());
            let census = &mut reader.node.state.census;
            let result = census.finalize(COHORT + 2).expect("card shelf sample");
            assert_eq!(result.read_depth, M1_CARD_DEPTH);
            assert_eq!(result.estimate(), (&[0x10, 0][..], 1));
            assert_eq!(census.pressure().unwrap().observed_heartbeats, 1);
        }

        #[test]
        fn card_read_at_another_depth_is_not_combined() {
            let mut reader = own_card_reader(M1_CARD_DEPTH);
            let pinned = Shelf::cut(M1_CARD_DEPTH - 1, reader.shelf.key()).unwrap();
            assert!(reader.node.state.census.observe_read(COHORT + 1, pinned, 0));
            let before = reader.node.state.census.value();
            let (effects, _) = reader.data(reader.shelf, &[]);
            assert!(
                !effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::Persist(_)))
            );
            assert_eq!(reader.node.state.census.value(), before);
        }

        fn heartbeat_page(shelf: Shelf, heartbeat: &VerifiedBox) -> Response {
            let snapshot = fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([heartbeat.id()])).unwrap(),
            );
            Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot,
                boxes: vec![heartbeat.bytes().to_vec()],
            })
        }

        #[test]
        fn read_only_candidate_read_counts_under_the_same_gate() {
            let shelf = Shelf::cut(1, [0; 32]).unwrap();
            for eligible in [false, true] {
                let mut reader = Reader::empty(shelf);
                if !eligible {
                    reader.node.kcontrol = KControl::new(2, 1);
                }
                let heartbeat = reader.heartbeat(COHORT);
                let get = reader.first_get_with_owner(shelf, |node, id| {
                    node.candidate_pulls.insert(
                        id,
                        first_contact_opening::CandidatePull {
                            owners: BTreeMap::new(),
                            exclusive: true,
                            seen: Some(BTreeSet::new()),
                        },
                    );
                });
                receive_answer(
                    &mut reader.node,
                    get,
                    heartbeat_page(shelf, &heartbeat),
                    &mut reader.entropy,
                );
                assert!(reader.node.tenants.is_empty());
                let census = &mut reader.node.state.census;
                assert_eq!(census.finalize(COHORT + 2).is_some(), eligible);
                if eligible {
                    let pressure = census.pressure().unwrap();
                    assert_eq!(
                        (pressure.observed_heartbeats, pressure.observed_shelves),
                        (1, 1)
                    );
                }
            }
        }

        #[test]
        fn copy_single_check_stays_outside_the_census() {
            let shelf = Shelf::cut(1, [0; 32]).unwrap();
            let mut reader = Reader::empty(shelf);
            let heartbeat = reader.heartbeat(COHORT);
            let node = &mut reader.node;
            let key = node.config.rings[0].key;
            let context = node.context_for(key).unwrap();
            let holder = holder_peer(9);
            wake_contact(node, key, holder);
            let id = node.allocate_pull_id().unwrap();
            node.copy_consumers.insert(
                id,
                CopyKey {
                    context,
                    blob: heartbeat.id(),
                    primary: None,
                },
            );
            let ask = Ask {
                context,
                remote: holder.id,
                shelf,
                kind: AskKind::Get {
                    fingerprint: empty_fingerprint().unwrap(),
                },
            };
            let mut issued = Vec::new();
            node.schedule_ask(id, ask, &mut reader.entropy, &mut issued)
                .unwrap();
            let sent = only_send(&issued).metadata;
            let effects = receive_answer(
                node,
                sent,
                heartbeat_page(shelf, &heartbeat),
                &mut reader.entropy,
            );
            assert!(node.asks.ask(sent.request).is_none());
            assert!(
                !effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::Persist(_)))
            );
            assert!(node.state.census.finalize(COHORT + 2).is_none());
        }

        #[test]
        fn census_change_on_a_read_only_read_is_persisted() {
            let mut reader = own_card_reader(M1_CARD_DEPTH);
            let (effects, _) = reader.data(reader.shelf, &[]);
            let mut saved = reader.acknowledge_checkpoint(effects);
            assert!(saved.inbound_knocks.is_empty());
            let result = saved.census.finalize(COHORT + 2).unwrap();
            assert_eq!(result.read_depth, M1_CARD_DEPTH);
            assert_eq!(result.estimate(), (&[0][..], 1));
        }

        #[test]
        fn census_empty_data_does_not_read_held_bodies() {
            let mut reader = Reader::new();
            let (effects, reads) = reader.data(reader.shelf, &[]);
            let work = crate::census::page_work::take();
            assert_eq!(reads, 0, "archive body reads during empty DATA");
            let mut saved = reader.acknowledge_checkpoint(effects);
            let result = saved.census.finalize(COHORT + 2).unwrap();
            assert_eq!(result.cohort, COHORT);
            assert_eq!(result.estimate(), (&[0][..], 1));
            assert_eq!(work, expected_work(0));
        }

        #[test]
        fn census_data_still_counts_at_the_open_cohorts_original_depth() {
            let mut reader = Reader::new();
            let shelf = reader.shelf;
            assert!(reader.node.state.census.observe_read(COHORT + 1, shelf, 0));
            reader.node.kcontrol = KControl::new(2, 1);
            let heartbeat = reader.heartbeat(COHORT);
            let (effects, _) = reader.data(shelf, &[heartbeat]);
            let mut saved = reader.acknowledge_checkpoint(effects);
            let estimate = saved.census.finalize(COHORT + 2).unwrap();
            assert_eq!(estimate.read_depth, 1);
            assert_eq!(estimate.estimate(), (&[2][..], 1));
        }

        fn expected_work(trials: usize) -> crate::census::page_work::Work {
            crate::census::page_work::Work {
                lookups: 1,
                shelf_touches: 1,
                derivations: usize::from(trials != 0),
                trials,
            }
        }

        #[test]
        fn census_retirement_keeps_fifty_epoch_checkpoints_bounded() {
            let (mut node, mut entropy, _, _) = pull_input();
            let base = 2000;
            node.rings.clear();
            let mut lengths = Vec::new();
            for epoch in base..base + 50 {
                assert!(node.state.census.memory.record_committed(epoch));
                let heartbeat = make_heartbeat(epoch - 1, 1, &mut entropy).unwrap();
                let shelf = heartbeat.placement();
                let mut key = shelf.key();
                key[0] ^= 0x80;
                let other = Shelf::cut(1, key).unwrap();
                assert!(node.state.census.observe_box(epoch, shelf, &heartbeat, 0));
                assert!(node.state.census.observe_read(epoch, other, 0));
                let inline = node.state.encode(ByteLimit(8 << 20)).unwrap();
                let archive = node
                    .state
                    .encode_reference_state(ByteLimit(8 << 20))
                    .unwrap();
                for (index, image) in [&inline, &archive].into_iter().enumerate() {
                    let value = decode_strict(image.bytes.as_slice()).unwrap();
                    let census = &value.array().unwrap()[10];
                    let fields = census.array().unwrap();
                    assert_eq!(fields.len(), 4);
                    assert_eq!(fields[0], Value::Uint(epoch));
                    let open = fields[1].array().unwrap();
                    assert_eq!((open.len(), open[0].uint().unwrap()), (6, epoch - 1));
                    assert_eq!(open[3].array().unwrap().len(), 2);
                    assert_eq!(open[4].array().unwrap().len(), 1);
                    assert!(fields[2].array().unwrap().is_empty()); // Independent body custody.
                    let finals = fields[3].array().unwrap();
                    assert_eq!(finals.len(), 2);
                    for (slot, summary) in finals.iter().enumerate() {
                        if epoch < base + 1 + slot as u64 {
                            assert_eq!(*summary, Value::Null);
                        } else {
                            assert_eq!(
                                summary.array().unwrap(),
                                &[
                                    Value::Uint(epoch - 2 - slot as u64),
                                    Value::Uint(1),
                                    b(&[2]),
                                    Value::Uint(2),
                                    Value::Uint(1),
                                ]
                            );
                        }
                    }
                    lengths.push((index, encode_canonical(census).len(), image.bytes.len()));
                }
                if epoch == base + 49 {
                    let after_inline = Snapshot::decode(inline).unwrap();
                    let mut after_archive = Snapshot::decode_reference_state(archive, |_| {
                        panic!("sample metadata needs no body lookup")
                    })
                    .unwrap();
                    assert_eq!(after_inline.census.value(), node.state.census.value());
                    assert_eq!(after_archive.census.value(), node.state.census.value());
                    assert!(after_archive.census.memory.blocks_post(epoch));
                    assert!(!after_archive.census.memory.blocks_post(epoch + 1));
                    assert!(
                        !after_archive
                            .census
                            .observe_box(epoch, shelf, &heartbeat, 0)
                    );
                    assert!(!after_archive.census.observe_read(epoch, other, 0));
                    assert!(!after_archive.census.observe_read(epoch - 30, shelf, 0));
                    assert!(after_archive.census.finalize(epoch).is_none());
                    assert_eq!(
                        after_archive.census.latest().unwrap().estimate(),
                        (&[2][..], 2)
                    );
                    assert_eq!(
                        after_archive.census.previous().unwrap().estimate(),
                        (&[2][..], 2)
                    );
                    node.state.census = after_archive.census;
                }
                node.calendar(node.last_clock.wall, census_clock(epoch + 1), &mut entropy)
                    .unwrap();
                let Effect::Emit(event) = Node::emit(node.calendar_events.pop().unwrap(), None)
                else {
                    unreachable!();
                };
                assert!(matches!(
                    decode_event(&event).unwrap(),
                    NodeEvent::CensusSpacing {
                        cohort, observed_heartbeats: 1, largest_id
                    } if cohort == epoch - 1 && largest_id == heartbeat.id()
                ));
                let Effect::Emit(event) = Node::emit(node.calendar_events.pop().unwrap(), None)
                else {
                    unreachable!();
                };
                assert!(matches!(
                    decode_event(&event).unwrap(),
                    NodeEvent::CensusPressure {
                        cohort, read_depth: 1, observed_heartbeats: 1, observed_shelves: 2,
                        expected_numerator, expected_denominator
                    } if cohort == epoch - 1
                        && expected_numerator == (epoch != base).then(|| vec![1])
                        && expected_denominator == (epoch != base).then_some(2)
                ));
                assert!(node.calendar_events.is_empty());
                assert!(!node.state.census.observe_read(epoch, shelf, 0));
            }
            eprintln!(
                "census and whole checkpoint bytes (inline, archive): warm={:?} epoch50={:?}",
                &lengths[4..6],
                &lengths[98..100]
            );
            assert!(
                lengths[4..]
                    .chunks_exact(2)
                    .all(|bytes| bytes == &lengths[4..6]),
                "checkpoint grew across identical sample shapes"
            );
            let latest = node.state.census.latest().unwrap().cohort;
            node.calendar(node.last_clock.wall, census_clock(base + 54), &mut entropy)
                .unwrap();
            assert!(
                node.calendar_events.is_empty(),
                "no new estimate without shelf reads"
            );
            assert_eq!(node.state.census.latest().unwrap().cohort, latest);
        }

        fn census_clock(epoch: u64) -> ClockSample {
            ClockSample {
                wall: WallTime(Duration::from_secs(
                    epoch * v0::NETWORK_EPOCH_HOURS * 3600 + 1,
                )),
                monotonic: MonotonicTime(Duration::ZERO),
            }
        }

        fn census_ready_at(node: &mut Node, entropy: &mut Sequence, clock: ClockSample) {
            node.last_clock = clock;
            node.rings.clear();
            node.pulls.clear();
            node.initialize_rings(clock, entropy).unwrap();
            let ring = &mut node.rings.values_mut().next().unwrap().ring;
            assert!(ring.joined(ring.context()));
            assert!(ring.registrations_scheduled(ring.context()));
        }

        #[test]
        fn census_and_registration_use_the_depth_owner() {
            for (has_estimate, write_depth) in [(false, 3), (true, 4)] {
                let (mut node, mut entropy, _) = wake_node(1);
                node.kcontrol = KControl::new(3, 2);
                let epoch = COHORT + 2;
                census_ready_at(&mut node, &mut entropy, census_clock(epoch));
                if has_estimate {
                    let shelf = Shelf::cut(3, [0; 32]).unwrap();
                    assert!(node.state.census.observe_read(epoch - 1, shelf, 0));
                    assert!(node.state.census.finalize(epoch).is_some());
                }

                node.commit_census(epoch, &mut entropy).unwrap();
                let placement = node.state.census.records[0].boxed.placement();
                assert_eq!(
                    placement.depth(),
                    write_depth,
                    "finalized census estimate: {has_estimate}"
                );
                assert_eq!(
                    node.registration_ladders().unwrap(),
                    (2..=write_depth)
                        .map(|depth| (Shelf::cut(depth, placement.key()).unwrap(), write_depth))
                        .collect()
                );
            }
        }

        #[test]
        fn census_retirement_rollback_skips_seen_and_unposted_epochs_then_recovers() {
            let mut reader = Reader::new();
            let node = &mut reader.node;
            let entropy = &mut reader.entropy;
            let newest = COHORT + 1;
            let earlier = newest - 2;
            // This witness reopens the inline checkpoint. Archive body
            // resolution and admission have separate custody controls.
            node.new_archive_boxes = None;
            node.kcontrol = KControl::new(3, 1);
            let mut first_clock = census_clock(earlier);
            first_clock.wall.0 += Duration::from_secs(30);
            census_ready_at(node, entropy, first_clock);
            let effects = node.commit_census(earlier, entropy).unwrap();
            node.step(persistence_receipt(effects), node.last_clock, entropy)
                .unwrap();
            census_ready_at(node, entropy, census_clock(newest));
            let effects = node.commit_census(newest, entropy).unwrap();
            assert!(!effects.is_empty(), "initial post must commit");
            let PersistOperation::Replace { state } = checkpoint(&effects) else {
                panic!("expected heartbeat checkpoint");
            };
            let saved = Snapshot::decode(state).unwrap();
            let [first, last] = saved.census.records.as_slice() else {
                panic!("expected exactly the two committed heartbeats");
            };
            assert_eq!((first.cohort, last.cohort), (earlier, newest));
            assert_eq!(last.boxed.placement().depth(), 2);
            node.step(persistence_receipt(effects), node.last_clock, entropy)
                .unwrap();
            node.state.census = saved.census;
            for epoch in [newest, newest - 1, earlier] {
                node.last_clock = census_clock(epoch);
                assert!(
                    node.schedule_census(entropy).unwrap().is_empty(),
                    "scheduled at or behind watermark: {epoch}"
                );
                assert!(node.commit_census(epoch, entropy).unwrap().is_empty());
            }
            assert_eq!(node.state.census.records.len(), 2);
            census_ready_at(node, entropy, census_clock(newest + 1));
            let shelf = Shelf::cut(1, [0; 32]).unwrap();
            assert!(node.state.census.observe_read(newest, shelf, 0));
            assert!(node.state.census.finalize(newest + 1).is_some());
            assert!(!node.schedule_census(entropy).unwrap().is_empty());
            let effects = node.commit_census(newest + 1, entropy).unwrap();
            let PersistOperation::Replace { state } = checkpoint(&effects) else {
                panic!("expected a forward heartbeat checkpoint");
            };
            let saved = Snapshot::decode(state).unwrap();
            let forward = saved.census.records.last().unwrap();
            assert_eq!(forward.cohort, newest + 1);
            assert_eq!(forward.boxed.placement().depth(), 4);
            assert!(saved.census.memory.blocks_post(newest + 1));
        }

        #[test]
        fn census_retirement_does_not_shorten_heartbeat_custody() {
            let (mut node, mut entropy, _, _) = pull_input();
            node.rings.clear();
            let posted = census_clock(COHORT).wall;
            let boxed = make_heartbeat(COHORT, 1, &mut entropy).unwrap();
            let exact = boxed.id();
            let ref_hash = boxed.body_hash();
            assert!(node.state.census.memory.record_committed(COHORT));
            node.hold_census_record(HeartbeatRecord {
                cohort: COHORT,
                boxed,
                received: posted,
                released: false,
            });
            assert!(
                node.state
                    .census
                    .observe_read(COHORT + 1, Shelf::cut(1, [0; 32]).unwrap(), 0)
            );
            let mut turn = census_clock(COHORT + 2);
            turn.wall.0 -= Duration::from_secs(1);
            node.calendar(posted, turn, &mut entropy).unwrap();
            let expiry = turn.wall.0.as_secs() + 1;
            assert_eq!(
                node.state.census.body_references(),
                [(ref_hash, expiry)].into()
            );
            assert_eq!(node.state.census.records[0].boxed.id(), exact);
            assert!(node.state.census.latest().is_some());
            node.calendar(turn.wall, census_clock(COHORT + 2), &mut entropy)
                .unwrap();
            assert!(node.state.census.records.is_empty());
            assert!(node.state.census.body_references().is_empty());
            assert!(node.state.census.memory.blocks_post(COHORT));
            assert!(node.state.census.latest().is_some());
        }

        #[test]
        fn census_first_fetched_data_does_not_read_held_bodies() {
            let (author, mut entropy, _, _) = pull_input();
            let ordinary = r1_authored_entries(
                &private_receive_fixture(),
                author.current_wall(),
                10,
                1,
                &mut entropy,
            )
            .pop()
            .unwrap()
            .boxed;
            let mut reader = Reader::on_shelf(Shelf::cut(1, ordinary.placement().key()).unwrap());
            reader.node.reference_fact_mode = true;
            let heartbeat = reader.heartbeat(COHORT);
            let bad_outer = reader.heartbeat(COHORT);
            let (effects, reads) = reader.data_with_bad_outer(
                reader.shelf,
                &[heartbeat.clone(), heartbeat.clone(), ordinary.clone()],
                Some(&bad_outer),
            );
            let work = crate::census::page_work::take();
            assert_eq!(reads, 0, "archive body reads during first fetched DATA");
            let [Effect::Persist(persist)] = effects.as_slice() else {
                panic!("expected a DATA checkpoint");
            };
            let prepared = reader
                .node
                .take_archive_checkpoint(persist.transaction)
                .unwrap()
                .prepared
                .unwrap();
            let PersistOperation::Replace { state: image } = prepared.operation else {
                panic!("expected an archive replacement checkpoint");
            };
            let mut reopened = Snapshot::decode_reference_state(image.into_state(), |_| {
                panic!("Census sample reopen must not resolve a retained body")
            })
            .unwrap();
            let mut saved = reader.acknowledge_checkpoint(effects);
            assert!(saved.held.iter().any(|(_, boxed, _)| boxed == &heartbeat));
            assert!(saved.held.iter().any(|(_, boxed, _)| boxed == &ordinary));
            assert!(
                !saved
                    .held
                    .iter()
                    .any(|(_, boxed, _)| boxed.id() == bad_outer.id())
            );
            assert_eq!(reopened.census.value(), saved.census.value());
            assert!(saved.census.finalize(COHORT + 1).is_none());
            let result = saved.census.finalize(COHORT + 2).unwrap();
            assert_eq!(result.cohort, COHORT);
            assert_eq!(result.estimate(), (&[4][..], 1));
            assert_eq!(reopened.census.finalize(COHORT + 2), Some(result));
            assert_eq!(work, expected_work(3));
        }

        #[test]
        fn census_page_and_single_item_observers_report_their_own_changes() {
            use crate::census::{CensusState, page_work};

            let mut reader = Reader::new();
            let heartbeat = reader.heartbeat(COHORT);
            let wrong_cohort = reader.heartbeat(COHORT + 1);
            let shelf = reader.shelf;
            let epoch = COHORT + 1;
            let mut census = CensusState::default();
            let page = std::slice::from_ref(&heartbeat);
            page_work::take();
            assert!(!census.observe_data(0, shelf, 0, page));
            assert_eq!(census.value(), CensusState::default().value());
            assert_eq!(page_work::take(), page_work::Work::default());

            assert!(!census.observe_box(epoch, shelf, &wrong_cohort, 0));
            assert!(!census.observe_read(epoch, shelf, 0));
            assert!(census.observe_data(epoch, shelf, 0, page));
            assert!(!census.observe_data(epoch, shelf, 0, page));
            assert!(!census.observe_box(epoch, shelf, &heartbeat, 0));

            let other = Shelf::cut(shelf.depth(), [0x80; 32]).unwrap();
            assert!(census.observe_read(epoch, other, 0));
            assert!(!census.observe_read(epoch, other, 0));
            assert_eq!(
                census.finalize(COHORT + 2).unwrap().estimate(),
                (&[2][..], 2)
            );
        }

        #[test]
        fn census_no_admission_preserves_cohort_dedup_and_distinct_shelf_accounting() {
            let mut reader = Reader::new();
            reader.node.set_store_room(0, 1);
            let heartbeat = reader.heartbeat(COHORT);
            let wrong_cohort = reader.heartbeat(COHORT + 1);
            assert_ne!(heartbeat.id(), wrong_cohort.id());
            let (effects, reads) = reader.data(reader.shelf, &[heartbeat.clone(), wrong_cohort]);
            assert_eq!(reads, 0);
            let mut saved = reader.acknowledge_checkpoint(effects);
            assert!(
                saved.held.is_empty(),
                "no tenant admission at the store line"
            );
            let mut census = crate::census::CensusState::restore(&saved.census.value()).unwrap();
            let result = census.finalize(COHORT + 2).unwrap();
            assert_eq!(result.cohort, COHORT);
            assert_eq!(result.estimate(), (&[4][..], 1));

            // Continue using the decoded checkpoint accumulator. The same box
            // is still absent from the tenant, so a new GET can fetch it again.
            let running = saved.census.value();
            reader.node.state.census = std::mem::take(&mut saved.census);
            let (effects, reads) = reader.data(reader.shelf, std::slice::from_ref(&heartbeat));
            assert_eq!(reads, 0);
            assert_eq!(
                reader.acknowledge_checkpoint(effects).census.value(),
                running
            );

            let (effects, reads) = reader.data(heartbeat.placement(), &[heartbeat]);
            assert_eq!(reads, 0);
            assert_eq!(
                reader.acknowledge_checkpoint(effects).census.value(),
                running
            );

            let second_key = Shelf::cut(reader.shelf.depth(), [0x80; 32]).unwrap();
            let (effects, reads) = reader.data(second_key, &[]);
            assert_eq!(reads, 0);
            let mut saved = reader.acknowledge_checkpoint(effects);
            assert_eq!(
                saved.census.finalize(COHORT + 2).unwrap().estimate(),
                (&[4][..], 2)
            );
        }
    }

    mod holder_admission {
        use super::*;

        fn reader(holders: &[Peer], budget: usize) -> (Node, Sequence, PullId, Shelf) {
            let (mut node, entropy, id, shelf) = pull_input();
            node.online = true;
            node.asks = AskPool::new(budget);
            let key = node.config.rings[0].key;
            let own = node.peer_for(key).unwrap();
            let context = node.context_for(key).unwrap();
            let mut pull = Pull::new(
                id,
                context,
                shelf,
                0,
                node.config.levers,
                holders.iter().map(|peer| peer.id).collect(),
            );
            pull.discover_members(&[own.id], true);
            pull.index_issued(own.id);
            node.pulls.get_mut(&id).unwrap().pull = pull;
            (node, entropy, id, shelf)
        }

        fn schedule(
            node: &mut Node,
            entropy: &mut Sequence,
            id: PullId,
            remote: Peer,
            kind: AskKind,
        ) -> Effects {
            let pull = &node.pulls[&PullId(0)].pull;
            let ask = Ask {
                context: pull.context,
                remote: remote.id,
                shelf: pull.shelf,
                kind,
            };
            let mut effects = Vec::new();
            node.schedule_ask(id, ask, entropy, &mut effects).unwrap();
            effects
        }

        fn sent_get(effects: &Effects, peer: Peer, shelf: Shelf) -> NetworkMetadata {
            expect_get(only_send(effects), peer, shelf)
        }

        fn reader_with_measurement(
            ordinary_holder: Peer,
            measurement_holder: Peer,
            budget: usize,
        ) -> (Node, Sequence, PullId, PullId, Shelf) {
            let (mut node, entropy, ordinary, shelf) = reader(&[ordinary_holder], budget);
            let context = node.pulls[&ordinary].pull.context;
            let own = node.peer_for(context.ring).unwrap();
            let measurement = PullId(1);
            let mut pull = Pull::new(
                measurement,
                context,
                shelf,
                0,
                node.config.levers,
                vec![measurement_holder.id],
            )
            .with_measurement_ids(Default::default());
            pull.discover_members(&[own.id], true);
            pull.index_issued(own.id);
            node.pulls.insert(
                measurement,
                Discovery::new(Lookup::new(shelf.key(), vec![]), pull),
            );
            for holder in [ordinary_holder, measurement_holder] {
                wake_contact(&mut node, context.ring, holder);
            }
            (node, entropy, ordinary, measurement, shelf)
        }

        #[test]
        fn ordinary_read_gets_the_foreground_slot_before_measurement() {
            let [ordinary_holder, measurement_holder] = [holder_peer(2), holder_peer(3)];
            let (mut node, mut entropy, ordinary, _, shelf) =
                reader_with_measurement(ordinary_holder, measurement_holder, 1);
            // The old unpartitioned rotation starts with the measurement.
            node.next_request = 1;

            let effects = node.advance_pulls(&mut entropy).unwrap();
            let sent = sent_get(&effects, ordinary_holder, shelf);
            assert_eq!(node.asks.consumers(sent.request), vec![ordinary]);
        }

        #[test]
        fn ordinary_read_gets_the_holder_slot_before_an_older_measurement_waiter() {
            let holder = holder_peer(2);
            for ordinary_waiting in [true, false] {
                let (mut node, mut entropy, ordinary, measurement, shelf) =
                    reader_with_measurement(holder, holder, 2);
                let blocker = schedule(
                    &mut node,
                    &mut entropy,
                    PullId(2),
                    holder,
                    AskKind::Index { epoch: 0 },
                );
                let ask = AskKind::Get {
                    fingerprint: empty_fingerprint().unwrap(),
                };
                assert!(schedule(&mut node, &mut entropy, measurement, holder, ask).is_empty());
                assert_eq!(node.asks.waiter_count(measurement), 1);
                if ordinary_waiting {
                    assert!(schedule(&mut node, &mut entropy, ordinary, holder, ask).is_empty());
                    assert_eq!(node.asks.waiter_count(ordinary), 1);
                }
                node.close_failed_reader(only_send(&blocker).metadata.request);

                let effects = node.advance_pulls(&mut entropy).unwrap();
                let sent = sent_get(&effects, holder, shelf);
                assert_eq!(node.asks.consumers(sent.request), vec![ordinary]);
                assert_eq!(node.asks.waiter_count(measurement), 1);
            }
        }

        fn expect_get(send: &NetworkEnvelope, peer: Peer, shelf: Shelf) -> NetworkMetadata {
            assert_eq!(send.metadata.recipient, peer);
            assert!(matches!(
                airgraph_wire::decode_verb(send.body.as_slice()).unwrap(),
                Verb::Get { shelf: sent, recognition: Recognition::Fingerprint(_) }
                    if sent == shelf.placement()
            ));
            send.metadata
        }

        fn check_data_disposition(invalid: bool) {
            let [first, later] = [holder_peer(2), holder_peer(3)];
            let (mut node, mut entropy, pull, _) = reader(&[first, later], 1);
            let key = node.config.rings[0].key;
            let context = node.context_for(key).unwrap();
            let own = node.peer_for(key).unwrap();
            let shelf = Shelf::cut(1, [0; 32]).unwrap();
            for peer in [first, later] {
                wake_contact(&mut node, key, peer);
            }
            let mut walk = Pull::new(
                pull,
                context,
                shelf,
                0,
                node.config.levers,
                vec![first.id, later.id],
            );
            walk.discover_members(&[own.id], true);
            walk.index_issued(own.id);
            node.pulls
                .insert(pull, Discovery::new(Lookup::new(shelf.key(), vec![]), walk));
            node.config.tenant_capacity = 1024 * 1024;
            if !invalid {
                node.set_store_room(1, 1);
            }
            node.enable_request_observations();
            let mut boxes = (0..32)
                .map(|_| make_heartbeat(0, 2, &mut entropy).unwrap())
                .filter(|boxed| Shelf::cut(shelf.depth(), boxed.placement().key()) == Some(shelf));
            let [kept, no_room, deposit] = std::array::from_fn(|_| boxes.next().unwrap());
            assert_ne!(kept.id(), no_room.id());
            assert_ne!(kept.id(), deposit.id());
            assert_ne!(no_room.id(), deposit.id());
            let sent = sent_get(&node.advance_pulls(&mut entropy).unwrap(), first, shelf);
            let ask = node.asks.ask(sent.request).unwrap();
            let copy_consumer = PullId(1);
            let copy = CopyKey {
                context: ask.context,
                blob: deposit.id(),
                primary: None,
            };
            node.copy_consumers.insert(copy_consumer, copy);
            node.copy_work.insert(
                copy,
                CopyWork {
                    consumer: copy_consumer,
                    epoch: 0,
                    original: own.id,
                    boxed: deposit.clone(),
                    lookups: BTreeMap::new(),
                    checks: vec![CopyCheck {
                        shelf,
                        member: first,
                        blob_id: copy.blob,
                    }],
                    started: HashSet::new(),
                },
            );
            let mut extra = Vec::new();
            node.schedule_ask(copy_consumer, ask, &mut entropy, &mut extra)
                .unwrap();
            assert!(extra.is_empty(), "exact GET must share the existing ask");
            assert!(node.asks.consumers(sent.request).contains(&copy_consumer));
            let snapshot = fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([kept.id()])).unwrap(),
            );
            let dropped = if invalid {
                let mut frame = airgraph_wire::schema::BoxFrame::decode(no_room.bytes()).unwrap();
                frame.outer_sig[0] ^= 1;
                frame.encode()
            } else {
                no_room.bytes().to_vec()
            };
            let effects = receive_answer(
                &mut node,
                sent,
                Response::Data(Verb::Data {
                    shelf: shelf.placement(),
                    snapshot,
                    boxes: vec![kept.bytes().to_vec(), dropped],
                }),
                &mut entropy,
            );
            let receipt = persistence_receipt(effects);
            let effects = node.step(receipt, node.last_clock, &mut entropy).unwrap();
            assert!(node.asks.ask(sent.request).is_none());
            assert_eq!(node.shelf_boxes(shelf), vec![kept.clone()]);
            assert_eq!(
                node.fingerprint(key, shelf).unwrap(),
                snapshot,
                "the admitted subset alone matches"
            );
            let walk = &node.pulls[&pull].pull;
            assert_eq!(walk.holder_membership(first.id), (false, false, false));
            assert!(
                !walk.writes_released(),
                "failure is not empty/equal holder success"
            );
            assert!(
                walk.holder_membership(later.id).1,
                "another holder progresses"
            );
            let mut next = None;
            let mut deposits = 0;
            for effect in &effects {
                let Effect::Send(send) = effect else { continue };
                match airgraph_wire::decode_verb(send.body.as_slice()).unwrap() {
                    Verb::Get {
                        recognition: Recognition::Fingerprint(current),
                        ..
                    } => {
                        assert_eq!(current, snapshot, "next GET uses the admitted subset");
                        assert!(next.replace(expect_get(send, later, shelf)).is_none());
                    }
                    Verb::Deposit { boxes, .. } => {
                        assert_eq!(send.metadata.recipient, first);
                        assert_eq!(boxes, vec![deposit.bytes().to_vec()]);
                        deposits += 1;
                    }
                    other => panic!("unexpected work after DATA: {other:?}"),
                }
            }
            assert_eq!(
                deposits,
                usize::from(!invalid),
                "the shared exact copy does not depend on tenant room"
            );
            let paths = node.take_observations();
            let decision = |consumer| {
                paths.iter().filter_map(|observation| match observation {
                PolicyObservation::AskPath(path) if path.pull == consumer && matches!(path.decision,
                    AskDecision::Answered(token) | AskDecision::Failed(token) if token == sent.request
                ) => Some(path.decision),
                _ => None,
            }).collect::<Vec<_>>()
            };
            assert_eq!(
                decision(copy_consumer),
                vec![if invalid {
                    AskDecision::Failed(sent.request)
                } else {
                    AskDecision::Answered(sent.request)
                }]
            );
            let terminal = receive_answer(
                &mut node,
                next.expect("remaining eligible holder GET"),
                Response::Data(Verb::Data {
                    shelf: shelf.placement(),
                    snapshot,
                    boxes: vec![],
                }),
                &mut entropy,
            );
            assert!(
                !terminal
                    .iter()
                    .any(|effect| matches!(effect, Effect::Send(_)))
            );
            assert!(
                !node.pulls.contains_key(&pull),
                "ordinary successful empty answer finishes the remaining walk"
            );
            assert_eq!(
                decision(pull),
                vec![AskDecision::Failed(sent.request)],
                "unsuccessful ordinary DATA must not be Answered"
            );
        }

        #[test]
        fn p2_data_disposition_mixed_invalid_is_not_a_successful_answer() {
            check_data_disposition(true);
        }

        #[test]
        fn p2_data_disposition_mixed_unadmitted_is_not_a_successful_answer() {
            check_data_disposition(false);
        }

        #[test]
        fn b05_width_one_passes_holder_resolving_its_route() {
            let [missing, ready] = [holder_peer(9), holder_peer(2)];
            let (mut node, mut entropy, id, shelf) = reader(&[missing, ready], 8);
            let context = node.pulls[&id].pull.context;
            wake_contact(&mut node, context.ring, ready);

            let first = node.advance_pulls(&mut entropy).unwrap();
            let [Effect::Send(query), Effect::Send(get)] = first.as_slice() else {
                panic!("expected FIND_NODE followed by GET before its answer: {first:?}");
            };
            assert_eq!(query.metadata.recipient, ready);
            assert_eq!(
                airgraph_wire::decode_verb(query.body.as_slice()).unwrap(),
                Verb::FindNode { target: missing.id }
            );
            let get = expect_get(get, ready, shelf);
            assert!(node.advance_pulls(&mut entropy).unwrap().is_empty());
            let resolution = receive_answer(
                &mut node,
                query.metadata,
                Response::Nodes(vec![NodeInfo {
                    id: missing.id,
                    pointer: missing.pointer,
                }]),
                &mut entropy,
            );
            assert!(
                resolution.is_empty(),
                "resolved holder cannot overfill width"
            );
            assert!(
                node.contact_resolutions[&(context, missing.id)]
                    .resolved
                    .is_some()
            );
            let next = step_completion(
                &mut node,
                &mut entropy,
                NetworkCompletion {
                    metadata: get,
                    outcome: NetworkOutcome::FinalDelivered,
                },
            );
            sent_get(&next, missing, shelf);
            assert_eq!(node.asks.consumers(get.request), vec![id]);
        }

        #[test]
        fn b05_width_one_passes_holder_with_incompatible_remote_ask() {
            let [busy, ready] = [holder_peer(9), holder_peer(2)];
            let (mut node, mut entropy, id, shelf) = reader(&[busy, ready], 8);
            let ring = node.pulls[&id].pull.context.ring;
            for peer in [busy, ready] {
                wake_contact(&mut node, ring, peer);
            }
            let index = schedule(
                &mut node,
                &mut entropy,
                PullId(1),
                busy,
                AskKind::Index { epoch: 0 },
            );
            let first = node.advance_pulls(&mut entropy).unwrap();
            sent_get(&first, ready, shelf);
            assert_eq!(node.asks.waiter_count(id), 1);
            assert_eq!(
                node.asks.consumers(only_send(&index).metadata.request),
                vec![PullId(1)]
            );
            assert!(node.advance_pulls(&mut entropy).unwrap().is_empty());
            assert_eq!(node.asks.waiter_count(id), 1);
        }

        #[test]
        fn b05_ready_waiter_respects_width_and_retains_fifo() {
            let [a, b, ready] = [holder_peer(9), holder_peer(3), holder_peer(2)];
            let (mut node, mut entropy, id, shelf) = reader(&[b, a, ready], 8);
            let ring = node.pulls[&id].pull.context.ring;
            let before = node.fingerprint(ring, shelf).unwrap();
            for peer in [a, b, ready] {
                wake_contact(&mut node, ring, peer);
            }
            let mut upstream = Vec::new();
            for peer in [a, b] {
                upstream.push(
                    only_send(&schedule(
                        &mut node,
                        &mut entropy,
                        PullId(1),
                        peer,
                        AskKind::Index { epoch: 0 },
                    ))
                    .metadata
                    .request,
                );
                assert!(
                    schedule(
                        &mut node,
                        &mut entropy,
                        id,
                        peer,
                        AskKind::Get {
                            fingerprint: before
                        }
                    )
                    .is_empty()
                );
            }
            let sends = schedule(
                &mut node,
                &mut entropy,
                id,
                ready,
                AskKind::Get {
                    fingerprint: before,
                },
            );
            let active = sent_get(&sends, ready, shelf);
            assert_eq!(node.asks.waiter_count(id), 2);
            for token in upstream {
                node.close_failed_reader(token);
            }
            let effects = node.resume_waiters(false, &mut entropy).unwrap();
            assert!(
                effects.is_empty(),
                "ready waiter must not start while holder width is full"
            );
            assert_eq!(node.asks.waiter_count(id), 2);
            node.merge_tenant(
                shelf,
                vec![VerifiedBox::inline([91; 32], shelf, vec![1])],
                node.current_wall(),
            );
            let current = node.fingerprint(ring, shelf).unwrap();
            assert_ne!(before, current);
            let next = step_completion(
                &mut node,
                &mut entropy,
                NetworkCompletion {
                    metadata: active,
                    outcome: NetworkOutcome::FinalDelivered,
                },
            );
            assert_eq!(
                sent_get(&next, a, shelf).request.context,
                active.request.context
            );
            assert!(
                matches!(airgraph_wire::decode_verb(only_send(&next).body.as_slice()).unwrap(), Verb::Get { recognition: Recognition::Fingerprint(fp), .. } if fp == current)
            );
            assert_eq!(node.asks.waiter_count(id), 1);
        }

        #[test]
        fn b05_budget_release_advances_and_preserves_late_data() {
            for outcome in [
                NetworkOutcome::FinalDelivered,
                NetworkOutcome::DirectUnreachable,
            ] {
                let [first, blocked, ready, namer] = [
                    holder_peer(2),
                    holder_peer(9),
                    holder_peer(3),
                    holder_peer(8),
                ];
                let (mut node, mut entropy, id, shelf) = reader(&[first, blocked, ready], 1);
                let context = node.pulls[&id].pull.context;
                let ring = &mut node.rings.get_mut(&context.ring).unwrap().ring;
                ring.observe_contact(
                    context,
                    Contact {
                        peer: first,
                        namer: Some(namer),
                        first_hand: false,
                    },
                );
                wake_contact(&mut node, context.ring, blocked);
                wake_contact(&mut node, context.ring, ready);
                // Occupy the middle remote, but not a global foreground slot.
                let index = schedule(
                    &mut node,
                    &mut entropy,
                    PullId(1),
                    blocked,
                    AskKind::Index { epoch: 0 },
                );
                let index = only_send(&index).metadata;
                node.asks
                    .offer_reach_event(index.request, NetworkOutcome::FinalDelivered);
                let first = sent_get(&node.advance_pulls(&mut entropy).unwrap(), first, shelf);
                assert_eq!(node.asks.foreground(), 1);
                assert!(node.advance_pulls(&mut entropy).unwrap().is_empty());
                let effects = step_completion(
                    &mut node,
                    &mut entropy,
                    NetworkCompletion {
                        metadata: first,
                        outcome,
                    },
                );
                let mut sends = effects.into_iter();
                if outcome == NetworkOutcome::DirectUnreachable {
                    let Some(Effect::Send(carry)) = sends.next() else {
                        panic!("expected carry before the next GET")
                    };
                    assert_eq!(carry.metadata.request, first.request);
                    assert_eq!(carry.metadata.recipient, namer);
                    assert!(matches!(
                        airgraph_wire::decode_verb(carry.body.as_slice()).unwrap(),
                        Verb::Forward { .. }
                    ));
                }
                let ready = sent_get(&sends.collect(), ready, shelf);
                assert_eq!(node.asks.foreground(), 1);
                assert_eq!(node.asks.consumers(first.request), vec![id]);
                let mut late = first;
                if outcome == NetworkOutcome::DirectUnreachable {
                    late.path = NetworkPath::Carried { carrier: namer };
                }
                receive_answer(
                    &mut node,
                    late,
                    Response::Data(Verb::Data {
                        shelf: shelf.placement(),
                        snapshot: [0; 16],
                        boxes: vec![],
                    }),
                    &mut entropy,
                );
                assert!(
                    node.asks.ask(first.request).is_none(),
                    "the late DATA stayed useful"
                );
                assert_eq!(
                    node.pulls[&id].pull.holder_membership(first.recipient.id),
                    (false, false, true)
                );
                assert_eq!(node.asks.consumers(ready.request), vec![id]);
            }
        }

        #[test]
        fn b05_exact_share_does_not_reserve_another_global_slot() {
            for background in [false, true] {
                let [peer, ready] = [holder_peer(9), holder_peer(2)];
                let (mut node, mut entropy, id, shelf) = reader(&[ready, peer], 1);
                let ring = node.pulls[&id].pull.context.ring;
                for target in [peer, ready] {
                    wake_contact(&mut node, ring, target);
                }
                let fp = node.fingerprint(ring, shelf).unwrap();
                let effects = schedule(
                    &mut node,
                    &mut entropy,
                    PullId(1),
                    peer,
                    AskKind::Get { fingerprint: fp },
                );
                let owner = sent_get(&effects, peer, shelf);
                let next = if background {
                    step_completion(
                        &mut node,
                        &mut entropy,
                        NetworkCompletion {
                            metadata: owner,
                            outcome: NetworkOutcome::FinalDelivered,
                        },
                    )
                } else {
                    node.advance_pulls(&mut entropy).unwrap()
                };
                if background {
                    sent_get(&next, ready, shelf);
                } else {
                    assert!(next.is_empty());
                }
                assert_eq!(node.asks.foreground(), 1);
                assert!(
                    node.asks.consumers(owner.request).contains(&id),
                    "exact share consumes no extra global slot"
                );
                assert_eq!(
                    node.pulls[&id].pull.holder_membership(peer.id),
                    (!background, !background, false)
                );
            }
        }

        #[test]
        fn b05_stale_waiter_does_not_keep_a_finished_pull_alive() {
            stale_reader_waiter_is_discarded_if_pull_no_longer_needs_holder();
        }
    }

    fn listed_holder(target: Peer) -> (Node, Sequence, PullId, Peer, NetworkMetadata) {
        let (mut node, mut entropy, pull, shelf) = pull_input();
        node.online = true;
        node.enable_observations();
        let ring = node.config.rings[0].key;
        let context = node.context_for(ring).unwrap();
        let seed = holder_peer(2);
        node.pulls.get_mut(&pull).unwrap().pull =
            Pull::new(pull, context, shelf, 0, node.config.levers, vec![]);
        let index = only_send(&node.advance_pulls(&mut entropy).unwrap()).metadata;
        node.rings.get_mut(&ring).unwrap().ring.observe_contact(
            context,
            Contact {
                peer: seed,
                namer: None,
                first_hand: true,
            },
        );
        let effects = receive_answer(
            &mut node,
            index,
            Response::Listing {
                entries: vec![],
                holder: Some(target.id),
            },
            &mut entropy,
        );
        let (_, effects) = split_index_indicator(effects);
        let query = holder_query(&effects, seed, target);
        (node, entropy, pull, seed, query)
    }

    fn index_with_namer(carrier: Peer) -> (Node, Sequence, PullId, Shelf, NetworkMetadata, Verb) {
        let (mut node, mut entropy, pull, shelf) = pull_input();
        node.online = true;
        let key = node.config.rings[0].key;
        let context = node.context_for(key).unwrap();
        let own = node.peer_for(key).unwrap();
        let target = holder_peer(9);
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        assert!(ring.joined(context));
        assert!(ring.registrations_scheduled(context));
        ring.observe_contact(
            context,
            Contact {
                peer: target,
                namer: Some(carrier),
                first_hand: false,
            },
        );
        node.tenants
            .insert(shelf, Tenant::new(shelf, Node::ttl(), 1024));
        node.next_pull = pull.0 + 1;
        let reader = &mut node.pulls.get_mut(&pull).unwrap().pull;
        *reader = Pull::new(pull, context, shelf, 0, node.config.levers, vec![]);
        reader.discover_members(&[target.id], true);
        reader.index_issued(own.id);
        let first = node.advance_pulls(&mut entropy).unwrap();
        let index = only_send(&first);
        assert_eq!(index.metadata.recipient, target);
        assert_eq!(index.metadata.path, NetworkPath::Direct);
        let verb = airgraph_wire::decode_verb(index.body.as_slice()).unwrap();
        assert!(matches!(verb, Verb::Index { .. }));
        (node, entropy, pull, shelf, index.metadata, verb)
    }

    fn step_completion(
        node: &mut Node,
        entropy: &mut Sequence,
        completion: NetworkCompletion,
    ) -> Effects {
        node.step(
            Input::NetworkCompletion(completion),
            node.last_clock,
            entropy,
        )
        .unwrap()
    }

    #[test]
    fn p2_registrants_count_owned_index_union_without_trace() {
        let (mut node, mut entropy, pull, shelf, first, _) = index_with_namer(holder_peer(8));
        let context = first.request.context;
        let ring = context.ring;
        let second = holder_peer(2);
        let denied = holder_peer(3);
        wake_contact(&mut node, ring, second);
        wake_contact(&mut node, ring, denied);

        // Cache entries used by WAKE and prior passes are not this pull's samples.
        node.listings.insert(
            shelf_ring_key(ring, shelf),
            vec![ListingEntry {
                id: [71; 32],
                write_depth: 5,
            }],
        );
        node.listings.insert(
            shelf_ring_key(ring, Shelf::cut(shelf.depth(), [0x80; 32]).unwrap()),
            vec![ListingEntry {
                id: [72; 32],
                write_depth: 5,
            }],
        );
        let mut schedule_index = |remote: Peer| {
            let mut effects = Vec::new();
            node.schedule_ask(
                pull,
                Ask {
                    context,
                    remote: remote.id,
                    shelf,
                    kind: AskKind::Index { epoch: 0 },
                },
                &mut entropy,
                &mut effects,
            )
            .unwrap();
            effects
                .iter()
                .find_map(|effect| match effect {
                    Effect::Send(send) => Some(send.metadata),
                    _ => None,
                })
                .expect("owned INDEX")
        };
        let second_ask = schedule_index(second);
        let denied_ask = schedule_index(denied);
        let entry = |id, write_depth| airgraph_wire::schema::ListingEntry { id, write_depth };
        let signals = |effects: Effects| {
            effects
                .into_iter()
                .filter_map(|effect| {
                    let Effect::Emit(event) = effect else {
                        return None;
                    };
                    assert_eq!(event.kind, EventKind::Signal);
                    assert_eq!(event.command, None);
                    Some(decode_strict(event.body.bytes.as_slice()).unwrap())
                })
                .collect::<Vec<_>>()
        };
        let first_row = signals(receive_answer(
            &mut node,
            first,
            Response::Listing {
                entries: vec![entry(second.id, 5), entry(second.id, 5)],
                holder: Some(first.recipient.id),
            },
            &mut entropy,
        ));
        assert!(
            signals(receive_answer(
                &mut node,
                denied_ask,
                Response::Refused { closer: vec![] },
                &mut entropy
            ))
            .is_empty()
        );
        assert!(
            signals(receive_answer(
                &mut node,
                first,
                Response::Listing {
                    entries: vec![entry([73; 32], 5)],
                    holder: None,
                },
                &mut entropy
            ))
            .is_empty(),
            "retired INDEX cannot count again"
        );
        let second_row = signals(receive_answer(
            &mut node,
            second_ask,
            Response::Listing {
                entries: vec![
                    entry(second.id, 5),
                    entry(second.id, 6),
                    entry(denied.id, 5),
                ],
                holder: None,
            },
            &mut entropy,
        ));
        assert!(node.take_observations().is_empty());
        let expected = |count| {
            Value::Array(vec![
                Value::Uint(15),
                ring_value(ring),
                Value::Uint(0),
                Value::Uint(u64::from(shelf.depth())),
                b(&shelf.key()),
                Value::Uint(count),
            ])
        };
        assert_eq!(
            [first_row, second_row],
            [vec![expected(1)], vec![expected(3)]],
            "ordinary signal counts distinct tenant (id, write depth) registrations"
        );
    }

    #[test]
    fn p2_registrants_reports_observed_empty_listing() {
        let (mut node, mut entropy, _, shelf, sent, _) = index_with_namer(holder_peer(8));
        let effects = receive_answer(
            &mut node,
            sent,
            Response::Listing {
                entries: vec![],
                holder: None,
            },
            &mut entropy,
        );
        assert!(node.take_observations().is_empty());
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Emit(event)
                if event.kind == EventKind::Signal && event.command.is_none()
                && decode_strict(event.body.bytes.as_slice()).unwrap() == Value::Array(vec![
                    Value::Uint(15), ring_value(sent.request.context.ring), Value::Uint(0),
                    Value::Uint(u64::from(shelf.depth())), b(&shelf.key()), Value::Uint(0),
                ]))),
            "empty accepted INDEX is an observed count of zero"
        );
    }

    #[test]
    fn p2_reach_carried_index_resolves_alternate_for_the_owning_reader() {
        let carrier = holder_peer(2);
        let seed = holder_peer(3);
        let (mut node, mut entropy, pull, _, direct, verb) = index_with_namer(carrier);
        let old = direct.recipient;
        let mut replacement = old;
        replacement.pointer.set_port(9001);
        wake_contact(&mut node, direct.request.context.ring, seed);

        let forwarded = b03_complete(
            &mut node,
            &mut entropy,
            direct,
            NetworkOutcome::DirectUnreachable,
        );
        let send = only_send(&forwarded);
        assert_eq!(send.metadata.recipient, carrier);
        assert_eq!(send.metadata.request, direct.request);
        assert_eq!(
            airgraph_wire::decode_verb(send.body.as_slice()).unwrap(),
            Verb::Forward {
                to: old.pointer,
                hops_left: v0::MAX_HELPERS,
                message: Box::new(verb.clone()),
            }
        );
        let ring = direct.request.context.ring;
        assert!(
            node.rings[&ring]
                .ring
                .book()
                .contacts()
                .iter()
                .any(|entry| { entry.peer == old && entry.namer == Some(carrier) }),
            "the direct failure leaves the naming evidence for the carried leg"
        );
        let carried = NetworkMetadata {
            path: NetworkPath::Carried { carrier },
            ..direct
        };
        let lookup = b03_complete(
            &mut node,
            &mut entropy,
            carried,
            NetworkOutcome::DirectUnreachable,
        );
        let destinations: Vec<_> = wake_requests(&lookup)
            .map(|(send, verb)| (send.metadata.recipient, verb))
            .collect();
        assert_eq!(
            destinations,
            vec![(seed, Verb::FindNode { target: old.id })],
            "the failed carrier must send point resolution to the independent live peer"
        );
        assert!(
            !node.rings[&ring]
                .ring
                .book()
                .contacts()
                .iter()
                .any(|entry| entry.peer == old),
            "the failed carrier retires the old pair after both paths have failed"
        );
        assert!(node.asks.owns(pull));
        let query = holder_query(&lookup, seed, old);
        // A new NODES response which names the failed pair alongside the
        // replacement may not redirect the current reach back to the old path.
        let found = receive_answer(
            &mut node,
            query,
            Response::Nodes(vec![
                NodeInfo {
                    id: old.id,
                    pointer: old.pointer,
                },
                NodeInfo {
                    id: replacement.id,
                    pointer: replacement.pointer,
                },
            ]),
            &mut entropy,
        );
        let retry = only_send(&found);
        assert_eq!(retry.metadata.recipient, replacement);
        assert_eq!(
            retry.metadata.request, direct.request,
            "recovery must keep the owning ask"
        );
        assert_eq!(
            airgraph_wire::decode_verb(retry.body.as_slice()).unwrap(),
            verb
        );
        assert!(
            b03_complete(
                &mut node,
                &mut entropy,
                carried,
                NetworkOutcome::DirectUnreachable
            )
            .is_empty()
        );
        assert!(
            receive_answer(
                &mut node,
                direct,
                Response::Listing {
                    entries: vec![],
                    holder: None
                },
                &mut entropy
            )
            .is_empty()
        );
        assert!(node.asks.owns(pull));
        receive_answer(
            &mut node,
            retry.metadata,
            Response::Listing {
                entries: vec![],
                holder: None,
            },
            &mut entropy,
        );
        assert!(!node.asks.owns(pull));
    }

    #[test]
    fn p2_reach_distinguishes_the_exact_carrier_refusal_and_original_give_up() {
        for carrier_refused in [false, true] {
            let carrier = holder_peer(2);
            let seed = holder_peer(3);
            let (mut node, mut entropy, pull, _, direct, _) = index_with_namer(carrier);
            wake_contact(&mut node, direct.request.context.ring, seed);
            let carry = b03_complete(
                &mut node,
                &mut entropy,
                direct,
                NetworkOutcome::DirectUnreachable,
            );
            assert_eq!(only_send(&carry).metadata.recipient, carrier);
            let carried = NetworkMetadata {
                path: NetworkPath::Carried { carrier },
                ..direct
            };
            assert!(
                b03_complete(
                    &mut node,
                    &mut entropy,
                    carried,
                    NetworkOutcome::CarrierRefused { by: seed }
                )
                .is_empty()
            );
            assert!(node.asks.owns(pull));
            let outcome = if carrier_refused {
                NetworkOutcome::CarrierRefused { by: carrier }
            } else {
                NetworkOutcome::Refused
            };
            let effects = b03_complete(&mut node, &mut entropy, carried, outcome);
            if carrier_refused {
                let query = holder_query(&effects, seed, direct.recipient);
                assert!(node.asks.owns(pull));
                assert!(
                    b03_complete(&mut node, &mut entropy, carried, NetworkOutcome::GaveUp)
                        .is_empty()
                );
                assert!(
                    receive_answer(&mut node, query, b03_nodes(direct.recipient), &mut entropy)
                        .is_empty()
                );
            } else {
                assert!(effects.is_empty());
            }
            assert!(!node.asks.owns(pull));
            assert!(node.contact_resolutions.is_empty());
            assert!(
                b03_complete(&mut node, &mut entropy, carried, NetworkOutcome::GaveUp).is_empty()
            );
        }
    }

    mod p2_reader_walk {
        use super::*;

        struct WalkEntropy {
            draws: VecDeque<u64>,
            requests: Sequence,
        }

        impl Entropy for WalkEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                if bytes.len() == 8 {
                    bytes.copy_from_slice(&self.draws.pop_front().unwrap_or(0).to_be_bytes());
                    Ok(())
                } else {
                    self.requests.fill(bytes)
                }
            }
        }

        fn settled(peers: &[Peer], holders: &[Peer]) -> (Node, WalkEntropy, PullId, Shelf) {
            let (mut node, requests, pull, shelf) = pull_input();
            node.online = true;
            let key = node.config.rings[0].key;
            for &peer in peers {
                wake_contact(&mut node, key, peer);
            }
            let discovery = node.pulls.get_mut(&pull).unwrap();
            discovery.walk = NamedLookup::from_lookup(Lookup::new(shelf.key(), peers.to_vec()));
            while !discovery.walk.lookup.settled() {
                for peer in discovery.walk.lookup.advance_lookup(v0::LOOKUP_ALPHA) {
                    discovery.walk.lookup.observe_reply(peer.id, &[]);
                }
            }
            discovery.pull = Pull::new(
                pull,
                discovery.pull.context,
                shelf,
                0,
                node.config.levers,
                holders.iter().map(|peer| peer.id).collect(),
            );
            (
                node,
                WalkEntropy {
                    draws: VecDeque::new(),
                    requests,
                },
                pull,
                shelf,
            )
        }

        fn sends(effects: &Effects) -> Vec<(Peer, Verb)> {
            wake_requests(effects)
                .map(|(send, verb)| (send.metadata.recipient, verb))
                .collect()
        }

        fn indexes(effects: &Effects) -> Vec<Peer> {
            sends(effects)
                .into_iter()
                .filter_map(|(peer, verb)| matches!(verb, Verb::Index { .. }).then_some(peer))
                .collect()
        }

        #[test]
        fn b08_scripted_index_order_and_monotonic_burst_fence() {
            let peers: Vec<_> = (20..25).map(holder_peer).collect();
            let (mut node, mut entropy, id, _) = settled(&peers, &[]);
            let own = node.peer_for(node.config.rings[0].key).unwrap();
            let mut original = peers.clone();
            original.push(own);
            original.sort_by_key(|peer| peer.id);
            let first = [original[1], original[2], original[3]];
            let second = [original[4], original[5], original[0]];
            entropy.draws = VecDeque::from([0, 0, 0, 0, 0, 25]);
            node.last_clock.monotonic = MonotonicTime(Duration::from_millis(100));
            let effects = node.advance_pulls(&mut entropy).unwrap();
            assert_eq!(indexes(&effects), first, "first shuffled burst");
            let [deadline] = effects
                .iter()
                .filter_map(|effect| match effect {
                    Effect::ArmDeadline(deadline) => Some(*deadline),
                    _ => None,
                })
                .collect::<Vec<_>>()[..]
            else {
                panic!("expected one burst deadline")
            };
            assert_eq!(
                deadline.at,
                DeadlineAt::Monotonic(MonotonicTime(Duration::from_millis(125)))
            );
            let context = node.context_for(node.config.rings[0].key).unwrap();
            assert_eq!(deadline.token.scope, DeadlineScope::Ring(context));
            node.last_clock.monotonic = MonotonicTime(Duration::from_millis(124));
            let tick = node
                .deadline(deadline.token, &mut entropy, &mut |_| None)
                .unwrap();
            assert!(indexes(&tick).is_empty());
            assert!(matches!(tick.as_slice(), [Effect::ArmDeadline(early)] if *early == deadline));
            assert!(indexes(&node.advance_pulls(&mut entropy).unwrap()).is_empty());
            assert_eq!(node.asks.foreground(), 3);
            node.last_clock.monotonic = MonotonicTime(Duration::from_millis(125));
            let tick = node
                .deadline(deadline.token, &mut entropy, &mut |_| None)
                .unwrap();
            assert_eq!(indexes(&tick), second, "all six members consulted once");
            assert_eq!(node.asks.foreground(), 6, "first open asks retained");
            let second_deadline = tick
                .iter()
                .find_map(|effect| match effect {
                    Effect::ArmDeadline(deadline) => Some(*deadline),
                    _ => None,
                })
                .expect("second burst sets its own fence");
            assert_eq!(
                second_deadline.at, deadline.at,
                "zero jitter still uses an owned deadline"
            );
            assert_ne!(second_deadline.token, deadline.token);
            assert!(
                indexes(
                    &node
                        .deadline(deadline.token, &mut entropy, &mut |_| None)
                        .unwrap()
                )
                .is_empty()
            );
            node.retire_pull_context(context);
            assert!(!node.pulls.contains_key(&id));
            assert!(
                node.deadline(second_deadline.token, &mut entropy, &mut |_| None)
                    .unwrap()
                    .is_empty()
            );
        }

        fn answer(
            node: &mut Node,
            request: NetworkMetadata,
            response: Response,
            entropy: &mut WalkEntropy,
        ) -> Effects {
            let bytes = response.encode().unwrap();
            let limit = ByteLimit(bytes.len());
            node.network_input(
                NetworkEnvelope {
                    metadata: NetworkMetadata {
                        origin: request.recipient,
                        recipient: request.origin,
                        origin_validation: OriginValidation::ReturnRoutable,
                        ..request
                    },
                    body: BoundedBytes::new(bytes, limit).unwrap(),
                },
                None,
                entropy,
                &mut |_| None,
            )
            .unwrap()
        }

        #[test]
        fn b09_new_holders_shuffle_the_unissued_walk_without_replacing_live_get() {
            let peers: Vec<_> = (9..15).map(holder_peer).collect();
            let (mut node, mut entropy, id, shelf) = settled(&peers, &peers[1..4]);
            let key = node.config.rings[0].key;
            let own = node.peer_for(key).unwrap();
            let pull = &mut node.pulls.get_mut(&id).unwrap().pull;
            pull.discover_members(&[peers[0].id], true);
            for peer in peers[1..].iter().chain([&own]) {
                pull.index_issued(peer.id);
            }
            let effects = node.advance_pulls(&mut entropy).unwrap();
            assert_eq!(indexes(&effects), [peers[0]]);
            let index = only_send(&effects).metadata;
            let live = only_send(&node.advance_pulls(&mut entropy).unwrap()).metadata;
            assert_eq!(live.recipient, peers[1]);
            let live_ask = node.asks.ask(live.request).unwrap();
            let after = answer(
                &mut node,
                index,
                Response::Listing {
                    entries: peers[4..]
                        .iter()
                        .map(|peer| airgraph_wire::schema::ListingEntry {
                            id: peer.id,
                            write_depth: 5,
                        })
                        .collect(),
                    holder: Some(peers[4].id),
                },
                &mut entropy,
            );
            assert!(sends(&after).is_empty(), "don't replace the live ask");
            assert_eq!(node.asks.ask(live.request), Some(live_ask));
            let mut get = live;
            for peer in [peers[3], peers[4], peers[5], peers[2]] {
                let effects = answer(
                    &mut node,
                    get,
                    Response::Data(Verb::Data {
                        shelf: shelf.placement(),
                        snapshot: [0; 16],
                        boxes: vec![],
                    }),
                    &mut entropy,
                );
                let send = only_send(&effects);
                assert_eq!(
                    send.metadata.recipient, peer,
                    "shuffled initial and newly listed holders"
                );
                assert!(matches!(
                    airgraph_wire::decode_verb(send.body.as_slice()).unwrap(),
                    Verb::Get { .. }
                ));
                assert!(node.pulls[&id].pull.writes_released());
                get = send.metadata;
            }
            assert!(
                sends(&answer(
                    &mut node,
                    get,
                    Response::Data(Verb::Data {
                        shelf: shelf.placement(),
                        snapshot: [0; 16],
                        boxes: vec![],
                    }),
                    &mut entropy
                ))
                .is_empty(),
                "duplicate holder does not get another turn"
            );
            assert!(!node.pulls.contains_key(&id));
        }

        #[test]
        fn b22_late_listing_feeds_shelf_discovery_only_with_independent_same_ring_contact() {
            for known in [true, false] {
                let indexer = holder_peer(9);
                let holder = holder_peer(10);
                let (mut node, mut entropy, id, shelf) = settled(&[indexer], &[]);
                let key = node.config.rings[0].key;
                let own = node.peer_for(key).unwrap();
                node.pulls.get_mut(&id).unwrap().pull.index_issued(own.id);
                let index = only_send(&node.advance_pulls(&mut entropy).unwrap()).metadata;
                assert_eq!(index.recipient, indexer);
                node.completion(
                    NetworkCompletion {
                        metadata: index,
                        outcome: NetworkOutcome::FinalDelivered,
                    },
                    &mut entropy,
                )
                .unwrap();
                assert_eq!(node.asks.foreground(), 0);
                assert!(node.asks.ask(index.request).is_some());
                if known {
                    wake_contact(&mut node, key, holder);
                }
                let after = answer(
                    &mut node,
                    index,
                    Response::Listing {
                        entries: vec![],
                        holder: Some(holder.id),
                    },
                    &mut entropy,
                );
                let (_, after) = split_index_indicator(after);
                let routed = if known {
                    after
                } else {
                    let query = holder_query(&after, indexer, holder);
                    assert!(
                        !node.rings[&key]
                            .ring
                            .book()
                            .contacts()
                            .iter()
                            .any(|contact| contact.peer.id == holder.id)
                    );
                    assert!(indexes(&after).is_empty());
                    // The normal ID search may obtain a route, independently
                    // of the listing. Only then can the shelf lookup start.
                    answer(&mut node, query, b03_nodes(holder), &mut entropy)
                };
                let sent: Vec<_> = wake_requests(&routed).collect();
                let [(lookup, Verb::FindNode { target }), (get, Verb::Get { .. })] =
                    sent.as_slice()
                else {
                    panic!(
                        "known listed holder re-enters the ordinary shelf-key lookup, with separate GET: {sent:?}"
                    )
                };
                assert_eq!(*target, shelf.key());
                assert_eq!(lookup.metadata.recipient, holder);
                assert_eq!(get.metadata.recipient, holder);
                let data = answer(
                    &mut node,
                    get.metadata,
                    Response::Data(Verb::Data {
                        shelf: shelf.placement(),
                        snapshot: [0; 16],
                        boxes: vec![],
                    }),
                    &mut entropy,
                );
                assert!(
                    indexes(&data).is_empty(),
                    "listing alone did not seat the holder"
                );
                assert!(
                    node.pulls[&id].pull.writes_released(),
                    "finished GET releases own writes without closing discovery"
                );
                let discovered = answer(
                    &mut node,
                    lookup.metadata,
                    Response::Nodes(vec![]),
                    &mut entropy,
                );
                assert_eq!(indexes(&discovered), [holder]);
                let last = only_send(&discovered).metadata;
                let done = answer(
                    &mut node,
                    last,
                    Response::Listing {
                        entries: vec![],
                        holder: Some(holder.id),
                    },
                    &mut entropy,
                );
                assert!(
                    sends(&done).is_empty(),
                    "repeated listing neither looks up nor asks twice"
                );
                assert!(!node.pulls.contains_key(&id));
            }
        }
    }

    mod holder_inventory {
        use super::*;
        use airgraph_wire::recognition::{RecognitionSelection, RecognitionShelf};
        use airgraph_wire::schema::Digest;

        struct FixtureEntropy(u64);

        impl Entropy for FixtureEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                for chunk in bytes.chunks_mut(32) {
                    self.0 += 1;
                    let digest = airgraph_crypto::digest::hash_raw(&self.0.to_be_bytes());
                    chunk.copy_from_slice(&digest[..chunk.len()]);
                }
                Ok(())
            }
        }

        struct Holder {
            node: Node,
            entropy: FixtureEntropy,
            shelf: Shelf,
            serial: u8,
            bodies: BTreeMap<Digest, Vec<u8>>,
            reads: Vec<Digest>,
        }

        impl Holder {
            fn new(clock: ClockSample) -> Self {
                let (mut node, _, _, _) = pull_input();
                let mut entropy = FixtureEntropy(0);
                node.initialize_rings(clock, &mut entropy).unwrap();
                node.last_clock = clock;
                node.pulls.clear();
                node.online = true;
                node.config.tenant_capacity = 1024 * 1024;
                node.new_archive_boxes = Some(Vec::new());
                let ring = &mut node.rings.values_mut().next().unwrap().ring;
                assert!(ring.joined(ring.context()));
                assert!(ring.registrations_scheduled(ring.context()));
                Self {
                    node,
                    entropy,
                    shelf: Shelf::cut(0, [0; 32]).unwrap(),
                    serial: 0,
                    bodies: BTreeMap::new(),
                    reads: Vec::new(),
                }
            }

            fn hold(&mut self, count: usize, received: WallTime) -> BTreeSet<Digest> {
                self.hold_ordered(count, received).into_iter().collect()
            }

            fn calendar_before_expiry(&mut self, before: ClockSample) {
                // Service the ordinary calendar after readable requests and
                // before deliberately crossing the archive cut.
                let effects = self
                    .node
                    .step(Input::ClockAdvanced, before, &mut self.entropy)
                    .unwrap();
                for effect in effects {
                    assert!(matches!(effect, Effect::ArmDeadline(Deadline {
                        token: DeadlineToken { scope: DeadlineScope::Ring(context), .. },
                        at: DeadlineAt::Calendar(at),
                    }) if self.node.context_for(context.ring) == Some(context) && at > before.wall));
                }
            }

            fn hold_ordered(&mut self, count: usize, received: WallTime) -> Vec<Digest> {
                let cohort = Node::network_epoch(ClockSample {
                    wall: received,
                    ..self.node.last_clock
                });
                let mut ids = Vec::new();
                let mut seen = BTreeSet::new();
                for _ in 0..count {
                    let boxed = make_heartbeat(cohort, 1, &mut self.entropy).unwrap();
                    assert!(seen.insert(boxed.id()));
                    ids.push(boxed.id());
                    let descriptor = boxed.archive_descriptor();
                    assert!(
                        self.bodies
                            .insert(boxed.body_hash(), boxed.into_bytes())
                            .is_none()
                    );
                    self.node.hold_box((self.shelf, descriptor, received));
                }
                self.node.restore_tenants();
                ids
            }

            fn get(
                &mut self,
                token: u8,
                clock: ClockSample,
                recognition: Recognition,
            ) -> Option<Response> {
                self.get_on(self.node.config.rings[0].key, token, clock, recognition)
            }

            fn get_on(
                &mut self,
                ring: RingKey,
                token: u8,
                clock: ClockSample,
                recognition: Recognition,
            ) -> Option<Response> {
                self.get_bytes_on(ring, token, clock, recognition)
                    .map(|bytes| Response::decode(&bytes).unwrap())
            }

            fn get_bytes_on(
                &mut self,
                ring: RingKey,
                token: u8,
                clock: ClockSample,
                recognition: Recognition,
            ) -> Option<Vec<u8>> {
                self.serial += 1;
                self.reads.clear();
                let metadata = NetworkMetadata {
                    request: RequestToken {
                        context: self.node.context_for(ring).unwrap(),
                        id: RequestId([token; 32]),
                    },
                    origin: holder_peer(90),
                    recipient: self.node.peer_for(ring).unwrap(),
                    path: NetworkPath::Direct,
                    origin_validation: OriginValidation::ReturnRoutable,
                    reverse_path: Some(ReversePathToken([self.serial; 32])),
                };
                let bytes = Verb::Get {
                    shelf: self.shelf.placement(),
                    recognition,
                }
                .encode()
                .unwrap();
                let len = bytes.len();
                let effects = self
                    .node
                    .step_with_archive(
                        Input::Network(NetworkEnvelope {
                            metadata,
                            body: BoundedBytes::new(bytes, ByteLimit(len)).unwrap(),
                        }),
                        clock,
                        &mut self.entropy,
                        &mut |hash| {
                            self.reads.push(hash);
                            self.bodies.get(&hash).cloned()
                        },
                    )
                    .unwrap();
                if effects.is_empty() {
                    return None;
                }
                let reply = only_send(&effects);
                assert_eq!(reply.metadata.request, metadata.request);
                assert_eq!(reply.metadata.reverse_path, metadata.reverse_path);
                Some(reply.body.as_slice().to_vec())
            }

            fn bloom(
                &mut self,
                token: u8,
                clock: ClockSample,
                ids: &BTreeSet<Digest>,
            ) -> Recognition {
                let fingerprint = fingerprint(ids);
                let Some(Response::RecognitionChallenge { salt }) =
                    self.get(token, clock, Recognition::Fingerprint(fingerprint))
                else {
                    panic!("unknown inventory must receive a challenge");
                };
                let mut bloom = Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap();
                for id in ids {
                    bloom.insert_digest(&hash_canonical(&bloom_preimage(&salt, id)).unwrap());
                }
                Recognition::Bloom {
                    fingerprint,
                    bloom: Box::new(bloom),
                }
            }

            fn high_risk(&mut self, token: u8, clock: ClockSample) -> Recognition {
                let mut entropy = FixtureEntropy(1 << 40);
                let ids = (0..768)
                    .map(|_| {
                        make_heartbeat(Node::network_epoch(clock), 1, &mut entropy)
                            .unwrap()
                            .id()
                    })
                    .collect();
                let recognition = self.bloom(token, clock, &ids);
                assert!(high_risk_salt(&recognition).is_some());
                recognition
            }

            fn data(
                &mut self,
                token: u8,
                clock: ClockSample,
                recognition: Recognition,
                expected: Fingerprint,
            ) -> BTreeSet<Digest> {
                self.ordered_data(token, clock, recognition, expected)
                    .into_iter()
                    .collect()
            }

            fn ordered_data(
                &mut self,
                token: u8,
                clock: ClockSample,
                recognition: Recognition,
                expected: Fingerprint,
            ) -> Vec<Digest> {
                let reply = self.get(token, clock, recognition);
                let Some(Response::Data(Verb::Data {
                    shelf,
                    snapshot,
                    boxes,
                })) = reply
                else {
                    panic!("expected DATA for token {token}, got {reply:?}");
                };
                assert_eq!(shelf, self.shelf.placement());
                assert_eq!(snapshot, expected);
                assert!(boxes.len() <= v0::BATCH);
                let mut seen = BTreeSet::new();
                boxes
                    .into_iter()
                    .map(|bytes| {
                        let boxed = VerifiedBox::verify(bytes, self.shelf).unwrap();
                        assert_eq!(self.bodies.get(&boxed.body_hash()).unwrap(), boxed.bytes());
                        assert!(seen.insert(boxed.id()), "repeated ID within a page");
                        boxed.id()
                    })
                    .collect()
            }
        }

        fn fingerprint(ids: &BTreeSet<Digest>) -> Fingerprint {
            fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage(ids.iter().copied())).unwrap(),
            )
        }

        #[test]
        fn p3_serving_recognition_uniform_sampler_preserves_the_inventory() {
            struct Draws(VecDeque<u64>);
            impl Entropy for Draws {
                fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                    bytes.copy_from_slice(
                        &self
                            .0
                            .pop_front()
                            .expect("one configured draw")
                            .to_be_bytes(),
                    );
                    Ok(())
                }
            }

            let mut draws = Draws(VecDeque::from([u64::MAX, 1]));
            assert_eq!(serving_index(3, &mut draws).unwrap(), 1);
            assert!(draws.0.is_empty());
            let ids: Vec<_> = (0..v0::BATCH + 2).map(|n| [n as u8; 32]).collect();
            let original = ids.clone();
            let mut draws = Draws(VecDeque::from(vec![0; v0::BATCH]));
            let selected =
                sample_serving_difference(&ids, KnownIds::Sorted(&ids[..1]), &mut draws).unwrap();
            assert_eq!(selected.len(), v0::BATCH);
            assert_eq!(
                selected.iter().copied().collect::<BTreeSet<_>>(),
                ids[2..].iter().copied().collect()
            );
            assert!(draws.0.is_empty());
            assert_eq!(ids, original);
        }

        #[test]
        fn p3_selection_cursor_terminal_data_matches_progressive_first_reply() {
            use airgraph_wire::recognition::{RecognitionAsk, SnapshotHistory};

            let now = clock(Duration::from_secs(10), 1);
            let mut holder = Holder::new(now);
            let ids = holder.hold(v0::BATCH + 2, now.wall);
            let cut = fingerprint(&ids);
            let known_ids: BTreeSet<_> = ids.iter().take(2).copied().collect();
            let known = fingerprint(&known_ids);
            let ring = holder.node.config.rings[0].key;
            let history = &mut holder.node.rings.get_mut(&ring).unwrap().histories;
            history
                .entry(holder.shelf)
                .or_default()
                .remember(known, known_ids.iter().copied());
            let mut exact = SnapshotHistory::default();
            exact.remember(known, known_ids.iter().copied());
            exact.remember(cut, ids.iter().copied());

            let assert_data = |holder: &mut Holder,
                               token: u8,
                               request: Recognition,
                               ask: &mut RecognitionAsk,
                               count: usize| {
                let mut randomized_ids: Vec<_> = ids.iter().copied().collect();
                shuffle(&mut randomized_ids, &mut FixtureEntropy(holder.entropy.0)).unwrap();
                let RecognitionSelection::Boxes(selected) = ask
                    .select(
                        [token; 32],
                        &request,
                        RecognitionShelf {
                            fingerprint: cut,
                            randomized_ids: &randomized_ids,
                            history: &exact,
                        },
                        [0; v0::BLOOM_SALT_BYTES],
                        |salt, id| hash_canonical(&bloom_preimage(salt, id)).unwrap(),
                    )
                    .unwrap()
                else {
                    panic!("progressive first reply must be DATA")
                };
                assert_eq!(selected.len(), count);
                let actual = holder.ordered_data(token, now, request, cut);
                assert_eq!(
                    actual.iter().copied().collect::<BTreeSet<_>>(),
                    selected.into_iter().collect(),
                );
                let hashes: Vec<_> = actual
                    .iter()
                    .map(|id| {
                        holder.node.tenants[&holder.shelf]
                            .visible_member(holder.shelf, id)
                            .unwrap()
                            .body_hash()
                    })
                    .collect();
                assert_eq!(holder.reads, hashes);
                assert!(holder.node.recognition.is_empty(), "DATA is terminal");
            };

            assert_data(
                &mut holder,
                1,
                Recognition::Fingerprint(known),
                &mut RecognitionAsk::new([1; 32]),
                v0::BATCH,
            );
            assert_data(
                &mut holder,
                2,
                Recognition::Fingerprint(cut),
                &mut RecognitionAsk::new([2; 32]),
                0,
            );

            let unknown = fingerprint(&BTreeSet::from([ids.iter().next().copied().unwrap()]));
            let Some(Response::RecognitionChallenge { salt }) =
                holder.get(3, now, Recognition::Fingerprint(unknown))
            else {
                panic!("unknown inventory must receive a challenge");
            };
            assert_eq!(
                holder.get(3, now, Recognition::Fingerprint(unknown)),
                Some(Response::RecognitionChallenge { salt })
            );
            let mut bloom = Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap();
            for id in &known_ids {
                bloom.insert_digest(&hash_canonical(&bloom_preimage(&salt, id)).unwrap());
            }
            assert!(!bloom.has_high_false_positive_risk());
            let mut wrong = bloom.clone();
            wrong.salt[0] ^= 1;
            let fallback = |bloom| Recognition::Bloom {
                fingerprint: unknown,
                bloom: Box::new(bloom),
            };
            for (token, request) in [(4, fallback(bloom.clone())), (3, fallback(wrong))] {
                assert_eq!(
                    holder.get(token, now, request),
                    Some(Response::Refused { closer: vec![] })
                );
                assert!(holder.reads.is_empty());
                assert_eq!(holder.node.recognition.len(), 1);
            }
            let mut ask = RecognitionAsk::new([3; 32]);
            assert_eq!(
                ask.select(
                    [3; 32],
                    &Recognition::Fingerprint(unknown),
                    RecognitionShelf {
                        fingerprint: cut,
                        randomized_ids: &[],
                        history: &exact
                    },
                    salt,
                    |_, _| unreachable!()
                )
                .unwrap(),
                RecognitionSelection::Challenge {
                    token: [3; 32],
                    salt
                }
            );
            assert_data(&mut holder, 3, fallback(bloom.clone()), &mut ask, v0::BATCH);
            assert_eq!(
                holder.get(3, now, fallback(bloom)),
                Some(Response::Refused { closer: vec![] })
            );

            let history = &mut holder.node.rings.get_mut(&ring).unwrap().histories;
            history
                .get_mut(&holder.shelf)
                .unwrap()
                .remember(cut, known_ids);
            assert!(
                matches!(
                    holder.get(5, now, Recognition::Fingerprint(cut)),
                    Some(Response::RecognitionChallenge { .. })
                ),
                "an ambiguous matching short fingerprint still needs a challenge"
            );
            assert!(holder.reads.is_empty());
        }

        #[test]
        fn p3_selection_cursor_refused_repeat_keeps_finite_owner() {
            let now = clock(Duration::from_secs(10), 1);
            let mut holder = Holder::new(now);
            let ids = holder.hold(v0::BATCH + 2, now.wall);
            let cut = fingerprint(&ids);
            let bloom = holder.high_risk(1, now);
            let first = holder.data(1, now, bloom.clone(), cut);
            assert_eq!(first.len(), v0::BATCH);
            assert_eq!(
                holder.get(1, now, Recognition::Fingerprint(cut)),
                Some(Response::Refused { closer: vec![] })
            );
            assert_eq!(
                holder.data(1, now, bloom, cut),
                ids.difference(&first).copied().collect()
            );
        }

        #[test]
        fn p3_serving_recognition_reuses_current_and_archive_cuts() {
            use crate::recognition_history::ServingProjection;
            use crate::tenant::get_serving_work::{Work, observe};

            let now = clock(Duration::from_secs(10), 1);
            let mut holder = Holder::new(now);
            holder.node.config.tenant_capacity = usize::MAX;
            let known = holder.hold(4 * v0::BATCH, now.wall);
            let seen = fingerprint(&known);
            let mut facts: Vec<_> = known
                .iter()
                .enumerate()
                .map(|(i, &id)| ServingLifetime {
                    id,
                    projection: ServingProjection::Shared { paid: holder.shelf },
                    admitted: i as u64 + 1,
                    removed: None,
                })
                .collect();
            holder
                .node
                .set_archive_recognition(Some(facts.clone()), None);
            assert!(
                holder
                    .ordered_data(1, now, Recognition::Fingerprint(seen), seen)
                    .is_empty()
            );

            let (empty, matched) =
                observe(|| holder.ordered_data(2, now, Recognition::Fingerprint(seen), seen));
            assert!(empty.is_empty() && holder.reads.is_empty());
            let (challenge, unknown) =
                observe(|| holder.get(3, now, Recognition::Fingerprint([200; 16])));
            assert!(matches!(
                challenge,
                Some(Response::RecognitionChallenge { .. })
            ));
            assert!(holder.reads.is_empty());

            let other = RingKey {
                connection: ConnectionId(999),
                family: AddressFamily::Ipv4,
            };
            let first_unrelated = facts.len() as u64 + 1;
            facts.extend((0..64).map(|i| ServingLifetime {
                id: [i; 32],
                projection: ServingProjection::Mailbox {
                    ring: other,
                    shelf: holder.shelf,
                },
                admitted: first_unrelated + u64::from(i),
                removed: None,
            }));
            holder.node.set_archive_recognition(Some(facts), None);
            let (same, unrelated) =
                observe(|| holder.ordered_data(4, now, Recognition::Fingerprint(seen), seen));
            assert!(same.is_empty() && holder.reads.is_empty());

            let inserted = holder.hold(1, now.wall);
            let new = fingerprint(&known.union(&inserted).copied().collect());
            let (data, changed) =
                observe(|| holder.ordered_data(5, now, Recognition::Fingerprint(seen), new));
            assert_eq!(data, inserted.iter().copied().collect::<Vec<_>>());
            assert_eq!(holder.reads.len(), 1);
            let (data, one) =
                observe(|| holder.ordered_data(6, now, Recognition::Fingerprint(seen), new));
            assert_eq!(data, inserted.iter().copied().collect::<Vec<_>>());
            assert_eq!((&one.selected, holder.reads.len()), (&data, 1));
            assert_eq!(changed.serving_hashes, 1);

            let counts = |work: &Work| {
                [
                    work.projected,
                    work.serving_hashes,
                    work.known_ids_copied,
                    work.archive_rebuilds,
                    work.shuffled_ids,
                ]
            };
            let observed = [
                counts(&matched),
                counts(&unknown),
                counts(&unrelated),
                counts(&one),
            ];
            eprintln!("GET projected/hash/known copies/archive rebuild/shuffled: {observed:?}");
            assert_eq!(
                observed, [[0; 5]; 4],
                "unchanged GET must reuse exact ID and archive cuts"
            );
        }

        #[test]
        fn p3_serving_recognition_paid_key_visibility_deltas() {
            use crate::tenant::get_serving_work::observe;

            let now = clock(Duration::from_secs(10), 1);
            let epoch = Node::network_epoch(now);
            let mut holder = Holder::new(now);
            holder.node.config.tenant_capacity = usize::MAX;
            let first = make_heartbeat(epoch, 1, &mut holder.entropy).unwrap();
            let paid = first.placement();
            // The requested depth is longer than the paid depth. Its padded
            // key still depends on this tenant, not on the opposite prefix.
            holder.shelf = Shelf::cut(16, paid.key()).unwrap();
            let sibling = Shelf::cut(1, [!paid.key()[0]; 32]).unwrap();
            let mut targets = vec![first];
            let mut unrelated = Vec::new();
            while targets.len() < 2 || unrelated.len() < 64 {
                let boxed = make_heartbeat(epoch, 1, &mut holder.entropy).unwrap();
                if holder.shelf.covers(boxed.placement()) && targets.len() < 2 {
                    targets.push(boxed);
                } else if sibling.covers(boxed.placement()) && unrelated.len() < 64 {
                    unrelated.push(boxed);
                }
            }
            let [first, second]: [VerifiedBox; 2] = targets.try_into().unwrap();
            let (first_id, second_id) = (first.id(), second.id());
            let first_fp = fingerprint(&BTreeSet::from([first_id]));
            let second_fp = fingerprint(&BTreeSet::from([second_id]));
            let both = fingerprint(&BTreeSet::from([first_id, second_id]));
            let empty = empty_fingerprint().unwrap();
            let (first_hash, second_hash) = (first.body_hash(), second.body_hash());
            for boxed in [&first, &second] {
                holder
                    .bodies
                    .insert(boxed.body_hash(), boxed.bytes().to_vec());
            }
            assert!(
                holder
                    .ordered_data(1, now, Recognition::Fingerprint(empty), empty)
                    .is_empty()
            );
            assert_eq!(
                holder
                    .node
                    .merge_tenant(paid, vec![first.into_archive()], now.wall)
                    .new_boxes,
                1
            );
            assert_eq!(
                holder.ordered_data(2, now, Recognition::Fingerprint(empty), first_fp),
                [first_id]
            );
            assert_eq!(holder.reads, [first_hash]);
            assert_eq!(
                holder
                    .node
                    .merge_tenant(sibling, unrelated, now.wall)
                    .new_boxes,
                64
            );
            let (same, work) = observe(|| {
                holder.ordered_data(3, now, Recognition::Fingerprint(first_fp), first_fp)
            });
            assert!(same.is_empty() && holder.reads.is_empty());
            assert_eq!(
                (work.projected, work.serving_hashes, work.shuffled_ids),
                (0, 0, 0)
            );

            let later = WallTime(now.wall.0 + Duration::from_secs(1));
            assert_eq!(
                holder
                    .node
                    .merge_tenant(paid, vec![second.into_archive()], later)
                    .new_boxes,
                1
            );
            assert_eq!(
                holder.ordered_data(4, now, Recognition::Fingerprint(first_fp), both),
                [second_id]
            );
            assert_eq!(holder.reads, [second_hash]);
            holder.node.withhold_tenant_boxes(paid, &[second_id]);
            assert!(
                holder
                    .ordered_data(5, now, Recognition::Fingerprint(first_fp), first_fp)
                    .is_empty()
            );
            assert!(holder.reads.is_empty());
            holder.node.release_serving_withhold();
            assert_eq!(
                holder.ordered_data(6, now, Recognition::Fingerprint(first_fp), both),
                [second_id]
            );
            assert_eq!(holder.reads, [second_hash]);
            holder
                .node
                .expire_tenants(WallTime(now.wall.0 + Node::ttl()));
            assert_eq!(
                holder.ordered_data(7, now, Recognition::Fingerprint(first_fp), second_fp),
                [second_id]
            );
            assert_eq!(holder.reads, [second_hash]);
        }

        #[test]
        fn p3_serving_recognition_ordinal_changes_and_authoritative_empty() {
            use crate::recognition_history::ServingProjection;
            use crate::tenant::get_serving_work::observe;

            let now = clock(Duration::from_secs(10), 1);
            let mut holder = Holder::new(now);
            let ids = holder.hold(1, now.wall);
            let id = *ids.first().unwrap();
            let seen = fingerprint(&ids);
            let empty = empty_fingerprint().unwrap();
            let first = ServingLifetime {
                id,
                projection: ServingProjection::Shared { paid: holder.shelf },
                admitted: 1,
                removed: None,
            };
            holder.node.set_archive_recognition(Some(vec![first]), None);
            assert!(
                holder
                    .ordered_data(1, now, Recognition::Fingerprint(seen), seen)
                    .is_empty()
            );

            let second = ServingLifetime {
                admitted: 2,
                ..first
            };
            holder
                .node
                .set_archive_recognition(Some(vec![first, second]), None);
            let (same, work) =
                observe(|| holder.ordered_data(2, now, Recognition::Fingerprint(seen), seen));
            assert!(same.is_empty() && holder.reads.is_empty());
            assert_eq!((work.serving_hashes, work.archive_rebuilds), (0, 1));
            holder.node.withhold_tenant_boxes(holder.shelf, &[id]);
            let entropy_before = holder.entropy.0;
            assert!(
                holder
                    .ordered_data(3, now, Recognition::Fingerprint(seen), empty)
                    .is_empty()
            );
            assert_eq!(holder.entropy.0, entropy_before);

            holder
                .node
                .expire_tenants(WallTime(now.wall.0 + Node::ttl()));
            holder.node.set_archive_recognition(
                Some(vec![
                    ServingLifetime {
                        removed: Some(3),
                        ..first
                    },
                    ServingLifetime {
                        removed: Some(4),
                        ..second
                    },
                ]),
                Some(2),
            );
            let (challenge, work) = observe(|| holder.get(4, now, Recognition::Fingerprint(seen)));
            assert!(matches!(
                challenge,
                Some(Response::RecognitionChallenge { .. })
            ));
            assert_eq!(
                (
                    work.archive_rebuilds,
                    work.shuffled_ids,
                    holder.entropy.0 - entropy_before
                ),
                (1, 0, 1)
            );
            assert_eq!(
                holder.get(4, now, Recognition::Fingerprint(seen)),
                challenge
            );
            assert_eq!(holder.entropy.0 - entropy_before, 1);
            assert!(holder.reads.is_empty());
            assert!(
                holder
                    .ordered_data(5, now, Recognition::Fingerprint(empty), empty)
                    .is_empty()
            );
        }

        #[test]
        fn p3_get_serving_does_not_clone_the_shelf() {
            use crate::tenant::get_serving_work::observe;

            let now = clock(Duration::from_secs(10), 1);
            let mut holder = Holder::new(now);
            holder.node.config.tenant_capacity = usize::MAX;
            let ids = holder.hold(4 * v0::BATCH, now.wall);
            let cut = fingerprint(&ids);
            let absent = [200; 16];
            let (challenge, challenge_work) =
                observe(|| holder.get(1, now, Recognition::Fingerprint(absent)));
            let Some(Response::RecognitionChallenge { salt }) = challenge else {
                panic!("expected a recognition challenge");
            };
            assert!(holder.reads.is_empty());
            let (empty, empty_work) =
                observe(|| holder.ordered_data(2, now, Recognition::Fingerprint(cut), cut));
            assert!(empty.is_empty());
            assert!(holder.reads.is_empty());
            // Scope the observer to the GET step, not validation of the reply.
            let (data, data_work) = observe(|| {
                holder.ordered_data(
                    1,
                    now,
                    Recognition::Bloom {
                        fingerprint: absent,
                        bloom: Box::new(Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap()),
                    },
                    cut,
                )
            });
            assert_eq!(data.len(), v0::BATCH);
            assert!(data.iter().all(|id| ids.contains(id)));
            let selected_hashes: Vec<_> = data
                .iter()
                .map(|id| {
                    holder
                        .node
                        .state
                        .held
                        .iter()
                        .find(|(_, boxed, _)| boxed.id() == *id)
                        .unwrap()
                        .1
                        .body_hash()
                })
                .collect();
            assert_eq!(holder.reads, selected_hashes);
            assert_eq!(
                [
                    challenge_work.projected,
                    empty_work.projected,
                    data_work.projected
                ],
                [4 * v0::BATCH, 0, 0]
            );
            assert!(challenge_work.selected.is_empty());
            assert!(empty_work.selected.is_empty());
            assert_eq!(data_work.selected, data);
            eprintln!(
                "GET challenge/empty/batch: projected=128/0/0, clones=0/0/0, lookups=0/0/32, archive reads=0/0/32"
            );
            assert_eq!(
                [
                    challenge_work.descriptor_clones,
                    empty_work.descriptor_clones,
                    data_work.descriptor_clones
                ],
                [0; 3],
                "descriptor clones on challenge, empty DATA and a full DATA batch"
            );
        }

        #[test]
        fn p3_get_serving_reads_only_the_live_selected_members_of_a_finite_cut() {
            use crate::recognition_history::ServingProjection;
            use crate::tenant::get_serving_work::observe;

            let ttl = Node::ttl();
            let before = clock(ttl + Duration::from_secs(1), 4);
            let mut holder = Holder::new(before);
            let mut ordered = holder.hold_ordered(1, WallTime(Duration::from_secs(2)));
            let expired = ordered[0];
            ordered.extend(holder.hold_ordered(v0::BATCH + 2, before.wall));
            let projection = ServingProjection::Shared { paid: holder.shelf };
            holder.node.set_archive_recognition(
                Some(
                    ordered
                        .iter()
                        .enumerate()
                        .map(|(i, &id)| ServingLifetime {
                            id,
                            projection,
                            admitted: i as u64 + 1,
                            removed: None,
                        })
                        .collect(),
                ),
                None,
            );
            let cut = fingerprint(&ordered.iter().copied().collect());
            ordered.reverse();

            let bloom = holder.high_risk(1, before);
            assert!(holder.reads.is_empty());
            let mut wrong = bloom.clone();
            let Recognition::Bloom { bloom: bad, .. } = &mut wrong else {
                unreachable!()
            };
            bad.salt[0] ^= 1;
            assert_eq!(
                holder.get(1, before, wrong.clone()),
                Some(Response::Refused { closer: vec![] })
            );
            assert!(holder.reads.is_empty());
            let first = holder.ordered_data(1, before, bloom.clone(), cut);
            assert_eq!(first, ordered[..v0::BATCH]);
            assert_eq!(holder.reads.len(), first.len());

            holder.calendar_before_expiry(before);
            let cutoff = clock(ttl + Duration::from_secs(2), 5);
            let erase = holder
                .node
                .step(Input::ClockAdvanced, cutoff, &mut holder.entropy)
                .unwrap();
            assert!(
                holder
                    .node
                    .step(persistence_receipt(erase), cutoff, &mut holder.entropy)
                    .unwrap()
                    .is_empty()
            );
            let [withheld, survivor, last] = ordered[v0::BATCH..] else {
                panic!("three frozen candidates after the first page")
            };
            assert_eq!(last, expired);
            let late = holder.hold_ordered(1, cutoff.wall)[0];
            holder
                .node
                .tenants
                .get_mut(&holder.shelf)
                .unwrap()
                .withhold_boxes(&[withheld]);

            let (refused, refused_work) = observe(|| holder.get(1, cutoff, wrong));
            assert_eq!(refused, Some(Response::Refused { closer: vec![] }));
            assert!(holder.reads.is_empty() && refused_work.selected.is_empty());
            assert_eq!(refused_work.projected, 0);
            let (page, page_work) = observe(|| holder.ordered_data(1, cutoff, bloom.clone(), cut));
            assert_eq!(page, [survivor]);
            assert!(!page.contains(&late));
            let hash = holder.node.tenants[&holder.shelf]
                .visible_member(holder.shelf, &survivor)
                .unwrap()
                .body_hash();
            assert_eq!(holder.reads, [hash]);
            assert_eq!(page_work.selected, [withheld, survivor, expired]);
            assert_eq!((page_work.projected, page_work.descriptor_clones), (0, 0));
            let (last, last_work) = observe(|| holder.ordered_data(1, cutoff, bloom, cut));
            assert!(last.is_empty());
            assert!(holder.reads.is_empty() && last_work.selected.is_empty());
            assert_eq!((last_work.projected, last_work.descriptor_clones), (0, 0));
            eprintln!(
                "finite continuation: projected=0, clones=0, selected lookups=3, archive reads=1; terminator all zero"
            );
        }

        #[test]
        fn p3_get_serving_keeps_first_visible_owner_and_the_request_ring_mailbox() {
            use airgraph_crypto::{
                Secret,
                digest::mine_outer_postage,
                sign::{public_key, sign},
            };
            use airgraph_wire::schema::BoxFrame;

            fn same_id_variant(original: &VerifiedBox, marker: u8) -> VerifiedBox {
                let mut frame = BoxFrame::decode(original.bytes()).unwrap();
                let seed = Secret::new([marker; 32]);
                frame.outer_key = public_key(&seed);
                frame.outer_sig = sign(&seed, &frame.wire_piece);
                frame.proof = mine_outer_postage(&frame).unwrap();
                let variant = VerifiedBox::verify(frame.encode(), original.placement()).unwrap();
                assert_eq!(variant.id(), original.id());
                assert_ne!(variant.body_hash(), original.body_hash());
                variant
            }

            let now = clock(Duration::from_secs(10), 1);
            let mut holder = Holder::new(now);
            let first = holder.node.config.rings[0].key;
            let second = RingKey {
                connection: ConnectionId(2),
                ..first
            };
            holder.node.config.deposit_capacity = 1024 * 1024;
            holder.node.config.rings.push(RingConfig {
                key: second,
                pointer: "192.0.2.2:1700".parse().unwrap(),
                seeds: vec![],
            });
            holder
                .node
                .initialize_rings(now, &mut holder.entropy)
                .unwrap();
            for work in holder.node.rings.values_mut() {
                assert!(work.ring.joined(work.ring.context()));
                assert!(work.ring.registrations_scheduled(work.ring.context()));
            }
            let ordinary = make_heartbeat(0, 1, &mut holder.entropy).unwrap();
            let additional = same_id_variant(&ordinary, 2);
            let orphan = same_id_variant(&ordinary, 3);
            let id = ordinary.id();
            let shelf = holder.shelf;
            for owner in [&ordinary, &additional] {
                holder
                    .node
                    .hold_box((shelf, owner.archive_descriptor(), now.wall));
            }
            holder.node.restore_tenants();
            assert_eq!(
                holder
                    .node
                    .rings
                    .get_mut(&first)
                    .unwrap()
                    .directory
                    .admit_deposit(shelf, 0, orphan.archive_descriptor(), &[]),
                Admission::Accepted
            );
            for owner in [&ordinary, &additional, &orphan] {
                holder
                    .bodies
                    .insert(owner.body_hash(), owner.bytes().to_vec());
            }
            let cut = fingerprint(&BTreeSet::from([id]));
            let empty = empty_fingerprint().unwrap();
            for (token, ring, expected, rebuild) in [
                (1, first, Some(&ordinary), true),
                (2, second, Some(&ordinary), true),
                (3, first, Some(&orphan), false),
                (4, second, None, true),
                (5, first, Some(&ordinary), false),
                (6, second, Some(&ordinary), true),
            ] {
                if token == 3 {
                    holder.node.withhold_tenant_boxes(shelf, &[id]);
                }
                if token == 5 {
                    holder.node.release_serving_withhold();
                }
                holder
                    .node
                    .rings
                    .get_mut(&ring)
                    .unwrap()
                    .histories
                    .entry(shelf)
                    .or_default()
                    .remember(empty, []);
                let (data, work) = crate::tenant::get_serving_work::observe(|| {
                    holder.get_on(ring, token, now, Recognition::Fingerprint(empty))
                });
                let Some(Response::Data(Verb::Data {
                    shelf: served,
                    snapshot,
                    boxes,
                })) = data
                else {
                    panic!("ring {ring:?}, token {token}: expected DATA");
                };
                assert_eq!(served, shelf.placement());
                assert_eq!(snapshot, if expected.is_some() { cut } else { empty });
                assert_eq!(boxes.len(), usize::from(expected.is_some()));
                if let Some(expected) = expected {
                    assert!(
                        boxes[0] == expected.bytes(),
                        "wrong owner on ring {ring:?}, token {token}"
                    );
                }
                assert_eq!(
                    holder.reads,
                    expected
                        .map(VerifiedBox::body_hash)
                        .into_iter()
                        .collect::<Vec<_>>()
                );
                assert_eq!(work.serving_hashes, usize::from(rebuild));
                assert_eq!(work.projected, usize::from(rebuild && expected.is_some()));
                assert_eq!(
                    work.selected,
                    expected
                        .map(VerifiedBox::id)
                        .into_iter()
                        .collect::<Vec<_>>()
                );
                assert_eq!(work.descriptor_clones, 0);
            }
        }

        fn clock(wall: Duration, seconds: u64) -> ClockSample {
            ClockSample {
                wall: WallTime(wall),
                monotonic: MonotonicTime(Duration::from_secs(seconds)),
            }
        }

        #[test]
        fn r1_newest_first_freezes_exact_data_pages_at_the_bloom_repeat() {
            use crate::recognition_history::ServingProjection;

            let ttl = Node::ttl();
            let before = clock(ttl + Duration::from_secs(1), 4);
            let mut holder = Holder::new(before);
            let [expiring] = holder
                .hold_ordered(1, WallTime(Duration::from_secs(2)))
                .try_into()
                .unwrap();
            let unranked = holder.hold(3, before.wall);
            let mut admitted = vec![expiring];
            admitted.extend(holder.hold_ordered(2 * v0::BATCH, before.wall));
            let bloom = holder.high_risk(1, before);

            // The newest body arrived after the challenge but before its
            // repeat. All other live admissions share its receipt second.
            let newest = holder.hold_ordered(1, before.wall)[0];
            admitted.push(newest);
            holder.entropy = FixtureEntropy(1 << 32);
            let projection = ServingProjection::Shared { paid: holder.shelf };
            let mut facts: Vec<_> = admitted
                .iter()
                .enumerate()
                .map(|(i, &id)| ServingLifetime {
                    id,
                    projection,
                    admitted: i as u64 + 1,
                    removed: None,
                })
                .collect();
            holder
                .node
                .set_archive_recognition(Some(facts.clone()), None);

            let mut ids: Vec<_> = admitted
                .iter()
                .copied()
                .chain(unranked.iter().copied())
                .collect();
            ids.sort_unstable();
            let cut = fingerprint(&ids.iter().copied().collect());
            shuffle(&mut ids, &mut FixtureEntropy(holder.entropy.0)).unwrap();
            let mut ordered: Vec<_> = admitted.iter().rev().copied().collect();
            ordered.extend(ids.into_iter().filter(|id| unranked.contains(id)));
            let first = holder.ordered_data(1, before, bloom.clone(), cut);
            assert_eq!(
                first.first(),
                Some(&newest),
                "page one did not lead with the newest durable ID"
            );
            assert_eq!(first, ordered[..v0::BATCH]);

            holder.calendar_before_expiry(before);
            let cutoff = clock(ttl + Duration::from_secs(2), 5);
            let erase = holder
                .node
                .step(Input::ClockAdvanced, cutoff, &mut holder.entropy)
                .unwrap();
            let receipt = persistence_receipt(erase);
            assert!(
                holder
                    .node
                    .step(receipt, cutoff, &mut holder.entropy)
                    .unwrap()
                    .is_empty()
            );
            let late = holder.hold_ordered(1, cutoff.wall)[0];
            let older = admitted[1];
            let duplicate = holder
                .node
                .state
                .held
                .iter()
                .find(|(_, boxed, _)| boxed.id() == older)
                .unwrap()
                .1
                .clone();
            holder.node.hold_box((holder.shelf, duplicate, cutoff.wall));
            holder.node.restore_tenants();
            facts[0].removed = Some(admitted.len() as u64 + 1);
            facts.extend(
                [late, older]
                    .into_iter()
                    .enumerate()
                    .map(|(i, id)| ServingLifetime {
                        id,
                        projection,
                        admitted: admitted.len() as u64 + 2 + i as u64,
                        removed: None,
                    }),
            );
            holder
                .node
                .set_archive_recognition(Some(facts), Some(admitted.len() as u64));
            let withheld = ordered[v0::BATCH];
            holder
                .node
                .tenants
                .get_mut(&holder.shelf)
                .unwrap()
                .withhold_boxes(&[withheld]);
            for page in ordered[v0::BATCH..].chunks(v0::BATCH) {
                let expected: Vec<_> = page
                    .iter()
                    .copied()
                    .filter(|id| *id != withheld && *id != expiring)
                    .collect();
                assert_eq!(holder.ordered_data(1, cutoff, bloom.clone(), cut), expected);
            }
            assert!(
                holder
                    .ordered_data(1, cutoff, bloom.clone(), cut)
                    .is_empty()
            );
            assert_eq!(
                holder.get(1, cutoff, bloom),
                Some(Response::Refused { closer: vec![] })
            );
        }

        #[test]
        fn r1_holder_frozen_cut_skips_expired_members_and_excludes_late_arrivals() {
            let ttl = Node::ttl();
            let before = clock(ttl + Duration::from_secs(1), 4);
            let mut holder = Holder::new(before);
            let old = holder.hold(v0::BATCH + 1, WallTime(Duration::from_secs(2)));
            let live = holder.hold(v0::BATCH + 1, before.wall);
            let cut = fingerprint(&old.union(&live).copied().collect());
            let bloom = holder.high_risk(1, before);
            let first = holder.data(1, before, bloom.clone(), cut);
            assert_eq!(first.len(), v0::BATCH);
            assert!(first.iter().all(|id| old.contains(id) || live.contains(id)));

            let late = holder.hold(1, before.wall);
            holder.calendar_before_expiry(before);
            let cutoff = clock(ttl + Duration::from_secs(2), 5);
            let erase = holder
                .node
                .step(Input::ClockAdvanced, cutoff, &mut holder.entropy)
                .unwrap();
            let receipt = persistence_receipt(erase);
            assert!(
                holder
                    .node
                    .step(receipt, cutoff, &mut holder.entropy)
                    .unwrap()
                    .is_empty()
            );
            let mut remaining = live.difference(&first).copied().collect::<BTreeSet<_>>();
            // At least one previously unsent member expired and at least one survives.
            assert!(!old.is_subset(&first));
            assert!(!remaining.is_empty());
            while !remaining.is_empty() {
                let page = holder.data(1, cutoff, bloom.clone(), cut);
                assert!(
                    !page.is_empty(),
                    "false terminator with live frozen IDs left"
                );
                assert!(
                    page.iter().all(|id| remaining.remove(id)),
                    "unexpected or repeated ID"
                );
            }
            assert!(holder.data(1, cutoff, bloom.clone(), cut).is_empty());
            assert_eq!(
                holder.get(1, cutoff, bloom),
                Some(Response::Refused { closer: vec![] })
            );

            let current = fingerprint(&live.union(&late).copied().collect());
            assert_eq!(
                holder.data(2, cutoff, Recognition::Fingerprint(cut), current),
                late
            );
        }

        #[test]
        fn p3_selection_cursor_pages_do_not_renew_the_original_challenge_expiry() {
            let start = clock(Duration::from_secs(10), 7);
            let mut holder = Holder::new(start);
            let ids = holder.hold(2 * v0::BATCH + 1, start.wall);
            let cut = fingerprint(&ids);
            let bloom = holder.high_risk(1, start);
            let at_expiry = clock(start.wall.0, 7 + v0::REQUEST_LIFETIME_SECS);
            let mut before_expiry = at_expiry;
            before_expiry.monotonic.0 -= Duration::from_nanos(1);
            assert_eq!(
                holder
                    .data(1, clock(start.wall.0, 8), bloom.clone(), cut)
                    .len(),
                v0::BATCH
            );
            assert_eq!(
                holder.data(1, before_expiry, bloom.clone(), cut).len(),
                v0::BATCH
            );
            assert_eq!(
                holder.get(1, at_expiry, bloom),
                Some(Response::Refused { closer: vec![] })
            );
            assert!(holder.node.recognition.is_empty());
            assert!(
                holder
                    .data(2, at_expiry, Recognition::Fingerprint(cut), cut)
                    .is_empty()
            );
        }

        #[test]
        fn r1_holder_unavailable_live_custody_does_not_terminate_successfully() {
            for wrong_body in [false, true] {
                let now = clock(Duration::from_secs(10), 1);
                let mut holder = Holder::new(now);
                let ids = holder.hold(v0::BATCH + 1, now.wall);
                let cut = fingerprint(&ids);
                let bloom = holder.high_risk(1, now);
                let first = holder.data(1, now, bloom.clone(), cut);
                assert_eq!(first.len(), v0::BATCH);
                let mut remaining = ids.difference(&first);
                let missing = *remaining.next().unwrap();
                assert!(remaining.next().is_none());
                let hash = holder.node.tenants[&holder.shelf]
                    .boxes()
                    .into_iter()
                    .find(|boxed| boxed.id() == missing)
                    .unwrap()
                    .body_hash();
                let body = holder.bodies.remove(&hash).unwrap();
                if wrong_body {
                    let other = holder.bodies.values().next().unwrap().clone();
                    assert_eq!(other.len(), body.len());
                    holder.bodies.insert(hash, other);
                }
                assert_eq!(
                    holder.get(1, now, bloom.clone()),
                    None,
                    "unreadable live member is not exhaustion"
                );
                holder.bodies.insert(hash, body);
                assert_eq!(
                    holder.get(1, now, bloom),
                    Some(Response::Refused { closer: vec![] })
                );
            }
        }

        #[test]
        fn r1_holder_low_risk_bloom_keeps_ordinary_one_reply_serving() {
            let now = clock(Duration::from_secs(10), 1);
            let mut holder = Holder::new(now);
            let shared = holder.hold(1, now.wall);
            let missing = holder.hold(1, now.wall);
            let cut = fingerprint(&shared.union(&missing).copied().collect());
            let bloom = holder.bloom(1, now, &shared);
            assert!(high_risk_salt(&bloom).is_none());
            assert_eq!(holder.data(1, now, bloom.clone(), cut), missing);
            assert_eq!(
                holder.get(1, now, bloom),
                Some(Response::Refused { closer: vec![] })
            );
            assert!(
                holder
                    .data(2, now, Recognition::Fingerprint(cut), cut)
                    .is_empty()
            );
        }
    }

    #[test]
    fn bloom_card_read_sizes_seen_ids_and_copy_only_stays_empty() {
        let salt = [17; v0::BLOOM_SALT_BYTES];
        for copy_only in [true, false] {
            let (mut node, mut entropy, pull, _) = pull_input();
            let context = node.pulls[&pull].pull.context;
            let holder = holder_peer(2);
            let ring = &mut node.rings.get_mut(&context.ring).unwrap().ring;
            assert!(ring.joined(context));
            assert!(ring.registrations_scheduled(context));
            ring.observe_contact(
                context,
                Contact {
                    peer: holder,
                    namer: None,
                    first_hand: true,
                },
            );
            node.online = true;
            node.state.self_identity = Some(
                crate::identity::provision_fresh_identity(
                    &airgraph_crypto::Secret::new([1; 32]),
                    airgraph_crypto::Secret::new([2; 32]),
                )
                .unwrap(),
            );
            let shelf = node.prepare_card_read(0).unwrap().unwrap();
            let ids: Vec<_> = (0u64..512)
                .map(|n| airgraph_crypto::digest::hash_raw(&n.to_be_bytes()))
                .collect();
            // One ID is both already seen on the card and remembered after
            // eviction. It occupies one slot in the size class.
            node.card_read.as_mut().unwrap().seen.extend(&ids[..257]);
            let expiry = WallTime(node.current_wall().0 + Duration::from_secs(10));
            for &id in &ids[256..] {
                node.state.dropped_boxes.record_dropped(shelf, id, expiry);
            }
            assert!(node.read_only_card(shelf).is_some());
            let fingerprint = if copy_only {
                node.pulls.clear();
                node.copy_consumers.insert(
                    pull,
                    CopyKey {
                        context,
                        blob: [9; 32],
                        primary: None,
                    },
                );
                empty_fingerprint().unwrap()
            } else {
                node.pulls.get_mut(&pull).unwrap().pull.shelf = shelf;
                node.fingerprint(context.ring, shelf).unwrap()
            };
            let ask = Ask {
                context,
                remote: holder.id,
                shelf,
                kind: AskKind::Get { fingerprint },
            };
            let mut first = Vec::new();
            node.schedule_ask(pull, ask, &mut entropy, &mut first)
                .unwrap();
            let sent = only_send(&first);
            let reply = receive_answer(
                &mut node,
                sent.metadata,
                Response::RecognitionChallenge { salt },
                &mut entropy,
            );
            let fallback = only_send(&reply);
            assert_eq!(fallback.metadata.request, sent.metadata.request);
            let Verb::Get {
                recognition:
                    Recognition::Bloom {
                        fingerprint: sent_fp,
                        bloom,
                    },
                ..
            } = airgraph_wire::decode_verb(fallback.body.as_slice()).unwrap()
            else {
                panic!("expected Bloom GET");
            };
            assert_eq!(sent_fp, fingerprint);
            if copy_only {
                assert_eq!(bloom.bits().len(), 512);
                assert!(bloom.bits().iter().all(|&byte| byte == 0));
            } else {
                assert_eq!(bloom.bits().len(), 1024);
                assert!(ids.iter().all(|id| {
                    bloom.contains_digest(&hash_canonical(&bloom_preimage(&salt, id)).unwrap())
                }));
            }
        }
    }

    #[test]
    fn bloom_salted_membership_has_low_false_positive_risk() {
        let salt = [17; v0::BLOOM_SALT_BYTES];
        let digest = |n: u64| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            hash_canonical(&bloom_preimage(&salt, &id)).unwrap()
        };
        // The high end of each class is where risk is greatest.
        for (count, expected_bits) in [
            (256, 4096),
            (512, 8192),
            (1024, 16384),
            (2000, 32768),
            (2048, 32768),
            (4096, 65536),
            (8192, 131072),
            (16384, 262144),
            (32768, 524288),
            (50000, 1048576),
            (65536, 1048576),
        ] {
            let bits = bloom_bits_for(count).unwrap();
            assert_eq!(bits, expected_bits);
            let mut bloom = Bloom::empty(salt, bits).unwrap();
            for n in 0..count {
                bloom.insert_digest(&digest(n as u64));
            }
            assert!(!bloom.has_high_false_positive_risk(), "count={count}");
            if [256, 2000, 50000].contains(&count) {
                assert!((0..count).all(|n| bloom.contains_digest(&digest(n as u64))));
                let positives = (count..count + 20000)
                    .filter(|&n| bloom.contains_digest(&digest(n as u64)))
                    .count();
                assert!(positives <= 200, "count={count}, positives={positives}");
            }
        }
    }

    #[test]
    fn bloom_large_shelf_transfers_only_the_new_box() {
        check_eviction_recognition(2000, 0, RecognitionCase::LargeShelf);
    }

    #[test]
    fn bloom_large_shelf_counts_remembered_evictions() {
        check_eviction_recognition(2000, 1500, RecognitionCase::LargeShelf);
    }

    #[test]
    fn r1_finite_union_recovers_an_actual_bloom_false_positive() {
        check_eviction_recognition(2400, 0, RecognitionCase::Undersized);
    }

    #[test]
    fn f1_dropped_ids_keep_saturated_sweep_safe_without_readmission() {
        check_eviction_recognition(2400, 2380, RecognitionCase::Undersized);
    }

    #[test]
    fn zero_change_finite_sweep_ends_on_the_holders_empty_page() {
        check_eviction_recognition(2400, 0, RecognitionCase::UndersizedDuplicateOnly);
    }

    #[test]
    fn f1_dropped_ids_suppress_retransfer_in_low_risk_bloom() {
        check_eviction_recognition(60, 40, RecognitionCase::ReaderSuperset);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RecognitionCase {
        Undersized,
        UndersizedDuplicateOnly,
        ReaderSuperset,
        LargeShelf,
    }

    fn check_eviction_recognition(total: usize, dropped: usize, case: RecognitionCase) {
        struct InventoryEntropy(u64);
        impl Entropy for InventoryEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
                for chunk in bytes.chunks_mut(32) {
                    self.0 += 1;
                    let hash = airgraph_crypto::digest::hash_raw(&self.0.to_be_bytes());
                    chunk.copy_from_slice(&hash[..chunk.len()]);
                }
                Ok(())
            }
        }

        let (mut reader, mut entropy, pull, _) = pull_input();
        let (mut holder, mut holder_entropy, _, _) = pull_input();
        let key = reader.config.rings[0].key;
        holder.config.rings[0].pointer = holder_peer(2).pointer;
        holder_entropy.0 = 100;
        holder
            .initialize_rings(holder.last_clock, &mut holder_entropy)
            .unwrap();
        let mut holder_entropy = InventoryEntropy(100_000);
        holder.pulls.clear();
        for node in [&mut reader, &mut holder] {
            let context = node.context_for(key).unwrap();
            let ring = &mut node.rings.get_mut(&key).unwrap().ring;
            assert!(ring.joined(context));
            assert!(ring.registrations_scheduled(context));
            node.online = true;
        }
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let target = holder.peer_for(key).unwrap();
        let context = reader.context_for(key).unwrap();
        reader.rings.get_mut(&key).unwrap().ring.observe_contact(
            context,
            Contact {
                peer: target,
                namer: None,
                first_hand: true,
            },
        );
        let mut discovery = Pull::new(pull, context, shelf, 0, reader.config.levers, vec![]);
        discovery.discover_members(&[target.id], true);
        discovery.index_issued(target.id);
        discovery.index_issued(reader.peer_for(key).unwrap().id);
        discovery.observe_listing(Listing {
            entries: vec![],
            holder: Some(target.id),
        });
        reader.pulls.insert(
            pull,
            Discovery::new(Lookup::new(shelf.key(), vec![]), discovery),
        );
        reader.config.tenant_capacity = usize::MAX;
        reader.config.state_limit = ByteLimit(1024 * 1024);
        reader.new_archive_boxes = Some(Vec::new());
        let mut fixture_entropy = InventoryEntropy(0);
        let inventory: Vec<_> = (0..total)
            .map(|_| make_heartbeat(0, 1, &mut fixture_entropy).unwrap())
            .collect();
        let common = match case {
            RecognitionCase::Undersized | RecognitionCase::UndersizedDuplicateOnly => {
                2 * v0::BATCH + 2
            }
            RecognitionCase::ReaderSuperset => total - 1,
            RecognitionCase::LargeShelf => total,
        };
        for boxed in &inventory {
            reader.hold_box((shelf, boxed.archive_descriptor(), reader.current_wall()));
        }
        reader.restore_tenants();
        let expires = WallTime(reader.current_wall().0 + Node::ttl());
        for boxed in &inventory[..dropped] {
            reader.retire_archived_holding(
                shelf,
                boxed.placement(),
                boxed.id(),
                boxed.body_hash(),
                expires,
            );
        }
        assert_eq!(
            reader.tenants[&shelf].ids().len(),
            inventory.len() - dropped
        );
        holder.config.tenant_capacity = usize::MAX;
        let new_box = (case == RecognitionCase::LargeShelf)
            .then(|| make_heartbeat(0, 1, &mut fixture_entropy).unwrap());
        holder.merge_tenant(
            shelf,
            inventory[..common]
                .iter()
                .chain(&new_box)
                .cloned()
                .collect(),
            holder.current_wall(),
        );
        let request = reader.advance_pulls(&mut entropy).unwrap();
        let first = only_send(&request);
        let expected_round_zero = airgraph_wire::recognition::fingerprint_from_digest(
            hash_canonical(&airgraph_wire::recognition::set_fingerprint_preimage(
                inventory.iter().map(VerifiedBox::id),
            ))
            .unwrap(),
        );
        assert!(matches!(
            airgraph_wire::decode_verb(first.body.as_slice()).unwrap(),
            Verb::Get { recognition: Recognition::Fingerprint(fp), .. } if fp == expected_round_zero
        ));
        let serve = |holder: &mut Node,
                     entropy: &mut InventoryEntropy,
                     sent: &NetworkEnvelope,
                     serial: u8| {
            let len = sent.body.len();
            holder
                .step(
                    Input::Network(NetworkEnvelope {
                        metadata: NetworkMetadata {
                            request: RequestToken {
                                context: holder.context_for(key).unwrap(),
                                ..sent.metadata.request
                            },
                            reverse_path: Some(ReversePathToken([serial; 32])),
                            origin_validation: OriginValidation::ReturnRoutable,
                            ..sent.metadata
                        },
                        body: BoundedBytes::new(sent.body.as_slice().to_vec(), ByteLimit(len))
                            .unwrap(),
                    }),
                    holder.last_clock,
                    entropy,
                )
                .unwrap()
        };
        let challenge = serve(&mut holder, &mut holder_entropy, first, 1);
        let Response::RecognitionChallenge { salt } =
            Response::decode(only_send(&challenge).body.as_slice()).unwrap()
        else {
            panic!("expected a challenge for an unrecognized cut");
        };
        let mut next = receive_answer(
            &mut reader,
            first.metadata,
            Response::RecognitionChallenge { salt },
            &mut entropy,
        );
        let undersized = matches!(
            case,
            RecognitionCase::Undersized | RecognitionCase::UndersizedDuplicateOnly
        );
        if undersized {
            // Model a peer deliberately sending a short bitmap. The same
            // attempt on both ends must still drive the finite sweep.
            let mut bloom = Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap();
            for boxed in &inventory {
                let digest = hash_canonical(&bloom_preimage(&salt, &boxed.id())).unwrap();
                bloom.insert_digest(&digest);
            }
            let attempt = reader.attempts.get_mut(&first.metadata.request).unwrap();
            attempt.verb = Verb::Get {
                shelf: shelf.placement(),
                recognition: Recognition::Bloom {
                    fingerprint: expected_round_zero,
                    bloom: Box::new(bloom),
                },
            };
            next = vec![attempt.send_current_round().unwrap()];
        }
        let Verb::Get {
            recognition: Recognition::Bloom { bloom, .. },
            ..
        } = airgraph_wire::decode_verb(only_send(&next).body.as_slice()).unwrap()
        else {
            panic!("expected a valid Bloom continuation")
        };
        let occupied = bloom
            .bits()
            .iter()
            .map(|byte| byte.count_ones())
            .sum::<u32>();
        let saturated = bloom.has_high_false_positive_risk();
        let bitmap_bytes = bloom.bits().len();
        let missing = if case == RecognitionCase::UndersizedDuplicateOnly {
            assert!(saturated, "fixture Bloom occupancy: {occupied}");
            None
        } else if new_box.is_some() {
            new_box
        } else {
            assert_eq!(saturated, undersized, "fixture Bloom occupancy: {occupied}");
            let boxed = (0..16)
                .map(|_| make_heartbeat(0, 1, &mut fixture_entropy).unwrap())
                .find(|boxed| {
                    bloom.contains_digest(
                        &hash_canonical(&bloom_preimage(&bloom.salt, &boxed.id())).unwrap(),
                    ) == saturated
                })
                .expect("a valid absent box with the required Bloom match");
            holder.merge_tenant(shelf, vec![boxed.clone()], holder.current_wall());
            Some(boxed)
        };
        assert!(
            missing
                .as_ref()
                .is_none_or(|boxed| !inventory.iter().any(|held| held.id() == boxed.id()))
        );

        let mut seen = BTreeSet::new();
        let holder_count = common + usize::from(missing.is_some());
        let batch_lengths = if saturated {
            (0..holder_count)
                .step_by(v0::BATCH)
                .map(|offset| (holder_count - offset).min(v0::BATCH))
                .chain([0])
                .collect::<Vec<_>>()
        } else {
            vec![1]
        };
        let mut get_bytes = first.body.len();
        let mut data_bytes = 0;
        for (index, &batch_len) in batch_lengths.iter().enumerate() {
            let mut sends = next.iter().filter_map(|effect| match effect {
                Effect::Send(send) => Some(send.as_ref()),
                _ => None,
            });
            let sent = sends.next().expect("one reader-issued GET in this round");
            assert!(sends.next().is_none());
            assert_eq!(sent.metadata.request, first.metadata.request);
            assert_eq!(sent.metadata.recipient, target);
            get_bytes += sent.body.len();
            let answer = serve(&mut holder, &mut holder_entropy, sent, (index + 2) as u8);
            data_bytes += only_send(&answer).body.len();
            assert_eq!(
                holder.recognition.values().any(|live| live.sweep.is_some()),
                saturated && batch_len > 0,
            );
            let answer = Response::decode(only_send(&answer).body.as_slice()).unwrap();
            let Response::Data(Verb::Data { boxes, .. }) = &answer else {
                panic!("expected DATA")
            };
            let ids: Vec<_> = boxes
                .iter()
                .map(|bytes| VerifiedBox::verify(bytes.clone(), shelf).unwrap().id())
                .collect();
            if index == 0 && ids.is_empty() {
                let closed = receive_answer(&mut reader, sent.metadata, answer, &mut entropy);
                assert!(
                    closed
                        .iter()
                        .all(|effect| !matches!(effect, Effect::Send(_)))
                );
                assert!(reader.asks.ask(first.metadata.request).is_none());
                panic!(
                    "valid Bloom produced early empty completion: {occupied}/{} bits, missing box not received",
                    bitmap_bytes * 8,
                );
            }
            assert_eq!(ids.len(), batch_len);
            assert!(
                ids.iter().all(|id| seen.insert(*id)),
                "a frozen ID was sent twice"
            );
            next = receive_answer(&mut reader, sent.metadata, answer, &mut entropy);
            if missing
                .as_ref()
                .is_some_and(|boxed| ids.contains(&boxed.id()))
            {
                assert_eq!(reader.asks.ask(first.metadata.request).is_some(), saturated);
                let [Effect::Persist(persist)] = next.as_slice() else {
                    panic!("merge must persist before the next round")
                };
                let tx = persist.transaction;
                let wrong = reader
                    .step(
                        Input::Durable(TransactionId(tx.0 + 1)),
                        reader.last_clock,
                        &mut entropy,
                    )
                    .unwrap();
                assert!(wrong.is_empty());
                next = reader
                    .step(Input::Durable(tx), reader.last_clock, &mut entropy)
                    .unwrap();
            }
        }
        if case == RecognitionCase::LargeShelf {
            eprintln!(
                "known={total} evicted={dropped} challenges=1 bitmap_bytes={bitmap_bytes} \
                 get_count={} get_bytes={get_bytes} data_count={} data_bytes={data_bytes} boxes={} sweep={saturated}",
                batch_lengths.len() + 1,
                batch_lengths.len(),
                seen.len(),
            );
            if saturated {
                assert_eq!(seen.len(), 2001, "the baseline swept the entire shelf");
            }
            assert_eq!(seen.len(), 1, "the pull must transmit only the new box");
            assert_eq!(bitmap_bytes, 4096);
        }
        let repeated = if undersized { common } else { 0 };
        let expected: BTreeSet<_> = inventory[..repeated]
            .iter()
            .chain(&missing)
            .map(VerifiedBox::id)
            .collect();
        assert_eq!(seen, expected);
        if let Some(missing) = &missing {
            assert!(reader.tenants[&shelf].holds_exact(missing));
        }
        assert_eq!(
            reader.tenants[&shelf].ids().len(),
            inventory.len() - dropped + usize::from(missing.is_some())
        );
        assert!(reader.asks.ask(first.metadata.request).is_none());
        if case == RecognitionCase::ReaderSuperset {
            // An extra known box leaves the holder and reader fingerprints
            // unequal. The next ordinary ask must finish on empty Bloom DATA.
            let get = next
                .iter()
                .find_map(|effect| match effect {
                    Effect::Send(send) if send.metadata.recipient == target => Some(send.as_ref()),
                    _ => None,
                })
                .expect("next GET to the holder");
            let response = serve(&mut holder, &mut holder_entropy, get, 10);
            let response = Response::decode(only_send(&response).body.as_slice()).unwrap();
            assert!(matches!(response, Response::RecognitionChallenge { .. }));
            let fallback = receive_answer(&mut reader, get.metadata, response, &mut entropy);
            let get = only_send(&fallback);
            let response = serve(&mut holder, &mut holder_entropy, get, 11);
            let response = Response::decode(only_send(&response).body.as_slice()).unwrap();
            assert!(
                matches!(&response, Response::Data(Verb::Data { boxes, .. }) if boxes.is_empty())
            );
            next = receive_answer(&mut reader, get.metadata, response, &mut entropy);
        }
        assert!(!reader.pulls.contains_key(&pull));
        assert!(next.iter().all(|effect| !matches!(effect, Effect::Send(_))));
    }

    #[test]
    fn r1_hop_handoff_keeps_exact_semantic_result_owner() {
        let (mut node, mut entropy, _, _) = pull_input();
        node.pulls.clear();
        let ring = node.config.rings[0].key;
        let context = node.context_for(ring).unwrap();
        let carrier = node.peer_for(ring).unwrap();
        let target = holder_peer(3);
        let upstream = NetworkMetadata {
            request: RequestToken {
                context,
                id: RequestId([1; 32]),
            },
            origin: holder_peer(4),
            recipient: carrier,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(ReversePathToken([1; 32])),
        };
        let relayed = NetworkMetadata {
            recipient: target,
            path: NetworkPath::Carried { carrier },
            origin_validation: OriginValidation::Unvalidated,
            ..upstream
        };
        let ordinary = NetworkMetadata {
            request: RequestToken {
                id: RequestId([2; 32]),
                ..upstream.request
            },
            origin: carrier,
            path: NetworkPath::Direct,
            reverse_path: None,
            ..relayed
        };
        node.rings.get_mut(&ring).unwrap().ring.observe_contact(
            context,
            Contact {
                peer: target,
                namer: None,
                first_hand: true,
            },
        );
        node.send_attempt(
            relayed,
            Verb::Ping,
            Pending::Forward {
                upstream: Box::new(upstream),
                scope: None,
                hops_left: 0,
                round: Some(2),
            },
            Route::direct(relayed.recipient),
        )
        .unwrap();
        node.send_attempt(
            ordinary,
            Verb::Ping,
            Pending::Carry,
            Route::direct(ordinary.recipient),
        )
        .unwrap();
        let stale = NetworkMetadata {
            reverse_path: Some(ReversePathToken([9; 32])),
            ..relayed
        };
        let step = |node: &mut Node, entropy: &mut Sequence, metadata| {
            step_completion(
                node,
                entropy,
                NetworkCompletion {
                    metadata,
                    outcome: NetworkOutcome::RelayHopHandedOff,
                },
            )
        };
        assert!(step(&mut node, &mut entropy, stale).is_empty());
        assert!(step(&mut node, &mut entropy, ordinary).is_empty());
        assert!(node.attempts.contains_key(&relayed.request));
        assert!(step(&mut node, &mut entropy, relayed).is_empty());
        assert!(
            node.attempts.contains_key(&relayed.request),
            "hop handoff is not a semantic result"
        );
        assert!(node.attempts.contains_key(&ordinary.request));
        assert!(
            node.rings[&ring]
                .ring
                .book()
                .contacts()
                .iter()
                .any(|contact| contact.peer == target)
        );
        assert!(step(&mut node, &mut entropy, relayed).is_empty());
    }

    mod scope_admission {
        use super::*;
        mod field_scope_expiry;
        include!("events_scope_tests.rs");
    }

    #[test]
    fn p2_helper_scope_exact_live_session_and_root_own_carried_names() {
        for replaced_root in [false, true] {
            let (mut relay, mut entropy, ring) = wake_node(2);
            let context = relay.context_for(ring).unwrap();
            let carrier = relay.peer_for(ring).unwrap();
            let requester = holder_peer(90);
            let target = holder_peer(33);
            let newly_named = holder_peer(44);
            let original = [9; 16];
            let successor = [10; 16];
            wake_contact(&mut relay, ring, target);
            let ingress =
                |relay: &mut Node, entropy: &mut Sequence, session, serial, verb: Verb| {
                    let bytes = verb.encode().unwrap();
                    let len = bytes.len();
                    relay
                        .step_with_forward_round(
                            Input::Network(NetworkEnvelope {
                                metadata: NetworkMetadata {
                                    request: RequestToken {
                                        context,
                                        id: RequestId([serial; 32]),
                                    },
                                    origin: requester,
                                    recipient: carrier,
                                    path: NetworkPath::Direct,
                                    origin_validation: OriginValidation::ReturnRoutable,
                                    reverse_path: Some(ReversePathToken([serial; 32])),
                                },
                                body: BoundedBytes::new(bytes, ByteLimit(len)).unwrap(),
                            }),
                            Some(ForwardRound { number: 0, session }),
                            relay.last_clock,
                            entropy,
                            &mut |_| None,
                        )
                        .unwrap()
                };
            let select = |relay: &mut Node, entropy: &mut Sequence, session| {
                relay
                    .step(
                        validated_session_input(context, requester, Some(session)).unwrap(),
                        relay.last_clock,
                        entropy,
                    )
                    .unwrap();
            };
            select(&mut relay, &mut entropy, original);
            let named = ingress(
                &mut relay,
                &mut entropy,
                original,
                1,
                Verb::FindNode { target: target.id },
            );
            assert!(
                matches!(Response::decode(only_send(&named).body.as_slice()).unwrap(), Response::Nodes(nodes) if nodes.iter().any(|node| node.id == target.id && node.pointer == target.pointer))
            );
            let carried = ingress(
                &mut relay,
                &mut entropy,
                original,
                2,
                Verb::Forward {
                    to: target.pointer,
                    hops_left: v0::MAX_HELPERS,
                    message: Box::new(Verb::FindNode {
                        target: newly_named.id,
                    }),
                },
            );
            assert_eq!(only_send(&carried).metadata.recipient, target);
            select(&mut relay, &mut entropy, successor);
            ingress(
                &mut relay,
                &mut entropy,
                successor,
                3,
                Verb::FindNode { target: target.id },
            );
            if replaced_root {
                let replacement = ingress(
                    &mut relay,
                    &mut entropy,
                    original,
                    4,
                    Verb::FindNode { target: [245; 32] },
                );
                let refusals: Vec<_> = replacement
                    .iter()
                    .filter_map(|effect| match effect {
                        Effect::Send(send) if send.metadata.request.id == RequestId([2; 32]) => {
                            Some(send)
                        }
                        _ => None,
                    })
                    .collect();
                let [refusal] = refusals.as_slice() else {
                    panic!(
                        "root replacement must immediately refuse the old relay: {replacement:?}"
                    );
                };
                assert_eq!(refusal.metadata.recipient, requester);
                assert_eq!(
                    refusal.metadata.reverse_path,
                    Some(ReversePathToken([2; 32]))
                );
                assert_eq!(
                    Response::decode(refusal.body.as_slice()).unwrap(),
                    Response::Refused { closer: vec![] }
                );
            }
            let answer = Response::Nodes(vec![NodeInfo {
                id: newly_named.id,
                pointer: newly_named.pointer,
            }]);
            let returned = receive_answer(
                &mut relay,
                only_send(&carried).metadata,
                answer.clone(),
                &mut entropy,
            );
            if replaced_root {
                assert!(returned.is_empty(), "retired relay sent a second reply");
            } else {
                assert_eq!(
                    Response::decode(only_send(&returned).body.as_slice()).unwrap(),
                    answer
                );
            }
            let admitted = |relay: &mut Node, session| {
                relay
                    .rings
                    .get_mut(&ring)
                    .unwrap()
                    .helper
                    .admit_forward(
                        RequesterSession { requester, session },
                        OriginValidation::ReturnRoutable,
                        newly_named.pointer,
                        1,
                        true,
                        relay.last_clock.wall,
                    )
                    .is_ok()
            };
            assert!(!admitted(&mut relay, successor));
            assert_eq!(admitted(&mut relay, original), !replaced_root);
        }
    }

    #[test]
    fn r1_carrier_accepts_the_valid_bloom_round_of_a_live_ask() {
        fn ready(pointer: Peer) -> (Node, Sequence) {
            let (mut node, mut entropy, _, _) = pull_input();
            node.pulls.clear();
            node.config.rings[0].pointer = pointer.pointer;
            entropy.0 = pointer.id[0];
            node.initialize_rings(node.last_clock, &mut entropy)
                .unwrap();
            let key = node.config.rings[0].key;
            let context = node.context_for(key).unwrap();
            let ring = &mut node.rings.get_mut(&key).unwrap().ring;
            assert!(ring.joined(context));
            assert!(ring.registrations_scheduled(context));
            node.online = true;
            (node, entropy)
        }

        fn ingress(
            node: &mut Node,
            entropy: &mut Sequence,
            metadata: NetworkMetadata,
            verb: Verb,
            round: Option<u64>,
        ) -> Effects {
            let bytes = verb.encode().unwrap();
            let len = bytes.len();
            node.step_with_forward_round(
                Input::Network(NetworkEnvelope {
                    metadata,
                    body: BoundedBytes::new(bytes, ByteLimit(len)).unwrap(),
                }),
                round.map(|number| ForwardRound {
                    number,
                    session: [9; 16],
                }),
                node.last_clock,
                entropy,
                &mut |_| None,
            )
            .unwrap()
        }

        let (mut relay, mut relay_entropy) = ready(holder_peer(2));
        let (mut holder, mut holder_entropy) = ready(holder_peer(3));
        let key = relay.config.rings[0].key;
        let context = relay.context_for(key).unwrap();
        let reader = holder_peer(90);
        let carrier = relay.peer_for(key).unwrap();
        let target = holder.peer_for(key).unwrap();
        relay.rings.get_mut(&key).unwrap().ring.observe_contact(
            context,
            Contact {
                peer: target,
                namer: None,
                first_hand: true,
            },
        );
        relay
            .step(
                validated_session_input(context, reader, Some([9; 16])).unwrap(),
                relay.last_clock,
                &mut relay_entropy,
            )
            .unwrap();
        let metadata = |token, reverse| NetworkMetadata {
            request: RequestToken {
                context,
                id: RequestId([token; 32]),
            },
            origin: reader,
            recipient: carrier,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(ReversePathToken([reverse; 32])),
        };
        let listing = ingress(
            &mut relay,
            &mut relay_entropy,
            metadata(1, 1),
            Verb::FindNode { target: target.id },
            None,
        );
        let Response::Nodes(named) = Response::decode(only_send(&listing).body.as_slice()).unwrap()
        else {
            panic!("carrier must establish the normal FIND_NODE scope");
        };
        assert!(named.iter().any(|peer| peer.id == target.id));

        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let boxed = make_heartbeat(0, 1, &mut holder_entropy).unwrap();
        holder.config.tenant_capacity = usize::MAX;
        holder.merge_tenant(shelf, vec![boxed], holder.current_wall());
        let fingerprint = empty_fingerprint().unwrap();
        let get = |recognition| Verb::Get {
            shelf: shelf.placement(),
            recognition,
        };
        let wrap = |message| Verb::Forward {
            to: target.pointer,
            hops_left: v0::MAX_HELPERS,
            message: Box::new(message),
        };
        let first = ingress(
            &mut relay,
            &mut relay_entropy,
            metadata(2, 2),
            wrap(get(Recognition::Fingerprint(fingerprint))),
            Some(1),
        );
        let forwarded = only_send(&first);
        assert_eq!(forwarded.metadata.recipient, target);
        assert_eq!(forwarded.metadata.path, NetworkPath::Carried { carrier });
        let holder_metadata = NetworkMetadata {
            request: RequestToken {
                context: holder.context_for(key).unwrap(),
                ..forwarded.metadata.request
            },
            origin_validation: OriginValidation::ReturnRoutable,
            ..forwarded.metadata
        };
        let challenge = ingress(
            &mut holder,
            &mut holder_entropy,
            holder_metadata,
            airgraph_wire::schema::decode_verb(forwarded.body.as_slice()).unwrap(),
            None,
        );
        let reply = only_send(&challenge);
        assert_eq!(reply.metadata.recipient, reader);
        let Response::RecognitionChallenge { salt } =
            Response::decode(reply.body.as_slice()).unwrap()
        else {
            panic!("the holder cannot recognize this empty fingerprint");
        };

        // Unrelated new requests from the same validated origin still route.
        let independent = ingress(
            &mut relay,
            &mut relay_entropy,
            metadata(3, 3),
            wrap(get(Recognition::Fingerprint(fingerprint))),
            Some(1),
        );
        assert_eq!(only_send(&independent).metadata.recipient, target);

        // Like the real mover, the holder returns the result along its
        // validated path to the origin, not the relay. A new reverse token
        // identifies the next authenticated round, not a new request ID.
        let continuation = get(Recognition::Bloom {
            fingerprint,
            bloom: Box::new(Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap()),
        });
        let stale = ingress(
            &mut relay,
            &mut relay_entropy,
            metadata(2, 4),
            wrap(continuation.clone()),
            Some(1),
        );
        assert!(
            stale.is_empty(),
            "the same ordinal cannot replace an owned round"
        );
        let result = ingress(
            &mut relay,
            &mut relay_entropy,
            metadata(2, 4),
            wrap(continuation.clone()),
            Some(2),
        );
        let continued = result.iter().find_map(|effect| match effect {
            Effect::Send(send) if send.metadata.recipient == target => Some(send),
            _ => None,
        });
        let continued = continued.expect("relay swallowed a validated same-token Bloom round");
        assert_eq!(continued.metadata.request, forwarded.metadata.request);
        assert_eq!(continued.metadata.reverse_path, metadata(2, 4).reverse_path);
        assert_eq!(
            airgraph_wire::schema::decode_verb(continued.body.as_slice()).unwrap(),
            continuation
        );
        assert_eq!(
            relay.relay_predecessor(continued.metadata),
            forwarded.metadata.reverse_path
        );
        relay.settle_relay_admission(continued.metadata, true);
        let late = step_completion(
            &mut relay,
            &mut relay_entropy,
            NetworkCompletion {
                metadata: forwarded.metadata,
                outcome: NetworkOutcome::GaveUp,
            },
        );
        assert!(late.is_empty());
        assert_eq!(
            relay.attempts[&continued.metadata.request].metadata,
            continued.metadata
        );
        assert!(relay.attempts.contains_key(&metadata(3, 3).request));
        let finished = step_completion(
            &mut relay,
            &mut relay_entropy,
            NetworkCompletion {
                metadata: continued.metadata,
                outcome: NetworkOutcome::GaveUp,
            },
        );
        let refused = only_send(&finished);
        assert_eq!(refused.metadata.reverse_path, metadata(2, 4).reverse_path);
        assert_eq!(
            Response::decode(refused.body.as_slice()).unwrap(),
            Response::Refused { closer: vec![] }
        );
    }

    #[test]
    fn carried_index_handshake_failure_releases_pull_for_next_cadence() {
        let carrier = holder_peer(2);
        let (mut node, mut entropy, pull, shelf, index, verb) = index_with_namer(carrier);
        let target = index.recipient;
        let direct_dead = NetworkCompletion {
            metadata: index,
            outcome: NetworkOutcome::DirectUnreachable,
        };
        let token = index.request;

        let fallback = step_completion(&mut node, &mut entropy, direct_dead);
        let forward = only_send(&fallback);
        assert_eq!(forward.metadata.request, token);
        assert_eq!(forward.metadata.recipient, carrier);
        assert_eq!(
            airgraph_wire::decode_verb(forward.body.as_slice()).unwrap(),
            Verb::Forward {
                to: target.pointer,
                hops_left: v0::MAX_HELPERS,
                message: Box::new(verb),
            }
        );
        assert!(step_completion(&mut node, &mut entropy, direct_dead).is_empty());
        assert!(node.asks.owns(pull), "stale direct failure closed the ask");
        assert!(node.attempts.contains_key(&token));

        // UdpMover retains the final recipient in the queued metadata after
        // rewriting the FORWARD route, even when its handshake never promotes.
        let carrier_dead = NetworkCompletion {
            metadata: NetworkMetadata {
                path: NetworkPath::Carried { carrier },
                ..index
            },
            ..direct_dead
        };
        assert!(step_completion(&mut node, &mut entropy, carrier_dead).is_empty());
        assert!(
            !node.asks.owns(pull),
            "carrier handshake failure pinned the ask"
        );
        assert!(!node.attempts.contains_key(&token));
        assert!(!node.pulls.contains_key(&pull));
        assert!(node.contact_resolutions.is_empty());

        // The failed pair cannot seed a later pass. Model a subsequent
        // independent observation of the same ID at its new pointer.
        let mut target = target;
        target.pointer.set_port(9001);
        set_up_followed_shelf(&mut node, index.request.context.ring, shelf, target);

        let Effect::ArmDeadline(cadence) = node.arm_pull_cadence(Duration::ZERO).unwrap() else {
            panic!("expected pull cadence");
        };
        let next = node
            .step(
                Input::Deadline(cadence.token),
                node.last_clock,
                &mut entropy,
            )
            .unwrap();
        let query = next
            .iter()
            .find_map(|effect| match effect {
                Effect::Send(send) if send.metadata.recipient == target => Some(send),
                _ => None,
            })
            .expect("next cadence must start a fresh discovery");
        assert!(matches!(
            airgraph_wire::decode_verb(query.body.as_slice()).unwrap(),
            Verb::FindNode { target } if target == shelf.key()
        ));
        let next_asks = receive_answer(
            &mut node,
            query.metadata,
            Response::Nodes(vec![]),
            &mut entropy,
        );
        // The local INDEX loop also completes while draining NODES.
        let next_asks = fixture_reader_index(&node, next_asks);
        let fresh = only_send(&next_asks);
        assert_eq!(fresh.metadata.recipient, target);
        assert_ne!(fresh.metadata.request, token);
        assert!(matches!(
            airgraph_wire::decode_verb(fresh.body.as_slice()).unwrap(),
            Verb::Index { .. }
        ));
    }

    #[test]
    fn carried_index_keeps_reply_ownership_until_semantic_reply() {
        let carrier = holder_peer(2);
        let (mut node, mut entropy, pull, _, index, _) = index_with_namer(carrier);
        let direct = NetworkCompletion {
            metadata: index,
            outcome: NetworkOutcome::DirectUnreachable,
        };
        let forwarded = step_completion(&mut node, &mut entropy, direct);
        assert_eq!(only_send(&forwarded).metadata.recipient, carrier);
        for outcome in [NetworkOutcome::Refused, NetworkOutcome::GaveUp] {
            assert!(
                step_completion(
                    &mut node,
                    &mut entropy,
                    NetworkCompletion { outcome, ..direct }
                )
                .is_empty()
            );
            assert!(node.asks.owns(pull));
        }
        let carried = NetworkMetadata {
            path: NetworkPath::Carried { carrier },
            ..index
        };
        for outcome in [
            NetworkOutcome::IntermediateAccepted { by: carrier },
            NetworkOutcome::FinalDelivered,
        ] {
            assert!(
                step_completion(
                    &mut node,
                    &mut entropy,
                    NetworkCompletion {
                        metadata: carried,
                        outcome
                    }
                )
                .is_empty()
            );
            assert!(node.asks.owns(pull), "delivery is not a semantic reply");
        }
        let done = receive_answer(
            &mut node,
            index,
            Response::Listing {
                entries: vec![],
                holder: None,
            },
            &mut entropy,
        );
        let (_, done) = split_index_indicator(done);
        assert!(done.is_empty());
        assert!(!node.asks.owns(pull));
        assert!(node.pulls.is_empty());
    }

    #[test]
    fn holder_resolution_exhausts_a_live_seed_without_reasking() {
        let target = holder_peer(9);
        let (mut node, mut entropy, pull, seed, query) = listed_holder(target);
        let other = PullId(1);
        let context = query.request.context;
        let shelf = Shelf::cut(4, [0x80; 32]).unwrap();
        let mut reader = Pull::new(
            other,
            context,
            shelf,
            0,
            node.config.levers,
            vec![target.id],
        );
        reader.index_issued(query.origin.id);
        node.pulls.insert(
            other,
            Discovery::new(Lookup::new(shelf.key(), vec![]), reader),
        );
        assert!(node.advance_pulls(&mut entropy).unwrap().is_empty());

        let end = receive_answer(&mut node, query, Response::Nodes(vec![]), &mut entropy);
        assert!(end.is_empty(), "live seed {seed:?} must not be asked again");
        assert!(node.attempts.is_empty());
        assert!(node.pulls.is_empty());
        let observations = node.take_observations();
        for expected in [pull, other] {
            assert!(observations.iter().any(
                |event| matches!(event, PolicyObservation::PullFinished { pull: p, .. } if *p == expected)
            ));
        }
        assert!(!observations.iter().any(|event| matches!(
            event,
            PolicyObservation::DataVerified { .. }
                | PolicyObservation::AskIssued {
                    ask: Ask {
                        kind: AskKind::Get { .. },
                        ..
                    },
                    ..
                }
        )));

        let independent = PullId(2);
        let mut reader = Pull::new(
            independent,
            context,
            shelf,
            0,
            node.config.levers,
            vec![target.id],
        );
        reader.index_issued(query.origin.id);
        node.pulls.insert(
            independent,
            Discovery::new(Lookup::new(shelf.key(), vec![]), reader),
        );
        let fresh = node.advance_pulls(&mut entropy).unwrap();
        assert_ne!(holder_query(&fresh, seed, target).request, query.request);
    }

    #[test]
    fn holder_resolution_walks_a_new_peer_and_then_dials_the_target() {
        let target = holder_peer(9);
        let (mut node, mut entropy, pull, seed, query) = listed_holder(target);
        let bridge = holder_peer(8);
        let context = query.request.context;
        let ring = &mut node.rings.get_mut(&context.ring).unwrap().ring;
        // The bridge and target share an XOR bucket. The target's validated
        // reply pair must still be usable if the old-wins book keeps the bridge.
        *ring = Ring::restore(context, query.origin, 0, vec![], 1, false);
        ring.observe_contact(
            context,
            Contact {
                peer: seed,
                namer: None,
                first_hand: true,
            },
        );
        let nodes = |peer: Peer| {
            Response::Nodes(vec![NodeInfo {
                id: peer.id,
                pointer: peer.pointer,
            }])
        };
        let next = receive_answer(&mut node, query, nodes(bridge), &mut entropy);
        let bridge_query = holder_query(&next, bridge, target);
        let found = receive_answer(&mut node, bridge_query, nodes(target), &mut entropy);
        let sends: Vec<_> = wake_requests(&found).collect();
        let [(lookup, lookup_verb), (get, get_verb)] = sends.as_slice() else {
            panic!("expected an independent shelf query and the resolved GET: {sends:?}");
        };
        assert_eq!(
            *lookup_verb,
            Verb::FindNode {
                target: node.pulls[&pull].pull.shelf.key()
            }
        );
        assert_eq!(lookup.metadata.recipient, target);
        assert_eq!(get.metadata.recipient, target);
        assert_eq!(
            node.attempts[&get.metadata.request].route.namer,
            Some(bridge)
        );
        assert!(
            !node.rings[&context.ring]
                .ring
                .book()
                .contacts()
                .iter()
                .any(|contact| contact.peer == target)
        );
        let Verb::Get { shelf, .. } = get_verb else {
            panic!("resolution must dial GET")
        };
        assert!(
            step_completion(
                &mut node,
                &mut entropy,
                NetworkCompletion {
                    metadata: lookup.metadata,
                    outcome: NetworkOutcome::GaveUp,
                }
            )
            .is_empty(),
            "the shelf lookup failure must not close the GET"
        );
        let late = node
            .completion(
                NetworkCompletion {
                    metadata: get.metadata,
                    outcome: NetworkOutcome::FinalDelivered,
                },
                &mut entropy,
            )
            .unwrap();
        assert!(late.is_empty());
        assert!(node.asks.owns(pull));
        receive_answer(
            &mut node,
            get.metadata,
            Response::Data(Verb::Data {
                shelf: *shelf,
                snapshot: [0; 16],
                boxes: vec![],
            }),
            &mut entropy,
        );
        assert!(!node.pulls.contains_key(&pull));
        assert!(node.take_observations().iter().any(|event| matches!(
            event, PolicyObservation::DataVerified { token, .. } if *token == get.metadata.request
        )));
    }

    #[test]
    fn holder_resolution_gives_up_on_a_failed_route() {
        let target = holder_peer(9);
        let (mut node, mut entropy, pull, _, query) = listed_holder(target);
        let delivery = node
            .completion(
                NetworkCompletion {
                    metadata: query,
                    outcome: NetworkOutcome::FinalDelivered,
                },
                &mut entropy,
            )
            .unwrap();
        assert!(delivery.is_empty());
        assert!(node.pulls.contains_key(&pull));
        let failed = node
            .completion(
                NetworkCompletion {
                    metadata: query,
                    outcome: NetworkOutcome::GaveUp,
                },
                &mut entropy,
            )
            .unwrap();
        assert!(failed.is_empty());
        assert!(!node.pulls.contains_key(&pull));
        assert!(node.attempts.is_empty());
        assert!(node.contact_resolutions.is_empty());
    }

    #[test]
    fn holder_resolution_retires_with_its_ring_identity() {
        let target = holder_peer(9);
        let (mut node, mut entropy, pull, _, query) = listed_holder(target);
        assert_eq!(
            node.network_ownership_for_test().attempts,
            [("FIND_NODE", 1)].into()
        );
        let context = query.request.context;
        confirm_current_pointer(&mut node, context, &mut entropy);
        let changed = observed_pointer_input(context, holder_peer(55).pointer).unwrap();
        let effects = node.step(changed, node.last_clock, &mut entropy).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Persist(_)]));
        assert_ne!(node.context_for(context.ring), Some(context));
        assert!(!node.pulls.contains_key(&pull));
        assert!(!node.attempts.contains_key(&query.request));
        assert!(node.contact_resolutions.is_empty());
        request_end_ownership::assert_closed(&mut node, &mut entropy);
    }

    #[test]
    fn alternating_peer_port_observations_keep_ring_and_pull_live_until_ip_changes() {
        let target = holder_peer(9);
        let (mut node, mut entropy, pull, first_reporter, query) = listed_holder(target);
        let context = query.request.context;
        let key = context.ring;
        let own = query.origin;
        let second_reporter = holder_peer(3);
        wake_contact(&mut node, key, second_reporter);
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        assert!(ring.joined(context));
        assert!(ring.registrations_scheduled(context));
        let contacts = ring.book().contacts();
        confirm_current_pointer(&mut node, context, &mut entropy);
        let entropy_before = entropy.0;
        let [first_port, second_port] =
            [41001, 41002].map(|port| SocketAddr::new(own.pointer.ip(), port));

        // Core receives the mover's validated observation without the
        // reporting peer's identity.
        for pointer in [first_port, second_port, first_port, second_port] {
            let effects = observe_own_pointer(&mut node, context, pointer, &mut entropy);
            let PersistOperation::Replace { state } = checkpoint(&effects) else {
                panic!("a same-IP port report must not retire the ring");
            };
            let saved = Snapshot::decode(state).unwrap();
            let adopted = Peer { pointer, ..own };
            assert_eq!(saved.rings[0].context, context);
            assert_eq!(saved.rings[0].peer, adopted);
            let durable = node
                .step(persistence_receipt(effects), node.last_clock, &mut entropy)
                .unwrap();
            assert!(durable.is_empty());
            assert_eq!(node.context_for(key), Some(context));
            assert_eq!(node.peer_for(key), Some(adopted));
            assert_eq!(node.rings[&key].ring.book().contacts(), contacts);
            assert_eq!(node.rings[&key].ring.phase(), RingPhase::Ready);
            assert!(node.pulls.contains_key(&pull));
            assert!(node.attempts.contains_key(&query.request));
        }
        assert_eq!(entropy.0, entropy_before, "port reports drew fresh entropy");
        let effects = receive_answer(&mut node, query, b03_nodes(target), &mut entropy);
        let get = wake_requests(&effects)
            .find_map(|(send, verb)| matches!(verb, Verb::Get { .. }).then_some(send))
            .expect("the original pull must issue GET after resolution");
        assert_eq!(get.metadata.request.context, context);
        assert_eq!(
            get.metadata.origin,
            Peer {
                pointer: second_port,
                ..own
            }
        );
        assert_eq!(get.metadata.recipient, target);
        let get_token = get.metadata.request;

        let changed_ip = SocketAddr::new(holder_peer(55).pointer.ip(), second_port.port());
        let effects = observe_own_pointer(&mut node, context, changed_ip, &mut entropy);
        assert!(matches!(
            checkpoint(&effects),
            PersistOperation::Erase { .. }
        ));
        let renewed = node.context_for(key).unwrap();
        let replacement = node.peer_for(key).unwrap();
        assert_eq!(renewed.generation, Generation(context.generation.0 + 1));
        assert_ne!(replacement.id, own.id);
        assert_eq!(replacement.pointer, changed_ip);
        assert!(!node.pulls.contains_key(&pull));
        assert!(!node.attempts.contains_key(&get_token));
        assert_eq!(node.rings[&key].ring.phase(), RingPhase::Joining);
        let effects = node
            .step(persistence_receipt(effects), node.last_clock, &mut entropy)
            .unwrap();
        let join = effects
            .into_iter()
            .find_map(|effect| match effect {
                Effect::ArmDeadline(deadline)
                    if matches!(node.deadlines[&deadline.token], Task::Join(_)) =>
                {
                    Some(deadline)
                }
                _ => None,
            })
            .expect("IP change must schedule a new join");
        let DeadlineAt::Calendar(at) = join.at else {
            panic!("expected a calendar join deadline");
        };
        let clock = ClockSample {
            wall: at,
            ..node.last_clock
        };
        let mut pending = VecDeque::from(
            node.step(Input::Deadline(join.token), clock, &mut entropy)
                .unwrap(),
        );
        let peers = [first_reporter, second_reporter, target];
        loop {
            match pending
                .pop_front()
                .expect("rejoin did not signal LocalReady")
            {
                Effect::Send(send)
                    if matches!(
                        airgraph_wire::decode_verb(send.body.as_slice()),
                        Ok(Verb::FindNode { target }) if target == replacement.id
                    ) =>
                {
                    let peer = peers
                        .iter()
                        .find(|peer| peer.pointer == send.metadata.recipient.pointer)
                        .expect("rejoin must use a retained contact");
                    assert_eq!(send.metadata.request.context, renewed);
                    let sent = NetworkMetadata {
                        recipient: *peer,
                        ..send.metadata
                    };
                    pending.extend(receive_answer(
                        &mut node,
                        sent,
                        Response::Nodes(vec![]),
                        &mut entropy,
                    ));
                }
                Effect::Emit(event)
                    if matches!(
                        decode_event(&event),
                        Ok(NodeEvent::LocalReady { ring, id, .. }) if ring == key && id == replacement.id
                    ) =>
                {
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(node.rings[&key].ring.phase(), RingPhase::Ready);
        assert_eq!(node.context_for(key), Some(renewed));
    }

    #[test]
    fn identity_stability_adoption_preserves_pending_registration_and_reader_work() {
        let target = holder_peer(9);
        let (mut node, mut entropy, pull, seed, query) = listed_holder(target);
        let context = query.request.context;
        let key = context.ring;
        let shelf = node.pulls[&pull].pull.shelf;
        let scope = shelf_ring_key(key, shelf);
        let listings = vec![ListingEntry {
            id: target.id,
            write_depth: 4,
        }];
        node.listings.insert(scope, listings.clone());
        let holders = node.known_holders[&scope].clone();
        assert!(holders.contains(&target.id));

        node.registrations.select_current(
            context,
            0,
            (shelf, 4),
            [(seed, None), (query.origin, None)].into_iter(),
        );
        let mut jobs = node.registrations.jobs();
        let adopted = holder_peer(55).pointer;
        for job in &mut jobs {
            if job.member == query.origin {
                job.member.pointer = adopted;
            }
        }
        let effects = observe_own_pointer(&mut node, context, adopted, &mut entropy);
        node.step(persistence_receipt(effects), node.last_clock, &mut entropy)
            .unwrap();
        assert_eq!(node.context_for(key), Some(context));
        assert_eq!(node.registrations.jobs(), jobs);
        assert_eq!(node.listings[&scope], listings);
        assert_eq!(node.known_holders[&scope], holders);
        assert!(node.pulls.contains_key(&pull));
        assert!(node.attempts.contains_key(&query.request));

        let effects = receive_answer(&mut node, query, b03_nodes(target), &mut entropy);
        assert!(wake_requests(&effects).any(|(send, verb)| {
            send.metadata.request.context == context
                && send.metadata.origin.id == query.origin.id
                && send.metadata.origin.pointer == adopted
                && send.metadata.recipient == target
                && matches!(verb, Verb::Get { .. })
        }));
    }

    #[test]
    fn identity_stability_adoption_keeps_a_queued_self_registration_local() {
        use crate::registration::JobState;

        let (mut node, mut entropy, key) = wake_node(10);
        let own = node.peer_for(key).unwrap();
        let context = node.context_for(key).unwrap();
        let shelf = Shelf::cut(4, [0; 32]).unwrap();
        node.registrations
            .select_current(context, 0, (shelf, 4), [(own, None)].into_iter());
        let deadline = DeadlineToken {
            scope: DeadlineScope::Ring(context),
            id: DeadlineId(0),
        };
        node.registrations
            .arm_initial(context, (shelf, 4), deadline);
        let send = node
            .send_registration_jobs(key, Some(deadline), &mut entropy)
            .unwrap();
        let [Effect::Send(mut envelope)]: [Effect; 1] = send.try_into().unwrap() else {
            panic!("expected one local REGISTER");
        };
        let token = envelope.metadata.request;
        envelope.metadata.origin_validation = OriginValidation::ReturnRoutable;
        envelope.metadata.reverse_path = Some(ReversePathToken(token.id.0));

        let effects =
            observe_own_pointer(&mut node, context, holder_peer(55).pointer, &mut entropy);
        node.step(persistence_receipt(effects), node.last_clock, &mut entropy)
            .unwrap();
        assert!(node.registrations.has_attempt(token));
        let effects = node
            .step(Input::Network(*envelope), node.last_clock, &mut entropy)
            .unwrap();
        let effects = node
            .step(persistence_receipt(effects), node.last_clock, &mut entropy)
            .unwrap();
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, Effect::Send(_)))
        );
        assert_eq!(node.registrations.jobs()[0].state, JobState::Accepted);
    }

    #[test]
    fn each_new_get_challenge_has_fresh_entropy() {
        let (mut node, mut entropy, _, shelf) = pull_input();
        let ring = node.config.rings[0].key;
        let origin = Peer {
            id: [6; 32],
            pointer: "192.0.2.6:1700".parse().unwrap(),
        };
        let recipient = node.peer_for(ring).unwrap();
        let mut query = |id| {
            let metadata = NetworkMetadata {
                request: RequestToken {
                    context: node.context_for(ring).unwrap(),
                    id: RequestId([id; 32]),
                },
                origin,
                recipient,
                path: NetworkPath::Direct,
                origin_validation: OriginValidation::ReturnRoutable,
                reverse_path: None,
            };
            let effects = node
                .serve_get(
                    metadata,
                    shelf,
                    Recognition::Fingerprint([0x5a; 16]),
                    &mut entropy,
                    &mut |_| None,
                )
                .unwrap();
            let send = only_send(&effects);
            assert_eq!(send.metadata.request, metadata.request);
            let Response::RecognitionChallenge { salt } =
                Response::decode(send.body.as_slice()).unwrap()
            else {
                panic!("unknown fingerprint must challenge");
            };
            salt
        };
        let first = query(1);
        assert_eq!(query(1), first, "the same request keeps its challenge");
        assert_ne!(query(2), first, "a new GET draws a new salt");
    }

    #[test]
    fn seed_without_a_path_does_not_hold_successful_join_open() {
        let (mut node, mut entropy, _, _) = pull_input();
        node.pulls.clear();
        let ring = node.config.rings[0].key;
        let live = Peer {
            id: [0xa1; 32],
            pointer: "192.0.2.2:1700".parse().unwrap(),
        };
        let down = "192.0.2.3:1700".parse().unwrap();
        node.config.rings[0].seeds = vec![live.pointer, down];
        node.initialize_rings(node.last_clock, &mut entropy)
            .unwrap();
        node.online = true;
        let seeds = node.begin_join(ring, &mut entropy).unwrap();
        let metadata = |effects: &Effects, target| {
            effects
                .iter()
                .find_map(|effect| match effect {
                    Effect::Send(send) if send.metadata.recipient.pointer == target => {
                        Some(send.metadata)
                    }
                    _ => None,
                })
                .unwrap()
        };
        let receive = |out: NetworkMetadata| NetworkMetadata {
            origin: live,
            recipient: out.origin,
            origin_validation: OriginValidation::ReturnRoutable,
            ..out
        };
        let has_local_ready = |effects: &Effects| {
            effects.iter().any(|effect| {
                matches!(effect,
            Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::LocalReady { .. })))
            })
        };
        let alive = metadata(&seeds, live.pointer);
        let dead = metadata(&seeds, down);
        let answered = node
            .network_response(
                receive(alive),
                Response::Nodes(vec![]),
                &mut entropy,
                &mut |_| None,
            )
            .unwrap();
        assert!(!has_local_ready(&answered));
        let extra = answered.iter().find_map(|effect| match effect {
            Effect::Send(send) if send.metadata.recipient.pointer == live.pointer => {
                Some(send.metadata)
            }
            _ => None,
        });
        if let Some(extra) = extra {
            assert!(!has_local_ready(
                &node
                    .network_response(
                        receive(extra),
                        Response::Nodes(vec![]),
                        &mut entropy,
                        &mut |_| None
                    )
                    .unwrap()
            ));
        }
        let done = node
            .completion(
                NetworkCompletion {
                    metadata: dead,
                    outcome: NetworkOutcome::DirectUnreachable,
                },
                &mut entropy,
            )
            .unwrap();
        assert!(has_local_ready(&done));
        assert!(!node.attempts.contains_key(&dead.request));
        assert!(node.rings[&ring].join.is_none());
    }

    #[test]
    fn trace_observes_settle_then_index_then_get_without_changing_effects() {
        let (mut plain, mut left, _, _) = pull_input();
        let (mut traced, mut right, pull, shelf) = pull_input();
        traced.enable_observations();
        let plain_first = plain.advance_pulls(&mut left).unwrap();
        let traced_first = traced.advance_pulls(&mut right).unwrap();
        let a = only_send(&plain_first);
        let b = only_send(&traced_first);
        assert_eq!(a.metadata, b.metadata);
        assert_eq!(a.body.as_slice(), b.body.as_slice());
        let own = b.metadata.recipient;
        let context = b.metadata.request.context;
        let events = traced.take_observations();
        assert!(plain.take_observations().is_empty());
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0],
            PolicyObservation::DirectorySettled {
                pull,
                context,
                shelf,
                members: vec![own.id]
            }
        );
        assert!(
            matches!(events[1], PolicyObservation::AskIssued { pull: p, ask, token } if p == pull && matches!(ask.kind, AskKind::Index { .. }) && token == b.metadata.request)
        );
        let plain_next = plain.advance_pulls(&mut left).unwrap();
        let traced_next = traced.advance_pulls(&mut right).unwrap();
        // The same peer already owns the INDEX; issuing this GET waits rather
        // than inventing a second request or requiring a trace callback.
        assert!(plain_next.is_empty());
        assert!(traced_next.is_empty());
        assert!(traced.take_observations().is_empty());

        let listing = || Response::Listing {
            entries: vec![],
            holder: Some(own.id),
        };
        let plain_reply = plain
            .network_response(a.metadata, listing(), &mut left, &mut |_| None)
            .unwrap();
        let traced_reply = traced
            .network_response(b.metadata, listing(), &mut right, &mut |_| None)
            .unwrap();
        let (plain_indicator, plain_reply) = split_index_indicator(plain_reply);
        let (traced_indicator, traced_reply) = split_index_indicator(traced_reply);
        assert_eq!(plain_indicator, traced_indicator);
        let get = only_send(&traced_reply);
        assert_eq!(only_send(&plain_reply).metadata, get.metadata);
        assert_eq!(only_send(&plain_reply).body.as_slice(), get.body.as_slice());
        let events = traced.take_observations();
        assert_eq!(events.len(), 2);
        assert!(
            matches!(events[0], PolicyObservation::IndexAccepted { token, .. } if token == b.metadata.request)
        );
        assert!(
            matches!(events[1], PolicyObservation::AskIssued { ask, token, .. } if matches!(ask.kind, AskKind::Get { .. }) && token == get.metadata.request)
        );
        let _ = traced
            .network_response(
                get.metadata,
                Response::Data(Verb::Data {
                    shelf: shelf.placement(),
                    snapshot: [0; 16],
                    boxes: vec![],
                }),
                &mut right,
                &mut |_| None,
            )
            .unwrap();
        let events = traced.take_observations();
        assert!(
            matches!(events.as_slice(), [PolicyObservation::DataVerified { token, .. }, PolicyObservation::PullFinished { pull: p, .. }] if *token == get.metadata.request && *p == pull)
        );
    }
}
