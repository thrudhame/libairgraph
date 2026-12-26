//! Shared, owned Sans-I/O envelope for the later core and its driver.
//!
//! C01 defines representation and correlation, not a working node. C02 owns
//! semantic packet bodies; C06-C09 provide typed adapters and the real stepper.
//! No default `CoreStep` implementation can silently report success.
//!
//! Tokens cannot substitute for one another:
//!
//! ```compile_fail
//! use airgraph_core::contract::{DeadlineId, TransactionId};
//! let transaction: TransactionId = DeadlineId(1);
//! ```
//!
//! ```compile_fail
//! use airgraph_core::contract::{Generation, TransactionId};
//! let generation: Generation = TransactionId(1);
//! ```
//!
//! ```compile_fail
//! use airgraph_core::contract::{DeadlineId, RequestId};
//! let deadline: DeadlineId = RequestId([0; 32]);
//! ```
//!
//! Calendar time is not an elapsed-time clock:
//!
//! ```compile_fail
//! use airgraph_core::contract::{MonotonicTime, WallTime};
//! use std::time::Duration;
//! let calendar: WallTime = MonotonicTime(Duration::ZERO);
//! ```

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use zeroize::Zeroizing;

/// App/driver-assigned connection identity, not a socket or an IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

/// One independent policy owner per connection AND address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RingKey {
    pub connection: ConnectionId,
    pub family: AddressFamily,
}

/// Local identity/attempt generation, not a persona generation or wire epoch.
/// The core advances it at identity retirement; it must not reuse a live token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Generation(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GenerationContext {
    pub ring: RingKey,
    pub generation: Generation,
}

/// Opaque 256-bit request id. Lexicographic byte order is not event order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId(pub [u8; 32]);

/// Driver-local correlation. Only `id` has a prospective wire representation.
/// Replies/completions retain their original context, never the newest context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestToken {
    pub context: GenerationContext,
    pub id: RequestId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeadlineId(pub u64);

/// Calendar erasure remains node-owned through sleep and ring retirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeadlineScope {
    Node,
    Ring(GenerationContext),
}

/// A rescheduled deadline gets a fresh id, even within the same scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeadlineToken {
    pub scope: DeadlineScope,
    pub id: DeadlineId,
}

/// Single-store monotonic high-water mark, recovered from durable state.
/// It is deliberately independent of a ring's generation or request token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransactionId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommandId(pub u64);

/// Opaque driver-owned return-path correlation; possession is not validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReversePathToken(pub [u8; 32]);

/// Time since the Unix origin, for protocol clocks and calendar expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WallTime(pub Duration);

/// Elapsed time since this runtime's start. Never persisted or sent on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicTime(pub Duration);

/// Sampled externally; the core never reads a clock or sleeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample {
    pub wall: WallTime,
    pub monotonic: MonotonicTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineAt {
    Calendar(WallTime),
    Monotonic(MonotonicTime),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    pub token: DeadlineToken,
    pub at: DeadlineAt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyError {
    Unavailable,
}

impl fmt::Display for EntropyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("entropy source unavailable")
    }
}

impl std::error::Error for EntropyError {}

/// Production adapters use fallible OS entropy; deterministic sources are tests
/// only. On error the caller discards/zeroizes the entire destination: a partial
/// fill is never usable randomness. No provider RNG type crosses this boundary.
pub trait Entropy {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError>;
}

/// Caller-selected LOCAL boundary budget, not a protocol object-size ceiling.
/// No default, truncation or implicit unlimited value is supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteLimit(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadTooLarge {
    pub length: usize,
    pub limit: ByteLimit,
}

impl fmt::Display for PayloadTooLarge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "payload length {} exceeds local limit {}",
            self.length, self.limit.0
        )
    }
}

impl std::error::Error for PayloadTooLarge {}

/// Immutable owned payload, checked at construction. It proves only length,
/// never canonical encoding, a signature, path validation or durable storage.
/// Adapters must also check incoming lengths BEFORE allocating bulk buffers.
/// Bytes are zeroized on drop, omitted from Debug, and not implicitly cloned.
pub struct BoundedBytes {
    bytes: Zeroizing<Vec<u8>>,
}

impl BoundedBytes {
    pub fn new(bytes: Vec<u8>, limit: ByteLimit) -> Result<Self, PayloadTooLarge> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() > limit.0 {
            return Err(PayloadTooLarge {
                length: bytes.len(),
                limit,
            });
        }
        Ok(Self { bytes })
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Transfer exact bytes without a copy. The recipient now owns erasure.
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.bytes)
    }
}

impl fmt::Debug for BoundedBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedBytes")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// A local format discriminator. Store/command/event schema numbers are
/// separate namespaces; none is the protocol's outer-envelope version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaVersion(pub u32);

#[derive(Debug)]
pub struct VersionedBytes {
    pub version: SchemaVersion,
    pub bytes: BoundedBytes,
}

/// Semantic endpoint descriptor, not a socket or a serialized node_info.
/// C02 wire types adapt to this descriptor without owning a second envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Peer {
    pub id: [u8; 32],
    pub pointer: SocketAddr,
}

/// Driver-established fact, never inferred from a supplied pointer or token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginValidation {
    Unvalidated,
    ReturnRoutable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPath {
    Direct,
    Carried { carrier: Peer },
}

/// On inbound direct traffic `origin.pointer` is observed at the socket; on
/// carried traffic it is carrier-observed forwarded_for, initially hearsay.
/// `carrier` never replaces `origin`. Validated reverse paths stay driver-owned.
/// For a fresh outbound attempt, validation is Unvalidated and reverse_path None.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkMetadata {
    pub request: RequestToken,
    pub origin: Peer,
    pub recipient: Peer,
    pub path: NetworkPath,
    pub origin_validation: OriginValidation,
    pub reverse_path: Option<ReversePathToken>,
}

/// The single shared packet envelope. Payloads are canonical semantic messages
/// supplied by C02 adapters, not UDP parts or provider/session structures.
#[derive(Debug)]
pub struct NetworkEnvelope {
    pub metadata: NetworkMetadata,
    pub body: BoundedBytes,
}

/// Adapter outcomes, NOT new protocol verbs or semantic replies. Intermediate
/// acceptance/part ACKs can never be promoted to final-recipient delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkOutcome {
    DirectUnreachable,
    IntermediateAccepted {
        by: Peer,
    },
    /// Only the helper's local send ended; this says nothing about the ask.
    RelayHopHandedOff,
    FinalDelivered,
    /// A validated refusal by the active carrier, not by the final recipient.
    CarrierRefused {
        by: Peer,
    },
    Refused,
    GaveUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkCompletion {
    pub metadata: NetworkMetadata,
    pub outcome: NetworkOutcome,
}

#[derive(Debug)]
pub struct CommandEnvelope {
    pub id: CommandId,
    pub body: VersionedBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Data,
    Signal,
}

/// C06-C09 supply typed event/signal adapters; rendering belongs to consumers.
/// A Signal is informational, never a security decision input to the core.
#[derive(Debug)]
pub struct EventEnvelope {
    pub command: Option<CommandId>,
    pub kind: EventKind,
    pub body: VersionedBytes,
}

#[derive(Debug)]
pub struct Persist {
    pub transaction: TransactionId,
    pub state: VersionedBytes,
}

/// Adapter classification, without paths, OS error types or storage handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceFailure {
    Io,
    Corrupt,
    UnsupportedVersion,
}

#[derive(Debug)]
pub enum Input {
    Command(CommandEnvelope),
    Restore(VersionedBytes),
    Network(NetworkEnvelope),
    NetworkCompletion(NetworkCompletion),
    /// The local connection/family path can carry probes again.
    PathRecovered(RingKey),
    Deadline(DeadlineToken),
    /// Opportunity to process calendar changes, including while offline.
    ClockAdvanced,
    /// Only after the backend's full durability boundary for this exact id.
    Durable(TransactionId),
    PersistenceFailed {
        transaction: TransactionId,
        failure: PersistenceFailure,
    },
}

#[derive(Debug)]
pub enum Effect {
    Send(Box<NetworkEnvelope>),
    ArmDeadline(Deadline),
    CancelDeadline(DeadlineToken),
    /// A REQUEST for durability, never its acknowledgement.
    Persist(Persist),
    Emit(EventEnvelope),
}

/// Program order within a step; the driver drains in order, without inventing
/// acknowledgements. A later step on matching Durable releases dependent work.
pub type Effects = Vec<Effect>;

/// Payload-free command failures carried through the existing step error path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRejection {
    Import(crate::identity::IdentityError),
    KnockRequiresIdentity,
    KnockRejected,
    UnknownKnockThread,
    KnockLifetimeOver,
    AcceptanceRejected,
    AcceptanceFull,
    UnsupportedContactEpoch,
    PrekeyPolicyRequired,
    OpeningPending,
    OpeningFailed,
    ForgetRequiresListener,
    MissingKnowledge,
    MissingAuthor,
    WriterIdentity(crate::author::AuthorError),
    ReservePosition(crate::author::AuthorError),
    CommitPublication(crate::author::AuthorError),
    TransactionExhausted,
}

impl fmt::Display for CommandRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Import(error) => write!(f, "knowledge bundle rejected: {error:?}"),
            Self::KnockRequiresIdentity => {
                f.write_str("sending a knock requires a local contact card")
            }
            Self::KnockRejected => {
                f.write_str("invalid contact card, knock terms, or intro length")
            }
            Self::UnknownKnockThread => f.write_str("no admitted invitation with that thread ID"),
            Self::KnockLifetimeOver => f.write_str("the invitation lifetime has ended"),
            Self::AcceptanceRejected => f.write_str("could not build the invitation acceptance"),
            Self::AcceptanceFull => f.write_str("no room for the acceptance checkpoint"),
            Self::UnsupportedContactEpoch => {
                f.write_str("first contact requires a conversation epoch of at most 64 hours")
            }
            Self::PrekeyPolicyRequired => {
                f.write_str("first-contact prekey publication requires an explicit valid policy")
            }
            Self::OpeningPending => f.write_str("conversation opening is pending"),
            Self::OpeningFailed => f.write_str("conversation opening failed"),
            Self::ForgetRequiresListener => {
                write!(f, "only an imported listener conversation can be forgotten")
            }
            Self::MissingKnowledge => {
                f.write_str("publication requires conversation knowledge; no writer is configured")
            }
            Self::MissingAuthor => f.write_str("publication requires a local writer author"),
            Self::WriterIdentity(error) => write!(f, "writer identity rejected: {error:?}"),
            Self::ReservePosition(error) => {
                write!(f, "cannot reserve publication position: {error:?}")
            }
            Self::CommitPublication(error) => write!(f, "cannot commit publication: {error:?}"),
            Self::TransactionExhausted => f.write_str("publication transaction counter exhausted"),
        }
    }
}

impl std::error::Error for CommandRejection {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepError {
    Entropy(EntropyError),
    InvalidInput,
    DistributionCentreFloor { floor: u16, card_rung: u16 },
    UnsupportedStoreSchema,
    CommandRejected(CommandRejection),
}

impl fmt::Display for StepError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy(error) => write!(formatter, "core step failed: {error}"),
            Self::InvalidInput => formatter.write_str("invalid core input"),
            Self::DistributionCentreFloor { floor, card_rung } => write!(
                formatter,
                "distribution centre requires a floor shallower than the contact-card rung: floor {floor}, card rung {card_rung}"
            ),
            Self::UnsupportedStoreSchema => {
                formatter.write_str("unsupported store schema, re-provision")
            }
            Self::CommandRejected(rejection) => rejection.fmt(formatter),
        }
    }
}

impl std::error::Error for StepError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(error) => Some(error),
            Self::InvalidInput
            | Self::DistributionCentreFloor { .. }
            | Self::UnsupportedStoreSchema => None,
            Self::CommandRejected(rejection) => Some(rejection),
        }
    }
}

/// Single-owner later implementation seam. No IO, global clock or RNG access.
/// Successful effects are ordered. Errors return no effects; entropy failure
/// must not expose partially authored work. Implementations retain only valid
/// local state and must not reuse reserved positions/entropy after failure.
/// Network/identity completions require their original generation context;
/// durability is correlated separately and cannot revive retired network work.
pub trait CoreStep {
    fn step(
        &mut self,
        input: Input,
        clock: ClockSample,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> GenerationContext {
        GenerationContext {
            ring: RingKey {
                connection: ConnectionId(1),
                family: AddressFamily::Ipv4,
            },
            generation: Generation(1),
        }
    }

    fn metadata() -> NetworkMetadata {
        NetworkMetadata {
            request: RequestToken {
                context: context(),
                id: RequestId([7; 32]),
            },
            origin: Peer {
                id: [1; 32],
                pointer: "192.0.2.1:1700".parse().unwrap(),
            },
            recipient: Peer {
                id: [2; 32],
                pointer: "192.0.2.2:1700".parse().unwrap(),
            },
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        }
    }

    fn clock() -> ClockSample {
        ClockSample {
            wall: WallTime(Duration::from_secs(64 * 3600)),
            monotonic: MonotonicTime(Duration::ZERO),
        }
    }

    fn versioned(bytes: Vec<u8>) -> VersionedBytes {
        VersionedBytes {
            version: SchemaVersion(1),
            bytes: BoundedBytes::new(bytes, ByteLimit(16)).unwrap(),
        }
    }

    fn command() -> Input {
        Input::Command(CommandEnvelope {
            id: CommandId(1),
            body: versioned(vec![]),
        })
    }

    #[test]
    fn owned_bytes_accept_the_boundary_without_truncation() {
        let payload = BoundedBytes::new(vec![1, 2, 3], ByteLimit(3)).unwrap();
        assert_eq!(payload.len(), 3);
        assert!(!payload.is_empty());
        assert_eq!(payload.as_slice(), &[1, 2, 3]);
        assert_eq!(payload.into_vec(), vec![1, 2, 3]);
    }

    #[test]
    fn oversized_bytes_are_rejected_not_shortened() {
        let error = BoundedBytes::new(vec![1, 2, 3], ByteLimit(2)).unwrap_err();
        assert_eq!(
            error,
            PayloadTooLarge {
                length: 3,
                limit: ByteLimit(2),
            }
        );
        assert_eq!(error.to_string(), "payload length 3 exceeds local limit 2");
    }

    #[test]
    fn an_empty_payload_can_have_a_zero_byte_budget() {
        let payload = BoundedBytes::new(vec![], ByteLimit(0)).unwrap();
        assert!(payload.is_empty());
        assert_eq!(payload.len(), 0);
        assert!(payload.as_slice().is_empty());
        assert!(BoundedBytes::new(vec![1], ByteLimit(0)).is_err());
    }

    #[test]
    fn debug_does_not_print_payload_bytes() {
        let payload = BoundedBytes::new(b"secret".to_vec(), ByteLimit(6)).unwrap();
        assert_eq!(format!("{payload:?}"), "BoundedBytes { len: 6, .. }");
    }

    #[test]
    fn request_context_keeps_connection_family_and_generation_separate() {
        let request = metadata().request;
        let mut other = request;
        other.context.generation = Generation(2);
        assert_ne!(request, other);
        other = request;
        other.context.ring.connection = ConnectionId(2);
        assert_ne!(request, other);
        other = request;
        other.context.ring.family = AddressFamily::Ipv6;
        assert_ne!(request, other);
        other = request;
        other.id = RequestId([8; 32]);
        assert_ne!(request, other);
        assert!(TransactionId(2) > TransactionId(1));
    }

    #[test]
    fn calendar_and_elapsed_deadlines_and_cancel_tokens_remain_distinct() {
        let token = DeadlineToken {
            scope: DeadlineScope::Node,
            id: DeadlineId(1),
        };
        let effects = [
            Effect::ArmDeadline(Deadline {
                token,
                at: DeadlineAt::Calendar(clock().wall),
            }),
            Effect::CancelDeadline(token),
            Effect::ArmDeadline(Deadline {
                token: DeadlineToken {
                    scope: DeadlineScope::Ring(context()),
                    id: DeadlineId(2),
                },
                at: DeadlineAt::Monotonic(clock().monotonic),
            }),
        ];
        assert!(matches!(
            effects[0],
            Effect::ArmDeadline(Deadline {
                at: DeadlineAt::Calendar(_),
                ..
            })
        ));
        assert!(matches!(effects[1], Effect::CancelDeadline(id) if id == token));
        assert!(matches!(
            effects[2],
            Effect::ArmDeadline(Deadline {
                at: DeadlineAt::Monotonic(_),
                ..
            })
        ));
    }

    #[test]
    fn intermediate_acceptance_is_not_final_delivery_or_a_reply() {
        let mut metadata = metadata();
        let carrier = Peer {
            id: [3; 32],
            pointer: "192.0.2.3:1700".parse().unwrap(),
        };
        metadata.path = NetworkPath::Carried { carrier };
        let intermediate = NetworkCompletion {
            metadata,
            outcome: NetworkOutcome::IntermediateAccepted { by: carrier },
        };
        let final_delivery = NetworkCompletion {
            metadata,
            outcome: NetworkOutcome::FinalDelivered,
        };
        assert_ne!(intermediate.outcome, final_delivery.outcome);
        assert_ne!(metadata.origin, carrier);
        assert_ne!(metadata.recipient, carrier);
        assert_eq!(
            intermediate.metadata.request,
            final_delivery.metadata.request
        );
        assert_eq!(metadata.origin_validation, OriginValidation::Unvalidated);
        assert!(matches!(
            Input::NetworkCompletion(final_delivery),
            Input::NetworkCompletion(_)
        ));
        let reply = Input::Network(NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(vec![], ByteLimit(0)).unwrap(),
        });
        assert!(matches!(reply, Input::Network(_)));
    }

    struct FixedEntropy;

    impl Entropy for FixedEntropy {
        fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
            destination.fill(7);
            Ok(())
        }
    }

    struct UnavailableEntropy;

    impl Entropy for UnavailableEntropy {
        fn fill(&mut self, _destination: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError::Unavailable)
        }
    }

    // Contract exerciser only, not production durability/authoring policy.
    #[derive(Default)]
    struct ContractProbe {
        pending: Option<TransactionId>,
        pending_bytes: Option<BoundedBytes>,
    }

    impl CoreStep for ContractProbe {
        fn step(
            &mut self,
            input: Input,
            _clock: ClockSample,
            entropy: &mut dyn Entropy,
        ) -> Result<Effects, StepError> {
            match input {
                Input::Command(_) => {
                    let mut bytes = [0; 4];
                    entropy.fill(&mut bytes).map_err(StepError::Entropy)?;
                    let transaction = TransactionId(1);
                    self.pending = Some(transaction);
                    self.pending_bytes =
                        Some(BoundedBytes::new(bytes.to_vec(), ByteLimit(bytes.len())).unwrap());
                    Ok(vec![Effect::Persist(Persist {
                        transaction,
                        state: versioned(bytes.to_vec()),
                    })])
                }
                Input::Durable(transaction) if self.pending == Some(transaction) => {
                    self.pending = None;
                    Ok(vec![
                        Effect::Send(Box::new(NetworkEnvelope {
                            metadata: metadata(),
                            body: self.pending_bytes.take().unwrap(),
                        })),
                        Effect::Emit(EventEnvelope {
                            command: Some(CommandId(1)),
                            kind: EventKind::Signal,
                            body: versioned(vec![]),
                        }),
                    ])
                }
                Input::PersistenceFailed { transaction, .. }
                    if self.pending == Some(transaction) =>
                {
                    self.pending = None;
                    self.pending_bytes = None;
                    Ok(vec![])
                }
                _ => Ok(vec![]),
            }
        }
    }

    #[test]
    fn persistence_request_requires_a_separate_matching_acknowledgement() {
        let mut core = ContractProbe::default();
        let mut entropy = FixedEntropy;
        let effects = core.step(command(), clock(), &mut entropy).unwrap();
        assert!(matches!(
            effects.as_slice(),
            [Effect::Persist(Persist {
                transaction: TransactionId(1),
                ..
            })]
        ));
        let wrong_ack = core
            .step(Input::Durable(TransactionId(2)), clock(), &mut entropy)
            .unwrap();
        assert!(wrong_ack.is_empty());
        let effects = core
            .step(Input::Durable(TransactionId(1)), clock(), &mut entropy)
            .unwrap();
        assert!(matches!(
            effects.as_slice(),
            [Effect::Send(_), Effect::Emit(_)]
        ));
        let Effect::Send(envelope) = &effects[0] else {
            panic!("send must precede the signal");
        };
        assert_eq!(envelope.body.as_slice(), &[7; 4]);
        assert!(
            core.step(Input::Durable(TransactionId(1)), clock(), &mut entropy)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn failed_persistence_does_not_acknowledge_or_release_a_send() {
        let mut core = ContractProbe::default();
        let mut entropy = FixedEntropy;
        core.step(command(), clock(), &mut entropy).unwrap();
        let failure = Input::PersistenceFailed {
            transaction: TransactionId(1),
            failure: PersistenceFailure::Io,
        };
        assert!(
            core.step(failure, clock(), &mut entropy)
                .unwrap()
                .is_empty()
        );
        assert!(
            core.step(Input::Durable(TransactionId(1)), clock(), &mut entropy)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unavailable_entropy_propagates_without_successful_effects() {
        let mut core = ContractProbe::default();
        let error = core
            .step(command(), clock(), &mut UnavailableEntropy)
            .unwrap_err();
        assert_eq!(error, StepError::Entropy(EntropyError::Unavailable));
        assert_eq!(
            error.to_string(),
            "core step failed: entropy source unavailable"
        );
        assert!(std::error::Error::source(&error).is_some());
        assert!(core.pending.is_none());
        assert!(core.pending_bytes.is_none());
        assert_eq!(StepError::InvalidInput.to_string(), "invalid core input");
        assert!(std::error::Error::source(&StepError::InvalidInput).is_none());
    }
}
