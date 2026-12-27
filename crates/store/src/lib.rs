//! Single-owner persistence of opaque runtime state and content-addressed bodies.
//!
//! Successful reservations permit signing with fresh caller-owned entropy. Only a
//! successful exact-commit receipt permits publication. IO errors never acknowledge
//! durability: the handle is poisoned and must be closed and reopened to resolve
//! the authoritative image. Recovery is not a network/epoch validity decision.
//! This store is not a cold vault, an app inbox, or an encrypted-at-rest store.

mod box_files;
mod cleanup;
mod fact_files;
#[cfg(all(test, target_os = "linux"))]
mod fd_tests;
pub mod file_store;
pub mod journal;
mod ordinal_proof;
pub mod platform;
mod receipt_files;

use std::{fmt, io};
use zeroize::Zeroizing;

#[doc(hidden)]
pub use box_files::BoxReferenceDelta;
#[doc(hidden)]
pub use box_files::CommittedBoxReader;
#[doc(hidden)]
pub use box_files::ExpiryDecision;
pub use box_files::group::{BoxBody, BoxWrite};
#[cfg(feature = "test-box-reads")]
#[doc(hidden)]
pub use box_files::test_box_reads;
pub use box_files::{
    BOX_FILE_HEADER_BYTES, BoxFile, BoxHeader, BoxKey, BoxReference, BoxRole, BoxSequence,
    BoxWarning, box_body_hash,
};
pub use fact_files::{FactChange, FactRoot, FactUpdate};
pub use file_store::{ArchiveCheckpoint, CheckpointLimit, FileStore, OpenMode};
pub use receipt_files::ReceiptCheckpoint;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Transaction(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub transaction: Transaction,
    pub position: Position,
}

/// The NEW mutation transaction, not the earlier reservation's transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableReceipt {
    pub transaction: Transaction,
    pub position: Option<Position>,
}

/// Opaque application schema and zeroizing owned bytes. Debug never prints bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DurableBytes {
    schema: u32,
    bytes: Zeroizing<Vec<u8>>,
}

impl DurableBytes {
    pub fn new(schema: u32, bytes: Vec<u8>) -> Self {
        Self {
            schema,
            bytes: Zeroizing::new(bytes),
        }
    }

    pub fn schema(&self) -> u32 {
        self.schema
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for DurableBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DurableBytes")
            .field("schema", &self.schema)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Legacy open arguments. The store does not enforce storage budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreLimits {
    /// State encoding metadata for test and fixture adapters only.
    pub max_state_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committed {
    pub transaction: Transaction,
    pub reservation: Reservation,
    pub exact: DurableBytes,
}

/// Opaque protocol position of a locally signed exact commit. These are not
/// the store's reservation ordinal. Conversation and exact body are supplied
/// by the enclosing archive/journal record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnCommit {
    pub conversation: [u8; 32],
    pub cert: [u8; 32],
    pub stream: [u8; 16],
    pub epoch: u64,
    pub first_counter: u64,
    pub count: u64,
    pub blob_ref: [u8; 32],
}

impl OwnCommit {
    const WIDTH: usize = 136;

    pub fn last_counter(self) -> Option<u64> {
        self.first_counter.checked_add(self.count.checked_sub(1)?)
    }

    fn encode(self) -> [u8; Self::WIDTH] {
        let mut bytes = [0; Self::WIDTH];
        bytes[..32].copy_from_slice(&self.conversation);
        bytes[32..64].copy_from_slice(&self.cert);
        bytes[64..80].copy_from_slice(&self.stream);
        bytes[80..88].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[88..96].copy_from_slice(&self.first_counter.to_be_bytes());
        bytes[96..104].copy_from_slice(&self.count.to_be_bytes());
        bytes[104..].copy_from_slice(&self.blob_ref);
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Self::WIDTH] = bytes.try_into().ok()?;
        let proof = Self {
            conversation: bytes[..32].try_into().ok()?,
            cert: bytes[32..64].try_into().ok()?,
            stream: bytes[64..80].try_into().ok()?,
            epoch: u64::from_be_bytes(bytes[80..88].try_into().ok()?),
            first_counter: u64::from_be_bytes(bytes[88..96].try_into().ok()?),
            count: u64::from_be_bytes(bytes[96..104].try_into().ok()?),
            blob_ref: bytes[104..].try_into().ok()?,
        };
        proof.last_counter()?;
        Some(proof)
    }
}

/// Live journal record. `digest` is opaque caller metadata; `body` is the
/// content address checked by the store. Neither field contains box bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommittedRef {
    pub own_commit: Option<OwnCommit>,
    pub transaction: Transaction,
    pub reservation: Reservation,
    pub schema: u32,
    pub digest: [u8; 32],
    pub body: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryMetadata {
    pub transaction_high_water: Transaction,
    pub position_high_water: Position,
    pub state: DurableBytes,
    pub outbox: Vec<CommittedRef>,
    pub process_marker: Option<u64>,
}

/// Logical lengths of durable data files, excluding scratch, lock and
/// filesystem overhead. The journal is physically part of the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreUsage {
    /// Current image length minus `journal_bytes`.
    pub image_bytes: u64,
    /// Pending intent and committed records encoded within the current image.
    pub journal_bytes: u64,
    pub body_bytes: u64,
    pub body_count: u64,
    /// Bytes charged to a fixed shelf limit: bodies and archive reference
    /// metadata, including removal history and retired ordinal proofs.
    pub shelf_bytes: u64,
    /// Fact group bytes, included in `reference_bytes` but outside the shelf.
    pub facts_bytes: u64,
    /// All reference metadata, including retained removals, watermarks and
    /// published fact groups, receipt records, and receipt head (reachable or not yet pruned).
    pub reference_bytes: u64,
    /// Live references only. Historical metadata is not a body owner.
    pub reference_count: u64,
    /// Sum of image, journal, body and reference bytes.
    pub total_bytes: u64,
}

/// An owned, zeroizing copy. Caller applies expiry/epoch policy before networking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub transaction_high_water: Transaction,
    pub position_high_water: Position,
    pub state: DurableBytes,
    pub outbox: Vec<Committed>,
    pub process_marker: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Io,
    Corrupt,
    UnsupportedVersion,
    Locked,
    InvalidOperation,
    LimitExceeded,
    CounterExhausted,
    Poisoned,
    InsecurePermissions,
}

/// No variant represents durable success. Details do not contain payload bytes.
#[derive(Debug)]
pub struct StoreError {
    kind: ErrorKind,
    operation: &'static str,
    source: Option<io::Error>,
}

impl StoreError {
    /// A local adapter could not start or communicate with its store owner.
    #[doc(hidden)]
    pub fn worker_io(source: io::Error) -> Self {
        Self::io("store worker", source)
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn operation(&self) -> &'static str {
        self.operation
    }

    pub(crate) fn new(kind: ErrorKind, operation: &'static str) -> Self {
        Self {
            kind,
            operation,
            source: None,
        }
    }

    pub(crate) fn io(operation: &'static str, source: io::Error) -> Self {
        Self {
            kind: ErrorKind::Io,
            operation,
            source: Some(source),
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "store {:?} at {}", self.kind, self.operation)
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|e| e as &dyn std::error::Error)
    }
}

/// Explicit fault hooks for crash/error tests, never enabled by environment data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    JournalBody,
    BoxBody,
    BoxWrite,
    BoxBodyReplace,
    BoxReferenceReplace,
    BoxBodyBarrier,
    BoxReferenceBarrier,
    BoxRemove,
    ExpiryMaterialize,
    BoxEvictionStage,
    BoxEvictionRetire,
    BoxEvictionSweep,
    BoxCompact,
    BoxCompactReplace,
    BoxCompactUnlink,
    FactGroup,
    FactPrune,
    ReceiptRecord,
    ReceiptHead,
    ReceiptHeadReplace,
    ReceiptPrune,
    Write,
    FileSync,
    Replace,
    ParentSync,
    Ack,
    Publish,
    ProcessMarker,
    Erase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    Before,
    /// After writing the first half of a staged file, or after one sync
    /// within a grouped publication barrier.
    During,
    After,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutPoint {
    pub operation: Operation,
    pub boundary: Boundary,
}

pub trait FaultInjector: Send {
    fn reach(&mut self, point: CutPoint) -> io::Result<()>;
}

impl<F: FnMut(CutPoint) -> io::Result<()> + Send> FaultInjector for F {
    fn reach(&mut self, point: CutPoint) -> io::Result<()> {
        self(point)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_bytes_preserve_schema_without_debugging_secrets() {
        let bytes = DurableBytes::new(7, b"do-not-log".to_vec());
        assert_eq!(bytes.schema(), 7);
        assert_eq!(bytes.as_slice(), b"do-not-log");
        assert_eq!(bytes, bytes.clone());
        assert!(!format!("{bytes:?}").contains("do-not-log"));
    }

    #[test]
    fn errors_and_fault_hooks_preserve_classification() {
        let error = StoreError::io("sync", io::Error::other("device"));
        assert_eq!(error.kind(), ErrorKind::Io);
        assert_eq!(error.operation(), "sync");
        assert!(std::error::Error::source(&error).is_some());
        let point = CutPoint {
            operation: Operation::Ack,
            boundary: Boundary::Before,
        };
        let mut seen = None;
        let mut hook = |p: CutPoint| {
            seen = Some(p);
            Ok(())
        };
        hook.reach(point).unwrap();
        assert_eq!(seen, Some(point));
    }
}
