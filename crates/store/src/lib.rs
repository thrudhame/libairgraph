//! Single-owner, bounded persistence of opaque runtime state and exact outbox bytes.
//!
//! Successful reservations permit signing with fresh caller-owned entropy. Only a
//! successful exact-commit receipt permits publication. IO errors never acknowledge
//! durability: the handle is poisoned and must be closed and reopened to resolve
//! the authoritative image. Recovery is not a network/epoch validity decision.
//! This store is not a cold vault, an app inbox, or an encrypted-at-rest store.

pub mod file_store;
pub mod journal;
pub mod platform;

use std::{fmt, io};
use zeroize::Zeroizing;

pub use file_store::{FileStore, OpenMode};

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

/// Local storage budgets, supplied by the owner; never protocol object limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreLimits {
    pub max_state_bytes: usize,
    pub max_intent_bytes: usize,
    pub max_outbox_bytes: usize,
    pub max_outbox_entries: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committed {
    pub transaction: Transaction,
    pub reservation: Reservation,
    pub exact: DurableBytes,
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
    /// Only Write: after the first half of the image has been written.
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
