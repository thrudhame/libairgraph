//! Exclusive file-store ownership and fail-closed recovery.

use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

use crate::{
    Boundary, Committed, CutPoint, DurableBytes, DurableReceipt, ErrorKind, FaultInjector,
    Operation, Position, Recovery, Reservation, StoreError, StoreLimits, Transaction,
    journal::{self, Image, Pending},
    platform,
};

const CURRENT: &str = "current.agstore";
const STAGING: &str = "current.next";
const LOCK: &str = "store.lock";

/// Existing never creates state. Create requires an absent directory, including
/// after a failed/incomplete creation; the caller must not silently mint again.
pub enum OpenMode {
    Existing,
    Create(DurableBytes),
}

pub struct FileStore {
    root: PathBuf,
    directory: File,
    image: Option<Image>,
    limits: StoreLimits,
    faults: Box<dyn FaultInjector>,
    _lock: platform::StoreLock,
}

impl FileStore {
    pub fn open_exclusive(
        path: impl AsRef<Path>,
        mode: OpenMode,
        limits: StoreLimits,
    ) -> Result<Self, StoreError> {
        Self::open_exclusive_with_faults(path, mode, limits, Box::new(no_fault))
    }

    /// Explicit diagnostic hook, not a production environment-variable switch.
    pub fn open_exclusive_with_faults(
        path: impl AsRef<Path>,
        mode: OpenMode,
        limits: StoreLimits,
        faults: Box<dyn FaultInjector>,
    ) -> Result<Self, StoreError> {
        journal::frame_limit(limits)?;
        let root = path.as_ref().to_path_buf();
        let initial = match mode {
            OpenMode::Create(state) => {
                let image = Image::initial(state);
                journal::validate(&image, limits)?;
                platform::create_directory(&root).map_err(|e| path_error("create directory", e))?;
                Some(image)
            }
            OpenMode::Existing => None,
        };
        let directory =
            platform::open_directory(&root).map_err(|e| path_error("open directory", e))?;
        let lock = platform::StoreLock::acquire(
            platform::open_file(&root.join(LOCK), initial.is_some())
                .map_err(|error| path_error("open lock", error))?,
        )?;
        inspect_layout(&root)?;
        if initial.is_some() {
            lock.sync()?;
        }
        let image = match initial {
            Some(image) => image,
            None => read_image(&root, limits)?,
        };
        let creating = !root
            .join(CURRENT)
            .try_exists()
            .map_err(|e| StoreError::io("current presence", e))?;
        let mut store = Self {
            root,
            directory,
            _lock: lock,
            image: Some(image),
            limits,
            faults,
        };
        if creating {
            let initial = store.active()?.clone();
            store.persist(initial, None, None)?;
            #[cfg(unix)]
            platform::sync_created_parent(&store.root)
                .map_err(|e| StoreError::io("sync created parent", e))?;
        } else {
            // A staged image is NEVER read or promoted, including a valid newer
            // one. Validate current first, then unlink stale secret-bearing scratch.
            store.remove_staging()?;
            if let Some(pending) = store.active()?.pending.clone() {
                store.cancel_reserved(pending.reservation)?;
            }
        }
        Ok(store)
    }

    /// Return only after the reserved position/high-water mark is durable. The
    /// caller then obtains fresh entropy; this store never persists/reuses entropy.
    pub fn reserve_intent(&mut self, intent: DurableBytes) -> Result<Reservation, StoreError> {
        let mut next = self.next_image()?;
        if next.pending.is_some() {
            return Err(invalid("one outstanding reservation"));
        }
        let position = Position(increment(next.current.position_high_water.0)?);
        let reservation = Reservation {
            transaction: next.current.transaction_high_water,
            position,
        };
        next.current.position_high_water = position;
        next.pending = Some(Pending {
            reservation,
            intent,
        });
        self.persist(next, Some(position), None)?;
        Ok(reservation)
    }

    /// Commit exact bytes and ALL dependent runtime state in the same image.
    /// A different/new transaction identifies the outbox record and completion.
    pub fn commit_exact(
        &mut self,
        reservation: Reservation,
        exact: DurableBytes,
        state: DurableBytes,
    ) -> Result<DurableReceipt, StoreError> {
        self.require_reservation(reservation)?;
        let mut next = self.next_image()?;
        next.pending = None;
        next.current.state = state;
        next.current.outbox.push(Committed {
            transaction: next.current.transaction_high_water,
            reservation,
            exact,
        });
        self.persist(next, Some(reservation.position), None)
    }

    /// Generic opaque runtime checkpoint. Does not erase pending intent or outbox,
    /// and does not substitute for reserve/commit when authoring signed bytes.
    pub fn replace_durable(&mut self, state: DurableBytes) -> Result<DurableReceipt, StoreError> {
        let mut next = self.next_image()?;
        next.current.state = state;
        self.persist(next, None, None)
    }

    pub fn recover_current(&self) -> Result<Recovery, StoreError> {
        Ok(self.active()?.current.clone())
    }

    /// Abandon without reclaiming transaction or position. On reopen, any pending
    /// reservation is cancelled durably before the handle becomes available.
    pub fn cancel_reserved(
        &mut self,
        reservation: Reservation,
    ) -> Result<DurableReceipt, StoreError> {
        self.require_reservation(reservation)?;
        let mut next = self.next_image()?;
        next.pending = None;
        self.persist(next, None, None)
    }

    /// Core supplies already scrubbed state and the exact retained outbox ids.
    /// No expiry clock or key classification is guessed here. Calendar expiry may
    /// cancel a pending reservation and is never blocked on a process marker.
    pub fn erase_expired(
        &mut self,
        state: DurableBytes,
        retain: &[Transaction],
    ) -> Result<DurableReceipt, StoreError> {
        let mut next = self.next_image()?;
        if retain.len() > next.current.outbox.len() {
            return Err(invalid("retained outbox ids"));
        }
        for (index, transaction) in retain.iter().enumerate() {
            if retain[..index].contains(transaction)
                || !next
                    .current
                    .outbox
                    .iter()
                    .any(|e| e.transaction == *transaction)
            {
                return Err(invalid("unknown or duplicate retained outbox id"));
            }
        }
        next.current
            .outbox
            .retain(|entry| retain.contains(&entry.transaction));
        next.current.state = state;
        next.pending = None;
        self.persist(next, None, Some(Operation::Erase))
    }

    /// Marker and per-object runtime progress share the same durability boundary.
    pub fn write_process_marker(
        &mut self,
        marker: u64,
        state: DurableBytes,
    ) -> Result<DurableReceipt, StoreError> {
        let mut next = self.next_image()?;
        if next.current.process_marker.is_some_and(|old| marker < old) {
            return Err(invalid("process marker regression"));
        }
        next.current.process_marker = Some(marker);
        next.current.state = state;
        self.persist(next, None, Some(Operation::ProcessMarker))
    }

    /// Byte-identical readback only, not a policy decision to send. Fault tests
    /// name this exposure boundary Publish; no network code lives in the store.
    pub fn placement_bytes(
        &mut self,
        transaction: Transaction,
    ) -> Result<DurableBytes, StoreError> {
        self.active()?;
        self.reach(Operation::Publish, Boundary::Before)?;
        let bytes = self
            .active()?
            .current
            .outbox
            .iter()
            .find(|entry| entry.transaction == transaction)
            .map(|entry| entry.exact.clone())
            .ok_or_else(|| invalid("missing committed transaction"))?;
        self.reach(Operation::Publish, Boundary::After)?;
        Ok(bytes)
    }

    fn active(&self) -> Result<&Image, StoreError> {
        self.image
            .as_ref()
            .ok_or_else(|| StoreError::new(ErrorKind::Poisoned, "reopen required"))
    }

    fn next_image(&self) -> Result<Image, StoreError> {
        let mut next = self.active()?.clone();
        next.current.transaction_high_water =
            Transaction(increment(next.current.transaction_high_water.0)?);
        Ok(next)
    }

    fn require_reservation(&self, reservation: Reservation) -> Result<(), StoreError> {
        if self.active()?.pending.as_ref().map(|p| p.reservation) != Some(reservation) {
            return Err(invalid("stale or absent reservation"));
        }
        Ok(())
    }

    fn reach(&mut self, operation: Operation, boundary: Boundary) -> Result<(), StoreError> {
        if let Err(error) = self.faults.reach(CutPoint {
            operation,
            boundary,
        }) {
            self.image = None;
            return Err(StoreError::io("injected cutpoint", error));
        }
        Ok(())
    }

    fn remove_staging(&mut self) -> Result<(), StoreError> {
        let staging = self.root.join(STAGING);
        match platform::open_file(&staging, false) {
            Ok(file) => {
                drop(file);
                std::fs::remove_file(&staging).map_err(|e| StoreError::io("unlink staging", e))?;
                platform::sync_publication(&self.directory, &self.root.join(CURRENT))
                    .map_err(|e| StoreError::io("sync staging removal", e))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(path_error("inspect staging", e)),
        }
    }

    fn persist(
        &mut self,
        image: Image,
        position: Option<Position>,
        special: Option<Operation>,
    ) -> Result<DurableReceipt, StoreError> {
        // Pure budget/shape errors leave the active image and reservation intact.
        let frame = journal::encode(&image, self.limits)?;
        let receipt = DurableReceipt {
            transaction: image.current.transaction_high_water,
            position,
        };
        if let Err(error) = self.publish_image(&frame, special) {
            self.image = None; // Retire/zeroize the stale in-memory image as well.
            return Err(error);
        }
        self.image = Some(image);
        Ok(receipt)
    }

    fn publish_image(
        &mut self,
        frame: &[u8],
        special: Option<Operation>,
    ) -> Result<(), StoreError> {
        if let Some(operation) = special {
            self.reach(operation, Boundary::Before)?;
        }
        self.reach(Operation::Write, Boundary::Before)?;
        let staging = self.root.join(STAGING);
        let current = self.root.join(CURRENT);
        let mut file =
            platform::open_file(&staging, true).map_err(|e| path_error("create staging", e))?;
        let middle = frame.len() / 2;
        file.write_all(&frame[..middle])
            .map_err(|e| StoreError::io("write first half", e))?;
        self.reach(Operation::Write, Boundary::During)?;
        file.write_all(&frame[middle..])
            .map_err(|e| StoreError::io("write second half", e))?;
        self.reach(Operation::Write, Boundary::After)?;
        self.reach(Operation::FileSync, Boundary::Before)?;
        platform::sync_file(&file).map_err(|e| StoreError::io("sync image", e))?;
        self.reach(Operation::FileSync, Boundary::After)?;
        drop(file);
        self.reach(Operation::Replace, Boundary::Before)?;
        platform::replace(&staging, &current).map_err(|e| StoreError::io("replace image", e))?;
        self.reach(Operation::Replace, Boundary::After)?;
        self.reach(Operation::ParentSync, Boundary::Before)?;
        platform::sync_publication(&self.directory, &current)
            .map_err(|e| StoreError::io("sync publication", e))?;
        self.reach(Operation::ParentSync, Boundary::After)?;
        if let Some(operation) = special {
            self.reach(operation, Boundary::After)?;
        }
        self.reach(Operation::Ack, Boundary::Before)?;
        self.reach(Operation::Ack, Boundary::After)?;
        Ok(())
    }
}

fn no_fault(_point: CutPoint) -> std::io::Result<()> {
    Ok(())
}

fn increment(value: u64) -> Result<u64, StoreError> {
    value
        .checked_add(1)
        .ok_or_else(|| StoreError::new(ErrorKind::CounterExhausted, "high-water mark"))
}

fn invalid(operation: &'static str) -> StoreError {
    StoreError::new(ErrorKind::InvalidOperation, operation)
}

fn path_error(operation: &'static str, error: std::io::Error) -> StoreError {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        StoreError::new(ErrorKind::InsecurePermissions, operation)
    } else {
        StoreError::io(operation, error)
    }
}

fn inspect_layout(root: &Path) -> Result<(), StoreError> {
    for item in std::fs::read_dir(root).map_err(|e| StoreError::io("read directory", e))? {
        let name = item
            .map_err(|e| StoreError::io("read directory entry", e))?
            .file_name();
        if name != CURRENT && name != STAGING && name != LOCK {
            return Err(StoreError::new(ErrorKind::Corrupt, "unexpected store file"));
        }
    }
    Ok(())
}

fn read_image(root: &Path, limits: StoreLimits) -> Result<Image, StoreError> {
    let file = platform::open_file(&root.join(CURRENT), false)
        .map_err(|e| path_error("open current", e))?;
    let limit = journal::frame_limit(limits)?;
    let length = file
        .metadata()
        .map_err(|e| StoreError::io("image metadata", e))?
        .len();
    if length > limit as u64 {
        return Err(StoreError::new(
            ErrorKind::LimitExceeded,
            "image file length",
        ));
    }
    let capacity = limit
        .checked_add(1)
        .ok_or_else(|| StoreError::new(ErrorKind::LimitExceeded, "read buffer budget"))?;
    // No reallocations of secret-bearing input, even if a noncooperating writer
    // grows the file after metadata was checked. take still enforces the bound.
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| StoreError::io("read current", e))?;
    journal::decode(&bytes, limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_do_not_wrap_and_errors_are_typed() {
        assert_eq!(increment(41).unwrap(), 42);
        assert_eq!(
            increment(u64::MAX).unwrap_err().kind(),
            ErrorKind::CounterExhausted
        );
        assert_eq!(
            path_error(
                "permissions",
                std::io::Error::from(std::io::ErrorKind::PermissionDenied)
            )
            .kind(),
            ErrorKind::InsecurePermissions
        );
        assert_eq!(
            path_error("disk", std::io::Error::other("io")).kind(),
            ErrorKind::Io
        );
        assert_eq!(invalid("token").kind(), ErrorKind::InvalidOperation);
        no_fault(CutPoint {
            operation: Operation::Write,
            boundary: Boundary::Before,
        })
        .unwrap();
    }

    #[test]
    fn stale_staging_cannot_revive_an_older_erased_secret() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store");
        let limits = StoreLimits {
            max_state_bytes: 1024,
            max_intent_bytes: 1024,
            max_outbox_bytes: 1024,
            max_outbox_entries: 4,
        };
        let mut store = FileStore::open_exclusive(
            &path,
            OpenMode::Create(DurableBytes::new(1, b"expired-secret".to_vec())),
            limits,
        )
        .unwrap();
        let old = Zeroizing::new(std::fs::read(path.join(CURRENT)).unwrap());
        store
            .erase_expired(DurableBytes::new(1, b"tip-only".to_vec()), &[])
            .unwrap();
        // Create an explicitly non-authoritative private stale copy. No old
        // current image is restored, even when staging's frame is valid.
        let mut staging = platform::open_file(&path.join(STAGING), true).unwrap();
        staging.write_all(&old).unwrap();
        platform::sync_file(&staging).unwrap();
        drop(staging);
        drop(store);
        let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits).unwrap();
        assert_eq!(
            store.recover_current().unwrap().state.as_slice(),
            b"tip-only"
        );
        assert!(!path.join(STAGING).exists());
        let current = std::fs::read(path.join(CURRENT)).unwrap();
        assert!(
            !current
                .windows(b"expired-secret".len())
                .any(|part| part == b"expired-secret")
        );
    }

    #[test]
    fn exhausted_transaction_cannot_mutate_or_wrap_the_active_image() {
        let root = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_state_bytes: 1024,
            max_intent_bytes: 1024,
            max_outbox_bytes: 1024,
            max_outbox_entries: 4,
        };
        let mut store = FileStore::open_exclusive(
            root.path().join("store"),
            OpenMode::Create(DurableBytes::new(1, b"state".to_vec())),
            limits,
        )
        .unwrap();
        store.image.as_mut().unwrap().current.transaction_high_water = Transaction(u64::MAX);
        let before = store.recover_current().unwrap();
        assert_eq!(
            store
                .replace_durable(DurableBytes::new(1, Vec::new()))
                .unwrap_err()
                .kind(),
            ErrorKind::CounterExhausted
        );
        assert_eq!(store.recover_current().unwrap(), before);
    }
}
