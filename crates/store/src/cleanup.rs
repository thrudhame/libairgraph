//! Unlinks of files already unreachable from durable authority.

use std::{
    collections::BTreeMap,
    fs::File,
    path::{Path, PathBuf},
};

use crate::{
    Boundary, FaultInjector, Operation, StoreError,
    box_files::{reach, remove_file},
    platform,
};

#[derive(Default)]
pub(crate) struct UnlinkBatch {
    directories: BTreeMap<PathBuf, File>,
}

impl UnlinkBatch {
    pub(crate) fn unlink_optional(&mut self, path: &Path) -> Result<(), StoreError> {
        match self.unlink(path) {
            Err(error)
                if error
                    .source
                    .as_ref()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                Ok(())
            }
            result => result,
        }
    }

    pub(crate) fn unlink(&mut self, path: &Path) -> Result<(), StoreError> {
        let directory = path.parent().expect("store cleanup directory");
        if !self.directories.contains_key(directory) {
            let handle = platform::open_directory(directory)
                .map_err(|e| StoreError::io("open cleanup directory", e))?;
            self.directories.insert(directory.to_owned(), handle);
        }
        remove_file(path)
    }

    pub(crate) fn sync(self) -> Result<(), StoreError> {
        for directory in self.directories.into_values() {
            platform::sync_directory(&directory)
                .map_err(|e| StoreError::io("sync cleanup directory", e))?;
        }
        Ok(())
    }
}

/// Select work only from the already-known obsolete set. No directory walk or
/// scan of the live chain belongs on a service turn.
pub(crate) fn prune_groups<K: Ord + Copy>(
    (physical, obsolete, bytes): (&mut BTreeMap<K, u64>, &mut BTreeMap<K, u64>, &mut u64),
    (budget, operation): (usize, Operation),
    path: impl Fn(K) -> PathBuf,
    faults: &mut dyn FaultInjector,
) -> Result<usize, StoreError> {
    let count = budget.min(obsolete.len());
    if count == 0 {
        return Ok(0);
    }
    reach(faults, operation, Boundary::Before)?;
    let mut batch = UnlinkBatch::default();
    for i in 0..count {
        let (key, len) = obsolete.pop_first().expect("obsolete inventory");
        batch.unlink(&path(key))?;
        physical.remove(&key);
        *bytes -= len;
        if i == 0 {
            reach(faults, operation, Boundary::During)?;
        }
    }
    batch.sync()?;
    reach(faults, operation, Boundary::After)?;
    Ok(count)
}
