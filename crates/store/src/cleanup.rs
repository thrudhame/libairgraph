//! Unlinks of files already unreachable from durable authority.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use crate::{
    Boundary, FaultInjector, Operation, StoreError,
    box_files::{reach, remove_file, sync_directory_path},
    platform,
};

#[derive(Default)]
pub(crate) struct UnlinkBatch {
    directories: BTreeSet<PathBuf>,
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
        if !self.directories.contains(directory) {
            drop(
                platform::open_directory(directory)
                    .map_err(|e| StoreError::io("open cleanup directory", e))?,
            );
            self.directories.insert(directory.to_owned());
        }
        remove_file(path)
    }

    pub(crate) fn sync(self) -> Result<(), StoreError> {
        for path in self.directories {
            sync_directory_path(&path, "open cleanup directory", "sync cleanup directory")?;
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

#[cfg(all(test, target_os = "linux"))]
mod fd_tests {
    use super::*;
    use crate::fd_tests::{isolated, owned_fds, sample_peak};

    #[test]
    fn unlink_directory_fds_are_bounded() {
        isolated(
            "cleanup::fd_tests::unlink_directory_fds_are_bounded",
            exercise_unlink,
        );
    }

    fn exercise_unlink() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let mut batch = UnlinkBatch::default();
        let mut peak = 0;
        for i in 0..256 {
            let directory = root.join(format!("{i:02x}"));
            platform::create_directory(&directory).unwrap();
            let path = directory.join("body");
            drop(platform::open_file(&path, true).unwrap());
            batch.unlink(&path).unwrap();
            assert!(!path.exists());
            // Both an already visited directory and a wholly absent directory
            // must keep unlink_optional's NotFound behavior.
            batch.unlink_optional(&path).unwrap();
            batch
                .unlink_optional(&root.join("absent").join("body"))
                .unwrap();
            sample_peak(root, &mut peak);
        }
        // A missing file in a previously unvisited, existing directory still
        // leaves that directory eligible for the barrier.
        let empty = root.join("empty");
        platform::create_directory(&empty).unwrap();
        batch.unlink_optional(&empty.join("missing")).unwrap();
        sample_peak(root, &mut peak);
        batch.sync().unwrap();
        assert_eq!(owned_fds(root), 0);
        println!("257 unlink directories, peak {peak} owned FDs");
        assert!(peak <= 1, "unlink batch retained {peak} descriptors");
    }
}
