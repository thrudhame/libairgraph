//! Narrow private-file and durability adapters.
//!
//! Unix: fsync(file), rename, fsync(parent). macOS additionally uses
//! F_FULLFSYNC for image data. Windows: FlushFileBuffers, same-directory
//! MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH), flush the installed file.
//! Windows has no unprivileged portable POSIX directory-fsync equivalent;
//! the publication boundary there relies on the write-through move contract.
//! Local filesystems must honor these calls; network/FUSE/cloud-sync filesystems
//! and malicious disk rollback are outside this process-crash contract. Neither
//! process exits nor these calls prove hardware power-loss or forensic erasure.
//!
//! References read for this implementation:
//! - Rust 1.95 std::fs::File::{try_lock, unlock} (flock/LockFileEx).
//! - Linux man-pages fsync(2), rename(2); Apple fsync(2), F_FULLFSYNC.
//! - Microsoft MoveFileExW, FlushFileBuffers, CreateFileW and file-security docs.
//!
//! Windows bindings are windows-sys 0.61.2, not handwritten foreign layouts.

use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};

#[cfg(windows)]
#[path = "platform_windows.rs"]
mod native;

#[cfg(unix)]
mod native {
    use super::*;
    use std::{
        fs::{DirBuilder, OpenOptions},
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    };

    pub fn create_directory(path: &Path) -> io::Result<()> {
        DirBuilder::new().mode(0o700).create(path)
    }

    pub fn open_directory(path: &Path) -> io::Result<File> {
        let file = directory_handle(path, libc::O_NOFOLLOW)?;
        verify(&file, true)?;
        Ok(file)
    }

    fn directory_handle(path: &Path, flags: libc::c_int) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | flags)
            .open(path)
    }

    pub fn open_file(path: &Path, create_new: bool) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(create_new)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        verify(&file, false)?;
        Ok(file)
    }

    fn verify(file: &File, directory: bool) -> io::Result<()> {
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no preconditions and does not mutate process state.
        let owner = unsafe { libc::geteuid() };
        if metadata.uid() != owner
            || metadata.mode() & 0o077 != 0
            || (directory && !metadata.is_dir())
            || (!directory && (!metadata.is_file() || metadata.nlink() != 1))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "store path must be private, owned and unlinked",
            ));
        }
        Ok(())
    }

    pub fn sync_file(file: &File) -> io::Result<()> {
        file.sync_all()?;
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: file owns a live descriptor; F_FULLFSYNC takes no argument.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub fn replace(source: &Path, destination: &Path) -> io::Result<()> {
        std::fs::rename(source, destination)
    }

    pub fn sync_publication(directory: &File, _current: &Path) -> io::Result<()> {
        sync_directory(directory)
    }

    pub fn sync_directory(directory: &File) -> io::Result<()> {
        directory.sync_all()
    }

    pub fn sync_created_parent(path: &Path) -> io::Result<()> {
        // The caller's parent need not be store-private (e.g. an owned workspace).
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        directory_handle(parent, 0)?.sync_all()
    }
}

#[cfg(not(any(unix, windows)))]
compile_error!("airgraph-store requires Unix or Windows file durability primitives");

#[cfg(unix)]
pub(crate) use native::sync_created_parent;
pub(crate) use native::{
    create_directory, open_directory, open_file, replace, sync_directory, sync_file,
    sync_publication,
};

/// Bytes available to the current caller on the filesystem containing `path`.
#[cfg(unix)]
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated and stat points to writable storage.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs initialized the output on success.
    let stat = unsafe { stat.assume_init() };
    u64::try_from(u128::from(stat.f_bavail) * u128::from(stat.f_frsize))
        .map_err(|_| io::Error::other("available filesystem bytes overflow"))
}

#[cfg(windows)]
pub use native::available_bytes;

/// Create a new owner-only directory and write its first private file.
/// Neither an existing directory nor an existing file is replaced.
pub fn write_private_file_in_new_directory(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty() && path.file_name().is_some())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a file in a new directory",
            )
        })?;
    create_directory(parent)?;
    let directory = open_directory(parent)?;
    let mut file = open_file(path, true)?;
    file.write_all(bytes)?;
    sync_file(&file)?;
    sync_directory(&directory)?;
    #[cfg(unix)]
    sync_created_parent(parent)?;
    Ok(())
}

#[cfg(test)]
mod private_file_tests {
    use super::*;

    #[test]
    fn creates_private_outputs_without_replacing_existing_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("private");
        let path = directory.join("file");
        write_private_file_in_new_directory(&path, b"first").unwrap();
        open_directory(&directory).unwrap();
        open_file(&path, false).unwrap();
        assert_eq!(
            write_private_file_in_new_directory(&path, b"second")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
    }
}

/// Every acquired store lock has one logical owner, including while opening
/// the store. Dropping that owner releases the lock, not just its descriptor.
pub(crate) struct StoreLock {
    file: File,
    owner: u32,
}

impl StoreLock {
    pub(crate) fn acquire(file: File) -> Result<Self, crate::StoreError> {
        match file.try_lock() {
            Ok(()) => Ok(Self {
                file,
                owner: std::process::id(),
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(crate::StoreError::new(
                crate::ErrorKind::Locked,
                "exclusive lock",
            )),
            Err(std::fs::TryLockError::Error(error)) => {
                Err(crate::StoreError::io("exclusive lock", error))
            }
        }
    }

    pub(crate) fn sync(&self) -> Result<(), crate::StoreError> {
        sync_file(&self.file).map_err(|error| crate::StoreError::io("sync lock", error))
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // Unix flock follows the open file description. A forked child can
        // hold a descriptor briefly before CLOEXEC takes effect. The process
        // which acquired the lock must unlock before closing its descriptor;
        // a forked copy must not unlock its parent's store.
        if std::process::id() == self.owner {
            let _ = self.file.unlock();
        }
        // Closing still provides the OS fallback if unlock fails. Process
        // exits bypass Drop and retain the OS's existing release semantics.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_bytes_measures_the_containing_filesystem() {
        let scratch = tempfile::tempdir().unwrap();
        assert!(available_bytes(scratch.path()).unwrap() > 0);
        assert_eq!(
            available_bytes(&scratch.path().join("missing"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn private_files_replace_and_lock_release_on_drop() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store");
        create_directory(&path).unwrap();
        let directory = open_directory(&path).unwrap();
        let lock_path = path.join("store.lock");
        let lock = StoreLock::acquire(open_file(&lock_path, true).unwrap()).unwrap();
        assert_eq!(
            StoreLock::acquire(open_file(&lock_path, false).unwrap())
                .err()
                .unwrap()
                .kind(),
            crate::ErrorKind::Locked
        );
        drop(lock);
        let _contender = StoreLock::acquire(open_file(&lock_path, false).unwrap()).unwrap();
        let mut new = open_file(&path.join("current.next"), true).unwrap();
        std::io::Write::write_all(&mut new, b"exact").unwrap();
        sync_file(&new).unwrap();
        drop(new);
        replace(&path.join("current.next"), &path.join("current.agstore")).unwrap();
        sync_publication(&directory, &path.join("current.agstore")).unwrap();
        #[cfg(unix)]
        sync_created_parent(&path).unwrap();
        assert_eq!(
            std::fs::read(path.join("current.agstore")).unwrap(),
            b"exact"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_rejects_permissions_symlinks_and_hardlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("private");
        create_directory(&path).unwrap();
        let file = path.join("image");
        drop(open_file(&file, true).unwrap());
        symlink(&file, path.join("alias")).unwrap();
        assert!(open_file(&path.join("alias"), false).is_err());
        std::fs::hard_link(&file, path.join("hard")).unwrap();
        assert!(open_file(&file, false).is_err());
        std::fs::remove_file(path.join("hard")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_file(&file, false).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_directory(&path).is_err());
    }
}
