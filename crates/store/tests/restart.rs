//! Real-file regressions. Execution is deferred to the owned s3 VM.

use airgraph_store::{DurableBytes, ErrorKind, FileStore, OpenMode, StoreLimits, Transaction};

mod support;

fn bytes(value: &[u8]) -> DurableBytes {
    DurableBytes::new(17, value.to_vec())
}

fn limits() -> StoreLimits {
    StoreLimits {
        max_state_bytes: 4096,
        max_intent_bytes: 512,
        max_outbox_bytes: 8192,
        max_outbox_entries: 8,
    }
}

fn create(path: &std::path::Path) -> FileStore {
    FileStore::open_exclusive(
        path,
        OpenMode::Create(bytes(b"persona-once:device-once")),
        limits(),
    )
    .unwrap()
}

#[test]
fn reserve_commit_restart_recovers_identical_bytes_and_dependent_state() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let mut store = create(&path);
    let reservation = store.reserve_intent(bytes(b"content-digest")).unwrap();
    assert_eq!(reservation.position.0, 1);
    assert!(store.recover_current().unwrap().outbox.is_empty());
    assert_eq!(
        store
            .placement_bytes(reservation.transaction)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    let exact = [0, 255, 0, 13, 10, 128, 7, 7, 7];
    let receipt = store
        .commit_exact(
            reservation,
            bytes(&exact),
            bytes(b"tip-and-needed-key:identity-unchanged"),
        )
        .unwrap();
    assert!(receipt.transaction > reservation.transaction);
    assert_eq!(receipt.position, Some(reservation.position));
    assert_eq!(
        store
            .placement_bytes(receipt.transaction)
            .unwrap()
            .as_slice(),
        exact
    );
    drop(store);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    let recovered = store.recover_current().unwrap();
    assert_eq!(
        recovered.state.as_slice(),
        b"tip-and-needed-key:identity-unchanged"
    );
    assert_eq!(recovered.state.schema(), 17);
    assert_eq!(recovered.outbox.len(), 1);
    assert_eq!(recovered.outbox[0].reservation, reservation);
    assert_eq!(recovered.outbox[0].transaction, receipt.transaction);
    assert_eq!(
        store
            .placement_bytes(receipt.transaction)
            .unwrap()
            .as_slice(),
        exact
    );
    let next = store.reserve_intent(bytes(b"next-digest")).unwrap();
    assert!(next.position > reservation.position);
    assert!(next.transaction > receipt.transaction);
}

#[test]
fn incomplete_reservation_is_abandoned_and_cannot_be_signed_or_reused() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let mut store = create(&path);
    let abandoned = store
        .reserve_intent(bytes(b"discard-even-if-built"))
        .unwrap();
    drop(store);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    assert!(store.recover_current().unwrap().outbox.is_empty());
    assert_eq!(
        store
            .commit_exact(abandoned, bytes(b"must-not-resume"), bytes(b"wrong"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    let next = store
        .reserve_intent(bytes(b"fresh-entropy-required"))
        .unwrap();
    assert!(next.position > abandoned.position);
    assert!(next.transaction > abandoned.transaction);
    store.cancel_reserved(next).unwrap();
    assert_eq!(
        store.cancel_reserved(next).unwrap_err().kind(),
        ErrorKind::InvalidOperation
    );
    let last = store.reserve_intent(bytes(b"again")).unwrap();
    assert!(last.position > next.position);
}

#[test]
fn budgets_and_wrong_tokens_do_not_acknowledge_or_change_state() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let mut store = create(&path);
    let before = store.recover_current().unwrap();
    assert_eq!(
        store
            .reserve_intent(bytes(&vec![0; 513]))
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    assert_eq!(store.recover_current().unwrap(), before);
    let reservation = store.reserve_intent(bytes(b"intent")).unwrap();
    let reserved_state = store.recover_current().unwrap();
    assert_eq!(
        store.reserve_intent(bytes(b"second")).unwrap_err().kind(),
        ErrorKind::InvalidOperation
    );
    assert_eq!(
        store
            .commit_exact(reservation, bytes(&vec![0; 8193]), bytes(b"bad"))
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    assert_eq!(store.recover_current().unwrap(), reserved_state);
    let mut wrong = reservation;
    wrong.position.0 += 1;
    assert_eq!(
        store
            .commit_exact(wrong, bytes(b"box"), bytes(b"bad"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    let receipt = store
        .commit_exact(reservation, bytes(b"box"), bytes(b"good"))
        .unwrap();
    assert_eq!(
        store
            .commit_exact(reservation, bytes(b"fork"), bytes(b"bad"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    assert_eq!(
        store
            .placement_bytes(receipt.transaction)
            .unwrap()
            .as_slice(),
        b"box"
    );
    assert_eq!(
        store
            .replace_durable(bytes(&vec![0; 4097]))
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
}

#[test]
fn runtime_checkpoint_preserves_pending_and_exact_outbox() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let mut store = create(&path);
    let first = store.reserve_intent(bytes(b"one")).unwrap();
    let commit = store
        .commit_exact(first, bytes(b"same-sealed-box"), bytes(b"tip"))
        .unwrap();
    let second = store.reserve_intent(bytes(b"two")).unwrap();
    let offline = store
        .replace_durable(bytes(b"airplane:true:identity-same"))
        .unwrap();
    assert!(offline.transaction > second.transaction);
    assert_eq!(
        store
            .placement_bytes(commit.transaction)
            .unwrap()
            .as_slice(),
        b"same-sealed-box"
    );
    store
        .commit_exact(
            second,
            bytes(b"second-box"),
            bytes(b"airplane:true:advanced-tip"),
        )
        .unwrap();
    drop(store);
    let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    let recovered = store.recover_current().unwrap();
    assert_eq!(recovered.outbox.len(), 2);
    assert_eq!(recovered.state.as_slice(), b"airplane:true:advanced-tip");
}

#[test]
fn process_marker_and_calendar_erase_survive_restart_without_old_secret_copies() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let mut store = create(&path);
    let reservation = store.reserve_intent(bytes(b"digest")).unwrap();
    let old = store
        .commit_exact(
            reservation,
            bytes(b"expired-ciphertext"),
            bytes(b"expired-secret:tip"),
        )
        .unwrap();
    store
        .write_process_marker(7, bytes(b"processed:expired-secret:tip"))
        .unwrap();
    assert_eq!(
        store
            .write_process_marker(6, bytes(b"regressed"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    drop(store);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    assert_eq!(store.recover_current().unwrap().process_marker, Some(7));
    // Calendar expiry is allowed during an in-progress later batch/reservation.
    let pending = store
        .reserve_intent(bytes(b"expired-construction-input"))
        .unwrap();
    store
        .erase_expired(bytes(b"tip-only:deadline-fired"), &[])
        .unwrap();
    assert_eq!(
        store
            .commit_exact(pending, bytes(b"late"), bytes(b"bad"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    assert_eq!(
        store.placement_bytes(old.transaction).unwrap_err().kind(),
        ErrorKind::InvalidOperation
    );
    drop(store);
    let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    let recovered = store.recover_current().unwrap();
    assert_eq!(recovered.process_marker, Some(7));
    assert!(recovered.outbox.is_empty());
    assert_eq!(recovered.state.as_slice(), b"tip-only:deadline-fired");
    drop(store);
    for file in support::files(&path) {
        let data = std::fs::read(file).unwrap();
        assert!(
            !data
                .windows(b"expired-secret".len())
                .any(|w| w == b"expired-secret")
        );
        assert!(
            !data
                .windows(b"expired-ciphertext".len())
                .any(|w| w == b"expired-ciphertext")
        );
        assert!(
            !data
                .windows(b"expired-construction-input".len())
                .any(|w| w == b"expired-construction-input")
        );
    }
    assert!(!path.join("current.next").exists());
}

#[test]
fn retained_outbox_selection_is_explicit_and_never_reorders_or_resurrects() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let mut store = create(&path);
    let first = store.reserve_intent(bytes(b"one")).unwrap();
    let one = store
        .commit_exact(first, bytes(b"one"), bytes(b"one"))
        .unwrap();
    let second = store.reserve_intent(bytes(b"two")).unwrap();
    let two = store
        .commit_exact(second, bytes(b"two"), bytes(b"two"))
        .unwrap();
    assert_eq!(
        store
            .erase_expired(bytes(b"bad"), &[Transaction(u64::MAX)])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    assert_eq!(
        store
            .erase_expired(bytes(b"bad"), &[one.transaction, one.transaction])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    store
        .erase_expired(bytes(b"tip"), &[two.transaction])
        .unwrap();
    assert_eq!(
        store.recover_current().unwrap().outbox[0].transaction,
        two.transaction
    );
    assert_eq!(
        store
            .erase_expired(bytes(b"bad"), &[one.transaction])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
}

#[test]
fn missing_corrupt_or_partial_authority_never_creates_replacement_identity() {
    let directory = tempfile::tempdir().unwrap();
    let absent = directory.path().join("absent");
    assert!(FileStore::open_exclusive(&absent, OpenMode::Existing, limits()).is_err());
    assert!(!absent.exists());
    let path = directory.path().join("store");
    drop(create(&path));
    assert!(
        FileStore::open_exclusive(&path, OpenMode::Create(bytes(b"replacement")), limits())
            .is_err()
    );
    let current = path.join("current.agstore");
    let valid = std::fs::read(&current).unwrap();
    for bad in [&b""[..], &valid[..valid.len() / 2], &b"corrupt"[..]] {
        std::fs::write(&current, bad).unwrap();
        assert!(FileStore::open_exclusive(&path, OpenMode::Existing, limits()).is_err());
        assert_eq!(std::fs::read(&current).unwrap(), bad);
    }
    std::fs::remove_file(&current).unwrap();
    assert!(FileStore::open_exclusive(&path, OpenMode::Existing, limits()).is_err());
    assert!(!current.exists());
}

#[test]
fn only_one_owner_can_open_and_drop_releases_the_os_lock() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let store = create(&path);
    let error = FileStore::open_exclusive(&path, OpenMode::Existing, limits())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Locked);
    drop(store);
    assert_eq!(
        FileStore::open_exclusive(&path, OpenMode::Existing, limits())
            .unwrap()
            .recover_current()
            .unwrap()
            .state
            .as_slice(),
        b"persona-once:device-once"
    );
}

#[cfg(unix)]
#[test]
fn dropping_owner_releases_lock_while_fork_child_holds_inherited_descriptors() {
    use std::io::Write;
    use std::os::{fd::AsRawFd, unix::net::UnixStream};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    let store = create(&path);
    let (mut parent, child) = UnixStream::pair().unwrap();
    let parent_fd = parent.as_raw_fd();
    let child_fd = child.as_raw_fd();
    let mut byte = 0u8;
    // SAFETY: fork occurs in this test only; the child touches no Rust runtime,
    // allocator or store state. Its only calls are async-signal-safe syscalls.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: descriptors are inherited by fork, byte is writable, and
        // _exit skips destructors. The parent sends only after its open attempt.
        unsafe {
            libc::close(parent_fd);
            let read = libc::read(child_fd, (&mut byte as *mut u8).cast(), 1);
            libc::_exit(i32::from(read != 1 || byte != 1));
        }
    }
    drop(child);
    let before_drop = FileStore::open_exclusive(&path, OpenMode::Existing, limits());
    drop(store);
    let reopened = FileStore::open_exclusive(&path, OpenMode::Existing, limits());
    let signal = parent.write_all(&[1]);
    drop(parent);
    let mut status = 0;
    // SAFETY: pid is the child created above and status is writable.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    signal.unwrap();
    assert_eq!(status, 0, "child must stay alive until released");
    assert_eq!(before_drop.err().unwrap().kind(), ErrorKind::Locked);
    assert_eq!(
        reopened
            .unwrap()
            .recover_current()
            .unwrap()
            .state
            .as_slice(),
        b"persona-once:device-once"
    );
}

#[test]
fn unexpected_backup_is_not_a_recovery_candidate() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store");
    drop(create(&path));
    std::fs::copy(path.join("current.agstore"), path.join("old.backup")).unwrap();
    let error = FileStore::open_exclusive(&path, OpenMode::Existing, limits())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Corrupt);
}
