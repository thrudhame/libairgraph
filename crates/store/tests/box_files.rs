use airgraph_store::{
    BOX_FILE_HEADER_BYTES, BoxHeader, BoxRole, BoxWarning, DurableBytes, ErrorKind, FileStore,
    OpenMode, StoreLimits, box_body_hash,
};
use std::{collections::BTreeSet, path::Path};

fn limits() -> StoreLimits {
    StoreLimits {
        max_state_bytes: 1024,
    }
}

fn open(path: &Path, mode: OpenMode, now: u64) -> (FileStore, Vec<BoxWarning>) {
    let mut store = FileStore::open_exclusive(
        path,
        mode,
        StoreLimits {
            max_state_bytes: 1024,
        },
    )
    .unwrap();
    let warnings = store.open_boxes(200, 64, now).unwrap();
    (store, warnings)
}

fn header(expires: u64) -> BoxHeader {
    BoxHeader {
        role: BoxRole::Tenant,
        protocol_id: [1; 32],
        shelf: [2; 34],
        placement: [3; 34],
        expires,
        conversation: None,
        ring: [0; 9],
    }
}

#[test]
fn box_files_count_exact_bytes_keep_recovery_and_expire_by_bucket() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let (mut store, warnings) = open(&path, OpenMode::Create(DurableBytes::new(1, vec![])), 0);
    assert!(warnings.is_empty());
    let initial_image_bytes = std::fs::metadata(path.join("current.agstore"))
        .unwrap()
        .len();
    let meta = store.write_box(header(90), b"exact frame").unwrap();
    assert_eq!(store.write_box(header(90), b"exact frame").unwrap(), meta);
    assert_eq!(store.used_box_bytes().unwrap(), meta.file_bytes);
    let second = store.write_box(header(90), b"new frame").unwrap();
    assert_eq!(
        store.used_box_bytes().unwrap(),
        meta.file_bytes + second.file_bytes
    );
    assert_eq!(store.read_box(meta.key).unwrap(), b"exact frame");
    assert_eq!(
        std::fs::metadata(path.join("current.agstore"))
            .unwrap()
            .len(),
        initial_image_bytes
    );
    drop(store);
    let (mut reopened, warnings) = open(&path, OpenMode::Existing, 89);
    assert!(warnings.is_empty());
    assert_eq!(reopened.box_files().unwrap().count(), 2);
    assert_eq!(reopened.read_box(second.key).unwrap(), b"new frame");
    assert_eq!(reopened.read_box(meta.key).unwrap(), b"exact frame");
    reopened.expire_boxes(90).unwrap();
    assert!(!path.join("boxes/refs/90").exists());
    assert_eq!(reopened.used_box_bytes().unwrap(), 0);
    assert_eq!(
        reopened.read_box(meta.key).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
    reopened.write_box(header(91), b"now fits").unwrap();
}

#[test]
fn recovery_reports_and_removes_corrupt_box() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let (mut store, _) = open(&path, OpenMode::Create(DurableBytes::new(1, vec![])), 0);
    let meta = store.write_box(header(90), b"exact frame").unwrap();
    drop(store);
    let name = std::fs::read_dir(path.join("boxes/refs/90"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = std::fs::read(&name).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&name, &bytes).unwrap();
    let (store, warnings) = open(&path, OpenMode::Existing, 0);
    assert_eq!(warnings, [BoxWarning::CorruptRemoved(meta.key)]);
    assert!(!name.exists());
    assert!(!path.join("boxes/refs/90").exists());
    assert_eq!(store.used_box_bytes().unwrap(), 0);
    assert_eq!(
        store.read_box(meta.key).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
}

#[test]
fn shared_body_outlives_its_first_holding() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let mut store = FileStore::open_exclusive(
        &path,
        OpenMode::Create(DurableBytes::new(1, vec![])),
        StoreLimits {
            max_state_bytes: 1024,
        },
    )
    .unwrap();
    let bytes = b"shared exact bytes";
    let header_bytes = airgraph_store::BOX_FILE_HEADER_BYTES as u64;
    let expected = bytes.len() as u64 + 2 * header_bytes;
    store.recover_boxes(0).unwrap();
    let own = store
        .write_box(
            BoxHeader {
                role: BoxRole::Own,
                ..header(90)
            },
            bytes,
        )
        .unwrap();
    let other = store.write_box(header(101), bytes).unwrap();
    assert_ne!(own.key, other.key);
    assert_eq!(own.body, other.body);
    assert_eq!(store.used_box_bytes().unwrap(), expected);
    store.expire_boxes(90).unwrap();
    assert_eq!(store.used_box_bytes().unwrap(), expected - header_bytes);
    assert_eq!(store.read_box(other.key).unwrap(), bytes);
    store.expire_boxes(101).unwrap();
    assert_eq!(store.used_box_bytes().unwrap(), 0);
    for shard in std::fs::read_dir(path.join("boxes/bodies")).unwrap() {
        assert_eq!(std::fs::read_dir(shard.unwrap().path()).unwrap().count(), 0);
    }
}

#[test]
fn processing_then_tenant_share_one_body_with_separate_usage() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, OpenMode::Create(DurableBytes::new(1, vec![]))).unwrap();
    let baseline = store.usage().unwrap().total_bytes;
    let exact = b"exact bytes first kept for processing";
    let tenant_header = header(90);
    let processing = store
        .write_box(
            BoxHeader {
                role: BoxRole::Processing,
                ..tenant_header
            },
            exact,
        )
        .unwrap();
    let ref_bytes = BOX_FILE_HEADER_BYTES as u64;
    let held = store.usage().unwrap();
    assert_eq!(held.body_count, 1);
    assert_eq!(held.body_bytes, exact.len() as u64);
    assert_eq!(held.reference_count, 1);
    assert_eq!(held.reference_bytes, ref_bytes);
    assert_eq!(held.total_bytes, baseline + held.body_bytes + ref_bytes);
    let reference = std::fs::read_dir(path.join("boxes/refs/90"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let encoded = std::fs::read(reference.path()).unwrap();
    assert_eq!(encoded.len(), 184);
    assert_eq!(&encoded[..2], &[2, 6]);
    assert_eq!(&encoded[103..111], &90u64.to_be_bytes());
    assert_eq!(&encoded[152..], &box_body_hash(exact));

    let tenant = store
        .write_box_reference(tenant_header, processing.body)
        .unwrap();
    assert_ne!(processing.key, tenant.key);
    assert_eq!(processing.body, tenant.body);
    assert_eq!(body_count(&path), 1);
    let shared = store.usage().unwrap();
    assert_eq!(shared.body_count, 1);
    assert_eq!(shared.body_bytes, held.body_bytes);
    assert_eq!(shared.reference_count, 2);
    assert_eq!(shared.reference_bytes, 2 * ref_bytes);
    assert_eq!(shared.total_bytes, held.total_bytes + ref_bytes);
    drop(store);

    let (mut store, warnings) = open(&path, OpenMode::Existing, 89);
    assert!(warnings.is_empty());
    assert_eq!(store.usage().unwrap(), shared);
    assert!(store.box_files().unwrap().any(|file| file == processing));
    assert_eq!(store.read_box(processing.key).unwrap(), exact);
    store.prune_processing_references(&BTreeSet::new()).unwrap();
    assert_eq!(store.box_files().unwrap().collect::<Vec<_>>(), [tenant]);
    assert_eq!(store.usage().unwrap(), held);
    assert_eq!(body_count(&path), 1);
    assert_eq!(store.read_box(tenant.key).unwrap(), exact);
    store.expire_boxes(90).unwrap();
    assert_eq!(body_count(&path), 0);
    assert_eq!(store.usage().unwrap().total_bytes, baseline);
}

#[test]
fn startup_sweeps_a_body_published_without_its_reference() {
    use airgraph_store::{Boundary, CutPoint, Operation};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let armed = Arc::new(AtomicBool::new(false));
    let flag = armed.clone();
    let cut = move |point: CutPoint| {
        if flag.load(Ordering::Relaxed)
            && point.operation == Operation::BoxBody
            && point.boundary == Boundary::After
        {
            Err(std::io::Error::other("stop after durable body"))
        } else {
            Ok(())
        }
    };
    let mut store = FileStore::open_exclusive_with_faults(
        &path,
        OpenMode::Create(DurableBytes::new(1, vec![])),
        limits(),
        Box::new(cut),
    )
    .unwrap();
    store.open_boxes(1000, 64, 0).unwrap();
    let reservation = store.reserve_intent(DurableBytes::new(1, vec![1])).unwrap();
    let exact = b"body before reference";
    let committed = store
        .commit_exact(
            reservation,
            DurableBytes::new(1, exact.to_vec()),
            DurableBytes::new(1, vec![]),
        )
        .unwrap();
    armed.store(true, Ordering::Relaxed);
    assert_eq!(
        store
            .write_box(header(10), b"unrelated body without any owner")
            .unwrap_err()
            .kind(),
        ErrorKind::Io
    );
    drop(store);
    assert_eq!(body_count(&path), 2);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    store.open_boxes(1000, 64, 0).unwrap();
    assert_eq!(body_count(&path), 1);
    assert_eq!(
        store
            .placement_bytes(committed.transaction)
            .unwrap()
            .as_slice(),
        exact
    );
    store
        .write_box_reference(header(10), box_body_hash(exact))
        .unwrap();
    store
        .erase_expired(DurableBytes::new(1, vec![]), &[])
        .unwrap();
    assert_eq!(body_count(&path), 1);
    assert!(store.recover_current().unwrap().outbox.is_empty());
}

fn body_count(root: &Path) -> usize {
    std::fs::read_dir(root.join("boxes/bodies"))
        .unwrap()
        .map(|shard| std::fs::read_dir(shard.unwrap().path()).unwrap().count())
        .sum()
}

fn body_path(root: &Path, body: [u8; 32]) -> std::path::PathBuf {
    use std::fmt::Write;
    let mut name = String::new();
    for byte in body {
        write!(&mut name, "{byte:02x}").unwrap();
    }
    root.join("boxes/bodies").join(&name[..2]).join(name)
}

#[test]
fn live_missing_or_corrupt_is_fatal_but_released_missing_is_a_warning() {
    for (released, missing) in [(false, true), (false, false), (true, true), (true, false)] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let state = || DurableBytes::new(1, vec![42]);
        let mut store = FileStore::open(&path, OpenMode::Create(state())).unwrap();
        let reservation = store.reserve_intent(state()).unwrap();
        let exact = b"exact checked at reopen";
        store
            .commit_exact(reservation, DurableBytes::new(2, exact.to_vec()), state())
            .unwrap();
        let hash = box_body_hash(exact);
        let holding = store.write_box_reference(header(99), hash).unwrap();
        if released {
            store.erase_expired(state(), &[]).unwrap();
        }
        drop(store);
        let body = body_path(&path, hash);
        if missing {
            std::fs::remove_file(body).unwrap();
        } else {
            std::fs::write(body, b"damaged").unwrap();
        }
        let result = FileStore::open(&path, OpenMode::Existing);
        if released {
            let mut store = result.unwrap();
            assert_eq!(
                store.recover_boxes(0).unwrap(),
                [BoxWarning::CorruptRemoved(holding.key)]
            );
            assert!(store.recover_metadata().unwrap().outbox.is_empty());
            assert_eq!(store.box_files().unwrap().count(), 0);
            assert_eq!(body_count(&path), 0);
        } else {
            let error = result.err().expect("broken live record must block startup");
            assert_eq!(error.kind(), ErrorKind::Corrupt);
            assert_eq!(error.operation(), "live journal body missing or corrupt");
            assert_eq!(
                std::fs::read_dir(path.join("boxes/refs/99"))
                    .unwrap()
                    .count(),
                1
            );
        }
    }
}

#[test]
fn journal_pins_shared_body_across_expiry_and_releases_by_hash_after_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let state = || DurableBytes::new(1, vec![42]);
    let mut store = FileStore::open(&path, OpenMode::Create(state())).unwrap();
    let exact = b"two journal records, one durable body file";
    let body = box_body_hash(exact);
    let digest = [93; 32];
    let mut transactions = Vec::new();
    for _ in 0..2 {
        let r = store.reserve_intent(state()).unwrap();
        assert!(store.usage().unwrap().journal_bytes > 0);
        transactions.push(
            store
                .commit_exact_with_digest(r, DurableBytes::new(7, exact.to_vec()), digest, state())
                .unwrap()
                .transaction,
        );
    }
    let committed = store.usage().unwrap();
    let image = std::fs::read(path.join("current.agstore")).unwrap();
    assert!(!image.windows(exact.len()).any(|part| part == exact));
    assert_eq!(
        committed.image_bytes + committed.journal_bytes,
        image.len() as u64
    );
    assert_eq!(committed.body_bytes, exact.len() as u64);
    assert_eq!(committed.body_count, 1);
    assert_eq!(committed.reference_count, 0);
    assert_eq!(
        committed.total_bytes,
        image.len() as u64 + exact.len() as u64
    );
    let durable = body_path(&path, body);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&durable)
        .unwrap();
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(86400))
        .unwrap();
    let original_time = file.metadata().unwrap().modified().unwrap();
    drop(file);
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.usage().unwrap(), committed);
    let recovered = store.recover_metadata().unwrap();
    assert_eq!(
        recovered
            .outbox
            .iter()
            .map(|r| r.transaction)
            .collect::<Vec<_>>(),
        transactions
    );
    assert!(
        recovered
            .outbox
            .iter()
            .all(|r| r.digest == digest && r.body == body && r.schema == 7)
    );
    let exact_bytes = store.placement_bytes(transactions[0]).unwrap();
    assert_eq!(
        (exact_bytes.schema(), exact_bytes.as_slice()),
        (7, exact.as_slice())
    );
    store.write_box_reference(header(90), body).unwrap();
    store.erase_expired(state(), &transactions[1..]).unwrap();
    store.expire_boxes(90).unwrap();
    assert_eq!(store.usage().unwrap().reference_count, 0);
    assert_eq!(store.read_box_body(body).unwrap(), exact);
    let holding = store.write_box_reference(header(91), body).unwrap();
    store.erase_expired(state(), &[]).unwrap();
    let placed = store.usage().unwrap();
    assert_eq!(placed.journal_bytes, 0);
    assert_eq!(placed.reference_count, 1);
    assert_eq!(
        placed.reference_bytes,
        airgraph_store::BOX_FILE_HEADER_BYTES as u64
    );
    assert_eq!(placed.body_count, 1);
    assert_eq!(body_count(&path), 1);
    assert_eq!(
        std::fs::metadata(durable).unwrap().modified().unwrap(),
        original_time
    );
    assert_eq!(store.read_box(holding.key).unwrap(), exact);
    store.expire_boxes(91).unwrap();
    assert_eq!(body_count(&path), 0);
}

#[test]
fn no_count_or_byte_quota_even_through_legacy_open() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let state = || DurableBytes::new(1, vec![42]);
    let tiny = limits();
    let mut store = FileStore::open_exclusive(&path, OpenMode::Create(state()), tiny).unwrap();
    store.open_boxes(1, 1, 0).unwrap();
    let mut last = None;
    for n in 0..67 {
        let r = store
            .reserve_intent(DurableBytes::new(1, vec![n; 1025]))
            .unwrap();
        let exact = DurableBytes::new(1, vec![n; 128 * 1024]);
        last = Some(store.commit_exact(r, exact, state()).unwrap());
    }
    let large = vec![33; 8 * 1024 * 1024 + 1];
    store
        .replace_durable(DurableBytes::new(1, large.clone()))
        .unwrap();
    let usage = store.usage().unwrap();
    assert_eq!(usage.body_count, 67);
    assert_eq!(usage.body_bytes, 67 * 128 * 1024);
    assert!(usage.image_bytes > 8 * 1024 * 1024);
    drop(store);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, tiny).unwrap();
    assert_eq!(store.usage().unwrap(), usage);
    let metadata = store.recover_metadata().unwrap();
    assert_eq!(metadata.state.as_slice(), large);
    assert_eq!(metadata.outbox.len(), 67);
    let bytes = store.placement_bytes(last.unwrap().transaction).unwrap();
    assert_eq!(bytes.as_slice(), vec![66; 128 * 1024]);
}

const CRASH_FRAME: &[u8] = b"exact frame across archive crash";

#[test]
fn archive_crash_child() {
    use airgraph_store::{Boundary, CutPoint, Operation};
    let Some(root) = std::env::var_os("AIRGRAPH_TEST_ARCHIVE_ROOT") else {
        return;
    };
    let cut = match std::env::var("AIRGRAPH_TEST_ARCHIVE_CUT").unwrap().as_str() {
        "before-body" => CutPoint {
            operation: Operation::BoxWrite,
            boundary: Boundary::Before,
        },
        "after-body" => CutPoint {
            operation: Operation::BoxBody,
            boundary: Boundary::After,
        },
        "after-ref" => CutPoint {
            operation: Operation::BoxWrite,
            boundary: Boundary::After,
        },
        "before-image" => CutPoint {
            operation: Operation::Replace,
            boundary: Boundary::Before,
        },
        "after-image" => CutPoint {
            operation: Operation::Replace,
            boundary: Boundary::After,
        },
        _ => panic!("unknown cut"),
    };
    let mut store = FileStore::open_exclusive_with_faults(
        root,
        OpenMode::Existing,
        limits(),
        Box::new(move |p| {
            if p == cut {
                std::process::exit(86);
            }
            Ok(())
        }),
    )
    .unwrap();
    store.open_boxes(1000, 64, 0).unwrap();
    store
        .write_box_reference(header(100), box_body_hash(CRASH_FRAME))
        .unwrap();
    store
        .erase_expired(DurableBytes::new(1, vec![2]), &[])
        .unwrap();
    panic!("cutpoint not reached");
}

#[test]
fn archive_process_exit_matrix_preserves_exact_bytes_without_orphans() {
    for cut in [
        "before-body",
        "after-body",
        "after-ref",
        "before-image",
        "after-image",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("node");
        let mut store = FileStore::open_exclusive(
            &root,
            OpenMode::Create(DurableBytes::new(1, vec![0])),
            limits(),
        )
        .unwrap();
        let reservation = store.reserve_intent(DurableBytes::new(1, vec![1])).unwrap();
        let receipt = store
            .commit_exact(
                reservation,
                DurableBytes::new(1, CRASH_FRAME.to_vec()),
                DurableBytes::new(1, vec![1]),
            )
            .unwrap();
        drop(store);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "archive_crash_child"])
            .env("AIRGRAPH_TEST_ARCHIVE_ROOT", &root)
            .env("AIRGRAPH_TEST_ARCHIVE_CUT", cut)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(86), "{cut}");
        let mut store = FileStore::open_exclusive(&root, OpenMode::Existing, limits()).unwrap();
        store.open_boxes(1000, 64, 0).unwrap();
        let installed = usize::from(!matches!(cut, "before-body" | "after-body"));
        assert_eq!(body_count(&root), 1, "{cut}");
        assert_eq!(store.box_files().unwrap().count(), installed, "{cut}");
        let current = store.recover_current().unwrap();
        if cut == "after-image" {
            assert!(current.outbox.is_empty());
            assert_eq!(current.state.as_slice(), [2]);
        } else {
            assert_eq!(current.state.as_slice(), [1]);
            let exact = store.placement_bytes(receipt.transaction).unwrap();
            assert_eq!(exact.as_slice(), CRASH_FRAME);
            store
                .write_box_reference(header(100), box_body_hash(exact.as_slice()))
                .unwrap();
            store
                .erase_expired(DurableBytes::new(1, vec![2]), &[])
                .unwrap();
        }
        assert_eq!(body_count(&root), 1);
        let file = store.box_files().unwrap().next().unwrap();
        assert_eq!(store.read_box(file.key).unwrap(), CRASH_FRAME);
        assert!(store.recover_current().unwrap().outbox.is_empty());
    }
}

/// Lower-layer durability stress: exercise the real reserve, exact commit,
/// placement, journal release, expiry, and reopen without network timing.
#[test]
#[ignore = "10,000 durable store transitions; run as the store growth gate"]
fn ten_thousand_sequential_placements_keep_one_unplaced_record_and_level_off() {
    const TTL: u64 = 128 * 3600;
    const STEP: u64 = 120;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let state = || DurableBytes::new(1, vec![]);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Create(state()), limits()).unwrap();
    store.recover_boxes(0).unwrap();
    let mut measured = Vec::new();
    for i in 1..=10_000u64 {
        let now = i * STEP;
        store.expire_boxes(now).unwrap();
        let bytes = i.to_be_bytes();
        let intent = store.reserve_intent(state()).unwrap();
        let committed = store
            .commit_exact(intent, DurableBytes::new(1, bytes.to_vec()), state())
            .unwrap();
        assert_eq!(store.recover_metadata().unwrap().outbox.len(), 1);
        let mut holding = header(now + TTL);
        holding.role = BoxRole::Own;
        holding.conversation = Some([(i % 3) as u8; 32]);
        let hash = box_body_hash(&bytes);
        let committed_usage = store.usage().unwrap();
        if i == 5_000 {
            drop(store);
            store = FileStore::open(&path, OpenMode::Existing).unwrap();
            assert!(store.recover_boxes(now).unwrap().is_empty());
            assert_eq!(
                store
                    .placement_bytes(committed.transaction)
                    .unwrap()
                    .as_slice(),
                bytes
            );
            assert_eq!(store.usage().unwrap(), committed_usage);
            assert_eq!(body_count(&path) as u64, committed_usage.body_count);
        }
        let meta = store.write_box_reference(holding, hash).unwrap();
        store.erase_expired(state(), &[]).unwrap();
        assert!(store.recover_metadata().unwrap().outbox.is_empty());
        assert_eq!(
            store.usage().unwrap().body_count,
            committed_usage.body_count
        );
        if i == 5_000 {
            assert_eq!(store.read_box(meta.key).unwrap(), bytes);
        }
        if i >= 4_000 && i.is_multiple_of(1_000) {
            let n = (TTL / STEP) as usize;
            assert_eq!(store.box_files().unwrap().count(), n);
            assert_eq!(body_count(&path), n);
            measured.push((
                store.used_box_bytes().unwrap(),
                std::fs::metadata(path.join("current.agstore"))
                    .unwrap()
                    .len(),
            ));
        }
    }
    assert!(measured.iter().all(|m| *m == measured[0]));
    println!(
        "10000 placements, steady ({}, {}) bytes (box archive, image)",
        measured[0].0, measured[0].1
    );
}
