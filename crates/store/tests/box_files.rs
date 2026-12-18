use airgraph_store::{
    BOX_FILE_HEADER_BYTES, Boundary, BoxHeader, BoxReference, BoxRole, BoxSequence, BoxWarning,
    CutPoint, DurableBytes, ErrorKind, FileStore, OpenMode, Operation, StoreLimits, box_body_hash,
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
        own_commit: None,
        role: BoxRole::Tenant,
        protocol_id: [1; 32],
        shelf: [2; 34],
        placement: [3; 34],
        expires,
        conversation: None,
        ring: [0; 9],
    }
}

// Inspect the real installed file, not a header round-trip in memory.
fn r1_reference_path(root: &Path, file: airgraph_store::BoxFile) -> std::path::PathBuf {
    let name = file.key.digest.map(|byte| format!("{byte:02x}")).concat();
    root.join("boxes/refs")
        .join((file.key.expires / 3_600).to_string())
        .join(name)
}

fn r1_disk_admission(bytes: &[u8]) -> Option<u64> {
    // The versioned record extends the original 184-byte reference prefix.
    let sequence = bytes.get(184..192)?.try_into().unwrap();
    Some(u64::from_be_bytes(sequence))
}

#[test]
fn r1_admission_is_in_the_atomic_reference_file() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let state = || DurableBytes::new(1, vec![]);
    let (mut store, _) = open(&path, OpenMode::Create(state()), 0);
    let reserved = store.reserve_intent(state()).unwrap();
    let exact = b"journal body already durable";
    store
        .commit_exact(reserved, DurableBytes::new(1, exact.to_vec()), state())
        .unwrap();
    let before = std::fs::read(path.join("current.agstore")).unwrap();
    let hash = box_body_hash(exact);
    let file = store.write_box_reference(header(90), hash).unwrap();
    let reference = r1_reference_path(&path, file);
    let installed = std::fs::read(&reference).unwrap();
    assert_eq!(std::fs::read(path.join("current.agstore")).unwrap(), before);
    assert_eq!(
        std::fs::read_dir(reference.parent().unwrap())
            .unwrap()
            .count(),
        1
    );
    assert_eq!(body_count(&path), 1);
    assert_eq!(r1_disk_admission(&installed), Some(1));
    assert_eq!(file.admission, BoxSequence(1));
}

#[test]
fn r3_journal_only_cuts_isolate_admission_release_and_readmission() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let state = || DurableBytes::new(1, vec![]);
    let (mut store, _) = open(&path, OpenMode::Create(state()), 0);
    let archive_sequence = store.box_reference_high_water().unwrap();
    let bytes = b"journal-only body at a stable reference ordinal";
    let hash = box_body_hash(bytes);
    let before = store.committed_box_reader().unwrap();
    let reservation = store.reserve_intent(state()).unwrap();
    store
        .commit_exact(reservation, DurableBytes::new(1, bytes.to_vec()), state())
        .unwrap();
    let first = store.committed_box_reader().unwrap();
    assert_eq!(store.box_reference_high_water().unwrap(), archive_sequence);
    assert!(before.read(hash).is_err());
    assert_eq!(first.read(hash).unwrap(), bytes);

    store.erase_expired(state(), &[]).unwrap();
    let gap = store.committed_box_reader().unwrap();
    assert_eq!(store.box_reference_high_water().unwrap(), archive_sequence);
    assert!(gap.read(hash).is_err());
    store.service_cleanup().unwrap();
    assert_eq!(first.read(hash).unwrap(), bytes);

    let reservation = store.reserve_intent(state()).unwrap();
    store
        .commit_exact(reservation, DurableBytes::new(1, bytes.to_vec()), state())
        .unwrap();
    let second = store.committed_box_reader().unwrap();
    assert_eq!(store.box_reference_high_water().unwrap(), archive_sequence);
    assert_eq!(first.read(hash).unwrap(), bytes);
    assert_eq!(second.read(hash).unwrap(), bytes);
    assert!(gap.read(hash).is_err());

    store.erase_expired(state(), &[]).unwrap();
    drop(first);
    store.service_cleanup().unwrap();
    assert_eq!(second.read(hash).unwrap(), bytes);
    drop(second);
    store.service_cleanup().unwrap();
    assert_eq!(store.box_reference_high_water().unwrap(), archive_sequence);
    assert!(!body_path(&path, hash).exists());
    assert!(before.read(hash).is_err());
    assert!(gap.read(hash).is_err());
}

#[test]
fn r3_external_only_count_matches_live_reference_roles() {
    fn assert_count(store: &FileStore, expected: usize) {
        let mut own = BTreeSet::new();
        let mut external = BTreeSet::new();
        for file in store.box_files().unwrap() {
            match file.header.role {
                BoxRole::Own | BoxRole::Census => own.insert(file.body),
                BoxRole::Tenant | BoxRole::Indexer => external.insert(file.body),
                BoxRole::Fork | BoxRole::Processing | BoxRole::Acceptance => false,
            };
        }
        assert_eq!(external.difference(&own).count(), expected);
        assert_eq!(store.external_holding_body_count().unwrap(), expected);
    }

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let state = || DurableBytes::new(1, vec![]);
    let (mut store, _) = open(&path, OpenMode::Create(state()), 0);
    let first = store.write_box(header(30), b"shared body").unwrap();
    let mut own = header(10);
    own.role = BoxRole::Own;
    store.write_box_reference(own, first.body).unwrap();
    let mut processing = header(80);
    processing.role = BoxRole::Processing;
    store.write_box(processing, b"processing only").unwrap();
    store.write_box(header(90), b"external only").unwrap();
    assert_count(&store, 1);
    store.decide_box_expiry(10).unwrap();
    assert_count(&store, 2);
    store.service_cleanup().unwrap();
    drop(store);

    let (mut store, _) = open(&path, OpenMode::Existing, 10);
    assert_count(&store, 2);
    store
        .replace_checkpoint(airgraph_store::ArchiveCheckpoint {
            state: state(),
            facts: airgraph_store::FactUpdate::Unchanged,
            writes: &[airgraph_store::BoxWrite {
                header: processing,
                body: airgraph_store::BoxBody::New(b"admitted with eviction"),
            }],
            removals: &[first.key],
        })
        .unwrap();
    assert_count(&store, 1);
    store.decide_box_expiry(90).unwrap();
    assert_count(&store, 0);
}

#[test]
fn r1_same_second_reopen_recovers_admission_order_not_digest_order() {
    let temp = tempfile::tempdir().unwrap();
    let initial = || OpenMode::Create(DurableBytes::new(1, vec![]));
    let h = header(90);
    let [first, second] = [b"alpha", b"gamma"];

    let path = temp.path().join("store");
    let (mut store, _) = open(&path, initial(), 0);
    let a = store.write_box(h, first).unwrap();
    let b = store.write_box(h, second).unwrap();
    assert!(
        a.key.digest > b.key.digest,
        "fixture must reverse digest order"
    );
    assert_eq!(store.write_box(h, first).unwrap(), a);
    drop(store);

    let (mut store, warnings) = open(&path, OpenMode::Existing, 89);
    assert!(warnings.is_empty());
    assert_eq!(store.write_box_reference(h, b.body).unwrap(), b);
    let mut recovered: Vec<_> = store.box_files().unwrap().collect();
    recovered.sort_by_key(|file| {
        let bytes = std::fs::read(r1_reference_path(&path, *file)).unwrap();
        (r1_disk_admission(&bytes), file.key)
    });
    assert_eq!(recovered, [a, b], "reopen lost chronological order");
    assert_eq!(store.box_reference_history().unwrap(), [a.into(), b.into()]);
    assert_eq!(store.box_reference_high_water().unwrap(), b.admission);
}

fn r1_store_snapshot(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut todo = vec![root.to_owned()];
    let mut files = Vec::new();
    while let Some(directory) = todo.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                todo.push(path);
            } else {
                let relative = path.strip_prefix(root).unwrap();
                let bytes = if relative == Path::new("store.lock") {
                    // The owner locks this empty file. Windows does not allow
                    // an independent handle to read its locked range.
                    assert_eq!(entry.metadata().unwrap().len(), 0);
                    Vec::new()
                } else {
                    std::fs::read(&path).unwrap()
                };
                files.push((relative.to_owned(), bytes));
            }
        }
    }
    files.sort();
    files
}

const RETIRED_PROOF: &str = "boxes/retired/ordinals";
const RETIRED_STAGE: &str = "boxes/retired/box.next";

fn r1_proof_mode() -> OpenMode {
    OpenMode::CreateWithOrdinalProof(DurableBytes::new(15, vec![]))
}

#[test]
fn r3_reference_delta_carries_exact_admission_expiry_and_proof_prune() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = FileStore::open(temp.path().join("store"), r1_proof_mode()).unwrap();
    for n in 0..80u8 {
        store.write_box(header(100), &[n]).unwrap();
    }
    store.track_box_reference_deltas(true).unwrap();
    let before = store.box_reference_high_water().unwrap();
    let file = store
        .write_box(header(10), b"one short-lived body")
        .unwrap();
    let delta = store.take_box_reference_delta(before).unwrap().unwrap();
    assert_eq!((delta.from, delta.to), (before, file.admission));
    assert_eq!(delta.added, [file]);
    assert!(delta.removed.is_empty() && delta.pruned.is_empty());

    store.expire_boxes(10).unwrap();
    let retired = store
        .take_box_reference_delta(file.admission)
        .unwrap()
        .unwrap();
    assert_eq!(retired.removed.len(), 1);
    assert_eq!(retired.removed[0].admission, file.admission);
    assert_eq!(retired.removed[0].removal, Some(retired.to));
    assert!(retired.added.is_empty() && retired.pruned.is_empty());

    store.compact_retired_box_references(&[retired.to]).unwrap();
    let pruned = store.take_box_reference_delta(retired.to).unwrap().unwrap();
    assert_eq!(pruned.from, pruned.to);
    assert_eq!(pruned.pruned, retired.removed);
    assert!(pruned.added.is_empty() && pruned.removed.is_empty());
}

#[test]
fn r3_same_hour_references_share_one_directory_and_keep_exact_deadlines() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
    let files: Vec<_> = (0..200u16)
        .map(|n| {
            store
                .write_box(header(3_600 + u64::from(n)), &n.to_be_bytes())
                .unwrap()
        })
        .collect();
    let bucket = path.join("boxes/refs/1");
    assert_eq!(
        std::fs::read_dir(path.join("boxes/refs")).unwrap().count(),
        1
    );
    assert_eq!(std::fs::read_dir(&bucket).unwrap().count(), 200);
    drop(store);

    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.next_box_expiry().unwrap(), Some(3_600));
    store.expire_boxes(3_600).unwrap();
    assert!(store.read_box(files[0].key).is_err());
    assert_eq!(store.read_box(files[1].key).unwrap(), 1u16.to_be_bytes());
    assert_eq!(store.next_box_expiry().unwrap(), Some(3_601));
    assert_eq!(store.box_files().unwrap().count(), 199);
    store.expire_boxes(3_799).unwrap();
    assert!(store.box_files().unwrap().next().is_none());
    let retired: Vec<_> = store
        .box_reference_history()
        .unwrap()
        .into_iter()
        .map(|fact| fact.removal.unwrap())
        .collect();
    store.compact_retired_box_references(&retired).unwrap();
    assert!(!bucket.exists());
}

#[test]
fn r3_a_reference_in_the_wrong_hour_is_refused_without_repair() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
    let file = store.write_box(header(7_203), b"exact second").unwrap();
    store.write_box(header(3_601), b"other hour").unwrap();
    drop(store);
    let from = r1_reference_path(&path, file);
    let other = path.join("boxes/refs/1");
    std::fs::rename(&from, other.join(from.file_name().unwrap())).unwrap();
    let before = r1_store_snapshot(&path);
    let error = FileStore::open(&path, OpenMode::Existing).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Corrupt);
    assert_eq!(error.operation(), "box reference in wrong expiry bucket");
    assert_eq!(r1_store_snapshot(&path), before);
}

#[test]
fn r3_a_second_bucket_store_is_refused_before_repair() {
    use sha2::{Digest, Sha256};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
    let file = store
        .write_box(header(7_203), b"legacy second directory")
        .unwrap();
    drop(store);
    let from = r1_reference_path(&path, file);
    let old_dir = path.join("boxes/refs/7203");
    std::fs::rename(from.parent().unwrap(), old_dir).unwrap();
    let current = path.join("current.agstore");
    let mut image = std::fs::read(&current).unwrap();
    image[8..12].copy_from_slice(&6u32.to_be_bytes());
    let digest = Sha256::new()
        .chain_update(&image[..20])
        .chain_update(&image[52..])
        .finalize();
    image[20..52].copy_from_slice(&digest);
    std::fs::write(&current, image).unwrap();
    let before = r1_store_snapshot(&path);
    let error = FileStore::open(&path, OpenMode::Existing).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::UnsupportedVersion);
    assert_eq!(error.operation(), "unsupported store schema, re-provision");
    assert_eq!(r1_store_snapshot(&path), before);
}

#[test]
fn r3_a_damaged_expiry_field_does_not_reuse_the_reference_ordinal() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
    let file = store
        .write_box(header(7_203), b"original exact bytes")
        .unwrap();
    drop(store);
    let reference = r1_reference_path(&path, file);
    let mut bytes = std::fs::read(&reference).unwrap();
    bytes[103..111].copy_from_slice(&12_345u64.to_be_bytes());
    std::fs::write(&reference, bytes).unwrap();
    let (store, warnings) = open(&path, OpenMode::Existing, 0);
    assert_eq!(warnings, [BoxWarning::CorruptRemoved(file.key)]);
    assert_eq!(store.box_reference_high_water().unwrap(), file.admission);
    assert!(store.read_box(file.key).is_err());
    drop(store);
    let store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.box_reference_high_water().unwrap(), file.admission);
}

#[test]
fn r1_deliberate_interior_gap_differs_from_damage() {
    let temp = tempfile::tempdir().unwrap();
    let archives = [true, false].map(|authorized| {
        let path = temp
            .path()
            .join(if authorized { "retired" } else { "damaged" });
        let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
        let retired = store.write_box(header(90), b"shared bytes").unwrap();
        let live = store.write_box(header(91), b"shared bytes").unwrap();
        store.expire_boxes(90).unwrap();
        let removal = store.box_reference_high_water().unwrap();
        let tip = store.write_box(header(92), b"newest body").unwrap();
        if authorized {
            store.compact_retired_box_references(&[removal]).unwrap();
        }
        drop(store);
        if !authorized {
            std::fs::remove_file(r1_reference_path(&path, retired)).unwrap();
        }
        let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
        assert_eq!(store.box_reference_high_water().unwrap(), tip.admission);
        assert_eq!(
            store.box_reference_history().unwrap(),
            [live.into(), tip.into()]
        );
        assert_eq!(store.read_box(live.key).unwrap(), b"shared bytes");
        assert_eq!(
            store.complete_box_reference_history().unwrap(),
            authorized.then_some((tip.admission, vec![live.into(), tip.into()]))
        );
        if !authorized {
            let before = r1_store_snapshot(&path);
            assert_eq!(
                store
                    .compact_retired_box_references(&[removal])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidOperation
            );
            assert_eq!(r1_store_snapshot(&path), before);
        }
        (path, live, tip)
    });
    assert!(
        r1_store_snapshot(&archives[0].0) != r1_store_snapshot(&archives[1].0),
        "deliberate reclamation and an interior record loss left identical durable evidence"
    );
    let (path, live, tip) = &archives[0];
    std::fs::remove_file(r1_reference_path(path, *live)).unwrap();
    let store = FileStore::open(path, OpenMode::Existing).unwrap();
    assert_eq!(store.box_reference_high_water().unwrap(), tip.admission);
    assert_eq!(store.complete_box_reference_history().unwrap(), None);
    assert_eq!(store.read_box(tip.key).unwrap(), b"newest body");
}

fn r1_retired_ranges(root: &Path) -> Vec<(u64, u64)> {
    let frame = std::fs::read(root.join(RETIRED_PROOF)).unwrap();
    assert_eq!(&frame[..8], b"AGRETIR1");
    let ranges = frame[8..frame.len() - 32].chunks_exact(16);
    assert!(ranges.remainder().is_empty());
    ranges
        .map(|range| {
            (
                u64::from_be_bytes(range[..8].try_into().unwrap()),
                u64::from_be_bytes(range[8..].try_into().unwrap()),
            )
        })
        .collect()
}

fn r1_assert_physical_usage(root: &Path, store: &FileStore) {
    let snapshot = r1_store_snapshot(root);
    let usage = store.usage().unwrap();
    let total = snapshot
        .iter()
        .filter(|(file, _)| file != Path::new("store.lock"))
        .map(|(_, bytes)| bytes.len() as u64)
        .sum::<u64>();
    let references = snapshot
        .iter()
        .filter(|(file, _)| file.starts_with("boxes") && !file.starts_with("boxes/bodies"))
        .map(|(_, bytes)| bytes.len() as u64)
        .sum::<u64>();
    assert_eq!(usage.total_bytes, total);
    assert_eq!(usage.reference_bytes, references);
}

#[test]
fn r1_selected_ranges_coalesce_without_identities_and_keep_an_empty_archive_ordered() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
    assert_eq!(
        store.complete_box_reference_history().unwrap(),
        Some((BoxSequence(0), vec![]))
    );
    assert!(r1_retired_ranges(&path).is_empty());
    let initial = r1_store_snapshot(&path);
    r1_assert_physical_usage(&path, &store);
    let a = store.write_box(header(10), b"retired A").unwrap();
    let b = store.write_box(header(20), b"retired B").unwrap();
    let c = store.write_box(header(90), b"retained C").unwrap();
    let admissions = r1_store_snapshot(&path);
    assert_eq!(admissions.iter().filter(|(file, _)| !file.starts_with("boxes/refs") && !file.starts_with("boxes/bodies")).cloned().collect::<Vec<_>>(), initial);
    store.expire_boxes(10).unwrap();
    store.expire_boxes(20).unwrap();
    store.service_cleanup().unwrap();
    let before = r1_store_snapshot(&path);
    let before_usage = store.usage().unwrap();
    store.compact_retired_box_references(&[]).unwrap();
    for invalid in [
        &[BoxSequence(4), BoxSequence(4)][..],
        &[BoxSequence(4), c.admission],
        &[BoxSequence(0)],
        &[BoxSequence(6)],
    ] {
        assert_eq!(
            store
                .compact_retired_box_references(invalid)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidOperation
        );
    }
    assert_eq!(
        store
            .compact_box_references(BoxSequence(5))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation
    );
    assert_eq!(r1_store_snapshot(&path), before);
    store
        .compact_retired_box_references(&[BoxSequence(5)])
        .unwrap();
    assert_eq!(r1_retired_ranges(&path), [(2, 2), (5, 5)]);
    assert!(r1_reference_path(&path, a).exists());
    assert!(!r1_reference_path(&path, b).exists());
    assert!(store.usage().unwrap().reference_bytes < before_usage.reference_bytes);
    assert_eq!(
        store.complete_box_reference_history().unwrap(),
        Some((
            BoxSequence(5),
            vec![
                BoxReference {
                    removal: Some(BoxSequence(4)),
                    ..a.into()
                },
                c.into(),
            ]
        ))
    );
    r1_assert_physical_usage(&path, &store);
    store
        .compact_retired_box_references(&[BoxSequence(4)])
        .unwrap();
    assert_eq!(r1_retired_ranges(&path), [(1, 2), (4, 5)]);
    assert_eq!(store.read_box(c.key).unwrap(), b"retained C");
    store.expire_boxes(90).unwrap();
    store.service_cleanup().unwrap();
    store
        .compact_retired_box_references(&[BoxSequence(6)])
        .unwrap();
    assert_eq!(r1_retired_ranges(&path), [(1, 6)]);
    assert!(
        r1_store_snapshot(&path)
            .iter()
            .all(|(file, _)| !file.starts_with("boxes/refs") && !file.starts_with("boxes/bodies"))
    );
    r1_assert_physical_usage(&path, &store);
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(
        store.complete_box_reference_history().unwrap(),
        Some((BoxSequence(6), vec![]))
    );
    let next = store.write_box(header(90), b"retired A").unwrap();
    assert_eq!(next.admission, BoxSequence(7));
    assert_eq!(
        store.complete_box_reference_history().unwrap(),
        Some((BoxSequence(7), vec![next.into()]))
    );
}

#[test]
fn r1_exact_compaction_checks_selected_records_before_publication() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
    let retired = store.write_box(header(90), b"retired body").unwrap();
    store.expire_boxes(90).unwrap();
    // Damage only this disposable test fixture, after the handle saw the tombstone.
    std::fs::remove_file(r1_reference_path(&path, retired)).unwrap();
    let before = r1_store_snapshot(&path);
    let error = store
        .compact_retired_box_references(&[BoxSequence(2)])
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Corrupt);
    assert_eq!(r1_store_snapshot(&path), before);
}

#[test]
fn r1_proof_compaction_child() {
    let Some(path) = std::env::var_os("AIRGRAPH_R1_PROOF_ROOT") else {
        return;
    };
    let cut = std::env::var("AIRGRAPH_R1_PROOF_CUT").unwrap();
    let mut store = FileStore::open_with_faults(
        path,
        OpenMode::Existing,
        Box::new(move |point: CutPoint| {
            if cut == format!("{:?}/{:?}", point.operation, point.boundary) {
                std::process::exit(86);
            }
            Ok(())
        }),
    )
    .unwrap();
    store
        .compact_retired_box_references(&[BoxSequence(7), BoxSequence(5)])
        .unwrap();
    panic!("cutpoint not reached");
}

#[test]
fn r1_proof_publication_and_existing_tombstone_unlink_process_exits() {
    for (cut, installed, first_unlinked, damage) in [
        ("BoxCompact/Before", false, false, false),
        ("BoxCompact/During", false, false, false),
        ("BoxCompactReplace/After", true, false, false),
        ("BoxCompact/After", true, false, false),
        ("BoxCompactUnlink/Before", true, false, false),
        ("BoxCompactUnlink/During", true, true, false),
        ("BoxCompactUnlink/After", true, true, false),
        ("BoxCompact/After", true, false, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
        let state = || DurableBytes::new(15, vec![]);
        let reservation = store.reserve_intent(state()).unwrap();
        let journal = b"journal pin independent of retired reference";
        let exact = store
            .commit_exact(
                reservation,
                DurableBytes::new(15, journal.to_vec()),
                state(),
            )
            .unwrap();
        let first = store.write_box(header(10), b"shared live body").unwrap();
        let middle = store
            .write_box(header(20), b"unselected retired body")
            .unwrap();
        let last = store
            .write_box_reference(header(30), box_body_hash(journal))
            .unwrap();
        let live = store.write_box(header(100), b"shared live body").unwrap();
        let live_path = r1_reference_path(&path, live);
        let live_bytes = std::fs::read(&live_path).unwrap();
        store.expire_boxes(10).unwrap();
        store.expire_boxes(20).unwrap();
        store.expire_boxes(30).unwrap();
        let history = store.box_reference_history().unwrap();
        let first_path = r1_reference_path(&path, first);
        let first_bytes = std::fs::read(&first_path).unwrap();
        let middle_path = r1_reference_path(&path, middle);
        let middle_bytes = std::fs::read(&middle_path).unwrap();
        let last_path = r1_reference_path(&path, last);
        let last_bytes = std::fs::read(&last_path).unwrap();
        drop(store);
        let exit = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "r1_proof_compaction_child"])
            .env("AIRGRAPH_R1_PROOF_ROOT", &path)
            .env("AIRGRAPH_R1_PROOF_CUT", cut)
            .status()
            .unwrap();
        assert_eq!(exit.code(), Some(86), "{cut}");
        assert_eq!(!first_path.exists(), first_unlinked, "{cut}");
        if !first_unlinked {
            assert_eq!(std::fs::read(&first_path).unwrap(), first_bytes);
        }
        assert_eq!(std::fs::read(&middle_path).unwrap(), middle_bytes);
        if cut == "BoxCompactUnlink/After" {
            // After is now the batch's directory barrier. During still
            // checks the real one-unlinked/one-remaining crash cut.
            assert!(!last_path.exists(), "{cut}");
        } else {
            assert_eq!(std::fs::read(&last_path).unwrap(), last_bytes);
        }
        assert_eq!(!r1_retired_ranges(&path).is_empty(), installed, "{cut}");
        assert_eq!(
            path.join(RETIRED_STAGE).exists(),
            cut == "BoxCompact/During",
            "{cut}"
        );
        assert_eq!(body_count(&path), 2);
        if damage {
            std::fs::remove_file(&middle_path).unwrap();
        }
        let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
        let surviving = if damage {
            vec![history[3]]
        } else if installed {
            vec![history[1], history[3]]
        } else {
            history
        };
        assert_eq!(store.box_reference_history().unwrap(), surviving, "{cut}");
        assert_eq!(
            store.complete_box_reference_history().unwrap(),
            (!damage).then_some((BoxSequence(7), surviving)),
            "{cut}"
        );
        assert_eq!(first_path.exists(), damage || !installed, "{cut}");
        assert_eq!(last_path.exists(), damage || !installed, "{cut}");
        assert_eq!(middle_path.exists(), !damage, "{cut}");
        assert!(!path.join(RETIRED_STAGE).exists());
        assert_eq!(std::fs::read(&live_path).unwrap(), live_bytes);
        assert_eq!(store.read_box(live.key).unwrap(), b"shared live body");
        assert_eq!(
            store.placement_bytes(exact.transaction).unwrap().as_slice(),
            journal
        );
        assert_eq!(store.box_files().unwrap().collect::<Vec<_>>(), [live]);
        assert_eq!(body_count(&path), 2);
        r1_assert_physical_usage(&path, &store);
        if installed && !damage {
            let before = r1_store_snapshot(&path);
            store
                .retire_proved_box_references(&[BoxSequence(7), BoxSequence(5)])
                .unwrap();
            assert_eq!(r1_store_snapshot(&path), before, "retry after {cut}");
        }
        eprintln!(
            "cut={cut} installed={installed} first_unlinked={first_unlinked} unrelated_damage={damage}: exit 86, exact journal/live bytes preserved"
        );
    }
}

fn r1_write_proof_fixture(path: &Path, ranges: &[(u64, u64)]) {
    let mut frame = b"AGRETIR1".to_vec();
    for &(start, end) in ranges {
        frame.extend_from_slice(&start.to_be_bytes());
        frame.extend_from_slice(&end.to_be_bytes());
    }
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"ag retired v1")
        .hash(&frame);
    frame.extend_from_slice(digest.as_bytes());
    std::fs::write(path.join(RETIRED_PROOF), frame).unwrap();
}

#[test]
fn r1_invalid_proof_rejected_before_recovery_mutates_private_fixture() {
    for fault in [
        "missing",
        "checksum",
        "partly covered",
        "live",
        "broken live",
        "damage watermark",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
        let a = store.write_box(header(90), b"original body").unwrap();
        if fault == "partly covered" {
            store.write_box(header(91), b"interleaved").unwrap();
            store.expire_boxes(90).unwrap(); // Lifetime (1, 3).
        }
        drop(store);
        let reference = r1_reference_path(&path, a);
        if matches!(fault, "broken live" | "damage watermark") {
            let mut bytes = std::fs::read(&reference).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(&reference, bytes).unwrap();
        }
        if fault == "damage watermark" {
            let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
            assert_eq!(
                store.recover_boxes(0).unwrap(),
                [BoxWarning::CorruptRemoved(a.key)]
            );
            assert_eq!(store.box_reference_high_water().unwrap(), a.admission);
            assert_eq!(store.complete_box_reference_history().unwrap(), None);
            drop(store);
            let store = FileStore::open(&path, OpenMode::Existing).unwrap();
            assert_eq!(store.complete_box_reference_history().unwrap(), None);
        }
        match fault {
            "missing" => std::fs::remove_file(path.join(RETIRED_PROOF)).unwrap(),
            "checksum" => {
                let mut proof = std::fs::read(path.join(RETIRED_PROOF)).unwrap();
                *proof.last_mut().unwrap() ^= 1;
                std::fs::write(path.join(RETIRED_PROOF), proof).unwrap();
            }
            "partly covered" => r1_write_proof_fixture(&path, &[(1, 1), (4, 4)]),
            _ => r1_write_proof_fixture(&path, &[(1, 2)]),
        }
        // Cleanup bait only in this disposable, newly created fixture.
        std::fs::copy(path.join("current.agstore"), path.join("current.next")).unwrap();
        std::fs::copy(path.join("current.agstore"), path.join(RETIRED_STAGE)).unwrap();
        std::fs::copy(
            path.join("current.agstore"),
            reference.with_file_name("box.next"),
        )
        .unwrap();
        let before = r1_store_snapshot(&path);
        assert_eq!(
            FileStore::open(&path, OpenMode::Existing)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::Corrupt,
            "{fault}"
        );
        assert_eq!(r1_store_snapshot(&path), before, "{fault}");
    }
}

#[test]
fn r1_missing_ordinary_body_still_recovers_but_history_is_incomplete() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, r1_proof_mode()).unwrap();
    let broken = store.write_box(header(90), b"ordinary body lost").unwrap();
    let live = store
        .write_box(header(91), b"another ordinary body")
        .unwrap();
    drop(store);
    let name = broken.body.map(|byte| format!("{byte:02x}")).concat();
    std::fs::remove_file(path.join("boxes/bodies").join(&name[..2]).join(name)).unwrap();
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(
        store.recover_boxes(0).unwrap(),
        [BoxWarning::CorruptRemoved(broken.key)]
    );
    assert_eq!(store.complete_box_reference_history().unwrap(), None);
    assert_eq!(store.box_reference_history().unwrap(), [live.into()]);
    assert_eq!(store.read_box(live.key).unwrap(), b"another ordinary body");
    assert!(!r1_reference_path(&path, broken).exists());
}

#[test]
fn r1_legacy_formats_never_gain_an_ordinal_proof() {
    use airgraph_store::{FactChange, FactUpdate};
    let tmp = tempfile::tempdir().unwrap();
    for version in [3u32, 4, 5] {
        let root = tmp.path().join(version.to_string());
        let state = || DurableBytes::new(15, vec![]);
        let mut store = FileStore::open(
            &root,
            if version == 5 {
                OpenMode::CreateWithReceipts(state())
            } else {
                OpenMode::Create(state())
            },
        )
        .unwrap();
        if version == 4 {
            store
                .replace_with_facts(
                    state(),
                    FactUpdate::Compact(&[FactChange {
                        key: b"opaque",
                        value: Some(b"fact"),
                    }]),
                )
                .unwrap();
        }
        let file = store.write_box(header(90), b"legacy order").unwrap();
        store.expire_boxes(90).unwrap();
        drop(store);
        let mut store = FileStore::open(&root, OpenMode::Existing).unwrap();
        let before = r1_store_snapshot(&root);
        assert_eq!(store.complete_box_reference_history().unwrap(), None);
        assert_eq!(
            store
                .compact_retired_box_references(&[BoxSequence(2)])
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedVersion
        );
        assert_eq!(r1_store_snapshot(&root), before);
        assert_eq!(
            store.box_reference_history().unwrap(),
            [BoxReference {
                removal: Some(BoxSequence(2)),
                ..file.into()
            }]
        );
        assert_eq!(
            &std::fs::read(root.join("current.agstore")).unwrap()[8..12],
            &(version | 0x200).to_be_bytes()
        );
        assert!(!root.join(RETIRED_PROOF).exists());
    }
}

#[test]
fn r1_expiring_final_holdings_preserves_durable_order_without_a_body() {
    let temp = tempfile::tempdir().unwrap();
    let snapshots = [1u8, 2].map(|admissions| {
        let path = temp.path().join(admissions.to_string());
        let (mut store, _) = open(&path, OpenMode::Create(DurableBytes::new(1, vec![])), 0);
        for id in 0..admissions {
            store
                .write_box(
                    BoxHeader {
                        own_commit: None,
                        protocol_id: [id; 32],
                        ..header(90)
                    },
                    b"one shared body",
                )
                .unwrap();
        }
        store.expire_boxes(90).unwrap();
        assert_eq!(store.box_files().unwrap().count(), 0);
        store.service_cleanup().unwrap();
        assert_eq!(body_count(&path), 0);
        drop(store);

        let (reopened, warnings) = open(&path, OpenMode::Existing, 90);
        assert!(warnings.is_empty());
        assert_eq!(reopened.box_files().unwrap().count(), 0);
        assert_eq!(body_count(&path), 0);
        r1_store_snapshot(&path)
    });
    assert!(
        snapshots[0] != snapshots[1],
        "expiry collapsed two admission histories to identical durable bytes"
    );
}

#[test]
fn r1_history_compacts_only_through_caller_cut_and_never_reuses_an_ordinal() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let h = header(90);
    let exact = b"exact object retired and admitted again";
    let (mut store, _) = open(&path, OpenMode::Create(DurableBytes::new(14, vec![])), 0);
    let a = store.write_box(h, exact).unwrap();
    store.expire_boxes(90).unwrap();
    assert_eq!(
        store.read_box_body(a.body).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
    let removed_at = store.box_reference_high_water().unwrap();
    assert_eq!(removed_at, BoxSequence(2));
    let fact = BoxReference {
        removal: Some(removed_at),
        ..a.into()
    };
    assert_eq!(store.box_reference_history().unwrap(), [fact]);
    let removal_path = r1_reference_path(&path, a);
    let bytes = std::fs::read(&removal_path).unwrap();
    assert_eq!(store.usage().unwrap().reference_bytes, bytes.len() as u64);
    assert_eq!(r1_disk_admission(&bytes), Some(a.admission.0));
    store.expire_boxes(90).unwrap();
    store.compact_box_references(a.admission).unwrap();
    assert_eq!(std::fs::read(&removal_path).unwrap(), bytes);
    assert_eq!(store.box_reference_history().unwrap(), [fact]);
    store.compact_box_references(removed_at).unwrap();
    assert!(store.box_reference_history().unwrap().is_empty());
    let marker = std::fs::read(&removal_path).unwrap();
    assert!(marker.len() < bytes.len());
    assert_eq!(store.usage().unwrap().reference_bytes, marker.len() as u64);
    drop(store);

    let (mut store, warnings) = open(&path, OpenMode::Existing, 90);
    assert!(warnings.is_empty());
    assert_eq!(store.box_reference_high_water().unwrap(), removed_at);
    assert!(store.box_reference_history().unwrap().is_empty());
    assert_eq!(store.box_files().unwrap().count(), 0);
    assert_eq!(body_count(&path), 0);
    let b = store.write_box(h, exact).unwrap();
    assert_eq!(b.admission, BoxSequence(3));
    assert_ne!(b.key, a.key);
    store.compact_box_references(removed_at).unwrap();
    assert!(!removal_path.exists());
    assert_eq!(store.read_box(b.key).unwrap(), exact);
    assert_eq!(store.box_reference_history().unwrap(), [b.into()]);
}

#[test]
fn r1_tampered_admission_or_removal_ordinal_is_not_trusted_or_reused() {
    for removed in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("store");
        let (mut store, _) = open(&path, OpenMode::Create(DurableBytes::new(14, vec![])), 0);
        let file = store.write_box(header(90), b"held bytes").unwrap();
        if removed {
            store.expire_boxes(90).unwrap();
        }
        drop(store);
        let name = r1_reference_path(&path, file);
        let mut bytes = std::fs::read(&name).unwrap();
        bytes[if removed { 199 } else { 191 }] ^= 8;
        std::fs::write(name, bytes).unwrap();
        let before = r1_store_snapshot(&path);
        let error = FileStore::open(&path, OpenMode::Existing).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Corrupt);
        assert_eq!(r1_store_snapshot(&path), before);
    }
}

#[test]
fn r1_old_image_and_mixed_legacy_reference_are_rejected_before_cleanup() {
    use sha2::{Digest, Sha256};
    for old_image in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("store");
        let state = || DurableBytes::new(14, vec![]);
        let (mut store, _) = open(&path, OpenMode::Create(state()), 0);
        store.reserve_intent(state()).unwrap();
        let file = store.write_box(header(90), b"pre-R1 exact bytes").unwrap();
        drop(store);

        let refs = r1_reference_path(&path, file);
        let mut legacy = std::fs::read(&refs).unwrap();
        legacy[0] = 2;
        legacy.truncate(184);
        let digest = box_body_hash(&legacy)
            .map(|byte| format!("{byte:02x}"))
            .concat();
        std::fs::write(&refs, &legacy).unwrap();
        std::fs::rename(&refs, refs.with_file_name(digest)).unwrap();
        let current = path.join("current.agstore");
        let mut image = std::fs::read(&current).unwrap();
        std::fs::copy(&current, path.join("current.next")).unwrap();
        std::fs::copy(&current, refs.with_file_name("box.next")).unwrap();
        if old_image {
            image[8..12].copy_from_slice(&2u32.to_be_bytes());
            let digest = Sha256::new()
                .chain_update(&image[..20])
                .chain_update(&image[52..])
                .finalize();
            image[20..52].copy_from_slice(&digest);
            std::fs::write(&current, image).unwrap();
        }
        let before = r1_store_snapshot(&path);
        let error = FileStore::open(&path, OpenMode::Existing).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::UnsupportedVersion);
        assert_eq!(
            error.operation(),
            if old_image {
                "snapshot version"
            } else {
                "box reference version"
            }
        );
        assert_eq!(r1_store_snapshot(&path), before);
    }
}

#[test]
fn r1_removal_crash_child() {
    let Some(root) = std::env::var_os("AIRGRAPH_R1_REMOVAL_ROOT") else {
        return;
    };
    let operation = match std::env::var("AIRGRAPH_R1_REMOVAL_ACTION")
        .unwrap()
        .as_str()
    {
        "remove" => Operation::BoxRemove,
        "compact" => Operation::BoxCompact,
        _ => panic!("unknown operation"),
    };
    let boundary = match std::env::var("AIRGRAPH_R1_REMOVAL_CUT").unwrap().as_str() {
        "before" => Boundary::Before,
        "during" => Boundary::During,
        "after" => Boundary::After,
        _ => panic!("unknown boundary"),
    };
    let selected = CutPoint {
        operation,
        boundary,
    };
    let mut store = FileStore::open_with_faults(
        root,
        OpenMode::Existing,
        Box::new(move |point| {
            if selected == point {
                std::process::exit(86);
            }
            Ok(())
        }),
    )
    .unwrap();
    if operation == Operation::BoxRemove {
        store.expire_boxes(90).unwrap();
    } else {
        store
            .compact_box_references(store.box_reference_high_water().unwrap())
            .unwrap();
    }
    panic!("cutpoint not reached");
}

#[test]
fn r1_removal_and_compaction_process_cuts_preserve_authority() {
    for action in ["remove", "compact"] {
        for cut in ["before", "during", "after"] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("store");
            let exact = b"exact bytes across removal process exit";
            let (mut store, _) = open(&path, OpenMode::Create(DurableBytes::new(14, vec![])), 0);
            let a = store.write_box(header(90), exact).unwrap();
            if action == "compact" {
                store.expire_boxes(90).unwrap();
            }
            drop(store);
            let exit = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "r1_removal_crash_child"])
                .env("AIRGRAPH_R1_REMOVAL_ROOT", &path)
                .env("AIRGRAPH_R1_REMOVAL_ACTION", action)
                .env("AIRGRAPH_R1_REMOVAL_CUT", cut)
                .status()
                .unwrap();
            assert_eq!(exit.code(), Some(86), "{action}/{cut}");

            let removed = action == "compact" || cut == "after";
            let compacted = action == "compact" && cut == "after";
            // At the after-removal cut the body still exists, but the pin was
            // retired on disk. Reopening must sweep it without reviving the ref.
            assert_eq!(body_count(&path), usize::from(action == "remove"));
            let (mut store, warnings) = open(&path, OpenMode::Existing, 89);
            assert!(warnings.is_empty());
            assert_eq!(body_count(&path), usize::from(!removed));
            let expected_water = BoxSequence(if removed { 2 } else { 1 });
            assert_eq!(store.box_reference_high_water().unwrap(), expected_water);
            let history = store.box_reference_history().unwrap();
            if compacted {
                assert!(history.is_empty());
            } else {
                let fact = BoxReference {
                    removal: removed.then_some(BoxSequence(2)),
                    ..a.into()
                };
                assert_eq!(history, [fact]);
            }
            if removed {
                assert!(store.read_box(a.key).is_err());
            } else {
                assert_eq!(store.read_box(a.key).unwrap(), exact);
            }
            store.expire_boxes(90).unwrap();
            assert_eq!(store.box_reference_high_water().unwrap(), BoxSequence(2));
            assert_eq!(
                store.write_box(header(91), exact).unwrap().admission,
                BoxSequence(3)
            );
        }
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
    let history = reopened.box_reference_history().unwrap();
    assert_eq!(history.len(), 2);
    assert!(history.iter().all(|reference| reference.removal.is_some()));
    assert_eq!(reopened.usage().unwrap().body_bytes, 0);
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
    let name = r1_reference_path(&path, meta);
    let mut bytes = std::fs::read(&name).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&name, &bytes).unwrap();
    let (store, warnings) = open(&path, OpenMode::Existing, 0);
    assert_eq!(warnings, [BoxWarning::CorruptRemoved(meta.key)]);
    // The damaged reference is gone; its old path holds only the watermark.
    assert_ne!(std::fs::read(name).unwrap(), bytes);
    assert!(store.box_reference_history().unwrap().is_empty());
    assert_eq!(store.box_reference_high_water().unwrap(), meta.admission);
    assert_eq!(store.usage().unwrap().body_bytes, 0);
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
                own_commit: None,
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
    assert_eq!(store.usage().unwrap().body_bytes, bytes.len() as u64);
    assert_eq!(store.usage().unwrap().reference_count, 1);
    assert_eq!(store.read_box(other.key).unwrap(), bytes);
    store.expire_boxes(101).unwrap();
    assert_eq!(store.usage().unwrap().body_bytes, 0);
    assert_eq!(store.usage().unwrap().reference_count, 0);
    store.service_cleanup().unwrap();
    for shard in std::fs::read_dir(path.join("boxes/bodies")).unwrap() {
        assert_eq!(std::fs::read_dir(shard.unwrap().path()).unwrap().count(), 0);
    }
}

#[test]
fn r2_cleanup_never_unlinks_a_readmitted_body() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, OpenMode::Create(DurableBytes::new(1, vec![]))).unwrap();
    let body = b"same exact body, new lifetime";
    let old = store.write_box(header(90), body).unwrap();
    store.expire_boxes(90).unwrap();
    assert!(store.read_box(old.key).is_err());
    assert!(store.read_box_body(old.body).is_err());
    assert_eq!(body_count(&path), 1);
    assert!(store.has_cleanup());
    let new = store.write_box(header(91), body).unwrap();
    assert_ne!(old.key, new.key);
    assert_eq!(old.body, new.body);
    store.service_cleanup().unwrap();
    assert!(!store.has_cleanup());
    assert_eq!(store.read_box(new.key).unwrap(), body);
    drop(store);
    let store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.read_box(new.key).unwrap(), body);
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
                own_commit: None,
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
    let encoded = std::fs::read(r1_reference_path(&path, processing)).unwrap();
    assert_eq!(encoded.len(), BOX_FILE_HEADER_BYTES);
    assert_eq!(&encoded[..2], &[3, 6]);
    assert_eq!(&encoded[103..111], &90u64.to_be_bytes());
    assert_eq!(&encoded[152..184], &box_body_hash(exact));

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
    let pruned = store.usage().unwrap();
    assert_eq!(pruned.body_bytes, held.body_bytes);
    assert_eq!(pruned.reference_count, 1);
    assert!(pruned.reference_bytes > held.reference_bytes);
    assert_eq!(body_count(&path), 1);
    assert_eq!(store.read_box(tenant.key).unwrap(), exact);
    store.expire_boxes(90).unwrap();
    store.service_cleanup().unwrap();
    assert_eq!(body_count(&path), 0);
    let expired = store.usage().unwrap();
    assert_eq!(expired.body_bytes, 0);
    assert_eq!(expired.reference_count, 0);
    assert_eq!(expired.total_bytes, baseline + expired.reference_bytes);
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
                std::fs::read_dir(path.join("boxes/refs/0"))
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
    let retired = store.write_box_reference(header(90), body).unwrap();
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
        std::fs::metadata(r1_reference_path(&path, holding))
            .unwrap()
            .len()
            + std::fs::metadata(r1_reference_path(&path, retired))
                .unwrap()
                .len()
    );
    assert_eq!(placed.body_count, 1);
    assert_eq!(body_count(&path), 1);
    assert_eq!(
        std::fs::metadata(durable).unwrap().modified().unwrap(),
        original_time
    );
    assert_eq!(store.read_box(holding.key).unwrap(), exact);
    store.expire_boxes(91).unwrap();
    store.service_cleanup().unwrap();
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
        store
            .compact_box_references(store.box_reference_high_water().unwrap())
            .unwrap();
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
