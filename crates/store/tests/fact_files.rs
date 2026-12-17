use airgraph_store::{
    BoxHeader, BoxRole, DurableBytes, ErrorKind, FactChange, FactUpdate, FileStore, OpenMode,
    box_body_hash,
};
use std::{fs, path::Path, process::Command};

mod support;

const EXIT_AT_CUT: i32 = 86;
const SCHEMA: u32 = 15;
const BASE: &[FactChange<'_>] = &[
    FactChange {
        key: b"expires",
        value: Some(b"old"),
    },
    FactChange {
        key: b"receipt",
        value: Some(b"offered"),
    },
];
const CHANGES: &[FactChange<'_>] = &[
    FactChange {
        key: b"receipt",
        value: Some(b"consumed"),
    },
    FactChange {
        key: b"expires",
        value: None,
    },
];

fn bytes(state: u8) -> DurableBytes {
    DurableBytes::new(SCHEMA, vec![state])
}

fn seed(path: &Path) -> FileStore {
    let mut store = FileStore::open(path, OpenMode::Create(bytes(0))).unwrap();
    store
        .replace_with_facts(bytes(1), FactUpdate::Delta(BASE))
        .unwrap();
    store
}

fn groups(path: &Path) -> Vec<std::path::PathBuf> {
    let path = path.join("boxes/facts");
    if !path.exists() {
        return Vec::new();
    }
    support::files(&path)
        .into_iter()
        .filter(|f| f.file_name().unwrap().len() == 64)
        .collect()
}

#[test]
fn overlapping_fact_deltas_compact_by_count_then_by_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, OpenMode::Create(bytes(0))).unwrap();
    let large = [7; 8192];
    for generation in 1..=100u8 {
        let mut changes = vec![FactChange {
            key: b"changing",
            value: Some(std::slice::from_ref(&generation)),
        }];
        if generation == 1 || generation == 100 {
            changes.push(FactChange {
                key: b"large",
                value: (generation == 1).then_some(large.as_slice()),
            });
        }
        store
            .replace_with_facts(bytes(generation), FactUpdate::Delta(&changes))
            .unwrap();
        while store.has_cleanup() {
            store.service_cleanup().unwrap();
        }
        if generation == 63 {
            assert_eq!(groups(&path).len(), 63);
        }
        if generation == 64 || generation == 100 {
            assert_eq!(groups(&path).len(), 1, "checkpoint {generation}");
        }
    }
    let root = store.reference_fact_root().unwrap().unwrap();
    let expected = [(b"changing".as_slice(), [100].as_slice())];
    assert_eq!(
        store.reference_facts().unwrap().collect::<Vec<_>>(),
        expected
    );
    drop(store);
    let reopened = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(reopened.reference_fact_root().unwrap(), Some(root));
    assert_eq!(
        reopened.reference_facts().unwrap().collect::<Vec<_>>(),
        expected
    );
    assert_eq!(reopened.recover_metadata().unwrap().state, bytes(100));
    assert_eq!(groups(&path).len(), 1);
}

fn seed_obsolete_groups(path: &Path) -> FileStore {
    let mut store = seed(path);
    let large = [7; 8192];
    for generation in 1..48u8 {
        let mut changes = vec![FactChange {
            key: b"expires",
            value: Some(std::slice::from_ref(&generation)),
        }];
        if generation == 1 {
            changes.push(FactChange {
                key: b"receipt",
                value: Some(&large),
            });
        }
        store
            .replace_with_facts(bytes(1), FactUpdate::Delta(&changes))
            .unwrap();
    }
    assert_eq!(groups(path).len(), 48);
    store
}

#[test]
fn r2_cleanup_commit_receipt_precedes_fact_reclamation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = seed_obsolete_groups(&path);
    eprintln!("R2 BEGIN COMMIT");
    let receipt = store
        .erase_expired_with_facts(bytes(2), &[], FactUpdate::Compact(CHANGES))
        .unwrap();
    assert_eq!(
        store.recover_metadata().unwrap().transaction_high_water,
        receipt.transaction
    );
    assert_state(&store, true);
    let pending = groups(&path).len();
    eprintln!("r2 fact groups at durable receipt: {pending}");
    eprintln!("R2 BEGIN CLEANUP");
    store.prune_reference_facts().unwrap();
    eprintln!("R2 END CLEANUP");
    assert_eq!(groups(&path).len(), 1);
    assert_eq!(
        pending, 49,
        "durable receipt waited for obsolete file cleanup"
    );
}

#[test]
fn r2_cleanup_process_exit_after_first_unlink() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    drop(seed_obsolete_groups(&path));
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "fact_child", "--nocapture"])
        .env("AIRGRAPH_C15_FACT_PATH", &path)
        .env("AIRGRAPH_C15_FACT_CUT", "FactPrune/During")
        .env("AIRGRAPH_C15_FACT_COMPACT", "1")
        .status()
        .unwrap();
    assert_eq!(
        child.code(),
        Some(EXIT_AT_CUT),
        "did not exit within cleanup"
    );
    assert_eq!(
        groups(&path).len(),
        48,
        "one of 48 obsolete groups unlinked"
    );
    let mut recovered = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_state(&recovered, true);
    recovered.prune_reference_facts().unwrap();
    assert_eq!(groups(&path).len(), 1);
    assert_state(&recovered, true);
}

#[test]
fn r2_cleanup_never_unlinks_a_reactivated_fact_root() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = seed(&path);
    let first = store.reference_fact_root().unwrap();
    store
        .replace_with_facts(bytes(2), FactUpdate::Compact(CHANGES))
        .unwrap();
    assert_eq!(groups(&path).len(), 2);
    store
        .replace_with_facts(bytes(1), FactUpdate::Compact(BASE))
        .unwrap();
    assert_eq!(store.reference_fact_root().unwrap(), first);
    store.service_cleanup().unwrap();
    assert_eq!(groups(&path).len(), 1);
    drop(store);
    assert_state(&FileStore::open(&path, OpenMode::Existing).unwrap(), false);
}

#[test]
fn r2_cleanup_requires_reopen_after_uncertain_image_replacement() {
    use airgraph_store::{Boundary, CutPoint, Operation};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    drop(seed(&path));
    let mut store = FileStore::open_with_faults(
        &path,
        OpenMode::Existing,
        Box::new(|point: CutPoint| {
            if (point.operation, point.boundary) == (Operation::Replace, Boundary::After) {
                return Err(std::io::Error::other("uncertain replacement"));
            }
            Ok(())
        }),
    )
    .unwrap();
    assert!(
        store
            .replace_with_facts(bytes(2), FactUpdate::Compact(CHANGES))
            .is_err()
    );
    assert_eq!(
        store.service_cleanup().unwrap_err().kind(),
        ErrorKind::Poisoned
    );
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_state(&store, true);
    store.prune_reference_facts().unwrap();
    assert_eq!(groups(&path).len(), 1);
}

fn assert_state(store: &FileStore, installed: bool) {
    let state = if installed { 2 } else { 1 };
    assert_eq!(store.recover_metadata().unwrap().state, bytes(state));
    let actual: Vec<_> = store.reference_facts().unwrap().collect();
    let wanted: Vec<(&[u8], &[u8])> = if installed {
        vec![(b"receipt", b"consumed")]
    } else {
        vec![(b"expires", b"old"), (b"receipt", b"offered")]
    };
    assert_eq!(
        actual, wanted,
        "state must recover with its exact fact projection"
    );
}

#[test]
fn fact_child() {
    let Ok(path) = std::env::var("AIRGRAPH_C15_FACT_PATH") else {
        return;
    };
    let cut = std::env::var("AIRGRAPH_C15_FACT_CUT").unwrap();
    let mut store = FileStore::open_with_faults(
        path,
        OpenMode::Existing,
        Box::new(move |point: airgraph_store::CutPoint| {
            if format!("{:?}/{:?}", point.operation, point.boundary) == cut {
                std::process::exit(EXIT_AT_CUT);
            }
            Ok(())
        }),
    )
    .unwrap();
    let facts = if std::env::var_os("AIRGRAPH_C15_FACT_COMPACT").is_some() {
        FactUpdate::Compact(CHANGES)
    } else {
        FactUpdate::Delta(CHANGES)
    };
    store.replace_with_facts(bytes(2), facts).unwrap();
    store.prune_reference_facts().unwrap();
    panic!("dependent write returned without reaching the requested cut");
}

#[test]
fn c15_process_exit_recovers_only_matching_authority() {
    for (cut, compact, installed, published) in [
        ("FactGroup/Before", false, false, false),
        ("FactGroup/During", false, false, false),
        ("FactGroup/After", false, false, true),
        ("Write/During", false, false, true),
        ("Replace/Before", false, false, true),
        ("Replace/After", false, true, true),
        ("ParentSync/After", false, true, true),
        ("Ack/Before", false, true, true),
        ("FactGroup/After", true, false, true),
        ("Replace/After", true, true, true),
        ("FactPrune/Before", true, true, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        drop(seed(&path));
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "fact_child", "--nocapture"])
            .env("AIRGRAPH_C15_FACT_PATH", &path)
            .env("AIRGRAPH_C15_FACT_CUT", cut)
            .env_remove("AIRGRAPH_C15_FACT_COMPACT");
        if compact {
            child.env("AIRGRAPH_C15_FACT_COMPACT", "1");
        }
        assert_eq!(
            child.status().unwrap().code(),
            Some(EXIT_AT_CUT),
            "missing {cut}, compact={compact}"
        );
        let before: u64 = groups(&path)
            .iter()
            .map(|f| f.metadata().unwrap().len())
            .sum();
        assert_eq!(
            groups(&path).len(),
            1 + usize::from(published),
            "{cut}, compact={compact}"
        );
        for _ in 0..2 {
            let store = FileStore::open(&path, OpenMode::Existing).unwrap();
            assert_state(&store, installed);
            let usage = store.usage().unwrap();
            assert_eq!(usage.reference_bytes, before);
            assert_eq!(usage.reference_count, 0);
            assert_eq!(usage.body_bytes, 0);
            assert_eq!(usage.journal_bytes, 0);
            assert!(!path.join("current.next").exists());
            assert_eq!(
                support::files(&path.join("boxes/facts")).len(),
                groups(&path).len()
            );
        }
        let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
        store.prune_reference_facts().unwrap();
        store.prune_reference_facts().unwrap();
        assert_eq!(
            groups(&path).len(),
            if installed && !compact { 2 } else { 1 }
        );
        drop(store);
        assert_state(
            &FileStore::open(&path, OpenMode::Existing).unwrap(),
            installed,
        );
        eprintln!(
            "cut={cut} compact={compact} installed={installed} group_bytes_before_prune={before}"
        );
    }
}

#[test]
fn c15_required_fact_group_corruption_does_not_repair_or_fall_back() {
    for missing in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let mut store = seed(&path);
        let base = groups(&path)
            .pop()
            .expect("installed facts must have a group");
        store
            .replace_with_facts(bytes(2), FactUpdate::Delta(CHANGES))
            .unwrap();
        drop(store);
        // The missing/mutated group is a parent, not the root itself.
        if missing {
            fs::remove_file(&base).unwrap();
        } else {
            let mut bad = fs::read(&base).unwrap();
            bad[0] ^= 1;
            fs::write(&base, bad).unwrap();
        }
        let stage = path.join("current.next");
        fs::copy(path.join("current.agstore"), &stage).unwrap();
        let wrong = FileStore::open_for_schema(&path, OpenMode::Existing, SCHEMA - 1)
            .err()
            .unwrap();
        assert_eq!(
            (wrong.kind(), wrong.operation()),
            (ErrorKind::UnsupportedVersion, "runtime schema")
        );
        let before = fs::read(path.join("current.agstore")).unwrap();
        let error = FileStore::open(&path, OpenMode::Existing).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Corrupt);
        assert_eq!(fs::read(&stage).unwrap(), before);
        assert_eq!(fs::read(path.join("current.agstore")).unwrap(), before);
    }
}

#[test]
fn c15_marker_own_commit_and_erase_share_the_fact_image() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = seed(&path);
    let before = store.reference_fact_root().unwrap().unwrap();
    let duplicate = [BASE[0]; 2];
    assert_eq!(
        store
            .replace_with_facts(bytes(2), FactUpdate::Delta(&duplicate))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOperation,
    );
    assert_state(&store, false);
    store
        .replace_with_facts(bytes(1), FactUpdate::Delta(BASE))
        .unwrap();
    assert_eq!(store.reference_fact_root().unwrap(), Some(before));
    assert_eq!(groups(&path).len(), 1);
    let reservation = store.reserve_intent(bytes(55)).unwrap();
    let own = store
        .commit_exact_with_digest_and_facts(
            reservation,
            bytes(7),
            [18; 32],
            bytes(2),
            FactUpdate::Delta(CHANGES),
        )
        .unwrap();
    assert_eq!(own.position, Some(reservation.position));
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_state(&store, true);
    let recovered = store.recover_metadata().unwrap();
    assert_eq!(recovered.transaction_high_water, own.transaction);
    assert_eq!(recovered.outbox[0].digest, [18; 32]);
    assert_eq!(store.placement_bytes(own.transaction).unwrap(), bytes(7));

    let marker = store
        .write_process_marker_with_facts(7, bytes(1), FactUpdate::Delta(BASE))
        .unwrap();
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    let meta = store.recover_metadata().unwrap();
    assert_eq!(meta.process_marker, Some(7));
    assert_eq!(meta.transaction_high_water, marker.transaction);
    assert_state(&store, false);

    let clear = [
        FactChange {
            key: b"expires",
            value: None,
        },
        FactChange {
            key: b"receipt",
            value: None,
        },
    ];
    let erase = store
        .erase_expired_with_facts(bytes(3), &[], FactUpdate::Compact(&clear))
        .unwrap();
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(
        store.recover_metadata().unwrap().transaction_high_water,
        erase.transaction
    );
    assert_eq!(store.recover_metadata().unwrap().state, bytes(3));
    assert_eq!(store.usage().unwrap().body_count, 0);
    assert_eq!(store.usage().unwrap().journal_bytes, 0);
    store.prune_reference_facts().unwrap();
    assert_eq!(groups(&path).len(), 1);
    assert_eq!(store.reference_facts().unwrap().count(), 0);
    assert!(
        store.reference_fact_root().unwrap().is_some(),
        "an empty base still fences pre-fact readers"
    );
}

#[test]
fn c15_image_is_flat_and_fact_bytes_do_not_pin_or_enter_journal() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, OpenMode::Create(bytes(0))).unwrap();
    store
        .write_box(
            BoxHeader {
                own_commit: None,
                role: BoxRole::Tenant,
                protocol_id: [1; 32],
                shelf: [2; 34],
                placement: [3; 34],
                expires: 42,
                conversation: None,
                ring: [0; 9],
            },
            b"tenant-only",
        )
        .unwrap();
    let own = store.reserve_intent(bytes(0)).unwrap();
    let own = store.commit_exact(own, bytes(7), bytes(0)).unwrap();
    assert!(!path.join("boxes/facts").exists());
    assert_eq!(store.placement_bytes(own.transaction).unwrap(), bytes(7));
    for _ in 0..25 {
        store.replace_durable(bytes(0)).unwrap();
    }
    let initial = store.usage().unwrap();
    let mut size = None;
    let value = vec![7; 1200];
    let mut base_checkpoints = Vec::new();
    for i in 0..128u16 {
        let key = i.to_be_bytes();
        let update = [FactChange {
            key: &key,
            value: Some(&value),
        }];
        store
            .replace_with_facts(bytes(1), FactUpdate::Delta(&update))
            .unwrap();
        let usage = store.usage().unwrap();
        assert_eq!(usage.image_bytes, *size.get_or_insert(usage.image_bytes));
        assert_eq!(usage.journal_bytes, initial.journal_bytes);
        assert_eq!(usage.body_bytes, initial.body_bytes);
        assert_eq!(usage.shelf_bytes, initial.shelf_bytes);
        assert_eq!(usage.reference_count, initial.reference_count);
        assert_eq!(
            usage.total_bytes,
            usage.image_bytes + usage.journal_bytes + usage.body_bytes + usage.reference_bytes
        );
        let root = store.reference_fact_root().unwrap().unwrap();
        let name: String = root
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let length = fs::metadata(path.join("boxes/facts").join(name))
            .unwrap()
            .len();
        if length > (value.len() + 80) as u64 {
            base_checkpoints.push(i + 1);
        }
    }
    let lengths: Vec<u64> = groups(&path)
        .iter()
        .map(|f| f.metadata().unwrap().len())
        .collect();
    assert_eq!(lengths.len(), 128, "one group per mutation before cleanup");
    assert_eq!(
        base_checkpoints,
        [64, 127],
        "only automatic bases copy the projection"
    );
    let usage = store.usage().unwrap();
    assert_eq!(usage.facts_bytes, lengths.iter().sum::<u64>());
    assert_eq!(
        usage.reference_bytes - initial.reference_bytes,
        usage.facts_bytes
    );
    assert_eq!(
        fs::metadata(path.join("current.agstore")).unwrap().len(),
        usage.image_bytes + usage.journal_bytes
    );
    let compact = [FactChange {
        key: &42u16.to_be_bytes(),
        value: None,
    }];
    store
        .replace_with_facts(bytes(2), FactUpdate::Compact(&compact))
        .unwrap();
    store.prune_reference_facts().unwrap();
    assert_eq!(groups(&path).len(), 1);
    assert_eq!(store.reference_facts().unwrap().count(), 127);
    assert_eq!(store.placement_bytes(own.transaction).unwrap(), bytes(7));
    let body = box_body_hash(&[7]);
    let fact = [FactChange {
        key: b"not-a-body-pin",
        value: Some(&body),
    }];
    store
        .replace_with_facts(bytes(2), FactUpdate::Delta(&fact))
        .unwrap();
    store.erase_expired(bytes(3), &[]).unwrap();
    store.expire_boxes(42).unwrap();
    assert!(store.read_box_body(body).is_err());
    drop(store);
    let store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.reference_facts().unwrap().count(), 128);
    assert!(
        !store
            .reference_facts()
            .unwrap()
            .any(|(key, _)| key == 42u16.to_be_bytes())
    );
    assert_eq!(store.usage().unwrap().body_count, 0);
    eprintln!(
        "fixed_image_bytes={} rows=128 delta_bytes={}",
        usage.image_bytes,
        lengths.iter().sum::<u64>()
    );
}
