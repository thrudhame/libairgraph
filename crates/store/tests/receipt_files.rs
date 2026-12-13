use airgraph_store::{
    CutPoint, DurableBytes, ErrorKind, FactChange, FactUpdate, FileStore, OpenMode, Transaction,
};
use std::{fs, path::Path, process::Command};

mod support;

const SCHEMA: u32 = 17;
const RECEIPTS: &str = "boxes/receipts";
const CURRENT: &str = "current.agstore";
const RECEIPT: &[u8] = b"exact original offer key";
const SECOND: &[u8] = b"next original offer key";
const OPEN: &[u8] = b"position-and-exact-receipt:0";
const CONSUMED: &[u8] = b"position-and-exact-receipt:1";

fn state(n: u8) -> DurableBytes {
    DurableBytes::new(SCHEMA, vec![n])
}

fn seed(path: &Path) -> FileStore {
    seed_with_mode(path, OpenMode::CreateWithReceipts(state(1)))
}

fn seed_with_mode(path: &Path, mode: OpenMode) -> FileStore {
    let mut store = FileStore::open(path, mode).unwrap();
    store
        .replace_with_facts(
            state(2),
            FactUpdate::Delta(&[
                FactChange {
                    key: RECEIPT,
                    value: Some(OPEN),
                },
                FactChange {
                    key: SECOND,
                    value: Some(OPEN),
                },
            ]),
        )
        .unwrap();
    store
}

fn consume(store: &mut FileStore, core: u64, key: &[u8]) -> Transaction {
    let base = store.receipt_checkpoint().unwrap().unwrap();
    let receipt = store
        .try_consume_receipt(base, core, key, CONSUMED)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.position, None);
    receipt.transaction
}

fn fold(store: &mut FileStore) -> Transaction {
    store
        .write_process_marker_with_facts(
            3,
            state(3),
            FactUpdate::Delta(&[FactChange {
                key: SECOND,
                value: Some(b"unrelated updated fact"),
            }]),
        )
        .unwrap()
        .transaction
}

fn row<'a>(store: &'a FileStore, expected: &[u8]) -> &'a [u8] {
    store
        .reference_facts()
        .unwrap()
        .find(|(key, _)| *key == expected)
        .unwrap()
        .1
}

fn open(path: &Path) -> FileStore {
    FileStore::open_for_schema(path, OpenMode::Existing, SCHEMA).unwrap()
}

#[test]
fn r1_receipt_replay_and_fold_preserve_the_ordinal_proof_format() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = seed_with_mode(&path, OpenMode::CreateWithOrdinalProof(state(1)));
    let installed = fs::read(path.join(CURRENT)).unwrap();
    let proof = fs::read(path.join("boxes/retired/ordinals")).unwrap();
    assert_eq!(&installed[8..12], &0x206u32.to_be_bytes());
    assert_eq!(consume(&mut store, 100, RECEIPT), Transaction(3));
    assert_eq!(fs::read(path.join(CURRENT)).unwrap(), installed);
    drop(store);
    let mut store = open(&path);
    assert_eq!(row(&store, RECEIPT), CONSUMED);
    assert_eq!(store.receipt_core_high_water().unwrap(), Some(100));
    assert_eq!(fold(&mut store), Transaction(4));
    drop(store);
    let store = open(&path);
    assert_eq!(row(&store, RECEIPT), CONSUMED);
    assert_eq!(row(&store, SECOND), b"unrelated updated fact");
    assert_eq!(store.receipt_core_high_water().unwrap(), Some(100));
    assert_eq!(
        &fs::read(path.join(CURRENT)).unwrap()[8..12],
        &0x206u32.to_be_bytes()
    );
    assert_eq!(
        fs::read(path.join("boxes/retired/ordinals")).unwrap(),
        proof
    );
}

#[test]
fn r1_receipts_recover_exactly_and_fold_before_ordinary_journal_work() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = seed(&path);
    let reservation = store.reserve_intent(state(9)).unwrap();
    let exact = state(99);
    let own = store
        .commit_exact(reservation, exact.clone(), state(2))
        .unwrap();
    let installed = fs::read(path.join(CURRENT)).unwrap();
    #[cfg(unix)]
    let original = fs::File::open(path.join(CURRENT)).unwrap();
    let root = store.reference_fact_root().unwrap();
    let usage = store.usage().unwrap();
    let base = store.receipt_checkpoint().unwrap().unwrap();
    for (key, replacement) in [
        (b"unknown".as_slice(), CONSUMED),
        (RECEIPT, OPEN),
        (RECEIPT, b"unrelated value"),
    ] {
        assert_eq!(
            store
                .try_consume_receipt(base, 100, key, replacement)
                .unwrap(),
            None
        );
    }
    assert_eq!(store.usage().unwrap(), usage);
    assert_eq!(consume(&mut store, 100, RECEIPT), Transaction(5));
    assert_eq!(
        store
            .try_consume_receipt(base, 101, SECOND, CONSUMED)
            .unwrap(),
        None
    );
    drop(store);
    let mut store = open(&path);
    assert_eq!(
        store.recover_metadata().unwrap().transaction_high_water,
        Transaction(5)
    );
    assert_eq!(store.receipt_core_high_water().unwrap(), Some(100));
    assert_eq!(row(&store, RECEIPT), CONSUMED);
    assert_eq!(row(&store, SECOND), OPEN);
    let base = store.receipt_checkpoint().unwrap().unwrap();
    assert_eq!(
        store
            .try_consume_receipt(base, 101, RECEIPT, CONSUMED)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .try_consume_receipt(base, 100, SECOND, CONSUMED)
            .unwrap(),
        None
    );
    assert_eq!(consume(&mut store, 105, SECOND), Transaction(6));
    assert_eq!(fs::read(path.join(CURRENT)).unwrap(), installed);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let before = original.metadata().unwrap();
        let after = fs::metadata(path.join(CURRENT)).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    }
    assert_eq!(store.reference_fact_root().unwrap(), root);
    assert_eq!(store.placement_bytes(own.transaction).unwrap(), exact);
    let bytes = store.usage().unwrap().reference_bytes - usage.reference_bytes;
    assert_eq!(bytes as usize, 2 * 130 + RECEIPT.len() + SECOND.len());
    eprintln!(
        "compact record pair: {bytes} bytes plus 112-byte checked head; current image {} bytes, unchanged",
        installed.len()
    );
    drop(store);
    let mut store = open(&path);
    assert_eq!(
        store.recover_metadata().unwrap().transaction_high_water,
        Transaction(6)
    );
    assert_eq!(store.receipt_core_high_water().unwrap(), Some(105));
    assert_eq!(row(&store, RECEIPT), CONSUMED);
    assert_eq!(row(&store, SECOND), CONSUMED);
    let second_reservation = store.reserve_intent(state(19)).unwrap();
    assert_eq!(second_reservation.transaction, Transaction(7));
    assert_eq!(second_reservation.position.0, 2);
    assert_ne!(store.reference_fact_root().unwrap(), root);
    assert_eq!(row(&store, RECEIPT), CONSUMED);
    assert_eq!(row(&store, SECOND), CONSUMED);
    store.service_cleanup().unwrap();
    assert_eq!(support::files(&path.join(RECEIPTS)).len(), 1);
    let checkpoint = store.receipt_checkpoint().unwrap().unwrap();
    assert_eq!(
        store
            .try_consume_receipt(checkpoint, 106, SECOND, OPEN)
            .unwrap(),
        None
    );
    drop(store);
    let mut reopened = open(&path); // pending reservation is cancelled, never reused
    assert_eq!(
        reopened.recover_metadata().unwrap().transaction_high_water,
        Transaction(8)
    );
    assert_eq!(reopened.receipt_core_high_water().unwrap(), Some(105));
    assert_eq!(row(&reopened, RECEIPT), CONSUMED);
    assert_eq!(row(&reopened, SECOND), CONSUMED);
    assert_eq!(reopened.placement_bytes(own.transaction).unwrap(), exact);
}

#[test]
fn receipt_cut_child() {
    let Ok(path) = std::env::var("AIRGRAPH_R1_RECEIPT_PATH") else {
        return;
    };
    let command = std::env::var("AIRGRAPH_R1_RECEIPT_COMMAND").unwrap();
    let cut = std::env::var("AIRGRAPH_R1_RECEIPT_CUT").unwrap();
    let mut store = FileStore::open_with_faults(
        path,
        OpenMode::Existing,
        Box::new(move |point: CutPoint| {
            if format!("{:?}/{:?}", point.operation, point.boundary) == cut {
                std::process::exit(86);
            }
            Ok(())
        }),
    )
    .unwrap();
    if command == "ack" {
        consume(&mut store, 202, SECOND);
    } else if command == "stale" {
        store
            .replace_with_facts(
                state(4),
                FactUpdate::Delta(&[FactChange {
                    key: RECEIPT,
                    value: Some(OPEN),
                }]),
            )
            .unwrap();
    } else {
        fold(&mut store);
    }
    store.prune_reference_facts().unwrap();
    panic!("operation returned without reaching the requested cut");
}

#[test]
fn r1_receipts_process_exit_recovers_exact_publication_and_fold() {
    for (command, cut, committed) in [
        ("ack", "ReceiptRecord/Before", false),
        ("ack", "ReceiptRecord/During", false),
        ("ack", "ReceiptRecord/After", false),
        ("ack", "ReceiptHead/Before", false),
        ("ack", "ReceiptHead/During", false),
        ("ack", "ReceiptHeadReplace/After", true),
        ("ack", "ReceiptHead/After", true),
        ("ack", "Ack/Before", true),
        ("fold", "FactGroup/Before", false),
        ("fold", "FactGroup/During", false),
        ("fold", "FactGroup/After", false),
        ("fold", "Write/During", false),
        ("fold", "Replace/Before", false),
        ("fold", "Replace/After", true),
        ("fold", "ParentSync/After", true),
        ("fold", "ReceiptPrune/Before", true),
        ("fold", "ReceiptPrune/During", true),
        ("fold", "ReceiptPrune/After", true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let mut store = seed(&path);
        assert_eq!(consume(&mut store, 200, RECEIPT), Transaction(3));
        drop(store);
        let installed = fs::read(path.join(CURRENT)).unwrap();
        let exit = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "receipt_cut_child"])
            .env("AIRGRAPH_R1_RECEIPT_PATH", &path)
            .env("AIRGRAPH_R1_RECEIPT_COMMAND", command)
            .env("AIRGRAPH_R1_RECEIPT_CUT", cut)
            .status()
            .unwrap();
        assert_eq!(exit.code(), Some(86), "{command} {cut}");
        let folded = command == "fold" && committed;
        let second = command == "ack" && committed;
        let mut store = open(&path);
        let meta = store.recover_metadata().unwrap();
        assert_eq!(
            meta.transaction_high_water,
            Transaction(if committed { 4 } else { 3 })
        );
        assert_eq!(
            store.receipt_core_high_water().unwrap(),
            Some(if second { 202 } else { 200 })
        );
        assert_eq!(meta.state, state(if folded { 3 } else { 2 }));
        assert_eq!(meta.process_marker, folded.then_some(3));
        assert_eq!(row(&store, RECEIPT), CONSUMED);
        assert_eq!(
            row(&store, SECOND),
            if folded {
                b"unrelated updated fact"
            } else if second {
                CONSUMED
            } else {
                OPEN
            }
        );
        assert_eq!(fs::read(path.join(CURRENT)).unwrap() == installed, !folded);
        assert!(!path.join(RECEIPTS).join("box.next").exists());
        store.prune_reference_facts().unwrap();
        assert_eq!(
            support::files(&path.join(RECEIPTS)).len(),
            if folded {
                1
            } else if second {
                3
            } else {
                2
            }
        );
        drop(store);
        assert_eq!(row(&open(&path), RECEIPT), CONSUMED);
        eprintln!(
            "{command} {cut}: selected={committed} store={} core={} folded={folded}",
            meta.transaction_high_water.0,
            if second { 202 } else { 200 }
        );
    }
}

fn records(path: &Path) -> Vec<std::path::PathBuf> {
    support::files(&path.join(RECEIPTS))
        .into_iter()
        .filter(|path| path.file_name().unwrap().len() == 64)
        .collect()
}

#[test]
fn r1_receipts_missing_or_corrupt_required_authority_leaves_scratch_untouched() {
    for (head, missing) in [(true, true), (true, false), (false, true), (false, false)] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let mut store = seed(&path);
        consume(&mut store, 80, RECEIPT);
        let first = records(&path).pop().unwrap();
        consume(&mut store, 81, SECOND);
        drop(store);
        let required = if head {
            path.join(RECEIPTS).join("head")
        } else {
            first
        };
        if missing {
            fs::remove_file(required).unwrap();
        } else {
            let mut data = fs::read(&required).unwrap();
            data[0] ^= 1;
            fs::write(required, data).unwrap();
        }
        let current = fs::read(path.join(CURRENT)).unwrap();
        fs::copy(path.join(CURRENT), path.join("current.next")).unwrap();
        let error = FileStore::open_for_schema(&path, OpenMode::Existing, SCHEMA - 1)
            .err()
            .unwrap();
        assert_eq!(
            (error.kind(), error.operation()),
            (ErrorKind::UnsupportedVersion, "runtime schema")
        );
        let error = FileStore::open_for_schema(&path, OpenMode::Existing, SCHEMA)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Corrupt);
        assert_eq!(fs::read(path.join(CURRENT)).unwrap(), current);
        assert_eq!(fs::read(path.join("current.next")).unwrap(), current);
    }
}

#[test]
fn r1_receipts_stale_anchor_does_not_apply_to_later_row_at_same_key() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = seed(&path);
    consume(&mut store, 12, RECEIPT);
    let record = records(&path).pop().unwrap();
    drop(store);
    // A real exit leaves the original protected record in place after selection
    // changes. The ordinary update supersedes the consumer-owned row.
    let exit = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "receipt_cut_child"])
        .env("AIRGRAPH_R1_RECEIPT_PATH", &path)
        .env("AIRGRAPH_R1_RECEIPT_COMMAND", "stale")
        .env("AIRGRAPH_R1_RECEIPT_CUT", "ReceiptPrune/Before")
        .status()
        .unwrap();
    assert_eq!(exit.code(), Some(86));
    assert!(record.exists());
    let mut store = open(&path);
    assert_eq!(
        store.recover_metadata().unwrap().transaction_high_water,
        Transaction(4)
    );
    assert_eq!(store.receipt_core_high_water().unwrap(), Some(12));
    assert_eq!(row(&store, RECEIPT), OPEN);
    store.prune_reference_facts().unwrap();
    assert!(!record.exists());
    assert_eq!(consume(&mut store, 14, RECEIPT), Transaction(5));
}

#[test]
fn r1_receipts_96_exact_reopens_and_compact_mixed_fold() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store");
    let mut store = FileStore::open(&path, OpenMode::CreateWithReceipts(state(1))).unwrap();
    // Exercise typed-key-sized identities, not app IDs or full fact rows.
    let keys: Vec<[u8; 103]> = (0..96).map(|i| [i; 103]).collect();
    let facts: Vec<_> = keys
        .iter()
        .map(|key| FactChange {
            key,
            value: Some(OPEN),
        })
        .collect();
    store
        .replace_with_facts(state(2), FactUpdate::Delta(&facts))
        .unwrap();
    let current = fs::read(path.join(CURRENT)).unwrap();
    let before = store.usage().unwrap();
    for (i, key) in keys.iter().enumerate() {
        let core = 1000 + 2 * i as u64;
        let transaction = consume(&mut store, core, key);
        assert_eq!(transaction, Transaction(3 + i as u64));
        drop(store);
        store = open(&path);
        assert_eq!(fs::read(path.join(CURRENT)).unwrap(), current);
        assert_eq!(
            store.recover_metadata().unwrap().transaction_high_water,
            transaction
        );
        assert_eq!(store.receipt_core_high_water().unwrap(), Some(core));
        for (n, key) in keys.iter().enumerate() {
            assert_eq!(row(&store, key), if n <= i { CONSUMED } else { OPEN });
        }
    }
    let record_bytes = store.usage().unwrap().reference_bytes - before.reference_bytes;
    assert_eq!(record_bytes, 96 * 233);
    eprintln!(
        "96 exact store reopens: image={} bytes unchanged, records={record_bytes} bytes, head=112 bytes, store/core=98/1190",
        current.len()
    );
    let fold = store
        .erase_expired_with_facts(
            state(3),
            &[],
            FactUpdate::Compact(&[
                FactChange {
                    key: &keys[0],
                    value: None,
                },
                FactChange {
                    key: &keys[1],
                    value: Some(b"changed-position-and-exact-receipt:1"),
                },
            ]),
        )
        .unwrap();
    assert_eq!(fold.transaction, Transaction(99));
    drop(store);
    let mut store = open(&path);
    assert_eq!(store.recover_metadata().unwrap().state, state(3));
    assert_eq!(
        store.recover_metadata().unwrap().transaction_high_water,
        Transaction(99)
    );
    assert_eq!(store.receipt_core_high_water().unwrap(), Some(1190));
    assert_eq!(store.reference_facts().unwrap().count(), 95);
    assert_eq!(
        row(&store, &keys[1]),
        b"changed-position-and-exact-receipt:1"
    );
    for key in &keys[2..] {
        assert_eq!(row(&store, key), CONSUMED);
    }
    store.prune_reference_facts().unwrap();
    assert!(records(&path).is_empty());
}

#[test]
fn r1_receipts_uncertain_head_failure_poison_and_orphan_retry() {
    use airgraph_store::{Boundary, Operation};
    for (operation, boundary, committed) in [
        (Operation::ReceiptHead, Boundary::During, false),
        (Operation::ReceiptHeadReplace, Boundary::After, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        drop(seed(&path));
        let mut store = FileStore::open_with_faults(
            &path,
            OpenMode::Existing,
            Box::new(move |point: CutPoint| {
                if point
                    == (CutPoint {
                        operation,
                        boundary,
                    })
                {
                    return Err(std::io::Error::other("receipt cut"));
                }
                Ok(())
            }),
        )
        .unwrap();
        let base = store.receipt_checkpoint().unwrap().unwrap();
        assert_eq!(
            store
                .try_consume_receipt(base, 20, RECEIPT, CONSUMED)
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        assert_eq!(
            store.recover_metadata().unwrap_err().kind(),
            ErrorKind::Poisoned
        );
        drop(store);
        let orphan = records(&path).pop().unwrap();
        let frame = fs::read(&orphan).unwrap();
        let mut store = open(&path);
        assert_eq!(
            row(&store, RECEIPT),
            if committed { CONSUMED } else { OPEN }
        );
        if !committed {
            assert_eq!(consume(&mut store, 20, RECEIPT), Transaction(3));
        }
        assert_eq!(records(&path), std::slice::from_ref(&orphan));
        assert_eq!(fs::read(orphan).unwrap(), frame);
    }
}
