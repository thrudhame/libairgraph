use airgraph_store::{
    ArchiveCheckpoint, Boundary, BoxBody, BoxHeader, BoxRole, BoxWrite, CutPoint, DurableBytes,
    FactUpdate, FileStore, OpenMode, Operation, OwnCommit, box_body_hash,
};
use std::{
    io,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const EXACT: &[u8] = b"opaque exact committed body";
const PROOF: OwnCommit = OwnCommit {
    conversation: [4; 32],
    cert: [5; 32],
    stream: [6; 16],
    epoch: 11,
    first_counter: 2250,
    count: 3,
    blob_ref: [8; 32],
};

fn state(mark: u8) -> DurableBytes {
    DurableBytes::new(1, vec![mark])
}

fn checkpoint<'a>(mark: u8, writes: &'a [BoxWrite<'a>]) -> ArchiveCheckpoint<'a> {
    ArchiveCheckpoint {
        state: state(mark),
        writes,
        removals: &[],
        facts: FactUpdate::Unchanged,
    }
}

fn reference(body: BoxBody<'static>, proof: Option<OwnCommit>) -> BoxWrite<'static> {
    BoxWrite {
        header: BoxHeader {
            own_commit: proof,
            role: BoxRole::Own,
            protocol_id: [3; 32],
            shelf: [0; 34],
            placement: [0; 34],
            expires: 500,
            conversation: Some(PROOF.conversation),
            ring: [0; 9],
        },
        body,
    }
}

fn seed(path: &Path) {
    let mut store = FileStore::open(path, OpenMode::Create(state(0))).unwrap();
    let reservation = store.reserve_intent(state(1)).unwrap();
    assert_ne!(reservation.position.0, PROOF.first_counter);
    store
        .commit_own_exact_checkpoint(
            reservation,
            (DurableBytes::new(1, EXACT.to_vec()), PROOF),
            [7; 32],
            checkpoint(2, &[]),
        )
        .unwrap();
}

#[test]
fn own_commit_proof_requires_exact_matching_journal_and_role() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("node");
    seed(&path);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    let exact = box_body_hash(EXACT);
    assert_eq!(
        store.recover_metadata().unwrap().outbox[0].own_commit,
        Some(PROOF)
    );
    let good = reference(BoxBody::Existing(exact), Some(PROOF));
    let wrong_body = reference(BoxBody::New(b"different body"), Some(PROOF));
    let wrong_counter = reference(
        BoxBody::Existing(exact),
        Some(OwnCommit {
            first_counter: 0,
            ..PROOF
        }),
    );
    let mut wrong_role = good;
    wrong_role.header.role = BoxRole::Tenant;
    for write in [wrong_body, wrong_counter, wrong_role] {
        assert!(store.replace_checkpoint(checkpoint(3, &[write])).is_err());
    }
    assert!(store.write_box(good.header, EXACT).is_err());
    assert_eq!(store.box_files().unwrap().count(), 0);
    store
        .erase_expired_checkpoint(&[], checkpoint(3, &[good]))
        .unwrap();
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert!(store.recover_metadata().unwrap().outbox.is_empty());
    let file = store.box_files().unwrap().next().unwrap();
    assert_eq!((file.body, file.header.own_commit), (exact, Some(PROOF)));
    assert_eq!(store.read_box_body(exact).unwrap(), EXACT);
    assert!(store.replace_checkpoint(checkpoint(4, &[good])).is_err());
    // Neither legacy references nor tombstones grant proof authority.
    let legacy = reference(BoxBody::New(b"legacy"), None);
    store.replace_checkpoint(checkpoint(4, &[legacy])).unwrap();
    store.expire_boxes(500).unwrap();
    drop(store);
    let store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.box_files().unwrap().count(), 0);
    assert!(
        store
            .box_reference_history()
            .unwrap()
            .iter()
            .all(|row| row.header.own_commit.is_none())
    );
}

#[test]
fn own_commit_proof_cut_child() -> io::Result<()> {
    let Some(path) = std::env::var_os("AIRGRAPH_OWN_PROOF_PATH") else {
        return Ok(());
    };
    let after = std::env::var_os("AIRGRAPH_OWN_PROOF_AFTER").is_some();
    let commit = std::env::var_os("AIRGRAPH_OWN_PROOF_COMMIT").is_some();
    let armed = Arc::new(AtomicBool::new(false));
    let active = Arc::clone(&armed);
    let mut store = FileStore::open_with_faults(
        path,
        OpenMode::Existing,
        Box::new(move |point: CutPoint| {
            if active.load(Ordering::Relaxed)
                && point.operation == Operation::Replace
                && point.boundary
                    == if after {
                        Boundary::After
                    } else {
                        Boundary::Before
                    }
            {
                std::process::exit(83);
            }
            Ok(())
        }),
    )
    .unwrap();
    if commit {
        let reservation = store.reserve_intent(state(1)).unwrap();
        armed.store(true, Ordering::Relaxed);
        store
            .commit_own_exact_checkpoint(
                reservation,
                (DurableBytes::new(1, EXACT.to_vec()), PROOF),
                [7; 32],
                checkpoint(2, &[]),
            )
            .unwrap();
    } else {
        armed.store(true, Ordering::Relaxed);
        let proof = reference(BoxBody::Existing(box_body_hash(EXACT)), Some(PROOF));
        store
            .erase_expired_checkpoint(&[], checkpoint(3, &[proof]))
            .unwrap();
    }
    panic!("missing image cut");
}

#[test]
fn own_commit_proof_placement_crash_selects_journal_or_group_not_both() {
    for after in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("node");
        seed(&path);
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "own_commit_proof_cut_child"])
            .env("AIRGRAPH_OWN_PROOF_PATH", &path)
            .env_remove("AIRGRAPH_OWN_PROOF_AFTER")
            .env_remove("AIRGRAPH_OWN_PROOF_COMMIT");
        if after {
            child.env("AIRGRAPH_OWN_PROOF_AFTER", "1");
        }
        assert_eq!(child.status().unwrap().code(), Some(83));
        let store = FileStore::open(&path, OpenMode::Existing).unwrap();
        let outbox = store.recover_metadata().unwrap().outbox;
        let held: Vec<_> = store.box_files().unwrap().collect();
        if after {
            assert!(outbox.is_empty());
            assert_eq!(held.len(), 1);
            assert_eq!(held[0].header.own_commit, Some(PROOF));
        } else {
            assert!(held.is_empty());
            assert_eq!(outbox.len(), 1);
            assert_eq!(outbox[0].own_commit, Some(PROOF));
        }
    }
}

#[test]
fn own_commit_proof_crash_before_and_after_the_exact_image() {
    for after in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("node");
        drop(FileStore::open(&path, OpenMode::Create(state(0))).unwrap());
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "own_commit_proof_cut_child"])
            .env("AIRGRAPH_OWN_PROOF_PATH", &path)
            .env("AIRGRAPH_OWN_PROOF_COMMIT", "1")
            .env_remove("AIRGRAPH_OWN_PROOF_AFTER");
        if after {
            child.env("AIRGRAPH_OWN_PROOF_AFTER", "1");
        }
        assert_eq!(child.status().unwrap().code(), Some(83));
        let store = FileStore::open(&path, OpenMode::Existing).unwrap();
        let image = store.recover_metadata().unwrap();
        assert_eq!(image.position_high_water.0, 1);
        assert_eq!(store.box_files().unwrap().count(), 0);
        if after {
            let [entry] = image.outbox.as_slice() else {
                panic!("one exact commit")
            };
            assert_eq!(
                (entry.body, entry.own_commit),
                (box_body_hash(EXACT), Some(PROOF))
            );
            assert_eq!(store.read_box_body(entry.body).unwrap(), EXACT);
        } else {
            assert!(image.outbox.is_empty());
            assert!(store.read_box_body(box_body_hash(EXACT)).is_err());
        }
    }
}
