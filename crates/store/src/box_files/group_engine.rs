use super::group::{BoxBody, BoxWrite, GroupCut, GroupPhase};
use super::*;

fn header(role: BoxRole, id: u8, expires: u64) -> BoxHeader {
    BoxHeader {
        own_commit: None,
        role,
        protocol_id: [id; 32],
        shelf: [id; 34],
        placement: [id; 34],
        expires,
        conversation: Some([id; 32]),
        ring: [0; 9],
    }
}

fn publish(boxes: &mut BoxFiles, transaction: Transaction, writes: &[(BoxHeader, &[u8])]) {
    let writes: Vec<_> = writes
        .iter()
        .map(|&(header, bytes)| BoxWrite {
            header,
            body: BoxBody::New(bytes),
        })
        .collect();
    let _prepared = boxes
        .publish_group(transaction, &writes, None, |_| Ok(()))
        .unwrap();
}

fn reopen(store: &Path, installed: Transaction) -> BoxFiles {
    let (boxes, warnings) = BoxFiles::open_with_image(
        store,
        Some(OrdinalProof::open(store).unwrap()),
        [],
        installed,
    )
    .unwrap();
    assert!(warnings.is_empty());
    boxes
}

#[test]
fn uninstalled_nonprefix_subset_has_no_authority() {
    let store = tempfile::tempdir().unwrap();
    let root = &store.path().join("store");
    platform::create_directory(root).unwrap();
    OrdinalProof::create(root).unwrap();
    let mut boxes = reopen(root, Transaction(7));
    let hash = box_body_hash(b"already installed");
    boxes
        .put_body(hash, b"already installed", || Ok(()))
        .unwrap();
    let baseline = boxes
        .put_reference(header(BoxRole::Own, 0, 30), hash)
        .unwrap();
    let writes: [(BoxHeader, &[u8]); 3] = [
        (header(BoxRole::Tenant, 1, 10), b"one"),
        (header(BoxRole::Processing, 2, 10), b"two"),
        (header(BoxRole::Census, 3, 30), b"three"),
    ];
    publish(&mut boxes, Transaction(9), &writes);
    let prefix = Record::live_prefix(writes[0].0, box_body_hash(writes[0].1), BoxSequence(2));
    let missing = BoxKey {
        expires: 10,
        digest: box_body_hash(&prefix),
    };
    // Model arbitrary persistence: the first admission was lost, the later two survived.
    fs::remove_file(boxes.reference_path(missing)).unwrap();
    drop(boxes);
    let mut boxes = reopen(root, Transaction(7));
    assert_eq!(boxes.history(), vec![BoxReference::from(baseline)]);
    assert_eq!(
        boxes.complete_history(),
        Some((BoxSequence(1), boxes.history()))
    );
    assert_eq!(boxes.counts().unwrap().1, 1);
    publish(&mut boxes, Transaction(9), &writes);
    drop(boxes);
    let boxes = reopen(root, Transaction(9));
    assert_eq!(
        boxes.complete_history(),
        Some((BoxSequence(4), boxes.history()))
    );
    let later: Vec<_> = boxes
        .history()
        .into_iter()
        .skip(1)
        .map(|r| r.header)
        .collect();
    assert_eq!(later, writes.map(|(header, _)| header));
}

fn private_store(temp: &tempfile::TempDir) -> PathBuf {
    let root = temp.path().join("store");
    platform::create_directory(&root).unwrap();
    OrdinalProof::create(&root).unwrap();
    root
}

#[test]
fn directory_path_sync_validates_paths_and_preserves_error_context() {
    let scratch = tempfile::tempdir().unwrap();
    let directory = scratch.path().join("private");
    platform::create_directory(&directory).unwrap();
    sync_directory_path(&directory, "test open", "test sync").unwrap();

    let error =
        sync_directory_path(&directory.join("missing"), "test open", "test sync").unwrap_err();
    assert_eq!(error.operation(), "test open");
    assert_eq!(error.source.unwrap().kind(), io::ErrorKind::NotFound);

    let file = directory.join("file");
    drop(platform::open_file(&file, true).unwrap());
    assert!(sync_directory_path(&file, "test open", "test sync").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let alias = scratch.path().join("alias");
        symlink(&directory, &alias).unwrap();
        assert!(sync_directory_path(&alias, "test open", "test sync").is_err());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        let error = sync_directory_path(&directory, "test open", "test sync").unwrap_err();
        assert_eq!(
            error.source.unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[test]
fn reply_pin_is_outside_the_shelf_line_until_promoted() {
    let temp = tempfile::tempdir().unwrap();
    let root = private_store(&temp);
    let mut boxes = reopen(&root, Transaction(1));
    let exact = b"exact sealed reply";
    let hash = box_body_hash(exact);
    // Tags 1-6 predate acceptance cache custody. Start at its durable tag
    // so this test can also run against the previous decoder.
    let mut encoded = header(BoxRole::Census, 1, 40).encode(hash);
    encoded[1] = 7;
    let pin = BoxHeader::decode(&encoded).expect("typed acceptance cache");
    let write = new(pin, exact);
    let baseline = boxes.counts().unwrap().3;
    assert_eq!(
        boxes
            .fitting_prefix(
                &[write],
                None,
                &[],
                0,
                crate::CheckpointLimit::Logical(baseline)
            )
            .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(
        boxes
            .fitting_prefix(&[write], None, &[], 0, crate::CheckpointLimit::Staging(0))
            .unwrap(),
        None
    );
    publish(&mut boxes, Transaction(2), &[(pin, exact)]);
    let boxes = reopen(&root, Transaction(2));
    let tenant = new(header(BoxRole::Tenant, 1, 120), exact);
    let tenant_cost = baseline + (GROUP_BYTES + exact.len()) as u64;
    assert_eq!(
        boxes
            .fitting_prefix(
                &[tenant],
                None,
                &[],
                0,
                crate::CheckpointLimit::Logical(tenant_cost - 1)
            )
            .unwrap(),
        None
    );
    assert_eq!(
        boxes
            .fitting_prefix(
                &[tenant],
                None,
                &[],
                0,
                crate::CheckpointLimit::Logical(tenant_cost)
            )
            .unwrap(),
        Some(Vec::new())
    );
}

fn new(header: BoxHeader, bytes: &[u8]) -> BoxWrite<'_> {
    BoxWrite {
        header,
        body: BoxBody::New(bytes),
    }
}

fn open_with_journal(
    root: &Path,
    transaction: Transaction,
    journal: &[[u8; 32]],
) -> (BoxFiles, Vec<BoxWarning>) {
    BoxFiles::open_with_image(
        root,
        Some(OrdinalProof::open(root).unwrap()),
        journal.iter().copied(),
        transaction,
    )
    .unwrap()
}

#[test]
fn ordered_distinct_roles_and_actual_phase_barriers() {
    use GroupPhase::{Bodies, References};

    let temp = tempfile::tempdir().unwrap();
    let root = private_store(&temp);
    let old_pin = b"existing exact journal body";
    let old_hash = box_body_hash(old_pin);
    let mut boxes = reopen(&root, Transaction(2));
    let proof_bytes = boxes.counts().unwrap().3;
    boxes.put_body(old_hash, old_pin, || Ok(())).unwrap();
    boxes.pin_journal(old_hash);

    let a = b"first exact new box";
    let shard = box_body_hash(a)[0];
    let b = (0..=u16::MAX)
        .map(u16::to_be_bytes)
        .find(|bytes| box_body_hash(bytes)[0] == shard)
        .unwrap();
    let exact = b"new exact unplaced journal body";
    let exact_hash = box_body_hash(exact);
    assert_ne!(exact_hash[0], shard);
    let [tenant, processing, census, own] = [
        header(BoxRole::Tenant, 1, 10),
        header(BoxRole::Processing, 1, 10),
        header(BoxRole::Census, 2, REF_BUCKET_SECS + 20),
        header(BoxRole::Own, 3, REF_BUCKET_SECS + 20),
    ];
    let writes = [
        new(tenant, a),
        BoxWrite {
            header: processing,
            body: BoxBody::Existing(box_body_hash(a)),
        },
        new(tenant, a),
        new(census, &b),
        BoxWrite {
            header: own,
            body: BoxBody::Existing(old_hash),
        },
    ];
    let mut replaced = Vec::new();
    let mut events = Vec::new();
    let mut ops = Vec::new();
    let mut directory_or_install_syncs = Vec::new();
    let owner = Transaction(5);
    let group = boxes
        .publish_group(owner, &writes, Some(exact), |event| {
            match event {
                GroupCut::Operation(op) => ops.push(op),
                GroupCut::DataSynced(phase) => events.push((phase, "data")),
                GroupCut::Replaced(phase, path) => {
                    assert!(path.is_file());
                    assert!(!path.with_file_name(TEMP).exists());
                    replaced.push((phase, path.to_owned()));
                    events.push((phase, "replace"));
                }
                GroupCut::BeforeBarrier(phase) => events.push((phase, "before")),
                GroupCut::AfterBarrier(phase) => events.push((phase, "after")),
                #[cfg(unix)]
                GroupCut::DirectorySynced(phase, path) => {
                    directory_or_install_syncs.push((phase, path.to_owned()));
                    events.push((phase, "sync"));
                }
                #[cfg(windows)]
                GroupCut::InstalledFileSynced(phase, path) => {
                    directory_or_install_syncs.push((phase, path.to_owned()));
                    events.push((phase, "sync"));
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(
        boxes.counts().unwrap(),
        (old_pin.len() as u64, 1, 0, proof_bytes)
    );
    assert_eq!(boxes.high_water(), BoxSequence(0));
    assert!(boxes.get_body(exact_hash).is_err());
    assert_eq!(
        ops.iter()
            .filter(|p| p.operation == Operation::JournalBody)
            .map(|p| p.boundary)
            .collect::<Vec<_>>(),
        [Boundary::Before, Boundary::During, Boundary::After]
    );
    for boundary in [Boundary::Before, Boundary::During, Boundary::After] {
        assert_eq!(
            ops.iter()
                .filter(|p| **p
                    == CutPoint {
                        operation: Operation::BoxWrite,
                        boundary
                    })
                .count(),
            4
        );
    }
    #[cfg(unix)]
    let (body_syncs, ref_syncs) = (3, 3); // 2 dirs + 1 parent per phase
    #[cfg(windows)]
    let (body_syncs, ref_syncs) = (3, 4); // one installed-file flush per replace
    let mut expected = Vec::new();
    for (phase, files, syncs) in [(Bodies, 3, body_syncs), (References, 4, ref_syncs)] {
        for _ in 0..files {
            expected.extend([(phase, "data"), (phase, "replace")]);
        }
        expected.push((phase, "before"));
        expected.extend(std::iter::repeat_n((phase, "sync"), syncs));
        expected.push((phase, "after"));
    }
    assert_eq!(events, expected);
    #[cfg(unix)]
    {
        let mut shards = [
            boxes.body_location(box_body_hash(a)).0,
            boxes.body_location(exact_hash).0,
        ];
        shards.sort_unstable();
        assert_eq!(
            directory_or_install_syncs,
            [
                (Bodies, shards[0].clone()),
                (Bodies, shards[1].clone()),
                (Bodies, boxes.bodies.clone()),
                (References, boxes.bucket(10)),
                (References, boxes.bucket(REF_BUCKET_SECS + 20)),
                (References, boxes.refs.clone()),
            ]
        );
    }
    #[cfg(windows)]
    assert_eq!(directory_or_install_syncs, replaced);

    // Only after the owning image: in-memory and reopened projections agree.
    boxes.install_group(owner, group).unwrap();
    let history = boxes.history();
    let body_bytes = (old_pin.len() + a.len() + b.len() + exact.len()) as u64;
    let counts = (body_bytes, 4, 4, proof_bytes + (4 * GROUP_BYTES) as u64);
    assert_eq!(boxes.counts().unwrap(), counts);
    assert_eq!(boxes.get_body(exact_hash).unwrap(), exact);
    assert_eq!(
        history.iter().map(|r| r.header).collect::<Vec<_>>(),
        [tenant, processing, census, own]
    );
    assert_eq!(
        history.iter().map(|r| r.admission.0).collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    for (i, reference) in history.iter().enumerate() {
        let path = boxes.reference_path(reference.key);
        assert_eq!((References, &path), (replaced[i + 3].0, &replaced[i + 3].1));
        let mut record = fs::read(path).unwrap();
        assert_eq!(record.len(), GROUP_BYTES);
        assert_eq!(record[0], GROUP_VERSION);
        assert_eq!(
            record[ADMISSION_BYTES..ADMISSION_BYTES + 8],
            owner.0.to_be_bytes()
        );
        record[0] = VERSION;
        assert_eq!(
            box_body_hash(&record[..ADMISSION_BYTES]),
            reference.key.digest
        );
    }
    drop(boxes);
    let (mut boxes, warnings) = open_with_journal(&root, Transaction(8), &[old_hash, exact_hash]);
    assert!(warnings.is_empty());
    assert_eq!(
        boxes.complete_history(),
        Some((BoxSequence(4), history.clone()))
    );
    assert_eq!(boxes.counts().unwrap(), counts);
    let group = boxes
        .publish_group(Transaction(9), &writes, None, |_| {
            panic!("duplicate group must not write/sync")
        })
        .unwrap();
    boxes.install_group(Transaction(9), group).unwrap();
    let group = boxes
        .publish_group(Transaction(10), &[], None, |_| {
            panic!("empty group must not write/sync")
        })
        .unwrap();
    boxes.install_group(Transaction(10), group).unwrap();
    assert_eq!(boxes.counts().unwrap(), counts);

    boxes.expire(10, &mut |_| Ok(())).unwrap();
    assert_eq!(boxes.high_water(), BoxSequence(6));
    assert_eq!(
        boxes.counts().unwrap(),
        (
            body_bytes - a.len() as u64,
            3,
            2,
            proof_bytes + (2 * GROUP_BYTES + 2 * REMOVAL_BYTES) as u64
        )
    );
    for r in &history[..2] {
        let tombstone = fs::read(boxes.reference_path(r.key)).unwrap();
        assert_eq!(tombstone.len(), REMOVAL_BYTES);
        assert_eq!(tombstone[0], VERSION);
        assert!(
            matches!(Record::decode(&tombstone, r.key).unwrap(), Record::Reference(found) if found.removal.is_some())
        );
    }
    let retired = boxes
        .select_retired(&[BoxSequence(5), BoxSequence(6)])
        .unwrap();
    boxes.compact_selected(&retired, &mut |_| Ok(())).unwrap();
    drop(boxes);
    let (boxes, warnings) = open_with_journal(&root, Transaction(10), &[old_hash, exact_hash]);
    assert!(warnings.is_empty());
    assert_eq!(
        boxes.complete_history(),
        Some((BoxSequence(6), history[2..].to_vec()))
    );
}

#[test]
fn cuts_before_each_phase_barrier_leave_no_live_suffix_or_journal_pin() {
    for phase in [GroupPhase::Bodies, GroupPhase::References] {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store(&temp);
        let boxes = reopen(&root, Transaction(1));
        let writes = [
            new(header(BoxRole::Tenant, 1, 10), b"first"),
            new(header(BoxRole::Fork, 2, 20), b"second"),
            new(header(BoxRole::Census, 3, 20), b"third"),
        ];
        let result = boxes.publish_group(Transaction(2), &writes, Some(b"new journal"), |event| {
            if event == GroupCut::BeforeBarrier(phase) {
                return Err(StoreError::io(
                    "injected phase barrier",
                    io::Error::other("cut"),
                ));
            }
            Ok(())
        });
        assert_eq!(result.err().unwrap().operation(), "injected phase barrier");
        assert_eq!(boxes.high_water(), BoxSequence(0));
        assert!(boxes.files().next().is_none());
        drop(boxes);
        let boxes = reopen(&root, Transaction(1));
        assert_eq!(boxes.complete_history(), Some((BoxSequence(0), Vec::new())));
        assert_eq!(boxes.counts().unwrap().1, 0);
        drop(boxes);
        let boxes = reopen(&root, Transaction(3));
        assert_eq!(boxes.complete_history(), Some((BoxSequence(0), Vec::new())));
    }
}

#[test]
fn grouped_integrity_is_checked_before_classifying_future_owner_or_cleaning() {
    let temp = tempfile::tempdir().unwrap();
    let root = private_store(&temp);
    let boxes = reopen(&root, Transaction(7));
    let mut paths = Vec::new();
    let writes = [
        new(header(BoxRole::Tenant, 1, 10), b"first"),
        new(header(BoxRole::Fork, 2, 20), b"second"),
    ];
    let _prepared = boxes
        .publish_group(Transaction(8), &writes, None, |event| {
            if let GroupCut::Replaced(GroupPhase::References, path) = event {
                paths.push(path.to_owned());
            }
            Ok(())
        })
        .unwrap();
    let proof = || Some(OrdinalProof::open(&root).unwrap());
    let candidate = fs::read(&paths[0]).unwrap();
    let retained = fs::read(&paths[1]).unwrap();
    let mut damaged = candidate.clone();
    // The raw owner now looks even further in the future, but it is not valid.
    damaged[ADMISSION_BYTES + 7] = 99;
    fs::write(&paths[0], &damaged).unwrap();
    for tx in [Transaction(7), Transaction(8)] {
        let error = BoxFiles::open_with_image(&root, proof(), [], tx)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Corrupt);
        assert_eq!(error.operation(), "grouped reference integrity");
        assert_eq!(fs::read(&paths[0]).unwrap(), damaged);
        assert_eq!(fs::read(&paths[1]).unwrap(), retained);
    }
    fs::write(&paths[0], candidate).unwrap();
    let error = BoxFiles::open(&root, proof(), []).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::UnsupportedVersion);
    // Required installed journal damage wins before otherwise valid cleanup.
    let missing = box_body_hash(b"required missing journal");
    let error = BoxFiles::open_with_image(&root, proof(), [missing], Transaction(7))
        .err()
        .unwrap();
    assert_eq!(error.operation(), "live journal body missing or corrupt");
    assert!(paths.iter().all(|p| p.exists()));
    // A checked inactive reference does not require its absent body.
    let (shard, name) = boxes.body_location(box_body_hash(b"first"));
    fs::remove_file(shard.join(name)).unwrap();
    drop(boxes);
    let boxes = reopen(&root, Transaction(7));
    assert_eq!(boxes.complete_history(), Some((BoxSequence(0), Vec::new())));
    assert!(paths.iter().all(|p| !p.exists()));
}

#[test]
fn damaged_installed_body_retains_existing_warning_and_ordinal_rules() {
    let temp = tempfile::tempdir().unwrap();
    let root = private_store(&temp);
    let boxes = reopen(&root, Transaction(1));
    let writes = [new(header(BoxRole::Census, 1, 10), b"installed body")];
    let _prepared = boxes
        .publish_group(Transaction(2), &writes, None, |_| Ok(()))
        .unwrap();
    let hash = box_body_hash(b"installed body");
    let (shard, name) = boxes.body_location(hash);
    fs::write(shard.join(name), b"damaged body").unwrap();
    drop(boxes);
    let (boxes, warnings) = open_with_journal(&root, Transaction(2), &[]);
    assert!(matches!(
        warnings.as_slice(),
        [BoxWarning::CorruptRemoved(_)]
    ));
    assert!(boxes.files().next().is_none());
    assert!(boxes.complete_history().is_none());
    assert_eq!(boxes.high_water(), BoxSequence(1));
    assert_eq!(boxes.counts().unwrap().1, 0);
    drop(boxes);
    let boxes = reopen(&root, Transaction(2));
    assert!(boxes.complete_history().is_none());
    assert_eq!(boxes.high_water(), BoxSequence(1));
}

#[test]
fn duplicate_reference_still_verifies_existing_body_before_staging() {
    let temp = tempfile::tempdir().unwrap();
    let root = private_store(&temp);
    let mut boxes = reopen(&root, Transaction(1));
    let bytes = b"held body corrupted after open";
    let hash = box_body_hash(bytes);
    let header = header(BoxRole::Tenant, 1, 10);
    let group = boxes
        .publish_group(Transaction(2), &[new(header, bytes)], None, |_| Ok(()))
        .unwrap();
    boxes.install_group(Transaction(2), group).unwrap();
    let (shard, name) = boxes.body_location(hash);
    fs::write(shard.join(name), b"corrupt").unwrap();
    let duplicate = BoxWrite {
        header,
        body: BoxBody::Existing(hash),
    };
    let prior = boxes.history();
    let error = boxes
        .publish_group(
            Transaction(3),
            &[duplicate, duplicate],
            Some(b"do not stage this journal"),
            |_| panic!("corruption must fail preflight"),
        )
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Corrupt);
    assert_eq!(error.operation(), "body hash");
    assert_eq!(boxes.history(), prior);
    assert_eq!(boxes.high_water(), BoxSequence(1));
}

#[test]
fn interrupted_reference_stage_is_never_promoted() {
    let temp = tempfile::tempdir().unwrap();
    let root = private_store(&temp);
    let boxes = reopen(&root, Transaction(2));
    let header = header(BoxRole::Census, 1, 10);
    let stop = GroupCut::Operation(CutPoint {
        operation: Operation::BoxWrite,
        boundary: Boundary::During,
    });
    let error = boxes
        .publish_group(Transaction(4), &[new(header, b"one")], None, |event| {
            if event == stop {
                return Err(StoreError::io(
                    "reference half write cut",
                    io::Error::other("cut"),
                ));
            }
            Ok(())
        })
        .err()
        .unwrap();
    assert_eq!(error.operation(), "reference half write cut");
    let staged = boxes.bucket(10).join(TEMP);
    assert_eq!(
        fs::metadata(&staged).unwrap().len(),
        (GROUP_BYTES / 2) as u64
    );
    drop(boxes);
    let boxes = reopen(&root, Transaction(2));
    assert!(!staged.exists());
    assert_eq!(boxes.complete_history(), Some((BoxSequence(0), Vec::new())));
    assert_eq!(boxes.counts().unwrap().1, 0);
}
