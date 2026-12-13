use airgraph_store::{
    Boundary, BoxFile, BoxHeader, BoxRole, BoxSequence, CutPoint, DurableBytes, ErrorKind,
    FileStore, OpenMode, Operation,
};
use std::{fs, io, path::Path, process::Command};

const WALL: u64 = 90;
const COUNT: usize = 35;

fn create(path: &Path) -> FileStore {
    FileStore::open(
        path,
        OpenMode::CreateWithOrdinalProof(DurableBytes::new(1, vec![])),
    )
    .unwrap()
}

fn header(id: u8, expires: u64) -> BoxHeader {
    BoxHeader {
        role: BoxRole::Tenant,
        protocol_id: [id; 32],
        shelf: [2; 34],
        placement: [3; 34],
        expires,
        conversation: None,
        ring: [0; 9],
        own_commit: None,
    }
}

fn seed(store: &mut FileStore) -> Vec<BoxFile> {
    (0..COUNT)
        .map(|i| {
            store
                .write_box(header(i as u8, WALL - (i % 2) as u64), &[i as u8])
                .unwrap()
        })
        .collect()
}

fn markers(path: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(path.join("boxes/refs/expiry"))
        .unwrap()
        .map(|d| d.unwrap().path())
        .collect()
}

fn drain(store: &mut FileStore) {
    for _ in 0..COUNT + 1 {
        if !store.has_cleanup() {
            return;
        }
        store.service_cleanup().unwrap();
    }
    panic!("expiry work did not complete");
}

#[test]
fn expiry_new_admission_after_rollback_survives_an_older_wave_and_crash() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let mut store = create(&path);
    let mut admitted = seed(&mut store);
    store.decide_box_expiry(WALL).unwrap();
    assert_eq!(markers(&path).len(), 1);
    assert_eq!(fs::metadata(&markers(&path)[0]).unwrap().len(), 96);
    assert!(store.box_files().unwrap().next().is_none());
    admitted.sort_unstable_by_key(|file| file.key);
    let (high_water, history) = store.complete_box_reference_history().unwrap().unwrap();
    assert_eq!(high_water, BoxSequence(2 * COUNT as u64));
    for (i, file) in admitted.iter().enumerate() {
        let retired = history.iter().find(|row| row.key == file.key).unwrap();
        assert_eq!(
            retired.removal,
            Some(BoxSequence(COUNT as u64 + i as u64 + 1))
        );
        assert!(store.read_box(file.key).is_err());
    }
    // A new holding of the exact same bytes is a new ordinal, even though
    // wall time has fallen behind the watermark and its header remains due at T.
    store.decide_box_expiry(WALL - 2).unwrap();
    let new = store.write_box(header(0, WALL), &[0]).unwrap();
    assert_eq!(new.admission, BoxSequence(high_water.0 + 1));
    assert_ne!(
        new.key,
        admitted
            .iter()
            .find(|file| file.header.protocol_id == [0; 32])
            .unwrap()
            .key
    );
    store.service_cleanup().unwrap();
    assert!(store.has_expiry_cleanup());
    let baseline = store.complete_box_reference_history().unwrap();
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.complete_box_reference_history().unwrap(), baseline);
    store.decide_box_expiry(WALL - 2).unwrap();
    assert_eq!(store.box_files().unwrap().collect::<Vec<_>>(), [new]);
    assert_eq!(store.read_box(new.key).unwrap(), [0]);
    // A second active wave, at a distinct fence, cannot renumber the first.
    store.decide_box_expiry(WALL).unwrap();
    assert_eq!(markers(&path).len(), 2);
    let both = store.complete_box_reference_history().unwrap();
    assert_eq!(both.as_ref().unwrap().0, BoxSequence(high_water.0 + 2));
    drop(store);
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.complete_box_reference_history().unwrap(), both);
    drain(&mut store);
    assert!(markers(&path).is_empty());
    assert_eq!(store.complete_box_reference_history().unwrap(), both);
    drop(store);
    let store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_eq!(store.complete_box_reference_history().unwrap(), both);
}

fn at_cut(path: &Path, cut: Boundary, exit: bool) {
    let mut store = FileStore::open_with_faults(
        path,
        OpenMode::Existing,
        Box::new(move |point: CutPoint| {
            if point
                == (CutPoint {
                    operation: Operation::ExpiryMaterialize,
                    boundary: cut,
                })
            {
                if exit {
                    std::process::exit(86);
                }
                return Err(io::Error::other("materialization cut"));
            }
            Ok(())
        }),
    )
    .unwrap();
    assert_eq!(store.service_cleanup().unwrap_err().kind(), ErrorKind::Io);
    assert_eq!(
        store.service_cleanup().unwrap_err().kind(),
        ErrorKind::Poisoned
    );
}

#[test]
fn expiry_cut_child() {
    let Ok(path) = std::env::var("AIRGRAPH_EXPIRY_CUT_PATH") else {
        return;
    };
    let cut = match std::env::var("AIRGRAPH_EXPIRY_CUT").unwrap().as_str() {
        "before" => Boundary::Before,
        "during" => Boundary::During,
        "after" => Boundary::After,
        _ => panic!("unknown materialization cut"),
    };
    at_cut(Path::new(&path), cut, true);
    panic!("missing materialization cut");
}

#[test]
fn expiry_materialization_faults_and_process_exits_never_revive_a_box() {
    for (label, cut) in [
        ("before", Boundary::Before),
        ("during", Boundary::During),
        ("after", Boundary::After),
    ] {
        for exit in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("store");
            let mut store = create(&path);
            seed(&mut store);
            store.decide_box_expiry(WALL).unwrap();
            let exact = store.complete_box_reference_history().unwrap();
            drop(store);
            if exit {
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "expiry_cut_child"])
                    .env("AIRGRAPH_EXPIRY_CUT_PATH", &path)
                    .env("AIRGRAPH_EXPIRY_CUT", label)
                    .status()
                    .unwrap();
                assert_eq!(status.code(), Some(86));
            } else {
                at_cut(&path, cut, false);
            }
            let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
            store.decide_box_expiry(WALL - 2).unwrap();
            assert!(store.box_files().unwrap().next().is_none());
            assert_eq!(store.complete_box_reference_history().unwrap(), exact);
            drain(&mut store);
            assert!(markers(&path).is_empty());
            assert_eq!(store.complete_box_reference_history().unwrap(), exact);
        }
    }
}

#[test]
fn expiry_corrupt_authority_fails_closed_before_body_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let mut store = create(&path);
    seed(&mut store);
    store.decide_box_expiry(WALL).unwrap();
    drop(store);
    let record = &markers(&path)[0];
    let mut bytes = fs::read(record).unwrap();
    bytes[32] ^= 1;
    fs::write(record, &bytes).unwrap();
    assert_eq!(
        FileStore::open(&path, OpenMode::Existing)
            .err()
            .unwrap()
            .kind(),
        ErrorKind::Corrupt
    );
    assert_eq!(fs::read(record).unwrap(), bytes);
    assert_eq!(
        fs::read_dir(path.join("boxes/bodies"))
            .unwrap()
            .flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap())
            .count(),
        COUNT
    );
}
