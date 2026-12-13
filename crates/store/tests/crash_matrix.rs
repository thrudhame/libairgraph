//! Named error/process-exit cutpoints against actual files. These tests are
//! authored here, explicitly unrun in the code-first pass. They prove process
//! crash behavior, not power interruption or physical SSD/snapshot erasure.

use airgraph_store::{
    ArchiveCheckpoint, BOX_FILE_HEADER_BYTES, Boundary, BoxBody, BoxFile, BoxHeader, BoxReference,
    BoxRole, BoxSequence, BoxWrite, CutPoint, DurableBytes, ErrorKind, FactChange, FactUpdate,
    FileStore, OpenMode, Operation, Position, Reservation, StoreError, StoreLimits, StoreUsage,
    Transaction, box_body_hash,
};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const EXIT_AT_CUT: i32 = 86;

mod support;
const BASE_EXACT: &[u8] = b"base-exact-box";
const NEW_EXACT: &[u8] = b"new-exact-box:nonce-must-not-change";
const OLD_SECRET: &[u8] = b"expired-private-key-test-only";
const OLD_STATE: &[u8] = b"tip:expired-private-key-test-only";
const NEW_STATE: &[u8] = b"tip:new-dependent-state";
const ERASED_STATE: &[u8] = b"tip:no-expired-keys";
const PROCESSING_EXACT: &[u8] = b"exact ciphertext awaiting processing";
const PROCESSING_COMPLETE: &[u8] = b"processing complete without a body dependency";
const GROUP_STATE: &[u8] = b"author high-water: reserved";
const GROUP_FACT: &[u8] = b"author fact";
const GROUP_REPLACE: &str = "group_replace";
const GROUP_COMMIT_EXACT: &str = "group_commit_exact";
const EVICT_ADMIT: &str = "evict_admit";
const EVICT_COMMIT: &str = "evict_commit";
const EVICT_OLD: &[u8] = b"old droppable holding";
const EVICT_PIN: &[u8] = b"exact body shared by serving and processing references";
const EVICT_NEW: &[u8] = b"new replacement holding";
const GROUP_LATER_STATE: &[u8] = b"tip:later ordinary checkpoint";
const GROUP_DIGEST: [u8; 32] = [42; 32];
// A grouped live record replaces the standalone expiry witness and order tag
// with an 8-byte owner transaction and a 32-byte checksum.
const GROUP_REF_BYTES: usize = BOX_FILE_HEADER_BYTES - (8 + 16) + 8 + 32;
const GROUP_EARLY_EXPIRY: u64 = 3_700;
const GROUP_MIDDLE_EXPIRY: u64 = 7_350;
const GROUP_LATE_EXPIRY: u64 = 11_000;
const GROUP_SEED_EXPIRY: u64 = 14_700;

fn processing_header() -> BoxHeader {
    BoxHeader {
        own_commit: None,
        role: BoxRole::Processing,
        protocol_id: [1; 32],
        shelf: [2; 34],
        placement: [3; 34],
        expires: 100,
        conversation: None,
        ring: [0; 9],
    }
}

fn bytes(value: &[u8]) -> DurableBytes {
    DurableBytes::new(1, value.to_vec())
}

fn limits() -> StoreLimits {
    StoreLimits {
        max_state_bytes: 4096,
    }
}

fn point(operation: Operation, boundary: Boundary) -> CutPoint {
    CutPoint {
        operation,
        boundary,
    }
}

fn mutation_points() -> Vec<CutPoint> {
    let mut points = Vec::new();
    for operation in [
        Operation::Write,
        Operation::FileSync,
        Operation::Replace,
        Operation::ParentSync,
        Operation::Ack,
    ] {
        points.push(point(operation, Boundary::Before));
        if operation == Operation::Write {
            points.push(point(operation, Boundary::During));
        }
        points.push(point(operation, Boundary::After));
    }
    points
}

fn action_points(action: &str) -> Vec<CutPoint> {
    if action == "publish" {
        return vec![
            point(Operation::Publish, Boundary::Before),
            point(Operation::Publish, Boundary::After),
        ];
    }
    let mut points = mutation_points();
    if matches!(action, "commit" | "group_intent_commit") {
        points.splice(
            0..0,
            [Boundary::Before, Boundary::During, Boundary::After]
                .map(|boundary| point(Operation::JournalBody, boundary)),
        );
    }
    if action == "group_intent" {
        points.splice(
            0..0,
            [Boundary::Before, Boundary::During, Boundary::After]
                .map(|boundary| point(Operation::FactGroup, boundary)),
        );
    }
    let special = match action {
        "marker" => Some(Operation::ProcessMarker),
        "erase" => Some(Operation::Erase),
        _ => None,
    };
    if let Some(operation) = special {
        points.push(point(operation, Boundary::Before));
        points.push(point(operation, Boundary::After));
    }
    points
}

fn seed(root: &Path) -> Transaction {
    let mut store = FileStore::open_exclusive(
        root.join("store"),
        OpenMode::Create(bytes(OLD_STATE)),
        limits(),
    )
    .unwrap();
    let reservation = store.reserve_intent(bytes(b"base-digest")).unwrap();
    store
        .commit_exact(reservation, bytes(BASE_EXACT), bytes(OLD_STATE))
        .unwrap()
        .transaction
}

fn run_child(root: &Path, action: &str, cut: CutPoint) {
    run_child_at(root, action, cut, 1);
}

fn run_child_at(root: &Path, action: &str, cut: CutPoint, occurrence: usize) {
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child", "--nocapture"])
        .env("AIRGRAPH_STORE_TEST_ROOT", root)
        .env("AIRGRAPH_STORE_TEST_ACTION", action)
        .env("AIRGRAPH_STORE_TEST_CUT", format!("{cut:?}"))
        .env("AIRGRAPH_STORE_TEST_OCCURRENCE", occurrence.to_string())
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(EXIT_AT_CUT),
        "missing crash {action} {cut:?} #{occurrence}: {}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
    let marker = format!("exit:{cut:?} #{occurrence}");
    assert_trace_marker(&String::from_utf8_lossy(&result.stdout), &marker);
    assert_trace_marker(&fs::read_to_string(root.join("trace")).unwrap(), &marker);
}

fn assert_trace_marker(trace: &str, marker: &str) {
    assert_eq!(
        trace
            .lines()
            .filter(|line| line.starts_with("exit:") || line.starts_with("error:"))
            .collect::<Vec<_>>(),
        [marker],
    );
    assert!(!trace.contains("returned-success"));
}

fn append_trace(root: &Path, text: &str) {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("trace"))
        .unwrap();
    writeln!(file, "{text}").unwrap();
    file.sync_all().unwrap();
}

fn reserve_group(store: &mut FileStore) -> Result<Reservation, StoreError> {
    store.reserve_intent_with_state_and_facts(
        bytes(b"do-not-resume-construction"),
        bytes(GROUP_STATE),
        FactUpdate::Delta(&[FactChange {
            key: GROUP_FACT,
            value: Some(b"new fact value"),
        }]),
    )
}

fn perform(
    store: &mut FileStore,
    action: &str,
    arm: &AtomicBool,
    root: &Path,
) -> Result<(), StoreError> {
    // For commit, sign only after a successful durable reservation. The label is
    // a test-side ordering observation, not a replacement crypto implementation.
    let reservation = if matches!(
        action,
        "commit" | "group_intent_commit" | GROUP_COMMIT_EXACT | EVICT_COMMIT
    ) {
        let reservation = match action {
            "group_intent_commit" => reserve_group(store)?,
            _ => store.reserve_intent(bytes(b"fresh-instance-content-digest"))?,
        };
        append_trace(
            root,
            &format!(
                "reserved:{}:{}",
                reservation.transaction.0, reservation.position.0
            ),
        );
        append_trace(root, "sign-authorized-after-reservation");
        Some(reservation)
    } else {
        None
    };
    arm.store(true, Ordering::SeqCst);
    match action {
        "reserve" | "group_intent" => {
            let reserved = if action == "reserve" {
                store.reserve_intent(bytes(b"do-not-resume-construction"))?
            } else {
                reserve_group(store)?
            };
            append_trace(
                root,
                &format!(
                    "reserved:{}:{}",
                    reserved.transaction.0, reserved.position.0
                ),
            );
        }
        "commit" | "group_intent_commit" => {
            store.commit_exact(reservation.unwrap(), bytes(NEW_EXACT), bytes(NEW_STATE))?;
        }
        "replace" => {
            store.replace_durable(bytes(NEW_STATE))?;
        }
        "marker" => {
            store.write_process_marker(41, bytes(NEW_STATE))?;
        }
        "erase" => {
            store.erase_expired(bytes(ERASED_STATE), &[])?;
        }
        "publish" => {
            let transaction = store.recover_current()?.outbox[0].transaction;
            assert_eq!(store.placement_bytes(transaction)?.as_slice(), BASE_EXACT);
            append_trace(root, "exposed-exact-bytes");
        }
        "processing-admit" => {
            let file = store.write_box(processing_header(), PROCESSING_EXACT)?;
            store.replace_durable(bytes(&file.body))?;
        }
        "processing-complete" => {
            // The image no longer claims a body dependency. Only after its
            // durable write may the caller retire the Processing reference.
            store.replace_durable(bytes(PROCESSING_COMPLETE))?;
            store.prune_processing_references(&BTreeSet::new())?;
        }
        GROUP_REPLACE | GROUP_COMMIT_EXACT => publish_archive_group(store, reservation)?,
        EVICT_ADMIT | EVICT_COMMIT => {
            let key = store
                .box_files()?
                .find(|r| r.body == box_body_hash(EVICT_OLD))
                .unwrap()
                .key;
            let writes = [BoxWrite {
                header: archive_header(BoxRole::Tenant, 8, 300),
                body: BoxBody::New(EVICT_NEW),
            }];
            let checkpoint = ArchiveCheckpoint {
                state: bytes(NEW_STATE),
                facts: FactUpdate::Unchanged,
                writes: if reservation.is_some() { &[] } else { &writes },
                removals: &[key],
            };
            if let Some(reservation) = reservation {
                assert_eq!(
                    store.read_box(key)?,
                    EVICT_OLD,
                    "intent must leave the old custody live"
                );
                store.commit_exact_checkpoint(
                    reservation,
                    bytes(NEW_EXACT),
                    GROUP_DIGEST,
                    checkpoint,
                )?;
            } else {
                store.replace_checkpoint(checkpoint)?;
            }
            store.service_cleanup()?;
        }
        _ => panic!("unknown action"),
    }
    append_trace(root, "returned-success");
    Ok(())
}

fn archive_header(role: BoxRole, id: u8, expires: u64) -> BoxHeader {
    BoxHeader {
        own_commit: None,
        role,
        protocol_id: [id; 32],
        expires,
        ..processing_header()
    }
}

fn archive_group() -> [(BoxHeader, &'static [u8]); 4] {
    static EXACT: OnceLock<[Vec<u8>; 3]> = OnceLock::new();
    let exact = EXACT.get_or_init(|| {
        // Fix the shard topology independently of the literal hashes of the
        // old/new journal bodies: two new files in one shard, one in another.
        let mut shards = (0..=u8::MAX)
            .filter(|p| *p != box_body_hash(BASE_EXACT)[0] && *p != box_body_hash(NEW_EXACT)[0]);
        let shared = shards.next().unwrap();
        let separate = shards.next().unwrap();
        [
            group_body_in_shard(shared, 1),
            group_body_in_shard(shared, 2),
            group_body_in_shard(separate, 3),
        ]
    });
    [
        (
            archive_header(BoxRole::Tenant, 1, GROUP_LATE_EXPIRY),
            &exact[0],
        ),
        (
            archive_header(BoxRole::Processing, 2, GROUP_EARLY_EXPIRY),
            &exact[1],
        ),
        (
            archive_header(BoxRole::Fork, 3, GROUP_EARLY_EXPIRY),
            &exact[2],
        ),
        (
            archive_header(BoxRole::Census, 4, GROUP_MIDDLE_EXPIRY),
            BASE_EXACT,
        ),
    ]
}

fn group_body_in_shard(shard: u8, id: u8) -> Vec<u8> {
    let mut body = [b"archive exact bytes:".as_slice(), &[id, 0, 0]].concat();
    let end = body.len();
    for suffix in 0..=u16::MAX {
        body[end - 2..].copy_from_slice(&suffix.to_be_bytes());
        if box_body_hash(&body)[0] == shard {
            return body;
        }
    }
    panic!("no fixture body in shard {shard}");
}

fn publish_archive_group(
    store: &mut FileStore,
    reservation: Option<Reservation>,
) -> Result<(), StoreError> {
    let [a, b, c, reused] = archive_group();
    let new = |(header, exact)| BoxWrite {
        header,
        body: BoxBody::New(exact),
    };
    let writes = [
        new(a),
        new(b),
        new(b),
        new(c),
        BoxWrite {
            header: reused.0,
            body: BoxBody::Existing(box_body_hash(reused.1)),
        },
    ];
    let checkpoint = ArchiveCheckpoint {
        state: bytes(NEW_STATE),
        facts: FactUpdate::Unchanged,
        writes: &writes,
        removals: &[],
    };
    if let Some(reservation) = reservation {
        store.commit_exact_checkpoint(reservation, bytes(NEW_EXACT), GROUP_DIGEST, checkpoint)?;
    } else {
        store.replace_checkpoint(checkpoint)?;
    }
    Ok(())
}

struct GroupSeed {
    transaction: Transaction,
    prior: BoxFile,
    usage: StoreUsage,
}

fn seed_archive_group(root: &Path) -> GroupSeed {
    let mut store = FileStore::open(
        root.join("store"),
        OpenMode::CreateWithOrdinalProof(bytes(OLD_STATE)),
    )
    .unwrap();
    let reservation = store
        .reserve_intent(bytes(b"old group fixture digest"))
        .unwrap();
    let transaction = store
        .commit_exact(reservation, bytes(BASE_EXACT), bytes(OLD_STATE))
        .unwrap()
        .transaction;
    let prior = store
        .write_box(
            archive_header(BoxRole::Own, 5, GROUP_SEED_EXPIRY),
            BASE_EXACT,
        )
        .unwrap();
    assert_eq!(prior.admission, BoxSequence(1));
    GroupSeed {
        transaction,
        prior,
        usage: store.usage().unwrap(),
    }
}

fn assert_group_view(
    store: &FileStore,
    prior: BoxFile,
    group: &[(BoxHeader, &[u8])],
) -> Vec<BoxFile> {
    let mut live: Vec<_> = store.box_files().unwrap().collect();
    live.sort_by_key(|file| file.admission);
    assert_eq!(live.len(), 1 + group.len());
    assert_eq!(live[0], prior);
    assert_eq!(store.read_box(prior.key).unwrap(), BASE_EXACT);
    for (index, (file, &(header, exact))) in live.iter().skip(1).zip(group).enumerate() {
        assert_eq!(file.admission, BoxSequence(index as u64 + 2));
        assert_eq!(file.header, header);
        assert_eq!(file.key.expires, header.expires);
        assert_eq!(file.body, box_body_hash(exact));
        assert_eq!(file.file_bytes, (GROUP_REF_BYTES + exact.len()) as u64);
        assert_eq!(store.read_box(file.key).unwrap(), exact);
    }
    let history: Vec<_> = live.iter().copied().map(BoxReference::from).collect();
    let high_water = live.last().unwrap().admission;
    assert_eq!(store.box_reference_high_water().unwrap(), high_water);
    assert_eq!(store.box_reference_history().unwrap(), history);
    assert_eq!(
        store.complete_box_reference_history().unwrap(),
        Some((high_water, history)),
    );
    live
}

fn assert_group_journal(
    store: &FileStore,
    seed: &GroupSeed,
    state: &[u8],
    transaction: Transaction,
    reservation: Option<Reservation>,
    committed: bool,
) {
    let recovered = store.recover_current().unwrap();
    assert_eq!(recovered.state, bytes(state));
    assert_eq!(recovered.transaction_high_water, transaction);
    assert_eq!(
        recovered.position_high_water,
        Position(if reservation.is_some() { 2 } else { 1 })
    );
    assert_eq!(recovered.outbox.len(), if committed { 2 } else { 1 });
    assert_eq!(recovered.outbox[0].transaction, seed.transaction);
    assert_eq!(recovered.outbox[0].exact.as_slice(), BASE_EXACT);
    if committed {
        let entry = &recovered.outbox[1];
        let reservation = reservation.unwrap();
        assert_eq!(entry.reservation, reservation);
        assert_eq!(
            entry.transaction,
            Transaction(reservation.transaction.0 + 1)
        );
        assert_eq!(entry.exact.as_slice(), NEW_EXACT);
        let metadata = store.recover_metadata().unwrap();
        assert_eq!(metadata.outbox[1].digest, GROUP_DIGEST);
        assert_eq!(metadata.outbox[1].body, box_body_hash(NEW_EXACT));
    }
}

fn assert_group_expiry(store: &mut FileStore, live: &[BoxFile]) -> Vec<BoxReference> {
    let mut history: Vec<_> = live.iter().copied().map(BoxReference::from).collect();
    let mut removal = live.last().unwrap().admission.0;
    for expiry in [
        GROUP_EARLY_EXPIRY - 1,
        GROUP_EARLY_EXPIRY,
        GROUP_MIDDLE_EXPIRY,
        GROUP_LATE_EXPIRY,
    ] {
        // Ordinary expiry walks the exact key order, not the order in which
        // the caller supplied the group.
        let mut due: Vec<_> = history
            .iter_mut()
            .filter(|r| r.removal.is_none() && r.key.expires <= expiry)
            .collect();
        due.sort_by_key(|r| r.key);
        assert!(store.recover_boxes(expiry).unwrap().is_empty());
        for record in due {
            removal += 1;
            record.removal = Some(BoxSequence(removal));
            assert!(store.read_box(record.key).is_err());
            if record.body != live[0].body {
                assert!(store.read_box_body(record.body).is_err());
            }
        }
        assert_eq!(
            store
                .box_files()
                .unwrap()
                .map(|file| file.key)
                .collect::<BTreeSet<_>>(),
            live.iter()
                .filter(|f| f.key.expires > expiry)
                .map(|f| f.key)
                .collect(),
        );
        assert_eq!(store.read_box(live[0].key).unwrap(), BASE_EXACT);
        assert_eq!(
            store.complete_box_reference_history().unwrap(),
            Some((BoxSequence(removal), history.clone())),
        );
    }
    history
}

fn group_body_path(path: &Path, exact: &[u8]) -> PathBuf {
    let digest = box_body_hash(exact)
        .map(|byte| format!("{byte:02x}"))
        .concat();
    path.join("boxes/bodies").join(&digest[..2]).join(&digest)
}

fn assert_group_disk(path: &Path, exact_bodies: &[&[u8]], usage: StoreUsage) {
    assert!(!path.join("current.next").exists());
    let mut actual = support::files(&path.join("boxes/bodies"));
    let mut expected = Vec::new();
    for exact in exact_bodies {
        let body = group_body_path(path, exact);
        assert_eq!(fs::read(&body).unwrap(), *exact);
        expected.push(body);
    }
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
    assert_eq!(usage.body_count, exact_bodies.len() as u64);
    assert_eq!(
        usage.body_bytes,
        exact_bodies.iter().map(|bytes| bytes.len() as u64).sum()
    );
    let current = fs::read(path.join("current.agstore")).unwrap();
    for exact in exact_bodies {
        assert!(!current.windows(exact.len()).any(|part| part == *exact));
    }
    assert_eq!(
        usage.image_bytes + usage.journal_bytes,
        current.len() as u64
    );
    let mut archive_bytes = 0;
    for file in support::files(&path.join("boxes")) {
        assert_ne!(file.file_name().unwrap(), "box.next");
        archive_bytes += fs::metadata(file).unwrap().len();
    }
    assert_eq!(usage.total_bytes, current.len() as u64 + archive_bytes);
}

fn assert_group_recovery(root: &Path, action: &str, cut: CutPoint, seed: &GroupSeed) {
    let path = root.join("store");
    let installed = reached_replace(action, cut);
    let exact = action == GROUP_COMMIT_EXACT;
    let reservation = exact.then_some(Reservation {
        transaction: Transaction(seed.transaction.0 + 1),
        position: Position(2),
    });
    if let Some(reservation) = reservation {
        let trace = fs::read_to_string(root.join("trace")).unwrap();
        assert!(trace.lines().any(|line| line
            == format!(
                "reserved:{}:{}",
                reservation.transaction.0, reservation.position.0
            )));
    }
    // With old exact authority, reopening installs the cancellation at the
    // same next transaction the abandoned grouped image would have used.
    let transaction =
        Transaction(seed.transaction.0 + if exact { 2 } else { u64::from(installed) });
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_group_journal(
        &store,
        seed,
        if installed { NEW_STATE } else { OLD_STATE },
        transaction,
        reservation,
        installed && exact,
    );
    if let Some(reservation) = reservation {
        assert_eq!(
            store
                .commit_exact(reservation, bytes(NEW_EXACT), bytes(NEW_STATE))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidOperation,
        );
    }
    assert!(store.recover_boxes(0).unwrap().is_empty());
    let group = archive_group();
    let live = assert_group_view(&store, seed.prior, if installed { &group } else { &[] });
    let usage = store.usage().unwrap();
    assert_eq!(usage.reference_count, live.len() as u64);
    if !installed {
        assert_eq!(usage, seed.usage);
    }
    if !exact || !installed {
        assert_eq!(usage.journal_bytes, seed.usage.journal_bytes);
    } else {
        assert!(usage.journal_bytes > seed.usage.journal_bytes);
    }
    let mut exact_bodies = vec![BASE_EXACT];
    if installed {
        exact_bodies.extend(group[..3].iter().map(|&(_, bytes)| bytes));
        if exact {
            exact_bodies.push(NEW_EXACT);
        }
    }
    drop(store);
    assert_group_disk(&path, &exact_bodies, usage);
    assert_eq!(support::files(&path.join("boxes/refs")).len(), live.len());

    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    let history = if installed {
        assert_group_expiry(&mut store, &live)
    } else {
        assert_group_view(&store, seed.prior, &[]);
        vec![seed.prior.into()]
    };
    let later = store
        .replace_durable(bytes(GROUP_LATER_STATE))
        .unwrap()
        .transaction;
    assert_eq!(later, Transaction(transaction.0 + 1));
    drop(store);

    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    assert_group_journal(
        &store,
        seed,
        GROUP_LATER_STATE,
        later,
        reservation,
        installed && exact,
    );
    assert_eq!(store.box_files().unwrap().collect::<Vec<_>>(), [seed.prior]);
    let high_water = BoxSequence(if installed { 9 } else { 1 });
    assert_eq!(
        store.complete_box_reference_history().unwrap(),
        Some((high_water, history))
    );
    assert!(store.recover_boxes(0).unwrap().is_empty());
    if exact {
        let next = store
            .reserve_intent(bytes(b"fresh position after group cut"))
            .unwrap();
        assert_eq!(next.position, Position(3));
        assert_eq!(next.transaction, Transaction(later.0 + 1));
        store.cancel_reserved(next).unwrap();
    }
    let final_usage = store.usage().unwrap();
    assert_eq!(final_usage.reference_count, 1);
    drop(store);
    let final_bodies: &[&[u8]] = if installed && exact {
        &[BASE_EXACT, NEW_EXACT]
    } else {
        &[BASE_EXACT]
    };
    assert_group_disk(&path, final_bodies, final_usage);
}

fn group_error_at(root: &Path, action: &str, selected: CutPoint, occurrence: usize) {
    let armed = Arc::new(AtomicBool::new(false));
    let arm = armed.clone();
    let trace = root.to_owned();
    let mut seen = 0;
    let mut store = FileStore::open_with_faults(
        root.join("store"),
        OpenMode::Existing,
        Box::new(move |p| {
            if arm.load(Ordering::SeqCst) && p == selected {
                seen += 1;
                if seen == occurrence {
                    append_trace(&trace, &format!("error:{p:?} #{seen}"));
                    return Err(io::Error::other("injected grouped failure"));
                }
            }
            Ok(())
        }),
    )
    .unwrap();
    assert_eq!(
        perform(&mut store, action, &armed, root)
            .unwrap_err()
            .kind(),
        ErrorKind::Io
    );
    assert_eq!(
        store.recover_current().unwrap_err().kind(),
        ErrorKind::Poisoned
    );
    assert_eq!(
        store
            .replace_durable(bytes(b"must-not-retry-group"))
            .unwrap_err()
            .kind(),
        ErrorKind::Poisoned,
    );
    drop(store);
    assert_trace_marker(
        &fs::read_to_string(root.join("trace")).unwrap(),
        &format!("error:{selected:?} #{occurrence}"),
    );
}

fn assert_group_cut_disk(root: &Path, action: &str, cut: CutPoint, occurrence: usize) {
    let path = root.join("store");
    let image_stage = path.join("current.next");
    let group = archive_group();
    match (cut.operation, cut.boundary) {
        (Operation::BoxBody, Boundary::During) | (Operation::JournalBody, Boundary::During) => {
            let exact = if cut.operation == Operation::JournalBody {
                NEW_EXACT
            } else {
                group[occurrence - 1].1
            };
            let final_path = group_body_path(&path, exact);
            assert!(!final_path.exists());
            assert_eq!(
                fs::read(final_path.with_file_name("box.next")).unwrap(),
                &exact[..exact.len() / 2],
            );
            assert_eq!(support::files(&path.join("boxes/refs")).len(), 1);
        }
        (Operation::BoxWrite, Boundary::During) => {
            let files = support::files(&path.join("boxes/refs"));
            // At the third partial ref, two new ref renames have already
            // happened, independently of a barrier or image publication.
            assert_eq!(files.len(), occurrence + 1);
            let stage = path
                .join("boxes/refs")
                .join((group[occurrence - 1].0.expires / 3_600).to_string())
                .join("box.next");
            assert_eq!(files.iter().find(|p| p.ends_with("box.next")), Some(&stage));
            assert_eq!(
                fs::metadata(stage).unwrap().len(),
                (GROUP_REF_BYTES / 2) as u64,
            );
            let bodies = support::files(&path.join("boxes/bodies"));
            assert_eq!(bodies.len(), 4 + usize::from(action == GROUP_COMMIT_EXACT));
            assert!(bodies.iter().all(|file| !file.ends_with("box.next")));
        }
        (Operation::BoxBodyReplace, Boundary::After) => {
            let bodies = support::files(&path.join("boxes/bodies"));
            assert_eq!(bodies.len(), 1 + occurrence);
            assert!(bodies.iter().all(|file| !file.ends_with("box.next")));
            assert_eq!(support::files(&path.join("boxes/refs")).len(), 1);
        }
        (Operation::BoxReferenceReplace, Boundary::After) => {
            let refs = support::files(&path.join("boxes/refs"));
            assert_eq!(refs.len(), 1 + occurrence);
            assert!(refs.iter().all(|file| !file.ends_with("box.next")));
        }
        (Operation::Write, Boundary::During) => {
            assert!(fs::metadata(image_stage).unwrap().len() > 0)
        }
        (Operation::Replace, Boundary::Before) => {
            assert!(image_stage.exists());
            assert_eq!(support::files(&path.join("boxes/refs")).len(), 5);
        }
        (Operation::Replace, Boundary::After) => assert!(!image_stage.exists()),
        _ => (),
    }
}

fn group_action_points(action: &str) -> Vec<CutPoint> {
    use Boundary::{After, Before, During};
    use Operation::{
        BoxBody, BoxBodyBarrier, BoxBodyReplace, BoxReferenceBarrier, BoxReferenceReplace,
        BoxWrite, JournalBody,
    };

    let exact = action == GROUP_COMMIT_EXACT;
    let mut points = vec![point(BoxWrite, Before); 4];
    if exact {
        points.extend([
            point(JournalBody, Before),
            point(JournalBody, During),
            point(BoxBodyReplace, After),
        ]);
    }
    for _ in 0..3 {
        points.extend([point(BoxBody, During), point(BoxBodyReplace, After)]);
    }
    // Unix: two new body shards plus their parent, three new hourly buckets
    // plus their parent. Exact commit touches one further body shard. On
    // Windows these counts are coincidentally the same (one flush per file).
    points.push(point(BoxBodyBarrier, Before));
    points.extend(std::iter::repeat_n(
        point(BoxBodyBarrier, During),
        3 + usize::from(exact),
    ));
    points.push(point(BoxBodyBarrier, After));
    if exact {
        points.push(point(JournalBody, After));
    }
    points.extend([point(BoxBody, After); 4]);
    for _ in 0..4 {
        points.extend([point(BoxWrite, During), point(BoxReferenceReplace, After)]);
    }
    points.push(point(BoxReferenceBarrier, Before));
    points.extend([point(BoxReferenceBarrier, During); 4]);
    points.push(point(BoxReferenceBarrier, After));
    points.extend([point(BoxWrite, After); 4]);
    points.extend(mutation_points());
    assert_eq!(points.len(), if exact { 53 } else { 48 });
    points
}

fn group_cut_matrix(action: &str, terminate: bool) {
    let points = group_action_points(action);
    for (index, &cut) in points.iter().enumerate() {
        let occurrence = points[..=index].iter().filter(|&&p| p == cut).count();
        let temp = tempfile::tempdir().unwrap();
        let seed = seed_archive_group(temp.path());
        eprintln!("{action} {cut:?} #{occurrence}, process-exit={terminate}");
        if terminate {
            run_child_at(temp.path(), action, cut, occurrence);
        } else {
            group_error_at(temp.path(), action, cut, occurrence);
        }
        assert_group_cut_disk(temp.path(), action, cut, occurrence);
        assert_group_recovery(temp.path(), action, cut, &seed);
    }
}

#[test]
fn group_commit_process_exit_matrix() {
    for action in [GROUP_REPLACE, GROUP_COMMIT_EXACT] {
        group_cut_matrix(action, true);
    }
}

#[test]
fn group_commit_io_error_matrix() {
    for action in [GROUP_REPLACE, GROUP_COMMIT_EXACT] {
        group_cut_matrix(action, false);
    }
}

fn assert_eviction_recovered(root: &Path, exact: bool, installed: bool, before: StoreUsage) {
    let mut store = FileStore::open(root.join("store"), OpenMode::Existing).unwrap();
    let content = if exact { NEW_EXACT } else { EVICT_NEW };
    let metadata = store.recover_current().unwrap();
    assert_eq!(
        metadata.state.as_slice(),
        if installed { NEW_STATE } else { OLD_STATE }
    );
    assert_eq!(metadata.outbox.len(), usize::from(exact && installed));
    if exact && installed {
        assert_eq!(metadata.outbox[0].exact.as_slice(), NEW_EXACT);
    }
    let (high, history) = store.complete_box_reference_history().unwrap().unwrap();
    assert_eq!(
        high,
        BoxSequence(if !installed {
            3
        } else if exact {
            4
        } else {
            5
        })
    );
    let old = history
        .iter()
        .find(|entry| entry.body == box_body_hash(EVICT_OLD))
        .unwrap();
    assert_eq!(old.removal, installed.then_some(BoxSequence(4)));
    assert_eq!(store.read_box(old.key).is_ok(), !installed);
    let live = store.box_files().unwrap().collect::<Vec<_>>();
    assert_eq!(
        live.iter()
            .filter(|file| file.body == box_body_hash(EVICT_PIN))
            .count(),
        2
    );
    assert_eq!(
        store.read_box_body(box_body_hash(EVICT_PIN)).unwrap(),
        EVICT_PIN
    );
    assert_eq!(
        store.read_box_body(box_body_hash(content)).is_ok(),
        installed
    );
    let expected = [EVICT_PIN, if installed { content } else { EVICT_OLD }];
    let after = store.usage().unwrap();
    assert_group_disk(&root.join("store"), &expected, after);
    assert_eq!(
        after.body_bytes,
        expected.iter().map(|bytes| bytes.len() as u64).sum()
    );
    let reference_growth = if installed {
        // The ordinary R1 tombstone is the same width as a grouped live ref.
        // Here the victim was a direct ref, so retaining its tombstone adds
        // the difference between the grouped and standalone record widths.
        GROUP_REF_BYTES - BOX_FILE_HEADER_BYTES + if exact { 0 } else { GROUP_REF_BYTES }
    } else {
        0
    };
    assert_eq!(
        after.reference_bytes,
        before.reference_bytes + reference_growth as u64
    );
    eprintln!(
        "measured disk body {}->{} reference {}->{} total {}->{}",
        before.body_bytes,
        after.body_bytes,
        before.reference_bytes,
        after.reference_bytes,
        before.total_bytes,
        after.total_bytes
    );
    assert!(
        !support::files(&root.join("store/boxes/refs"))
            .iter()
            .any(|path| path.extension().is_some_and(|ext| ext == "evict"))
    );
    // A later owner cannot revive a pre-image marker or change any ordinal.
    store.replace_durable(bytes(GROUP_LATER_STATE)).unwrap();
    drop(store);
    let store = FileStore::open(root.join("store"), OpenMode::Existing).unwrap();
    assert_eq!(
        store.complete_box_reference_history().unwrap(),
        Some((high, history))
    );
}

fn eviction_matrix(terminate: bool) {
    use Boundary::{After, Before, During};
    use Operation::{BoxEvictionRetire, BoxEvictionStage, BoxEvictionSweep, Replace};

    for (action, exact) in [(EVICT_ADMIT, false), (EVICT_COMMIT, true)] {
        for (cut, installed) in [
            (point(BoxEvictionStage, During), false),
            (point(BoxEvictionStage, After), false),
            (point(Replace, Before), false),
            (point(Replace, After), true),
            (point(BoxEvictionRetire, During), true),
            (point(BoxEvictionRetire, After), true),
            (point(BoxEvictionSweep, During), true),
            (point(BoxEvictionSweep, After), true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut store = FileStore::open(
                root.path().join("store"),
                OpenMode::CreateWithOrdinalProof(bytes(OLD_STATE)),
            )
            .unwrap();
            store
                .write_box(archive_header(BoxRole::Tenant, 1, 300), EVICT_OLD)
                .unwrap();
            store
                .write_box(archive_header(BoxRole::Tenant, 2, 300), EVICT_PIN)
                .unwrap();
            store
                .write_box_reference(
                    archive_header(BoxRole::Processing, 2, 300),
                    box_body_hash(EVICT_PIN),
                )
                .unwrap();
            let before = store.usage().unwrap();
            drop(store);
            eprintln!("{action} {cut:?}, process-exit={terminate}, installed={installed}");
            if terminate {
                run_child(root.path(), action, cut);
            } else {
                group_error_at(root.path(), action, cut, 1);
            }
            let path = root.path().join("store");
            let marker_count = support::files(&path.join("boxes/refs"))
                .iter()
                .filter(|file| file.extension().is_some_and(|ext| ext == "evict"))
                .count();
            assert_eq!(
                marker_count,
                usize::from(matches!(
                    (cut.operation, cut.boundary),
                    (BoxEvictionStage, After) | (Replace, _) | (BoxEvictionRetire, During)
                ))
            );
            assert_eq!(
                group_body_path(&path, EVICT_OLD).exists(),
                cut.operation != BoxEvictionSweep
            );
            assert_eviction_recovered(root.path(), exact, installed, before);
        }
    }
}

#[test]
fn eviction_group_recovers_io_cuts() {
    eviction_matrix(false);
}

#[test]
fn eviction_group_recovers_process_exit_cuts() {
    eviction_matrix(true);
}

#[test]
fn group_commit_success_observes_exact_cut_sequence() {
    for action in [GROUP_REPLACE, GROUP_COMMIT_EXACT] {
        let temp = tempfile::tempdir().unwrap();
        let seed = seed_archive_group(temp.path());
        let armed = Arc::new(AtomicBool::new(false));
        let arm = armed.clone();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let trace = recorded.clone();
        let path = temp.path().join("store");
        let mut store = FileStore::open_with_faults(
            &path,
            OpenMode::Existing,
            Box::new(move |p| {
                if arm.load(Ordering::SeqCst) {
                    trace.lock().unwrap().push(p);
                }
                Ok(())
            }),
        )
        .unwrap();
        perform(&mut store, action, &armed, temp.path()).unwrap();
        assert_eq!(*recorded.lock().unwrap(), group_action_points(action));
        assert_group_view(&store, seed.prior, &archive_group());
        let exact = action == GROUP_COMMIT_EXACT;
        assert_group_journal(
            &store,
            &seed,
            NEW_STATE,
            Transaction(seed.transaction.0 + if exact { 2 } else { 1 }),
            exact.then_some(Reservation {
                transaction: Transaction(seed.transaction.0 + 1),
                position: Position(2),
            }),
            exact,
        );
    }
}

#[test]
fn group_commit_damaged_active_reference_is_not_inactive() {
    for installed in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        seed_archive_group(temp.path());
        run_child(
            temp.path(),
            GROUP_REPLACE,
            point(
                Operation::Replace,
                if installed {
                    Boundary::After
                } else {
                    Boundary::Before
                },
            ),
        );
        let [reference]: [PathBuf; 1] = support::files(
            &path
                .join("boxes/refs")
                .join((GROUP_LATE_EXPIRY / 3_600).to_string()),
        )
        .try_into()
        .unwrap();
        let mut data = fs::read(&reference).unwrap();
        // An apparent future owner cannot justify deleting a damaged record:
        // the owner bytes must verify against the trailing checksum first.
        let owner = data.len() - 40;
        data[owner..owner + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        fs::write(&reference, &data).unwrap();
        assert_eq!(
            FileStore::open(&path, OpenMode::Existing)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::Corrupt
        );
        assert_eq!(fs::read(reference).unwrap(), data);
    }
}

fn reached_replace(action: &str, point: CutPoint) -> bool {
    match point.operation {
        Operation::JournalBody
        | Operation::BoxBody
        | Operation::BoxWrite
        | Operation::BoxBodyReplace
        | Operation::BoxReferenceReplace
        | Operation::BoxBodyBarrier
        | Operation::BoxReferenceBarrier
        | Operation::BoxRemove
        | Operation::ExpiryMaterialize
        | Operation::BoxEvictionStage
        | Operation::BoxCompact
        | Operation::BoxCompactReplace
        | Operation::BoxCompactUnlink
        | Operation::FactGroup
        | Operation::FactPrune
        | Operation::ReceiptRecord
        | Operation::ReceiptHead
        | Operation::ReceiptHeadReplace
        | Operation::ReceiptPrune
        | Operation::Write
        | Operation::FileSync => false,
        Operation::Replace => point.boundary == Boundary::After,
        Operation::BoxEvictionRetire | Operation::BoxEvictionSweep => true,
        Operation::ParentSync | Operation::Ack | Operation::Publish => true,
        Operation::ProcessMarker => action == "marker" && point.boundary == Boundary::After,
        Operation::Erase => action == "erase" && point.boundary == Boundary::After,
    }
}

fn assert_recovery(root: &Path, action: &str, cut: CutPoint, base: Transaction) {
    let mut store =
        FileStore::open_exclusive(root.join("store"), OpenMode::Existing, limits()).unwrap();
    let recovered = store.recover_current().unwrap();
    let installed = reached_replace(action, cut);
    match action {
        "reserve" => {
            assert_eq!(recovered.outbox.len(), 1);
            assert_eq!(recovered.state.as_slice(), OLD_STATE);
        }
        "group_intent" => {
            assert_eq!(recovered.outbox.len(), 1);
            assert_eq!(
                recovered.state,
                bytes(if installed { GROUP_STATE } else { OLD_STATE })
            );
            assert_eq!(
                recovered.position_high_water,
                Position(if installed { 2 } else { 1 })
            );
            // Reopen installs one cancellation only if it found an installed pending intent.
            assert_eq!(
                recovered.transaction_high_water,
                Transaction(base.0 + if installed { 2 } else { 0 })
            );
        }
        "commit" | "group_intent_commit" => {
            assert_eq!(recovered.outbox.len(), if installed { 2 } else { 1 });
            assert_eq!(
                store.usage().unwrap().body_count,
                recovered.outbox.len() as u64
            );
            assert_eq!(
                recovered.state.as_slice(),
                if installed {
                    NEW_STATE
                } else if action == "group_intent_commit" {
                    GROUP_STATE
                } else {
                    OLD_STATE
                }
            );
            if installed {
                let entry = &recovered.outbox[1];
                assert_eq!(entry.exact.as_slice(), NEW_EXACT);
                assert_eq!(
                    store.placement_bytes(entry.transaction).unwrap().as_slice(),
                    NEW_EXACT
                );
                assert_eq!(entry.reservation.position.0, 2);
            }
        }
        "replace" | "marker" => {
            assert_eq!(
                recovered.state.as_slice(),
                if installed { NEW_STATE } else { OLD_STATE }
            );
            assert_eq!(recovered.outbox.len(), 1);
            assert_eq!(
                recovered.process_marker,
                if action == "marker" && installed {
                    Some(41)
                } else {
                    None
                }
            );
        }
        "erase" => {
            assert_eq!(
                recovered.state.as_slice(),
                if installed { ERASED_STATE } else { OLD_STATE }
            );
            assert_eq!(recovered.outbox.len(), if installed { 0 } else { 1 });
            assert_eq!(
                store.usage().unwrap().body_count,
                recovered.outbox.len() as u64
            );
            // A crash BEFORE erase publication leaves the old authoritative state.
            // Apply the core-owned deadline before any network/readback exposure.
            store.erase_expired(bytes(ERASED_STATE), &[]).unwrap();
            assert_eq!(
                store.placement_bytes(base).unwrap_err().kind(),
                ErrorKind::InvalidOperation
            );
            store.service_cleanup().unwrap();
        }
        "publish" => {
            assert_eq!(recovered.outbox.len(), 1);
            assert_eq!(store.placement_bytes(base).unwrap().as_slice(), BASE_EXACT);
        }
        _ => panic!("unknown action"),
    }
    if action.starts_with("group_intent") {
        assert_eq!(
            store.reference_facts().unwrap().collect::<Vec<_>>(),
            if installed || action == "group_intent_commit" {
                vec![(GROUP_FACT, b"new fact value".as_slice())]
            } else {
                vec![]
            }
        );
        if installed || action == "group_intent_commit" {
            let abandoned_or_committed = Reservation {
                transaction: Transaction(base.0 + 1),
                position: Position(2),
            };
            assert_eq!(
                store
                    .commit_exact(abandoned_or_committed, bytes(NEW_EXACT), bytes(NEW_STATE))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidOperation
            );
        }
    }
    if action != "erase" {
        assert_eq!(store.placement_bytes(base).unwrap().as_slice(), BASE_EXACT);
    }
    assert!(!root.join("store/current.next").exists());
    let body_files: usize = std::fs::read_dir(root.join("store/boxes/bodies"))
        .unwrap()
        .map(|entry| std::fs::read_dir(entry.unwrap().path()).unwrap().count())
        .sum();
    assert_eq!(
        body_files as u64,
        store.usage().unwrap().body_count,
        "no orphan or staging body after {action} {cut:?}"
    );
    let trace = std::fs::read_to_string(root.join("trace")).unwrap();
    assert!(!trace.contains("returned-success"));
    if matches!(action, "reserve" | "group_intent") {
        assert!(!trace.contains("sign-authorized"));
    }
    if action == "publish" {
        assert!(!trace.contains("exposed-exact-bytes"));
    }
    let next = store
        .reserve_intent(bytes(b"new-position-and-fresh-entropy-required"))
        .unwrap();
    assert!(next.position > recovered.position_high_water);
    if matches!(action, "commit" | "group_intent_commit") {
        assert!(next.position.0 > 2);
    }
    assert!(next.transaction > recovered.transaction_high_water);
    // Windows locks the store lock file over its byte range. Inspect the same
    // files on all platforms, after the recovery owner releases the lock.
    drop(store);
    if action == "erase" {
        for file in support::files(&root.join("store")) {
            let data = std::fs::read(file).unwrap();
            assert!(
                !data
                    .windows(OLD_SECRET.len())
                    .any(|part| part == OLD_SECRET)
            );
            assert!(
                !data
                    .windows(BASE_EXACT.len())
                    .any(|part| part == BASE_EXACT)
            );
        }
    }
}

#[test]
fn ordinary_errors_never_acknowledge_and_require_reopen() {
    ordinary_error_matrix(&["reserve", "commit", "replace", "marker", "erase", "publish"]);
}

fn ordinary_error_matrix(actions: &[&str]) {
    for &action in actions {
        for cut in action_points(action) {
            let root = tempfile::tempdir().unwrap();
            let base = seed(root.path());
            let armed = Arc::new(AtomicBool::new(false));
            let arm = armed.clone();
            let reached = Arc::new(AtomicBool::new(false));
            let seen = reached.clone();
            let trace = root.path().to_path_buf();
            let mut store = FileStore::open_exclusive_with_faults(
                root.path().join("store"),
                OpenMode::Existing,
                limits(),
                Box::new(move |p: CutPoint| {
                    if arm.load(Ordering::SeqCst) && p == cut {
                        seen.store(true, Ordering::SeqCst);
                        append_trace(&trace, &format!("error:{p:?}"));
                        return Err(io::Error::other("injected ordinary failure"));
                    }
                    Ok(())
                }),
            )
            .unwrap();
            assert_eq!(
                perform(&mut store, action, &armed, root.path())
                    .unwrap_err()
                    .kind(),
                ErrorKind::Io,
                "{action} {cut:?}"
            );
            assert!(
                reached.load(Ordering::SeqCst),
                "unreached cutpoint {action} {cut:?}"
            );
            assert_eq!(
                store.recover_current().unwrap_err().kind(),
                ErrorKind::Poisoned
            );
            assert_eq!(
                store
                    .replace_durable(bytes(b"must-not-retry"))
                    .unwrap_err()
                    .kind(),
                ErrorKind::Poisoned
            );
            drop(store);
            assert_recovery(root.path(), action, cut, base);
        }
    }
}

#[test]
fn process_exit_matrix_reopens_actual_authority_and_releases_lock() {
    process_exit_matrix(&["reserve", "commit", "replace", "marker", "erase", "publish"]);
}

fn process_exit_matrix(actions: &[&str]) {
    for &action in actions {
        for cut in action_points(action) {
            let root = tempfile::tempdir().unwrap();
            let base = seed(root.path());
            run_child(root.path(), action, cut);
            assert_recovery(root.path(), action, cut, base);
        }
    }
}

#[test]
fn group_intent_ordinary_error_matrix() {
    ordinary_error_matrix(&["group_intent", "group_intent_commit"]);
}

#[test]
fn group_intent_process_exit_matrix() {
    process_exit_matrix(&["group_intent", "group_intent_commit"]);
}

#[test]
fn processing_process_exit_matrix_recovers_admission_in_publication_order() {
    let header = processing_header();
    let body = box_body_hash(PROCESSING_EXACT);
    for (label, cut, has_body, has_ref, has_image) in [
        (
            "before-body",
            point(Operation::BoxWrite, Boundary::Before),
            false,
            false,
            false,
        ),
        (
            "after-body-before-ref",
            point(Operation::BoxBody, Boundary::After),
            true,
            false,
            false,
        ),
        (
            "after-ref-before-image",
            point(Operation::BoxWrite, Boundary::After),
            true,
            true,
            false,
        ),
        (
            "before-image",
            point(Operation::Replace, Boundary::Before),
            true,
            true,
            false,
        ),
        (
            "after-image",
            point(Operation::ParentSync, Boundary::After),
            true,
            true,
            true,
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        drop(FileStore::open(&root, OpenMode::Create(bytes(OLD_STATE))).unwrap());
        run_child(temp.path(), "processing-admit", cut);

        let bodies = root.join("boxes/bodies");
        let refs = root.join("boxes/refs");
        assert_eq!(
            support::files(&bodies).len(),
            usize::from(has_body),
            "{label}"
        );
        assert_eq!(support::files(&refs).len(), usize::from(has_ref), "{label}");
        assert_eq!(root.join("current.next").exists(), label == "before-image");

        let mut store = FileStore::open(&root, OpenMode::Existing).unwrap();
        assert!(
            store.recover_boxes(header.expires - 1).unwrap().is_empty(),
            "{label}"
        );
        assert!(!root.join("current.next").exists(), "{label}");
        let recovered = store.recover_metadata().unwrap();
        assert_eq!(
            recovered.state.as_slice(),
            if has_image { &body[..] } else { OLD_STATE },
            "{label}"
        );
        assert!(recovered.outbox.is_empty(), "{label}");
        let refs_before_prune = store.box_files().unwrap().collect::<Vec<_>>();
        assert_eq!(refs_before_prune.len(), usize::from(has_ref), "{label}");
        assert_eq!(
            support::files(&bodies).len(),
            usize::from(has_ref),
            "{label}"
        );
        if let [file] = &refs_before_prune[..] {
            assert_eq!(file.header, header, "{label}");
            assert_eq!(file.body, body, "{label}");
            assert_eq!(
                store.read_box(file.key).unwrap(),
                PROCESSING_EXACT,
                "{label}"
            );
        }

        let retained = if has_image {
            BTreeSet::from([(body, header.expires)])
        } else {
            BTreeSet::new()
        };
        store.prune_processing_references(&retained).unwrap();
        store.service_cleanup().unwrap();
        assert_eq!(
            store.box_files().unwrap().count(),
            usize::from(has_image),
            "{label}"
        );
        assert_eq!(
            support::files(&bodies).len(),
            usize::from(has_image),
            "{label}"
        );
        assert_eq!(support::files(&refs).len(), usize::from(has_ref), "{label}");
        let history = store.box_reference_history().unwrap();
        assert_eq!(history.len(), usize::from(has_ref), "{label}");
        if let [fact] = &history[..] {
            assert_eq!(fact.key, refs_before_prune[0].key, "{label}");
            assert_eq!(fact.removal.is_none(), has_image, "{label}");
        }
        if has_image {
            assert_eq!(
                store.read_box_body(body).unwrap(),
                PROCESSING_EXACT,
                "{label}"
            );
        }
    }
}

#[test]
fn processing_completion_image_survives_crash_before_prune() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("store");
    let mut store = FileStore::open(&root, OpenMode::Create(bytes(OLD_STATE))).unwrap();
    let file = store
        .write_box(processing_header(), PROCESSING_EXACT)
        .unwrap();
    store.replace_durable(bytes(&file.body)).unwrap();
    drop(store);

    run_child(
        temp.path(),
        "processing-complete",
        point(Operation::Ack, Boundary::After),
    );
    let mut store = FileStore::open(&root, OpenMode::Existing).unwrap();
    assert_eq!(
        store.recover_metadata().unwrap().state.as_slice(),
        PROCESSING_COMPLETE
    );
    assert_eq!(store.box_files().unwrap().collect::<Vec<_>>(), [file]);
    assert_eq!(store.read_box(file.key).unwrap(), PROCESSING_EXACT);
    store.prune_processing_references(&BTreeSet::new()).unwrap();
    drop(store);

    let store = FileStore::open(&root, OpenMode::Existing).unwrap();
    assert_eq!(
        store.recover_metadata().unwrap().state.as_slice(),
        PROCESSING_COMPLETE
    );
    assert_eq!(store.usage().unwrap().body_bytes, 0);
    assert_eq!(store.usage().unwrap().reference_count, 0);
    assert!(support::files(&root.join("boxes/bodies")).is_empty());
    let history = store.box_reference_history().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].key, file.key);
    assert!(history[0].removal.is_some());
}

#[test]
fn crash_child() {
    let Some(root) = std::env::var_os("AIRGRAPH_STORE_TEST_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let action = std::env::var("AIRGRAPH_STORE_TEST_ACTION").unwrap();
    let selected = std::env::var("AIRGRAPH_STORE_TEST_CUT").unwrap();
    let occurrence = std::env::var("AIRGRAPH_STORE_TEST_OCCURRENCE")
        .map_or(1, |value| value.parse::<usize>().unwrap());
    let mut seen = 0;
    let armed = Arc::new(AtomicBool::new(action == "create"));
    let arm = armed.clone();
    let trace = root.clone();
    let mode = if action == "create" {
        OpenMode::Create(bytes(OLD_STATE))
    } else {
        OpenMode::Existing
    };
    let mut store = FileStore::open_exclusive_with_faults(
        root.join("store"),
        mode,
        limits(),
        Box::new(move |p: CutPoint| {
            if arm.load(Ordering::SeqCst) && format!("{p:?}") == selected {
                seen += 1;
                if seen != occurrence {
                    return Ok(());
                }
                let marker = format!("exit:{p:?} #{seen}");
                append_trace(&trace, &marker);
                println!("{marker}");
                // Deliberately skip Rust destructors, leaving real handles/files
                // for the OS to release as on an abrupt process termination.
                std::process::exit(EXIT_AT_CUT);
            }
            Ok(())
        }),
    )
    .unwrap();
    perform(&mut store, &action, &armed, &root).unwrap();
    panic!("selected crash cutpoint was not reached");
}

fn assert_creation_recovery(root: &Path, cut: CutPoint) {
    let path = root.join("store");
    let recovered = FileStore::open_exclusive(&path, OpenMode::Existing, limits());
    if reached_replace("create", cut) {
        let store = recovered.unwrap();
        let current = store.recover_current().unwrap();
        assert_eq!(current.state.as_slice(), OLD_STATE);
        assert_eq!(current.transaction_high_water, Transaction(1));
        assert_eq!(current.position_high_water.0, 0);
        assert!(current.outbox.is_empty());
    } else {
        assert!(recovered.is_err());
        assert!(!path.join("current.agstore").exists());
    }
    // Even an interrupted directory creation is not an excuse to mint again.
    assert!(
        FileStore::open_exclusive(
            &path,
            OpenMode::Create(bytes(b"replacement-persona")),
            limits()
        )
        .is_err()
    );
}

#[test]
fn creation_errors_do_not_mint_a_second_identity() {
    for cut in mutation_points() {
        let root = tempfile::tempdir().unwrap();
        let reached = Arc::new(AtomicBool::new(false));
        let seen = reached.clone();
        let result = FileStore::open_exclusive_with_faults(
            root.path().join("store"),
            OpenMode::Create(bytes(OLD_STATE)),
            limits(),
            Box::new(move |p: CutPoint| {
                if p == cut {
                    seen.store(true, Ordering::SeqCst);
                    return Err(io::Error::other("creation interrupted"));
                }
                Ok(())
            }),
        );
        assert_eq!(result.err().unwrap().kind(), ErrorKind::Io);
        assert!(reached.load(Ordering::SeqCst));
        assert_creation_recovery(root.path(), cut);
    }
}

#[test]
fn creation_process_exits_never_reinitialize_an_incomplete_store() {
    for cut in mutation_points() {
        let root = tempfile::tempdir().unwrap();
        run_child(root.path(), "create", cut);
        assert_creation_recovery(root.path(), cut);
    }
}

#[test]
fn observed_order_is_write_sync_replace_parent_ack_then_exposure() {
    use std::sync::Mutex;
    let root = tempfile::tempdir().unwrap();
    seed(root.path());
    let points = Arc::new(Mutex::new(Vec::new()));
    let recorded = points.clone();
    let mut store = FileStore::open_exclusive_with_faults(
        root.path().join("store"),
        OpenMode::Existing,
        limits(),
        Box::new(move |p: CutPoint| {
            recorded.lock().unwrap().push(p);
            Ok(())
        }),
    )
    .unwrap();
    let reservation = store.reserve_intent(bytes(b"digest")).unwrap();
    let reservation_trace = points.lock().unwrap().clone();
    assert_eq!(reservation_trace, mutation_points());
    points.lock().unwrap().clear();
    let receipt = store
        .commit_exact(reservation, bytes(NEW_EXACT), bytes(NEW_STATE))
        .unwrap();
    assert_eq!(*points.lock().unwrap(), action_points("commit"));
    points.lock().unwrap().clear();
    assert_eq!(
        store
            .placement_bytes(receipt.transaction)
            .unwrap()
            .as_slice(),
        NEW_EXACT
    );
    assert_eq!(
        *points.lock().unwrap(),
        vec![
            point(Operation::Publish, Boundary::Before),
            point(Operation::Publish, Boundary::After)
        ]
    );
}

#[test]
fn committed_unacknowledged_image_survives_but_staged_image_never_has_authority() {
    let root = tempfile::tempdir().unwrap();
    seed(root.path());
    let armed = Arc::new(AtomicBool::new(false));
    let arm = armed.clone();
    let mut store = FileStore::open_exclusive_with_faults(
        root.path().join("store"),
        OpenMode::Existing,
        limits(),
        Box::new(move |p: CutPoint| {
            if arm.load(Ordering::SeqCst) && p == point(Operation::Replace, Boundary::Before) {
                return Err(io::Error::other("leave valid new staging image"));
            }
            Ok(())
        }),
    )
    .unwrap();
    armed.store(true, Ordering::SeqCst);
    assert!(store.replace_durable(bytes(NEW_STATE)).is_err());
    drop(store);
    let staging = root.path().join("store/current.next");
    assert!(staging.exists());
    let store =
        FileStore::open_exclusive(root.path().join("store"), OpenMode::Existing, limits()).unwrap();
    assert_eq!(store.recover_current().unwrap().state.as_slice(), OLD_STATE);
    assert!(!staging.exists());
    drop(store);
    // A valid staged image must not rescue even a corrupt authoritative image.
    let authoritative = root.path().join("store/current.agstore");
    std::fs::copy(&authoritative, &staging).unwrap();
    std::fs::write(&authoritative, b"partial-authority").unwrap();
    assert!(
        FileStore::open_exclusive(root.path().join("store"), OpenMode::Existing, limits()).is_err()
    );
    assert_eq!(std::fs::read(&authoritative).unwrap(), b"partial-authority");
    assert!(staging.exists()); // Fail-closed evidence was not silently discarded.
}
