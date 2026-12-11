//! Named error/process-exit cutpoints against actual files. These tests are
//! authored here, explicitly unrun in the code-first pass. They prove process
//! crash behavior, not power interruption or physical SSD/snapshot erasure.

use airgraph_store::{
    Boundary, BoxHeader, BoxRole, CutPoint, DurableBytes, ErrorKind, FactChange, FactUpdate,
    FileStore, OpenMode, Operation, Position, Reservation, StoreError, StoreLimits, Transaction,
    box_body_hash,
};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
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

fn processing_header() -> BoxHeader {
    BoxHeader {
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
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child", "--nocapture"])
        .env("AIRGRAPH_STORE_TEST_ROOT", root)
        .env("AIRGRAPH_STORE_TEST_ACTION", action)
        .env("AIRGRAPH_STORE_TEST_CUT", format!("{cut:?}"))
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(EXIT_AT_CUT),
        "missing crash {action} {cut:?}"
    );
    let trace = std::fs::read_to_string(root.join("trace")).unwrap();
    assert!(trace.contains(&format!("exit:{cut:?}")));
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
    let reservation = if matches!(action, "commit" | "group_intent_commit") {
        let reservation = if action == "commit" {
            store.reserve_intent(bytes(b"fresh-instance-content-digest"))?
        } else {
            reserve_group(store)?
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
        _ => panic!("unknown action"),
    }
    append_trace(root, "returned-success");
    Ok(())
}

fn reached_replace(action: &str, point: CutPoint) -> bool {
    match point.operation {
        Operation::JournalBody
        | Operation::BoxBody
        | Operation::BoxWrite
        | Operation::BoxRemove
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
                append_trace(&trace, &format!("exit:{p:?}"));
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
