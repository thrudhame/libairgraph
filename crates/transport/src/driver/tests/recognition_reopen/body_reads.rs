use super::*;
use airgraph_store::{BoxFile, test_box_reads};
use std::collections::BTreeMap;

const NOW: u64 = 10_000;
const EXPIRY: u64 = NOW + TENANT_TTL.as_secs();

fn reopen(path: &Path, create: bool) -> Result<Node, DriverError> {
    let mut options = history_options(path, &[context(0).ring]);
    options.create = create;
    Node::open_with_wall_clock(options, STORE_MEASURING_LINE, Arc::new(AtomicU64::new(NOW)))
}

fn header(boxed: &VerifiedBox, role: BoxRole, expires: u64) -> BoxHeader {
    let placement = encode_placement(&boxed.placement().placement());
    BoxHeader {
        own_commit: None,
        role,
        protocol_id: boxed.id(),
        shelf: placement,
        placement,
        expires,
        conversation: None,
        ring: [0; 9],
    }
}

fn write(store: &mut FileStore, boxed: &VerifiedBox, role: BoxRole, expires: u64) -> BoxFile {
    store
        .write_box(header(boxed, role, expires), boxed.bytes())
        .unwrap()
}

#[test]
fn reads_each_exact_body_once_when_opening_shared_references() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = reopen(&path, true).unwrap();
    let a = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let b = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    assert_ne!(a.body_hash(), b.body_hash());
    let (a_hash, b_hash) = (a.body_hash(), b.body_hash());
    let (a_tenant, a_own, b_tenant) = node.edit_store_fixture(move |d| {
        let store = &mut d.store;
        let a_tenant = write(store, &a, BoxRole::Tenant, EXPIRY);
        let a_own = write(store, &a, BoxRole::Own, EXPIRY + 2);
        let b_tenant = write(store, &b, BoxRole::Tenant, EXPIRY + 1);
        write(store, &a, BoxRole::Tenant, NOW); // Expires on the reopen boundary.
        (a_tenant, a_own, b_tenant)
    });
    drop(node);

    let (node, reads) = test_box_reads::observe(|| reopen(&path, false));
    let node = node.unwrap();
    assert_eq!(
        node.store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>()),
        [a_tenant, b_tenant, a_own],
    );
    assert!(node.recognition_verified);
    let mut counts = BTreeMap::new();
    for (hash, ok) in reads {
        assert!(ok);
        *counts.entry(hash).or_insert(0) += 1;
    }
    let (a_reads, b_reads) = (counts[&a_hash], counts[&b_hash]);
    eprintln!("startup body reads: shared={a_reads} unshared={b_reads}");
    assert_eq!(counts.len(), 2);
    assert_eq!((a_reads, b_reads), (1, 1), "one read per exact body");
}

fn body_path(root: &Path, body: [u8; 32]) -> PathBuf {
    let digest = body.map(|byte| format!("{byte:02x}")).concat();
    root.join("boxes/bodies").join(&digest[..2]).join(digest)
}

fn corrupt_in_place(path: PathBuf) {
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn corruption_after_startup_is_omitted_from_get() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = reopen(&path, true).unwrap();
    let boxed = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let held = boxed.clone();
    let file =
        node.edit_store_fixture(move |d| write(&mut d.store, &held, BoxRole::Tenant, EXPIRY));
    drop(node);

    let mut node = reopen(&path, false).unwrap();
    let ring = context(0).ring;
    let shelf = boxed.placement();
    start_history_node(&mut node, &[ring]).await;
    assert_delta(
        ask(&mut node, ring, shelf, fingerprint(&[]), 1),
        &[&boxed],
        &[&boxed],
    );
    corrupt_in_place(body_path(&path, file.body));
    let (response, reads) =
        test_box_reads::observe(|| ask(&mut node, ring, shelf, fingerprint(&[]), 2));
    assert_eq!(reads, [(file.body, false)]);
    assert_delta(response, &[&boxed], &[]);
}

#[test]
fn static_corruption_still_repairs_only_hash_failures() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = reopen(&path, true).unwrap();
    let good = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let tampered = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let (valid, corrupt, invalid, misplaced, wrong_id) = node.edit_store_fixture(move |d| {
        let store = &mut d.store;
        let valid = write(store, &good, BoxRole::Tenant, EXPIRY);
        let corrupt = write(store, &tampered, BoxRole::Tenant, EXPIRY + 1);
        let invalid = store
            .write_box(
                header(&good, BoxRole::Tenant, EXPIRY + 2),
                b"not an envelope",
            )
            .unwrap();
        let mut wrong = header(&good, BoxRole::Own, EXPIRY + 3);
        wrong.placement = encode_placement(&Shelf::cut(0, [0; 32]).unwrap().placement());
        let misplaced = store.write_box(wrong, good.bytes()).unwrap();
        let mut wrong = header(&good, BoxRole::Tenant, EXPIRY + 4);
        wrong.protocol_id[0] ^= 1;
        let wrong_id = store.write_box(wrong, good.bytes()).unwrap();
        (valid, corrupt, invalid, misplaced, wrong_id)
    });
    drop(node);
    corrupt_in_place(body_path(&path, corrupt.body));

    let (node, reads) = test_box_reads::observe(|| reopen(&path, false));
    let node = node.unwrap();
    assert_eq!(
        node.store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>()),
        [valid, invalid, misplaced, wrong_id]
    );
    assert!(!node.recognition_verified);
    assert_eq!(reads.len(), 3);
    assert!(reads.contains(&(corrupt.body, false)));
}

#[test]
fn missing_live_journal_body_still_fails_open_hard() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = reopen(&path, true).unwrap();
    let boxed = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let hash = boxed.body_hash();
    node.edit_store_fixture(move |d| {
        let store = &mut d.store;
        let state = store.recover_metadata().unwrap().state;
        let reservation = store.reserve_intent(DurableBytes::new(1, vec![1])).unwrap();
        store
            .commit_exact(
                reservation,
                DurableBytes::new(1, boxed.bytes().to_vec()),
                state,
            )
            .unwrap();
    });
    drop(node);
    std::fs::remove_file(body_path(&path, hash)).unwrap();
    assert!(
        matches!(reopen(&path, false), Err(DriverError::Store(error))
        if error.kind() == ErrorKind::Corrupt && error.to_string().contains("live journal body missing or corrupt"))
    );
}
