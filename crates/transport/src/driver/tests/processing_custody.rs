use super::*;
use airgraph_core::{clock::TENANT_TTL, tenant::VerifiedBox};
use airgraph_wire::schema::encode_placement;

const RECEIVED: u64 = 10_000;
const EXPIRY: u64 = RECEIVED + TENANT_TTL.as_secs();
const STATE_LIMIT: ByteLimit = ByteLimit(1024 * 1024);

fn options(path: PathBuf, create: bool) -> OpenOptions {
    OpenOptions {
        path,
        create,
        core: NodeConfig {
            rings: vec![RingConfig {
                key: context(0).ring,
                // The persisted pointer must have a nonzero port even when
                // this airplane-mode fixture will never bind a socket.
                pointer: "127.0.0.1:43071".parse().unwrap(),
                seeds: vec![],
            }],
            levers: ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            read_depth: 4,
            minimum_depth: 4,
            tenant_capacity: 1024 * 1024,
            deposit_capacity: 1024 * 1024,
            registration_capacity: 1024,
            state_limit: STATE_LIMIT,
            max_derive_ahead_epochs: 128,
            max_counter_trials: 1024,
        },
        store_limits: limits(),
    }
}

fn open(path: PathBuf, create: bool, now: u64) -> Result<Node, DriverError> {
    Node::open_with_wall_clock(options(path, create), 0, Arc::new(AtomicU64::new(now)))
}

fn sealed_snapshot(boxed: VerifiedBox) -> Snapshot {
    let id = boxed.id();
    let mut snapshot = Snapshot {
        airplane: true,
        transaction: TransactionId(1),
        ..Snapshot::default()
    };
    snapshot.batch.number = 1;
    snapshot.batch.remaining = Some([id].into());
    snapshot
        .batch
        .processing
        .insert(id, (boxed, WallTime(Duration::from_secs(RECEIVED))));
    snapshot
}

fn seal(node: &mut Node, boxed: VerifiedBox) {
    let snapshot = sealed_snapshot(boxed);
    let completion = node
        .durable
        .execute_operation(
            snapshot.transaction,
            PersistOperation::Replace {
                state: snapshot.encode(STATE_LIMIT).unwrap(),
            },
            0,
        )
        .unwrap();
    assert!(node.durable.finish_durable(&completion));
}

fn recovered(node: &Node) -> Snapshot {
    recover_snapshot(&node.durable.store.recover_metadata().unwrap(), STATE_LIMIT).unwrap()
}

fn heartbeat() -> VerifiedBox {
    airgraph_core::census::make_heartbeat(0, 1, &mut OsEntropy).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn sealed_processing_uses_one_unserved_body_at_zero_room_until_durable_progress() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    let boxed = heartbeat();
    seal(&mut node, boxed.clone());

    let status = node.store_status().unwrap();
    assert_eq!(status.usage.body_count, 1);
    assert_eq!(status.usage.body_bytes, boxed.bytes().len() as u64);
    assert_eq!(status.usage.reference_count, 1);
    assert_eq!(status.held_for_others, 0);
    let recovery = node.durable.store.recover_metadata().unwrap();
    assert!(recovery.state.as_slice().len() < boxed.bytes().len());
    assert_eq!(
        recovered(&node).batch.processing[&boxed.id()],
        (
            boxed.clone().into_archive(),
            WallTime(Duration::from_secs(RECEIVED))
        ),
    );
    let file = node.durable.store.box_files().unwrap().next().unwrap();
    assert_eq!(file.header.role, BoxRole::Processing);
    assert_eq!(file.header.protocol_id, boxed.id());
    assert_eq!(
        file.header.placement,
        encode_placement(&boxed.placement().placement())
    );
    assert_eq!(file.header.expires, EXPIRY);
    assert_eq!(
        node.durable.store.read_box(file.key).unwrap(),
        boxed.bytes()
    );

    // Install an orphan as if a second reference was written before a crash.
    let mut orphan = file.header;
    orphan.expires += 1;
    node.durable
        .store
        .write_box_reference(orphan, file.body)
        .unwrap();
    drop(node);

    let mut node = open(path, false, EXPIRY - 1).unwrap();
    assert_eq!(node.status().await.unwrap().held_boxes, 0);
    assert_eq!(node.store_status().unwrap().held_for_others, 0);
    assert_eq!(node.store_status().unwrap().usage.reference_count, 1);
    node.start().await.unwrap();
    assert_eq!(node.store_status().unwrap().usage.reference_count, 1);
    let before = node.durable.store.recover_metadata().unwrap();
    let offline = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
    assert_eq!(offline.event, NodeEvent::Offline { airplane: true });
    assert!(node.durable.store.recover_metadata().unwrap() == before);
    node.poll_event(Duration::ZERO).await.unwrap();
    let checkpoint = recovered(&node);
    assert_eq!(checkpoint.batch.remaining, Some(Default::default()));
    assert!(!checkpoint.batch.marker_durable);
    assert!(checkpoint.batch.processing.is_empty());
    let usage = node.store_status().unwrap().usage;
    assert_eq!(usage.reference_count, 0);
    assert_eq!(usage.body_count, 0);
    node.poll_event(Duration::ZERO).await.unwrap();
    assert!(recovered(&node).batch.marker_durable);
}

#[tokio::test(flavor = "current_thread")]
async fn reopened_processing_expires_at_original_receipt_deadline() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    seal(&mut node, heartbeat());
    assert_eq!(node.store_status().unwrap().usage.reference_count, 1);
    drop(node);

    let mut node = open(path, false, EXPIRY).unwrap();
    let usage = node.store_status().unwrap().usage;
    assert_eq!(usage.reference_count, 0);
    assert_eq!(usage.body_count, 0);
    node.start().await.unwrap();
    let checkpoint = recovered(&node);
    assert!(checkpoint.batch.processing.is_empty());
    assert_eq!(checkpoint.batch.remaining, Some(Default::default()));
    let offline = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
    assert_eq!(offline.event, NodeEvent::Offline { airplane: true });
    assert!(!recovered(&node).batch.marker_durable);
    node.poll_event(Duration::ZERO).await.unwrap();
    assert!(recovered(&node).batch.marker_durable);
}

#[test]
fn reopened_processing_rejects_missing_live_reference_even_if_body_is_held() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    let boxed = heartbeat();
    seal(&mut node, boxed.clone());
    let placement = encode_placement(&boxed.placement().placement());
    node.durable
        .store
        .write_box(
            BoxHeader {
                role: BoxRole::Tenant,
                protocol_id: boxed.id(),
                shelf: placement,
                placement,
                expires: EXPIRY,
                conversation: None,
                ring: [0; 9],
            },
            boxed.bytes(),
        )
        .unwrap();
    node.durable
        .store
        .prune_processing_references(&Default::default())
        .unwrap();
    assert_eq!(
        node.durable.store.read_box_body(boxed.body_hash()).unwrap(),
        boxed.bytes()
    );
    drop(node);

    assert!(matches!(
        open(path, false, EXPIRY - 1),
        Err(DriverError::PersistenceProtocol)
    ));
}

#[test]
fn archived_processing_descriptor_takes_custody_before_journal_retires() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    let boxed = heartbeat();
    // Seed a journal-only exact body. The new checkpoint does not carry an
    // author entry: this Erase both takes processing custody and drops the pin.
    let store = &mut node.durable.store;
    let original = store.recover_metadata().unwrap().state;
    let reservation = store.reserve_intent(DurableBytes::new(1, vec![1])).unwrap();
    store
        .commit_exact(
            reservation,
            DurableBytes::new(1, boxed.bytes().to_vec()),
            original,
        )
        .unwrap();
    assert_eq!(store.usage().unwrap().body_count, 1);
    assert_eq!(store.usage().unwrap().reference_count, 0);

    let sealed = sealed_snapshot(boxed.clone().into_archive());
    let completion = node
        .durable
        .execute_operation(
            sealed.transaction,
            PersistOperation::Erase {
                state: sealed.encode(STATE_LIMIT).unwrap(),
                retain: vec![],
            },
            0,
        )
        .unwrap();
    assert!(node.durable.finish_durable(&completion));
    assert!(
        node.durable
            .store
            .recover_metadata()
            .unwrap()
            .outbox
            .is_empty()
    );
    drop(node);

    let node = open(path, false, EXPIRY - 1).unwrap();
    let file = node.durable.store.box_files().unwrap().next().unwrap();
    assert_eq!(file.header.role, BoxRole::Processing);
    assert_eq!(
        node.durable.store.read_box(file.key).unwrap(),
        boxed.bytes()
    );
    let usage = node.store_status().unwrap().usage;
    assert_eq!(usage.body_count, 1);
    assert_eq!(usage.reference_count, 1);
}
