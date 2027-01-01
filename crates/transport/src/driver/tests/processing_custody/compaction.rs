use super::*;
use std::io::Read;

fn removal_files(root: &std::path::Path) -> usize {
    std::fs::read_dir(root.join("boxes/refs"))
        .unwrap()
        .flat_map(|bucket| std::fs::read_dir(bucket.unwrap().path()).unwrap())
        .filter(|entry| {
            let entry = entry.as_ref().unwrap();
            let mut prefix = [0; 2];
            // The removal bit distinguishes tombstones from grouped live
            // references, which have the same on-disk length.
            std::fs::File::open(entry.path())
                .unwrap()
                .read_exact(&mut prefix)
                .unwrap();
            entry.metadata().unwrap().len() == 232 && prefix[1] & 0x80 != 0
        })
        .count()
}

fn data_offer(durable: &Durability, boxes: Vec<VerifiedBox>, received: u64) -> ArchiveWork {
    let mut snapshot = recover_reference_snapshot(&durable.store, STATE_LIMIT).unwrap();
    snapshot.transaction.0 += 1;
    let shelf = boxes[0].placement();
    assert!(boxes.iter().all(|boxed| boxed.placement() == shelf));
    let received = WallTime(Duration::from_secs(received));
    let holdings = durable
        .store
        .box_files()
        .unwrap()
        .map(|file| {
            (
                file.header.shelf,
                file.header.protocol_id,
                file.body,
                file.header.expires,
            )
        })
        .collect();
    ArchiveWork {
        prepared: PreparedArchive {
            transaction: snapshot.transaction,
            operation: PersistOperation::Replace {
                state: snapshot.reference_image(STATE_LIMIT).unwrap(),
            },
            airplane: false,
            facts: ReferenceFactDelta::default(),
            uploads: snapshot.take_archive_uploads(Vec::new()),
            acceptance_placement: false,
            data_offers: boxes
                .into_iter()
                .map(|boxed| (shelf, boxed, received))
                .collect(),
        },
        exact_author: None,
        legacy_owners: BTreeMap::new(),
        holdings,
        processing_custody: Some(BTreeSet::new()),
    }
}

fn offer_on_worker(
    node: &mut Node,
    root: PathBuf,
    boxes: Vec<VerifiedBox>,
    received: u64,
) -> (usize, Vec<BoxFile>, usize, u64) {
    let before = Arc::clone(&node.cut);
    let verified = node.recognition_verified;
    let proof = node.removal_proof.take();
    let (result, files) = node.store_fixture(move |durable| {
        let work = data_offer(durable, boxes, received);
        let result = execute_commit(durable, work, 0, before, verified, proof).unwrap();
        (result, removal_files(&root))
    });
    let ArchiveExecution::Durable(receipt, evictions) = result.execution else {
        panic!("DATA replacement must acknowledge its installed prefix");
    };
    let update = result.update.unwrap();
    let usage = update.cut.status.usage;
    if let Some(reclaimed) = result.reclaimed {
        node.apply_cleanup_result(*reclaimed).unwrap();
    }
    node.install_cut(update).unwrap();
    node.reap_cleanup();
    assert!(node.cleanup_error.is_none());
    (
        receipt.data_admitted.unwrap(),
        evictions,
        files,
        usage.shelf_bytes,
    )
}

fn compaction_box(depth: u16, seed: u8) -> VerifiedBox {
    struct SamePaidShelf(Option<u8>);

    impl Entropy for SamePaidShelf {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            if let Some(seed) = self.0.take() {
                // The heartbeat's first random value determines its paid
                // shelf. Keep that shelf fixed; the box IDs stay distinct.
                bytes.fill(seed);
                Ok(())
            } else {
                OsEntropy.fill(bytes)
            }
        }
    }

    airgraph_core::census::make_heartbeat(0, depth, &mut SamePaidShelf(Some(seed))).unwrap()
}

fn open_disk(path: PathBuf, create: bool, free: Arc<AtomicU64>) -> Node {
    let mut options = options(path, create);
    options.core.tenant_capacity = usize::MAX;
    options.core.deposit_capacity = usize::MAX;
    Node::open_with_clock_and_space(
        options,
        ShelfLimit::Disk,
        SystemClock {
            wall_override: Some(Arc::new(AtomicU64::new(RECEIVED))),
            ..SystemClock::default()
        },
        Box::new(OsEntropy),
        move |_| Ok(free.load(Ordering::Relaxed)),
    )
    .unwrap()
}

fn fill_above_fixed_line(node: &mut Node, path: &std::path::Path) -> Vec<[u8; 32]> {
    let first = compaction_box(1, 0);
    let total = (STORE_MEASURING_LINE * 2 / first.bytes().len() as u64) as usize + 1;
    let boxes: Vec<_> = std::iter::once(first)
        .chain((1..total).map(|_| compaction_box(1, 0)))
        .collect();
    let hashes = boxes.iter().map(|boxed| boxed.body_hash()).collect();
    for batch in boxes.chunks(32) {
        let (admitted, evicted, _, _) =
            offer_on_worker(node, path.to_path_buf(), batch.to_vec(), RECEIVED);
        assert_eq!(admitted, batch.len());
        assert!(evicted.is_empty());
    }
    assert!(node.store_status().unwrap().usage.shelf_bytes > STORE_MEASURING_LINE * 2);
    hashes
}

fn assert_reopened_bodies(path: PathBuf, free: Arc<AtomicU64>, hashes: &[[u8; 32]]) {
    let reopened = open_disk(path, false, free);
    assert_eq!(
        reopened.store_status().unwrap().usage.reference_count,
        hashes.len() as u64
    );
    for hash in hashes {
        assert_eq!(
            airgraph_store::box_body_hash(&reopened.cut.reader.read(*hash).unwrap()),
            *hash
        );
    }
}

async fn assert_reopened_serving(node: &mut Node, hashes: &[[u8; 32]]) {
    use crate::driver::tests::recognition_reopen::{answer, ask, request, start_history_node};
    use airgraph_wire::recognition::{Bloom, Recognition};
    use airgraph_wire::v0;

    let ring = context(0).ring;
    start_history_node(node, &[ring]).await;
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let fingerprint = [200; v0::FINGERPRINT_BYTES];
    let serial = 245;
    let Response::RecognitionChallenge { salt } = ask(node, ring, shelf, fingerprint, serial)
    else {
        panic!("expected a challenge for an unknown fingerprint");
    };
    let recognition = Recognition::Bloom {
        fingerprint,
        bloom: Box::new(Bloom::from_bits(salt, &[255; v0::MIN_BLOOM_BITS / 8]).unwrap()),
    };
    let mut replies = BTreeSet::new();
    for round in 0..=hashes.len().div_ceil(v0::BATCH) {
        let mut envelope = request(
            node,
            ring,
            Verb::Get {
                shelf: shelf.placement(),
                recognition: recognition.clone(),
            },
            serial,
        );
        let mut reverse = [0; 32];
        reverse[..8].copy_from_slice(&(round as u64).to_be_bytes());
        envelope.metadata.reverse_path = Some(ReversePathToken(reverse));
        let Response::Data(Verb::Data { boxes, .. }) = answer(node, envelope) else {
            panic!("expected DATA on page {round}");
        };
        if boxes.is_empty() {
            assert_eq!(replies, hashes.iter().copied().collect());
            node.stop().await.unwrap();
            return;
        }
        for body in boxes {
            assert!(replies.insert(airgraph_store::box_body_hash(&body)));
        }
    }
    panic!("no empty DATA at inventory completion");
}

#[test]
fn disk_shelf_admits_well_above_the_default_without_eviction() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let available = 32 * 1024 * 1024;
    let mut node = open_disk(path.clone(), true, Arc::new(AtomicU64::new(available)));
    fill_above_fixed_line(&mut node, &path);
    let status = node.store_status().unwrap();
    assert_eq!(status.shelf_limit, ShelfLimit::Disk);
    assert_eq!(status.available_bytes, Some(available));
}

#[test]
fn disk_shelf_refuses_without_eviction_and_retries_when_space_returns() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let free = Arc::new(AtomicU64::new(u64::MAX));
    let mut node = open_disk(path.clone(), true, Arc::clone(&free));
    let first = compaction_box(1, 0);
    let first_hash = first.body_hash();
    assert_eq!(
        offer_on_worker(&mut node, path.clone(), vec![first], RECEIVED).0,
        1
    );

    let next = compaction_box(1, 0);
    let before = node.store_status().unwrap().usage;
    let transaction = node.store_fixture(|durable| durable.last_store);
    let frame_bytes = before.image_bytes + before.journal_bytes;
    let reference_bytes = node.store_fixture(|durable| {
        let file = durable.store.box_files().unwrap().next().unwrap();
        file.file_bytes - durable.store.read_box_body(file.body).unwrap().len() as u64
    });
    // At these small transaction numbers the new encoded frame has the
    // same width. The body, reference and image fit, but a second image does not.
    let available = next.bytes().len() as u64 + reference_bytes + frame_bytes;
    free.store(available, Ordering::Relaxed);
    let (admitted, evicted, tombstones, _) =
        offer_on_worker(&mut node, path.clone(), vec![next.clone()], RECEIVED);
    assert_eq!((admitted, evicted.len(), tombstones), (0, 0, 0));
    let after = node.store_status().unwrap();
    assert_eq!(after.available_bytes, Some(available));
    assert_eq!(after.usage, before);
    assert!(node.cut.reader.read(next.body_hash()).is_err());
    assert_eq!(
        node.store_fixture(|durable| durable.last_store).0,
        transaction.0 + 1
    );
    drop(node);
    assert_reopened_bodies(path.clone(), Arc::clone(&free), &[first_hash]);
    free.store(u64::MAX, Ordering::Relaxed);
    let mut node = open_disk(path.clone(), false, free);
    assert_eq!(offer_on_worker(&mut node, path, vec![next], RECEIVED).0, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn disk_shelf_reopens_a_store_larger_than_the_default() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let free = Arc::new(AtomicU64::new(u64::MAX));
    let mut node = open_disk(path.clone(), true, Arc::clone(&free));
    let hashes = fill_above_fixed_line(&mut node, &path);
    drop(node);
    let mut reopened = open_disk(path, false, free);
    assert_reopened_serving(&mut reopened, &hashes).await;
}

#[test]
fn disk_shelf_keeps_the_last_image_on_a_required_checkpoint_write_error() {
    use airgraph_store::{Boundary, CutPoint, Operation};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let free = Arc::new(AtomicU64::new(u64::MAX));
    let mut node = open_disk(path.clone(), true, Arc::clone(&free));
    let first = compaction_box(1, 0);
    let first_hash = first.body_hash();
    assert_eq!(
        offer_on_worker(&mut node, path.clone(), vec![first], RECEIVED).0,
        1
    );
    let installed = std::fs::read(path.join("current.agstore")).unwrap();
    free.store(0, Ordering::Relaxed);
    let before = Arc::clone(&node.cut);
    let staged_box = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed_box = Arc::clone(&staged_box);
    let error = node.store_fixture(move |durable| {
        // Availability is only a query. The fault represents external disk
        // pressure actually preventing the required checkpoint write.
        durable
            .store
            .set_test_faults(Box::new(move |point: CutPoint| {
                if point.operation == Operation::BoxBody {
                    observed_box.store(true, Ordering::Relaxed);
                }
                if point
                    == (CutPoint {
                        operation: Operation::Write,
                        boundary: Boundary::During,
                    })
                {
                    return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
                }
                Ok(())
            }));
        let work = data_offer(durable, vec![compaction_box(1, 0)], RECEIVED);
        execute_commit(durable, work, 0, before, false, None)
            .err()
            .unwrap()
    });
    assert!(!staged_box.load(Ordering::Relaxed));
    let DriverError::Store(error) = error else {
        panic!("expected the store's existing IO error, got {error:?}");
    };
    assert_eq!(error.kind(), ErrorKind::Io);
    assert_eq!(
        std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::StorageFull
    );
    drop(node);
    assert_eq!(
        std::fs::read(path.join("current.agstore")).unwrap(),
        installed
    );
    assert_reopened_bodies(path, free, &[first_hash]);
}

fn deposit_on_worker(node: &mut Node, boxes: &[VerifiedBox], sequence: u64) -> Response {
    use crate::driver::tests::recognition_reopen::request;

    let ring = context(0).ring;
    let mut envelope = request(node, ring, Verb::Ping, 1);
    envelope.metadata.request.id.0[..8].copy_from_slice(&sequence.to_be_bytes());
    envelope.body = BoundedBytes::new(
        Verb::Deposit {
            shelf: boxes[0].placement().placement(),
            snapshot: retention_fingerprint(boxes.iter().map(VerifiedBox::id)),
            epoch: 0,
            boxes: boxes.iter().map(|boxed| boxed.bytes().to_vec()).collect(),
        }
        .encode()
        .unwrap(),
        ByteLimit(airgraph_wire::v0::REASSEMBLY_BYTES),
    )
    .unwrap();
    let request = envelope.metadata.request;
    let step = node.step(Input::Network(envelope)).unwrap();
    let transaction = step.effects.iter().find_map(|effect| match effect {
        Effect::Persist(persist) => Some(persist.transaction),
        _ => None,
    });
    let effects = if let Some(transaction) = transaction {
        let ArchiveExecution::Durable(completion, evictions) =
            node.execute_fixture_archive(transaction, |_| {}).unwrap()
        else {
            panic!("DEPOSIT must complete through its ordinary checkpoint");
        };
        assert!(evictions.is_empty());
        node.finish_fixture_receipt(completion)
            .unwrap()
            .unwrap()
            .effects
    } else {
        step.effects
    };
    effects
        .into_iter()
        .find_map(|effect| match effect {
            Effect::Send(reply) if reply.metadata.request == request => {
                Some(Response::decode(reply.body.as_slice()).unwrap())
            }
            _ => None,
        })
        .expect("DEPOSIT response")
}

#[tokio::test(flavor = "current_thread")]
async fn disk_shelf_admits_orphan_deposits_past_default_and_refuses_when_staging_will_not_fit() {
    use crate::activity::{Kind, Ownership};
    use crate::driver::tests::recognition_reopen::start_history_node;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let free = Arc::new(AtomicU64::new(64 * 1024 * 1024));
    let mut node = open_disk(path, true, Arc::clone(&free));
    node.enable_activity();
    start_history_node(&mut node, &[context(0).ring]).await;
    let first = compaction_box(1, 0);
    let box_bytes = first.bytes().len() as u64;
    let count = (STORE_MEASURING_LINE / box_bytes) as usize + 1;
    let boxes: Vec<_> = std::iter::once(first)
        .chain((1..count).map(|_| compaction_box(1, 0)))
        .collect();
    for (round, batch) in boxes.chunks(airgraph_wire::v0::BATCH).enumerate() {
        assert_eq!(
            deposit_on_worker(&mut node, batch, round as u64),
            Response::Accepted
        );
    }
    let before = node.store_status().unwrap().usage;
    assert!(before.body_bytes > STORE_MEASURING_LINE);
    assert_eq!(before.reference_count, count as u64);
    let reference_bytes = node.store_fixture(move |durable| {
        let file = durable.store.box_files().unwrap().next().unwrap();
        assert_eq!(file.header.role, BoxRole::Indexer);
        file.file_bytes - box_bytes
    });

    let next = compaction_box(1, 0);
    let inventory = node.activity().await.unwrap().unwrap();
    assert_eq!(
        inventory
            .rows
            .iter()
            .filter(|row| row.kind == Kind::Held)
            .count(),
        count
    );
    assert!(
        inventory
            .rows
            .iter()
            .all(|row| row.ownership == Ownership::Unknown)
    );
    let available = box_bytes + reference_bytes + before.image_bytes + before.journal_bytes;
    free.store(available, Ordering::Relaxed);
    assert_eq!(
        deposit_on_worker(&mut node, std::slice::from_ref(&next), u64::MAX - 1),
        Response::Refused { closer: Vec::new() }
    );
    let after = node.store_status().unwrap();
    assert_eq!(after.available_bytes, Some(available));
    assert_eq!(after.usage, before);
    assert!(node.cut.reader.read(next.body_hash()).is_err());
    assert_eq!(node.activity().await.unwrap().unwrap(), inventory);
    free.store(64 * 1024 * 1024, Ordering::Relaxed);
    assert_eq!(
        deposit_on_worker(&mut node, &[next], u64::MAX),
        Response::Accepted
    );
    assert_eq!(
        node.store_status().unwrap().usage.reference_count,
        count as u64 + 1
    );
    let after = node.activity().await.unwrap().unwrap();
    assert_eq!(
        after
            .rows
            .iter()
            .filter(|row| row.kind == Kind::Held)
            .count(),
        count + 1
    );
    let received = after.rows[count + 1];
    assert_eq!(received.kind, Kind::Received);
    assert_eq!(received.number, after.rows[count].number);
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_shelf_stays_full_with_keyed_publications_and_receive_facts() {
    use airgraph_wire::schema::{FragHeader, Piece};

    const CHECKPOINTS: u8 = 104;
    let root = tempfile::tempdir().unwrap();
    let sender_path = root.path().join("sender");
    let (knowledge, author) = receipt_author();
    let conv = knowledge.conv_id;
    let now = RECEIVED + 10;
    let epoch = knowledge.clock.epoch(WallTime(Duration::from_secs(now)));
    let mut snapshot = Snapshot::with_conversation(knowledge, Some(author));
    snapshot.airplane = true;
    drop(
        FileStore::open(
            &sender_path,
            OpenMode::CreateWithOrdinalProof(to_store(
                snapshot.encode_reference_state(STATE_LIMIT).unwrap(),
            )),
        )
        .unwrap(),
    );
    let mut sender = Node::open_with_wall_clock(
        options(sender_path, false),
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(now)),
    )
    .unwrap();
    sender.start().await.unwrap();
    for key in 1..=u64::from(CHECKPOINTS) {
        let command = sender.publish_keyed(conv, key, vec![42]).await.unwrap();
        assert!(matches!(
            sender.wait_for_publish(command, conv, key).await.unwrap(),
            PublishOutcome::Committed(_)
        ));
    }
    let mut snapshot = recovered(&sender);
    drop(sender);
    // Use the authored checkpoint after placement, with no journal bodies
    // carried into this shelf-admission fixture.
    snapshot.outbox.clear();
    let path = root.path().join("node");
    drop(
        FileStore::open(
            &path,
            OpenMode::CreateWithOrdinalProof(to_store(
                snapshot.encode_reference_state(STATE_LIMIT).unwrap(),
            )),
        )
        .unwrap(),
    );
    let mut node = open(path.clone(), false, now).unwrap();
    let initial: Vec<_> = (0..20).map(|_| compaction_box(1, 0)).collect();
    let line = 20 * (initial[0].bytes().len() as u64 + 232) + 1024;
    node.measuring_line_fixture(line);
    let _ = offer_on_worker(&mut node, path.clone(), initial, RECEIVED);
    for generation in 1..=CHECKPOINTS {
        let incoming = compaction_box(1, 0);
        let before = Arc::clone(&node.cut);
        let proof = node.removal_proof.take();
        let verified = node.recognition_verified;
        let result = node.store_fixture(move |durable| {
            let mut fact = Snapshot::default();
            fact.piece_history
                .observe(
                    [11; 32],
                    conv,
                    epoch,
                    &Piece {
                        frag: FragHeader {
                            blob_ref: [generation; 32],
                            index: 0,
                            count: 1,
                            kind: 0,
                        },
                        payload: vec![generation],
                        piece_sig: [0; 64],
                    },
                    [generation; 32],
                    |_| false,
                )
                .unwrap();
            let mut work = data_offer(durable, vec![incoming], now);
            work.prepared.facts = fact.fixture_reference_facts();
            execute_commit(durable, work, 0, before, verified, proof).unwrap()
        });
        if let Some(reclaimed) = result.reclaimed {
            node.apply_cleanup_result(*reclaimed).unwrap();
        }
        node.install_cut(result.update.unwrap()).unwrap();
        node.reap_cleanup();
    }
    let usage = node.store_status().unwrap().usage;
    assert!(usage.total_bytes > line);
    assert!(
        usage.body_count >= 19,
        "{} bodies at a 20-box line",
        usage.body_count
    );
    assert_eq!(fact_rows(&node).len(), CHECKPOINTS as usize);
    let reopened = recovered(&node);
    assert!((1..=u64::from(CHECKPOINTS)).all(|key| {
        reopened.conversations[&conv]
            .publication_result(key)
            .is_some()
    }));
}

#[test]
fn f1_compaction_keeps_removal_files_bounded_across_200_evictions() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = open(path.clone(), true, RECEIVED).unwrap();
    let initial: Vec<_> = (0..20).map(|_| compaction_box(1, 0)).collect();
    let line = 20 * (initial[0].bytes().len() as u64 + 232) + 1024;
    node.measuring_line_fixture(line);
    assert_eq!(
        offer_on_worker(&mut node, path.clone(), initial, RECEIVED).0,
        20
    );
    let mut total_evictions = 0;
    let mut peak = 0;
    let mut largest_batch = 0;
    let mut live = 20;
    let mut removal_count = 0;
    for _ in 0..200 {
        let (admitted, evicted, files, usage) = offer_on_worker(
            &mut node,
            path.clone(),
            vec![compaction_box(1, 0)],
            RECEIVED,
        );
        let evicted = evicted.len();
        assert_eq!(admitted, 1, "a new box was refused");
        assert!(usage <= line, "{usage} exceeds measuring line {line}");
        total_evictions += evicted;
        largest_batch = largest_batch.max(evicted);
        live = live + admitted - evicted;
        peak = peak.max(files);
        removal_count = files;
        if total_evictions >= 200 {
            break;
        }
    }
    node.cleanup_fixture();
    let settled = removal_files(&path);
    eprintln!(
        "{total_evictions} evictions, {removal_count} removal files (peak {peak}, {settled} after cleanup), {live} live boxes"
    );
    assert_eq!(total_evictions, 200);
    let window = airgraph_wire::v0::SNAPSHOT_HISTORY;
    // The physical count during admission includes its newly installed
    // tombstones; the proof of which old cuts can go comes after that image.
    assert!(peak <= window + largest_batch);
    assert!(settled <= window);
    assert!(live >= 19);
}

#[test]
fn f1_compaction_keeps_format_six_removals_bounded_across_ten_paid_placements() {
    const PAID_DEPTH: u16 = 5;
    const SHELVES: usize = 10;
    const BOXES_PER_SHELF: u64 = 10;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = open(path.clone(), true, RECEIVED + 300).unwrap();
    assert!(node.store_fixture(|durable| durable.store.requires_ordinal_proof().unwrap()));

    let mut placements = BTreeMap::new();
    for seed in 0..=u8::MAX {
        let boxed = compaction_box(PAID_DEPTH, seed);
        placements.entry(boxed.placement()).or_insert((seed, boxed));
        if placements.len() == SHELVES {
            break;
        }
    }
    assert_eq!(placements.len(), SHELVES);
    let boxes_full = SHELVES as u64 * BOXES_PER_SHELF;
    let box_bytes = placements.values().next().unwrap().1.bytes().len() as u64 + 232;
    let line = boxes_full * box_bytes + 1024;
    node.measuring_line_fixture(line);
    let mut seeds = Vec::new();
    for (seed, first) in placements.into_values() {
        seeds.push(seed);
        let boxes = std::iter::once(first)
            .chain((1..BOXES_PER_SHELF).map(|_| compaction_box(PAID_DEPTH, seed)))
            .collect();
        let (admitted, evicted, _, _) = offer_on_worker(&mut node, path.clone(), boxes, RECEIVED);
        assert_eq!(admitted as u64, BOXES_PER_SHELF);
        assert!(evicted.is_empty());
    }

    let mut evictions = BTreeMap::new();
    let mut peak = 0;
    let mut largest_batch = 0;
    for (index, seed) in seeds.into_iter().cycle().take(250).enumerate() {
        let (admitted, evicted, files, usage) = offer_on_worker(
            &mut node,
            path.clone(),
            vec![compaction_box(PAID_DEPTH, seed)],
            RECEIVED + 1 + index as u64,
        );
        assert_eq!(admitted, 1);
        assert!(usage <= line);
        peak = peak.max(files);
        largest_batch = largest_batch.max(evicted.len());
        for file in evicted {
            *evictions.entry(file.header.placement).or_insert(0) += 1;
        }
    }
    node.cleanup_fixture();
    let settled = removal_files(&path);
    let usage = node.cut.status.usage;
    let total: usize = evictions.values().sum();
    let window = SHELVES * airgraph_wire::v0::SNAPSHOT_HISTORY;
    eprintln!(
        "{total} evictions across {} paid placements, {settled} removal files after cleanup (peak {peak}), {} live boxes",
        evictions.len(),
        usage.body_count
    );
    assert_eq!(evictions.len(), SHELVES);
    assert!(evictions.values().all(|&evicted| evicted >= 20));
    assert!(peak <= window + largest_batch, "peak removal count {peak}");
    assert!(settled <= window, "settled removal count {settled}");
    // The final cleanup may free space for another box after the last
    // admission. Charge the archive history still on the shelf.
    let metadata_bytes = usage.shelf_bytes - usage.body_count * box_bytes;
    assert!(
        usage.body_count + metadata_bytes.div_ceil(box_bytes) + 1 >= boxes_full,
        "settled live boxes no longer fill the measuring line"
    );
}

fn legacy_compaction_node(path: &std::path::Path, now: u64) -> Node {
    drop(
        FileStore::open(
            path,
            OpenMode::Create(to_store(
                Snapshot::default()
                    .encode_reference_state(STATE_LIMIT)
                    .unwrap(),
            )),
        )
        .unwrap(),
    );
    let node = open(path.to_path_buf(), false, now).unwrap();
    assert!(!node.store_fixture(|durable| durable.store.requires_ordinal_proof().unwrap()));
    node
}

#[test]
fn f1_compaction_clears_legacy_removals_after_eviction() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = legacy_compaction_node(&path, RECEIVED + 100);
    let initial: Vec<_> = (0..20).map(|_| compaction_box(1, 0)).collect();
    let line = 20 * (initial[0].bytes().len() as u64 + 232) + 1024;
    node.measuring_line_fixture(line);
    assert_eq!(
        offer_on_worker(&mut node, path.clone(), initial, RECEIVED).0,
        20
    );
    let mut total = 0;
    for index in 1..=60 {
        let (admitted, evicted, _, usage) = offer_on_worker(
            &mut node,
            path.clone(),
            vec![compaction_box(1, 0)],
            RECEIVED + index,
        );
        assert_eq!(admitted, 1);
        assert!(usage <= line);
        total += evicted.len();
    }
    node.cleanup_fixture();
    let settled = removal_files(&path);
    eprintln!("{total} legacy evictions, {settled} removal files after cleanup");
    assert!(total >= 50);
    assert_eq!(settled, 0);
}

#[test]
fn f1_compaction_resumes_legacy_eviction_cleanup_on_reopen() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let now = RECEIVED + 100;
    let mut node = legacy_compaction_node(&path, now);
    let initial = compaction_box(1, 0);
    node.measuring_line_fixture(initial.bytes().len() as u64 + 232 + 1024);
    assert_eq!(
        offer_on_worker(&mut node, path.clone(), vec![initial], RECEIVED).0,
        1
    );

    // Stop at the image boundary, before the node receives the eviction
    // and schedules cleanup. There is no ordinal gap yet.
    node.store_fixture(|durable| {
        let work = data_offer(durable, vec![compaction_box(1, 0)], RECEIVED + 1);
        let ArchiveExecution::Durable(receipt, evicted) =
            durable.execute_archive_work(work, 0).unwrap()
        else {
            panic!("DATA replacement must be durable");
        };
        assert_eq!(receipt.data_admitted, Some(1));
        assert_eq!(evicted.len(), 1);
        let sequence = durable.store.box_reference_high_water().unwrap();
        assert!(
            ordered_recognition(&durable.store, sequence, false, false)
                .unwrap()
                .is_some()
        );
    });
    drop(node);
    assert_eq!(removal_files(&path), 1);

    let mut reopened = open(path.clone(), false, now).unwrap();
    reopened.cleanup_fixture();
    assert_eq!(removal_files(&path), 0);
    assert_eq!(reopened.cut.status.usage.body_count, 1);
}

#[test]
fn f1_compaction_applies_an_older_proof_after_a_foreground_admission() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let node = open(path.clone(), true, RECEIVED).unwrap();
    node.store_fixture(move |durable| {
        let header = |id, expires| BoxHeader {
            role: BoxRole::Tenant,
            own_commit: None,
            protocol_id: [id; 32],
            shelf: [0; 34],
            placement: [0; 34],
            expires,
            conversation: None,
            ring: [0; 9],
        };
        durable.store.write_box(header(1, 1), b"old body").unwrap();
        durable.store.expire_boxes(1).unwrap();
        let sequence = durable.store.box_reference_high_water().unwrap();
        durable.store.write_box(header(2, 2), b"new body").unwrap();
        assert!(durable.store.box_reference_high_water().unwrap() > sequence);
        assert_eq!(removal_files(&path), 1);
        let proof = RemovalProof {
            sequence,
            serving: vec![sequence.0],
            nonserving: Vec::new(),
        };
        let result = cleanup_slice(durable, Some(proof), true).unwrap();
        assert_eq!(result.retired, [sequence.0]);
        assert_eq!(removal_files(&path), 0);
        assert_eq!(durable.store.box_files().unwrap().count(), 1);
    });
}

#[tokio::test(flavor = "current_thread")]
async fn f1_compaction_funds_data_admission_before_selecting_a_live_victim() {
    check_reclaim_before_admission(false).await;
    check_reclaim_before_admission(true).await;
}

async fn check_reclaim_before_admission(ordinary_reply_pending: bool) {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    let (mut node, ask) = page.at_line().await;
    node.cleanup_fixture();
    if ordinary_reply_pending {
        node.cleanup_reply = Some(StoreReply::new(
            node.worker
                .submit(true, |durable| cleanup_slice(durable, None, true)),
        ));
    }
    let with_tombstone = node.edit_store_fixture(|durable| {
        durable
            .store
            .write_box(
                BoxHeader {
                    role: BoxRole::Census,
                    protocol_id: [101; 32],
                    shelf: [0; 34],
                    placement: [0; 34],
                    expires: RECEIVED,
                    own_commit: None,
                    conversation: None,
                    ring: [0; 9],
                },
                b"retired non-serving occupancy",
            )
            .unwrap();
        durable
            .remove_archive_boxes(|store| Ok(store.expire_boxes(RECEIVED)?))
            .unwrap();
        durable.store.post_sweep_usage().unwrap().shelf_bytes
    });
    // The incoming body and reference are 100 bytes over the line until the
    // proved tombstone is replaced by its smaller ordinal proof.
    let line = with_tombstone + page.boxes[3].boxed.bytes().len() as u64 + 232 - 100;
    node.measuring_line_fixture(line);
    assert_eq!(node.removal_proof.is_some(), ordinary_reply_pending);
    let batch = page.data(&mut node, ask, 3..4);
    node.drive_fixture(batch).unwrap();
    assert_eq!(retention_holdings(&node), page.ids());
    assert_eq!(node.status().await.unwrap().evicted_holdings, 0);
    assert_eq!(removal_files(&page.path), 0);
    assert!(node.store_status().unwrap().usage.shelf_bytes <= line);
}
