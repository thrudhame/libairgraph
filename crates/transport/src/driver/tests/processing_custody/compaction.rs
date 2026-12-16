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
        usage.total_bytes,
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
    // admission. Charge both proof history and the image's dropped IDs.
    let metadata_bytes = usage.total_bytes - usage.body_count * box_bytes;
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
        durable.store.post_sweep_usage().unwrap().total_bytes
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
    assert!(node.store_status().unwrap().usage.total_bytes <= line);
}
