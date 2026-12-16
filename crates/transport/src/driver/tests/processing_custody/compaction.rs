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

fn offer_on_worker(
    node: &mut Node,
    root: PathBuf,
    boxes: Vec<VerifiedBox>,
) -> (usize, usize, usize, u64) {
    let before = Arc::clone(&node.cut);
    let verified = node.recognition_verified;
    let proof = node.removal_proof.take();
    let (result, files) = node.store_fixture(move |durable| {
        let mut snapshot = recover_reference_snapshot(&durable.store, STATE_LIMIT).unwrap();
        snapshot.transaction.0 += 1;
        let shelf = boxes[0].placement();
        assert!(boxes.iter().all(|boxed| boxed.placement() == shelf));
        let received = WallTime(Duration::from_secs(RECEIVED));
        let headers = durable.store.box_files().unwrap();
        let holdings = headers
            .map(|file| {
                (
                    file.header.shelf,
                    file.header.protocol_id,
                    file.body,
                    file.header.expires,
                )
            })
            .collect();
        let work = ArchiveWork {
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
        };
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
        evictions.len(),
        files,
        usage.total_bytes,
    )
}

fn compaction_box() -> VerifiedBox {
    struct SamePaidShelf(bool);

    impl Entropy for SamePaidShelf {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            if std::mem::take(&mut self.0) {
                // The heartbeat's first random value determines its paid
                // shelf. Keep that shelf fixed; the box IDs stay distinct.
                bytes.fill(0);
                Ok(())
            } else {
                OsEntropy.fill(bytes)
            }
        }
    }

    airgraph_core::census::make_heartbeat(0, 1, &mut SamePaidShelf(true)).unwrap()
}

#[test]
fn f1_compaction_keeps_removal_files_bounded_across_200_evictions() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = open(path.clone(), true, RECEIVED).unwrap();
    let initial: Vec<_> = (0..20).map(|_| compaction_box()).collect();
    let line = 20 * (initial[0].bytes().len() as u64 + 232) + 1024;
    node.measuring_line_fixture(line);
    assert_eq!(offer_on_worker(&mut node, path.clone(), initial).0, 20);
    let mut total_evictions = 0;
    let mut peak = 0;
    let mut largest_batch = 0;
    let mut live = 20;
    let mut removal_count = 0;
    for _ in 0..200 {
        let (admitted, evicted, files, usage) =
            offer_on_worker(&mut node, path.clone(), vec![compaction_box()]);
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
