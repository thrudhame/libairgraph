use super::*;
use airgraph_core::{
    census::make_heartbeat, clock::TENANT_TTL, directory::Directory, tenant::Shelf,
};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::{
    recognition::{Fingerprint, Recognition, fingerprint_from_digest, set_fingerprint_preimage},
    schema::{Response, Verb, encode_placement},
    v0,
};
use std::path::Path;

mod body_reads;

fn fingerprint(boxes: &[&VerifiedBox]) -> Fingerprint {
    fingerprint_from_digest(
        hash_canonical(&set_fingerprint_preimage(boxes.iter().map(|b| b.id()))).unwrap(),
    )
}

pub(super) fn request(node: &Node, ring: RingKey, verb: Verb, serial: u8) -> NetworkEnvelope {
    let request = RequestToken {
        context: node.core.context_for(ring).unwrap(),
        id: RequestId([serial; 32]),
    };
    NetworkEnvelope {
        metadata: NetworkMetadata {
            request,
            origin: Peer {
                id: node.core.peer_for(ring).unwrap().id,
                pointer: "127.0.0.2:1703".parse().unwrap(),
            },
            recipient: node.core.peer_for(ring).unwrap(),
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(ReversePathToken([serial; 32])),
        },
        body: BoundedBytes::new(verb.encode().unwrap(), ByteLimit(65536)).unwrap(),
    }
}

pub(super) fn ask(
    node: &mut Node,
    ring: RingKey,
    shelf: Shelf,
    fp: Fingerprint,
    serial: u8,
) -> Response {
    let envelope = request(
        node,
        ring,
        Verb::Get {
            shelf: shelf.placement(),
            recognition: Recognition::Fingerprint(fp),
        },
        serial,
    );
    answer(node, envelope)
}

pub(super) fn answer(node: &mut Node, envelope: NetworkEnvelope) -> Response {
    let request = envelope.metadata.request;
    let reply = node
        .step(Input::Network(envelope))
        .unwrap()
        .effects
        .into_iter()
        .find_map(|effect| match effect {
            Effect::Send(envelope) if envelope.metadata.request == request => {
                Some(Response::decode(envelope.body.as_slice()).unwrap())
            }
            _ => None,
        });
    reply.expect("reopened holder must answer GET")
}

#[tokio::test(flavor = "current_thread")]
async fn r3_store_worker_serves_committed_get_before_later_image_sync() {
    use airgraph_wire::recognition::Bloom;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("holder");
    let ring = context(0).ring;
    let epoch = 2000;
    let now = epoch * v0::NETWORK_EPOCH_HOURS * 3600 + 30;
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let committed = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
    let pending = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
    let mut store =
        FileStore::open(&path, OpenMode::CreateWithOrdinalProof(to_store(state(0)))).unwrap();
    put(
        &mut store,
        BoxRole::Tenant,
        shelf,
        &committed,
        now + TENANT_TTL.as_secs(),
        None,
    );
    drop(store);
    let mut node = Node::open_with_wall_clock(
        history_options(&path, &[ring]),
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(now)),
    )
    .unwrap();
    start_history_node(&mut node, &[ring]).await;
    let unknown = [0x74; v0::FINGERPRINT_BYTES];
    let Response::RecognitionChallenge { salt } = ask(&mut node, ring, shelf, unknown, 71) else {
        panic!("fixture expected a challenge for an unknown fingerprint");
    };
    let repeat = request(
        &node,
        ring,
        Verb::Get {
            shelf: shelf.placement(),
            recognition: Recognition::Bloom {
                fingerprint: unknown,
                bloom: Box::new(Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap()),
            },
        },
        71,
    );
    let deposit = request(
        &node,
        ring,
        Verb::Deposit {
            shelf: shelf.placement(),
            snapshot: fingerprint(&[&pending]),
            epoch,
            boxes: vec![pending.bytes().to_vec()],
        },
        72,
    );
    let mut held = super::store_worker::HeldImage::on(&node);
    // Like ask(), the deposit is injected at validated semantic ingress. On
    // the synchronous baseline its Accepted reply also tries to traverse the
    // mover here, where the synthetic reverse handle has no real owner. That
    // exact post-commit refusal says nothing about the held disk cut.
    assert!(matches!(
        node.input(Input::Network(deposit)),
        Ok(()) | Err(DriverError::Mover(MoverError::UnknownRequest))
    ));
    (&mut held.entered).await.unwrap();
    let response = answer(&mut node, repeat);
    held.observed.send(()).unwrap_or(());
    assert!(
        held.join(),
        "eligible GET did not reply until the later image sync was released"
    );
    assert_delta(response, &[&committed], &[&committed]);
}

pub(super) fn history_options(path: &Path, rings: &[RingKey]) -> OpenOptions {
    OpenOptions {
        path: path.to_path_buf(),
        create: false,
        store_limits: limits(),
        core: NodeConfig {
            rings: rings
                .iter()
                .map(|&key| RingConfig {
                    key,
                    pointer: std::net::UdpSocket::bind("127.0.0.1:0")
                        .unwrap()
                        .local_addr()
                        .unwrap(),
                    seeds: Vec::new(),
                })
                .collect(),
            levers: ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            read_depth: 4,
            minimum_depth: 4,
            distribution_centre: false,
            tenant_capacity: 1024 * 1024,
            deposit_capacity: 1024 * 1024,
            registration_capacity: 64,
            state_limit: ByteLimit(1024 * 1024),
            max_derive_ahead_epochs: 128,
            max_counter_trials: 128,
            prekey_policy: None,
        },
    }
}

pub(super) async fn start_history_node(node: &mut Node, rings: &[RingKey]) {
    node.start().await.unwrap();
    let mut pending: std::collections::HashSet<_> = rings.iter().copied().collect();
    assert_eq!(pending.len(), rings.len(), "duplicate ring in fixture");
    // A service turn can make multiple rings ready, in either order.
    for &ring in rings {
        make_join_due(node, ring);
    }
    while !pending.is_empty() {
        let event = node
            .poll_event(Duration::ZERO)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("missing LocalReady for {pending:?}"))
            .event;
        match event {
            NodeEvent::LocalReady { ring, .. } => assert!(
                pending.remove(&ring),
                "unexpected or duplicate LocalReady for {ring:?}"
            ),
            // An already-ready ring can finish a local INDEX while another
            // ring still owes its Ready. This signal does not pay that debt.
            NodeEvent::RegistrantsPerShelf { ring, .. } => assert!(
                rings.contains(&ring) && !pending.contains(&ring),
                "indicator before LocalReady or on an unexpected ring {ring:?}"
            ),
            NodeEvent::NoContact => {}
            _ => panic!("expected LocalReady for {pending:?}, got {event:?}"),
        }
    }
}

fn assert_delta(response: Response, current: &[&VerifiedBox], new: &[&VerifiedBox]) {
    let Response::Data(Verb::Data {
        boxes, snapshot, ..
    }) = response
    else {
        panic!("expected exact DATA, got {response:?}");
    };
    assert_eq!(snapshot, fingerprint(current));
    assert_eq!(boxes.len(), new.len());
    assert_eq!(
        boxes.into_iter().collect::<BTreeSet<_>>(),
        new.iter().map(|boxed| boxed.bytes().to_vec()).collect()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn r1_real_empty_between_gets_retires_observed_membership() {
    let epoch = 2000;
    let now = epoch * v0::NETWORK_EPOCH_HOURS * 3600 + 30;
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let a = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
    let b = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
    let ring = context(0).ring;
    for proof in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("holder");
        let mode = if proof {
            OpenMode::CreateWithOrdinalProof(to_store(state(0)))
        } else {
            OpenMode::CreateWithReceipts(to_store(state(0)))
        };
        let mut store = FileStore::open(&path, mode).unwrap();
        put(&mut store, BoxRole::Tenant, shelf, &a, now + 1, None);
        drop(store);
        let wall = Arc::new(AtomicU64::new(now));
        let open = || {
            Node::open_with_wall_clock(
                history_options(&path, &[ring]),
                STORE_MEASURING_LINE,
                wall.clone(),
            )
            .unwrap()
        };
        let mut node = open();
        start_history_node(&mut node, &[ring]).await;
        let old = fingerprint(&[&a]);
        assert_delta(ask(&mut node, ring, shelf, old, 1), &[&a], &[]);
        wall.store(now + 1, Ordering::Relaxed);
        node.input_fixture(Input::ClockAdvanced).unwrap();
        assert!({
            let hash = a.body_hash();
            node.store_fixture(move |d| d.store.read_box_body(hash).is_err())
        });
        let proof_path = path.join("boxes/retired/ordinals");
        let before_admission = proof.then(|| std::fs::read(&proof_path).unwrap());
        let deposit = request(
            &node,
            ring,
            Verb::Deposit {
                shelf: shelf.placement(),
                snapshot: fingerprint(&[&b]),
                epoch,
                boxes: vec![b.bytes().to_vec()],
            },
            2,
        );
        // Like ask(), use the validated ingress boundary without a synthetic
        // mover reply reservation. Run the real persistence and completion.
        let effects = node.step(Input::Network(deposit)).unwrap().effects;
        let persist = effects
            .into_iter()
            .find_map(|effect| match effect {
                Effect::Persist(persist) => Some(persist),
                _ => None,
            })
            .expect("new deposit must enter the ordinary durability path");
        let ArchiveExecution::Durable(completion, _) = node
            .execute_fixture_archive(persist.transaction, |_| {})
            .unwrap()
        else {
            panic!("deposit must be durable");
        };
        let effects = node
            .finish_fixture_receipt(completion)
            .unwrap()
            .unwrap()
            .effects;
        assert!(
            effects
                .into_iter()
                .any(|effect| matches!(effect, Effect::Send(envelope)
            if Response::decode(envelope.body.as_slice()) == Ok(Response::Accepted)))
        );
        assert_eq!(
            node.store_fixture(|d| d.store.box_reference_high_water().unwrap()),
            BoxSequence(3)
        );
        assert_eq!(
            before_admission,
            proof.then(|| std::fs::read(&proof_path).unwrap())
        );
        assert!(
            matches!(
                ask(&mut node, ring, shelf, old, 3),
                Response::RecognitionChallenge { .. }
            ),
            "pre-empty observation must not survive a live re-admission"
        );
        assert_delta(
            ask(&mut node, ring, shelf, fingerprint(&[&b]), 4),
            &[&b],
            &[],
        );
        drop(node);
        let mut node = open();
        start_history_node(&mut node, &[ring]).await;
        assert!(
            matches!(
                ask(&mut node, ring, shelf, old, 5),
                Response::RecognitionChallenge { .. }
            ),
            "pre-empty membership must not survive reopen"
        );
        node.cleanup_fixture();
        let retained = node.store_fixture(|d| d.store.box_reference_history().unwrap());
        assert_eq!(retained.len(), if proof { 1 } else { 2 });
        assert_eq!(retained.last().unwrap().admission, BoxSequence(3));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn r1_get_distinguishes_compaction_from_an_additional_missing_ordinal() {
    let epoch = 2000;
    let now = epoch * v0::NETWORK_EPOCH_HOURS * 3600 + 30;
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let [a, b, x, y] = std::array::from_fn(|_| make_heartbeat(epoch, 1, &mut OsEntropy).unwrap());
    let ring = context(0).ring;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("holder");
    let mut store =
        FileStore::open(&path, OpenMode::CreateWithOrdinalProof(to_store(state(0)))).unwrap();
    put(&mut store, BoxRole::Tenant, shelf, &a, now + 20, None); // 1
    put(&mut store, BoxRole::Processing, shelf, &x, now - 2, None); // 2
    put(&mut store, BoxRole::Tenant, shelf, &y, now - 1, None); // 3
    put(&mut store, BoxRole::Tenant, shelf, &b, now + 20, None); // 4
    store.expire_boxes(now - 2).unwrap(); // 5, nonserving
    store
        .compact_retired_box_references(&[BoxSequence(5)])
        .unwrap();
    drop(store);
    let open = || {
        Node::open_with_wall_clock(
            history_options(&path, &[ring]),
            STORE_MEASURING_LINE,
            Arc::new(AtomicU64::new(now)),
        )
        .unwrap()
    };
    let mut node = open(); // 6, serving (Y)
    start_history_node(&mut node, &[ring]).await;
    assert_delta(
        ask(&mut node, ring, shelf, fingerprint(&[&a, &y]), 1),
        &[&a, &b],
        &[&b],
    );
    assert_eq!(
        node.store_fixture(|d| d.store.box_reference_high_water().unwrap()),
        BoxSequence(6)
    );
    assert_eq!(
        node.store_fixture(|d| d.store.box_reference_history().unwrap())
            .len(),
        3
    );
    drop(node);
    // Lose a live interior ordinal after a real compaction. Y's tombstone
    // remains, so maximum/count alone cannot turn this into an exact A cut.
    let hex: String = b
        .body_hash()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::remove_file(path.join("boxes/bodies").join(&hex[..2]).join(&hex)).unwrap();
    let mut node = open();
    start_history_node(&mut node, &[ring]).await;
    assert!(matches!(
        ask(&mut node, ring, shelf, fingerprint(&[&a, &y]), 2),
        Response::RecognitionChallenge { .. }
    ));
    assert_delta(
        ask(&mut node, ring, shelf, fingerprint(&[&a]), 3),
        &[&a],
        &[],
    );
    assert!(
        node.store_fixture(|d| d.store.complete_box_reference_history().unwrap())
            .is_none()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn r1_reopen_reclaims_only_ordinals_outside_all_affected_get_cuts() {
    let epoch = 2000;
    let span = v0::NETWORK_EPOCH_HOURS * 3600;
    let now = epoch * span + 30;
    let first = context(0).ring;
    let second = RingKey {
        connection: ConnectionId(2),
        ..first
    };
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("holder");
    let opts = || history_options(&path, &[first, second]);
    let mut snapshot = Snapshot::default();
    for ring in &opts().core.rings {
        snapshot.indexers.push((
            ring.key,
            Directory::new(
                epoch,
                Peer {
                    id: [40; 32],
                    pointer: ring.pointer,
                },
                v0::N_IDX,
                64,
                1024 * 1024,
            )
            .snapshot(),
        ));
    }
    let prefix = |key| Shelf::cut(2, [key; 32]).unwrap();
    let boxed_at = |key| loop {
        let boxed = make_heartbeat(epoch, 2, &mut OsEntropy).unwrap();
        if boxed.placement() == prefix(key) {
            break boxed;
        }
    };
    let a = boxed_at(0x80);
    let inactive = boxed_at(0x00);
    let protected = boxed_at(0x40);
    let mailbox = boxed_at(0x40);
    let other_mailbox = boxed_at(0x40);
    let [ancestor, deep] =
        [2, 11].map(|depth| Shelf::cut(depth, protected.placement().key()).unwrap());
    let shared = Shelf::cut(0, [0; 32]).unwrap();
    let create = OpenMode::CreateWithOrdinalProof(to_store(
        snapshot
            .encode_reference_state(opts().core.state_limit)
            .unwrap(),
    ));
    let mut store = FileStore::open(&path, create).unwrap();
    put(&mut store, BoxRole::Own, shared, &a, now + 100, None);
    put(
        &mut store,
        BoxRole::Tenant,
        shared,
        &inactive,
        now - 2,
        None,
    );
    put(
        &mut store,
        BoxRole::Indexer,
        deep,
        &mailbox,
        (epoch + 1) * span,
        Some(first),
    );
    put(
        &mut store,
        BoxRole::Tenant,
        shared,
        &protected,
        now - 1,
        None,
    );
    // Capture an actual ordered retirement, not timestamp-derived membership.
    store.expire_boxes(now - 1).unwrap();
    put(
        &mut store,
        BoxRole::Indexer,
        deep,
        &other_mailbox,
        (epoch + 1) * span,
        Some(second),
    );
    put(&mut store, BoxRole::Tenant, shared, &a, now + 1, None);
    let added: Vec<_> = (0..16).map(|_| boxed_at(0xc0)).collect();
    for boxed in &added {
        put(&mut store, BoxRole::Tenant, shared, boxed, now + 100, None);
    }
    let processing = boxed_at(0x00);
    put(
        &mut store,
        BoxRole::Processing,
        shared,
        &processing,
        now,
        None,
    );
    let wall = Arc::new(AtomicU64::new(now));
    let open = || Node::open_with_wall_clock(opts(), STORE_MEASURING_LINE, wall.clone()).unwrap();
    drop(store);
    for pass in 0..2 {
        let mut node = open();
        if pass == 0 {
            // Startup decides expiry immediately, but ordinal compaction must
            // not overtake the watermark's canonical reference publication.
            assert!(node.store_fixture(|d| d.store.has_expiry_cleanup()));
            assert!({
                let hash = processing.body_hash();
                node.store_fixture(move |d| d.store.read_box_body(hash).is_err())
            });
            let (high, facts) = node
                .store_fixture(|d| d.store.complete_box_reference_history().unwrap())
                .unwrap();
            assert_eq!(high, BoxSequence(26));
            assert_eq!(
                facts
                    .iter()
                    .filter_map(|fact| fact.removal)
                    .collect::<BTreeSet<_>>(),
                [BoxSequence(5), BoxSequence(6), BoxSequence(26)]
                    .into_iter()
                    .collect()
            );
        }
        while node.store_fixture(|d| d.store.has_expiry_cleanup()) {
            node.service_turn(None).await.unwrap();
        }
        node.cleanup_fixture();
        let (high, facts) =
            node.store_fixture(|d| d.store.complete_box_reference_history().unwrap().unwrap());
        assert_eq!(high, BoxSequence(26 + pass));
        let retained = if pass == 0 {
            vec![BoxSequence(6)]
        } else {
            vec![BoxSequence(27), BoxSequence(6)]
        };
        assert_eq!(
            facts
                .iter()
                .filter_map(|fact| fact.removal)
                .collect::<BTreeSet<_>>(),
            retained.into_iter().collect(),
            "reclaim dormant branch and nonserving pin; preserve the first ring's possible GET cut"
        );
        assert_eq!(
            facts
                .iter()
                .filter(|fact| fact.header.protocol_id == a.id())
                .count(),
            2
        );
        let inactive_hash = inactive.body_hash();
        let processing_hash = processing.body_hash();
        node.store_fixture(move |d| {
            assert!(d.store.read_box_body(inactive_hash).is_err());
            assert!(d.store.read_box_body(processing_hash).is_err());
        });
        start_history_node(&mut node, &[first, second]).await;
        let current: Vec<_> = std::iter::once(&a).chain(&added).collect();
        assert_delta(
            ask(&mut node, first, shared, fingerprint(&current[..2]), 1),
            &current,
            &current[2..],
        );
        assert!(matches!(
            ask(&mut node, first, shared, fingerprint(&[&a]), 2),
            Response::RecognitionChallenge { .. }
        ));
        assert_delta(
            ask(&mut node, first, prefix(0x80), fingerprint(&[&a]), 3),
            &[&a],
            &[],
        );
        assert_delta(
            ask(
                &mut node,
                first,
                deep,
                fingerprint(&[&mailbox, &protected]),
                4,
            ),
            &[&mailbox],
            &[],
        );
        assert_delta(
            ask(&mut node, second, deep, fingerprint(&[&other_mailbox]), 5),
            &[&other_mailbox],
            &[],
        );
        assert!(matches!(
            ask(&mut node, second, deep, fingerprint(&[&protected]), 6),
            Response::RecognitionChallenge { .. }
        ));
        assert!(matches!(
            ask(&mut node, first, ancestor, fingerprint(&[&protected]), 7),
            Response::RecognitionChallenge { .. }
        ));
        if pass == 0 {
            wall.store(now + 1, Ordering::Relaxed);
            node.input_fixture(Input::ClockAdvanced).unwrap();
            assert_delta(
                ask(&mut node, first, prefix(0x80), fingerprint(&[]), 8),
                &[&a],
                &[&a],
            );
            assert_delta(
                ask(&mut node, first, shared, fingerprint(&current[..2]), 9),
                &current,
                &current[2..],
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn r1_census_retries_normal_admission_and_exact_duplicate_does_not_write() {
    for duplicate in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("holder");
        let ring = context(0).ring;
        let pointer = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let epoch = 2000;
        let now = epoch * v0::NETWORK_EPOCH_HOURS * 3600 + 30;
        let ttl = TENANT_TTL.as_secs();
        let received = WallTime(Duration::from_secs(now));
        let heartbeat = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
        let filler = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let mut snapshot = Snapshot::default();
        assert!(snapshot.census.memory.record_committed(epoch));
        snapshot
            .census
            .records
            .push(airgraph_core::census::HeartbeatRecord {
                cohort: epoch,
                boxed: heartbeat.clone().into_archive(),
                received,
                released: false,
            });
        let limit = ByteLimit(1024 * 1024);
        let mut store = FileStore::open(
            &path,
            OpenMode::Create(to_store(snapshot.encode_reference_state(limit).unwrap())),
        )
        .unwrap();
        put(
            &mut store,
            BoxRole::Census,
            shelf,
            &heartbeat,
            now + ttl,
            None,
        );
        let (original, expiry) = if duplicate {
            (&heartbeat, now + ttl)
        } else {
            (&filler, now + 1)
        };
        put(&mut store, BoxRole::Tenant, shelf, original, expiry, None);
        drop(store);
        let opts = || OpenOptions {
            path: path.clone(),
            create: false,
            store_limits: limits(),
            core: NodeConfig {
                rings: vec![RingConfig {
                    key: ring,
                    pointer,
                    seeds: Vec::new(),
                }],
                levers: ReaderLevers {
                    ask_while_discovering: true,
                    withhold: false,
                },
                read_depth: 4,
                minimum_depth: 4,
                distribution_centre: false,
                tenant_capacity: heartbeat.bytes().len(),
                deposit_capacity: 1024 * 1024,
                registration_capacity: 64,
                state_limit: limit,
                max_derive_ahead_epochs: 128,
                max_counter_trials: 128,
                prekey_policy: None,
            },
        };
        let rounds = if duplicate { 1 } else { 3 };
        for round in 0..rounds {
            let seconds = now + u64::from(round == 2);
            let mut holder = Node::open_with_wall_clock(
                opts(),
                STORE_MEASURING_LINE,
                Arc::new(AtomicU64::new(seconds)),
            )
            .unwrap();
            if round == 2 {
                assert_eq!(
                    holder
                        .store_fixture(|d| d.store.box_reference_high_water().unwrap())
                        .0,
                    3,
                    "open retires only the expired filler"
                );
            }
            start_history_node(&mut holder, &[ring]).await;
            let released = duplicate || round == 2;
            let current = fingerprint(&[if released { &heartbeat } else { &filler }]);
            assert!(
                matches!(ask(&mut holder, ring, shelf, current, 70), Response::Data(Verb::Data { boxes, snapshot, .. }) if boxes.is_empty() && snapshot == current)
            );
            holder.stop().await.unwrap();
            let persisted = holder.store_fixture(move |d| {
                let mut persisted = recover_reference_snapshot(&d.store, limit).unwrap();
                load_retained_boxes(
                    &d.store,
                    &mut persisted,
                    WallTime(Duration::from_secs(seconds)),
                )
                .unwrap();
                persisted
            });
            assert!(persisted.census.memory.blocks_post(epoch));
            assert_eq!(persisted.census.records.len(), 1);
            assert_eq!(
                persisted.census.records[0].boxed.body_hash(),
                heartbeat.body_hash()
            );
            assert_eq!(
                persisted.census.records[0].released, released,
                "capacity rejection is not a release"
            );
            let history = holder.store_fixture(|d| d.store.box_reference_history().unwrap());
            assert_eq!(
                history
                    .iter()
                    .filter(|fact| fact.header.role == BoxRole::Census)
                    .count(),
                1,
                "no new post"
            );
            assert_eq!(
                history
                    .iter()
                    .filter(|fact| fact.header.role == BoxRole::Tenant
                        && fact.header.protocol_id == heartbeat.id())
                    .count(),
                usize::from(released)
            );
            assert_eq!(
                holder.store_fixture(|d| d.store.box_reference_high_water().unwrap().0),
                if round == 2 { 4 } else { 2 }
            );
        }
    }
}

pub(super) fn put(
    store: &mut FileStore,
    role: BoxRole,
    shelf: Shelf,
    boxed: &VerifiedBox,
    expires: u64,
    ring: Option<RingKey>,
) {
    let mut ring_key = [0; 9];
    if let Some(ring) = ring {
        ring_key[..8].copy_from_slice(&ring.connection.0.to_be_bytes());
        ring_key[8] = 4;
    }
    store
        .write_box(
            BoxHeader {
                own_commit: None,
                role,
                protocol_id: boxed.id(),
                shelf: encode_placement(&shelf.placement()),
                placement: encode_placement(&boxed.placement().placement()),
                expires,
                conversation: None,
                ring: ring_key,
            },
            boxed.bytes(),
        )
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn r1_archived_holder_reopens_every_durable_member_cut() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("holder");
    let first = context(0).ring;
    let second = RingKey {
        connection: ConnectionId(2),
        ..first
    };
    let listen = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (first_socket, second_socket) = (listen(), listen());
    let (first_pointer, second_pointer) = (
        first_socket.local_addr().unwrap(),
        second_socket.local_addr().unwrap(),
    );
    drop((first_socket, second_socket));
    let span = v0::NETWORK_EPOCH_HOURS * 3600;
    let epoch = 2000;
    let now = epoch * span + 30;
    let ttl = TENANT_TTL.as_secs();
    let shared = Shelf::cut(0, [0; 32]).unwrap();
    let a = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
    let narrow = a.placement();
    let next = |cohort, in_narrow| loop {
        let b = make_heartbeat(cohort, 1, &mut OsEntropy).unwrap();
        if narrow.covers(b.placement()) == in_narrow {
            break b;
        }
    };
    let b = next(epoch, false);
    let mailbox = next(epoch, true);
    let unreleased = next(epoch - 1, false);
    let released = next(epoch, false);
    let mut snapshot = Snapshot::default();
    assert!(snapshot.census.memory.record_committed(epoch - 1));
    assert!(snapshot.census.memory.record_committed(epoch));
    snapshot.indexers.push((
        first,
        Directory::new(
            epoch,
            Peer {
                id: [40; 32],
                pointer: first_pointer,
            },
            v0::N_IDX,
            64,
            1024 * 1024,
        )
        .snapshot(),
    ));
    snapshot
        .census
        .records
        .extend(
            [(&unreleased, false), (&released, true)].map(|(boxed, released)| {
                airgraph_core::census::HeartbeatRecord {
                    cohort: if released { epoch } else { epoch - 1 },
                    boxed: boxed.clone().into_archive(),
                    received: WallTime(Duration::from_secs(if released { now } else { now - 31 })),
                    released,
                }
            }),
        );
    let mut store = FileStore::open(
        &path,
        OpenMode::Create(to_store(snapshot.encode(ByteLimit(1024 * 1024)).unwrap())),
    )
    .unwrap();
    // Same receipt second, but independently ordered. The later Own pin does
    // not reorder A's first admission, nor does A's old owner erase the newer one.
    put(&mut store, BoxRole::Tenant, shared, &a, now - 1, None);
    put(&mut store, BoxRole::Tenant, shared, &b, now - 1, None);
    put(&mut store, BoxRole::Own, shared, &a, now + ttl, None);
    put(
        &mut store,
        BoxRole::Indexer,
        narrow,
        &mailbox,
        (epoch + 1) * span,
        Some(first),
    );
    put(
        &mut store,
        BoxRole::Census,
        shared,
        &unreleased,
        now - 31 + ttl,
        None,
    );
    put(
        &mut store,
        BoxRole::Census,
        shared,
        &released,
        now + ttl,
        None,
    );
    put(
        &mut store,
        BoxRole::Tenant,
        shared,
        &released,
        now + ttl,
        None,
    );
    store.expire_boxes(now).unwrap();
    assert!(store.read_box_body(b.body_hash()).is_err());
    drop(store);

    let mut holder = Node::open_with_wall_clock(
        OpenOptions {
            path,
            create: false,
            core: NodeConfig {
                rings: [(first, first_pointer), (second, second_pointer)]
                    .into_iter()
                    .map(|(key, pointer)| RingConfig {
                        key,
                        pointer,
                        seeds: Vec::new(),
                    })
                    .collect(),
                levers: ReaderLevers {
                    ask_while_discovering: true,
                    withhold: false,
                },
                read_depth: 4,
                minimum_depth: 4,
                distribution_centre: false,
                tenant_capacity: a.bytes().len() + released.bytes().len(),
                deposit_capacity: 1024 * 1024,
                registration_capacity: 64,
                state_limit: ByteLimit(1024 * 1024),
                max_derive_ahead_epochs: 128,
                max_counter_trials: 128,
                prekey_policy: None,
            },
            store_limits: limits(),
        },
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(now)),
    )
    .unwrap();
    start_history_node(&mut holder, &[first, second]).await;
    // No request populated either ring's history before reopening. Assert the
    // normal driver reply after the mover's validated request seam.
    type CutCase<'a> = (
        RingKey,
        Shelf,
        &'a [&'a VerifiedBox],
        &'a [&'a [&'a VerifiedBox]],
    );
    let cases: &[CutCase<'_>] = &[
        (
            first,
            shared,
            &[&a, &released],
            &[
                &[&a],
                &[],
                &[&a, &b],
                &[&a, &b, &released],
                &[&a, &released],
            ],
        ),
        (
            second,
            shared,
            &[&a, &released],
            &[
                &[],
                &[&a],
                &[&a, &b],
                &[&a, &b, &released],
                &[&a, &released],
            ],
        ),
        (
            first,
            narrow,
            &[&a, &mailbox],
            &[&[], &[&a], &[&a, &mailbox]],
        ),
        (second, narrow, &[&a], &[&[], &[&a]]),
    ];
    let mut serial = 100;
    for &(ring, shelf, current, cuts) in cases {
        for cut in cuts {
            serial += 1;
            let response = ask(&mut holder, ring, shelf, fingerprint(cut), serial);
            let Response::Data(Verb::Data {
                boxes, snapshot, ..
            }) = response
            else {
                panic!("cut={serial}: expected direct DATA, got {response:?}");
            };
            assert_eq!(snapshot, fingerprint(current), "cut={serial}");
            assert_eq!(
                boxes.into_iter().collect::<BTreeSet<_>>(),
                current
                    .iter()
                    .filter(|boxed| !cut.contains(boxed))
                    .map(|boxed| boxed.bytes().to_vec())
                    .collect(),
                "cut={serial}"
            );
        }
    }
    for (ring, shelf, unknown) in [
        (first, shared, &unreleased),
        (first, shared, &mailbox),
        (second, narrow, &mailbox),
    ] {
        serial += 1;
        assert!(matches!(
            ask(&mut holder, ring, shelf, fingerprint(&[unknown]), serial),
            Response::RecognitionChallenge { .. }
        ));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn p3_get_serving_reopened_archive_supplies_finite_pages_newest_first() {
    use airgraph_wire::recognition::Bloom;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("holder");
    let ring = context(0).ring;
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let now = 10;
    let members: Vec<_> = (0..=v0::BATCH)
        .map(|_| make_heartbeat(0, 1, &mut OsEntropy).unwrap())
        .collect();
    let mut store = FileStore::open(&path, OpenMode::Create(to_store(state(0)))).unwrap();
    for boxed in &members {
        put(
            &mut store,
            BoxRole::Tenant,
            shelf,
            boxed,
            now + TENANT_TTL.as_secs(),
            None,
        );
    }
    drop(store);
    let mut holder = Node::open_with_wall_clock(
        history_options(&path, &[ring]),
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(now)),
    )
    .unwrap();
    start_history_node(&mut holder, &[ring]).await;

    let fp = [200; 16];
    let token = 245;
    let Response::RecognitionChallenge { salt } = ask(&mut holder, ring, shelf, fp, token) else {
        panic!("unrecognized fingerprint must challenge");
    };
    let recognition = Recognition::Bloom {
        fingerprint: fp,
        bloom: Box::new(Bloom::from_bits(salt, &[255; v0::MIN_BLOOM_BITS / 8]).unwrap()),
    };
    let cut = fingerprint(&members.iter().collect::<Vec<_>>());
    let ordered: Vec<_> = members.iter().rev().map(VerifiedBox::bytes).collect();
    for (round, expected) in [&ordered[..v0::BATCH], &ordered[v0::BATCH..], &[]]
        .into_iter()
        .enumerate()
    {
        let mut envelope = request(
            &holder,
            ring,
            Verb::Get {
                shelf: shelf.placement(),
                recognition: recognition.clone(),
            },
            token,
        );
        envelope.metadata.reverse_path = Some(ReversePathToken([round as u8; 32]));
        let metadata = envelope.metadata;
        let reply = holder
            .step(Input::Network(envelope))
            .unwrap()
            .effects
            .into_iter()
            .find_map(|effect| match effect {
                Effect::Send(send) if send.metadata.request == metadata.request => Some(send),
                _ => None,
            })
            .expect("finite page");
        assert_eq!(reply.metadata.reverse_path, metadata.reverse_path);
        let Response::Data(Verb::Data {
            shelf: served,
            snapshot,
            boxes,
        }) = Response::decode(reply.body.as_slice()).unwrap()
        else {
            panic!("expected finite DATA page {round}");
        };
        assert_eq!(served, shelf.placement());
        assert_eq!(snapshot, cut);
        assert_eq!(boxes.len(), expected.len());
        assert!(
            boxes.iter().map(Vec::as_slice).eq(expected.iter().copied()),
            "wrong bytes or ordinal order for round {round}"
        );
    }
}

#[test]
fn r1_compacted_and_damaged_gaps_have_identical_exposed_ordinals() {
    let root = tempfile::tempdir().unwrap();
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let a = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let x = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let b = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let mut observations = Vec::new();
    for damage in [false, true] {
        let path = root
            .path()
            .join(if damage { "damaged" } else { "compacted" });
        let mut store = FileStore::open(&path, OpenMode::Create(to_store(state(0)))).unwrap();
        put(&mut store, BoxRole::Tenant, shelf, &a, 10, None);
        if damage {
            put(&mut store, BoxRole::Tenant, shelf, &x, 10, None);
        } else {
            store.expire_boxes(10).unwrap();
        }
        put(&mut store, BoxRole::Tenant, shelf, &b, 20, None);
        if !damage {
            store.compact_box_references(BoxSequence(2)).unwrap();
        }
        drop(store);
        if damage {
            for missing in [&a, &x] {
                let hex = missing
                    .body_hash()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                std::fs::remove_file(path.join("boxes/bodies").join(&hex[..2]).join(&hex)).unwrap();
            }
        }
        let store = FileStore::open(&path, OpenMode::Existing).unwrap();
        let high = store.box_reference_high_water().unwrap();
        assert_eq!(high, BoxSequence(3));
        assert!(
            ordered_recognition(&store, high, false, false)
                .unwrap()
                .is_none(),
            "a gap is not a proven floor"
        );
        observations.push(store.box_reference_history().unwrap());
    }
    assert_eq!(observations[0], observations[1]);
}
