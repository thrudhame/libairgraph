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

fn fingerprint(boxes: &[&VerifiedBox]) -> Fingerprint {
    fingerprint_from_digest(
        hash_canonical(&set_fingerprint_preimage(boxes.iter().map(|b| b.id()))).unwrap(),
    )
}

fn ask(node: &mut Node, ring: RingKey, shelf: Shelf, fp: Fingerprint, serial: u8) -> Response {
    let request = RequestToken {
        context: node.core.context_for(ring).unwrap(),
        id: RequestId([serial; 32]),
    };
    let verb = Verb::Get {
        shelf: shelf.placement(),
        recognition: Recognition::Fingerprint(fp),
    };
    let reply = node
        .step(Input::Network(NetworkEnvelope {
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
            body: BoundedBytes::new(verb.encode().unwrap(), ByteLimit(1024)).unwrap(),
        }))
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
                tenant_capacity: heartbeat.bytes().len(),
                deposit_capacity: 1024 * 1024,
                registration_capacity: 64,
                state_limit: limit,
                max_derive_ahead_epochs: 128,
                max_counter_trials: 128,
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
                    holder.durable.store.box_reference_high_water().unwrap().0,
                    3,
                    "open retires only the expired filler"
                );
            }
            holder.start().await.unwrap();
            make_join_due(&mut holder, ring);
            assert!(
                matches!(holder.poll_event(Duration::ZERO).await.unwrap().unwrap().event, NodeEvent::LocalReady { ring: key, .. } if key == ring)
            );
            let released = duplicate || round == 2;
            let current = fingerprint(&[if released { &heartbeat } else { &filler }]);
            assert!(
                matches!(ask(&mut holder, ring, shelf, current, 70), Response::Data(Verb::Data { boxes, snapshot, .. }) if boxes.is_empty() && snapshot == current)
            );
            holder.stop().await.unwrap();
            let store = &holder.durable.store;
            let mut persisted = recover_reference_snapshot(store, limit).unwrap();
            load_retained_boxes(
                store,
                &mut persisted,
                WallTime(Duration::from_secs(seconds)),
            )
            .unwrap();
            assert!(persisted.census.memory.posted(epoch));
            assert_eq!(persisted.census.records.len(), 1);
            assert_eq!(
                persisted.census.records[0].boxed.body_hash(),
                heartbeat.body_hash()
            );
            assert_eq!(
                persisted.census.records[0].released, released,
                "capacity rejection is not a release"
            );
            let history = store.box_reference_history().unwrap();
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
                store.box_reference_high_water().unwrap().0,
                if round == 2 { 4 } else { 2 }
            );
        }
    }
}

fn put(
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
    assert!(snapshot.census.memory.record_committed(epoch));
    assert!(snapshot.census.memory.record_committed(epoch - 1));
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
                tenant_capacity: a.bytes().len() + released.bytes().len(),
                deposit_capacity: 1024 * 1024,
                registration_capacity: 64,
                state_limit: ByteLimit(1024 * 1024),
                max_derive_ahead_epochs: 128,
                max_counter_trials: 128,
            },
            store_limits: limits(),
        },
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(now)),
    )
    .unwrap();
    holder.start().await.unwrap();
    for ring in [first, second] {
        make_join_due(&mut holder, ring);
        assert!(
            matches!(holder.poll_event(Duration::ZERO).await.unwrap().unwrap().event,
            NodeEvent::LocalReady { ring: key, .. } if key == ring)
        );
    }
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
            ordered_recognition(&store, high).unwrap().is_none(),
            "a gap is not a proven floor"
        );
        observations.push(store.box_reference_history().unwrap());
    }
    assert_eq!(observations[0], observations[1]);
}
