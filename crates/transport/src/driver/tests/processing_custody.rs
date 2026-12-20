use super::*;
use airgraph_core::{clock::TENANT_TTL, tenant::VerifiedBox};
use airgraph_wire::schema::encode_placement;
use airgraph_wire::schema::{Response, Verb, decode_verb};

mod compaction;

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
                pointer: std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap(),
                seeds: vec![],
            }],
            levers: ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            read_depth: 4,
            minimum_depth: 4,
            distribution_centre: false,
            tenant_capacity: 1024 * 1024,
            deposit_capacity: 1024 * 1024,
            registration_capacity: 1024,
            state_limit: STATE_LIMIT,
            max_derive_ahead_epochs: 128,
            max_counter_trials: 1024,
            prekey_policy: None,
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
        .execute_fixture_operation(
            snapshot.transaction,
            PersistOperation::Replace {
                state: snapshot.encode(STATE_LIMIT).unwrap(),
            },
            0,
        )
        .unwrap();
    assert!(node.accept_fixture_receipt(&completion));
}

fn recovered(node: &Node) -> Snapshot {
    node.store_fixture(|d| recover_reference_snapshot(&d.store, STATE_LIMIT).unwrap())
}

fn heartbeat() -> VerifiedBox {
    airgraph_core::census::make_heartbeat(0, 1, &mut OsEntropy).unwrap()
}

const R1_FRAG: [u8; 32] = [24; 32];

struct AuthoredEntropy(bool);

impl Entropy for AuthoredEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        if std::mem::replace(&mut self.0, false) {
            bytes.copy_from_slice(&R1_FRAG);
            Ok(())
        } else {
            OsEntropy.fill(bytes)
        }
    }
}

fn authored_box() -> (
    airgraph_core::identity::Knowledge,
    airgraph_core::author::CommittedEntry,
) {
    let (knowledge, mut author) = receipt_author();
    let exact = author_receipt(
        &knowledge,
        &mut author,
        1,
        b"exact R1 receipt",
        &mut AuthoredEntropy(true),
    );
    (knowledge, exact)
}

fn pull_reply(
    node: &mut Node,
    request: NetworkMetadata,
    origin: Peer,
    response: Response,
) -> ProducedEffects {
    let bytes = response.encode().unwrap();
    node.step(Input::Network(NetworkEnvelope {
        metadata: NetworkMetadata {
            origin,
            recipient: request.origin,
            origin_validation: OriginValidation::ReturnRoutable,
            ..request
        },
        body: BoundedBytes::new(bytes, STATE_LIMIT).unwrap(),
    }))
    .unwrap()
}

fn initial_get(
    node: &mut Node,
    peer: Peer,
    shelf: airgraph_core::tenant::Shelf,
) -> NetworkMetadata {
    initial_requests(node, peer, shelf, None)
}

fn initial_requests(
    node: &mut Node,
    peer: Peer,
    shelf: airgraph_core::tenant::Shelf,
    mut pending_registrations: Option<&mut Vec<NetworkMetadata>>,
) -> NetworkMetadata {
    let ring = context(0).ring;
    make_join_due(node, ring);
    let mut incoming = node
        .deadlines
        .due(node.clock.sample().unwrap())
        .into_iter()
        .map(Input::Deadline)
        .collect::<VecDeque<_>>();
    // Drive ordinary discovery at the validated semantic ingress boundary.
    // Only the peer responses are supplied here; all asks and deadlines are real.
    let mut sends = VecDeque::new();
    let mut ask = None;
    loop {
        let mut batch = if let Some(input) = incoming.pop_front() {
            node.step(input).unwrap()
        } else if let Some((metadata, verb)) = sends.pop_front() {
            let response = match verb {
                Verb::FindNode { .. } => Response::Nodes(vec![]),
                Verb::Index { shelf: indexed, .. } => Response::Listing {
                    entries: vec![],
                    holder: (indexed == shelf.placement()).then_some(peer.id),
                },
                Verb::Get { shelf: asked, .. } if asked == shelf.placement() => {
                    assert!(ask.replace(metadata).is_none());
                    continue;
                }
                Verb::Register { .. } => {
                    if let Some(pending) = &mut pending_registrations {
                        pending.push(metadata);
                        continue;
                    }
                    Response::Accepted
                }
                _ => continue,
            };
            pull_reply(node, metadata, peer, response)
        } else {
            return ask.expect("stock discovery did not ask the peer for the authored shelf");
        };
        let ready = pending_registrations.is_some()
            && batch.effects.iter().any(|effect| matches!(
                effect,
                Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::LocalReady { .. }))
            ));
        batch.effects.retain(|effect| {
            if let Effect::Send(envelope) = effect {
                if envelope.metadata.recipient.pointer == peer.pointer {
                    sends.push_back((
                        envelope.metadata,
                        decode_verb(envelope.body.as_slice()).unwrap(),
                    ));
                }
                false
            } else {
                true
            }
        });
        node.drive_fixture(batch).unwrap();
        if ready {
            // Reach the initial registration deadlines without waiting for
            // jitter or disturbing the mover's monotonic request clock.
            node.clock.wall_override.as_ref().unwrap().fetch_add(
                airgraph_wire::v0::REGISTRATION_JITTER_SECS,
                Ordering::Relaxed,
            );
        }
        incoming.extend(
            node.deadlines
                .due(node.clock.sample().unwrap())
                .into_iter()
                .map(Input::Deadline),
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn identity_stability_driver_keeps_held_shelf_and_inflight_work() {
    use super::recognition_reopen::put;
    use airgraph_core::events::PolicyObservation;

    let temp = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(temp.path().join("node"));
    let held = &page.boxes[0].boxed;
    let mut store = FileStore::open(&page.path, OpenMode::Existing).unwrap();
    put(&mut store, BoxRole::Tenant, page.shelf, held, EXPIRY, None);
    drop(store);

    let mut node = page.open();
    node.enable_observations();
    node.start().await.unwrap();
    let mut registrations = Vec::new();
    let ask = initial_requests(&mut node, page.peer, page.shelf, Some(&mut registrations));
    let old = ask.request.context;
    let own = ask.origin;
    let pointer = "192.0.2.70:49001".parse().unwrap();
    let bound = node.movers[&old.ring].local_addr();
    assert_eq!(bound, Some(own.pointer));
    assert_eq!(retention_holdings(&node), [held.id()]);
    assert!(
        !registrations.is_empty(),
        "held shelf must register during initial work"
    );
    node.handle_output(
        old.ring,
        Some(old),
        MoverOutput {
            events: vec![MoverEvent::ObservedPointer {
                context: old,
                pointer,
            }],
            datagrams: vec![],
        },
    )
    .await
    .unwrap();
    node.wait_fixture().unwrap();
    assert_eq!(node.movers[&old.ring].active_context(), Some(old));
    assert_eq!(node.movers[&old.ring].local_addr(), bound);
    assert_eq!(node.core.peer_for(old.ring), Some(Peer { pointer, ..own }));
    assert_eq!(recovered(&node).rings[0].peer, Peer { pointer, ..own });
    assert_eq!(retention_holdings(&node), [held.id()]);

    for registration in registrations {
        let batch = pull_reply(&mut node, registration, page.peer, Response::Accepted);
        node.drive_fixture(batch).unwrap();
        assert!(node.events.iter().any(|row| matches!(
            row, Output::Observation(Trace::Policy(PolicyObservation::RegisterAccepted { token, .. }))
                if *token == registration.request
        )));
    }
    let batch = page.data(&mut node, ask, 1..2);
    node.drive_fixture(batch).unwrap();
    assert!(node.events.iter().any(|row| matches!(
        row, Output::Observation(Trace::Policy(PolicyObservation::DataVerified { token, .. }))
            if *token == ask.request
    )));
    assert_eq!(retention_holdings(&node), page.ids()[..2]);
}

fn data_checkpoint(node: &mut Node, batch: &ProducedEffects) -> DurableCompletion {
    let [Effect::Persist(persist)] = batch.effects.as_slice() else {
        panic!("expected one unreleased typed checkpoint")
    };
    let ArchiveExecution::Durable(receipt, _) = node
        .execute_fixture_archive(persist.transaction, |_| {})
        .unwrap()
    else {
        panic!("DATA must be durable");
    };
    receipt
}

#[tokio::test(flavor = "current_thread")]
async fn c23_group_commit_data_and_each_process_receipt_hold_back_messages() {
    use airgraph_crypto::digest::hash_canonical;
    use airgraph_wire::recognition::{fingerprint_from_digest, set_fingerprint_preimage};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("node");
    let (knowledge, mut author) = receipt_author();
    let first = author_receipt(
        &knowledge,
        &mut author,
        1,
        b"first grouped message",
        &mut OsEntropy,
    );
    let second = author_receipt(
        &knowledge,
        &mut author,
        3,
        b"second grouped message",
        &mut OsEntropy,
    );
    let shelf = airgraph_core::tenant::Shelf::cut(4, first.boxed.placement().key()).unwrap();
    assert!(shelf.covers(second.boxed.placement()));
    let expected = [&first, &second];
    let conv_id = knowledge.conv_id;
    let snapshot = Snapshot::with_conversation(knowledge, None);
    drop(
        FileStore::open(
            &path,
            OpenMode::CreateWithOrdinalProof(to_store(
                snapshot.encode_reference_state(STATE_LIMIT).unwrap(),
            )),
        )
        .unwrap(),
    );

    let peer = Peer {
        id: shelf.key(),
        pointer: "127.0.0.65:43072".parse().unwrap(),
    };
    let mut options = options(path, false);
    options.core.rings[0].pointer = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    options.core.rings[0].seeds.push(peer.pointer);
    let mut node = Node::open_with_wall_clock(
        options,
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(RECEIVED + 10)),
    )
    .unwrap();
    node.start().await.unwrap();
    let ask = initial_get(&mut node, peer, shelf);
    assert!(message_rows(&mut node).is_empty());
    assert_eq!(
        node.store_fixture(|d| d.store.box_files().unwrap().count()),
        0
    );
    take_persist_work();
    let data = Response::Data(Verb::Data {
        shelf: shelf.placement(),
        snapshot: fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage(expected.map(|e| e.boxed.id()))).unwrap(),
        ),
        boxes: expected.iter().map(|e| e.boxed.bytes().to_vec()).collect(),
    });
    let batch = pull_reply(&mut node, ask, peer, data);
    let old = node
        .store_fixture(|d| d.store.recover_metadata().unwrap())
        .transaction_high_water;
    let completion = data_checkpoint(&mut node, &batch);
    assert_eq!(completion.store, Transaction(old.0 + 1));
    let data_store = completion.store;
    for entry in expected {
        assert_eq!(
            {
                let hash = entry.boxed.body_hash();
                node.store_fixture(move |d| d.store.read_box_body(hash).unwrap())
            },
            entry.boxed.bytes()
        );
    }
    assert!(
        node.finish_fixture_receipt(DurableCompletion {
            serial: completion.serial + 1,
            ..completion
        })
        .unwrap()
        .is_none()
    );
    assert!(message_rows(&mut node).is_empty());
    let released = node.finish_fixture_receipt(completion).unwrap().unwrap();
    node.drive_fixture(released).unwrap();
    assert!(message_rows(&mut node).is_empty());

    let mut delivered = Vec::new();
    let mut last_message_checkpoint = data_store;
    while !recovered(&node).batch.marker_durable || delivered.len() < expected.len() {
        let input = next_processing_input(&mut node);
        let batch = node.step(input).unwrap();
        assert!(message_rows(&mut node).is_empty());
        if matches!(batch.effects.as_slice(), [Effect::Persist(_)]) {
            let done = data_checkpoint(&mut node, &batch);
            let persisted = recovered(&node);
            assert!(
                node.finish_fixture_receipt(DurableCompletion {
                    core: TransactionId(done.core.0 + 1),
                    ..done
                })
                .unwrap()
                .is_none()
            );
            assert!(message_rows(&mut node).is_empty());
            let released = node
                .finish_fixture_receipt(DurableCompletion { ..done })
                .unwrap()
                .unwrap();
            node.drive_fixture(released).unwrap();
            let messages = message_rows(&mut node);
            if !messages.is_empty() {
                // One terminal PROCESS turn can persist several exact outcomes.
                // Each released Message must already have its own durable result.
                for (_, entry, _, _) in &messages {
                    assert!(persisted.batch.completed.contains(entry));
                }
                assert!(done.store > last_message_checkpoint);
                last_message_checkpoint = done.store;
                delivered.extend(messages);
            }
        } else {
            node.drive_fixture(batch).unwrap();
            assert!(message_rows(&mut node).is_empty());
        }
    }
    delivered.sort_by_key(|row| row.2);
    assert_eq!(
        delivered,
        [
            (
                conv_id,
                first.entry_id,
                first.position,
                b"first grouped message".to_vec()
            ),
            (
                conv_id,
                second.entry_id,
                second.position,
                b"second grouped message".to_vec()
            ),
        ]
    );
    assert_eq!(
        take_persist_work(),
        (0, 0),
        "DATA/PROCESS/marker: live decodes, snapshot copies"
    );
}

pub(super) fn receipt_author() -> (
    airgraph_core::identity::Knowledge,
    airgraph_core::author::Author,
) {
    receipt_author_at(RECEIVED + 10)
}

pub(super) fn receipt_author_at(
    wall: u64,
) -> (
    airgraph_core::identity::Knowledge,
    airgraph_core::author::Author,
) {
    use airgraph_core::{
        author::{Author, LocalIdentity, WriterIdentity},
        clock::FamilyClock,
        identity::{Knowledge, WriterRow, mint_device_cert},
        stream::Tip,
    };
    use airgraph_crypto::{Secret, sign::public_key};
    use airgraph_wire::schema::Card;

    let persona_seed = Secret::new([11; 32]);
    let device_seed = Secret::new([12; 32]);
    let cert = mint_device_cert(&persona_seed, public_key(&device_seed)).unwrap();
    let now = WallTime(Duration::from_secs(wall));
    let family = FamilyClock::new(2, 2, 8192).unwrap();
    let tip = |n| Tip {
        epoch: family.epoch(now),
        chain: Secret::new([n; 32]),
    };
    let stream_index = [11; 16];
    let rows = [11, 21].map(|n| {
        let cert =
            mint_device_cert(&Secret::new([n; 32]), public_key(&Secret::new([n + 1; 32]))).unwrap();
        WriterRow {
            cert,
            card: Card {
                persona_pub: cert.persona_pub,
                h_next: [n; 32],
                pq_fp: [n; 32],
            },
            generation: 1,
            stream_index: [n; 16],
            status: 0,
            tip: Some(tip(n)),
        }
    });
    let knowledge = Knowledge::established([17; 32], Secret::new([18; 32]), family, rows).unwrap();
    let author = Author::new(
        WriterIdentity {
            local: Arc::new(LocalIdentity {
                persona_seed,
                device_seed,
                cert,
            }),
            stream_index,
        },
        tip(11),
        None,
        vec![],
    );
    (knowledge, author)
}

struct RetentionPage {
    path: PathBuf,
    peer: Peer,
    shelf: airgraph_core::tenant::Shelf,
    boxes: [airgraph_core::author::CommittedEntry; 4],
}

impl RetentionPage {
    fn new(path: PathBuf) -> Self {
        let (knowledge, mut author) = receipt_author();
        let boxes = [1, 3, 5, 7]
            .map(|tx| author_receipt(&knowledge, &mut author, tx, &[tx as u8], &mut OsEntropy));
        let shelf = airgraph_core::tenant::Shelf::cut(4, boxes[0].boxed.placement().key()).unwrap();
        assert!(
            boxes
                .iter()
                .all(|entry| shelf.covers(entry.boxed.placement()))
        );
        let snapshot = Snapshot::with_conversation(knowledge, None);
        drop(
            FileStore::open(
                &path,
                OpenMode::CreateWithOrdinalProof(to_store(
                    snapshot.encode_reference_state(STATE_LIMIT).unwrap(),
                )),
            )
            .unwrap(),
        );
        let peer = Peer {
            id: shelf.key(),
            pointer: "127.0.0.65:43072".parse().unwrap(),
        };
        Self {
            path,
            peer,
            shelf,
            boxes,
        }
    }

    fn open(&self) -> Node {
        open_retention_node(self.path.clone(), self.peer)
    }

    fn data(
        &self,
        node: &mut Node,
        ask: NetworkMetadata,
        range: std::ops::Range<usize>,
    ) -> ProducedEffects {
        let entries = &self.boxes[range];
        pull_reply(
            node,
            ask,
            self.peer,
            Response::Data(Verb::Data {
                shelf: self.shelf.placement(),
                snapshot: retention_fingerprint(entries.iter().map(|entry| entry.boxed.id())),
                boxes: entries
                    .iter()
                    .map(|entry| entry.boxed.bytes().to_vec())
                    .collect(),
            }),
        )
    }

    fn ids(&self) -> [[u8; 32]; 4] {
        self.boxes.each_ref().map(|entry| entry.boxed.id())
    }

    async fn seed(&self) {
        let mut node = self.open();
        node.start().await.unwrap();
        let ask = initial_get(&mut node, self.peer, self.shelf);
        let batch = self.data(&mut node, ask, 0..3);
        node.drive_fixture(batch).unwrap();
        let mut delivered = Vec::new();
        for _ in 0..32 {
            if recovered(&node).batch.marker_durable && delivered.len() == 3 {
                break;
            }
            let input = next_processing_input(&mut node);
            let batch = node.step(input).unwrap();
            node.drive_fixture(batch).unwrap();
            delivered.extend(message_rows(&mut node));
        }
        assert!(recovered(&node).batch.marker_durable);
        assert_eq!(delivered.len(), 3);
        assert_eq!(retention_holdings(&node), self.ids()[..3]);
    }

    async fn at_line(&self) -> (Node, NetworkMetadata) {
        let mut node = self.open();
        node.start().await.unwrap();
        let ask = initial_get(&mut node, self.peer, self.shelf);
        assert_eq!(retention_holdings(&node), self.ids()[..3]);
        let line = node.store_fixture(|d| d.store.usage().unwrap().shelf_bytes);
        node.measuring_line_fixture(line);
        (node, ask)
    }

    fn pin_fork_bodies(&self, indexes: std::ops::Range<usize>) {
        use airgraph_wire::schema::{FragHeader, Piece};

        let mut node = self.open();
        let mut snapshot = recovered(&node);
        let (&conv_id, conversation) = snapshot.conversations.first_key_value().unwrap();
        let live_epoch = conversation
            .knowledge
            .clock
            .epoch(WallTime(Duration::from_secs(RECEIVED)));
        // Use the established piece-evidence fixture pattern: one observed
        // conflict per branch, with an available and a missing exact body.
        for (index, entry) in (1_u8..).zip(&self.boxes[indexes.clone()]) {
            let mut piece = Piece {
                frag: FragHeader {
                    blob_ref: [index; 32],
                    index: 0,
                    count: 1,
                    kind: 0,
                },
                payload: vec![1],
                piece_sig: [0; 64],
            };
            snapshot
                .piece_history
                .observe([50; 32], conv_id, live_epoch, &piece, [53; 32], |_| false)
                .unwrap();
            piece.payload[0] = 2;
            snapshot
                .piece_history
                .observe(
                    [50; 32],
                    conv_id,
                    live_epoch,
                    &piece,
                    entry.boxed.body_hash(),
                    |_| true,
                )
                .unwrap();
        }
        snapshot.transaction.0 += 1;
        let receipt = node
            .execute_fixture_operation(
                snapshot.transaction,
                PersistOperation::Replace {
                    state: snapshot.encode(STATE_LIMIT).unwrap(),
                },
                0,
            )
            .unwrap();
        assert!(node.accept_fixture_receipt(&receipt));
        assert_eq!(
            node.store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
                .into_iter()
                .filter(|file| file.header.role == BoxRole::Fork)
                .count(),
            indexes.len()
        );
    }
}

fn open_retention_node(path: PathBuf, peer: Peer) -> Node {
    let mut options = options(path, false);
    options.core.rings[0].pointer = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    options.core.rings[0].seeds.push(peer.pointer);
    Node::open_with_wall_clock(
        options,
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(RECEIVED + 10)),
    )
    .unwrap()
}

fn retention_fingerprint(
    ids: impl IntoIterator<Item = [u8; 32]>,
) -> airgraph_wire::recognition::Fingerprint {
    use airgraph_crypto::digest::hash_canonical;
    use airgraph_wire::recognition::{fingerprint_from_digest, set_fingerprint_preimage};
    fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(ids)).unwrap())
}

fn retention_holdings(node: &Node) -> Vec<[u8; 32]> {
    let mut files = node
        .store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
        .into_iter()
        .filter(|file| file.header.role == BoxRole::Tenant)
        .collect::<Vec<_>>();
    files.sort_by_key(|file| file.admission);
    files
        .into_iter()
        .map(|file| file.header.protocol_id)
        .collect()
}

fn retention_serve_cut(node: &mut Node, page: &RetentionPage, request: u8) -> Response {
    use airgraph_wire::recognition::Recognition;

    let ring = context(0).ring;
    let metadata = NetworkMetadata {
        request: RequestToken {
            context: node.core.context_for(ring).unwrap(),
            id: RequestId([request; 32]),
        },
        origin: page.peer,
        recipient: node.core.peer_for(ring).unwrap(),
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::ReturnRoutable,
        reverse_path: Some(ReversePathToken([request; 32])),
    };
    let verb = Verb::Get {
        shelf: page.shelf.placement(),
        recognition: Recognition::Fingerprint(retention_fingerprint(
            page.ids()[..3].iter().copied(),
        )),
    };
    let batch = node
        .step(Input::Network(NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(verb.encode().unwrap(), STATE_LIMIT).unwrap(),
        }))
        .unwrap();
    batch
        .effects
        .into_iter()
        .find_map(|effect| match effect {
            Effect::Send(reply) if reply.metadata.request == metadata.request => {
                Some(Response::decode(reply.body.as_slice()).unwrap())
            }
            _ => None,
        })
        .expect("response to the old shelf fingerprint")
}

fn assert_retention_serves_new_or_challenges(response: Response, incoming: &VerifiedBox) {
    match response {
        Response::Data(Verb::Data { boxes, .. }) => assert_eq!(boxes, [incoming.bytes()]),
        Response::RecognitionChallenge { .. } => (),
        other => panic!("expected retained-cut difference or recognition challenge: {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_admits_then_reopens_without_the_oldest_droppable_holding() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    let [oldest, second, newest, incoming] = page.ids();
    let (mut node, ask) = page.at_line().await;
    node.enable_observations();
    assert!(matches!(retention_serve_cut(&mut node, &page, 91),
        Response::Data(Verb::Data { boxes, .. }) if boxes.is_empty()));
    let batch = page.data(&mut node, ask, 3..4);
    assert_eq!(retention_holdings(&node), [oldest, second, newest]);
    node.drive_fixture(batch).unwrap();
    let live = retention_holdings(&node);
    // A body is fixed-width, but its removal record and the new reference
    // consume metadata bytes. The surviving old references must be a suffix.
    assert!(
        live == [second, newest, incoming] || live == [newest, incoming],
        "at the measuring line verified DATA must replace an oldest droppable prefix: {live:?}"
    );
    assert_eq!(node.status().await.unwrap().held_boxes, live.len());
    assert_eq!(
        node.status().await.unwrap().evicted_holdings,
        (4 - live.len()) as u64
    );
    assert!(node.events.iter().any(|output| matches!(
        output,
        Output::Observation(Trace::EvictedHoldings { count }) if *count == (4 - live.len()) as u64
    )));
    assert!(node.store_status().unwrap().usage.shelf_bytes <= node.measuring_line.0);
    assert_retention_serves_new_or_challenges(
        retention_serve_cut(&mut node, &page, 92),
        &page.boxes[3].boxed,
    );
    let history = node
        .store_fixture(|d| d.store.complete_box_reference_history().unwrap())
        .unwrap()
        .1;
    let removed = history
        .iter()
        .find(|record| record.header.protocol_id == oldest)
        .unwrap();
    let added = history
        .iter()
        .find(|record| record.header.protocol_id == incoming)
        .unwrap();
    assert!(
        removed
            .removal
            .is_some_and(|removed_at| removed_at < added.admission)
    );
    drop(node);
    let mut reopened = page.open();
    assert_eq!(retention_holdings(&reopened), live);
    assert_eq!(reopened.status().await.unwrap().held_boxes, live.len());
    assert!({
        let hash = page.boxes[0].boxed.body_hash();
        reopened.store_fixture(move |d| d.store.read_box_body(hash).is_err())
    });
    reopened.start().await.unwrap();
    initial_get(&mut reopened, page.peer, page.shelf);
    assert_retention_serves_new_or_challenges(
        retention_serve_cut(&mut reopened, &page, 93),
        &page.boxes[3].boxed,
    );
}

#[tokio::test(flavor = "current_thread")]
async fn f1_pressure_evictions_do_not_retransfer_on_a_recognized_get() {
    use airgraph_core::events::PolicyObservation;
    use airgraph_core::pull::AskKind;

    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    let (mut node, ask) = page.at_line().await;
    let batch = page.data(&mut node, ask, 3..4);
    node.drive_fixture(batch).unwrap();
    let live = retention_holdings(&node);
    let all = page.ids();
    assert!(!live.contains(&all[0]));
    assert!(live.contains(&all[3]));
    drop(node);

    let mut node = page.open();
    node.enable_observations();
    node.start().await.unwrap();
    let ask = initial_get(&mut node, page.peer, page.shelf);
    let (pull, short) = node
        .events
        .iter()
        .find_map(|output| match output {
            Output::Observation(Trace::Policy(PolicyObservation::AskIssued {
                pull,
                ask: issued,
                token,
            })) if *token == ask.request => match issued.kind {
                AskKind::Get { fingerprint } => Some((*pull, fingerprint)),
                _ => None,
            },
            _ => None,
        })
        .expect("issued round-0 GET");

    // This peer still serves all four and remembers both its current cut and
    // its earlier suffix-only cut. Either fingerprint is recognized exactly.
    let full = retention_fingerprint(all);
    let known = if short == full {
        all.as_slice()
    } else {
        assert_eq!(short, retention_fingerprint(live.iter().copied()));
        live.as_slice()
    };
    let boxes = page
        .boxes
        .iter()
        .filter(|entry| !known.contains(&entry.boxed.id()))
        .map(|entry| entry.boxed.bytes().to_vec())
        .collect::<Vec<_>>();
    let transferred = boxes.len();
    let batch = pull_reply(
        &mut node,
        ask,
        page.peer,
        Response::Data(Verb::Data {
            shelf: page.shelf.placement(),
            snapshot: full,
            boxes,
        }),
    );
    node.drive_fixture(batch).unwrap();
    assert_eq!(
        transferred, 0,
        "the recognized GET retransferred evicted boxes"
    );
    assert_eq!(retention_holdings(&node), live);
    assert!(node.events.iter().any(|output| matches!(
        output,
        Output::Observation(Trace::Policy(PolicyObservation::PullFinished {
            pull: finished, shelf, ..
        })) if *finished == pull && *shelf == page.shelf
    )));
}

#[tokio::test(flavor = "current_thread")]
async fn f1_dropped_ids_stop_readmission_after_reopen() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    let (mut node, ask) = page.at_line().await;
    let batch = page.data(&mut node, ask, 3..4);
    node.drive_fixture(batch).unwrap();
    let live = retention_holdings(&node);
    let oldest = page.ids()[0];
    assert!(!live.contains(&oldest));
    assert!(
        !node
            .events
            .iter()
            .any(|output| matches!(output, Output::Observation(Trace::EvictedHoldings { .. })))
    );
    drop(node);

    for _ in 0..10 {
        let mut node = page.open();
        node.start().await.unwrap();
        let ask = initial_get(&mut node, page.peer, page.shelf);
        let batch = page.data(&mut node, ask, 0..1);
        node.drive_fixture(batch).unwrap();
        assert_eq!(
            retention_holdings(&node),
            live,
            "re-admitted the oldest box"
        );
        assert_eq!(node.status().await.unwrap().evicted_holdings, 0);
    }
}

#[test]
fn f1_victim_order_is_blind_to_own_and_tenant_roles() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    let node = open(page.path.clone(), false, RECEIVED + 10).unwrap();
    let shelf = encode_placement(&page.shelf.placement());
    let files = page.boxes.map(|entry| {
        let id = entry.boxed.id();
        let placement = encode_placement(&entry.boxed.placement().placement());
        (
            BoxHeader {
                role: BoxRole::Tenant,
                own_commit: None,
                protocol_id: id,
                shelf,
                placement,
                expires: EXPIRY,
                conversation: Some(entry.conv_id),
                ring: [0; 9],
            },
            entry.boxed.bytes().to_vec(),
        )
    });
    node.store_fixture(move |durability| {
        let roles = [BoxRole::Own, BoxRole::Tenant, BoxRole::Tenant, BoxRole::Own];
        let mut holdings = BTreeSet::new();
        let mut expected = Vec::new();
        for ((mut header, body), role) in files.into_iter().zip(roles) {
            header.role = role;
            if role == BoxRole::Tenant {
                header.conversation = None;
            }
            let file = durability.store.write_box(header, &body).unwrap();
            holdings.insert((header.shelf, header.protocol_id, file.body, header.expires));
            expected.push(file.key);
        }
        let candidates = durability
            .retention_candidates(&holdings, &BTreeSet::new(), &[], None)
            .unwrap();
        assert_eq!(
            candidates.iter().map(|file| file.key).collect::<Vec<_>>(),
            expected
        );
    });
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_processing_only_reclaims_eligible_holdings_at_seal() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    let (mut node, ask) = page.at_line().await;
    // A serving admission cannot fit at zero. Raise the line only after
    // DATA: the sealed PROCESS checkpoint has its own admission decision.
    let line = node.measuring_line.0;
    node.measuring_line_fixture(0);
    let batch = page.data(&mut node, ask, 3..4);
    node.drive_fixture(batch).unwrap();
    assert_eq!(retention_holdings(&node), page.ids()[..3]);
    node.measuring_line_fixture(line);
    let input = next_processing_input(&mut node);
    node.input_fixture(input).unwrap();
    let [oldest, _, _, incoming] = page.ids();
    let files = node.store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>());
    assert!(!retention_holdings(&node).contains(&oldest));
    assert!(!retention_holdings(&node).contains(&incoming));
    assert!(
        files
            .iter()
            .any(|file| file.header.protocol_id == incoming
                && file.header.role == BoxRole::Processing)
    );
    assert!(node.store_status().unwrap().usage.shelf_bytes <= line);
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_open_reconnect_protects_unfinished_serving_custody() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    let mut node = page.open();
    node.start().await.unwrap();
    let ask = initial_get(&mut node, page.peer, page.shelf);
    let batch = page.data(&mut node, ask, 0..3);
    node.drive_fixture(batch).unwrap();
    // Reopen before PROCESS seals any of the three ordinary references.
    drop(node);
    let (mut node, ask) = page.at_line().await;
    let hashes = node.core.processing_custody();
    assert!(
        page.boxes[..3]
            .iter()
            .all(|entry| hashes.contains(&entry.boxed.body_hash()))
    );
    assert!(
        node.store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
            .into_iter()
            .all(|file| file.header.role == BoxRole::Tenant)
    );
    let batch = page.data(&mut node, ask, 3..4);
    node.drive_fixture(batch).unwrap();
    assert_eq!(retention_holdings(&node), page.ids()[..3]);
    assert_eq!(node.status().await.unwrap().evicted_holdings, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_data_updates_live_admission_only_on_matching_ack() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    for permit_eviction in [false, true] {
        let (mut node, ask) = page.at_line().await;
        if !permit_eviction {
            node.measuring_line_fixture(0);
        }
        let challenge = pull_reply(
            &mut node,
            ask,
            page.peer,
            Response::RecognitionChallenge { salt: [12; 16] },
        );
        assert!(challenge.effects.iter().any(|effect| matches!(effect, Effect::Send(envelope) if envelope.metadata.request == ask.request)));
        // As in initial_get, stand in for the network with validated inputs.
        // Inspect the exact durable release before the UDP mover consumes it.
        let batch = page.data(&mut node, ask, 3..4);
        let [Effect::Persist(persist)] = batch.effects.as_slice() else {
            panic!("no continuation before the DATA image");
        };
        let ArchiveExecution::Durable(completion, evicted) = node
            .execute_fixture_archive(persist.transaction, |_| {})
            .unwrap()
        else {
            panic!("DATA always commits its non-discretionary state");
        };
        assert_eq!(completion.data_admitted, Some(usize::from(permit_eviction)));
        let incoming = page.ids()[3];
        assert!(
            !node
                .core
                .archive_holdings()
                .iter()
                .any(|(_, boxed, _)| boxed.id() == incoming)
        );
        assert!(
            node.finish_fixture_receipt(DurableCompletion {
                serial: completion.serial + 1,
                ..completion
            })
            .unwrap()
            .is_none()
        );
        node.apply_retention_evictions(evicted).unwrap();
        let released = node.finish_fixture_receipt(completion).unwrap().unwrap();
        assert_eq!(
            node.core
                .archive_holdings()
                .iter()
                .any(|(_, boxed, _)| boxed.id() == incoming),
            permit_eviction
        );
        assert!(
            !released
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::Send(envelope)
            if envelope.metadata.request == ask.request)),
            "low-risk Bloom remains terminal"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_crash_before_image_leaves_old_holdings() {
    retention_interrupted_image(airgraph_store::Boundary::Before).await;
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_crash_after_image_commits_removal_and_admission() {
    retention_interrupted_image(airgraph_store::Boundary::After).await;
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_skips_oldest_holding_needed_as_fork_evidence() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    page.pin_fork_bodies(0..1);
    let [protected, _, newest, incoming] = page.ids();
    let (mut node, ask) = page.at_line().await;
    let batch = page.data(&mut node, ask, 3..4);
    node.drive_fixture(batch).unwrap();
    let live = retention_holdings(&node);
    assert!(
        live == [protected, newest, incoming] || live == [protected, incoming],
        "the oldest holding is protected; admit by reclaiming the next eligible prefix: {live:?}"
    );
    drop(node);
    let reopened = page.open();
    assert_eq!(retention_holdings(&reopened), live);
    assert_eq!(
        {
            let hash = page.boxes[0].boxed.body_hash();
            reopened.store_fixture(move |d| d.store.read_box_body(hash).unwrap())
        },
        page.boxes[0].boxed.bytes()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_refuses_merge_silently_but_reads_when_only_protected_holdings_remain() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    page.pin_fork_bodies(0..3);
    let (mut node, ask) = page.at_line().await;
    node.events.clear();
    let batch = page.data(&mut node, ask, 3..4);
    node.drive_fixture(batch).unwrap();
    assert_eq!(retention_holdings(&node), page.ids()[..3]);
    assert!(
        !node
            .events
            .iter()
            .any(|output| matches!(output, Output::Event(_) | Output::PollWarning(_)))
    );
    let seal = next_processing_input(&mut node);
    node.input_fixture(seal).unwrap();
    assert!(
        node.store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
            .into_iter()
            .any(|file| file.header.role == BoxRole::Processing
                && file.body == page.boxes[3].boxed.body_hash()
                && file.header.expires
                    == RECEIVED + 10 + airgraph_core::clock::TENANT_TTL.as_secs())
    );
    assert_eq!(retention_holdings(&node), page.ids()[..3]);
    let mut delivered = Vec::new();
    for _ in 0..32 {
        if recovered(&node).batch.marker_durable && !delivered.is_empty() {
            break;
        }
        let input = next_processing_input(&mut node);
        let batch = node.step(input).unwrap();
        node.drive_fixture(batch).unwrap();
        delivered.extend(message_rows(&mut node));
    }
    assert!(recovered(&node).batch.marker_durable);
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].1, page.boxes[3].entry_id);
    drop(node);
    let reopened = page.open();
    assert_eq!(retention_holdings(&reopened), page.ids()[..3]);
    assert_eq!(reopened.store_status().unwrap().usage.body_count, 3);
}

async fn retention_interrupted_image(boundary: airgraph_store::Boundary) {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    page.pin_fork_bodies(2..3);
    let (mut node, ask) = page.at_line().await;
    let reached = retention_install_cut(
        &mut node,
        &page.path,
        airgraph_store::CutPoint {
            operation: airgraph_store::Operation::Replace,
            boundary,
        },
        false,
    );
    let batch = page.data(&mut node, ask, 3..4);
    assert!(matches!(
        node.drive_fixture(batch),
        Err(DriverError::Store(_))
    ));
    assert!(reached.load(Ordering::SeqCst));
    drop(node);
    assert_retention_reopened(&page, boundary);
}

fn retention_install_cut(
    node: &mut Node,
    path: &std::path::Path,
    cut: airgraph_store::CutPoint,
    terminate: bool,
) -> Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::AtomicBool;

    // Install the same fault at the live owner's store cut without releasing
    // its exclusive lock or reopening a second owner.
    let _ = path;
    let reached = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&reached);
    node.store_fixture(move |durable| {
        durable.store.set_test_faults(Box::new(move |point| {
            if point == cut {
                flag.store(true, Ordering::SeqCst);
                if terminate {
                    eprintln!("F1 DATA cut: {cut:?}");
                    std::process::exit(86);
                }
                return Err(std::io::Error::other("interrupt F1 DATA image"));
            }
            Ok(())
        }))
    });
    reached
}

fn assert_retention_reopened(page: &RetentionPage, boundary: airgraph_store::Boundary) {
    use airgraph_store::Boundary;
    let [oldest, second, newest, incoming] = page.ids();
    let reopened = page.open();
    let live = retention_holdings(&reopened);
    let (present, absent) = if boundary == Boundary::Before {
        assert_eq!(live, [oldest, second, newest]);
        (0, 3)
    } else {
        assert!(
            live == [second, newest, incoming] || live == [newest, incoming],
            "installed image must commit both removal and admission: {live:?}"
        );
        (3, 0)
    };
    assert_eq!(
        reopened.store_status().unwrap().usage.body_count,
        live.len() as u64
    );
    for index in [2, present] {
        let boxed = &page.boxes[index].boxed;
        assert_eq!(
            {
                let hash = boxed.body_hash();
                reopened.store_fixture(move |d| d.store.read_box_body(hash).unwrap())
            },
            boxed.bytes()
        );
    }
    assert!({
        let hash = page.boxes[absent].boxed.body_hash();
        reopened.store_fixture(move |d| d.store.read_box_body(hash).is_err())
    });
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_image_cut_child() {
    let Some(root) = std::env::var_os("AIRGRAPH_F1_IMAGE_CUT_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let cut = retention_cut(&std::env::var("AIRGRAPH_F1_IMAGE_CUT_BOUNDARY").unwrap()).0;
    let bytes = std::fs::read(root.join("incoming")).unwrap();
    let boxed = VerifiedBox::verify(bytes, Shelf::cut(0, [0; 32]).unwrap()).unwrap();
    let shelf = Shelf::cut(4, boxed.placement().key()).unwrap();
    let peer = Peer {
        id: shelf.key(),
        pointer: "127.0.0.65:43072".parse().unwrap(),
    };
    let path = root.join("node");
    let mut node = open_retention_node(path.clone(), peer);
    node.start().await.unwrap();
    let ask = initial_get(&mut node, peer, shelf);
    let line = node.store_fixture(|d| d.store.usage().unwrap().shelf_bytes);
    node.measuring_line_fixture(line);
    retention_install_cut(&mut node, &path, cut, true);
    let batch = pull_reply(
        &mut node,
        ask,
        peer,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot: retention_fingerprint([boxed.id()]),
            boxes: vec![boxed.bytes().to_vec()],
        }),
    );
    node.drive_fixture(batch).unwrap();
    node.cleanup_fixture();
    panic!("image cut not reached");
}

fn retention_cut(name: &str) -> (airgraph_store::CutPoint, airgraph_store::Boundary) {
    use airgraph_store::{Boundary::*, CutPoint, Operation::*};
    let (operation, boundary, image) = match name {
        "before-image" => (Replace, Before, Before),
        "after-image" => (Replace, After, After),
        "after-staging" => (BoxEvictionStage, After, Before),
        "during-retirement" => (BoxEvictionRetire, During, After),
        "during-sweep" => (BoxEvictionSweep, During, After),
        _ => panic!("invalid eviction crash cut"),
    };
    (
        CutPoint {
            operation,
            boundary,
        },
        image,
    )
}

async fn retention_process_exit(name: &str) {
    let (cut, image) = retention_cut(name);
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    page.pin_fork_bodies(2..3);
    std::fs::write(root.path().join("incoming"), page.boxes[3].boxed.bytes()).unwrap();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "driver::tests::processing_custody::f1_retention_image_cut_child",
            "--nocapture",
        ])
        .env("AIRGRAPH_F1_IMAGE_CUT_ROOT", root.path())
        .env("AIRGRAPH_F1_IMAGE_CUT_BOUNDARY", name)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(86), "{stderr}");
    assert!(
        stderr.contains(&format!("F1 DATA cut: {cut:?}")),
        "{stderr}"
    );
    assert_retention_reopened(&page, image);
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_process_exit_before_image() {
    retention_process_exit("before-image").await;
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_process_exit_after_image() {
    retention_process_exit("after-image").await;
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_process_exit_after_staging() {
    retention_process_exit("after-staging").await;
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_process_exit_during_retirement() {
    retention_process_exit("during-retirement").await;
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_process_exit_during_sweep() {
    retention_process_exit("during-sweep").await;
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_full_of_unplaced_own_bytes_refuses_publish_nonfatally() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (knowledge, author) = receipt_author();
    let conv_id = knowledge.conv_id;
    let mut snapshot = Snapshot::with_conversation(knowledge, Some(author));
    snapshot.airplane = true;
    drop(
        FileStore::open(
            &path,
            OpenMode::CreateWithOrdinalProof(to_store(
                snapshot.encode_reference_state(STATE_LIMIT).unwrap(),
            )),
        )
        .unwrap(),
    );
    let mut node = Node::open_with_wall_clock(
        options(path.clone(), false),
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(RECEIVED + 10)),
    )
    .unwrap();
    node.start().await.unwrap();
    let first = node
        .publish_keyed(conv_id, 1, b"own exact unplaced".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        node.wait_for_publish(first, conv_id, 1).await.unwrap(),
        PublishOutcome::Committed(_)
    ));
    let old = node.store_fixture(|d| d.store.recover_current().unwrap());
    assert_eq!(old.outbox.len(), 1);
    assert!(retention_holdings(&node).is_empty());
    let line = node.store_fixture(|d| d.store.usage().unwrap().shelf_bytes);
    node.measuring_line_fixture(line);
    let refused = node
        .publish_keyed(conv_id, 2, b"cannot drop exact bytes".to_vec())
        .await
        .unwrap();
    assert_eq!(
        node.wait_for_publish(refused, conv_id, 2).await.unwrap(),
        PublishOutcome::Full
    );
    assert_eq!(node.list_conversations().await.unwrap()[0].conv_id, conv_id);
    assert_eq!(
        node.store_fixture(|d| d.store.recover_current().unwrap())
            .outbox[0]
            .exact,
        old.outbox[0].exact
    );
    drop(node);
    let reopened = open(path, false, RECEIVED + 10).unwrap();
    let new = reopened.store_fixture(|d| d.store.recover_current().unwrap());
    assert_eq!(new.position_high_water, old.position_high_water);
    assert_eq!(new.outbox.len(), 1);
    assert_eq!(new.outbox[0].exact, old.outbox[0].exact);
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_own_publish_displaces_oldest_only_with_exact_commit() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    let conv_id = make_retention_writer(&page);
    let mut node = page.open();
    node.start().await.unwrap();
    let line = node.store_fixture(|d| d.store.usage().unwrap()).shelf_bytes;
    node.measuring_line_fixture(line);
    let published = node
        .publish_keyed(conv_id, 1, b"retention funds an exact commit".to_vec())
        .await
        .unwrap();
    let outcome = node.wait_for_publish(published, conv_id, 1).await.unwrap();
    assert!(
        matches!(outcome, PublishOutcome::Committed(_)),
        "expected exact commit at line with droppable custody, got {outcome:?}"
    );
    let recovery = node.store_fixture(|d| d.store.recover_current().unwrap());
    assert_eq!(recovery.outbox.len(), 1);
    assert!(!recovery.outbox[0].exact.as_slice().is_empty());
    let live = retention_holdings(&node);
    assert!(live == page.ids()[1..3] || live == page.ids()[2..3]);
    assert_eq!(
        node.status().await.unwrap().evicted_holdings as usize,
        3 - live.len()
    );
    assert!(node.store_fixture(|d| d.store.usage().unwrap()).shelf_bytes <= line);
    drop(node);
    let reopened = page.open();
    assert_eq!(retention_holdings(&reopened), live);
    assert_eq!(
        reopened
            .store_fixture(|d| d.store.recover_current().unwrap())
            .outbox[0]
            .exact,
        recovery.outbox[0].exact
    );
}

fn make_retention_writer(page: &RetentionPage) -> [u8; 32] {
    use airgraph_core::author::{Author, LocalIdentity, WriterIdentity};
    use airgraph_crypto::Secret;

    let mut node = page.open();
    let mut snapshot = recovered(&node);
    let (&conv_id, conversation) = snapshot.conversations.iter_mut().next().unwrap();
    // Use the second verified writer, not a reconstructed private writer state
    // at an already-used position of the fixture's first author.
    let row = conversation
        .knowledge
        .writers
        .iter()
        .find(|row| row.stream_index == [21; 16])
        .unwrap();
    conversation.author = Some(Author::new(
        WriterIdentity {
            local: Arc::new(LocalIdentity {
                persona_seed: Secret::new([21; 32]),
                device_seed: Secret::new([22; 32]),
                cert: row.cert,
            }),
            stream_index: row.stream_index,
        },
        airgraph_core::stream::Tip {
            epoch: row.tip.as_ref().unwrap().epoch,
            chain: Secret::new([21; 32]),
        },
        None,
        vec![],
    ));
    snapshot.airplane = true;
    snapshot.transaction.0 += 1;
    let receipt = node
        .execute_fixture_operation(
            snapshot.transaction,
            PersistOperation::Replace {
                state: snapshot.encode(STATE_LIMIT).unwrap(),
            },
            0,
        )
        .unwrap();
    assert!(node.accept_fixture_receipt(&receipt));
    conv_id
}

#[tokio::test(flavor = "current_thread")]
async fn f1_retention_shelf_no_fit_abandons_position_without_exposing_or_evicting() {
    let root = tempfile::tempdir().unwrap();
    let page = RetentionPage::new(root.path().join("node"));
    page.seed().await;
    let conv_id = make_retention_writer(&page);
    let mut node = page.open();
    node.start().await.unwrap();
    let initial = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    // These existing bodies have independent mailbox owners. Replacing the
    // Tenant reference cannot reclaim their shared body bytes.
    for entry in &page.boxes[1..3] {
        let placement = encode_placement(&entry.boxed.placement().placement());
        let shelf = encode_placement(&page.shelf.placement());
        let id = entry.boxed.id();
        let hash = entry.boxed.body_hash();
        node.edit_store_fixture(move |d| {
            d.store
                .write_box_reference(
                    BoxHeader {
                        own_commit: None,
                        role: BoxRole::Indexer,
                        protocol_id: id,
                        shelf,
                        placement,
                        expires: EXPIRY,
                        conversation: None,
                        ring: [0; 9],
                    },
                    hash,
                )
                .unwrap()
        });
    }
    // A temporary nondroppable body fills the shelf. The one reclaimable
    // body cannot leave enough shelf space for the replacement.
    let fixed_width = page.boxes[0].boxed.bytes().len();
    let filler = node.edit_store_fixture(move |d| {
        d.store
            .write_box(
                BoxHeader {
                    own_commit: None,
                    role: BoxRole::Indexer,
                    protocol_id: [0; 32],
                    shelf: [0; 34],
                    placement: [0; 34],
                    expires: RECEIVED + 11,
                    conversation: None,
                    ring: [0; 9],
                },
                &vec![0; fixed_width],
            )
            .unwrap()
    });
    let line = node.store_fixture(|d| d.store.usage().unwrap()).shelf_bytes - 1;
    node.measuring_line_fixture(line);
    let refused = node
        .publish_keyed(
            conv_id,
            1,
            b"eligible body cannot fund replacement".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(
        node.wait_for_publish(refused, conv_id, 1).await.unwrap(),
        PublishOutcome::Full
    );
    let abandoned = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    assert_eq!(
        abandoned.position_high_water.0,
        initial.position_high_water.0 + 1
    );
    assert!(abandoned.outbox.is_empty());
    assert_eq!(retention_holdings(&node), page.ids()[..3]);
    assert_eq!(node.status().await.unwrap().evicted_holdings, 0);
    node.edit_store_fixture(move |d| d.store.expire_boxes(filler.header.expires).unwrap());
    assert!(node.store_fixture(move |d| d.store.read_box(filler.key).is_err()));
    let pub_id = node
        .publish_keyed(conv_id, 1, b"fresh position after space frees".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        node.wait_for_publish(pub_id, conv_id, 1).await.unwrap(),
        PublishOutcome::Committed(_)
    ));
    let committed = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    assert_eq!(committed.outbox.len(), 1);
    assert_eq!(
        committed.outbox[0].reservation.position.0,
        abandoned.position_high_water.0 + 1
    );
}

fn author_receipt(
    knowledge: &airgraph_core::identity::Knowledge,
    author: &mut airgraph_core::author::Author,
    tx: u64,
    payload: &[u8],
    entropy: &mut dyn Entropy,
) -> airgraph_core::author::CommittedEntry {
    use airgraph_core::author::CommitContext;
    let now = WallTime(Duration::from_secs(RECEIVED + 10));
    author
        .reserve_position(
            payload.to_vec(),
            knowledge.clock.epoch(now),
            TransactionId(tx),
        )
        .unwrap();
    author
        .commit_entry(
            TransactionId(tx),
            TransactionId(tx + 1),
            knowledge,
            CommitContext {
                read_depth: 4,
                timestamp: now.0.as_secs(),
                now,
                ttl: TENANT_TTL,
                maximum_derive: 128,
            },
            entropy,
        )
        .unwrap();
    author.place_committed(TransactionId(tx + 1)).unwrap()
}

type MessageRow = ([u8; 32], [u8; 32], airgraph_core::stream::Position, Vec<u8>);

fn message_rows(node: &mut Node) -> Vec<MessageRow> {
    node.events
        .drain(..)
        .filter_map(|output| match output {
            Output::Event(OwnedEvent {
                event:
                    NodeEvent::Message {
                        conv_id,
                        entry_id,
                        position,
                        payload,
                        ..
                    },
                ..
            }) => Some((conv_id, entry_id, position, payload)),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn c23_c15_reopen_retries_only_unconsumed_original_and_compacts_at_expiry() {
    check_c15_ack_reopen(open).await;
}

#[tokio::test(flavor = "current_thread")]
async fn c23_c15_reopen_with_zero_join_jitter() {
    check_c15_ack_reopen(open_with_zero_join_jitter).await;
}

struct ZeroJoinJitter(std::array::IntoIter<u64, 2>);

impl Entropy for ZeroJoinJitter {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        if bytes.len() == 8
            && let Some(sample) = self.0.next()
        {
            bytes.copy_from_slice(&sample.to_be_bytes());
            Ok(())
        } else {
            OsEntropy.fill(bytes)
        }
    }
}

fn open_with_zero_join_jitter(path: PathBuf, create: bool, now: u64) -> Result<Node, DriverError> {
    // On this one-ring reopen, the initial pull phase is sampled first, then
    // join jitter. Defer the pull cadence while making the join immediately due.
    Node::open_with_test_entropy(
        options(path, create),
        0,
        Arc::new(AtomicU64::new(now)),
        Box::new(ZeroJoinJitter([1, 0].into_iter())),
    )
}

async fn check_c15_ack_reopen(reopen_online: fn(PathBuf, bool, u64) -> Result<Node, DriverError>) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (knowledge, mut author) = receipt_author();
    let first = author_receipt(
        &knowledge,
        &mut author,
        1,
        b"consumed original",
        &mut OsEntropy,
    );
    let second = author_receipt(
        &knowledge,
        &mut author,
        3,
        b"retry original",
        &mut OsEntropy,
    );
    let conv = knowledge.conv_id;
    let consumed = first.entry_id;
    let retry = (
        conv,
        second.entry_id,
        second.position,
        b"retry original".to_vec(),
    );
    let mut snapshot = sealed_snapshot(first.boxed.clone());
    snapshot.conversations.insert(
        conv,
        airgraph_core::recovery::Conversation::new(knowledge, None),
    );
    snapshot
        .batch
        .remaining
        .as_mut()
        .unwrap()
        .insert(second.boxed.id());
    snapshot.batch.processing.insert(
        second.boxed.id(),
        (
            second.boxed.clone(),
            WallTime(Duration::from_secs(RECEIVED)),
        ),
    );
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    for boxed in [first.boxed, second.boxed] {
        let placement = encode_placement(&boxed.placement().placement());
        node.edit_store_fixture(move |d| {
            d.store
                .write_box(
                    BoxHeader {
                        own_commit: None,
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
                .unwrap()
        });
    }
    install_test_batch(&mut node, snapshot);
    drop(node);
    let mut node = open(path.clone(), false, RECEIVED + 10).unwrap();
    node.start().await.unwrap();
    let mut offered = Vec::new();
    while !recovered(&node).batch.marker_durable {
        node.advance_calendar().unwrap();
        node.wait_fixture().unwrap();
        offered.extend(message_rows(&mut node));
    }
    assert_eq!(offered.len(), 2);
    assert!(offered.contains(&retry));
    assert!(
        offered
            .iter()
            .any(|row| row.1 == consumed && row.3 == b"consumed original")
    );
    let root_before = node.store_fixture(|d| d.store.reference_fact_root().unwrap());
    take_persist_work();
    node.acknowledge(consumed).await.unwrap();
    let compact_work = take_persist_work();
    let root_after = node.store_fixture(|d| d.store.reference_fact_root().unwrap());
    assert_eq!(root_before, root_after);
    let counters_before = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    let receipts_before = receipt_files(&path);
    node.acknowledge(consumed).await.unwrap();
    node.acknowledge([255; 32]).await.unwrap();
    assert_eq!(
        node.store_fixture(|d| d.store.reference_fact_root().unwrap()),
        root_after
    );
    assert!(node.store_fixture(|d| d.store.recover_metadata().unwrap()) == counters_before);
    assert_eq!(receipt_files(&path), receipts_before);
    drop(node);

    let mut node = reopen_online(path.clone(), false, RECEIVED + 10).unwrap();
    assert_eq!(recovered(&node).acknowledged, [consumed].into());
    node.set_airplane(false).await.unwrap();
    let before_retry = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    let folded_root = node.store_fixture(|d| d.store.reference_fact_root().unwrap());
    assert_ne!(folded_root, root_after);
    drain_physical_cleanup(&mut node);
    assert_eq!(receipt_files(&path).len(), 1);
    assert_eq!(recovered(&node).acknowledged, [consumed].into());
    let second_id = retry.1;
    node.advance_calendar().unwrap();
    node.wait_fixture().unwrap();
    assert_eq!(message_rows(&mut node), [retry]);
    assert!(node.store_fixture(|d| d.processing.is_empty()));
    assert!(
        node.store_fixture(|d| d.store.recover_metadata().unwrap()) == before_retry,
        "retry reprocessed exact body or rewrote progress"
    );
    assert_eq!(
        node.store_fixture(|d| d.store.reference_fact_root().unwrap()),
        folded_root
    );
    let ring = context(0).ring;
    let own = node.core.peer_for(ring).unwrap();
    let mut remote_id = own.id;
    remote_id[0] ^= 1;
    let seed = "127.0.0.2:1703".parse().unwrap();
    assert!(!recovered(&node).rings[0].seeds.contains(&seed));
    // A normally authenticated first-hand contact changes the saved ring's
    // seed candidates at the next persistence. PING itself does not write.
    let ping = airgraph_wire::schema::Verb::Ping.encode().unwrap();
    let turn = node
        .step(Input::Network(NetworkEnvelope {
            metadata: NetworkMetadata {
                request: RequestToken {
                    context: node.core.context_for(ring).unwrap(),
                    id: RequestId([85; 32]),
                },
                origin: Peer {
                    id: remote_id,
                    pointer: seed,
                },
                recipient: own,
                path: NetworkPath::Direct,
                origin_validation: OriginValidation::ReturnRoutable,
                reverse_path: Some(ReversePathToken([85; 32])),
            },
            body: BoundedBytes::new(ping, ByteLimit(1024)).unwrap(),
        }))
        .unwrap();
    assert!(turn.effects.iter().any(|effect| matches!(effect, Effect::Send(envelope) if airgraph_wire::schema::Response::decode(envelope.body.as_slice()) == Ok(airgraph_wire::schema::Response::Pong))));
    assert!(
        !turn
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::Persist(_)))
    );
    assert!(node.store_fixture(|d| d.store.recover_metadata().unwrap()) == before_retry);
    let before_mixed = std::fs::read(path.join("current.agstore")).unwrap();
    let before_mixed_files = receipt_files(&path);
    take_persist_work();
    node.acknowledge(second_id).await.unwrap();
    let mixed_work = take_persist_work();
    assert_ne!(
        std::fs::read(path.join("current.agstore")).unwrap(),
        before_mixed
    );
    assert_eq!(receipt_files(&path), before_mixed_files);
    let mixed = recovered(&node);
    assert!(mixed.rings[0].seeds.contains(&seed));
    assert_eq!(mixed.acknowledged, [consumed, second_id].into());
    assert_eq!(
        node.store_fixture(|d| d.store.recover_metadata().unwrap())
            .transaction_high_water
            .0,
        before_retry.transaction_high_water.0 + 1,
    );
    let mixed_cut = tempfile::tempdir_in(root.path()).unwrap();
    let mixed_path = mixed_cut.path().join("node");
    copy_store(&path, &mixed_path);
    let reopened = open(mixed_path, false, RECEIVED + 10).unwrap();
    let reopened = recovered(&reopened);
    assert_eq!(reopened.acknowledged, mixed.acknowledged);
    assert_eq!(reopened.rings[0].seeds, mixed.rings[0].seeds);
    assert_eq!(reopened.transaction, mixed.transaction);
    eprintln!(
        "Mixed ACK + first-hand ring seed: one ordinary store transaction at core {}, both ACK flags and the seed reopened",
        mixed.transaction.0
    );
    let before_expiry = node
        .store_fixture(|d| d.store.usage().unwrap())
        .reference_bytes;
    node.set_airplane(true).await.unwrap();
    drop(node);

    // Move beyond both the body TTL and the family recovery floor; immutable
    // history is compacted by the normal startup erase, not by an ACK hook.
    let mut node = open(path.clone(), false, EXPIRY + 2 * 3600).unwrap();
    node.start().await.unwrap();
    assert!(message_rows(&mut node).is_empty());
    assert!(recovered(&node).acknowledged.is_empty());
    assert_eq!(
        node.store_fixture(|d| d.store.reference_facts().unwrap().count()),
        0
    );
    drain_physical_cleanup(&mut node);
    assert_eq!(
        std::fs::read_dir(path.join("boxes/facts")).unwrap().count(),
        1
    );
    assert!(
        node.store_fixture(|d| d.store.usage().unwrap())
            .reference_bytes
            < before_expiry
    );
    assert_eq!(
        (compact_work, mixed_work),
        ((0, 0), (0, 0)),
        "compact/mixed ACK: live decodes, snapshot copies"
    );
    let after_expiry = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    let receipts_at_expiry = receipt_files(&path);
    node.acknowledge(consumed).await.unwrap();
    assert!(node.store_fixture(|d| d.store.recover_metadata().unwrap()) == after_expiry);
    assert_eq!(receipt_files(&path), receipts_at_expiry);
}

fn drain_physical_cleanup(node: &mut Node) {
    // Observe physical counts at quiescence without running the calendar,
    // processing original receipts or admitting network input in the fixture.
    node.cleanup_fixture();
}

fn install_test_batch(node: &mut Node, snapshot: Snapshot) {
    let completion = node
        .execute_fixture_operation(
            snapshot.transaction,
            PersistOperation::Replace {
                state: snapshot.encode(STATE_LIMIT).unwrap(),
            },
            0,
        )
        .unwrap();
    assert!(node.accept_fixture_receipt(&completion));
}

fn receipt_files(path: &std::path::Path) -> BTreeMap<std::ffi::OsString, Vec<u8>> {
    std::fs::read_dir(path.join("boxes/receipts"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

fn copy_store(source: &std::path::Path, dest: &std::path::Path) {
    std::fs::create_dir(dest).unwrap();
    std::fs::set_permissions(dest, std::fs::metadata(source).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let dest = dest.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_store(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn fact_rows(node: &Node) -> Vec<(Vec<u8>, Vec<u8>)> {
    node.store_fixture(|d| {
        d.store
            .reference_facts()
            .unwrap()
            .map(|(key, row)| (key.to_vec(), row.to_vec()))
            .collect()
    })
}

#[tokio::test(flavor = "current_thread")]
async fn c22_forget_removes_reference_facts_and_unread_driver_messages() {
    use airgraph_core::identity::{
        author_fingerprint, sign_knowledge_bundle, verify_import_bundle,
    };
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (knowledge, mut author) = receipt_author();
    let conv_id = knowledge.conv_id;
    let bundle = sign_knowledge_bundle(
        conv_id,
        1,
        &knowledge.secret,
        knowledge.clock,
        &knowledge.writers,
        &author.identity.local.device_seed,
        RECEIVED,
    )
    .unwrap();
    let listener = verify_import_bundle(
        &bundle,
        author_fingerprint(&author.identity.local.cert.persona_pub).unwrap(),
        None,
    )
    .unwrap();
    let exact = author_receipt(&knowledge, &mut author, 1, b"unread", &mut OsEntropy);
    let mut snapshot = sealed_snapshot(exact.boxed);
    snapshot.conversations.insert(
        conv_id,
        airgraph_core::recovery::Conversation::new(listener, None),
    );
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    install_test_batch(&mut node, snapshot);
    drop(node);
    let mut node = open(path.clone(), false, RECEIVED + 10).unwrap();
    node.start().await.unwrap();
    while !node.events.iter().any(|output| {
        matches!(output,
        Output::Event(OwnedEvent { event: NodeEvent::Message { conv_id: observed, .. }, .. })
        if *observed == conv_id)
    }) {
        let next = next_processing_input(&mut node);
        node.input_fixture(next).unwrap();
    }
    assert!(!fact_rows(&node).is_empty());
    node.forget_conversation(conv_id).await.unwrap();
    let rows = fact_rows(&node);
    assert!(rows.is_empty());
    assert!(!node.events.iter().any(|output| matches!(
        output,
        Output::Event(OwnedEvent {
            event: NodeEvent::Message { .. },
            ..
        })
    )));
    let before = recovered(&node).transaction;
    node.forget_conversation(conv_id).await.unwrap();
    assert_eq!(recovered(&node).transaction, before);
    drop(node);
    let mut reopened = open(path, false, RECEIVED + 10).unwrap();
    assert!(reopened.list_conversations().await.unwrap().is_empty());
    assert!(fact_rows(&reopened).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn c22_forget_refuses_local_writer_without_persisting() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (knowledge, author) = receipt_author();
    let conv_id = knowledge.conv_id;
    let mut snapshot = Snapshot::with_conversation(knowledge, Some(author));
    snapshot.transaction = TransactionId(1024);
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    install_test_batch(&mut node, snapshot);
    drop(node);
    let mut node = open(path.clone(), false, RECEIVED + 10).unwrap();
    let before = std::fs::read(path.join("current.agstore")).unwrap();
    assert!(matches!(
        node.forget_conversation(conv_id).await,
        Err(DriverError::Core(StepError::CommandRejected(
            airgraph_core::contract::CommandRejection::ForgetRequiresListener
        )))
    ));
    assert_eq!(std::fs::read(path.join("current.agstore")).unwrap(), before);
    assert!(recovered(&node).conversations[&conv_id].author.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn c15_quiescent_filestore_size_is_flat_after_real_messages_and_acks() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (knowledge, mut author) = receipt_author();
    let conv = knowledge.conv_id;
    let mut snapshot = Snapshot::with_conversation(receipt_author().0, None);
    snapshot.airplane = true;
    snapshot.transaction = TransactionId(1024);
    snapshot.batch.number = 100;
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    let proof_path = path.join("boxes/retired/ordinals");
    let empty_proof = std::fs::read(&proof_path).unwrap();
    assert!(node.store_fixture(|d| d.store.requires_ordinal_proof().unwrap()));
    let mut sizes = Vec::new();
    let mut physical_facts = Vec::new();
    let mut all_ids = BTreeSet::new();
    let mut ack_count = 0;
    let mut compact_bytes = 0;
    for round in 0..3 {
        snapshot.batch = Default::default();
        snapshot.batch.number = 101 + round;
        snapshot.batch.remaining = Some(BTreeSet::new());
        let mut expected = BTreeSet::new();
        for index in round * 32..(round + 1) * 32 {
            let payload = format!("authenticated C15 receive {index:02}").into_bytes();
            let exact = author_receipt(
                &knowledge,
                &mut author,
                2 * index + 1,
                &payload,
                &mut OsEntropy,
            );
            let id = exact.boxed.id();
            snapshot.batch.remaining.as_mut().unwrap().insert(id);
            snapshot
                .batch
                .processing
                .insert(id, (exact.boxed, WallTime(Duration::from_secs(RECEIVED))));
            expected.insert((conv, exact.entry_id, exact.position, payload));
        }
        install_test_batch(&mut node, snapshot);
        drop(node);
        node = open(path.clone(), false, RECEIVED + 10).unwrap();
        node.start().await.unwrap();
        let mut offered = BTreeSet::new();
        for _ in 0..256 {
            let input = next_processing_input(&mut node);
            node.input_fixture(input).unwrap();
            for row in message_rows(&mut node) {
                let checkpoint = recovered(&node);
                assert!(
                    checkpoint.conversations[&conv]
                        .reader
                        .audit_entry_ids()
                        .any(|seen| seen == (row.1, true))
                );
                let before = node.store_fixture(|d| d.store.recover_metadata().unwrap());
                let image = path.join("current.agstore");
                #[cfg(unix)]
                let installed = std::fs::File::open(&image).unwrap();
                let bytes = std::fs::read(&image).unwrap();
                let proof = std::fs::read(&proof_path).unwrap();
                let prior_receipts = receipt_files(&path);
                node.acknowledge(row.1).await.unwrap();
                let after = node.store_fixture(|d| d.store.recover_metadata().unwrap());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let prior = installed.metadata().unwrap();
                    let current = std::fs::metadata(&image).unwrap();
                    assert_eq!((prior.dev(), prior.ino()), (current.dev(), current.ino()));
                }
                assert_eq!(std::fs::read(&image).unwrap(), bytes);
                assert_eq!(std::fs::read(&proof_path).unwrap(), proof);
                assert_eq!(
                    after.transaction_high_water.0,
                    before.transaction_high_water.0 + 1
                );
                assert!(
                    after.process_marker == before.process_marker && after.outbox == before.outbox
                );
                let effective = recovered(&node);
                assert_eq!(effective.transaction.0, checkpoint.transaction.0 + 1);
                let compact = receipt_files(&path);
                assert_eq!(compact.len(), prior_receipts.len() + 1, "one new record");
                assert_eq!(compact[std::ffi::OsStr::new("head")].len(), 112);
                let record_bytes = compact
                    .iter()
                    .filter(|(name, _)| !prior_receipts.contains_key(*name))
                    .map(|(_, bytes)| bytes.len())
                    .sum::<usize>();
                compact_bytes += record_bytes;
                ack_count += 1;
                assert!(all_ids.insert(row.1));
                assert_eq!(effective.acknowledged, all_ids);
                // Copy a quiescent filesystem cut while the live driver is
                // paused. Reopen the exact cut (not a re-encoded snapshot),
                // without consuming the original driver's in-flight deadlines.
                let cut = tempfile::tempdir_in(root.path()).unwrap();
                let restored_path = cut.path().join("node");
                copy_store(&path, &restored_path);
                let mut restored = open(restored_path.clone(), false, RECEIVED + 10).unwrap();
                assert_eq!(
                    std::fs::read(restored_path.join("current.agstore")).unwrap(),
                    bytes
                );
                assert_eq!(fact_rows(&node), fact_rows(&restored));
                let replayed = recovered(&restored);
                assert_eq!(replayed.acknowledged, all_ids);
                assert_eq!(replayed.transaction, effective.transaction);
                assert!(restored.store_fixture(|d| d.store.recover_metadata().unwrap()) == after);
                assert!(message_rows(&mut restored).is_empty());
                eprintln!(
                    "ACK #{ack_count}: store {} -> {}, core {} -> {}, unchanged image {} bytes, record {record_bytes} bytes",
                    before.transaction_high_water.0,
                    after.transaction_high_water.0,
                    checkpoint.transaction.0,
                    effective.transaction.0,
                    bytes.len()
                );
                assert!(offered.insert(row));
            }
            if recovered(&node).batch.marker_durable {
                break;
            }
        }
        assert_eq!(offered, expected);
        snapshot = recovered(&node);
        assert!(snapshot.batch.marker_durable);
        assert!(snapshot.batch.completed.is_empty());
        assert!(snapshot.batch.processing.is_empty());
        drain_physical_cleanup(&mut node);
        assert_ne!(
            std::fs::read(&proof_path).unwrap(),
            empty_proof,
            "processing removal should exercise ordinal compaction alongside compact ACK replay"
        );
        assert_eq!(snapshot.acknowledged, all_ids);
        assert_eq!(
            snapshot.conversations[&conv]
                .reader
                .audit_reference_only_evidence(),
            Ok(all_ids.len())
        );
        assert!(
            node.store_fixture(|d| d.store.recover_metadata().unwrap())
                .outbox
                .is_empty()
        );
        let size = std::fs::metadata(path.join("current.agstore"))
            .unwrap()
            .len();
        assert_eq!(node.store_status().unwrap().usage.image_bytes, size);
        if node
            .store_fixture(|d| d.store.reference_fact_root().unwrap())
            .is_some()
        {
            assert_eq!(
                node.store_fixture(|d| d.store.reference_facts().unwrap().count()),
                3 * all_ids.len()
            );
            drain_physical_cleanup(&mut node);
            let mut bytes = 0;
            for file in std::fs::read_dir(path.join("boxes/facts")).unwrap() {
                let data = std::fs::read(file.unwrap().path()).unwrap();
                bytes += data.len() as u64;
                assert!(
                    !data
                        .windows(b"authenticated C15 receive".len())
                        .any(|b| b == b"authenticated C15 receive")
                );
            }
            // The physical counter includes both surviving archive records
            // and the proof covering pruned ordinals.
            let box_reference_bytes: u64 = std::fs::read_dir(path.join("boxes/refs"))
                .unwrap()
                .flat_map(|bucket| std::fs::read_dir(bucket.unwrap().path()).unwrap())
                .map(|file| file.unwrap().metadata().unwrap().len())
                .sum();
            assert_eq!(
                node.store_fixture(|d| d.store.usage().unwrap())
                    .reference_bytes,
                bytes + box_reference_bytes + std::fs::metadata(&proof_path).unwrap().len() + 112
            );
            assert_eq!(
                receipt_files(&path).len(),
                1,
                "marker folds/prunes the last ACK in the batch"
            );
            physical_facts.push(bytes);
        }
        sizes.push(size);
        snapshot.transaction.0 += 1;
    }
    eprintln!(
        "R1 FileStore exact quiescent image bytes (32/64/96 Messages and ACKs): {sizes:?}; {ack_count} compact ACK transactions and byte-exact reopens, {compact_bytes} total record bytes"
    );
    eprintln!("C15 quiescent physical fact bytes (32/64/96): {physical_facts:?}");
    assert_eq!(ack_count, 96);
    assert_eq!(
        sizes, [sizes[0]; 3],
        "quiescent installed image grew with retained receive/ACK history"
    );
    assert_eq!(
        physical_facts.len(),
        3,
        "every image must select an authoritative fact projection"
    );
}

fn next_processing_input(node: &mut Node) -> Input {
    let clock = node.clock.sample().unwrap();
    let mut due = node
        .deadlines
        .entries
        .iter()
        .filter(|(_, at)| deadline_due(**at, clock));
    let token = *due.next().expect("expected an armed processing deadline").0;
    assert!(due.next().is_none());
    node.deadlines.entries.remove(&token);
    Input::Deadline(token)
}

#[tokio::test(flavor = "current_thread")]
async fn r1_reopened_piece_rebuilds_scanner_without_checkpoint() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (knowledge, exact) = authored_box();
    let body = exact.boxed.id();
    let mut snapshot = sealed_snapshot(exact.boxed);
    let signer = knowledge.writers[0].cert.device_pub;
    let conv = knowledge.conv_id;
    snapshot.conversations.insert(
        conv,
        airgraph_core::recovery::Conversation::new(knowledge, None),
    );
    let mut node = open(path.clone(), true, RECEIVED + 10).unwrap();
    let completion = node
        .execute_fixture_operation(
            snapshot.transaction,
            PersistOperation::Replace {
                state: snapshot.encode(STATE_LIMIT).unwrap(),
            },
            0,
        )
        .unwrap();
    assert!(node.accept_fixture_receipt(&completion));
    drop(node);

    let reports_message = |node: &mut Node| {
        node.events.drain(..).any(|output| {
            matches!(
                output,
                Output::Event(OwnedEvent {
                    event: NodeEvent::Message { .. },
                    ..
                })
            )
        })
    };
    let mut node = open(path.clone(), false, RECEIVED + 10).unwrap();
    node.start().await.unwrap();
    let input = next_processing_input(&mut node);
    node.input_fixture(input).unwrap();
    let staged = recovered(&node);
    assert_eq!(staged.batch.remaining, Some([body].into()));
    assert!(staged.piece_history.has_sighting(signer, R1_FRAG, 0));
    assert!(!staged.batch.marker_durable);
    assert!(!reports_message(&mut node));
    drop(node);

    let mut node = open(path, false, RECEIVED + 10).unwrap();
    node.start().await.unwrap();
    let before = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    let input = next_processing_input(&mut node);
    node.input_fixture(input).unwrap();
    let after = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    assert_eq!(
        after.transaction_high_water, before.transaction_high_water,
        "ordinary restaging wrote a replacement image"
    );
    assert!(after.state == before.state);
    assert_eq!(after.process_marker, before.process_marker);
    assert!(!reports_message(&mut node));

    let input = next_processing_input(&mut node);
    let progress = node.step(input).unwrap();
    let [Effect::Persist(persist)] = progress.effects.as_slice() else {
        panic!("expected only reader checkpoint")
    };
    node.input_fixture(Input::Durable(TransactionId(persist.transaction.0 + 1)))
        .unwrap();
    assert!(node.store_fixture(|d| d.store.recover_metadata().unwrap()) == before);
    assert!(!reports_message(&mut node));
    node.drive_fixture(progress).unwrap();
    let completed = recovered(&node);
    assert_eq!(completed.batch.remaining, Some(Default::default()));
    assert!(!completed.batch.marker_durable);
    let messages = node
        .events
        .drain(..)
        .filter_map(|output| match output {
            Output::Event(OwnedEvent {
                event:
                    NodeEvent::Message {
                        conv_id,
                        entry_id,
                        position,
                        payload,
                        ..
                    },
                ..
            }) => Some((conv_id, entry_id, position, payload)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        messages,
        [(
            conv,
            exact.entry_id,
            exact.position,
            b"exact R1 receipt".to_vec()
        )]
    );
    let input = next_processing_input(&mut node);
    node.input_fixture(input).unwrap();
    assert!(recovered(&node).batch.marker_durable);
    assert!(!reports_message(&mut node));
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
    let recovery = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    assert!(recovery.state.as_slice().len() < boxed.bytes().len());
    assert_eq!(
        recovered(&node).batch.processing[&boxed.id()],
        (
            boxed.clone().into_archive(),
            WallTime(Duration::from_secs(RECEIVED))
        ),
    );
    let file = node
        .store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(file.header.role, BoxRole::Processing);
    assert_eq!(file.header.protocol_id, boxed.id());
    assert_eq!(
        file.header.placement,
        encode_placement(&boxed.placement().placement())
    );
    assert_eq!(file.header.expires, EXPIRY);
    assert_eq!(
        node.store_fixture(move |d| d.store.read_box(file.key).unwrap()),
        boxed.bytes()
    );

    // Install an orphan as if a second reference was written before a crash.
    let mut orphan = file.header;
    orphan.expires += 1;
    node.edit_store_fixture(move |d| d.store.write_box_reference(orphan, file.body).unwrap());
    drop(node);

    let mut node = open(path, false, EXPIRY - 1).unwrap();
    assert_eq!(node.status().await.unwrap().held_boxes, 0);
    assert_eq!(node.store_status().unwrap().held_for_others, 0);
    assert_eq!(node.store_status().unwrap().usage.reference_count, 1);
    node.start().await.unwrap();
    assert_eq!(node.store_status().unwrap().usage.reference_count, 1);
    let before = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    let offline = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
    assert_eq!(offline.event, NodeEvent::Offline { airplane: true });
    assert!(node.store_fixture(|d| d.store.recover_metadata().unwrap()) == before);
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
    let held = boxed.clone();
    node.edit_store_fixture(move |d| {
        d.store
            .write_box(
                BoxHeader {
                    own_commit: None,
                    role: BoxRole::Tenant,
                    protocol_id: held.id(),
                    shelf: placement,
                    placement,
                    expires: EXPIRY,
                    conversation: None,
                    ring: [0; 9],
                },
                held.bytes(),
            )
            .unwrap()
    });
    node.edit_store_fixture(move |d| {
        d.store
            .prune_processing_references(&Default::default())
            .unwrap()
    });
    assert_eq!(
        {
            let hash = boxed.body_hash();
            node.store_fixture(move |d| d.store.read_box_body(hash).unwrap())
        },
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
    let journal = boxed.clone();
    node.edit_store_fixture(move |d| {
        let store = &mut d.store;
        let original = store.recover_metadata().unwrap().state;
        let reservation = store.reserve_intent(DurableBytes::new(1, vec![1])).unwrap();
        store
            .commit_exact(
                reservation,
                DurableBytes::new(1, journal.bytes().to_vec()),
                original,
            )
            .unwrap();
        assert_eq!(store.usage().unwrap().body_count, 1);
        assert_eq!(store.usage().unwrap().reference_count, 0);
    });

    let sealed = sealed_snapshot(boxed.clone().into_archive());
    let completion = node
        .execute_fixture_operation(
            sealed.transaction,
            PersistOperation::Erase {
                state: sealed.encode(STATE_LIMIT).unwrap(),
                retain: vec![],
            },
            0,
        )
        .unwrap();
    assert!(node.accept_fixture_receipt(&completion));
    assert!(
        node.store_fixture(|d| d.store.recover_metadata().unwrap())
            .outbox
            .is_empty()
    );
    drop(node);

    let node = open(path, false, EXPIRY - 1).unwrap();
    let file = node
        .store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(file.header.role, BoxRole::Processing);
    assert_eq!(
        node.store_fixture(move |d| d.store.read_box(file.key).unwrap()),
        boxed.bytes()
    );
    let usage = node.store_status().unwrap().usage;
    assert_eq!(usage.body_count, 1);
    assert_eq!(usage.reference_count, 1);
}
