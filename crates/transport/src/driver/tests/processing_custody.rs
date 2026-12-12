use super::*;
use airgraph_core::{clock::TENANT_TTL, tenant::VerifiedBox};
use airgraph_wire::schema::encode_placement;
use airgraph_wire::schema::{Response, Verb, decode_verb};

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
    recover_reference_snapshot(&node.durable.store, STATE_LIMIT).unwrap()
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
                Verb::Register { .. } => Response::Accepted,
                _ => continue,
            };
            pull_reply(node, metadata, peer, response)
        } else {
            return ask.expect("stock discovery did not ask the peer for the authored shelf");
        };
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
        node.drive_effects(batch).unwrap();
        incoming.extend(
            node.deadlines
                .due(node.clock.sample().unwrap())
                .into_iter()
                .map(Input::Deadline),
        );
    }
}

fn data_checkpoint(node: &mut Node, batch: &ProducedEffects) -> DurableCompletion {
    let [Effect::Persist(persist)] = batch.effects.as_slice() else {
        panic!("expected one unreleased typed checkpoint")
    };
    let archive = node
        .core
        .take_archive_checkpoint(persist.transaction)
        .unwrap();
    node.durable.execute_archive(archive, node.fence).unwrap()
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
    assert_eq!(node.durable.store.box_files().unwrap().count(), 0);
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
        .durable
        .store
        .recover_metadata()
        .unwrap()
        .transaction_high_water;
    let completion = data_checkpoint(&mut node, &batch);
    assert_eq!(completion.store, Transaction(old.0 + 1));
    let data_store = completion.store;
    for entry in expected {
        assert_eq!(
            node.durable
                .store
                .read_box_body(entry.boxed.body_hash())
                .unwrap(),
            entry.boxed.bytes()
        );
    }
    assert!(
        node.finish_durable(DurableCompletion {
            serial: completion.serial + 1,
            ..completion
        })
        .unwrap()
        .is_none()
    );
    assert!(message_rows(&mut node).is_empty());
    let released = node.finish_durable(completion).unwrap().unwrap();
    node.drive_effects(released).unwrap();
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
                node.finish_durable(DurableCompletion {
                    core: TransactionId(done.core.0 + 1),
                    ..done
                })
                .unwrap()
                .is_none()
            );
            assert!(message_rows(&mut node).is_empty());
            let released = node
                .finish_durable(DurableCompletion { ..done })
                .unwrap()
                .unwrap();
            node.drive_effects(released).unwrap();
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
            node.drive_effects(batch).unwrap();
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
    let now = WallTime(Duration::from_secs(RECEIVED + 10));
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
    }
    install_test_batch(&mut node, snapshot);
    drop(node);
    let mut node = open(path.clone(), false, RECEIVED + 10).unwrap();
    node.start().await.unwrap();
    let mut offered = Vec::new();
    while !recovered(&node).batch.marker_durable {
        node.advance_calendar().unwrap();
        offered.extend(message_rows(&mut node));
    }
    assert_eq!(offered.len(), 2);
    assert!(offered.contains(&retry));
    assert!(
        offered
            .iter()
            .any(|row| row.1 == consumed && row.3 == b"consumed original")
    );
    let root_before = node.durable.store.reference_fact_root().unwrap();
    take_persist_work();
    node.acknowledge(consumed).await.unwrap();
    let compact_work = take_persist_work();
    let root_after = node.durable.store.reference_fact_root().unwrap();
    assert_eq!(root_before, root_after);
    let counters_before = node.durable.store.recover_metadata().unwrap();
    let receipts_before = receipt_files(&path);
    node.acknowledge(consumed).await.unwrap();
    node.acknowledge([255; 32]).await.unwrap();
    assert_eq!(
        node.durable.store.reference_fact_root().unwrap(),
        root_after
    );
    assert!(node.durable.store.recover_metadata().unwrap() == counters_before);
    assert_eq!(receipt_files(&path), receipts_before);
    drop(node);

    let mut node = reopen_online(path.clone(), false, RECEIVED + 10).unwrap();
    assert_eq!(recovered(&node).acknowledged, [consumed].into());
    node.set_airplane(false).await.unwrap();
    let before_retry = node.durable.store.recover_metadata().unwrap();
    let folded_root = node.durable.store.reference_fact_root().unwrap();
    assert_ne!(folded_root, root_after);
    assert_eq!(receipt_files(&path).len(), 1);
    assert_eq!(recovered(&node).acknowledged, [consumed].into());
    let second_id = retry.1;
    node.advance_calendar().unwrap();
    assert_eq!(message_rows(&mut node), [retry]);
    assert!(node.durable.processing.is_empty());
    assert!(
        node.durable.store.recover_metadata().unwrap() == before_retry,
        "retry reprocessed exact body or rewrote progress"
    );
    assert_eq!(
        node.durable.store.reference_fact_root().unwrap(),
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
    assert!(node.durable.store.recover_metadata().unwrap() == before_retry);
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
        node.durable
            .store
            .recover_metadata()
            .unwrap()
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
    let before_expiry = node.durable.store.usage().unwrap().reference_bytes;
    node.set_airplane(true).await.unwrap();
    drop(node);

    // Move beyond both the body TTL and the family recovery floor; immutable
    // history is compacted by the normal startup erase, not by an ACK hook.
    let mut node = open(path.clone(), false, EXPIRY + 2 * 3600).unwrap();
    node.start().await.unwrap();
    assert!(message_rows(&mut node).is_empty());
    assert!(recovered(&node).acknowledged.is_empty());
    assert_eq!(node.durable.store.reference_facts().unwrap().count(), 0);
    assert_eq!(
        std::fs::read_dir(path.join("boxes/facts")).unwrap().count(),
        1
    );
    assert!(node.durable.store.usage().unwrap().reference_bytes < before_expiry);
    assert_eq!(
        (compact_work, mixed_work),
        ((0, 0), (0, 0)),
        "compact/mixed ACK: live decodes, snapshot copies"
    );
    let after_expiry = node.durable.store.recover_metadata().unwrap();
    let receipts_at_expiry = receipt_files(&path);
    node.acknowledge(consumed).await.unwrap();
    assert!(node.durable.store.recover_metadata().unwrap() == after_expiry);
    assert_eq!(receipt_files(&path), receipts_at_expiry);
}

fn install_test_batch(node: &mut Node, snapshot: Snapshot) {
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
    node.durable
        .store
        .reference_facts()
        .unwrap()
        .map(|(key, row)| (key.to_vec(), row.to_vec()))
        .collect()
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
    assert!(node.durable.store.requires_ordinal_proof().unwrap());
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
            node.input(input).unwrap();
            for row in message_rows(&mut node) {
                let checkpoint = recovered(&node);
                assert!(
                    checkpoint.conversations[&conv]
                        .reader
                        .audit_entry_ids()
                        .any(|seen| seen == (row.1, true))
                );
                let before = node.durable.store.recover_metadata().unwrap();
                let image = path.join("current.agstore");
                #[cfg(unix)]
                let installed = std::fs::File::open(&image).unwrap();
                let bytes = std::fs::read(&image).unwrap();
                let proof = std::fs::read(&proof_path).unwrap();
                let prior_receipts = receipt_files(&path);
                node.acknowledge(row.1).await.unwrap();
                let after = node.durable.store.recover_metadata().unwrap();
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
                assert!(restored.durable.store.recover_metadata().unwrap() == after);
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
            node.durable
                .store
                .recover_metadata()
                .unwrap()
                .outbox
                .is_empty()
        );
        let size = std::fs::metadata(path.join("current.agstore"))
            .unwrap()
            .len();
        assert_eq!(node.store_status().unwrap().usage.image_bytes, size);
        if node.durable.store.reference_fact_root().unwrap().is_some() {
            assert_eq!(
                node.durable.store.reference_facts().unwrap().count(),
                3 * all_ids.len()
            );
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
                node.durable.store.usage().unwrap().reference_bytes,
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
    node.input(input).unwrap();
    let staged = recovered(&node);
    assert_eq!(staged.batch.remaining, Some([body].into()));
    assert!(staged.piece_history.has_sighting(signer, R1_FRAG, 0));
    assert!(!staged.batch.marker_durable);
    assert!(!reports_message(&mut node));
    drop(node);

    let mut node = open(path, false, RECEIVED + 10).unwrap();
    node.start().await.unwrap();
    let before = node.durable.store.recover_metadata().unwrap();
    let input = next_processing_input(&mut node);
    node.input(input).unwrap();
    let after = node.durable.store.recover_metadata().unwrap();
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
    node.input(Input::Durable(TransactionId(persist.transaction.0 + 1)))
        .unwrap();
    assert!(node.durable.store.recover_metadata().unwrap() == before);
    assert!(!reports_message(&mut node));
    node.drive_effects(progress).unwrap();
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
    node.input(input).unwrap();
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
