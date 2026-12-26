use super::*;
use airgraph_core::{
    author::{Author, CommitContext, CommittedEntry, LocalIdentity, WriterIdentity},
    clock::{FamilyClock, TENANT_TTL},
    identity::{Knowledge, WriterRow, cert_digest, mint_device_cert},
    recovery::Conversation,
    stream::Tip,
};
use airgraph_crypto::{Secret, sign::public_key};
use airgraph_wire::schema::Card;

const RECEIVED: u64 = 10_000;
const NOW: u64 = RECEIVED + 10;
const LIMIT: ByteLimit = ByteLimit(1024 * 1024);

pub(super) fn exact_entry(n: u8) -> (Knowledge, CommittedEntry, NodeEvent) {
    let family = FamilyClock::new(2, 2, 8192).unwrap();
    let now = WallTime(Duration::from_secs(NOW));
    let tip = || Tip {
        epoch: family.epoch(now),
        chain: Secret::new([n; 32]),
    };
    let persona_seed = Secret::new([n; 32]);
    let device_seed = Secret::new([n + 1; 32]);
    let cert = mint_device_cert(&persona_seed, public_key(&device_seed)).unwrap();
    let stream_index = [n; 16];
    let rows = [n, n + 3].map(|seed| {
        let cert = mint_device_cert(
            &Secret::new([seed; 32]),
            public_key(&Secret::new([seed + 1; 32])),
        )
        .unwrap();
        WriterRow {
            cert,
            card: Card {
                persona_pub: cert.persona_pub,
                h_next: [seed; 32],
                pq_fp: [seed; 32],
            },
            generation: 1,
            stream_index: [seed; 16],
            status: 0,
            tip: Some(Tip {
                epoch: family.epoch(now),
                chain: Secret::new([seed; 32]),
            }),
        }
    });
    let conv_id = [n; 32];
    let knowledge =
        Knowledge::established(conv_id, Secret::new([n + 2; 32]), family, rows).unwrap();
    let mut author = Author::new(
        WriterIdentity {
            local: Arc::new(LocalIdentity {
                persona_seed,
                device_seed,
                cert,
            }),
            stream_index,
        },
        tip(),
        None,
        vec![],
    );
    let payload = vec![n; 8];
    author
        .reserve_position(payload.clone(), family.epoch(now), TransactionId(1))
        .unwrap();
    author
        .commit_entry(
            TransactionId(1),
            TransactionId(2),
            &knowledge,
            CommitContext {
                read_depth: 4,
                timestamp: NOW,
                now,
                ttl: TENANT_TTL,
                maximum_derive: 128,
            },
            &mut OsEntropy,
        )
        .unwrap();
    let exact = author.place_committed(TransactionId(2)).unwrap();
    let event = NodeEvent::Message {
        conv_id,
        author_cert: cert_digest(&cert).unwrap(),
        entry_id: exact.entry_id,
        position: exact.position,
        payload,
    };
    (knowledge, exact, event)
}

fn options(path: PathBuf, create: bool) -> OpenOptions {
    OpenOptions {
        path,
        create,
        core: NodeConfig {
            rings: vec![RingConfig {
                key: context(0).ring,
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
            tenant_capacity: LIMIT.0,
            deposit_capacity: LIMIT.0,
            registration_capacity: 1024,
            state_limit: LIMIT,
            max_derive_ahead_epochs: 128,
            // Each counter-zero entry completes on its own scanner turn,
            // on both singleton and grouped terminal processing sources.
            max_counter_trials: 1,
            prekey_policy: None,
        },
        store_limits: limits(),
    }
}

fn due_scanner(node: &Node) -> (DeadlineToken, DeadlineAt) {
    let clock = node.clock.sample().unwrap();
    let mut due = node
        .deadlines
        .entries
        .iter()
        .filter(|(_, at)| deadline_due(**at, clock));
    let (&token, &at) = due.next().expect("armed receive deadline");
    assert!(due.next().is_none());
    assert_eq!(token.scope, DeadlineScope::Node);
    assert_eq!(at, DeadlineAt::Calendar(clock.wall));
    (token, at)
}

fn recovered(node: &Node) -> (RecoveryMetadata, Snapshot) {
    node.store_fixture(|d| {
        let metadata = d.store.recover_metadata().unwrap();
        let snapshot = recover_snapshot(&d.store, &metadata, LIMIT).unwrap();
        (metadata, snapshot)
    })
}

fn event(output: Option<Output>) -> OwnedEvent {
    let Some(Output::Event(event)) = output else {
        panic!("expected a core event, got {output:?}");
    };
    event
}

#[tokio::test(flavor = "current_thread")]
async fn r1_fifo_deadline_validation_and_fatal_drain_take_precedence() {
    use crate::udp::SocketOperation;
    use std::io::ErrorKind;

    let root = tempfile::tempdir().unwrap();
    let mut node = Node::open(options(root.path().join("node"), true)).unwrap();
    let first = node.command(Command::Status).unwrap();
    let second = node.command(Command::Status).unwrap();
    node.events.push_back(Output::PollWarning(SocketError {
        operation: SocketOperation::Receive,
        error: ErrorKind::ConnectionReset.into(),
    }));
    let trailing = node.command(Command::Status).unwrap();
    let ring = context(0).ring;
    node.injected_datagram = Some((ring, ErrorKind::PermissionDenied.into()));
    assert!(matches!(
        node.poll_event(Duration::MAX).await,
        Err(DriverError::Clock)
    ));
    assert_eq!(
        event(node.poll_output(Duration::ZERO).await.unwrap()).command,
        Some(first)
    );
    assert!(node.injected_datagram.is_some());
    assert_eq!(
        event(node.poll_output(Duration::ZERO).await.unwrap()).command,
        Some(second)
    );
    assert!(node.injected_datagram.is_none());
    assert!(
        node.service_turn_owed,
        "a failed service turn must not pay the debt"
    );
    assert!(
        !node.events.iter().any(
            |output| matches!(output, Output::Event(event) if event.command == Some(trailing))
        )
    );
    node.injected_datagram = Some((ring, ErrorKind::ConnectionRefused.into()));
    assert!(
        matches!(node.poll_output(Duration::MAX).await, Ok(Some(Output::PollWarning(warning)))
        if warning.error.kind() == ErrorKind::ConnectionReset)
    );
    assert!(matches!(node.poll_output(Duration::MAX).await,
        Err(DriverError::Mover(MoverError::Socket(error))) if error.error.kind() == ErrorKind::PermissionDenied));
    assert!(matches!(
        node.poll_output(Duration::MAX).await,
        Err(DriverError::PollStopped)
    ));
    assert!(node.injected_datagram.is_some());

    let mut node = Node::open(options(root.path().join("invalid"), true)).unwrap();
    node.command(Command::Status).unwrap();
    assert!(matches!(
        node.poll_output(Duration::MAX).await,
        Err(DriverError::Clock)
    ));
    assert!(matches!(
        node.poll_output(Duration::ZERO).await,
        Err(DriverError::PollStopped)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn r1_fifo_selective_turn_pays_debt_but_queued_keyed_result_does_not() {
    let root = tempfile::tempdir().unwrap();
    let mut node = Node::open(options(root.path().join("node"), true)).unwrap();
    let head = node.command(Command::Status).unwrap();
    let old = node.command(Command::Status).unwrap();
    assert_eq!(
        event(node.poll_output(Duration::ZERO).await.unwrap()).command,
        Some(head)
    );

    // The actual keyed selector finds that command in the middle of the FIFO.
    let conv = [33; 32];
    let keyed = node
        .publish_keyed(conv, 7, b"missing conversation".to_vec())
        .await
        .unwrap();
    let tail = node.command(Command::Status).unwrap();
    assert!(matches!(
        node.wait_for_publish(keyed, conv, 7).await,
        Err(DriverError::Core(StepError::CommandRejected(_)))
    ));
    assert!(node.service_turn_owed);

    // Exercise the common driven selector used when the key isn't already
    // ready. A native advisory proves that a normal turn ran first.
    let ring = context(0).ring;
    node.injected_datagram = Some((ring, std::io::ErrorKind::ConnectionReset.into()));
    let selected = node.command(Command::Status).unwrap();
    let picked = node
        .drive_output(None, |queue| {
            let i = queue.iter().position(
                |output| matches!(output, Output::Event(event) if event.command == Some(selected)),
            )?;
            queue.remove(i)
        })
        .await
        .unwrap();
    assert_eq!(event(picked).command, Some(selected));
    assert!(node.injected_datagram.is_none());
    assert!(!node.service_turn_owed);
    assert_eq!(
        event(node.poll_output(Duration::ZERO).await.unwrap()).command,
        Some(old)
    );
    assert_eq!(
        event(node.poll_output(Duration::ZERO).await.unwrap()).command,
        Some(tail)
    );
    assert!(matches!(
        node.poll_output(Duration::ZERO).await.unwrap(),
        Some(Output::PollWarning(_))
    ));
    assert!(node.poll_output(Duration::ZERO).await.unwrap().is_none());
}

async fn two_scanner_messages() -> (tempfile::TempDir, Node, BTreeMap<[u8; 32], NodeEvent>) {
    let (root, node, expected) = two_scanner_payloads().await;
    (
        root,
        node,
        expected
            .into_iter()
            .map(|(id, (message, _))| (id, message))
            .collect(),
    )
}

type ScannerPayloads = BTreeMap<[u8; 32], (NodeEvent, [u8; 32])>;

async fn two_scanner_payloads() -> (tempfile::TempDir, Node, ScannerPayloads) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let clock = Arc::new(AtomicU64::new(NOW));
    let mut snapshot = Snapshot {
        airplane: true,
        transaction: TransactionId(1),
        ..Snapshot::default()
    };
    let mut expected = BTreeMap::new();
    snapshot.batch.number = 1;
    for n in [11, 21] {
        let (knowledge, exact, message) = exact_entry(n);
        let id = exact.boxed.id();
        expected.insert(id, (message, exact.own_blob_ref().unwrap()));
        snapshot
            .conversations
            .insert(knowledge.conv_id, Conversation::new(knowledge, None));
        snapshot
            .batch
            .processing
            .insert(id, (exact.boxed, WallTime(Duration::from_secs(RECEIVED))));
    }
    snapshot.batch.remaining = Some(expected.keys().copied().collect());
    let mut node =
        Node::open_with_wall_clock(options(path.clone(), true), 0, clock.clone()).unwrap();
    let completion = node
        .execute_fixture_operation(
            snapshot.transaction,
            PersistOperation::Replace {
                state: snapshot.encode(LIMIT).unwrap(),
            },
            0,
        )
        .unwrap();
    assert!(node.accept_fixture_receipt(&completion));
    drop(node);

    let mut node = Node::open_with_wall_clock(options(path, false), 0, clock).unwrap();
    node.start().await.unwrap();
    (root, node, expected)
}

#[tokio::test(flavor = "current_thread")]
async fn r1_fifo_returns_durable_head_before_unrelated_scanner() {
    let (_root, mut node, mut expected) = two_scanner_payloads().await;
    // Prepare through normal deadline/effects ownership, without public polling
    // away the first Message. Drain the earlier probe signals and stop at the
    // first matched terminal receipt.
    let mut arrivals = BTreeSet::new();
    let first = (0..3)
        .find_map(|_| {
            let (token, _) = due_scanner(&node);
            node.deadlines.cancel(token);
            let effects = node.step(Input::Deadline(token)).unwrap();
            if let [Effect::Persist(persist)] = effects.effects.as_slice() {
                let before = recovered(&node).0;
                let queued = node.events.len();
                node.input_fixture(Input::Durable(TransactionId(persist.transaction.0 + 1)))
                    .unwrap();
                assert!(recovered(&node).0 == before);
                assert_eq!(node.events.len(), queued, "wrong receipt emitted output");
            }
            node.drive_fixture(effects).unwrap();
            while let Some(output) = node.events.front() {
                if let Output::Event(OwnedEvent {
                    event: message @ NodeEvent::Message { .. },
                    ..
                }) = output
                {
                    return Some(message.clone());
                }
                if let Output::Event(OwnedEvent {
                    event: NodeEvent::PieceArrived { blob_ref, .. },
                    ..
                }) = output
                {
                    assert!(arrivals.insert(*blob_ref));
                }
                node.events.pop_front();
            }
            None
        })
        .expect("first exact Message became durable");
    assert_eq!(
        arrivals,
        expected.values().map(|(_, blob_ref)| *blob_ref).collect()
    );
    let (before, checkpoint) = recovered(&node);
    let remaining = checkpoint.batch.remaining.unwrap();
    assert_eq!(remaining.len(), 1);
    let pending = *remaining.iter().next().unwrap();
    let completed = *expected.keys().find(|&id| *id != pending).unwrap();
    let (completed_message, completed_ref) = expected.remove(&completed).unwrap();
    assert_eq!(first, completed_message);
    let (scanner, at) = due_scanner(&node);
    let status_a = node.command(Command::Status).unwrap();
    let status_b = node.command(Command::Status).unwrap();
    assert_eq!(node.events.len(), 4);

    let output = event(node.poll_output(Duration::ZERO).await.unwrap());
    assert_eq!((output.command, output.event), (None, first));
    let on_return = recovered(&node).0;
    eprintln!(
        "first Message, transaction {:?} -> {:?}; scanner {scanner:?} still armed: {}",
        before.transaction_high_water,
        on_return.transaction_high_water,
        node.deadlines.entries.contains_key(&scanner)
    );
    assert_eq!(
        on_return.transaction_high_water, before.transaction_high_water,
        "first FIFO return committed an unrelated scanner"
    );
    assert!(on_return == before);
    assert_eq!(node.deadlines.entries.get(&scanner), Some(&at));

    let second_poll = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
    assert_eq!(
        (second_poll.command, second_poll.event),
        (
            None,
            NodeEvent::PayloadComplete {
                blob_ref: completed_ref
            }
        )
    );
    assert!(!node.deadlines.entries.contains_key(&scanner));
    // Service debt handed its exact due owner to the worker. The older
    // FIFO event, not that submission's receipt, owns the poll return.
    node.wait_fixture().unwrap();
    let (after, checkpoint) = recovered(&node);
    assert!(after.transaction_high_water > before.transaction_high_water);
    assert_eq!(checkpoint.batch.remaining, Some(Default::default()));
    assert!(!checkpoint.batch.marker_durable);
    assert!(!node.deadlines.entries.contains_key(&scanner));
    let marker = due_scanner(&node);
    eprintln!(
        "owed service returned the first payload completion; second Message checkpoint {:?}; marker still armed {marker:?}",
        after.transaction_high_water
    );

    assert_eq!(
        event(node.poll_output(Duration::ZERO).await.unwrap()).command,
        Some(status_a)
    );
    assert!(recovered(&node).0 == after);
    assert_eq!(due_scanner(&node), marker);
    let output = event(node.poll_output(Duration::ZERO).await.unwrap());
    assert_eq!(output.command, Some(status_b));
    node.wait_fixture().unwrap();
    assert!(recovered(&node).1.batch.marker_durable);
    let output = event(node.poll_output(Duration::ZERO).await.unwrap());
    let (message, blob_ref) = expected.remove(&pending).unwrap();
    assert_eq!((output.command, output.event), (None, message));
    let completion = event(node.poll_output(Duration::ZERO).await.unwrap());
    assert_eq!(
        (completion.command, completion.event),
        (None, NodeEvent::PayloadComplete { blob_ref })
    );
    assert!(node.poll_output(Duration::ZERO).await.unwrap().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn r3_store_worker_dequeues_durable_message_before_later_image_sync() {
    let (_root, mut node, expected) = two_scanner_messages().await;
    let mut first = None;
    for _ in 0..3 {
        let (token, _) = due_scanner(&node);
        node.deadlines.cancel(token);
        node.input_fixture(Input::Deadline(token)).unwrap();
        if let Some(Output::Event(OwnedEvent { event, .. })) = node.events.iter().find(|output| {
            matches!(
                output,
                Output::Event(OwnedEvent {
                    event: NodeEvent::Message { .. },
                    ..
                })
            )
        }) {
            first = Some(event.clone());
            break;
        }
    }
    let first = first.expect("the first exact PROCESS Message is durable");
    let pending = *recovered(&node)
        .1
        .batch
        .remaining
        .unwrap()
        .iter()
        .next()
        .unwrap();
    assert_ne!(first, expected[&pending]);
    // The preceding signals are generated by real PROCESS receipts. Dequeue
    // them, but retain the already-durable Message and exercise service debt.
    while !matches!(node.events.front(), Some(Output::Event(OwnedEvent { event, .. })) if *event == first)
    {
        node.events.pop_front().expect("first Message is queued");
    }
    node.service_turn_owed = true;

    let mut held = super::store_worker::HeldImage::on(&node);
    let (later, _) = due_scanner(&node);
    node.deadlines.cancel(later);
    node.input(Input::Deadline(later)).unwrap();
    (&mut held.entered).await.unwrap();
    let dequeued = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
    assert_eq!(dequeued.event, first);
    let second_escaped = node.events.iter().any(|output| {
        matches!(output, Output::Event(OwnedEvent { event, .. }) if *event == expected[&pending])
    });
    held.observed.send(()).unwrap_or(());
    assert!(
        held.join(),
        "earlier durable Message was not dequeued until the later image sync was released"
    );
    assert!(
        !second_escaped,
        "later Message escaped before its own receipt"
    );
}
