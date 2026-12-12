use super::*;
use crate::parts::{MessageKey, part_round};
use crate::udp::Datagram;
use airgraph_core::{census::make_heartbeat, tenant::Shelf};
use airgraph_crypto::digest::{LocalHashPurpose, hash_canonical, hash_local};
use airgraph_wire::{
    mover_frame::{FrameKind, MessageOpen, SelectiveAck, decode_frame},
    recognition::{Recognition, fingerprint_from_digest, set_fingerprint_preimage},
    schema::{Response, Verb},
    v0::{MOVER_RETRIES, MOVER_WINDOW},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    Readable,
    QueuedOutputAndBurst,
    Reclaimed,
}

async fn turn(node: &mut Node, wait: Duration) -> Vec<Output> {
    let first = node.poll_output(wait).await.unwrap();
    // Capture observations from this turn without running another driver turn.
    first.into_iter().chain(node.events.drain(..)).collect()
}

fn facts(output: &[Output]) -> impl Iterator<Item = RequestObservation> {
    output.iter().filter_map(|output| match output {
        Output::Observation(Trace::Request(fact)) => Some(*fact),
        _ => None,
    })
}

fn matches_transfer(fact: RequestObservation, key: MessageKey) -> bool {
    fact.token == Some(key.token)
        && fact.session == Some(key.session)
        && fact.reply == Some(key.reply)
        && fact.round == Some(key.round)
}

async fn ordinary_request_at_expiry(case: Case) {
    let root = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let seed_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let reader_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (seed_pointer, reader_pointer) = (
        seed_socket.local_addr().unwrap(),
        reader_socket.local_addr().unwrap(),
    );
    drop((seed_socket, reader_socket));
    let mut seed = network_node(
        root.path().join("seed"),
        RingConfig {
            key: ring,
            pointer: seed_pointer,
            seeds: vec![],
        },
    );
    let mut reader = network_node(
        root.path().join("reader"),
        RingConfig {
            key: ring,
            pointer: reader_pointer,
            seeds: vec![seed_pointer],
        },
    );
    seed.enable_observations();
    reader.enable_observations();
    seed.start().await.unwrap();
    reader.start().await.unwrap();
    make_join_due(&mut reader, ring);

    let wait = Duration::from_millis(5);
    let open = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let output = turn(&mut seed, wait).await;
            if let Some(open) = facts(&output).find(|fact| {
                fact.stage == "open_admitted"
                    && fact.pointer == reader_pointer
                    && fact.reply == Some(false)
            }) {
                break open;
            }
            turn(&mut reader, wait).await;
        }
    })
    .await
    .expect("ordinary two-node session did not admit the request");
    let key = MessageKey {
        session: open.session.unwrap(),
        token: open.token.unwrap(),
        reply: false,
        round: open.round.unwrap(),
    };
    let deadline = seed.movers[&ring].assembly_deadline_for_test(&key).unwrap();

    // In the negative control, expire before the sender even sees admission.
    if case == Case::Reclaimed {
        advance_to(&mut seed, deadline);
        turn(&mut seed, Duration::ZERO).await;
        assert_eq!(seed.movers[&ring].assembly_deadline_for_test(&key), None);
        assert_eq!(seed.movers[&ring].reassembly_bytes(), 0);
    }

    // Do not poll the receiver while the sender puts the exact admitted part
    // onto its socket. The peek is non-consuming and uses the real socket.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let output = turn(&mut reader, wait).await;
            if facts(&output).any(|fact| {
                fact.stage == "udp_sent"
                    && fact.reason == "first_part"
                    && fact.pointer == seed_pointer
                    && matches_transfer(fact, key)
            }) {
                break;
            }
        }
    })
    .await
    .expect("sender did not send the exact admitted request part");
    let received_count =
        |output: &[Output]| {
            output.iter().filter(|output| matches!(output,
            Output::Observation(Trace::UdpReceived { token, .. }) if token.id.0 == key.token
        )).count()
        };
    if case == Case::Reclaimed {
        // The sender may also have retried RequestOpen before receiving the
        // old admission. Neither it nor the part may recreate the reservation.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let output = turn(&mut seed, wait).await;
                assert_eq!(received_count(&output), 0);
                assert_eq!(seed.movers[&ring].reassembly_bytes(), 0);
                assert_eq!(seed.movers[&ring].assembly_deadline_for_test(&key), None);
                if facts(&output).any(|fact| {
                    fact.stage == "inbound_rejected"
                        && fact.reason == "unvalidated"
                        && matches_transfer(fact, key)
                }) {
                    break;
                }
            }
        })
        .await
        .expect("receiver did not reject the exact part sent after the expiry pass");
        eprintln!("{case:?}: late request rejected; no reservation or delivery");
        return;
    }
    let (bytes, from) = tokio::time::timeout(
        Duration::from_secs(5),
        seed.movers[&ring].peek_datagram_for_test(),
    )
    .await
    .unwrap();
    let readable = seed.clock.monotonic().0;
    let frame = decode_frame(&bytes).unwrap();
    assert_eq!((from, frame.kind), (reader_pointer, FrameKind::RequestPart));
    assert_eq!(
        (frame.session, frame.token, part_round(&frame).unwrap()),
        (key.session, key.token, key.round)
    );
    assert_eq!((frame.part_index, frame.part_count), (0, 1));
    eprintln!(
        "{case:?}: request sequence {} read-ready at {readable:?}; deadline {deadline:?}",
        frame.sequence
    );
    assert!(readable < deadline, "no pre-deadline readiness witness");
    assert_eq!(
        seed.movers[&ring].assembly_deadline_for_test(&key),
        Some(deadline)
    );
    advance_to(&mut seed, deadline);

    let mut queued_status = None;
    if case == Case::QueuedOutputAndBurst {
        // A normal retransmission joins the first readable datagram before
        // the receiver runs. Retain an earlier, real observation in its lane.
        let now = reader.clock.monotonic().0;
        let retry = reader.movers[&ring].next_deadline(now).unwrap();
        advance_to(&mut reader, retry);
        let output = turn(&mut reader, wait).await;
        assert!(facts(&output).any(|fact| fact.stage == "udp_sent"
            && fact.reason == "first_part"
            && matches_transfer(fact, key)));
        seed.events.push_back(request_fact(open));
        queued_status = Some(seed.command(Command::Status).unwrap());
        let first = seed.poll_output(Duration::ZERO).await.unwrap();
        assert!(matches!(first, Some(Output::Observation(Trace::Request(fact))) if fact == open));
        assert_eq!(
            seed.movers[&ring].assembly_deadline_for_test(&key),
            Some(deadline)
        );
    }

    eprintln!(
        "{case:?}: resuming receiver at {:?}",
        seed.clock.monotonic().0
    );
    let output = turn(&mut seed, Duration::ZERO).await;
    if let Some(status) = queued_status {
        assert!(
            matches!(output.first(), Some(Output::Event(OwnedEvent { command: Some(id), .. })) if *id == status)
        );
        assert!(
            seed.movers[&ring].try_datagram().unwrap().is_none(),
            "owed turn left queued UDP unread"
        );
    }
    let reply_key = MessageKey { reply: true, ..key };
    let mut nodes = usize::from(facts(&output).any(|fact| {
        fact.stage == "udp_sent" && fact.reason == "open" && matches_transfer(fact, reply_key)
    }));
    let mut requests = received_count(&output);
    let mut replies = 0;
    let joined = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let output = turn(&mut seed, wait).await;
            requests += received_count(&output);
            nodes += usize::from(facts(&output).any(|fact| {
                fact.stage == "udp_sent"
                    && fact.reason == "open"
                    && matches_transfer(fact, reply_key)
            }));
            let output = turn(&mut reader, wait).await;
            replies += received_count(&output);
            if let Some(peer) = output.into_iter().find_map(|output| match output {
                Output::Event(OwnedEvent {
                    event: NodeEvent::RemoteJoined { peer, .. },
                    ..
                }) => Some(peer),
                _ => None,
            }) {
                break peer;
            }
        }
    })
    .await;
    assert_eq!(
        (requests, replies),
        (1, 1),
        "readable FIND_NODE did not cause exactly one semantic NODES delivery (reply opens {nodes})"
    );
    assert!(nodes > 0, "no NODES open for the exact session/token/round");
    let peer = joined.expect("NODES did not cause RemoteJoined");
    assert_eq!(peer.pointer, seed_pointer);
    assert_ne!(peer.id, [0; 32]);
    eprintln!("{case:?}: one exact request and one semantic reply delivered; RemoteJoined");
}

fn advance_to(node: &mut Node, at: Duration) {
    // Move only this node's elapsed clock, keeping the real UDP queues and
    // the sender's independent request/retry clock intact.
    node.clock.origin -= at.saturating_sub(node.clock.monotonic().0);
    assert!(node.clock.monotonic().0 >= at);
}

#[tokio::test(flavor = "current_thread")]
async fn receives_readable_part_before_expiry() {
    ordinary_request_at_expiry(Case::Readable).await;
}

#[tokio::test(flavor = "current_thread")]
async fn drains_burst_at_zero_wait_with_queued_output() {
    ordinary_request_at_expiry(Case::QueuedOutputAndBurst).await;
}

#[tokio::test(flavor = "current_thread")]
async fn expiry_pass_is_final_before_part_arrives() {
    ordinary_request_at_expiry(Case::Reclaimed).await;
}

fn envelope(metadata: NetworkMetadata, bytes: &[u8]) -> NetworkEnvelope {
    NetworkEnvelope {
        metadata,
        body: BoundedBytes::new(bytes.to_vec(), ByteLimit(bytes.len())).unwrap(),
    }
}

async fn send(mover: &UdpMover, packets: &[Datagram]) {
    mover
        .dispatch_poll(packets, |result| {
            assert!(matches!(result, DatagramSent::Sent(_)))
        })
        .await
        .unwrap();
}

async fn receive(mover: &mut UdpMover, clock: ClockSample) -> MoverOutput {
    let (bytes, from) = mover.receive_datagram().await.unwrap();
    mover
        .ingest(&bytes, from, clock.wall.0.as_secs(), clock.monotonic.0)
        .unwrap()
}

async fn open_get(
    holder: &mut UdpMover,
    ask: NetworkMetadata,
    body: &[u8],
    clock: ClockSample,
) -> (UdpMover, NetworkMetadata) {
    let now = clock.monotonic.0;
    let mut reader = UdpMover::offline(ask.origin.pointer).unwrap();
    assert_eq!(reader.start().unwrap(), ask.origin.pointer);
    reader.activate(ask.request.context, ask.origin.id).unwrap();
    reader.queue(envelope(ask, body), now).unwrap();
    let output = reader.tick(now).unwrap();
    send(&reader, &output.datagrams).await; // Hello
    // Real Challenge / Confirm / Ready, followed by OPEN / Admitted.
    for _ in 0..3 {
        let output = receive(holder, clock).await;
        send(holder, &output.datagrams).await;
        let output = receive(&mut reader, clock).await;
        send(&reader, &output.datagrams).await;
    }
    let output = receive(holder, clock).await; // GET part
    let received = output
        .events
        .into_iter()
        .find_map(|event| match event {
            MoverEvent::Network(received) => Some(received),
            _ => None,
        })
        .unwrap();
    assert_eq!(received.body.as_slice(), body);
    assert_eq!(received.metadata.request, ask.request);
    send(holder, &output.datagrams).await;
    let receipt = holder.finish_request(received.metadata, true, now).unwrap();
    send(holder, &receipt.datagrams).await;
    receive(&mut reader, clock).await; // part ACK
    let receipt = receive(&mut reader, clock).await;
    assert!(
        matches!(receipt.events.as_slice(), [MoverEvent::Completion(done)]
        if done.metadata == ask && done.outcome == NetworkOutcome::FinalDelivered)
    );
    (reader, received.metadata)
}

struct HeartbeatEntropy(u8);

impl Entropy for HeartbeatEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        self.0 = self.0.checked_add(1).unwrap();
        bytes.fill(self.0);
        Ok(())
    }
}

async fn readable_reply_ack(deliver_before_turn: bool) {
    let root = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let sockets =
        std::array::from_fn::<_, 3, _>(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
    let [pointer, reader_a, reader_b] = sockets
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    drop(sockets);
    let mut holder = network_node(
        root.path().join("holder"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![],
        },
    );
    holder.start().await.unwrap();
    make_join_due(&mut holder, ring);
    turn(&mut holder, Duration::ZERO).await;
    assert!(holder.network_permitted());
    holder.enable_observations();
    let ctx = holder.core.context_for(ring).unwrap();
    let recipient = holder.core.peer_for(ring).unwrap();
    let ask = |serial, pointer| NetworkMetadata {
        request: RequestToken {
            context: ctx,
            id: RequestId([serial; 32]),
        },
        origin: Peer {
            id: [serial; 32],
            pointer,
        },
        recipient,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    };
    let primary = ask(3, reader_a);
    let other = ask(4, reader_b);
    let shelf = Shelf::cut(0, [0; 32]).unwrap().placement();
    let get = Verb::Get {
        shelf,
        recognition: Recognition::Fingerprint([1; 16]),
    }
    .encode()
    .unwrap();
    let heartbeat = make_heartbeat(0, 1, &mut HeartbeatEntropy(0)).unwrap();
    let snapshot = fingerprint_from_digest(
        hash_canonical(&set_fingerprint_preimage([heartbeat.id()])).unwrap(),
    );
    let body = Response::Data(Verb::Data {
        shelf,
        snapshot,
        boxes: vec![heartbeat.bytes().to_vec()],
    })
    .encode()
    .unwrap();

    let mut clock = holder.clock.sample().unwrap();
    let mover = holder.movers.get_mut(&ring).unwrap();
    let (mut reader, reply) = open_get(mover, primary, &get, clock).await;
    let (mut neighbor, other_reply) = open_get(mover, other, &get, clock).await;
    mover
        .queue(envelope(reply, &body), clock.monotonic.0)
        .unwrap();
    let output = mover.tick(clock.monotonic.0).unwrap();
    let [open] = output.datagrams.as_slice() else {
        panic!("expected the primary reply OPEN")
    };
    let open = decode_frame(&open.bytes).unwrap();
    assert_eq!(open.kind, FrameKind::ReplyOpen);
    let key = MessageKey {
        session: open.session,
        token: primary.request.id.0,
        round: MessageOpen::decode(&open.payload).unwrap().round,
        reply: true,
    };
    assert_eq!(open.token, key.token);
    send(mover, &output.datagrams).await;
    let admission = receive(&mut reader, clock).await;
    send(&reader, &admission.datagrams).await;
    let parts = receive(mover, clock).await;
    let count = parts.datagrams.len();
    assert!((2..=MOVER_WINDOW).contains(&count));
    send(mover, &parts.datagrams).await;
    // Apply every prefix ACK, but stop polling the reader with the last part
    // still in its socket. The stock sender retries only that last part.
    for _ in 1..count {
        let ack = receive(&mut reader, clock).await;
        assert!(ack.events.is_empty());
        send(&reader, &ack.datagrams).await;
        let output = receive(mover, clock).await;
        assert!(output.datagrams.is_empty());
    }
    for _ in 0..MOVER_RETRIES {
        clock.monotonic.0 = mover.next_deadline(clock.monotonic.0).unwrap();
        let retry = mover.tick(clock.monotonic.0).unwrap();
        let [packet] = retry.datagrams.as_slice() else {
            panic!("expected one due reply part")
        };
        let frame = decode_frame(&packet.bytes).unwrap();
        assert_eq!(
            (
                frame.kind,
                frame.session,
                frame.token,
                part_round(&frame).unwrap()
            ),
            (FrameKind::ReplyPart, key.session, key.token, key.round)
        );
        assert_eq!(
            (
                usize::from(frame.part_index) + 1,
                usize::from(frame.part_count)
            ),
            (count, count)
        );
        send(mover, &retry.datagrams).await;
    }
    let cutoff = mover.next_deadline(clock.monotonic.0).unwrap();
    assert!(cutoff > clock.monotonic.0);
    mover
        .queue(envelope(other_reply, &body), clock.monotonic.0)
        .unwrap();
    let output = mover.tick(clock.monotonic.0).unwrap();
    assert_eq!(output.datagrams.len(), 1);
    send(mover, &output.datagrams).await;
    let admission = receive(&mut neighbor, clock).await;
    let [packet] = admission.datagrams.as_slice() else {
        panic!("expected an unrelated admission")
    };
    let earlier = decode_frame(&packet.bytes).unwrap();
    assert_eq!(
        (earlier.kind, earlier.token),
        (FrameKind::MessageAdmitted, other.request.id.0)
    );
    assert_ne!(earlier.session, key.session);
    send(&neighbor, &admission.datagrams).await;

    async fn finish_reply(
        reader: &mut UdpMover,
        clock: ClockSample,
        body: &[u8],
        ask: NetworkMetadata,
    ) -> Vec<Datagram> {
        let output = receive(reader, clock).await;
        let [MoverEvent::Network(received)] = output.events.as_slice() else {
            panic!("expected one DATA consumer input")
        };
        assert_eq!(received.body.as_slice(), body);
        let metadata = received.metadata;
        assert_eq!(
            metadata,
            NetworkMetadata {
                origin: ask.recipient,
                recipient: ask.origin,
                origin_validation: OriginValidation::ReturnRoutable,
                reverse_path: Some(metadata.reverse_path.unwrap()),
                ..ask
            }
        );
        let done = reader
            .finish_request(metadata, true, clock.monotonic.0)
            .unwrap();
        assert!(done.events.is_empty() && done.datagrams.is_empty());
        output.datagrams
    }

    let final_ack = if deliver_before_turn {
        let ack = finish_reply(&mut reader, clock, &body, primary).await;
        let [packet] = ack.as_slice() else {
            panic!("expected exact final ACK")
        };
        let frame = decode_frame(&packet.bytes).unwrap();
        assert_eq!(
            (frame.kind, frame.session, frame.token),
            (FrameKind::SelectiveAck, key.session, key.token)
        );
        assert_eq!(
            &frame.payload[..9],
            &[&[1u8][..], &key.round.to_be_bytes()].concat()
        );
        let covered = SelectiveAck::decode(&frame.payload[9..]).unwrap();
        assert!((0..count as u16).all(|index| covered.acknowledges(index)));
        send(&reader, &ack).await;
        Some((packet.bytes.clone(), frame.sequence))
    } else {
        None
    };

    // Take the real ready head as the driver normally does on a socket wake.
    // A non-consuming peek then proves the later ACK was queued before the
    // first frame was applied. No frame is reinserted or delivered twice.
    let awakened = holder.ready_datagram().unwrap();
    assert!(
        matches!(&awakened, (r, Ok(DatagramRead::Received(bytes, from))) if *r == ring && *from == reader_b && bytes == &packet.bytes)
    );
    if let Some((bytes, sequence)) = final_ack {
        assert_eq!(
            holder.movers[&ring].peek_datagram_for_test().await,
            (bytes, reader_a)
        );
        eprintln!(
            "queued before service: admission sequence {}, final ACK sequence {sequence}, {key:?}, cutoff {cutoff:?}",
            earlier.sequence
        );
    } else {
        assert!(holder.ready_datagram().is_none());
    }
    eprintln!(
        "expected DATA hash {:02x?}, {count} parts, token {:?}",
        hash_local(LocalHashPurpose::TransferBody, &body),
        primary.request
    );
    holder.events.clear();
    advance_to(&mut holder, cutoff);
    holder.service_turn(Some(awakened)).await.unwrap();
    let output: Vec<_> = holder.events.drain(..).collect();
    let exact: Vec<_> = facts(&output)
        .filter(|fact| matches_transfer(*fact, key))
        .collect();
    let retired: Vec<_> = exact
        .iter()
        .filter(|fact| fact.stage == "mover_retired")
        .map(|fact| fact.reason)
        .collect();
    eprintln!("primary reply retirement {retired:?}, exact observations {exact:?}");
    assert_eq!(
        retired,
        [if deliver_before_turn {
            "reply_parts_acked"
        } else {
            "part_retries"
        }],
        "the queued final ACK must win over unrelated send maintenance"
    );
    assert!(
        !exact
            .iter()
            .any(|fact| matches!(fact.stage, "inbound_rejected" | "udp_sent"))
    );
    assert!(
        facts(&output).any(|fact| fact.token == Some(other.request.id.0)
            && fact.stage == "udp_sent"
            && fact.reason == "first_part")
    );
    assert!(holder.ready_datagram().is_none());
    assert_eq!(holder.movers[&ring].outbound_transfers(), 1);

    if !deliver_before_turn {
        let ack = finish_reply(&mut reader, clock, &body, primary).await;
        send(&reader, &ack).await;
    }
    for _ in 0..MOVER_RETRIES {
        let duplicate = receive(&mut reader, clock).await;
        assert!(
            duplicate.events.is_empty(),
            "reply reached the consumer more than once"
        );
        send(&reader, &duplicate.datagrams).await;
    }
    let output = turn(&mut holder, Duration::ZERO).await;
    assert!(
        !facts(&output).any(|fact| matches_transfer(fact, key) && fact.stage == "mover_retired")
    );
    assert_eq!(holder.movers[&ring].outbound_transfers(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn r1_readable_ack_order_applies_ack_before_retry_retirement() {
    tokio::time::timeout(Duration::from_secs(10), readable_reply_ack(true))
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn r1_readable_ack_order_missing_ack_still_exhausts() {
    tokio::time::timeout(Duration::from_secs(10), readable_reply_ack(false))
        .await
        .unwrap();
}
