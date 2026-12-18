use super::*;
use airgraph_wire::recognition::{Bloom, Recognition};

const FIRST: Duration = Duration::from_secs(1);
const NEXT: Duration = Duration::from_secs(2);
const SALT: [u8; 16] = [8; 16];

fn mover(context: GenerationContext, id: u8) -> (UdpMover, Peer) {
    let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = Peer {
        id: [id; 32],
        pointer: mover.start().unwrap(),
    };
    mover.activate(context, peer.id).unwrap();
    (mover, peer)
}

fn envelope(metadata: NetworkMetadata, body: Vec<u8>) -> NetworkEnvelope {
    NetworkEnvelope {
        metadata,
        body: BoundedBytes::new(body, ByteLimit(REASSEMBLY_BYTES)).unwrap(),
    }
}

// Feed only mover-produced datagrams through ordinary authentication and
// reassembly. No socket scheduling, injected validation, or tracing.
fn receive(mover: &mut UdpMover, from: Peer, packet: Datagram, now: Duration) -> MoverOutput {
    assert_eq!(mover.local_addr(), Some(packet.to));
    mover.ingest(&packet.bytes, from.pointer, 300, now).unwrap()
}

fn only_packet(packets: Vec<Datagram>, kind: FrameKind) -> Datagram {
    let [packet]: [Datagram; 1] = packets.try_into().unwrap();
    assert_eq!(decode_frame(&packet.bytes).unwrap().kind, kind);
    packet
}

#[tokio::test(flavor = "current_thread")]
async fn dispatch_does_not_walk_ingress_history() {
    let context = GenerationContext {
        ring: RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        },
        generation: Generation(1),
    };
    let (mut sender, origin) = mover(context, 1);
    let (mut receiver, recipient) = mover(context, 2);
    let mut inspections = Vec::new();
    for i in 0u16..=128 {
        let mut id = [0; 32];
        id[..2].copy_from_slice(&i.to_be_bytes());
        let ask = NetworkMetadata {
            request: RequestToken {
                context,
                id: RequestId(id),
            },
            origin,
            recipient,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        };
        sender
            .queue(envelope(ask, Verb::Ping.encode().unwrap()), FIRST)
            .unwrap();
        let mut output = sender.tick(FIRST).unwrap();
        if i == 0 {
            for (sent, received) in [
                (FrameKind::Hello, FrameKind::Challenge),
                (FrameKind::Confirm, FrameKind::Ready),
            ] {
                output = receive(
                    &mut receiver,
                    origin,
                    only_packet(output.datagrams, sent),
                    FIRST,
                );
                output = receive(
                    &mut sender,
                    recipient,
                    only_packet(output.datagrams, received),
                    FIRST,
                );
            }
        }
        let open = only_packet(output.datagrams, FrameKind::RequestOpen);
        let admitted = receive(&mut receiver, origin, open, FIRST);
        let ack = only_packet(admitted.datagrams, FrameKind::MessageAdmitted);
        let parts = receive(&mut sender, recipient, ack, FIRST);
        let part = only_packet(parts.datagrams, FrameKind::RequestPart);
        let delivered = receive(&mut receiver, origin, part, FIRST);
        let [MoverEvent::Network(request)] = delivered.events.as_slice() else {
            panic!(
                "expected exactly one ordinary PING, got {:?}",
                delivered.events
            );
        };
        assert_eq!(request.metadata.request, ask.request);
        assert_eq!(decode_verb(request.body.as_slice()).unwrap(), Verb::Ping);
        assert_eq!(receiver.reassembly_bytes(), 0);
        assert_eq!(receiver.incoming.iter().count(), usize::from(i) + 1);
        assert!(
            receiver
                .incoming
                .iter()
                .filter(|(_, other)| other.metadata != request.metadata)
                .all(|(_, other)| other.body_delivered && other.accepted == Some(true))
        );
        receiver.dispatch_inspections.set(0);
        assert!(!receiver.closed_result_dispatch(request.metadata));
        if [0, 16, 128].contains(&i) {
            inspections.push(receiver.dispatch_inspections.get());
        }
        let ack = only_packet(delivered.datagrams, FrameKind::SelectiveAck);
        receive(&mut sender, recipient, ack, FIRST);
        let completed = receiver
            .finish_request(request.metadata, true, FIRST)
            .unwrap();
        let receipt = only_packet(completed.datagrams, FrameKind::FinalDelivered);
        let completed = receive(&mut sender, recipient, receipt, FIRST);
        assert!(
            matches!(completed.events.as_slice(), [MoverEvent::Completion(result)]
            if result.metadata == ask && result.outcome == NetworkOutcome::FinalDelivered)
        );
    }
    eprintln!(
        "ordinary dispatch record inspections at 0/16/128 retained requests: {inspections:?}"
    );
    assert_eq!(inspections, [1, 1, 1]);
}

struct AtCapacity {
    reader: UdpMover,
    holder: UdpMover,
    ask: NetworkMetadata,
    predecessor: MessageKey,
    next: Verb,
    receipt: Datagram,
    reply_part: Datagram,
}

fn admitted_reply_at_capacity() -> AtCapacity {
    let context = GenerationContext {
        ring: RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        },
        generation: Generation(1),
    };
    let (mut reader, rp) = mover(context, 1);
    let (mut holder, hp) = mover(context, 2);
    let ask = NetworkMetadata {
        request: RequestToken {
            context,
            id: RequestId([1; 32]),
        },
        origin: rp,
        recipient: hp,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    };
    let shelf = Placement::new([0; 32], 4).unwrap();
    let fingerprint = [1; 16];
    let get = Verb::Get {
        shelf,
        recognition: Recognition::Fingerprint(fingerprint),
    };
    reader
        .queue(envelope(ask, get.encode().unwrap()), FIRST)
        .unwrap();
    let mut output = reader.tick(FIRST).unwrap();
    for kind in [FrameKind::Hello, FrameKind::Confirm] {
        output = receive(&mut holder, rp, only_packet(output.datagrams, kind), FIRST);
        let kind = if kind == FrameKind::Hello {
            FrameKind::Challenge
        } else {
            FrameKind::Ready
        };
        output = receive(&mut reader, hp, only_packet(output.datagrams, kind), FIRST);
    }
    let open = only_packet(output.datagrams, FrameKind::RequestOpen);
    let frame = decode_frame(&open.bytes).unwrap();
    let predecessor = MessageKey {
        session: frame.session,
        token: ask.request.id.0,
        reply: false,
        round: MessageOpen::decode(&frame.payload).unwrap().round,
    };
    let admitted = receive(&mut holder, rp, open, FIRST);
    let parts = receive(
        &mut reader,
        hp,
        only_packet(admitted.datagrams, FrameKind::MessageAdmitted),
        FIRST,
    );
    let got = receive(
        &mut holder,
        rp,
        only_packet(parts.datagrams, FrameKind::RequestPart),
        FIRST,
    );
    let [MoverEvent::Network(request)] = got.events.as_slice() else {
        panic!("expected exactly one ordinary GET, got {:?}", got.events);
    };
    assert_eq!(decode_verb(request.body.as_slice()).unwrap(), get);
    assert_eq!(
        request.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    let acked = receive(
        &mut reader,
        hp,
        only_packet(got.datagrams, FrameKind::SelectiveAck),
        FIRST,
    );
    assert!(acked.events.is_empty() && acked.datagrams.is_empty());
    assert!(
        reader.outgoing[&predecessor]
            .send
            .as_ref()
            .unwrap()
            .window
            .complete()
    );
    let accepted = holder
        .finish_request(request.metadata, true, FIRST)
        .unwrap();
    let receipt = only_packet(accepted.datagrams, FrameKind::FinalDelivered);
    holder
        .queue(
            envelope(
                request.metadata,
                Response::RecognitionChallenge { salt: SALT }
                    .encode()
                    .unwrap(),
            ),
            FIRST,
        )
        .unwrap();
    let reply = holder.tick(FIRST).unwrap();
    let admitted = receive(
        &mut reader,
        hp,
        only_packet(reply.datagrams, FrameKind::ReplyOpen),
        FIRST,
    );
    assert!(
        matches!(admitted.events.as_slice(), [MoverEvent::ValidatedSession {
        context: owner, peer, session: Some(session),
    }] if *owner == context && *peer == hp && *session == predecessor.session)
    );
    let parts = receive(
        &mut holder,
        rp,
        only_packet(admitted.datagrams, FrameKind::MessageAdmitted),
        FIRST,
    );
    let reply_part = only_packet(parts.datagrams, FrameKind::ReplyPart);
    for slot in 1..MAX_SESSION_MESSAGES {
        let unrelated = NetworkMetadata {
            request: RequestToken {
                id: RequestId([u8::try_from(slot + 1).unwrap(); 32]),
                ..ask.request
            },
            ..ask
        };
        reader
            .queue(envelope(unrelated, Verb::Ping.encode().unwrap()), FIRST)
            .unwrap();
    }
    assert_eq!(reader.outbound_transfers(), MAX_SESSION_MESSAGES);
    AtCapacity {
        reader,
        holder,
        ask,
        predecessor,
        next: Verb::Get {
            shelf,
            recognition: Recognition::Bloom {
                fingerprint,
                bloom: Box::new(Bloom::empty(SALT, MIN_BLOOM_BITS).unwrap()),
            },
        },
        receipt,
        reply_part,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn r1_reader_continuation_slot_reply_open_and_request_ack_do_not_free_capacity() {
    let AtCapacity {
        mut reader,
        ask,
        predecessor,
        next,
        ..
    } = admitted_reply_at_capacity();
    assert!(reader.reassembly_bytes() > 0);
    let admission = reader
        .queue_effect(
            envelope(ask, next.encode().unwrap()),
            FIRST,
            Producer::MoverApi,
        )
        .unwrap();
    assert!(matches!(admission, QueueAdmission::Queued));
    assert_eq!(reader.outbound_transfers(), MAX_SESSION_MESSAGES + 1);
    assert_eq!(reader.outgoing_active, 1);
    reader.tick(FIRST).unwrap();
    assert_eq!(reader.outgoing_active, MAX_SESSION_MESSAGES);
    let successor = MessageKey {
        round: predecessor.round + 1,
        ..predecessor
    };
    assert!(!reader.outgoing.contains_key(&successor));
    assert!(
        reader
            .queued
            .iter()
            .any(|queued| queued.metadata.request == ask.request)
    );
    assert!(reader.outgoing[&predecessor].send.is_some());
    assert_eq!(reader.outgoing[&predecessor].outcome, None);
}

#[tokio::test(flavor = "current_thread")]
async fn r1_reader_continuation_slot_completed_reply_releases_only_its_send() {
    let AtCapacity {
        mut reader,
        mut holder,
        ask,
        predecessor,
        next,
        receipt,
        reply_part,
    } = admitted_reply_at_capacity();
    let waiting: Vec<_> = reader.queued.iter().map(|q| q.metadata.request).collect();
    let got = receive(&mut reader, ask.recipient, reply_part, NEXT);
    let [MoverEvent::Network(reply)] = got.events.as_slice() else {
        panic!("expected only the semantic reply, got {:?}", got.events);
    };
    assert_eq!(reply.metadata.request, ask.request);
    assert_eq!(reply.metadata.origin, ask.recipient);
    assert_eq!(
        reply.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    assert_eq!(
        Response::decode(reply.body.as_slice()).unwrap(),
        Response::RecognitionChallenge { salt: SALT }
    );
    assert_eq!(reader.reassembly_bytes(), 0);

    // As in the driver, admit the reply's effect before finishing the exact
    // reply. The distinct wire FinalDelivered receipt has not been received.
    let admission = reader
        .queue_effect(
            envelope(ask, next.encode().unwrap()),
            NEXT,
            Producer::MoverApi,
        )
        .unwrap();
    assert!(
        matches!(admission, QueueAdmission::Queued),
        "completed reply must fund its continuation at the ordinary cap, got {admission:?}"
    );
    assert_eq!(reader.outbound_transfers(), MAX_SESSION_MESSAGES);
    assert_eq!(reader.outgoing[&predecessor].outcome, None);
    assert!(reader.outgoing[&predecessor].send.is_none());
    assert_eq!(reader.outgoing_bytes, 0);
    assert_eq!(reader.session_active_sends(predecessor.session), 0);
    let order: Vec<_> = reader.queued.iter().map(|q| q.metadata.request).collect();
    assert_eq!(order, [waiting.as_slice(), &[ask.request]].concat());

    let finished = reader.finish_request(reply.metadata, true, NEXT).unwrap();
    assert!(finished.datagrams.is_empty() && finished.events.is_empty());
    assert!(!reader.outgoing.contains_key(&predecessor));
    assert_eq!(reader.outbound_transfers(), MAX_SESSION_MESSAGES);
    assert!(matches!(
        reader.ingest(&receipt.bytes, ask.recipient.pointer, 300, NEXT),
        Err(MoverError::UnknownRequest)
    ));
    let ack = only_packet(got.datagrams, FrameKind::SelectiveAck);
    let acked = receive(&mut holder, ask.origin, ack, NEXT);
    assert!(acked.events.is_empty() && acked.datagrams.is_empty());

    // The successor has a distinct, usable round and its original give-up.
    let promoted = reader.tick(NEXT).unwrap();
    assert!(promoted.events.is_empty());
    let successor = MessageKey {
        round: predecessor.round + 1,
        ..predecessor
    };
    assert_eq!(reader.outgoing[&successor].born, FIRST);
    let mut opens = promoted.datagrams.into_iter().filter(|packet| {
        let frame = decode_frame(&packet.bytes).unwrap();
        frame.kind == FrameKind::RequestOpen && frame.token == successor.token
    });
    let open = opens.next().unwrap();
    assert!(opens.next().is_none());
    let admitted = receive(&mut holder, ask.origin, open, NEXT);
    let parts = receive(
        &mut reader,
        ask.recipient,
        only_packet(admitted.datagrams, FrameKind::MessageAdmitted),
        NEXT,
    );
    let delivered = receive(
        &mut holder,
        ask.origin,
        only_packet(parts.datagrams, FrameKind::RequestPart),
        NEXT,
    );
    assert!(
        matches!(delivered.events.as_slice(), [MoverEvent::Network(request)]
        if request.metadata.request == ask.request && decode_verb(request.body.as_slice()) == Ok(next))
    );
}
