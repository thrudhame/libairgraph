//! UNRUN same-ask and carried-origin regression source for mover_contract.
use airgraph_core::{
    contract::*,
    events::{Command, Node as CoreNode, NodeConfig, NodeEvent, RingConfig, decode_event},
    pull::ReaderLevers,
};
use airgraph_transport::MoverError;
use airgraph_transport::driver::OsEntropy;
use airgraph_transport::parts::retransmission_timeout;
use airgraph_transport::udp::{Datagram, MoverEvent, MoverOutput, UdpMover};
use airgraph_wire::mover_frame::{FrameKind, MessageOpen, decode_frame};
use airgraph_wire::recognition::{Bloom, Recognition};
use airgraph_wire::schema::{Placement, Response, Verb};
use airgraph_wire::v0::{
    MIN_BLOOM_BITS, MOVER_RETRIES, REQUEST_LIFETIME_SECS, SESSION_LIFETIME_SECS,
};
use std::time::Duration;

fn context(generation: u64) -> GenerationContext {
    GenerationContext {
        ring: RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        },
        generation: Generation(generation),
    }
}
fn metadata(origin: Peer, recipient: Peer, token: u8) -> NetworkMetadata {
    NetworkMetadata {
        request: RequestToken {
            context: context(1),
            id: RequestId([token; 32]),
        },
        origin,
        recipient,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    }
}
fn envelope(metadata: NetworkMetadata, bytes: Vec<u8>) -> NetworkEnvelope {
    let length = bytes.len();
    NetworkEnvelope {
        metadata,
        body: BoundedBytes::new(bytes, ByteLimit(length)).unwrap(),
    }
}
fn mover(id: u8) -> (UdpMover, Peer) {
    let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = Peer {
        id: [id; 32],
        pointer: mover.start().unwrap(),
    };
    mover.activate(context(u64::from(id)), peer.id).unwrap();
    (mover, peer)
}

async fn drive(
    nodes: &mut [UdpMover],
    initial: Vec<(usize, MoverOutput)>,
    now: Duration,
    drop_kind: Option<FrameKind>,
) -> Vec<(usize, MoverEvent)> {
    let mut work: std::collections::VecDeque<_> = initial.into();
    let mut events = Vec::new();
    while let Some((sender, output)) = work.pop_front() {
        events.extend(output.events.into_iter().map(|event| (sender, event)));
        for datagram in output.datagrams {
            let frame = decode_frame(&datagram.bytes).unwrap();
            if Some(frame.kind) == drop_kind {
                continue;
            }
            let recipient = nodes
                .iter()
                .position(|node| node.local_addr() == Some(datagram.to))
                .expect("fault harness must never address an external target");
            nodes[sender]
                .dispatch(std::slice::from_ref(&datagram))
                .await
                .unwrap();
            let (bytes, observed) =
                tokio::time::timeout(Duration::from_secs(10), nodes[recipient].receive_datagram())
                    .await
                    .expect("owned socket stalled")
                    .unwrap();
            let output = nodes[recipient].ingest(&bytes, observed, 300, now).unwrap();
            work.push_back((recipient, output));
        }
    }
    events
}

async fn drive_loss_duplicate_reorder(
    nodes: &mut [UdpMover],
    initial: Vec<(usize, MoverOutput)>,
    now: Duration,
    drop_one: &mut bool,
) -> Vec<(usize, MoverEvent)> {
    let mut work: std::collections::VecDeque<_> = initial.into();
    let mut events = Vec::new();
    while let Some((sender, output)) = work.pop_front() {
        events.extend(output.events.into_iter().map(|event| (sender, event)));
        let mut datagrams = output.datagrams;
        if *drop_one
            && let Some(index) = datagrams.iter().position(|datagram| {
                decode_frame(&datagram.bytes).unwrap().kind == FrameKind::RequestPart
            })
        {
            datagrams.remove(index);
            *drop_one = false;
        }
        // Reverse each bounded batch, and duplicate part datagrams on the wire.
        datagrams.reverse();
        for datagram in datagrams {
            let frame = decode_frame(&datagram.bytes).unwrap();
            let recipient = nodes
                .iter()
                .position(|node| node.local_addr() == Some(datagram.to))
                .expect("owned loopback target only");
            nodes[sender]
                .dispatch(std::slice::from_ref(&datagram))
                .await
                .unwrap();
            let (bytes, observed) =
                tokio::time::timeout(Duration::from_secs(10), nodes[recipient].receive_datagram())
                    .await
                    .unwrap()
                    .unwrap();
            work.push_back((
                recipient,
                nodes[recipient].ingest(&bytes, observed, 300, now).unwrap(),
            ));
            if frame.kind.is_part() {
                nodes[sender]
                    .dispatch(std::slice::from_ref(&datagram))
                    .await
                    .unwrap();
                let (bytes, observed) = tokio::time::timeout(
                    Duration::from_secs(10),
                    nodes[recipient].receive_datagram(),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(matches!(
                    nodes[recipient].ingest(&bytes, observed, 300, now),
                    Err(airgraph_transport::MoverError::Replay)
                ));
            }
        }
    }
    events
}

#[tokio::test(flavor = "current_thread")]
async fn bounded_udp_loss_duplicate_reorder_delivers_one_exact_message() {
    let (a, ap) = mover(1);
    let (b, bp) = mover(2);
    let mut nodes = [a, b];
    let mut drop_one = true;
    let width = airgraph_wire::schema::derive_box_geometry()
        .unwrap()
        .box_bytes;
    let data = Verb::Data {
        shelf: Placement::new([0; 32], 4).unwrap(),
        snapshot: [2; 16],
        boxes: (0..32).map(|n| vec![n; width]).collect(),
    };
    nodes[0]
        .queue(
            envelope(metadata(ap, bp, 92), data.encode().unwrap()),
            Duration::ZERO,
        )
        .unwrap();
    let output = nodes[0].tick(Duration::ZERO).unwrap();
    let mut events =
        drive_loss_duplicate_reorder(&mut nodes, vec![(0, output)], Duration::ZERO, &mut drop_one)
            .await;
    assert!(!drop_one);
    assert!(
        !events
            .iter()
            .any(|(_, event)| matches!(event, MoverEvent::Network(_)))
    );
    let now = Duration::from_millis(200);
    let output = nodes[0].tick(now).unwrap();
    events.extend(
        drive_loss_duplicate_reorder(&mut nodes, vec![(0, output)], now, &mut drop_one).await,
    );
    assert_eq!(
        events
            .iter()
            .filter(|(at, event)| *at == 1 && matches!(event, MoverEvent::Network(_)))
            .count(),
        1
    );
    assert!(!events.iter().any(|(_, event)| matches!(
        event,
        MoverEvent::Completion(NetworkCompletion {
            outcome: NetworkOutcome::FinalDelivered,
            ..
        })
    )));
    let received = incoming(events, 1);
    assert_eq!(
        airgraph_wire::decode_verb(received.body.as_slice()).unwrap(),
        data
    );
    let output = nodes[1]
        .finish_request(received.metadata, true, now)
        .unwrap();
    let events = drive(&mut nodes, vec![(1, output)], now, None).await;
    assert_eq!(
        events
            .iter()
            .filter(|(at, event)| *at == 0
                && matches!(
                    event,
                    MoverEvent::Completion(NetworkCompletion {
                        outcome: NetworkOutcome::FinalDelivered,
                        ..
                    })
                ))
            .count(),
        1
    );
    for node in &mut nodes {
        node.suspend_network().unwrap();
    }
}
fn incoming(events: Vec<(usize, MoverEvent)>, recipient: usize) -> NetworkEnvelope {
    events
        .into_iter()
        .find_map(|(at, event)| match event {
            MoverEvent::Network(envelope) if at == recipient => Some(envelope),
            _ => None,
        })
        .expect("expected actual completed network input")
}

#[tokio::test(flavor = "current_thread")]
async fn actual_session_fact_precedes_input_is_stable_and_is_invalidated() {
    let (a, ap) = mover(1);
    let (b, bp) = mover(2);
    let mut nodes = [a, b];
    let now = Duration::ZERO;
    nodes[0]
        .queue(
            envelope(metadata(ap, bp, 90), Verb::Ping.encode().unwrap()),
            now,
        )
        .unwrap();
    let output = nodes[0].tick(now).unwrap();
    let events = drive(&mut nodes, vec![(0, output)], now, None).await;
    let (fact_at, session) = events
        .iter()
        .enumerate()
        .find_map(|(index, (at, event))| match event {
            MoverEvent::ValidatedSession {
                context: actual,
                peer,
                session: Some(session),
            } if *at == 1 && *actual == context(2) && *peer == ap => Some((index, *session)),
            _ => None,
        })
        .unwrap();
    let input_at = events
        .iter()
        .position(|(at, event)| *at == 1 && matches!(event, MoverEvent::Network(_)))
        .unwrap();
    assert!(fact_at < input_at);
    nodes[0]
        .queue(
            envelope(metadata(ap, bp, 91), Verb::Ping.encode().unwrap()),
            now,
        )
        .unwrap();
    let output = nodes[0].tick(now).unwrap();
    let open = output
        .datagrams
        .iter()
        .map(|datagram| decode_frame(&datagram.bytes).unwrap())
        .find(|frame| frame.kind == FrameKind::RequestOpen)
        .unwrap();
    assert_eq!(open.session, session);
    let events = drive(&mut nodes, vec![(0, output)], now, None).await;
    assert!(
        !events
            .iter()
            .any(|(at, event)| *at == 1 && matches!(event, MoverEvent::ValidatedSession { .. }))
    );
    assert!(
        events
            .iter()
            .any(|(at, event)| *at == 1 && matches!(event, MoverEvent::Network(_)))
    );
    let expiry = Duration::from_secs(airgraph_wire::v0::SESSION_LIFETIME_SECS);
    assert_eq!(nodes[1].next_deadline(now), Some(expiry));
    let output = nodes[1].tick(expiry).unwrap();
    assert!(output.events.iter().any(|event|matches!(event,MoverEvent::ValidatedSession{context:actual,peer,session:None}if *actual==context(2)&&*peer==ap)));
    assert_eq!(nodes[1].next_deadline(expiry), None);
    for node in &mut nodes {
        node.suspend_network().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn same_get_token_bloom_round_does_not_hit_old_part_dedup() {
    let (a, ap) = mover(1);
    let (b, bp) = mover(2);
    let mut nodes = [a, b];
    let now = Duration::ZERO;
    let original = metadata(ap, bp, 7);
    let shelf = Placement::new([0; 32], 4).unwrap();
    nodes[0]
        .queue(
            envelope(
                original,
                Verb::Get {
                    shelf,
                    recognition: Recognition::Fingerprint([1; 16]),
                }
                .encode()
                .unwrap(),
            ),
            now,
        )
        .unwrap();
    let first = nodes[0].tick(now).unwrap();
    let get = incoming(drive(&mut nodes, vec![(0, first)], now, None).await, 1);
    nodes[1]
        .queue(
            envelope(
                get.metadata,
                Response::RecognitionChallenge { salt: [8; 16] }
                    .encode()
                    .unwrap(),
            ),
            now,
        )
        .unwrap();
    let challenge = nodes[1].tick(now).unwrap();
    let response = incoming(drive(&mut nodes, vec![(1, challenge)], now, None).await, 0);
    assert_eq!(response.metadata.request, original.request);
    let fallback = Verb::Get {
        shelf,
        recognition: Recognition::Bloom {
            fingerprint: [1; 16],
            bloom: Box::new(Bloom::empty([8; 16], 32768).unwrap()),
        },
    };
    // Match the real driver's order: core emits its fallback, then the mover
    // retires the earlier response round. New work must not be removed with it.
    nodes[0]
        .queue(envelope(original, fallback.encode().unwrap()), now)
        .unwrap();
    nodes[0]
        .finish_request(response.metadata, true, now)
        .unwrap();
    let next = nodes[0].tick(now).unwrap();
    let fallback_input = incoming(drive(&mut nodes, vec![(0, next)], now, None).await, 1);
    assert_eq!(fallback_input.metadata.request.id, original.request.id);
    assert_eq!(
        airgraph_wire::decode_verb(fallback_input.body.as_slice()).unwrap(),
        fallback
    );
    for node in &mut nodes {
        node.suspend_network().unwrap();
    }
}

async fn deliver_get(
    nodes: &mut [UdpMover],
    now: Duration,
    carrier: Option<Peer>,
    target: Peer,
) -> NetworkEnvelope {
    deliver_get_with_receipt(nodes, now, carrier, target, true)
        .await
        .0
}

async fn deliver_get_with_receipt(
    nodes: &mut [UdpMover],
    now: Duration,
    carrier: Option<Peer>,
    target: Peer,
    acknowledge: bool,
) -> (NetworkEnvelope, Option<NetworkMetadata>) {
    let get = nodes[0].tick(now).unwrap();
    let incoming_get = incoming(drive(nodes, vec![(0, get)], now, None).await, 1);
    let (holder, request, upstream) = if let Some(carrier) = carrier {
        let Verb::Forward { message, .. } =
            airgraph_wire::decode_verb(incoming_get.body.as_slice()).unwrap()
        else {
            panic!("expected ordinary FORWARD");
        };
        let accept = nodes[1]
            .finish_request(incoming_get.metadata, true, now)
            .unwrap();
        drive(
            nodes,
            vec![(1, accept)],
            now,
            (!acknowledge).then_some(FrameKind::IntermediateAccepted),
        )
        .await;
        nodes[1]
            .queue(
                envelope(
                    NetworkMetadata {
                        recipient: target,
                        path: NetworkPath::Carried { carrier },
                        origin_validation: OriginValidation::Unvalidated,
                        ..incoming_get.metadata
                    },
                    message.encode().unwrap(),
                ),
                now,
            )
            .unwrap();
        let forward = nodes[1].tick(now).unwrap();
        (
            2,
            incoming(drive(nodes, vec![(1, forward)], now, None).await, 2),
            Some(incoming_get.metadata),
        )
    } else {
        (1, incoming_get, None)
    };
    assert_eq!(
        request.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    if acknowledge {
        let accept = nodes[holder]
            .finish_request(request.metadata, true, now)
            .unwrap();
        let events = drive(nodes, vec![(holder, accept)], now, None).await;
        assert!(events.iter().any(|(at, event)| *at == 0
            && matches!(
                event,
                MoverEvent::Completion(NetworkCompletion {
                    outcome: NetworkOutcome::FinalDelivered,
                    ..
                })
            )));
    }
    (request, upstream)
}

// Let the real mover assemble and match the final leg before giving the
// helper its own ingress reverse capability and the exact unchanged bytes.
async fn begin_reply(
    nodes: &mut [UdpMover],
    request: NetworkMetadata,
    upstream: Option<NetworkMetadata>,
    bytes: &[u8],
    now: Duration,
) -> MoverOutput {
    let holder = if upstream.is_some() { 2 } else { 1 };
    nodes[holder]
        .queue(envelope(request, bytes.to_vec()), now)
        .unwrap();
    let output = nodes[holder].tick(now).unwrap();
    if let Some(upstream) = upstream {
        let downstream = incoming(drive(nodes, vec![(holder, output)], now, None).await, 1);
        assert_eq!(downstream.metadata.request, upstream.request);
        assert_eq!(downstream.metadata.origin, request.recipient);
        assert_eq!(downstream.body.as_slice(), bytes);
        nodes[1]
            .queue(
                NetworkEnvelope {
                    metadata: upstream,
                    body: downstream.body,
                },
                now,
            )
            .unwrap();
        nodes[1]
            .finish_request(downstream.metadata, true, now)
            .unwrap();
        nodes[1].tick(now).unwrap()
    } else {
        output
    }
}

async fn prime_session(
    nodes: &mut [UdpMover],
    sender: usize,
    from: Peer,
    to: Peer,
    generation: u64,
) -> [u8; 16] {
    let zero = Duration::ZERO;
    let mut prime = metadata(from, to, 91);
    prime.request.context = context(generation);
    nodes[sender]
        .queue(envelope(prime, Verb::Ping.encode().unwrap()), zero)
        .unwrap();
    let output = nodes[sender].tick(zero).unwrap();
    let ping = incoming(drive(nodes, vec![(sender, output)], zero, None).await, 0);
    let receipt = nodes[0].finish_request(ping.metadata, true, zero).unwrap();
    drive(nodes, vec![(0, receipt)], zero, None).await;
    nodes[0]
        .session_slots(zero)
        .slots
        .iter()
        .find(|slot| slot.pointer == from.pointer)
        .unwrap()
        .id
}

async fn queue_carried_request(
    nodes: &mut [UdpMover],
    ask: NetworkMetadata,
    carrier: Peer,
    message: Verb,
    first: Duration,
) {
    let dial = first - Duration::from_secs(2);
    nodes[0]
        .queue(envelope(ask, message.encode().unwrap()), dial)
        .unwrap();
    let mut unreachable = false;
    for step in 0..=7 {
        let at = dial + retransmission_timeout(Duration::ZERO) * step;
        let output = nodes[0].tick(at).unwrap();
        unreachable |= output.events.iter().any(|event| {
            matches!(event, MoverEvent::Completion(completion)
                if completion.metadata == ask && completion.outcome == NetworkOutcome::DirectUnreachable)
        });
        drive(nodes, vec![(0, output)], at, Some(FrameKind::Hello)).await;
    }
    assert!(unreachable);
    let forward = Verb::Forward {
        to: ask.recipient.pointer,
        hops_left: 6,
        message: Box::new(message),
    };
    nodes[0]
        .queue(
            envelope(
                NetworkMetadata {
                    recipient: carrier,
                    ..ask
                },
                forward.encode().unwrap(),
            ),
            first,
        )
        .unwrap();
}

async fn r1_reply_expiry_setup(
    carried: bool,
    continued: bool,
    first: Duration,
    acknowledge: bool,
) -> (
    Vec<UdpMover>,
    NetworkMetadata,
    NetworkMetadata,
    Option<NetworkMetadata>,
    Vec<u8>,
) {
    reply_expiry_setup(carried, continued, first, acknowledge, None).await
}

// For retirement controls, age either an unrelated session (positive) or
// the actual routed session (negative), always starting a fresh exact ask.
async fn reply_expiry_setup(
    carried: bool,
    continued: bool,
    first: Duration,
    acknowledge: bool,
    retire_carrier: Option<bool>,
) -> (
    Vec<UdpMover>,
    NetworkMetadata,
    NetworkMetadata,
    Option<NetworkMetadata>,
    Vec<u8>,
) {
    let (reader, rp) = mover(1);
    let (hop, hp) = mover(2);
    let (holder, tp) = mover(3);
    let mut nodes = vec![reader, hop, holder];
    match retire_carrier {
        Some(true) => {
            prime_session(&mut nodes, 1, hp, rp, 2).await;
        }
        Some(false) => {
            let (unrelated, peer) = mover(4);
            nodes.push(unrelated);
            prime_session(&mut nodes, 3, peer, rp, 4).await;
        }
        None => {}
    }
    let carrier = carried.then_some(hp);
    let target = if carried { tp } else { hp };
    let holder = if carried { 2 } else { 1 };
    let ask = metadata(rp, target, 23);
    let shelf = Placement::new([0; 32], 4).unwrap();
    let fingerprint = [1; 16];
    let salt = [8; 16];
    let first_get = Verb::Get {
        shelf,
        recognition: Recognition::Fingerprint(fingerprint),
    };
    let active = NetworkMetadata {
        path: carrier.map_or(NetworkPath::Direct, |carrier| NetworkPath::Carried {
            carrier,
        }),
        ..ask
    };
    if carried {
        queue_carried_request(&mut nodes, ask, hp, first_get, first).await;
    } else {
        nodes[0]
            .queue(envelope(ask, first_get.encode().unwrap()), first)
            .unwrap();
    }
    let (mut get, mut upstream) =
        deliver_get_with_receipt(&mut nodes, first, carrier, target, acknowledge || continued)
            .await;
    if continued {
        assert!(!carried, "this fixture continues on the direct route");
        let second = first + Duration::from_secs(1);
        nodes[holder]
            .queue(
                envelope(
                    get.metadata,
                    Response::RecognitionChallenge { salt }.encode().unwrap(),
                ),
                first,
            )
            .unwrap();
        let output = nodes[holder].tick(first).unwrap();
        let challenge = incoming(
            drive(&mut nodes, vec![(holder, output)], first, None).await,
            0,
        );
        assert_eq!(challenge.metadata.request, ask.request);
        assert_eq!(
            Response::decode(challenge.body.as_slice()).unwrap(),
            Response::RecognitionChallenge { salt }
        );
        let bloom = Verb::Get {
            shelf,
            recognition: Recognition::Bloom {
                fingerprint,
                bloom: Box::new(Bloom::empty(salt, MIN_BLOOM_BITS).unwrap()),
            },
        };
        nodes[0]
            .queue(envelope(active, bloom.encode().unwrap()), second)
            .unwrap();
        nodes[0]
            .finish_request(challenge.metadata, true, second)
            .unwrap();
        (get, upstream) =
            deliver_get_with_receipt(&mut nodes, second, carrier, target, acknowledge).await;
    }
    let body =
        airgraph_core::census::make_heartbeat(0, 1, &mut airgraph_transport::driver::OsEntropy)
            .unwrap();
    let bytes = Response::Data(Verb::Data {
        shelf,
        snapshot: [2; 16],
        boxes: vec![body.bytes().to_vec()],
    })
    .encode()
    .unwrap();
    (nodes, active, get.metadata, upstream, bytes)
}

fn r1_reply_expiry_ingest(
    nodes: &mut [UdpMover],
    sender: usize,
    recipient: usize,
    datagram: Datagram,
    now: Duration,
) -> Result<MoverOutput, MoverError> {
    let observed = nodes[sender].local_addr().unwrap();
    assert_eq!(Some(datagram.to), nodes[recipient].local_addr());
    nodes[recipient].ingest(&datagram.bytes, observed, 300, now)
}

fn r1_reply_expiry_one(mut output: MoverOutput) -> Datagram {
    assert!(
        output
            .events
            .iter()
            .all(|event| !matches!(event, MoverEvent::Network(_) | MoverEvent::Completion(_)))
    );
    assert_eq!(output.datagrams.len(), 1);
    output.datagrams.pop().unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn r1_reply_expiry_late_tail_delivers_once() {
    for (carried, continued) in [(false, true), (false, false), (true, false)] {
        let first = Duration::from_secs(if carried { 2 } else { 1 });
        let (mut nodes, ask, request, upstream, bytes) =
            r1_reply_expiry_setup(carried, continued, first, true).await;
        let holder = 1; // the reader receives either direct or via its helper
        let now = first + Duration::from_secs(1);
        let old_expiry =
            now + retransmission_timeout(Duration::ZERO) * (u32::from(MOVER_RETRIES) + 2);
        let give_up = first + Duration::from_secs(REQUEST_LIFETIME_SECS);
        let open =
            r1_reply_expiry_one(begin_reply(&mut nodes, request, upstream, &bytes, now).await);
        let frame = decode_frame(&open.bytes).unwrap();
        assert_eq!(
            (frame.kind, frame.token),
            (FrameKind::ReplyOpen, ask.request.id.0)
        );
        let (declaration, proof) = MessageOpen::decode_reply(&frame.payload).unwrap();
        assert_eq!(declaration.round, u64::from(carried || continued));
        assert_eq!(proof.is_some(), carried);
        let admission =
            r1_reply_expiry_one(r1_reply_expiry_ingest(&mut nodes, holder, 0, open, now).unwrap());
        assert_eq!(
            decode_frame(&admission.bytes).unwrap().kind,
            FrameKind::MessageAdmitted
        );
        assert_eq!(nodes[0].reassembly_bytes(), bytes.len());

        // Same ordinary admitted sender as the expiry diagnosis: the reader
        // ACKs the prefix just before the old assembly maintenance deadline.
        let just_before = old_expiry - Duration::from_millis(1);
        let first = r1_reply_expiry_ingest(&mut nodes, 0, holder, admission, just_before).unwrap();
        assert!(first.events.is_empty());
        let mut parts = first.datagrams.into_iter();
        let part = parts.next().unwrap();
        assert_eq!(decode_frame(&part.bytes).unwrap().part_index, 0);
        let ack = r1_reply_expiry_one(
            r1_reply_expiry_ingest(&mut nodes, holder, 0, part, just_before).unwrap(),
        );
        assert_eq!(
            decode_frame(&ack.bytes).unwrap().kind,
            FrameKind::SelectiveAck
        );
        assert!(
            r1_reply_expiry_ingest(&mut nodes, 0, holder, ack, just_before)
                .unwrap()
                .datagrams
                .is_empty()
        );
        let tail: Vec<_> = parts.collect();
        assert!(!tail.is_empty());
        let maintenance = nodes[0].tick(old_expiry).unwrap();
        assert!(maintenance.events.is_empty() && maintenance.datagrams.is_empty());
        assert_eq!(
            nodes[0].reassembly_bytes(),
            bytes.len(),
            "ACKed prefix must survive the old assembly expiry pass"
        );
        assert_eq!(nodes[0].next_deadline(old_expiry), Some(give_up));

        let mut deliveries = vec![];
        for part in tail {
            for event in r1_reply_expiry_ingest(&mut nodes, holder, 0, part, old_expiry)
                .unwrap()
                .events
            {
                if let MoverEvent::Network(reply) = event {
                    deliveries.push(reply);
                }
            }
        }
        assert_eq!(deliveries.len(), 1);
        let reply = &deliveries[0];
        assert_eq!(
            (reply.metadata.request, reply.metadata.origin),
            (ask.request, ask.recipient)
        );
        assert_eq!(
            reply.metadata.origin_validation,
            OriginValidation::ReturnRoutable
        );
        assert_eq!(reply.body.as_slice(), bytes);
        assert_eq!(nodes[0].reassembly_bytes(), 0);
        nodes[0]
            .finish_request(reply.metadata, true, old_expiry)
            .unwrap();
        assert!(nodes[0].tick(give_up).unwrap().events.is_empty());
    }
}

// Leave a fresh-sequence duplicate OPEN and a valid tail outside ingress so
// both can be tried after the owner's terminal transition.
async fn r1_reply_expiry_partial(
    nodes: &mut [UdpMover],
    upstream: Option<NetworkMetadata>,
    request: NetworkMetadata,
    bytes: &[u8],
    now: Duration,
) -> (Datagram, Vec<Datagram>) {
    let rto = retransmission_timeout(Duration::ZERO);
    let holder = 1;
    let open = r1_reply_expiry_one(begin_reply(nodes, request, upstream, bytes, now).await);
    let _held_admission =
        r1_reply_expiry_one(r1_reply_expiry_ingest(nodes, holder, 0, open, now).unwrap());
    let retry = r1_reply_expiry_one(nodes[holder].tick(now + rto).unwrap());
    let before_duplicate = nodes[0].next_deadline(now);
    let admission =
        r1_reply_expiry_one(r1_reply_expiry_ingest(nodes, holder, 0, retry, now + rto).unwrap());
    assert_eq!(
        decode_frame(&admission.bytes).unwrap().kind,
        FrameKind::MessageAdmitted
    );
    assert_eq!(nodes[0].next_deadline(now + rto), before_duplicate);
    assert_eq!(nodes[0].reassembly_bytes(), bytes.len());
    let delayed_open = r1_reply_expiry_one(nodes[holder].tick(now + 2 * rto).unwrap());
    let output = r1_reply_expiry_ingest(nodes, 0, holder, admission, now + 2 * rto).unwrap();
    let mut parts = output.datagrams.into_iter();
    let first = parts.next().unwrap();
    assert_eq!(decode_frame(&first.bytes).unwrap().part_index, 0);
    let ack = r1_reply_expiry_one(
        r1_reply_expiry_ingest(nodes, holder, 0, first, now + 2 * rto).unwrap(),
    );
    assert_eq!(
        decode_frame(&ack.bytes).unwrap().kind,
        FrameKind::SelectiveAck
    );
    assert!(
        r1_reply_expiry_ingest(nodes, 0, holder, ack, now + 2 * rto)
            .unwrap()
            .datagrams
            .is_empty()
    );
    let tail: Vec<_> = parts.collect();
    assert!(!tail.is_empty());
    (delayed_open, tail)
}

fn r1_reply_expiry_assert_canceled(
    nodes: &mut [UdpMover],
    holder: usize,
    open: Datagram,
    tail: Vec<Datagram>,
    at: Duration,
) {
    assert_eq!(nodes[0].reassembly_bytes(), 0);
    assert!(matches!(
        r1_reply_expiry_ingest(nodes, holder, 0, open, at),
        Err(MoverError::UnknownRequest)
    ));
    for part in tail {
        assert!(matches!(
            r1_reply_expiry_ingest(nodes, holder, 0, part, at),
            Err(MoverError::Unvalidated)
        ));
    }
    assert_eq!(nodes[0].reassembly_bytes(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn r1_reply_expiry_original_deadline_and_read_before_expiry() {
    let first = Duration::from_secs(1);
    let now = Duration::from_secs(2);
    let at = first + Duration::from_secs(REQUEST_LIFETIME_SECS);
    for read_first in [true, false] {
        let (mut nodes, ask, request, _, bytes) =
            r1_reply_expiry_setup(false, true, first, true).await;
        let (open, tail) = r1_reply_expiry_partial(&mut nodes, None, request, &bytes, now).await;
        let before = at - Duration::from_millis(1);
        assert_eq!(nodes[0].next_deadline(before), Some(at));
        let output = nodes[0].tick(before).unwrap();
        assert!(output.events.is_empty() && output.datagrams.is_empty());
        assert_eq!(nodes[0].reassembly_bytes(), bytes.len());
        if read_first {
            let mut deliveries = vec![];
            for part in tail {
                deliveries.extend(
                    r1_reply_expiry_ingest(&mut nodes, 1, 0, part, at)
                        .unwrap()
                        .events,
                );
            }
            assert_eq!(deliveries.len(), 1);
            let reply = incoming(deliveries.into_iter().map(|event| (0, event)).collect(), 0);
            assert_eq!(reply.metadata.request, ask.request);
            assert_eq!(reply.body.as_slice(), bytes);
            nodes[0].finish_request(reply.metadata, true, at).unwrap();
            assert!(nodes[0].tick(at).unwrap().events.is_empty());
            assert_eq!(nodes[0].reassembly_bytes(), 0);
        } else {
            let output = nodes[0].tick(at).unwrap();
            assert_eq!(gave_up(&output), [ask]);
            assert!(output.datagrams.is_empty());
            r1_reply_expiry_assert_canceled(&mut nodes, 1, open, tail, at);
            assert!(nodes[0].tick(at).unwrap().events.is_empty());
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn r1_reply_expiry_refusal_and_send_abandonment() {
    let first = Duration::from_secs(1);
    for refused in [true, false] {
        let (mut nodes, ask, request, upstream, bytes) =
            r1_reply_expiry_setup(false, false, first, false).await;
        let now = first + Duration::from_millis(1);
        let (open, tail) =
            r1_reply_expiry_partial(&mut nodes, upstream, request, &bytes, now).await;
        let at = if refused {
            let at = first + Duration::from_millis(500);
            let refusal = r1_reply_expiry_one(nodes[1].finish_request(request, false, at).unwrap());
            assert_eq!(
                decode_frame(&refusal.bytes).unwrap().kind,
                FrameKind::Refused
            );
            let refusal = r1_reply_expiry_ingest(&mut nodes, 1, 0, refusal, at).unwrap();
            assert!(refusal.datagrams.is_empty());
            assert!(
                matches!(refusal.events.as_slice(), [MoverEvent::Completion(NetworkCompletion { metadata, outcome: NetworkOutcome::Refused })] if *metadata == ask)
            );
            at
        } else {
            // Withhold the normal delivery receipt and all OPEN retries. At
            // the existing send exhaustion boundary the partial loses its owner.
            let mut at = now + Duration::from_millis(400);
            for _ in 0..MOVER_RETRIES {
                at = nodes[0].next_deadline(at).unwrap().max(at);
                let retry = r1_reply_expiry_one(nodes[0].tick(at).unwrap());
                assert_eq!(
                    decode_frame(&retry.bytes).unwrap().kind,
                    FrameKind::RequestOpen
                );
                assert_eq!(nodes[0].reassembly_bytes(), bytes.len());
            }
            let at = nodes[0].next_deadline(at).unwrap();
            assert!(at < first + Duration::from_secs(REQUEST_LIFETIME_SECS));
            let output = nodes[0].tick(at).unwrap();
            assert!(output.datagrams.is_empty());
            assert_eq!(gave_up(&output), [ask]);
            at
        };
        r1_reply_expiry_assert_canceled(&mut nodes, 1, open, tail, at);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn b23_unrelated_expiry_keeps_an_acknowledged_routed_reply() {
    let at = Duration::from_secs(SESSION_LIFETIME_SECS);
    let first = at - Duration::from_secs(2);
    let (mut nodes, ask, request, upstream, bytes) =
        reply_expiry_setup(true, false, first, true, Some(false)).await;
    let now = first + Duration::from_secs(1);
    let (open, tail) = r1_reply_expiry_partial(&mut nodes, upstream, request, &bytes, now).await;
    let reply_path = decode_frame(&open.bytes).unwrap().session;
    let before = at - Duration::from_millis(1);
    let output = nodes[0].tick(before).unwrap();
    assert!(output.events.is_empty() && output.datagrams.is_empty());
    assert_eq!(nodes[0].reassembly_bytes(), bytes.len());
    let output = nodes[0].tick(at).unwrap();
    assert_eq!(
        nodes[0].reassembly_bytes(),
        bytes.len(),
        "unrelated retirement discarded a {}-byte reservation with an ACKed reply prefix on its live route",
        bytes.len(),
    );
    assert!(gave_up(&output).is_empty() && output.datagrams.is_empty());
    assert!(
        output
            .events
            .iter()
            .any(|event| matches!(event, MoverEvent::ValidatedSession { session: None, .. }))
    );
    let give_up = first + Duration::from_secs(REQUEST_LIFETIME_SECS);
    assert_eq!(nodes[0].next_deadline(at), Some(give_up));
    let slots = nodes[0].session_slots(at).slots;
    assert_eq!(slots.len(), 2);
    assert!(slots.iter().any(|slot| slot.id == reply_path));
    r1_reply_expiry_one(r1_reply_expiry_ingest(&mut nodes, 1, 0, open, at).unwrap());
    let mut events = Vec::new();
    for part in tail {
        events.extend(
            r1_reply_expiry_ingest(&mut nodes, 1, 0, part, at)
                .unwrap()
                .events,
        );
    }
    b23_assert_exact_reply(&mut nodes[0], ask, &bytes, events, at);
    assert!(gave_up(&nodes[0].tick(give_up).unwrap()).is_empty());
}

fn b23_assert_exact_reply(
    reader: &mut UdpMover,
    ask: NetworkMetadata,
    bytes: &[u8],
    events: Vec<MoverEvent>,
    at: Duration,
) {
    let [MoverEvent::Network(reply)] = events.as_slice() else {
        panic!("expected exactly one semantic reply: {events:?}");
    };
    assert_eq!(reply.metadata.request, ask.request);
    assert_eq!(reply.metadata.origin, ask.recipient);
    assert_eq!(reply.metadata.recipient, ask.origin);
    assert_eq!(reply.metadata.path, ask.path);
    assert_eq!(
        reply.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    assert_eq!(reply.body.as_slice(), bytes);
    assert_eq!(reader.reassembly_bytes(), 0);
    reader.finish_request(reply.metadata, true, at).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn b23_unrelated_expiry_keeps_late_routed_reply_for_the_owning_core() {
    let at = Duration::from_secs(SESSION_LIFETIME_SECS);
    let first = at - Duration::from_secs(2);
    let give_up = first + Duration::from_secs(REQUEST_LIFETIME_SECS);
    let (reader, rp) = mover(1);
    let (carrier, cp) = mover(2);
    let (holder, hp) = mover(3);
    let (unrelated, up) = mover(4);
    let mut nodes = vec![reader, carrier, holder, unrelated];
    let (mut core, ask, clock) = b23_core_join(rp.pointer, hp.pointer, first);
    let verb = airgraph_wire::decode_verb(ask.body.as_slice()).unwrap();
    assert!(matches!(verb, Verb::FindNode { .. }));
    let ask = ask.metadata;
    nodes[0]
        .activate(ask.request.context, ask.origin.id)
        .unwrap();
    let retired_session = prime_session(&mut nodes, 3, up, ask.origin, 4).await;
    // The fixture chooses an ordinary FORWARD for this core-owned FIND_NODE,
    // and the mover establishes both paths using its normal authenticated IO.
    queue_carried_request(&mut nodes, ask, cp, verb, first).await;
    let (request, upstream) = deliver_get_with_receipt(&mut nodes, first, Some(cp), hp, true).await;
    let slots = nodes[0].session_slots(first).slots;
    assert_eq!(slots.len(), 3);
    let carrier = slots
        .iter()
        .find(|slot| slot.pointer == cp.pointer)
        .unwrap()
        .id;
    assert_eq!(nodes[0].reassembly_bytes(), 0);
    let retired = nodes[0].tick(at).unwrap();
    assert!(retired.datagrams.is_empty());
    assert!(
        !nodes[0]
            .session_slots(at)
            .slots
            .iter()
            .any(|slot| slot.id == retired_session)
    );

    let bytes = Response::Nodes(vec![]).encode().unwrap();
    let now = at + Duration::from_millis(1);
    let open =
        r1_reply_expiry_one(begin_reply(&mut nodes, request.metadata, upstream, &bytes, now).await);
    let frame = decode_frame(&open.bytes).unwrap();
    assert_eq!(frame.session, carrier);
    assert_eq!(frame.kind, FrameKind::ReplyOpen);
    assert_eq!(frame.token, ask.request.id.0);
    let (open_fields, proof) = MessageOpen::decode_reply(&frame.payload).unwrap();
    assert_eq!(open_fields.round, 1);
    assert!(proof.is_some());
    let admitted = r1_reply_expiry_ingest(&mut nodes, 1, 0, open, now).expect(
        "the original ask must still admit its first late reply OPEN on the current routed session",
    );
    assert!(gave_up(&retired).is_empty());
    assert_eq!(nodes[0].next_deadline(now), Some(give_up));
    let events = drive(&mut nodes, vec![(0, admitted)], now, None).await;
    let reply = incoming(events, 0);
    assert_eq!(reply.metadata.request, ask.request);
    assert_eq!(
        (reply.metadata.origin, reply.metadata.recipient),
        (hp, ask.origin)
    );
    assert_eq!(reply.body.as_slice(), bytes);
    assert_eq!(reply.metadata.path, NetworkPath::Carried { carrier: cp });
    let metadata = reply.metadata;
    let effects = core
        .step(
            Input::Network(reply),
            ClockSample {
                monotonic: MonotonicTime(now),
                ..clock
            },
            &mut OsEntropy,
        )
        .unwrap();
    let joined: Vec<_> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Emit(event) => match decode_event(event).unwrap() {
                NodeEvent::RemoteJoined { ring, peer } => Some((ring, peer)),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(joined, [(ask.request.context.ring, hp)]);
    nodes[0].finish_request(metadata, true, now).unwrap();
    assert!(gave_up(&nodes[0].tick(give_up).unwrap()).is_empty());
}

fn b23_core_join(
    reader: std::net::SocketAddr,
    seed: std::net::SocketAddr,
    first: Duration,
) -> (CoreNode, NetworkEnvelope, ClockSample) {
    let mut core = CoreNode::new(NodeConfig {
        rings: vec![RingConfig {
            key: context(0).ring,
            pointer: reader,
            seeds: vec![seed],
        }],
        levers: ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
        distribution_centre: false,
        tenant_capacity: 1024,
        deposit_capacity: 1024,
        registration_capacity: 32,
        state_limit: ByteLimit(64 * 1024),
        max_derive_ahead_epochs: 2,
        max_counter_trials: 2,
        prekey_policy: None,
    })
    .unwrap();
    let mut entropy = OsEntropy;
    let mut clock = ClockSample {
        wall: WallTime(Duration::from_secs(300)),
        monotonic: MonotonicTime(Duration::ZERO),
    };
    let start = core
        .step(
            Command::Start.encode(CommandId(1)).unwrap(),
            clock,
            &mut entropy,
        )
        .unwrap();
    let [Effect::Persist(persist)] = start.as_slice() else {
        panic!("expected one start persistence effect");
    };
    let effects = core
        .step(Input::Durable(persist.transaction), clock, &mut entropy)
        .unwrap();
    let join = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(deadline)
                if matches!(deadline.token.scope, DeadlineScope::Ring(_)) =>
            {
                Some(*deadline)
            }
            _ => None,
        })
        .unwrap();
    let DeadlineAt::Calendar(wall) = join.at else {
        panic!("expected join calendar deadline");
    };
    clock = ClockSample {
        wall,
        monotonic: MonotonicTime(first - Duration::from_secs(2)),
    };
    let mut effects = core
        .step(Input::Deadline(join.token), clock, &mut entropy)
        .unwrap();
    let Some(Effect::Send(ask)) = effects.pop() else {
        panic!("expected a core-owned join ask");
    };
    assert!(effects.is_empty());
    (core, *ask, clock)
}

#[tokio::test(flavor = "current_thread")]
async fn b23_detached_ask_gives_up_at_its_original_deadline() {
    let at = Duration::from_secs(SESSION_LIFETIME_SECS);
    let first = at - Duration::from_secs(2);
    let give_up = first + Duration::from_secs(REQUEST_LIFETIME_SECS);
    let (mut nodes, ask, request, upstream, bytes) =
        reply_expiry_setup(true, false, first, true, Some(true)).await;
    let (open, tail) = r1_reply_expiry_partial(&mut nodes, upstream, request, &bytes, first).await;
    let path = decode_frame(&open.bytes).unwrap().session;
    assert_eq!(nodes[0].reassembly_bytes(), bytes.len());
    assert!(gave_up(&nodes[0].tick(at).unwrap()).is_empty());
    assert_eq!(nodes[0].next_deadline(at), Some(give_up));
    assert_eq!(nodes[0].reassembly_bytes(), 0);
    assert!(
        nodes[0]
            .session_slots(at)
            .slots
            .iter()
            .all(|slot| slot.id != path)
    );
    // The exact route expired, not merely the ask owner. The old key is now
    // absent before either the duplicate OPEN or held valid tail is read.
    assert!(matches!(
        r1_reply_expiry_ingest(&mut nodes, 1, 0, open, at),
        Err(MoverError::Unvalidated)
    ));
    for part in tail {
        assert!(matches!(
            r1_reply_expiry_ingest(&mut nodes, 1, 0, part, at),
            Err(MoverError::Unvalidated)
        ));
    }
    assert_eq!(nodes[0].reassembly_bytes(), 0);
    assert!(gave_up(&nodes[0].tick(give_up - Duration::from_millis(1)).unwrap()).is_empty());
    let output = nodes[0].tick(give_up).unwrap();
    assert_eq!(gave_up(&output), [ask]);
    assert!(output.datagrams.is_empty());
    assert!(gave_up(&nodes[0].tick(give_up).unwrap()).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn b23_live_routed_partial_and_exact_send_session_retirement_are_distinct() {
    let at = Duration::from_secs(SESSION_LIFETIME_SECS);
    let first = at - Duration::from_secs(1);
    let give_up = first + Duration::from_secs(REQUEST_LIFETIME_SECS);
    for with_partial in [false, true] {
        // Both paths really accepted all request parts, but withhold the
        // helper and holder receipts before they reach the requester.
        let (mut nodes, ask, request, upstream, bytes) =
            reply_expiry_setup(true, false, first, false, Some(!with_partial)).await;
        let pending = if with_partial {
            Some(r1_reply_expiry_partial(&mut nodes, upstream, request, &bytes, first).await)
        } else {
            None
        };
        let output = nodes[0].tick(at).unwrap();
        if let Some((open, tail)) = pending {
            assert!(gave_up(&output).is_empty());
            assert_eq!(nodes[0].reassembly_bytes(), bytes.len());
            let refusal = r1_reply_expiry_one(nodes[2].finish_request(request, false, at).unwrap());
            let refusal = r1_reply_expiry_ingest(&mut nodes, 2, 0, refusal, at).unwrap();
            assert!(
                matches!(refusal.events.as_slice(), [MoverEvent::Completion(NetworkCompletion { metadata, outcome: NetworkOutcome::Refused })] if *metadata == ask)
            );
            r1_reply_expiry_assert_canceled(&mut nodes, 1, open, tail, at);
            assert!(gave_up(&nodes[0].tick(give_up).unwrap()).is_empty());
        } else {
            assert!(output.datagrams.is_empty());
            assert_eq!(gave_up(&output), [ask]);
            assert_eq!(nodes[0].reassembly_bytes(), 0);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn r1_request_assembly_delayed_admission_delivers_one_continued_get() {
    let (reader, rp) = mover(1);
    let (holder, hp) = mover(2);
    let mut nodes = [reader, holder];
    let ask = metadata(rp, hp, 23);
    let shelf = Placement::new([0; 32], 4).unwrap();
    let fingerprint = [1; 16];
    let salt = [8; 16];
    let promoted = Duration::from_secs(1);
    let admitted_at = Duration::from_secs(2);
    let lifetime = Duration::from_secs(REQUEST_LIFETIME_SECS);
    let rto = retransmission_timeout(Duration::ZERO);
    let old_cut = admitted_at + rto * (u32::from(MOVER_RETRIES) + 2);
    let initial = Verb::Get {
        shelf,
        recognition: Recognition::Fingerprint(fingerprint),
    };
    nodes[0]
        .queue(envelope(ask, initial.encode().unwrap()), promoted)
        .unwrap();
    let initial = deliver_get(&mut nodes, promoted, None, hp).await;
    nodes[1]
        .queue(
            envelope(
                initial.metadata,
                Response::RecognitionChallenge { salt }.encode().unwrap(),
            ),
            promoted,
        )
        .unwrap();
    let output = nodes[1].tick(promoted).unwrap();
    let challenge = incoming(
        drive(&mut nodes, vec![(1, output)], promoted, None).await,
        0,
    );
    assert_eq!(challenge.metadata.request, ask.request);
    assert_eq!(challenge.metadata.origin, hp);
    assert_eq!(
        Response::decode(challenge.body.as_slice()).unwrap(),
        Response::RecognitionChallenge { salt }
    );
    let get = Verb::Get {
        shelf,
        recognition: Recognition::Bloom {
            fingerprint,
            bloom: Box::new(Bloom::empty(salt, MIN_BLOOM_BITS).unwrap()),
        },
    };
    let bytes = get.encode().unwrap();
    nodes[0]
        .queue(envelope(ask, bytes.clone()), admitted_at)
        .unwrap();
    let ack = nodes[0]
        .finish_request(challenge.metadata, true, admitted_at)
        .unwrap();
    assert!(ack.datagrams.is_empty() && ack.events.is_empty());

    let open = r1_reply_expiry_one(nodes[0].tick(admitted_at).unwrap());
    let first = decode_frame(&open.bytes).unwrap();
    assert_eq!(
        (first.kind, first.token),
        (FrameKind::RequestOpen, ask.request.id.0)
    );
    let decoded = MessageOpen::decode(&first.payload).unwrap();
    assert_eq!((decoded.round, decoded.body_bytes), (1, bytes.len()));
    assert_eq!(nodes[1].reassembly_bytes(), 0);
    let admission =
        r1_reply_expiry_one(r1_reply_expiry_ingest(&mut nodes, 0, 1, open, admitted_at).unwrap());
    assert_eq!(
        decode_frame(&admission.bytes).unwrap().kind,
        FrameKind::MessageAdmitted
    );
    assert_eq!(nodes[1].reassembly_bytes(), bytes.len());
    let deadline = nodes[1].next_deadline(admitted_at);

    let before = admitted_at + rto;
    let retry = r1_reply_expiry_one(nodes[0].tick(before).unwrap());
    let frame = decode_frame(&retry.bytes).unwrap();
    assert_eq!(
        (frame.kind, frame.session, frame.token, &frame.payload),
        (first.kind, first.session, first.token, &first.payload)
    );
    assert!(frame.sequence > first.sequence);
    let repeated =
        r1_reply_expiry_one(r1_reply_expiry_ingest(&mut nodes, 0, 1, retry, before).unwrap());
    assert_eq!(
        decode_frame(&repeated.bytes).unwrap().kind,
        FrameKind::MessageAdmitted
    );
    assert_eq!(nodes[1].next_deadline(before), deadline);

    let output = nodes[1].tick(old_cut).unwrap();
    assert!(output.events.is_empty() && output.datagrams.is_empty());
    assert_eq!(
        nodes[1].reassembly_bytes(),
        bytes.len(),
        "maintenance at the old cut discarded the admitted GET"
    );
    assert_eq!(
        nodes[1].next_deadline(old_cut),
        Some(admitted_at + lifetime)
    );

    // At the old cut the sender also retries the same OPEN, as in the
    // ordinary delayed-admission fixture. Keep its admission withheld too.
    let retry = r1_reply_expiry_one(nodes[0].tick(old_cut).unwrap());
    let retry_frame = decode_frame(&retry.bytes).unwrap();
    assert_eq!(
        (
            retry_frame.kind,
            retry_frame.session,
            retry_frame.token,
            &retry_frame.payload
        ),
        (first.kind, first.session, first.token, &first.payload)
    );
    assert!(retry_frame.sequence > frame.sequence);
    let repeated =
        r1_reply_expiry_one(r1_reply_expiry_ingest(&mut nodes, 0, 1, retry, old_cut).unwrap());
    assert_eq!(
        decode_frame(&repeated.bytes).unwrap().kind,
        FrameKind::MessageAdmitted
    );
    assert_eq!(nodes[1].next_deadline(old_cut), deadline);

    // Deliver the original admission, not the duplicate, after that tick.
    let part =
        r1_reply_expiry_one(r1_reply_expiry_ingest(&mut nodes, 1, 0, admission, old_cut).unwrap());
    let frame = decode_frame(&part.bytes).unwrap();
    assert_eq!(
        (
            frame.kind,
            frame.session,
            frame.token,
            airgraph_transport::parts::part_round(&frame).unwrap(),
            frame.part_index,
            frame.part_count
        ),
        (FrameKind::RequestPart, first.session, first.token, 1, 0, 1)
    );
    let mut output = r1_reply_expiry_ingest(&mut nodes, 0, 1, part, old_cut).unwrap();
    let [MoverEvent::Network(request)] = output.events.as_slice() else {
        panic!("expected exactly one validated GET")
    };
    assert_eq!(request.metadata.request.id, ask.request.id);
    assert_eq!(
        (
            request.metadata.origin,
            request.metadata.recipient,
            request.metadata.path,
            request.metadata.origin_validation
        ),
        (
            rp,
            hp,
            NetworkPath::Direct,
            OriginValidation::ReturnRoutable
        )
    );
    assert_eq!(request.body.as_slice(), bytes);
    assert_eq!(
        airgraph_wire::decode_verb(request.body.as_slice()).unwrap(),
        get
    );
    assert_eq!(nodes[1].reassembly_bytes(), 0);

    let receipt = r1_reply_expiry_one(
        nodes[1]
            .finish_request(request.metadata, true, old_cut)
            .unwrap(),
    );
    assert_eq!(
        decode_frame(&receipt.bytes).unwrap().kind,
        FrameKind::FinalDelivered
    );
    assert_eq!(output.datagrams.len(), 1);
    let ack = output.datagrams.pop().unwrap();
    assert_eq!(
        decode_frame(&ack.bytes).unwrap().kind,
        FrameKind::SelectiveAck
    );
    let output = r1_reply_expiry_ingest(&mut nodes, 1, 0, ack, old_cut).unwrap();
    assert!(output.events.is_empty() && output.datagrams.is_empty());
    let output = r1_reply_expiry_ingest(&mut nodes, 1, 0, receipt, old_cut).unwrap();
    assert!(
        matches!(output.events.as_slice(), [MoverEvent::Completion(NetworkCompletion { metadata, outcome: NetworkOutcome::FinalDelivered })] if *metadata == ask)
    );
    assert!(output.datagrams.is_empty());
    let give_up = promoted + lifetime;
    assert!(gave_up(&nodes[0].tick(give_up - Duration::from_millis(1)).unwrap()).is_empty());
    assert_eq!(gave_up(&nodes[0].tick(give_up).unwrap()), [ask]);
    assert!(gave_up(&nodes[0].tick(give_up).unwrap()).is_empty());
}

fn gave_up(output: &MoverOutput) -> Vec<NetworkMetadata> {
    output
        .events
        .iter()
        .filter_map(|event| match event {
            MoverEvent::Completion(NetworkCompletion {
                metadata,
                outcome: NetworkOutcome::GaveUp,
            }) => Some(*metadata),
            _ => None,
        })
        .collect()
}

async fn recognition_deadline_case(carried: bool, queued_at_deadline: bool) {
    let (reader, rp) = mover(1);
    let (hop, hp) = mover(2);
    let (holder, tp) = mover(3);
    let mut nodes = [reader, hop, holder];
    let carrier = carried.then_some(hp);
    let target = if carried { tp } else { hp };
    let ask = metadata(rp, target, 23);
    let active = NetworkMetadata {
        path: carrier.map_or(NetworkPath::Direct, |carrier| NetworkPath::Carried {
            carrier,
        }),
        ..ask
    };
    let shelf = Placement::new([0; 32], 4).unwrap();
    let fp = [1; 16];
    let initial_get = Verb::Get {
        shelf,
        recognition: Recognition::Fingerprint(fp),
    };
    let lifetime = Duration::from_secs(airgraph_wire::v0::REQUEST_LIFETIME_SECS);
    let promoted = Duration::from_secs(5);
    let until = promoted + lifetime;
    // The carrier still has its own first transfer; complete both ordinary
    // rounds before its retry boundary so the fixture needs no stale traffic.
    let continuation = if carried {
        promoted + Duration::from_millis(1)
    } else {
        until - Duration::from_secs(1)
    };
    let bytes = initial_get.encode().unwrap();
    nodes[0]
        .queue(envelope(ask, bytes.clone()), Duration::ZERO)
        .unwrap();
    if carried {
        // Existing direct-to-carrier route transition before the first promotion.
        let mut unreachable = false;
        for step in 0..=7 {
            let now = Duration::from_millis(step * 200);
            let output = nodes[0].tick(now).unwrap();
            let events = drive(&mut nodes, vec![(0, output)], now, Some(FrameKind::Hello)).await;
            unreachable |= events.iter().any(|(at, event)| {
                *at == 0
                    && matches!(
                        event,
                        MoverEvent::Completion(NetworkCompletion {
                            outcome: NetworkOutcome::DirectUnreachable,
                            ..
                        })
                    )
            });
        }
        assert!(unreachable);
        nodes[0]
            .queue(
                envelope(
                    NetworkMetadata {
                        recipient: hp,
                        ..ask
                    },
                    Verb::Forward {
                        to: target.pointer,
                        hops_left: 6,
                        message: Box::new(initial_get.clone()),
                    }
                    .encode()
                    .unwrap(),
                ),
                promoted,
            )
            .unwrap();
    }
    let (initial, upstream) =
        deliver_get_with_receipt(&mut nodes, promoted, carrier, target, true).await;
    let salt = [8; 16];
    let output = begin_reply(
        &mut nodes,
        initial.metadata,
        upstream,
        &Response::RecognitionChallenge { salt }.encode().unwrap(),
        promoted,
    )
    .await;
    let challenge = incoming(
        drive(&mut nodes, vec![(1, output)], promoted, None).await,
        0,
    );
    assert_eq!(challenge.metadata.origin, target);
    assert_eq!(challenge.metadata.request, ask.request);
    assert_eq!(
        Response::decode(challenge.body.as_slice()).unwrap(),
        Response::RecognitionChallenge { salt }
    );
    let get = Verb::Get {
        shelf,
        recognition: Recognition::Bloom {
            fingerprint: fp,
            bloom: Box::new(Bloom::empty(salt, MIN_BLOOM_BITS).unwrap()),
        },
    };
    let (route, verb) = match carrier {
        Some(carrier) => (
            NetworkMetadata {
                recipient: carrier,
                ..ask
            },
            Verb::Forward {
                to: target.pointer,
                hops_left: 6,
                message: Box::new(get.clone()),
            },
        ),
        None => (ask, get.clone()),
    };
    if !carried {
        // Admission reaches 75s before the first concrete promotion does.
        assert!(gave_up(&nodes[0].tick(lifetime).unwrap()).is_empty());
    }
    // Production queues the next round before retiring the answered round.
    nodes[0]
        .queue(envelope(route, verb.encode().unwrap()), continuation)
        .unwrap();
    nodes[0]
        .finish_request(challenge.metadata, true, continuation)
        .unwrap();
    let queued_wake = nodes[0].next_deadline(continuation);
    if !queued_at_deadline {
        let bloom = deliver_get(&mut nodes, continuation, carrier, target).await;
        assert_eq!(bloom.metadata.request.id, ask.request.id);
        assert_eq!(
            airgraph_wire::decode_verb(bloom.body.as_slice()).unwrap(),
            get
        );
        assert!(gave_up(&nodes[0].tick(until - Duration::from_millis(1)).unwrap()).is_empty());
    }
    let output = nodes[0].tick(until).unwrap();
    assert_eq!(
        gave_up(&output),
        [active],
        "same ask must give up at the first promotion's deadline"
    );
    assert!(
        output.datagrams.is_empty(),
        "expired continuation must not start another transfer"
    );
    assert!(
        gave_up(&nodes[0].tick(until).unwrap()).is_empty(),
        "give-up is emitted once"
    );
    if queued_at_deadline {
        assert_eq!(queued_wake, Some(until));
    }

    if !carried && !queued_at_deadline {
        let fresh = metadata(rp, target, 24);
        nodes[0].queue(envelope(fresh, bytes), until).unwrap();
        let request = deliver_get(&mut nodes, until, None, target).await;
        assert_eq!(request.metadata.request.id, fresh.request.id);
        assert!(
            gave_up(
                &nodes[0]
                    .tick(until + lifetime - Duration::from_millis(1))
                    .unwrap()
            )
            .is_empty()
        );
        assert_eq!(gave_up(&nodes[0].tick(until + lifetime).unwrap()), [fresh]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn r1_recognition_deadline_direct_and_fresh_token() {
    recognition_deadline_case(false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn r1_recognition_deadline_queued_at_original_expiry() {
    recognition_deadline_case(false, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn r1_recognition_deadline_carried() {
    recognition_deadline_case(true, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn index_handshake_failures_identify_direct_target_then_carrier() {
    let (mut reader, rp) = mover(1);
    let (_carrier_mover, carrier) = mover(2);
    let (_target_mover, target) = mover(3);
    let mut tick = 0;
    let mut exhaust = |mover: &mut UdpMover, hop: Peer| {
        let mut completions = Vec::new();
        let mut sent_hello = false;
        for _ in 0..=7 {
            tick += 200;
            let output = mover.tick(Duration::from_millis(tick)).unwrap();
            // Drop the owned loopback hop's hellos before the request promotes.
            for datagram in output.datagrams {
                assert_eq!(datagram.to, hop.pointer);
                assert_eq!(
                    decode_frame(&datagram.bytes).unwrap().kind,
                    FrameKind::Hello
                );
                sent_hello = true;
            }
            for event in output.events {
                if let MoverEvent::Completion(completion) = event {
                    completions.push(completion);
                }
            }
        }
        assert!(sent_hello);
        completions
    };
    let original = metadata(rp, target, 21);
    let index = Verb::Index {
        shelf: Placement::new([0; 32], 4).unwrap(),
        epoch: 0,
    };
    reader
        .queue(envelope(original, index.encode().unwrap()), Duration::ZERO)
        .unwrap();
    let direct = NetworkCompletion {
        metadata: original,
        outcome: NetworkOutcome::DirectUnreachable,
    };
    assert_eq!(exhaust(&mut reader, target), [direct]);

    let forward = Verb::Forward {
        to: target.pointer,
        hops_left: 6,
        message: Box::new(index),
    };
    reader
        .queue(
            envelope(
                NetworkMetadata {
                    recipient: carrier,
                    ..original
                },
                forward.encode().unwrap(),
            ),
            Duration::from_millis(1600),
        )
        .unwrap();
    assert_eq!(
        exhaust(&mut reader, carrier),
        [NetworkCompletion {
            metadata: NetworkMetadata {
                path: NetworkPath::Carried { carrier },
                ..original
            },
            ..direct
        }]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn carried_origin_is_observed_validated_and_final_delivery_comes_from_target() {
    let (r, rp) = mover(1);
    let (m, mp) = mover(2);
    let (t, tp) = mover(3);
    let mut nodes = [r, m, t];
    let mut now = Duration::ZERO;
    // A completed direct exchange supplies a checked reverse path at the helper.
    nodes[0]
        .queue(
            envelope(metadata(rp, mp, 20), Verb::Ping.encode().unwrap()),
            now,
        )
        .unwrap();
    let first = nodes[0].tick(now).unwrap();
    let _prime = incoming(drive(&mut nodes, vec![(0, first)], now, None).await, 1);
    let original = metadata(rp, tp, 21);
    nodes[0]
        .queue(envelope(original, Verb::Ping.encode().unwrap()), now)
        .unwrap();
    // All target hellos are dropped on this owned socket leg, producing a real
    // mover unreachable verdict rather than an injected successful completion.
    let mut unreachable = false;
    for step in 0..=7 {
        now = Duration::from_millis(step * 200);
        let output = nodes[0].tick(now).unwrap();
        let events = drive(&mut nodes, vec![(0, output)], now, Some(FrameKind::Hello)).await;
        unreachable |= events.iter().any(|(_, event)| {
            matches!(
                event,
                MoverEvent::Completion(NetworkCompletion {
                    outcome: NetworkOutcome::DirectUnreachable,
                    ..
                })
            )
        });
    }
    assert!(unreachable);
    let forward = Verb::Forward {
        to: tp.pointer,
        hops_left: 6,
        message: Box::new(Verb::Ping),
    };
    nodes[0]
        .queue(
            envelope(
                NetworkMetadata {
                    recipient: mp,
                    ..original
                },
                forward.encode().unwrap(),
            ),
            now,
        )
        .unwrap();
    let output = nodes[0].tick(now).unwrap();
    let carried_request = incoming(drive(&mut nodes, vec![(0, output)], now, None).await, 1);
    assert_eq!(carried_request.metadata.origin, rp);
    let accepted = nodes[1]
        .finish_request(carried_request.metadata, true, now)
        .unwrap();
    let events = drive(&mut nodes, vec![(1, accepted)], now, None).await;
    assert!(events.iter().any(|(_,event)|matches!(event,MoverEvent::Completion(NetworkCompletion{outcome:NetworkOutcome::IntermediateAccepted{by},..})if *by==mp)));
    assert!(!events.iter().any(|(_, event)| matches!(
        event,
        MoverEvent::Completion(NetworkCompletion {
            outcome: NetworkOutcome::FinalDelivered,
            ..
        })
    )));
    let carried = NetworkMetadata {
        recipient: tp,
        path: NetworkPath::Carried { carrier: mp },
        origin_validation: OriginValidation::Unvalidated,
        ..carried_request.metadata
    };
    nodes[1]
        .queue(envelope(carried, Verb::Ping.encode().unwrap()), now)
        .unwrap();
    let opened_at = now;
    let rto = retransmission_timeout(Duration::ZERO);
    let output = nodes[1].tick(opened_at).unwrap();
    let events = drive(
        &mut nodes,
        vec![(1, output)],
        opened_at,
        Some(FrameKind::OriginProof),
    )
    .await;
    assert!(
        !events
            .iter()
            .any(|(_, event)| matches!(event, MoverEvent::Network(_)))
    );
    assert_eq!(
        nodes[2].reassembly_bytes(),
        0,
        "unproved origin must not reserve bytes"
    );
    now += rto;
    let challenge = nodes[2].tick(now).unwrap();
    let events = drive(
        &mut nodes,
        vec![(2, challenge)],
        now,
        Some(FrameKind::RequestPart),
    )
    .await;
    assert!(
        !events
            .iter()
            .any(|(_, event)| matches!(event, MoverEvent::Network(_)))
    );
    assert_eq!(
        nodes[2].reassembly_bytes(),
        Verb::Ping.encode().unwrap().len()
    );
    assert_eq!(
        nodes[2].next_deadline(now),
        Some(opened_at + Duration::from_secs(REQUEST_LIFETIME_SECS))
    );
    now += rto;
    let output = nodes[1].tick(now).unwrap();
    let target = incoming(drive(&mut nodes, vec![(1, output)], now, None).await, 2);
    assert_eq!(target.metadata.origin, rp);
    assert_eq!(target.metadata.path, NetworkPath::Carried { carrier: mp });
    assert_eq!(
        target.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    assert_eq!(target.metadata.request.context, context(3));
    let accepted = nodes[2].finish_request(target.metadata, true, now).unwrap();
    let events = drive(&mut nodes, vec![(2, accepted)], now, None).await;
    let final_delivery = events
        .into_iter()
        .find_map(|(at, event)| match event {
            MoverEvent::Completion(completion)
                if at == 0 && completion.outcome == NetworkOutcome::FinalDelivered =>
            {
                Some(completion)
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(final_delivery.metadata.request, original.request);
    assert_eq!(final_delivery.metadata.recipient, tp);
    let output = begin_reply(
        &mut nodes,
        target.metadata,
        Some(carried_request.metadata),
        &Response::Pong.encode().unwrap(),
        now,
    )
    .await;
    let reply = incoming(drive(&mut nodes, vec![(1, output)], now, None).await, 0);
    assert_eq!(reply.metadata.origin, tp);
    assert_eq!(reply.metadata.request, original.request);
    assert_eq!(reply.metadata.path, NetworkPath::Carried { carrier: mp });
    assert_eq!(
        Response::decode(reply.body.as_slice()).unwrap(),
        Response::Pong
    );
    for node in &mut nodes {
        node.suspend_network().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_refusal_is_not_a_reply_impersonating_the_target() {
    let (r, rp) = mover(1);
    let (m, mp) = mover(2);
    let (t, tp) = mover(3);
    let mut nodes = [r, m, t];
    let mut now = Duration::ZERO;
    nodes[0]
        .queue(
            envelope(metadata(rp, mp, 30), Verb::Ping.encode().unwrap()),
            now,
        )
        .unwrap();
    let output = nodes[0].tick(now).unwrap();
    let _prime = incoming(drive(&mut nodes, vec![(0, output)], now, None).await, 1);
    let original = metadata(rp, tp, 31);
    nodes[0]
        .queue(envelope(original, Verb::Ping.encode().unwrap()), now)
        .unwrap();
    for step in 0..=7 {
        now = Duration::from_millis(step * 200);
        let output = nodes[0].tick(now).unwrap();
        drive(&mut nodes, vec![(0, output)], now, Some(FrameKind::Hello)).await;
    }
    nodes[0]
        .queue(
            envelope(
                NetworkMetadata {
                    recipient: mp,
                    ..original
                },
                Verb::Forward {
                    to: tp.pointer,
                    hops_left: 6,
                    message: Box::new(Verb::Ping),
                }
                .encode()
                .unwrap(),
            ),
            now,
        )
        .unwrap();
    let output = nodes[0].tick(now).unwrap();
    let request = incoming(drive(&mut nodes, vec![(0, output)], now, None).await, 1);
    nodes[1]
        .queue(
            envelope(
                request.metadata,
                Response::Refused { closer: vec![] }.encode().unwrap(),
            ),
            now,
        )
        .unwrap();
    let output = nodes[1].tick(now).unwrap();
    let events = drive(&mut nodes, vec![(1, output)], now, None).await;
    assert!(events.iter().any(|(at,event)|*at==0&&matches!(event,MoverEvent::Completion(completion)if completion.outcome==NetworkOutcome::Refused&&completion.metadata.request==original.request&&completion.metadata.recipient==tp)));
    assert!(!events.iter().any(|(_, event)| matches!(
        event,
        MoverEvent::Network(_)
            | MoverEvent::Completion(NetworkCompletion {
                outcome: NetworkOutcome::FinalDelivered,
                ..
            })
    )));
    for node in &mut nodes {
        node.suspend_network().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn failed_carried_register_origin_probe_allocates_no_bulk_and_refuses() {
    let (r, rp) = mover(1);
    let (m, mp) = mover(2);
    let (t, tp) = mover(3);
    let mut nodes = [r, m, t];
    let mut now = Duration::ZERO;
    nodes[0]
        .queue(
            envelope(metadata(rp, mp, 40), Verb::Ping.encode().unwrap()),
            now,
        )
        .unwrap();
    let output = nodes[0].tick(now).unwrap();
    let _prime = incoming(drive(&mut nodes, vec![(0, output)], now, None).await, 1);
    let original = metadata(rp, tp, 41);
    let register = Verb::Register {
        shelf: Placement::new([0; 32], 4).unwrap(),
        write_depth: 5,
        epoch: 0,
    };
    nodes[0]
        .queue(envelope(original, register.encode().unwrap()), now)
        .unwrap();
    for step in 0..=7 {
        now = Duration::from_millis(step * 200);
        let output = nodes[0].tick(now).unwrap();
        drive(&mut nodes, vec![(0, output)], now, Some(FrameKind::Hello)).await;
    }
    nodes[0]
        .queue(
            envelope(
                NetworkMetadata {
                    recipient: mp,
                    ..original
                },
                Verb::Forward {
                    to: tp.pointer,
                    hops_left: 6,
                    message: Box::new(register.clone()),
                }
                .encode()
                .unwrap(),
            ),
            now,
        )
        .unwrap();
    let output = nodes[0].tick(now).unwrap();
    let request = incoming(drive(&mut nodes, vec![(0, output)], now, None).await, 1);
    let carried = NetworkMetadata {
        recipient: tp,
        path: NetworkPath::Carried { carrier: mp },
        origin_validation: OriginValidation::Unvalidated,
        ..request.metadata
    };
    nodes[1]
        .queue(envelope(carried, register.encode().unwrap()), now)
        .unwrap();
    let output = nodes[1].tick(now).unwrap();
    let events = drive(
        &mut nodes,
        vec![(1, output)],
        now,
        Some(FrameKind::OriginProof),
    )
    .await;
    assert!(
        !events
            .iter()
            .any(|(at, event)| *at == 2 && matches!(event, MoverEvent::Network(_)))
    );
    assert_eq!(nodes[2].reassembly_bytes(), 0);
    let mut refused = false;
    for _ in 0..=7 {
        now += Duration::from_millis(200);
        let output = nodes[2].tick(now).unwrap();
        let events = drive(
            &mut nodes,
            vec![(2, output)],
            now,
            Some(FrameKind::OriginProof),
        )
        .await;
        assert!(
            !events
                .iter()
                .any(|(at, event)| *at == 2 && matches!(event, MoverEvent::Network(_)))
        );
        refused |= events.iter().any(|(at, event)| {
            *at == 1
                && matches!(
                    event,
                    MoverEvent::Completion(NetworkCompletion {
                        outcome: NetworkOutcome::Refused,
                        ..
                    })
                )
        });
    }
    assert!(refused);
    assert_eq!(nodes[2].reassembly_bytes(), 0);
    for node in &mut nodes {
        node.suspend_network().unwrap();
    }
}
