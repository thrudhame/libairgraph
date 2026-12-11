//! UNRUN source tests. Loopback only; packet faults affect owned datagrams.
//! Framing fixtures do not claim core/crypto/content acceptance.

#[path = "support/mover_rounds.rs"]
mod additional_contract;

use airgraph_core::contract::*;
use airgraph_transport::MoverError;
use airgraph_transport::parts::*;
use airgraph_transport::session::*;
use airgraph_transport::udp::*;
use airgraph_wire::mover_frame::{Frame, FrameKind, SelectiveAck};
use airgraph_wire::schema::{NodeInfo, Placement, Response, Verb, derive_box_geometry};
use airgraph_wire::v0::*;
use std::net::SocketAddr;
use std::time::Duration;

fn context() -> GenerationContext {
    GenerationContext {
        ring: RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        },
        generation: Generation(1),
    }
}
fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}
fn metadata(origin: Peer, recipient: Peer, token: u8) -> NetworkMetadata {
    NetworkMetadata {
        request: RequestToken {
            context: context(),
            id: RequestId([token; 32]),
        },
        origin,
        recipient,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    }
}
fn envelope(metadata: NetworkMetadata, body: Vec<u8>) -> NetworkEnvelope {
    let length = body.len();
    NetworkEnvelope {
        metadata,
        body: BoundedBytes::new(body, ByteLimit(length)).unwrap(),
    }
}

fn sessions() -> (Session, Session) {
    let now = Duration::ZERO;
    let mut jar = CookieJar::generate().unwrap();
    let mut initiator = Initiator::begin(address(1701), now).unwrap();
    let challenge = jar
        .challenge(address(1701), address(1700), initiator.hello(), 300)
        .unwrap();
    let confirm = initiator
        .accept_challenge(address(1701), &challenge, now)
        .unwrap();
    let (responder, ready) =
        accept_confirm(&mut jar, address(1701), address(1700), &confirm, 300, now).unwrap();
    (
        initiator.finish_ready(address(1701), &ready, now).unwrap(),
        responder,
    )
}

#[test]
fn stateless_cookie_requires_observed_tuple_current_epoch_and_key_possession() {
    let mut jar = CookieJar::generate().unwrap();
    let mut initiator = Initiator::begin(address(1701), Duration::ZERO).unwrap();
    let frame = jar
        .challenge(address(1701), address(1700), initiator.hello(), 300)
        .unwrap();
    assert!(frame.encode().unwrap().len() <= initiator.hello().encode().unwrap().len());
    let challenge = Challenge::decode(&frame.payload).unwrap();
    verify_cookie(
        &jar,
        address(1701),
        address(1700),
        &frame.session,
        &challenge,
        300,
    )
    .unwrap();
    assert!(
        verify_cookie(
            &jar,
            address(1701),
            address(1702),
            &frame.session,
            &challenge,
            300
        )
        .is_err()
    );
    assert!(
        verify_cookie(
            &jar,
            address(1702),
            address(1700),
            &frame.session,
            &challenge,
            300
        )
        .is_err()
    );
    assert!(
        verify_cookie(
            &jar,
            address(1701),
            address(1700),
            &frame.session,
            &challenge,
            900
        )
        .is_err()
    );
    let mut bad = challenge.clone();
    bad.responder_public[0] ^= 1;
    assert!(
        verify_cookie(
            &jar,
            address(1701),
            address(1700),
            &frame.session,
            &bad,
            300
        )
        .is_err()
    );
    let mut confirm = initiator
        .accept_challenge(address(1701), &frame, Duration::ZERO)
        .unwrap();
    confirm.mac.as_mut().unwrap()[0] ^= 1;
    assert!(
        accept_confirm(
            &mut jar,
            address(1701),
            address(1700),
            &confirm,
            300,
            Duration::ZERO
        )
        .is_err()
    );
}

#[test]
fn authenticated_session_rejects_replay_wrong_source_tamper_and_expiry() {
    let (mut initiator, mut responder) = sessions();
    let now = Duration::ZERO;
    let frame = initiator
        .control(FrameKind::OriginChallenge, [1; 32], vec![2], now)
        .unwrap();
    let mut tampered = frame.clone();
    tampered.payload[0] ^= 1;
    assert!(
        responder
            .authenticate(address(1700), &tampered, now)
            .is_err()
    );
    assert!(responder.authenticate(address(1702), &frame, now).is_err());
    let authenticated = responder.authenticate(address(1700), &frame, now).unwrap();
    assert_eq!(authenticated.path().peer(), address(1700));
    assert!(matches!(
        responder.authenticate(address(1700), &frame, now),
        Err(MoverError::Replay)
    ));
    assert!(
        initiator
            .control(
                FrameKind::Ready,
                [0; 32],
                vec![],
                Duration::from_secs(SESSION_LIFETIME_SECS)
            )
            .is_err()
    );
    let mut window = ReplayWindow::default();
    window.accept(2).unwrap();
    window.accept(0).unwrap();
    window.accept(1).unwrap();
    assert!(window.accept(1).is_err());
    window.accept(70).unwrap();
    assert!(window.accept(2).is_err());
}

#[test]
fn reverse_path_needs_authenticated_origin_proof_not_the_carrier() {
    let (mut origin, mut target) = sessions();
    let request = RequestToken {
        context: context(),
        id: RequestId([7; 32]),
    };
    let peer = Peer {
        id: [1; 32],
        pointer: address(1700),
    };
    let carrier = Peer {
        id: [2; 32],
        pointer: address(1702),
    };
    let probe = OriginProbe::begin(request, peer, carrier, 0, Duration::ZERO).unwrap();
    let proof = origin
        .control(
            FrameKind::OriginProof,
            request.id.0,
            probe.payload(),
            Duration::ZERO,
        )
        .unwrap();
    let checked = target
        .authenticate(address(1700), &proof, Duration::ZERO)
        .unwrap();
    let path = validate_reverse_path(probe, &target, &checked, Duration::ZERO).unwrap();
    assert_eq!(path.origin(), peer);
    assert_eq!(path.carrier(), Some(carrier));
    assert_eq!(path.request(), request);
    let wrong = OriginProbe::begin(
        request,
        Peer {
            id: [1; 32],
            pointer: address(1703),
        },
        carrier,
        0,
        Duration::ZERO,
    )
    .unwrap();
    let proof = origin
        .control(
            FrameKind::OriginProof,
            request.id.0,
            wrong.payload(),
            Duration::ZERO,
        )
        .unwrap();
    let checked = target
        .authenticate(address(1700), &proof, Duration::ZERO)
        .unwrap();
    assert!(validate_reverse_path(wrong, &target, &checked, Duration::ZERO).is_err());
    let original = metadata(
        peer,
        Peer {
            id: [3; 32],
            pointer: address(1701),
        },
        7,
    );
    let carried = NetworkMetadata {
        path: NetworkPath::Carried { carrier },
        ..original
    };
    assert_eq!(
        classify_delivery(&carried, carrier, FrameKind::SelectiveAck).unwrap(),
        None
    );
    assert_eq!(
        classify_delivery(&carried, carrier, FrameKind::IntermediateAccepted).unwrap(),
        Some(NetworkOutcome::IntermediateAccepted { by: carrier })
    );
    assert!(classify_delivery(&carried, carrier, FrameKind::FinalDelivered).is_err());
    assert_eq!(
        classify_delivery(&carried, carried.recipient, FrameKind::FinalDelivered).unwrap(),
        Some(NetworkOutcome::FinalDelivered)
    );
}

fn authenticated_part(
    sender: &mut Session,
    receiver: &mut Session,
    index: u16,
    count: u16,
    bytes: Vec<u8>,
    sequence_time: Duration,
) -> AuthenticatedFrame {
    let mut payload = 0u64.to_be_bytes().to_vec();
    payload.extend(bytes);
    let frame = sender
        .sign_frame(
            Frame {
                kind: FrameKind::RequestPart,
                session: sender.id(),
                sequence: 0,
                token: [3; 32],
                part_index: index,
                part_count: count,
                payload,
                mac: None,
            },
            sequence_time,
        )
        .unwrap();
    receiver
        .authenticate(address(1700), &frame, sequence_time)
        .unwrap()
}

#[test]
fn reassembly_is_admitted_bounded_order_independent_and_conflict_preserving() {
    let (mut sender, mut receiver) = sessions();
    let now = Duration::ZERO;
    let bytes = (0..PART_PAYLOAD_BYTES * 2 + 3)
        .map(|n| (n % 251) as u8)
        .collect::<Vec<_>>();
    let parts = pack_parts(&bytes).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        reassemble_message(parts.clone().into_iter().map(Some).collect(), bytes.len()).unwrap(),
        bytes
    );
    let checked = authenticated_part(&mut sender, &mut receiver, 2, 3, parts[2].clone(), now);
    let path = checked.path();
    let key = MessageKey {
        session: receiver.id(),
        token: [3; 32],
        reply: false,
        round: 0,
    };
    let mut assembly = Reassembler::default();
    assert!(assembly.receive(&checked, now).is_err());
    let lifetime = Duration::from_secs(REQUEST_LIFETIME_SECS);
    assembly
        .admit(key, bytes.len(), path, now, Duration::ZERO)
        .unwrap();
    assert_eq!(assembly.reserved_bytes(), bytes.len());
    assert_eq!(assembly.next_deadline(), Some(lifetime));
    let progress = Duration::from_secs(2);
    assert!(matches!(
        assembly.receive(&checked, progress).unwrap(),
        Assembly::Pending(_)
    ));
    assert_eq!(assembly.next_deadline(), Some(lifetime));
    assert!(assembly.expire(progress).is_empty());
    assert_eq!(assembly.reserved_bytes(), bytes.len());
    let now = progress;
    let duplicate = authenticated_part(&mut sender, &mut receiver, 2, 3, parts[2].clone(), now);
    assert!(matches!(
        assembly.receive(&duplicate, now).unwrap(),
        Assembly::Duplicate(_)
    ));
    assert_eq!(assembly.next_deadline(), Some(lifetime));
    let mut different = parts[2].clone();
    different[0] ^= 1;
    let conflict = authenticated_part(&mut sender, &mut receiver, 2, 3, different, now);
    assert!(matches!(
        assembly.receive(&conflict, now),
        Err(MoverError::Conflict)
    ));
    for index in [0, 1] {
        let checked = authenticated_part(
            &mut sender,
            &mut receiver,
            index,
            3,
            parts[usize::from(index)].clone(),
            now,
        );
        let result = assembly.receive(&checked, now).unwrap();
        if index == 1 {
            let Assembly::Complete { bytes: got, .. } = result else {
                panic!("missing assembled bytes")
            };
            assert_eq!(got, bytes);
        }
    }
    assert_eq!(assembly.reserved_bytes(), 0);
    let old = authenticated_part(&mut sender, &mut receiver, 0, 3, parts[0].clone(), now);
    assert!(matches!(
        assembly.receive(&old, now).unwrap(),
        Assembly::Duplicate(_)
    ));
    assert!(pack_parts(&[]).is_err());
    assert!(pack_parts(&vec![0; REASSEMBLY_BYTES + 1]).is_err());
    let key2 = MessageKey {
        token: [4; 32],
        ..key
    };
    assembly
        .admit(key2, REASSEMBLY_BYTES, path, now, Duration::ZERO)
        .unwrap();
    assert!(
        assembly
            .admit(
                MessageKey {
                    token: [5; 32],
                    ..key
                },
                1,
                path,
                now,
                Duration::ZERO
            )
            .is_err()
    );
    let expiry = now + lifetime;
    assert!(
        assembly
            .expire(expiry - Duration::from_millis(1))
            .is_empty()
    );
    assert_eq!(assembly.reserved_bytes(), REASSEMBLY_BYTES);
    assert_eq!(assembly.expire(expiry), [key2]);
    assert_eq!(assembly.reserved_bytes(), 0);
    assert!(matches!(
        assembly.admit(key2, REASSEMBLY_BYTES, path, expiry, Duration::ZERO),
        Err(MoverError::Replay)
    ));
    assembly.retire_session(key.session);
    assert_eq!(assembly.next_deadline(), None);
    assembly
        .admit(key, bytes.len(), path, now, Duration::from_millis(150))
        .unwrap();
    assert_eq!(assembly.next_deadline(), Some(now + lifetime));
}

#[test]
fn selective_window_fresh_retries_loss_and_impossible_ack() {
    let mut window =
        SendWindow::new(&vec![1; PART_PAYLOAD_BYTES * 65], Duration::from_millis(10)).unwrap();
    assert_eq!(
        retransmission_timeout(Duration::from_millis(150)),
        Duration::from_millis(300)
    );
    assert!(
        window
            .acknowledge(SelectiveAck { base: 0, bits: 1 })
            .is_err()
    );
    let first = window.poll(Duration::ZERO).unwrap();
    assert_eq!(first.len(), 64);
    window
        .acknowledge(SelectiveAck {
            base: 0,
            bits: u64::MAX - 1,
        })
        .unwrap();
    assert!(!window.complete());
    let retry = window.poll(Duration::from_millis(200)).unwrap();
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].index, 0);
    window
        .acknowledge(SelectiveAck { base: 0, bits: 1 })
        .unwrap();
    let last = window.poll(Duration::from_millis(200)).unwrap();
    assert_eq!(last[0].index, 64);
    window
        .acknowledge(SelectiveAck { base: 64, bits: 1 })
        .unwrap();
    assert!(window.complete());
    let mut loss = SendWindow::new(&[1], Duration::ZERO).unwrap();
    for attempt in 0..=MOVER_RETRIES {
        assert_eq!(
            loss.poll(Duration::from_millis(u64::from(attempt) * 200))
                .unwrap()
                .len(),
            1
        );
    }
    assert!(matches!(
        loss.poll(Duration::from_secs(2)),
        Err(MoverError::Exhausted)
    ));
    let mut measured = SendWindow::new(&vec![1; PART_PAYLOAD_BYTES * 2], Duration::ZERO).unwrap();
    measured.poll(Duration::ZERO).unwrap();
    assert_eq!(
        measured
            .acknowledge_at(
                SelectiveAck { base: 0, bits: 1 },
                Duration::from_millis(150)
            )
            .unwrap(),
        Some(Duration::from_millis(150))
    );
    assert_eq!(measured.next_deadline(), Some(Duration::from_millis(300)));
    assert_eq!(
        measured
            .acknowledge_at(
                SelectiveAck { base: 0, bits: 1 },
                Duration::from_millis(160)
            )
            .unwrap(),
        None
    );
    assert!(
        measured
            .acknowledge_at(
                SelectiveAck { base: 0, bits: 4 },
                Duration::from_millis(170)
            )
            .is_err()
    );
    assert_eq!(measured.next_deadline(), Some(Duration::from_millis(300)));
    measured.poll(Duration::from_millis(300)).unwrap();
    assert_eq!(
        measured
            .acknowledge_at(
                SelectiveAck { base: 0, bits: 2 },
                Duration::from_millis(310)
            )
            .unwrap(),
        None
    );
}

async fn exchange(
    sender: &UdpMover,
    receiver: &mut UdpMover,
    output: MoverOutput,
    now: Duration,
) -> MoverOutput {
    let count = output.datagrams.len();
    sender.dispatch(&output.datagrams).await.unwrap();
    let mut returned = MoverOutput::default();
    for _ in 0..count {
        let (bytes, observed) =
            tokio::time::timeout(Duration::from_secs(10), receiver.receive_datagram())
                .await
                .expect("owned loopback socket stalled")
                .unwrap();
        let mut next = receiver.ingest(&bytes, observed, 300, now).unwrap();
        returned.datagrams.append(&mut next.datagrams);
        returned.events.append(&mut next.events);
    }
    returned
}

async fn drive_pair(
    a: &mut UdpMover,
    b: &mut UdpMover,
    mut left: MoverOutput,
    now: Duration,
) -> Vec<(bool, MoverEvent)> {
    let mut events = Vec::new();
    while !left.datagrams.is_empty() {
        events.extend(left.events.drain(..).map(|event| (true, event)));
        let mut right = exchange(a, b, left, now).await;
        events.extend(right.events.drain(..).map(|event| (false, event)));
        left = exchange(b, a, right, now).await;
    }
    events.extend(left.events.into_iter().map(|event| (true, event)));
    events
}

async fn movers() -> (UdpMover, UdpMover, Peer, Peer) {
    let mut a = UdpMover::offline(address(0)).unwrap();
    let mut b = UdpMover::offline(address(0)).unwrap();
    let a_peer = Peer {
        id: [1; 32],
        pointer: a.start().unwrap(),
    };
    let b_peer = Peer {
        id: [2; 32],
        pointer: b.start().unwrap(),
    };
    a.activate(context(), a_peer.id).unwrap();
    b.activate(context(), b_peer.id).unwrap();
    (a, b, a_peer, b_peer)
}

#[tokio::test(flavor = "current_thread")]
async fn real_loopback_final_acceptance_is_not_parts_or_duplicate_delivery() {
    let (mut a, mut b, a_peer, b_peer) = movers().await;
    let now = Duration::ZERO;
    a.queue(
        envelope(metadata(a_peer, b_peer, 7), Verb::Ping.encode().unwrap()),
        now,
    )
    .unwrap();
    let output = a.tick(now).unwrap();
    let events = drive_pair(&mut a, &mut b, output, now).await;
    assert!(!events.iter().any(|(_, event)| matches!(
        event,
        MoverEvent::Completion(NetworkCompletion {
            outcome: NetworkOutcome::FinalDelivered,
            ..
        })
    )));
    let incoming = events
        .into_iter()
        .find_map(|(at_a, event)| match event {
            MoverEvent::Network(envelope) if !at_a => Some(envelope),
            _ => None,
        })
        .unwrap();
    assert_eq!(incoming.metadata.origin.pointer, a_peer.pointer);
    assert_eq!(
        incoming.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    assert!(incoming.metadata.reverse_path.is_some());
    // Do not deliver this receipt: exercise lost final delivery and cached retry.
    let _dropped = b.finish_request(incoming.metadata, true, now).unwrap();
    let later = Duration::from_millis(200);
    let output = a.tick(later).unwrap();
    let events = drive_pair(&mut a, &mut b, output, later).await;
    assert_eq!(
        events
            .iter()
            .filter(|(_, event)| matches!(
                event,
                MoverEvent::Completion(NetworkCompletion {
                    outcome: NetworkOutcome::FinalDelivered,
                    ..
                })
            ))
            .count(),
        1
    );
    assert!(
        !events
            .iter()
            .any(|(_, event)| matches!(event, MoverEvent::Network(_)))
    );
    b.queue(
        envelope(incoming.metadata, Response::Pong.encode().unwrap()),
        later,
    )
    .unwrap();
    let output = b.tick(later).unwrap();
    let replies = drive_pair(&mut b, &mut a, output, later).await;
    let reply = replies
        .into_iter()
        .find_map(|(_, event)| match event {
            MoverEvent::Network(envelope) => Some(envelope),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        Response::decode(reply.body.as_slice()).unwrap(),
        Response::Pong
    );
    assert_eq!(reply.metadata.request.id, RequestId([7; 32]));
    a.finish_request(reply.metadata, true, later).unwrap();
    a.suspend_network().unwrap();
    b.suspend_network().unwrap();
    assert!(a.local_addr().is_none());
    assert!(matches!(a.tick(later), Err(MoverError::Offline)));
}

#[tokio::test(flavor = "current_thread")]
async fn real_loopback_32_boxes_and_32_ipv6_nodes_fragment_invisibly() {
    let (mut a, mut b, a_peer, b_peer) = movers().await;
    let now = Duration::ZERO;
    a.queue(
        envelope(metadata(a_peer, b_peer, 9), Verb::Ping.encode().unwrap()),
        now,
    )
    .unwrap();
    let output = a.tick(now).unwrap();
    let events = drive_pair(&mut a, &mut b, output, now).await;
    let request = events
        .into_iter()
        .find_map(|(_, event)| match event {
            MoverEvent::Network(envelope) => Some(envelope),
            _ => None,
        })
        .unwrap();
    let nodes = Response::Nodes(
        (1..=32)
            .map(|n| NodeInfo {
                pointer: format!("[2001:db8::{n}]:1700").parse().unwrap(),
                id: [n; 32],
            })
            .collect(),
    );
    b.queue(envelope(request.metadata, nodes.encode().unwrap()), now)
        .unwrap();
    let output = b.tick(now).unwrap();
    let events = drive_pair(&mut b, &mut a, output, now).await;
    let reply = events
        .into_iter()
        .find_map(|(_, event)| match event {
            MoverEvent::Network(envelope) => Some(envelope),
            _ => None,
        })
        .unwrap();
    assert_eq!(Response::decode(reply.body.as_slice()).unwrap(), nodes);
    a.finish_request(reply.metadata, true, now).unwrap();
    let size = derive_box_geometry().unwrap().box_bytes;
    // Opaque fixed-width framing bytes, not a claim of signed box acceptance.
    let data = Verb::Data {
        shelf: Placement::new([0; 32], 4).unwrap(),
        snapshot: [0; 16],
        boxes: (0..32).map(|n| vec![n; size]).collect(),
    };
    a.queue(
        envelope(metadata(a_peer, b_peer, 10), data.encode().unwrap()),
        now,
    )
    .unwrap();
    let output = a.tick(now).unwrap();
    let events = drive_pair(&mut a, &mut b, output, now).await;
    let received = events
        .into_iter()
        .find_map(|(_, event)| match event {
            MoverEvent::Network(envelope) => Some(envelope),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        airgraph_wire::decode_verb(received.body.as_slice()).unwrap(),
        data
    );
    a.suspend_network().unwrap();
    b.suspend_network().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn family_sockets_offline_no_bind_and_unknown_bootstrap_id() {
    let (mut a, mut b, a_peer, b_peer) = movers().await;
    let now = Duration::ZERO;
    let unknown = Peer {
        id: [0; 32],
        pointer: b_peer.pointer,
    };
    a.queue(
        envelope(
            metadata(a_peer, unknown, 11),
            Verb::FindNode { target: a_peer.id }.encode().unwrap(),
        ),
        now,
    )
    .unwrap();
    let output = a.tick(now).unwrap();
    let events = drive_pair(&mut a, &mut b, output, now).await;
    let request = events
        .into_iter()
        .find_map(|(_, event)| match event {
            MoverEvent::Network(envelope) => Some(envelope),
            _ => None,
        })
        .unwrap();
    assert_eq!(request.metadata.recipient.id, b_peer.id);
    b.queue(
        envelope(request.metadata, Response::Nodes(vec![]).encode().unwrap()),
        now,
    )
    .unwrap();
    let output = b.tick(now).unwrap();
    let events = drive_pair(&mut b, &mut a, output, now).await;
    let reply = events
        .into_iter()
        .find_map(|(_, event)| match event {
            MoverEvent::Network(envelope) => Some(envelope),
            _ => None,
        })
        .unwrap();
    assert_eq!(reply.metadata.origin.id, b_peer.id);
    assert_eq!(reply.metadata.recipient.id, a_peer.id);
    assert_eq!(reply.metadata.request.context, context());
    let offline = UdpMover::offline(address(1700)).unwrap();
    assert!(offline.local_addr().is_none());
    let ipv6 = bind_family("[::1]:0".parse().unwrap()).unwrap();
    assert!(ipv6.local_addr().unwrap().is_ipv6());
    // Separate IPv4 bind at the IPv6-only socket's port must remain possible.
    let ipv4 = bind_family(address(ipv6.local_addr().unwrap().port())).unwrap();
    assert!(ipv4.local_addr().unwrap().is_ipv4());
    a.suspend_network().unwrap();
    b.suspend_network().unwrap();
}
