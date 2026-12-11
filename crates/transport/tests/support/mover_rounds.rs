//! UNRUN same-ask and carried-origin regression source for mover_contract.
use airgraph_core::contract::*;
use airgraph_transport::udp::{MoverEvent, MoverOutput, UdpMover};
use airgraph_wire::mover_frame::{FrameKind, decode_frame};
use airgraph_wire::recognition::{Bloom, Recognition};
use airgraph_wire::schema::{Placement, Response, Verb};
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
            bloom: Box::new(Bloom::empty([8; 16])),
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
    let get = nodes[0].tick(now).unwrap();
    let incoming_get = incoming(drive(nodes, vec![(0, get)], now, None).await, 1);
    let (holder, request) = if let Some(carrier) = carrier {
        let Verb::Forward { message, .. } =
            airgraph_wire::decode_verb(incoming_get.body.as_slice()).unwrap()
        else {
            panic!("expected ordinary FORWARD");
        };
        let accept = nodes[1]
            .finish_request(incoming_get.metadata, true, now)
            .unwrap();
        drive(nodes, vec![(1, accept)], now, None).await;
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
        )
    } else {
        (1, incoming_get)
    };
    assert_eq!(
        request.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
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
    request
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
    let initial = deliver_get(&mut nodes, promoted, carrier, target).await;
    let holder = if carried { 2 } else { 1 };
    let salt = [8; 16];
    nodes[holder]
        .queue(
            envelope(
                initial.metadata,
                Response::RecognitionChallenge { salt }.encode().unwrap(),
            ),
            promoted,
        )
        .unwrap();
    let output = nodes[holder].tick(promoted).unwrap();
    let challenge = incoming(
        drive(&mut nodes, vec![(holder, output)], promoted, None).await,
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
            bloom: Box::new(Bloom::empty(salt)),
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
    nodes[2]
        .queue(
            envelope(target.metadata, Response::Pong.encode().unwrap()),
            now,
        )
        .unwrap();
    let output = nodes[2].tick(now).unwrap();
    let reply = incoming(drive(&mut nodes, vec![(2, output)], now, None).await, 0);
    assert_eq!(reply.metadata.origin, tp);
    assert_eq!(reply.metadata.request, original.request);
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
