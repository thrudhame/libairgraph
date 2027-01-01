use super::*;
use airgraph_wire::recognition::{Bloom, Recognition};

type Seen = (
    [Vec<NetworkEnvelope>; 4],
    Vec<(usize, usize, CarriedResultProof)>,
    Vec<(usize, NetworkCompletion)>,
);

fn fixture_mover(id: u8) -> (UdpMover, Peer) {
    let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = Peer {
        id: [id; 32],
        pointer: mover.start().unwrap(),
    };
    mover
        .activate(
            GenerationContext {
                ring: RingKey {
                    connection: ConnectionId(1),
                    family: AddressFamily::Ipv4,
                },
                generation: Generation(id.into()),
            },
            peer.id,
        )
        .unwrap();
    (mover, peer)
}

fn envelope(metadata: NetworkMetadata, bytes: Vec<u8>) -> NetworkEnvelope {
    let len = bytes.len();
    NetworkEnvelope {
        metadata,
        body: BoundedBytes::new(bytes, ByteLimit(len)).unwrap(),
    }
}

// Only outputs made by the four real movers cross their loopback paths.
fn service(nodes: &mut [UdpMover; 4], source: usize, first: MoverOutput, now: Duration) -> Seen {
    service_filter(nodes, source, first, now, |_, _, _| true)
}

fn service_filter(
    nodes: &mut [UdpMover; 4],
    source: usize,
    first: MoverOutput,
    now: Duration,
    keep: impl Fn(usize, usize, FrameKind) -> bool,
) -> Seen {
    let mut work = VecDeque::from([(source, first)]);
    let mut arrivals: [Vec<NetworkEnvelope>; 4] = std::array::from_fn(|_| Vec::new());
    let mut proofs = Vec::new();
    let mut completions = Vec::new();
    while let Some((from, output)) = work.pop_front() {
        for event in output.events {
            match event {
                MoverEvent::Network(envelope) => arrivals[from].push(envelope),
                MoverEvent::Completion(done) => completions.push((from, done)),
                _ => {}
            }
        }
        for packet in output.datagrams {
            let to = nodes
                .iter()
                .position(|node| node.local_addr() == Some(packet.to))
                .unwrap();
            let observed = nodes[from].local_addr().unwrap();
            let frame = decode_frame(&packet.bytes).unwrap();
            if !keep(from, to, frame.kind) {
                continue;
            }
            if frame.kind == FrameKind::ReplyOpen
                && let (_, Some(proof)) = MessageOpen::decode_reply(&frame.payload).unwrap()
            {
                proofs.push((from, to, proof));
            }
            let next = nodes[to]
                .ingest(&packet.bytes, observed, 300, now)
                .unwrap_or_else(|error| panic!("{from}->{to} {:?}: {error:?}", frame.kind));
            work.push_back((to, next));
        }
    }
    (arrivals, proofs, completions)
}

fn withhold_ordinary_dial(mover: &mut UdpMover, ask: NetworkMetadata, at: Duration) {
    let mut verdict = vec![];
    for step in 0..=MOVER_RETRIES + 2 {
        let at = at + retransmission_timeout(Duration::ZERO) * u32::from(step);
        let out = mover.tick(at).unwrap();
        assert!(
            out.datagrams
                .iter()
                .all(|packet| packet.to == ask.recipient.pointer)
        );
        verdict.extend(out.events.into_iter().filter_map(|event| match event {
            MoverEvent::Completion(completion) => Some(completion),
            _ => None,
        }));
    }
    assert!(
        matches!(&verdict[..], [NetworkCompletion {metadata, outcome: NetworkOutcome::DirectUnreachable}] if *metadata == ask)
    );
}

fn withhold_transfer(
    nodes: &mut [UdpMover; 4],
    sender: usize,
    ask: NetworkMetadata,
    withheld: FrameKind,
    start: Duration,
) -> Duration {
    let rto = retransmission_timeout(Duration::ZERO);
    let mut now = start;
    for _ in 0..3 * (usize::from(MOVER_RETRIES) + 3) {
        let out = nodes[sender].tick(now).unwrap();
        if let Some(done) = out.events.iter().find_map(|event| match event {
            MoverEvent::Completion(done) if done.metadata == ask => Some(done),
            _ => None,
        }) {
            assert_eq!(done.outcome, NetworkOutcome::DirectUnreachable);
            return now;
        }
        service_filter(nodes, sender, out, now, |from, to, kind| {
            from != sender || to != 3 || kind != withheld
        });
        now += rto;
    }
    panic!("the request never received an exact route verdict");
}

#[tokio::test(flavor = "current_thread")]
async fn p2_helper_scope_two_hop_result_and_fallback_share_the_exact_route() {
    routed_chain(ChainCut::Result);
}

#[tokio::test(flavor = "current_thread")]
async fn a06_carried_result_rejects_legacy_body_domain() {
    routed_chain(ChainCut::LegacyResult);
}

#[tokio::test(flavor = "current_thread")]
async fn p2_helper_scope_fallback_expires_at_the_first_relay_cut() {
    routed_chain(ChainCut::FallbackExpiry);
}

#[tokio::test(flavor = "current_thread")]
async fn p2_helper_scope_successor_expires_at_the_first_relay_cut() {
    routed_chain(ChainCut::SuccessorExpiry);
}

#[tokio::test(flavor = "current_thread")]
async fn p2_helper_scope_retirement_releases_one_exact_relay_ingress() {
    routed_chain(ChainCut::Retirement);
}

#[tokio::test(flavor = "current_thread")]
async fn fresh_deposit_on_a_carrier_completes_the_original_token() {
    routed_chain(ChainCut::FreshDeposit);
}

#[tokio::test(flavor = "current_thread")]
async fn admitted_direct_relay_retries_exhaust_then_fallback_carries_get() {
    routed_chain(ChainCut::AdmittedRelayLoss);
}

#[tokio::test(flavor = "current_thread")]
async fn requester_carries_and_gets_data_after_two_unadmitted_open_sequences() {
    routed_chain(ChainCut::RequesterOpenLoss);
}

#[tokio::test(flavor = "current_thread")]
async fn wake_hands_off_to_a_second_helper_when_the_first_dial_fails() {
    routed_chain(ChainCut::WakeFallback);
}

#[tokio::test(flavor = "current_thread")]
async fn carried_register_is_refused_when_origin_validation_has_no_slot() {
    routed_chain(ChainCut::FullOriginValidation);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainCut {
    Result,
    LegacyResult,
    FallbackExpiry,
    SuccessorExpiry,
    Retirement,
    FreshDeposit,
    AdmittedRelayLoss,
    RequesterOpenLoss,
    WakeFallback,
    FullOriginValidation,
}

fn use_legacy_result_domain(
    endpoint: &mut UdpMover,
    ingress: NetworkMetadata,
    bytes: &[u8],
    now: Duration,
) {
    // Emulate a legacy final endpoint on its own validated session, before
    // its ordinary sender emits any frames. Neither carrier changes bytes.
    let reply = endpoint
        .queued
        .iter_mut()
        .find(|reply| reply.wire.reply && reply.metadata.request == ingress.request)
        .unwrap();
    let session = reply.result_proof.unwrap().session;
    reply.result_proof = Some(
        endpoint.sessions[&session]
            .seal_result(
                ResultContext {
                    origin: ingress.origin.id,
                    final_peer: reply.open.sender_id,
                    token: reply.wire.token,
                    round: reply.wire.round,
                    body_digest: airgraph_crypto::digest::hash_raw(bytes),
                },
                now,
            )
            .unwrap(),
    );
}

fn assert_validation_capacity_refuses_registration(
    nodes: &mut [UdpMover; 4],
    input: &NetworkEnvelope,
    final_peer: Peer,
    now: Duration,
) {
    let carrier = Peer {
        id: nodes[2].owner.unwrap().1,
        pointer: nodes[2].local_addr().unwrap(),
    };
    let origin = input.metadata.origin;
    let target = &mut nodes[3];
    let context = target.active_context().unwrap();
    for slot in 0..MAX_SESSION_MESSAGES {
        let mut token = [0; 32];
        token[..8].copy_from_slice(&(slot as u64).to_be_bytes());
        let key = MessageKey {
            session: [0; 16],
            token,
            reply: false,
            round: 0,
        };
        let request = RequestToken {
            context,
            id: RequestId(token),
        };
        target.pending_origins.insert(
            key,
            PendingOrigin {
                open: MessageOpen {
                    sender_id: origin.id,
                    recipient_id: final_peer.id,
                    forwarded_for: Some(origin.pointer),
                    carrier_id: Some(carrier.id),
                    body_bytes: 1,
                    round: 0,
                },
                opened_at: now,
                key,
                metadata: NetworkMetadata {
                    request,
                    origin,
                    recipient: final_peer,
                    path: NetworkPath::Carried { carrier },
                    ..input.metadata
                },
                probe: OriginProbe::begin(request, origin, carrier, 0, now).unwrap(),
                last: None,
                attempts: 0,
            },
        );
    }
    let out = nodes[2].tick(now).unwrap();
    let hello = out
        .datagrams
        .into_iter()
        .find(|p| p.to == final_peer.pointer)
        .unwrap();
    let mut packets = VecDeque::from([(2, hello)]);
    let mut refused = false;
    while let Some((from, packet)) = packets.pop_front() {
        let to = if from == 2 { 3 } else { 2 };
        let observed = nodes[from].local_addr().unwrap();
        let out = nodes[to].ingest(&packet.bytes, observed, 300, now).unwrap();
        for event in out.events {
            assert!(!matches!(event, MoverEvent::Network(_)));
            refused |= to == 2
                && matches!(event, MoverEvent::Completion(c)
                if c.metadata.request == input.metadata.request && c.outcome == NetworkOutcome::Refused);
        }
        packets.extend(out.datagrams.into_iter().map(|packet| (to, packet)));
    }
    assert!(
        refused,
        "exhausted origin validation must refuse the sender"
    );
    assert_eq!(nodes[3].pending_origins.len(), MAX_SESSION_MESSAGES);
    assert_eq!(nodes[3].reassembly_bytes(), 0);
}

fn routed_chain(cut: ChainCut) {
    let (r, requester) = fixture_mover(1);
    let (a, first) = fixture_mover(2);
    let (b, second) = fixture_mover(3);
    let (f, final_peer) = fixture_mover(4);
    let mut nodes = [r, a, b, f];
    for node in &mut nodes {
        node.enable_activity();
    }
    let ask = NetworkMetadata {
        request: RequestToken {
            context: nodes[0].active_context().unwrap(),
            id: RequestId([25; 32]),
        },
        origin: requester,
        recipient: final_peer,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    };
    let shelf = Placement::new([0; 32], 4).unwrap();
    let fingerprint = [8; 16];
    let salt = [7; 16];
    let find = match cut {
        ChainCut::SuccessorExpiry | ChainCut::AdmittedRelayLoss | ChainCut::RequesterOpenLoss => {
            Verb::Get {
                shelf,
                recognition: Recognition::Fingerprint(fingerprint),
            }
        }
        ChainCut::FreshDeposit => Verb::Deposit {
            shelf,
            snapshot: fingerprint,
            epoch: 0,
            boxes: vec![vec![
                1;
                airgraph_wire::schema::derive_box_geometry()
                    .unwrap()
                    .box_bytes
            ]],
        },
        ChainCut::WakeFallback => Verb::Wake { shelf, fingerprint },
        ChainCut::FullOriginValidation => Verb::Register {
            shelf,
            write_depth: 5,
            epoch: 0,
        },
        _ => Verb::FindNode { target: [8; 32] },
    };
    let wrap = |hop| Verb::Forward {
        to: final_peer.pointer,
        hops_left: hop,
        message: Box::new(find.clone()),
    };
    let mut first_at = Duration::from_secs(3);
    if cut == ChainCut::RequesterOpenLoss {
        let warm = NetworkMetadata {
            request: RequestToken {
                id: RequestId([24; 32]),
                ..ask.request
            },
            ..ask
        };
        nodes[0]
            .queue(envelope(warm, Verb::Ping.encode().unwrap()), Duration::ZERO)
            .unwrap();
        let out = nodes[0].tick(Duration::ZERO).unwrap();
        let ping = service(&mut nodes, 0, out, Duration::ZERO).0[3]
            .pop()
            .unwrap();
        nodes[3]
            .queue(
                envelope(ping.metadata, Response::Pong.encode().unwrap()),
                Duration::ZERO,
            )
            .unwrap();
        let out = nodes[3].tick(Duration::ZERO).unwrap();
        let pong = service(&mut nodes, 3, out, Duration::ZERO).0[0]
            .pop()
            .unwrap();
        nodes[0]
            .finish_request(pong.metadata, true, Duration::ZERO)
            .unwrap();
        nodes[0]
            .queue(envelope(ask, find.encode().unwrap()), Duration::ZERO)
            .unwrap();
        first_at = withhold_transfer(&mut nodes, 0, ask, FrameKind::RequestOpen, Duration::ZERO);
    } else if cut != ChainCut::FreshDeposit {
        nodes[0]
            .queue(envelope(ask, find.encode().unwrap()), Duration::ZERO)
            .unwrap();
        withhold_ordinary_dial(&mut nodes[0], ask, Duration::ZERO);
    }
    nodes[0]
        .queue_owned_effect(
            envelope(
                NetworkMetadata {
                    recipient: first,
                    ..ask
                },
                wrap(6).encode().unwrap(),
            ),
            first_at,
            Producer::MoverApi,
            None,
            (cut == ChainCut::FreshDeposit).then_some(final_peer),
        )
        .map(|admission| assert!(matches!(admission, QueueAdmission::Queued)))
        .unwrap();
    let out = nodes[0].tick(first_at).unwrap();
    let a_input = service(&mut nodes, 0, out, first_at).0[1].pop().unwrap();
    let out = nodes[1]
        .finish_request(a_input.metadata, true, first_at)
        .unwrap();
    service(&mut nodes, 1, out, first_at);
    let downstream = NetworkMetadata {
        recipient: final_peer,
        path: NetworkPath::Carried { carrier: first },
        ..a_input.metadata
    };
    nodes[1]
        .queue(envelope(downstream, find.encode().unwrap()), first_at)
        .unwrap();
    let now = if cut == ChainCut::AdmittedRelayLoss {
        withhold_transfer(&mut nodes, 1, downstream, FrameKind::RequestPart, first_at)
    } else {
        withhold_ordinary_dial(&mut nodes[1], downstream, first_at);
        first_at + Duration::from_secs(3)
    };
    assert!(matches!(
        nodes[1]
            .queue_owned_effect(
                envelope(
                    NetworkMetadata {
                        recipient: second,
                        ..downstream
                    },
                    wrap(5).encode().unwrap()
                ),
                now,
                Producer::MoverApi,
                None,
                Some(final_peer)
            )
            .unwrap(),
        QueueAdmission::Queued
    ));
    let out = nodes[1].tick(now).unwrap();
    let b_input = service(&mut nodes, 1, out, now).0[2].pop().unwrap();
    assert_eq!(b_input.metadata.origin, requester);
    assert_eq!(
        b_input.metadata.path,
        NetworkPath::Carried { carrier: first }
    );
    assert_eq!(decode_verb(b_input.body.as_slice()).unwrap(), wrap(5));
    let out = nodes[2]
        .finish_request(b_input.metadata, true, now)
        .unwrap();
    if cut != ChainCut::WakeFallback {
        service(&mut nodes, 2, out, now);
    }
    nodes[2]
        .queue(
            envelope(
                NetworkMetadata {
                    recipient: final_peer,
                    path: NetworkPath::Carried { carrier: second },
                    ..b_input.metadata
                },
                find.encode().unwrap(),
            ),
            now,
        )
        .unwrap();
    if cut == ChainCut::FullOriginValidation {
        assert_validation_capacity_refuses_registration(&mut nodes, &b_input, final_peer, now);
        // Move the existing refusal on each authenticated upstream leg.
        for (helper, input) in [(2, &b_input), (1, &a_input)] {
            nodes[helper]
                .queue(
                    envelope(
                        input.metadata,
                        Response::Refused { closer: vec![] }.encode().unwrap(),
                    ),
                    now,
                )
                .unwrap();
            let out = nodes[helper].tick(now).unwrap();
            let (_, _, done) = service(&mut nodes, helper, out, now);
            assert!(done.iter().any(|(at, done)| {
                *at == helper - 1
                    && done.metadata.request.id == ask.request.id
                    && done.outcome == NetworkOutcome::Refused
            }));
        }
        return;
    }
    let out = nodes[2].tick(now).unwrap();
    let f_input = service(&mut nodes, 2, out, now).0[3].pop().unwrap();
    if cut == ChainCut::Retirement {
        let a_key = nodes[1]
            .incoming
            .iter()
            .find(|(_, incoming)| incoming.metadata == a_input.metadata)
            .map(|(key, _)| *key)
            .unwrap();
        let b_key = nodes[2]
            .incoming
            .iter()
            .find(|(_, incoming)| incoming.metadata == b_input.metadata)
            .map(|(key, _)| *key)
            .unwrap();
        assert_eq!(nodes[1].assembly.active_messages(), 1);
        assert_eq!(nodes[2].assembly.active_messages(), 1);
        assert!(nodes[1].relay_successor(a_key).is_some());
        assert!(nodes[2].relay_successor(b_key).is_some());
        nodes[1].retire_scope_ingress(a_input.metadata);
        assert_eq!(nodes[1].assembly.active_messages(), 0);
        assert!(nodes[1].relay_successor(a_key).is_none());
        assert!(nodes[2].relay_successor(b_key).is_some());
        assert_eq!(nodes[2].assembly.active_messages(), 1);
        assert_eq!(
            nodes[2].incoming.get(&b_key).unwrap().metadata.origin,
            requester
        );
        return;
    }
    assert_eq!(f_input.metadata.origin, requester);
    assert_eq!(
        f_input.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    let receipt = nodes[3]
        .finish_request(f_input.metadata, true, now)
        .unwrap();
    service(&mut nodes, 3, receipt, now);
    if cut == ChainCut::WakeFallback {
        assert_eq!(decode_verb(f_input.body.as_slice()).unwrap(), find);
        assert!(!nodes[1].relay_ingress_present(a_input.metadata));
        assert!(!nodes[2].relay_ingress_present(b_input.metadata));
        return;
    }
    if cut == ChainCut::FallbackExpiry {
        let cut = first_at + Duration::from_secs(REQUEST_LIFETIME_SECS);
        assert!(
            nodes[1]
                .tick(cut - Duration::from_millis(1))
                .unwrap()
                .events
                .is_empty()
        );
        let retired = nodes[1].tick(cut).unwrap();
        assert!(
            matches!(retired.events.as_slice(), [MoverEvent::Completion(NetworkCompletion { metadata, outcome: NetworkOutcome::GaveUp })]
            if metadata.request == a_input.metadata.request && metadata.recipient == second)
        );
        assert!(retired.datagrams.is_empty());
        assert_eq!(nodes[1].outbound_transfers(), 0);
        assert!(nodes[1].tick(cut).unwrap().events.is_empty());
        return;
    }
    let result = match cut {
        ChainCut::SuccessorExpiry => Response::RecognitionChallenge { salt },
        ChainCut::FreshDeposit => Response::Accepted,
        ChainCut::AdmittedRelayLoss | ChainCut::RequesterOpenLoss => Response::Data(Verb::Data {
            shelf,
            snapshot: fingerprint,
            boxes: vec![vec![
                42;
                airgraph_wire::schema::derive_box_geometry()
                    .unwrap()
                    .box_bytes
            ]],
        }),
        _ => Response::Nodes(vec![]),
    };
    let bytes = result.encode().unwrap();
    nodes[3]
        .queue(envelope(f_input.metadata, bytes.clone()), now)
        .unwrap();
    if cut == ChainCut::LegacyResult {
        use_legacy_result_domain(&mut nodes[3], f_input.metadata, &bytes, now);
    }
    let out = nodes[3].tick(now).unwrap();
    let (mut arrivals, proof, _) = service(&mut nodes, 3, out, now);
    let b_reply = arrivals[2].pop().unwrap();
    assert_eq!(b_reply.metadata.origin, final_peer);
    nodes[2]
        .queue(
            NetworkEnvelope {
                metadata: b_input.metadata,
                body: b_reply.body,
            },
            now,
        )
        .unwrap();
    assert!(
        !nodes[2]
            .outgoing
            .values()
            .any(|owner| owner.relay.is_some())
    );
    assert_eq!(nodes[2].assembly.active_messages(), 0);
    nodes[2]
        .finish_request(b_reply.metadata, true, now)
        .unwrap();
    let out = nodes[2].tick(now).unwrap();
    let (mut arrivals, second_proof, _) = service(&mut nodes, 2, out, now);
    let a_reply = arrivals[1].pop().unwrap();
    assert_eq!(a_reply.metadata.origin, final_peer);
    let owner = nodes[1]
        .outgoing
        .values()
        .find(|owner| owner.metadata.request == a_input.metadata.request && owner.relay.is_some())
        .unwrap();
    assert_eq!(owner.born, first_at, "fallback renewed the carrier owner");
    nodes[1]
        .queue(
            NetworkEnvelope {
                metadata: a_input.metadata,
                body: a_reply.body,
            },
            now,
        )
        .unwrap();
    assert!(
        !nodes[1]
            .outgoing
            .values()
            .any(|owner| owner.relay.is_some())
    );
    assert_eq!(nodes[1].assembly.active_messages(), 0);
    nodes[1]
        .finish_request(a_reply.metadata, true, now)
        .unwrap();
    let requester_owner = nodes[0]
        .outgoing
        .iter()
        .find(|(_, owner)| owner.metadata.request == ask.request)
        .map(|(key, owner)| (*key, owner.born));
    let out = nodes[1].tick(now).unwrap();
    let (mut arrivals, first_proof, _) = service(&mut nodes, 1, out, now);
    if cut == ChainCut::LegacyResult {
        assert_eq!(proof.len(), 1);
        assert_eq!(second_proof.as_slice(), &[(2, 1, proof[0].2)]);
        assert_eq!(first_proof.as_slice(), &[(1, 0, proof[0].2)]);
        assert!(arrivals[0].is_empty(), "legacy proof delivered a result");
        let (key, born) = requester_owner.expect("validated ask owned before reply");
        assert_eq!(nodes[0].outgoing[&key].born, born);
        return;
    }
    let result = arrivals[0].pop().unwrap();
    assert_eq!(result.metadata.request, ask.request);
    assert_eq!(result.metadata.origin, final_peer);
    assert_eq!(
        result.metadata.path,
        NetworkPath::Carried { carrier: first }
    );
    assert_eq!(result.body.as_slice(), bytes);
    if matches!(
        cut,
        ChainCut::AdmittedRelayLoss | ChainCut::RequesterOpenLoss
    ) {
        assert_eq!(nodes[3].take_served().len(), 1);
        for relay in &mut nodes[1..3] {
            assert!(relay.take_served().is_empty());
        }
    }
    let [(3, 2, proof)] = proof.as_slice() else {
        panic!("final result did not use its validated carrier")
    };
    assert_eq!(second_proof, [(2, 1, *proof)]);
    assert_eq!(first_proof, [(1, 0, *proof)]);
    assert!(!nodes[0].closed_result_dispatch(result.metadata));
    if cut == ChainCut::SuccessorExpiry {
        let prior = nodes[1]
            .incoming
            .iter()
            .find(|(_, incoming)| incoming.metadata == a_input.metadata)
            .map(|(key, _)| *key)
            .unwrap();
        assert!(nodes[1].relay_successor(prior).is_none());
        assert_eq!(nodes[1].assembly.active_messages(), 0);
        let now = now + Duration::from_millis(1);
        let continuation = Verb::Get {
            shelf,
            recognition: Recognition::Bloom {
                fingerprint,
                bloom: Box::new(Bloom::empty(salt, MIN_BLOOM_BITS).unwrap()),
            },
        };
        let wrap = |hops_left| Verb::Forward {
            to: final_peer.pointer,
            hops_left,
            message: Box::new(continuation.clone()),
        };
        nodes[0]
            .queue(
                envelope(
                    NetworkMetadata {
                        recipient: first,
                        ..ask
                    },
                    wrap(6).encode().unwrap(),
                ),
                now,
            )
            .unwrap();
        nodes[0].finish_request(result.metadata, true, now).unwrap();
        let out = nodes[0].tick(now).unwrap();
        let next = service(&mut nodes, 0, out, now).0[1].pop().unwrap();
        assert_eq!(next.metadata.request, a_input.metadata.request);
        assert_ne!(next.metadata.reverse_path, a_input.metadata.reverse_path);
        let out = nodes[1].finish_request(next.metadata, true, now).unwrap();
        service(&mut nodes, 1, out, now);
        let forward = NetworkMetadata {
            recipient: second,
            path: NetworkPath::Carried { carrier: first },
            ..next.metadata
        };
        assert!(matches!(
            nodes[1]
                .queue_owned_effect(
                    envelope(forward, wrap(5).encode().unwrap()),
                    now,
                    Producer::MoverApi,
                    None,
                    Some(final_peer)
                )
                .unwrap(),
            QueueAdmission::Queued
        ));
        let out = nodes[1].tick(now).unwrap();
        let next_at_b = service(&mut nodes, 1, out, now).0[2].pop().unwrap();
        let next_key = nodes[1]
            .incoming
            .iter()
            .find(|(_, incoming)| incoming.metadata == next.metadata)
            .map(|(key, _)| *key)
            .unwrap();
        assert!(nodes[1].relay_successor(prior).is_none());
        assert!(nodes[1].relay_successor(next_key).is_some());
        assert_eq!(nodes[1].assembly.active_messages(), 1);
        assert_eq!(decode_verb(next_at_b.body.as_slice()).unwrap(), wrap(5));
        let out = nodes[2]
            .finish_request(next_at_b.metadata, true, now)
            .unwrap();
        service(&mut nodes, 2, out, now);
        let cut = first_at + Duration::from_secs(REQUEST_LIFETIME_SECS);
        assert_eq!(nodes[1].next_deadline(now), Some(cut));
        let expired = nodes[1].tick(cut).unwrap();
        assert!(
            matches!(expired.events.as_slice(), [MoverEvent::Completion(NetworkCompletion { metadata, outcome: NetworkOutcome::GaveUp })] if *metadata == forward)
        );
        assert!(expired.datagrams.is_empty());
    }
}
