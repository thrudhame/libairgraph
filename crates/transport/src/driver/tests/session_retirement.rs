use super::*;
use crate::{
    parts::retransmission_timeout,
    trace::{AskDecision, PolicyObservation},
    udp::{
        Datagram,
        tests::{queue_undecodable_reply_for_test, response},
    },
};
use airgraph_wire::{
    mover_frame::{FrameKind, decode_frame},
    schema::{NodeInfo, Response, Verb},
    v0::{MOVER_RETRIES, REQUEST_LIFETIME_SECS, SESSION_LIFETIME_SECS},
};
use std::net::SocketAddr;

const EXPIRY: Duration = Duration::from_secs(SESSION_LIFETIME_SECS);

fn ping(context: GenerationContext, origin: Peer, recipient: Peer) -> NetworkEnvelope {
    let body = Verb::Ping.encode().unwrap();
    let len = body.len();
    NetworkEnvelope {
        metadata: NetworkMetadata {
            request: RequestToken {
                context,
                id: RequestId([0x33; 32]),
            },
            origin,
            recipient,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        },
        body: BoundedBytes::new(body, ByteLimit(len)).unwrap(),
    }
}

async fn live_join() -> (tempfile::TempDir, Node, UdpMover, RequestToken) {
    let (directory, node, peer, token, _) = live_join_at(EXPIRY - Duration::from_secs(1)).await;
    (directory, node, peer, token)
}

async fn live_join_at(
    promoted_at: Duration,
) -> (tempfile::TempDir, Node, UdpMover, RequestToken, Datagram) {
    let directory = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pointer = socket.local_addr().unwrap();
    drop(socket);
    let mut peer = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let remote = Peer {
        id: [0x43; 32],
        pointer: peer.start().unwrap(),
    };
    let mut node = network_node(
        directory.path().join("reader"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![remote.pointer],
        },
    );
    node.enable_observations();
    node.start().await.unwrap();
    let ctx = node.core.context_for(ring).unwrap();
    let local = node.core.peer_for(ring).unwrap();
    peer.activate(ctx, remote.id).unwrap();

    // Exchange only exact mover-generated loopback datagrams. The normal Ping
    // opener proves the responder session before the core issues its own ask.
    let now = Duration::ZERO;
    let mut packet = peer
        .queue(ping(ctx, remote, local), now)
        .and_then(|()| peer.tick(now))
        .unwrap()
        .datagrams
        .pop()
        .unwrap();
    for kind in [FrameKind::Hello, FrameKind::Confirm, FrameKind::RequestOpen] {
        assert_eq!(decode_frame(&packet.bytes).unwrap().kind, kind);
        let mut output = node
            .movers
            .get_mut(&ring)
            .unwrap()
            .ingest(&packet.bytes, remote.pointer, 300, now)
            .unwrap();
        let response = output.datagrams.pop().unwrap();
        node.handle_output(ring, Some(ctx), output).await.unwrap();
        packet = peer
            .ingest(&response.bytes, pointer, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
    }

    // Leave a real core-owned FIND_NODE open on that session.
    make_join_due(&mut node, ring);
    node.advance_calendar().unwrap();
    let mover = node.movers.get_mut(&ring).unwrap();
    let datagram = take_frame(mover.tick(promoted_at).unwrap(), FrameKind::RequestOpen);
    let open = decode_frame(&datagram.bytes).unwrap();
    assert_eq!(open.kind, FrameKind::RequestOpen);
    assert_eq!(mover.outbound_transfers(), 1);
    let token = RequestToken {
        context: ctx,
        id: RequestId(open.token),
    };
    (directory, node, peer, token, datagram)
}

fn take_frame(output: MoverOutput, kind: FrameKind) -> Datagram {
    output
        .datagrams
        .into_iter()
        .find(|packet| decode_frame(&packet.bytes).unwrap().kind == kind)
        .unwrap_or_else(|| panic!("the mover did not produce {kind:?}"))
}

fn expire_at_enqueue(node: &mut Node, peer: &UdpMover, ctx: GenerationContext) {
    let local = node.core.peer_for(ctx.ring).unwrap();
    let remote = Peer {
        id: [0x43; 32],
        pointer: peer.local_addr().unwrap(),
    };
    let mover = node.movers.get_mut(&ctx.ring).unwrap();
    mover.queue(ping(ctx, local, remote), EXPIRY).unwrap();
    assert_eq!(
        mover.outbound_transfers(),
        1,
        "only the newly queued Ping remains"
    );
}

async fn assert_join_completed_once(node: &mut Node, token: RequestToken) {
    let ring = token.context.ring;
    for _ in 0..2 {
        let output = node.movers.get_mut(&ring).unwrap().tick(EXPIRY).unwrap();
        node.handle_output(ring, Some(token.context), output)
            .await
            .unwrap();
    }
    let facts = request_path_facts(node);
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact.stage == "completion" && fact.token == Some(token.id.0))
            .map(|fact| (fact.context, fact.reason))
            .collect::<Vec<_>>(),
        [(Some(token.context), "gave_up")],
        "the core must receive the original completion exactly once"
    );
    assert_eq!(
        node.events.iter().filter(|event| matches!(event, Output::Event(OwnedEvent { event: NodeEvent::LocalReady { ring: ready, .. }, .. }) if *ready == ring)).count(),
        1,
        "the owning join must settle on the resulting GaveUp"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn enqueue_expiry_survives_driver_session_sync() {
    let (_directory, mut node, peer, token) = live_join().await;
    expire_at_enqueue(&mut node, &peer, token.context);
    let before = node.step_sequence;
    node.sync_network_and_drain().unwrap();
    assert_eq!(
        node.step_sequence,
        before + 1,
        "driver applied the invalidation before tick"
    );
    assert_join_completed_once(&mut node, token).await;
}

#[tokio::test(flavor = "current_thread")]
async fn tick_expiry_completes_join_without_intervening_sync() {
    let (_directory, mut node, _peer, token) = live_join().await;
    assert_join_completed_once(&mut node, token).await;
}

#[tokio::test(flavor = "current_thread")]
async fn generation_retirement_discards_pending_session_completion() {
    let (_directory, mut node, peer, token) = live_join().await;
    expire_at_enqueue(&mut node, &peer, token.context);
    let local = node.core.peer_for(token.context.ring).unwrap();
    let mover = node.movers.get_mut(&token.context.ring).unwrap();
    let successor = context(token.context.generation.0 + 1);
    mover.activate(successor, local.id).unwrap();
    assert_eq!(mover.active_context(), Some(successor));
    assert!(!mover.tick(EXPIRY).unwrap().events.iter().any(|event| matches!(event, MoverEvent::Completion(completion) if completion.metadata.request == token)), "no completion may cross the generation fence");
}

fn tick_join(node: &mut Node, ctx: GenerationContext, at: Duration) -> MoverOutput {
    node.clock.origin -= at.saturating_sub(node.clock.monotonic().0);
    let mover = node.movers.get_mut(&ctx.ring).unwrap();
    let output = mover.tick(at).unwrap();
    collect_mover_observations(&mut node.events, ctx.ring, mover);
    output
}

async fn finish_join_expiry(
    node: &mut Node,
    token: RequestToken,
    cut: Duration,
    expected: &[&str],
) {
    let ctx = token.context;
    for at in [cut, cut.max(EXPIRY) + Duration::from_secs(1)] {
        let output = tick_join(node, ctx, at);
        node.handle_output(ctx.ring, Some(ctx), output)
            .await
            .unwrap();
        assert_eq!(node.core.network_ownership_for_test(), Default::default());
    }
    let outcomes: Vec<_> = request_path_facts(node)
        .into_iter()
        .filter(|fact| fact.stage == "completion" && fact.token == Some(token.id.0))
        .map(|fact| fact.reason)
        .collect();
    assert_eq!(outcomes, expected);
}

#[tokio::test(flavor = "current_thread")]
async fn join_lifetime_ends_once_while_active_queued_for_redial_or_handshaking() {
    let lifetime = Duration::from_secs(REQUEST_LIFETIME_SECS);
    for state in ["active", "queued", "handshake"] {
        let (_directory, mut node, _peer, token, _) = live_join_at(Duration::ZERO).await;
        assert_eq!(
            node.core.network_ownership_for_test().attempts,
            [("FIND_NODE", 1)].into()
        );
        assert_eq!(node.core.network_ownership_for_test().foreground_asks, 0);
        assert_eq!(node.core.network_ownership_for_test().directory_flights, 0);
        if state != "active" {
            let rto = Duration::from_secs(2);
            let retries = u32::from(MOVER_RETRIES) + 1;
            for retry in 1..=retries {
                let output = tick_join(&mut node, token.context, rto * retry);
                assert!(!output.events.iter().any(|event| matches!(event,
                        MoverEvent::Completion(done) if done.metadata.request == token)));
            }
            assert!(request_path_facts(&node).iter().any(|fact| {
                fact.stage == "mover_reresolved"
                    && fact.reason == "open_retries"
                    && fact.token == Some(token.id.0)
            }));
            if state == "handshake" {
                // The requeued round still owns its original promotion cut.
                let ctx = token.context;
                let now = rto * (retries + 1);
                for _ in 0..2 {
                    let output = tick_join(&mut node, ctx, now);
                    node.handle_output(ctx.ring, Some(ctx), output)
                        .await
                        .unwrap();
                }
                assert!(
                    request_path_facts(&node).iter().any(|fact| {
                        fact.stage == "handshake_attempt" && fact.reason == "hello"
                    })
                );
            }
        }
        finish_join_expiry(&mut node, token, lifetime, &["gave_up"]).await;
    }
}

fn admit_direct_request(
    mover: &mut UdpMover,
    peer: &mut UdpMover,
    open: Datagram,
    clock: ClockSample,
) -> NetworkEnvelope {
    let local = mover.local_addr().unwrap();
    let carrier = peer.local_addr().unwrap();
    let now = clock.monotonic.0;
    let wall = clock.wall.0.as_secs();
    let admitted = take_frame(
        peer.ingest(&open.bytes, local, wall, now).unwrap(),
        FrameKind::MessageAdmitted,
    );
    let part = take_frame(
        mover.ingest(&admitted.bytes, carrier, wall, now).unwrap(),
        FrameKind::RequestPart,
    );
    peer.ingest(&part.bytes, local, wall, now)
        .unwrap()
        .events
        .into_iter()
        .find_map(|event| match event {
            MoverEvent::Network(ask) => Some(ask),
            _ => None,
        })
        .unwrap()
}

fn next_reply_part(mover: &mut UdpMover, peer: &mut UdpMover, clock: ClockSample) -> Datagram {
    let local = mover.local_addr().unwrap();
    let carrier = peer.local_addr().unwrap();
    let now = clock.monotonic.0;
    let wall = clock.wall.0.as_secs();
    let open = take_frame(peer.tick(now).unwrap(), FrameKind::ReplyOpen);
    let admitted = take_frame(
        mover.ingest(&open.bytes, carrier, wall, now).unwrap(),
        FrameKind::MessageAdmitted,
    );
    take_frame(
        peer.ingest(&admitted.bytes, local, wall, now).unwrap(),
        FrameKind::ReplyPart,
    )
}

#[tokio::test(flavor = "current_thread")]
async fn join_lifetime_ends_once_while_active_through_a_carrier() {
    let (_directory, mut node, mut peer, boot, open) = live_join_at(Duration::ZERO).await;
    let ctx = boot.context;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = Peer {
        id: [0x44; 32],
        pointer: socket.local_addr().unwrap(),
    };
    let clock = node.clock.sample().unwrap();
    let mover = node.movers.get_mut(&ctx.ring).unwrap();
    let ask = admit_direct_request(mover, &mut peer, open, clock).metadata;
    peer.queue(
        response(
            ask,
            Response::Nodes(vec![NodeInfo {
                id: target.id,
                pointer: target.pointer,
            }]),
        ),
        clock.monotonic.0,
    )
    .unwrap();
    let part = next_reply_part(mover, &mut peer, clock);
    let reply = mover
        .ingest(
            &part.bytes,
            peer.local_addr().unwrap(),
            clock.wall.0.as_secs(),
            clock.monotonic.0,
        )
        .unwrap();
    node.handle_output_at(ctx.ring, Some(ctx), reply, Some(clock))
        .await
        .unwrap();
    let reach = request_path_facts(&node)
        .into_iter()
        .find(|fact| fact.stage == "driver_handoff" && fact.pointer == target.pointer)
        .unwrap();
    let token = RequestToken {
        context: ctx,
        id: RequestId(reach.token.unwrap()),
    };
    assert_ne!(token, boot);
    let start = node.clock.monotonic().0;
    let rto = retransmission_timeout(Duration::ZERO);
    let mut promoted = None;
    for retry in 0..=u32::from(MOVER_RETRIES) + 3 {
        let now = start + rto * retry;
        let output = tick_join(&mut node, ctx, now);
        node.handle_output(ctx.ring, Some(ctx), output)
            .await
            .unwrap();
        if request_path_facts(&node).iter().any(|fact| {
            fact.stage == "transfer_reserved"
                && fact.token == reach.token
                && fact.pointer == peer.local_addr().unwrap()
        }) {
            promoted = Some(now);
            break;
        }
    }
    let promoted = promoted.expect("the carried join request must be active");
    assert_eq!(
        node.core.network_ownership_for_test().attempts,
        [("FIND_NODE", 1)].into()
    );
    finish_join_expiry(
        &mut node,
        token,
        promoted + Duration::from_secs(REQUEST_LIFETIME_SECS),
        &["direct_unreachable", "gave_up"],
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn review_round3_socket_replacement_settles_delivered_and_undelivered_requests() {
    for delivered in [true, false] {
        let (_directory, mut node, mut peer, token, open) = live_join_at(Duration::ZERO).await;
        let ring = token.context.ring;
        if delivered {
            let remote = peer.local_addr().unwrap();
            let clock = node.clock.sample().unwrap();
            let ask =
                admit_direct_request(node.movers.get_mut(&ring).unwrap(), &mut peer, open, clock)
                    .metadata;
            assert_eq!(ask.request, token);
            let receipt = take_frame(
                peer.finish_request(ask, true, clock.monotonic.0).unwrap(),
                FrameKind::FinalDelivered,
            );
            node.ingest_received(ring, Ok(DatagramRead::Received(receipt.bytes, remote)))
                .await
                .unwrap();
        }
        assert_eq!(
            node.core.network_ownership_for_test().attempts,
            [("FIND_NODE", 1)].into(),
            "the real core request remains pending before replacement",
        );
        let mover = node.movers.get_mut(&ring).unwrap();
        mover.reopen_socket().unwrap();
        let events = mover.take_recovery_events();
        let outcomes: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                MoverEvent::Completion(done) if done.metadata.request == token => {
                    Some(done.outcome)
                }
                _ => None,
            })
            .collect();
        node.handle_output(
            ring,
            Some(token.context),
            MoverOutput {
                datagrams: vec![],
                events,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            node.core.network_ownership_for_test(),
            Default::default(),
            "socket replacement must not strand a delivered core attempt",
        );
        assert_eq!(
            outcomes,
            [if delivered {
                NetworkOutcome::GaveUp
            } else {
                NetworkOutcome::DirectUnreachable
            }]
        );
        assert_eq!(
            node.events.iter().filter(|event| matches!(event,
                Output::Event(OwnedEvent { event: NodeEvent::LocalReady { ring: ready, .. }, .. })
                    if *ready == ring
            )).count(),
            1,
            "the original own-ID walk must settle exactly once",
        );
        assert!(
            node.movers
                .get_mut(&ring)
                .unwrap()
                .take_recovery_events()
                .is_empty()
        );
        node.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn undecodable_reply_preserves_join_until_one_lifetime_completion() {
    let (_directory, mut node, mut peer, token, open) = live_join_at(Duration::ZERO).await;
    let ring = token.context.ring;
    let remote = peer.local_addr().unwrap();
    let clock = node.clock.sample().unwrap();
    let ask =
        admit_direct_request(node.movers.get_mut(&ring).unwrap(), &mut peer, open, clock).metadata;
    assert_eq!(ask.request, token);
    let delivered = take_frame(
        peer.finish_request(ask, true, clock.monotonic.0).unwrap(),
        FrameKind::FinalDelivered,
    );
    node.ingest_received(ring, Ok(DatagramRead::Received(delivered.bytes, remote)))
        .await
        .unwrap();
    let open = node.core.network_ownership_for_test();
    assert_eq!(open.attempts, [("FIND_NODE", 1)].into());

    queue_undecodable_reply_for_test(&mut peer, ask, clock.monotonic.0);
    let part = next_reply_part(node.movers.get_mut(&ring).unwrap(), &mut peer, clock);
    node.ingest_received(ring, Ok(DatagramRead::Received(part.bytes, remote)))
        .await
        .unwrap();
    assert!(request_path_facts(&node).iter().any(|fact| {
        fact.stage == "inbound_rejected"
            && fact.reason == "wire"
            && fact.reply == Some(true)
            && fact.token == Some(token.id.0)
    }));
    assert_eq!(node.core.network_ownership_for_test(), open);
    assert!(matches!(node.poll_state, PollState::Running));

    finish_join_expiry(
        &mut node,
        token,
        Duration::from_secs(REQUEST_LIFETIME_SECS),
        &["final_delivered", "gave_up"],
    )
    .await;
    let status = node.command(Command::Status).unwrap();
    loop {
        let output = node.poll_output(Duration::ZERO).await.unwrap();
        match output {
            Some(Output::Event(OwnedEvent {
                command: Some(id), ..
            })) if id == status => break,
            Some(_) => {}
            None => panic!("poll did not deliver the status after the rejected reply"),
        }
    }
}

fn reach_peer(context: GenerationContext, id: u8) -> (UdpMover, Peer) {
    let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = Peer {
        id: [id; 32],
        pointer: mover.start().unwrap(),
    };
    mover.activate(context, peer.id).unwrap();
    (mover, peer)
}

fn ready_for_observed_source(
    node: &mut Node,
    hub: &mut UdpMover,
    remote: Peer,
    mapped_source: SocketAddr,
) -> Datagram {
    let ring = context(0).ring;
    let current = node.core.context_for(ring).unwrap();
    let local = node.core.peer_for(ring).unwrap();
    let clock = node.clock.sample().unwrap();
    let now = clock.monotonic.0;
    let wall = clock.wall.0.as_secs();
    let mover = node.movers.get_mut(&ring).unwrap();
    let mut probe = ping(current, local, remote);
    probe.metadata.request.id = RequestId(remote.id);
    mover.queue(probe, now).unwrap();
    let hello = take_frame(mover.tick(now).unwrap(), FrameKind::Hello);
    let challenge = take_frame(
        hub.ingest(&hello.bytes, mapped_source, wall, now).unwrap(),
        FrameKind::Challenge,
    );
    let confirm = take_frame(
        mover
            .ingest(&challenge.bytes, remote.pointer, wall, now)
            .unwrap(),
        FrameKind::Confirm,
    );
    take_frame(
        hub.ingest(&confirm.bytes, mapped_source, wall, now)
            .unwrap(),
        FrameKind::Ready,
    )
}

async fn observed_pointer_survives_epoch_turn(deferred: bool, same_ip: bool) {
    let root = tempfile::tempdir().unwrap();
    let pointer = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (mut old_hub, first_peer) = reach_peer(context(0), 42);
    let (mut hub, seed) = reach_peer(context(0), 43);
    let ring = context(0).ring;
    let mut options = network_options(
        root.path().join("node"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![seed.pointer],
        },
    );
    options.core.distribution_centre = true;
    let mut node = Node::open(options).unwrap();
    let epoch_cut = airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600;
    let wall = Arc::new(AtomicU64::new(epoch_cut - 1));
    node.clock.wall_override = Some(Arc::clone(&wall));
    node.start().await.unwrap();
    let original = node.core.context_for(ring).unwrap();
    let bound = node.movers[&ring].local_addr().unwrap();
    let old_source = if same_ip {
        std::net::SocketAddr::new(
            bound.ip(),
            if bound.port() == 41001 { 41002 } else { 41001 },
        )
    } else {
        "127.0.0.2:41001".parse().unwrap()
    };
    let first_ready = ready_for_observed_source(&mut node, &mut old_hub, first_peer, old_source);
    let (release, wait) = std::sync::mpsc::channel();
    let parked = deferred.then(|| node.worker.submit(false, move |_| wait.recv()));
    node.ingest_received(
        ring,
        Ok(DatagramRead::Received(
            first_ready.bytes,
            first_peer.pointer,
        )),
    )
    .await
    .unwrap();
    assert_eq!(node.core.peer_for(ring).unwrap().pointer, old_source);
    if !deferred {
        node.wait_foreground().await.unwrap();
    }

    let replacement = ready_for_observed_source(&mut node, &mut hub, seed, bound);
    let replacement_id = decode_frame(&replacement.bytes).unwrap().session;
    wall.store(epoch_cut, Ordering::Relaxed);
    node.ingest_received(
        ring,
        Ok(DatagramRead::Received(replacement.bytes, seed.pointer)),
    )
    .await
    .unwrap();
    if let Some(parked) = parked {
        assert!(node.store_busy() && !node.deferred.is_empty());
        assert_eq!(node.core.context_for(ring), Some(original));
        release.send(()).unwrap();
        parked.await.unwrap().unwrap();
    }
    node.wait_foreground().await.unwrap();
    let current = node.core.context_for(ring).unwrap();
    assert_eq!(node.movers[&ring].active_context(), Some(current));
    assert_eq!(node.movers[&ring].local_addr(), Some(bound));
    let saved = node.store_fixture(|durable| {
        recover_reference_snapshot(&durable.store, ByteLimit(1024 * 1024)).unwrap()
    });
    assert_eq!(saved.rings[0].context, current);
    assert_eq!(saved.rings[0].epoch, 1);
    assert_eq!(
        saved.rings[0].peer.pointer, bound,
        "the checked READY was lost at the epoch turn"
    );
    // The epoch always rotates. The replayed observation only rotates the
    // new generation if it reports an IP change as well.
    let expected_turns = if same_ip { 1 } else { 2 };
    assert_eq!(current.generation.0, original.generation.0 + expected_turns);
    assert_eq!(node.core.peer_for(ring), Some(saved.rings[0].peer));

    hub.activate(current, seed.id).unwrap();
    make_join_due(&mut node, ring);
    node.advance_calendar().unwrap();
    let clock = node.clock.sample().unwrap();
    let mover = node.movers.get_mut(&ring).unwrap();
    let open = take_frame(
        mover.tick(clock.monotonic.0).unwrap(),
        FrameKind::RequestOpen,
    );
    assert_eq!(decode_frame(&open.bytes).unwrap().session, replacement_id);
    let request = admit_direct_request(mover, &mut hub, open, clock);
    assert_eq!(request.metadata.request.context, current);
    assert!(matches!(
        airgraph_wire::decode_verb(request.body.as_slice()),
        Ok(Verb::FindNode { .. })
    ));
    hub.finish_request(request.metadata, true, clock.monotonic.0)
        .unwrap();
    return_reach_reply(
        &mut node,
        &mut hub,
        request.metadata,
        Response::Nodes(vec![]),
    )
    .await;
    pull_box_after_epoch_turn(&mut node, &mut hub, seed, current).await;
    node.wait_foreground().await.unwrap();
    assert!(node.events.iter().any(|output| matches!(
        output, Output::Event(OwnedEvent {
            event: NodeEvent::LocalReady { id, epoch: 1, .. }, ..
        }) if *id == saved.rings[0].peer.id
    )));
}

async fn pull_box_after_epoch_turn(
    node: &mut Node,
    hub: &mut UdpMover,
    seed: Peer,
    context: GenerationContext,
) {
    use airgraph_crypto::digest::hash_canonical;
    use airgraph_wire::recognition::{fingerprint_from_digest, set_fingerprint_preimage};

    let boxed = airgraph_core::census::make_heartbeat(1, 4, &mut OsEntropy).unwrap();
    let paid = boxed.placement().placement();
    let snapshot =
        fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage([boxed.id()])).unwrap());
    let id = boxed.id();
    for _ in 0..64 {
        node.flush_movers().await.unwrap();
        let mut received = false;
        while let Some(DatagramRead::Received(bytes, observed)) = hub.try_datagram().unwrap() {
            received = true;
            let clock = node.clock.sample().unwrap();
            let now = clock.monotonic.0;
            let mut output = hub
                .ingest(&bytes, observed, clock.wall.0.as_secs(), now)
                .unwrap();
            for event in std::mem::take(&mut output.events) {
                let MoverEvent::Network(request) = event else {
                    continue;
                };
                assert_eq!(request.metadata.request.context, context);
                let verb = airgraph_wire::decode_verb(request.body.as_slice()).unwrap();
                let reply = match verb {
                    Verb::FindNode { .. } => Response::Nodes(vec![]),
                    Verb::Register { .. } => Response::Accepted,
                    Verb::Index { shelf, .. } => Response::Listing {
                        entries: vec![],
                        holder: (shelf == paid).then_some(seed.id),
                    },
                    Verb::Get { shelf, .. } => Response::Data(Verb::Data {
                        shelf,
                        snapshot,
                        boxes: if shelf == paid {
                            vec![boxed.bytes().to_vec()]
                        } else {
                            vec![]
                        },
                    }),
                    other => panic!("unexpected request while driving the reader: {other:?}"),
                };
                output.datagrams.extend(
                    hub.finish_request(request.metadata, true, now)
                        .unwrap()
                        .datagrams,
                );
                let body = reply.encode().unwrap();
                let limit = ByteLimit(body.len());
                hub.queue(
                    NetworkEnvelope {
                        metadata: request.metadata,
                        body: BoundedBytes::new(body, limit).unwrap(),
                    },
                    now,
                )
                .unwrap();
            }
            output.datagrams.extend(hub.tick(now).unwrap().datagrams);
            for packet in output.datagrams {
                node.ingest_received(
                    context.ring,
                    Ok(DatagramRead::Received(packet.bytes, seed.pointer)),
                )
                .await
                .unwrap();
            }
            node.wait_foreground().await.unwrap();
        }
        if node.store_fixture(move |durable| {
            durable
                .store
                .box_files()
                .unwrap()
                .any(|file| file.header.role == BoxRole::Tenant && file.header.protocol_id == id)
        }) {
            return;
        }
        assert!(received, "rejoin stopped before the reader fetched the box");
    }
    panic!("the reader never committed the box");
}

#[tokio::test(flavor = "current_thread")]
async fn cgnat_ready_ingress_replays_pointer_for_new_epoch() {
    observed_pointer_survives_epoch_turn(false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn cgnat_ready_deferred_behind_real_receipt_replays_pointer_for_new_epoch() {
    observed_pointer_survives_epoch_turn(true, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn cgnat_ready_replay_of_same_ip_port_does_not_rotate_again() {
    observed_pointer_survives_epoch_turn(true, true).await;
}

fn receive_reach_request(
    node: &mut Node,
    ctx: GenerationContext,
    peer: &mut UdpMover,
) -> NetworkEnvelope {
    let clock = node.clock.sample().unwrap();
    let now = clock.monotonic.0;
    let wall = clock.wall.0.as_secs();
    let hello = take_frame(tick_join(node, ctx, now), FrameKind::Hello);
    let mover = node.movers.get_mut(&ctx.ring).unwrap();
    let local = mover.local_addr().unwrap();
    let remote = peer.local_addr().unwrap();
    assert_eq!(hello.to, remote);
    let challenge = take_frame(
        peer.ingest(&hello.bytes, local, wall, now).unwrap(),
        FrameKind::Challenge,
    );
    let confirm = take_frame(
        mover.ingest(&challenge.bytes, remote, wall, now).unwrap(),
        FrameKind::Confirm,
    );
    let ready = take_frame(
        peer.ingest(&confirm.bytes, local, wall, now).unwrap(),
        FrameKind::Ready,
    );
    let open = take_frame(
        mover.ingest(&ready.bytes, remote, wall, now).unwrap(),
        FrameKind::RequestOpen,
    );
    admit_direct_request(mover, peer, open, clock)
}

async fn return_reach_reply(
    node: &mut Node,
    peer: &mut UdpMover,
    request: NetworkMetadata,
    reply: Response,
) {
    let clock = node.clock.sample().unwrap();
    let ring = request.request.context.ring;
    peer.queue(response(request, reply), clock.monotonic.0)
        .unwrap();
    let part = next_reply_part(node.movers.get_mut(&ring).unwrap(), peer, clock);
    let remote = peer.local_addr().unwrap();
    node.ingest_received(ring, Ok(DatagramRead::Received(part.bytes, remote)))
        .await
        .unwrap();
}

async fn assert_old_reply_rejected(node: &mut Node, old: &mut UdpMover, token: RequestToken) {
    let now = node.clock.monotonic().0;
    let open = take_frame(old.tick(now).unwrap(), FrameKind::ReplyOpen);
    let wire = decode_frame(&open.bytes).unwrap();
    assert_eq!(wire.token, token.id.0);
    let open_counts = node.core.network_ownership_for_test();
    let first_new_output = node.events.len();
    let step = node.step_sequence;
    old.dispatch(&[open]).await.unwrap();
    let ring = token.context.ring;
    let (bytes, from) = tokio::time::timeout(
        Duration::from_secs(5),
        node.movers[&ring].receive_datagram(),
    )
    .await
    .expect("the old mover sent its real reply opener")
    .unwrap();
    assert_eq!(from, old.local_addr().unwrap());
    assert_eq!(decode_frame(&bytes).unwrap(), wire);
    node.ingest_received(ring, Ok(DatagramRead::Received(bytes, from)))
        .await
        .unwrap();
    assert!(node.events.iter().skip(first_new_output).any(|output| {
        matches!(output, Output::Observation(Trace::Request(fact))
            if fact.stage == "inbound_rejected"
                && fact.reason == "unknown_request"
                && fact.token == Some(token.id.0)
                && fact.pointer == from
                && fact.reply == Some(true))
    }));
    assert_eq!(node.step_sequence, step, "late reply reached the core");
    assert_eq!(node.core.network_ownership_for_test(), open_counts);
}

#[tokio::test(flavor = "current_thread")]
async fn late_index_open_is_rejected_while_resolving_and_after_redial() {
    let (_root, mut node, mut carrier, ctx, helper) = request_path_nodes(true).await;
    let ring = ctx.ring;
    make_join_due(&mut node, ring);
    node.advance_calendar().unwrap();
    let (mut old, target) = reach_peer(ctx, 0x44);
    let (mut seed, independent) = reach_peer(ctx, 0x45);
    let (mut alternate, replacement) = reach_peer(ctx, 0x44);
    let effects = node
        .core
        .issue_index_reach_for_test(ring, target, helper, independent, node.entropy.as_mut())
        .unwrap();
    node.drive_effects(ProducedEffects {
        input: CoreInput::ClockAdvanced,
        step: node.step_sequence,
        effects,
    })
    .unwrap();
    assert_eq!(
        node.core.network_ownership_for_test().attempts,
        [("INDEX", 1)].into()
    );

    let first = receive_reach_request(&mut node, ctx, &mut old);
    let token = first.metadata.request;
    let index = airgraph_wire::decode_verb(first.body.as_slice()).unwrap();
    assert!(matches!(index, Verb::Index { .. }));
    // The old peer assembled the INDEX, but none of its part ACKs or
    // delivery receipts reach the reader. Its normal retry budget expires.
    let sent = node.clock.monotonic().0;
    for retry in 1..=u32::from(MOVER_RETRIES) + 1 {
        let output = tick_join(&mut node, ctx, sent + Duration::from_secs(2) * retry);
        node.handle_output(ring, Some(ctx), output).await.unwrap();
    }
    assert!(request_path_facts(&node).iter().any(|fact| {
        fact.stage == "completion"
            && fact.reason == "direct_unreachable"
            && fact.pointer == target.pointer
            && fact.token == Some(token.id.0)
    }));

    let carried = receive_reach_request(&mut node, ctx, &mut carrier);
    assert_eq!(carried.metadata.request, token);
    assert!(matches!(
        airgraph_wire::decode_verb(carried.body.as_slice()).unwrap(),
        Verb::Forward { to, message, .. } if to == target.pointer && *message == index
    ));
    let clock = node.clock.sample().unwrap();
    let refusal = take_frame(
        carrier
            .finish_request(carried.metadata, false, clock.monotonic.0)
            .unwrap(),
        FrameKind::Refused,
    );
    node.ingest_received(
        ring,
        Ok(DatagramRead::Received(refusal.bytes, helper.pointer)),
    )
    .await
    .unwrap();
    assert_eq!(
        node.core.network_ownership_for_test().attempts,
        [("FIND_NODE", 1), ("INDEX", 1)].into()
    );

    let listing = || Response::Listing {
        entries: vec![],
        holder: None,
    };
    old.queue(
        response(first.metadata, listing()),
        node.clock.monotonic().0,
    )
    .unwrap();
    assert_old_reply_rejected(&mut node, &mut old, token).await;

    let query = receive_reach_request(&mut node, ctx, &mut seed);
    assert_eq!(
        airgraph_wire::decode_verb(query.body.as_slice()).unwrap(),
        Verb::FindNode { target: target.id }
    );
    return_reach_reply(
        &mut node,
        &mut seed,
        query.metadata,
        Response::Nodes(vec![NodeInfo {
            id: replacement.id,
            pointer: replacement.pointer,
        }]),
    )
    .await;
    let retry = receive_reach_request(&mut node, ctx, &mut alternate);
    assert_eq!(retry.metadata.request, token);
    assert_eq!(
        airgraph_wire::decode_verb(retry.body.as_slice()).unwrap(),
        index
    );
    let cut = node.clock.monotonic().0 + Duration::from_secs(2);
    node.clock.origin -= cut.saturating_sub(node.clock.monotonic().0);
    assert_old_reply_rejected(&mut node, &mut old, token).await;

    return_reach_reply(&mut node, &mut alternate, retry.metadata, listing()).await;
    assert!(node.events.iter().any(|output| matches!(
        output,
        Output::Observation(Trace::Policy(PolicyObservation::AskPath(fact)))
            if fact.decision == AskDecision::Answered(token)
    )));
    assert_eq!(node.core.network_ownership_for_test(), Default::default());
    let output = tick_join(&mut node, ctx, cut + EXPIRY + Duration::from_secs(1));
    node.handle_output(ring, Some(ctx), output).await.unwrap();
    assert_eq!(node.core.network_ownership_for_test(), Default::default());
}
