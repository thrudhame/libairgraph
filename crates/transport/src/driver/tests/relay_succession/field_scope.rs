use super::*;

#[tokio::test(flavor = "current_thread")]
async fn field_scope_replacement_refuses_the_exact_carried_get() {
    live_scope_refusal(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn field_scope_expiry_refuses_the_exact_carried_get() {
    live_scope_refusal(true).await;
}

async fn live_scope_refusal(expire: bool) {
    use std::sync::atomic::Ordering;

    let root = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pointer = socket.local_addr().unwrap();
    drop(socket);
    let mut relay = network_node(
        root.path().join("relay"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![],
        },
    );
    let wall = Arc::new(AtomicU64::new(72_000));
    relay.clock.wall_override = Some(Arc::clone(&wall));
    relay.clock.origin = Instant::now() - Duration::from_secs(2);
    relay.start().await.unwrap();
    make_join_due(&mut relay, ring);
    assert!(matches!(
        relay
            .poll_event(Duration::ZERO)
            .await
            .unwrap()
            .unwrap()
            .event,
        NodeEvent::LocalReady { .. }
    ));
    let context = relay.core.context_for(ring).unwrap();
    let carrier = relay.core.peer_for(ring).unwrap();
    let remote = |id| {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = Peer {
            pointer: mover.start().unwrap(),
            id: [id; 32],
        };
        mover.activate(context, peer.id).unwrap();
        (mover, peer)
    };
    let (requester, reader) = remote(4);
    let (holder, target) = remote(7);
    let mut peers = [requester, holder];
    let queue = |relay: &Node, mover: &mut UdpMover, meta, verb: Verb| {
        mover
            .queue(
                send(meta, verb.encode().unwrap()),
                relay.clock.sample().unwrap().monotonic.0,
            )
            .unwrap();
    };
    let ping = metadata(context, target, carrier, 1);
    queue(&relay, &mut peers[1], ping, Verb::Ping);
    assert_eq!(
        Response::decode(
            exchange(&mut relay, &mut peers, 1, ping.request.id)
                .await
                .body
                .as_slice()
        )
        .unwrap(),
        Response::Pong
    );
    let naming = metadata(context, reader, carrier, 2);
    queue(
        &relay,
        &mut peers[0],
        naming,
        Verb::FindNode { target: target.id },
    );
    let named = exchange(&mut relay, &mut peers, 0, naming.request.id).await;
    assert!(matches!(Response::decode(named.body.as_slice()).unwrap(),
        Response::Nodes(nodes) if nodes.iter().any(|node| node.id == target.id)));

    let ask = metadata(context, reader, target, 3);
    queue_named_fallback(
        &relay,
        &mut peers[0],
        ask,
        carrier,
        Verb::Get {
            shelf: Shelf::cut(0, [0; 32]).unwrap().placement(),
            recognition: Recognition::Fingerprint([0; 16]),
        },
    );
    let accepted = scope_requester_completion(&mut relay, &mut peers[0], ask.request)
        .await
        .expect("the helper must accept the live GET before its target stalls");
    assert_eq!(
        accepted.outcome,
        NetworkOutcome::IntermediateAccepted { by: carrier }
    );

    if expire {
        wall.fetch_add(v0::HELPER_ABSOLUTE_SECS, Ordering::Relaxed);
        relay.advance_calendar().unwrap();
    } else {
        let replacing = metadata(context, reader, carrier, 4);
        queue(
            &relay,
            &mut peers[0],
            replacing,
            Verb::FindNode { target: [245; 32] },
        );
    }
    let refused = scope_requester_completion(&mut relay, &mut peers[0], ask.request)
        .await
        .expect("ending a live scope must refuse the stalled GET on its original reverse path");
    assert_eq!(
        refused.outcome,
        NetworkOutcome::CarrierRefused { by: carrier }
    );
    assert_eq!(
        refused.metadata,
        NetworkMetadata {
            path: NetworkPath::Carried { carrier },
            ..ask
        }
    );
}

async fn scope_requester_completion(
    relay: &mut Node,
    requester: &mut UdpMover,
    request: RequestToken,
) -> Option<NetworkCompletion> {
    let ring = request.context.ring;
    for _ in 0..128 {
        relay.reap_store().unwrap();
        relay.replay_deferred().unwrap();
        relay.flush_movers().await.unwrap();
        let clock = relay.clock.sample().unwrap();
        let now = clock.monotonic.0;
        let output = requester.tick(now).unwrap();
        requester.dispatch(&output.datagrams).await.unwrap();
        while let Some(DatagramRead::Received(bytes, observed)) = requester.try_datagram().unwrap()
        {
            let output = requester
                .ingest_ready(&bytes, observed, clock.wall.0.as_secs(), now)
                .unwrap();
            requester.dispatch(&output.datagrams).await.unwrap();
            if let Some(completion) = scope_matching_completion(output.events, request) {
                return Some(completion);
            }
            while let Some(output) = requester.dispatch_ingress(0, now).unwrap() {
                requester.dispatch(&output.datagrams).await.unwrap();
                requester.finish_ingress_dispatch();
                for event in &output.events {
                    if let MoverEvent::Network(envelope) = event {
                        let finished = requester
                            .finish_request(envelope.metadata, true, now)
                            .unwrap();
                        requester.dispatch(&finished.datagrams).await.unwrap();
                    }
                }
                if let Some(completion) = scope_matching_completion(output.events, request) {
                    return Some(completion);
                }
            }
        }
        while let Some(packet) = relay.movers[&ring].try_datagram().unwrap() {
            relay.ingest_received(ring, Ok(packet)).await.unwrap();
        }
        tokio::task::yield_now().await;
    }
    None
}

fn scope_matching_completion(
    events: Vec<MoverEvent>,
    request: RequestToken,
) -> Option<NetworkCompletion> {
    events.into_iter().find_map(|event| match event {
        MoverEvent::Completion(done) if done.metadata.request == request => Some(done),
        _ => None,
    })
}
