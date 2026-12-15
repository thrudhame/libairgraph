use super::*;

#[tokio::test(flavor = "current_thread")]
async fn outbound_waiting_drains_one_hundred_mixed_driver_effects() {
    let (_root, mut node, namer_mover, ctx, namer) = request_path_nodes(true).await;
    node.clock.origin = Instant::now() - Duration::from_secs(2);
    make_join_due(&mut node, ctx.ring);
    assert!(matches!(
        node.poll_event(Duration::ZERO)
            .await
            .unwrap()
            .unwrap()
            .event,
        NodeEvent::LocalReady { .. }
    ));
    let local = node.core.peer_for(ctx.ring).unwrap();
    let mut endpoint = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let target = Peer {
        id: [0xf2; 32],
        pointer: endpoint.start().unwrap(),
    };
    endpoint.activate(ctx, target.id).unwrap();
    let mut peers = [namer_mover, endpoint];
    let carried = metadata(ctx, local, target, 100);
    let inner = Verb::FindNode { target: target.id };
    prime_namer_fallback(&mut node, carried, &inner);

    let warm = metadata(ctx, namer, local, 201);
    peers[0]
        .queue(
            send(warm, Verb::Ping.encode().unwrap()),
            node.clock.monotonic().0,
        )
        .unwrap();
    let pong = exchange(&mut node, &mut peers, 0, warm.request.id).await;
    assert_eq!(
        Response::decode(pong.body.as_slice()).unwrap(),
        Response::Pong
    );
    while let Some(packet) = node.movers[&ctx.ring].try_datagram().unwrap() {
        node.ingest_received(ctx.ring, Ok(packet)).await.unwrap();
    }
    assert_eq!(node.movers[&ctx.ring].outbound_transfers(), 0);
    node.events.clear();

    let shelf = Shelf::cut(4, [0; 32]).unwrap().placement();
    let epoch = node.clock.sample().unwrap().wall.0.as_secs() / (v0::NETWORK_EPOCH_HOURS * 3600);
    let mut expected = BTreeMap::new();
    let mut effects = Vec::new();
    for serial in 1..100 {
        let verb = match serial % 4 {
            0 => Verb::FindNode {
                target: [serial; 32],
            },
            // Same registration obligation with a fresh retry token.
            1 => Verb::Register {
                shelf,
                write_depth: 5,
                epoch,
            },
            2 => Verb::Wake {
                shelf,
                fingerprint: [serial; 16],
            },
            _ => Verb::Get {
                shelf,
                recognition: Recognition::Fingerprint([serial; 16]),
            },
        };
        let id = metadata(ctx, local, namer, serial);
        effects.push(Effect::Send(Box::new(send(id, verb.encode().unwrap()))));
        expected.insert(id.request.id.0, verb);
    }
    effects.push(Effect::Send(Box::new(send(
        NetworkMetadata {
            recipient: namer,
            ..carried
        },
        Verb::Forward {
            to: target.pointer,
            hops_left: v0::MAX_HELPERS,
            message: Box::new(inner.clone()),
        }
        .encode()
        .unwrap(),
    ))));
    expected.insert(carried.request.id.0, inner);
    node.drive_effects(ProducedEffects {
        input: CoreInput::ClockAdvanced,
        step: node.step_sequence,
        effects,
    })
    .unwrap();
    let refused: Vec<_> = request_path_facts(&node)
        .into_iter()
        .filter(|fact| fact.stage == "mover_refused" && fact.reason == "queue_count")
        .collect();
    assert!(refused.is_empty(), "{} local count refusals", refused.len());
    assert_eq!(node.movers[&ctx.ring].outbound_transfers(), 100);

    // The genuinely authenticated PING enters after all 100 local effects.
    // Keep its answer queued until the ordinary mover promotion turn.
    let request_for_reply = metadata(ctx, namer, local, 202);
    peers[0]
        .queue(
            send(request_for_reply, Verb::Ping.encode().unwrap()),
            node.clock.monotonic().0,
        )
        .unwrap();
    admit_at_the_occupied_limit(&mut node, &mut peers[0], request_for_reply.request).await;
    let mut saw_reply = false;
    for _ in 0..128 {
        node.flush_movers().await.unwrap();
        let now = node.clock.sample().unwrap();
        for (index, peer) in peers.iter_mut().enumerate() {
            let output = peer.tick(now.monotonic.0).unwrap();
            peer.dispatch(&output.datagrams).await.unwrap();
            while let Some(DatagramRead::Received(bytes, observed)) = peer.try_datagram().unwrap() {
                let output = peer
                    .ingest(&bytes, observed, now.wall.0.as_secs(), now.monotonic.0)
                    .unwrap();
                peer.dispatch(&output.datagrams).await.unwrap();
                for event in output.events {
                    let MoverEvent::Network(envelope) = event else {
                        continue;
                    };
                    let ask = envelope.metadata;
                    let finished = peer.finish_request(ask, true, now.monotonic.0).unwrap();
                    peer.dispatch(&finished.datagrams).await.unwrap();
                    if ask.request == request_for_reply.request {
                        assert!(!saw_reply);
                        assert_eq!(
                            Response::decode(envelope.body.as_slice()).unwrap(),
                            Response::Pong
                        );
                        saw_reply = true;
                    } else {
                        let verb = decode_verb(envelope.body.as_slice()).unwrap();
                        if let Verb::Forward { to, message, .. } = verb {
                            assert_eq!(index, 0);
                            assert_eq!(ask.request, carried.request);
                            assert_eq!(to, target.pointer);
                            let downstream = NetworkMetadata {
                                recipient: target,
                                path: NetworkPath::Carried { carrier: namer },
                                ..ask
                            };
                            peer.queue(
                                send(downstream, message.encode().unwrap()),
                                now.monotonic.0,
                            )
                            .unwrap();
                        } else {
                            assert_eq!(index, usize::from(ask.request == carried.request));
                            assert_eq!(expected.remove(&ask.request.id.0), Some(verb));
                        }
                    }
                }
            }
        }
        while let Some(packet) = node.movers[&ctx.ring].try_datagram().unwrap() {
            node.ingest_received(ctx.ring, Ok(packet)).await.unwrap();
        }
        if expected.is_empty() && saw_reply && node.movers[&ctx.ring].outbound_transfers() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(expected.is_empty(), "undelivered transfers: {expected:?}");
    assert!(saw_reply);
    assert_eq!(node.movers[&ctx.ring].outbound_transfers(), 0);
    let facts = request_path_facts(&node);
    let reservations: Vec<_> = facts
        .iter()
        .filter(|fact| fact.stage == "transfer_reserved")
        .collect();
    assert_eq!(reservations.len(), 101);
    assert_eq!(reservations[0].token, Some(request_for_reply.request.id.0));
    assert_eq!(reservations[0].reply, Some(true));
    assert_eq!(
        reservations[1..]
            .iter()
            .map(|fact| fact.token.unwrap())
            .collect::<Vec<_>>(),
        (1..=100).map(|serial| [serial; 32]).collect::<Vec<_>>(),
        "local requests use FIFO on their shared session"
    );
    assert_eq!(
        reservations.iter().filter_map(|fact| fact.occupied).max(),
        Some(v0::MAX_SESSION_MESSAGES),
    );
    assert_eq!(
        reservations
            .iter()
            .filter_map(|fact| fact.session)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        1
    );
    assert!(facts.iter().any(|fact| fact.stage == "mover_queued"
        && fact.reason == "outbound_budget"
        && fact.reply == Some(false)));
    assert!(
        !facts
            .iter()
            .any(|fact| fact.stage == "mover_refused" && fact.reason == "queue_count")
    );
    assert!(
        !facts
            .iter()
            .any(|fact| fact.stage == "completion" && fact.reason == "gave_up")
    );
}

fn prime_namer_fallback(node: &mut Node, ask: NetworkMetadata, attempt: &Verb) {
    let mover = node.movers.get_mut(&ask.request.context.ring).unwrap();
    mover
        .queue(send(ask, attempt.encode().unwrap()), Duration::ZERO)
        .unwrap();
    let mut failed = false;
    // Exercise the ordinary unanswered direct dial without exchanging any
    // packets with the endpoint until the later carried attempt.
    for turn in 0..=7 {
        let output = mover.tick(Duration::from_millis(200 * turn)).unwrap();
        assert!(
            output
                .datagrams
                .iter()
                .all(|packet| packet.to == ask.recipient.pointer)
        );
        failed |= output.events.iter().any(|event| {
            matches!(
                event, MoverEvent::Completion(completion) if completion.metadata == ask
                    && completion.outcome == NetworkOutcome::DirectUnreachable
            )
        });
    }
    assert!(failed);
}
