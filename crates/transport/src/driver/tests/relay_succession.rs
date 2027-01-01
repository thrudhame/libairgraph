use super::*;

mod field_scope;
mod outbound_waiting;
use airgraph_core::{census::make_heartbeat, tenant::Shelf};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::{
    mover_frame::{FrameKind, decode_frame},
    recognition::{Bloom, Recognition, fingerprint_from_digest, set_fingerprint_preimage},
    schema::{Response, Verb, decode_verb},
    v0,
};
use std::sync::mpsc;

fn send(metadata: NetworkMetadata, body: Vec<u8>) -> NetworkEnvelope {
    let limit = ByteLimit(body.len());
    NetworkEnvelope {
        metadata,
        body: BoundedBytes::new(body, limit).unwrap(),
    }
}

fn metadata(
    context: GenerationContext,
    origin: Peer,
    recipient: Peer,
    serial: u8,
) -> NetworkMetadata {
    NetworkMetadata {
        request: RequestToken {
            context,
            id: RequestId([serial; 32]),
        },
        origin,
        recipient,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    }
}

// Ordinary loopback packets only. Work advances when packets or queued sends
// are available, not by waiting for a retry or asserting an elapsed time.
async fn exchange(
    relay: &mut Node,
    peers: &mut [UdpMover],
    recipient: usize,
    token: RequestId,
) -> NetworkEnvelope {
    exchange_with_ack_cut(relay, peers, recipient, token, false).await
}

async fn exchange_with_ack_cut(
    relay: &mut Node,
    peers: &mut [UdpMover],
    recipient: usize,
    token: RequestId,
    keep_old_slot: bool,
) -> NetworkEnvelope {
    exchange_until(relay, peers, recipient, token, keep_old_slot, false)
        .await
        .unwrap()
}

async fn exchange_until(
    relay: &mut Node,
    peers: &mut [UdpMover],
    recipient: usize,
    token: RequestId,
    keep_old_slot: bool,
    expect_rejection: bool,
) -> Option<NetworkEnvelope> {
    let ring = context(0).ring;
    for _ in 0..128 {
        relay.reap_store().unwrap();
        relay.replay_deferred().unwrap();
        relay.flush_movers().await.unwrap();
        for (at, mover) in peers.iter_mut().enumerate() {
            let now = relay.clock.sample().unwrap();
            let outgoing = mover.tick(now.monotonic.0).unwrap();
            mover.dispatch(&outgoing.datagrams).await.unwrap();
            while let Some(DatagramRead::Received(bytes, observed)) = mover.try_datagram().unwrap()
            {
                let mut output =
                    match mover.ingest(&bytes, observed, now.wall.0.as_secs(), now.monotonic.0) {
                        Ok(output) => output,
                        Err(error) if peer_rejection(&error) => continue,
                        Err(error) => panic!("loopback mover failed: {error:?}"),
                    };
                if keep_old_slot && at == recipient {
                    // Keep the live-predecessor cut by withholding the normal
                    // holder-to-helper ACK. Neither alter nor replay a packet.
                    output.datagrams.retain(|datagram| {
                        let frame = decode_frame(&datagram.bytes).unwrap();
                        frame.kind != FrameKind::SelectiveAck || frame.token != token.0
                    });
                }
                mover.dispatch(&output.datagrams).await.unwrap();
                for event in output.events {
                    if expect_rejection && at == recipient {
                        assert!(!matches!(&event, MoverEvent::Completion(c)
                            if c.metadata.request.id == token && matches!(c.outcome, NetworkOutcome::Refused | NetworkOutcome::CarrierRefused { .. } | NetworkOutcome::GaveUp)));
                    }
                    if let MoverEvent::Network(envelope) = event {
                        let done = mover
                            .finish_request(envelope.metadata, true, now.monotonic.0)
                            .unwrap();
                        mover.dispatch(&done.datagrams).await.unwrap();
                        if at == recipient && envelope.metadata.request.id == token {
                            return Some(envelope);
                        }
                    }
                }
            }
            if expect_rejection && at == recipient {
                let request = RequestToken {
                    context: relay.core.context_for(ring).unwrap(),
                    id: token,
                };
                if let Some((before, after)) = mover.fixture_result_births(request) {
                    assert_eq!(before, after, "altered result renewed request lifetime");
                    return None;
                }
            }
        }
        while let Some(packet) = relay.movers[&ring].try_datagram().unwrap() {
            relay.ingest_received(ring, Ok(packet)).await.unwrap();
        }
        if let Some((ForegroundJob::Expiry { .. }, reply)) = relay.foreground.as_mut() {
            // The real ingress submitted the ordered watermark. Its I/O is
            // independent of further packets; wait on its actual wake.
            poll_fn(|cx| reply.poll_ready(cx)).await;
        }
        tokio::task::yield_now().await;
    }
    panic!("ordinary loopback exchange did not reach its selected consumer");
}

const EXPIRY_WATCHDOG: Duration = Duration::from_secs(5);

fn hold_first_expiry_write(node: &Node) -> (mpsc::Receiver<()>, mpsc::SyncSender<()>) {
    node.store_fixture(|durable| {
        let (reached, entered) = mpsc::channel();
        let (release, released) = mpsc::sync_channel(0);
        let mut cut = Some((reached, released));
        durable.store.set_test_faults(Box::new(move |point| {
            if point
                == (CutPoint {
                    operation: Operation::ExpiryMaterialize,
                    boundary: Boundary::Before,
                })
                && let Some((reached, released)) = cut.take()
                && reached.send(()).is_ok()
            {
                // Disconnect frees the worker on unwind. A timeout drops the
                // receiver, so the test's rendezvous send must then fail.
                let _ = released.recv_timeout(EXPIRY_WATCHDOG * 3);
            }
            Ok(())
        }));
        (entered, release)
    })
}

#[tokio::test(flavor = "current_thread")]
async fn r2_cleanup_expiry_serves_real_get_and_publishes_before_body_sweep_finishes() {
    use airgraph_wire::schema::encode_placement;
    use std::sync::atomic::Ordering;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("holder");
    let now = 10_010 + airgraph_core::clock::TENANT_TTL.as_secs();
    let wall = Arc::new(AtomicU64::new(now));
    let (knowledge, author) = super::processing_custody::receipt_author_at(now);
    let conversation = knowledge.conv_id;
    let mut store = FileStore::open(
        &path,
        OpenMode::Create(to_store(
            Snapshot::with_conversation(knowledge, Some(author))
                .encode_reference_state(ByteLimit(1024 * 1024))
                .unwrap(),
        )),
    )
    .unwrap();
    let shelf = Shelf::cut(0, [0; 32]).unwrap().placement();
    let mut expiring = Vec::new();
    let mut reference_bytes = Vec::new();
    for _ in 0..192 {
        let boxed = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
        let file = store
            .write_box(
                BoxHeader {
                    role: BoxRole::Tenant,
                    protocol_id: boxed.id(),
                    shelf: encode_placement(&shelf),
                    placement: encode_placement(&boxed.placement().placement()),
                    expires: now + 1,
                    conversation: None,
                    ring: [0; 9],
                    own_commit: None,
                },
                boxed.bytes(),
            )
            .unwrap();
        let name: String = file.body.iter().map(|b| format!("{b:02x}")).collect();
        expiring.push(path.join("boxes/bodies").join(&name[..2]).join(name));
        let name: String = file.key.digest.iter().map(|b| format!("{b:02x}")).collect();
        let reference = path
            .join("boxes/refs")
            .join(((now + 1) / 3_600).to_string())
            .join(name);
        reference_bytes.push((reference.clone(), std::fs::read(reference).unwrap()));
    }
    drop(store);
    let ring = context(0).ring;
    let pointer = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let expiry_records = path.join("boxes/refs/expiry");
    let mut hub = Node::open_with_wall_clock(
        OpenOptions {
            path,
            create: false,
            core: NodeConfig {
                rings: vec![RingConfig {
                    key: ring,
                    pointer,
                    seeds: vec![],
                }],
                levers: ReaderLevers {
                    ask_while_discovering: true,
                    withhold: false,
                },
                read_depth: 4,
                minimum_depth: 4,
                distribution_centre: false,
                tenant_capacity: 16 * 1024 * 1024,
                deposit_capacity: 1024 * 1024,
                registration_capacity: 64,
                state_limit: ByteLimit(1024 * 1024),
                max_derive_ahead_epochs: 128,
                max_counter_trials: 128,
                prekey_policy: None,
            },
            store_limits: limits(),
        },
        64 * 1024 * 1024,
        wall.clone(),
    )
    .unwrap();
    hub.start().await.unwrap();
    make_join_due(&mut hub, ring);
    assert!(matches!(
        hub.poll_event(Duration::ZERO).await.unwrap().unwrap().event,
        NodeEvent::LocalReady { .. }
    ));
    let warm = hub
        .publish_keyed(conversation, 1, b"before expiry".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        hub.wait_for_publish(warm, conversation, 1).await.unwrap(),
        PublishOutcome::Committed(_)
    ));
    let due = |hub: &Node| {
        hub.store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
            .into_iter()
            .filter(|file| file.header.expires == now + 1)
            .count()
    };
    assert_eq!(due(&hub), expiring.len());

    let ctx = hub.core.context_for(ring).unwrap();
    let holder = hub.core.peer_for(ring).unwrap();
    let mut reader = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = Peer {
        id: [4; 32],
        pointer: reader.start().unwrap(),
    };
    reader.activate(ctx, peer.id).unwrap();
    let mut peers = [reader];
    let survivors = hub
        .store_fixture(|d| d.store.box_files().unwrap().collect::<Vec<_>>())
        .into_iter()
        .filter(|file| {
            matches!(file.header.role, BoxRole::Tenant | BoxRole::Own)
                && file.header.expires > now + 1
        })
        .map(|file| file.header.protocol_id);
    let live =
        fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(survivors)).unwrap());
    let ask = metadata(ctx, peer, holder, 80);
    let get = Verb::Get {
        shelf,
        recognition: Recognition::Fingerprint(live),
    };
    peers[0]
        .queue(send(ask, get.encode().unwrap()), hub.clock.monotonic().0)
        .unwrap();
    let (entered, release) = hold_first_expiry_write(&hub);
    eprintln!("R2 BEGIN EXPIRY");
    wall.store(now + 1, Ordering::Relaxed);
    let reply = exchange(&mut hub, &mut peers, 0, ask.request.id).await;
    assert_eq!(
        Response::decode(reply.body.as_slice()).unwrap(),
        Response::Data(Verb::Data {
            shelf,
            snapshot: live,
            boxes: vec![],
        })
    );
    eprintln!("R2 GET RECEIVED");
    entered
        .recv_timeout(EXPIRY_WATCHDOG)
        .expect("expiry cleanup never reached the first reference write");
    let references_pending = || {
        reference_bytes
            .iter()
            .filter(|(path, old)| std::fs::read(path).is_ok_and(|physical| physical == *old))
            .count()
    };
    let at_get = references_pending();
    assert_eq!(
        at_get,
        reference_bytes.len(),
        "GET followed per-reference expiry IO"
    );
    let records: Vec<_> = std::fs::read_dir(&expiry_records)
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(
        records.len(),
        1,
        "GET must follow exactly one expiry record"
    );
    assert_eq!(
        records[0].metadata().unwrap().len(),
        96,
        "watermark grows with expiry wave"
    );
    let pending = || expiring.iter().filter(|p| p.is_file()).count();
    let at_reply = pending();
    release.send(()).expect("expiry cleanup left the cut early");

    eprintln!("R2 CLEANUP SLICE BEGIN");
    hub.service_turn(None).await.unwrap();
    hub.wait_cleanup_fixture().await;
    eprintln!("R2 CLEANUP SLICE END");
    let publish = hub
        .publish_keyed(conversation, 2, b"during expiry".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        hub.wait_for_publish(publish, conversation, 2)
            .await
            .unwrap(),
        PublishOutcome::Committed(_)
    ));
    let at_publish = pending();
    eprintln!("r2 expired files at GET={at_reply}, at publish={at_publish}");
    assert!(
        at_reply > 0,
        "GET arrived only after the whole expiry sweep"
    );
    assert!(
        at_publish > 0,
        "publish committed only after the whole expiry sweep"
    );
    assert!(at_publish < at_reply, "no cleanup slice ran before publish");
    assert_eq!(due(&hub), 0);

    for _ in 0..expiring.len() {
        eprintln!("R2 CLEANUP SLICE BEGIN");
        hub.service_turn(None).await.unwrap();
        hub.wait_cleanup_fixture().await;
        eprintln!("R2 CLEANUP SLICE END");
        if pending() == 0 && references_pending() == 0 {
            break;
        }
    }
    assert_eq!(pending(), 0, "normal service turns did not finish cleanup");
    assert_eq!(
        references_pending(),
        0,
        "expired references never materialized"
    );
    assert_eq!(std::fs::read_dir(expiry_records).unwrap().count(), 0);
}

async fn admit_at_the_occupied_limit(relay: &mut Node, reader: &mut UdpMover, ask: RequestToken) {
    let ring = ask.context.ring;
    let handoffs = |relay: &Node| {
        request_path_facts(relay)
            .iter()
            .filter(|fact| fact.token == Some(ask.id.0) && fact.stage == "driver_handoff")
            .count()
    };
    let baseline = handoffs(relay);
    // Run only the already active reader/relay ingress through the enqueue
    // cut; the unrelated queued work must still own its normal slots.
    for _ in 0..128 {
        let now = relay.clock.sample().unwrap();
        let output = reader.tick(now.monotonic.0).unwrap();
        reader.dispatch(&output.datagrams).await.unwrap();
        while let Some(packet) = relay.movers[&ring].try_datagram().unwrap() {
            relay.ingest_received(ring, Ok(packet)).await.unwrap();
        }
        if handoffs(relay) > baseline {
            return;
        }
        while let Some(DatagramRead::Received(bytes, observed)) = reader.try_datagram().unwrap() {
            let output =
                match reader.ingest(&bytes, observed, now.wall.0.as_secs(), now.monotonic.0) {
                    Ok(output) => output,
                    Err(error) if peer_rejection(&error) => continue,
                    Err(error) => panic!("loopback mover failed: {error:?}"),
                };
            reader.dispatch(&output.datagrams).await.unwrap();
        }
        tokio::task::yield_now().await;
    }
    panic!("the real relay did not admit the continued GET");
}

#[tokio::test(flavor = "current_thread")]
async fn depth4_index_and_get_return_semantic_replies_under_shared_send_pressure() {
    let root = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pointer = socket.local_addr().unwrap();
    drop(socket);
    let mut hub = network_node(
        root.path().join("hub"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![],
        },
    );
    hub.start().await.unwrap();
    make_join_due(&mut hub, ring);
    let NodeEvent::LocalReady { epoch, .. } =
        hub.poll_event(Duration::ZERO).await.unwrap().unwrap().event
    else {
        panic!("hub did not become ready")
    };
    hub.enable_observations();
    let ctx = hub.core.context_for(ring).unwrap();
    let holder = hub.core.peer_for(ring).unwrap();
    let mut reader = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let origin = Peer {
        id: [4; 32],
        pointer: reader.start().unwrap(),
    };
    reader.activate(ctx, origin.id).unwrap();
    let shelf = Shelf::cut(4, holder.id).unwrap().placement();
    let snapshot = fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage([])).unwrap());
    let cases = [
        (
            Verb::Index { shelf, epoch },
            Response::Listing {
                entries: vec![],
                holder: None,
            },
        ),
        (
            Verb::Get {
                shelf,
                recognition: Recognition::Fingerprint(snapshot),
            },
            Response::Data(Verb::Data {
                shelf,
                snapshot,
                boxes: vec![],
            }),
        ),
    ];
    let ping = Verb::Ping.encode().unwrap();
    let now = hub.clock.monotonic().0;
    // Warm the exact authenticated reader path before filling the global
    // outstanding-send slots. The filler has its own route, not this session.
    let warm = metadata(ctx, origin, holder, 2);
    reader.queue(send(warm, ping.clone()), now).unwrap();
    let mut peers = [reader];
    let pong = exchange(&mut hub, &mut peers, 0, warm.request.id).await;
    assert_eq!(
        Response::decode(pong.body.as_slice()).unwrap(),
        Response::Pong
    );
    while let Some(packet) = hub.movers[&ring].try_datagram().unwrap() {
        hub.ingest_received(ring, Ok(packet)).await.unwrap();
    }
    // Do not sample before the just-established session's birth when
    // enqueueing later asks on that session.
    let now = hub.clock.monotonic().0;
    let filler_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let filler = Peer {
        id: [17; 32],
        pointer: filler_socket.local_addr().unwrap(),
    };
    let mover = hub.movers.get_mut(&ring).unwrap();
    assert_eq!(mover.outbound_transfers(), 0);
    for slot in 0..v0::MAX_SESSION_MESSAGES {
        let unrelated = metadata(ctx, holder, filler, u8::try_from(slot + 16).unwrap());
        mover.queue(send(unrelated, ping.clone()), now).unwrap();
    }
    assert_eq!(mover.outbound_transfers(), v0::MAX_SESSION_MESSAGES);
    let mut expected = Vec::new();
    for (i, (verb, response)) in cases.into_iter().enumerate() {
        let ask = metadata(ctx, origin, holder, u8::try_from(i + 3).unwrap());
        peers[0]
            .queue(send(ask, verb.encode().unwrap()), hub.clock.monotonic().0)
            .unwrap();
        admit_at_the_occupied_limit(&mut hub, &mut peers[0], ask.request).await;
        let clock = hub.clock.sample().unwrap();
        let mut delivered = false;
        while let Some(DatagramRead::Received(bytes, from)) = peers[0].try_datagram().unwrap() {
            let output = peers[0]
                .ingest(&bytes, from, clock.wall.0.as_secs(), clock.monotonic.0)
                .unwrap();
            for event in output.events {
                assert!(
                    !matches!(event, MoverEvent::Network(_)),
                    "no reply has promoted yet"
                );
                delivered |= matches!(event, MoverEvent::Completion(done)
                    if done.metadata.request == ask.request && done.outcome == NetworkOutcome::FinalDelivered);
            }
        }
        assert!(
            delivered,
            "the request's ordinary receipt is not its semantic result"
        );
        expected.push((ask.request, verb, response));
    }
    let facts = request_path_facts(&hub);
    let kept = expected
        .iter()
        .filter(|(ask, verb, _)| {
            let reply = facts.iter().find(|fact| {
                fact.token == Some(ask.id.0)
                    && fact.reply == Some(true)
                    && matches!(fact.stage, "mover_queued" | "mover_refused")
            });
            eprintln!(
                "depth-4 {verb:?}: FinalDelivered; {:?}",
                reply.map(|fact| (fact.stage, fact.reason, fact.occupied, fact.bound))
            );
            reply.is_some_and(|fact| fact.stage == "mover_queued")
        })
        .count();
    assert_eq!(
        kept,
        expected.len(),
        "authenticated depth-4 replies were not kept at the {}/{} send cut",
        v0::MAX_SESSION_MESSAGES,
        v0::MAX_SESSION_MESSAGES
    );
    // Promotion is ordered; parallel wire transfers can complete in either
    // order. The reader must consume both, not silently swallow its neighbor
    // while the harness waits for a selected token.
    let mut awaiting = expected
        .iter()
        .map(|(ask, _, response)| (*ask, response))
        .collect::<std::collections::HashMap<_, _>>();
    for _ in 0..128 {
        hub.flush_movers().await.unwrap();
        let clock = hub.clock.sample().unwrap();
        let reader = &mut peers[0];
        while let Some(DatagramRead::Received(bytes, from)) = reader.try_datagram().unwrap() {
            let output =
                match reader.ingest(&bytes, from, clock.wall.0.as_secs(), clock.monotonic.0) {
                    Ok(output) => output,
                    Err(error) if peer_rejection(&error) => {
                        let frame = decode_frame(&bytes).unwrap();
                        eprintln!(
                            "reader rejected {:?} token {}: {error:?}",
                            frame.kind, frame.token[0]
                        );
                        continue;
                    }
                    Err(error) => panic!("reader mover failed: {error:?}"),
                };
            reader.dispatch(&output.datagrams).await.unwrap();
            for event in output.events {
                if let MoverEvent::Network(answer) = event {
                    let response = awaiting
                        .remove(&answer.metadata.request)
                        .expect("exact result once");
                    assert_eq!(answer.metadata.origin, holder);
                    assert_eq!(&Response::decode(answer.body.as_slice()).unwrap(), response);
                    let finish = reader
                        .finish_request(answer.metadata, true, clock.monotonic.0)
                        .unwrap();
                    reader.dispatch(&finish.datagrams).await.unwrap();
                }
            }
        }
        while let Some(packet) = hub.movers[&ring].try_datagram().unwrap() {
            hub.ingest_received(ring, Ok(packet)).await.unwrap();
        }
        if awaiting.is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        awaiting.is_empty(),
        "missing exact semantic replies: {awaiting:?}"
    );
    let promoted: Vec<_> = request_path_facts(&hub)
        .into_iter()
        .filter(|fact| fact.stage == "transfer_reserved" && fact.reply == Some(true))
        .map(|fact| fact.token.unwrap())
        .filter(|token| expected.iter().any(|(ask, _, _)| ask.id.0 == *token))
        .collect();
    assert_eq!(
        promoted,
        expected
            .iter()
            .map(|(ask, _, _)| ask.id.0)
            .collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn r1_relay_driver_supersedes_the_active_slot_and_returns_holder_data() {
    relay_succession(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn r1_relay_driver_continues_after_hop_handoff() {
    relay_succession(false).await;
}

async fn relay_succession(keep_old_slot: bool) {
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
    relay.enable_observations();
    let ctx = relay.core.context_for(ring).unwrap();
    let carrier = relay.core.peer_for(ring).unwrap();
    let remote = |id| {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = Peer {
            id: [id; 32],
            pointer: mover.start().unwrap(),
        };
        mover.activate(ctx, peer.id).unwrap();
        (mover, peer)
    };
    let (reader_mover, reader) = remote(4);
    let (target_mover, target) = remote(7);
    let mut peers = [reader_mover, target_mover];
    let enqueue = |relay: &Node, mover: &mut UdpMover, meta: NetworkMetadata, body: Vec<u8>| {
        mover
            .queue(send(meta, body), relay.clock.sample().unwrap().monotonic.0)
            .unwrap();
    };
    let ask = metadata(ctx, reader, target, 3);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let fingerprint = [1; 16];
    let direct = Verb::Get {
        shelf: shelf.placement(),
        recognition: Recognition::Fingerprint(fingerprint),
    };
    peers[0]
        .queue(send(ask, direct.encode().unwrap()), Duration::ZERO)
        .unwrap();
    let mut unreachable = false;
    for tick in 0..=7 {
        let output = peers[0].tick(Duration::from_millis(tick * 200)).unwrap();
        // This direct route is unavailable. Do not deliver its dial traffic.
        assert!(
            output
                .datagrams
                .iter()
                .all(|packet| packet.to == target.pointer)
        );
        unreachable |= output.events.iter().any(|event| {
            matches!(event,
            MoverEvent::Completion(completion) if completion.metadata == ask
                && completion.outcome == NetworkOutcome::DirectUnreachable)
        });
    }
    assert!(unreachable);
    // The real relay learns the holder from a normal validated request, then
    // names it to the requester in its genuine FIND_NODE reply.
    let ping = metadata(ctx, target, carrier, 1);
    enqueue(&relay, &mut peers[1], ping, Verb::Ping.encode().unwrap());
    let pong = exchange(&mut relay, &mut peers, 1, ping.request.id).await;
    assert_eq!(
        Response::decode(pong.body.as_slice()).unwrap(),
        Response::Pong
    );
    let find = metadata(ctx, reader, carrier, 2);
    enqueue(
        &relay,
        &mut peers[0],
        find,
        Verb::FindNode { target: target.id }.encode().unwrap(),
    );
    let reply = exchange(&mut relay, &mut peers, 0, find.request.id).await;
    assert!(
        matches!(Response::decode(reply.body.as_slice()).unwrap(), Response::Nodes(nodes) if nodes.iter().any(|node| node.id == target.id))
    );

    // The same request continues through its now-established named scope.
    let wrap = |message| Verb::Forward {
        to: target.pointer,
        hops_left: v0::MAX_HELPERS,
        message: Box::new(message),
    };
    let via = NetworkMetadata {
        recipient: carrier,
        ..ask
    };
    enqueue(&relay, &mut peers[0], via, wrap(direct).encode().unwrap());
    let first =
        exchange_with_ack_cut(&mut relay, &mut peers, 1, ask.request.id, keep_old_slot).await;
    assert_eq!(first.metadata.path, NetworkPath::Carried { carrier });
    assert_eq!(
        first.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    let salt = [8; 16];
    enqueue(
        &relay,
        &mut peers[1],
        first.metadata,
        Response::RecognitionChallenge { salt }.encode().unwrap(),
    );
    let challenge = exchange(&mut relay, &mut peers, 0, ask.request.id).await;
    assert_eq!(challenge.metadata.origin, target);
    assert_eq!(
        Response::decode(challenge.body.as_slice()).unwrap(),
        Response::RecognitionChallenge { salt }
    );
    if !keep_old_slot {
        // The routed challenge itself now has an upstream send slot. Drain
        // its ordinary ACK before counting the remaining relay reservations.
        while let Some(packet) = relay.movers[&ring].try_datagram().unwrap() {
            relay.ingest_received(ring, Ok(packet)).await.unwrap();
        }
    }
    assert_eq!(
        relay.movers[&ring].outbound_transfers(),
        usize::from(keep_old_slot),
        "only an unacknowledged predecessor still owns a slot"
    );
    for slot in 1..v0::MAX_SESSION_MESSAGES {
        let unrelated = metadata(ctx, carrier, target, u8::try_from(slot + 16).unwrap());
        let now = relay.clock.sample().unwrap().monotonic.0;
        relay
            .movers
            .get_mut(&ring)
            .unwrap()
            .queue(send(unrelated, Verb::Ping.encode().unwrap()), now)
            .unwrap();
    }
    assert_eq!(
        relay.movers[&ring].outbound_transfers(),
        v0::MAX_SESSION_MESSAGES - usize::from(!keep_old_slot)
    );

    let get = Verb::Get {
        shelf: shelf.placement(),
        recognition: Recognition::Bloom {
            fingerprint,
            bloom: Box::new(Bloom::empty(salt, v0::MIN_BLOOM_BITS).unwrap()),
        },
    };
    enqueue(
        &relay,
        &mut peers[0],
        via,
        wrap(get.clone()).encode().unwrap(),
    );
    let transfer_facts = |relay: &Node, stage| {
        request_path_facts(relay)
            .into_iter()
            .filter(|fact| fact.token == Some(ask.request.id.0) && fact.stage == stage)
            .collect::<Vec<_>>()
    };
    let reservations = transfer_facts(&relay, "transfer_reserved").len();
    admit_at_the_occupied_limit(&mut relay, &mut peers[0], ask.request).await;
    assert_eq!(
        transfer_facts(&relay, "transfer_reserved").len(),
        reservations
    );
    assert_eq!(
        relay.movers[&ring].outbound_transfers(),
        v0::MAX_SESSION_MESSAGES,
        "the new round replaces one slot and keeps all unrelated slots"
    );
    let next = exchange(&mut relay, &mut peers, 1, ask.request.id).await;
    assert_eq!(next.metadata.path, NetworkPath::Carried { carrier });
    assert_eq!(
        next.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    assert_ne!(next.metadata.reverse_path, first.metadata.reverse_path);
    assert_eq!(decode_verb(next.body.as_slice()).unwrap(), get);
    let completions = transfer_facts(&relay, "completion");
    assert_eq!(completions.len(), usize::from(!keep_old_slot));
    assert!(
        completions
            .iter()
            .all(|fact| fact.reason == "relay_hop_handed_off")
    );
    let body = make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let reply = Response::Data(Verb::Data {
        shelf: shelf.placement(),
        snapshot: [2; 16],
        boxes: vec![body.bytes().to_vec()],
    });
    enqueue(
        &relay,
        &mut peers[1],
        next.metadata,
        reply.encode().unwrap(),
    );
    let received = exchange(&mut relay, &mut peers, 0, ask.request.id).await;
    assert_eq!(received.metadata.origin, target);
    assert_eq!(Response::decode(received.body.as_slice()).unwrap(), reply);
}

#[tokio::test(flavor = "current_thread")]
async fn p2_helper_scope_carried_find_node_returns_through_namer() {
    carried_find_node(false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn p2_helper_scope_rejects_altered_fixture_result_without_consuming_ask() {
    carried_find_node(true, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn p2_helper_scope_preserves_final_semantic_refusal() {
    carried_find_node(false, true).await;
}

async fn carried_find_node(alter: bool, final_refusal: bool) {
    use airgraph_wire::schema::NodeInfo;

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
    relay.enable_observations();
    let ctx = relay.core.context_for(ring).unwrap();
    let carrier = relay.core.peer_for(ring).unwrap();
    let remote = |id| {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = Peer {
            id: [id; 32],
            pointer: mover.start().unwrap(),
        };
        mover.activate(ctx, peer.id).unwrap();
        (mover, peer)
    };
    let (reader_mover, reader) = remote(4);
    let (target_mover, target) = remote(7);
    let (named_mover, named) = remote(9);
    let mut peers = [reader_mover, target_mover, named_mover];
    let enqueue = |relay: &Node, mover: &mut UdpMover, meta: NetworkMetadata, body: Vec<u8>| {
        mover
            .queue(send(meta, body), relay.clock.sample().unwrap().monotonic.0)
            .unwrap();
    };
    let ask = metadata(ctx, reader, target, 3);
    let inner = Verb::FindNode { target: named.id };
    peers[0]
        .queue(send(ask, inner.encode().unwrap()), Duration::ZERO)
        .unwrap();
    let mut unreachable = false;
    for tick in 0..=7 {
        let output = peers[0].tick(Duration::from_millis(tick * 200)).unwrap();
        assert!(
            output
                .datagrams
                .iter()
                .all(|packet| packet.to == target.pointer)
        );
        unreachable |= output.events.iter().any(|event| {
            matches!(event,
            MoverEvent::Completion(c) if c.metadata == ask
                && c.outcome == NetworkOutcome::DirectUnreachable)
        });
    }
    assert!(unreachable);

    let ping = metadata(ctx, target, carrier, 1);
    enqueue(&relay, &mut peers[1], ping, Verb::Ping.encode().unwrap());
    let pong = exchange(&mut relay, &mut peers, 1, ping.request.id).await;
    assert_eq!(
        Response::decode(pong.body.as_slice()).unwrap(),
        Response::Pong
    );
    let root_query = metadata(ctx, reader, carrier, 2);
    enqueue(
        &relay,
        &mut peers[0],
        root_query,
        Verb::FindNode { target: target.id }.encode().unwrap(),
    );
    let root_result = exchange(&mut relay, &mut peers, 0, root_query.request.id).await;
    assert!(
        matches!(Response::decode(root_result.body.as_slice()).unwrap(),
        Response::Nodes(nodes) if nodes.iter().any(|node| node.id == target.id && node.pointer == target.pointer))
    );
    enqueue(
        &relay,
        &mut peers[0],
        NetworkMetadata {
            recipient: carrier,
            ..ask
        },
        Verb::Forward {
            to: target.pointer,
            hops_left: v0::MAX_HELPERS,
            message: Box::new(inner.clone()),
        }
        .encode()
        .unwrap(),
    );
    let delivered = exchange(&mut relay, &mut peers, 1, ask.request.id).await;
    assert_eq!(delivered.metadata.path, NetworkPath::Carried { carrier });
    assert_eq!(
        delivered.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    assert_eq!(decode_verb(delivered.body.as_slice()).unwrap(), inner);
    let result = Response::Nodes(vec![NodeInfo {
        id: named.id,
        pointer: named.pointer,
    }]);
    enqueue(
        &relay,
        &mut peers[1],
        delivered.metadata,
        result.encode().unwrap(),
    );
    if alter {
        peers[0].check_altered_result_in_fixture(ask.request);
        assert!(
            exchange_until(&mut relay, &mut peers, 0, ask.request.id, false, true)
                .await
                .is_none()
        );
        return;
    }
    let received = exchange(&mut relay, &mut peers, 0, ask.request.id).await;
    assert_eq!(Response::decode(received.body.as_slice()).unwrap(), result);
    assert_eq!(received.metadata.origin, target);
    assert!(
        relay.events.iter().any(|event| matches!(event,
        Output::Observation(Trace::UdpReceived { token, from })
        if *token == ask.request && *from == target.pointer)),
        "the final answer must transit the helper that named the target"
    );

    // The returned pair was never in the relay's book. A subsequent ordinary
    // dial failure can use it via this same helper's exact scope.
    let (verb, response) = if final_refusal {
        (
            Verb::Register {
                shelf: Shelf::cut(0, [0; 32]).unwrap().placement(),
                write_depth: 0,
                epoch: 0,
            },
            Response::Refused {
                closer: vec![[11; 32]],
            },
        )
    } else {
        (Verb::Ping, Response::Pong)
    };
    let follow = metadata(ctx, reader, named, 4);
    queue_named_fallback(&relay, &mut peers[0], follow, carrier, verb.clone());
    let arrived = exchange(&mut relay, &mut peers, 2, follow.request.id).await;
    assert_eq!(decode_verb(arrived.body.as_slice()).unwrap(), verb);
    assert_eq!(arrived.metadata.origin, reader);
    assert_eq!(
        arrived.metadata.origin_validation,
        OriginValidation::ReturnRoutable
    );
    enqueue(
        &relay,
        &mut peers[2],
        arrived.metadata,
        response.encode().unwrap(),
    );
    let result = exchange(&mut relay, &mut peers, 0, follow.request.id).await;
    assert_eq!(result.metadata.origin, named);
    assert_eq!(result.metadata.path, NetworkPath::Carried { carrier });
    assert_eq!(Response::decode(result.body.as_slice()).unwrap(), response);
}

fn queue_named_fallback(
    relay: &Node,
    requester: &mut UdpMover,
    follow: NetworkMetadata,
    carrier: Peer,
    verb: Verb,
) {
    let now = relay.clock.sample().unwrap().monotonic.0;
    // Preserve the fixture's original non-answer on the direct path without
    // introducing a new wire request or overriding a live send owner.
    requester
        .queue(send(follow, verb.encode().unwrap()), now)
        .unwrap();
    let mut missed = false;
    for tick in 0..=7 {
        let packets = requester
            .tick(now + Duration::from_millis(tick * 200))
            .unwrap();
        assert!(
            packets
                .datagrams
                .iter()
                .all(|packet| packet.to == follow.recipient.pointer)
        );
        missed |= packets.events.iter().any(|event| {
            matches!(event,
            MoverEvent::Completion(c) if c.metadata == follow
                && c.outcome == NetworkOutcome::DirectUnreachable)
        });
    }
    assert!(missed);
    let forward = Verb::Forward {
        to: follow.recipient.pointer,
        hops_left: v0::MAX_HELPERS,
        message: Box::new(verb),
    };
    requester
        .queue(
            send(
                NetworkMetadata {
                    recipient: carrier,
                    ..follow
                },
                forward.encode().unwrap(),
            ),
            now,
        )
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn r3_store_worker_real_mover_get_passes_parked_deposit_and_drain_waits() {
    held_mover_get(false, false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn r3_review_admitted_get_keeps_its_epoch() {
    held_mover_get(true, false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn r3_rollback_visibility_probe() {
    held_mover_get(false, true, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn r3_amendment2_deferred_gets_keep_one_existing_slot_until_answer() {
    held_mover_get(false, true, true).await;
}

async fn held_mover_get(cross_epoch: bool, roll_back: bool, fill_slots: bool) {
    use airgraph_wire::schema::encode_placement;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("holder");
    let ring = context(0).ring;
    let epoch = 2000;
    let now = epoch * v0::NETWORK_EPOCH_HOURS * 3600 + 30;
    let shelf = Shelf::cut(0, [0; 32]).unwrap().placement();
    let committed = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
    let pending = make_heartbeat(epoch, 1, &mut OsEntropy).unwrap();
    let mut store =
        FileStore::open(&path, OpenMode::CreateWithOrdinalProof(to_store(state(0)))).unwrap();
    store
        .write_box(
            BoxHeader {
                own_commit: None,
                role: BoxRole::Tenant,
                protocol_id: committed.id(),
                shelf: encode_placement(&shelf),
                placement: encode_placement(&committed.placement().placement()),
                expires: now
                    + if roll_back {
                        1
                    } else {
                        airgraph_core::clock::TENANT_TTL.as_secs()
                    },
                conversation: None,
                ring: [0; 9],
            },
            committed.bytes(),
        )
        .unwrap();
    drop(store);
    let wall = Arc::new(AtomicU64::new(now));
    let open = || {
        Node::open_with_wall_clock(
            super::recognition_reopen::history_options(&path, &[ring]),
            STORE_MEASURING_LINE,
            Arc::clone(&wall),
        )
        .unwrap()
    };
    let mut hub = open();
    super::recognition_reopen::start_history_node(&mut hub, &[ring]).await;
    while hub.poll_output(Duration::ZERO).await.unwrap().is_some() {}
    let mut held = super::store_worker::HeldImage::on(&hub);
    let ctx = hub.core.context_for(ring).unwrap();
    let holder = hub.core.peer_for(ring).unwrap();
    let mut client = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = Peer {
        id: [0xa4; 32],
        pointer: client.start().unwrap(),
    };
    client.activate(ctx, peer.id).unwrap();
    let fingerprint =
        |ids| fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(ids)).unwrap());
    let deposit = metadata(ctx, peer, holder, 81);
    client
        .queue(
            send(
                deposit,
                Verb::Deposit {
                    shelf,
                    snapshot: fingerprint(vec![pending.id()]),
                    epoch,
                    boxes: vec![pending.bytes().to_vec()],
                }
                .encode()
                .unwrap(),
            ),
            hub.clock.monotonic().0,
        )
        .unwrap();
    let mut outcomes = Vec::new();
    let mut replies = Vec::new();
    for _ in 0..128 {
        pump_r3_mover(&mut hub, ring, &mut client, &mut outcomes, &mut replies).await;
        if hub.parked.is_some() {
            break;
        }
    }
    assert_eq!(hub.parked.as_ref().unwrap().1.request, deposit.request);
    (&mut held.entered).await.unwrap();
    if cross_epoch {
        let wall = Arc::clone(&wall);
        hub.ingress_admitted = Some(Box::new(move || {
            wall.store(
                (epoch + 1) * v0::NETWORK_EPOCH_HOURS * 3600,
                Ordering::Relaxed,
            );
        }));
    }
    let ask = metadata(ctx, peer, holder, 82);
    client
        .queue(
            send(
                ask,
                Verb::Get {
                    shelf,
                    recognition: Recognition::Fingerprint(fingerprint(Vec::new())),
                }
                .encode()
                .unwrap(),
            ),
            hub.clock.monotonic().0,
        )
        .unwrap();
    for _ in 0..128 {
        pump_r3_mover(&mut hub, ring, &mut client, &mut outcomes, &mut replies).await;
        if cross_epoch && hub.ingress_admitted.is_none() {
            wall.store(now, Ordering::Relaxed);
        }
        if replies.iter().any(|(token, _)| *token == ask.request.id) {
            break;
        }
    }
    assert!(hub.store_busy());
    assert!(
        hub.ingress_admitted.is_none(),
        "the admission cut hook was not reached"
    );
    assert_eq!(hub.parked.as_ref().unwrap().1.request, deposit.request);
    assert!(
        !outcomes
            .iter()
            .any(|completion| completion.metadata.request == deposit.request
                && completion.outcome == NetworkOutcome::FinalDelivered)
    );
    assert_eq!(
        replies,
        [(
            ask.request.id,
            Response::Data(Verb::Data {
                shelf,
                snapshot: fingerprint(vec![committed.id()]),
                boxes: vec![committed.bytes().to_vec()]
            })
        )]
    );
    if roll_back {
        wall.store(now + 1, Ordering::Relaxed);
        hub.advance_calendar().unwrap();
        wall.store(now, Ordering::Relaxed);
    }

    let mut deferred_ids = Vec::new();
    if fill_slots {
        assert!(roll_back && hub.expiry_owed.is_some());
        let mover = &hub.movers[&ring];
        assert_eq!(
            mover.ingress_slots_for_test(),
            (1, 0),
            "only the held deposit"
        );
        assert_eq!(mover.reassembly_bytes(), 0);
        let get = Verb::Get {
            shelf,
            recognition: Recognition::Fingerprint(fingerprint(vec![pending.id()])),
        }
        .encode()
        .unwrap();
        for serial in 100..(100 + v0::MAX_SESSION_MESSAGES as u8 - 1) {
            let request = metadata(ctx, peer, holder, serial);
            deferred_ids.push(request.request.id);
            client
                .queue(send(request, get.clone()), hub.clock.monotonic().0)
                .unwrap();
        }
        for _ in 0..128 {
            pump_r3_mover(&mut hub, ring, &mut client, &mut outcomes, &mut replies).await;
            if hub.movers[&ring].ingress_slots_for_test().1 == deferred_ids.len() {
                break;
            }
        }
        let at = hub.clock.monotonic().0;
        let mover = hub.movers.get_mut(&ring).unwrap();
        assert_eq!(
            mover.ingress_slots_for_test(),
            (v0::MAX_SESSION_MESSAGES, deferred_ids.len())
        );
        assert_eq!(mover.reassembly_bytes(), deferred_ids.len() * get.len());
        assert!(mover.completed_get().is_some());
        let extra = client.request_open_for_test(metadata(ctx, peer, holder, 200), get.len(), at);
        assert!(matches!(
            mover.ingest_ready(&extra, peer.pointer, now, at),
            Err(MoverError::Limit)
        ));
        assert_eq!(
            mover.ingress_slots_for_test(),
            (v0::MAX_SESSION_MESSAGES, deferred_ids.len())
        );
        assert_eq!(mover.reassembly_bytes(), deferred_ids.len() * get.len());
        assert!(!replies.iter().any(|(id, _)| deferred_ids.contains(id)));
        assert!(
            !outcomes
                .iter()
                .any(|c| deferred_ids.contains(&c.metadata.request.id))
        );
    }

    // Cancel an actual empty poll while it waits on the held foreground job.
    // The next poll must still receive the receipt and return a reopenable cut.
    {
        use std::future::Future;
        let mut poll = std::pin::pin!(hub.poll_output(Duration::ZERO));
        poll_fn(|cx| {
            assert!(
                poll.as_mut().poll(cx).is_pending(),
                "false empty drain during a held write"
            );
            Poll::Ready(())
        })
        .await;
    }
    held.observed.send(()).unwrap_or(());
    assert!(
        held.join(),
        "authenticated mover DATA did not arrive before worker release"
    );
    while hub.poll_output(Duration::ZERO).await.unwrap().is_some() {}
    let drained = hub.store_status().unwrap();
    assert_eq!(drained.held_for_others, if roll_back { 1 } else { 2 });
    // Wait for replies without driving another hub service turn between pumps.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        pump_r3_mover(&mut hub, ring, &mut client, &mut outcomes, &mut replies).await;
        if replies
            .iter()
            .any(|(token, _)| *token == deposit.request.id)
        {
            break;
        }
        let _ =
            tokio::time::timeout(Duration::from_millis(5), client.peek_datagram_for_test()).await;
    }
    assert!(replies.contains(&(deposit.request.id, Response::Accepted)));
    if fill_slots {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            pump_r3_mover(&mut hub, ring, &mut client, &mut outcomes, &mut replies).await;
            if deferred_ids
                .iter()
                .all(|id| replies.iter().any(|(reply, _)| reply == id))
            {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(5), client.peek_datagram_for_test())
                .await;
        }
        assert_eq!(hub.movers[&ring].ingress_slots_for_test(), (0, 0));
        assert_eq!(hub.movers[&ring].reassembly_bytes(), 0);
        let answers: BTreeMap<_, _> = replies
            .iter()
            .filter(|(id, _)| deferred_ids.contains(id))
            .map(|(id, answer)| (id.0, answer))
            .collect();
        assert_eq!(answers.len(), deferred_ids.len());
        assert_eq!(
            replies
                .iter()
                .filter(|(id, _)| deferred_ids.contains(id))
                .count(),
            deferred_ids.len()
        );
        for id in deferred_ids {
            assert_eq!(
                answers[&id.0],
                &Response::Data(Verb::Data {
                    shelf,
                    snapshot: fingerprint(vec![pending.id()]),
                    boxes: Vec::new(),
                })
            );
        }
    }
    if roll_back {
        let fresh = metadata(ctx, peer, holder, 83);
        let exact = fingerprint(vec![pending.id()]);
        client
            .queue(
                send(
                    fresh,
                    Verb::Get {
                        shelf,
                        recognition: Recognition::Fingerprint(exact),
                    }
                    .encode()
                    .unwrap(),
                ),
                hub.clock.monotonic().0,
            )
            .unwrap();
        for _ in 0..128 {
            pump_r3_mover(&mut hub, ring, &mut client, &mut outcomes, &mut replies).await;
            if replies.iter().any(|(token, _)| *token == fresh.request.id) {
                break;
            }
        }
        assert_eq!(
            replies.last(),
            Some(&(
                fresh.request.id,
                Response::Data(Verb::Data {
                    shelf,
                    snapshot: exact,
                    boxes: Vec::new(),
                })
            )),
            "durably expired tenant remained in the GET membership cut after wall rollback"
        );
    }
    drop(hub);
    let reopened = open().store_status().unwrap();
    assert_eq!(reopened.held_for_others, drained.held_for_others);
    assert_eq!(reopened.usage, drained.usage);
}

async fn pump_r3_mover(
    hub: &mut Node,
    ring: RingKey,
    client: &mut UdpMover,
    outcomes: &mut Vec<NetworkCompletion>,
    replies: &mut Vec<(RequestId, Response)>,
) {
    hub.flush_movers().await.unwrap();
    let now = hub.clock.sample().unwrap();
    let tick = client.tick(now.monotonic.0).unwrap();
    client.dispatch(&tick.datagrams).await.unwrap();
    while let Some(DatagramRead::Received(bytes, observed)) = client.try_datagram().unwrap() {
        let output = client
            .ingest(&bytes, observed, now.wall.0.as_secs(), now.monotonic.0)
            .unwrap();
        client.dispatch(&output.datagrams).await.unwrap();
        for event in output.events {
            match event {
                MoverEvent::Completion(completion) => outcomes.push(completion),
                MoverEvent::Network(envelope) => {
                    let done = client
                        .finish_request(envelope.metadata, true, now.monotonic.0)
                        .unwrap();
                    client.dispatch(&done.datagrams).await.unwrap();
                    replies.push((
                        envelope.metadata.request.id,
                        Response::decode(envelope.body.as_slice()).unwrap(),
                    ));
                }
                _ => {}
            }
        }
    }
    while let Some(packet) = hub.movers[&ring].try_datagram().unwrap() {
        hub.ingest_received(ring, Ok(packet)).await.unwrap();
    }
    tokio::task::yield_now().await;
}
