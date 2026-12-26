use super::*;
use crate::udp::{Datagram, SocketOperation};
use airgraph_core::recovery::Conversation;
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::{
    recognition::{fingerprint_from_digest, set_fingerprint_preimage},
    schema::{Response, Verb},
};
use std::io;

#[tokio::test(flavor = "current_thread")]
async fn review_round2_airplane_resume_retries_unavailable_explicit_bind() {
    for failed_before_suspend in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let hub_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = probe.local_addr().unwrap();
        let hub_pointer = hub_probe.local_addr().unwrap();
        drop(probe);
        drop(hub_probe);
        let mut hub = network_node(
            root.path().join("hub"),
            RingConfig {
                key: ring,
                pointer: hub_pointer,
                seeds: vec![],
            },
        );
        hub.start().await.unwrap();
        let mut node = network_node(
            root.path().join("reader"),
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![hub_pointer],
            },
        );
        node.start().await.unwrap();
        make_join_due(&mut node, ring);
        node.advance_calendar().unwrap();
        node.movers
            .get_mut(&ring)
            .unwrap()
            .set_bind_for_test("192.0.2.254:1702".parse().unwrap());
        if failed_before_suspend {
            node.ingest_received(
                ring,
                Ok(DatagramRead::Warning(SocketError {
                    operation: SocketOperation::Send,
                    error: io::ErrorKind::AddrNotAvailable.into(),
                })),
            )
            .await
            .unwrap();
            node.sync_network_and_drain().unwrap();
            assert!(node.path_health[&ring].socket_closed());
        }
        node.set_airplane(true).await.unwrap();
        assert!(node.movers[&ring].local_addr().is_none());
        node.clock.origin -= Duration::from_secs(5);
        node.sync_network_and_drain().unwrap();
        assert!(
            node.movers[&ring].local_addr().is_none(),
            "airplane mode must not bind"
        );
        let resumed = node.set_airplane(false).await;
        assert!(
            resumed.is_ok(),
            "an unavailable resumed bind must remain recoverable: {resumed:?}"
        );
        loop {
            match node.poll_output(Duration::ZERO).await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) => panic!("resumed bind failure must not stop polling: {error}"),
            }
        }
        assert!(matches!(node.poll_state, PollState::Running));
        assert!(node.path_health[&ring].socket_closed());
        node.movers
            .get_mut(&ring)
            .unwrap()
            .set_bind_for_test(pointer);
        node.clock.origin -= Duration::from_secs(5);
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                hub.poll_output(Duration::from_millis(1)).await.unwrap();
                if matches!(node.poll_output(Duration::from_millis(1)).await.unwrap(),
                    Some(Output::Event(OwnedEvent {
                        event: NodeEvent::RemoteJoined { peer, .. }, ..
                    })) if peer.pointer == hub_pointer)
                {
                    break;
                }
            }
        })
        .await
        .expect("resumed bind must reconnect when its address returns");
        assert_eq!(node.movers[&ring].local_addr(), Some(pointer));
        node.stop().await.unwrap();
        hub.stop().await.unwrap();
    }

    // Keep initial start errors, including a held explicit port, unchanged.
    for missing in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind = if missing {
            "192.0.2.254:1702".parse().unwrap()
        } else {
            occupied.local_addr().unwrap()
        };
        let mut node = network_node(
            root.path().join("initial"),
            RingConfig {
                key: context(0).ring,
                pointer: bind,
                seeds: vec![],
            },
        );
        let expected = if missing {
            io::ErrorKind::AddrNotAvailable
        } else {
            io::ErrorKind::AddrInUse
        };
        assert!(matches!(node.start().await,
            Err(DriverError::Mover(MoverError::Socket(SocketError {
                operation: SocketOperation::Bind, error,
            }))) if error.kind() == expected));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn review_recovery_closed_socket_keeps_polling_and_resumes_real_udp() {
    let root = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let local_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let hub_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pointer = local_probe.local_addr().unwrap();
    let hub_pointer = hub_probe.local_addr().unwrap();
    drop(local_probe);
    drop(hub_probe);
    let mut hub = network_node(
        root.path().join("hub"),
        RingConfig {
            key: ring,
            pointer: hub_pointer,
            seeds: vec![],
        },
    );
    hub.start().await.unwrap();
    let mut node = network_node(
        root.path().join("reader"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![hub_pointer],
        },
    );
    node.start().await.unwrap();
    make_join_due(&mut node, ring);
    node.advance_calendar().unwrap();
    let before = node.movers[&ring].active_context();
    node.movers
        .get_mut(&ring)
        .unwrap()
        .set_bind_for_test("192.0.2.254:1702".parse().unwrap());
    node.ingest_received(
        ring,
        Ok(DatagramRead::Warning(SocketError {
            operation: SocketOperation::Send,
            error: io::ErrorKind::AddrNotAvailable.into(),
        })),
    )
    .await
    .unwrap();
    node.sync_network_and_drain().unwrap();
    assert!(node.path_health[&ring].socket_closed());
    assert!(node.network_permitted());

    // A completed ingress/timer batch can still be waiting when its
    // completion causes recovery to close the socket. Even an empty batch
    // must not call dispatch_poll on that closed mover.
    node.finished_ingress
        .push_back((ring, before, MoverOutput::default()));
    loop {
        match node.poll_output(Duration::ZERO).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(error) => panic!("expected closed-for-recovery socket must not stop poll: {error}"),
        }
    }
    assert!(matches!(node.poll_state, PollState::Running));
    assert!(node.path_health[&ring].socket_closed());
    node.service_turn(None).await.unwrap();
    assert!(node.movers[&ring].local_addr().is_none());

    node.movers
        .get_mut(&ring)
        .unwrap()
        .set_bind_for_test(pointer);
    node.clock.origin -= Duration::from_secs(5);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            hub.poll_output(Duration::from_millis(1)).await.unwrap();
            if matches!(node.poll_output(Duration::from_millis(1)).await.unwrap(),
                Some(Output::Event(OwnedEvent {
                    event: NodeEvent::RemoteJoined { peer, .. }, ..
                })) if peer.pointer == hub_pointer)
            {
                break;
            }
        }
    })
    .await
    .expect("traffic must resume once the configured bind returns");
    assert_eq!(node.movers[&ring].local_addr(), Some(pointer));
    assert_eq!(node.movers[&ring].active_context(), before);
    node.stop().await.unwrap();
    hub.stop().await.unwrap();
}

#[test]
fn a_single_peer_advisory_does_not_change_local_path_health() {
    let mut health = PathHealth::default();
    assert!(warning_visible(
        &mut health,
        Duration::ZERO,
        &SocketError {
            operation: SocketOperation::Receive,
            error: io::ErrorKind::ConnectionRefused.into(),
        }
    ));
    assert!(!health.on_io_success());
    assert!(!health.on_request_failed_while_unavailable(Duration::ZERO));
}

#[tokio::test(flavor = "current_thread")]
async fn broken_send_path_reopens_and_delivers_a_real_message() {
    for kind in [
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::AddrNotAvailable,
    ] {
        let root = tempfile::tempdir().unwrap();
        let ring = context(0).ring;
        let mut hub = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let hub_pointer = hub.start().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = socket.local_addr().unwrap();
        drop(socket);
        let (knowledge, exact, expected) = super::fifo_poll::exact_entry(31);
        let mut snapshot = Snapshot::default();
        snapshot
            .conversations
            .insert(knowledge.conv_id, Conversation::new(knowledge, None));
        let state = snapshot.encode(ByteLimit(1 << 20)).unwrap();
        let path = root.path().join("reader");
        drop(FileStore::open(&path, OpenMode::Create(to_store(state))).unwrap());
        let mut options = network_options(
            path,
            RingConfig {
                key: ring,
                pointer,
                seeds: vec![hub_pointer],
            },
        );
        options.create = false;
        let wall = Arc::new(AtomicU64::new(10_010));
        let mut node = Node::open_with_wall_clock(options, 1 << 20, wall).unwrap();
        node.enable_observations();
        node.start().await.unwrap();
        let ctx = node.core.context_for(ring).unwrap();
        hub.activate(ctx, [88; 32]).unwrap();
        make_join_due(&mut node, ring);
        node.advance_calendar().unwrap();
        let before = node.movers[&ring].active_context();
        let output = node
            .movers
            .get_mut(&ring)
            .unwrap()
            .tick(node.clock.monotonic().0)
            .unwrap();
        let packet = output.datagrams.first().unwrap();
        let bytes = packet.bytes.clone();
        let to = packet.to;
        node.movers[&ring].inject_send_faults_for_test(kind, 50);
        for _ in 0..50 {
            node.handle_output(
                ring,
                before,
                MoverOutput {
                    datagrams: vec![Datagram {
                        to,
                        bytes: bytes.clone(),
                    }],
                    events: vec![],
                },
            )
            .await
            .unwrap();
        }
        assert_eq!(
            node.events
                .iter()
                .filter(|event| matches!(event, Output::PollWarning(_)))
                .count(),
            1
        );
        assert_eq!(
            node.events
                .iter()
                .filter(|event| matches!(event,
                    Output::Observation(Trace::Request(fact)) if fact.stage == "udp_warning"
                ))
                .count(),
            50,
            "trace must retain every suppressed warning"
        );
        if kind == io::ErrorKind::NetworkUnreachable {
            node.movers[&ring].inject_send_faults_for_test(kind, 20);
            for _ in 0..7 {
                node.clock.origin -= Duration::from_millis(300);
                node.flush_movers().await.unwrap();
            }
        } else {
            node.flush_movers().await.unwrap();
        }
        node.movers[&ring].inject_send_faults_for_test(kind, 0);
        assert_eq!(node.movers[&ring].active_context(), before);
        assert_eq!(node.movers[&ring].local_addr(), Some(pointer));
        assert!(!node.path_health[&ring].socket_closed());

        let paid = exact.boxed.placement().placement();
        let fingerprint = fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage([exact.boxed.id()])).unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(output) = node.poll_output(Duration::from_millis(5)).await.unwrap()
                    && matches!(output, Output::Event(event) if event.event == expected)
                {
                    break;
                }
                let clock = node.clock.sample().unwrap();
                while let Some(DatagramRead::Received(bytes, observed)) =
                    hub.try_datagram().unwrap()
                {
                    let mut output = hub
                        .ingest(&bytes, observed, clock.wall.0.as_secs(), clock.monotonic.0)
                        .unwrap();
                    for event in std::mem::take(&mut output.events) {
                        let MoverEvent::Network(request) = event else {
                            continue;
                        };
                        let verb = airgraph_wire::decode_verb(request.body.as_slice()).unwrap();
                        let reply = match verb {
                            Verb::FindNode { .. } => Response::Nodes(vec![]),
                            Verb::Register { .. } => Response::Accepted,
                            Verb::Index { shelf, .. } => Response::Listing {
                                entries: vec![],
                                holder: shelf.covers(&paid).then_some([88; 32]),
                            },
                            Verb::Get { shelf, .. } => Response::Data(Verb::Data {
                                shelf,
                                snapshot: fingerprint,
                                boxes: if shelf.covers(&paid) {
                                    vec![exact.boxed.bytes().to_vec()]
                                } else {
                                    vec![]
                                },
                            }),
                            Verb::Ping => Response::Pong,
                            other => panic!("unexpected recovery request: {other:?}"),
                        };
                        output.datagrams.extend(
                            hub.finish_request(request.metadata, true, clock.monotonic.0)
                                .unwrap()
                                .datagrams,
                        );
                        let bytes = reply.encode().unwrap();
                        let limit = ByteLimit(bytes.len());
                        hub.queue(
                            NetworkEnvelope {
                                metadata: request.metadata,
                                body: BoundedBytes::new(bytes, limit).unwrap(),
                            },
                            clock.monotonic.0,
                        )
                        .unwrap();
                    }
                    output
                        .datagrams
                        .extend(hub.tick(clock.monotonic.0).unwrap().datagrams);
                    hub.dispatch(&output.datagrams).await.unwrap();
                }
            }
        })
        .await
        .expect("path recovery must deliver the missing message");
        assert_eq!(
            node.core.context_for(ring),
            Some(ctx),
            "same IP must keep the identity"
        );
        assert!(
            !node.path_health.get_mut(&ring).unwrap().on_io_success(),
            "real exchange already marked path healthy"
        );
        node.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn vanished_explicit_bind_is_retried_without_failing_or_widening() {
    let root = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pointer = socket.local_addr().unwrap();
    drop(socket);
    let mut node = network_node(
        root.path().join("node"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![],
        },
    );
    node.start().await.unwrap();
    make_join_due(&mut node, ring);
    while node.poll_output(Duration::ZERO).await.unwrap().is_some() {}
    // The mover fixture changes only the configured source to emulate an
    // explicit interface address disappearing, without changing guest networking.
    node.movers
        .get_mut(&ring)
        .unwrap()
        .set_bind_for_test("192.0.2.254:1702".parse().unwrap());
    node.ingest_received(
        ring,
        Ok(DatagramRead::Warning(SocketError {
            operation: SocketOperation::Send,
            error: io::ErrorKind::AddrNotAvailable.into(),
        })),
    )
    .await
    .unwrap();
    node.sync_network_and_drain().unwrap();
    assert!(node.path_health[&ring].socket_closed());
    assert!(node.movers[&ring].local_addr().is_none());
    assert_eq!(
        node.movers[&ring].configured_bind_for_test(),
        "192.0.2.254:1702".parse().unwrap()
    );
    node.clock.origin -= Duration::from_secs(5);
    node.sync_network_and_drain().unwrap();
    assert!(node.path_health[&ring].socket_closed());
    node.movers
        .get_mut(&ring)
        .unwrap()
        .set_bind_for_test(pointer);
    node.clock.origin -= Duration::from_secs(5);
    node.sync_network_and_drain().unwrap();
    assert!(!node.path_health[&ring].socket_closed());
    assert_eq!(node.movers[&ring].local_addr(), Some(pointer));
    node.set_airplane(true).await.unwrap();
    node.clock.origin -= Duration::from_secs(10);
    node.sync_network_and_drain().unwrap();
    assert!(node.movers[&ring].local_addr().is_none());
}
