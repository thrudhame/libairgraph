use super::*;
use crate::parts::{MessageKey, part_round};
use airgraph_wire::mover_frame::{FrameKind, decode_frame};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    Readable,
    QueuedOutputAndBurst,
    Reclaimed,
}

async fn turn(node: &mut Node, wait: Duration) -> Vec<Output> {
    let first = node.poll_output(wait).await.unwrap();
    // Capture observations from this turn without running another driver turn.
    first.into_iter().chain(node.events.drain(..)).collect()
}

fn facts(output: &[Output]) -> impl Iterator<Item = RequestObservation> {
    output.iter().filter_map(|output| match output {
        Output::Observation(Trace::Request(fact)) => Some(*fact),
        _ => None,
    })
}

fn matches_transfer(fact: RequestObservation, key: MessageKey) -> bool {
    fact.token == Some(key.token)
        && fact.session == Some(key.session)
        && fact.reply == Some(key.reply)
        && fact.round == Some(key.round)
}

async fn ordinary_request_at_expiry(case: Case) {
    let root = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let seed_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let reader_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (seed_pointer, reader_pointer) = (
        seed_socket.local_addr().unwrap(),
        reader_socket.local_addr().unwrap(),
    );
    drop((seed_socket, reader_socket));
    let mut seed = network_node(
        root.path().join("seed"),
        RingConfig {
            key: ring,
            pointer: seed_pointer,
            seeds: vec![],
        },
    );
    let mut reader = network_node(
        root.path().join("reader"),
        RingConfig {
            key: ring,
            pointer: reader_pointer,
            seeds: vec![seed_pointer],
        },
    );
    seed.enable_observations();
    reader.enable_observations();
    seed.start().await.unwrap();
    reader.start().await.unwrap();
    make_join_due(&mut reader, ring);

    let wait = Duration::from_millis(5);
    let open = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let output = turn(&mut seed, wait).await;
            if let Some(open) = facts(&output).find(|fact| {
                fact.stage == "open_admitted"
                    && fact.pointer == reader_pointer
                    && fact.reply == Some(false)
            }) {
                break open;
            }
            turn(&mut reader, wait).await;
        }
    })
    .await
    .expect("ordinary two-node session did not admit the request");
    let key = MessageKey {
        session: open.session.unwrap(),
        token: open.token.unwrap(),
        reply: false,
        round: open.round.unwrap(),
    };
    let deadline = seed.movers[&ring].assembly_deadline_for_test(&key).unwrap();

    // In the negative control, expire before the sender even sees admission.
    if case == Case::Reclaimed {
        advance_to(&mut seed, deadline);
        turn(&mut seed, Duration::ZERO).await;
        assert_eq!(seed.movers[&ring].assembly_deadline_for_test(&key), None);
        assert_eq!(seed.movers[&ring].reassembly_bytes(), 0);
    }

    // Do not poll the receiver while the sender puts the exact admitted part
    // onto its socket. The peek is non-consuming and uses the real socket.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let output = turn(&mut reader, wait).await;
            if facts(&output).any(|fact| {
                fact.stage == "udp_sent"
                    && fact.reason == "first_part"
                    && fact.pointer == seed_pointer
                    && matches_transfer(fact, key)
            }) {
                break;
            }
        }
    })
    .await
    .expect("sender did not send the exact admitted request part");
    let received_count =
        |output: &[Output]| {
            output.iter().filter(|output| matches!(output,
            Output::Observation(Trace::UdpReceived { token, .. }) if token.id.0 == key.token
        )).count()
        };
    if case == Case::Reclaimed {
        // The sender may also have retried RequestOpen before receiving the
        // old admission. Neither it nor the part may recreate the reservation.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let output = turn(&mut seed, wait).await;
                assert_eq!(received_count(&output), 0);
                assert_eq!(seed.movers[&ring].reassembly_bytes(), 0);
                assert_eq!(seed.movers[&ring].assembly_deadline_for_test(&key), None);
                if facts(&output).any(|fact| {
                    fact.stage == "inbound_rejected"
                        && fact.reason == "unvalidated"
                        && matches_transfer(fact, key)
                }) {
                    break;
                }
            }
        })
        .await
        .expect("receiver did not reject the exact part sent after the expiry pass");
        eprintln!("{case:?}: late request rejected; no reservation or delivery");
        return;
    }
    let (bytes, from) = tokio::time::timeout(
        Duration::from_secs(5),
        seed.movers[&ring].peek_datagram_for_test(),
    )
    .await
    .unwrap();
    let readable = seed.clock.monotonic().0;
    let frame = decode_frame(&bytes).unwrap();
    assert_eq!((from, frame.kind), (reader_pointer, FrameKind::RequestPart));
    assert_eq!(
        (frame.session, frame.token, part_round(&frame).unwrap()),
        (key.session, key.token, key.round)
    );
    assert_eq!((frame.part_index, frame.part_count), (0, 1));
    eprintln!(
        "{case:?}: request sequence {} read-ready at {readable:?}; deadline {deadline:?}",
        frame.sequence
    );
    assert!(readable < deadline, "no pre-deadline readiness witness");
    assert_eq!(
        seed.movers[&ring].assembly_deadline_for_test(&key),
        Some(deadline)
    );
    advance_to(&mut seed, deadline);

    let mut queued_status = None;
    if case == Case::QueuedOutputAndBurst {
        // A normal retransmission joins the first readable datagram before
        // the receiver runs. Retain an earlier, real observation in its lane.
        let now = reader.clock.monotonic().0;
        let retry = reader.movers[&ring].next_deadline(now).unwrap();
        advance_to(&mut reader, retry);
        let output = turn(&mut reader, wait).await;
        assert!(facts(&output).any(|fact| fact.stage == "udp_sent"
            && fact.reason == "first_part"
            && matches_transfer(fact, key)));
        seed.events.push_back(request_fact(open));
        queued_status = Some(seed.command(Command::Status).unwrap());
        let first = seed.poll_output(Duration::ZERO).await.unwrap();
        assert!(matches!(first, Some(Output::Observation(Trace::Request(fact))) if fact == open));
        assert_eq!(
            seed.movers[&ring].assembly_deadline_for_test(&key),
            Some(deadline)
        );
    }

    eprintln!(
        "{case:?}: resuming receiver at {:?}",
        seed.clock.monotonic().0
    );
    let output = turn(&mut seed, Duration::ZERO).await;
    if let Some(status) = queued_status {
        assert!(
            matches!(output.first(), Some(Output::Event(OwnedEvent { command: Some(id), .. })) if *id == status)
        );
        assert!(
            seed.movers[&ring].try_datagram().unwrap().is_none(),
            "owed turn left queued UDP unread"
        );
    }
    let reply_key = MessageKey { reply: true, ..key };
    let mut nodes = usize::from(facts(&output).any(|fact| {
        fact.stage == "udp_sent" && fact.reason == "open" && matches_transfer(fact, reply_key)
    }));
    let mut requests = received_count(&output);
    let mut replies = 0;
    let joined = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let output = turn(&mut seed, wait).await;
            requests += received_count(&output);
            nodes += usize::from(facts(&output).any(|fact| {
                fact.stage == "udp_sent"
                    && fact.reason == "open"
                    && matches_transfer(fact, reply_key)
            }));
            let output = turn(&mut reader, wait).await;
            replies += received_count(&output);
            if let Some(peer) = output.into_iter().find_map(|output| match output {
                Output::Event(OwnedEvent {
                    event: NodeEvent::RemoteJoined { peer, .. },
                    ..
                }) => Some(peer),
                _ => None,
            }) {
                break peer;
            }
        }
    })
    .await;
    assert_eq!(
        (requests, replies),
        (1, 1),
        "readable FIND_NODE did not cause exactly one semantic NODES delivery (reply opens {nodes})"
    );
    assert!(nodes > 0, "no NODES open for the exact session/token/round");
    let peer = joined.expect("NODES did not cause RemoteJoined");
    assert_eq!(peer.pointer, seed_pointer);
    assert_ne!(peer.id, [0; 32]);
    eprintln!("{case:?}: one exact request and one semantic reply delivered; RemoteJoined");
}

fn advance_to(node: &mut Node, at: Duration) {
    // Move only this node's elapsed clock, keeping the real UDP queues and
    // the sender's independent request/retry clock intact.
    node.clock.origin -= at.saturating_sub(node.clock.monotonic().0);
    assert!(node.clock.monotonic().0 >= at);
}

#[tokio::test(flavor = "current_thread")]
async fn receives_readable_part_before_expiry() {
    ordinary_request_at_expiry(Case::Readable).await;
}

#[tokio::test(flavor = "current_thread")]
async fn drains_burst_at_zero_wait_with_queued_output() {
    ordinary_request_at_expiry(Case::QueuedOutputAndBurst).await;
}

#[tokio::test(flavor = "current_thread")]
async fn expiry_pass_is_final_before_part_arrives() {
    ordinary_request_at_expiry(Case::Reclaimed).await;
}
