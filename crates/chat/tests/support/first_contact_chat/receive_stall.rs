use super::*;

fn send_burst(peer: &mut LiveParticipant, id: &str, writer: &str, range: std::ops::Range<usize>) {
    for counter in range {
        peer.command(&format!("/send {} {writer}-{counter:02}", &id[..8]));
    }
}

fn wait_for_message(peer: &mut LiveParticipant, hub: &mut BlockingNode, id: &str, text: &str) {
    peer.wait_since(hub, 0, DELIVERY_WAIT, |line| {
        incoming(line) == Some((&id[..8], text))
    });
}

fn assert_numbered_history(peer: &mut LiveParticipant, hub: &mut BlockingNode, writer: &str) {
    let mark = peer.mark();
    peer.command("/history 100");
    peer.command("/list");
    let (end, _) = peer.wait_since(hub, mark, DELIVERY_WAIT, |line| line == "conversations\t1");
    let actual: Vec<_> = peer.transcript()[mark..end]
        .iter()
        .filter_map(|line| line.strip_prefix("history [")?.split_once("] "))
        .filter_map(|(_, record)| record.split_once(": "))
        .map(|(_, text)| text)
        .filter(|text| text.starts_with(&format!("{writer}-")))
        .collect();
    let expected: Vec<_> = (0..20)
        .map(|counter| format!("{writer}-{counter:02}"))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn receive_stall_first_contact_bursts_drain_in_order_across_receiver_restart() {
    let root = tempfile::tempdir().unwrap();
    let seed = local_socket().local_addr().unwrap();
    let mut hub = Hub(BlockingNode::open_distribution_centre(
        BlockingOptions {
            path: root.path().join("hub"),
            create: true,
            ring: Some(BlockingRing {
                bind: seed,
                seeds: vec![],
            }),
            levers: ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            read_depth: 4,
            minimum_depth: 4,
            prekey_policy: None,
        },
        ShelfLimit::default(),
    )
    .unwrap());
    hub.0.start().unwrap();
    let deadline = Instant::now() + DELIVERY_WAIT;
    while !hub
        .0
        .poll_event(Duration::from_millis(15))
        .unwrap()
        .is_some_and(|event| matches!(event.event, NodeEvent::LocalReady { .. }))
    {
        assert!(Instant::now() < deadline, "hub did not become ready");
    }
    let seed = seed.to_string();
    let alice_data = root.path().join("alice");
    let bob_data = root.path().join("bob");
    let mut alice = LiveParticipant::with_options(&alice_data, &seed, &[], Stdio::piped());
    let mut bob = LiveParticipant::with_options(&bob_data, &seed, &[], Stdio::piped());
    for peer in [&mut alice, &mut bob] {
        peer.wait_for_within(&mut hub.0, DELIVERY_WAIT, |line| line == "ready");
    }
    let bob_card = card(&mut bob, &mut hub.0);
    command(
        &mut alice,
        &mut hub.0,
        &format!("/connect {bob_card} receive stall"),
        |line| line == "Knock queued.",
    );
    bob.wait_for_within(&mut hub.0, DELIVERY_WAIT, |line| {
        line.starts_with("Knock received")
    });
    let (count, _) = command(&mut bob, &mut hub.0, "/knocks", |line| line == "knocks\t1");
    let (_, knock) = bob.wait_since(&mut hub.0, count + 1, DELIVERY_WAIT, |line| {
        line.starts_with("Inbound\t")
    });
    let thread = knock.split('\t').nth(1).unwrap();
    let (_, accepted) = command(
        &mut bob,
        &mut hub.0,
        &format!("/accept {}", &thread[..8]),
        |line| line.starts_with(&format!("accepted\t{thread}\t")),
    );
    let id = accepted.split('\t').nth(2).unwrap();
    alice.wait_since(&mut hub.0, 0, DELIVERY_WAIT, |line| {
        live_status(line, id, Some("ready-for-first-send"), None)
    });
    open_conversation(&mut alice, &mut hub.0, id);
    open_conversation(&mut bob, &mut hub.0, id);
    send_burst(&mut alice, id, "alice", 0..10);
    bob.wait_since(&mut hub.0, 0, DELIVERY_WAIT, |line| {
        live_status(line, id, Some("ready"), Some("peer-ready"))
    });
    send_burst(&mut bob, id, "bob", 0..10);
    wait_for_message(&mut bob, &mut hub.0, id, "alice-09");
    wait_for_message(&mut alice, &mut hub.0, id, "bob-09");

    bob.stop_polling(&mut hub.0);
    send_burst(&mut alice, id, "alice", 10..20);
    let mut reopened = LiveParticipant::with_options(&bob_data, &seed, &[], Stdio::piped());
    reopened.wait_for_within(&mut hub.0, DELIVERY_WAIT, |line| line == "ready");
    open_conversation(&mut reopened, &mut hub.0, id);
    send_burst(&mut reopened, id, "bob", 10..20);
    wait_for_message(&mut reopened, &mut hub.0, id, "alice-19");
    wait_for_message(&mut alice, &mut hub.0, id, "bob-19");
    assert_numbered_history(&mut alice, &mut hub.0, "alice");
    assert_numbered_history(&mut alice, &mut hub.0, "bob");
    assert_numbered_history(&mut reopened, &mut hub.0, "alice");
    assert_numbered_history(&mut reopened, &mut hub.0, "bob");
    alice.stop_polling(&mut hub.0);
    reopened.stop_polling(&mut hub.0);

    let bob_messages: Vec<_> = bob
        .transcript()
        .iter()
        .chain(reopened.transcript())
        .filter_map(|line| incoming(line).map(|(_, text)| text))
        .collect();
    let alice_messages: Vec<_> = alice
        .transcript()
        .iter()
        .filter_map(|line| incoming(line).map(|(_, text)| text))
        .collect();
    assert_eq!(
        bob_messages,
        (0..20).map(|n| format!("alice-{n:02}")).collect::<Vec<_>>()
    );
    assert_eq!(
        alice_messages,
        (0..20).map(|n| format!("bob-{n:02}")).collect::<Vec<_>>()
    );
    hub.0.stop().unwrap();
    for (name, peer) in [
        ("alice", &alice),
        ("bob", &bob),
        ("bob-reopened", &reopened),
    ] {
        println!("receive-stall-transcript-begin {name}");
        for line in peer.transcript() {
            println!("{line}");
        }
        println!("receive-stall-transcript-end {name}");
    }
}
