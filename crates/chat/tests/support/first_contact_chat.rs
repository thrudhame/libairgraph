use super::*;
use airgraph_transport::NodeEvent;
use airgraph_transport::blocking::{
    BlockingNode, BlockingOptions, BlockingRing, ReaderLevers, ShelfLimit,
};
use knock_udp::LiveParticipant;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[path = "first_contact_chat/receive_stall.rs"]
mod receive_stall;

struct Hub(BlockingNode);

impl Drop for Hub {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "loopback hub: {:?}\nstore: {:?}",
                self.0.status(),
                self.0.store_status()
            );
        }
    }
}

fn command(
    peer: &mut LiveParticipant,
    hub: &mut BlockingNode,
    input: &str,
    matches: impl Fn(&str) -> bool,
) -> (usize, String) {
    let mark = peer.mark();
    peer.command(input);
    peer.wait_since(hub, mark, DELIVERY_WAIT, matches)
}

fn card(peer: &mut LiveParticipant, hub: &mut BlockingNode) -> String {
    let mark = peer.mark();
    peer.command("/card");
    let (index, _) = peer.wait_since(hub, mark, DELIVERY_WAIT, |line| {
        line.starts_with("airgraph1:")
    });
    printed_card(&peer.transcript()[mark..=index].join("\n")).to_owned()
}

fn assert_empty_list(peer: &mut LiveParticipant, hub: &mut BlockingNode) {
    let mark = peer.mark();
    peer.command("/list");
    peer.command("/help");
    let (end, _) = peer.wait_since(hub, mark, DELIVERY_WAIT, |line| line.starts_with("/list |"));
    assert!(
        peer.transcript()[mark..end]
            .iter()
            .any(|line| line == "conversations\t0"),
        "a fresh chat must report its empty conversation list"
    );
}

fn list_conversation(
    peer: &mut LiveParticipant,
    hub: &mut BlockingNode,
    id: &str,
    state: Option<&str>,
) {
    let (header, _) = command(peer, hub, "/list", |line| {
        line.starts_with("conversations\t")
    });
    assert_eq!(peer.transcript()[header], "conversations\t1");
    let (_, row) = peer.wait_since(hub, header + 1, DELIVERY_WAIT, |line| {
        line.split('\t').count() == 7 && !line.starts_with("conversation-changed\t")
    });
    let fields: Vec<_> = row.split('\t').collect();
    assert_eq!(fields[1], &id[..8]);
    assert_eq!(fields[6], id);
    if let Some(state) = state {
        assert_eq!(fields[4], state);
    }
}

fn open_conversation(peer: &mut LiveParticipant, hub: &mut BlockingNode, id: &str) {
    command(peer, hub, &format!("/open {}", &id[..8]), |line| {
        line.starts_with(&format!("opened\t{id}\t"))
    });
}

fn live_status(line: &str, id: &str, status: Option<&str>, peer: Option<&str>) -> bool {
    let mut fields = line.split('\t');
    fields.next() == Some("conversation-changed")
        && fields.next() == Some(id)
        && fields
            .next()
            .is_some_and(|value| status.is_none_or(|status| value == status))
        && fields
            .next()
            .is_some_and(|value| peer.is_none_or(|peer| value == peer))
}

fn incoming(line: &str) -> Option<(&str, &str)> {
    let time = line.get(..8)?.as_bytes();
    if time[0] != b'['
        || time[3] != b':'
        || &time[6..] != b"] "
        || ![time[1], time[2], time[4], time[5]]
            .iter()
            .all(u8::is_ascii_digit)
    {
        return None;
    }
    line[8..].split_once(": ")
}

fn assert_incoming(peer: &LiveParticipant, id: &str, expected: &[&str]) {
    let messages: Vec<_> = peer
        .transcript()
        .iter()
        .filter_map(|line| incoming(line))
        .collect();
    let expected: Vec<_> = expected.iter().map(|text| (&id[..8], *text)).collect();
    assert_eq!(
        messages, expected,
        "unexpected message or duplicate on stdout"
    );
    assert!(
        !peer
            .transcript()
            .iter()
            .any(|line| line.starts_with("error:")
                || line.contains("DESIGNATE")
                || line.contains("PREKEY"))
    );
}

fn history_after_reopen(
    peer: &mut LiveParticipant,
    hub: &mut BlockingNode,
    expected: [(&str, &str); 2],
) {
    let mark = peer.mark();
    peer.command("/history");
    // /list is a command boundary: all history rows precede its count line.
    peer.command("/list");
    let (end, _) = peer.wait_since(hub, mark, DELIVERY_WAIT, |line| line == "conversations\t1");
    let rows: Vec<_> = peer.transcript()[mark..end]
        .iter()
        .filter_map(|line| line.strip_prefix("history [")?.split_once("] "))
        .map(|(_, record)| record.split_once(": ").unwrap())
        .collect();
    assert_eq!(rows.len(), expected.len());
    assert_eq!(
        rows.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from(expected)
    );
}

fn history_entries(data: &Path, id: &str, expected: [(&str, &str); 4]) -> BTreeMap<String, String> {
    let logs: Vec<_> = fs::read_dir(data.join("history"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .collect();
    assert_eq!(logs, [data.join("history").join(format!("{id}.jsonl"))]);
    let log = fs::read_to_string(&logs[0]).unwrap();
    let records: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), expected.len(), "{log}");
    let mut entries = BTreeMap::new();
    let mut ids = BTreeSet::new();
    let actual: BTreeSet<_> = records
        .iter()
        .map(|record| {
            let direction = record["dir"].as_str().unwrap();
            let text = record["text"].as_str().unwrap();
            let entry = record["entry_id"].as_str().unwrap();
            assert_eq!(entry.len(), 64);
            assert!(ids.insert(entry), "duplicate exact entry: {log}");
            assert!(
                entries.insert(text.to_owned(), entry.to_owned()).is_none(),
                "{log}"
            );
            (direction, text)
        })
        .collect();
    assert_eq!(actual, BTreeSet::from(expected));
    entries
}

#[test]
fn fresh_chat_accepts_a_live_knock_and_exchanges_messages_across_restart() {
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
    loop {
        assert!(Instant::now() < deadline, "hub did not become ready");
        if hub
            .0
            .poll_event(Duration::from_millis(15))
            .unwrap()
            .is_some_and(|event| matches!(event.event, NodeEvent::LocalReady { .. }))
        {
            break;
        }
    }
    assert_eq!(hub.0.status().unwrap().distribution_centre_shelves, 16);

    let alice_data = root.path().join("alice");
    let bob_data = root.path().join("bob");
    assert!(!alice_data.exists() && !bob_data.exists());
    let seed = seed.to_string();
    let mut alice = LiveParticipant::with_remembered_port(&alice_data, Some(&seed));
    let mut bob = LiveParticipant::with_remembered_port(&bob_data, Some(&seed));
    for peer in [&mut alice, &mut bob] {
        peer.wait_for_within(&mut hub.0, DELIVERY_WAIT, |line| line == "ready");
        assert_empty_list(peer, &mut hub.0);
    }
    let alice_card = card(&mut alice, &mut hub.0);
    let bob_card = card(&mut bob, &mut hub.0);
    let (alice_identity, _) = decode_shareable_card(&alice_card).unwrap();
    let (bob_identity, _) = decode_shareable_card(&bob_card).unwrap();
    assert_ne!(alice_identity.persona_pub, bob_identity.persona_pub);
    let alice_fingerprint = hex(&author_fingerprint(&alice_identity.persona_pub).unwrap());
    assert!(!alice_data.join("contacts.toml").exists() && !bob_data.join("contacts.toml").exists());

    let bob_waiting = bob.mark();
    let alice_waiting = alice.mark();
    command(
        &mut alice,
        &mut hub.0,
        &format!("/connect {bob_card} hello Bob"),
        |line| line == "Knock queued.",
    );
    bob.wait_since(&mut hub.0, bob_waiting, DELIVERY_WAIT, |line| {
        line.starts_with("Knock received")
            && line.contains(&alice_fingerprint[..8])
            && line.ends_with("(unverified): hello Bob")
    });
    let (count, _) = command(&mut bob, &mut hub.0, "/knocks", |line| line == "knocks\t1");
    let (_, knock) = bob.wait_since(&mut hub.0, count + 1, DELIVERY_WAIT, |line| {
        line.starts_with("Inbound\t")
    });
    let fields: Vec<_> = knock.split('\t').collect();
    assert_eq!(fields.len(), 5, "{knock}");
    let thread = fields[1];
    assert_eq!(thread.len(), 64);
    assert_eq!(
        &fields[2..],
        &[alice_fingerprint.as_str(), "unverified", "hello Bob"]
    );
    let accept = format!("/accept {}", &thread[..8]);
    let (accepted_at, accepted) = command(&mut bob, &mut hub.0, &accept, |line| {
        line.starts_with(&format!("accepted\t{thread}\t"))
    });
    let id = accepted.split('\t').nth(2).unwrap();
    assert_eq!(id.len(), 64);
    assert_ne!(id, thread);
    bob.wait_since(&mut hub.0, accepted_at + 1, DELIVERY_WAIT, |line| {
        live_status(line, id, None, None)
    });
    alice.wait_since(&mut hub.0, alice_waiting, DELIVERY_WAIT, |line| {
        line == format!("acceptance-candidate\t{thread}\t{id}")
    });
    alice.wait_since(&mut hub.0, alice_waiting, DELIVERY_WAIT, |line| {
        live_status(line, id, Some("ready-for-first-send"), None)
    });
    list_conversation(&mut alice, &mut hub.0, id, Some("ready-for-first-send"));
    list_conversation(&mut bob, &mut hub.0, id, None);
    open_conversation(&mut alice, &mut hub.0, id);
    open_conversation(&mut bob, &mut hub.0, id);
    let repeated = format!("already-accepted\t{thread}\t{id}");
    command(&mut bob, &mut hub.0, &accept, |line| line == repeated);

    let prefix = &id[..8];
    let bob_waiting = bob.mark();
    command(
        &mut alice,
        &mut hub.0,
        &format!("/send {prefix} hello-from-alice"),
        |line| line == format!("send-submitted\t{id}"),
    );
    bob.wait_since(&mut hub.0, bob_waiting, DELIVERY_WAIT, |line| {
        incoming(line) == Some((prefix, "hello-from-alice"))
    });
    bob.wait_since(&mut hub.0, accepted_at + 1, DELIVERY_WAIT, |line| {
        live_status(line, id, Some("ready"), Some("peer-ready"))
    });
    let alice_waiting = alice.mark();
    bob.command(&format!("/send {prefix} reply-from-bob"));
    alice.wait_since(&mut hub.0, alice_waiting, DELIVERY_WAIT, |line| {
        incoming(line) == Some((prefix, "reply-from-bob"))
    });
    alice.stop_polling(&mut hub.0);
    bob.stop_polling(&mut hub.0);
    assert_incoming(&alice, id, &["reply-from-bob"]);
    assert_incoming(&bob, id, &["hello-from-alice"]);

    let alice_port = fs::read_to_string(alice_data.join("port.txt")).unwrap();
    let bob_port = fs::read_to_string(bob_data.join("port.txt")).unwrap();
    assert_ne!(alice_port, bob_port);
    for port in [&alice_port, &bob_port] {
        let address = (Ipv4Addr::LOCALHOST, port.trim().parse().unwrap()).into();
        drop(super::port_wait::wait_for_udp_port(address, DELIVERY_WAIT));
    }
    let mut alice_reopened = LiveParticipant::with_remembered_port(&alice_data, None);
    let mut bob_reopened = LiveParticipant::with_remembered_port(&bob_data, None);
    for (peer, data, old_port, original_card) in [
        (&mut alice_reopened, &alice_data, alice_port, alice_card),
        (&mut bob_reopened, &bob_data, bob_port, bob_card),
    ] {
        peer.wait_for_within(&mut hub.0, DELIVERY_WAIT, |line| line == "ready");
        assert_eq!(fs::read_to_string(data.join("port.txt")).unwrap(), old_port);
        assert_eq!(card(peer, &mut hub.0), original_card);
        list_conversation(peer, &mut hub.0, id, Some("ready"));
        open_conversation(peer, &mut hub.0, id);
    }
    history_after_reopen(
        &mut alice_reopened,
        &mut hub.0,
        [("out", "hello-from-alice"), ("in", "reply-from-bob")],
    );
    history_after_reopen(
        &mut bob_reopened,
        &mut hub.0,
        [("in", "hello-from-alice"), ("out", "reply-from-bob")],
    );
    command(&mut bob_reopened, &mut hub.0, &accept, |line| {
        line == repeated
    });
    list_conversation(&mut bob_reopened, &mut hub.0, id, Some("ready"));

    let bob_waiting = bob_reopened.mark();
    alice_reopened.command(&format!("/send {prefix} alice-after-reopen"));
    bob_reopened.wait_since(&mut hub.0, bob_waiting, DELIVERY_WAIT, |line| {
        incoming(line) == Some((prefix, "alice-after-reopen"))
    });
    let alice_waiting = alice_reopened.mark();
    bob_reopened.command(&format!("/send {prefix} bob-after-reopen"));
    alice_reopened.wait_since(&mut hub.0, alice_waiting, DELIVERY_WAIT, |line| {
        incoming(line) == Some((prefix, "bob-after-reopen"))
    });
    alice_reopened.stop_polling(&mut hub.0);
    bob_reopened.stop_polling(&mut hub.0);
    assert_incoming(&alice_reopened, id, &["bob-after-reopen"]);
    assert_incoming(&bob_reopened, id, &["alice-after-reopen"]);

    let alice_entries = history_entries(
        &alice_data,
        id,
        [
            ("out", "hello-from-alice"),
            ("in", "reply-from-bob"),
            ("out", "alice-after-reopen"),
            ("in", "bob-after-reopen"),
        ],
    );
    let bob_entries = history_entries(
        &bob_data,
        id,
        [
            ("in", "hello-from-alice"),
            ("out", "reply-from-bob"),
            ("in", "alice-after-reopen"),
            ("out", "bob-after-reopen"),
        ],
    );
    assert_eq!(alice_entries, bob_entries);
    hub.0.stop().unwrap();
    // The plain-mode compatibility gate reads these real transcripts with
    // tools/chat-agent/stdio_bot.py.
    for (name, peer) in [
        ("alice", &alice),
        ("bob", &bob),
        ("alice-reopened", &alice_reopened),
        ("bob-reopened", &bob_reopened),
    ] {
        println!("\nstage5-transcript-begin {name}");
        for line in peer.transcript() {
            println!("{line}");
        }
        println!("stage5-transcript-end {name}");
    }
}
