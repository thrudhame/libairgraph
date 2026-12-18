use super::*;
use airgraph_store::{FileStore, OpenMode};
use airgraph_transport::driver::SystemClock;
use std::collections::{BTreeMap, HashSet};
use std::fs;

const MESSAGES: usize = 24;
const BURST: usize = 4;
const SMALL_SHELF: &str = "131072";
const TRACE_BOUND: usize = 100_000;

fn between<'a>(line: &'a str, start: &str, end: &str) -> Option<&'a str> {
    line.split_once(start)?
        .1
        .split_once(end)
        .map(|(field, _)| field)
}

fn next_line(lines: &Receiver<String>, deadline: Instant, expected: &str) -> String {
    assert!(
        Instant::now() < deadline,
        "waiting for {expected}: timed out"
    );
    lines
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_else(|error| panic!("waiting for {expected}: {error}"))
}

fn debug_bytes(text: &str) -> String {
    let bytes: [u8; 32] = text
        .trim_matches(['[', ']'])
        .split(", ")
        .map(|byte| byte.parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("32-byte protocol ID");
    airgraph_chat_contacts::hex(&bytes)
}

fn verified_page(line: &str) -> Option<(SocketAddr, Vec<String>)> {
    let (_, data) = line.split_once("Policy(DataVerified { ")?;
    let pointer = between(data, "pointer: ", " }")?.parse().unwrap();
    let boxes = between(data, "boxes: [", "] }")?;
    let boxes = if boxes.is_empty() {
        Vec::new()
    } else {
        boxes.split("], [").map(debug_bytes).collect()
    };
    Some((pointer, boxes))
}

fn wait_for_centre_banner(hub: &Participant) {
    let deadline = Instant::now() + WAIT;
    for _ in 0..TRACE_BOUND {
        let line = next_line(&hub.trace, deadline, "distribution centre banner");
        if line.starts_with("Distribution centre:") {
            assert_eq!(line, "Distribution centre: 16 floor shelves");
            return;
        }
    }
    panic!("no distribution centre banner");
}

fn publish_burst(writer: &mut Participant, first: usize, count: usize) -> HashSet<String> {
    for index in first..first + count {
        writer.send(&format!("/send Reader distribution-centre-{index:04}"));
    }
    let deadline = Instant::now() + DELIVERY_WAIT;
    let mut ids = HashSet::new();
    for _ in 0..TRACE_BOUND {
        let line = next_line(&writer.trace, deadline, "writer placement");
        if let Some((_, blob)) = line.split_once(" blob=")
            && line.contains(" ContentPlaced ")
        {
            assert!(ids.insert(blob.to_owned()), "duplicate writer placement");
            if ids.len() == count {
                return ids;
            }
        }
    }
    panic!("writer did not place all boxes in the burst");
}

fn await_copies(hub: &Participant, writer: SocketAddr, mut pending: HashSet<String>) {
    let deadline = Instant::now() + DELIVERY_WAIT;
    for _ in 0..TRACE_BOUND {
        let line = next_line(&hub.trace, deadline, "centre to pull the writer's boxes");
        if let Some((pointer, ids)) = verified_page(&line)
            && pointer == writer
        {
            for id in ids {
                pending.remove(&id);
            }
            if pending.is_empty() {
                return;
            }
        }
    }
    panic!("centre never received these writer boxes: {pending:?}");
}

fn messages(data: &Path, direction: &str) -> BTreeMap<String, String> {
    let mut messages = BTreeMap::new();
    for file in fs::read_dir(data.join("history")).unwrap() {
        let file = file.unwrap().path();
        if file.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let history = fs::read_to_string(file).unwrap();
        for line in history.lines() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            if record["dir"] == direction {
                let id = record["entry_id"].as_str().unwrap().to_owned();
                let text = record["text"].as_str().unwrap().to_owned();
                assert!(messages.insert(id, text).is_none(), "duplicate chat entry");
            }
        }
    }
    messages
}

fn archive_ids(data: &Path) -> HashSet<String> {
    let store = FileStore::open(data.join("state"), OpenMode::Existing).unwrap();
    store
        .box_files()
        .unwrap()
        .map(|file| airgraph_chat_contacts::hex(&file.header.protocol_id))
        .collect()
}

fn recovered_output(reader: &Participant) {
    let deadline = Instant::now() + DELIVERY_WAIT;
    let mut seen = HashSet::new();
    for _ in 0..TRACE_BOUND {
        let line = next_line(&reader.out, deadline, "all recovered messages");
        if let Some((_, index)) = line.rsplit_once("distribution-centre-") {
            let index = index.parse::<usize>().unwrap();
            assert!(
                index < MESSAGES && seen.insert(index),
                "unexpected message: {line}"
            );
            if seen.len() == MESSAGES {
                return;
            }
        }
    }
    panic!(
        "reader only recovered {} of {MESSAGES} messages",
        seen.len()
    );
}

#[test]
fn distribution_centre_recovers_messages_from_an_evicted_writer_shelf() {
    let root = tempfile::tempdir().unwrap();
    let writer_dir = root.path().join("Writer");
    let reader_dir = root.path().join("Reader");
    for path in [&writer_dir, &reader_dir] {
        fs::create_dir(path).unwrap();
    }
    airgraph_m1_fixture::write_chat_pair_fixtures(
        &writer_dir.join("state"),
        &[reader_dir.join("state")],
        SystemClock::default().sample().unwrap().wall,
    )
    .unwrap();
    let sockets = [(); 3].map(|()| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let [centre_addr, writer_addr, reader_addr] = sockets
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    drop(sockets);
    let mut hub = Participant::start(
        &root.path().join("Centre"),
        centre_addr,
        &[centre_addr],
        &[
            "--distribution-centre",
            "--shelf-limit",
            "disk",
            "--no-input",
            "--profile",
            "paranoid",
        ],
    );
    wait_for_centre_banner(&hub);
    hub.ready();
    let mut writer = Participant::start(
        &writer_dir,
        writer_addr,
        &[centre_addr],
        &["--shelf-limit", SMALL_SHELF, "--profile", "paranoid"],
    );
    writer.ready();
    let open_reader = || {
        Participant::start(
            &reader_dir,
            reader_addr,
            &[centre_addr],
            &["--shelf-limit", SMALL_SHELF, "--profile", "paranoid"],
        )
    };
    let mut reader = open_reader();
    reader.ready();
    reader.stop();

    let mut published_ids = HashSet::new();
    for first in (0..MESSAGES).step_by(BURST) {
        let published = publish_burst(&mut writer, first, BURST);
        published_ids.extend(published.iter().cloned());
        await_copies(&hub, writer_addr, published);
    }
    // Only the centre is live when the reader returns, so the writer cannot
    // supply even the messages still in its fixed shelf.
    writer.stop();
    assert!(
        !published_ids.is_subset(&archive_ids(&writer_dir)),
        "writer still has every published box"
    );
    let mut reader = open_reader();
    reader.ready();
    recovered_output(&reader);
    reader.stop();
    hub.interrupt(libc::SIGINT);
    assert!(published_ids.is_subset(&archive_ids(&root.path().join("Centre"))));

    let expected = messages(&writer_dir, "out");
    assert_eq!(expected.len(), MESSAGES);
    assert_eq!(messages(&reader_dir, "in"), expected);
}
