use airgraph_chat_contacts::hex;
use airgraph_core::identity::{author_fingerprint, decode_contact_card};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::process::{Output, Stdio};

#[path = "support/chat_command.rs"]
mod chat_command;
#[path = "support/delivery_wait.rs"]
mod delivery_wait;
#[path = "support/first_contact_chat.rs"]
mod first_contact_chat;
#[path = "support/knock_udp.rs"]
mod knock_udp;
#[path = "support/port_wait.rs"]
mod port_wait;
use chat_command::chat_command;
use delivery_wait::DELIVERY_WAIT;

fn local_socket() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

fn session(data: &Path, mode: &str, seeds: &[&str], commands: &str) -> Output {
    let mut command = chat_command(None);
    command
        .arg(mode)
        .arg("--data")
        .arg(data)
        .args(["--ip", "127.0.0.1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for seed in seeds {
        command.args(["--seed", seed]);
    }
    let mut child = command.spawn().unwrap();
    let write = child.stdin.take().unwrap().write_all(commands.as_bytes());
    let output = child.wait_with_output().unwrap();
    if output.status.success() {
        write.unwrap();
    }
    output
}

fn successful_text(output: Output) -> String {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn compact_card(text: &str) -> airgraph_wire::schema::Card {
    assert_eq!(text.len(), 148);
    let (card, key) = decode_contact_card(text).unwrap();
    assert_eq!(card.encode().len(), 103);
    assert!(key.is_none());
    card
}

fn printed_card(text: &str) -> &str {
    let lines: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("airgraph1:"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    let card = compact_card(lines[0]);
    let fingerprint = hex(&author_fingerprint(&card.persona_pub).unwrap());
    assert!(text.contains(&format!("Persona fingerprint: {}", &fingerprint[..8])));
    lines[0]
}

#[test]
fn fresh_plain_session_reopens_in_both_modes_with_the_same_card() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("participant");
    let literal = local_socket();
    let named = local_socket();
    let first_seed = literal.local_addr().unwrap().to_string();
    let second_seed = format!("localhost:{}", named.local_addr().unwrap().port());
    let first = successful_text(session(
        &data,
        "--plain",
        &[&first_seed, &second_seed],
        "/list\n/card\n/help\n/quit\n",
    ));
    assert!(first.contains("No established conversations."));
    assert!(first.lines().any(|line| line.contains("/card |")));
    let card = printed_card(&first);
    let seeds = data.join("seeds.txt");
    let original_seeds = format!("{first_seed}\n{second_seed}\n");
    assert_eq!(fs::read_to_string(&seeds).unwrap(), original_seeds);
    assert!(!data.join("contacts.toml").exists());
    assert!(data.join("state.vault/seed.cbor").is_file());
    assert!(data.join("state/current.agstore").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&data).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    for mode in ["--plain", "--interactive"] {
        let reopened = successful_text(session(&data, mode, &[], "/card\n/quit\n"));
        assert_eq!(printed_card(&reopened), card);
    }
    let override_seeds =
        successful_text(session(&data, "--plain", &[&second_seed], "/card\n/quit\n"));
    assert_eq!(printed_card(&override_seeds), card);
    assert_eq!(fs::read_to_string(seeds).unwrap(), original_seeds);
}

#[test]
fn fresh_session_can_read_seeds_from_an_existing_file() {
    let temp = tempfile::tempdir().unwrap();
    let seed = local_socket();
    let spelling = format!("{}\n\n", seed.local_addr().unwrap());
    let path = temp.path().join("seeds.txt");
    fs::write(&path, &spelling).unwrap();
    let output = successful_text(session(temp.path(), "--plain", &[], "/card\n/quit\n"));
    printed_card(&output);
    assert_eq!(fs::read_to_string(path).unwrap(), spelling);
}

#[test]
fn unavailable_discovery_allows_local_commands_and_invalid_seeds_still_error() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("missing");
    // Give discovery a DNS server that cannot answer. Do not use the host
    // resolver or assume that the absence of seeds.txt precludes discovery.
    let dns = local_socket();
    let mut searching = chat_command(Some(dns.local_addr().unwrap()))
        .arg("--data")
        .arg(&data)
        .args(["--plain", "--domain", "example.org"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    searching
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"/card\n/quit\n")
        .unwrap();
    let output = successful_text(searching.wait_with_output().unwrap());
    printed_card(&output);
    assert!(data.join("state/current.agstore").is_file());
    assert!(!data.join("seeds.txt").exists());
    for (index, invalid) in ["127.0.0.1:0", "0.0.0.0:1", "[::]:1", "localhost"]
        .into_iter()
        .enumerate()
    {
        let data = temp.path().join(format!("invalid-{index}"));
        let output = session(&data, "--plain", &[invalid], "/quit\n");
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("invalid seed"), "{error}");
        assert!(data.join("state/current.agstore").is_file());
        assert!(!data.join("seeds.txt").exists());
    }
}

#[test]
fn partial_kit_is_left_untouched() {
    let seed = local_socket();
    let seed = seed.local_addr().unwrap().to_string();
    for (existing, missing) in [("state.vault", "state"), ("state", "state.vault")] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join(existing);
        fs::create_dir(&dir).unwrap();
        let marker = dir.join("marker");
        fs::write(&marker, b"keep").unwrap();
        let output = session(temp.path(), "--plain", &[&seed], "/quit\n");
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(existing), "{error}");
        assert!(!temp.path().join(missing).exists());
        assert!(!temp.path().join("seeds.txt").exists());
        assert!(!temp.path().join("port.txt").exists());
        assert_eq!(fs::read(marker).unwrap(), b"keep");
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    }
}

#[test]
fn fixed_shelf_overflow_preserves_both_directions_of_chat_history_on_restart() {
    use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
    use airgraph_transport::driver::SystemClock;
    use knock_udp::LiveParticipant;

    let root = tempfile::tempdir().unwrap();
    let bob_data = root.path().join("Bob");
    let charlie_data = root.path().join("Charlie");
    fs::create_dir(&bob_data).unwrap();
    fs::create_dir(&charlie_data).unwrap();
    airgraph_m1_fixture::write_chat_pair_fixtures(
        &bob_data.join("state"),
        &[charlie_data.join("state")],
        SystemClock::default().sample().unwrap().wall,
    )
    .unwrap();

    let seed_addr = local_socket().local_addr().unwrap();
    let mut seed = BlockingNode::open(BlockingOptions {
        path: root.path().join("seed"),
        create: true,
        ring: Some(BlockingRing {
            bind: seed_addr,
            seeds: vec![],
        }),
        levers: ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
        prekey_policy: None,
    })
    .unwrap();
    seed.start().unwrap();
    let seed_address = seed_addr.to_string();
    let box_bytes = airgraph_wire::derive_box_geometry().unwrap().box_bytes;
    let limit = (2 * (box_bytes + 320) + 1024).to_string();
    let trace = root.path().join("bob-trace");
    let mut bob = LiveParticipant::with_options(
        &bob_data,
        &seed_address,
        &["--shelf-limit", &limit, "--trace"],
        Stdio::from(fs::File::create(&trace).unwrap()),
    );
    let mut charlie =
        LiveParticipant::with_options(&charlie_data, &seed_address, &[], Stdio::inherit());
    bob.wait_for(&mut seed, |line| line == "ready");
    charlie.wait_for(&mut seed, |line| line == "ready");
    let mut expected = std::collections::BTreeSet::new();
    for index in 0..12 {
        let sent = format!("message from Bob {index:02}");
        bob.command(&format!("/send Charlie {sent}"));
        charlie.wait_for_within(&mut seed, DELIVERY_WAIT, |line| line.ends_with(&sent));
        expected.insert(("out".to_owned(), sent));
        let received = format!("reply from Charlie {index:02}");
        charlie.command(&format!("/send Bob {received}"));
        bob.wait_for_within(&mut seed, DELIVERY_WAIT, |line| line.ends_with(&received));
        expected.insert(("in".to_owned(), received));
    }
    bob.stop();
    charlie.stop();
    seed.stop().unwrap();
    assert!(
        fs::read_to_string(trace)
            .unwrap()
            .contains("EvictedHoldings")
    );

    let mut logs = fs::read_dir(bob_data.join("history"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"));
    let log = logs.next().unwrap();
    assert!(logs.next().is_none());
    assert_eq!(log.file_stem().unwrap().len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let before = fs::read_to_string(&log).unwrap();
    let rows: Vec<serde_json::Value> = before
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), expected.len());
    let actual = rows
        .iter()
        .map(|row| {
            (
                row["dir"].as_str().unwrap().to_owned(),
                row["text"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(expected, actual);

    let reopened = successful_text(session(&bob_data, "--plain", &[], "/history 100\n/quit\n"));
    assert_eq!(
        reopened
            .lines()
            .filter(|line| line.starts_with("history ["))
            .count(),
        expected.len()
    );
    for (direction, text) in expected {
        let suffix = format!("] {direction}: {text}");
        assert!(
            reopened
                .lines()
                .any(|line| line.starts_with("history [") && line.ends_with(&suffix))
        );
    }
    assert_eq!(fs::read_to_string(log).unwrap(), before);
}
