use super::*;

pub(super) struct LiveParticipant {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    transcript: Vec<String>,
}

impl LiveParticipant {
    fn start(data: &Path, seed: &str) -> Self {
        Self::with_options(data, seed, &[], Stdio::inherit())
    }

    pub(super) fn with_options(data: &Path, seed: &str, flags: &[&str], stderr: Stdio) -> Self {
        use std::io::{BufRead, BufReader};
        let port = local_socket().local_addr().unwrap().port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_airgraph-chat"))
            .arg("--plain")
            .arg("--data")
            .arg(data)
            .args([
                "--ip",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--seed",
                seed,
            ])
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            transcript: Vec::new(),
        }
    }

    pub(super) fn command(&mut self, text: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{text}").unwrap();
        stdin.flush().unwrap();
    }

    pub(super) fn wait_for(
        &mut self,
        seed: &mut airgraph_transport::blocking::BlockingNode,
        matches: impl Fn(&str) -> bool,
    ) -> String {
        self.wait_for_within(seed, std::time::Duration::from_secs(90), matches)
    }

    pub(super) fn wait_for_within(
        &mut self,
        seed: &mut airgraph_transport::blocking::BlockingNode,
        wait: std::time::Duration,
        matches: impl Fn(&str) -> bool,
    ) -> String {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            while let Ok(line) = self.lines.try_recv() {
                self.transcript.push(line.clone());
                assert!(!line.starts_with("error:"), "chat rejected command: {line}");
                if matches(&line) {
                    return line;
                }
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "{:?}",
                self.transcript
            );
            seed.poll_event(Duration::from_millis(15)).unwrap();
        }
        panic!("no matching chat output: {:?}", self.transcript);
    }

    pub(super) fn stop(&mut self) {
        self.command("/quit");
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for LiveParticipant {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn independent_identities_deliver_a_knock_through_a_udp_seed() {
    use airgraph_transport::NodeEvent;
    use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
    use std::time::{Duration, Instant};
    let temp = tempfile::tempdir().unwrap();
    let idle_seed = local_socket();
    let seed_addr = idle_seed.local_addr().unwrap();
    let seed_spelling = seed_addr.to_string();
    let bob = temp.path().join("bob");
    // Export Bob's card with no responding seed, so the seed cannot retain a
    // stale Bob route when Alice does her directory walk.
    let printed = successful_text(session(
        &bob,
        "--plain",
        &[&seed_spelling],
        "/card\n/quit\n",
    ));
    let bob_card = printed_card(&printed);
    drop(idle_seed);

    let mut seed = BlockingNode::open(BlockingOptions {
        path: temp.path().join("seed"),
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
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        assert!(Instant::now() < deadline, "the UDP seed did not join");
        if seed
            .poll_event(Duration::from_millis(25))
            .unwrap()
            .is_some_and(|row| matches!(row.event, NodeEvent::LocalReady { .. }))
        {
            break;
        }
    }

    let alice_data = temp.path().join("alice");
    let mut alice = LiveParticipant::start(&alice_data, &seed_spelling);
    alice.command("/card");
    let alice_card = alice.wait_for(&mut seed, |line| line.starts_with("airgraph1:"));
    assert_ne!(alice_card, bob_card);
    let (alice_identity, _) = decode_shareable_card(&alice_card).unwrap();
    let alice_fingerprint = hex(&author_fingerprint(&alice_identity.persona_pub).unwrap());
    alice.command(&format!("/connect {bob_card} hello bob"));
    alice.wait_for(&mut seed, |line| line.starts_with("Knock queued"));

    let deadline = Instant::now() + Duration::from_secs(90);
    while seed.store_status().unwrap().usage.body_count == 0 {
        assert!(
            Instant::now() < deadline,
            "the UDP seed never held the knock"
        );
        seed.poll_event(Duration::from_millis(25)).unwrap();
    }
    // Both chats used only the public seed pointer. Bob's rejoin reads the
    // seed's orphan mailbox and delivers the durable event to his terminal.
    let mut bob_live = LiveParticipant::start(&bob, &seed_spelling);
    let notice = bob_live.wait_for(&mut seed, |line| line.starts_with("Knock received"));
    assert!(notice.contains(&alice_fingerprint[..8]), "{notice}");
    assert!(
        notice.contains("unverified") && notice.ends_with("hello bob"),
        "{notice}"
    );
    bob_live.command("/knocks");
    let row = bob_live.wait_for(&mut seed, |line| line.starts_with("Inbound"));
    let fields: Vec<_> = row.split('\t').collect();
    assert_eq!(fields.len(), 5, "{row}");
    assert_eq!(fields[0], "Inbound");
    let thread_id = fields[1];
    assert_eq!(thread_id.len(), 64);
    assert_eq!(
        fields[2..],
        [alice_fingerprint.as_str(), "unverified", "hello bob"]
    );
    println!("{notice}\n{row}");
    bob_live.stop();
    alice.stop();
    let inbound = successful_text(session(&bob, "--interactive", &[], "/knocks\n/quit\n"));
    assert!(
        inbound.contains(&format!(
            "Inbound {} from {} (unverified): hello bob",
            &thread_id[..8],
            &alice_fingerprint[..8],
        )),
        "{inbound}"
    );
    let outbound = successful_text(session(&alice_data, "--plain", &[], "/knocks\n/quit\n"));
    assert!(
        outbound
            .lines()
            .any(|line| line.starts_with("Outbound") && line.ends_with("hello bob")),
        "{outbound}"
    );
    seed.stop().unwrap();
}
