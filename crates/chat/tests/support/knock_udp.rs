use super::*;
use std::io::{BufRead, BufReader, Read};
use std::process::ExitStatus;
use std::sync::mpsc::{Receiver, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(super) struct LiveParticipant {
    child: std::process::Child,
    data: std::path::PathBuf,
    lines: Receiver<String>,
    stderr: Option<Receiver<String>>,
    readers: Vec<JoinHandle<()>>,
    transcript: Vec<String>,
    diagnostics: Vec<String>,
    cursor: usize,
}

fn read_lines(stream: impl Read + Send + 'static) -> (Receiver<String>, JoinHandle<()>) {
    let (tx, lines) = channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    (lines, reader)
}

impl LiveParticipant {
    fn start(data: &Path, seed: &str) -> Self {
        Self::with_options(data, seed, &[], Stdio::inherit())
    }

    pub(super) fn with_options(data: &Path, seed: &str, flags: &[&str], stderr: Stdio) -> Self {
        let port = local_socket().local_addr().unwrap().port();
        Self::spawn(data, Some(seed), Some(port), flags, stderr)
    }

    pub(super) fn with_remembered_port(data: &Path, seed: Option<&str>) -> Self {
        Self::spawn(data, seed, None, &[], Stdio::piped())
    }

    fn spawn(
        data: &Path,
        seed: Option<&str>,
        port: Option<u16>,
        flags: &[&str],
        stderr: Stdio,
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_airgraph-chat"));
        command.arg("--plain").arg("--data").arg(data);
        if let Some(port) = port {
            command.args(["--ip", "127.0.0.1", "--port", &port.to_string()]);
        }
        if let Some(seed) = seed {
            command.args(["--seed", seed]);
        }
        let mut child = command
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let (lines, stdout_reader) = read_lines(child.stdout.take().unwrap());
        let mut readers = vec![stdout_reader];
        let stderr = child.stderr.take().map(|stderr| {
            let (lines, reader) = read_lines(stderr);
            readers.push(reader);
            lines
        });
        Self {
            child,
            data: data.to_path_buf(),
            lines,
            stderr,
            readers,
            transcript: Vec::new(),
            diagnostics: Vec::new(),
            cursor: 0,
        }
    }

    fn collect(&mut self) {
        self.transcript.extend(self.lines.try_iter());
        if let Some(stderr) = &self.stderr {
            self.diagnostics.extend(stderr.try_iter());
        }
    }

    pub(super) fn mark(&mut self) -> usize {
        self.collect();
        self.transcript.len()
    }

    pub(super) fn transcript(&self) -> &[String] {
        &self.transcript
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
        wait: Duration,
        matches: impl Fn(&str) -> bool,
    ) -> String {
        let (index, line) = self.wait_since(seed, self.cursor, wait, matches);
        self.cursor = index + 1;
        line
    }

    pub(super) fn wait_since(
        &mut self,
        seed: &mut airgraph_transport::blocking::BlockingNode,
        mut next: usize,
        wait: Duration,
        matches: impl Fn(&str) -> bool,
    ) -> (usize, String) {
        let deadline = Instant::now() + wait;
        loop {
            self.collect();
            while let Some(line) = self.transcript.get(next) {
                assert!(!line.starts_with("error:"), "chat rejected command: {line}");
                if matches(line) {
                    return (next, line.clone());
                }
                next += 1;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "chat exited while waiting for output"
            );
            assert!(
                Instant::now() < deadline,
                "expected chat output; hub: {:?}",
                seed.status()
            );
            seed.poll_event(Duration::from_millis(15)).unwrap();
        }
    }

    fn joined_readers(&mut self) {
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
        self.collect();
    }

    fn check_exit(&mut self, exit: ExitStatus) {
        self.joined_readers();
        assert!(exit.success(), "chat exited with {exit}");
    }

    pub(super) fn stop(&mut self) {
        self.command("/quit");
        let exit = self.child.wait().unwrap();
        self.check_exit(exit);
    }

    pub(super) fn stop_polling(&mut self, seed: &mut airgraph_transport::blocking::BlockingNode) {
        self.command("/quit");
        let deadline = Instant::now() + DELIVERY_WAIT;
        loop {
            if let Some(exit) = self.child.try_wait().unwrap() {
                self.check_exit(exit);
                return;
            }
            assert!(Instant::now() < deadline, "chat did not stop");
            seed.poll_event(Duration::from_millis(15)).unwrap();
        }
    }
}

impl Drop for LiveParticipant {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if std::thread::panicking() {
            self.joined_readers();
            eprintln!(
                "{} stdout:\n{}\n{} stderr:\n{}",
                self.data.display(),
                self.transcript.join("\n"),
                self.data.display(),
                self.diagnostics.join("\n"),
            );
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
