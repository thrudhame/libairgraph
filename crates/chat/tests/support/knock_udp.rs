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
        let mut command = chat_command(None);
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

fn query(
    peer: &mut LiveParticipant,
    seed: &mut airgraph_transport::blocking::BlockingNode,
    command: &str,
) -> Vec<String> {
    let mark = peer.mark();
    peer.command(command);
    peer.command("/help");
    let (end, _) = peer.wait_since(seed, mark, DELIVERY_WAIT, |line| {
        line.starts_with("/list |")
    });
    peer.transcript()[mark..end].to_vec()
}

fn queue_contact(
    alice: &mut LiveParticipant,
    seed: &mut airgraph_transport::blocking::BlockingNode,
    card: &str,
) -> String {
    let output = query(alice, seed, &format!("/connect {card} hello bob"));
    assert!(output.iter().any(|line| line == "Knock queued."));
    let request = output
        .iter()
        .find_map(|line| line.strip_prefix("request\t"))
        .unwrap();
    assert_eq!(request.len(), 64);
    request.to_owned()
}

fn wait_missing_key(
    alice: &mut LiveParticipant,
    seed: &mut airgraph_transport::blocking::BlockingNode,
    id: &str,
) {
    let deadline = Instant::now() + DELIVERY_WAIT;
    loop {
        let output = query(alice, seed, "/knocks");
        assert!(output.iter().any(|line| line == "knocks\t1"));
        assert!(!output.iter().any(|line| line.starts_with("contact-link\t")));
        let row = output
            .iter()
            .find(|line| line.starts_with("Pending\t"))
            .unwrap();
        let fields: Vec<_> = row.split('\t').collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[1], id);
        if fields[3] == "pq-key-unavailable" {
            return;
        }
        assert_eq!(fields[3], "checking");
        assert!(Instant::now() < deadline, "missing key never reported");
        seed.poll_event(Duration::from_millis(50)).unwrap();
    }
}

#[test]
fn independent_identities_deliver_a_knock_through_a_udp_seed() {
    use airgraph_transport::NodeEvent;
    use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
    use std::time::{Duration, Instant};
    let temp = tempfile::tempdir().unwrap();
    let idle_seed = local_socket();
    let idle = idle_seed.local_addr().unwrap().to_string();
    let bob = temp.path().join("bob");
    // Bob's first run must not publish his key to Alice's seed.
    let printed = successful_text(session(&bob, "--plain", &[&idle], "/card\n/quit\n"));
    let bob_card = printed_card(&printed);
    let seed_addr = local_socket().local_addr().unwrap();
    let seed_spelling = seed_addr.to_string();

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
    let alice_identity = compact_card(&alice_card);
    let alice_fingerprint = hex(&author_fingerprint(&alice_identity.persona_pub).unwrap());
    let first = queue_contact(&mut alice, &mut seed, bob_card);
    wait_missing_key(&mut alice, &mut seed, &first);
    alice.stop_polling(&mut seed);
    let mut alice = LiveParticipant::with_remembered_port(&alice_data, Some(&seed_spelling));
    wait_missing_key(&mut alice, &mut seed, &first);
    let cancelled = query(&mut alice, &mut seed, &format!("/cancel {first}"));
    assert!(cancelled.contains(&format!("cancelled\t{first}")));
    alice.stop_polling(&mut seed);
    let mut alice = LiveParticipant::with_remembered_port(&alice_data, Some(&seed_spelling));
    let empty = query(&mut alice, &mut seed, "/knocks");
    assert!(empty.iter().any(|line| line == "knocks\t0"));
    assert!(!empty.iter().any(|line| line.contains(&first)));
    let request = queue_contact(&mut alice, &mut seed, bob_card);
    assert_ne!(request, first);
    wait_missing_key(&mut alice, &mut seed, &request);
    let mut bob_live =
        LiveParticipant::with_options(&bob, &seed_spelling, &["--activity"], Stdio::piped());
    let notice = bob_live.wait_for_within(&mut seed, DELIVERY_WAIT, |line| {
        line.starts_with("Knock received")
    });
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
    let activity = query(&mut bob_live, &mut seed, "/activity");
    let header = activity
        .iter()
        .position(|line| line.starts_with("activity\t"))
        .unwrap();
    let count: usize = activity[header]
        .split_once('\t')
        .unwrap()
        .1
        .parse()
        .unwrap();
    let rows = &activity[header + 1..][..count];
    assert!(rows.iter().all(|line| line.split('\t').count() == 5
        && !line.contains(thread_id)
        && !line.contains("hello bob")
        && !line.contains(&alice_fingerprint)));
    assert!(
        rows.iter()
            .any(|line| line.starts_with("received\t") && line.contains("\tincoming\t"))
    );
    let promoted = query(&mut alice, &mut seed, "/knocks");
    let link = format!("contact-link\t{request}\t{thread_id}\t-");
    assert!(promoted.contains(&link));
    assert!(!promoted.iter().any(|line| line.starts_with("Pending\t")));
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
    assert!(outbound.lines().any(|line| line == link));
    assert!(
        outbound
            .lines()
            .any(|line| line.starts_with("Outbound") && line.ends_with("hello bob")),
        "{outbound}"
    );
    seed.stop().unwrap();
}
