use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

#[path = "support/delivery_wait.rs"]
mod delivery_wait;
use delivery_wait::DELIVERY_WAIT;
#[path = "support/chat_command.rs"]
mod chat_command;
use chat_command::chat_command;

const WAIT: Duration = Duration::from_secs(150);

#[cfg(unix)]
#[path = "support/distribution_centre_udp.rs"]
mod distribution_centre_udp;

fn free_address() -> SocketAddr {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

fn lines(stream: impl Read + Send + 'static) -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    rx
}

fn wait_for(lines: &Receiver<String>, wait: Duration, predicate: impl Fn(&str) -> bool) {
    let deadline = Instant::now() + wait;
    let mut seen = Vec::new();
    loop {
        let line = lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|error| panic!("expected chat output ({error}); read {seen:?}"));
        if predicate(&line) {
            return;
        }
        seen.push(line);
    }
}

struct Participant {
    child: Child,
    out: Receiver<String>,
    trace: Receiver<String>,
}

impl Participant {
    fn start(data: &Path, bind: SocketAddr, seeds: &[SocketAddr], flags: &[&str]) -> Self {
        let mut cmd = chat_command(None);
        cmd.arg("--plain").arg("--data").arg(data).args([
            "--ip",
            &bind.ip().to_string(),
            "--port",
            &bind.port().to_string(),
            "--trace",
        ]);
        for seed in seeds {
            cmd.args(["--seed", &seed.to_string()]);
        }
        let mut child = cmd
            .args(flags)
            .stdin(if flags.contains(&"--no-input") {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            out: lines(child.stdout.take().unwrap()),
            trace: lines(child.stderr.take().unwrap()),
            child,
        }
    }

    fn ready(&self) {
        wait_for(&self.out, WAIT, |line| line == "ready");
    }

    fn joined_peer(&self, expected: SocketAddr) {
        let pointer = format!("pointer: {expected}");
        wait_for(&self.trace, WAIT, |line| {
            line.contains("JoinAccepted") && line.contains(&pointer)
        });
    }

    fn send(&mut self, input: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{input}").unwrap();
        stdin.flush().unwrap();
    }

    fn stop(&mut self) {
        self.send("/quit");
        self.wait_for_exit();
    }

    fn wait_for_exit(&mut self) {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(exit) = self.child.try_wait().unwrap() {
                let trace: Vec<_> = self.trace.try_iter().collect();
                assert!(exit.success(), "{exit}: {trace:?}");
                break;
            }
            assert!(Instant::now() < deadline, "chat did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(unix)]
    fn interrupt(&mut self, signal: libc::c_int) {
        // SAFETY: PID is from our still-running child.
        assert!(self.child.try_wait().unwrap().is_none());
        assert_eq!(
            unsafe { libc::kill(self.child.id() as libc::pid_t, signal) },
            0
        );
        self.wait_for_exit();
    }
}

impl Drop for Participant {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(unix)]
#[test]
fn no_input_survives_eof_then_stops_cleanly_on_both_signals() {
    let root = tempfile::tempdir().unwrap();
    for (signal, directory) in [(libc::SIGINT, "interrupt"), (libc::SIGTERM, "terminate")] {
        let addr = free_address();
        let mut hub =
            Participant::start(&root.path().join(directory), addr, &[addr], &["--no-input"]);
        wait_for(&hub.out, WAIT, |line| {
            line.starts_with("No established conversations.")
        });
        assert_eq!(
            UdpSocket::bind(addr).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        hub.ready();
        hub.interrupt(signal);
        UdpSocket::bind(addr).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn established_chat_peers_exchange_messages_using_the_disk_hub_as_seed() {
    use airgraph_transport::driver::SystemClock;

    let root = tempfile::tempdir().unwrap();
    let bob_data = root.path().join("Bob");
    let charlie_data = root.path().join("Charlie");
    std::fs::create_dir(&bob_data).unwrap();
    std::fs::create_dir(&charlie_data).unwrap();
    airgraph_m1_fixture::write_chat_pair_fixtures(
        &bob_data.join("state"),
        &[charlie_data.join("state")],
        SystemClock::default().sample().unwrap().wall,
    )
    .unwrap();
    let addr = free_address();
    let mut hub = Participant::start(
        &root.path().join("Hub"),
        addr,
        &[addr],
        &["--no-input", "--shelf-limit", "disk"],
    );
    hub.ready();
    let mut bob = Participant::start(&bob_data, free_address(), &[addr], &[]);
    bob.joined_peer(addr);
    bob.ready();
    let mut charlie = Participant::start(&charlie_data, free_address(), &[addr], &[]);
    charlie.joined_peer(addr);
    charlie.ready();
    bob.send("/send Charlie message from Bob");
    wait_for(&charlie.out, DELIVERY_WAIT, |line| {
        line.contains("message from Bob")
    });
    charlie.send("/send Bob reply from Charlie");
    wait_for(&bob.out, DELIVERY_WAIT, |line| {
        line.contains("reply from Charlie")
    });
    charlie.stop();
    bob.stop();
    hub.interrupt(libc::SIGINT);
}

#[test]
fn own_seed_is_ignored_and_a_self_only_node_can_start_the_ring() {
    let root = tempfile::tempdir().unwrap();
    let addr = free_address();
    let mut first = Participant::start(&root.path().join("first"), addr, &[addr], &[]);
    first.ready();

    let mut second = Participant::start(&root.path().join("second"), free_address(), &[addr], &[]);
    second.joined_peer(addr);
    second.ready();
    second.stop();

    let own = free_address();
    let mut mixed = Participant::start(&root.path().join("mixed"), own, &[own, addr], &[]);
    mixed.joined_peer(addr);
    mixed.ready();
    mixed.stop();
    first.stop();
}
