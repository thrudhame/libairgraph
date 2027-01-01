use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

#[path = "support/chat_command.rs"]
mod chat_command;
use chat_command::chat_command;
#[path = "support/port_wait.rs"]
mod port_wait;
use port_wait::wait_for_udp_port;

const WAIT: Duration = Duration::from_secs(150);

fn local_socket(port: u16) -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap()
}

struct Chat {
    child: Option<Child>,
    first_line: mpsc::Receiver<std::io::Result<String>>,
}

impl Chat {
    fn start(data: &Path, seed: &UdpSocket, port: Option<u16>) -> Self {
        Self::start_mode(data, seed, port, false)
    }

    fn start_mode(data: &Path, seed: &UdpSocket, port: Option<u16>, local_first: bool) -> Self {
        let mut command = chat_command(None);
        command.args(["--plain", "--data"]).arg(data).args([
            "--ip",
            "127.0.0.1",
            "--seed",
            &seed.local_addr().unwrap().to_string(),
        ]);
        if let Some(port) = port {
            command.args(["--port", &port.to_string()]);
        }
        if local_first {
            command.arg("--local-first");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (sender, first_line) = mpsc::channel();
        std::thread::spawn(move || {
            for line in stdout.lines() {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child: Some(child),
            first_line,
        }
    }

    fn bound_port(&self, data: &Path) -> u16 {
        let line = self
            .first_line
            .recv_timeout(WAIT)
            .expect("waiting for chat startup")
            .unwrap();
        assert!(
            line.starts_with("No established conversations."),
            "{line:?}"
        );
        let text = fs::read_to_string(data.join("port.txt")).unwrap();
        let port: u16 = text.trim().parse().unwrap();
        assert_ne!(port, 0);
        let error = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        port
    }

    fn local_bound_port(&self, data: &Path) -> u16 {
        let mut local_ready = false;
        loop {
            let line = self
                .first_line
                .recv_timeout(WAIT)
                .expect("late ring ready")
                .unwrap();
            if line == "kit-ready" {
                assert!(!local_ready, "local marker emitted twice");
                local_ready = true;
            }
            if line == "ready" {
                assert!(local_ready, "ring readiness cannot open local state");
                let port: u16 = fs::read_to_string(data.join("port.txt"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                assert_eq!(
                    UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::AddrInUse
                );
                return port;
            }
        }
    }

    fn stop(mut self) -> String {
        let mut child = self.child.take().unwrap();
        writeln!(child.stdin.as_mut().unwrap(), "/quit").unwrap();
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        stderr
    }
}

impl Drop for Chat {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn fresh_chat_uses_an_os_port_and_remembers_it_on_reopen() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("chat");
    let seed = local_socket(0);
    let first = Chat::start(&data, &seed, None);
    let port = first.bound_port(&data);
    assert!(first.stop().is_empty());
    drop(wait_for_udp_port((Ipv4Addr::LOCALHOST, port).into(), WAIT));
    let reopened = Chat::start(&data, &seed, None);
    assert_eq!(reopened.bound_port(&data), port);
    assert!(reopened.stop().is_empty());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |file| fs::metadata(data.join(file)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("port.txt"), mode("seeds.txt"));
    }
}

#[test]
fn two_fresh_chats_choose_distinct_ports_while_both_are_running() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    let seed = local_socket(0);
    let alice = Chat::start(&first, &seed, None);
    let bob = Chat::start(&second, &seed, None);
    assert_ne!(alice.bound_port(&first), bob.bound_port(&second));
    assert!(alice.stop().is_empty());
    assert!(bob.stop().is_empty());
}

#[test]
fn explicit_port_replaces_the_remembered_port() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    let seed = local_socket(0);
    let previous = local_socket(0);
    fs::write(
        data.join("port.txt"),
        format!("{}\n", previous.local_addr().unwrap().port()),
    )
    .unwrap();
    let explicit = local_socket(0).local_addr().unwrap().port();
    let chat = Chat::start(data, &seed, Some(explicit));
    assert_eq!(chat.bound_port(data), explicit);
    assert!(chat.stop().is_empty());
    drop(wait_for_udp_port(
        (Ipv4Addr::LOCALHOST, explicit).into(),
        WAIT,
    ));
    let reopened = Chat::start(data, &seed, None);
    assert_eq!(reopened.bound_port(data), explicit);
    assert!(reopened.stop().is_empty());
}

#[test]
fn occupied_remembered_port_is_reported_and_replaced() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    let seed = local_socket(0);
    let occupied = local_socket(0);
    let port = occupied.local_addr().unwrap().port();
    fs::write(data.join("port.txt"), format!("{port}\n")).unwrap();
    let chat = Chat::start(data, &seed, None);
    assert_ne!(chat.bound_port(data), port);
    let stderr = chat.stop();
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.contains(&format!("remembered UDP port {port}")),
        "{stderr}"
    );
}

#[test]
fn help_describes_automatic_port_selection_and_hub_override() {
    let help = chat_command(None).arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("port.txt") && text.contains("OS"), "{text}");
    assert!(
        text.contains("hubs") && text.contains("bootstrap dial"),
        "{text}"
    );
    assert!(!text.contains("1701"), "{text}");
}

#[test]
fn local_first_retries_occupied_remembered_port_and_reuses_the_new_port() {
    let root = tempfile::tempdir().unwrap();
    let seed = local_socket(0);
    let occupied = local_socket(0);
    let previous = occupied.local_addr().unwrap().port();
    fs::write(root.path().join("port.txt"), format!("{previous}\n")).unwrap();
    let first = Chat::start_mode(root.path(), &seed, None, true);
    let port = first.local_bound_port(root.path());
    assert_ne!(port, previous);
    assert!(
        first
            .stop()
            .contains(&format!("remembered UDP port {previous}"))
    );
    drop(wait_for_udp_port((Ipv4Addr::LOCALHOST, port).into(), WAIT));
    #[cfg(unix)]
    let port_inode = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(root.path().join("port.txt")).unwrap().ino()
    };
    let reopened = Chat::start_mode(root.path(), &seed, None, true);
    assert_eq!(reopened.local_bound_port(root.path()), port);
    assert!(reopened.stop().is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(root.path().join("port.txt")).unwrap().ino(),
            port_inode,
            "unchanged remembered port must not be atomically rewritten"
        );
    }
}

#[test]
fn local_first_explicit_port_collision_is_a_network_error_not_a_kit_failure() {
    let root = tempfile::tempdir().unwrap();
    let seed = local_socket(0);
    let occupied = local_socket(0);
    let explicit = occupied.local_addr().unwrap().port();
    let mut chat = Chat::start_mode(root.path(), &seed, Some(explicit), true);
    let mut local_ready = false;
    loop {
        let line = chat
            .first_line
            .recv_timeout(WAIT)
            .expect("network diagnostic")
            .unwrap();
        local_ready |= line == "kit-ready";
        if line == "network\toffline" {
            break;
        }
    }
    assert!(local_ready);
    assert!(!root.path().join("port.txt").exists());
    writeln!(
        chat.child.as_mut().unwrap().stdin.as_mut().unwrap(),
        "/card\n/help"
    )
    .unwrap();
    let mut card = false;
    loop {
        let line = chat
            .first_line
            .recv_timeout(WAIT)
            .expect("local card after collision")
            .unwrap();
        card |= line.starts_with("airgraph1:");
        if line.starts_with("Startup options:") {
            break;
        }
    }
    assert!(card);
    assert!(chat.stop().is_empty());
}
