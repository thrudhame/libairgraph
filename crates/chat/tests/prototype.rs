use airgraph_chat_contacts::hex;
use airgraph_core::identity::{author_fingerprint, decode_shareable_card};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::process::{Command, Output, Stdio};

#[path = "support/knock_udp.rs"]
mod knock_udp;

fn local_socket() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

fn session(data: &Path, mode: &str, seeds: &[&str], commands: &str) -> Output {
    let port = local_socket().local_addr().unwrap().port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_airgraph-chat"));
    command
        .arg(mode)
        .arg("--data")
        .arg(data)
        .args(["--ip", "127.0.0.1", "--port", &port.to_string()])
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

fn printed_card(text: &str) -> &str {
    let lines: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("airgraph1:"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    let (card, _) = decode_shareable_card(lines[0]).unwrap();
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
fn failed_discovery_and_invalid_seeds_are_reported_before_initialization() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("missing");
    // Give discovery a DNS server that cannot answer. Do not use the host
    // resolver or assume that the absence of seeds.txt precludes discovery.
    let dns = local_socket();
    let missing = Command::new(env!("CARGO_BIN_EXE_airgraph-chat"))
        .arg("--data")
        .arg(&data)
        .args(["--dns", &dns.local_addr().unwrap().to_string()])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let error = String::from_utf8(missing.stderr).unwrap();
    assert!(
        error.contains("--seed") && error.contains("seeds.txt"),
        "{error}"
    );
    assert!(!data.exists());
    for invalid in ["127.0.0.1:0", "0.0.0.0:1", "[::]:1", "localhost"] {
        let output = session(&data, "--plain", &[invalid], "/quit\n");
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("invalid seed"), "{error}");
        assert!(!data.exists());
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
        assert_eq!(fs::read(marker).unwrap(), b"keep");
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    }
}
