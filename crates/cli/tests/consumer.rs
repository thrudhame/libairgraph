use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn fatal_bind_reports_abi_operation_and_os_cause() {
    let root = tempfile::tempdir().unwrap();
    let seeds = root.path().join("seeds.txt");
    std::fs::write(&seeds, "").unwrap();
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let bind = occupied.local_addr().unwrap().to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_airgraph"))
        .args(["node", "--state"])
        .arg(root.path().join("node"))
        .args(["--bind", &bind, "--seeds"])
        .arg(seeds)
        .args(["--profile", "relaxed"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    for detail in [
        "C ABI result 4",
        "ag_node_start",
        "UDP bind",
        "AddrInUse",
        "OS code",
    ] {
        assert!(stderr.contains(detail), "missing {detail}: {stderr}");
    }
}

#[test]
fn publish_without_writer_reports_the_missing_prerequisite() {
    let root = tempfile::tempdir().unwrap();
    let seeds = root.path().join("seeds.txt");
    std::fs::write(&seeds, "").unwrap();
    let bind = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_airgraph"))
        .args(["node", "--state"])
        .arg(root.path().join("node"))
        .args(["--bind", &bind.to_string(), "--seeds"])
        .arg(seeds)
        .args(["--profile", "relaxed"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("publish {} fixture\n", "00".repeat(32)).as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("C ABI result 2: ag_publish:"), "{stderr}");
    assert!(stderr.contains("no writer is configured"), "{stderr}");
}

#[test]
fn reopens_same_exclusive_state_with_separate_app_inbox() {
    let root = tempfile::tempdir().unwrap();
    let seeds = root.path().join("seeds.txt");
    let state = root.path().join("node");
    std::fs::write(&seeds, "").unwrap();
    let bind = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    for pass in 1..=2 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_airgraph"))
            .args(["node", "--state"])
            .arg(&state)
            .args(["--bind", &bind.to_string(), "--seeds"])
            .arg(&seeds)
            .args(["--profile", "relaxed"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"show\nquit\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "pass {pass}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows: Vec<Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(
            rows.iter()
                .any(|row| row["event"] == "show" && row["items"] == serde_json::json!([]))
        );
        assert_eq!(rows.last().unwrap()["event"], "stopped");
    }
    assert!(!state.join("cli-inbox").exists());
    assert!(root.path().join("node.cli-inbox").is_dir());
}

fn inbox_fixture(root: &Path) -> (Command, std::path::PathBuf) {
    let seeds = root.join("seeds.txt");
    fs::write(&seeds, "").unwrap();
    let inbox = root.join("node.cli-inbox");
    fs::create_dir(&inbox).unwrap();
    let bind = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_airgraph"));
    command
        .args(["node", "--state"])
        .arg(root.join("node"))
        .args(["--bind", &bind.to_string(), "--seeds"])
        .arg(seeds)
        .args(["--profile", "relaxed"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    (command, inbox)
}

fn saved_item(id: &str, payload: &[u8]) -> Vec<u8> {
    // The existing disk loader validates the entry ID, not these other IDs.
    serde_json::to_vec(&json!({
        "entry_id":id, "conv_id":"as stored", "author_cert":"as stored",
        "epoch":1, "counter":2, "payload":payload
    }))
    .unwrap()
}

#[test]
fn running_show_uses_startup_view_and_reopen_sees_disk_edits() {
    let root = tempfile::tempdir().unwrap();
    let (mut command, inbox) = inbox_fixture(root.path());
    let id = "ab".repeat(32);
    let path = inbox.join(format!("{id}.json"));
    fs::write(&path, saved_item(&id, b"startup")).unwrap();
    for expected in ["startup", "edited"] {
        let mut child = command.spawn().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut started = String::new();
        stdout.read_line(&mut started).unwrap();
        if expected == "startup" {
            fs::write(&path, saved_item(&id, b"edited")).unwrap();
        }
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"show\nshow\nquit\n")
            .unwrap();
        let rows: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_str::<Value>(&started).unwrap()["event"],
            "started"
        );
        let shows: Vec<_> = rows.iter().filter(|row| row["event"] == "show").collect();
        assert_eq!(shows.len(), 2);
        for show in shows {
            assert_eq!(
                show["items"],
                json!([{
                    "event":"saved", "entry_id":id, "conv_id":"as stored", "author_cert":"as stored",
                    "epoch":1, "position":2, "text":expected, "payload_hex":null
                }])
            );
        }
    }
}

#[test]
fn damaged_inbox_is_rejected_at_start_without_partial_output() {
    let root = tempfile::tempdir().unwrap();
    let (mut command, inbox) = inbox_fixture(root.path());
    let id = "ab".repeat(32);
    fs::write(inbox.join(format!("{id}.json")), saved_item(&id, b"valid")).unwrap();
    let other = "cd".repeat(32);
    for (filename, bytes, diagnostic) in [
        (
            format!("{other}.json"),
            b"{".to_vec(),
            "EOF while parsing an object",
        ),
        (
            format!("{other}.json"),
            saved_item(&id, b"wrong filename"),
            "inbox entry id mismatch",
        ),
        (
            "not-hex.json".into(),
            saved_item("not-hex", b"invalid ID"),
            "inbox entry id mismatch",
        ),
    ] {
        let path = inbox.join(filename);
        fs::write(&path, bytes).unwrap();
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.starts_with(&format!("airgraph: {diagnostic}")),
            "{stderr}"
        );
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn empty_node_shows_no_unverified_content_and_stops() {
    let root = tempfile::tempdir().unwrap();
    let seeds = root.path().join("seeds.txt");
    std::fs::write(&seeds, "").unwrap();
    let bind = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_airgraph"))
        .args(["node", "--state"])
        .arg(root.path().join("node"))
        .args(["--bind", &bind.to_string(), "--seeds"])
        .arg(seeds)
        .args(["--profile", "paranoid", "--trace"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    output.read_line(&mut first).unwrap();
    let start: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(start["event"], "started");
    assert_eq!(start["ask_while_discovering"], false);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"show\nstatus\nquit\n")
        .unwrap();
    let rows: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect();
    assert!(child.wait_with_output().unwrap().status.success());
    assert!(
        rows.iter()
            .any(|row| row["event"] == "show" && row["items"] == serde_json::json!([]))
    );
    let status = rows.iter().find(|row| row["event"] == "status").unwrap();
    assert_eq!(status["online"], true);
    let movers = status["session_slots"].as_array().unwrap();
    assert_eq!(movers.len(), 1);
    assert_eq!(movers[0]["family"], 4);
    assert!(movers[0]["generation"].is_u64());
    assert_eq!(movers[0]["occupied"], 0);
    assert!(movers[0]["limit"].as_u64().unwrap() > 0);
    assert_eq!(movers[0]["slots"], serde_json::json!([]));
    assert!(!rows.iter().any(|row| row["event"] == "session_slots"));
    assert!(!rows.iter().any(|row| row["event"] == "message"));
    assert_eq!(rows.last().unwrap()["event"], "stopped");
}
