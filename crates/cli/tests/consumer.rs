use serde_json::Value;
use std::io::Write;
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
    use std::io::BufRead;
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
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
