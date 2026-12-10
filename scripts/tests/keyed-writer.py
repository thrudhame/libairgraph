"""Guest-only process test: a keyed publish survives reopen without an app WAL."""

import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def run_writer(cli, workspace, commands):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    run = subprocess.run(
        [cli, "node", "--state", "writer", "--bind", f"127.0.0.1:{port}",
         "--seeds", "seeds.txt", "--profile", "relaxed"],
        cwd=workspace, input=commands, text=True, capture_output=True,
    )
    assert run.returncode == 0, (run.stdout, run.stderr)
    return [json.loads(line) for line in run.stdout.splitlines()]


def make_writer(fixture, workspace):
    subprocess.run([fixture, "writer", "--state", str(workspace / "writer"),
                    "--bundle", str(workspace / "reader.cbor"),
                    "--author-fingerprint", str(workspace / "author.txt")], cwd=workspace, check=True)
    (workspace / "seeds.txt").touch()


def exact_bodies(workspace):
    bodies = workspace / "writer" / "boxes" / "bodies"
    return {hashlib.sha256(path.read_bytes()).digest() for path in bodies.glob("*/*")}


def check_reopen(cli, fixture, workspace):
    make_writer(fixture, workspace)
    rows = run_writer(cli, workspace, "list\nquit\n")
    [conversations] = [row["conversations"] for row in rows if row["event"] == "conversations"]
    [writer] = conversations
    conv = writer["conv_id"]
    assert writer["local_author"], rows

    first = run_writer(cli, workspace, f'airplane on\npublish-once {conv} 52 "keyed text"\nquit\n')
    original = exact_bodies(workspace)
    assert len(original) == 1, first
    # Pass different text for the same key: replay must not author it.
    second = run_writer(cli, workspace, f'publish-once {conv} 52 "not authored"\nquit\n')
    assert first[0]["process"] != second[0]["process"]
    for rows in (first, second):
        receipts = [(row["conv_id"], row["key"]) for row in rows if row["event"] == "publish_committed"]
        assert receipts == [(conv, 52)], rows
        assert rows[-1]["event"] == "stopped", rows
    assert exact_bodies(workspace) == original, (first, second)
    # Nothing was received, so the separate app inbox must contain no files.
    assert not list((workspace / "writer.cli-inbox").iterdir()), "unexpected app WAL or inbox data"
    print("keyed writer: two processes, same exact ciphertext, no app WAL")


def main(cli, fixture):
    with tempfile.TemporaryDirectory() as directory:
        check_reopen(str(Path(cli).resolve()), str(Path(fixture).resolve()), Path(directory))


if __name__ == "__main__":
    main(*sys.argv[1:])
