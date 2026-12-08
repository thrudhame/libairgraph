"""Guest-only real CLI gate for the two keyed publication interruption cuts."""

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
         "--seeds", "seeds.txt", "--profile", "relaxed", "--trace"],
        cwd=workspace, input=commands, text=True, capture_output=True, check=True,
    )
    return [json.loads(line) for line in run.stdout.splitlines()]


def make_writer(fixture, workspace):
    subprocess.run([fixture, "writer", "--state", str(workspace / "writer"),
                    "--bundle", str(workspace / "reader.cbor"),
                    "--author-fingerprint", str(workspace / "author.txt")], cwd=workspace, check=True)
    (workspace / "seeds.txt").touch()
    inbox = workspace / "writer.cli-inbox"
    inbox.mkdir(mode=0o700)
    return inbox / "publications.journal"


def exact_entries(rows):
    return {row["entry_id"] for row in rows if row["event"] == "durable_exact"}


def check_cut(cli, fixture, workspace, already_committed):
    journal = make_writer(fixture, workspace)
    # The freshly provisioned fixture has no author parents. Inject the CLI
    # image that would survive an interruption before its completion write.
    before = set()
    if already_committed:
        rows = run_writer(cli, workspace, 'publish-once 52 "keyed text"\nstatus\nquit\n')
        before = exact_entries(rows)
        assert len(before) == 1, rows
    journal.write_text(json.dumps({"committed": [], "pending": {
        "id": 52, "text": "keyed text", "before": [],
    }}))
    rows = run_writer(cli, workspace, 'publish-once 52 "keyed text"\nstatus\nquit\n')
    assert [row["key"] for row in rows if row["event"] == "publish_committed"] == [52]
    assert json.loads(journal.read_text()) == {"committed": [52], "pending": None}
    after = exact_entries(rows)
    assert len(after) == 1, rows
    if already_committed:
        assert after == before, (before, after)
    print(f"keyed writer: {'after' if already_committed else 'before'} exact commit -> one durable entry")


def main(cli, fixture):
    for committed in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            check_cut(cli, fixture, Path(directory), committed)


if __name__ == "__main__":
    main(*sys.argv[1:])
