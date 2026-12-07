#!/usr/bin/env bash
set -euo pipefail
umask 077

# Guest-only orchestration. Both paths must be absolute and disk-backed, as
# supplied by the S0 guest setup; never fall back to a system temporary path.
: "${TMPDIR:?Set TMPDIR inside the owned guest workspace}"
: "${CARGO_TARGET_DIR:?Set CARGO_TARGET_DIR inside the owned guest workspace}"

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
cargo build --locked -p airgraph-cli --bin airgraph

STATE=$(mktemp -d -- "$TMPDIR/airgraph-cold-start.XXXXXXXX")
cd -- "$STATE"
export HOME="$STATE" XDG_CONFIG_HOME="$STATE/config" XDG_DATA_HOME="$STATE/data"
export XDG_STATE_HOME="$STATE/state" XDG_CACHE_HOME="$STATE/cache"
: > seeds.txt
"$CARGO_TARGET_DIR/debug/airgraph" --version
timeout 100 python3 - "$CARGO_TARGET_DIR/debug/airgraph" <<'PY'
import json
import socket
import subprocess
import sys


def await_row(child, event):
    for line in child.stdout:
        print(line, end="", flush=True)
        row = json.loads(line)
        if row["event"] == event:
            return row
    raise RuntimeError(f"node exited before {event}")


def check_node(cli):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with subprocess.Popen([cli, "node", "--state", "node", "--bind", f"127.0.0.1:{port}",
                           "--seeds", "seeds.txt", "--profile", "relaxed"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        await_row(child, "local_ready")
        child.stdin.write("status\n")
        child.stdin.flush()
        assert await_row(child, "status")["online"] is True
        child.stdin.write("quit\n")
        child.stdin.flush()
        await_row(child, "stopped")
        assert child.wait() == 0


check_node(sys.argv[1])
PY
