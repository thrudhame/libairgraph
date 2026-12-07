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
# S0's version command writes no state. Do not recursively discard unexpected
# output: rmdir reports it instead. C13 will replace this with the node smoke.
trap 'rmdir -- "$STATE"' EXIT
cd -- "$STATE"
HOME="$STATE" \
    XDG_CONFIG_HOME="$STATE/config" \
    XDG_DATA_HOME="$STATE/data" \
    XDG_STATE_HOME="$STATE/state" \
    XDG_CACHE_HOME="$STATE/cache" \
    "$CARGO_TARGET_DIR/debug/airgraph" --version
