#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${TMPDIR:?use the builder workspace temp directory}"
: "${CARGO_TARGET_DIR:?use the builder workspace target directory}"

ensure_cbindgen() {
    if ! command -v cbindgen >/dev/null; then
        cargo install cbindgen --version '=0.29.2' --locked
    fi
    test "$(cbindgen --version)" = "cbindgen 0.29.2"
}

compile_consumer() {
    local native
    local -a libraries
    cargo rustc --locked --release -p airgraph-ffi --lib --crate-type staticlib \
        -- --print native-static-libs 2>&1 | tee "$TMPDIR/airgraph-c-rustc.log"
    native=$(sed -n 's/^[[:space:]]*note: native-static-libs: //p' "$TMPDIR/airgraph-c-rustc.log")
    test -n "$native"
    read -r -a libraries <<< "$native"
    (set -x; cc -std=c11 -Wall -Wextra -Werror -Iinclude crates/ffi/tests/c_smoke.c \
        "$CARGO_TARGET_DIR/release/libairgraph.a" "${libraries[@]}" \
        -o "$TMPDIR/airgraph-c-smoke") 2>&1 | tee "$TMPDIR/airgraph-c-cc.log"
}

ensure_cbindgen
cbindgen --config crates/ffi/cbindgen.toml --crate airgraph-ffi --output "$TMPDIR/airgraph.h"
cmp include/airgraph.h "$TMPDIR/airgraph.h"
compile_consumer
state=$(mktemp -d "$TMPDIR/airgraph-c-state.XXXXXXXX")
"$TMPDIR/airgraph-c-smoke" "$state/node"
