# M1 platform verification

Linux and macOS real-UDP and restart receipts are recorded in [m1-acceptance.md](m1-acceptance.md).
Keep native builds, local process tests, and same-ring joins as separate claims.
The working ABI and artifacts are unpublished; no release signing or packaging.

| # | Verification lane | Status |
|---|---|---|
| 1 | Linux relaxed and paranoid | Three real UDP nodes, offline delivery, persistence and next delivery passed. |
| 2 | Windows x86-64 GNU | Cross-built and checked PE/imports; store and CLI test binaries cross-compiled. |
| 3 | Windows runtime | Pending operator receipt; no approved Windows VM or Wine lane was found. |
| 4 | macOS arm64 | Native release build and workspace tests passed on `antonych.home`. |
| 5 | macOS same-ring | Relaxed and paranoid offline catch-up and restart passed against Linux peers on agora LXC CT 814. |

Toolchain, artifact and route receipts are kept under
`~/TemporaryFiles/airgraph/plans/libairgraph/evidence/s5/`.

## Windows cross-build

In the owned `libairgraph-s5-integration` VM on Ark, set disk-backed
`TMPDIR` and `CARGO_TARGET_DIR`, use Rust 1.95.0, and install the guest's
`mingw-w64-gcc` and `mingw-w64-binutils` packages. From the verified source:

```sh
rustup target add --toolchain 1.95.0 x86_64-pc-windows-gnu
cargo build --locked --release --target x86_64-pc-windows-gnu -p airgraph-cli -p airgraph-ffi
cargo test --locked --no-run --target x86_64-pc-windows-gnu -p airgraph-store -p airgraph-cli
EXE="$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/airgraph.exe"
bash scripts/check-win-artifact.sh "$EXE"
sha256sum "$EXE"
```

`PASS windows cross-build (not executed)` means a nonempty x86-64 PE
executable importing Windows system libraries only. Cross-compiled test
executables are not Windows test results.

## Native Windows operator receipt

For the live LAN ring, use
`~/Documents/airgraph/plans/libairgraph/windows-test.md`. For a new ring:

Use the exact `.exe`, the Linux writer's signed `knowledge.cbor` and
`author.txt` fingerprint, and a `seed.txt` with one reachable Linux seed
socket pointer. Arrange a brief live ring window; do not assume the guests'
Ark NAT addresses are externally reachable. Set `$Bind` to the actual local
reachable IPv4 address and port. On the user's Windows machine:

```powershell
Set-Location "$env:USERPROFILE\libairgraph-m1"
New-Item -ItemType Directory -Force worktemp | Out-Null
$env:TMP = (Resolve-Path worktemp).Path
$env:TEMP = $env:TMP
Get-FileHash .\airgraph.exe -Algorithm SHA256
.\airgraph.exe import --state .\win-state --bundle .\knowledge.cbor --author-fingerprint-file .\author.txt
.\airgraph.exe node --state .\win-state --bind $Bind --seeds .\seed.txt --profile relaxed --trace | Tee-Object windows-join.jsonl
```

After validated join, have the Linux writer publish `windows-native-join`.
Require remote INDEX/GET/DATA tokens and exact CLI text, then enter `status`,
`show`, `quit`. Reopen the same state without import and `show` again; record
identity, display, OS, architecture and actual artifact hash. Windows app-inbox
publication uses same-volume `MoveFileExW` with write-through after a file sync;
there is no POSIX directory fsync claim or untested power-loss guarantee.

## Native macOS

Use the authorized Apple Silicon build account on `antonych.home` and the
private workspace `/Users/user/builds/libairgraph/m1/`. Deliver the exact
landed source with `git archive` from Ark over pinned SSH. On that Mac:

```sh
WORK="$HOME/builds/libairgraph/m1"
export PATH="$HOME/.cargo/bin:/usr/bin:/bin" TMPDIR="$WORK/tmp" CARGO_TARGET_DIR="$WORK/build/$SHA"
cd "$WORK/src/$SHA"
uname -m
xcodebuild -version
rustc -vV
cargo build --locked --release -p airgraph-cli -p airgraph-ffi
cargo test --workspace --locked
CLI="$CARGO_TARGET_DIR/release/airgraph"
file "$CLI"
lipo -archs "$CLI"
shasum -a 256 "$CLI"
```

For a routed same-ring test, put the signed bundle, author fingerprint and
one reachable seed pointer in `$WORK/inputs`. Set `MAC_IPV4` to the actual
reachable local IPv4 address; do not modify shared routes or firewalls for
this test. Run:

```sh
"$CLI" import --state "$WORK/mac-state" --bundle "$WORK/inputs/knowledge.cbor" \
  --author-fingerprint-file "$WORK/inputs/author.txt"
"$CLI" node --state "$WORK/mac-state" --bind "$MAC_IPV4:1700" --seeds "$WORK/inputs/seed.txt" \
  --profile relaxed --trace | tee "$WORK/logs/mac-join.jsonl"
```

Require the authenticated remote join, INDEX/GET/DATA, actual CLI display of
the Linux writer's `macos-native-join` message, and `show` after reopening the
same state. A loopback test or a successful Mach-O build is not a routed join.
