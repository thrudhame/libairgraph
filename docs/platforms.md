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

## Windows 7 SP1 baseline cross-build

The Windows baseline is Windows 7 SP1 or newer. One Win7-baseline binary
per architecture covers that architecture through Windows 11. The current
build is x86-64; i686 runtime qualification remains separate. Vista and XP
are not supported by this target.

Run Linux tests and cross-builds only in the dedicated project LXC
CT 813 (`libairgraph-dev-build`, `10.4.10.220`) on agora, as `tester` in
`/home/tester/libairgraph/work/win7-compat/`. Use its Rust 1.95.0 toolchain
with matching `rust-src` and Debian 13's `x86_64-w64-mingw32-gcc`, whose
runtime targets the inbox `msvcrt.dll`, not UCRT. No packages are needed
on the physical host.

Inside that container:

```sh
export CARGO_HOME=/home/tester/libairgraph/cargo
export RUSTUP_HOME=/home/tester/libairgraph/rustup
export PATH="$CARGO_HOME/bin:$PATH"
export TMPDIR=/home/tester/libairgraph/tmp
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_BUILD_JOBS=6
RUSTC_BOOTSTRAP=1 CARGO_TARGET_X86_64_WIN7_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo +1.95.0 build --release --locked --offline -Z build-std=std,panic_unwind \
  --target x86_64-win7-windows-gnu -p airgraph-chat
EXE="$CARGO_TARGET_DIR/x86_64-win7-windows-gnu/release/airgraph-chat.exe"
bash scripts/check-win-artifact.sh --win7 "$EXE"
sha256sum "$EXE"
```

The Win7 targets are Tier 3: `rustup target add` does not provide their
standard library. This route deliberately opts the pinned stable compiler
into unstable `build-std` using `RUSTC_BOOTSTRAP=1`; it is not a claim of
stable Cargo support. Provision the matching std-build dependencies in the
container's Cargo cache before the offline command. Keep `Cargo.lock`
unchanged, and audit the final executable after every toolchain change.

`PASS windows7 cross-build (not executed)` checks x86-64 PE32+ or i386 PE32,
baseline system DLLs, no UCRT or external GNU runtime DLLs, and no hard
imports of `ProcessPrng`, address waits/wakes, precise system time,
`GetHostNameW`, or `SystemTimeToTzSpecificLocalTimeEx`. This is an import
regression gate, not complete OS compatibility certification or execution
evidence. The default checker invocation remains available for modern
Windows builds.

Native store/chat tests and execution of the cross-built EXE use VM 815
(`tester@10.4.10.165`) through the pinned project SSH route. Preserve the
LAN ring on UDP 1710 and soak agent on UDP 1718, keep C: above 1.5 GiB
free, and remove only the task-owned workspace afterwards. The Win7
backend uses real process tokens, annual time-zone rules, native adapter
DNS discovery, and native Unicode console output when VT is unavailable.
Modern-Windows tests do not establish real Windows 7 SP1 execution;
qualification on a real Win7 SP1 machine is still required.

## Historical modern Windows cross-build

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
