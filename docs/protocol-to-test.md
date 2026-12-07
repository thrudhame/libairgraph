# Protocol-to-test map

SPEC draft-10 is normative. Section and Appendix B references below identify
obligations, not passing tests. This map distinguishes code coverage from
format status: written tables, planned tests and historical simulations are
not evidence that libairgraph exercised a behavior.

## Status vocabulary

| # | Term | Meaning |
|---|---|---|
| 1 | Exercised | A named test/consumer outcome has fresh recorded output for the exact candidate; none is claimed by source-only S0 |
| 2 | Planned / unexercised | Assigned implementation/test target, not yet proved |
| 3 | Working | Selected M1 implementation choice, not approved interoperable bytes or calibrated values |
| 4 | Unassigned | No freeze value or full-review deliverable assigned by S0; never filled from harness defaults |
| 5 | Unspecified | SPEC deliberately leaves a concrete implementation/encoding choice open |
| 6 | Frozen | Approved protocol freeze; no M1 working format gains this status from this map or a green test |

## S0 scaffold checks

| # | Source / tests | Contract checked | SPEC / Appendix B relation | Evidence status |
|---|---|---|---|---|
| 1 | `core/src/contract.rs` unit tests and compile-fail doctests | Owned bounds, distinct clocks/tokens, ordered effects, separate exact durability acknowledgement, intermediate-vs-final-vs-reply representation | 2.1, 3.5, 3.13, 5.8.1; B artifacts 5-7, vector groups 6-8 | Tests written, unexercised; representation only, not production state-machine/store proof |
| 2 | `cli/src/{commands,main}.rs` unit tests | Version parsing/rendering, invalid/extra arguments, help without an operation | Local tool metadata; not a protocol conformance claim | Tests written, unexercised |
| 3 | `tools/m1-fixture/src/main.rs` unit test | Scaffold cannot signal provisioning success | Protects M1 fixture/product boundary, not contact/genesis correctness | Test written, unexercised |
| 4 | `scripts/cold-start.sh` | Fresh private state, `airgraph --version` | Startup smoke only | Unexercised; lockfile and named guest required |

## C02-C15 implementation and focused gates

Each `cargo test` target below is planned, not an empty passing placeholder
already installed by S0. Every target must eventually run in its owning
stream's named guest on ark, followed by fmt, workspace clippy with
`-D warnings`, workspace tests and the cold-start gate. Expected conformance
bytes are independently derived from standards/SPEC, never generated as
goldens by the implementation under test.

| # | Checkpoint / product area | Planned test / exact focused gate | SPEC sections | Appendix B artifacts / vector groups | Status / proof boundary |
|---|---|---|---|---|---|
| C02 | wire `v0/schema/codec/mover_frame/recognition`; canonical objects, verbs, placement and box geometry | `cargo test --locked -p airgraph-wire --test codec_vectors` | 2.1-2.4, 5.1, 5.3-5.7.3, 5.9 | Artifacts 1, 9; groups 1-5, 7-8 | Planned/unexercised. Exact typed-object shapes sourced; tag numbers, mover/recognition bytes and final capacities working, not frozen |
| C03 | crypto `digest/sign/agreement/kem/aead/persona`; checked suite and vault wrappers | `cargo test --locked -p airgraph-crypto --test crypto_kats` | 2.2, 2.4, 3.1, 5.3, 5.5.5, 5.7 | Artifacts 2-4, 9; groups 1, 4-5 | Planned/unexercised. RFC/NIST/libsodium KATs plus independent SPEC derivations; Base HPKE is not the full heal proof or external review |
| C04 | store `file_store/journal/platform`; exclusive lock, reserve/exact commit, durable replace/recovery/marker/erase | `cargo test --locked -p airgraph-store --test crash_matrix --test restart` | 2.6, 3.5, 3.7, 3.13, 5.5.8, 5.8 crash rows | Artifacts 6-7, 9; relevant groups 1-3, 6 | Planned/unexercised. Real-file process cutpoints, including rename-to-ack; no power-loss/forensic erasure guarantee |
| C05 | core `ring/book/seats`; XOR, classes, old-wins, members and writer striping | `cargo test --locked -p airgraph-core --test id_seat_vectors` | 2.1, 5.4, 5.7.3, 5.8.10a | Artifacts 5, 9; groups 6-7 | Planned/unexercised. Per-connection/family, masks/three exclusions and independent expected seating |
| C06 | core `helper/clock/events`; own-id join, rejoin fence, validated paths and scoped carry | `cargo test --locked -p airgraph-core --test ring_harness` | 2.1, 3.13, 5.8.1, 5.8.10a-b | Artifacts 5-7, 9; groups 6, 8 | Planned/unexercised. Explicit deterministic events, stale-result retirement, six helpers/final-at-zero; no remote quorum or new join deadline |
| C07 | core `directory/tenant/registration`; seat refresh, sender-only registration, deposit and ancestor copies | `cargo test --locked -p airgraph-core --test directory_harness` | 2.1-2.4, 5.1, 5.7.3, 5.8.10c, 5.8.11 | Artifacts 5-7, 9; groups 6-8 | Planned/unexercised. Tenant-blind door-only budget, current epoch, no eviction, original-depositor striping and single-GET dedup |
| C08 | core `pull/wake/census` and application recipes | `cargo test --locked -p airgraph-core --test pull_harness` | 2.1, 2.3, 2.5, 3.13, 4, 5.8.10d-e | Artifacts 5, 7-9; groups 3, 6-8 | Planned/unexercised. Late reply ownership, 33-box/32 first batch, same-ask recognition collision progress, discovery-settled/all-asked not all-answered; single-depth census, not calibrated controller |
| C09 | core `identity/stream/author/receiver/recovery` and real fixture tool | `cargo test --locked -p airgraph-core --test stream_harness`; `cargo test --locked -p airgraph-m1-fixture` | 2.2-2.6, 3.1-3.7, 3.13-3.14, 5.6.4-5.6.5, 5.8.3-4, 5.8.6-7, A.2 | Artifacts 1-2, 5-6, 8-9; relevant groups 1-4, 6-7 | Planned/unexercised. Genuine signed/sealed ordinary content and read-only bundle, reserve-before-sign, commit-before-expose, listener/marker/TTL/restart ordering. Unsupported control objects never masquerade as content |
| C10 | transport `udp/session/parts`; family bind, cookies/confirm, reverse path, final delivery and parts | `cargo test --locked -p airgraph-transport --test mover_contract` | 2.1, 5.1, 5.4, 5.7.3, 5.8.10b | Artifacts 1, 5, 7, 9; groups 6, 8 | Planned/unexercised. Real guest loopback faults, replay/identity checks, 32 IPv6 pointers and 32 boxes; concrete bytes working, no native IPv6 network acceptance or hostile-internet guarantee |
| C11 | transport `driver`; effect draining, durable completion, offline and restart orchestration | `cargo test --locked -p airgraph-transport --test driver_recovery` | 2.1, 3.5, 3.7, 3.13, 5.8 crash/fence rows | Artifacts 5-7, 9; groups 3, 6-8 | Planned/unexercised. Production core plus real disk/mover, no premature Durable, no network while persisted offline, exact valid committed bytes after restart |
| C12 | ffi `lib/handle/events`, generated header and external C consumer | `cargo test --locked -p airgraph-ffi --test abi_contract`; `bash scripts/check-c-abi.sh` | 1 doctrine 17, 3.13, 3.14; local ABI implementation | Relevant artifacts 5-6, 9; API ownership not specified as a C ABI by SPEC | Planned/unexercised. Fixed-width working C codes, ownership/null/length/errors, no unwinding; external C link/run separate from Rust tests |
| C13 | cli `main/commands/inbox/profiles`; actual C API consumer | `cargo test --locked -p airgraph-cli --test consumer`; `cargo run --locked -p airgraph-cli -- --help` | 1 doctrine 17, 2.1, 3.13-3.14, 4, A.2 | Relevant artifacts 5-6, 8-9; groups 6-7 | Planned/unexercised. Only verified content, durable app inbox before ack/display, embedded recipes, restart dedup; no direct Rust node bypass |
| C14 | acceptance checker and Linux three-node causal walkthrough | `python3 -m unittest discover -s scripts/tests`, then `check-acceptance.py` for each profile per master plan 6.2 | 2.1-2.6, 3.5, 3.13-3.14, A.2 | Relevant artifacts 5-6, 8-9; groups 3, 6-8 slice | Planned/unexercised. Seed/writer/offline-reader on real UDP, decrypt/display/restart/next message, one PASS per profile; three-node run-short is not eight-class backbone or scale proof |
| C15 | platform configuration, PE/import checker and native operator procedures | `python3 -m unittest discover -s scripts/tests`; `bash scripts/check-win-artifact.sh "$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/airgraph.exe"` after prescribed cross-build | 3.5, 3.13, 5.8 crash behavior across platform adapters | Relevant artifact 6; platform ABI/disk mechanics unspecified by SPEC | Planned/unexercised. Windows cross-build is not execution; native Windows and authorized Mac build/join are separate receipts, never inferred from Linux |

## Appendix B artifact coverage and remaining gates

| # | Artifact | M1 owner / covered slice | Remaining freeze or full-review obligation |
|---|---|---|---|
| 1 | Wire schemas | C02, with C03/C09 consumers | Working tag/framing/recognition values and measured full capacities are not frozen |
| 2 | Label tree and no-reuse proof | C03 independent derivation/KAT slice; C02 preimages | Full independent review, including two-layer knock and persona seed dual use |
| 3 | Fixed-ephemeral multi-recipient HPKE construction | C03 Base HPKE/KAT groundwork only | Full heal construction and independent randomness-reuse review unexercised by M1 |
| 4 | Per-state compromise claims | C03/C09 negative tests cover a slice | Complete leak-point/yield/bound table remains unassigned by S0; not implied by wrapper tests |
| 5 | Ten-role transition tables plus ring/helper | C05-C11 implement the M1 ring/tenant/indexer/listener/writer slice | Full healer/successor/contact/enrollment/governance coverage unexercised; written tables are not runtime proof |
| 6 | Crash traces | C04/C09/C11 real store, marker, expiry and identity fence | Full heal/enrollment/succession/contact outbox traces unexercised; filesystem/platform claims require separate evidence |
| 7 | Termination arguments | C06-C08/C10 local attempt/scope/pull ownership tests | No successful-recovery deadline, global discovery completeness or collective-registration guarantee follows |
| 8 | Suppression analysis | C07-C09/C14 missing/late/held-content slices | Complete per-object suppression/recovery/bound review remains unassigned by S0 |
| 9 | Independent vectors | C02/C03/C05 and deterministic harness consumers | Complete eight-group package and independent crypto review still required; no self-generated expected bytes |

## Appendix B required vector groups

| # | Group | M1 tests that consume a slice | Explicitly unexercised by M1 / still needed |
|---|---|---|---|
| 1 | Heal/pieces | C02 codec/geometry, C03 Base HPKE/KAT/derivation, C09 ordinary piece checks | Complete shared-ephemeral heal, transplant, page/anchor/cadence/recovery suite |
| 2 | Notice/cert/bundle | C02 schemas, C03 signatures, C09 cert/read-only bundle | Full notice/continuation/succession/re-post/spanning-candidate behavior and capacities |
| 3 | Clocks/census/contact | C06 turn, C07 admission/epoch, C08 cohort/single-depth, C09 expiry | On-network first-contact re-drops and all unchanged thread/prekey/late-acceptance horizons; mixed-clock/scale calibration |
| 4 | Persona/card/PQ bytes | C02 canonical 103-B card, C03 primitives/derivations, C09 import | Full contact transcripts/two-KEM child derivation and generation-2-to-5 forwarding lifecycle |
| 5 | Crypto/contact negatives | C03 primitive wrong-key/tag/point/DH/ek negatives | Full card-holder impostor/acceptance oracle, absent-posting wait and no-downgrade contact state path |
| 6 | Ring/turn/registration | C05-C08 deterministic harnesses, C10-C11 mover/driver, C14 slice | Full diverse topology/dual-family/hostile/churn field coverage; synthetic fixtures are not physical class proof |
| 7 | Read/cascade/mailbox | C07-C08 and C14 consumer slice | Scale/hostile budgets, full suppression pricing and measured copy-message bound beyond functional fixtures |
| 8 | Helper/dial/IP mover | C06 scoped carry, C10-C11 validated mover | Dial normalization/PSL/UTS-46/TXT rules, hostile/NAT/partition coverage and measured held-line maintenance |

## Unresolved bytes and evidence limits

Recognition bytes, concrete mover format, provisional object tags and outer
proof settings have selected **working** M1 choices. Their approval for
interoperability remains open. Inner-postage tuple/width, remaining
unsourced windows/budgets, final B/O/capacities, exact dial snapshots and
edge/error rules, keepalive policy and independent review are not silently
assigned by this scaffold. Store schema, ABI numbering and app JSON are
separate local implementation namespaces, not wire versions.

Both SPEC 2.1 owned risks remain: aimed/silent directory seats and routing
eclipse, and fill-first deposit lockout. No alternate directory, routing
class cap, tenant-based admission, eviction or early handoff is introduced.
Historical ladder/sim outcomes remain historical observations, never M1
guarantees or full Appendix B completion.

Positive tests check behavior and causal event order, not elapsed-time
ceilings. Diagnostic waits may end a stuck run. Cold-start proves startup
only; consumer acceptance must observe verified content at the CLI, not
merely a socket, store open, delivery notification or passing codec test.
