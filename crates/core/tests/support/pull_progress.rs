use super::*;
use airgraph_core::clock::TENANT_TTL;
use airgraph_core::events::PolicyObservation;
use airgraph_core::tenant::Shelf;
use airgraph_store::{ArchiveCheckpoint, BoxBody, BoxHeader, BoxRole, BoxWrite, FactUpdate};
use airgraph_wire::recognition::{
    Recognition, bloom_preimage, fingerprint_from_digest, set_fingerprint_preimage,
};
use airgraph_wire::schema::{Response, Verb, encode_placement};
use airgraph_wire::v0;
use kernel::{Kernel, Trace};

const READER: usize = 0;
const HOLDER: usize = 1;
const THIRD: usize = 2;
const REQUEST_BOUND: usize = 2048;
const STEP_BOUND: usize = 100_000;

fn member(index: u8, seeds: &[u8]) -> NodeConfig {
    let pointer = |n| ([192, 0, n, 1], 1700).into();
    let mut config = network_config(index, seeds.iter().copied().map(pointer).collect());
    config.rings[0].pointer = pointer(index);
    config
}

fn state(shelf: Shelf, boxes: &[VerifiedBox], now: WallTime) -> Snapshot {
    Snapshot {
        held: boxes
            .iter()
            .cloned()
            .map(|boxed| (shelf, boxed, now))
            .collect(),
        ..Snapshot::default()
    }
}

fn fingerprint(ids: impl IntoIterator<Item = [u8; 32]>) -> [u8; 16] {
    fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(ids)).unwrap())
}

fn holdings(kernel: &Kernel, node: usize) -> BTreeSet<[u8; 32]> {
    kernel.nodes[node]
        .core
        .archive_holdings()
        .iter()
        .map(|(_, boxed, _)| boxed.id())
        .collect()
}

fn bounded_settle(kernel: &mut Kernel) {
    let steps = std::cell::Cell::new(0);
    kernel.drain_current_until(|_| {
        let count = steps.get() + 1;
        steps.set(count);
        assert!(count <= STEP_BOUND, "setup failed to drain");
        false
    });
}

fn start(kernel: &mut Kernel, node: usize) {
    kernel.command(node, Command::Start);
    kernel.until(|k| ready(k, node));
    bounded_settle(kernel);
}

fn advance(kernel: &mut Kernel, seconds: u64) {
    kernel.clock.wall.0 += Duration::from_secs(seconds);
    kernel.clock.monotonic.0 += Duration::from_secs(seconds);
    for node in 0..kernel.nodes.len() {
        kernel.input(node, Input::ClockAdvanced);
    }
    bounded_settle(kernel);
}

fn archive_write<'a>(shelf: Shelf, boxed: &'a VerifiedBox, now: WallTime) -> BoxWrite<'a> {
    BoxWrite {
        header: BoxHeader {
            own_commit: None,
            role: BoxRole::Tenant,
            protocol_id: boxed.id(),
            shelf: encode_placement(&shelf.placement()),
            placement: encode_placement(&boxed.placement().placement()),
            expires: (now.0 + TENANT_TTL).as_secs(),
            conversation: None,
            ring: [0; 9],
        },
        body: BoxBody::New(boxed.bytes()),
    }
}

fn durable(state: VersionedBytes) -> DurableBytes {
    DurableBytes::new(state.version.0, state.bytes.into_vec())
}

// The core harness supplies the store/driver boundary. The fitter chooses the
// victim, FileStore commits it, and the normal drop tail survives restart.
fn pressure_evict(
    kernel: &mut Kernel,
    shelf: Shelf,
    old: &VerifiedBox,
    incoming: &VerifiedBox,
    now: WallTime,
    config: NodeConfig,
) {
    let mut next = kernel.recovered(READER);
    let limit = ByteLimit(16 << 20);
    let store = kernel.store(READER);
    store
        .replace_checkpoint(ArchiveCheckpoint {
            state: durable(next.encode(limit).unwrap()),
            facts: FactUpdate::Unchanged,
            writes: &[archive_write(shelf, old, now)],
            removals: &[],
        })
        .unwrap();
    let victim = store
        .box_files()
        .unwrap()
        .find(|file| file.header.protocol_id == old.id())
        .unwrap();
    next.held = vec![(shelf, incoming.clone(), now)];
    let (image, drops) = next.reference_image(limit).unwrap().into_eviction_parts();
    let writes = [archive_write(shelf, incoming, now)];
    let mut checkpoint = ArchiveCheckpoint {
        state: durable(image),
        facts: FactUpdate::Unchanged,
        writes: &writes,
        removals: &[],
    };
    let candidates = [victim.key];
    // Set the line before committing; charge the exact new ref, body and
    // removal metadata instead of relying on an incidental file size.
    let mut low = 0;
    let mut high = store.usage().unwrap().shelf_bytes * 4 + 4096;
    while low < high {
        let middle = low + (high - low) / 2;
        if store
            .fit_replace_checkpoint(&checkpoint, &candidates, middle)
            .unwrap()
            .is_some()
        {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    let line = low;
    assert!(
        store
            .fit_replace_checkpoint(&checkpoint, &[], line)
            .unwrap()
            .is_none()
    );
    let removals = store
        .fit_replace_checkpoint(&checkpoint, &candidates, line)
        .unwrap()
        .expect("incoming fits after oldest eviction");
    assert_eq!(removals, candidates);
    let expiry = WallTime(now.0 + TENANT_TTL);
    let reference = drops
        .with_evictions(
            checkpoint.state.as_slice(),
            [(old.placement(), old.id(), expiry)],
        )
        .unwrap();
    let mut installed = Snapshot::decode_reference_state(reference, |_| None).unwrap();
    installed.held = next.held;
    checkpoint.state = durable(installed.encode(limit).unwrap());
    checkpoint.removals = &removals;
    store.replace_checkpoint(checkpoint).unwrap();
    assert_eq!(
        store
            .box_files()
            .unwrap()
            .map(|file| file.header.protocol_id)
            .collect::<Vec<_>>(),
        [incoming.id()],
    );
    kernel.nodes[READER].core.retire_archived_holding(
        shelf,
        old.placement(),
        old.id(),
        old.body_hash(),
        expiry,
    );
    assert!(holdings(kernel, READER).is_empty());
    kernel.restart(READER, config);
    assert_eq!(holdings(kernel, READER), BTreeSet::from([incoming.id()]));
    assert!(!kernel.recovered(READER).dropped_boxes.is_empty());
}

fn received(trace: &[Trace], token: RequestToken) -> Option<&[[u8; 32]]> {
    trace.iter().find_map(|item| match item {
        Trace::Policy {
            node: READER,
            observation:
                PolicyObservation::DataVerified {
                    token: found,
                    boxes,
                    ..
                },
        } if *found == token => Some(boxes.as_slice()),
        _ => None,
    })
}

fn pull_finished(trace: &[Trace], shelf: Shelf) -> bool {
    trace.iter().any(|item| {
        matches!(item,
            Trace::Policy { node: READER, observation: PolicyObservation::PullFinished {
                shelf: found, ..
            }} if *found == shelf
        )
    })
}

#[test]
fn ordinary_pressure_eviction_pull_finishes_on_the_recognized_cut() {
    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let mut entropy = RestartEntropy::default();
    let old = airgraph_core::census::make_heartbeat(0, 1, &mut entropy).unwrap();
    let incoming = airgraph_core::census::make_heartbeat(0, 1, &mut entropy).unwrap();
    let both = [old.clone(), incoming.clone()];
    let mut kernel = Kernel::new(
        root.path(),
        vec![member(1, &[2, 3]), member(2, &[]), member(3, &[2])],
        vec![
            state(shelf, std::slice::from_ref(&old), now),
            state(shelf, std::slice::from_ref(&incoming), now),
            state(shelf, &both, now),
        ],
        now,
    );
    kernel.set_entropy(RestartEntropy(10_000));
    start(&mut kernel, HOLDER);
    start(&mut kernel, THIRD);
    let probe = kernel.request(
        THIRD,
        HOLDER,
        Verb::Get {
            shelf: shelf.placement(),
            recognition: Recognition::Fingerprint(fingerprint([incoming.id()])),
        },
    );
    bounded_settle(&mut kernel);
    assert!(
        kernel.replies.iter().any(|(node, meta, response)| {
            *node == HOLDER
                && meta.request == probe.request
                && matches!(response, Response::Data(Verb::Data { boxes, .. }) if boxes.is_empty())
        }),
        "holder must serve its original {{incoming}} cut before admission"
    );
    kernel.nodes[HOLDER].core.enable_observations();
    kernel.nodes[THIRD].core.enable_observations();
    let setup = kernel.trace.len();
    for _ in 0..4 {
        advance(
            &mut kernel,
            v0::PULL_SECS + v0::REGISTRATION_JITTER_SECS + 1,
        );
        if holdings(&kernel, HOLDER).contains(&old.id()) {
            break;
        }
    }
    assert_eq!(
        holdings(&kernel, HOLDER),
        BTreeSet::from([old.id(), incoming.id()]),
        "holder must acquire the other copy through normal discovery and cadence; trace: {:?}",
        &kernel.trace[setup..],
    );
    // Verify that the holder resolves its old {incoming} cut as well as its
    // new full cut, so a challenge cannot mask this regression.
    let probe = kernel.request(
        THIRD,
        HOLDER,
        Verb::Get {
            shelf: shelf.placement(),
            recognition: Recognition::Fingerprint(fingerprint([incoming.id()])),
        },
    );
    bounded_settle(&mut kernel);
    assert!(kernel.replies.iter().any(|(node, meta, response)| {
        *node == HOLDER && meta.request == probe.request
            && matches!(response, Response::Data(Verb::Data { boxes, .. }) if boxes.as_slice() == [old.bytes()])
    }));
    pressure_evict(&mut kernel, shelf, &old, &incoming, now, member(1, &[2, 3]));
    kernel.nodes[READER].core.enable_observations();
    let baseline = kernel.trace.len();
    let mut asks = Vec::new();
    kernel.command(READER, Command::Start);
    for _ in 0..STEP_BOUND {
        if let Some((
            READER,
            HOLDER,
            token,
            Verb::Get {
                shelf: asked,
                recognition,
            },
        )) = kernel.front_get()
            && asked == shelf.placement()
        {
            asks.push((token, recognition));
        }
        if asks.len() == REQUEST_BOUND || pull_finished(&kernel.trace[baseline..], shelf) {
            break;
        }
        assert!(
            kernel.step_or_fire_deadline(),
            "pull stalled before finishing"
        );
    }
    eprintln!("pressure fixture: GETs to holder={}", asks.len());
    let trace = &kernel.trace[baseline..];
    assert!(
        pull_finished(trace, shelf),
        "pull did not finish within the diagnostic bound"
    );
    assert_eq!(asks.len(), 1);
    let (token, recognition) = &asks[0];
    assert_eq!(
        *recognition,
        Recognition::Fingerprint(fingerprint([old.id(), incoming.id()]))
    );
    assert_eq!(received(trace, *token), Some([].as_slice()));
    assert_eq!(holdings(&kernel, READER), BTreeSet::from([incoming.id()]));
}

#[test]
fn unknown_holder_challenges_and_low_risk_bloom_only_fetches_the_missing_box() {
    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let mut entropy = RestartEntropy::default();
    let [old, held, new] =
        std::array::from_fn(|_| airgraph_core::census::make_heartbeat(0, 1, &mut entropy).unwrap());
    let mut kernel = Kernel::new(
        root.path(),
        vec![member(1, &[2]), member(2, &[])],
        vec![
            state(shelf, std::slice::from_ref(&old), now),
            state(shelf, &[old.clone(), held.clone(), new.clone()], now),
        ],
        now,
    );
    kernel.set_entropy(RestartEntropy(10_000));
    pressure_evict(&mut kernel, shelf, &old, &held, now, member(1, &[2]));
    start(&mut kernel, HOLDER);
    kernel.nodes[READER].core.enable_observations();
    let baseline = kernel.trace.len();
    let mut asks = Vec::new();
    kernel.command(READER, Command::Start);
    for _ in 0..STEP_BOUND {
        if let Some((
            READER,
            HOLDER,
            token,
            Verb::Get {
                shelf: asked,
                recognition,
            },
        )) = kernel.front_get()
            && asked == shelf.placement()
        {
            asks.push((token, recognition));
        }
        if pull_finished(&kernel.trace[baseline..], shelf) {
            break;
        }
        assert!(
            kernel.step_or_fire_deadline(),
            "pull stalled before finishing"
        );
    }
    let trace = &kernel.trace[baseline..];
    assert!(pull_finished(trace, shelf));
    assert_eq!(
        asks.len(),
        2,
        "expected one GET and its same-request Bloom round"
    );
    let [
        (first, Recognition::Fingerprint(short)),
        (
            fallback,
            Recognition::Bloom {
                fingerprint: fallback_short,
                bloom,
            },
        ),
    ] = asks.as_slice()
    else {
        panic!("expected a fingerprint followed by Bloom");
    };
    assert_eq!(first, fallback);
    assert_eq!(*short, fingerprint([old.id(), held.id()]));
    assert_eq!(short, fallback_short);
    for id in [old.id(), held.id()] {
        assert!(bloom.contains_digest(&hash_canonical(&bloom_preimage(&bloom.salt, &id)).unwrap()));
    }
    assert_eq!(received(trace, *first), Some([new.id()].as_slice()));
    assert_eq!(
        holdings(&kernel, READER),
        BTreeSet::from([held.id(), new.id()])
    );
}

fn duplicate_page_pull(two_holders: bool) {
    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let mut entropy = RestartEntropy::default();
    let [duplicate, new] =
        std::array::from_fn(|_| airgraph_core::census::make_heartbeat(0, 1, &mut entropy).unwrap());
    let mut configs = vec![
        member(1, if two_holders { &[2, 3] } else { &[2] }),
        member(2, &[]),
    ];
    let duplicate_state = || state(shelf, std::slice::from_ref(&duplicate), now);
    let mut states = vec![duplicate_state(), duplicate_state()];
    if two_holders {
        configs.push(member(3, &[]));
        states.push(state(shelf, &[duplicate.clone(), new.clone()], now));
    }
    let mut kernel = Kernel::new(root.path(), configs, states, now);
    kernel.set_entropy(RestartEntropy(10_000));
    start(&mut kernel, HOLDER);
    if two_holders {
        start(&mut kernel, THIRD);
    }
    kernel.nodes[READER].core.enable_observations();
    let baseline = kernel.trace.len();
    let mut duplicate_asks = Vec::new();
    let mut useful_asks = Vec::new();
    kernel.command(READER, Command::Start);
    for _ in 0..STEP_BOUND {
        if let Some((READER, to, token, Verb::Get { shelf: asked, .. })) = kernel.front_get()
            && asked == shelf.placement()
        {
            if to == HOLDER {
                duplicate_asks.push(token);
                kernel.answer_front_get(Response::Data(Verb::Data {
                    shelf: asked,
                    snapshot: fingerprint([[255; 32]]),
                    boxes: vec![duplicate.bytes().to_vec()],
                }));
            } else if to == THIRD {
                useful_asks.push(token);
            }
        }
        if duplicate_asks.len() == 32 || pull_finished(&kernel.trace[baseline..], shelf) {
            break;
        }
        assert!(
            kernel.step_or_fire_deadline(),
            "pull stalled before finishing"
        );
    }
    let trace = &kernel.trace[baseline..];
    assert!(
        pull_finished(trace, shelf),
        "duplicate-only DATA kept the pull open after {} asks to that holder",
        duplicate_asks.len(),
    );
    let [duplicate_ask] = duplicate_asks.as_slice() else {
        panic!("expected exactly one GET for the duplicate-only holder");
    };
    assert_eq!(
        received(trace, *duplicate_ask),
        Some([duplicate.id()].as_slice())
    );
    if two_holders {
        assert!(
            useful_asks
                .into_iter()
                .any(|token| { received(trace, token).is_some_and(|ids| ids.contains(&new.id())) })
        );
        assert_eq!(
            holdings(&kernel, READER),
            BTreeSet::from([duplicate.id(), new.id()])
        );
    } else {
        assert_eq!(holdings(&kernel, READER), BTreeSet::from([duplicate.id()]));
    }
}

#[test]
fn duplicate_only_unequal_data_finishes_the_holder() {
    duplicate_page_pull(false);
}

#[test]
fn a_duplicate_only_holder_does_not_prevent_delivery_from_another_holder() {
    duplicate_page_pull(true);
}

#[test]
fn unchanged_large_known_set_finishes_on_one_empty_bloom_reply() {
    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let mut entropy = RestartEntropy::default();
    let held: Vec<_> = (0..2 * v0::BATCH + 1)
        .map(|_| airgraph_core::census::make_heartbeat(0, 1, &mut entropy).unwrap())
        .collect();
    let limit = ByteLimit(16 << 20);
    let (image, drops) = Snapshot::default()
        .reference_image(limit)
        .unwrap()
        .into_eviction_parts();
    let image = drops
        .with_evictions(
            image.bytes.as_slice(),
            (0u32..2400).map(|n| {
                (
                    shelf,
                    airgraph_crypto::digest::hash_raw(&n.to_be_bytes()),
                    WallTime(now.0 + TENANT_TTL),
                )
            }),
        )
        .unwrap();
    let mut reader = Snapshot::decode(image).unwrap();
    reader.held = state(shelf, &held, now).held;
    let mut kernel = Kernel::new(
        root.path(),
        vec![member(1, &[2]), member(2, &[])],
        vec![reader, state(shelf, &held, now)],
        now,
    );
    kernel.set_entropy(RestartEntropy(10_000));
    start(&mut kernel, HOLDER);
    kernel.nodes[READER].core.enable_observations();
    let baseline = kernel.trace.len();
    let mut requests = Vec::new();
    kernel.command(READER, Command::Start);
    for _ in 0..STEP_BOUND {
        if let Some((
            READER,
            HOLDER,
            token,
            Verb::Get {
                shelf: asked,
                recognition,
            },
        )) = kernel.front_get()
            && asked == shelf.placement()
        {
            requests.push(token);
            if let Recognition::Bloom { bloom, .. } = recognition {
                assert_eq!(bloom.bits().len(), 8192);
                assert!(!bloom.has_high_false_positive_risk());
            }
        }
        if requests.len() == 32 || pull_finished(&kernel.trace[baseline..], shelf) {
            break;
        }
        assert!(
            kernel.step_or_fire_deadline(),
            "pull stalled before finishing"
        );
    }
    let trace = &kernel.trace[baseline..];
    assert!(pull_finished(trace, shelf), "Bloom pull did not finish");
    assert_eq!(
        requests, [requests[0]; 2],
        "the fingerprint and Bloom rounds use the same request"
    );
    let pages: Vec<_> = trace
        .iter()
        .filter_map(|item| match item {
            Trace::Data {
                from: HOLDER,
                to: READER,
                count,
            } => Some(*count),
            _ => None,
        })
        .collect();
    assert_eq!(pages, [0]);
    assert_eq!(
        holdings(&kernel, READER),
        held.iter().map(VerifiedBox::id).collect()
    );
}
