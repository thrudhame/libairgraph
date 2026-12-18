use super::*;
use airgraph_core::clock::TENANT_TTL;
use airgraph_core::events::PolicyObservation;
use airgraph_core::tenant::Shelf;
use airgraph_wire::recognition::{
    Bloom, Recognition, fingerprint_from_digest, set_fingerprint_preimage,
};
use airgraph_wire::schema::{Response, Verb};
use airgraph_wire::v0::{MIN_BLOOM_BITS, NETWORK_EPOCH_HOURS, PULL_SECS, REGISTRATION_JITTER_SECS};
use kernel::Kernel;

const WRITER: usize = 0;
const CENTRE: usize = 1;
const READER: usize = 2;
const STEP_BOUND: usize = 100_000;

fn seat_pointer(index: u8) -> std::net::SocketAddr {
    ([192, 0, index, 1], 1700).into()
}

fn network_member(index: u8, seeds: &[u8], enabled: bool) -> NodeConfig {
    let mut config = NodeConfig {
        read_depth: 2,
        minimum_depth: 2,
        distribution_centre: enabled,
        ..network_config(index, seeds.iter().map(|&n| seat_pointer(n)).collect())
    };
    config.rings[0].pointer = seat_pointer(index);
    config
}

fn settle(kernel: &mut Kernel) {
    let steps = std::cell::Cell::new(0);
    loop {
        kernel.drain_current_until(|_| {
            let count = steps.get() + 1;
            steps.set(count);
            assert!(
                count <= STEP_BOUND,
                "distribution centre work did not drain"
            );
            false
        });
        if !kernel.fire_next_index_burst() {
            return;
        }
    }
}

fn advance_by(kernel: &mut Kernel, seconds: u64) {
    kernel.clock.wall.0 += Duration::from_secs(seconds);
    kernel.clock.monotonic.0 += Duration::from_secs(seconds);
    for node in 0..kernel.nodes.len() {
        kernel.input(node, Input::ClockAdvanced);
    }
    settle(kernel);
}

fn start(kernel: &mut Kernel, node: usize) {
    kernel.command(node, Command::Start);
    kernel.until(|kernel| ready(kernel, node));
    settle(kernel);
}

fn reply(kernel: &mut Kernel, from: usize, to: usize, request: Verb) -> Response {
    let metadata = kernel.request(from, to, request);
    reply_for(kernel, metadata)
}

fn reply_for(kernel: &mut Kernel, metadata: NetworkMetadata) -> Response {
    settle(kernel);
    kernel
        .replies
        .pop()
        .filter(|(_, reply, _)| reply.request == metadata.request)
        .expect("matching directory or holder reply")
        .2
}

fn fetch_held_shelf(kernel: &mut Kernel, shelf: Shelf) -> Response {
    let empty = fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage([])).unwrap());
    let metadata = kernel.request(
        WRITER,
        CENTRE,
        Verb::Get {
            shelf: shelf.placement(),
            recognition: Recognition::Fingerprint(empty),
        },
    );
    let response = reply_for(kernel, metadata);
    let Response::RecognitionChallenge { salt } = response else {
        return response;
    };
    let bytes = Verb::Get {
        shelf: shelf.placement(),
        recognition: Recognition::Bloom {
            fingerprint: empty,
            bloom: Box::new(Bloom::empty(salt, MIN_BLOOM_BITS).unwrap()),
        },
    }
    .encode()
    .unwrap();
    let limit = ByteLimit(bytes.len());
    kernel.input(
        CENTRE,
        Input::Network(NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(bytes, limit).unwrap(),
        }),
    );
    reply_for(kernel, metadata)
}

#[test]
fn distribution_centre_recovers_a_message_after_the_writer_drops_its_copy() {
    let text = b"this copy would otherwise be lost";
    for enabled in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let now = wall(72000);
        let (writer, reader) =
            established_pair(12, 2, &fixture_identity(10), &fixture_identity(20), now);
        let mut kernel = Kernel::new(
            root.path(),
            vec![
                network_member(1, &[], false),
                network_member(2, &[1], enabled),
                network_member(3, &[1, 2], false),
            ],
            vec![writer, Snapshot::default(), reader],
            now,
        );
        kernel.set_entropy(RestartEntropy::default());
        start(&mut kernel, WRITER);
        start(&mut kernel, CENTRE);
        kernel.command(
            WRITER,
            Command::PublishTo {
                conv_id: [12; 32],
                payload: text.to_vec(),
            },
        );
        kernel.until(|k| {
            k.events.iter().any(|(owner, event)| {
                *owner == WRITER && matches!(event, NodeEvent::ContentPlaced { .. })
            })
        });
        let publication = placed(&kernel, WRITER, None);
        let (shelf, boxed, received) = kernel
            .recovered(WRITER)
            .held
            .into_iter()
            .find(|(_, boxed, _)| boxed.id() == publication.boxed.id())
            .unwrap();
        advance_by(&mut kernel, PULL_SECS);
        let centre_custody = kernel
            .recovered(CENTRE)
            .held
            .iter()
            .any(|(held, box_copy, _)| *held == shelf && box_copy.id() == boxed.id());
        assert_eq!(
            centre_custody, enabled,
            "centre custody before writer drops"
        );
        kernel.nodes[WRITER].core.retire_archived_holding(
            shelf,
            boxed.placement(),
            boxed.id(),
            boxed.body_hash(),
            WallTime(received.0 + TENANT_TTL),
        );
        assert!(
            !kernel.nodes[WRITER]
                .core
                .archive_holdings()
                .iter()
                .any(|(_, held, _)| held.id() == boxed.id()),
            "writer still held the box"
        );
        kernel.nodes[READER].core.enable_observations();
        start(&mut kernel, READER);
        // The later cadence must finish even while the writer remembers the
        // dropped box and the centre can still offer it.
        advance_by(&mut kernel, PULL_SECS);

        let centre = kernel.nodes[CENTRE].core.peer_for(context().ring).unwrap();
        let listed = kernel.trace.iter().any(|trace| {
            matches!(trace, kernel::Trace::Policy {
                node: READER,
                observation: PolicyObservation::IndexAccepted { shelf: found, holders, .. },
            } if *found == shelf && holders.contains(&centre.id))
        });
        assert_eq!(listed, enabled);
        let fetched = kernel.trace.iter().any(|trace| {
            matches!(trace, kernel::Trace::Policy {
                node: READER,
                observation: PolicyObservation::DataVerified { peer, boxes, .. },
            } if *peer == centre && boxes.contains(&boxed.id()))
        });
        assert_eq!(fetched, enabled);
        let received: Vec<_> = kernel
            .events
            .iter()
            .filter_map(|(owner, event)| match event {
                NodeEvent::Message {
                    entry_id, payload, ..
                } if *owner == READER && *entry_id == publication.entry_id => {
                    Some(payload.as_slice())
                }
                _ => None,
            })
            .collect();
        if enabled {
            assert_eq!(received, [text.as_slice()]);
        } else {
            assert!(received.is_empty());
        }
    }
}

#[test]
fn distribution_centre_registers_again_at_epoch_turn_and_rejoin() {
    let root = tempfile::tempdir().unwrap();
    let turn = NETWORK_EPOCH_HOURS * 3600;
    let now = wall(turn - 60);
    let boxed = authenticated_batch_variant(&snapshot(7), &[inner_case(0, 99)], 81, [72; 32]);
    let held = Shelf::cut(2, boxed.placement().key()).unwrap();
    let mut centre = Snapshot::default();
    centre.held.push((held, boxed.clone(), now));
    let centre_config = || network_member(2, &[1], true);
    let mut kernel = Kernel::new(
        root.path(),
        vec![network_member(1, &[], false), centre_config()],
        vec![Snapshot::default(), centre],
        now,
    );
    kernel.set_entropy(RestartEntropy::default());
    kernel.nodes[CENTRE].core.enable_observations();
    start(&mut kernel, WRITER);
    start(&mut kernel, CENTRE);

    let mut registration_cut = 0;
    for (phase, epoch) in [("initial", 0), ("new edition", 1), ("rejoin", 1)] {
        let wait = REGISTRATION_JITTER_SECS + 1;
        advance_by(&mut kernel, wait);
        let centre_id = kernel.nodes[CENTRE]
            .core
            .peer_for(context().ring)
            .unwrap()
            .id;
        for prefix in [0, 64, 128, 192] {
            let mut key = [0; 32];
            key[0] = prefix;
            let shelf = Shelf::cut(2, key).unwrap();
            let listing = reply(
                &mut kernel,
                CENTRE,
                WRITER,
                Verb::Index {
                    shelf: shelf.placement(),
                    epoch,
                },
            );
            assert!(
                matches!(listing, Response::Listing { entries, .. }
                    if entries.iter().any(|entry| entry.id == centre_id)),
                "centre missing on prefix {prefix} during {phase}"
            );
            assert!(
                kernel.trace[registration_cut..].iter().any(|trace| {
                    matches!(trace, kernel::Trace::Policy {
                        node: CENTRE,
                        observation: PolicyObservation::RegisterAccepted { shelf: registered, epoch: edition, .. },
                    } if *registered == shelf && *edition == epoch)
                }),
                "no registration receipt on prefix {prefix} during {phase}"
            );
        }

        let answer = fetch_held_shelf(&mut kernel, held);
        assert!(matches!(answer, Response::Data(Verb::Data { boxes, .. })
            if boxes.iter().any(|bytes| bytes == boxed.bytes())));
        let restored = kernel.recovered(CENTRE);
        assert!(
            restored
                .held
                .iter()
                .any(|(shelf, candidate, received)| *shelf == held
                    && candidate.id() == boxed.id()
                    && *received == now)
        );

        registration_cut = kernel.trace.len();
        match phase {
            "initial" => {
                let to_turn = turn - kernel.clock.wall.0.as_secs();
                advance_by(&mut kernel, to_turn);
                kernel.until(|k| {
                    [WRITER, CENTRE].into_iter().all(|index| {
                        k.events.iter().any(|(node, event)| {
                            *node == index
                                && matches!(event, NodeEvent::LocalReady { epoch: 1, .. })
                        })
                    })
                });
            }
            "new edition" => {
                let before = kernel.events.len();
                kernel.command(CENTRE, Command::Stop);
                settle(&mut kernel);
                kernel.restart(CENTRE, centre_config());
                kernel.nodes[CENTRE].core.enable_observations();
                kernel.command(CENTRE, Command::Start);
                kernel.until(|k| {
                    k.events[before..].iter().any(|(node, event)| {
                        *node == CENTRE && matches!(event, NodeEvent::LocalReady { epoch: 1, .. })
                    })
                });
            }
            _ => {}
        }
    }
}
