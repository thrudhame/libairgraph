use super::directory_pacing::PaceEntropy;
use super::*;
use crate::events::depth_work::DepthObservation;
use crate::first_contact::M1_CARD_DEPTH;

fn config(floor: u16, enabled: bool) -> NodeConfig {
    let (node, _, _, _) = pull_input();
    NodeConfig {
        read_depth: floor,
        minimum_depth: floor,
        distribution_centre: enabled,
        ..node.config
    }
}

fn floor_shelves(floor: u16) -> BTreeSet<Shelf> {
    (0..(1_u16 << floor))
        .map(|prefix| {
            let mut key = [0; 32];
            key[..2].copy_from_slice(&(prefix << (16 - floor)).to_be_bytes());
            Shelf::cut(floor, key).unwrap()
        })
        .collect()
}

fn initial_shelves(floor: u16, enabled: bool) -> (BTreeSet<Shelf>, BTreeSet<Shelf>) {
    let mut node = Node::new(config(floor, enabled)).unwrap();
    let mut entropy = Sequence(0);
    let ring = node.config.rings[0].key;
    node.online = true;
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    node.finish_join(ring, &mut entropy).unwrap();
    assert_eq!(node.rings[&ring].ring.phase(), RingPhase::Ready);
    assert!(node.state.conversations.is_empty());
    assert_eq!(
        node.deadlines
            .values()
            .filter(|task| matches!(task, Task::Census(_)))
            .count(),
        1
    );
    (
        node.tenants.keys().copied().collect(),
        node.registrations
            .jobs()
            .iter()
            .map(|job| job.shelf)
            .collect(),
    )
}

#[test]
fn distribution_centre_starts_reads_and_registrations_without_conversations() {
    let expected = floor_shelves(4);
    assert_eq!(initial_shelves(4, true), (expected.clone(), expected));
    assert_eq!(initial_shelves(4, false), Default::default());
}

#[test]
fn distribution_centre_covers_the_configured_floor() {
    for (floor, count) in [(2, 4), (4, 16)] {
        let (shelves, registrations) = initial_shelves(floor, true);
        assert_eq!(shelves.len(), count);
        assert_eq!(shelves, floor_shelves(floor));
        assert_eq!(registrations, shelves);
    }
}

#[test]
fn distribution_centre_refuses_floors_at_or_above_the_card_rung() {
    for floor in [M1_CARD_DEPTH, M1_CARD_DEPTH + 1] {
        let error = match Node::new(config(floor, true)) {
            Ok(_) => panic!("distribution centre accepted floor {floor}"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains(&format!("floor {floor}")), "{error}");
        assert!(
            error.contains(&format!("card rung {M1_CARD_DEPTH}")),
            "{error}"
        );
        let mut node = Node::new(config(floor, false)).unwrap();
        let mut entropy = Sequence(0);
        let start = node
            .step(
                Command::Start.encode(CommandId(1)).unwrap(),
                node.last_clock,
                &mut entropy,
            )
            .unwrap();
        node.step(persistence_receipt(start), node.last_clock, &mut entropy)
            .unwrap();
        assert!(node.online);
    }
}

fn reader_observations(
    node: &mut Node,
    initial: Effects,
    peer: Peer,
    listing: &[airgraph_wire::schema::ListingEntry],
    entropy: &mut dyn Entropy,
) -> Vec<PolicyObservation> {
    let mut effects = VecDeque::from(initial);
    let mut pauses = BTreeMap::new();
    for _ in 0..100_000 {
        let Some(effect) = effects.pop_front() else {
            let Some(((monotonic, _), token)) = pauses.pop_first() else {
                return node.take_observations();
            };
            let clock = ClockSample {
                monotonic,
                ..node.last_clock
            };
            effects.extend(node.step(Input::Deadline(token), clock, entropy).unwrap());
            continue;
        };
        assert!(node.asks.foreground() <= v0::DEVICE_CONNECTIONS);
        match effect {
            Effect::ArmDeadline(Deadline {
                token,
                at: DeadlineAt::Monotonic(at),
            }) if matches!(node.deadlines.get(&token), Some(Task::ReaderIndex(_))) => {
                pauses.insert((at, token.id.0), token);
            }
            Effect::Persist(persist) => {
                effects.extend(
                    node.step(
                        Input::Durable(persist.transaction),
                        node.last_clock,
                        entropy,
                    )
                    .unwrap(),
                );
            }
            Effect::Send(request)
                if request.metadata.recipient == peer
                    && node.attempts.contains_key(&request.metadata.request) =>
            {
                let response = match airgraph_wire::decode_verb(request.body.as_slice()).unwrap() {
                    Verb::FindNode { .. } => Response::Nodes(vec![]),
                    Verb::Index { .. } => Response::Listing {
                        entries: listing.to_vec(),
                        holder: Some(peer.id),
                    },
                    Verb::Get { shelf, .. } => Response::Data(Verb::Data {
                        shelf,
                        snapshot: empty_fingerprint().unwrap(),
                        boxes: vec![],
                    }),
                    Verb::Register { .. } => Response::Accepted,
                    request => panic!("unexpected shelf request: {request:?}"),
                };
                effects.extend(super::directory_pacing::answer(
                    node,
                    request.metadata,
                    response,
                    entropy,
                ));
            }
            _ => {}
        }
    }
    panic!("distribution centre reader observations did not drain");
}

#[test]
fn distribution_centre_completes_two_rounds_and_preserves_interactive_wake() {
    let (mut node, _, ring) = wake_node(1);
    let mut entropy = PaceEntropy::default();
    let (mut sender, _, _) = wake_node(2);
    let peer = holder_peer(61);
    wake_contact(&mut node, ring, peer);
    node.config.distribution_centre = true;
    node.kcontrol = KControl::new(4, 4);
    node.enable_observations();
    let expected = floor_shelves(4);

    let Effect::ArmDeadline(mut cadence) = node.arm_pull_cadence(Duration::ZERO).unwrap() else {
        unreachable!("cadence deadline");
    };
    for round in 0..2 {
        let DeadlineAt::Calendar(wall) = cadence.at else {
            unreachable!("calendar cadence");
        };
        let initial = node
            .step(
                Input::Deadline(cadence.token),
                ClockSample {
                    wall,
                    ..node.last_clock
                },
                &mut entropy,
            )
            .unwrap();
        cadence = initial
            .iter()
            .find_map(|effect| match effect {
                Effect::ArmDeadline(deadline)
                    if matches!(node.deadlines.get(&deadline.token), Some(Task::Pulls)) =>
                {
                    Some(*deadline)
                }
                _ => None,
            })
            .expect("next reader cadence");
        let observations = reader_observations(&mut node, initial, peer, &[], &mut entropy);
        let reads: BTreeSet<_> = observations
            .iter()
            .filter_map(|observation| match observation {
                PolicyObservation::AskIssued { ask, .. }
                    if matches!(ask.kind, AskKind::Get { .. }) =>
                {
                    Some(ask.shelf)
                }
                _ => None,
            })
            .collect();
        assert_eq!(reads, expected, "GETs in cadence round {round}");
        assert!(node.pulls.is_empty(), "cadence round {round} complete");
    }
    let shelf = *expected.last().unwrap();
    let recipient = node.peer_for(ring).unwrap();
    let mut wake = b06_send_wake(&mut sender, ring, recipient, shelf, 1);
    wake.metadata.origin = peer;
    let wake_effects = wake_deliver(&mut node, &mut entropy, &wake);
    assert!(
        node.pulls
            .values()
            .any(|work| { work.pull.shelf == shelf && work.priority == PullPriority::Interactive })
    );
    reader_observations(&mut node, wake_effects, peer, &[], &mut entropy);
    assert!(node.pulls.is_empty());
}

fn family_samples(enabled: bool) -> (Vec<DepthObservation>, u16, bool) {
    let (mut node, _, key) = wake_node(1);
    let mut entropy = PaceEntropy::default();
    let peer = holder_peer(61);
    wake_contact(&mut node, key, peer);
    node.config.distribution_centre = enabled;
    node.kcontrol = KControl::new(4, 4);
    let knowledge = private_receive_fixture();
    let family = knowledge.clock;
    node.last_clock.wall = family.boundary(10).unwrap();
    node.state = Snapshot::with_conversation(knowledge, None);
    node.enable_depth_observations();
    let sweep = node
        .schedule_pulls(key, PullScope::AllHeld, &mut entropy)
        .unwrap();
    reader_observations(&mut node, sweep, peer, &[], &mut entropy);
    let unrelated_floor_reads = node.tenants.len() == floor_shelves(4).len();
    let knowledge = &node.state.conversations.values().next().unwrap().knowledge;
    let completed: BTreeSet<_> = (10..=11)
        .flat_map(|epoch| {
            knowledge.writers.iter().map(move |row| {
                stream_shelf(&knowledge.secret, &row.stream_index, epoch, 4).unwrap()
            })
        })
        .collect();
    let expiry = WallTime(family.boundary(12).unwrap().0 + Node::ttl());
    for shelf in completed {
        for serial in 0..128u8 {
            let mut id = shelf.key();
            id[1] = serial;
            node.state.dropped_boxes.record_dropped(shelf, id, expiry);
        }
    }
    for epoch in 11..=12 {
        let wall = family.boundary(epoch).unwrap();
        let clock = ClockSample {
            wall,
            ..node.last_clock
        };
        let effects = node
            .step(Input::ClockAdvanced, clock, &mut entropy)
            .unwrap();
        reader_observations(&mut node, effects, peer, &[], &mut entropy);
    }
    (
        node.take_depth_observations(),
        node.kcontrol.read_depth(),
        unrelated_floor_reads,
    )
}

#[test]
fn distribution_centre_does_not_sample_other_floor_shelves_for_depth_control() {
    let (ordinary, ordinary_depth, ordinary_extra) = family_samples(false);
    let (centre, centre_depth, centre_extra) = family_samples(true);
    assert!(!ordinary_extra && centre_extra);
    assert_eq!(ordinary_depth, 5, "{ordinary:?}");
    assert_eq!(centre_depth, ordinary_depth);
    assert_eq!(centre, ordinary);
}
