use super::*;

const BACKGROUND: usize = 21;
const TOTAL: usize = 24;

#[derive(Default)]
pub(super) struct PaceEntropy(u64);

impl Entropy for PaceEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        self.0 += 1;
        for (dst, src) in bytes
            .iter_mut()
            .zip(self.0.to_le_bytes().into_iter().cycle())
        {
            *dst = src;
        }
        Ok(())
    }
}

fn placement(serial: u8) -> Shelf {
    let mut key = [0; 32];
    key[0] = serial;
    key[2] = 0x80; // Separate the write target from its covering read target.
    Shelf::cut(17, key).unwrap()
}

fn held_placements(node: &mut Node, count: u8) {
    node.kcontrol = KControl::new(17, 17);
    for serial in 1..=count {
        node.hold_census_record(HeartbeatRecord {
            cohort: 0,
            boxed: VerifiedBox::inline([serial; 32], placement(serial), vec![serial]),
            received: node.current_wall(),
            released: true,
        });
    }
}

fn remote(serial: u8) -> Peer {
    Peer {
        id: [serial; 32],
        pointer: ([192, 0, serial, 1], 1700).into(),
    }
}

pub(super) fn answer(
    node: &mut Node,
    sent: NetworkMetadata,
    response: Response,
    entropy: &mut dyn Entropy,
) -> Effects {
    let bytes = response.encode().unwrap();
    let len = bytes.len();
    node.step(
        Input::Network(NetworkEnvelope {
            metadata: NetworkMetadata {
                origin: sent.recipient,
                recipient: sent.origin,
                origin_validation: OriginValidation::ReturnRoutable,
                ..sent
            },
            body: BoundedBytes::new(bytes, ByteLimit(len)).unwrap(),
        }),
        node.last_clock,
        entropy,
    )
    .unwrap()
}

fn complete(
    node: &mut Node,
    sent: NetworkMetadata,
    outcome: NetworkOutcome,
    entropy: &mut dyn Entropy,
) -> Effects {
    node.step(
        Input::NetworkCompletion(NetworkCompletion {
            metadata: sent,
            outcome,
        }),
        node.last_clock,
        entropy,
    )
    .unwrap()
}

fn drain(
    node: &mut Node,
    initial: Effects,
    silent: Option<Peer>,
    entropy: &mut dyn Entropy,
) -> HashSet<(NodeId, Peer)> {
    let mut directory = HashSet::new();
    let mut pending = VecDeque::from(initial);
    let mut pauses = BTreeMap::<(MonotonicTime, u64), Deadline>::new();
    loop {
        let Some(effect) = pending.pop_front() else {
            let Some((_, deadline)) = pauses.pop_first() else {
                break;
            };
            let DeadlineAt::Monotonic(at) = deadline.at else {
                unreachable!("INDEX pause is monotonic");
            };
            let clock = ClockSample {
                monotonic: at,
                ..node.last_clock
            };
            pending.extend(
                node.step(Input::Deadline(deadline.token), clock, entropy)
                    .unwrap(),
            );
            continue;
        };
        assert!(node.directory_flights.len() <= BACKGROUND);
        let send = match effect {
            Effect::Send(send) => send,
            Effect::ArmDeadline(deadline)
                if matches!(
                    node.deadlines.get(&deadline.token),
                    Some(Task::ReaderIndex(_))
                ) =>
            {
                let DeadlineAt::Monotonic(at) = deadline.at else {
                    unreachable!("INDEX pause is monotonic");
                };
                pauses.insert((at, deadline.token.id.0), deadline);
                continue;
            }
            _ => continue,
        };
        if !node.attempts.contains_key(&send.metadata.request) {
            continue;
        }
        match airgraph_wire::decode_verb(send.body.as_slice()).unwrap() {
            Verb::FindNode { target } => {
                assert!(directory.insert((target, send.metadata.recipient)));
                if Some(send.metadata.recipient) == silent {
                    pending.extend(complete(
                        node,
                        send.metadata,
                        NetworkOutcome::GaveUp,
                        entropy,
                    ));
                } else {
                    pending.extend(answer(
                        node,
                        send.metadata,
                        Response::Nodes(vec![]),
                        entropy,
                    ));
                }
            }
            Verb::Index { .. } => {
                pending.extend(answer(
                    node,
                    send.metadata,
                    Response::Listing {
                        entries: vec![],
                        holder: None,
                    },
                    entropy,
                ));
            }
            unexpected => panic!("unexpected request: {unexpected:?}"),
        }
    }
    directory
}

#[test]
fn cadence_completes_twenty_reader_shelves_and_twenty_ladders_without_truncation() {
    let (mut node, _, key) = wake_node(1);
    let mut entropy = PaceEntropy::default();
    let peers = [61, 62, 63].map(remote);
    for peer in peers {
        wake_contact(&mut node, key, peer);
    }
    held_placements(&mut node, 20);
    node.enable_observations();
    let Effect::ArmDeadline(deadline) = node.arm_pull_cadence(Duration::ZERO).unwrap() else {
        panic!("cadence deadline");
    };
    let first = node
        .step(
            Input::Deadline(deadline.token),
            node.last_clock,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(node.directory_flights.len(), BACKGROUND);
    let queried = drain(&mut node, first, None, &mut entropy);
    assert_eq!(queried.len(), 2 * 20 * peers.len());
    assert!(node.directory_flights.is_empty());
    assert!(node.pulls.is_empty());
    assert!(node.registration_lookups.is_empty());
    let members: BTreeSet<_> = peers
        .into_iter()
        .chain(node.peer_for(key))
        .map(|peer| peer.id)
        .collect();
    let mut settled = BTreeMap::new();
    for seen in node.take_observations() {
        if let PolicyObservation::DirectorySettled { shelf, members, .. } = seen {
            assert!(
                settled
                    .insert(shelf, members.into_iter().collect::<BTreeSet<_>>())
                    .is_none()
            );
        }
    }
    let jobs = node.registrations.jobs();
    for serial in 1..=20 {
        let write = placement(serial);
        let read = Shelf::cut(16, write.key()).unwrap();
        assert_eq!(settled[&read], members);
        assert_eq!(
            jobs.iter()
                .filter(|job| job.shelf == write)
                .map(|job| job.member.id)
                .collect::<BTreeSet<_>>(),
            members
        );
    }
}

#[test]
fn final_reader_refusal_refills_waiting_registration_without_another_input() {
    let (mut node, mut entropy, key) = wake_node(1);
    let peer = remote(61);
    wake_contact(&mut node, key, peer);
    held_placements(&mut node, 21);
    let first = node
        .schedule_pulls(key, PullScope::AllHeld, &mut entropy)
        .unwrap();
    let readers: Vec<_> = wake_requests(&first)
        .filter_map(|(request, _)| {
            let Pending::Directory(flight) = &node.attempts[&request.metadata.request].purpose
            else {
                return None;
            };
            flight
                .active
                .iter()
                .any(|subscriber| matches!(subscriber.consumer, DirectoryConsumer::Reader(_)))
                .then_some(request.metadata)
        })
        .collect();
    assert_eq!(readers.len(), BACKGROUND);
    assert_eq!(node.directory_flights.len(), BACKGROUND);
    for request in readers {
        answer(
            &mut node,
            request,
            Response::Refused { closer: vec![] },
            &mut entropy,
        );
    }
    assert!(node.directory_flights.values().any(|token| matches!(
        &node.attempts[token].purpose,
        Pending::Directory(flight) if flight.active.iter().any(|subscriber|
            matches!(subscriber.consumer, DirectoryConsumer::Registration(_)))
    )));
}

#[test]
fn registering_with_a_silent_peer_reaches_ready_after_the_backlog() {
    let (mut node, _, key) = wake_node(1);
    let mut entropy = PaceEntropy::default();
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    let quiet = remote(61);
    for peer in [quiet, remote(62)] {
        wake_contact(&mut node, key, peer);
    }
    held_placements(&mut node, 20);
    let first = node.finish_join(key, &mut entropy).unwrap();
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Registering);
    assert!(node.pulls.is_empty());
    assert_eq!(node.directory_flights.len(), BACKGROUND);
    drain(&mut node, first, Some(quiet), &mut entropy);
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Ready);
    assert!(node.registration_lookups.is_empty());
    assert!(node.pulls.is_empty());
}

#[test]
fn coalesced_wake_and_before_write_take_reserved_slots_while_background_progresses() {
    let (mut node, mut entropy, key) = wake_node(1);
    let (mut sender, _, _) = wake_node(2);
    let peer = remote(61);
    wake_contact(&mut node, key, peer);
    held_placements(&mut node, 24);
    let first = node
        .schedule_pulls(key, PullScope::AllHeld, &mut entropy)
        .unwrap();
    assert_eq!(node.directory_flights.len(), BACKGROUND);
    let (id, shelf) = node
        .pulls
        .iter()
        .find_map(|(&id, work)| {
            (!node
                .directory_flights
                .keys()
                .any(|(_, _, target)| *target == work.pull.shelf.key()))
            .then_some((id, work.pull.shelf))
        })
        .unwrap();
    let own = node.peer_for(key).unwrap();
    let wake = b06_send_wake(&mut sender, key, own, shelf, 1);
    let promoted = wake_deliver(&mut node, &mut entropy, &wake);
    assert!(node.pulls.contains_key(&id));
    assert_eq!(node.pulls[&id].priority, PullPriority::Interactive);
    assert_eq!(only_send(&promoted).metadata.recipient, peer);
    for serial in 100..104 {
        let fresh = Shelf::cut(16, placement(serial).key()).unwrap();
        node.schedule_pulls(key, PullScope::BeforeWrite(fresh), &mut entropy)
            .unwrap();
    }
    assert_eq!(node.directory_flights.len(), TOTAL);
    let mut background_refilled = false;
    for (send, verb) in wake_requests(&first) {
        let Verb::FindNode { .. } = verb else {
            continue;
        };
        let reply = answer(
            &mut node,
            send.metadata,
            Response::Nodes(vec![]),
            &mut entropy,
        );
        assert!(node.directory_flights.len() <= TOTAL);
        background_refilled |= wake_requests(&reply).any(|(_, verb)| {
            matches!(verb, Verb::FindNode { target } if matches!(target[0], 1..=24) && target != shelf.key())
        });
    }
    assert!(background_refilled);
}

#[test]
fn saturated_b26_flight_holds_its_slot_from_delivery_through_second_carrier() {
    let (mut node, mut entropy, key) = wake_node(1);
    let [peer, first, second] = [61, 62, 63].map(remote);
    wake_contact(&mut node, key, peer);
    let shared = placement(31);
    for (depth, namer) in [(17, first), (18, second)] {
        node.registration_discovery(key, (shared, depth))
            .walk
            .learn(&[peer], namer);
    }
    for serial in 1..=20 {
        node.registration_discovery(key, (placement(serial), 17));
    }
    let effects = node.advance_registrations(key, &mut entropy).unwrap();
    let direct = fixture_directory_query(&effects, shared, peer).metadata;
    assert_eq!(node.directory_flights.len(), BACKGROUND, "B26 counted once");
    node.registration_discovery(key, (shared, 19))
        .walk
        .learn(&[peer], second);
    assert!(
        node.advance_registrations(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    let Pending::Directory(flight) = &node.attempts[&direct.request].purpose else {
        panic!("shared flight");
    };
    assert_eq!(
        flight.active.len(),
        3,
        "matching subscriber joins at capacity"
    );
    let forwarded = complete(
        &mut node,
        direct,
        NetworkOutcome::DirectUnreachable,
        &mut entropy,
    );
    assert_eq!(only_send(&forwarded).metadata.recipient, first);
    let extra = placement(32);
    node.registration_discovery(key, (extra, 17));
    assert!(
        node.advance_registrations(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    let path = |carrier| NetworkMetadata {
        path: NetworkPath::Carried { carrier },
        ..direct
    };
    let delivery = complete(
        &mut node,
        path(first),
        NetworkOutcome::FinalDelivered,
        &mut entropy,
    );
    assert!(delivery.is_empty());
    assert_eq!(node.directory_flights.len(), BACKGROUND);
    let next = answer(
        &mut node,
        path(first),
        Response::Nodes(vec![]),
        &mut entropy,
    );
    let second_leg = wake_requests(&next)
        .find(|(_, verb)| matches!(verb, Verb::Forward { .. }))
        .unwrap()
        .0;
    assert_eq!(second_leg.metadata.recipient, second);
    assert_eq!(second_leg.metadata.request, direct.request);
    assert_eq!(node.directory_flights.len(), BACKGROUND);
    let drained = answer(
        &mut node,
        path(second),
        Response::Nodes(vec![]),
        &mut entropy,
    );
    assert_eq!(
        fixture_directory_query(&drained, extra, peer)
            .metadata
            .recipient,
        peer
    );
    assert!(
        !node
            .directory_flights
            .contains_key(&(direct.request.context, peer, shared.key()))
    );
    assert_eq!(node.directory_flights.len(), BACKGROUND);
}

#[test]
fn terminal_b26_carried_completion_fails_both_ladders_and_releases_its_token() {
    for outcome in [NetworkOutcome::GaveUp, NetworkOutcome::Refused] {
        let (mut node, mut entropy, key) = wake_node(1);
        let [peer, first, second] = [61, 62, 63].map(remote);
        wake_contact(&mut node, key, peer);
        let shared = placement(31);
        let ladders = [(shared, 17), (shared, 18)];
        for (ladder, namer) in ladders.into_iter().zip([first, second]) {
            node.registration_discovery(key, ladder)
                .walk
                .learn(&[peer], namer);
        }
        for serial in 1..=20 {
            node.registration_discovery(key, (placement(serial), 17));
        }
        let effects = node.advance_registrations(key, &mut entropy).unwrap();
        let direct = fixture_directory_query(&effects, shared, peer).metadata;
        assert_eq!(node.directory_flights.len(), BACKGROUND);
        let forwarded = complete(
            &mut node,
            direct,
            NetworkOutcome::DirectUnreachable,
            &mut entropy,
        );
        assert!(wake_requests(&forwarded).any(|(send, verb)| {
            matches!(verb, Verb::Forward { .. })
                && send.metadata.recipient == first
                && send.metadata.request == direct.request
        }));

        let extra = placement(32);
        node.registration_discovery(key, (extra, 17));
        assert!(
            node.advance_registrations(key, &mut entropy)
                .unwrap()
                .is_empty()
        );
        let ended = complete(
            &mut node,
            NetworkMetadata {
                path: NetworkPath::Carried { carrier: first },
                ..direct
            },
            outcome,
            &mut entropy,
        );
        assert!(
            !ended.iter().any(|effect| matches!(effect,
                Effect::Send(send) if send.metadata.request == direct.request)),
            "{outcome:?} must end every send under the old token"
        );
        assert!(!node.attempts.contains_key(&direct.request));
        assert!(!node.directory_flights.contains_key(&(
            direct.request.context,
            peer,
            shared.key()
        )));
        for ladder in ladders {
            assert!(!node.registration_lookups.contains_key(&(key, ladder)));
        }
        assert!(
            node.registrations
                .jobs()
                .iter()
                .all(|job| job.shelf != shared || job.member != peer)
        );
        let admitted = fixture_directory_query(&ended, extra, peer).metadata;
        answer(&mut node, admitted, Response::Nodes(vec![]), &mut entropy);
        node.registration_discovery(key, (shared, 19));
        let retried = node.advance_registrations(key, &mut entropy).unwrap();
        assert_ne!(
            fixture_directory_query(&retried, shared, peer)
                .metadata
                .request,
            direct.request
        );
    }
}

#[test]
fn unissued_b26_replacement_does_not_leave_an_ownerless_slot() {
    struct NoEntropy;

    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError::Unavailable)
        }
    }

    let (mut node, mut entropy, key) = wake_node(1);
    let peer = remote(61);
    let shelf = placement(1);
    let ladder = (shelf, 17);
    wake_contact(&mut node, key, peer);
    node.registration_discovery(key, ladder);
    let initial = node.advance_registrations(key, &mut entropy).unwrap();
    let old = only_send(&initial).metadata.request;
    let mut attempt = node.attempts.remove(&old).unwrap();
    let Pending::Directory(mut flight) = std::mem::replace(&mut attempt.purpose, Pending::Carry)
    else {
        panic!("directory flight");
    };
    flight.waiting.push(DirectorySubscriber {
        consumer: DirectoryConsumer::Registration((shelf, 18)),
        route: Route::direct(peer),
    });

    let result = node.continue_directory_attempt(attempt, *flight, &mut NoEntropy);
    assert!(matches!(
        result,
        Err(StepError::Entropy(EntropyError::Unavailable))
    ));
    assert!(node.directory_flights.is_empty());
}
