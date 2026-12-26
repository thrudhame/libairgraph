fn sends(effects: &Effects, accepts: impl Fn(&Verb) -> bool) -> Vec<NetworkMetadata> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send(send)
                if airgraph_wire::decode_verb(send.body.as_slice()).is_ok_and(|v| accepts(&v)) =>
            {
                Some(send.metadata)
            }
            _ => None,
        })
        .collect()
}

fn find(effects: &Effects, target: NodeId) -> Vec<NetworkMetadata> {
    sends(effects, |verb| *verb == Verb::FindNode { target })
}

fn registrations(effects: &Effects) -> Vec<NetworkMetadata> {
    sends(effects, |verb| matches!(verb, Verb::Register { .. }))
}

fn ready(effect: &Effect) -> bool {
    matches!(effect, Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::LocalReady { .. })))
}

fn answer(
    node: &mut Node,
    entropy: &mut Sequence,
    request: NetworkMetadata,
    from: Peer,
    response: Response,
) -> Effects {
    let bytes = response.encode().unwrap();
    let body = BoundedBytes::new(bytes, ByteLimit(4096)).unwrap();
    node.step(
        Input::Network(NetworkEnvelope {
            metadata: NetworkMetadata {
                origin: from,
                recipient: request.origin,
                origin_validation: OriginValidation::ReturnRoutable,
                ..request
            },
            body,
        }),
        node.last_clock,
        entropy,
    )
    .unwrap()
}

fn held_heartbeat(node: &mut Node, entropy: &mut Sequence, depth: u16, received: WallTime) -> Shelf {
    let boxed = make_heartbeat(0, depth, entropy).unwrap();
    let shelf = boxed.placement();
    node.hold_census_record(HeartbeatRecord {
        cohort: 0,
        boxed,
        received,
        released: false,
    });
    shelf
}

fn remote(id: u8, subnet: u8) -> Peer {
    Peer {
        id: [id; 32],
        pointer: ([192, 0, subnet, 5], 1700).into(),
    }
}

fn no_contact(effect: &Effect) -> bool {
    matches!(effect, Effect::Emit(event) if decode_event(event) == Ok(NodeEvent::NoContact))
}

#[test]
fn running_ring_tries_new_seeds_and_restores_them_from_its_checkpoint() {
    let (mut node, mut entropy, key) = wake_node(2);
    let seed = remote(3, 3);
    let own = node.peer_for(key).unwrap();
    let clock = node.last_clock;
    let add = Command::AddSeeds {
        pointers: vec![
            own.pointer,
            seed.pointer,
            "[2001:db8::1]:1700".parse().unwrap(),
            seed.pointer,
        ],
    }
    .encode(CommandId(1))
    .unwrap();
    let write = node.step(add, clock, &mut entropy).unwrap();
    let [Effect::Persist(image)] = write.as_slice() else {
        panic!("expected a seed checkpoint before the walk");
    };
    let PersistOperation::Replace { state } = decode_persist(image).unwrap() else {
        panic!("expected a replacement image");
    };
    let saved = Snapshot::decode(state).unwrap();
    let start = node
        .step(Input::Durable(image.transaction), clock, &mut entropy)
        .unwrap();
    let [request]: [NetworkMetadata; 1] = find(&start, own.id).try_into().unwrap();
    assert_eq!(request.recipient.pointer, seed.pointer);
    assert_eq!(request.recipient.id, [0; 32]);

    let mut reopened = Node::new(node.config).unwrap();
    assert!(reopened.config.rings[0].seeds.is_empty());
    reopened.install_restored(saved);
    reopened.initialize_rings(clock, &mut entropy).unwrap();
    assert_eq!(reopened.rings[&key].ring.seeds(), [seed.pointer]);
}

#[test]
fn add_seeds_retries_a_saved_pointer_after_an_empty_own_id_walk() {
    let (mut node, mut entropy, key) = wake_node(2);
    let own = node.peer_for(key).unwrap();
    let pointer = remote(4, 4).pointer;
    let mut previous = None;
    for id in [CommandId(1), CommandId(2)] {
        assert!(node.rings[&key].join.is_none());
        assert!(!node.has_remote_contacts(key));
        let add = Command::AddSeeds {
            pointers: vec![pointer],
        }
        .encode(id)
        .unwrap();
        let written = node.step(add, node.last_clock, &mut entropy).unwrap();
        let effects = node.step(persistence_receipt(written), node.last_clock, &mut entropy).unwrap();
        let [request]: [NetworkMetadata; 1] = find(&effects, own.id).try_into().unwrap();
        assert_eq!(request.recipient, Peer { id: [0; 32], pointer });
        assert_ne!(Some(request.request), previous);
        previous = Some(request.request);
        assert_eq!(node.rings[&key].ring.seeds(), [pointer]);
        let settled = b03_complete(&mut node, &mut entropy, request, NetworkOutcome::GaveUp);
        assert_eq!(settled.iter().filter(|effect| no_contact(effect)).count(), 1);
    }
}

#[test]
fn adding_seeds_to_an_active_walk_preserves_its_pending_requests() {
    let (mut node, mut entropy, key) = wake_node(2);
    let own = node.peer_for(key).unwrap();
    let first = remote(3, 3).pointer;
    let second = remote(4, 4).pointer;
    node.rings.get_mut(&key).unwrap().join = Some(OwnIdWalk::bootstrap(own, &[first]));
    let started = node.advance_join(key, &mut entropy).unwrap();
    let [pending]: [NetworkMetadata; 1] = find(&started, own.id).try_into().unwrap();
    let add = Command::AddSeeds { pointers: vec![first, second] }.encode(CommandId(1)).unwrap();
    let written = node.step(add, node.last_clock, &mut entropy).unwrap();
    let effects = node.step(persistence_receipt(written), node.last_clock, &mut entropy).unwrap();
    let [additional]: [NetworkMetadata; 1] = find(&effects, own.id).try_into().unwrap();
    assert_eq!(additional.recipient.pointer, second);
    assert!(node.attempts.contains_key(&pending.request));
}

#[test]
fn add_seeds_is_refused_before_start_and_in_airplane_mode() {
    for airplane in [false, true] {
        let (mut node, mut entropy, _) = wake_node(2);
        node.online = false;
        node.state.airplane = airplane;
        let add = Command::AddSeeds {
            pointers: vec![remote(3, 3).pointer],
        }
        .encode(CommandId(1))
        .unwrap();
        assert!(matches!(
            node.step(add, node.last_clock, &mut entropy),
            Err(StepError::InvalidInput)
        ));
    }
}

#[test]
fn a_settled_walk_reports_no_contact_only_when_it_has_no_remote_contact() {
    for answered in [false, true] {
        let (mut node, mut entropy, key) = wake_node(2);
        let seed = remote(4, 3);
        let own = node.peer_for(key).unwrap();
        assert_ne!(seed.id, own.id);
        assert!(!node.has_remote_contacts(key));
        // A contact at our own pointer is not remote, even with a different ID.
        wake_contact(&mut node, key, Peer { id: [9; 32], ..own });
        assert!(!node.has_remote_contacts(key));
        node.rings.get_mut(&key).unwrap().join = Some(OwnIdWalk::bootstrap(own, &[seed.pointer]));
        let start = node.advance_join(key, &mut entropy).unwrap();
        assert!(!start.iter().any(no_contact));
        let [request]: [NetworkMetadata; 1] = find(&start, own.id).try_into().unwrap();
        let settled = if answered {
            answer(&mut node, &mut entropy, request, seed, Response::Nodes(vec![]))
        } else {
            b03_complete(&mut node, &mut entropy, request, NetworkOutcome::GaveUp)
        };
        assert!(node.rings[&key].join.is_none());
        assert_eq!(node.has_remote_contacts(key), answered);
        assert_eq!(
            settled.iter().filter(|effect| no_contact(effect)).count(),
            usize::from(!answered)
        );
    }
}

#[test]
fn zero_answer_refresh_reports_no_contact_without_erasing_old_wins_book() {
    let (mut node, mut entropy, key) = wake_node(2);
    let peer = remote(4, 3);
    let own = node.peer_for(key).unwrap();
    wake_contact(&mut node, key, peer);
    let contacts = node.rings[&key].ring.book().contacts();
    node.rings.get_mut(&key).unwrap().join = Some(OwnIdWalk::refresh(own, contacts));
    let start = node.advance_join(key, &mut entropy).unwrap();
    let [request]: [NetworkMetadata; 1] = find(&start, own.id).try_into().unwrap();
    let settled = b03_complete(&mut node, &mut entropy, request, NetworkOutcome::GaveUp);
    assert!(node.rings[&key].join.is_none());
    assert!(node.has_remote_contacts(key));
    assert_eq!(settled.iter().filter(|effect| no_contact(effect)).count(), 1);
}

#[test]
fn review_round2_recovery_during_registration_runs_after_ready() {
    let (mut node, mut entropy, key) = wake_node(2);
    node.initialize_rings(node.last_clock, &mut entropy).unwrap();
    let own = node.peer_for(key).unwrap();
    let context = node.context_for(key).unwrap();
    assert!(node.rings.get_mut(&key).unwrap().ring.joined(context));
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Registering);
    assert!(node.rings[&key].join.is_none());
    let peer = remote(88, 3);
    assert_ne!(peer.id, own.id);
    wake_contact(&mut node, key, peer);
    // Hold registration discovery open across the input. With no lookup,
    // step() completes the empty schedule in the same turn.
    let ladder = (Shelf::new(0, [0; 32]).unwrap(), 1);
    node.registration_discovery(key, ladder);
    let deferred = node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap();
    assert!(find(&deferred, own.id).is_empty(), "no reconnect probe before Ready");
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Registering);
    assert!(node.rings[&key].pending_path_recovery, "recovery during Registering must be retained");
    node.registration_lookups.remove(&(key, ladder)).unwrap();
    let ready_effects = node.finish_registration_schedule(key, &mut entropy).unwrap();
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Ready);
    assert!(!node.rings[&key].pending_path_recovery);
    assert_eq!(ready_effects.iter().filter(|effect| ready(effect)).count(), 1);
    let [probe]: [NetworkMetadata; 1] = find(&ready_effects, own.id).try_into().unwrap();
    assert_eq!(probe.recipient, peer);
    assert_eq!(probe.request.context, context);
    let connected = answer(&mut node, &mut entropy, probe, peer, Response::Nodes(vec![]));
    assert!(!connected.iter().any(no_contact));
    assert!(node.rings[&key].join.is_none());
}

#[test]
fn review_recovery_during_refresh_replays_then_pulls_after_remote_answer() {
    let (mut node, mut entropy, key) = wake_node(2);
    let peer = remote(4, 3);
    let own = node.peer_for(key).unwrap();
    let context = node.context_for(key).unwrap();
    wake_contact(&mut node, key, peer);
    node.rings.get_mut(&key).unwrap().ring.add_seeds(&[peer.pointer]);
    let contacts = node.rings[&key].ring.book().contacts();
    node.rings.get_mut(&key).unwrap().join = Some(OwnIdWalk::refresh(own, contacts));
    let old = node.advance_join(key, &mut entropy).unwrap();
    let [old_probe]: [NetworkMetadata; 1] = find(&old, own.id).try_into().unwrap();
    let knowledge = private_receive_fixture();
    node.state.conversations.insert(
        knowledge.conv_id, crate::recovery::Conversation::new(knowledge, None),
    );
    for _ in 0..2 {
        assert!(node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap().is_empty());
    }
    let replayed = b03_complete(&mut node, &mut entropy, old_probe, NetworkOutcome::GaveUp);
    let probes = find(&replayed, own.id);
    assert_eq!(probes.len(), 1, "recovery arriving during the old walk must not be lost");
    assert_ne!(probes[0].request, old_probe.request);
    assert!(node.pulls.is_empty(), "catch-up waits for a validated answer");
    let answered = answer(&mut node, &mut entropy, probes[0], peer, Response::Nodes(vec![]));
    assert!(!answered.iter().any(no_contact));
    assert!(sends(&answered, |verb| matches!(verb, Verb::FindNode { target } if *target != own.id))
        .iter().any(|metadata| matches!(
            &node.attempts[&metadata.request].purpose,
            Pending::Directory(flight) if flight.active.iter().any(|subscriber|
                matches!(subscriber.consumer, DirectoryConsumer::Reader(_)))
        )), "the deferred recovery must schedule catch-up reader pulls");
    assert_eq!(node.context_for(key), Some(context));
    assert_eq!(node.peer_for(key).unwrap().id, own.id);
}

#[test]
fn review_recovery_seed_with_rotated_id_falls_back_without_no_contact() {
    for outcome in [None, Some(NetworkOutcome::GaveUp), Some(NetworkOutcome::DirectUnreachable)] {
        let (mut node, mut entropy, key) = wake_node(2);
        let cached = remote(4, 3);
        let replacement = Peer { id: [5; 32], pointer: cached.pointer };
        let own = node.peer_for(key).unwrap();
        wake_contact(&mut node, key, cached);
        node.rings.get_mut(&key).unwrap().ring.add_seeds(&[cached.pointer]);
        let start = node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap();
        let [known]: [NetworkMetadata; 1] = find(&start, own.id).try_into().unwrap();
        assert_eq!(known.recipient, cached);
        let Some(outcome) = outcome else {
            let connected = answer(&mut node, &mut entropy, known, cached, Response::Nodes(vec![]));
            assert!(find(&connected, own.id).is_empty(), "an unchanged seed needs no duplicate bootstrap probe");
            assert!(!connected.iter().any(no_contact));
            assert!(node.rings[&key].join.is_none());
            continue;
        };
        let retry = b03_complete(&mut node, &mut entropy, known, outcome);
        let probes = find(&retry, own.id);
        assert_eq!(probes.len(), 1, "a configured seed must get a pointer-only fallback after its cached ID fails");
        assert!(!retry.iter().any(no_contact));
        assert_eq!(probes[0].recipient, Peer { id: [0; 32], pointer: cached.pointer });
        let connected = answer(&mut node, &mut entropy, probes[0], replacement, Response::Nodes(vec![]));
        assert!(!connected.iter().any(no_contact));
        assert!(connected.iter().any(|effect| matches!(effect,
            Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::RemoteJoined { peer, .. }) if peer == replacement)
        )));
        assert!(node.rings[&key].join.is_none());
    }
}

#[test]
fn pending_recovery_is_cleared_by_offline_airplane_and_identity_fences() {
    for gate in 0..3 {
        let (mut node, mut entropy, key) = wake_node(2);
        let context = node.context_for(key).unwrap();
        confirm_current_pointer(&mut node, context, &mut entropy);
        let peer = remote(4, 3);
        wake_contact(&mut node, key, peer);
        let own = node.peer_for(key).unwrap();
        let contacts = node.rings[&key].ring.book().contacts();
        node.rings.get_mut(&key).unwrap().join = Some(OwnIdWalk::refresh(own, contacts));
        node.advance_join(key, &mut entropy).unwrap();
        node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap();
        assert!(node.rings[&key].pending_path_recovery);
        let fenced = match gate {
            0 => node.step(Command::Stop.encode(CommandId(20)).unwrap(), node.last_clock, &mut entropy).unwrap(),
            1 => node.step(Command::Airplane(true).encode(CommandId(20)).unwrap(), node.last_clock, &mut entropy).unwrap(),
            _ => observe_own_pointer(&mut node, context, remote(9, 9).pointer, &mut entropy),
        };
        assert!(!node.rings[&key].pending_path_recovery);
        node.step(persistence_receipt(fenced), node.last_clock, &mut entropy).unwrap();
        assert!(!node.rings[&key].pending_path_recovery);
        assert!(node.resume_pending_path_recovery(key, &mut entropy).unwrap().is_empty());
    }
}

#[test]
fn pending_recovery_waits_for_the_initial_local_join_fence() {
    let (mut node, mut entropy, key) = wake_node(2);
    let seed = remote(88, 3);
    node.config.rings[0].seeds = vec![seed.pointer];
    node.initialize_rings(node.last_clock, &mut entropy).unwrap();
    let own = node.peer_for(key).unwrap();
    assert_ne!(seed.id, own.id, "the remote fixture must not claim our own ID");
    let start = node.begin_join(key, &mut entropy).unwrap();
    let [initial]: [NetworkMetadata; 1] = find(&start, own.id).try_into().unwrap();
    assert!(node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap().is_empty());
    assert!(node.rings[&key].pending_path_recovery);
    let settled = b03_complete(&mut node, &mut entropy, initial, NetworkOutcome::GaveUp);
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Ready);
    assert_eq!(settled.iter().filter(|effect| ready(effect)).count(), 1);
    let [retry]: [NetworkMetadata; 1] = find(&settled, own.id).try_into().unwrap();
    assert_ne!(retry.request, initial.request);
    assert!(!node.rings[&key].pending_path_recovery);
    assert!(settled.iter().any(no_contact), "the zero-answer initial walk still reports its result");
    let connected = answer(&mut node, &mut entropy, retry, seed, Response::Nodes(vec![]));
    assert!(!connected.iter().any(no_contact));
}

#[test]
fn path_recovered_probes_current_contacts_and_distinct_seeds_without_rotating() {
    let (mut node, mut entropy, key) = wake_node(2);
    let own = node.peer_for(key).unwrap();
    let context = node.context_for(key).unwrap();
    let peer = remote(4, 3);
    let seed = remote(5, 4).pointer;
    wake_contact(&mut node, key, peer);
    node.rings.get_mut(&key).unwrap().ring.add_seeds(&[peer.pointer, seed, own.pointer]);
    let started = node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap();
    let probes = find(&started, own.id);
    assert_eq!(probes.len(), 2);
    assert_eq!(probes.iter().filter(|probe| probe.recipient.pointer == peer.pointer).count(), 1);
    assert_eq!(probes.iter().filter(|probe| probe.recipient.pointer == seed).count(), 1);
    assert_eq!(node.peer_for(key), Some(own));
    assert_eq!(node.context_for(key), Some(context));
    let repeated = node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap();
    assert!(repeated.is_empty(), "a running walk owns recovery");
}

#[test]
fn path_recovered_waits_for_remote_evidence_then_immediately_schedules_reader_pulls() {
    let (mut node, mut entropy, key) = wake_node(2);
    let peer = remote(4, 3);
    wake_contact(&mut node, key, peer);
    let knowledge = private_receive_fixture();
    node.state.conversations.insert(
        knowledge.conv_id,
        crate::recovery::Conversation::new(knowledge, None),
    );
    let own = node.peer_for(key).unwrap();
    let context = node.context_for(key).unwrap();
    confirm_current_pointer(&mut node, context, &mut entropy);
    let started = node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap();
    let [probe]: [NetworkMetadata; 1] = find(&started, own.id).try_into().unwrap();
    assert!(node.pulls.is_empty(), "no pull before any remote answer");
    let port_only = SocketAddr::new(own.pointer.ip(), own.pointer.port() + 1);
    let observed = observe_own_pointer(&mut node, context, port_only, &mut entropy);
    node.step(persistence_receipt(observed), node.last_clock, &mut entropy).unwrap();
    assert_eq!(node.context_for(key), Some(context));
    assert_eq!(node.peer_for(key).unwrap().id, own.id);
    let answered = answer(&mut node, &mut entropy, probe, peer, Response::Nodes(vec![]));
    assert!(!answered.iter().any(no_contact));
    assert!(node.rings[&key].join.is_none());
    assert!(sends(&answered, |verb| matches!(verb, Verb::FindNode { target } if *target != own.id))
        .iter().any(|metadata| matches!(
            &node.attempts[&metadata.request].purpose,
            Pending::Directory(flight) if flight.active.iter().any(|subscriber|
                matches!(subscriber.consumer, DirectoryConsumer::Reader(_)))
        )), "remote recovery must immediately reach the shelf reader");
    let changed = observe_own_pointer(&mut node, context, remote(9, 9).pointer, &mut entropy);
    node.step(persistence_receipt(changed), node.last_clock, &mut entropy).unwrap();
    assert_ne!(node.context_for(key), Some(context));
    assert_ne!(node.peer_for(key).unwrap().id, own.id);
}

#[test]
fn path_recovered_does_not_send_when_offline_airplane_or_joining() {
    for mode in 0..3 {
        let (mut node, mut entropy, key) = wake_node(2);
        wake_contact(&mut node, key, remote(4, 3));
        match mode {
            0 => node.online = false,
            1 => node.state.airplane = true,
            _ => {
                let own = node.peer_for(key).unwrap();
                node.rings.get_mut(&key).unwrap().join = Some(OwnIdWalk::bootstrap(own, &[]));
            }
        }
        assert!(node.step(Input::PathRecovered(key), node.last_clock, &mut entropy).unwrap().is_empty());
    }
}

#[test]
fn own_card_copies_stay_servable_without_registering_their_ladder() {
    use crate::first_contact::{KnockTerms, M1_CARD_DEPTH, build_knock_thread, seal_knock_drop};
    use crate::identity::provision_fresh_identity;
    use airgraph_crypto::Secret;

    let identity = |seed| {
        provision_fresh_identity(&Secret::new([seed; 32]), Secret::new([seed + 1; 32])).unwrap()
    };
    let epoch_length = Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600);
    let span = Node::ttl().as_secs().div_ceil(epoch_length.as_secs());
    let current = 2 * span + 1;
    let cases = [
        ("no holding", None, false),
        ("own current card", Some((true, current, current)), false),
        ("own previous card", Some((true, current - 1, current)), false),
        (
            "own card received late in its placement epoch",
            Some((true, current - span, current - span)),
            false,
        ),
        (
            "own card received two epochs after placement",
            Some((true, current - 2 * span, current - span)),
            false,
        ),
        ("another card", Some((false, current, current)), true),
    ];
    for (label, placement, registers) in cases {
        let (mut node, mut entropy, ring_key) = wake_node(1);
        node.kcontrol = KControl::new(4, 4);
        let current_wall = WallTime(epoch_length * current as u32);
        let received = placement.map_or(current_wall, |(_, _, epoch)| {
            WallTime(epoch_length * epoch as u32 + epoch_length - Duration::from_secs(1))
                .min(current_wall)
        });
        node.last_clock.wall = received;
        let local = identity(11);
        let another = identity(13);
        let sender = identity(15);
        let held = placement.map(|(own, epoch, _)| {
            let recipient = if own { &local } else { &another };
            let thread = build_knock_thread(
                &sender,
                recipient.card(),
                recipient.pq_companion().public_key(),
                KnockTerms {
                    epoch_hours: 8,
                    window_hours: 96,
                    intro: None,
                },
                &mut entropy,
            )
            .unwrap();
            let boxed = seal_knock_drop(&thread, epoch, M1_CARD_DEPTH, &mut entropy).unwrap();
            let floor = Shelf::cut(4, boxed.placement().key()).unwrap();
            let boxed = VerifiedBox::verify(boxed.bytes().to_vec(), floor).unwrap();
            (floor, boxed, node.current_wall())
        });
        let expected: BTreeSet<_> = held
            .iter()
            .filter(|_| registers)
            .flat_map(|(_, boxed, _)| boxed.placement().ancestors(4))
            .map(|shelf| (shelf, M1_CARD_DEPTH))
            .collect();
        node.state.self_identity = Some(local);
        node.initialize_rings(node.last_clock, &mut entropy)
            .unwrap();
        if let Some((floor, boxed, received)) = &held {
            assert_eq!(node.merge_tenant(*floor, vec![boxed.clone()], *received).new_boxes, 1);
            node.hold_box((*floor, boxed.clone(), *received));
        }
        if received != current_wall {
            node.online = false;
            let clock = ClockSample {
                wall: current_wall,
                ..node.last_clock
            };
            node.step(Input::ClockAdvanced, clock, &mut entropy).unwrap();
            node.initialize_rings(clock, &mut entropy).unwrap();
            node.online = true;
        }
        let ring = &mut node.rings.get_mut(&ring_key).unwrap().ring;
        let context = ring.context();
        assert!(ring.joined(context));
        assert!(ring.registrations_scheduled(context));
        let assert_custody_and_ladder = |node: &Node, phase| {
            let actual: BTreeSet<_> = node
                .registrations
                .jobs()
                .into_iter()
                .map(|job| (job.shelf, job.write_depth))
                .collect();
            assert_eq!(actual, expected, "{label} after {phase}");
            if let Some((floor, boxed, _)) = &held {
                assert!(node.visible_boxes(ring_key, *floor).contains_key(&boxed.id()));
                assert_eq!(node.state.held.len(), 1);
            }
        };
        let Effect::ArmDeadline(cadence) = node.arm_pull_cadence(Duration::ZERO).unwrap() else {
            unreachable!("cadence deadline");
        };
        node.step(Input::Deadline(cadence.token), node.last_clock, &mut entropy)
            .unwrap();
        assert_custody_and_ladder(&node, "cadence");

        let snapshot = node.state.encode(node.config.state_limit).unwrap();
        let mut reopened = Node::new(node.config).unwrap();
        reopened.last_clock = node.last_clock;
        reopened.install_restored(Snapshot::decode(snapshot).unwrap());
        reopened.online = true;
        reopened.initialize_rings(reopened.last_clock, &mut entropy).unwrap();
        reopened.finish_join(ring_key, &mut entropy).unwrap();
        assert_custody_and_ladder(&reopened, "reopen");
    }
}

#[test]
fn b14_pointer_seeds_share_alpha_and_keep_unknown_identity() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    node.pulls.clear();
    node.online = true;
    let seeds: Vec<_> = (3..=3 + v0::LOOKUP_ALPHA as u8)
        .map(|n| remote(n, n))
        .collect();
    node.config.rings[0].seeds = seeds.iter().map(|p| p.pointer).collect();
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    let own = node.peer_for(key).unwrap();
    let start = node.begin_join(key, &mut entropy).unwrap();
    let first = find(&start, own.id);
    assert_eq!(
        first.len(),
        v0::LOOKUP_ALPHA,
        "bootstrap exceeded shared ALPHA"
    );
    assert!(
        first
            .iter()
            .all(|meta| meta.origin == own && meta.recipient.id == [0; 32])
    );
    let spoke = seeds
        .iter()
        .find(|p| p.pointer == first[0].recipient.pointer)
        .unwrap();
    let next = answer(
        &mut node,
        &mut entropy,
        first[0],
        *spoke,
        Response::Nodes(vec![]),
    );
    let next = find(&next, own.id);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].recipient.id, [0; 32]);
    assert_eq!(next[0].recipient.pointer, seeds.last().unwrap().pointer);
}

#[test]
fn b14_refresh_uses_current_contacts() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    let old = remote(3, 3);
    let current = remote(4, 4);
    node.pulls.clear();
    node.online = true;
    node.config.rings[0].seeds = vec![old.pointer];
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    wake_contact(&mut node, key, current);
    let joined = node.finish_join(key, &mut entropy).unwrap();
    let refresh = joined
        .iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(d) if matches!(node.deadlines[&d.token], Task::Refresh(_)) => {
                Some(*d)
            }
            _ => None,
        })
        .unwrap();
    let refresh = node
        .deadline(refresh.token, &mut entropy, &mut |_| None)
        .unwrap();
    let own = node.peer_for(key).unwrap();
    let lookups = find(&refresh, own.id);
    assert_eq!(
        lookups.iter().map(|m| m.recipient).collect::<Vec<_>>(),
        [current]
    );
    assert!(!refresh.iter().any(ready), "refresh leaves Ready unchanged");
    let refresh_again = refresh
        .iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(d) if matches!(node.deadlines[&d.token], Task::Refresh(_)) => {
                Some(d.token)
            }
            _ => None,
        })
        .unwrap();
    let concurrent = node
        .deadline(refresh_again, &mut entropy, &mut |_| None)
        .unwrap();
    assert!(
        find(&concurrent, own.id).is_empty(),
        "a live refresh owns its frontier"
    );
    confirm_current_pointer(&mut node, lookups[0].request.context, &mut entropy);
    let changed = observed_pointer_input(lookups[0].request.context, remote(9, 9).pointer).unwrap();
    let change = node.step(changed, node.last_clock, &mut entropy).unwrap();
    let durable = persistence_receipt(change);
    node.step(durable, node.last_clock, &mut entropy).unwrap();
    let stale = remote(5, 5);
    let effects = answer(
        &mut node,
        &mut entropy,
        lookups[0],
        current,
        b03_nodes(stale),
    );
    assert!(!effects.iter().any(ready));
    assert!(
        !node.rings[&key]
            .ring
            .book()
            .contacts()
            .iter()
            .any(|c| c.peer == stale)
    );
}

#[test]
fn b14_named_join_hop_can_use_exact_namer() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    let seed = remote(3, 3);
    let named = remote(4, 4);
    node.pulls.clear();
    node.online = true;
    node.config.rings[0].seeds = vec![seed.pointer];
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    let own = node.peer_for(key).unwrap();
    let boot = node.begin_join(key, &mut entropy).unwrap();
    let asked = answer(
        &mut node,
        &mut entropy,
        find(&boot, own.id)[0],
        seed,
        b03_nodes(named),
    );
    let hop = find(&asked, own.id)[0];
    assert_eq!(hop.recipient, named);
    let fallback = b03_complete(
        &mut node,
        &mut entropy,
        hop,
        NetworkOutcome::DirectUnreachable,
    );
    let forwarded = sends(&fallback, |verb| {
        matches!(verb, Verb::Forward { to, message, .. }
        if *to == named.pointer && **message == Verb::FindNode { target: own.id })
    });
    assert_eq!(forwarded.len(), 1, "learned hop lost the exact namer");
    assert_eq!(forwarded[0].recipient, seed);
    assert_eq!(forwarded[0].request, hop.request);
}

fn failed_pointer_rejoin_recovers(outcome: NetworkOutcome, refresh: bool) {
    let seed = remote(3, 3);
    let (fixture, mut entropy, _, _) = pull_input();
    let mut config = fixture.config;
    config.rings[0].seeds = vec![seed.pointer];
    let key = config.rings[0].key;
    let mut node = Node::new(config).unwrap();
    let clock = node.last_clock;
    let start = Command::Start.encode(CommandId(1)).unwrap();
    let started = node.step(start, clock, &mut entropy).unwrap();
    let armed = node
        .step(persistence_receipt(started), clock, &mut entropy)
        .unwrap();
    let [cadence]: [Deadline; 1] = node_deadlines(&armed).try_into().unwrap();
    let old = node.context_for(key).unwrap();
    confirm_current_pointer(&mut node, old, &mut entropy);
    let changed = observe_own_pointer(&mut node, old, remote(9, 9).pointer, &mut entropy);
    let armed = node
        .step(persistence_receipt(changed), clock, &mut entropy)
        .unwrap();
    let join = armed.iter().find_map(|effect| match effect {
        Effect::ArmDeadline(deadline) if matches!(node.deadlines[&deadline.token], Task::Join(_)) => {
            Some(*deadline)
        }
        _ => None,
    }).unwrap();
    let due = |deadline: Deadline| match deadline.at {
        DeadlineAt::Calendar(wall) => ClockSample { wall, ..clock },
        _ => panic!("expected calendar deadline"),
    };
    let joined = node.step(Input::Deadline(join.token), due(join), &mut entropy).unwrap();
    let own = node.peer_for(key).unwrap();
    let [first]: [NetworkMetadata; 1] = find(&joined, own.id).try_into().unwrap();
    assert_ne!(first.request.context, old);
    let ready_effects = b03_complete(&mut node, &mut entropy, first, outcome);
    assert!(ready_effects.iter().any(ready));
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Ready);
    assert!(node.rings[&key].join.is_none());
    assert!(node.rings[&key].ring.book().contacts().is_empty());
    assert!(node.deadlines.contains_key(&cadence.token));

    let knowledge = private_receive_fixture();
    node.state.conversations.insert(
        knowledge.conv_id,
        crate::recovery::Conversation::new(knowledge, None),
    );
    let trigger = if refresh {
        ready_effects.iter().find_map(|effect| match effect {
            Effect::ArmDeadline(deadline)
                if matches!(node.deadlines[&deadline.token], Task::Refresh(_)) => Some(*deadline),
            _ => None,
        }).unwrap()
    } else {
        cadence
    };
    let trigger_clock = due(trigger);
    let clock = ClockSample {
        wall: trigger_clock.wall.max(node.current_wall()),
        ..trigger_clock
    };
    let retry = node.step(Input::Deadline(trigger.token), clock, &mut entropy).unwrap();
    let [request]: [NetworkMetadata; 1] = find(&retry, own.id).try_into()
        .expect("the periodic task must retry bootstrap on the empty Ready ring");
    assert_ne!(request.request, first.request);
    assert_eq!(request.recipient, Peer { pointer: seed.pointer, id: [0; 32] });
    let effects = answer(&mut node, &mut entropy, request, seed, Response::Nodes(vec![]));
    assert!(!effects.iter().any(ready));
    assert!(node.rings[&key].ring.book().contacts().iter().any(|contact| contact.peer == seed));
    assert!(sends(&effects, |verb| matches!(verb, Verb::FindNode { target } if *target != own.id))
        .iter().any(|metadata| {
            metadata.recipient == seed && matches!(
                &node.attempts[&metadata.request].purpose,
                Pending::Directory(flight) if flight.active.iter().any(|subscriber|
                    matches!(subscriber.consumer, DirectoryConsumer::Reader(_)))
            )
        }), "a recovered route must immediately be used for reader discovery");
}

#[test]
fn cgnat_pulls_bootstrap_after_failed_pointer_rejoin() {
    failed_pointer_rejoin_recovers(NetworkOutcome::DirectUnreachable, false);
    failed_pointer_rejoin_recovers(NetworkOutcome::GaveUp, false);
}

#[test]
fn cgnat_refresh_bootstraps_after_failed_pointer_rejoin() {
    failed_pointer_rejoin_recovers(NetworkOutcome::DirectUnreachable, true);
    failed_pointer_rejoin_recovers(NetworkOutcome::GaveUp, true);
}

fn fence_start_receipt_across_epoch(advance_first: bool) {
    let (fixture, mut entropy, _, _) = pull_input();
    let mut node = Node::new(fixture.config).unwrap();
    let ring = node.config.rings[0].key;
    let epoch_cut = Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600);
    let before = ClockSample {
        wall: WallTime(epoch_cut - Duration::from_secs(1)),
        monotonic: MonotonicTime(Duration::ZERO),
    };
    let after = ClockSample { wall: WallTime(epoch_cut), ..before };
    let start = node.step(Command::Start.encode(CommandId(1)).unwrap(), before, &mut entropy).unwrap();
    node.step(persistence_receipt(start), before, &mut entropy).unwrap();
    let context = node.context_for(ring).unwrap();
    confirm_current_pointer(&mut node, context, &mut entropy);
    let changed = observe_own_pointer(&mut node, context, remote(9, 9).pointer, &mut entropy);
    let (first, receipt) = c16_checkpoint(&changed);
    let previous = &first.rings[0];
    assert_eq!(previous.context, node.context_for(ring).unwrap());
    assert_eq!(previous.epoch, Node::network_epoch(before));
    if advance_first {
        assert!(node.step(Input::ClockAdvanced, after, &mut entropy).unwrap().is_empty());
    }
    let next = node.step(receipt, after, &mut entropy).unwrap();
    let has_join = |effects: &Effects, node: &Node| effects.iter().any(|effect| {
        matches!(effect, Effect::ArmDeadline(deadline)
            if matches!(node.deadlines.get(&deadline.token), Some(Task::Join(_))))
    });
    assert!(!has_join(&next, &node), "an old Start receipt armed a new generation's Join");
    let (second, receipt) = c16_checkpoint(&next);
    let current = &second.rings[0];
    assert_eq!(current.context, node.context_for(ring).unwrap());
    assert_eq!(current.context.generation.0, previous.context.generation.0 + 1);
    assert_eq!(current.epoch, Node::network_epoch(after));
    assert_ne!(second.transaction, first.transaction);
    let armed = node.step(receipt, after, &mut entropy).unwrap();
    assert!(has_join(&armed, &node));
}

#[test]
fn cgnat_start_receipt_at_epoch_turn_waits_for_current_image() {
    fence_start_receipt_across_epoch(false);
}

#[test]
fn cgnat_start_receipt_after_epoch_turn_waits_for_current_image() {
    fence_start_receipt_across_epoch(true);
}

#[test]
fn b13_first_ready_waits_for_local_schedule_not_register_acceptance() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    let member = remote(3, 3);
    node.pulls.clear();
    node.online = true;
    node.kcontrol = KControl::new(5, 5);
    let received = node.current_wall();
    let shelf = held_heartbeat(&mut node, &mut entropy, 5, received);
    wake_contact(&mut node, key, member);
    let first = node.begin_join(key, &mut entropy).unwrap();
    assert!(
        !first.iter().any(ready),
        "Ready preceded retained-shelf discovery and scheduling"
    );
    assert_eq!(node.rings[&key].ring.phase(), RingPhase::Registering);
    assert!(
        node.pulls.is_empty(),
        "ordinary reader duties crossed the fence"
    );
    let query = find(&first, shelf.key())[0];
    let done = answer(
        &mut node,
        &mut entropy,
        query,
        member,
        Response::Nodes(vec![]),
    );
    let ready_at = done.iter().position(ready).expect("first Ready");
    assert!(
        done[..ready_at]
            .iter()
            .any(|e| matches!(e, Effect::ArmDeadline(_)))
    );
    assert!(registrations(&done).is_empty());
    assert!(node.registrations.jobs().iter().any(|job| job.member == member && job.state != crate::registration::JobState::Accepted));
}

#[test]
fn b13_no_retained_shelves_needs_no_remote_registration() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    node.pulls.clear();
    node.online = true;
    let joined = node.begin_join(key, &mut entropy).unwrap();
    assert_eq!(joined.iter().filter(|e| ready(e)).count(), 1);
    assert!(node.registrations.jobs().is_empty());
}

fn registration_fixture(depth: u16) -> (Node, Sequence, RingKey, Shelf, Peer, Effects) {
    registration_fixture_at(depth, Duration::ZERO, WallTime(Duration::ZERO))
}

fn registration_fixture_at(
    depth: u16,
    at: Duration,
    received: WallTime,
) -> (Node, Sequence, RingKey, Shelf, Peer, Effects) {
    let (mut node, mut entropy, key) = wake_node(1);
    node.kcontrol = KControl::new(4, 4);
    if !at.is_zero() {
        node.last_clock.wall = WallTime(at);
        node.initialize_rings(node.last_clock, &mut entropy)
            .unwrap();
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        assert!(ring.joined(ring.context()));
        assert!(ring.registrations_scheduled(ring.context()));
    }
    let shelf = held_heartbeat(&mut node, &mut entropy, depth, received);
    let member = remote(0x43, 3);
    wake_contact(&mut node, key, member);
    let starts = node.schedule_pulls(key, PullScope::AllHeld, &mut entropy).unwrap();
    let mut effects = Vec::new();
    for request in sends(&starts, |v| matches!(v, Verb::FindNode { .. })) {
        effects.extend(answer(
            &mut node,
            &mut entropy,
            request,
            member,
            Response::Nodes(vec![]),
        ));
    }
    (node, entropy, key, shelf, member, effects)
}

fn jitter_deadlines(node: &Node, effects: &Effects) -> Vec<DeadlineToken> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::ArmDeadline(d)
                if matches!(node.deadlines[&d.token], Task::Registrations(_)) =>
            {
                Some(d.token)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn b12_current_closer_name_triggers_an_ordinary_point_lookup() {
    let (mut node, mut entropy, key, shelf, member, effects) = registration_fixture(4);
    let deadline = jitter_deadlines(&node, &effects)[0];
    let started = node
        .deadline(deadline, &mut entropy, &mut |_| None)
        .unwrap();
    let registered = registrations(&started)
        .into_iter()
        .find(|m| m.recipient == member)
        .unwrap();
    let closer = remote(0, 4);
    assert!(
        !node.rings[&key]
            .ring
            .book()
            .contacts()
            .iter()
            .any(|c| c.peer == closer)
    );
    let correction = answer(
        &mut node,
        &mut entropy,
        registered,
        member,
        Response::Refused {
            closer: vec![closer.id],
        },
    );
    let point = find(&correction, closer.id);
    assert!(
        !point.is_empty(),
        "current closer referral did not start a same-ring point lookup"
    );
    assert!(
        point
            .iter()
            .all(|m| m.request.context == registered.request.context)
    );
    assert!(registrations(&correction).is_empty());
    assert!(
        !find(&correction, shelf.key())
            .iter()
            .any(|m| m.recipient == closer)
    );
    assert!(
        answer(
            &mut node,
            &mut entropy,
            registered,
            member,
            Response::Accepted
        )
        .is_empty()
    );
    let learned = answer(
        &mut node,
        &mut entropy,
        point[0],
        point[0].recipient,
        b03_nodes(closer),
    );
    let query = find(&learned, shelf.key())
        .into_iter()
        .find(|m| m.recipient == closer)
        .expect("point result feeds the owned shelf walk");
    let fallback = b03_complete(
        &mut node,
        &mut entropy,
        query,
        NetworkOutcome::DirectUnreachable,
    );
    let carried = sends(
        &fallback,
        |verb| matches!(verb, Verb::Forward { to, .. } if *to == closer.pointer),
    );
    assert_eq!(carried[0].recipient, point[0].recipient);
    assert_eq!(carried[0].request, query.request);
}

#[test]
fn b12_silent_selected_member_triggers_corrective_discovery_without_retry() {
    let (mut node, mut entropy, key, shelf, member, effects) = registration_fixture(4);
    let deadline = jitter_deadlines(&node, &effects)[0];
    let started = node
        .deadline(deadline, &mut entropy, &mut |_| None)
        .unwrap();
    let registered = registrations(&started)
        .into_iter()
        .find(|m| m.recipient == member)
        .unwrap();
    let other = remote(4, 4);
    wake_contact(&mut node, key, other);
    let correction = b03_complete(&mut node, &mut entropy, registered, NetworkOutcome::GaveUp);
    assert!(
        find(&correction, shelf.key())
            .iter()
            .any(|m| m.recipient == other),
        "ordinary response bound did not rediscover around a silent selected member"
    );
    assert!(registrations(&correction).is_empty());
}

#[test]
fn b19_each_jitter_deadline_owns_its_shelf_only() {
    let (mut node, mut entropy, _, _, member, effects) = registration_fixture(5);
    let deadlines = jitter_deadlines(&node, &effects);
    assert_eq!(deadlines.len(), 2);
    let mut spent = HashSet::new();
    for token in deadlines {
        let fired = node.deadline(token, &mut entropy, &mut |_| None).unwrap();
        let shelves: HashSet<_> = fired
            .iter()
            .filter_map(|e| match e {
                Effect::Send(send) => {
                    match airgraph_wire::decode_verb(send.body.as_slice()).unwrap() {
                        Verb::Register { shelf, .. } => Some(Shelf::from_placement(shelf)),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            shelves.len(),
            1,
            "one initial jitter spent another shelf's jobs"
        );
        assert!(
            spent.insert(*shelves.iter().next().unwrap()),
            "a different initial timer spent a pending retry"
        );
        let attempt = registrations(&fired)
            .into_iter()
            .find(|m| m.recipient == member)
            .unwrap();
        let rejected = answer(
            &mut node,
            &mut entropy,
            attempt,
            member,
            Response::Refused { closer: vec![] },
        );
        assert!(registrations(&rejected).is_empty());
        assert!(
            node.deadline(token, &mut entropy, &mut |_| None)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn b19_calendar_release_retires_current_shelf_before_jitter() {
    let at = Node::ttl() + Duration::from_secs(10);
    let received = WallTime(Duration::from_secs(11));
    let (mut node, mut entropy, key, shelf, _, effects) = registration_fixture_at(4, at, received);
    let deadline = jitter_deadlines(&node, &effects)[0];
    let clock = ClockSample {
        wall: WallTime(at + Duration::from_secs(1)),
        ..node.last_clock
    };
    assert_eq!(Node::network_epoch(clock), node.rings[&key].ring.epoch());
    let expired = node
        .step(Input::ClockAdvanced, clock, &mut entropy)
        .unwrap();
    assert!(
        node.registrations
            .jobs()
            .iter()
            .all(|job| job.context.ring != key || job.shelf != shelf),
        "released shelf retained its obligation"
    );
    assert!(
        expired
            .iter()
            .any(|effect| matches!(effect, Effect::CancelDeadline(token) if *token == deadline))
    );
    let fired = node
        .deadline(deadline, &mut entropy, &mut |_| None)
        .unwrap();
    assert!(registrations(&fired).is_empty());
}
