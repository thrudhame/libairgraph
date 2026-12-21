use super::*;

fn queries(effects: &Effects, target: NodeId) -> Vec<NetworkMetadata> {
    wake_requests(effects)
        .filter_map(|(send, verb)| (verb == (Verb::FindNode { target })).then_some(send.metadata))
        .collect()
}

fn answer(
    node: &mut Node,
    entropy: &mut Sequence,
    request: NetworkMetadata,
    response: Response,
) -> Effects {
    let Effect::Send(reply) = node.reply(request, response).unwrap() else {
        unreachable!()
    };
    wake_deliver(node, entropy, &reply)
}

#[test]
fn reader_discovers_the_seat_through_its_own_namer() {
    let (mut node, mut entropy, key) = wake_node(40);
    node.enable_observations();
    let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
    let [helper, unreachable, holder] = [10, 11, 12].map(holder_peer);
    wake_contact(&mut node, key, helper);
    b06_hold(&mut node, shelf, 1);
    let start = node
        .schedule_pulls(key, PullScope::Wake(shelf), &mut entropy)
        .unwrap();
    let first = fixture_directory_query(&start, shelf, helper).metadata;
    let next = answer(&mut node, &mut entropy, first, b03_nodes(unreachable));
    let direct = fixture_directory_query(&next, shelf, unreachable).metadata;
    let carried = b03_complete(
        &mut node,
        &mut entropy,
        direct,
        NetworkOutcome::DirectUnreachable,
    );
    assert!(wake_requests(&carried).any(|(send, verb)| {
        send.metadata.recipient == helper
            && send.metadata.request == direct.request
            && matches!(verb, Verb::Forward { to, message, .. }
                if to == unreachable.pointer && *message == Verb::FindNode { target: shelf.key() })
    }));
    let next = answer(
        &mut node,
        &mut entropy,
        NetworkMetadata {
            path: NetworkPath::Carried { carrier: helper },
            ..direct
        },
        b03_nodes(holder),
    );
    let contact = fixture_directory_query(&next, shelf, holder).metadata;
    answer(&mut node, &mut entropy, contact, Response::Nodes(vec![]));
    assert!(node.take_observations().iter().any(|observation| {
        matches!(observation, PolicyObservation::DirectorySettled { members, .. }
            if members.contains(&holder.id))
    }));
}

fn a2_reader_after_carried_discovery() -> (Node, Sequence, NetworkMetadata, Verb, Peer) {
    let (mut node, mut entropy, key) = wake_node(40);
    node.enable_observations();
    let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
    let [helper, target] = [10, 11].map(holder_peer);
    wake_contact(&mut node, key, helper);
    b06_hold(&mut node, shelf, 1);
    let start = node
        .schedule_pulls(key, PullScope::Wake(shelf), &mut entropy)
        .unwrap();
    let first = fixture_directory_query(&start, shelf, helper).metadata;
    let next = answer(&mut node, &mut entropy, first, b03_nodes(target));
    let direct = fixture_directory_query(&next, shelf, target).metadata;
    let carried = b03_expect_forward(
        &mut node,
        &mut entropy,
        direct,
        helper,
        Verb::FindNode {
            target: shelf.key(),
        },
    );
    let next = answer(&mut node, &mut entropy, carried, Response::Nodes(vec![]));
    let (ask, verb) = wake_requests(&next)
        .find(|(send, verb)| {
            send.metadata.recipient == target && matches!(verb, Verb::Index { .. })
        })
        .expect("directory answerer receives a direct INDEX");
    (node, entropy, ask.metadata, verb, helper)
}

#[test]
fn a2_reader_carries_index_through_its_directory_answerer_route() {
    let (mut node, mut entropy, ask, verb, helper) = a2_reader_after_carried_discovery();
    let effects = b03_complete(
        &mut node,
        &mut entropy,
        ask,
        NetworkOutcome::DirectUnreachable,
    );
    assert!(
        wake_requests(&effects).any(|(send, forwarded)| {
            send.metadata.request == ask.request
                && send.metadata.recipient == helper
                && matches!(forwarded, Verb::Forward { to, message, .. }
                if to == ask.recipient.pointer && *message == verb)
        }),
        "reader INDEX must carry through the directory answerer's helper"
    );
    answer(
        &mut node,
        &mut entropy,
        NetworkMetadata {
            path: NetworkPath::Carried { carrier: helper },
            ..ask
        },
        Response::Listing {
            entries: vec![],
            holder: None,
        },
    );
    assert!(node.take_observations().iter().any(|observation| {
        matches!(observation, PolicyObservation::IndexAccepted { token, .. } if *token == ask.request)
    }));
}

#[test]
fn a2_only_direct_success_makes_the_directory_answerer_first_hand() {
    let (mut node, mut entropy, ask, _, helper) = a2_reader_after_carried_discovery();
    let contact = |node: &Node| {
        node.rings[&ask.request.context.ring]
            .ring
            .book()
            .contacts()
            .into_iter()
            .find(|contact| contact.peer == ask.recipient)
            .expect("filed answerer")
    };
    assert_eq!(
        contact(&node).namer,
        Some(helper),
        "a carried answer retains its helper"
    );
    assert!(!contact(&node).first_hand);
    answer(
        &mut node,
        &mut entropy,
        ask,
        Response::Listing {
            entries: vec![],
            holder: None,
        },
    );
    assert!(contact(&node).first_hand);
    assert_eq!(contact(&node).namer, None);
}

fn chain(reader: bool, registration: bool) -> (Vec<Vec<Peer>>, Vec<NodeId>, Vec<NodeId>) {
    let (mut node, mut entropy, key) = wake_node(40);
    node.enable_observations();
    let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
    let peers = [10, 11, 12].map(holder_peer);
    wake_contact(&mut node, key, peers[0]);
    let mut effects = Vec::new();
    if reader {
        b06_hold(&mut node, shelf, 1);
        effects.extend(
            node.schedule_pulls(key, PullScope::Wake(shelf), &mut entropy)
                .unwrap(),
        );
    }
    if registration {
        node.registration_discovery(key, (shelf, 4));
        effects.extend(node.advance_registrations(key, &mut entropy).unwrap());
    }
    let mut rounds = Vec::new();
    for (i, peer) in peers.into_iter().enumerate() {
        let requests = queries(&effects, shelf.key());
        assert!(!requests.is_empty());
        assert!(requests.iter().all(|request| request.recipient == peer));
        rounds.push(requests.iter().map(|request| request.recipient).collect());
        effects.clear();
        for request in requests {
            let response = peers
                .get(i + 1)
                .copied()
                .map_or_else(|| Response::Nodes(vec![]), b03_nodes);
            effects.extend(answer(&mut node, &mut entropy, request, response));
        }
    }
    assert!(queries(&effects, shelf.key()).is_empty());
    let mut reader_members: Vec<_> = node
        .take_observations()
        .into_iter()
        .filter_map(|observation| match observation {
            PolicyObservation::DirectorySettled { members, .. } => Some(members),
            _ => None,
        })
        .flatten()
        .collect();
    reader_members.sort_unstable();
    let selected = node
        .registrations
        .jobs()
        .into_iter()
        .map(|job| job.member.id)
        .collect();
    (rounds, reader_members, selected)
}

#[test]
fn b26_shares_each_round_without_sharing_consumer_membership() {
    let (reader_queries, reader_only, _) = chain(true, false);
    let (writer_queries, _, writer_only) = chain(false, true);
    let (shared_queries, reader, writer) = chain(true, true);
    assert_eq!(reader_queries, writer_queries);
    assert_eq!(reader, reader_only);
    assert_eq!(writer, writer_only);
    assert_eq!(reader.len(), 4);
    assert_eq!(writer.len(), 1);
    assert_eq!(
        shared_queries.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![1; reader_queries.len()],
        "concurrent walks must share each destination's FIND_NODE"
    );
}

#[test]
fn b26_wake_attaches_to_b04_fixtures_existing_exact_query() {
    let (mut writer, mut writer_entropy, key) = wake_node(10);
    let (mut reader, mut reader_entropy, _) = wake_node(40);
    let writer_peer = writer.peer_for(key).unwrap();
    let reader_peer = reader.peer_for(key).unwrap();
    let placement = (0..20)
        .map(|_| make_heartbeat(0, 5, &mut writer_entropy).unwrap())
        .find(|boxed| boxed.placement().key()[0] & 0x10 != 0)
        .unwrap()
        .placement();
    let shelf = Shelf::cut(3, placement.key()).unwrap();
    reader
        .tenants
        .insert(shelf, Tenant::new(shelf, Node::ttl(), usize::MAX));
    follow_fixture_shelf(&mut reader, key, shelf, writer_peer, &mut reader_entropy);
    let exact = reader
        .attempts
        .values()
        .filter(|attempt| {
            attempt.metadata.request.context == reader.context_for(key).unwrap()
                && attempt.metadata.recipient == writer_peer
                && attempt.verb
                    == (Verb::FindNode {
                        target: shelf.key(),
                    })
        })
        .count();
    assert!(exact > 0, "B04 must already own the exact discovery query");
    let wake = b06_send_wake(&mut writer, key, reader_peer, shelf, 1);
    let effects = wake_deliver(&mut reader, &mut reader_entropy, &wake);
    assert_eq!(
        queries(&effects, shelf.key()).len(),
        0,
        "WAKE must attach to B04's exact outstanding registration query ({exact} existing)"
    );
}

#[test]
fn b26_registration_exclusion_does_not_remove_reader_or_share_extra_query() {
    let (mut node, mut entropy, key) = wake_node(40);
    node.enable_observations();
    let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
    let ladder = (shelf, 4);
    let [excluded, common, extra] = [10, 11, 12].map(|id| Peer {
        id: [id; 32],
        pointer: ([192, 0, id, 1], 1700).into(),
    });
    wake_contact(&mut node, key, excluded);
    wake_contact(&mut node, key, common);
    b06_hold(&mut node, shelf, 1);
    b06_registration_retry(&mut node, key, shelf, excluded);
    let register = node
        .send_registration_jobs(key, None, &mut entropy)
        .unwrap();
    let register = only_send(&register).metadata;
    let reader = node
        .schedule_pulls(key, PullScope::Wake(shelf), &mut entropy)
        .unwrap();
    node.registration_discovery(key, ladder);
    let writer = node.advance_registrations(key, &mut entropy).unwrap();
    // Extra is visible only to the corrective discovery. An excluded, shared
    // in-flight destination must continue to serve the original reader.
    node.registration_lookups
        .get_mut(&(key, ladder))
        .unwrap()
        .walk
        .lookup
        .add_candidates(&[extra]);
    let correction = b03_complete(&mut node, &mut entropy, register, NetworkOutcome::GaveUp);
    let corrective_requests = queries(&correction, shelf.key());
    assert_eq!(corrective_requests.len(), 1);
    assert_eq!(corrective_requests[0].recipient, extra);
    answer(
        &mut node,
        &mut entropy,
        corrective_requests[0],
        b03_nodes(excluded),
    );
    let reader_requests = queries(&reader, shelf.key());
    let writer_requests = queries(&writer, shelf.key());
    for &request in reader_requests.iter().chain(&writer_requests) {
        answer(&mut node, &mut entropy, request, Response::Nodes(vec![]));
    }
    let members = node
        .take_observations()
        .into_iter()
        .find_map(|obs| match obs {
            PolicyObservation::DirectorySettled { members, .. } => Some(members),
            _ => None,
        })
        .unwrap();
    assert!(members.contains(&excluded.id) && members.contains(&common.id));
    assert!(!members.contains(&extra.id));
    let selected: HashSet<_> = node
        .registrations
        .jobs()
        .iter()
        .map(|job| job.member)
        .collect();
    assert_eq!(
        selected,
        HashSet::from([node.peer_for(key).unwrap(), common, extra])
    );
    assert_eq!(
        reader_requests.len() + writer_requests.len(),
        2,
        "only the excluded and common queries are shared before correction"
    );
}

#[test]
fn b26_exact_failure_fans_out_once_to_both_walks() {
    for completion in [false, true] {
        let (mut node, mut entropy, key) = wake_node(40);
        node.enable_observations();
        let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
        let peer = holder_peer(10);
        wake_contact(&mut node, key, peer);
        b06_hold(&mut node, shelf, 1);
        let reader = node
            .schedule_pulls(key, PullScope::Wake(shelf), &mut entropy)
            .unwrap();
        let request = queries(&reader, shelf.key())[0];
        let ladder = (shelf, 4);
        node.registration_discovery(key, ladder);
        node.advance_registrations(key, &mut entropy).unwrap();
        let stale = NetworkMetadata {
            recipient: holder_peer(11),
            ..request
        };
        let fail = |node: &mut Node, entropy: &mut Sequence, request| {
            if completion {
                b03_complete(node, entropy, request, NetworkOutcome::GaveUp)
            } else {
                answer(node, entropy, request, Response::Refused { closer: vec![] })
            }
        };
        assert!(fail(&mut node, &mut entropy, stale).is_empty());
        assert!(node.registration_lookups.contains_key(&(key, ladder)));
        assert!(!node.pulls.values().next().unwrap().walk.lookup.settled());
        fail(&mut node, &mut entropy, request);
        // Semantic non-NODES for reader-only discovery files failure without
        // immediately driving the next reader pass.
        node.advance_pulls(&mut entropy).unwrap();
        let own = node.peer_for(key).unwrap();
        assert!(node.take_observations().into_iter().any(|obs| matches!(obs,
            PolicyObservation::DirectorySettled { members, .. } if members == [own.id])));
        assert!(
            !node.registration_lookups.contains_key(&(key, ladder)),
            "one exact failure must reach the attached registration walk"
        );
        let jobs = node.registrations.jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].member, own);
        assert!(fail(&mut node, &mut entropy, request).is_empty());
    }
}

#[test]
fn b26_cadence_attaches_to_live_discovery_for_replacement_pointer() {
    let carrier = holder_peer(2);
    let (mut node, mut entropy, pull, shelf, index, _) = index_with_namer(carrier);
    b03_complete(
        &mut node,
        &mut entropy,
        index,
        NetworkOutcome::DirectUnreachable,
    );
    let carried = NetworkMetadata {
        path: NetworkPath::Carried { carrier },
        ..index
    };
    b03_complete(
        &mut node,
        &mut entropy,
        carried,
        NetworkOutcome::DirectUnreachable,
    );
    assert!(!node.pulls.contains_key(&pull));
    let mut replacement = index.recipient;
    replacement.pointer.set_port(9001);
    let key = index.request.context.ring;
    follow_fixture_shelf(&mut node, key, shelf, replacement, &mut entropy);
    let existing = node
        .attempts
        .values()
        .filter(|attempt| {
            attempt.metadata.request.context == index.request.context
                && attempt.metadata.recipient == replacement
                && attempt.verb
                    == (Verb::FindNode {
                        target: shelf.key(),
                    })
        })
        .count();
    assert!(
        existing > 0,
        "the cadence control's fixture has an exact outstanding FIND_NODE"
    );
    let Effect::ArmDeadline(cadence) = node.arm_pull_cadence(Duration::ZERO).unwrap() else {
        panic!("expected pull cadence");
    };
    let effects = node
        .step(
            Input::Deadline(cadence.token),
            node.last_clock,
            &mut entropy,
        )
        .unwrap();
    let duplicates = queries(&effects, shelf.key())
        .into_iter()
        .filter(|request| {
            request.recipient == replacement && request.request.context == index.request.context
        })
        .count();
    assert_eq!(
        duplicates, 0,
        "cadence must attach to the exact current registration discovery ({existing} existing)"
    );
}

#[test]
fn b26_each_carried_fallback_keeps_its_namer_and_exact_observation() {
    let (mut node, mut entropy, key) = wake_node(40);
    let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
    let [peer, first, second] = [10, 11, 12].map(holder_peer);
    wake_contact(&mut node, key, peer);
    for (depth, carrier) in [(4, first), (5, second)] {
        node.registration_discovery(key, (shelf, depth))
            .walk
            .learn(&[peer], carrier);
    }
    let start = node.advance_registrations(key, &mut entropy).unwrap();
    let direct = only_send(&start).metadata;
    let sent = b03_complete(
        &mut node,
        &mut entropy,
        direct,
        NetworkOutcome::DirectUnreachable,
    );
    let forward = only_send(&sent);
    assert_eq!(forward.metadata.recipient, first);
    assert_eq!(forward.metadata.request, direct.request);

    // This plain reader joined after the direct failure. It must not borrow
    // either writer's carrier and needs a fresh direct query after both.
    b06_hold(&mut node, shelf, 1);
    assert!(
        node.schedule_pulls(key, PullScope::Wake(shelf), &mut entropy)
            .unwrap()
            .is_empty()
    );
    let path = |carrier| NetworkMetadata {
        path: NetworkPath::Carried { carrier },
        ..direct
    };
    assert!(
        answer(
            &mut node,
            &mut entropy,
            path(second),
            Response::Nodes(vec![])
        )
        .is_empty()
    );
    let next = answer(
        &mut node,
        &mut entropy,
        path(first),
        Response::Nodes(vec![]),
    );
    let forwarded = wake_requests(&next)
        .find(|(_, verb)| matches!(verb, Verb::Forward { .. }))
        .unwrap()
        .0;
    assert_eq!(forwarded.metadata.recipient, second);
    assert_eq!(forwarded.metadata.request, direct.request);
    assert!(!node.registration_lookups.contains_key(&(key, (shelf, 4))));
    assert!(node.registration_lookups.contains_key(&(key, (shelf, 5))));
    assert!(b03_complete(&mut node, &mut entropy, path(first), NetworkOutcome::GaveUp).is_empty());
    let next = answer(
        &mut node,
        &mut entropy,
        path(second),
        Response::Nodes(vec![]),
    );
    let fresh = fixture_directory_query(&next, shelf, peer).metadata;
    assert_ne!(fresh.request, direct.request);
    assert!(!node.registration_lookups.contains_key(&(key, (shelf, 5))));
    node.retire_pull_context(fresh.request.context);
    assert!(node.directory_flights.is_empty());
    assert!(answer(&mut node, &mut entropy, fresh, Response::Nodes(vec![])).is_empty());
}

#[test]
fn b26_rejected_carried_send_reports_failure_for_the_exact_directory_attempt() {
    let (mut node, mut entropy, key) = wake_node(40);
    let shelf = Shelf::cut(3, [0xc0; 32]).unwrap();
    let [peer, carrier] = [10, 11].map(holder_peer);
    wake_contact(&mut node, key, peer);
    let ladder = (shelf, 4);
    node.registration_discovery(key, ladder)
        .walk
        .learn(&[peer], carrier);
    let start = node.advance_registrations(key, &mut entropy).unwrap();
    let direct = only_send(&start).metadata;
    let forwarded = b03_complete(
        &mut node,
        &mut entropy,
        direct,
        NetworkOutcome::DirectUnreachable,
    );
    let send = only_send(&forwarded).metadata;
    assert_eq!(send.recipient, carrier);
    let completion = node.unsent_request_completion(send).unwrap();
    assert_eq!(completion.outcome, NetworkOutcome::GaveUp);
    assert_eq!(
        completion.metadata,
        NetworkMetadata {
            path: NetworkPath::Carried { carrier },
            ..direct
        }
    );
    b03_complete(
        &mut node,
        &mut entropy,
        completion.metadata,
        completion.outcome,
    );
    assert!(!node.attempts.contains_key(&direct.request));
    assert!(!node.registration_lookups.contains_key(&(key, ladder)));
    assert!(node.directory_flights.is_empty());
}
