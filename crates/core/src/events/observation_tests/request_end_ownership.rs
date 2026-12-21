use super::*;

pub(super) fn assert_closed(node: &mut Node, entropy: &mut Sequence) {
    assert_eq!(node.network_ownership_for_test(), Default::default());
    let clock = ClockSample {
        monotonic: MonotonicTime(
            node.last_clock.monotonic.0 + Duration::from_secs(v0::SESSION_LIFETIME_SECS + 1),
        ),
        ..node.last_clock
    };
    node.step(Input::ClockAdvanced, clock, entropy).unwrap();
    assert_eq!(node.network_ownership_for_test(), Default::default());
}

fn assert_unusable_reader_replies(kind: &str) {
    let carrier = holder_peer(8);
    let (mut node, mut entropy, pull, shelf, index, _) = index_with_namer(carrier);
    node.enable_request_observations();
    let (attempt, wrong) = if kind == "GET" {
        let (_, effects) = split_index_indicator(receive_answer(
            &mut node,
            index,
            Response::Listing {
                entries: vec![],
                holder: Some(index.recipient.id),
            },
            &mut entropy,
        ));
        let attempt = wake_requests(&effects)
            .find(|(_, verb)| matches!(verb, Verb::Get { .. }))
            .expect("the listing opens a GET")
            .0
            .metadata;
        for (lookup, _) in
            wake_requests(&effects).filter(|(_, verb)| matches!(verb, Verb::FindNode { .. }))
        {
            // The listing also files the respondent as a new contact for
            // the shelf walk. Finish that distinct directory query.
            receive_answer(
                &mut node,
                lookup.metadata,
                Response::Nodes(vec![]),
                &mut entropy,
            );
        }
        assert_ne!(shelf.depth(), 0);
        (
            attempt,
            Response::Data(Verb::Data {
                shelf: Shelf::cut(0, [0; 32]).unwrap().placement(),
                snapshot: [0; 16],
                boxes: vec![],
            }),
        )
    } else {
        (index, Response::Pong)
    };
    let open = node.network_ownership_for_test();
    assert_eq!(open.attempts, [(kind, 1)].into());
    assert_eq!(open.foreground_asks, 1);

    let mut unknown = attempt;
    unknown.request.id = RequestId([0xee; 32]);
    let wrong_path = NetworkMetadata {
        path: NetworkPath::Carried { carrier },
        ..attempt
    };
    let wrong_peer = NetworkMetadata {
        recipient: holder_peer(42),
        ..attempt
    };
    for ignored in [unknown, wrong_path, wrong_peer] {
        assert!(receive_answer(&mut node, ignored, wrong.clone(), &mut entropy).is_empty());
        assert_eq!(node.network_ownership_for_test(), open);
    }

    receive_answer(&mut node, attempt, wrong, &mut entropy);
    assert!(!node.pulls.contains_key(&pull));
    assert!(node.take_observations().iter().any(|seen| matches!(
        seen,
        PolicyObservation::AskPath(fact) if fact.decision == AskDecision::Failed(attempt.request)
    )));
    assert_closed(&mut node, &mut entropy);
}

#[test]
fn unusable_get_reply_releases_the_foreground_ask() {
    assert_unusable_reader_replies("GET");
}

#[test]
fn unreachable_get_with_no_namer_resolves_then_ends_as_a_nonanswer() {
    let (mut node, mut entropy, _, _, index, _) = index_with_namer(holder_peer(8));
    let (_, effects) = split_index_indicator(receive_answer(
        &mut node,
        index,
        Response::Listing {
            entries: vec![],
            holder: Some(index.recipient.id),
        },
        &mut entropy,
    ));
    let get = wake_requests(&effects)
        .find(|(_, verb)| matches!(verb, Verb::Get { .. }))
        .unwrap()
        .0
        .metadata;
    for (lookup, _) in
        wake_requests(&effects).filter(|(_, verb)| matches!(verb, Verb::FindNode { .. }))
    {
        receive_answer(
            &mut node,
            lookup.metadata,
            Response::Nodes(vec![]),
            &mut entropy,
        );
    }
    let seed = holder_peer(7);
    wake_contact(&mut node, get.request.context.ring, seed);
    let recovery = b03_complete(
        &mut node,
        &mut entropy,
        get,
        NetworkOutcome::DirectUnreachable,
    );
    let lookup = wake_requests(&recovery)
        .find(|(send, verb)| {
            send.metadata.recipient == seed
                && *verb
                    == Verb::FindNode {
                        target: get.recipient.id,
                    }
        })
        .expect("the failed pointer was dropped and point resolution began")
        .0
        .metadata;
    assert!(wake_requests(&recovery).all(|(_, verb)| !matches!(verb, Verb::Forward { .. })));
    assert!(node.attempts[&get.request].resolving);
    receive_answer(&mut node, lookup, Response::Nodes(vec![]), &mut entropy);
    assert!(!node.attempts.contains_key(&get.request));
    assert!(node.asks.ask(get.request).is_none());
}

#[test]
fn unusable_index_reply_releases_the_foreground_ask() {
    assert_unusable_reader_replies("INDEX");
}

#[test]
fn unusable_directory_replies_cannot_start_the_next_carrier() {
    let (mut node, mut entropy, key) = wake_node(1);
    let [peer, carrier, other] = [9, 8, 7].map(holder_peer);
    wake_contact(&mut node, key, peer);
    let shelf = Shelf::cut(4, [0; 32]).unwrap();
    for (depth, namer) in [(4, carrier), (5, other)] {
        node.registration_discovery(key, (shelf, depth))
            .walk
            .learn(&[peer], namer);
    }
    let effects = node.advance_registrations(key, &mut entropy).unwrap();
    let sent = fixture_directory_query(&effects, shelf, peer).metadata;
    assert_eq!(node.network_ownership_for_test().directory_flights, 1);
    let effects = b03_complete(
        &mut node,
        &mut entropy,
        sent,
        NetworkOutcome::DirectUnreachable,
    );
    assert_eq!(only_send(&effects).metadata.recipient, carrier);
    let stale = NetworkMetadata {
        path: NetworkPath::Carried { carrier: other },
        ..sent
    };
    assert!(receive_answer(&mut node, stale, Response::Nodes(vec![]), &mut entropy).is_empty());
    assert_eq!(node.network_ownership_for_test().directory_flights, 1);
    let effects = receive_answer(
        &mut node,
        NetworkMetadata {
            path: NetworkPath::Carried { carrier },
            ..sent
        },
        Response::Pong,
        &mut entropy,
    );
    assert!(wake_requests(&effects).all(|(send, _)| send.metadata.request != sent.request));
    assert!(node.registration_lookups.is_empty());
    assert_closed(&mut node, &mut entropy);
}

#[test]
fn unusable_current_register_reply_uses_ordinary_registration_failure() {
    let (mut node, mut entropy, key) = wake_node(1);
    let member = holder_peer(9);
    let shelf = Shelf::cut(4, [0; 32]).unwrap();
    let context = node.context_for(key).unwrap();
    node.registrations
        .select_current(context, 0, (shelf, 4), [(member, None)].into_iter());
    let effects = node.advance_registrations(key, &mut entropy).unwrap();
    let deadline = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(deadline)
                if matches!(node.deadlines[&deadline.token], Task::Registrations(_)) =>
            {
                Some(deadline.token)
            }
            _ => None,
        })
        .unwrap();
    let effects = node
        .deadline(deadline, &mut entropy, &mut |_| None)
        .unwrap();
    let sent = only_send(&effects).metadata;
    assert!(node.registrations.has_attempt(sent.request));
    let next = holder_peer(8);
    wake_contact(&mut node, key, next);
    let correction = receive_answer(&mut node, sent, Response::Pong, &mut entropy);
    assert!(!node.registrations.has_attempt(sent.request));
    let lookup = fixture_directory_query(&correction, shelf, next).metadata;
    receive_answer(&mut node, lookup, Response::Nodes(vec![]), &mut entropy);
    assert_closed(&mut node, &mut entropy);
}

#[derive(PartialEq, Eq)]
enum LateIndexReply {
    Resolving,
    Redialed,
    Completed,
}

fn assert_late_index_reply_is_ignored(at: LateIndexReply) {
    let [carrier, seed] = [2, 3].map(holder_peer);
    let (mut node, mut entropy, pull, _, direct, _) = index_with_namer(carrier);
    let token = direct.request;
    let mut alternate = direct.recipient;
    alternate.pointer.set_port(9001);
    wake_contact(&mut node, token.context.ring, seed);
    node.enable_request_observations();

    let sent = b03_complete(
        &mut node,
        &mut entropy,
        direct,
        NetworkOutcome::DirectUnreachable,
    );
    assert_eq!(only_send(&sent).metadata.recipient, carrier);
    let resolution = b03_complete(
        &mut node,
        &mut entropy,
        NetworkMetadata {
            path: NetworkPath::Carried { carrier },
            ..direct
        },
        NetworkOutcome::DirectUnreachable,
    );
    let query = holder_query(&resolution, seed, alternate);
    assert!(node.attempts[&token].resolving);

    let listing = || Response::Listing {
        entries: vec![],
        holder: None,
    };
    let late = |node: &mut Node, entropy: &mut Sequence| {
        let open = node.network_ownership_for_test();
        assert!(receive_answer(node, direct, listing(), entropy).is_empty());
        assert_eq!(node.network_ownership_for_test(), open);
    };
    if at == LateIndexReply::Resolving {
        late(&mut node, &mut entropy);
        assert!(node.attempts[&token].resolving);
    }
    let resolved = receive_answer(&mut node, query, b03_nodes(alternate), &mut entropy);
    let retry = only_send(&resolved).metadata;
    assert_eq!(retry.request, token);
    assert_eq!(retry.recipient, alternate);
    assert!(!node.attempts[&token].resolving);
    if at == LateIndexReply::Redialed {
        late(&mut node, &mut entropy);
        assert!(node.asks.owns(pull));
    }
    receive_answer(&mut node, retry, listing(), &mut entropy);
    assert!(node.take_observations().iter().any(|seen| matches!(
        seen,
        PolicyObservation::AskPath(fact) if fact.decision == AskDecision::Answered(token)
    )));
    assert_closed(&mut node, &mut entropy);
    if at == LateIndexReply::Completed {
        late(&mut node, &mut entropy);
    }
}

#[test]
fn late_index_reply_does_not_cancel_point_resolution() {
    assert_late_index_reply_is_ignored(LateIndexReply::Resolving);
}

#[test]
fn late_index_reply_does_not_cancel_the_redialed_ask() {
    assert_late_index_reply_is_ignored(LateIndexReply::Redialed);
}

#[test]
fn late_index_reply_is_ignored_after_the_alternate_answers() {
    assert_late_index_reply_is_ignored(LateIndexReply::Completed);
}

#[test]
fn wake_recovery_ends_without_a_promoted_request_lifetime() {
    for resolution in ["found_then_failed", "not_found", "no_new_path"] {
        let (mut node, mut entropy, key) = wake_node(10);
        let old = holder_peer(9);
        let seed = holder_peer(2);
        let mut replacement = old;
        replacement.pointer.set_port(9001);
        wake_contact(&mut node, key, seed);
        wake_contact(&mut node, key, old);
        let (_, _, start) = b03_merge(&mut node, &mut entropy, key, old);
        let sent = only_send(&start).metadata;
        let effect = b03_complete(
            &mut node,
            &mut entropy,
            sent,
            NetworkOutcome::DirectUnreachable,
        );
        let query = holder_query(&effect, seed, old);
        let next = match resolution {
            "found_then_failed" => {
                let dial = receive_answer(&mut node, query, b03_nodes(replacement), &mut entropy);
                let direct = only_send(&dial).metadata;
                assert_eq!(direct.request, sent.request);
                assert_eq!(direct.recipient, replacement);
                let carried = b03_complete(
                    &mut node,
                    &mut entropy,
                    direct,
                    NetworkOutcome::DirectUnreachable,
                );
                assert_eq!(only_send(&carried).metadata.recipient, seed);
                b03_complete(
                    &mut node,
                    &mut entropy,
                    NetworkMetadata {
                        path: NetworkPath::Carried { carrier: seed },
                        ..direct
                    },
                    NetworkOutcome::DirectUnreachable,
                )
            }
            "not_found" => b03_complete(
                &mut node,
                &mut entropy,
                query,
                NetworkOutcome::DirectUnreachable,
            ),
            "no_new_path" => {
                receive_answer(&mut node, query, Response::Nodes(vec![]), &mut entropy)
            }
            _ => unreachable!(),
        };
        assert!(wake_requests(&next).next().is_none(), "{resolution}");
        assert!(node.contact_resolutions.is_empty(), "{resolution}");
        assert_closed(&mut node, &mut entropy);
    }
}
