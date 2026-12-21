fn ingress(
    relay: &mut Node,
    entropy: &mut Sequence,
    ring: RingKey,
    requester: Peer,
    serial: u8,
    verb: Verb,
) -> Effects {
    let bytes = verb.encode().unwrap();
    let size = bytes.len();
    relay
        .step(
            Input::Network(NetworkEnvelope {
                metadata: NetworkMetadata {
                    request: RequestToken {
                        context: relay.context_for(ring).unwrap(),
                        id: RequestId([serial; 32]),
                    },
                    origin: requester,
                    recipient: relay.peer_for(ring).unwrap(),
                    path: NetworkPath::Direct,
                    origin_validation: OriginValidation::ReturnRoutable,
                    reverse_path: Some(ReversePathToken([serial; 32])),
                },
                body: BoundedBytes::new(bytes, ByteLimit(size)).unwrap(),
            }),
            relay.last_clock,
            entropy,
        )
        .unwrap()
}

fn select(
    relay: &mut Node,
    entropy: &mut Sequence,
    ring: RingKey,
    requester: Peer,
    session: Option<[u8; 16]>,
) {
    relay
        .step(
            validated_session_input(relay.context_for(ring).unwrap(), requester, session).unwrap(),
            relay.last_clock,
            entropy,
        )
        .unwrap();
}

#[test]
fn relay_fallback_uses_only_the_remaining_helper_count() {
    for hops_left in [1, 2] {
        let (mut relay, mut entropy, ring) = wake_node(2);
        let context = relay.context_for(ring).unwrap();
        let [requester, target, namer] = [90, 33, 44].map(holder_peer);
        relay.observe_book_contact(context, Contact {
            peer: target,
            namer: Some(namer),
            first_hand: false,
        }, false);
        select(&mut relay, &mut entropy, ring, requester, Some([9; 16]));
        ingress(&mut relay, &mut entropy, ring, requester, 1, Verb::FindNode { target: target.id });
        let message = Verb::Get {
            shelf: Shelf::cut(4, [0; 32]).unwrap().placement(),
            recognition: Recognition::Fingerprint([0; 16]),
        };
        let sent = ingress(&mut relay, &mut entropy, ring, requester, 2, Verb::Forward {
            to: target.pointer,
            hops_left,
            message: Box::new(message.clone()),
        });
        let direct = only_send(&sent).metadata;
        assert_eq!(direct.recipient, target);
        let effects = b03_complete(&mut relay, &mut entropy, direct, NetworkOutcome::DirectUnreachable);
        let result = only_send(&effects);
        if hops_left == 1 {
            assert_eq!(result.metadata.recipient, requester);
            assert_eq!(Response::decode(result.body.as_slice()).unwrap(), Response::Refused { closer: vec![] });
        } else {
            assert_eq!(result.metadata.recipient, namer);
            assert_eq!(airgraph_wire::decode_verb(result.body.as_slice()).unwrap(), Verb::Forward {
                to: target.pointer,
                hops_left: 1,
                message: Box::new(message),
            });
        }
    }
}

#[test]
fn p2_helper_scope_b16_busy_probes_the_incumbent_and_settles_only_a_queued_reply() {
    let (mut relay, mut entropy, ring) = wake_node(2);
    let context = relay.context_for(ring).unwrap();
    let own = relay.peer_for(ring).unwrap();
    let requester = holder_peer(90);
    let incumbent = holder_peer(33);
    let fresh = holder_peer(44);
    let session = RequesterSession {
        requester,
        session: [9; 16],
    };
    relay.rings.get_mut(&ring).unwrap().helper = Helper::new(
        context,
        own,
        2,
        Duration::from_secs(v0::HELPER_ABSOLUTE_SECS),
        None,
    );
    relay.defer_scope_settlement();
    wake_contact(&mut relay, ring, incumbent);
    select(
        &mut relay,
        &mut entropy,
        ring,
        requester,
        Some(session.session),
    );
    let find = Verb::FindNode {
        target: incumbent.id,
    };
    let root = ingress(&mut relay, &mut entropy, ring, requester, 1, find.clone());
    assert!(
        matches!(Response::decode(only_send(&root).body.as_slice()).unwrap(), Response::Nodes(nodes) if nodes.len() == 2 && nodes.iter().any(|peer| peer.id == incumbent.id))
    );
    relay.settle_named_scope(only_send(&root).metadata, false);
    assert!(relay.rings[&ring].helper.scope_owner(session).is_none());
    let root = ingress(&mut relay, &mut entropy, ring, requester, 2, find.clone());
    relay.settle_named_scope(only_send(&root).metadata, true);
    wake_contact(&mut relay, ring, fresh);
    let expect_probe = |effects: Effects| {
        let mut probe = None;
        let mut refused = false;
        for effect in effects {
            if let Effect::Send(send) = effect {
                if send.metadata.recipient == requester {
                    refused = Response::decode(send.body.as_slice()).unwrap()
                        == (Response::Refused { closer: vec![] });
                } else if matches!(
                    airgraph_wire::decode_verb(send.body.as_slice()),
                    Ok(Verb::Ping)
                ) {
                    assert_eq!(send.metadata.recipient, incumbent);
                    probe = Some(send.metadata);
                }
            }
        }
        assert!(refused);
        probe.expect("exact incumbent probe")
    };
    let probe = expect_probe(ingress(
        &mut relay,
        &mut entropy,
        ring,
        requester,
        3,
        find.clone(),
    ));
    assert!(receive_answer(&mut relay, probe, Response::Pong, &mut entropy).is_empty());
    let probe = expect_probe(ingress(&mut relay, &mut entropy, ring, requester, 4, find));
    step_completion(
        &mut relay,
        &mut entropy,
        NetworkCompletion {
            metadata: probe,
            outcome: NetworkOutcome::DirectUnreachable,
        },
    );
    let result = ingress(
        &mut relay,
        &mut entropy,
        ring,
        requester,
        5,
        Verb::FindNode { target: fresh.id },
    );
    assert!(
        matches!(Response::decode(only_send(&result).body.as_slice()).unwrap(), Response::Nodes(nodes) if nodes.iter().any(|peer| peer.id == fresh.id) && nodes.iter().all(|peer| peer.id != incumbent.id))
    );
}

#[test]
fn p2_helper_scope_b18_retirement_drops_only_the_owned_attempt() {
    let (mut relay, mut entropy, ring) = wake_node(2);
    let context = relay.context_for(ring).unwrap();
    let target = holder_peer(33);
    let retiring = holder_peer(90);
    let retained = holder_peer(91);
    wake_contact(&mut relay, ring, target);
    for (requester, serial) in [(retiring, 10), (retained, 20)] {
        select(
            &mut relay,
            &mut entropy,
            ring,
            requester,
            Some([serial; 16]),
        );
        let named = ingress(
            &mut relay,
            &mut entropy,
            ring,
            requester,
            serial,
            Verb::FindNode { target: target.id },
        );
        assert!(
            matches!(Response::decode(only_send(&named).body.as_slice()).unwrap(), Response::Nodes(nodes) if nodes.iter().any(|node| node.id == target.id))
        );
        let carried = ingress(
            &mut relay,
            &mut entropy,
            ring,
            requester,
            serial + 1,
            Verb::Forward {
                to: target.pointer,
                hops_left: v0::MAX_HELPERS,
                message: Box::new(Verb::Ping),
            },
        );
        assert_eq!(only_send(&carried).metadata.recipient, target);
    }
    let original = RequestToken {
        context,
        id: RequestId([11; 32]),
    };
    let unrelated = RequestToken {
        context,
        id: RequestId([21; 32]),
    };
    assert!(relay.attempts.contains_key(&original) && relay.attempts.contains_key(&unrelated));
    select(&mut relay, &mut entropy, ring, retiring, None);
    assert!(relay.attempts.contains_key(&unrelated));
    assert!(
        !relay.attempts.contains_key(&original),
        "the retired live scope still owns a relay attempt"
    );
}

#[test]
fn p2_helper_scope_two_helpers_record_names_for_their_validated_upstreams() {
    let (mut first, mut entropy_a, ring) = wake_node(15);
    let (mut second, mut entropy_b, _) = wake_node(16);
    let context = second.context_for(ring).unwrap();
    let a = first.peer_for(ring).unwrap();
    let b = second.peer_for(ring).unwrap();
    let requester = holder_peer(90);
    let target = holder_peer(33);
    let named = holder_peer(44);
    let in_a = [9; 16];
    let in_b = [11; 16];
    // The first helper learned the final pair from the second helper's
    // ordinary search result. The second helper already has the named pair.
    first.observe_book_contact(
        first.context_for(ring).unwrap(),
        Contact {
            peer: target,
            namer: Some(b),
            first_hand: false,
        },
        false,
    );
    wake_contact(&mut second, ring, target);
    select(&mut first, &mut entropy_a, ring, requester, Some(in_a));
    select(&mut second, &mut entropy_b, ring, a, Some(in_b));
    for (relay, entropy, owner) in [
        (&mut first, &mut entropy_a, requester),
        (&mut second, &mut entropy_b, a),
    ] {
        let root = ingress(
            relay,
            entropy,
            ring,
            owner,
            10,
            Verb::FindNode { target: target.id },
        );
        assert!(
            matches!(Response::decode(only_send(&root).body.as_slice()).unwrap(), Response::Nodes(nodes) if nodes.iter().any(|peer| peer.id == target.id))
        );
    }
    let outer = |hops_left| Verb::Forward {
        to: target.pointer,
        hops_left,
        message: Box::new(Verb::FindNode { target: named.id }),
    };
    let direct = ingress(
        &mut first,
        &mut entropy_a,
        ring,
        requester,
        11,
        outer(v0::MAX_HELPERS),
    );
    let tried = only_send(&direct).metadata;
    let fallback = step_completion(
        &mut first,
        &mut entropy_a,
        NetworkCompletion {
            metadata: tried,
            outcome: NetworkOutcome::DirectUnreachable,
        },
    );
    let carried = only_send(&fallback);
    assert_eq!(carried.metadata.recipient, b);
    assert_eq!(
        airgraph_wire::decode_verb(carried.body.as_slice()).unwrap(),
        outer(v0::MAX_HELPERS - 1)
    );
    let staged = second
        .step_with_forward_round(
            Input::Network(NetworkEnvelope {
                metadata: NetworkMetadata {
                    request: RequestToken {
                        context,
                        ..carried.metadata.request
                    },
                    origin_validation: OriginValidation::ReturnRoutable,
                    ..carried.metadata
                },
                body: BoundedBytes::new(
                    carried.body.as_slice().to_vec(),
                    ByteLimit(carried.body.len()),
                )
                .unwrap(),
            }),
            Some(ForwardRound {
                number: 1,
                session: in_b,
            }),
            second.last_clock,
            &mut entropy_b,
            &mut |_| None,
        )
        .unwrap();
    assert_eq!(only_send(&staged).metadata.recipient, target);
    let nodes = Response::Nodes(vec![NodeInfo {
        id: named.id,
        pointer: named.pointer,
    }]);
    let returned = receive_answer(
        &mut second,
        only_send(&staged).metadata,
        nodes.clone(),
        &mut entropy_b,
    );
    assert_eq!(
        Response::decode(only_send(&returned).body.as_slice()).unwrap(),
        nodes
    );
    let returned = receive_answer(&mut first, tried, nodes.clone(), &mut entropy_a);
    assert_eq!(
        Response::decode(only_send(&returned).body.as_slice()).unwrap(),
        nodes
    );
    let can_route = |relay: &mut Node, peer, session| {
        relay
            .rings
            .get_mut(&ring)
            .unwrap()
            .helper
            .admit_forward(
                RequesterSession {
                    requester: peer,
                    session,
                },
                OriginValidation::ReturnRoutable,
                named.pointer,
                1,
                true,
                relay.last_clock.wall,
            )
            .is_ok()
    };
    assert!(can_route(&mut first, requester, in_a));
    assert!(can_route(&mut second, a, in_b));
    assert!(!can_route(&mut second, requester, in_b));
    assert!(!can_route(&mut first, a, in_a));
}
