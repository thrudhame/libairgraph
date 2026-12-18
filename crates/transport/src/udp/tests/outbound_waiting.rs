use super::*;
use airgraph_wire::recognition::{Bloom, Recognition};

fn send(metadata: NetworkMetadata, verb: Verb) -> NetworkEnvelope {
    let bytes = verb.encode().unwrap();
    let limit = ByteLimit(bytes.len());
    NetworkEnvelope {
        metadata,
        body: BoundedBytes::new(bytes, limit).unwrap(),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn outbound_waiting_uses_the_existing_route_when_all_sessions_are_occupied() {
    let (mut mover, incoming, session) = transfer_pair();
    let local = |serial, recipient| {
        send(
            NetworkMetadata {
                request: RequestToken {
                    id: RequestId([serial; 32]),
                    ..incoming.request
                },
                origin: incoming.recipient,
                recipient,
                reverse_path: None,
                ..incoming
            },
            Verb::Ping,
        )
    };
    for serial in 10..10 + MAX_SESSION_MESSAGES as u8 {
        mover.queue(local(serial, incoming.origin), NOW).unwrap();
    }
    mover.tick(NOW).unwrap();
    assert_eq!(mover.session_active_sends(session), MAX_SESSION_MESSAGES);
    for index in 0..MAX_SESSIONS - 1 {
        let peer = SocketAddr::from(([127, 0, 0, 2], 30000 + index as u16));
        assert!(mover.try_ensure_handshake(peer, NOW).unwrap());
    }
    assert_eq!(mover.session_slots_occupied(), MAX_SESSIONS);

    mover.enable_observations();
    let unknown = Peer {
        id: [80; 32],
        pointer: "127.0.0.3:31000".parse().unwrap(),
    };
    assert!(matches!(
        mover.queue(local(80, unknown), NOW),
        Err(MoverError::Limit)
    ));
    assert!(
        mover
            .take_observations()
            .iter()
            .any(|fact| { fact.stage == "mover_refused" && fact.reason == "session_slots" })
    );
    mover.queue(local(81, incoming.origin), NOW).unwrap();
    assert_eq!(mover.queued.len(), 1);
    assert_eq!(mover.session_slots_occupied(), MAX_SESSIONS);
    assert!(!mover.handshakes.contains_key(&incoming.origin.pointer));

    let first = MessageKey {
        session,
        reply: false,
        token: [10; 32],
        round: 0,
    };
    mover.remove_outgoing(first).unwrap();
    mover.tick(NOW).unwrap();
    let next = MessageKey {
        token: [81; 32],
        ..first
    };
    assert!(mover.outgoing.contains_key(&next));
    assert!(mover.queued.is_empty());
    assert_eq!(mover.session_active_sends(session), MAX_SESSION_MESSAGES);
}

#[tokio::test(flavor = "current_thread")]
async fn outbound_waiting_retains_a_fresh_find_node_owner_until_first_promotion() {
    let (mut mover, incoming, session) = transfer_pair();
    let ask = NetworkMetadata {
        origin: incoming.recipient,
        recipient: incoming.origin,
        reverse_path: None,
        ..incoming
    };
    assert!(matches!(
        mover
            .queue_effect(
                send(ask, Verb::FindNode { target: [42; 32] }),
                NOW,
                Producer::MoverApi
            )
            .unwrap(),
        QueueAdmission::Queued
    ));
    let promoted_at = NOW + Duration::from_secs(REQUEST_LIFETIME_SECS);
    mover.tick(promoted_at).unwrap();
    let key = MessageKey {
        session,
        reply: false,
        token: ask.request.id.0,
        round: 0,
    };
    assert_eq!(mover.outgoing[&key].born, promoted_at);
    assert!(
        mover.owns_initial_round(ask, key.round),
        "fresh queued work lost its route or round before its first promotion"
    );
    assert_eq!(mover.attempt_owners[&ask.request].last, promoted_at);
    assert!(mover.queued.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn outbound_waiting_preserves_carrier_refusal_and_predecessor_credit() {
    let (mut mover, upstream, session) = transfer_pair();
    let old_ingress = *mover
        .incoming
        .resolve(upstream.reverse_path.unwrap())
        .unwrap()
        .0;
    let target = Peer {
        id: [42; 32],
        pointer: "127.0.0.2:41042".parse().unwrap(),
    };
    let target_session = [42; 16];
    mover.sessions.insert(
        target_session,
        Session::slot_fixture(target_session, target.pointer, NOW),
    );
    mover.peers.insert(target.pointer, target_session);
    let carried = NetworkMetadata {
        recipient: target,
        path: NetworkPath::Carried {
            carrier: upstream.recipient,
        },
        ..upstream
    };
    let shelf = Placement::new([0; 32], 4).unwrap();
    let fingerprint = [8; 16];
    mover.reply_grant = Some(ReplyGrant {
        ingress: old_ingress,
        remaining: Response::EMPTY_REFUSAL_BYTES,
    });
    mover
        .queue(
            send(
                carried,
                Verb::Get {
                    shelf,
                    recognition: Recognition::Fingerprint(fingerprint),
                },
            ),
            NOW,
        )
        .unwrap();
    mover.tick(NOW).unwrap();
    let previous = MessageKey {
        session: target_session,
        ..old_ingress
    };
    mover.finish_acknowledged(
        previous,
        "relay_hop_handed_off",
        NetworkOutcome::RelayHopHandedOff,
        &mut MoverOutput::default(),
    );
    assert_eq!(mover.outgoing_active, 0);
    assert!(mover.relay_refusals.contains(&old_ingress));

    let reverse = ReversePath::direct(
        upstream.request,
        upstream.origin,
        &mover.sessions[&session],
        NOW,
    )
    .unwrap();
    let newer = NetworkMetadata {
        reverse_path: Some(reverse.token()),
        ..upstream
    };
    let next_ingress = MessageKey {
        round: old_ingress.round + 1,
        ..old_ingress
    };
    mover
        .incoming
        .insert(
            next_ingress,
            delivered_request(newer, reverse, next_ingress.round, NOW),
        )
        .unwrap();
    mover.reply_grant = Some(ReplyGrant {
        ingress: next_ingress,
        remaining: Response::EMPTY_REFUSAL_BYTES,
    });
    mover.enable_observations();
    let successor = || {
        send(
            NetworkMetadata {
                reverse_path: newer.reverse_path,
                ..carried
            },
            Verb::Get {
                shelf,
                recognition: Recognition::Bloom {
                    fingerprint,
                    bloom: Box::new(Bloom::empty([9; 16], MIN_BLOOM_BITS).unwrap()),
                },
            },
        )
    };
    let local = |serial| {
        send(
            NetworkMetadata {
                request: RequestToken {
                    id: RequestId([serial; 32]),
                    ..upstream.request
                },
                origin: upstream.recipient,
                recipient: target,
                reverse_path: None,
                ..upstream
            },
            Verb::Ping,
        )
    };
    for serial in 10..74 {
        mover.queue(local(serial), NOW).unwrap();
    }
    mover.tick(NOW).unwrap();
    for occupied in [MAX_SESSION_MESSAGES, MAX_SESSION_MESSAGES + 2] {
        while mover.outbound_transfers() < occupied {
            mover
                .queue(
                    local((10 + mover.outbound_transfers()).try_into().unwrap()),
                    NOW,
                )
                .unwrap();
        }
        let result = mover
            .queue_relay_effect(successor(), NOW, Producer::MoverApi, carried.reverse_path)
            .unwrap();
        assert!(
            matches!(result, QueueAdmission::AtCapacity(Some(completion))
            if completion.outcome == NetworkOutcome::GaveUp
                && completion.metadata.reverse_path == newer.reverse_path)
        );
        // Classify an outer FORWARD for the same remote origin as carrier
        // work too, regardless of the local namer-FORWARD case in the driver.
        let wrapped = send(
            NetworkMetadata {
                reverse_path: newer.reverse_path,
                ..carried
            },
            Verb::Forward {
                to: "127.0.0.3:41043".parse().unwrap(),
                hops_left: 1,
                message: Box::new(Verb::FindNode { target: [43; 32] }),
            },
        );
        assert!(matches!(
            mover.queue_effect(wrapped, NOW, Producer::MoverApi).unwrap(),
            QueueAdmission::AtCapacity(Some(completion))
                if completion.outcome == NetworkOutcome::GaveUp
        ));
        assert_eq!(mover.outbound_transfers(), occupied);
        assert_eq!(mover.outgoing_active, MAX_SESSION_MESSAGES);
        assert!(mover.outgoing.contains_key(&previous));
        assert!(mover.relay_refusals.contains(&old_ingress));
        assert!(!mover.relay_refusals.contains(&next_ingress));
        assert_eq!(
            mover.reply_grant.as_ref().unwrap().remaining,
            Response::EMPTY_REFUSAL_BYTES
        );
        assert!(mover.take_observations().iter().any(|fact| {
            fact.stage == "mover_refused"
                && fact.reason == "queue_count"
                && fact.occupied == Some(occupied)
        }));
    }

    for serial in 10..13 {
        mover
            .remove_outgoing(MessageKey {
                token: [serial; 32],
                round: 0,
                ..previous
            })
            .unwrap();
    }
    assert!(matches!(
        mover
            .queue_relay_effect(successor(), NOW, Producer::MoverApi, carried.reverse_path)
            .unwrap(),
        QueueAdmission::Queued,
    ));
    assert!(!mover.outgoing.contains_key(&previous));
    assert!(!mover.relay_refusals.contains(&old_ingress));
    assert!(mover.relay_refusals.contains(&next_ingress));
    assert_eq!(mover.outbound_transfers(), MAX_SESSION_MESSAGES);
}
