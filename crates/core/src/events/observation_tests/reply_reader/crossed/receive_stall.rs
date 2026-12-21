use super::*;
use crate::events::observation_tests::receive_stall::drain_receive;

fn another_first_contact(node: &mut Node, entropy: &mut Sequence) {
    let peer = provision_fresh_identity(&Secret::new([7; 32]), Secret::new([8; 32])).unwrap();
    let local = node.state.self_identity.as_ref().unwrap();
    let (card, pq) = decode_shareable_card(&peer.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(local, card, &pq, terms(), entropy).unwrap();
    let boxed = seal_knock_drop(&thread, 0, M1_CARD_DEPTH, entropy).unwrap();
    let admitted = open_knock_drop(&peer, 0, M1_CARD_DEPTH, &boxed).unwrap();
    let reply = build_acceptance(
        &peer,
        &admitted,
        |stream_index| {
            vec![WriterRow {
                card: peer.card(),
                generation: 1,
                cert: peer.local().cert,
                stream_index,
                status: 0,
                tip: None,
            }]
        },
        entropy,
    )
    .unwrap()
    .recordable()
    .seal_drop(&admitted.keys, 0, node.kcontrol.read_depth() + 1, entropy)
    .unwrap();
    let accepted = open_acceptance(local, &thread, 0, &reply).unwrap();
    let mut outbound = OutboundKnock::queued(node.current_wall(), thread);
    assert!(outbound.record_release(0, node.current_wall()));
    node.state.acceptance_candidates.push(AcceptanceCandidate {
        thread_id: outbound.thread.keys.thread_id,
        found_epoch: 0,
        accepted,
        root: CandidateRoot::Pending,
    });
    node.state.outbound_knocks.push(outbound);
}

#[test]
fn receive_stall_first_contact_install_rearms_existing_stream_receipts() {
    let (mut alice, mut entropy, mut bob) = crossed(&[0], 0, 0);
    let conv_id = bob.knowledge.conv_id;
    let install = alice.install_candidate().unwrap().unwrap();
    drain_receive(&mut alice, &mut entropy, install);

    let tick = alice.state.conversations[&conv_id]
        .knowledge
        .clock
        .epoch(alice.current_wall());
    let cert = bob.author.as_ref().unwrap().identity.local.cert;
    let genesis = signed_b_box(
        &mut bob,
        tick,
        EntryBody::Prekey(PrekeyEntry {
            public_key: *EphemeralSecret::from_bytes(Secret::new([37; 32]))
                .public_key()
                .as_bytes(),
            persona_pub: cert.persona_pub,
            generation: 1,
            cert_digest: crate::identity::cert_digest(&cert).unwrap(),
            conv_id,
            start_epoch: tick,
            end_epoch: tick + 4,
            supersedes: None,
            burn: false,
            sig: [0; 64],
        }),
        0,
        &mut entropy,
    );
    let texts: Vec<_> = [b"before contact".as_slice(), b"after contact"]
        .into_iter()
        .map(|text| {
            signed_b_box(
                &mut bob,
                tick,
                EntryBody::Content(Zeroizing::new(text.to_vec())),
                0,
                &mut entropy,
            )
        })
        .collect();
    add_retained(&mut alice, &[&genesis, &texts[0]]);
    for entry in [&genesis, &texts[0]] {
        alice.queue_received_box(&entry.boxed, &[], [0; 32]);
    }
    let effects = alice.schedule_open_entries().unwrap();
    let first = drain_receive(&mut alice, &mut entropy, effects);
    assert!(first.iter().any(
        |event| matches!(event, NodeEvent::Message { entry_id, .. } if *entry_id == texts[0].entry_id)
    ));
    assert!(alice.state.batch.marker_durable);
    assert!(alice.receipt_retries.is_empty());

    // A real second opening installation restages the earlier stream's
    // unacknowledged body globally, even though its body replay is scoped.
    another_first_contact(&mut alice, &mut entropy);
    let install = alice.install_candidate().unwrap().unwrap();
    let effects = alice
        .step(persistence_receipt(install), alice.last_clock, &mut entropy)
        .unwrap();
    assert!(alice.receipt_retries.contains(&texts[0].boxed.body_hash()));
    alice.queue_received_box(&texts[1].boxed, &[], [0; 32]);
    let mut effects = effects;
    effects.extend(alice.schedule_open_entries().unwrap());
    let events = drain_receive(&mut alice, &mut entropy, effects);
    let delivered: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            NodeEvent::Message { entry_id, .. } => Some(*entry_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        delivered,
        texts.iter().map(|text| text.entry_id).collect::<Vec<_>>()
    );
    assert!(alice.pending_open.is_empty());
    assert!(alice.state.batch.remaining.is_none());
    assert!(alice.state.batch.marker_durable);
}
