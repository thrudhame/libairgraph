use super::*;
use crate::first_contact::accept::build_acceptance;
use crate::first_contact::{
    KnockTerms, M1_CARD_DEPTH, build_knock_thread, open_knock_drop, reply_shelf, seal_knock_drop,
};
use crate::identity::{WriterRow, decode_shareable_card, provision_fresh_identity};
use airgraph_crypto::Secret;

mod lifetime;

fn contacts() -> (
    Node,
    Sequence,
    RingKey,
    crate::identity::SelfIdentity,
    crate::identity::SelfIdentity,
) {
    let (mut node, entropy, ring) = wake_node(1);
    let alice = provision_fresh_identity(&Secret::new([1; 32]), Secret::new([2; 32])).unwrap();
    let bob = provision_fresh_identity(&Secret::new([3; 32]), Secret::new([4; 32])).unwrap();
    let bob_two = provision_fresh_identity(&Secret::new([3; 32]), Secret::new([5; 32])).unwrap();
    node.state.self_identity = Some(alice);
    (node, entropy, ring, bob, bob_two)
}

fn terms() -> KnockTerms {
    KnockTerms {
        epoch_hours: 8,
        window_hours: 1,
        intro: None,
    }
}

fn stored_candidate() -> (Node, Sequence, [u8; 32]) {
    use crate::first_contact::{
        AcceptanceCandidate, CandidateRoot, OutboundKnock, accept::open_acceptance,
    };
    let (mut node, mut entropy, _, bob, _) = contacts();
    node.online = false;
    let alice = node.state.self_identity.as_ref().unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(alice, card, &pq, terms(), &mut entropy).unwrap();
    let knock = seal_knock_drop(&thread, 0, M1_CARD_DEPTH, &mut entropy).unwrap();
    let admitted = open_knock_drop(&bob, 0, M1_CARD_DEPTH, &knock).unwrap();
    let reply = build_acceptance(
        &bob,
        &admitted,
        |stream_index| {
            vec![WriterRow {
                card: bob.card(),
                generation: 1,
                cert: bob.local().cert,
                stream_index,
                status: 0,
                tip: None,
            }]
        },
        &mut entropy,
    )
    .unwrap()
    .recordable()
    .seal_drop(
        &admitted.keys,
        0,
        node.kcontrol.read_depth() + 1,
        &mut entropy,
    )
    .unwrap();
    let accepted = open_acceptance(alice, &thread, 0, &reply).unwrap();
    let conv_id = accepted.keys.conv_id;
    let thread_id = thread.keys.thread_id;
    let now = node.current_wall();
    let mut outbound = OutboundKnock::queued(now, thread);
    assert!(outbound.record_release(0, now));
    node.state.outbound_knocks.push(outbound);
    node.state.acceptance_candidates.push(AcceptanceCandidate {
        thread_id,
        found_epoch: 0,
        accepted,
        root: CandidateRoot::Pending,
    });
    (node, entropy, conv_id)
}

#[test]
fn restores_and_installs_non_crossed_candidate_without_any_local_stream_entry() {
    let (node, mut entropy, conv_id) = stored_candidate();
    let clock = node.last_clock;
    let mut reopened = Node::new(node.config).unwrap();
    let image = node.state.encode(reopened.config.state_limit).unwrap();
    let mut effects = reopened
        .step(Input::Restore(image), clock, &mut entropy)
        .unwrap();
    if effects.is_empty() {
        effects = reopened
            .step(Input::ClockAdvanced, clock, &mut entropy)
            .unwrap();
    }
    let state = phase2_checkpoint(&effects);
    let conv = &state.conversations[&conv_id];
    assert_eq!(
        state.acceptance_candidates[0].root,
        crate::first_contact::CandidateRoot::Settled {
            epoch0: 0,
            witness: None
        }
    );
    assert_eq!(
        conv.opening.as_ref().unwrap().local,
        crate::opening::LocalOpening::Due
    );
    assert!(conv.author.as_ref().unwrap().high_water().is_none());
    assert!(conv.prekeys.own.is_none());
    assert!(state.outbox.is_empty());
}

#[test]
fn observed_epoch_turn_holds_candidate_after_restore_with_clock_rollback() {
    let (mut node, mut entropy, conv_id) = stored_candidate();
    assert!(node.state.outbound_knocks[0].observe_epoch(1));
    let image = node.state.encode(node.config.state_limit).unwrap();
    let mut reopened = Node::new(node.config).unwrap();
    let effects = reopened
        .step(Input::Restore(image), node.last_clock, &mut entropy)
        .unwrap();
    assert!(effects.is_empty());
    assert_eq!(
        reopened.conversation_state(conv_id).capability,
        ConversationCapability::WaitingForRoot
    );
    assert_eq!(
        reopened.opening_queues_publication(conv_id),
        Err(CommandRejection::OpeningPending)
    );
}

#[test]
fn same_edition_late_install_pulls_the_peers_historical_stream() {
    let (mut node, mut entropy, conv_id) = stored_candidate();
    let ring = node.config.rings[0].key;
    node.online = true;
    wake_contact(&mut node, ring, holder_peer(61));
    node.last_clock.wall = WallTime(Duration::from_secs(24 * 3600));
    let activation = node.install_candidate().unwrap().unwrap();
    node.step(
        persistence_receipt(activation),
        node.last_clock,
        &mut entropy,
    )
    .unwrap();
    let conv = &node.state.conversations[&conv_id];
    let local = conv.author.as_ref().unwrap().identity.stream_index;
    let remote = conv
        .knowledge
        .writers
        .iter()
        .find(|row| row.stream_index != local)
        .unwrap();
    let now = node.current_wall();
    assert!(!conv.knowledge.clock.held_epochs(now).contains(&0));
    assert!(conv.receive_epochs(now, true).contains(&0));
    let shelf = stream_shelf(
        &conv.knowledge.secret,
        &remote.stream_index,
        0,
        node.kcontrol.read_depth(),
    )
    .unwrap();
    assert!(
        node.active_reader_pull(node.context_for(ring).unwrap(), shelf)
            .is_some()
    );
}

#[test]
fn current_reply_owner_records_each_authenticated_device_once() {
    let (mut node, mut entropy, ring, bob, bob_two) = contacts();
    wake_contact(&mut node, ring, holder_peer(61));
    let local = node.state.self_identity.as_ref().unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(local, card, &pq, terms(), &mut entropy).unwrap();
    let knock = seal_knock_drop(&thread, 0, M1_CARD_DEPTH, &mut entropy).unwrap();
    let shelf = reply_shelf(
        thread.offer.reply_entropy.as_bytes(),
        0,
        node.kcontrol.read_depth(),
    )
    .unwrap();
    let make_reply = |device: &crate::identity::SelfIdentity, entropy: &mut dyn Entropy| {
        let invitation = open_knock_drop(device, 0, M1_CARD_DEPTH, &knock).unwrap();
        build_acceptance(
            device,
            &invitation,
            |stream_index| {
                vec![WriterRow {
                    card: device.card(),
                    generation: 1,
                    cert: device.local().cert,
                    stream_index,
                    status: 0,
                    tip: None,
                }]
            },
            entropy,
        )
        .unwrap()
        .recordable()
        .seal_drop(&invitation.keys, 0, shelf.depth() + 1, entropy)
        .unwrap()
    };
    struct FixedEphemeral<'a> {
        first: Option<u8>,
        rest: &'a mut Sequence,
    }
    impl Entropy for FixedEphemeral<'_> {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            if let Some(byte) = self.first.take() {
                assert_eq!(bytes.len(), 32);
                bytes.fill(byte);
                Ok(())
            } else {
                self.rest.fill(bytes)
            }
        }
    }
    let first = make_reply(
        &bob,
        &mut FixedEphemeral {
            first: Some(41),
            rest: &mut entropy,
        },
    );
    let same_device = make_reply(
        &bob,
        &mut FixedEphemeral {
            first: Some(41),
            rest: &mut entropy,
        },
    );
    let second = make_reply(
        &bob_two,
        &mut FixedEphemeral {
            first: Some(42),
            rest: &mut entropy,
        },
    );
    let opened = crate::first_contact::accept::open_acceptance(local, &thread, 0, &first).unwrap();
    let alternate =
        crate::first_contact::accept::open_acceptance(local, &thread, 0, &same_device).unwrap();
    assert_eq!(
        opened.binding.ephemeral_public,
        alternate.binding.ephemeral_public
    );
    assert_ne!(opened.transcript_hash, alternate.transcript_hash);
    let mut outbound = crate::first_contact::OutboundKnock::queued(node.current_wall(), thread);
    assert!(outbound.record_release(0, node.current_wall()));
    node.note_snapshot_expiry(outbound.post_until().unwrap());
    node.state.outbound_knocks.push(outbound);
    let clock = node.last_clock;
    node.schedule_pulls(ring, PullScope::AllHeld, &mut entropy)
        .unwrap();
    let id = node
        .active_reader_pull(node.context_for(ring).unwrap(), shelf)
        .unwrap();

    let expiry = WallTime(clock.wall.0 + Duration::from_secs(10));
    let ids: Vec<_> = (0u64..512)
        .map(|n| airgraph_crypto::digest::hash_raw(&n.to_be_bytes()))
        .collect();
    for &id in &ids {
        node.state.dropped_boxes.record_dropped(shelf, id, expiry);
    }
    let salt = [17; v0::BLOOM_SALT_BYTES];
    let bloom = node.reader_bloom(shelf, salt).unwrap();
    assert_eq!(bloom.bits().len() * 8, bloom_bits_for(ids.len()).unwrap());
    assert!(
        ids.iter().all(|id| {
            bloom.contains_digest(&hash_canonical(&bloom_preimage(&salt, id)).unwrap())
        })
    );

    assert!(
        node.read_reply_boxes(&[], shelf, std::slice::from_ref(&first))
            .unwrap()
            .is_empty()
    );
    let notices = node
        .read_reply_boxes(&[id], shelf, &[first.clone(), same_device, second])
        .unwrap();
    assert_eq!(notices.len(), 2);
    assert!(
        node.read_reply_boxes(&[id], shelf, &[first])
            .unwrap()
            .is_empty()
    );
    let commit = node.persist(AfterDurable::Effects(notices)).unwrap();
    assert!(matches!(commit.as_slice(), [Effect::Persist(_)]));
    let saved = phase2_checkpoint(&commit);
    assert_eq!(saved.acceptance_candidates.len(), 2);
    assert_eq!(
        saved.acceptance_candidates[0].accepted.transcript_hash,
        opened.transcript_hash
    );
    let end = node.state.outbound_knocks[0].post_until().unwrap();
    // Already verified DATA remains a candidate when its receipt arrives at expiry.
    let expired = ClockSample { wall: end, ..clock };
    let erase = node
        .step(persistence_receipt(commit), expired, &mut entropy)
        .unwrap();
    let PersistOperation::Erase { state, .. } = checkpoint(&erase) else {
        panic!("expected the expiry checkpoint to preserve the candidates");
    };
    assert_eq!(
        Snapshot::decode(state).unwrap().acceptance_candidates.len(),
        2
    );
    let emitted = node
        .step(persistence_receipt(erase), expired, &mut entropy)
        .unwrap();
    assert_eq!(emitted.iter().filter(|effect| matches!(effect, Effect::Emit(event)
        if matches!(decode_event(event), Ok(NodeEvent::AcceptanceCandidate { found_epoch: 0, .. })))).count(), 2);
    assert!(node.state.outbound_knocks[0].window_closed);
    assert!(!node.reply_pulls.contains_key(&id));
    assert_eq!(node.state.acceptance_candidates.len(), 2);
}
