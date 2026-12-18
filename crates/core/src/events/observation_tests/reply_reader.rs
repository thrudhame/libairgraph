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
