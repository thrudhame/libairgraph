use super::*;
use crate::identity::{Knowledge, author_fingerprint, sign_knowledge_bundle};
use crate::tenant::verify_box_work;
use airgraph_crypto::Secret;

fn fixture(id: u8, secret: u8) -> Knowledge {
    let mut knowledge = private_receive_fixture();
    knowledge.conv_id = [id; 32];
    knowledge.secret = Secret::new([secret; 32]);
    knowledge
}

#[test]
fn p3_seal_candidates_tries_both_families_sharing_the_paid_prefix() {
    let (mut node, mut entropy, _, _) = pull_input();
    // The unrelated conversation sorts first and collides at the paid rung.
    let collision = fixture(1, 29);
    let actual = fixture(2, 3);
    let now = actual.clock.boundary(0).unwrap();
    let entry = r1_authored_entries(&actual, now, 10, 1, &mut entropy)
        .pop()
        .unwrap();
    let paid = entry.boxed.placement();
    assert_eq!(paid.depth(), 5);
    assert_eq!(
        stream_shelf(&collision.secret, &[10; 16], 0, 5).unwrap(),
        paid
    );
    assert_ne!(
        stream_shelf(&collision.secret, &[10; 16], 0, 256).unwrap(),
        stream_shelf(&actual.secret, &[10; 16], 0, 256).unwrap(),
    );
    node.state = Snapshot::with_conversation(collision, None);
    node.state
        .conversations
        .extend(Snapshot::with_conversation(actual, None).conversations);
    node.last_clock.wall = now;

    verify_box_work::take();
    node.open_box_at(now, entry.boxed.clone(), false, &mut |_| panic!("inline"))
        .unwrap();
    assert_eq!(node.pending_open.len(), 1);
    let work = &node.pending_open[&OpenKey {
        blob: entry.boxed.id(),
        conversation: entry.conv_id,
    }];
    assert!(work.examined.get(&[1; 32]).is_some());
    assert_eq!(verify_box_work::take().seals, 2);
}

#[test]
fn p3_seal_candidates_noise_retries_after_reopen_and_signed_import() {
    let (mut node, mut entropy, _, _) = pull_input();
    let known = fixture(3, 3);
    let known_id = known.conv_id;
    let unknown = fixture(4, 4);
    let now = node.last_clock;
    assert_eq!(unknown.clock.epoch(now.wall), 0);
    let entry = r1_authored_entries(&unknown, now.wall, 10, 1, &mut entropy)
        .pop()
        .unwrap();
    let paid = entry.boxed.placement();
    let hash = entry.boxed.body_hash();
    let id = entry.boxed.id();
    let ancestor = Shelf::cut(0, paid.key()).unwrap();
    assert!(ancestor.covers(paid));
    node.state = Snapshot::with_conversation(known, None);
    node.hold_box((ancestor, entry.boxed.clone(), now.wall));
    node.state.batch.remaining = Some(BTreeSet::from([id]));
    node.stage_retained_entries(true, None, &mut |_| panic!("inline"))
        .unwrap();

    verify_box_work::take();
    let (_, events) = node.probe_batch_head(&mut |_| panic!("inline")).unwrap();
    let miss_trials = verify_box_work::take().seals;
    assert!(events.is_empty());
    assert!(node.pending_open.is_empty());
    assert!(node.state.batch.remaining.as_ref().unwrap().is_empty());
    assert!(
        node.requires_process(&hash),
        "unmatched noise has no durable anchor"
    );

    let saved = node.state.encode(node.config.state_limit).unwrap();
    let (mut reopened, _, _, _) = pull_input();
    reopened.last_clock = now;
    reopened.install_restored(Snapshot::decode(saved).unwrap());
    let bundle = sign_knowledge_bundle(
        unknown.conv_id,
        1,
        &unknown.secret,
        unknown.clock,
        &unknown.writers,
        &Secret::new([11; 32]),
        now.wall.0.as_secs(),
    )
    .unwrap();
    let import = reopened
        .step(
            Command::ImportBundle {
                bytes: bundle,
                author_fingerprint: author_fingerprint(&unknown.writers[0].card.persona_pub)
                    .unwrap(),
            }
            .encode(CommandId(1))
            .unwrap(),
            now,
            &mut entropy,
        )
        .unwrap();
    let staged = reopened
        .step(persistence_receipt(import), now, &mut entropy)
        .unwrap();
    reopened
        .step(persistence_receipt(staged), now, &mut entropy)
        .unwrap();
    assert!(reopened.next_batch.contains_key(&id));

    let mut delivered = Vec::new();
    verify_box_work::take();
    for _ in 0..12 {
        if !delivered.is_empty() {
            break;
        }
        let effects = c16_open_entries(&mut reopened, &mut entropy);
        assert!(p3_messages(&effects).is_empty());
        if effects
            .iter()
            .any(|effect| matches!(effect, Effect::Persist(_)))
        {
            let durable = reopened
                .step(persistence_receipt(effects), now, &mut entropy)
                .unwrap();
            delivered.extend(p3_messages(&durable));
        }
    }
    assert_eq!(
        delivered,
        vec![(
            entry.conv_id,
            entry.entry_id,
            entry.position,
            r1_payload(10, 0)
        )]
    );
    let retry_trials = verify_box_work::take().seals;

    let saved = reopened.state.encode(reopened.config.state_limit).unwrap();
    let (mut restored, _, _, _) = pull_input();
    restored.last_clock = now;
    restored.install_restored(Snapshot::decode(saved).unwrap());
    let known = &restored.state.conversations[&known_id].knowledge;
    assert!(restored.context_covered(&hash, known));
    assert!(
        restored
            .state
            .process_coverage
            .matching(&hash, known)
            .is_none()
    );
    assert!(!restored.requires_process(&hash));
    assert_eq!((miss_trials, retry_trials), (0, 1));
}
