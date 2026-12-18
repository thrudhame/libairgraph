use super::*;

fn sixteen_shelves() -> (Node, Sequence, RingKey, ConversationId) {
    let (mut node, entropy, key) = wake_node(1);
    node.kcontrol = KControl::new(16, 16);
    node.last_clock.wall = WallTime(Duration::from_secs(1));
    wake_contact(&mut node, key, holder_peer(61));
    let received = node.current_wall();
    for seed in 1..=8 {
        let mut knowledge = private_receive_fixture();
        knowledge.conv_id = [seed; 32];
        knowledge.secret = airgraph_crypto::Secret::new([seed; 32]);
        for row in &knowledge.writers {
            for epoch in knowledge.clock.held_epochs(received) {
                let shelf = stream_shelf(&knowledge.secret, &row.stream_index, epoch, 16).unwrap();
                node.merge_tenant(
                    shelf,
                    vec![VerifiedBox::inline([seed; 32], shelf, vec![seed])],
                    received,
                );
            }
        }
        let author = (seed == 1).then(|| fixture_stream_author(&knowledge, 10));
        node.state
            .conversations
            .extend(Snapshot::with_conversation(knowledge, author).conversations);
    }
    assert_eq!(node.tenants.len(), 16);
    (node, entropy, key, [1; 32])
}

fn commit_publication(
    node: &mut Node,
    entropy: &mut Sequence,
    conv_id: ConversationId,
    queued: bool,
) -> Input {
    if queued {
        node.state
            .conversations
            .get_mut(&conv_id)
            .unwrap()
            .emission
            .policy = EmissionPolicy::Quiet { window_secs: 10 };
    }
    let clock = node.last_clock;
    let request = Command::PublishTo {
        conv_id,
        payload: b"scoped placement".to_vec(),
    }
    .encode(CommandId(1))
    .unwrap();
    let mut effects = node.step(request, clock, entropy).unwrap();
    if queued {
        node.step(persistence_receipt(effects), clock, entropy)
            .unwrap();
        let flush = node.flush_emission(conv_id).unwrap();
        effects = node
            .step(persistence_receipt(flush), clock, entropy)
            .unwrap();
    }
    let exact = node
        .step(persistence_receipt(effects), clock, entropy)
        .unwrap();
    assert!(matches!(
        checkpoint(&exact),
        PersistOperation::CommitExact { .. }
    ));
    persistence_receipt(exact)
}

fn assert_scoped_before_write(node: &Node, shelf: Shelf) {
    let active: Vec<_> = node.pulls.values().map(|work| work.pull.shelf).collect();
    assert_eq!(active, [shelf], "one exact covering reader pull");
    assert_eq!(node.next_pull, 1);
    assert!(
        node.registration_lookups.is_empty(),
        "registration must wait for actual custody"
    );
}

#[test]
fn exact_publish_and_queued_emission_pull_only_the_covering_shelf() {
    for queued in [false, true] {
        let (mut node, mut entropy, _, conv_id) = sixteen_shelves();
        let receipt = commit_publication(&mut node, &mut entropy, conv_id, queued);
        node.step(receipt, node.last_clock, &mut entropy).unwrap();
        let placement = node.state.outbox[0].boxed.placement();
        assert_scoped_before_write(&node, Shelf::cut(16, placement.key()).unwrap());
    }
}

#[test]
fn fresh_census_receipt_pulls_only_its_exact_covering_shelf() {
    let (mut node, mut entropy, _, _) = sixteen_shelves();
    let effects = node.commit_census(0, &mut entropy).unwrap();
    let shelf = node.state.census.records[0].read_shelf().unwrap();
    assert!(!node.tenants.contains_key(&shelf));
    node.step(persistence_receipt(effects), node.last_clock, &mut entropy)
        .unwrap();
    assert_scoped_before_write(&node, shelf);
}

fn open_write_gate(node: &mut Node, key: RingKey, shelf: Shelf) -> PullId {
    let id = node.allocate_pull_id().unwrap();
    let context = node.context_for(key).unwrap();
    let mut pull = Pull::new(id, context, shelf, 0, node.config.levers, vec![]);
    assert!(pull.release_own_writes(false, true));
    let candidate = holder_peer(61);
    node.pulls.insert(
        id,
        Discovery::new(Lookup::new(shelf.key(), vec![candidate]), pull),
    );
    id
}

fn admitted_invitation(
    node: &mut Node,
    entropy: &mut Sequence,
    epoch: u64,
) -> crate::first_contact::KnockThread {
    use crate::first_contact::{KnockTerms, M1_CARD_DEPTH, build_knock_thread, seal_knock_drop};
    use crate::identity::{decode_shareable_card, provision_fresh_identity};
    use airgraph_crypto::Secret;

    let alice = provision_fresh_identity(&Secret::new([3; 32]), Secret::new([4; 32])).unwrap();
    let bob = provision_fresh_identity(&Secret::new([5; 32]), Secret::new([6; 32])).unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(
        &alice,
        card,
        &pq,
        KnockTerms {
            epoch_hours: 8,
            window_hours: 96,
            intro: None,
        },
        entropy,
    )
    .unwrap();
    let boxed = seal_knock_drop(&thread, epoch, M1_CARD_DEPTH, entropy).unwrap();
    node.state.self_identity = Some(bob);
    let shelf = node.prepare_card_read(epoch).unwrap().unwrap();
    let admitted = node.read_card_boxes(shelf, &[boxed]).unwrap();
    assert_eq!(admitted.effects.len(), 1);
    thread
}

#[test]
fn accepting_an_older_invitation_requires_two_receipts_before_registration() {
    let (mut node, mut entropy, key) = wake_node(1);
    node.kcontrol = KControl::new(16, 16);
    let span = v0::NETWORK_EPOCH_HOURS * 3600;
    node.last_clock.wall = WallTime(Duration::from_secs(span - 1));
    let thread = admitted_invitation(&mut node, &mut entropy, 0);
    let thread_id = thread.keys.thread_id;
    let before = node.state.encode(node.config.state_limit).unwrap();
    assert!(Snapshot::decode(before).unwrap().accepted_knocks.is_empty());

    // Ready ring in the next edition, but no newly admitted invitation.
    node.last_clock.wall = WallTime(Duration::from_secs(span));
    node.rings.clear();
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    phase2_join_with_peer(&mut node, holder_peer(61));
    let ring = &mut node.rings.get_mut(&key).unwrap().ring;
    assert!(ring.registrations_scheduled(ring.context()));
    let clock = node.last_clock;
    let input = Command::AcceptKnock { thread_id }
        .encode(CommandId(1))
        .unwrap();
    let effects = node.step(input, clock, &mut entropy).unwrap();
    assert!(matches!(effects.as_slice(), [Effect::Persist(_)]));
    let saved = phase2_checkpoint(&effects);
    let drop = &saved.accepted_knocks[0].drops()[&1];
    assert_eq!(saved.accepted_knocks[0].accept_epoch, 1);
    assert!(drop.placement_pending);
    let paid = drop.boxed.placement();
    let read = covering_read_shelf(paid).unwrap();
    assert!(saved.held.is_empty());
    assert!(node.registration_lookups.is_empty());
    assert!(
        node.step(Input::Durable(TransactionId(0)), clock, &mut entropy)
            .unwrap()
            .is_empty()
    );

    // An already-open gate releases only placement WAL, never a registration.
    node.tenants
        .insert(read, Tenant::new(read, Node::ttl(), usize::MAX));
    open_write_gate(&mut node, key, read);
    let placement = node
        .step(persistence_receipt(effects), clock, &mut entropy)
        .unwrap();
    let persistence: Effects = placement
        .into_iter()
        .filter(|effect| matches!(effect, Effect::Persist(_)))
        .collect();
    let placed = phase2_checkpoint(&persistence);
    assert!(!placed.accepted_knocks[0].drops()[&1].placement_pending);
    assert_eq!(placed.held[0].1.bytes(), drop.boxed.bytes());
    assert!(node.registration_lookups.is_empty());
    node.step(persistence_receipt(persistence), clock, &mut entropy)
        .unwrap();
    assert!(node.tenants[&read].holds_exact(&drop.boxed));
    assert!(node.registration_lookups.contains_key(&(key, (paid, 17))));

    let duplicate = Command::AcceptKnock { thread_id }
        .encode(CommandId(2))
        .unwrap();
    assert!(
        !node
            .step(duplicate, clock, &mut entropy)
            .unwrap()
            .iter()
            .any(|effect| matches!(effect, Effect::Persist(_)))
    );
    assert_eq!(node.state.accepted_knocks.len(), 1);

    let eviction_expiry = WallTime(drop.sealed_at.0 + Node::ttl());
    node.retire_archived_holding(
        read,
        paid,
        drop.boxed.id(),
        drop.boxed.body_hash(),
        eviction_expiry,
    );
    assert!(!node.tenants[&read].holds_exact(&drop.boxed));
    assert!(!node.state.accepted_knocks[0].drops()[&1].placement_pending);
    let redrop = crate::first_contact::seal_knock_drop(
        &thread,
        1,
        crate::first_contact::M1_CARD_DEPTH,
        &mut entropy,
    )
    .unwrap();
    let card = node.prepare_card_read(1).unwrap().unwrap();
    let page = node.read_card_boxes(card, &[redrop]).unwrap();
    assert!(page.changed);
    assert!(page.effects.is_empty());
    let latest_admission = node.persist(AfterDurable::Effects(page.effects)).unwrap();
    open_write_gate(&mut node, key, read);
    let restored = node
        .step(persistence_receipt(latest_admission), clock, &mut entropy)
        .unwrap();
    let restored = phase2_checkpoint(
        &restored
            .into_iter()
            .filter(|effect| matches!(effect, Effect::Persist(_)))
            .collect(),
    );
    assert_eq!(restored.held[0].1.bytes(), drop.boxed.bytes());
    assert!(!restored.dropped_boxes.is_empty());
}

#[test]
fn restored_acceptance_reseals_only_after_admitting_the_current_redrop() {
    use crate::first_contact::{M1_CARD_DEPTH, seal_knock_drop};

    let (mut node, mut entropy, _) = wake_node(1);
    node.last_clock.wall = WallTime(Duration::from_secs(10));
    let thread = admitted_invitation(&mut node, &mut entropy, 0);
    let thread_id = thread.keys.thread_id;
    let input = Command::AcceptKnock { thread_id }
        .encode(CommandId(1))
        .unwrap();
    let write = node.step(input, node.last_clock, &mut entropy).unwrap();
    let saved = phase2_checkpoint(&write);
    let original = saved.accepted_knocks[0].drops()[&0].boxed.clone();
    let old_e_b = saved.accepted_knocks[0].accepted.binding.ephemeral_public;

    // Crash after the WAL, before delivering its receipt to the old node.
    let span = v0::NETWORK_EPOCH_HOURS * 3600;
    let (mut restored, mut entropy, _) = wake_node(1);
    restored.last_clock.wall = WallTime(Duration::from_secs(span));
    restored.install_restored(saved);
    restored.rings.clear();
    restored
        .initialize_rings(restored.last_clock, &mut entropy)
        .unwrap();
    let key = phase2_join_with_peer(&mut restored, holder_peer(61));
    let ring = &mut restored.rings.get_mut(&key).unwrap().ring;
    assert!(ring.registrations_scheduled(ring.context()));
    assert!(restored.pending_reply_shelves().unwrap().is_empty());
    assert!(
        restored
            .advance_acceptances(&mut entropy)
            .unwrap()
            .is_empty()
    );

    let fresh = seal_knock_drop(&thread, 1, M1_CARD_DEPTH, &mut entropy).unwrap();
    let shelf = restored.prepare_card_read(1).unwrap().unwrap();
    let admitted = restored.read_card_boxes(shelf, &[fresh]).unwrap();
    assert!(admitted.changed);
    assert!(admitted.effects.is_empty());
    let checkpoint = restored
        .persist(AfterDurable::Effects(admitted.effects))
        .unwrap();
    let reseal = restored
        .step(
            persistence_receipt(checkpoint),
            restored.last_clock,
            &mut entropy,
        )
        .unwrap();
    let saved = phase2_checkpoint(
        &reseal
            .into_iter()
            .filter(|effect| matches!(effect, Effect::Persist(_)))
            .collect(),
    );
    let journal = &saved.accepted_knocks[0];
    assert_eq!(journal.accept_epoch, 0);
    assert_eq!(journal.accepted.binding.ephemeral_public, old_e_b);
    assert_eq!(journal.drops()[&0].boxed.bytes(), original.bytes());
    assert_ne!(journal.drops()[&1].boxed.bytes(), original.bytes());
    assert!(journal.drops()[&1].placement_pending);

    let (mut rolled_back, _, _) = wake_node(1);
    rolled_back.last_clock.wall = WallTime(Duration::from_secs(11));
    rolled_back.install_restored(saved);
    assert!(rolled_back.pending_reply_shelves().unwrap().is_empty());
}

#[test]
fn refused_acceptance_leaves_no_act_and_expiry_keeps_the_dedup_record() {
    let (mut node, mut entropy, _) = wake_node(1);
    node.online = false;
    let thread_id = admitted_invitation(&mut node, &mut entropy, 0)
        .keys
        .thread_id;
    let command = |id| {
        Command::AcceptKnock { thread_id }
            .encode(CommandId(id))
            .unwrap()
    };
    let clock = node.last_clock;
    let write = node.step(command(1), clock, &mut entropy).unwrap();
    let Input::Durable(transaction) = persistence_receipt(write) else {
        unreachable!();
    };
    assert_eq!(
        node.refuse_exact_publication(transaction).unwrap_err(),
        StepError::CommandRejected(CommandRejection::AcceptanceFull)
    );
    assert!(node.state.accepted_knocks.is_empty());
    assert!(
        node.step(Input::Durable(transaction), clock, &mut entropy)
            .unwrap()
            .is_empty()
    );

    let write = node.step(command(2), clock, &mut entropy).unwrap();
    let saved = phase2_checkpoint(&write);
    let binding = saved.accepted_knocks[0].accepted.binding.ephemeral_public;
    let expires = saved.accepted_knocks[0].reanswer_until;
    node.step(persistence_receipt(write), clock, &mut entropy)
        .unwrap();
    let expired_clock = ClockSample {
        wall: expires,
        ..clock
    };
    let erase = node
        .step(Input::ClockAdvanced, expired_clock, &mut entropy)
        .unwrap();
    assert!(
        erase
            .iter()
            .any(|effect| matches!(effect, Effect::Persist(_)))
    );
    let row = &node.state.accepted_knocks[0];
    assert!(!row.cached());
    assert_eq!(row.accepted.binding.ephemeral_public, binding);
    assert!(node.pending_reply_shelves().unwrap().is_empty());
    assert!(node.registration_lookups.is_empty());
}

#[test]
fn own_card_collision_suppresses_the_whole_registration_ladder() {
    let (mut node, mut entropy, _) = wake_node(1);
    admitted_invitation(&mut node, &mut entropy, 0);
    let own = node.prepare_card_read(0).unwrap().unwrap();
    assert!(node.registration_rungs(own).unwrap().is_empty());
    let covering = own.ancestors(own.depth() - 1)[1];
    assert!(!node.registration_rungs(covering).unwrap().is_empty());
}

#[test]
fn shallower_open_gate_cannot_release_a_deeper_durable_write() {
    let (mut node, mut entropy, key, conv_id) = sixteen_shelves();
    let receipt = commit_publication(&mut node, &mut entropy, conv_id, false);
    let placement = node.state.conversations[&conv_id]
        .author
        .as_ref()
        .unwrap()
        .pending_committed()
        .unwrap()
        .boxed
        .placement();
    open_write_gate(&mut node, key, Shelf::cut(15, placement.key()).unwrap());
    node.step(receipt, node.last_clock, &mut entropy).unwrap();
    assert!(node.placed_outbox.is_empty());
    assert_eq!(node.state.outbox.len(), 1);
    assert!(node.state.held.is_empty());
}

#[test]
fn reused_open_gate_places_immediately_and_discovers_only_missing_write_ladders() {
    for already_held in [false, true] {
        let (mut node, mut entropy, key, conv_id) = sixteen_shelves();
        let receipt = commit_publication(&mut node, &mut entropy, conv_id, false);
        let committed = node.state.conversations[&conv_id]
            .author
            .as_ref()
            .unwrap()
            .pending_committed()
            .unwrap()
            .clone();
        let placement = committed.boxed.placement();
        let shelf = Shelf::cut(16, placement.key()).unwrap();
        let id = open_write_gate(&mut node, key, shelf);
        let epoch = node.rings[&key].ring.epoch();
        let context = node.context_for(key).unwrap();
        node.registrations.select_current(
            context,
            epoch,
            (shelf, 17),
            [(holder_peer(61), None)].into_iter(),
        );
        if already_held {
            node.merge_tenant(shelf, vec![committed.boxed.clone()], committed.received);
            node.hold_box((shelf, committed.boxed.clone(), committed.received));
        }
        node.step(receipt, node.last_clock, &mut entropy).unwrap();
        assert!(
            node.state.outbox.is_empty(),
            "placement occurred on the exact receipt"
        );
        assert!(node.tenants[&shelf].holds_exact(&committed.boxed));
        assert!(node.pulls.contains_key(&id));
        assert_eq!(node.next_pull, 1);
        assert_eq!(
            node.registration_lookups
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [(key, (placement, 17))]
        );
    }
}

#[test]
fn held_census_custody_discovers_its_write_ladder_without_a_merge() {
    let (mut node, mut entropy, key, _) = sixteen_shelves();
    node.commit_census(0, &mut entropy).unwrap();
    let record = node.state.census.records[0].clone();
    let shelf = record.read_shelf().unwrap();
    let placement = record.boxed.placement();
    node.merge_tenant(shelf, vec![record.boxed.clone()], record.received);
    node.hold_box((shelf, record.boxed, record.received));
    open_write_gate(&mut node, key, shelf);
    node.advance_pulls(&mut entropy).unwrap();
    assert!(node.state.census.records[0].released);
    assert_eq!(
        node.registration_lookups
            .keys()
            .copied()
            .collect::<HashSet<_>>(),
        HashSet::from([(key, (shelf, 17)), (key, (placement, 17))])
    );
}

#[test]
fn reopen_sweeps_unplaced_covering_shelf_after_read_depth_changes() {
    let (mut node, mut entropy, _, conv_id) = sixteen_shelves();
    let receipt = commit_publication(&mut node, &mut entropy, conv_id, false);
    node.step(receipt, node.last_clock, &mut entropy).unwrap();
    let old_placement = node.state.outbox[0].boxed.placement();
    let old_read_shelf = Shelf::cut(16, old_placement.key()).unwrap();
    let encoded = node.state.encode(node.config.state_limit).unwrap();
    let (mut reopened, mut entropy, key) = wake_node(2);
    reopened.kcontrol = KControl::new(15, 15);
    reopened.last_clock = node.last_clock;
    let mut restored = Snapshot::decode(encoded).unwrap();
    restored.depth_checkpoint = None;
    reopened.install_restored(restored);
    wake_contact(&mut reopened, key, holder_peer(61));
    reopened
        .schedule_pulls(key, PullScope::AllHeld, &mut entropy)
        .unwrap();
    assert!(
        reopened
            .pulls
            .values()
            .any(|work| work.pull.shelf == old_read_shelf),
        "the unplaced exact shelf must survive reopen and a depth change"
    );
    assert_eq!(
        reopened
            .pulls
            .values()
            .filter(|work| work.pull.shelf.depth() == 15)
            .count(),
        16,
        "the current-depth sweep must remain whole-ring"
    );
    assert!(!reopened.registration_lookups.is_empty());
}
