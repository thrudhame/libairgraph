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
