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
    admitted_invitation_with_window(node, entropy, epoch, 96).0
}

fn admitted_invitation_with_window(
    node: &mut Node,
    entropy: &mut Sequence,
    epoch: u64,
    window_hours: u64,
) -> (crate::first_contact::KnockThread, VerifiedBox) {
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
            window_hours,
            intro: None,
        },
        entropy,
    )
    .unwrap();
    let boxed = seal_knock_drop(&thread, epoch, M1_CARD_DEPTH, entropy).unwrap();
    node.state.self_identity = Some(bob);
    node.config.prekey_policy = Some(crate::opening::PrekeyPolicy {
        window_epochs: 3,
        settle_epochs: 2,
    });
    let shelf = node.prepare_card_read(epoch).unwrap().unwrap();
    let admitted = node
        .read_card_boxes(shelf, std::slice::from_ref(&boxed))
        .unwrap();
    assert_eq!(admitted.effects.len(), 1);
    (thread, boxed)
}

#[test]
fn new_knocks_require_an_answerable_epoch() {
    use crate::first_contact::KnockTerms;
    use crate::identity::provision_fresh_identity;
    use airgraph_crypto::Secret;

    let (mut node, mut entropy, _) = wake_node(1);
    node.online = false;
    let identity = |seed: u8| {
        provision_fresh_identity(&Secret::new([seed; 32]), Secret::new([seed + 1; 32])).unwrap()
    };
    node.state.self_identity = Some(identity(9));
    let card = identity(11).export_card().unwrap();
    let command = |epoch_hours| {
        Command::SendKnock {
            card: card.clone(),
            terms: KnockTerms {
                epoch_hours,
                window_hours: 64,
                intro: None,
            },
        }
        .encode(CommandId(1))
        .unwrap()
    };
    let clock = node.last_clock;
    assert_eq!(
        node.step(command(128), clock, &mut entropy).unwrap_err(),
        StepError::CommandRejected(CommandRejection::KnockRejected)
    );
    assert!(node.state.outbound_knocks.is_empty());
    assert!(node.state.pending_contacts.is_empty());
    let write = node.step(command(64), clock, &mut entropy).unwrap();
    let saved = phase2_checkpoint(&write);
    assert!(saved.outbound_knocks.is_empty());
    assert_eq!(saved.pending_contacts[0].terms.epoch_hours, 64);
}

#[test]
fn expired_same_epoch_knocks_remain_deduplicated_across_reopen() {
    let (mut node, mut entropy, _) = wake_node(1);
    node.last_clock.wall = WallTime(Duration::ZERO);
    let (_, boxed) = admitted_invitation_with_window(&mut node, &mut entropy, 0, 1);
    let expired = node.state.inbound_knocks[0].accept_until();
    let received = node.state.inbound_knocks[0].received;
    let prune_at = WallTime(Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600));
    assert_eq!(node.snapshot_expiry, Some(prune_at));
    let saved = node.state.encode(node.config.state_limit).unwrap();
    let clock = ClockSample {
        wall: expired,
        ..node.last_clock
    };
    let mut reopened = Node::new(node.config).unwrap();
    reopened
        .step(Input::Restore(saved), clock, &mut entropy)
        .unwrap();
    assert_eq!(reopened.snapshot_expiry, Some(prune_at));
    let shelf = reopened.prepare_card_read(0).unwrap().unwrap();
    let page = reopened.read_card_boxes(shelf, &[boxed]).unwrap();
    assert!(page.effects.is_empty());
    assert!(!page.changed);
    assert_eq!(reopened.state.inbound_knocks.len(), 1);
    assert_eq!(reopened.state.inbound_knocks[0].received, received);
}

#[test]
fn expired_inbound_knocks_erase_at_the_later_deadline() {
    let (mut node, mut entropy, _) = wake_node(1);
    node.online = false;
    let epoch_end = WallTime(Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600));
    node.last_clock.wall = WallTime(epoch_end.0 - Duration::from_secs(2 * 3600));
    let expired = admitted_invitation_with_window(&mut node, &mut entropy, 0, 1)
        .0
        .keys
        .thread_id;
    let accepted = admitted_invitation_with_window(&mut node, &mut entropy, 0, 1)
        .0
        .keys
        .thread_id;
    let live = admitted_invitation(&mut node, &mut entropy, 0)
        .keys
        .thread_id;
    let mut acceptance = node
        .step(
            Command::AcceptKnock {
                thread_id: accepted,
            }
            .encode(CommandId(1))
            .unwrap(),
            node.last_clock,
            &mut entropy,
        )
        .unwrap();
    while let Some(transaction) = acceptance.iter().find_map(|effect| match effect {
        Effect::Persist(persist) => Some(persist.transaction),
        _ => None,
    }) {
        acceptance = node
            .step(Input::Durable(transaction), node.last_clock, &mut entropy)
            .unwrap();
    }
    assert!(
        node.pending.is_none(),
        "acceptance must reach its durable cut"
    );
    let clock = ClockSample {
        wall: epoch_end,
        ..node.last_clock
    };
    let erase = node
        .step(Input::ClockAdvanced, clock, &mut entropy)
        .unwrap();
    let saved = erase
        .iter()
        .find_map(|effect| {
            if let Effect::Persist(persist) = effect
                && let crate::recovery::PersistOperation::Erase { state, .. } =
                    decode_persist(persist).unwrap()
            {
                Some(Snapshot::decode(state).unwrap())
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            panic!(
                "expected erase checkpoint with {} remaining inbound knocks (next wall expiry: {:?}): {erase:?}",
                node.state.inbound_knocks.len(),
                node.snapshot_expiry
            )
        });
    for state in [&node.state, &saved] {
        let inbound: BTreeSet<_> = state
            .inbound_knocks
            .iter()
            .map(|row| row.opened.keys.thread_id)
            .collect();
        assert_eq!(inbound, BTreeSet::from([accepted, live]));
        assert!(!inbound.contains(&expired));
        assert_eq!(state.accepted_knocks[0].thread_id, accepted);
    }
}

#[test]
fn accept_checkpoint_also_installs_the_accepters_opening() {
    use crate::opening::{LocalOpening, first_contact_epoch};

    let (mut node, mut entropy, _) = wake_node(1);
    node.online = false;
    let span = v0::NETWORK_EPOCH_HOURS * 3600;
    node.last_clock.wall = WallTime(Duration::from_secs(span + 10 * 3600));
    let thread = admitted_invitation(&mut node, &mut entropy, 1);
    let input = Command::AcceptKnock {
        thread_id: thread.keys.thread_id,
    }
    .encode(CommandId(1))
    .unwrap();
    let effects = node.step(input, node.last_clock, &mut entropy).unwrap();
    let image = phase2_checkpoint(&effects);
    let row = &image.accepted_knocks[0];
    let conv = &image.conversations[&row.accepted.keys.conv_id];
    let opening = conv.opening.as_ref().unwrap();
    let epoch0 = first_contact_epoch(row.accept_epoch, 8).unwrap();
    assert_eq!(opening.epoch0, epoch0);
    assert_eq!(opening.local, LocalOpening::Due);
    assert!(!opening.reply_placed);
    let author = conv.author.as_ref().unwrap();
    assert_eq!(author.tip.epoch, epoch0);
    assert!(author.parents().is_empty());
    assert!(author.high_water().is_none());
    assert!(image.outbox.is_empty());
    assert!(conv.prekeys.own.is_none());
    let list = |node: &mut Node, entropy: &mut Sequence| {
        let effects = node
            .step(
                Command::ListConversations.encode(CommandId(2)).unwrap(),
                node.last_clock,
                entropy,
            )
            .unwrap();
        let [Effect::Emit(event)] = effects.as_slice() else {
            panic!("one conversation list")
        };
        let NodeEvent::Conversations(rows) = decode_event(event).unwrap() else {
            panic!("conversation list")
        };
        rows
    };
    assert!(list(&mut node, &mut entropy).is_empty());
    node.step(persistence_receipt(effects), node.last_clock, &mut entropy)
        .unwrap();
    assert_eq!(
        list(&mut node, &mut entropy)[0].conv_id,
        row.accepted.keys.conv_id
    );
}

#[test]
fn genesis_no_fit_discards_its_key_and_burns_only_the_reserved_position() {
    use crate::opening::LocalOpening;

    let (mut node, mut entropy, ring) = wake_node(1);
    let thread = admitted_invitation(&mut node, &mut entropy, 0);
    let effects = node
        .accept_knock(thread.keys.thread_id, &mut entropy)
        .unwrap();
    let image = phase2_checkpoint(&effects);
    let accepted = &image.accepted_knocks[0];
    let conv_id = accepted.accepted.keys.conv_id;
    let read = covering_read_shelf(accepted.drops()[&0].boxed.placement()).unwrap();
    node.tenants
        .insert(read, Tenant::new(read, Node::ttl(), usize::MAX));
    open_write_gate(&mut node, ring, read);
    let clock = node.last_clock;
    let placement = node
        .step(persistence_receipt(effects), clock, &mut entropy)
        .unwrap();
    let intent = node
        .step(receipt_among_effects(placement), clock, &mut entropy)
        .unwrap();
    let first = node
        .step(receipt_among_effects(intent), clock, &mut entropy)
        .unwrap();
    let PersistOperation::CommitExact { state, scope, .. } = checkpoint(&first) else {
        panic!("genesis exact write")
    };
    let old = Snapshot::decode(state).unwrap();
    let old_key = old.conversations[&conv_id]
        .prekeys
        .own
        .as_ref()
        .unwrap()
        .saved
        .body
        .public_key;
    let Input::Durable(tx) = receipt_among_effects(first) else {
        unreachable!()
    };

    node.emission_store_usage = 1;
    let erase = node.refuse_exact_publication(tx).unwrap();
    let (refused, receipt) = c16_checkpoint(&erase);
    let conv = &refused.conversations[&conv_id];
    assert_eq!(conv.opening.as_ref().unwrap().local, LocalOpening::Due);
    assert!(conv.opening.as_ref().unwrap().reply_placed);
    assert!(conv.prekeys.own.is_none());
    assert!(refused.outbox.is_empty());
    assert_eq!(
        conv.author.as_ref().unwrap().high_water(),
        Some(scope.position)
    );
    let left_full = node.step(receipt, clock, &mut entropy).unwrap();
    assert!(
        left_full
            .iter()
            .all(|effect| !matches!(effect, Effect::Persist(_)))
    );

    node.emission_store_usage = 0;
    let retry = node.advance_openings(&mut entropy).unwrap().unwrap();
    let next = node
        .step(persistence_receipt(retry), clock, &mut entropy)
        .unwrap();
    let PersistOperation::CommitExact {
        state,
        scope: retry_scope,
        ..
    } = checkpoint(&next)
    else {
        panic!("retry exact write")
    };
    let retry = Snapshot::decode(state).unwrap();
    assert!(retry_scope.position > scope.position);
    assert_ne!(
        retry.conversations[&conv_id]
            .prekeys
            .own
            .as_ref()
            .unwrap()
            .saved
            .body
            .public_key,
        old_key
    );
}

fn receipt_among_effects(effects: Effects) -> Input {
    persistence_receipt(
        effects
            .into_iter()
            .filter(|effect| matches!(effect, Effect::Persist(_)))
            .collect(),
    )
}

#[test]
fn restored_accepter_finishes_own_history_for_genesis_without_application_text() {
    let (mut bob, mut entropy, ring) = wake_node(1);
    let thread = admitted_invitation(&mut bob, &mut entropy, 0);
    let accepted = bob
        .accept_knock(thread.keys.thread_id, &mut entropy)
        .unwrap();
    let saved = phase2_checkpoint(&accepted);
    let row = &saved.accepted_knocks[0];
    let id = row.accepted.keys.conv_id;
    let shelf = covering_read_shelf(row.drops()[&0].boxed.placement()).unwrap();
    bob.tenants
        .insert(shelf, Tenant::new(shelf, Node::ttl(), usize::MAX));
    open_write_gate(&mut bob, ring, shelf);
    let placement = bob
        .step(persistence_receipt(accepted), bob.last_clock, &mut entropy)
        .unwrap();
    let placed = phase2_checkpoint(
        &placement
            .into_iter()
            .filter(|effect| matches!(effect, Effect::Persist(_)))
            .collect(),
    );

    let (mut restarted, _, ring) = wake_node(1);
    restarted.config.prekey_policy = bob.config.prekey_policy;
    restarted.install_restored(placed);
    assert!(restarted.emission_active.is_empty());
    assert!(restarted.waiting_publications.is_empty());
    assert!(restarted.advance_openings(&mut entropy).unwrap().is_none());
    assert!(restarted.ready_own_writer().is_none());

    let context = restarted.context_for(ring).unwrap();
    restarted
        .restored_writers
        .get_mut(&id)
        .unwrap()
        .rings
        .get_mut(&ring)
        .unwrap()
        .context = Some(context);
    assert_eq!(restarted.ready_own_writer(), Some(id));
    let effects = restarted
        .step(Input::ClockAdvanced, restarted.last_clock, &mut entropy)
        .unwrap();
    let persistence = effects
        .into_iter()
        .filter(|effect| matches!(effect, Effect::Persist(_)))
        .collect();
    let PersistOperation::ReserveIntent { scope, .. } = checkpoint(&persistence) else {
        panic!("the automatic genesis must reserve after the own-history fence");
    };
    assert_eq!(scope.conv_id, id);
    assert_eq!(scope.count, 1);
}

#[test]
fn requester_controls_place_before_text_and_accepter_reopens_blocked_text() {
    use crate::first_contact::{AcceptanceCandidate, CandidateRoot, OutboundKnock};
    use crate::identity::provision_fresh_identity;
    use crate::opening::LocalOpening;
    use airgraph_crypto::Secret;
    use airgraph_wire::schema::EntryBody;

    let (mut bob, mut entropy, _) = wake_node(1);
    bob.online = false;
    let thread = admitted_invitation(&mut bob, &mut entropy, 0);
    let clock = bob.last_clock;
    let acceptance = bob
        .accept_knock(thread.keys.thread_id, &mut entropy)
        .unwrap();
    bob.step(persistence_receipt(acceptance), clock, &mut entropy)
        .unwrap();
    let (mut alice, _, ring) = wake_node(2);
    let requester = provision_fresh_identity(&Secret::new([3; 32]), Secret::new([4; 32])).unwrap();
    let accepted = crate::first_contact::accept::open_acceptance(
        &requester,
        &thread,
        0,
        &bob.state.accepted_knocks[0].drops()[&0].boxed,
    )
    .unwrap();
    let conv_id = accepted.keys.conv_id;
    let thread_id = thread.keys.thread_id;
    alice.config.prekey_policy = bob.config.prekey_policy;
    alice.state.self_identity = Some(requester);
    let mut outbound = OutboundKnock::queued(clock.wall, thread);
    assert!(outbound.record_release(0, clock.wall));
    alice.state.outbound_knocks.push(outbound);
    alice.state.acceptance_candidates.push(AcceptanceCandidate {
        thread_id,
        found_epoch: 0,
        accepted,
        root: CandidateRoot::Pending,
    });
    wake_contact(&mut alice, ring, holder_peer(61));
    let install = alice.install_candidate().unwrap().unwrap();
    alice
        .step(persistence_receipt(install), clock, &mut entropy)
        .unwrap();

    let publish = Command::PublishKeyed {
        conv_id,
        key: 57,
        payload: b"first".to_vec(),
    };
    let queue = alice
        .step(publish.encode(CommandId(1)).unwrap(), clock, &mut entropy)
        .unwrap();
    let intent = alice
        .step(receipt_among_effects(queue), clock, &mut entropy)
        .unwrap();
    let controls = alice
        .step(receipt_among_effects(intent), clock, &mut entropy)
        .unwrap();
    let PersistOperation::CommitExact { state, .. } = checkpoint(&controls) else {
        panic!("two opening controls before first text")
    };
    let mut exact = Snapshot::decode(state).unwrap();
    let opening = exact.outbox[0].clone();
    let conv = &exact.conversations[&conv_id];
    assert_eq!(conv.emission.items.len(), 1);
    assert!(conv.publication_result(57).is_none());
    let entries = crate::receiver::verify_open_entry(
        &conv.knowledge,
        &opening.boxed,
        &[opening.position.epoch],
        opening.first_counter()..opening.first_counter() + 2,
        8,
    )
    .unwrap()
    .entries;
    let [fate, genesis] = entries.as_slice() else {
        panic!("one piece carrying DESIGNATE and PREKEY")
    };
    assert!(matches!(&fate.body, EntryBody::Fate(fate) if fate.winner.is_none()));
    assert!(fate.parents.is_empty());
    assert!(matches!(genesis.body, EntryBody::Prekey(_)));
    assert_eq!(genesis.parents, [fate.entry_id]);

    let next = conv
        .knowledge
        .clock
        .boundary(opening.position.epoch + 1)
        .unwrap();
    assert!(exact.erase_expired(next, Node::ttl()));
    let stale = &exact.conversations[&conv_id];
    assert!(matches!(
        stale.opening.as_ref().unwrap().local,
        LocalOpening::Failed(_)
    ));
    assert_eq!(stale.emission.items.len(), 1);
    assert!(stale.publication_result(57).is_none());

    let shelf = covering_read_shelf(opening.boxed.placement()).unwrap();
    alice
        .tenants
        .entry(shelf)
        .or_insert_with(|| Tenant::new(shelf, Node::ttl(), usize::MAX));
    open_write_gate(&mut alice, ring, shelf);
    let placement = alice
        .step(receipt_among_effects(controls), clock, &mut entropy)
        .unwrap();
    let (placed, _) = c16_checkpoint(&placement);
    assert_eq!(placed.conversations[&conv_id].emission.items.len(), 1);
    assert!(placed.outbox.is_empty());
    let intent = alice
        .step(receipt_among_effects(placement), clock, &mut entropy)
        .unwrap();
    let text = alice
        .step(receipt_among_effects(intent), clock, &mut entropy)
        .unwrap();
    let PersistOperation::CommitExact { state, .. } = checkpoint(&text) else {
        panic!("the ordinary text gets its own exact write after opening placement")
    };
    let sent = Snapshot::decode(state).unwrap();
    let text = &sent.outbox[0];
    assert_eq!(
        sent.conversations[&conv_id]
            .publication_result(57)
            .unwrap()
            .entry_id,
        text.entry_id
    );

    let received = replay_opening_box(&mut bob, &mut entropy, &text.boxed);
    assert!(
        !received
            .iter()
            .any(|event| matches!(event, NodeEvent::Message { .. }))
    );
    let before = &bob.state.conversations[&conv_id];
    assert!(!before.opening.as_ref().unwrap().blocked.is_empty());
    assert!(bob.state.batch.processing.contains_key(&text.boxed.id()));
    assert!(bob.requires_process(&text.boxed.body_hash()));
    let image = bob.state.encode(bob.config.state_limit).unwrap();
    let mut reopened = Node::new(bob.config).unwrap();
    assert!(
        reopened
            .step(Input::Restore(image), clock, &mut entropy)
            .unwrap()
            .is_empty()
    );

    let received = replay_opening_box(&mut reopened, &mut entropy, &opening.boxed);
    let mut progress = received.iter().filter_map(|event| match event {
        NodeEvent::ConversationChanged(state) => Some((state.peer_proven, state.peer_genesis)),
        NodeEvent::Message {
            entry_id, payload, ..
        } => {
            assert_eq!(
                (*entry_id, payload.as_slice()),
                (text.entry_id, b"first".as_slice())
            );
            Some((false, false))
        }
        _ => None,
    });
    assert_eq!(progress.next(), Some((true, false)));
    assert_eq!(progress.next(), Some((true, true)));
    assert_eq!(progress.next(), Some((false, false)));
    assert_eq!(progress.next(), None);
    assert!(reopened.state.batch.processing.is_empty());
    assert!(!reopened.requires_process(&text.boxed.body_hash()));
}

fn replay_opening_box(
    node: &mut Node,
    entropy: &mut Sequence,
    boxed: &VerifiedBox,
) -> Vec<NodeEvent> {
    node.next_batch.insert(
        boxed.id(),
        BodyWork {
            boxed: boxed.clone(),
            received: node.current_wall(),
            replay: false,
        },
    );
    let mut received = Vec::new();
    let mut effects = node.schedule_open_entries().unwrap();
    while !effects.is_empty() {
        let mut next = Vec::new();
        for effect in effects {
            match effect {
                Effect::Persist(request) => next.extend(
                    node.step(
                        persistence_receipt(vec![Effect::Persist(request)]),
                        node.last_clock,
                        entropy,
                    )
                    .unwrap(),
                ),
                Effect::ArmDeadline(deadline)
                    if node
                        .deadlines
                        .get(&deadline.token)
                        .is_some_and(Task::is_open_entries) =>
                {
                    next.extend(
                        node.step(Input::Deadline(deadline.token), node.last_clock, entropy)
                            .unwrap(),
                    );
                }
                Effect::Emit(event) => received.push(decode_event(&event).unwrap()),
                _ => {}
            }
        }
        effects = next;
    }
    received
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
    let genesis = node
        .step(persistence_receipt(persistence), clock, &mut entropy)
        .unwrap();
    assert!(node.tenants[&read].holds_exact(&drop.boxed));
    assert!(node.registration_lookups.contains_key(&(key, (paid, 17))));
    let conv_id = saved.accepted_knocks[0].accepted.keys.conv_id;
    let PersistOperation::ReserveIntent { scope, state, .. } = checkpoint(&genesis) else {
        panic!("reply placement releases the genesis intent")
    };
    assert_eq!(scope.conv_id, conv_id);
    assert_eq!(scope.count, 1);
    let reservation = Snapshot::decode(state).unwrap();
    assert!(reservation.conversations[&conv_id].prekeys.own.is_none());
    assert_eq!(
        node.validate_content_lane(conv_id),
        Err(CommandRejection::OpeningPending)
    );

    let signed = node
        .step(persistence_receipt(genesis), clock, &mut entropy)
        .unwrap();
    let PersistOperation::CommitExact { state, .. } = checkpoint(&signed) else {
        panic!("matching intent receipt must write an exact genesis")
    };
    let mut at_exact = Snapshot::decode(state).unwrap();
    let entry = &at_exact.outbox[0];
    let box_id = entry.boxed.id();
    let genesis_shelf = covering_read_shelf(entry.boxed.placement()).unwrap();
    let opened = crate::receiver::verify_open_entry(
        &at_exact.conversations[&conv_id].knowledge,
        &entry.boxed,
        &[entry.position.epoch],
        entry.first_counter()..entry.first_counter() + 1,
        8,
    )
    .unwrap();
    assert!(matches!(
        opened.entries[0].body,
        airgraph_wire::schema::EntryBody::Prekey(_)
    ));
    assert!(opened.entries[0].parents.is_empty());
    let expired = at_exact.conversations[&conv_id]
        .knowledge
        .clock
        .boundary(entry.position.epoch + 1)
        .unwrap();
    assert!(at_exact.erase_expired(expired, Node::ttl()));
    assert!(matches!(
        at_exact.conversations[&conv_id]
            .opening
            .as_ref()
            .unwrap()
            .local,
        crate::opening::LocalOpening::Failed(_)
    ));
    assert!(at_exact.outbox.is_empty());

    node.tenants
        .entry(genesis_shelf)
        .or_insert_with(|| Tenant::new(genesis_shelf, Node::ttl(), usize::MAX));
    open_write_gate(&mut node, key, genesis_shelf);
    let placing = node
        .step(persistence_receipt(signed), clock, &mut entropy)
        .unwrap();
    assert!(!placing.iter().any(|effect| matches!(effect,
        Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::ContentPlaced { .. })) )));
    let (placed, _) = c16_checkpoint(&placing);
    let conv = &placed.conversations[&conv_id];
    assert!(matches!(
        conv.opening.as_ref().unwrap().local,
        crate::opening::LocalOpening::Placed(_)
    ));
    assert!(placed.held.iter().any(|(_, boxed, _)| boxed.id() == box_id));
    node.step(persistence_receipt(placing), clock, &mut entropy)
        .unwrap();
    assert_eq!(node.validate_content_lane(conv_id), Ok(()));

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
    assert!(
        restored
            .held
            .iter()
            .any(|(_, boxed, _)| boxed.bytes() == drop.boxed.bytes())
    );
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
    let conv_id = saved.accepted_knocks[0].accepted.keys.conv_id;
    let original_epoch = saved.conversations[&conv_id]
        .opening
        .as_ref()
        .unwrap()
        .epoch0;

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
    let mut calendar = restored
        .step(Input::ClockAdvanced, restored.last_clock, &mut entropy)
        .unwrap();
    let mut last = original_epoch;
    loop {
        let PersistOperation::Erase { state, .. } = checkpoint(&calendar) else {
            panic!("restoring B across an epoch must erase old chain tips before resealing")
        };
        let advanced = Snapshot::decode(state).unwrap();
        assert_eq!(
            advanced.accepted_knocks[0]
                .drops()
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [0]
        );
        let conv = &advanced.conversations[&conv_id];
        let opening = conv.opening.as_ref().unwrap();
        assert_eq!(opening.epoch0, original_epoch);
        assert_eq!(opening.local, crate::opening::LocalOpening::Due);
        assert!(!opening.reply_placed);
        assert!(advanced.outbox.is_empty());
        let tick = conv.author.as_ref().unwrap().tip.epoch;
        assert!(tick > last);
        last = tick;
        calendar = restored
            .step(
                receipt_among_effects(calendar),
                restored.last_clock,
                &mut entropy,
            )
            .unwrap();
        if calendar
            .iter()
            .all(|effect| !matches!(effect, Effect::Persist(_)))
        {
            break;
        }
    }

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
    assert!(node.state.conversations.is_empty());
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
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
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
