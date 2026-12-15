use super::*;
use crate::author::CommittedEntry;
use crate::tenant::merge_membership_work;

fn fixture(rows: u8) -> (Node, Sequence, PullId, Shelf, CommittedEntry) {
    let (mut node, mut entropy, pull, _) = pull_input();
    node.online = true;
    node.last_clock.wall = WallTime(Duration::from_secs(2));
    node.config.tenant_capacity = usize::MAX;
    node.config.max_counter_trials = 16;
    let knowledge = private_receive_fixture();
    let entry = r1_authored_entries(&knowledge, node.current_wall(), 10, 1, &mut entropy)
        .pop()
        .unwrap();
    let shelf = Shelf::cut(node.kcontrol.read_depth(), entry.boxed.placement().key()).unwrap();
    node.state = Snapshot::with_conversation(knowledge, None);
    let ring = &mut node.rings.values_mut().next().unwrap().ring;
    assert!(ring.joined(ring.context()));
    assert!(ring.registrations_scheduled(ring.context()));
    for i in 0..rows {
        let boxed = VerifiedBox::inline([i; 32], shelf, vec![i]).into_archive();
        assert_ne!(boxed.id(), entry.boxed.id());
        node.hold_box((shelf, boxed, node.current_wall()));
    }
    node.restore_tenants();
    (node, entropy, pull, shelf, entry)
}

fn issue_get(node: &mut Node, entropy: &mut Sequence, id: PullId, shelf: Shelf) -> NetworkMetadata {
    let holder = holder_peer(9);
    let key = node.config.rings[0].key;
    let context = node.context_for(key).unwrap();
    wake_contact(node, key, holder);
    let mut pull = Pull::new(id, context, shelf, 0, node.config.levers, vec![]);
    pull.discover_members(&[holder.id], true);
    pull.index_issued(holder.id);
    pull.index_issued(node.peer_for(key).unwrap().id);
    pull.observe_listing(Listing {
        entries: vec![],
        holder: Some(holder.id),
    });
    node.pulls
        .insert(id, Discovery::new(Lookup::new(shelf.key(), vec![]), pull));
    let effects = node.advance_pulls(entropy).unwrap();
    let get = only_send(&effects);
    assert_eq!(get.metadata.recipient, holder);
    assert!(
        matches!(airgraph_wire::decode_verb(get.body.as_slice()).unwrap(),
        Verb::Get { shelf: requested, recognition: Recognition::Fingerprint(_) }
            if requested == shelf.placement())
    );
    get.metadata
}

fn answer_data(
    node: &mut Node,
    entropy: &mut Sequence,
    sent: NetworkMetadata,
    shelf: Shelf,
    boxed: &VerifiedBox,
) -> (Effects, (usize, usize)) {
    let ids: BTreeSet<_> = node
        .state
        .held
        .iter()
        .filter(|(held, _, _)| *held == shelf)
        .map(|(_, boxed, _)| boxed.id())
        .chain([boxed.id()])
        .collect();
    let snapshot = fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(ids)).unwrap());
    merge_membership_work::observe(|| {
        receive_answer(
            node,
            sent,
            Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot,
                boxes: vec![boxed.bytes().to_vec()],
            }),
            entropy,
        )
    })
}

#[test]
fn verified_one_box_data_does_not_walk_unrelated_holdings() {
    let work = [0, 64].map(|rows| {
        let (mut node, mut entropy, pull, shelf, entry) = fixture(rows);
        let sent = issue_get(&mut node, &mut entropy, pull, shelf);
        let (effects, work) = answer_data(&mut node, &mut entropy, sent, shelf, &entry.boxed);
        assert!(node.asks.ask(sent.request).is_none());
        assert!(
            !node.pulls.contains_key(&pull),
            "equal admitted DATA completes the pull"
        );
        let (saved, durable) = c16_checkpoint(&effects);
        assert!(matches!(effects.as_slice(), [Effect::Persist(_)]));
        assert_eq!(saved.held.len(), usize::from(rows) + 1);
        assert_eq!(
            saved.held.last(),
            Some(&(shelf, entry.boxed.clone(), entry.received))
        );
        let queued = &node.next_batch[&entry.boxed.id()];
        assert_eq!(queued.received, entry.received);
        assert_eq!(queued.boxed.bytes(), entry.boxed.bytes());
        let now = node.last_clock;
        let released = node.step(durable, now, &mut entropy).unwrap();
        assert!(p3_messages(&released).is_empty());
        r1_stage_scanners(&mut node, &mut entropy);
        let progress = c16_open_entries(&mut node, &mut entropy);
        assert!(matches!(progress.as_slice(), [Effect::Persist(_)]));
        let (saved, durable) = c16_checkpoint(&progress);
        let reader = &saved.conversations[&entry.conv_id];
        assert_eq!(
            saved
                .process_coverage
                .matching(&entry.boxed.body_hash(), &reader.knowledge)
                .unwrap()
                .received,
            entry.received
        );
        assert_eq!(
            p3_messages(&node.step(durable, now, &mut entropy).unwrap()),
            [(
                entry.conv_id,
                entry.entry_id,
                entry.position,
                r1_payload(10, 0)
            )]
        );
        work
    });
    eprintln!("DATA work (ID reads, list rows): {work:?}");
    assert_eq!(
        work[0], work[1],
        "DATA must not inspect/copy unrelated holdings"
    );
    assert_eq!(work[1].1, 0);
}

#[test]
fn own_placement_uses_exact_primary_and_waits_for_durability() {
    let work = [0, 64].map(|rows| {
        let (mut node, mut entropy, pull, shelf, entry) = fixture(rows);
        let key = node.config.rings[0].key;
        let context = node.context_for(key).unwrap();
        let mut released = Pull::new(pull, context, shelf, 0, node.config.levers, vec![]);
        assert!(released.release_own_writes(false, true));
        node.pulls.insert(
            pull,
            Discovery::new(Lookup::new(shelf.key(), vec![]), released),
        );
        node.state.transaction = entry.transaction;
        node.state.outbox.push(entry.clone());
        satisfy_fixture_ladder(&mut node, key, entry.boxed.placement());
        let (effects, work) =
            merge_membership_work::observe(|| reconcile_fixture_placement(&mut node, &mut entropy));
        assert_eq!(node.placed_outbox, BTreeSet::from([entry.transaction]));
        let checkpoint = node.checkpoint_placement(effects).unwrap();
        assert!(matches!(checkpoint.as_slice(), [Effect::Persist(_)]));
        let (saved, durable) = c16_checkpoint(&checkpoint);
        assert!(saved.outbox.is_empty());
        assert_eq!(saved.held.len(), usize::from(rows) + 1);
        assert_eq!(
            saved.held.last(),
            Some(&(shelf, entry.boxed.clone(), entry.received))
        );
        assert!(node.tenants[&shelf].holds_exact(&entry.boxed));
        let now = node.last_clock;
        assert!(
            node.step(Input::Durable(TransactionId(u64::MAX)), now, &mut entropy)
                .unwrap()
                .is_empty()
        );
        let placed = node.step(durable, now, &mut entropy).unwrap();
        let [Effect::Emit(event)] = placed.as_slice() else {
            panic!("expected one placement output: {placed:?}")
        };
        assert_eq!(
            decode_event(event).unwrap(),
            NodeEvent::ContentPlaced {
                conv_id: entry.conv_id,
                entry_id: entry.entry_id,
                blob_id: entry.boxed.id(),
                position: entry.position,
            }
        );
        work
    });
    eprintln!("placement work (ID reads, list rows): {work:?}");
    assert_eq!(
        work[0], work[1],
        "placement must not collect unrelated holders"
    );
    assert_eq!(work[1].1, 0);
}

#[test]
fn restored_additional_exact_owner_does_not_retire_own_journal() {
    let (mut node, mut entropy, pull, shelf, entry) = fixture(0);
    let primary = VerifiedBox::inline(entry.boxed.id(), shelf, vec![37]).into_archive();
    let mut state = std::mem::take(&mut node.state);
    state.held.extend([
        (shelf, primary, entry.received),
        (shelf, entry.boxed.archive_descriptor(), entry.received),
    ]);
    state.transaction = entry.transaction;
    state.outbox.push(entry.clone());
    node.online = false;
    node.restore_archive(state, node.last_clock).unwrap();
    node.online = true;
    let context = node.context_for(node.config.rings[0].key).unwrap();
    let mut released = Pull::new(pull, context, shelf, 0, node.config.levers, vec![]);
    assert!(released.release_own_writes(false, true));
    node.pulls.insert(
        pull,
        Discovery::new(Lookup::new(shelf.key(), vec![]), released),
    );
    assert!(node.tenants[&shelf].holds_exact(&entry.boxed));
    assert!(reconcile_fixture_placement(&mut node, &mut entropy).is_empty());
    assert!(node.placed_outbox.is_empty());
    assert_eq!(node.state.outbox[0].boxed.bytes(), entry.boxed.bytes());
    assert_eq!(node.state.held.len(), 2);
}

#[test]
fn no_room_reads_new_data_but_already_held_data_does_not_spend_a_slot() {
    for duplicate in [false, true] {
        let (mut node, mut entropy, pull, shelf, entry) = fixture(64);
        let original = WallTime(Duration::from_secs(1));
        let (held_shelf, held) = if duplicate {
            (shelf, entry.boxed.clone())
        } else {
            // The same protocol ID at another shelf is not a slot exemption
            // here, nor is a different body the original DATA receipt.
            let mut key = shelf.key();
            key[0] ^= 0x80;
            let other = Shelf::cut(shelf.depth(), key).unwrap();
            (
                other,
                VerifiedBox::inline(entry.boxed.id(), other, vec![37]).into_archive(),
            )
        };
        node.hold_box((held_shelf, held, original));
        node.restore_tenants();
        node.enable_request_observations();
        node.set_store_room(0, 1);
        let sent = issue_get(&mut node, &mut entropy, pull, shelf);
        let (effects, _) = answer_data(&mut node, &mut entropy, sent, shelf, &entry.boxed);
        assert!(node.asks.ask(sent.request).is_none());
        assert!(
            node.take_observations()
                .iter()
                .any(|observation| matches!(observation,
                    PolicyObservation::AskPath(path) if path.decision == if duplicate {
                        AskDecision::Answered(sent.request)
                    } else {
                        AskDecision::Failed(sent.request)
                    }
                ))
        );
        // Read-only new bytes still reach PROCESS, but an existing ID does
        // not renew its receipt, add a row, or schedule another PROCESS.
        if duplicate {
            assert!(node.next_batch.is_empty());
            assert_eq!(node.state.held.len(), 65);
            assert_eq!(node.state.held[64].2, original);
            assert!(
                effects
                    .iter()
                    .all(|effect| !matches!(effect, Effect::Persist(_)))
            );
        } else {
            assert_eq!(
                node.next_batch[&entry.boxed.id()].boxed.bytes(),
                entry.boxed.bytes()
            );
            assert_eq!(node.next_batch[&entry.boxed.id()].received, entry.received);
            let (saved, durable) = c16_checkpoint(&effects);
            assert_eq!(saved.held.len(), 65);
            assert!(!saved.held.iter().any(|(_, boxed, _)| boxed == &entry.boxed));
            let now = node.last_clock;
            assert!(p3_messages(&node.step(durable, now, &mut entropy).unwrap()).is_empty());
            r1_stage_scanners(&mut node, &mut entropy);
            let progress = c16_open_entries(&mut node, &mut entropy);
            assert_eq!(
                p3_messages(
                    &node
                        .step(persistence_receipt(progress), now, &mut entropy)
                        .unwrap()
                ),
                [(
                    entry.conv_id,
                    entry.entry_id,
                    entry.position,
                    r1_payload(10, 0)
                )]
            );
        }
    }
}

#[test]
fn restored_receipt_follows_first_surviving_exact_row_not_wall_sort_or_id() {
    let (mut node, mut entropy, _, shelf, entry) = fixture(0);
    node.online = false;
    let now = node.last_clock;
    let wall = |time| WallTime(Duration::from_secs(time));
    let a = entry.boxed;
    let b = VerifiedBox::inline(a.id(), a.placement(), vec![37]).into_archive();
    let a_descriptor = a.archive_descriptor();
    let mut state = Snapshot::default();
    state.held.extend([
        (shelf, a_descriptor.clone(), wall(2)),
        (shelf, a_descriptor.clone(), wall(1)),
        (shelf, b.clone(), wall(3)),
        (shelf, a_descriptor.clone(), wall(4)),
    ]);
    node.restore_archive(state, now).unwrap();
    let mut check =
        |cut, first_a: Option<u64>, held_b: Option<u64>, primary: Option<&VerifiedBox>| {
            if let Some(cut) = cut {
                node.calendar(
                    now.wall,
                    ClockSample {
                        wall: WallTime(Node::ttl() + wall(cut).0),
                        ..now
                    },
                    &mut entropy,
                )
                .unwrap();
            }
            let primary_body = node
                .tenants
                .get(&shelf)
                .and_then(|tenant| tenant.boxes().into_iter().next());
            assert_eq!(primary_body, primary);
            for (answer, expected, custody) in [(&a, first_a, &a_descriptor), (&b, held_b, &b)] {
                node.next_batch.clear();
                node.queue_received_box(answer, &[], [0; 32]);
                let queued = &node.next_batch[&answer.id()];
                assert_eq!(queued.received, expected.map_or(now.wall, wall));
                assert_eq!(
                    &queued.boxed,
                    if expected.is_some() { custody } else { answer }
                );
            }
        };
    check(None, Some(2), Some(3), Some(&a_descriptor));
    check(Some(1), Some(2), Some(3), Some(&a_descriptor));
    check(Some(2), Some(4), Some(3), Some(&b));
    check(Some(3), Some(4), None, Some(&a_descriptor));
    check(Some(4), None, None, None);
}
