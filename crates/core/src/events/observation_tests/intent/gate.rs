use super::*;
use crate::first_contact::{card_mailbox::forward_fixture, card_shelf, open_knock_drop};

mod succession;

fn fixture() -> (Node, Sequence, RingKey, SelfIdentity, Shelf) {
    let (mut node, entropy, key) = wake_node(2);
    node.state.self_identity = Some(identity(1));
    let target = identity(7);
    let shelf = card_shelf(&target.card(), 0, M1_CARD_DEPTH).unwrap();
    (node, entropy, key, target, shelf)
}

fn with_key(target: &SelfIdentity) -> Input {
    Command::SendKnock {
        card: target.export_card().unwrap(),
        terms: KnockTerms {
            epoch_hours: 8,
            window_hours: 96,
            intro: None,
        },
    }
    .encode(CommandId(4))
    .unwrap()
}

fn submit(node: &mut Node, entropy: &mut Sequence, input: Input) -> (NodeId, Effects) {
    let now = node.last_clock;
    let write = node.step(input, now, entropy).unwrap();
    let saved = phase2_checkpoint(&write);
    assert!(saved.outbound_knocks.is_empty());
    let id = saved.pending_contacts.last().unwrap().request_id;
    (
        id,
        node.step(persistence_receipt(write), now, entropy).unwrap(),
    )
}

fn lookup(effects: &Effects, key: RingKey, shelf: Shelf) -> NetworkMetadata {
    wake_requests(effects)
        .find_map(|(send, verb)| {
            (send.metadata.request.context.ring == key
                && matches!(verb, Verb::FindNode { target } if target == shelf.key()))
            .then_some(send.metadata)
        })
        .expect("remote shelf lookup")
}

fn get(effects: &Effects, shelf: Shelf) -> (NetworkMetadata, Recognition) {
    wake_requests(effects)
        .find_map(|(send, verb)| match verb {
            Verb::Get {
                shelf: asked,
                recognition,
            } if asked == shelf.placement() => Some((send.metadata, recognition)),
            _ => None,
        })
        .expect("holder GET")
}

fn discover(
    node: &mut Node,
    entropy: &mut Sequence,
    find: NetworkMetadata,
    shelf: Shelf,
) -> NetworkMetadata {
    let mut effects = receive_answer(node, find, Response::Nodes(vec![]), entropy);
    let index = wake_requests(&effects)
        .find_map(|(send, verb)| {
            matches!(verb, Verb::Index { shelf: asked, .. } if asked == shelf.placement())
                .then_some(send.metadata)
        })
        .expect("directory INDEX");
    effects.extend(receive_answer(
        node,
        index,
        Response::Listing {
            entries: vec![],
            holder: Some(index.recipient.id),
        },
        entropy,
    ));
    let (ask, recognition) = get(&effects, shelf);
    assert_eq!(
        recognition,
        Recognition::Fingerprint(empty_fingerprint().unwrap())
    );
    ask
}

fn page(shelf: Shelf, cut: &[&VerifiedBox], page: &[&VerifiedBox]) -> Response {
    let ids = cut.iter().map(|b| b.id()).collect::<BTreeSet<_>>();
    let snapshot = fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage(ids)).unwrap());
    Response::Data(Verb::Data {
        shelf: shelf.placement(),
        snapshot,
        boxes: page.iter().map(|b| b.bytes().to_vec()).collect(),
    })
}

#[test]
fn compact_gate_wait_wake_promotion_and_first_drop_each_obey_the_wal() {
    let (mut node, mut entropy, key, bob, shelf) = fixture();
    let (mut hub, _, _) = wake_node(61);
    wake_contact(&mut node, key, hub.peer_for(key).unwrap());
    let (id, start) = submit(&mut node, &mut entropy, send(&bob));
    let ask = discover(&mut node, &mut entropy, lookup(&start, key, shelf), shelf);
    let invalid = seal_posting(&bob, 1, 1, &mut entropy).unwrap();
    let write = receive_answer(&mut node, ask, page(shelf, &[], &[&invalid]), &mut entropy);
    let (saved, receipt) = c16_checkpoint(&write);
    assert!(saved.outbound_knocks.is_empty());
    assert_eq!(
        saved.pending_contacts[0].status(),
        ContactStatus::Unavailable
    );
    let now = node.last_clock;
    node.step(receipt, now, &mut entropy).unwrap();
    assert_eq!(list(&mut node, &mut entropy).waiting[0].request_id, id);
    assert!(node.pulls.is_empty());
    let idle = node.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
    assert!(idle.iter().all(|effect| matches!(effect,
        Effect::ArmDeadline(d) if matches!(node.deadlines[&d.token], Task::BookMaintenance(_))
    )));
    assert!(node.pulls.is_empty());
    let wake = b06_send_wake(&mut hub, key, node.peer_for(key).unwrap(), shelf, 1);
    let renewed = wake_deliver(&mut node, &mut entropy, &wake);
    let ask = discover(&mut node, &mut entropy, lookup(&renewed, key, shelf), shelf);
    let posting = seal_posting(&bob, 1, 0, &mut entropy).unwrap();
    let write = receive_answer(
        &mut node,
        ask,
        page(shelf, &[&posting], &[&posting]),
        &mut entropy,
    );
    assert!(wake_requests(&write).next().is_none());
    let (saved, receipt) = c16_checkpoint(&write);
    assert!(saved.pending_contacts.is_empty());
    let thread = &saved.outbound_knocks[0];
    assert!(thread.first_drop.is_none());
    let wrong = Input::Durable(TransactionId(saved.transaction.0 + 1));
    assert!(node.step(wrong, now, &mut entropy).unwrap().is_empty());
    assert!(node.copy_work.is_empty());
    let released = node.step(receipt, now, &mut entropy).unwrap();
    let checks = receive_answer(
        &mut node,
        lookup(&released, key, shelf),
        Response::Nodes(vec![]),
        &mut entropy,
    );
    let drop_write = receive_answer(
        &mut node,
        get(&checks, shelf).0,
        page(shelf, &[], &[]),
        &mut entropy,
    );
    assert!(wake_requests(&drop_write).all(|(_, verb)| !matches!(verb, Verb::Deposit { .. })));
    let (posted, receipt) = c16_checkpoint(&drop_write);
    assert!(posted.outbound_knocks[0].first_drop.is_some());
    let sent = node.step(receipt, now, &mut entropy).unwrap();
    let boxed = wake_requests(&sent)
        .find_map(|(_, verb)| match verb {
            Verb::Deposit { boxes, .. } => {
                Some(VerifiedBox::verify(boxes.into_iter().next().unwrap(), shelf).unwrap())
            }
            _ => None,
        })
        .expect("invitation deposit");
    let opened = open_knock_drop(&bob, 0, M1_CARD_DEPTH, &boxed).unwrap();
    assert_eq!(opened.keys.thread_id, thread.thread.keys.thread_id);
}

#[test]
fn compact_gate_shared_pull_cancellation_late_page_and_late_attach() {
    let (mut node, mut entropy, key, bob, shelf) = fixture();
    let (first, _) = submit(&mut node, &mut entropy, send(&bob));
    let (second, _) = submit(&mut node, &mut entropy, with_key(&bob));
    assert!(node.pulls.is_empty());
    wake_contact(&mut node, key, holder_peer(61));
    let now = node.last_clock;
    let start = node.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
    assert_eq!(node.pulls.len(), 1);
    let ask = discover(&mut node, &mut entropy, lookup(&start, key, shelf), shelf);
    let posting = seal_posting(&bob, 1, 0, &mut entropy).unwrap();
    let notice = forward_fixture(0, false, &mut entropy);
    let cut = [&posting, &notice];
    let next = receive_answer(&mut node, ask, page(shelf, &cut, &[&posting]), &mut entropy);
    let next_ask = get(&next, shelf).0;
    assert_ne!(ask.request, next_ask.request);
    let (late, _) = submit(&mut node, &mut entropy, send(&bob));
    let cancel_write = node.step(cancel(first), now, &mut entropy).unwrap();
    node.step(persistence_receipt(cancel_write), now, &mut entropy)
        .unwrap();
    assert_eq!(node.pulls.len(), 1);
    assert!(node.state.outbound_knocks.is_empty());
    let salt = [8; v0::BLOOM_SALT_BYTES];
    let retry = receive_answer(
        &mut node,
        next_ask,
        Response::RecognitionChallenge { salt },
        &mut entropy,
    );
    let (confirmation, Recognition::Bloom { bloom, .. }) = get(&retry, shelf) else {
        panic!("Bloom");
    };
    assert!(bloom.contains_digest(&hash_canonical(&bloom_preimage(&salt, &posting.id())).unwrap()));
    let write = receive_answer(
        &mut node,
        confirmation,
        page(shelf, &cut, &[&notice]),
        &mut entropy,
    );
    let (saved, receipt) = c16_checkpoint(&write);
    assert!(saved.outbound_knocks.is_empty());
    assert_eq!(saved.pending_contacts.len(), 2);
    let successor = &saved.pending_contacts[0];
    assert_eq!(successor.request_id, second);
    assert_eq!(successor.path.generation(), Some(2));
    assert_eq!(tuple(&successor.value(), 6).unwrap()[2], Value::Null);
    assert_eq!(saved.pending_contacts[1].request_id, late);
    assert_eq!(saved.pending_contacts[1].path.card(), bob.card());
    assert!(node.tenants.is_empty());
    let follow = node.step(receipt, now, &mut entropy).unwrap();
    let new_shelf = successor.sweep(0).unwrap().shelf();
    lookup(&follow, key, new_shelf);
    let fresh = discover(&mut node, &mut entropy, lookup(&follow, key, shelf), shelf);
    let write = receive_answer(&mut node, fresh, page(shelf, &cut, &cut), &mut entropy);
    let (saved, _) = c16_checkpoint(&write);
    assert_eq!(saved.pending_contacts[1].path, successor.path);
    assert!(saved.outbound_knocks.is_empty());
}

#[test]
fn compact_gate_shared_tenant_page_waits_for_admission_then_promotes_each_owner() {
    let (mut node, mut entropy, key, bob, shelf) = fixture();
    let now = node.last_clock;
    let (first, _) = submit(&mut node, &mut entropy, send(&bob));
    let (second, _) = submit(&mut node, &mut entropy, send(&bob));
    wake_contact(&mut node, key, holder_peer(61));
    let start = node.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
    let context = node.context_for(key).unwrap();
    let pull = node.active_reader_pull(context, shelf).unwrap();
    assert!(node.contact_gate.exclusive(pull));
    node.schedule_pulls(key, PullScope::BeforeWrite(shelf), &mut entropy)
        .unwrap();
    assert_eq!(node.active_reader_pull(context, shelf), Some(pull));
    assert!(!node.contact_gate.exclusive(pull));
    let ask = discover(&mut node, &mut entropy, lookup(&start, key, shelf), shelf);
    let posting = seal_posting(&bob, 1, 0, &mut entropy).unwrap();
    let admission = receive_answer(
        &mut node,
        ask,
        page(shelf, &[&posting], &[&posting]),
        &mut entropy,
    );
    let (saved, receipt) = c16_checkpoint(&admission);
    assert!(saved.outbound_knocks.is_empty());
    assert_eq!(saved.pending_contacts.len(), 2);
    assert!(saved.held.iter().any(|(_, b, _)| b.id() == posting.id()));
    let promotion = node.step(receipt, now, &mut entropy).unwrap();
    let (saved, receipt) = c16_checkpoint(&promotion);
    assert_eq!(saved.outbound_knocks.len(), 1);
    assert_eq!(saved.pending_contacts.len(), 1);
    assert!([first, second].contains(&saved.pending_contacts[0].request_id));
    let promotion = node.step(receipt, now, &mut entropy).unwrap();
    let (saved, _) = c16_checkpoint(&promotion);
    assert!(saved.pending_contacts.is_empty());
    assert_eq!(saved.outbound_knocks.len(), 2);
    assert_ne!(
        saved.outbound_knocks[0].thread.keys.thread_id,
        saved.outbound_knocks[1].thread.keys.thread_id
    );
}

#[test]
fn compact_gate_failed_wait_successor_or_conflict_checkpoint_preserves_the_request() {
    for notices in 0..=2 {
        let (mut node, mut entropy, _, bob, _) = fixture();
        let input = if notices == 0 {
            send(&bob)
        } else {
            with_key(&bob)
        };
        let (id, _) = submit(&mut node, &mut entropy, input);
        let request = &node.state.pending_contacts[0];
        let before = request.value();
        let mut sweep = request.sweep(0).unwrap();
        for i in 0..notices {
            sweep
                .observe(&forward_fixture(0, i == 1, &mut entropy))
                .unwrap();
        }
        node.config.state_limit = ByteLimit(1);
        assert!(
            node.finish_pending_contact(id, sweep, &mut entropy)
                .is_err()
        );
        assert!(node.pending.is_none());
        assert!(node.state.outbound_knocks.is_empty());
        assert_eq!(node.state.pending_contacts[0].value(), before);
        assert!(node.copy_work.is_empty());
    }
}

#[test]
fn compact_gate_waits_for_every_ready_ring_and_rejects_a_late_conflict() {
    let (mut node, mut entropy, key, bob, shelf) = fixture();
    let other = RingKey {
        connection: ConnectionId(2),
        ..key
    };
    node.config.rings.push(RingConfig {
        key: other,
        pointer: holder_peer(3).pointer,
        seeds: vec![],
    });
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    for (ring, peer) in [(key, holder_peer(61)), (other, holder_peer(62))] {
        let work = &mut node.rings.get_mut(&ring).unwrap().ring;
        assert!(work.joined(work.context()));
        assert!(work.registrations_scheduled(work.context()));
        wake_contact(&mut node, ring, peer);
    }
    let (_, start) = submit(&mut node, &mut entropy, with_key(&bob));
    let first = discover(&mut node, &mut entropy, lookup(&start, key, shelf), shelf);
    let last = discover(&mut node, &mut entropy, lookup(&start, other, shelf), shelf);
    let a = forward_fixture(0, false, &mut entropy);
    let b = forward_fixture(0, true, &mut entropy);
    let early = receive_answer(&mut node, first, page(shelf, &[&a], &[&a]), &mut entropy);
    assert!(!early.iter().any(|e| matches!(e, Effect::Persist(_))));
    assert!(node.state.outbound_knocks.is_empty());
    assert_eq!(node.state.pending_contacts[0].path.card(), bob.card());
    let late = receive_answer(&mut node, last, page(shelf, &[&b], &[&b]), &mut entropy);
    let (saved, receipt) = c16_checkpoint(&late);
    assert!(saved.outbound_knocks.is_empty());
    assert!(saved.pending_contacts[0].conflict().is_some());
    node.step(receipt, node.last_clock, &mut entropy).unwrap();
    assert_eq!(
        list(&mut node, &mut entropy).waiting[0].status,
        ContactStatus::Conflict
    );
    assert!(!node.contact_gate.has_pulls());
}

#[test]
fn compact_gate_rematerializes_an_archived_key_without_reusing_tenant_recognition() {
    let (mut node, mut entropy, key, bob, shelf) = fixture();
    let posting = seal_posting(&bob, 1, 0, &mut entropy).unwrap();
    let now = node.last_clock;
    let write = node.step(send(&bob), now, &mut entropy).unwrap();
    wake_contact(&mut node, key, holder_peer(61));
    node.new_archive_boxes = Some(Vec::new());
    node.hold_box((shelf, posting.archive_descriptor(), now.wall));
    node.restore_tenants();
    assert_ne!(
        node.fingerprint(key, shelf).unwrap(),
        empty_fingerprint().unwrap()
    );
    let mut reads = 0;
    let start = node
        .step_with_archive(persistence_receipt(write), now, &mut entropy, &mut |hash| {
            assert_eq!(hash, posting.body_hash());
            reads += 1;
            Some(posting.bytes().to_vec())
        })
        .unwrap();
    assert!(reads > 0);
    let ask = discover(&mut node, &mut entropy, lookup(&start, key, shelf), shelf);
    let promoted = receive_answer(&mut node, ask, page(shelf, &[], &[]), &mut entropy);
    assert!(promoted.iter().any(|e| matches!(e, Effect::Persist(_))));
    assert!(node.state.pending_contacts.is_empty());
    assert_eq!(node.state.outbound_knocks[0].thread.recipient, bob.card());
}

#[test]
fn compact_gate_unanswered_discovery_never_promotes_and_cadence_retries() {
    let (mut node, mut entropy, key, bob, shelf) = fixture();
    wake_contact(&mut node, key, holder_peer(61));
    let (id, start) = submit(&mut node, &mut entropy, with_key(&bob));
    let find = lookup(&start, key, shelf);
    let now = node.last_clock;
    let fail = Input::NetworkCompletion(NetworkCompletion {
        metadata: find,
        outcome: NetworkOutcome::GaveUp,
    });
    node.step(fail, now, &mut entropy).unwrap();
    assert!(!node.contact_gate.has_pulls());
    assert!(node.state.outbound_knocks.is_empty());
    assert_eq!(
        node.state.pending_contacts[0].status(),
        ContactStatus::Checking
    );
    wake_contact(&mut node, key, holder_peer(61));
    let Effect::ArmDeadline(cadence) = node.arm_pull_cadence(Duration::ZERO).unwrap() else {
        unreachable!()
    };
    let retry = node
        .step(Input::Deadline(cadence.token), now, &mut entropy)
        .unwrap();
    let fresh = lookup(&retry, key, shelf);
    assert_ne!(fresh.request, find.request);
    let ask = discover(&mut node, &mut entropy, fresh, shelf);
    let write = node.step(cancel(id), now, &mut entropy).unwrap();
    node.step(persistence_receipt(write), now, &mut entropy)
        .unwrap();
    assert!(!node.contact_gate.has_pulls());
    receive_answer(&mut node, ask, page(shelf, &[], &[]), &mut entropy);
    assert!(node.state.pending_contacts.is_empty());
    assert!(node.state.outbound_knocks.is_empty());
}

#[test]
fn compact_gate_epoch_turn_discards_the_old_key_and_restarts_on_rejoin() {
    let (mut node, mut entropy, key, bob, shelf) = fixture();
    wake_contact(&mut node, key, holder_peer(61));
    let (id, start) = submit(&mut node, &mut entropy, send(&bob));
    let ask = discover(&mut node, &mut entropy, lookup(&start, key, shelf), shelf);
    let posting = seal_posting(&bob, 1, 0, &mut entropy).unwrap();
    let notice = forward_fixture(0, false, &mut entropy);
    let next = receive_answer(
        &mut node,
        ask,
        page(shelf, &[&posting, &notice], &[&posting]),
        &mut entropy,
    );
    let stale = get(&next, shelf).0;
    let turn = ClockSample {
        wall: WallTime(Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600)),
        ..node.last_clock
    };
    let moved = node.step(Input::ClockAdvanced, turn, &mut entropy).unwrap();
    let armed = node
        .step(persistence_receipt(moved), turn, &mut entropy)
        .unwrap();
    let join = armed.into_iter().find_map(|effect| match effect {
        Effect::ArmDeadline(d) if matches!(node.deadlines[&d.token], Task::Join(ring) if ring == key) => Some(d),
        _ => None,
    }).unwrap();
    let DeadlineAt::Calendar(wall) = join.at else {
        unreachable!()
    };
    let joining = node
        .step(
            Input::Deadline(join.token),
            ClockSample { wall, ..turn },
            &mut entropy,
        )
        .unwrap();
    let (probe, _) = wake_requests(&joining)
        .find(|(_, verb)| matches!(verb, Verb::FindNode { .. }))
        .unwrap();
    let ready = receive_answer(
        &mut node,
        NetworkMetadata {
            recipient: holder_peer(61),
            ..probe.metadata
        },
        Response::Nodes(vec![]),
        &mut entropy,
    );
    let next_shelf = card_shelf(&bob.card(), 1, M1_CARD_DEPTH).unwrap();
    let fresh = lookup(&ready, key, next_shelf);
    assert_ne!(stale.request.context, fresh.request.context);
    receive_answer(&mut node, stale, page(shelf, &[], &[]), &mut entropy);
    let ask = discover(&mut node, &mut entropy, fresh, next_shelf);
    let write = receive_answer(&mut node, ask, page(next_shelf, &[], &[]), &mut entropy);
    let (saved, _) = c16_checkpoint(&write);
    assert!(saved.outbound_knocks.is_empty());
    assert_eq!(saved.pending_contacts[0].request_id, id);
    assert_eq!(
        saved.pending_contacts[0].status(),
        ContactStatus::Unavailable
    );
}
