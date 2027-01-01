use super::*;
use crate::first_contact::{
    KnockTerms, OutboundKnock, build_knock_thread, card_mailbox::seal_posting,
};
use crate::identity::{
    SelfIdentity, author_fingerprint, decode_shareable_card, encode_compact_card,
    provision_fresh_identity,
};
use airgraph_crypto::Secret;

mod gate;

// Placement and lifetime fixtures start at the already-promoted WAL.
pub(super) fn promoted_knock(
    node: &mut Node,
    text: &str,
    terms: KnockTerms,
    entropy: &mut Sequence,
) -> Effects {
    let (card, key) = decode_shareable_card(text).unwrap();
    let sender = node.state.self_identity.as_ref().unwrap();
    let thread = build_knock_thread(sender, card, &key, terms, entropy).unwrap();
    let now = node.current_wall();
    node.state
        .outbound_knocks
        .push(OutboundKnock::queued(now, thread));
    node.persist(AfterDurable::KnockQueued).unwrap()
}

fn identity(seed: u8) -> SelfIdentity {
    provision_fresh_identity(&Secret::new([seed; 32]), Secret::new([seed + 1; 32])).unwrap()
}

fn send(target: &SelfIdentity) -> Input {
    Command::SendKnock {
        card: encode_compact_card(&target.card()).unwrap(),
        terms: KnockTerms {
            epoch_hours: 8,
            window_hours: 96,
            intro: Some(b"hello".to_vec()),
        },
    }
    .encode(CommandId(1))
    .unwrap()
}

fn list(node: &mut Node, entropy: &mut Sequence) -> Knocks {
    let input = Command::ListKnocks.encode(CommandId(2)).unwrap();
    let effects = node.step(input, node.last_clock, entropy).unwrap();
    listed(&effects)
}

fn listed(effects: &[Effect]) -> Knocks {
    let [Effect::Emit(event)] = effects else {
        panic!("expected list")
    };
    assert_eq!(event.command, Some(CommandId(2)));
    let NodeEvent::Knocks(rows) = decode_event(event).unwrap() else {
        panic!("expected knocks")
    };
    rows
}

#[test]
fn knock_list_distinguishes_deadlines_from_a_not_yet_started_window() {
    use crate::first_contact::{M1_CARD_DEPTH, seal_knock_drop};
    use KnockDisposition::{Expired, Normal};
    let (mut sender, mut entropy, _, _) = pull_input();
    let (mut recipient, _, _, _) = pull_input();
    let alice = identity(1);
    let bob = identity(3);
    let terms = KnockTerms {
        epoch_hours: 8,
        window_hours: 1,
        intro: Some(b"hello".to_vec()),
    };
    let thread = build_knock_thread(
        &alice,
        bob.card(),
        bob.pq_companion().public_key(),
        terms,
        &mut entropy,
    )
    .unwrap();
    let boxed = seal_knock_drop(&thread, 0, M1_CARD_DEPTH, &mut entropy).unwrap();
    let at = |seconds| WallTime(Duration::from_secs(seconds));
    sender
        .state
        .outbound_knocks
        .push(OutboundKnock::queued(at(10), thread));
    let outbound = |node: &mut Node, now| {
        node.last_clock.wall = now;
        listed(&node.knock_output(CommandId(2)).unwrap()).outbound[0].disposition
    };
    assert_eq!(outbound(&mut sender, at(9)), Normal);
    assert_eq!(outbound(&mut sender, at(7200)), Normal);
    assert!(sender.state.outbound_knocks[0].record_release(0, at(30)));
    assert_eq!(outbound(&mut sender, at(29)), Normal);
    assert_eq!(outbound(&mut sender, at(3629)), Normal);
    let expired = Expired { retired: false };
    assert_eq!(outbound(&mut sender, at(3630)), expired);
    assert!(sender.state.outbound_knocks[0].close_window(at(3630)));
    assert_eq!(outbound(&mut sender, at(100)), expired);

    recipient.state.self_identity = Some(bob);
    recipient.last_clock.wall = at(40);
    let shelf = recipient.prepare_card_read(0).unwrap().unwrap();
    recipient.read_card_boxes(shelf, &[boxed]).unwrap();
    let id = recipient.state.inbound_knocks[0].opened.keys.thread_id;
    for (now, status) in [(3639, Normal), (3640, expired)] {
        recipient.last_clock.wall = at(now);
        let rows = list(&mut recipient, &mut entropy);
        assert_eq!(rows.inbound[0].disposition, status);
        assert_eq!(rows.inbound[0].intro.as_deref(), Some(b"hello".as_slice()));
    }
    assert_eq!(
        recipient.accept_knock(id, &mut entropy).unwrap_err(),
        StepError::CommandRejected(CommandRejection::KnockLifetimeOver)
    );
}

#[test]
fn knock_list_rejects_wrong_disposition_shape_tag_and_direction() {
    let event = |outbound: bool, fields: Vec<Value>| {
        let mut fields_by_kind = vec![
            Value::Uint(20),
            Value::Array(vec![]),
            Value::Array(vec![]),
            Value::Array(vec![]),
            Value::Array(vec![]),
        ];
        fields_by_kind[if outbound { 1 } else { 2 }] = Value::Array(vec![Value::Array(fields)]);
        Value::Array(fields_by_kind)
    };
    let fields = vec![b(&[1; 32]), b(&[2; 32]), Value::Null, Value::Uint(0)];
    for tag in 0..=3 {
        let mut row = fields.clone();
        row[3] = Value::Uint(tag);
        let value = event(true, row.clone());
        assert_eq!(event_value(&decode_event_value(&value).unwrap()), value);
        if tag >= 2 {
            assert_eq!(
                decode_event_value(&event(false, row.clone())),
                Err(StepError::InvalidInput)
            );
            row[2] = b(b"fabricated");
            assert_eq!(
                decode_event_value(&event(true, row)),
                Err(StepError::InvalidInput)
            );
        }
    }
    let mut malformed = fields[..3].to_vec();
    assert_eq!(
        decode_event_value(&event(true, malformed.clone())),
        Err(StepError::InvalidInput)
    );
    for invalid in [Value::Null, Value::Bool(false), Value::Uint(4)] {
        malformed.push(invalid);
        assert_eq!(
            decode_event_value(&event(true, malformed.clone())),
            Err(StepError::InvalidInput)
        );
        malformed.pop();
    }
    malformed.extend([Value::Uint(0), Value::Null]);
    assert_eq!(
        decode_event_value(&event(true, malformed)),
        Err(StepError::InvalidInput)
    );
}

fn cancel(request_id: NodeId) -> Input {
    Command::CancelKnock { request_id }
        .encode(CommandId(3))
        .unwrap()
}

#[test]
fn compact_intent_waits_without_keys_reopens_lists_and_cancels_by_request_only() {
    let (mut node, mut entropy, _, _) = pull_input();
    node.state.self_identity = Some(identity(1));
    let bob = identity(3);
    let now = node.last_clock;
    let before = entropy.0;
    let write = node.step(send(&bob), now, &mut entropy).unwrap();
    assert_eq!(entropy.0, before + 1, "only a local request ID");
    let saved = phase2_checkpoint(&write);
    assert!(saved.outbound_knocks.is_empty());
    assert_eq!(saved.pending_contacts.len(), 1);
    let pending = &saved.pending_contacts[0];
    let id = pending.request_id;
    let row = pending.value();
    let fields = tuple(&row, 6).unwrap();
    assert_eq!(fields[2], Value::Null, "compact intent has no supplied key");
    assert_eq!(fields[5], Value::Null);
    assert_eq!(pending.path.card(), bob.card());
    assert!(!write.iter().any(|effect| matches!(effect, Effect::Emit(_))));
    let durable = node
        .step(persistence_receipt(write), now, &mut entropy)
        .unwrap();
    let reply = assert_local_knock_admission(&node, &durable, CommandId(1), id);
    let tag = Value::Uint(27);
    assert_eq!(event_value(&reply), Value::Array(vec![tag.clone(), b(&id)]));
    for malformed in [
        vec![tag.clone()],
        vec![tag.clone(), b(&id), Value::Null],
        vec![tag, b(&id[..31])],
    ] {
        assert_eq!(
            decode_event_value(&Value::Array(malformed)),
            Err(StepError::InvalidInput)
        );
    }
    let rows = list(&mut node, &mut entropy);
    assert!(rows.links.is_empty());
    assert!(rows.outbound.is_empty() && rows.inbound.is_empty());
    assert_eq!(
        rows.waiting,
        [WaitingContact {
            request_id: id,
            persona_fingerprint: author_fingerprint(&bob.card().persona_pub).unwrap(),
            intro: Some(b"hello".to_vec()),
            status: ContactStatus::Checking,
        }]
    );
    let epoch = Node::network_epoch(now);
    let sweep = pending.sweep(epoch).unwrap();
    let write = node
        .finish_pending_contact(id, sweep, &mut entropy)
        .unwrap();
    let saved = phase2_checkpoint(&write);
    assert!(saved.outbound_knocks.is_empty());
    let mut reopened = Node::new(node.config).unwrap();
    let image = saved
        .encode_reference_state(reopened.config.state_limit)
        .unwrap();
    reopened
        .step(Input::Restore(image), now, &mut entropy)
        .unwrap();
    let rows = list(&mut reopened, &mut entropy);
    assert_eq!(rows.waiting[0].request_id, id);
    assert_eq!(rows.waiting[0].status, ContactStatus::Unavailable);
    assert_eq!(
        reopened
            .step(cancel([99; 32]), now, &mut entropy)
            .unwrap_err(),
        StepError::CommandRejected(CommandRejection::KnockRejected)
    );
    let stale = reopened.state.pending_contacts[0].sweep(epoch).unwrap();
    let write = reopened.step(cancel(id), now, &mut entropy).unwrap();
    assert!(phase2_checkpoint(&write).pending_contacts.is_empty());
    reopened
        .step(persistence_receipt(write), now, &mut entropy)
        .unwrap();
    assert!(list(&mut reopened, &mut entropy).waiting.is_empty());
    assert!(
        reopened
            .finish_pending_contact(id, stale, &mut entropy)
            .is_err()
    );
    assert!(reopened.state.outbound_knocks.is_empty());
    assert!(matches!(
        decode_command_value(&Value::Array(vec![Value::Uint(15)])),
        Ok(Command::ListConversationStates)
    ));
    assert!(decode_command_value(&Value::Array(vec![Value::Uint(15), b(&id)])).is_err());
    assert!(decode_command_value(&Value::Array(vec![Value::Uint(17)])).is_err());
    assert!(matches!(
        decode_command_value(&Value::Array(vec![Value::Uint(17), b(&id)])),
        Ok(Command::CancelKnock { request_id }) if request_id == id
    ));
}

#[test]
fn compact_intent_promotes_only_from_its_current_mailbox_and_preserves_the_wal() {
    let (mut node, mut entropy, _, _) = pull_input();
    node.state.self_identity = Some(identity(1));
    let bob = identity(3);
    let now = node.last_clock;
    let epoch = Node::network_epoch(now);
    let write = node.step(send(&bob), now, &mut entropy).unwrap();
    node.step(persistence_receipt(write), now, &mut entropy)
        .unwrap();
    let request = &node.state.pending_contacts[0];
    let id = request.request_id;
    let mut current = request.sweep(epoch).unwrap();
    let stale = request.sweep(epoch + 1).unwrap();
    assert!(
        node.finish_pending_contact(id, stale, &mut entropy)
            .is_err()
    );
    assert!(node.state.outbound_knocks.is_empty());
    let posting = seal_posting(&bob, 1, epoch, &mut entropy).unwrap();
    current.observe(&posting).unwrap();
    let write = node
        .finish_pending_contact(id, current, &mut entropy)
        .unwrap();
    let saved = phase2_checkpoint(&write);
    assert!(saved.pending_contacts.is_empty());
    assert_eq!(saved.outbound_knocks.len(), 1);
    let row = &saved.outbound_knocks[0];
    assert_eq!(row.request_id, Some(id));
    assert_eq!(row.path.card(), bob.card());
    assert_eq!(row.path.generation(), None);
    assert_eq!(row.first_drop, None);
    assert_ne!(row.thread.keys.thread_id, id);
    assert!(node.copy_work.is_empty());
    node.step(persistence_receipt(write), now, &mut entropy)
        .unwrap();
    for unknown in [id, row.thread.keys.thread_id] {
        assert_eq!(
            node.step(cancel(unknown), now, &mut entropy).unwrap_err(),
            StepError::CommandRejected(CommandRejection::KnockRejected)
        );
    }
    let rows = list(&mut node, &mut entropy);
    assert!(rows.waiting.is_empty());
    assert_eq!(rows.outbound[0].thread_id, row.thread.keys.thread_id);
    assert_eq!(
        rows.links,
        [ContactLink {
            request_id: id,
            thread_id: row.thread.keys.thread_id
        }]
    );
    let Value::Array(mut fields) = row.value() else {
        unreachable!()
    };
    let sender = saved.self_identity.as_ref().unwrap();
    fields[12] = crate::first_contact::card_mailbox::ContactPath::new(identity(5).card())
        .unwrap()
        .value();
    assert!(OutboundKnock::restore(&Value::Array(fields.clone()), sender).is_err());
    fields.pop();
    assert!(OutboundKnock::restore(&Value::Array(fields), sender).is_err());
}

#[test]
fn invalid_or_duplicate_intents_never_enter_the_queue() {
    let (mut node, mut entropy, _, _) = pull_input();
    let now = node.last_clock;
    let alice = identity(1);
    let bob = identity(3);
    assert_eq!(
        node.step(send(&bob), now, &mut entropy).unwrap_err(),
        StepError::CommandRejected(CommandRejection::KnockRequiresIdentity)
    );
    let own = send(&alice);
    node.state.self_identity = Some(alice);
    let invalid = |window_hours, intro| {
        Command::SendKnock {
            card: encode_compact_card(&bob.card()).unwrap(),
            terms: KnockTerms {
                epoch_hours: 8,
                window_hours,
                intro,
            },
        }
        .encode(CommandId(4))
        .unwrap()
    };
    let before = entropy.0;
    for input in [own, invalid(0, None), invalid(1, Some(vec![0; 12_000]))] {
        assert_eq!(
            node.step(input, now, &mut entropy).unwrap_err(),
            StepError::CommandRejected(CommandRejection::KnockRejected)
        );
    }
    assert_eq!(entropy.0, before);
    assert!(node.state.pending_contacts.is_empty());
    let write = node.step(send(&bob), now, &mut entropy).unwrap();
    let mut saved = phase2_checkpoint(&write);
    node.step(persistence_receipt(write), now, &mut entropy)
        .unwrap();
    assert_eq!(
        node.step(send(&bob), now, &mut Sequence(before))
            .unwrap_err(),
        StepError::Entropy(EntropyError::Unavailable)
    );
    assert_eq!(node.state.pending_contacts.len(), 1);
    saved
        .pending_contacts
        .push(node.state.pending_contacts.pop().unwrap());
    assert!(Snapshot::decode(saved.encode(node.config.state_limit).unwrap()).is_err());
}
