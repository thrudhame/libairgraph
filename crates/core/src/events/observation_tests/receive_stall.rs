use super::*;

mod deadline_publication;

fn settle_receive_effects(
    node: &mut Node,
    entropy: &mut Sequence,
    effects: Effects,
    events: &mut Vec<NodeEvent>,
    armed: &mut BTreeMap<u64, DeadlineToken>,
) {
    let mut effects: VecDeque<_> = effects.into();
    while let Some(effect) = effects.pop_front() {
        match effect {
            Effect::Persist(request) => effects.extend(
                node.step(
                    Input::Durable(request.transaction),
                    node.last_clock,
                    entropy,
                )
                .unwrap(),
            ),
            Effect::Emit(event) => events.push(decode_event(&event).unwrap()),
            Effect::ArmDeadline(deadline)
                if matches!(
                    node.deadlines.get(&deadline.token),
                    Some(Task::OpenEntries | Task::RetryReceipt(_))
                ) =>
            {
                armed.insert(deadline.token.id.0, deadline.token);
            }
            Effect::CancelDeadline(token) => {
                armed.remove(&token.id.0);
            }
            _ => {}
        }
    }
}

// Service the same local receipt and due-token boundaries as the driver.
// Future network/calendar work is deliberately not advanced.
pub(super) fn drain_receive(
    node: &mut Node,
    entropy: &mut Sequence,
    effects: Effects,
) -> Vec<NodeEvent> {
    drain_receive_with_armed(node, entropy, effects, BTreeMap::new())
}

fn drain_receive_with_armed(
    node: &mut Node,
    entropy: &mut Sequence,
    effects: Effects,
    mut armed: BTreeMap<u64, DeadlineToken>,
) -> Vec<NodeEvent> {
    let mut effects = effects;
    let mut events = Vec::new();
    for _ in 0..10_000 {
        settle_receive_effects(node, entropy, effects, &mut events, &mut armed);
        let due = armed.values().copied().min_by_key(|token| token.id.0);
        let Some(token) = due else {
            return events;
        };
        armed.remove(&token.id.0);
        effects = node
            .step(Input::ClockAdvanced, node.last_clock, entropy)
            .unwrap();
        effects.extend(
            node.step(Input::Deadline(token), node.last_clock, entropy)
                .unwrap(),
        );
    }
    panic!("receive tasks did not reach quiescence");
}

#[test]
fn receive_stall_scan_recovers_a_pending_reoffer_without_a_deadline() {
    let (mut node, mut entropy, _, _) = pull_input();
    let knowledge = private_receive_fixture();
    let entries = r1_authored_entries(&knowledge, node.last_clock.wall, 10, 2, &mut entropy);
    node.state = Snapshot::with_conversation(knowledge, None);
    node.config.max_counter_trials = 8;
    node.hold_box((
        entries[0].boxed.placement(),
        entries[0].boxed.clone(),
        node.current_wall(),
    ));
    node.queue_received_box(&entries[0].boxed, &[], [0; 32]);
    let effects = node.schedule_open_entries().unwrap();
    let events = drain_receive(&mut node, &mut entropy, effects);
    assert!(events.iter().any(
        |event| matches!(event, NodeEvent::Message { entry_id, .. } if *entry_id == entries[0].entry_id)
    ));
    node.stage_receipt_retries().unwrap();
    // Model a lost deadline independently of the staging entry point.
    node.deadlines
        .retain(|_, task| !matches!(task, Task::RetryReceipt(_)));
    node.queue_received_box(&entries[1].boxed, &[], [0; 32]);
    let effects = node.schedule_open_entries().unwrap();
    let events = drain_receive(&mut node, &mut entropy, effects);
    assert_eq!(
        events
            .iter()
            .filter_map(|event| match event {
                NodeEvent::Message { entry_id, .. } => Some(*entry_id),
                _ => None,
            })
            .collect::<Vec<_>>(),
        entries
            .iter()
            .map(|entry| entry.entry_id)
            .collect::<Vec<_>>(),
        "the old receipt must be re-offered before the fresh message"
    );
    assert!(node.pending_open.is_empty());
    assert!(node.state.batch.remaining.is_none());
    assert!(node.state.batch.marker_durable);
}

fn next_interleaving(seed: &mut u64) -> usize {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed as usize
}

#[test]
fn receive_stall_random_interleavings_finish_both_streams() {
    for seed in 1..=24 {
        eprintln!("receive interleaving seed={seed}");
        let (mut node, mut entropy, _, _) = pull_input();
        let knowledge = private_receive_fixture();
        let entries: Vec<_> = [10, 20]
            .into_iter()
            .flat_map(|writer| {
                r1_authored_entries(&knowledge, node.last_clock.wall, writer, 4, &mut entropy)
            })
            .collect();
        node.state = Snapshot::with_conversation(knowledge, None);
        node.config.max_counter_trials = 2;
        node.config.state_limit = ByteLimit(1024 * 1024);
        let mut random = seed;
        let mut waiting: Vec<_> = (0..entries.len()).collect();
        let mut events = Vec::new();
        let mut armed = BTreeMap::<u64, DeadlineToken>::new();
        for turn in 0..96 {
            let choice = next_interleaving(&mut random);
            let effects = match choice % 4 {
                0 if !waiting.is_empty() => {
                    let index = waiting.remove((choice / 4) % waiting.len());
                    let entry = &entries[index];
                    node.hold_box((
                        entry.boxed.placement(),
                        entry.boxed.clone(),
                        node.current_wall(),
                    ));
                    node.queue_received_box(&entry.boxed, &[], [0; 32]);
                    node.schedule_open_entries().unwrap()
                }
                1 => {
                    let ids: Vec<_> = events
                        .iter()
                        .filter_map(|event| match event {
                            NodeEvent::Message { entry_id, .. } => Some(*entry_id),
                            _ => None,
                        })
                        .collect();
                    if ids.is_empty() {
                        Vec::new()
                    } else {
                        let input = Command::Acknowledge {
                            entry_id: ids[(choice / 4) % ids.len()],
                        }
                        .encode(CommandId(turn))
                        .unwrap();
                        node.step(input, node.last_clock, &mut entropy).unwrap()
                    }
                }
                2 => node.stage_receipt_retries().unwrap(),
                _ => {
                    let due: Vec<_> = armed.values().copied().collect();
                    if due.is_empty() {
                        Vec::new()
                    } else {
                        let token = due[(choice / 4) % due.len()];
                        armed.remove(&token.id.0);
                        let mut effects = node
                            .step(Input::ClockAdvanced, node.last_clock, &mut entropy)
                            .unwrap();
                        effects.extend(node.step(Input::Deadline(token), node.last_clock, &mut entropy).unwrap_or_else(|error| {
                            panic!("seed={seed} turn={turn} error={error:?} remaining={:?} processing={} pending={} bodies={} next={}",
                                node.state.batch.remaining, node.state.batch.processing.len(), node.pending_open.len(), node.batch_bodies.len(), node.next_batch.len())
                        }));
                        effects
                    }
                }
            };
            settle_receive_effects(&mut node, &mut entropy, effects, &mut events, &mut armed);
        }
        for index in waiting {
            let entry = &entries[index];
            node.hold_box((
                entry.boxed.placement(),
                entry.boxed.clone(),
                node.current_wall(),
            ));
            node.queue_received_box(&entry.boxed, &[], [0; 32]);
        }
        let effects = node.schedule_open_entries().unwrap();
        events.extend(drain_receive_with_armed(
            &mut node,
            &mut entropy,
            effects,
            armed,
        ));
        let delivered: BTreeSet<_> = events
            .iter()
            .filter_map(|event| match event {
                NodeEvent::Message { entry_id, .. } => Some(*entry_id),
                _ => None,
            })
            .collect();
        assert_eq!(
            delivered,
            entries.iter().map(|entry| entry.entry_id).collect(),
            "seed={seed}"
        );
        assert!(node.pending_open.is_empty(), "seed={seed}");
        assert!(node.state.batch.remaining.is_none(), "seed={seed}");
        assert!(node.state.batch.marker_durable, "seed={seed}");
    }
}

#[test]
fn receive_stall_unusable_reoffers_release_scanners_and_finish_the_marker() {
    for reason in [
        "body",
        "proof",
        "acknowledged",
        "unreadable",
        "forgotten",
        "empty",
    ] {
        let (mut node, mut entropy, _, _) = pull_input();
        let mut knowledge = private_receive_fixture();
        if reason == "forgotten" {
            let bytes = crate::identity::sign_knowledge_bundle(
                knowledge.conv_id,
                knowledge.generation,
                &knowledge.secret,
                knowledge.clock,
                &knowledge.writers,
                &airgraph_crypto::Secret::new([11; 32]),
                0,
            )
            .unwrap();
            let fingerprint =
                crate::identity::author_fingerprint(&knowledge.writers[0].cert.persona_pub)
                    .unwrap();
            knowledge = crate::identity::verify_import_bundle(&bytes, fingerprint, None).unwrap();
        }
        let conv_id = knowledge.conv_id;
        let entries = r1_authored_entries(&knowledge, node.last_clock.wall, 10, 2, &mut entropy);
        node.state = Snapshot::with_conversation(knowledge, None);
        node.config.max_counter_trials = 8;
        node.hold_box((
            entries[0].boxed.placement(),
            entries[0].boxed.clone(),
            node.current_wall(),
        ));
        node.queue_received_box(&entries[0].boxed, &[], [0; 32]);
        let effects = node.schedule_open_entries().unwrap();
        drain_receive(&mut node, &mut entropy, effects);
        let retry_effects = node.stage_receipt_retries().unwrap();
        let mut armed = BTreeMap::new();
        settle_receive_effects(
            &mut node,
            &mut entropy,
            retry_effects,
            &mut Vec::new(),
            &mut armed,
        );
        node.queue_received_box(&entries[1].boxed, &[], [0; 32]);
        r1_stage_scanners(&mut node, &mut entropy);
        // Park while the retry is armed, then make that original receipt
        // unusable before its due token is dispatched.
        let effects = c16_open_entries(&mut node, &mut entropy);
        assert!(effects.is_empty());
        match reason {
            "body" => node.state.held.clear(),
            "proof" => node.state.process_coverage = Default::default(),
            "acknowledged" => {
                let effects = node
                    .step(
                        Command::Acknowledge {
                            entry_id: entries[0].entry_id,
                        }
                        .encode(CommandId(1))
                        .unwrap(),
                        node.last_clock,
                        &mut entropy,
                    )
                    .unwrap();
                settle_receive_effects(
                    &mut node,
                    &mut entropy,
                    effects,
                    &mut Vec::new(),
                    &mut armed,
                );
            }
            "unreadable" => {
                for (_, boxed, _) in &mut node.state.held {
                    *boxed = boxed.archive_descriptor();
                }
            }
            "forgotten" => {
                let effects = node
                    .step(
                        Command::ForgetConversation { conv_id }
                            .encode(CommandId(1))
                            .unwrap(),
                        node.last_clock,
                        &mut entropy,
                    )
                    .unwrap();
                settle_receive_effects(
                    &mut node,
                    &mut entropy,
                    effects,
                    &mut Vec::new(),
                    &mut armed,
                );
            }
            "empty" => node.receipt_retries.clear(),
            _ => unreachable!(),
        }
        let events = drain_receive_with_armed(&mut node, &mut entropy, Vec::new(), armed);
        let delivered: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                NodeEvent::Message { entry_id, .. } => Some(*entry_id),
                _ => None,
            })
            .collect();
        let expected = if reason == "forgotten" {
            Vec::new()
        } else {
            vec![entries[1].entry_id]
        };
        assert_eq!(delivered, expected, "{reason}");
        assert!(node.receipt_retries.is_empty(), "{reason}");
        assert!(node.pending_open.is_empty(), "{reason}");
        assert!(node.state.batch.remaining.is_none(), "{reason}");
        assert!(node.state.batch.marker_durable, "{reason}");
    }
}
