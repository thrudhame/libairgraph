use super::*;
use crate::contract::EntropyError;

fn unacknowledged_receipts() -> (Node, Sequence, Vec<crate::author::CommittedEntry>) {
    let (mut node, mut entropy, _, _) = pull_input();
    let knowledge = private_receive_fixture();
    let entries = r1_authored_entries(&knowledge, node.last_clock.wall, 10, 3, &mut entropy);
    node.state = Snapshot::with_conversation(knowledge, None);
    node.config.max_counter_trials = 8;
    node.config.state_limit = ByteLimit(1024 * 1024);
    for entry in &entries[..2] {
        node.hold_box((
            entry.boxed.placement(),
            entry.boxed.clone(),
            node.current_wall(),
        ));
        node.queue_received_box(&entry.boxed, &[], [0; 32]);
    }
    let effects = node.schedule_open_entries().unwrap();
    let events = drain_receive(&mut node, &mut entropy, effects);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, NodeEvent::Message { .. }))
            .count(),
        2
    );
    (node, entropy, entries)
}

fn add_unreadable_journal(node: &mut Node, entry: &crate::author::CommittedEntry) {
    let mut entry = entry.clone();
    entry.boxed = entry.boxed.archive_descriptor();
    node.state.outbox.push(entry);
}

struct FailAfter {
    remaining: usize,
    sequence: Sequence,
}

impl Entropy for FailAfter {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        if self.remaining == 0 {
            return Err(EntropyError::Unavailable);
        }
        self.remaining -= 1;
        self.sequence.fill(destination)
    }
}

fn fire_receive(
    node: &mut Node,
    entropy: &mut dyn Entropy,
    armed: &mut BTreeMap<u64, DeadlineToken>,
    retry: bool,
) -> Result<Effects, StepError> {
    let token = *armed
        .values()
        .find(|token| {
            node.deadlines.get(token).is_some_and(|task| {
                if retry {
                    matches!(task, Task::RetryReceipt(_))
                } else {
                    matches!(task, Task::OpenEntries)
                }
            })
        })
        .expect("the driver received the requested lane's arming effect");
    armed.remove(&token.id.0);
    node.step(Input::Deadline(token), node.last_clock, entropy)
}

#[test]
fn p4_failed_body_staging_allows_a_later_reoffer_to_fire() {
    let (mut node, mut entropy, entries) = unacknowledged_receipts();
    add_unreadable_journal(&mut node, &entries[2]);
    let mut reads = Vec::new();
    let failed = node.stage_retained_entries(true, None, &mut |hash| {
        reads.push(hash);
        None
    });
    assert!(matches!(failed, Err(StepError::InvalidInput)));
    assert_eq!(reads, [entries[2].boxed.body_hash()]);
    let effects = node.stage_receipt_retries().unwrap();
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::ArmDeadline(_))),
        "failed body staging must not leave a phantom retry that suppresses its replacement"
    );
    let events = drain_receive(&mut node, &mut entropy, effects);
    let offered: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            NodeEvent::Message { entry_id, .. } => Some(*entry_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        offered,
        entries[..2]
            .iter()
            .map(|entry| entry.entry_id)
            .collect::<Vec<_>>()
    );
    assert!(node.receipt_retries.is_empty());
}

#[test]
fn p4_failed_node_steps_leave_only_receive_deadlines_the_driver_has() {
    let mut violations = Vec::new();
    for case in [
        "stage-body",
        "start-tail",
        "seal",
        "probe",
        "scan",
        "released",
        "retry",
        "published-control",
    ] {
        let (mut node, mut entropy, entries) = unacknowledged_receipts();
        let mut armed = BTreeMap::new();
        let mut ignored = Vec::new();
        let failed = if matches!(case, "stage-body" | "start-tail") {
            if case == "stage-body" {
                add_unreadable_journal(&mut node, &entries[2]);
            }
            let effects = node
                .step(
                    Command::Start.encode(CommandId(1)).unwrap(),
                    node.last_clock,
                    &mut entropy,
                )
                .unwrap();
            let receipt = persistence_receipt(effects);
            if case == "start-tail" {
                node.step(
                    receipt,
                    node.last_clock,
                    &mut FailAfter {
                        remaining: 1,
                        sequence: Sequence(71),
                    },
                )
            } else {
                node.step_with_archive(receipt, node.last_clock, &mut entropy, &mut |_| None)
            }
        } else {
            if matches!(case, "retry" | "published-control") {
                let effects = node.stage_receipt_retries().unwrap();
                settle_receive_effects(&mut node, &mut entropy, effects, &mut ignored, &mut armed);
            }
            node.queue_received_box(&entries[2].boxed, &[], [0; 32]);
            let effects = node.schedule_open_entries().unwrap();
            settle_receive_effects(&mut node, &mut entropy, effects, &mut ignored, &mut armed);
            if matches!(case, "seal" | "published-control") {
                node.config.state_limit = ByteLimit(1);
                fire_receive(&mut node, &mut entropy, &mut armed, false)
            } else {
                let seal = fire_receive(&mut node, &mut entropy, &mut armed, false).unwrap();
                if case == "released" {
                    // This OpenEntries arm was created in an earlier successful
                    // step but still belongs to the unreleased durable tail.
                    let queued = Command::ImportBundle {
                        bytes: Vec::new(),
                        author_fingerprint: [0; 32],
                    }
                    .encode(CommandId(2))
                    .unwrap();
                    assert!(
                        node.step(queued, node.last_clock, &mut entropy)
                            .unwrap()
                            .is_empty()
                    );
                    node.step(persistence_receipt(seal), node.last_clock, &mut entropy)
                } else {
                    settle_receive_effects(&mut node, &mut entropy, seal, &mut ignored, &mut armed);
                    if case == "probe" {
                        node.config.state_limit = ByteLimit(1);
                        fire_receive(&mut node, &mut entropy, &mut armed, false)
                    } else {
                        let probe =
                            fire_receive(&mut node, &mut entropy, &mut armed, false).unwrap();
                        settle_receive_effects(
                            &mut node,
                            &mut entropy,
                            probe,
                            &mut ignored,
                            &mut armed,
                        );
                        if case == "retry" {
                            let parked =
                                fire_receive(&mut node, &mut entropy, &mut armed, false).unwrap();
                            assert!(parked.is_empty());
                            // The successor retry arm succeeds, then the scan
                            // arm exhausts the existing monotone ID space.
                            node.next_deadline = u64::MAX - 1;
                            fire_receive(&mut node, &mut entropy, &mut armed, true)
                        } else {
                            node.config.state_limit = ByteLimit(1);
                            fire_receive(&mut node, &mut entropy, &mut armed, false)
                        }
                    }
                }
            }
        };
        assert!(
            failed.is_err(),
            "{case}: fixture must exercise a failed public step"
        );
        let phantom: Vec<_> = node
            .deadlines
            .iter()
            .filter_map(|(token, task)| {
                (matches!(task, Task::OpenEntries | Task::RetryReceipt(_))
                    && !armed.contains_key(&token.id.0))
                .then_some((token.id.0, format!("{task:?}")))
            })
            .collect();
        if !phantom.is_empty() {
            violations.push((case, phantom));
        }
        if case == "published-control" {
            assert!(
                armed
                    .values()
                    .all(|token| node.deadlines.contains_key(token)),
                "an already published, unfired retry must survive a different lane's error"
            );
        }
    }
    assert!(
        violations.is_empty(),
        "receive tasks without published ArmDeadline effects after errors: {violations:?}"
    );
}

#[test]
fn p4_rollback_preserves_a_still_held_write_other_tasks_and_allocated_ids() {
    let (mut node, mut entropy, entries) = unacknowledged_receipts();
    let mut armed = BTreeMap::new();
    node.queue_received_box(&entries[2].boxed, &[], [0; 32]);
    let effects = node.schedule_open_entries().unwrap();
    settle_receive_effects(
        &mut node,
        &mut entropy,
        effects,
        &mut Vec::new(),
        &mut armed,
    );
    let seal = fire_receive(&mut node, &mut entropy, &mut armed, false).unwrap();
    let held = *node
        .deadlines
        .iter()
        .find(|(_, task)| matches!(task, Task::OpenEntries))
        .unwrap()
        .0;
    let checkpoint = node.receive_deadline_checkpoint();
    let unrelated = node
        .arm(DeadlineScope::Node, node.current_wall(), Task::Census(0))
        .unwrap();
    let Effect::ArmDeadline(unrelated) = unrelated else {
        unreachable!()
    };
    let retry = node.stage_receipt_retries().unwrap();
    let Effect::ArmDeadline(retry) = &retry[0] else {
        panic!("staged retry")
    };
    let retry = retry.token;
    let next = node.next_deadline;
    node.rollback_receive_deadlines(checkpoint);
    assert!(
        node.deadlines.contains_key(&held),
        "the original write still owns this arm"
    );
    assert!(
        node.deadlines.contains_key(&unrelated.token),
        "no other lane is rolled back"
    );
    assert!(!node.deadlines.contains_key(&retry));
    assert_eq!(
        node.next_deadline, next,
        "failed steps never reuse deadline IDs"
    );
    let released = node
        .step(persistence_receipt(seal), node.last_clock, &mut entropy)
        .unwrap();
    assert!(
        released.iter().any(
            |effect| matches!(effect, Effect::ArmDeadline(deadline) if deadline.token == held)
        )
    );
    let events = drain_receive(&mut node, &mut entropy, released);
    assert!(events.iter().any(|event| matches!(event, NodeEvent::Message { entry_id, .. } if *entry_id == entries[2].entry_id)));
    assert!(node.state.batch.marker_durable);
}
