use super::*;
use airgraph_core::events::EmissionPolicy;
use kernel::{Kernel, Trace};

const ID: [u8; 32] = [6; 32];

fn set(kernel: &mut Kernel, policy: EmissionPolicy) {
    kernel.command(
        0,
        Command::SetEmissionPolicy {
            conv_id: ID,
            policy,
        },
    );
    kernel.drain_current();
}

fn publish(kernel: &mut Kernel, payload: &[u8]) {
    kernel.command(
        0,
        Command::PublishTo {
            conv_id: ID,
            payload: payload.to_vec(),
        },
    );
    kernel.drain_current();
}

fn set_wall(kernel: &mut Kernel, seconds: u64) {
    kernel.clock.wall = wall(seconds);
    kernel.input(0, Input::ClockAdvanced);
    kernel.drain_current();
}

fn open_local(state: &Snapshot, entry: &airgraph_core::author::CommittedEntry) -> OpenedPiece {
    verify_open_entry(
        knowledge(state),
        &entry.boxed,
        &[entry.position.epoch],
        entry.first_counter()..entry.position.counter + 1,
        8,
    )
    .unwrap()
}

fn batch_kernel() -> (tempfile::TempDir, Kernel) {
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![snapshot(7)], wall(72000));
    set(
        &mut kernel,
        EmissionPolicy::Batch {
            max_entries: 3,
            max_wait_secs: 60,
        },
    );
    for payload in [b"a", b"b"] {
        publish(&mut kernel, payload);
        let state = kernel.recovered(0);
        assert!(state.outbox.is_empty());
        assert!(state.held.is_empty());
        assert!(author(&state).high_water().is_none());
    }
    publish(&mut kernel, b"c");
    (root, kernel)
}

fn make_batch() -> (Snapshot, airgraph_core::author::CommittedEntry) {
    let (_root, kernel) = batch_kernel();
    let mut state = kernel.recovered(0);
    assert_eq!(state.outbox.len(), 1);
    let entry = state.outbox.pop().unwrap();
    (state, entry)
}

#[test]
fn ea4_three_members_share_one_box_and_deliver_in_order() {
    let (_root, mut writer) = batch_kernel();
    let state = writer.recovered(0);
    let [entry] = state.outbox.as_slice() else {
        panic!("expected one exact box")
    };
    let piece = open_local(&state, entry);
    assert_eq!(entry.count(), 3);
    assert_eq!(
        piece
            .entries
            .iter()
            .map(|e| e.content().unwrap())
            .collect::<Vec<_>>(),
        [b"a", b"b", b"c"]
    );
    assert!(piece.entries[0].parents.is_empty());
    for pair in piece.entries.windows(2) {
        assert_eq!(pair[1].parents, [pair[0].entry_id]);
        assert_eq!(pair[1].position.counter, pair[0].position.counter + 1);
    }
    let mut reader = listener(&state);
    let now = wall(72000);
    reader
        .held
        .push((entry.boxed.placement(), entry.boxed.clone(), now));
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![reader], now);
    kernel.command(0, Command::Start);
    kernel.until(|k| {
        k.events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::PayloadComplete { .. }))
    });
    writer.command(0, Command::Start);
    writer.until(|k| k.recovered(0).outbox.is_empty());
    writer.drain_current();
    let placement = placed(&writer, 0, Some(0));
    assert_eq!(placement.boxed.bytes(), entry.boxed.bytes());
    assert_eq!(
        writer
            .recovered(0)
            .held
            .iter()
            .filter(|(_, bx, _)| bx.id() == entry.boxed.id())
            .count(),
        1
    );
    let received: Vec<_> = kernel
        .events
        .iter()
        .filter_map(|(_, event)| match event {
            NodeEvent::Message { payload, .. } => Some(payload.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(received, [b"a", b"b", b"c"]);
    assert_eq!(
        kernel
            .events
            .iter()
            .filter(|(_, event)| matches!(event, NodeEvent::PayloadComplete { .. }))
            .count(),
        1
    );
}

#[test]
fn ea4_batch_time_and_quiet_reset_survive_reopen() {
    for policy in [
        EmissionPolicy::Batch {
            max_entries: 5,
            max_wait_secs: 10,
        },
        EmissionPolicy::Quiet { window_secs: 10 },
    ] {
        let root = tempfile::tempdir().unwrap();
        // Keep the real calendar, without network placement retiring the outbox.
        let cfg = || NodeConfig {
            rings: vec![],
            ..config()
        };
        let mut kernel = Kernel::new(root.path(), vec![cfg()], vec![snapshot(7)], wall(72000));
        kernel.command(0, Command::Start);
        kernel.drain_current();
        set(&mut kernel, policy);
        publish(&mut kernel, b"one");
        set_wall(&mut kernel, 72006);
        publish(&mut kernel, b"two");
        kernel.restart(0, cfg());
        if matches!(policy, EmissionPolicy::Batch { .. }) {
            kernel.command(0, Command::Start);
            kernel.drain_current();
        }
        let due = if matches!(policy, EmissionPolicy::Quiet { .. }) {
            72016
        } else {
            72010
        };
        set_wall(&mut kernel, due - 1);
        assert!(kernel.recovered(0).outbox.is_empty());
        set_wall(&mut kernel, due);
        let state = kernel.recovered(0);
        let [entry] = state.outbox.as_slice() else {
            panic!("expected one exact box")
        };
        assert_eq!(entry.count(), 2);
        let opened = open_local(&state, entry);
        assert_eq!(opened.entries[0].content().unwrap(), b"one");
        assert_eq!(opened.entries[1].content().unwrap(), b"two");
    }
}

#[test]
fn ea4_exact_fit_boundary_and_flush_continue_the_chain() {
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![snapshot(7)], wall(72000));
    set(
        &mut kernel,
        EmissionPolicy::Batch {
            max_entries: 6,
            max_wait_secs: 100,
        },
    );
    let half_plus = airgraph_wire::schema::derive_box_geometry()
        .unwrap()
        .piece_bytes
        / 2
        + 1;
    let first = vec![1; half_plus];
    let next = vec![2; half_plus];
    publish(&mut kernel, &first);
    assert!(kernel.recovered(0).outbox.is_empty());
    publish(&mut kernel, &next);
    let first_entry = kernel.recovered(0).outbox.pop().unwrap();
    assert_eq!(first_entry.position.counter, 0);
    kernel.command(0, Command::FlushEmissionQueue { conv_id: ID });
    kernel.drain_current();
    let state = kernel.recovered(0);
    assert_eq!(state.outbox.len(), 2);
    let opened = open_local(&state, &state.outbox[1]);
    assert_eq!(opened.entries[0].parents, [first_entry.entry_id]);
    assert_eq!(opened.entries[0].position.counter, 1);
    assert_eq!(opened.entries[0].content().unwrap(), next);
}

#[test]
fn ea4_unsigned_entries_cross_epochs_and_old_unplaced_bytes_retire() {
    let root = tempfile::tempdir().unwrap();
    let start = 79197;
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![snapshot(7)], wall(start));
    set(
        &mut kernel,
        EmissionPolicy::Batch {
            max_entries: 2,
            max_wait_secs: 60,
        },
    );
    publish(&mut kernel, b"before");
    publish(&mut kernel, b"still before");
    let old = kernel.recovered(0).outbox.pop().unwrap();
    assert_eq!(old.position.epoch, 10);
    publish(&mut kernel, b"queued before");
    set_wall(&mut kernel, start + 3);
    publish(&mut kernel, b"queued after");
    let state = kernel.recovered(0);
    let [entry] = state.outbox.as_slice() else {
        panic!("old outbox must retire")
    };
    assert_eq!((entry.position.epoch, entry.position.counter), (11, 1));
    assert_ne!(old.boxed.body_hash(), entry.boxed.body_hash());
    let opened = open_local(&state, entry);
    assert_eq!(opened.entries[0].content().unwrap(), b"queued before");
    assert_eq!(opened.entries[0].parents, [old.entry_id]);
    assert_eq!(opened.entries[1].content().unwrap(), b"queued after");
}

#[test]
fn ea4_cut_after_exact_commit_replays_one_identical_box_and_all_keys() {
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![snapshot(7)], wall(72000));
    set(
        &mut kernel,
        EmissionPolicy::Batch {
            max_entries: 3,
            max_wait_secs: 60,
        },
    );
    for key in 1..=3 {
        kernel.input(0, keyed(ID, key, &[key as u8], key));
    }
    kernel.until(|k| {
        k.trace.iter().any(|row| {
            matches!(
                row,
                Trace::Durable {
                    node: 0,
                    operation: "commit"
                }
            )
        })
    });
    assert!(kernel.publication_outcomes.is_empty());
    let batch = kernel.recovered(0).outbox.pop().unwrap();
    assert_eq!(batch.count(), 3);
    kernel.restart(0, config());
    for key in 1..=3 {
        kernel.input(
            0,
            keyed(ID, key, b"retry should not replace payload", key + 10),
        );
    }
    kernel.drain_current();
    assert_eq!(kernel.publication_outcomes.len(), 3);
    for (i, (_, _, event)) in kernel.publication_outcomes.iter().enumerate() {
        assert!(
            matches!(event, NodeEvent::PublishCommitted { key, position, .. } if *key == i as u64 + 1 && position.counter == i as u64)
        );
    }
    kernel.command(0, Command::Start);
    kernel.until(|k| k.recovered(0).outbox.is_empty());
    kernel.drain_current();
    assert_eq!(placed(&kernel, 0, None).boxed.bytes(), batch.boxed.bytes());
    assert_eq!(
        kernel
            .trace
            .iter()
            .filter(|row| matches!(
                row,
                Trace::Durable {
                    node: 0,
                    operation: "commit"
                }
            ))
            .count(),
        1
    );
}

#[test]
fn ea4_c19_recovers_the_last_member_from_a_holder() {
    let (_, batch) = make_batch();
    let (_root, mut kernel, _, reply, _) = c19_held_history_for(batch.clone());
    kernel.input(1, keyed(ID, 99, b"after all three", 41));
    kernel.drain_current();
    assert!(author(&kernel.recovered(1)).high_water().is_none());
    kernel.input(1, Input::Network(reply));
    kernel.until(|k| !k.publication_outcomes.is_empty());
    let continuation = &kernel.publication_outcomes[0].2;
    assert!(
        matches!(continuation, NodeEvent::PublishCommitted { position, .. } if position.counter == batch.position.counter + 1)
    );
}
