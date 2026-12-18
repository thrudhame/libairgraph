use super::*;

fn reopen_knock_sender(
    saved: Snapshot,
    clock: ClockSample,
    entropy: &mut Sequence,
) -> (Node, RingKey) {
    let (mut node, _, _, _) = pull_input();
    node.last_clock = clock;
    node.install_restored(saved);
    node.pulls.clear();
    node.rings.clear();
    node.initialize_rings(clock, entropy).unwrap();
    let key = phase2_join_with_peer(&mut node, holder_peer(61));
    let ring = &mut node.rings.get_mut(&key).unwrap().ring;
    assert!(ring.registrations_scheduled(ring.context()));
    (node, key)
}

fn complete_primary_knock_check(node: &mut Node, key: RingKey, entropy: &mut Sequence) -> Effects {
    let lookup = node.schedule_knock_posts(key, entropy).unwrap();
    let (_, work) = node.copy_work.iter().next().expect("primary knock work");
    let shelf = work.boxed.placement();
    let (find, _) = wake_requests(&lookup)
        .find(|(send, verb)| {
            send.metadata.recipient == holder_peer(61)
                && matches!(verb, Verb::FindNode { target } if *target == shelf.key())
        })
        .expect("primary lookup");
    let asks = receive_answer(node, find.metadata, Response::Nodes(vec![]), entropy);
    let (get, _) = wake_requests(&asks)
        .find(|(send, verb)| {
            send.metadata.recipient == holder_peer(61)
                && matches!(verb, Verb::Get { shelf: asked, .. } if *asked == shelf.placement())
        })
        .expect("primary check GET");
    receive_answer(
        node,
        get.metadata,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot: empty_fingerprint().unwrap(),
            boxes: vec![],
        }),
        entropy,
    )
}

fn has_knock_deposit(effects: &Effects, epoch: u64) -> bool {
    wake_requests(effects)
        .any(|(_, verb)| matches!(verb, Verb::Deposit { epoch: posted, .. } if posted == epoch))
}

#[test]
fn queued_knock_lifetime_survives_restarts_and_starts_at_the_first_release() {
    let (mut node, mut entropy, _, bob, _) = contacts();
    node.online = false;
    let queued_at = node.last_clock;
    let wal = node
        .queue_knock(&bob.export_card().unwrap(), terms(), &mut entropy)
        .unwrap();
    let queued = phase2_checkpoint(&wal);
    let thread = queued.outbound_knocks[0].thread.keys.thread_id;
    node.step(persistence_receipt(wal), queued_at, &mut entropy)
        .unwrap();

    // The queue waits for hundreds of network editions, without starting
    // its one-hour window or erasing the record or its posting authority.
    let late = ClockSample {
        wall: WallTime(
            queued_at.wall.0 + Duration::from_secs(200 * v0::NETWORK_EPOCH_HOURS * 3600 + 1),
        ),
        ..queued_at
    };
    let epoch = Node::network_epoch(late);
    let waiting = node.step(Input::ClockAdvanced, late, &mut entropy).unwrap();
    assert!(!has_knock_deposit(&waiting, epoch));
    let saved = Snapshot::decode(node.state.encode(node.config.state_limit).unwrap()).unwrap();
    let row = &saved.outbound_knocks[0];
    assert_eq!(row.thread.keys.thread_id, thread);
    assert!(row.in_window(late.wall));
    assert!(!row.window_closed);
    assert_eq!(row.first_drop, None);
    assert!(row.posted_epochs.is_empty());

    // Restart before release. Let the real primary lookup and check GET
    // select a deposit; only its owning receipt can release it.
    let (mut node, key) = reopen_knock_sender(saved, late, &mut entropy);
    let release = complete_primary_knock_check(&mut node, key, &mut entropy);
    assert!(!has_knock_deposit(&release, epoch));
    let release_wal: Effects = release
        .into_iter()
        .filter(|effect| matches!(effect, Effect::Persist(_)))
        .collect();
    let released = phase2_checkpoint(&release_wal);
    let row = &released.outbound_knocks[0];
    assert_eq!(row.thread.keys.thread_id, thread);
    assert_eq!(row.first_drop, Some(late.wall));
    assert_eq!(row.posted_epochs, BTreeSet::from([epoch]));
    let end = WallTime(late.wall.0 + Duration::from_secs(3600));
    assert_eq!(row.post_until(), Some(end));
    let sent = node
        .step(persistence_receipt(release_wal), late, &mut entropy)
        .unwrap();
    assert!(has_knock_deposit(&sent, epoch));

    // Restart after release. A real same-edition resend immediately before
    // expiry neither resets the start nor adds a second entry to the history.
    let before = ClockSample {
        wall: WallTime(end.0 - Duration::from_nanos(1)),
        ..late
    };
    let (mut node, key) = reopen_knock_sender(released, before, &mut entropy);
    assert_eq!(node.state.outbound_knocks[0].first_drop, Some(late.wall));
    assert!(node.knock_post_is_live(thread, epoch));
    let resend = complete_primary_knock_check(&mut node, key, &mut entropy);
    assert!(has_knock_deposit(&resend, epoch));
    assert_eq!(node.state.outbound_knocks[0].first_drop, Some(late.wall));

    let at_end = ClockSample {
        wall: end,
        ..before
    };
    let erase = node
        .step(Input::ClockAdvanced, at_end, &mut entropy)
        .unwrap();
    assert!(!has_knock_deposit(&erase, epoch));
    assert!(!node.knock_post_is_live(thread, epoch));
    let PersistOperation::Erase { state, .. } = checkpoint(&erase) else {
        panic!("expected an expiry checkpoint");
    };
    let expired = Snapshot::decode(state).unwrap();
    assert!(expired.outbound_knocks[0].window_closed);
    assert_eq!(expired.outbound_knocks[0].first_drop, Some(late.wall));
    let (mut reopened, key) = reopen_knock_sender(expired, at_end, &mut entropy);
    assert!(
        reopened
            .schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(reopened.copy_work.is_empty());
    let after = ClockSample {
        wall: WallTime(end.0 + Duration::from_nanos(1)),
        ..at_end
    };
    let effects = reopened
        .step(Input::ClockAdvanced, after, &mut entropy)
        .unwrap();
    assert!(!has_knock_deposit(&effects, epoch));
    assert!(!reopened.knock_post_is_live(thread, epoch));
}
