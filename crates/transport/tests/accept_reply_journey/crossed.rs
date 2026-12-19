use super::*;
use airgraph_core::first_contact::CandidateRoot;
use airgraph_core::opening::OpeningEntry;

const NEXT: u64 = JOURNEY_EPOCH + 1;
const TURN_WALL: u64 = (NEXT * NETWORK_EPOCH_HOURS + 1) * 3600;

struct EarlyAcceptance {
    conv_id: [u8; 32],
    reply: [u8; 32],
    genesis_box: [u8; 32],
    genesis: VerifiedEntry,
}

fn seed_ready(seed: &mut Seed, expected: u64) -> String {
    let deadline = Instant::now() + DELIVERY_WAIT;
    loop {
        assert!(
            Instant::now() < deadline,
            "seed did not join edition {expected}"
        );
        if let Some(output) = seed.poll()
            && let NodeEvent::LocalReady { id, epoch, .. } = output.event
            && epoch == expected
        {
            return hex(&id);
        }
    }
}

fn wait_on_edition(participant: &mut Participant, seed: &mut Seed, edition: u64) -> String {
    let prefix = format!("edition_ready {edition} ");
    participant
        .wait_for(seed, |line| line.starts_with(&prefix))
        .strip_prefix(&prefix)
        .unwrap()
        .to_owned()
}

#[track_caller]
fn wait_for_seed_custody(seed: &mut Seed) {
    let deadline = Instant::now() + DELIVERY_WAIT;
    while seed.node.store_status().unwrap().held_for_others == 0 {
        assert!(
            Instant::now() < deadline,
            "seed did not take custody of the current knock"
        );
        seed.poll();
    }
}

fn advance_pull_cadence(
    seed: &mut Seed,
    alice: &mut Participant,
    bob: &mut Participant,
    origin: &mut u64,
) {
    let elapsed = PULL_SECS + 1;
    seed.clock.advance(elapsed);
    for participant in [alice, bob] {
        participant.command(&format!("advance {elapsed}"));
    }
    *origin += elapsed;
}

fn read_early_acceptance(path: &Path) -> EarlyAcceptance {
    let store = FileStore::open(path, OpenMode::Existing).unwrap();
    let saved = recovered(&store);
    let [accepted] = saved.accepted_knocks.as_slice() else {
        panic!("one B acceptance")
    };
    assert_eq!(accepted.accept_epoch, JOURNEY_EPOCH);
    assert!(!accepted.drops()[&JOURNEY_EPOCH].placement_pending);
    let conv_id = accepted.accepted.keys.conv_id;
    let entries = exact_local_stream(&store, &saved.conversations[&conv_id]);
    let [genesis] = entries
        .try_into()
        .expect("one signed B genesis at acceptance");
    assert!(matches!(genesis.body, EntryBody::Prekey(_)));
    let genesis_box = store
        .box_files()
        .unwrap()
        .find(|file| file.header.role == BoxRole::Own && file.header.conversation == Some(conv_id))
        .unwrap()
        .header
        .protocol_id;
    EarlyAcceptance {
        conv_id,
        reply: accepted.drops()[&JOURNEY_EPOCH].boxed.id(),
        genesis_box,
        genesis,
    }
}

fn checked_b_genesis(
    store: &FileStore,
    conv: &Conversation,
    early: Option<&EarlyAcceptance>,
) -> (OpeningEntry, [u8; 32], Shelf) {
    let (id, point) = if let Some(early) = early {
        (
            early.genesis_box,
            OpeningEntry {
                position: early.genesis.position,
                entry_id: early.genesis.entry_id,
            },
        )
    } else {
        let [genesis] = exact_local_stream(store, conv)
            .try_into()
            .expect("one B genesis before text");
        assert!(matches!(genesis.body, EntryBody::Prekey(_)));
        let id = store
            .box_files()
            .unwrap()
            .find(|file| {
                file.header.role == BoxRole::Own
                    && file.header.conversation == Some(conv.knowledge.conv_id)
            })
            .unwrap()
            .header
            .protocol_id;
        (
            id,
            OpeningEntry {
                position: genesis.position,
                entry_id: genesis.entry_id,
            },
        )
    };
    let file = store
        .box_files()
        .unwrap()
        .find(|file| file.header.role == BoxRole::Own && file.header.protocol_id == id)
        .unwrap();
    let frame = BoxFrame::decode(&store.read_box_body(file.body).unwrap()).unwrap();
    let shelf = Shelf::cut(DEPTH, *frame.placement.key()).unwrap();
    (point, id, shelf)
}

fn crossed_journey(accept_in_n: bool) {
    let temp = tempfile::tempdir().unwrap();
    let sockets = [loopback(), loopback(), loopback()];
    let [seed_addr, alice_addr, bob_addr] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    drop(sockets);
    let mut seed = Seed::open(options(&temp.path().join("seed"), seed_addr, None));
    seed.node.start().unwrap();
    seed_ready(&mut seed, JOURNEY_EPOCH);
    let alice_path = provision(temp.path(), "alice");
    let bob_path = provision(temp.path(), "bob");
    let mut alice = Participant::open(&alice_path, alice_addr, seed_addr, seed.started);
    let mut bob = Participant::open(&bob_path, bob_addr, seed_addr, seed.started);
    alice.assert_fresh(&mut seed);
    bob.assert_fresh(&mut seed);
    bob.command("card");
    let card = bob.wait_for(&mut seed, |line| line.starts_with("card "));
    let (bob_card, _) = decode_shareable_card(&card[5..]).unwrap();
    alice.command("start");
    wait_on_edition(&mut alice, &mut seed, JOURNEY_EPOCH);
    alice.command(&format!("knock {}", &card[5..]));
    alice.wait_for(&mut seed, |line| line == "queued");
    wait_for_seed_custody(&mut seed);
    bob.command("start");
    let notice = bob.wait_for(&mut seed, |line| line.starts_with("knock "));
    let thread = notice.split_whitespace().nth(1).unwrap();

    let early = if accept_in_n {
        // B can place the first reply and genesis in N while A is stopped.
        // A must later learn that root from the still-live historical stream.
        alice.close();
        bob.command(&format!("accept {thread}"));
        bob.wait_for(&mut seed, |line| line == "accepted");
        bob.wait_for(&mut seed, |line| line.ends_with(" Writable false false"));
        bob.close();
        Some(read_early_acceptance(&bob_path))
    } else {
        // Leave the seed as A's deposit target until the new-edition knock
        // is posted, as on the original edition's first drop.
        bob.command("stop");
        bob.wait_for(&mut seed, |line| line == "stopped");
        None
    };

    seed.turned_to(TURN_WALL);
    let mut wall_origin = TURN_WALL;
    if early.is_some() {
        alice = Participant::open_at(
            &alice_path,
            alice_addr,
            seed_addr,
            seed.started,
            wall_origin,
        );
        bob = Participant::open_at(&bob_path, bob_addr, seed_addr, seed.started, wall_origin);
        alice.command("start");
        bob.command("start");
    } else {
        alice.command(&format!("turn {TURN_WALL}"));
        bob.command(&format!("turn {TURN_WALL}"));
    }
    let current_seed = seed_ready(&mut seed, NEXT);
    wait_on_edition(&mut alice, &mut seed, NEXT);
    advance_pull_cadence(&mut seed, &mut alice, &mut bob, &mut wall_origin);
    if early.is_none() {
        wait_for_seed_custody(&mut seed);
        bob.command("start");
    }
    let holder = wait_on_edition(&mut bob, &mut seed, NEXT);
    let card_shelf = card_shelf(&bob_card, NEXT, CARD_DEPTH).unwrap();
    let shelf = shelf_name(card_shelf);
    let seed_redrop = format!("data {current_seed} {shelf} ");
    // When Bob is already online, the shared loopback seat can select Bob
    // instead of the seed to hold the new-edition knock.
    let holder_redrop = early.as_ref().map(|_| format!("data {holder} {shelf} "));
    bob.wait_for(&mut seed, |line| {
        line.starts_with(&seed_redrop)
            || holder_redrop
                .as_ref()
                .is_some_and(|prefix| line.starts_with(prefix))
    });
    if early.is_none() {
        bob.command(&format!("accept {thread}"));
        bob.wait_for(&mut seed, |line| line == "accepted");
        bob.wait_for(&mut seed, |line| line.ends_with(" Writable false false"));
    }
    let candidate = alice.wait_for(&mut seed, |line| {
        line.starts_with(&format!("candidate {thread} ")) && line.ends_with(&format!(" {NEXT}"))
    });
    let conv_id = thread_id(candidate.split_whitespace().nth(3).unwrap());
    let installed = format!("conversation {} Undesignated false false", hex(&conv_id));
    alice.wait_for(&mut seed, |line| line == installed);
    let received_genesis = format!("conversation {} Undesignated true true", hex(&conv_id));
    alice.wait_for(&mut seed, |line| line == received_genesis);
    alice.close();
    bob.close();
    assert!(
        alice
            .transcript
            .iter()
            .all(|line| !line.starts_with("placed ") && !line.starts_with("message "))
    );

    let b_store = FileStore::open(&bob_path, OpenMode::Existing).unwrap();
    let b_saved = recovered(&b_store);
    let [journal] = b_saved.accepted_knocks.as_slice() else {
        panic!("one acceptance journal")
    };
    assert_eq!(journal.thread_id, thread_id(thread));
    assert_eq!(
        journal.accept_epoch,
        if accept_in_n { JOURNEY_EPOCH } else { NEXT }
    );
    if let Some(early) = &early {
        assert_eq!(early.conv_id, conv_id);
        assert_eq!(journal.drops()[&JOURNEY_EPOCH].boxed.id(), early.reply);
    }
    let b_drop = &journal.drops()[&NEXT];
    assert!(!b_drop.placement_pending);
    let reply_shelf = Shelf::cut(DEPTH, b_drop.boxed.placement().key()).unwrap();
    let mut reply_ids = vec![b_drop.boxed.id()];
    if let Some(early) = &early
        && journal.drops()[&JOURNEY_EPOCH].boxed.placement() == b_drop.boxed.placement()
    {
        // Either edition's reply can be fetched when both use the same shelf.
        reply_ids.push(early.reply);
    }
    assert_holder_route(
        &alice.transcript,
        &bob.transcript,
        &holder,
        reply_shelf,
        &reply_ids,
        &candidate,
    );
    let b_conv = &b_saved.conversations[&conv_id];
    let (point, genesis_id, genesis_shelf) = checked_b_genesis(&b_store, b_conv, early.as_ref());
    assert_holder_route(
        &alice.transcript,
        &bob.transcript,
        &holder,
        genesis_shelf,
        &[genesis_id],
        &installed,
    );
    let bob_cert = cert_digest(&journal.accepted.cert).unwrap();
    drop(b_store);

    let a_store = FileStore::open(&alice_path, OpenMode::Existing).unwrap();
    let a_saved = recovered(&a_store);
    assert_eq!(a_store.recover_current().unwrap().state.schema(), 30);
    assert_eq!(
        a_saved.outbound_knocks[0].posted_epochs,
        [JOURNEY_EPOCH, NEXT].into()
    );
    let [saved_candidate] = a_saved.acceptance_candidates.as_slice() else {
        panic!("one candidate after redrop")
    };
    assert_eq!(saved_candidate.found_epoch, NEXT);
    let epoch0 = journal.accept_epoch * (NETWORK_EPOCH_HOURS / 8);
    let expected_root = CandidateRoot::Settled {
        epoch0,
        witness: Some(point),
    };
    assert_eq!(saved_candidate.root, expected_root);
    let a_writer = a_saved.conversations[&conv_id].author.as_ref().unwrap();
    assert!(a_writer.high_water().is_none());
    let alice_cert = cert_digest(&a_writer.identity.local.cert).unwrap();
    drop(a_store);

    let mut alice = Participant::open_at(
        &alice_path,
        alice_addr,
        seed_addr,
        seed.started,
        wall_origin,
    );
    let mut bob = Participant::open_at(&bob_path, bob_addr, seed_addr, seed.started, wall_origin);
    alice.command("start");
    bob.command("start");
    wait_on_edition(&mut alice, &mut seed, NEXT);
    wait_on_edition(&mut bob, &mut seed, NEXT);
    let first = exchange(
        &mut alice,
        &mut bob,
        &mut seed,
        conv_id,
        alice_cert,
        11,
        "after crossing",
    );
    let reply = exchange(
        &mut bob,
        &mut alice,
        &mut seed,
        conv_id,
        bob_cert,
        11,
        "anchored reply",
    );
    alice.close();
    bob.close();

    let mut a_after = Participant::open_at(
        &alice_path,
        alice_addr,
        seed_addr,
        seed.started,
        wall_origin,
    );
    let mut b_after =
        Participant::open_at(&bob_path, bob_addr, seed_addr, seed.started, wall_origin);
    a_after.assert_reopened(&mut seed, conv_id);
    b_after.assert_reopened(&mut seed, conv_id);
    a_after.command("start");
    b_after.command("start");
    wait_on_edition(&mut a_after, &mut seed, NEXT);
    wait_on_edition(&mut b_after, &mut seed, NEXT);
    assert_eq!(
        a_after.publish(&mut seed, conv_id, 11, "do not publish twice"),
        first
    );
    assert_eq!(
        b_after.publish(&mut seed, conv_id, 11, "do not publish twice"),
        reply
    );
    let next_a = exchange(
        &mut a_after,
        &mut b_after,
        &mut seed,
        conv_id,
        alice_cert,
        12,
        "after A restarts",
    );
    let next_b = exchange(
        &mut b_after,
        &mut a_after,
        &mut seed,
        conv_id,
        bob_cert,
        12,
        "after B restarts",
    );
    a_after.close();
    b_after.close();
    verify_streams_with_early_genesis(
        &alice_path,
        &bob_path,
        conv_id,
        [first, next_a],
        [reply, next_b],
        early
            .as_ref()
            .map(|early| (early.genesis_box, &early.genesis)),
    );
    let a_store = FileStore::open(&alice_path, OpenMode::Existing).unwrap();
    assert_eq!(
        recovered(&a_store).acceptance_candidates[0].root,
        expected_root
    );
    seed.node.stop().unwrap();
}

#[test]
fn crossed_reply_accepted_in_n_plus_one_opens_both_streams() {
    crossed_journey(false);
}

#[test]
fn crossed_reply_reanswered_in_n_plus_one_uses_the_original_genesis() {
    crossed_journey(true);
}
