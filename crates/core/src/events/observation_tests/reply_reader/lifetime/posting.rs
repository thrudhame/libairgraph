use super::*;
use crate::first_contact::card_mailbox::{CardSweep, ContactPath, Selection};

fn key_lookup(node: &Node, effects: &Effects) -> (NetworkMetadata, Shelf) {
    let mut lookups = wake_requests(effects).filter_map(|(send, verb)| {
        let Pending::CopyFind(copy, shelf) = node.attempts[&send.metadata.request].purpose else {
            return None;
        };
        if copy.primary != Some(PrimaryOwner::OwnKey) {
            return None;
        }
        assert_eq!(send.metadata.recipient, holder_peer(61));
        assert_eq!(
            verb,
            Verb::FindNode {
                target: shelf.key()
            }
        );
        assert_eq!(shelf.depth(), M1_CARD_DEPTH);
        Some((send.metadata, shelf))
    });
    let lookup = lookups.next().expect("standing key lookup");
    assert!(lookups.next().is_none());
    lookup
}

fn key_deposit(
    node: &mut Node,
    entropy: &mut Sequence,
    lookup: &Effects,
) -> (NetworkMetadata, VerifiedBox) {
    let (find, shelf) = key_lookup(node, lookup);
    assert!(
        node.schedule_card_posts(find.request.context.ring, entropy)
            .unwrap()
            .is_empty()
    );
    let get = start_primary_knock_check(node, find, shelf, entropy);
    assert!(
        node.schedule_card_posts(find.request.context.ring, entropy)
            .unwrap()
            .is_empty()
    );
    let sent = answer_empty_knock_check(node, get, shelf, entropy);
    let epoch = Node::network_epoch(node.last_clock);
    let (deposit, boxed) = sent_knock_deposit(&sent, epoch);
    assert_eq!(deposit.recipient, get.recipient);
    assert_eq!(deposit.path, NetworkPath::Direct);
    assert_ne!(deposit.request, get.request);
    assert_eq!(boxed.placement(), shelf);
    let identity = node.state.self_identity.as_ref().unwrap();
    let path = ContactPath::new(identity.card()).unwrap();
    let mut sweep = CardSweep::new(&path, epoch, None).unwrap();
    sweep.observe(&boxed).unwrap();
    assert_eq!(
        sweep.finish(),
        Selection::Key(Box::new(*identity.pq_companion().public_key()))
    );
    (deposit, boxed)
}

#[test]
fn standing_key_waits_for_identity_remote_and_ready_then_posts_without_a_knock() {
    let (mut node, mut entropy, _, _) = pull_input();
    node.pulls.clear();
    let ring = phase2_join_with_peer(&mut node, holder_peer(61));
    node.state.self_identity =
        Some(provision_fresh_identity(&Secret::new([7; 32]), Secret::new([8; 32])).unwrap());
    assert!(
        node.schedule_card_posts(ring, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(node.sealed_posts.is_empty());
    let ready = node
        .finish_registration_schedule(ring, &mut entropy)
        .unwrap();
    let (deposit, _) = key_deposit(&mut node, &mut entropy, &ready);
    receive_answer(&mut node, deposit, Response::Accepted, &mut entropy);
    assert!(
        node.schedule_card_posts(ring, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(node.state.outbound_knocks.is_empty());
    assert!(node.knock_deposits.is_empty());
    assert!(node.reply_pulls.is_empty());
    assert!(node.tenants.is_empty());
    assert!(node.state.held.is_empty());

    let (mut node, mut entropy, ring, _, _) = contacts();
    assert!(
        node.schedule_card_posts(ring, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(node.sealed_posts.is_empty());
    wake_contact(&mut node, ring, holder_peer(61));
    node.state.self_identity = None;
    assert!(
        node.schedule_card_posts(ring, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(node.sealed_posts.is_empty());
}

#[test]
fn standing_key_retries_the_exact_box_on_cadence_until_accepted() {
    let (mut node, mut entropy, ring, _, _) = contacts();
    wake_contact(&mut node, ring, holder_peer(61));
    let lookup = node.schedule_card_posts(ring, &mut entropy).unwrap();
    let (mut deposit, first) = key_deposit(&mut node, &mut entropy, &lookup);
    for refused in [true, false] {
        if !refused {
            b03_complete(
                &mut node,
                &mut entropy,
                deposit,
                NetworkOutcome::FinalDelivered,
            );
        }
        assert!(
            node.schedule_card_posts(ring, &mut entropy)
                .unwrap()
                .is_empty()
        );
        lose_knock_request(&mut node, deposit, refused, &mut entropy);
        assert!(node.confirmed_posts.is_empty());
        let cadence = node.service_ring_pulls(ring, &mut entropy).unwrap();
        let (retry, boxed) = key_deposit(&mut node, &mut entropy, &cadence);
        assert_ne!(retry.request, deposit.request);
        assert_eq!(first.bytes(), boxed.bytes());
        deposit = retry;
    }
    receive_answer(&mut node, deposit, Response::Accepted, &mut entropy);
    assert!(
        node.schedule_card_posts(ring, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert_eq!(node.confirmed_posts.len(), 1);
}

#[test]
fn standing_key_recovery_checks_once_and_stops_if_already_held() {
    let (mut node, mut entropy, ring, _, _) = contacts();
    node.enable_request_observations();
    wake_contact(&mut node, ring, holder_peer(61));
    let recovery = node.path_recovered(ring, &mut entropy).unwrap();
    let (probe, _) = wake_requests(&recovery)
        .find(|(_, verb)| matches!(verb, Verb::FindNode { .. }))
        .unwrap();
    let resumed = receive_answer(
        &mut node,
        probe.metadata,
        Response::Nodes(vec![]),
        &mut entropy,
    );
    let (find, shelf) = key_lookup(&node, &resumed);
    let boxed = node.sealed_posts.values().next().unwrap().clone();
    let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
    let checked = receive_answer(
        &mut node,
        get,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot: fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([boxed.id(), [0; 32]])).unwrap(),
            ),
            boxes: vec![boxed.bytes().to_vec()],
        }),
        &mut entropy,
    );
    let epoch = Node::network_epoch(node.last_clock);
    assert!(!has_knock_deposit(&checked, epoch));
    assert_eq!(
        primary_observations(&mut node),
        [PolicyObservation::PrimaryHeld {
            id: boxed.id(),
            shelf,
            peer: get.recipient.id,
            epoch,
            kind: PrimaryKind::Key,
        }]
    );
    assert!(
        node.schedule_card_posts(ring, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert_eq!(node.confirmed_posts.len(), 1);
    assert!(node.tenants.is_empty());
}

#[test]
fn standing_key_retires_on_ip_change_and_epoch_turn() {
    let (mut node, mut entropy, ring, _, _) = contacts();
    wake_contact(&mut node, ring, holder_peer(61));
    let lookup = node.schedule_card_posts(ring, &mut entropy).unwrap();
    let (stale, first) = key_deposit(&mut node, &mut entropy, &lookup);
    let old = stale.request.context;
    confirm_current_pointer(&mut node, old, &mut entropy);
    let moved = observe_own_pointer(&mut node, old, holder_peer(55).pointer, &mut entropy);
    assert!(node.sealed_posts.is_empty());
    let ready = finish_knock_sender_rejoin(&mut node, ring, moved, &mut entropy);
    receive_answer(&mut node, stale, Response::Accepted, &mut entropy);
    assert!(node.confirmed_posts.is_empty());
    let (current, second) = key_deposit(&mut node, &mut entropy, &ready);
    assert_ne!(old, current.request.context);
    assert_ne!(first.id(), second.id());
    receive_answer(&mut node, current, Response::Accepted, &mut entropy);
    let before = node.last_clock;
    let turn = ClockSample {
        wall: WallTime(Duration::from_secs(
            (Node::network_epoch(before) + 1) * v0::NETWORK_EPOCH_HOURS * 3600,
        )),
        ..before
    };
    let rollover = node.step(Input::ClockAdvanced, turn, &mut entropy).unwrap();
    assert!(node.sealed_posts.is_empty());
    assert!(node.confirmed_posts.is_empty());
    let ready = finish_knock_sender_rejoin(&mut node, ring, rollover, &mut entropy);
    let (_, third) = key_deposit(&mut node, &mut entropy, &ready);
    assert_ne!(second.id(), third.id());
    node.cancel_network();
    assert!(node.sealed_posts.is_empty());
    assert!(node.copy_work.is_empty());
}

#[test]
fn standing_key_confirmation_does_not_release_or_suppress_an_invitation() {
    let (mut node, ring, mut entropy, recipient) = queued_knock_sender_and_recipient();
    let lookup = node.schedule_card_posts(ring, &mut entropy).unwrap();
    let (key, _) = key_deposit(&mut node, &mut entropy, &lookup);
    receive_answer(&mut node, key, Response::Accepted, &mut entropy);
    assert!(node.reply_pulls.is_empty());
    assert!(node.state.outbound_knocks[0].post_until().is_none());
    let (find, shelf) = wake_requests(&lookup)
        .find_map(
            |(send, _)| match node.attempts.get(&send.metadata.request)?.purpose {
                Pending::CopyFind(
                    CopyKey {
                        primary: Some(PrimaryOwner::Knock(_)),
                        ..
                    },
                    shelf,
                ) => Some((send.metadata, shelf)),
                _ => None,
            },
        )
        .unwrap();
    let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
    let wal = answer_empty_knock_check(&mut node, get, shelf, &mut entropy);
    let epoch = Node::network_epoch(node.last_clock);
    assert!(!has_knock_deposit(&wal, epoch));
    let sent = node
        .step(persistence_receipt(wal), node.last_clock, &mut entropy)
        .unwrap();
    let (_, boxed) = sent_knock_deposit(&sent, epoch);
    open_knock_drop(&recipient, epoch, M1_CARD_DEPTH, &boxed).unwrap();
    assert!(!node.reply_pulls.is_empty());
}
