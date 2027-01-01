use super::*;
use crate::events::knocks::sealed_knock_key;

mod posting;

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

fn start_primary_knock_lookup(
    node: &mut Node,
    key: RingKey,
    entropy: &mut Sequence,
) -> (NetworkMetadata, Shelf) {
    let lookup = node.schedule_knock_posts(key, entropy).unwrap();
    let (_, work) = node.copy_work.iter().next().expect("primary knock work");
    let shelf = work.boxed.placement();
    let (find, _) = wake_requests(&lookup)
        .find(|(send, verb)| {
            send.metadata.recipient == holder_peer(61)
                && matches!(verb, Verb::FindNode { target } if *target == shelf.key())
        })
        .expect("primary lookup");
    (find.metadata, shelf)
}

fn start_primary_knock_check(
    node: &mut Node,
    find: NetworkMetadata,
    shelf: Shelf,
    entropy: &mut Sequence,
) -> NetworkMetadata {
    let asks = receive_answer(node, find, Response::Nodes(vec![]), entropy);
    let (get, _) = wake_requests(&asks)
        .find(|(send, verb)| {
            send.metadata.recipient == holder_peer(61)
                && matches!(verb, Verb::Get { shelf: asked, .. } if *asked == shelf.placement())
        })
        .expect("primary check GET");
    get.metadata
}

fn answer_empty_knock_check(
    node: &mut Node,
    get: NetworkMetadata,
    shelf: Shelf,
    entropy: &mut Sequence,
) -> Effects {
    receive_answer(
        node,
        get,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot: empty_fingerprint().unwrap(),
            boxes: vec![],
        }),
        entropy,
    )
}

fn complete_primary_knock_check(node: &mut Node, key: RingKey, entropy: &mut Sequence) -> Effects {
    let (find, shelf) = start_primary_knock_lookup(node, key, entropy);
    let get = start_primary_knock_check(node, find, shelf, entropy);
    answer_empty_knock_check(node, get, shelf, entropy)
}

fn has_knock_deposit(effects: &Effects, epoch: u64) -> bool {
    wake_requests(effects)
        .any(|(_, verb)| matches!(verb, Verb::Deposit { epoch: posted, .. } if posted == epoch))
}

fn queued_knock_sender() -> (Node, RingKey, Sequence) {
    let (node, key, entropy, _) = queued_knock_sender_and_recipient();
    (node, key, entropy)
}

fn queued_knock_sender_and_recipient() -> (Node, RingKey, Sequence, crate::identity::SelfIdentity) {
    let (mut node, mut entropy, _, bob, _) = contacts();
    node.online = false;
    let clock = node.last_clock;
    let queued = intent::promoted_knock(
        &mut node,
        &bob.export_card().unwrap(),
        terms(),
        &mut entropy,
    );
    let (node, key) = reopen_knock_sender(phase2_checkpoint(&queued), clock, &mut entropy);
    (node, key, entropy, bob)
}

fn carried_copy_check(primary: bool, place: bool, carrier_failure: Option<NetworkOutcome>) {
    let (mut sender, key, mut entropy) = queued_knock_sender();
    sender.enable_activity();
    let (mut member, mut member_entropy, _) = wake_node(130);
    let holder = member.peer_for(key).unwrap();
    let member_epoch = member.rings[&key].ring.epoch();
    let deposit_capacity = airgraph_wire::schema::derive_box_geometry()
        .unwrap()
        .box_bytes;
    member.rings.get_mut(&key).unwrap().directory = Directory::new(
        member_epoch,
        holder,
        v0::N_IDX,
        member.config.registration_capacity,
        deposit_capacity,
    );
    let helper = holder_peer(61);
    let (first, shelf, box_id) = if primary {
        let (first, shelf) = start_primary_knock_lookup(&mut sender, key, &mut entropy);
        let id = sender.copy_work.values().next().unwrap().boxed.id();
        (first, shelf, id)
    } else {
        sender.kcontrol = KControl::new(4, 4);
        let epoch = sender.rings[&key].ring.epoch();
        let boxed = make_heartbeat(epoch, 5, &mut entropy).unwrap();
        let shelf = Shelf::cut(4, boxed.placement().key()).unwrap();
        let id = boxed.id();
        sender
            .begin_ancestor_copies(key, holder.id, boxed.placement(), epoch, boxed)
            .unwrap();
        let first = sender.advance_copies(key, &mut entropy).unwrap();
        (
            fixture_directory_query(&first, shelf, helper).metadata,
            shelf,
            id,
        )
    };
    let next = receive_answer(&mut sender, first, b03_nodes(holder), &mut entropy);
    let direct = fixture_directory_query(&next, shelf, holder).metadata;
    let carry = |sender: &mut Node, entropy: &mut Sequence, direct, expected: &Verb| {
        let effects = b03_complete(sender, entropy, direct, NetworkOutcome::DirectUnreachable);
        assert!(wake_requests(&effects).any(|(send, verb)| {
            send.metadata.request == direct.request
                && send.metadata.recipient == helper
                && matches!(verb, Verb::Forward { to, message, .. }
                    if to == holder.pointer && message.as_ref() == expected)
        }));
        NetworkMetadata {
            path: NetworkPath::Carried { carrier: helper },
            ..direct
        }
    };
    let finder = if place {
        // Establish the copy check independently of the discovery regression.
        direct
    } else {
        carry(
            &mut sender,
            &mut entropy,
            direct,
            &Verb::FindNode {
                target: shelf.key(),
            },
        )
    };
    let checks = receive_answer(&mut sender, finder, Response::Nodes(vec![]), &mut entropy);
    let (check, get) = wake_requests(&checks)
        .find(|(send, verb)| {
            send.metadata.recipient == holder
                && matches!(verb, Verb::Get { shelf: asked, .. } if *asked == shelf.placement())
        })
        .expect("the discovered member receives a copy check");
    if !place {
        return;
    }
    // The member answers the GET only on the route through its namer.
    // This fixture exercises the deposit even on the parent, where the
    // copy discovery path can lose the namer before constructing the GET.
    sender
        .attempts
        .get_mut(&check.metadata.request)
        .unwrap()
        .route
        .namer = Some(helper);
    let check = carry(&mut sender, &mut entropy, check.metadata, &get);
    let deposited = answer_empty_knock_check(&mut sender, check, shelf, &mut entropy);
    let released = if primary {
        let wal = deposited
            .into_iter()
            .filter(|effect| matches!(effect, Effect::Persist(_)))
            .collect();
        let clock = sender.last_clock;
        sender
            .step(persistence_receipt(wal), clock, &mut entropy)
            .unwrap()
    } else {
        deposited
    };
    let (send, deposit) = wake_requests(&released)
        .find_map(|(send, verb)| {
            let Verb::Forward { to, message, .. } = verb else {
                return None;
            };
            (send.metadata.recipient == helper
                && to == holder.pointer
                && matches!(message.as_ref(), Verb::Deposit { shelf: placed, .. }
                    if *placed == shelf.placement()))
            .then_some((send, *message))
        })
        .expect("a new deposit starts on the carrier used by the check");
    assert_ne!(send.metadata.request, check.request);
    let bytes = deposit.encode().unwrap();
    let len = bytes.len();
    let mut network = NetworkEnvelope {
        metadata: NetworkMetadata {
            recipient: holder,
            path: NetworkPath::Carried { carrier: helper },
            ..send.metadata
        },
        body: BoundedBytes::new(bytes, ByteLimit(len)).unwrap(),
    };
    if let Some(outcome) = carrier_failure {
        let resolver = holder_peer(62);
        wake_contact(&mut sender, key, resolver);
        let token = network.metadata.request;
        let attempt = &sender.attempts[&token];
        assert_eq!(attempt.via.map(|(peer, _)| peer), Some(helper));
        assert!(
            attempt.failed_paths.is_empty(),
            "the new deposit has not tried its target directly"
        );
        let resolution = b03_complete(&mut sender, &mut entropy, network.metadata, outcome);
        let (query, _) = wake_requests(&resolution)
            .find(|(send, verb)| {
                send.metadata.recipient == resolver
                    && matches!(verb, Verb::FindNode { target } if *target == holder.id)
            })
            .expect("resolve the deposit target through the independent contact");
        let query = query.metadata;
        let retried = receive_answer(&mut sender, query, b03_nodes(holder), &mut entropy);
        let (direct, retried_deposit) = wake_requests(&retried)
            .find(|(send, verb)| send.metadata.recipient == holder && *verb == deposit)
            .expect("carrier-only failure must allow the target's unchanged direct pointer");
        assert_eq!(direct.metadata.request, token);
        assert_eq!(direct.metadata.path, NetworkPath::Direct);
        let attempt = &sender.attempts[&token];
        assert!(attempt.via.is_none());
        assert!(attempt.failed_paths.contains(&helper));
        assert!(!attempt.failed_paths.contains(&holder));
        assert_eq!(retried_deposit, deposit);
        network = NetworkEnvelope {
            metadata: direct.metadata,
            body: BoundedBytes::new(deposit.encode().unwrap(), ByteLimit(len)).unwrap(),
        };
    }
    let admitted = wake_deliver(&mut member, &mut member_entropy, &network);
    let clock = member.last_clock;
    member
        .step(persistence_receipt(admitted), clock, &mut member_entropy)
        .unwrap();
    assert!(
        member.rings[&key]
            .directory
            .held_deposits(shelf)
            .iter()
            .any(|boxed| boxed.id() == box_id)
    );
    assert!(
        !sender
            .take_activity()
            .iter()
            .any(|fact| matches!(fact, ActivityFact::Sent(_)))
    );
    let body = member.rings[&key].directory.held_deposits(shelf)[0].body_hash();
    receive_answer(
        &mut sender,
        network.metadata,
        Response::Accepted,
        &mut entropy,
    );
    assert_eq!(
        sender.take_activity(),
        [ActivityFact::Sent(BoxReference { shelf, body })]
    );
}

#[test]
fn ancestor_copy_seat_discovery_carries_through_its_namer() {
    carried_copy_check(false, false, None);
}

#[test]
fn primary_knock_seat_discovery_carries_through_its_namer() {
    carried_copy_check(true, false, None);
}

#[test]
fn a2_copy_check_carries_through_the_replacement_pointers_namer() {
    let (mut sender, key, mut entropy) = queued_knock_sender();
    let (stale, shelf) = start_primary_knock_lookup(&mut sender, key, &mut entropy);
    let namer = holder_peer(62);
    let replacement = Peer {
        pointer: holder_peer(63).pointer,
        ..stale.recipient
    };
    wake_contact(&mut sender, key, namer);
    let resolution = b03_complete(
        &mut sender,
        &mut entropy,
        stale,
        NetworkOutcome::DirectUnreachable,
    );
    // The restored live invitation also sweeps its card shelf. Distinguish
    // that independent query from the replacement pointer lookup.
    let reader = fixture_directory_query(&resolution, shelf, namer)
        .metadata
        .request;
    let queries: Vec<_> = resolution
        .into_iter()
        .filter(|effect| !matches!(effect, Effect::Send(send) if send.metadata.request == reader))
        .collect();
    let query = holder_query(&queries, namer, replacement);
    let retried = receive_answer(&mut sender, query, b03_nodes(replacement), &mut entropy);
    let find = fixture_directory_query(&retried, shelf, replacement).metadata;
    assert_eq!(find.request, stale.request);
    let checks = receive_answer(&mut sender, find, Response::Nodes(vec![]), &mut entropy);
    let (check, get) = wake_requests(&checks)
        .find(|(send, verb)| {
            send.metadata.recipient == replacement
                && matches!(verb, Verb::Get { shelf: asked, .. } if *asked == shelf.placement())
        })
        .expect("replacement member receives the copy GET");
    let carried = b03_complete(
        &mut sender,
        &mut entropy,
        check.metadata,
        NetworkOutcome::DirectUnreachable,
    );
    assert!(
        wake_requests(&carried).any(|(send, verb)| {
            send.metadata.request == check.metadata.request
                && send.metadata.recipient == namer
                && matches!(verb, Verb::Forward { to, message, .. }
                if to == replacement.pointer && *message == get)
        }),
        "copy GET must carry through the replacement pointer's namer"
    );
}

#[test]
fn ancestor_deposit_reuses_the_carried_check_route() {
    carried_copy_check(false, true, None);
}

#[test]
fn primary_deposit_reuses_the_carried_check_route() {
    carried_copy_check(true, true, None);
}

#[test]
fn ancestor_deposit_tries_direct_target_after_carrier_only_failure() {
    carried_copy_check(false, true, Some(NetworkOutcome::DirectUnreachable));
}

#[test]
fn primary_deposit_tries_direct_target_after_carrier_only_failure() {
    carried_copy_check(true, true, Some(NetworkOutcome::DirectUnreachable));
}

#[test]
fn primary_deposit_tries_direct_target_after_carrier_only_refusal() {
    carried_copy_check(
        true,
        true,
        Some(NetworkOutcome::CarrierRefused {
            by: holder_peer(61),
        }),
    );
}

fn lose_knock_request(
    node: &mut Node,
    request: NetworkMetadata,
    refused: bool,
    entropy: &mut Sequence,
) {
    if refused {
        receive_answer(node, request, Response::Refused { closer: vec![] }, entropy);
    } else {
        b03_complete(node, entropy, request, NetworkOutcome::GaveUp);
    }
}

fn assert_knock_retry(
    node: &mut Node,
    key: RingKey,
    previous: NetworkMetadata,
    entropy: &mut Sequence,
) {
    assert!(node.copy_work.is_empty(), "completed copy work survived");
    assert!(node.copy_consumers.is_empty(), "copy consumer survived");
    let (retried, _) = start_primary_knock_lookup(node, key, entropy);
    assert_ne!(retried.request, previous.request);
    assert_eq!(retried.request.context, previous.request.context);
}

fn knock_lookup_allows_retry(refused: bool) {
    let (mut node, key, mut entropy) = queued_knock_sender();
    let (find, _) = start_primary_knock_lookup(&mut node, key, &mut entropy);
    lose_knock_request(&mut node, find, refused, &mut entropy);
    assert_knock_retry(&mut node, key, find, &mut entropy);
}

#[test]
fn knock_post_retry_after_lookup_refusal() {
    knock_lookup_allows_retry(true);
}

#[test]
fn knock_post_retry_after_lookup_give_up() {
    knock_lookup_allows_retry(false);
}

fn knock_check_allows_retry(refused: bool) {
    let (mut node, key, mut entropy) = queued_knock_sender();
    let (find, shelf) = start_primary_knock_lookup(&mut node, key, &mut entropy);
    let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
    lose_knock_request(&mut node, get, refused, &mut entropy);
    assert_knock_retry(&mut node, key, find, &mut entropy);
}

#[test]
fn knock_post_retry_after_check_refusal() {
    knock_check_allows_retry(true);
}

#[test]
fn knock_post_retry_after_check_give_up() {
    knock_check_allows_retry(false);
}

fn release_primary_knock(
    node: &mut Node,
    release: Effects,
    entropy: &mut Sequence,
) -> NetworkMetadata {
    let wal = release
        .into_iter()
        .filter(|effect| matches!(effect, Effect::Persist(_)))
        .collect();
    let sent = node
        .step(persistence_receipt(wal), node.last_clock, entropy)
        .unwrap();
    let (deposit, _) = wake_requests(&sent)
        .find(|(_, verb)| matches!(verb, Verb::Deposit { .. }))
        .expect("primary DEPOSIT");
    deposit.metadata
}

fn knock_deposit_allows_retry(refused: bool) {
    let (mut node, key, mut entropy) = queued_knock_sender();
    let release = complete_primary_knock_check(&mut node, key, &mut entropy);
    let deposit = release_primary_knock(&mut node, release, &mut entropy);
    lose_knock_request(&mut node, deposit, refused, &mut entropy);
    assert_knock_retry(&mut node, key, deposit, &mut entropy);
}

#[test]
fn knock_post_retry_after_deposit_refusal() {
    knock_deposit_allows_retry(true);
}

#[test]
fn knock_post_retry_after_deposit_give_up() {
    knock_deposit_allows_retry(false);
}

#[test]
fn activity_tracks_only_the_exact_accepted_primary_not_delivery_or_failure() {
    for accepted in [false, true] {
        let (mut node, key, mut entropy) = queued_knock_sender();
        node.enable_activity();
        node.enable_request_observations();
        let (deposit, boxed) = first_knock_deposit(&mut node, key, &mut entropy);
        let reference = BoxReference {
            shelf: boxed.placement(),
            body: boxed.body_hash(),
        };
        assert_eq!(node.take_activity(), [ActivityFact::Created(reference)]);
        assert!(!node.activity_holdings().any(|r| r == reference));
        b03_complete(
            &mut node,
            &mut entropy,
            deposit,
            NetworkOutcome::FinalDelivered,
        );
        assert!(node.take_activity().is_empty());
        let answer = if accepted {
            Response::Accepted
        } else {
            Response::Refused { closer: vec![] }
        };
        receive_answer(&mut node, deposit, answer, &mut entropy);
        let diagnostic = PolicyObservation::PrimaryAccepted {
            id: boxed.id(),
            shelf: boxed.placement(),
            peer: deposit.recipient.id,
            epoch: Node::network_epoch(node.last_clock),
            kind: PrimaryKind::Invitation,
        };
        assert_eq!(node.take_observations().contains(&diagnostic), accepted);
        assert_eq!(
            node.take_activity(),
            accepted
                .then_some(ActivityFact::Sent(reference))
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn knock_post_retry_waits_for_the_active_attempt_then_stops_on_acceptance() {
    let (mut node, key, mut entropy) = queued_knock_sender();
    let thread = node.state.outbound_knocks[0].thread.keys.thread_id;
    let (find, shelf) = start_primary_knock_lookup(&mut node, key, &mut entropy);
    let owner = sealed_knock_key(
        find.request.context,
        Node::network_epoch(node.last_clock),
        thread,
    );
    assert!(
        node.schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert_eq!(node.copy_work.len(), 1, "a duplicate copy was started");
    let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
    assert!(
        node.schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert_eq!(node.copy_work.len(), 1, "a duplicate check was started");

    let release = answer_empty_knock_check(&mut node, get, shelf, &mut entropy);
    assert!(node.copy_work.is_empty());
    assert!(
        node.schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    let deposit = release_primary_knock(&mut node, release, &mut entropy);
    assert!(
        node.schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    b03_complete(
        &mut node,
        &mut entropy,
        deposit,
        NetworkOutcome::FinalDelivered,
    );
    assert!(
        node.schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(
        !node.confirmed_posts.contains(&owner),
        "no semantic acceptance yet"
    );

    receive_answer(&mut node, deposit, Response::Accepted, &mut entropy);
    assert!(
        node.confirmed_posts.contains(&owner),
        "acceptance confirms delivery"
    );
    assert!(
        node.schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn knock_post_retry_stops_when_the_check_finds_the_knock() {
    let (mut node, key, mut entropy) = queued_knock_sender();
    node.enable_activity();
    node.enable_request_observations();
    let thread = node.state.outbound_knocks[0].thread.keys.thread_id;
    let (find, shelf) = start_primary_knock_lookup(&mut node, key, &mut entropy);
    let boxed = &node.copy_work.values().next().unwrap().boxed;
    let snapshot =
        fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage([boxed.id()])).unwrap());
    let boxes = vec![boxed.bytes().to_vec()];
    let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
    let owner = sealed_knock_key(
        find.request.context,
        Node::network_epoch(node.last_clock),
        thread,
    );
    assert!(
        !node.confirmed_posts.contains(&owner),
        "check is still pending"
    );

    let checked = receive_answer(
        &mut node,
        get,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot,
            boxes,
        }),
        &mut entropy,
    );
    assert!(!has_knock_deposit(
        &checked,
        Node::network_epoch(node.last_clock)
    ));
    assert!(node.copy_work.is_empty());
    assert!(
        node.confirmed_posts.contains(&owner),
        "the member already held the knock"
    );
    assert!(
        !node
            .take_activity()
            .iter()
            .any(|fact| matches!(fact, ActivityFact::Sent(_)))
    );
    assert!(
        !node
            .take_observations()
            .iter()
            .any(|fact| matches!(fact, PolicyObservation::PrimaryAccepted { .. }))
    );
    assert!(
        node.schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
}

fn primary_observations(node: &mut Node) -> Vec<PolicyObservation> {
    node.take_observations()
        .into_iter()
        .filter(|fact| {
            matches!(
                fact,
                PolicyObservation::PrimaryAccepted { .. } | PolicyObservation::PrimaryHeld { .. }
            )
        })
        .collect()
}

fn check_at_holder(
    sender: &mut Node,
    entropy: &mut Sequence,
    holder: &mut Node,
    holder_entropy: &mut Sequence,
    key: RingKey,
    expected: Vec<Vec<u8>>,
) -> Effects {
    let (find, shelf) = start_primary_knock_lookup(sender, key, entropy);
    let asks = receive_answer(sender, find, Response::Nodes(vec![]), entropy);
    let (get, _) = wake_requests(&asks)
        .find(|(send, verb)| {
            send.metadata.recipient == holder.peer_for(key).unwrap()
                && matches!(verb, Verb::Get { shelf: asked, .. } if *asked == shelf.placement())
        })
        .expect("copy GET to the holder");
    let reply = wake_deliver(holder, holder_entropy, get);
    let data = only_send(&reply);
    assert_eq!(data.metadata.request.id, get.metadata.request.id);
    let Response::Data(Verb::Data { boxes, .. }) = Response::decode(data.body.as_slice()).unwrap()
    else {
        panic!("expected holder DATA");
    };
    assert_eq!(boxes, expected);
    wake_deliver(sender, entropy, data)
}

#[test]
fn lost_deposit_response_then_verified_get_proves_invitation_custody() {
    let (mut sender, key, mut entropy) = queued_knock_sender();
    sender.enable_activity();
    sender.enable_request_observations();
    let epoch = Node::network_epoch(sender.last_clock);
    let mut config = pull_input().0.config;
    let peer = holder_peer(61);
    config.rings[0].pointer = peer.pointer;
    config.deposit_capacity = airgraph_wire::schema::derive_box_geometry()
        .unwrap()
        .box_bytes;
    let mut holder = Node::new(config).unwrap();
    // Sequence increments before filling the ring ID.
    let mut holder_entropy = Sequence(peer.id[0] - 1);
    holder
        .initialize_rings(sender.last_clock, &mut holder_entropy)
        .unwrap();
    assert_eq!(holder.peer_for(key), Some(peer));
    let ring = &mut holder.rings.get_mut(&key).unwrap().ring;
    assert!(ring.joined(ring.context()));
    assert!(ring.registrations_scheduled(ring.context()));
    holder.online = true;

    // The first GET records the empty cut at the real holder.
    let release = check_at_holder(
        &mut sender,
        &mut entropy,
        &mut holder,
        &mut holder_entropy,
        key,
        vec![],
    );
    let wal = release
        .into_iter()
        .filter(|effect| matches!(effect, Effect::Persist(_)))
        .collect();
    let sent = sender
        .step(persistence_receipt(wal), sender.last_clock, &mut entropy)
        .unwrap();
    let (deposit, boxed) = sent_knock_deposit(&sent, epoch);
    let (request, _) = wake_requests(&sent)
        .find(|(send, _)| send.metadata == deposit)
        .unwrap();
    let admitted = wake_deliver(&mut holder, &mut holder_entropy, request);
    let replies = holder
        .step(
            persistence_receipt(admitted),
            holder.last_clock,
            &mut holder_entropy,
        )
        .unwrap();
    assert!(replies.iter().any(|effect| {
        matches!(effect, Effect::Send(reply)
            if reply.metadata.request.id == deposit.request.id
                && Response::decode(reply.body.as_slice()) == Ok(Response::Accepted))
    }));
    // Lose the semantic reply, not the deposit or its delivery receipt.
    drop(replies);
    b03_complete(
        &mut sender,
        &mut entropy,
        deposit,
        NetworkOutcome::FinalDelivered,
    );
    lose_knock_request(&mut sender, deposit, false, &mut entropy);
    assert!(sender.confirmed_posts.is_empty());
    assert!(primary_observations(&mut sender).is_empty());

    let checked = check_at_holder(
        &mut sender,
        &mut entropy,
        &mut holder,
        &mut holder_entropy,
        key,
        vec![boxed.bytes().to_vec()],
    );
    assert!(!has_knock_deposit(&checked, epoch));
    assert_eq!(sender.confirmed_posts.len(), 1);
    assert!(
        sender
            .schedule_knock_posts(key, &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(
        !sender
            .take_activity()
            .iter()
            .any(|fact| matches!(fact, ActivityFact::Sent(_)))
    );
    assert_eq!(
        primary_observations(&mut sender),
        [PolicyObservation::PrimaryHeld {
            id: boxed.id(),
            shelf: boxed.placement(),
            peer: peer.id,
            epoch,
            kind: PrimaryKind::Invitation,
        }]
    );
}

#[test]
fn key_only_data_and_snapshot_only_confirmation_do_not_prove_invitation_custody() {
    let (mut node, key, mut entropy, bob) = queued_knock_sender_and_recipient();
    node.enable_request_observations();
    let epoch = Node::network_epoch(node.last_clock);
    let posting =
        crate::first_contact::card_mailbox::seal_posting(&bob, 1, epoch, &mut entropy).unwrap();
    let (find, shelf) = start_primary_knock_lookup(&mut node, key, &mut entropy);
    assert_eq!(posting.placement(), shelf);
    let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
    let release = receive_answer(
        &mut node,
        get,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot: fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([posting.id()])).unwrap(),
            ),
            boxes: vec![posting.bytes().to_vec()],
        }),
        &mut entropy,
    );
    assert!(primary_observations(&mut node).is_empty());
    let deposit = release_primary_knock(&mut node, release, &mut entropy);
    lose_knock_request(&mut node, deposit, false, &mut entropy);
    let (find, shelf) = start_primary_knock_lookup(&mut node, key, &mut entropy);
    let id = node.copy_work.values().next().unwrap().boxed.id();
    assert_ne!(id, posting.id());
    let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
    let checked = receive_answer(
        &mut node,
        get,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot: fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([id])).unwrap(),
            ),
            boxes: vec![],
        }),
        &mut entropy,
    );
    assert!(!has_knock_deposit(&checked, epoch));
    assert_eq!(node.confirmed_posts.len(), 1);
    assert!(primary_observations(&mut node).is_empty());
}

fn sent_knock_deposit(effects: &Effects, epoch: u64) -> (NetworkMetadata, VerifiedBox) {
    let (metadata, shelf, posted, boxes) = wake_requests(effects)
        .find_map(|(send, verb)| match verb {
            Verb::Deposit {
                shelf,
                epoch,
                boxes,
                ..
            } => Some((send.metadata, shelf, epoch, boxes)),
            _ => None,
        })
        .expect("primary DEPOSIT");
    assert_eq!(posted, epoch);
    let [bytes] = boxes.try_into().expect("one invitation box");
    let boxed = VerifiedBox::verify(bytes, Shelf::from_placement(shelf)).unwrap();
    (metadata, boxed)
}

fn first_knock_deposit(
    node: &mut Node,
    key: RingKey,
    entropy: &mut Sequence,
) -> (NetworkMetadata, VerifiedBox) {
    let epoch = Node::network_epoch(node.last_clock);
    let release = complete_primary_knock_check(node, key, entropy);
    let wal = release
        .into_iter()
        .filter(|effect| matches!(effect, Effect::Persist(_)))
        .collect();
    let sent = node
        .step(persistence_receipt(wal), node.last_clock, entropy)
        .unwrap();
    sent_knock_deposit(&sent, epoch)
}

fn finish_knock_sender_rejoin(
    node: &mut Node,
    key: RingKey,
    moved: Effects,
    entropy: &mut Sequence,
) -> Effects {
    let current = node.context_for(key).unwrap();
    let own = node.peer_for(key).unwrap();
    let hub = holder_peer(61);
    let armed = node
        .step(persistence_receipt(moved), node.last_clock, entropy)
        .unwrap();
    let join = armed
        .into_iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(deadline)
                if matches!(node.deadlines[&deadline.token], Task::Join(ring) if ring == key) =>
            {
                Some(deadline)
            }
            _ => None,
        })
        .expect("IP change must schedule a new join");
    let DeadlineAt::Calendar(at) = join.at else {
        panic!("expected a calendar join deadline");
    };
    let clock = ClockSample {
        wall: at,
        ..node.last_clock
    };
    let joining = node
        .step(Input::Deadline(join.token), clock, entropy)
        .unwrap();
    let (probe, _) = wake_requests(&joining)
        .find(|(send, verb)| {
            send.metadata.recipient.pointer == hub.pointer
                && matches!(verb, Verb::FindNode { target } if *target == own.id)
        })
        .expect("rejoin FIND_NODE to the retained hub");
    assert_eq!(probe.metadata.request.context, current);
    let ready = receive_answer(
        node,
        NetworkMetadata {
            recipient: hub,
            ..probe.metadata
        },
        Response::Nodes(vec![]),
        entropy,
    );
    assert!(ready.iter().any(|effect| matches!(
        effect,
        Effect::Emit(event)
            if matches!(decode_event(event), Ok(NodeEvent::LocalReady { ring, id, .. })
                if ring == key && id == own.id)
    )));
    ready
}

#[test]
fn validated_ip_change_redrops_a_fresh_box_for_the_same_thread() {
    let (mut node, key, mut entropy, recipient) = queued_knock_sender_and_recipient();
    let epoch = Node::network_epoch(node.last_clock);
    let (deposit, first) = first_knock_deposit(&mut node, key, &mut entropy);
    receive_answer(&mut node, deposit, Response::Accepted, &mut entropy);

    let old = deposit.request.context;
    confirm_current_pointer(&mut node, old, &mut entropy);
    let moved = observe_own_pointer(&mut node, old, holder_peer(55).pointer, &mut entropy);
    assert_ne!(node.context_for(key), Some(old));
    let ready = finish_knock_sender_rejoin(&mut node, key, moved, &mut entropy);
    let shelf = first.placement();
    let (find, _) = wake_requests(&ready)
        .find(|(send, verb)| {
            send.metadata.recipient == holder_peer(61)
                && matches!(verb, Verb::FindNode { target } if *target == shelf.key())
        })
        .expect("rejoin scheduled a primary knock lookup");
    let get = start_primary_knock_check(&mut node, find.metadata, shelf, &mut entropy);
    let sent = answer_empty_knock_check(&mut node, get, shelf, &mut entropy);
    let (redrop, second) = sent_knock_deposit(&sent, epoch);
    assert_eq!(redrop.request.context, node.context_for(key).unwrap());
    assert_eq!(redrop.origin.pointer, holder_peer(55).pointer);
    assert_ne!(second.id(), first.id(), "rejoin reused the prior box ID");
    assert_eq!(
        node.sealed_posts
            .keys()
            .filter(|post| matches!(post.owner, PrimaryOwner::Knock(_)))
            .collect::<Vec<_>>(),
        vec![&sealed_knock_key(
            redrop.request.context,
            epoch,
            node.state.outbound_knocks[0].thread.keys.thread_id
        )],
        "retired ring kept its seal"
    );

    let first = open_knock_drop(&recipient, epoch, M1_CARD_DEPTH, &first).unwrap();
    let second = open_knock_drop(&recipient, epoch, M1_CARD_DEPTH, &second).unwrap();
    assert_eq!(second.keys.thread_id, first.keys.thread_id);
    assert_eq!(second.keys.transcript_hash, first.keys.transcript_hash);
}

#[test]
fn validated_port_change_retries_the_identical_knock_box() {
    let (mut node, key, mut entropy) = queued_knock_sender();
    let epoch = Node::network_epoch(node.last_clock);
    let (deposit, first) = first_knock_deposit(&mut node, key, &mut entropy);
    lose_knock_request(&mut node, deposit, true, &mut entropy);

    let context = deposit.request.context;
    confirm_current_pointer(&mut node, context, &mut entropy);
    let pointer = SocketAddr::new(deposit.origin.pointer.ip(), 41001);
    let adopted = observe_own_pointer(&mut node, context, pointer, &mut entropy);
    node.step(persistence_receipt(adopted), node.last_clock, &mut entropy)
        .unwrap();
    assert_eq!(node.context_for(key), Some(context));

    let sent = complete_primary_knock_check(&mut node, key, &mut entropy);
    let (retry, second) = sent_knock_deposit(&sent, epoch);
    assert_eq!(retry.request.context, context);
    assert_eq!(retry.origin.pointer, pointer);
    assert_eq!(second.id(), first.id());
    assert_eq!(second.bytes(), first.bytes());
}

#[test]
fn retry_reuses_the_same_sealed_knock_box_within_an_epoch() {
    for refused in [true, false] {
        let (mut node, key, mut entropy) = queued_knock_sender();
        let epoch = Node::network_epoch(node.last_clock);
        let thread = node.state.outbound_knocks[0].thread.keys.thread_id;
        let (find, shelf) = start_primary_knock_lookup(&mut node, key, &mut entropy);
        let first = node.copy_work.values().next().unwrap().boxed.clone();
        let get = start_primary_knock_check(&mut node, find, shelf, &mut entropy);
        let release = answer_empty_knock_check(&mut node, get, shelf, &mut entropy);
        let deposit = release_primary_knock(&mut node, release, &mut entropy);
        if !refused {
            b03_complete(
                &mut node,
                &mut entropy,
                deposit,
                NetworkOutcome::FinalDelivered,
            );
        }
        lose_knock_request(&mut node, deposit, refused, &mut entropy);

        let (retry_find, retry_shelf) = start_primary_knock_lookup(&mut node, key, &mut entropy);
        let retried = &node.copy_work.values().next().unwrap().boxed;
        assert_eq!(retried.id(), first.id(), "retry changed the knock ID");
        assert_eq!(
            retried.bytes(),
            first.bytes(),
            "retry changed the knock bytes"
        );
        let retry_get = start_primary_knock_check(&mut node, retry_find, retry_shelf, &mut entropy);
        // The holder can have a larger inventory; the returned box itself
        // confirms this knock even when the full snapshot differs.
        let snapshot = fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage([first.id(), [0; 32]])).unwrap(),
        );
        let checked = receive_answer(
            &mut node,
            retry_get,
            Response::Data(Verb::Data {
                shelf: retry_shelf.placement(),
                snapshot,
                boxes: vec![first.bytes().to_vec()],
            }),
            &mut entropy,
        );
        assert!(!has_knock_deposit(&checked, epoch));
        assert!(node.knock_deposits.is_empty());
        assert!(node.confirmed_posts.contains(&sealed_knock_key(
            retry_find.request.context,
            epoch,
            thread
        )));
    }
}

#[test]
fn sealed_knock_key_separates_ring_contexts_editions_and_threads() {
    let ring = RingKey {
        connection: ConnectionId(1),
        family: AddressFamily::Ipv4,
    };
    let context = GenerationContext {
        ring,
        generation: Generation(1),
    };
    let rejoined = GenerationContext {
        generation: Generation(2),
        ..context
    };
    let other_ring = GenerationContext {
        ring: RingKey {
            family: AddressFamily::Ipv6,
            ..ring
        },
        ..context
    };
    let key = sealed_knock_key(context, 3, [4; 32]);
    assert_ne!(key, sealed_knock_key(rejoined, 3, [4; 32]));
    assert_ne!(key, sealed_knock_key(other_ring, 3, [4; 32]));
    assert_ne!(key, sealed_knock_key(context, 4, [4; 32]));
    assert_ne!(key, sealed_knock_key(context, 3, [5; 32]));
}

#[test]
fn sealed_knock_cache_drops_prior_epochs_and_closed_threads() {
    let (mut node, key, mut entropy) = queued_knock_sender();
    let before = node.last_clock;
    let epoch = Node::network_epoch(before);
    let thread = node.state.outbound_knocks[0].thread.keys.thread_id;
    start_primary_knock_lookup(&mut node, key, &mut entropy);
    let first = node.copy_work.values().next().unwrap().boxed.clone();
    let old_key = sealed_knock_key(node.context_for(key).unwrap(), epoch, thread);
    node.sealed_posts.insert(old_key, first.clone());

    let turn = ClockSample {
        wall: WallTime(Duration::from_secs(
            (epoch + 1) * v0::NETWORK_EPOCH_HOURS * 3600,
        )),
        ..before
    };
    node.last_clock = turn;
    node.calendar(before.wall, turn, &mut entropy).unwrap();
    assert!(
        !node.sealed_posts.contains_key(&old_key),
        "prior epoch survived"
    );

    let key = phase2_join_with_peer(&mut node, holder_peer(61));
    let ring = &mut node.rings.get_mut(&key).unwrap().ring;
    assert!(ring.registrations_scheduled(ring.context()));
    start_primary_knock_lookup(&mut node, key, &mut entropy);
    let next = &node.copy_work.values().next().unwrap().boxed;
    assert_ne!(first.id(), next.id());
    let new_key = sealed_knock_key(node.context_for(key).unwrap(), epoch + 1, thread);
    assert_eq!(node.sealed_posts.get(&new_key), Some(next));

    let row = &mut node.state.outbound_knocks[0];
    assert!(row.record_release(epoch + 1, turn.wall));
    let end = row.post_until().unwrap();
    node.note_snapshot_expiry(end);
    let closed = ClockSample { wall: end, ..turn };
    node.last_clock = closed;
    node.calendar(turn.wall, closed, &mut entropy).unwrap();
    assert!(node.state.outbound_knocks[0].window_closed);
    assert!(node.sealed_posts.is_empty(), "closed thread survived");
}

#[test]
fn queued_knock_lifetime_survives_restarts_and_starts_at_the_first_release() {
    let (mut node, mut entropy, _, bob, _) = contacts();
    node.online = false;
    let queued_at = node.last_clock;
    let wal = intent::promoted_knock(
        &mut node,
        &bob.export_card().unwrap(),
        terms(),
        &mut entropy,
    );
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
