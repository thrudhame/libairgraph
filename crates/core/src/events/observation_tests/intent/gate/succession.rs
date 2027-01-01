use super::*;
use crate::first_contact::{
    CandidateRoot, TerminalReason, accept::build_acceptance, card_mailbox::successor_fixture,
    reply_shelf, seal_knock_drop,
};
use crate::identity::WriterRow;
use crate::opening::{ContactOrigin, PrekeyPolicy};
use crate::recovery::PersistOperation;

const REQUEST: NodeId = [123; 32];

fn posted(node: &mut Node, bob: &SelfIdentity, entropy: &mut Sequence) -> VerifiedBox {
    let alice = node.state.self_identity.as_ref().unwrap();
    let terms = KnockTerms {
        epoch_hours: 8,
        window_hours: 96,
        intro: Some(b"invite".to_vec()),
    };
    let thread = build_knock_thread(
        alice,
        bob.card(),
        bob.pq_companion().public_key(),
        terms,
        entropy,
    )
    .unwrap();
    let boxed = seal_knock_drop(&thread, 0, M1_CARD_DEPTH, entropy).unwrap();
    let mut row = OutboundKnock::queued(node.current_wall(), thread);
    row.request_id = Some(REQUEST);
    assert!(row.record_release(0, node.current_wall()));
    node.state.outbound_knocks.push(row);
    boxed
}

fn reply(
    node: &Node,
    bob: &SelfIdentity,
    boxed: &VerifiedBox,
    generation: u64,
    entropy: &mut Sequence,
) -> VerifiedBox {
    let knock = open_knock_drop(bob, 0, M1_CARD_DEPTH, boxed).unwrap();
    build_acceptance(
        bob,
        &knock,
        |stream_index| {
            vec![WriterRow {
                card: bob.card(),
                generation,
                cert: bob.local().cert,
                stream_index,
                status: 0,
                tip: None,
            }]
        },
        entropy,
    )
    .unwrap()
    .recordable()
    .seal_drop(&knock.keys, 0, node.kcontrol.read_depth() + 1, entropy)
    .unwrap()
}

fn ingest(
    node: &mut Node,
    ring: RingKey,
    boxes: &[VerifiedBox],
    entropy: &mut Sequence,
) -> Effects {
    let offer = &node.state.outbound_knocks[0].thread.offer;
    let shelf = reply_shelf(
        offer.reply_entropy.as_bytes(),
        0,
        node.kcontrol.read_depth(),
    )
    .unwrap();
    node.schedule_new_reply_pulls(ring, entropy).unwrap();
    let pull = node
        .active_reader_pull(node.context_for(ring).unwrap(), shelf)
        .unwrap();
    node.read_reply_boxes(&[pull], shelf, boxes).unwrap()
}

#[test]
fn verified_generation_gates_ingestion_direct_install_and_candidate_restore() {
    let (mut node, mut entropy, ring, _, _) = fixture();
    wake_contact(&mut node, ring, holder_peer(61));
    let (path, bob) = successor_fixture();
    let knock = posted(&mut node, &bob, &mut entropy);
    let id = node.state.outbound_knocks[0].thread.keys.thread_id;
    node.state.outbound_knocks[0].request_id = Some(id);
    assert!(Snapshot::decode(node.state.encode(node.config.state_limit).unwrap()).is_err());
    node.state.outbound_knocks[0].request_id = Some(REQUEST);
    let wrong = reply(&node, &bob, &knock, 1, &mut entropy);
    let right = reply(&node, &bob, &knock, 2, &mut entropy);
    node.state.outbound_knocks[0].path = path;
    assert!(ingest(&mut node, ring, &[wrong], &mut entropy).is_empty());
    assert!(node.state.acceptance_candidates.is_empty());
    assert_eq!(ingest(&mut node, ring, &[right], &mut entropy).len(), 1);
    node.state.acceptance_candidates[0].accepted.roster[0].generation = 1;
    assert!(node.install_candidate().unwrap().is_none());
    assert!(Snapshot::decode(node.state.encode(node.config.state_limit).unwrap()).is_err());
    node.state.acceptance_candidates[0].accepted.roster[0].generation = 2;
    let saved = phase2_checkpoint(&node.install_candidate().unwrap().unwrap());
    assert_eq!(saved.outbound_knocks[0].request_id, Some(REQUEST));
    let id = saved.acceptance_candidates[0].accepted.keys.conv_id;
    assert_eq!(saved.conversations[&id].knowledge.writers[1].generation, 2);
    let live = &saved.outbound_knocks[0];
    assert!(
        crate::identity::Knowledge::first_contact_profile(
            &live.thread.offer,
            &saved.acceptance_candidates[0].accepted,
            &bob,
            ContactOrigin::Accepter {
                thread_id: live.thread.keys.thread_id
            }
        )
        .is_err(),
        "a provisioned local accepter still requires generation one"
    );
}

fn erased(effects: &Effects, forbidden: &[Vec<u8>]) -> Snapshot {
    let persist = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Persist(persist) => Some(persist),
            _ => None,
        })
        .unwrap();
    let PersistOperation::Erase { state, .. } = crate::recovery::decode_persist(persist).unwrap()
    else {
        panic!("terminal observation needs an erase checkpoint");
    };
    for bytes in forbidden {
        assert!(
            !state
                .bytes
                .as_slice()
                .windows(bytes.len())
                .any(|window| window == bytes)
        );
    }
    Snapshot::decode(state).unwrap()
}

fn live_sweep(settled: bool, conflict: bool) -> (Node, Sequence, Snapshot, ConversationId) {
    let (mut node, mut entropy, ring, bob, shelf) = fixture();
    let knock = posted(&mut node, &bob, &mut entropy);
    let thread = &node.state.outbound_knocks[0].thread;
    let id = thread.keys.thread_id;
    let mut forbidden = vec![
        thread.ct_1.to_vec(),
        thread.pq_seed.as_bytes().to_vec(),
        thread.pq_1.as_bytes().to_vec(),
        thread.ephemeral.as_bytes().to_vec(),
        thread.keys.knock.as_bytes().to_vec(),
        knock.bytes().to_vec(),
    ];
    // A bare card's authenticated generation need not be one.
    let accepted = reply(&node, &bob, &knock, 4, &mut entropy);
    wake_contact(&mut node, ring, holder_peer(61));
    let start = node
        .step(Input::ClockAdvanced, node.last_clock, &mut entropy)
        .unwrap();
    let ask = discover(&mut node, &mut entropy, lookup(&start, ring, shelf), shelf);
    assert_eq!(ingest(&mut node, ring, &[accepted], &mut entropy).len(), 1);
    let conv = node.state.acceptance_candidates[0].accepted.keys.conv_id;
    if settled {
        let write = node.install_candidate().unwrap().unwrap();
        node.step(persistence_receipt(write), node.last_clock, &mut entropy)
            .unwrap();
        assert_eq!(
            node.state.conversations[&conv].knowledge.writers[1].generation,
            4
        );
    } else {
        forbidden.push(
            node.state.acceptance_candidates[0]
                .accepted
                .keys
                .master
                .as_bytes()
                .to_vec(),
        );
    }
    node.schedule_knock_posts(ring, &mut entropy).unwrap();
    let post = knocks::sealed_knock_key(node.context_for(ring).unwrap(), 0, id);
    let sealed = node.sealed_posts[&post].clone();
    forbidden.push(sealed.bytes().to_vec());
    let delayed = || knocks::KnockDeposit {
        thread: id,
        context: post.context,
        route: Route::direct(holder_peer(61)),
        epoch: 0,
        boxed: sealed.clone(),
    };
    node.knock_deposits.push(delayed());
    let notice = forward_fixture(0, false, &mut entropy);
    let fork = forward_fixture(0, true, &mut entropy);
    let mut page_boxes = vec![&notice];
    if conflict {
        page_boxes.push(&fork);
    }
    let write = receive_answer(
        &mut node,
        ask,
        page(shelf, &page_boxes, &page_boxes),
        &mut entropy,
    );
    let saved = erased(&write, &forbidden);
    assert_eq!(saved.terminal_knocks.len(), 1);
    let terminal = &saved.terminal_knocks[0];
    assert_eq!(terminal.thread_id, id);
    assert_eq!(terminal.request_id, Some(REQUEST));
    match &terminal.reason {
        TerminalReason::Expired(path) => {
            assert!(!conflict);
            assert_eq!(path.generation(), Some(2));
        }
        TerminalReason::Conflict(a, b) => {
            assert!(conflict);
            assert_ne!(a.card(), b.card());
        }
    }
    assert!(saved.outbound_knocks.is_empty() && saved.pending_contacts.is_empty());
    assert!(node.reply_pulls.is_empty() && node.knock_deposits.is_empty());
    assert!(!node.sealed_posts.contains_key(&post));
    assert!(!node.primary_post_pending(post));
    assert!(!node.contact_gate.has_pulls());
    assert!(wake_requests(&write).all(|(_, verb)| !matches!(verb, Verb::Deposit { .. })));
    let receipt = c16_checkpoint(&write).1;
    let after = node.step(receipt, node.last_clock, &mut entropy).unwrap();
    assert!(wake_requests(&after).all(|(_, verb)| !matches!(verb, Verb::Deposit { .. })));
    assert!(
        node.release_knock_deposits(vec![delayed()], &mut entropy)
            .unwrap()
            .is_empty()
    );
    assert!(
        node.schedule_knock_posts(ring, &mut entropy)
            .unwrap()
            .is_empty()
    );
    let rows = list(&mut node, &mut entropy);
    assert_eq!(rows.outbound.len(), 1, "retirement lost the invitation");
    assert_eq!(rows.outbound[0].thread_id, id);
    assert_eq!(
        rows.outbound[0].persona_fingerprint,
        author_fingerprint(&bob.card().persona_pub).unwrap()
    );
    assert_eq!(
        rows.outbound[0].disposition,
        if conflict {
            KnockDisposition::Conflict
        } else {
            KnockDisposition::Expired { retired: true }
        }
    );
    assert!(rows.outbound[0].intro.is_none());
    assert_eq!(
        rows.links,
        [ContactLink {
            request_id: REQUEST,
            thread_id: id
        }]
    );
    (node, entropy, saved, conv)
}

#[test]
fn terminal_erase_preparation_failure_preserves_the_checked_cut_for_retry() {
    let (mut node, mut entropy, ring, bob, shelf) = fixture();
    posted(&mut node, &bob, &mut entropy);
    wake_contact(&mut node, ring, holder_peer(61));
    let now = node.last_clock;
    let start = node.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
    let ask = discover(&mut node, &mut entropy, lookup(&start, ring, shelf), shelf);
    let notice = forward_fixture(0, false, &mut entropy);
    let bytes = page(shelf, &[&notice], &[&notice]).encode().unwrap();
    let input = Input::Network(NetworkEnvelope {
        metadata: NetworkMetadata {
            origin: ask.recipient,
            recipient: ask.origin,
            origin_validation: OriginValidation::ReturnRoutable,
            ..ask
        },
        body: BoundedBytes::new(bytes.clone(), ByteLimit(bytes.len())).unwrap(),
    });
    let limit = node.config.state_limit;
    node.config.state_limit = ByteLimit(1);
    assert!(node.step(input, now, &mut entropy).is_err());
    assert!(node.state.terminal_knocks.is_empty());
    assert_eq!(
        node.contact_gate.completed(),
        Some(node.state.outbound_knocks[0].thread.keys.thread_id)
    );
    node.config.state_limit = limit;
    let retry = node.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
    let saved = erased(&retry, &[]);
    assert_eq!(saved.terminal_knocks[0].request_id, Some(REQUEST));
    assert!(saved.outbound_knocks.is_empty());
}

#[test]
fn terminal_conflict_beats_pending_install_and_releases_nothing() {
    let (node, mut entropy, mut saved, _) = live_sweep(false, true);
    assert!(saved.terminal_knocks[0].offer().is_none());
    assert!(saved.acceptance_candidates.is_empty() && saved.conversations.is_empty());
    let limit = node.config.state_limit;
    let image = saved.encode_reference_state(limit).unwrap();
    let mut reopened = Node::new(node.config).unwrap();
    reopened
        .step(Input::Restore(image), node.last_clock, &mut entropy)
        .unwrap();
    let rows = list(&mut reopened, &mut entropy);
    assert_eq!(rows.outbound.len(), 1);
    assert_eq!(
        rows.outbound[0].thread_id,
        saved.terminal_knocks[0].thread_id
    );
    assert_eq!(rows.outbound[0].disposition, KnockDisposition::Conflict);
    assert_eq!(rows.links[0].request_id, REQUEST);
    saved.terminal_knocks[0].request_id = Some(saved.terminal_knocks[0].thread_id);
    assert!(Snapshot::decode(saved.encode(limit).unwrap()).is_err());
}

#[test]
fn terminal_receipt_reopens_the_settled_channel_but_cannot_issue_another() {
    let (mut node, mut entropy, saved, conv) = live_sweep(true, false);
    let now = node.last_clock;
    let limit = node.config.state_limit;
    let image = saved.encode_reference_state(limit).unwrap();
    let master = saved.acceptance_candidates[0]
        .accepted
        .keys
        .master
        .as_bytes();
    assert_eq!(
        image
            .bytes
            .as_slice()
            .windows(master.len())
            .filter(|part| *part == master)
            .count(),
        1
    );
    let reopen = |state: &Snapshot| Snapshot::decode(state.encode(limit).unwrap());
    let id = saved.terminal_knocks[0].thread_id;
    let binding = saved.acceptance_candidates[0].accepted.transcript_hash;
    for change in 0..8 {
        let mut broken = reopen(&saved).unwrap();
        let row = &mut broken.acceptance_candidates[0];
        match change {
            0 => row.accepted.transcript_hash[0] ^= 1,
            1 => row.accepted.ct_2[0] ^= 1,
            2 => row.root = CandidateRoot::Pending,
            3 => broken.terminal_knocks[0].request_id = None,
            4 => broken.terminal_knocks.clear(),
            5 => broken.acceptance_candidates.clear(),
            6 => broken
                .terminal_knocks
                .push(reopen(&saved).unwrap().terminal_knocks.remove(0)),
            _ => broken.conversations.clear(),
        }
        assert!(reopen(&broken).is_err(), "corruption {change}");
    }
    node.config.prekey_policy = Some(PrekeyPolicy {
        window_epochs: 3,
        settle_epochs: 2,
    });
    let mut restarted = Node::new(node.config).unwrap();
    restarted
        .step(Input::Restore(image), now, &mut entropy)
        .unwrap();
    assert_eq!(restarted.state.terminal_knocks[0].thread_id, id);
    let rows = list(&mut restarted, &mut entropy);
    assert_eq!(rows.outbound.len(), 1);
    assert_eq!(rows.outbound[0].thread_id, id);
    assert_eq!(
        rows.outbound[0].disposition,
        KnockDisposition::Expired { retired: true }
    );
    assert_eq!(
        rows.links,
        [ContactLink {
            request_id: REQUEST,
            thread_id: id
        }]
    );
    assert!(restarted.install_candidate().unwrap().is_none());
    restarted.online = true;
    let intent = restarted.reserve_opening(conv, 0, &mut entropy).unwrap();
    let exact = restarted
        .step(persistence_receipt(intent), now, &mut entropy)
        .unwrap();
    let PersistOperation::CommitExact { state, .. } = checkpoint(&exact) else {
        panic!("expected exact requester opening");
    };
    let reopened = Snapshot::decode(state).unwrap();
    assert_eq!(
        reopened.acceptance_candidates[0].accepted.transcript_hash,
        binding
    );
    assert_eq!(reopened.outbox[0].control_offsets.len(), 2);
}
