use super::*;
use crate::first_contact::accept::build_acceptance;
use crate::first_contact::{
    KnockTerms, M1_CARD_DEPTH, build_knock_thread, open_knock_drop, reply_shelf, seal_knock_drop,
};
use crate::identity::{WriterRow, decode_shareable_card, provision_fresh_identity};
use airgraph_crypto::Secret;

mod crossed;
mod lifetime;

fn contacts() -> (
    Node,
    Sequence,
    RingKey,
    crate::identity::SelfIdentity,
    crate::identity::SelfIdentity,
) {
    let (mut node, entropy, ring) = wake_node(1);
    let alice = provision_fresh_identity(&Secret::new([1; 32]), Secret::new([2; 32])).unwrap();
    let bob = provision_fresh_identity(&Secret::new([3; 32]), Secret::new([4; 32])).unwrap();
    let bob_two = provision_fresh_identity(&Secret::new([3; 32]), Secret::new([5; 32])).unwrap();
    node.state.self_identity = Some(alice);
    (node, entropy, ring, bob, bob_two)
}

fn terms() -> KnockTerms {
    KnockTerms {
        epoch_hours: 8,
        window_hours: 1,
        intro: None,
    }
}

fn stored_candidate() -> (Node, Sequence, [u8; 32]) {
    let (node, entropy, conv_id, _) = stored_candidate_with_reply();
    (node, entropy, conv_id)
}

fn stored_candidate_with_reply() -> (Node, Sequence, [u8; 32], VerifiedBox) {
    use crate::first_contact::{
        AcceptanceCandidate, CandidateRoot, OutboundKnock, accept::open_acceptance,
    };
    let (mut node, mut entropy, _, bob, _) = contacts();
    node.online = false;
    let alice = node.state.self_identity.as_ref().unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(alice, card, &pq, terms(), &mut entropy).unwrap();
    let knock = seal_knock_drop(&thread, 0, M1_CARD_DEPTH, &mut entropy).unwrap();
    let admitted = open_knock_drop(&bob, 0, M1_CARD_DEPTH, &knock).unwrap();
    let reply = build_acceptance(
        &bob,
        &admitted,
        |stream_index| {
            vec![WriterRow {
                card: bob.card(),
                generation: 1,
                cert: bob.local().cert,
                stream_index,
                status: 0,
                tip: None,
            }]
        },
        &mut entropy,
    )
    .unwrap()
    .recordable()
    .seal_drop(
        &admitted.keys,
        0,
        node.kcontrol.read_depth() + 1,
        &mut entropy,
    )
    .unwrap();
    let accepted = open_acceptance(alice, &thread, 0, &reply).unwrap();
    let conv_id = accepted.keys.conv_id;
    let thread_id = thread.keys.thread_id;
    let now = node.current_wall();
    let mut outbound = OutboundKnock::queued(now, thread);
    assert!(outbound.record_release(0, now));
    node.state.outbound_knocks.push(outbound);
    node.state.acceptance_candidates.push(AcceptanceCandidate {
        thread_id,
        found_epoch: 0,
        accepted,
        root: CandidateRoot::Pending,
    });
    (node, entropy, conv_id, reply)
}

#[test]
fn conversation_query_reports_candidate_provenance_and_installed_author() {
    let (mut node, mut entropy, conv_id) = stored_candidate();
    let thread_id = node.state.acceptance_candidates[0].thread_id;
    let cert = node.state.self_identity.as_ref().unwrap().local().cert;
    let origin = Value::Array(vec![b(&thread_id), Value::Uint(0)]);
    let check_metadata = |state: &ConversationState, author: Value| {
        let encoded = state.value();
        let fields = encoded.array().unwrap();
        assert_eq!(fields.get(4), Some(&author), "local author projection");
        assert_eq!(fields.get(5), Some(&origin), "contact origin projection");
    };
    let query = |node: &mut Node, entropy: &mut Sequence| {
        let command = CommandId(91);
        let effects = node
            .step(
                Command::ListConversationStates.encode(command).unwrap(),
                node.last_clock,
                entropy,
            )
            .unwrap();
        effects
            .iter()
            .find_map(|effect| match effect {
                Effect::Emit(event) if event.command == Some(command) => {
                    match decode_event(event).unwrap() {
                        NodeEvent::ConversationStates(rows) => Some(rows),
                        other => panic!("unexpected query reply: {other:?}"),
                    }
                }
                _ => None,
            })
            .expect("conversation state reply")
    };
    // Hold the candidate pending while the first query executes.
    node.state.outbound_knocks[0].observe_epoch(1);
    let rows = query(&mut node, &mut entropy);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].conv_id, conv_id);
    assert_eq!(rows[0].capability, ConversationCapability::WaitingForRoot);
    check_metadata(&rows[0], Value::Null);

    let (mut node, mut entropy, _) = stored_candidate();
    let install = node.install_candidate().unwrap().unwrap();
    let uncommitted = node.conversation_state(conv_id);
    assert_eq!(
        uncommitted.capability,
        ConversationCapability::WaitingForRoot
    );
    check_metadata(&uncommitted, Value::Null);
    node.step(persistence_receipt(install), node.last_clock, &mut entropy)
        .unwrap();
    let rows = query(&mut node, &mut entropy);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].conv_id, conv_id);
    assert_eq!(rows[0].capability, ConversationCapability::Undesignated);
    check_metadata(&rows[0], b(&crate::identity::cert_digest(&cert).unwrap()));
}

#[test]
fn restores_and_installs_non_crossed_candidate_without_any_local_stream_entry() {
    let (node, mut entropy, conv_id) = stored_candidate();
    let clock = node.last_clock;
    let mut reopened = Node::new(node.config).unwrap();
    let image = node.state.encode(reopened.config.state_limit).unwrap();
    let mut effects = reopened
        .step(Input::Restore(image), clock, &mut entropy)
        .unwrap();
    if effects.is_empty() {
        effects = reopened
            .step(Input::ClockAdvanced, clock, &mut entropy)
            .unwrap();
    }
    let state = phase2_checkpoint(&effects);
    let conv = &state.conversations[&conv_id];
    assert_eq!(
        state.acceptance_candidates[0].root,
        crate::first_contact::CandidateRoot::Settled {
            epoch0: 0,
            witness: None
        }
    );
    assert_eq!(
        conv.opening.as_ref().unwrap().local,
        crate::opening::LocalOpening::Due
    );
    assert!(conv.author.as_ref().unwrap().high_water().is_none());
    assert!(conv.prekeys.own.is_none());
    assert!(state.outbox.is_empty());
}

#[test]
fn observed_epoch_turn_holds_candidate_after_restore_with_clock_rollback() {
    let (mut node, mut entropy, conv_id) = stored_candidate();
    assert!(node.state.outbound_knocks[0].observe_epoch(1));
    let image = node.state.encode(node.config.state_limit).unwrap();
    let mut reopened = Node::new(node.config).unwrap();
    let effects = reopened
        .step(Input::Restore(image), node.last_clock, &mut entropy)
        .unwrap();
    assert!(effects.is_empty());
    assert_eq!(
        reopened.conversation_state(conv_id).capability,
        ConversationCapability::WaitingForRoot
    );
    assert_eq!(
        reopened.opening_queues_publication(conv_id),
        Err(CommandRejection::OpeningPending)
    );
}

#[test]
fn same_edition_late_install_pulls_the_peers_historical_stream() {
    let (mut node, mut entropy, conv_id) = stored_candidate();
    let ring = node.config.rings[0].key;
    node.online = true;
    wake_contact(&mut node, ring, holder_peer(61));
    node.last_clock.wall = WallTime(Duration::from_secs(24 * 3600));
    let activation = node.install_candidate().unwrap().unwrap();
    node.step(
        persistence_receipt(activation),
        node.last_clock,
        &mut entropy,
    )
    .unwrap();
    let conv = &node.state.conversations[&conv_id];
    let local = conv.author.as_ref().unwrap().identity.stream_index;
    let remote = conv
        .knowledge
        .writers
        .iter()
        .find(|row| row.stream_index != local)
        .unwrap();
    let now = node.current_wall();
    assert!(!conv.knowledge.clock.held_epochs(now).contains(&0));
    assert!(conv.receive_epochs(now, true).contains(&0));
    let shelf = stream_shelf(
        &conv.knowledge.secret,
        &remote.stream_index,
        0,
        node.kcontrol.read_depth(),
    )
    .unwrap();
    assert!(
        node.active_reader_pull(node.context_for(ring).unwrap(), shelf)
            .is_some()
    );
}

#[test]
fn crossed_candidate_discovers_live_and_historical_b_shelves_without_processing() {
    let (mut node, mut entropy, conv_id) = stored_candidate();
    let ring = node.config.rings[0].key;
    node.online = true;
    node.kcontrol = KControl::new(16, 16);
    wake_contact(&mut node, ring, holder_peer(61));
    node.last_clock.wall = WallTime(Duration::from_secs(24 * 3600));
    assert!(node.state.outbound_knocks[0].observe_epoch(1));
    let accepted = &node.state.acceptance_candidates[0].accepted;
    let shelves: Vec<_> = (0..=3)
        .map(|tick| {
            stream_shelf(
                &accepted.keys.conv_secret,
                &accepted.stream_index,
                tick,
                node.kcontrol.read_depth(),
            )
            .unwrap()
        })
        .collect();
    node.schedule_pulls(ring, PullScope::RejoinReaders, &mut entropy)
        .unwrap();
    let context = node.context_for(ring).unwrap();
    for (tick, shelf) in shelves.into_iter().enumerate() {
        let id = node
            .active_reader_pull(context, shelf)
            .unwrap_or_else(|| panic!("missing B stream pull at tick {tick}"));
        assert_eq!(node.tenants.contains_key(&shelf), tick >= 2);
        assert!(!node.own_pull_consumers.contains_key(&id));
    }
    assert!(node.state.batch.remaining.is_none());
    assert!(node.next_batch.is_empty());
    assert!(!node.state.conversations.contains_key(&conv_id));
}

fn crossed_b_entries(
    node: &Node,
    tick: u64,
    count: u64,
    entropy: &mut Sequence,
) -> Vec<VerifiedBox> {
    let bob = provision_fresh_identity(&Secret::new([3; 32]), Secret::new([4; 32])).unwrap();
    let candidate = &node.state.acceptance_candidates[0];
    let mut conv = crate::recovery::Conversation::from_first_contact(
        &node.state.outbound_knocks[0].thread.offer,
        &candidate.accepted,
        &bob,
        crate::opening::ContactOrigin::Accepter {
            thread_id: candidate.thread_id,
        },
        0,
    )
    .unwrap();
    let author = conv.author.as_mut().unwrap();
    let wall = conv.knowledge.clock.boundary(tick).unwrap();
    (0..count)
        .map(|counter| {
            let reserve = TransactionId(2 * counter + 1);
            let commit = TransactionId(reserve.0 + 1);
            author
                .reserve_position(vec![counter as u8], tick, reserve)
                .unwrap();
            author
                .commit_entry(
                    reserve,
                    commit,
                    &conv.knowledge,
                    CommitContext {
                        read_depth: node.kcontrol.read_depth(),
                        timestamp: wall.0.as_secs(),
                        now: wall,
                        ttl: Node::ttl(),
                        maximum_derive: tick,
                    },
                    entropy,
                )
                .unwrap();
            author.place_committed(commit).unwrap().boxed
        })
        .collect()
}

fn candidate_get(node: &mut Node, entropy: &mut Sequence, shelf: Shelf) -> NetworkMetadata {
    let ring = node.config.rings[0].key;
    let context = node.context_for(ring).unwrap();
    let holder = holder_peer(61);
    let id = node
        .active_reader_pull(context, shelf)
        .expect("scheduled candidate reader");
    // Complete discovery at this pull ID while keeping its receive owner.
    let candidate = node.candidate_pulls.remove(&id).unwrap();
    node.retire_reader_pulls(node.pulls.keys().copied().collect());
    node.candidate_pulls.insert(id, candidate);
    let mut pull = Pull::new(id, context, shelf, 0, node.config.levers, vec![]);
    pull.discover_members(&[holder.id], true);
    pull.index_issued(holder.id);
    pull.index_issued(node.peer_for(ring).unwrap().id);
    pull.observe_listing(Listing {
        entries: vec![],
        holder: Some(holder.id),
    });
    node.pulls
        .insert(id, Discovery::new(Lookup::new(shelf.key(), vec![]), pull));
    get_for_candidate_shelf(&node.advance_pulls(entropy).unwrap(), shelf)
}

fn get_for_candidate_shelf(effects: &Effects, shelf: Shelf) -> NetworkMetadata {
    wake_requests(effects)
        .find_map(|(send, verb)| {
            matches!(verb, Verb::Get { shelf: requested, .. } if requested == shelf.placement())
                .then_some(send.metadata)
        })
        .expect("candidate GET")
}

#[test]
fn crossed_candidate_historical_get_walks_pages_without_admission_or_process() {
    for exact_admission in [false, true] {
        let (mut node, mut entropy, _) = stored_candidate();
        let ring = node.config.rings[0].key;
        node.online = true;
        node.kcontrol = KControl::new(16, 16);
        node.last_clock.wall = WallTime(Duration::from_secs(24 * 3600));
        assert!(node.state.outbound_knocks[0].observe_epoch(1));
        if exact_admission {
            node.enable_exact_data_admission();
        }
        let boxes = crossed_b_entries(&node, 0, 2, &mut entropy);
        let shelf = covering_read_shelf(boxes[0].placement()).unwrap();
        let holder = holder_peer(61);
        wake_contact(&mut node, ring, holder);
        node.schedule_pulls(ring, PullScope::RejoinReaders, &mut entropy)
            .unwrap();
        let first = candidate_get(&mut node, &mut entropy, shelf);
        let snapshot = fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage(boxes.iter().map(VerifiedBox::id))).unwrap(),
        );
        let data = |boxed: &VerifiedBox| {
            Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot,
                boxes: vec![boxed.bytes().to_vec()],
            })
        };
        let effects = receive_answer(&mut node, first, data(&boxes[0]), &mut entropy);
        let second = get_for_candidate_shelf(&effects, shelf);
        assert_ne!(second.request, first.request);
        let salt = [7; v0::BLOOM_SALT_BYTES];
        let challenge = receive_answer(
            &mut node,
            second,
            Response::RecognitionChallenge { salt },
            &mut entropy,
        );
        let confirmation = get_for_candidate_shelf(&challenge, shelf);
        let bloom = wake_requests(&challenge)
            .find_map(|(_, verb)| match verb {
                Verb::Get {
                    recognition: Recognition::Bloom { bloom, .. },
                    ..
                } => Some(bloom),
                _ => None,
            })
            .expect("challenge Bloom");
        assert!(
            bloom.contains_digest(&hash_canonical(&bloom_preimage(&salt, &boxes[0].id())).unwrap())
        );
        let effects = receive_answer(&mut node, confirmation, data(&boxes[1]), &mut entropy);
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, Effect::Persist(_)))
        );
        assert!(!node.tenants.contains_key(&shelf));
        assert!(node.state.held.is_empty());
        assert!(node.state.batch.remaining.is_none());
        assert!(node.next_batch.is_empty());
        let bodies =
            &node.candidate_bodies[&node.state.acceptance_candidates[0].accepted.keys.conv_id];
        assert_eq!(bodies.len(), 2);
        for boxed in boxes {
            assert_eq!(
                bodies[&boxed.body_hash()].source.boxed.bytes(),
                boxed.bytes()
            );
        }
    }
}

#[test]
fn crossed_candidate_retains_exact_no_fit_and_existing_bodies_across_ring_retirement() {
    for exact_admission in [false, true] {
        let (mut node, mut entropy, conv_id) = stored_candidate();
        let ring = node.config.rings[0].key;
        node.online = true;
        node.kcontrol = KControl::new(16, 16);
        node.config.tenant_capacity = 0;
        node.last_clock.wall = WallTime(Duration::from_secs(24 * 3600));
        assert!(node.state.outbound_knocks[0].observe_epoch(1));
        if exact_admission {
            node.enable_exact_data_admission();
        } else {
            node.set_store_room(0, 1);
        }
        let held = crossed_b_entries(&node, 0, 1, &mut entropy).pop().unwrap();
        let live = crossed_b_entries(&node, 3, 1, &mut entropy).pop().unwrap();
        let original = WallTime(Duration::from_secs(600));
        node.hold_box((
            covering_read_shelf(held.placement()).unwrap(),
            held.clone(),
            original,
        ));
        let shelf = covering_read_shelf(live.placement()).unwrap();
        wake_contact(&mut node, ring, holder_peer(61));
        let received = node.current_wall();
        node.refresh_candidate_reads(&mut entropy, &mut |_| None)
            .unwrap();
        assert_eq!(
            node.candidate_bodies[&conv_id][&held.body_hash()]
                .source
                .received,
            original
        );

        let context = node.context_for(ring).unwrap();
        let id = node.active_reader_pull(context, shelf).unwrap();
        node.schedule_pulls(ring, PullScope::Wake(shelf), &mut entropy)
            .unwrap();
        assert_eq!(node.active_reader_pull(context, shelf), Some(id));
        let first = candidate_get(&mut node, &mut entropy, shelf);
        let data = || {
            Response::Data(Verb::Data {
                shelf: shelf.placement(),
                snapshot: fingerprint_from_digest(
                    hash_canonical(&set_fingerprint_preimage([live.id()])).unwrap(),
                ),
                boxes: vec![live.bytes().to_vec()],
            })
        };
        receive_answer(&mut node, first, data(), &mut entropy);
        assert_eq!(node.state.held.len(), 1);
        assert!(node.state.batch.remaining.is_none());
        assert!(node.next_batch.is_empty());
        assert_eq!(
            node.candidate_bodies[&conv_id][&live.body_hash()]
                .source
                .received,
            received
        );

        node.schedule_pulls(ring, PullScope::RejoinReaders, &mut entropy)
            .unwrap();
        let retired = candidate_get(&mut node, &mut entropy, shelf);
        node.retire_pull_context(context);
        assert!(node.candidate_pulls.is_empty());
        node.last_clock.wall.0 += Duration::from_secs(1);
        assert!(receive_answer(&mut node, retired, data(), &mut entropy).is_empty());
        assert_eq!(
            node.candidate_bodies[&conv_id][&live.body_hash()]
                .source
                .received,
            received
        );
        assert_eq!(
            node.conversation_state(conv_id).capability,
            ConversationCapability::WaitingForRoot
        );
    }
}

#[test]
fn current_reply_owner_records_each_authenticated_device_once() {
    let (mut node, mut entropy, ring, bob, bob_two) = contacts();
    wake_contact(&mut node, ring, holder_peer(61));
    let local = node.state.self_identity.as_ref().unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(local, card, &pq, terms(), &mut entropy).unwrap();
    let knock = seal_knock_drop(&thread, 0, M1_CARD_DEPTH, &mut entropy).unwrap();
    let shelf = reply_shelf(
        thread.offer.reply_entropy.as_bytes(),
        0,
        node.kcontrol.read_depth(),
    )
    .unwrap();
    let make_reply = |device: &crate::identity::SelfIdentity, entropy: &mut dyn Entropy| {
        let invitation = open_knock_drop(device, 0, M1_CARD_DEPTH, &knock).unwrap();
        build_acceptance(
            device,
            &invitation,
            |stream_index| {
                vec![WriterRow {
                    card: device.card(),
                    generation: 1,
                    cert: device.local().cert,
                    stream_index,
                    status: 0,
                    tip: None,
                }]
            },
            entropy,
        )
        .unwrap()
        .recordable()
        .seal_drop(&invitation.keys, 0, shelf.depth() + 1, entropy)
        .unwrap()
    };
    struct FixedEphemeral<'a> {
        first: Option<u8>,
        rest: &'a mut Sequence,
    }
    impl Entropy for FixedEphemeral<'_> {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            if let Some(byte) = self.first.take() {
                assert_eq!(bytes.len(), 32);
                bytes.fill(byte);
                Ok(())
            } else {
                self.rest.fill(bytes)
            }
        }
    }
    let first = make_reply(
        &bob,
        &mut FixedEphemeral {
            first: Some(41),
            rest: &mut entropy,
        },
    );
    let same_device = make_reply(
        &bob,
        &mut FixedEphemeral {
            first: Some(41),
            rest: &mut entropy,
        },
    );
    let second = make_reply(
        &bob_two,
        &mut FixedEphemeral {
            first: Some(42),
            rest: &mut entropy,
        },
    );
    let opened = crate::first_contact::accept::open_acceptance(local, &thread, 0, &first).unwrap();
    let alternate =
        crate::first_contact::accept::open_acceptance(local, &thread, 0, &same_device).unwrap();
    assert_eq!(
        opened.binding.ephemeral_public,
        alternate.binding.ephemeral_public
    );
    assert_ne!(opened.transcript_hash, alternate.transcript_hash);
    let mut outbound = crate::first_contact::OutboundKnock::queued(node.current_wall(), thread);
    assert!(outbound.record_release(0, node.current_wall()));
    node.note_snapshot_expiry(outbound.post_until().unwrap());
    node.state.outbound_knocks.push(outbound);
    let clock = node.last_clock;
    node.schedule_pulls(ring, PullScope::AllHeld, &mut entropy)
        .unwrap();
    let id = node
        .active_reader_pull(node.context_for(ring).unwrap(), shelf)
        .unwrap();

    let expiry = WallTime(clock.wall.0 + Duration::from_secs(10));
    let ids: Vec<_> = (0u64..512)
        .map(|n| airgraph_crypto::digest::hash_raw(&n.to_be_bytes()))
        .collect();
    for &id in &ids {
        node.state.dropped_boxes.record_dropped(shelf, id, expiry);
    }
    let salt = [17; v0::BLOOM_SALT_BYTES];
    let bloom = node.reader_bloom(shelf, salt).unwrap();
    assert_eq!(bloom.bits().len() * 8, bloom_bits_for(ids.len()).unwrap());
    assert!(
        ids.iter().all(|id| {
            bloom.contains_digest(&hash_canonical(&bloom_preimage(&salt, id)).unwrap())
        })
    );

    assert!(
        node.read_reply_boxes(&[], shelf, std::slice::from_ref(&first))
            .unwrap()
            .is_empty()
    );
    let notices = node
        .read_reply_boxes(&[id], shelf, &[first.clone(), same_device, second])
        .unwrap();
    assert_eq!(notices.len(), 2);
    assert!(
        node.read_reply_boxes(&[id], shelf, &[first])
            .unwrap()
            .is_empty()
    );
    let commit = node.persist(AfterDurable::Effects(notices)).unwrap();
    assert!(matches!(commit.as_slice(), [Effect::Persist(_)]));
    let saved = phase2_checkpoint(&commit);
    assert_eq!(saved.acceptance_candidates.len(), 2);
    assert_eq!(
        saved.acceptance_candidates[0].accepted.transcript_hash,
        opened.transcript_hash
    );
    let end = node.state.outbound_knocks[0].post_until().unwrap();
    // Already verified DATA remains a candidate when its receipt arrives at expiry.
    let expired = ClockSample { wall: end, ..clock };
    let erase = node
        .step(persistence_receipt(commit), expired, &mut entropy)
        .unwrap();
    let PersistOperation::Erase { state, .. } = checkpoint(&erase) else {
        panic!("expected the expiry checkpoint to preserve the candidates");
    };
    assert_eq!(
        Snapshot::decode(state).unwrap().acceptance_candidates.len(),
        2
    );
    let emitted = node
        .step(persistence_receipt(erase), expired, &mut entropy)
        .unwrap();
    assert_eq!(emitted.iter().filter(|effect| matches!(effect, Effect::Emit(event)
        if matches!(decode_event(event), Ok(NodeEvent::AcceptanceCandidate { found_epoch: 0, .. })))).count(), 2);
    assert!(node.state.outbound_knocks[0].window_closed);
    assert!(!node.reply_pulls.contains_key(&id));
    assert_eq!(node.state.acceptance_candidates.len(), 2);
}
