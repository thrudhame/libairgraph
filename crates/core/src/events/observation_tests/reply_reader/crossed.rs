use super::*;
use crate::author::CommittedEntry;
use crate::first_contact::{
    AcceptanceCandidate, CandidateRoot, OutboundKnock, accept::open_acceptance,
};
use crate::opening::{ContactOrigin, OpeningEntry, first_contact_epoch};
use crate::recovery::Conversation;
use airgraph_crypto::agreement::EphemeralSecret;
use airgraph_wire::schema::{EntryBody, PrekeyEntry};

const N: u64 = 4;

mod receive_stall;

fn network_wall(edition: u64) -> WallTime {
    WallTime(Duration::from_secs(
        edition * v0::NETWORK_EPOCH_HOURS * 3600,
    ))
}

fn crossed(epochs: &[u64], accepted_at: u64, latest: u64) -> (Node, Sequence, Conversation) {
    crossed_with_target(epochs, accepted_at, latest, None)
}

fn crossed_with_target(
    epochs: &[u64],
    accepted_at: u64,
    latest: u64,
    target: Option<crate::identity::SelfIdentity>,
) -> (Node, Sequence, Conversation) {
    let (mut alice, mut entropy, _, bob, _) = contacts();
    let bob = target.unwrap_or(bob);
    alice.online = false;
    alice.rings.clear();
    alice.config.max_counter_trials = 2;
    alice.config.max_derive_ahead_epochs = 1;
    alice.kcontrol = KControl::new(16, 16);
    alice.last_clock.wall = WallTime(network_wall(latest).0 + Duration::from_secs(31 * 3600));
    let requester = alice.state.self_identity.as_ref().unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(
        requester,
        card,
        &pq,
        KnockTerms {
            window_hours: 192,
            ..terms()
        },
        &mut entropy,
    )
    .unwrap();
    let invitation_edition = epochs
        .iter()
        .copied()
        .filter(|&post| post <= accepted_at)
        .max()
        .unwrap();
    let drop = seal_knock_drop(&thread, invitation_edition, M1_CARD_DEPTH, &mut entropy).unwrap();
    let admitted = open_knock_drop(&bob, invitation_edition, M1_CARD_DEPTH, &drop).unwrap();
    let output = build_acceptance(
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
    .unwrap();
    let reply = output
        .recordable()
        .seal_drop(
            &admitted.keys,
            latest,
            alice.kcontrol.read_depth() + 1,
            &mut entropy,
        )
        .unwrap();
    let accepted = open_acceptance(requester, &thread, latest, &reply).unwrap();
    let thread_id = thread.keys.thread_id;
    let bob = Conversation::from_first_contact(
        &thread.offer,
        &accepted,
        &bob,
        ContactOrigin::Accepter { thread_id },
        first_contact_epoch(accepted_at, 8).unwrap(),
    )
    .unwrap();
    let mut outbound = OutboundKnock::queued(network_wall(epochs[0]), thread);
    for &edition in epochs {
        assert!(outbound.record_release(edition, network_wall(edition)));
    }
    alice.state.outbound_knocks.push(outbound);
    alice.state.acceptance_candidates.push(AcceptanceCandidate {
        thread_id,
        found_epoch: latest,
        accepted,
        root: CandidateRoot::Pending,
    });
    (alice, entropy, bob)
}

fn signed_b_box(
    bob: &mut Conversation,
    tick: u64,
    body: EntryBody,
    burned: u64,
    entropy: &mut Sequence,
) -> CommittedEntry {
    let author = bob.author.as_mut().unwrap();
    for attempt in 0..burned {
        author
            .reserve_position(vec![0], tick, TransactionId(attempt))
            .unwrap();
        author.abandon_uncommitted();
    }
    let intent = TransactionId(burned + 1);
    let commit = TransactionId(burned + 2);
    author.reserve_entries(vec![body], tick, intent).unwrap();
    let wall = bob.knowledge.clock.boundary(tick).unwrap();
    author
        .commit_entry(
            intent,
            commit,
            &bob.knowledge,
            CommitContext {
                read_depth: 16,
                timestamp: wall.0.as_secs(),
                now: wall,
                ttl: Node::ttl(),
                maximum_derive: tick,
            },
            entropy,
        )
        .unwrap();
    author.place_committed(commit).unwrap()
}

fn add_retained(alice: &mut Node, entries: &[&CommittedEntry]) {
    for entry in entries {
        alice.hold_box((
            covering_read_shelf(entry.boxed.placement()).unwrap(),
            entry.boxed.clone(),
            entry.received,
        ));
    }
}

fn next_local_step(effects: Effects, events: &mut Vec<NodeEvent>) -> VecDeque<Input> {
    effects
        .into_iter()
        .filter_map(|effect| match effect {
            Effect::Persist(persist) => Some(Input::Durable(persist.transaction)),
            Effect::ArmDeadline(deadline) if deadline.token.scope == DeadlineScope::Node => {
                Some(Input::Deadline(deadline.token))
            }
            Effect::Emit(event) => {
                events.push(decode_event(&event).unwrap());
                None
            }
            _ => None,
        })
        .collect()
}

fn drive_to_install(alice: &mut Node, entropy: &mut Sequence) -> Option<Effects> {
    let clock = alice.last_clock;
    let mut inputs = VecDeque::from([Input::ClockAdvanced]);
    let mut ignored = Vec::new();
    for _ in 0..256 {
        let effects = alice.step(inputs.pop_front()?, clock, entropy).unwrap();
        if alice
            .pending
            .as_ref()
            .is_some_and(|(_, after)| matches!(after, AfterDurable::CandidateInstalled(_)))
        {
            return Some(effects);
        }
        inputs.extend(next_local_step(effects, &mut ignored));
    }
    None
}

#[test]
fn succession_checks_the_witness_owner_and_retains_only_installed_history() {
    use crate::first_contact::card_mailbox::{CardSweep, first_path_fixture, forward_fixture};
    for settled in [false, true] {
        let target = provision_fresh_identity(&Secret::new([7; 32]), Secret::new([8; 32])).unwrap();
        let (mut alice, mut entropy, mut bob) =
            crossed_with_target(&[N, N + 1], N, N + 1, Some(target));
        let path = first_path_fixture();
        assert_eq!(path.card(), alice.state.outbound_knocks[0].thread.recipient);
        alice.state.outbound_knocks[0].path = path.clone();
        let tick = first_contact_epoch(N + 1, 8).unwrap();
        let body = signed_b_box(
            &mut bob,
            tick,
            EntryBody::Content(Zeroizing::new(b"history".to_vec())),
            0,
            &mut entropy,
        );
        add_retained(&mut alice, &[&body]);
        alice.state.acceptance_candidates[0].accepted.roster[0].generation = 2;
        assert!(drive_to_install(&mut alice, &mut entropy).is_none());
        assert!(alice.candidate_read_cut.is_empty() && alice.candidate_bodies.is_empty());
        alice.state.acceptance_candidates[0].accepted.roster[0].generation = 1;
        let now = alice.last_clock;
        let delayed = if settled {
            let write = drive_to_install(&mut alice, &mut entropy).unwrap();
            let installed = phase2_checkpoint(&write);
            assert!(matches!(
                installed.acceptance_candidates[0].root,
                CandidateRoot::Settled {
                    witness: Some(_),
                    ..
                }
            ));
            alice = Node::new(alice.config).unwrap();
            alice.last_clock = now;
            alice.install_restored(installed);
            None
        } else {
            let work = alice.step(Input::ClockAdvanced, now, &mut entropy).unwrap();
            assert!(alice.candidate_bodies.contains_key(&body.conv_id));
            Some(
                work.into_iter()
                    .find_map(|effect| match effect {
                        Effect::ArmDeadline(d)
                            if matches!(alice.deadlines[&d.token], Task::CandidateWitness) =>
                        {
                            Some(d.token)
                        }
                        _ => None,
                    })
                    .unwrap(),
            )
        };
        let mut sweep = CardSweep::new(&path, N + 1, None).unwrap();
        sweep
            .observe(&forward_fixture(N + 1, false, &mut entropy))
            .unwrap();
        let erase = alice.finish_live_contact(0, &sweep).unwrap().unwrap();
        let (mut image, receipt) = c16_checkpoint(&erase);
        assert!(image.outbound_knocks.is_empty());
        assert_eq!(image.conversations.contains_key(&body.conv_id), settled);
        if let Some(token) = delayed {
            assert!(image.acceptance_candidates.is_empty());
            assert!(alice.candidate_bodies.is_empty() && alice.candidate_read_cut.is_empty());
            alice.step(receipt, now, &mut entropy).unwrap();
            alice
                .step(Input::Deadline(token), now, &mut entropy)
                .unwrap();
            assert!(alice.state.conversations.is_empty());
        } else {
            assert!(
                image
                    .batch
                    .remaining
                    .as_ref()
                    .unwrap()
                    .contains(&body.boxed.id())
            );
            assert!(image.held.iter().any(|(_, boxed, received)| {
                boxed.body_hash() == body.boxed.body_hash() && *received == body.received
            }));
            let CandidateRoot::Settled { witness, .. } = &mut image.acceptance_candidates[0].root
            else {
                unreachable!()
            };
            witness.as_mut().unwrap().entry_id[0] ^= 1;
            assert!(Snapshot::decode(image.encode(alice.config.state_limit).unwrap()).is_err());
        }
    }
}

#[test]
fn crossed_witness_selects_only_posted_roots_and_resumes_burned_counters() {
    for (posted, accepted_at, latest) in [
        (vec![N, N + 1], N, N + 1),
        (vec![N, N + 1], N + 1, N + 1),
        (vec![N, N + 1, N + 2], N + 2, N + 2),
        (vec![N, N + 2], N + 2, N + 2),
        (vec![N, N + 2], N + 1, N + 2),
    ] {
        let (mut alice, mut entropy, mut bob) = crossed(&posted, accepted_at, latest);
        let tick = first_contact_epoch(latest, 8).unwrap() + 1;
        let body = signed_b_box(
            &mut bob,
            tick,
            EntryBody::Content(Zeroizing::new(b"no genesis available".to_vec())),
            5,
            &mut entropy,
        );
        assert_eq!(body.position.counter, 5);
        add_retained(&mut alice, &[&body]);
        let install = drive_to_install(&mut alice, &mut entropy);
        let visits = alice.candidate_witness_visits(body.conv_id);
        assert!(
            visits.len() > posted.len(),
            "burned reservations require a resumed pass"
        );
        assert!(
            visits
                .chunks(posted.len())
                .all(|pass| posted.starts_with(pass))
        );
        if posted.contains(&accepted_at) {
            let image = phase2_checkpoint(&install.expect("posted B root wires a witness install"));
            let expected = CandidateRoot::Settled {
                epoch0: first_contact_epoch(accepted_at, 8).unwrap(),
                witness: Some(OpeningEntry {
                    position: body.position,
                    entry_id: body.entry_id,
                }),
            };
            assert_eq!(image.acceptance_candidates[0].root, expected);
            let conv = &image.conversations[&body.conv_id];
            assert!(
                conv.prekeys.peer.is_none(),
                "a content witness is not genesis"
            );
            assert_eq!(
                conv.reader.audit_entry_ids().count(),
                0,
                "trial never records receive facts"
            );
            assert!(conv.author.as_ref().unwrap().high_water().is_none());
        } else {
            assert!(install.is_none());
            assert_eq!(
                alice.state.acceptance_candidates[0].root,
                CandidateRoot::Pending
            );
            assert!(alice.state.conversations.is_empty());
            assert!(alice.state.batch.remaining.is_none());
        }
    }
}

#[test]
fn crossed_witness_holds_admission_and_reopens_the_install_image_with_historical_bodies() {
    reopen_witness_history(false);
}

#[test]
fn succession_reopens_witness_history_and_delivers_both_messages() {
    reopen_witness_history(true);
}

fn reopen_witness_history(retire: bool) {
    use crate::first_contact::card_mailbox::{CardSweep, forward_fixture};
    let target = retire
        .then(|| provision_fresh_identity(&Secret::new([7; 32]), Secret::new([8; 32])).unwrap());
    let (mut alice, mut entropy, mut bob) = crossed_with_target(&[N, N + 1], N, N + 1, target);
    let conv_id = bob.knowledge.conv_id;
    let tick = first_contact_epoch(N + 1, 8).unwrap();
    let cert = bob.author.as_ref().unwrap().identity.local.cert;
    let genesis = signed_b_box(
        &mut bob,
        tick,
        EntryBody::Prekey(PrekeyEntry {
            public_key: *EphemeralSecret::from_bytes(Secret::new([37; 32]))
                .public_key()
                .as_bytes(),
            persona_pub: cert.persona_pub,
            generation: 1,
            cert_digest: crate::identity::cert_digest(&cert).unwrap(),
            conv_id,
            start_epoch: tick,
            end_epoch: tick + 4,
            supersedes: None,
            burn: false,
            sig: [0; 64],
        }),
        0,
        &mut entropy,
    );
    let texts: Vec<_> = [b"first".as_slice(), b"second"]
        .into_iter()
        .map(|text| {
            signed_b_box(
                &mut bob,
                tick + 1,
                EntryBody::Content(Zeroizing::new(text.to_vec())),
                0,
                &mut entropy,
            )
        })
        .collect();
    add_retained(&mut alice, &[&genesis, &texts[0], &texts[1]]);

    let effects =
        drive_to_install(&mut alice, &mut entropy).expect("signed witness installs opening");
    let clock = alice.last_clock;
    let pending_unkeyed = Command::PublishTo {
        conv_id,
        payload: b"too early".to_vec(),
    };
    assert!(matches!(
        alice.step(
            pending_unkeyed.encode(CommandId(1)).unwrap(),
            clock,
            &mut entropy
        ),
        Err(StepError::CommandRejected(CommandRejection::OpeningPending))
    ));
    let pending_keyed = Command::PublishKeyed {
        conv_id,
        key: 7,
        payload: b"too early".to_vec(),
    };
    let rejection = alice
        .step(
            pending_keyed.encode(CommandId(2)).unwrap(),
            clock,
            &mut entropy,
        )
        .unwrap();
    let [Effect::Emit(event)] = rejection.as_slice() else {
        panic!("one correlated rejection")
    };
    assert_eq!(event.command, Some(CommandId(2)));
    assert!(matches!(
        decode_event(event).unwrap(),
        NodeEvent::PublishRejected {
            rejection: CommandRejection::OpeningPending,
            ..
        }
    ));
    assert!(alice.queued.is_empty());
    assert_eq!(
        alice.conversation_state(conv_id).capability,
        ConversationCapability::WaitingForRoot
    );

    // Lose the install receipt after image replacement. The reopened node
    // must still receive the exact already-fetched bodies with no network.
    let installed = phase2_checkpoint(&effects);
    let conv = &installed.conversations[&conv_id];
    assert!(conv.emission.items.is_empty());
    assert!(conv.publication_result(7).is_none());
    assert_eq!(installed.batch.remaining.as_ref().unwrap().len(), 3);
    assert!(matches!(
        installed.acceptance_candidates[0].root,
        CandidateRoot::Settled {
            witness: Some(_),
            ..
        }
    ));

    let installed = if retire {
        alice = Node::new(alice.config).unwrap();
        alice.last_clock = clock;
        alice.install_restored(installed);
        let mut sweep = CardSweep::new(&alice.state.outbound_knocks[0].path, N + 1, None).unwrap();
        sweep
            .observe(&forward_fixture(N + 1, false, &mut entropy))
            .unwrap();
        let erase = alice.finish_live_contact(0, &sweep).unwrap().unwrap();
        let (image, _) = c16_checkpoint(&erase);
        assert!(image.outbound_knocks.is_empty());
        image
    } else {
        installed
    };
    let mut restarted = Node::new(alice.config).unwrap();
    let image = installed.encode(restarted.config.state_limit).unwrap();
    assert_eq!(image.version, SchemaVersion(31));
    let restored = restarted
        .step(Input::Restore(image), clock, &mut entropy)
        .unwrap();
    let mut events = Vec::new();
    let mut inputs = next_local_step(restored, &mut events);
    inputs.push_front(Command::Start.encode(CommandId(3)).unwrap());
    let mut received = BTreeSet::new();
    for _ in 0..256 {
        let Some(input) = inputs.pop_front() else {
            break;
        };
        let effects = restarted.step(input, clock, &mut entropy).unwrap();
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, Effect::Send(_)))
        );
        inputs.extend(next_local_step(effects, &mut events));
        for event in events.drain(..) {
            if let NodeEvent::Message { entry_id, .. } = event {
                assert!(received.insert(entry_id), "no duplicate app receipt");
            }
        }
    }
    assert_eq!(received, texts.iter().map(|entry| entry.entry_id).collect());
    assert!(
        restarted.state.conversations[&conv_id]
            .prekeys
            .peer
            .is_some()
    );
    assert_eq!(
        restarted.state.acceptance_candidates[0].root,
        installed.acceptance_candidates[0].root
    );
}

#[test]
fn in_flight_same_epoch_install_holds_publish_across_a_wall_turn_and_rollback() {
    let (mut alice, mut entropy, conv_id) = stored_candidate();
    let before = alice.last_clock;
    let install = alice.install_candidate().unwrap().unwrap();
    let after = ClockSample {
        wall: network_wall(1),
        ..before
    };
    alice
        .step(Input::ClockAdvanced, after, &mut entropy)
        .unwrap();
    let early = Command::PublishTo {
        conv_id,
        payload: b"parked install".to_vec(),
    }
    .encode(CommandId(4))
    .unwrap();
    assert!(matches!(
        alice.step(early, before, &mut entropy),
        Err(StepError::CommandRejected(CommandRejection::OpeningPending))
    ));
    assert!(alice.queued.is_empty());
    let durable = alice
        .step(persistence_receipt(install), before, &mut entropy)
        .unwrap();
    let saved = c16_checkpoint(&durable).0;
    assert!(saved.outbound_knocks[0].crossed_epoch);
    assert_eq!(
        saved.acceptance_candidates[0].root,
        CandidateRoot::Settled {
            epoch0: 0,
            witness: None
        }
    );
    let mut restarted = Node::new(alice.config).unwrap();
    restarted
        .step(
            Input::Restore(saved.encode(restarted.config.state_limit).unwrap()),
            before,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        restarted.conversation_state(conv_id).capability,
        ConversationCapability::Undesignated
    );
}

#[test]
fn crossed_pending_candidate_reserves_its_conversation_id_against_bundle_import() {
    let (mut alice, mut entropy, bob) = crossed(&[N, N + 1], N, N + 1);
    let conv_id = bob.knowledge.conv_id;
    let signing_key = &bob.author.as_ref().unwrap().identity.local.device_seed;
    let bytes = crate::identity::sign_knowledge_bundle(
        conv_id,
        0,
        &bob.knowledge.secret,
        bob.knowledge.clock,
        &bob.knowledge.writers,
        signing_key,
        alice.current_wall().0.as_secs(),
    )
    .unwrap();
    let author_fingerprint = crate::identity::author_fingerprint(
        &bob.author.as_ref().unwrap().identity.local.cert.persona_pub,
    )
    .unwrap();
    let import = Command::ImportBundle {
        bytes,
        author_fingerprint,
    }
    .encode(CommandId(5))
    .unwrap();
    assert!(matches!(
        alice.step(import, alice.last_clock, &mut entropy),
        Err(StepError::CommandRejected(CommandRejection::OpeningPending))
    ));
    assert!(!alice.state.conversations.contains_key(&conv_id));
    assert_eq!(
        alice.state.acceptance_candidates[0].root,
        CandidateRoot::Pending
    );
}

#[test]
fn wall_turn_before_install_is_durable_even_without_a_second_post() {
    let (mut alice, mut entropy, conv_id) = stored_candidate();
    let before = alice.last_clock;
    let after = ClockSample {
        wall: network_wall(1),
        ..before
    };
    let erase = alice
        .step(Input::ClockAdvanced, after, &mut entropy)
        .unwrap();
    let (parked, receipt) = c16_checkpoint(&erase);
    assert!(parked.outbound_knocks[0].crossed_epoch);
    assert_eq!(parked.outbound_knocks[0].posted_epochs, [0].into());
    assert_eq!(parked.acceptance_candidates[0].root, CandidateRoot::Pending);
    alice.step(receipt, before, &mut entropy).unwrap();
    let mut restarted = Node::new(alice.config).unwrap();
    let image = parked.encode(restarted.config.state_limit).unwrap();
    restarted
        .step(Input::Restore(image), before, &mut entropy)
        .unwrap();
    assert_eq!(
        restarted.conversation_state(conv_id).capability,
        ConversationCapability::WaitingForRoot
    );
    assert!(!restarted.state.conversations.contains_key(&conv_id));
}

#[test]
fn pending_candidate_receives_its_b_body_from_the_same_no_fit_page_as_accept() {
    let (mut alice, mut entropy, conv_id, reply) = stored_candidate_with_reply();
    let b_body = crossed_b_entries(&alice, 0, 1, &mut entropy).pop().unwrap();
    alice.state.acceptance_candidates.clear();
    assert!(alice.state.outbound_knocks[0].observe_epoch(1));
    alice.kcontrol = KControl::new(0, 0);
    alice.config.tenant_capacity = 0;
    alice.set_store_room(0, 1);
    alice.online = true;
    let ring = alice.config.rings[0].key;
    let holder = holder_peer(61);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let context = alice.context_for(ring).unwrap();
    wake_contact(&mut alice, ring, holder);
    alice.schedule_new_reply_pulls(ring, &mut entropy).unwrap();
    let id = alice.active_reader_pull(context, shelf).unwrap();
    let owners = alice.reply_pulls.remove(&id).unwrap();
    alice.retire_reader_pulls([id].into());
    alice.reply_pulls.insert(id, owners);
    let mut pull = Pull::new(id, context, shelf, 0, alice.config.levers, vec![]);
    pull.discover_members(&[holder.id], true);
    pull.index_issued(holder.id);
    pull.index_issued(alice.peer_for(ring).unwrap().id);
    pull.observe_listing(Listing {
        entries: vec![],
        holder: Some(holder.id),
    });
    alice
        .pulls
        .insert(id, Discovery::new(Lookup::new(shelf.key(), vec![]), pull));
    let get = get_for_candidate_shelf(&alice.advance_pulls(&mut entropy).unwrap(), shelf);
    let page = receive_answer(
        &mut alice,
        get,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot: fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([reply.id(), b_body.id()])).unwrap(),
            ),
            boxes: vec![reply.bytes().to_vec(), b_body.bytes().to_vec()],
        }),
        &mut entropy,
    );
    let saved = phase2_checkpoint(&page);
    assert_eq!(saved.acceptance_candidates[0].root, CandidateRoot::Pending);
    assert!(saved.held.is_empty());
    assert!(saved.batch.remaining.is_none());
    assert!(saved.conversations.is_empty());
    let received = alice
        .candidate_bodies
        .get(&conv_id)
        .and_then(|bodies| bodies.get(&b_body.body_hash()));
    assert!(received.is_some_and(|body| body.source.boxed.bytes() == b_body.bytes()));
}
