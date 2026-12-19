use super::*;

const NOW: u64 = 10_010;
const LIMIT: ByteLimit = ByteLimit(1024 * 1024);

fn open(path: PathBuf) -> Node {
    Node::open_with_wall_clock(
        OpenOptions {
            path,
            create: false,
            core: NodeConfig {
                rings: vec![],
                levers: ReaderLevers {
                    ask_while_discovering: true,
                    withhold: false,
                },
                read_depth: 4,
                minimum_depth: 4,
                distribution_centre: false,
                tenant_capacity: LIMIT.0,
                deposit_capacity: LIMIT.0,
                registration_capacity: 32,
                state_limit: LIMIT,
                max_derive_ahead_epochs: 128,
                max_counter_trials: 1024,
                prekey_policy: None,
            },
            store_limits: limits(),
        },
        STORE_MEASURING_LINE,
        Arc::new(AtomicU64::new(NOW)),
    )
    .unwrap()
}

fn author_node(path: PathBuf) -> (Node, [u8; 32]) {
    let (knowledge, author) = processing_custody::receipt_author();
    let conv_id = knowledge.conv_id;
    let mut snapshot = Snapshot::with_conversation(knowledge, Some(author));
    snapshot.airplane = true;
    let initial = to_store(snapshot.encode_reference_state(LIMIT).unwrap());
    drop(
        FileStore::open_exclusive(&path, OpenMode::CreateWithOrdinalProof(initial), limits())
            .unwrap(),
    );
    (open(path), conv_id)
}

fn pending_first_contact(path: PathBuf) -> (Node, [u8; 32]) {
    use airgraph_core::first_contact::accept::{build_acceptance, open_acceptance};
    use airgraph_core::first_contact::{
        AcceptanceCandidate, CandidateRoot, KnockTerms, OutboundKnock, build_knock_thread,
        open_knock_drop, seal_knock_drop,
    };
    use airgraph_core::identity::{WriterRow, decode_shareable_card, provision_fresh_identity};
    use airgraph_crypto::Secret;

    let mut entropy = OsEntropy;
    let alice = provision_fresh_identity(&Secret::new([81; 32]), Secret::new([82; 32])).unwrap();
    let bob = provision_fresh_identity(&Secret::new([83; 32]), Secret::new([84; 32])).unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(
        &alice,
        card,
        &pq,
        KnockTerms {
            epoch_hours: 8,
            window_hours: 96,
            intro: None,
        },
        &mut entropy,
    )
    .unwrap();
    let knock = seal_knock_drop(&thread, 0, 12, &mut entropy).unwrap();
    let admitted = open_knock_drop(&bob, 0, 12, &knock).unwrap();
    let reply = build_acceptance(
        &bob,
        &admitted,
        |stream_index| {
            vec![WriterRow {
                card,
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
    let exact = reply
        .recordable()
        .seal_drop(&admitted.keys, 0, 5, &mut entropy)
        .unwrap();
    let accepted = open_acceptance(&alice, &thread, 0, &exact).unwrap();
    let thread_id = thread.keys.thread_id;
    let conv_id = accepted.keys.conv_id;
    let started = WallTime(Duration::from_secs(NOW));
    let outbound = OutboundKnock {
        first_drop: Some(started),
        posted_epochs: [0].into(),
        observed_epoch: Some(0),
        ..OutboundKnock::queued(started, thread)
    };
    let saved = Snapshot {
        airplane: true,
        self_identity: Some(alice),
        outbound_knocks: vec![outbound],
        acceptance_candidates: vec![AcceptanceCandidate {
            thread_id,
            found_epoch: 0,
            accepted,
            root: CandidateRoot::Pending,
        }],
        ..Snapshot::default()
    };
    let initial = to_store(saved.encode_reference_state(LIMIT).unwrap());
    drop(
        FileStore::open_exclusive(&path, OpenMode::CreateWithOrdinalProof(initial), limits())
            .unwrap(),
    );
    (open(path), conv_id)
}

#[tokio::test(flavor = "current_thread")]
async fn opening_admission_rejects_while_the_install_replacement_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("first-contact");
    let (mut node, conv_id) = pending_first_contact(path.clone());
    let prior = std::fs::read(path.join("current.agstore")).unwrap();
    let install = node.step(Input::ClockAdvanced).unwrap();
    assert!(matches!(install.effects.as_slice(), [Effect::Persist(_)]));

    let (release, wait) = std::sync::mpsc::channel();
    let parked = node.worker.submit(false, move |_| wait.recv());
    node.drive_effects(install).unwrap();
    assert!(node.store_busy());
    let rejected = tokio::select! {
        biased;
        result = node.publish(conv_id, b"unkeyed before install".to_vec()) => result,
        _ = std::future::ready(()) => panic!("unkeyed admission waited for the store"),
    };
    assert!(matches!(
        rejected,
        Err(DriverError::Core(StepError::CommandRejected(
            CommandRejection::OpeningPending
        )))
    ));
    let keyed = tokio::select! {
        biased;
        result = node.publish_keyed(conv_id, 74, b"keyed before install".to_vec()) => result.unwrap(),
        _ = std::future::ready(()) => panic!("keyed admission waited for the store"),
    };
    assert!(matches!(
        node.events.pop_front(),
        Some(Output::Event(OwnedEvent {
            command: Some(command),
            event: NodeEvent::PublishRejected { conv_id: id, rejection: CommandRejection::OpeningPending },
        })) if command == keyed && id == conv_id
    ));
    assert!(node.deferred.is_empty());
    assert_eq!(std::fs::read(path.join("current.agstore")).unwrap(), prior);

    release.send(()).unwrap();
    parked.await.unwrap().unwrap();
    node.wait_fixture().unwrap();
    let image =
        node.store_fixture(|durable| recover_reference_snapshot(&durable.store, LIMIT).unwrap());
    let author = image.conversations[&conv_id].author.as_ref().unwrap();
    assert!(author.high_water().is_none());
    assert!(
        image.conversations[&conv_id]
            .publication_result(74)
            .is_none()
    );
    assert!(image.outbox.is_empty());
}

fn ea4_pin_non_evictable_body(node: &mut Node) -> u64 {
    let expires = airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600;
    let boxed = airgraph_core::census::make_heartbeat(0, 1, &mut OsEntropy).unwrap();
    let placement = airgraph_wire::schema::encode_placement(&boxed.placement().placement());
    node.edit_store_fixture(move |durable| {
        durable
            .store
            .write_box(
                BoxHeader {
                    role: BoxRole::Indexer,
                    protocol_id: boxed.id(),
                    shelf: placement,
                    placement,
                    expires,
                    conversation: None,
                    ring: [0, 0, 0, 0, 0, 0, 0, 0, 4],
                    own_commit: None,
                },
                boxed.bytes(),
            )
            .unwrap();
    });
    expires
}

#[tokio::test(flavor = "current_thread")]
async fn ea4_admission_refusal_does_not_queue_or_reserve() {
    let root = tempfile::tempdir().unwrap();
    let (mut node, conv_id) = author_node(root.path().join("node"));
    node.set_emission_policy(conv_id, EmissionPolicy::Quiet { window_secs: 10 })
        .await
        .unwrap();
    ea4_pin_non_evictable_body(&mut node);
    node.measuring_line_fixture(node.cut.status.usage.shelf_bytes - 1);
    let before = node.store_fixture(|durable| durable.store.recover_metadata().unwrap());
    let id = node.publish(conv_id, vec![1; 200]).await.unwrap();
    assert!(node.publish_was_rejected(id));
    node.flush_emission_queue(conv_id).await.unwrap();
    let after = node.store_fixture(|durable| durable.store.recover_metadata().unwrap());
    assert_eq!(before.position_high_water, after.position_high_water);
    assert_eq!(before.state.as_slice(), after.state.as_slice());
    assert!(after.outbox.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn ea4_exact_refusal_keeps_keys_and_fifo_until_capacity_frees() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (mut node, conv_id) = author_node(path.clone());
    let expires = ea4_pin_non_evictable_body(&mut node);
    let line = node.cut.status.usage.shelf_bytes + 1000;
    node.measuring_line_fixture(line);
    node.set_emission_policy(
        conv_id,
        EmissionPolicy::Batch {
            max_entries: 3,
            max_wait_secs: 10,
        },
    )
    .await
    .unwrap();

    for key in 1..=3 {
        node.publish_keyed(conv_id, key, vec![key as u8])
            .await
            .unwrap();
        node.wait_fixture().unwrap();
    }
    assert!(
        matches!(node.events.pop_front(), Some(Output::Event(OwnedEvent {
        command: None, event: NodeEvent::EmissionBlocked { conv_id: id },
    })) if id == conv_id)
    );
    assert!(node.events.is_empty());
    let blocked = node.store_fixture(|durable| durable.store.recover_metadata().unwrap());
    assert_eq!(blocked.position_high_water.0, 1);
    assert!(blocked.outbox.is_empty());
    for _ in 0..3 {
        node.input_fixture(Input::ClockAdvanced).unwrap();
    }
    assert!(node.events.is_empty());
    assert_eq!(
        node.store_fixture(|durable| durable
            .store
            .recover_metadata()
            .unwrap()
            .position_high_water),
        blocked.position_high_water
    );
    drop(node);

    let mut node = open(path);
    node.measuring_line_fixture(line);
    node.input_fixture(Input::ClockAdvanced).unwrap();
    assert_eq!(
        node.store_fixture(|durable| durable
            .store
            .recover_metadata()
            .unwrap()
            .position_high_water),
        blocked.position_high_water
    );
    for key in 1..=3 {
        node.publish_keyed(conv_id, key, b"substitute".to_vec())
            .await
            .unwrap();
    }
    node.wait_fixture().unwrap();
    node.edit_store_fixture(move |durable| durable.store.expire_boxes(expires).unwrap());
    node.input_fixture(Input::ClockAdvanced).unwrap();
    let mut events = std::mem::take(&mut node.events);
    for key in 1..=3 {
        assert!(matches!(events.pop_front(), Some(Output::Event(OwnedEvent {
            event: NodeEvent::PublishCommitted { key: committed, position, .. }, ..
        })) if committed == key && position.counter == key + 2));
    }
    assert!(events.is_empty());
    let (snapshot, bytes, proof) = node.store_fixture(|durable| {
        let recovery = durable.store.recover_metadata().unwrap();
        let [row] = recovery.outbox.as_slice() else {
            panic!("one exact batch")
        };
        let snapshot = recover_reference_snapshot(&durable.store, LIMIT).unwrap();
        (
            snapshot,
            durable.store.read_box_body(row.body).unwrap(),
            row.own_commit.unwrap(),
        )
    });
    let [entry] = snapshot.outbox.as_slice() else {
        panic!("one exact batch")
    };
    assert_eq!(
        (proof.first_counter, proof.count, proof.last_counter()),
        (3, 3, Some(5))
    );
    let boxed = VerifiedBox::verify(bytes, entry.boxed.placement()).unwrap();
    let opened = airgraph_core::receiver::verify_open_entry(
        &snapshot.conversations[&conv_id].knowledge,
        &boxed,
        &[proof.epoch],
        3..6,
        128,
    )
    .unwrap();
    assert_eq!(
        opened
            .entries
            .iter()
            .map(|entry| entry.content().unwrap()[0])
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
}

fn publish(conv_id: [u8; 32], id: u64, payload: &[u8]) -> Input {
    Command::PublishKeyed {
        conv_id,
        key: 7,
        payload: payload.to_vec(),
    }
    .encode(CommandId(id))
    .unwrap()
}

fn intent(batch: &ProducedEffects) -> (&Persist, airgraph_core::recovery::AuthorIntent) {
    let [Effect::Persist(persist)] = batch.effects.as_slice() else {
        panic!("reserve must precede signing, output or placement");
    };
    let PersistOperation::ReserveIntent { scope, .. } = decode_persist(persist).unwrap() else {
        panic!("expected author intent");
    };
    (persist, scope)
}

fn keyed_result(node: &mut Node, id: u64) -> NodeEvent {
    let Some(Output::Event(OwnedEvent { command, event })) = node.events.pop_front() else {
        panic!("expected keyed result");
    };
    assert_eq!(command, Some(CommandId(id)));
    assert!(matches!(event, NodeEvent::PublishCommitted { key: 7, .. }));
    assert!(node.events.is_empty());
    event
}

#[test]
fn r3_store_worker_owned_author_intent_and_exact_commit_roundtrip() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (node, conv_id) = author_node(path.clone());
    let Node {
        mut core,
        mut entropy,
        worker,
        cut,
        clock,
        ..
    } = node;
    let sample = clock.sample().unwrap();
    let fence = 17;

    let first = core
        .step(
            publish(conv_id, 1, b"worker-owned exact bytes"),
            sample,
            entropy.as_mut(),
        )
        .unwrap();
    let mut effects = first;
    let mut previous = None;
    for _ in 0..2 {
        let [Effect::Persist(persist)] = effects.as_slice() else {
            panic!("each write needs its own receipt");
        };
        let token = persist.transaction;
        let archive = core.take_archive_checkpoint(token).unwrap();
        let work = ArchiveWork::capture(archive, &[], |_| None).unwrap();
        let receipt = worker
            .submit(false, move |durable| {
                let ArchiveExecution::Durable(receipt, evicted) =
                    durable.execute_archive_work(work, fence).unwrap()
                else {
                    panic!("space is available");
                };
                assert!(evicted.is_empty());
                assert!(!durable.finish_durable(&DurableCompletion {
                    serial: receipt.serial + 1,
                    ..receipt
                }));
                assert!(durable.finish_durable(&receipt));
                assert!(!durable.finish_durable(&receipt));
                receipt
            })
            .blocking_recv()
            .unwrap();
        assert_eq!(receipt.core, token);
        assert_eq!(receipt.fence, fence);
        if let Some((core, store, serial)) = previous {
            assert!(core < receipt.core && store < receipt.store && serial < receipt.serial);
        }
        previous = Some((receipt.core, receipt.store, receipt.serial));
        effects = core
            .step(Input::Durable(token), sample, entropy.as_mut())
            .unwrap();
    }
    let [Effect::Emit(event)] = effects.as_slice() else {
        panic!("exact receipt releases the keyed result");
    };
    assert_eq!(event.command, Some(CommandId(1)));
    assert!(matches!(
        decode_event(event).unwrap(),
        NodeEvent::PublishCommitted { key: 7, .. }
    ));
    let installed = worker
        .submit(false, |durable| {
            let [record] = durable.store.committed_journal().unwrap() else {
                panic!("one current exact record");
            };
            (record.body, record.own_commit.unwrap())
        })
        .blocking_recv()
        .unwrap();
    drop(worker);
    drop(cut);
    let reopened = open(path);
    let journal = reopened.store_fixture(|d| d.store.committed_journal().unwrap().to_vec());
    let [record] = journal.as_slice() else {
        panic!("one reopened exact record");
    };
    assert_eq!((record.body, record.own_commit.unwrap()), installed);
    assert_eq!(installed.1.conversation, conv_id);
}

#[test]
fn c23_group_intent_signing_exact_commit_and_keyed_reopen_need_their_own_receipts() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (mut node, conv_id) = author_node(path.clone());
    let batch = node
        .step(publish(conv_id, 1, b"exact authored bytes"))
        .unwrap();
    let (persist, reserved) = intent(&batch);
    let ArchiveExecution::Durable(receipt, _) = node
        .execute_fixture_archive(persist.transaction, |prepared| {
            assert_checked_operation(persist, &prepared.operation);
        })
        .unwrap()
    else {
        panic!("intent must be durable");
    };
    take_persist_work();
    for wrong in [
        DurableCompletion {
            core: TransactionId(receipt.core.0 + 1),
            ..receipt
        },
        DurableCompletion {
            store: Transaction(receipt.store.0 + 1),
            ..receipt
        },
        DurableCompletion {
            serial: receipt.serial + 1,
            ..receipt
        },
    ] {
        assert!(node.finish_fixture_receipt(wrong).unwrap().is_none());
    }
    assert!(node.events.is_empty());
    assert_eq!(
        node.store_fixture(|d| d.store.usage().unwrap()).body_count,
        0
    );
    let snapshot = node.store_fixture(|d| recover_reference_snapshot(&d.store, LIMIT).unwrap());
    assert_eq!(
        snapshot.conversations[&conv_id]
            .author
            .as_ref()
            .unwrap()
            .high_water(),
        Some(reserved.position)
    );
    assert!(
        snapshot.conversations[&conv_id]
            .publication_result(7)
            .is_none()
    );

    let duplicate = DurableCompletion { ..receipt };
    let signed = node.finish_fixture_receipt(receipt).unwrap().unwrap();
    assert!(node.finish_fixture_receipt(duplicate).unwrap().is_none());
    let reserve_work = take_persist_work();
    let [Effect::Persist(commit)] = signed.effects.as_slice() else {
        panic!("signing must emit exact commit, not a result or send");
    };
    let PersistOperation::CommitExact { scope, exact, .. } =
        airgraph_core::recovery::decode_persist(commit).unwrap()
    else {
        panic!("expected exact commit");
    };
    assert_eq!(scope, reserved);
    assert!(node.events.is_empty());
    assert_eq!(
        node.store_fixture(|d| d.store.usage().unwrap()).body_count,
        0
    );
    node.drive_fixture(signed).unwrap();
    let work = take_persist_work();
    let original = keyed_result(&mut node, 1);
    drop(node);

    let mut reopened = open(path);
    let recovered = reopened.store_fixture(|d| d.store.recover_current().unwrap());
    let [record] = recovered.outbox.as_slice() else {
        panic!("expected original committed body");
    };
    assert_eq!(record.exact.as_slice(), exact.bytes.as_slice());
    reopened
        .input_fixture(publish(conv_id, 2, b"different retry bytes"))
        .unwrap();
    assert_eq!(keyed_result(&mut reopened, 2), original);
    assert_eq!(
        reopened
            .store_fixture(|d| d.store.recover_current().unwrap())
            .transaction_high_water,
        recovered.transaction_high_water
    );
    assert_eq!(
        work,
        (0, 0),
        "reserve/commit: live decodes, snapshot copies"
    );
    assert_eq!(
        reserve_work,
        (0, 0),
        "reserve: live decodes, snapshot copies"
    );
}

#[test]
fn c23_preparation_failure_fences_its_exact_pending_author_intent() {
    let root = tempfile::tempdir().unwrap();
    let (mut node, conv_id) = author_node(root.path().join("node"));
    let before = node.store_fixture(|d| d.store.recover_metadata().unwrap());
    let serial = node.store_fixture(|d| d.serial);
    let last_core = node.store_fixture(|d| d.last_core);
    let fence = node.fence;
    let batch = node.step(publish(conv_id, 1, b"must not sign")).unwrap();
    let (persist, _) = intent(&batch);
    let exact = persist.transaction;
    assert!(
        node.core
            .take_archive_checkpoint(TransactionId(exact.0 + 1))
            .is_err()
    );

    let error = node.drain_effects(batch, |tx, prepared| {
        assert_eq!(tx, exact);
        assert!(prepared.is_ok());
        Err(StepError::InvalidInput)
    });
    assert!(matches!(
        error,
        Err(DriverError::Core(StepError::InvalidInput))
    ));
    assert!(node.fenced);
    assert_eq!(node.fence, fence + 1);
    assert_eq!(node.store_fixture(|d| d.serial), serial);
    assert_eq!(node.store_fixture(|d| d.last_core), last_core);
    assert!(node.store_fixture(|d| d.pending.is_none()));
    assert!(node.store_fixture(|d| d.reservations.is_empty()));
    assert!(node.store_fixture(|d| d.store.recover_metadata().unwrap()) == before);
    assert_eq!(
        node.store_fixture(|d| d.store.usage().unwrap()).body_count,
        0
    );
    assert!(node.events.is_empty());
    // The exact failure token poisoned core: a late receipt cannot sign or release it.
    let clock = node.clock.sample().unwrap();
    assert_eq!(
        node.core
            .step(Input::Durable(exact), clock, node.entropy.as_mut())
            .unwrap_err(),
        StepError::InvalidInput
    );
    assert!(node.core.take_archive_checkpoint(exact).is_err());
}

fn assert_checked_operation(persist: &Persist, prepared: &PersistOperation<ReferenceImage>) {
    let legacy = decode_persist(persist).unwrap();
    let PersistOperation::ReserveIntent {
        scope,
        state,
        intent,
    } = legacy
    else {
        panic!("expected reserve intent");
    };
    let PersistOperation::ReserveIntent {
        scope: live_scope,
        state: image,
        intent: live_intent,
    } = prepared
    else {
        panic!("expected prepared reserve intent");
    };
    assert_eq!(*live_scope, scope);
    assert_eq!(live_intent.version, intent.version);
    assert_eq!(live_intent.bytes.as_slice(), intent.bytes.as_slice());
    let limit = ByteLimit(state.bytes.len());
    let checked = Snapshot::decode(state)
        .unwrap()
        .encode_reference_state(limit)
        .unwrap();
    assert_eq!(image.state().version, checked.version);
    assert_eq!(image.state().bytes.as_slice(), checked.bytes.as_slice());
}

#[test]
fn group_intent_real_author_retry_uses_only_authoritative_positions() {
    for (operation, installed) in [
        (Operation::Replace, false),
        (Operation::Ack, true),
        (Operation::BoxRemove, true),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node");
        let (mut node, conv_id) = author_node(path.clone());
        let prior = node.store_fixture(|d| d.store.recover_current().unwrap());
        if operation == Operation::BoxRemove {
            // A live reference not present in the upcoming checkpoint must
            // survive until the new image is durable, then be pruned.
            let boxed = airgraph_core::census::make_heartbeat(0, 1, &mut OsEntropy).unwrap();
            let header = processing_header(&boxed, WallTime(Duration::from_secs(NOW)));
            node.edit_store_fixture(move |d| {
                let file = d.store.write_box(header, boxed.bytes()).unwrap();
                d.processing.insert((file.body, header.expires));
            });
        }
        let installs = Arc::new(AtomicUsize::new(0));
        let seen = installs.clone();
        node.store_fixture(move |d| {
            d.store.set_test_faults(Box::new(move |point: CutPoint| {
                if point.operation == Operation::ParentSync && point.boundary == Boundary::After {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                assert_ne!(
                    point.operation,
                    Operation::JournalBody,
                    "no early exact commit"
                );
                if point
                    == (CutPoint {
                        operation,
                        boundary: Boundary::Before,
                    })
                {
                    assert_eq!(seen.load(Ordering::SeqCst), usize::from(installed));
                    return Err(std::io::Error::other("cut before author receipt"));
                }
                Ok(())
            }))
        });

        let batch = node
            .step(publish(conv_id, 1, b"abandoned attempt"))
            .unwrap();
        let (persist, reserved) = intent(&batch);
        let original_core = persist.transaction;
        let original_store = prior.transaction_high_water;
        assert!(matches!(
            node.drive_fixture(batch),
            Err(DriverError::Store(_))
        ));
        assert!(node.events.is_empty());
        assert!(node.store_fixture(|d| d.pending.is_none()));
        assert!(node.store_fixture(|d| d.reservations.is_empty()));
        assert!(node.store_fixture(|d| d.last_core) < original_core);
        assert_eq!(node.store_fixture(|d| d.last_store), original_store);
        drop(node);

        let mut reopened = open(path);
        let recovered = reopened.store_fixture(|d| d.store.recover_current().unwrap());
        let snapshot =
            reopened.store_fixture(|d| recover_reference_snapshot(&d.store, LIMIT).unwrap());
        let conv = &snapshot.conversations[&conv_id];
        let author = conv.author.as_ref().unwrap();
        assert!(conv.publication_result(7).is_none());
        assert!(author.pending_intent().is_none());
        assert_eq!(author.high_water(), installed.then_some(reserved.position));
        assert_eq!(recovered.position_high_water.0, u64::from(installed));
        assert!(recovered.outbox.is_empty());
        if !installed {
            assert_eq!(recovered.state, prior.state);
            assert_eq!(recovered.transaction_high_water, original_store);
        }
        let retry = reopened
            .step(publish(conv_id, 2, b"fresh attempt"))
            .unwrap();
        let (persist, next) = intent(&retry);
        if installed {
            assert!(persist.transaction > original_core);
            assert!(next.position > reserved.position);
        } else {
            assert_eq!(persist.transaction, original_core);
            assert_eq!(next.position, reserved.position);
        }
        reopened.drive_fixture(retry).unwrap();
        assert!(
            matches!(keyed_result(&mut reopened, 2), NodeEvent::PublishCommitted { position, .. } if position == next.position)
        );
        let exact = reopened.store_fixture(|d| d.store.recover_current().unwrap());
        assert_eq!(
            exact.outbox[0].reservation.position.0,
            1 + u64::from(installed)
        );
        if installed {
            assert!(exact.outbox[0].reservation.transaction.0 > original_store.0 + 1);
        }
    }
}
