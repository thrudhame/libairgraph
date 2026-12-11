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
                tenant_capacity: LIMIT.0,
                deposit_capacity: LIMIT.0,
                registration_capacity: 32,
                state_limit: LIMIT,
                max_derive_ahead_epochs: 128,
                max_counter_trials: 1024,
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
fn group_intent_signing_exact_commit_and_keyed_reopen_need_their_own_receipts() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let (mut node, conv_id) = author_node(path.clone());
    let batch = node
        .step(publish(conv_id, 1, b"exact authored bytes"))
        .unwrap();
    let (persist, reserved) = intent(&batch);
    let facts = node
        .core
        .take_archive_fact_delta(persist.transaction)
        .unwrap();
    let receipt = node.durable.execute(persist, facts, node.fence).unwrap();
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
        assert!(node.finish_durable(wrong).unwrap().is_none());
    }
    assert!(node.events.is_empty());
    assert_eq!(node.durable.store.usage().unwrap().body_count, 0);
    let snapshot = recover_reference_snapshot(&node.durable.store, LIMIT).unwrap();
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
    let signed = node.finish_durable(receipt).unwrap().unwrap();
    assert!(node.finish_durable(duplicate).unwrap().is_none());
    let [Effect::Persist(commit)] = signed.effects.as_slice() else {
        panic!("signing must emit exact commit, not a result or send");
    };
    let PersistOperation::CommitExact { scope, exact, .. } = decode_persist(commit).unwrap() else {
        panic!("expected exact commit");
    };
    assert_eq!(scope, reserved);
    assert!(node.events.is_empty());
    assert_eq!(node.durable.store.usage().unwrap().body_count, 0);
    node.drive_effects(signed).unwrap();
    let original = keyed_result(&mut node, 1);
    drop(node);

    let mut reopened = open(path);
    let recovered = reopened.durable.store.recover_current().unwrap();
    let [record] = recovered.outbox.as_slice() else {
        panic!("expected original committed body");
    };
    assert_eq!(record.exact.as_slice(), exact.bytes.as_slice());
    reopened
        .input(publish(conv_id, 2, b"different retry bytes"))
        .unwrap();
    assert_eq!(keyed_result(&mut reopened, 2), original);
    assert_eq!(
        reopened
            .durable
            .store
            .recover_current()
            .unwrap()
            .transaction_high_water,
        recovered.transaction_high_water
    );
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
        let prior = node.durable.store.recover_current().unwrap();
        if operation == Operation::BoxRemove {
            // A live reference not present in the upcoming checkpoint must
            // survive until the new image is durable, then be pruned.
            let boxed = airgraph_core::census::make_heartbeat(0, 1, &mut OsEntropy).unwrap();
            let header = processing_header(&boxed, WallTime(Duration::from_secs(NOW)));
            let file = node.durable.store.write_box(header, boxed.bytes()).unwrap();
            node.durable.processing.insert((file.body, header.expires));
        }
        drop(node.durable.store);
        let installs = Arc::new(AtomicUsize::new(0));
        let seen = installs.clone();
        node.durable.store = FileStore::open_exclusive_with_faults(
            &path,
            OpenMode::Existing,
            limits(),
            Box::new(move |point: CutPoint| {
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
            }),
        )
        .unwrap();
        let batch = node
            .step(publish(conv_id, 1, b"abandoned attempt"))
            .unwrap();
        let (persist, reserved) = intent(&batch);
        let original_core = persist.transaction;
        let original_store = prior.transaction_high_water;
        assert!(matches!(
            node.drive_effects(batch),
            Err(DriverError::Store(_))
        ));
        assert!(node.events.is_empty());
        assert!(node.durable.pending.is_none());
        assert!(node.durable.reservations.is_empty());
        assert!(node.durable.last_core < original_core);
        assert_eq!(node.durable.last_store, original_store);
        drop(node);

        let mut reopened = open(path);
        let recovered = reopened.durable.store.recover_current().unwrap();
        let snapshot = recover_reference_snapshot(&reopened.durable.store, LIMIT).unwrap();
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
        reopened.drive_effects(retry).unwrap();
        assert!(
            matches!(keyed_result(&mut reopened, 2), NodeEvent::PublishCommitted { position, .. } if position == next.position)
        );
        let exact = reopened.durable.store.recover_current().unwrap();
        assert_eq!(
            exact.outbox[0].reservation.position.0,
            1 + u64::from(installed)
        );
        if installed {
            assert!(exact.outbox[0].reservation.transaction.0 > original_store.0 + 1);
        }
    }
}
