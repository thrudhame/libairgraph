use super::*;
use crate::clock::FamilyClock;
use crate::identity::{Knowledge, WriterRow, author_fingerprint, sign_knowledge_bundle};
use airgraph_crypto::Secret;
use airgraph_store::{DurableBytes, FileStore, OpenMode, StoreLimits};

const LIMIT: ByteLimit = ByteLimit(64 * 1024);

fn at_epoch_two(knowledge: &Knowledge) -> ClockSample {
    ClockSample {
        wall: knowledge.clock.boundary(2).unwrap(),
        monotonic: MonotonicTime(Duration::ZERO),
    }
}

fn bundle(knowledge: &Knowledge, generation: u64, clock: FamilyClock, epoch: u64) -> Vec<u8> {
    let row = &knowledge.writers[0];
    let writer = WriterRow {
        card: row.card,
        generation: row.generation,
        cert: row.cert,
        stream_index: row.stream_index,
        status: row.status,
        tip: Some(row.tip.as_ref().unwrap().advance(epoch, 2).unwrap()),
    };
    sign_knowledge_bundle(
        knowledge.conv_id,
        generation,
        &knowledge.secret,
        clock,
        &[writer],
        &Secret::new([11; 32]),
        at_epoch_two(knowledge).wall.0.as_secs(),
    )
    .unwrap()
}

fn import(bytes: Vec<u8>, author_fingerprint: [u8; 32]) -> Input {
    Command::ImportBundle {
        bytes,
        author_fingerprint,
    }
    .encode(CommandId(1))
    .unwrap()
}

fn offline() -> (Node, Sequence) {
    let (node, entropy, _, _) = pull_input();
    let mut config = node.config;
    config.rings.clear();
    (Node::new(config).unwrap(), entropy)
}

fn durable_bytes(state: VersionedBytes) -> DurableBytes {
    DurableBytes::new(state.version.0, state.bytes.into_vec())
}

fn restore(store: &FileStore, node: &mut Node, now: ClockSample) {
    let durable = store.recover_current().unwrap();
    let image = VersionedBytes {
        version: SchemaVersion(durable.state.schema()),
        bytes: BoundedBytes::new(durable.state.as_slice().to_vec(), LIMIT).unwrap(),
    };
    let snapshot =
        Snapshot::decode_reference_state(image, |_| panic!("no body in this fixture")).unwrap();
    node.restore_archive(snapshot, now).unwrap();
}

fn write_replace(store: &mut FileStore, node: &mut Node, transaction: TransactionId) -> Input {
    let prepared = node
        .take_archive_checkpoint(transaction)
        .unwrap()
        .prepared
        .unwrap();
    assert_eq!(prepared.transaction, transaction);
    assert!(!prepared.facts.compact);
    assert_eq!(prepared.facts.encode().count(), 0);
    let PersistOperation::Replace { state } = prepared.operation else {
        panic!("expected a replace checkpoint");
    };
    let previous = store.recover_current().unwrap().transaction_high_water;
    let receipt = store
        .replace_durable(durable_bytes(state.into_state()))
        .unwrap();
    assert_eq!(receipt.transaction.0, previous.0 + 1);
    // The file store has its own counter. A completed write releases the
    // exact core token it was requested for, not the store-local token.
    Input::Durable(transaction)
}

#[test]
fn newer_matching_clock_earlier_tip_imports_at_the_durable_boundary_and_reopens() {
    let signer = private_receive_fixture();
    let id = signer.conv_id;
    let now = at_epoch_two(&signer);
    let fp = author_fingerprint(&signer.writers[0].card.persona_pub).unwrap();
    let held = verify_import_bundle(&bundle(&signer, 2, signer.clock, 2), fp, None).unwrap();
    let offered = bundle(&signer, 3, signer.clock, 1);
    let expected = verify_import_bundle(&offered, fp, None).unwrap();
    assert_eq!(held.generation, 2);
    assert_eq!(held.writers[0].tip.as_ref().unwrap().epoch, 2);
    assert_eq!(expected.generation, 3);
    assert_eq!(expected.writers[0].tip.as_ref().unwrap().epoch, 1);
    assert_eq!(expected.writers[0].cert, held.writers[0].cert);
    let held_image = Snapshot::with_conversation(held, None)
        .encode_reference_state(LIMIT)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node");
    let limits = StoreLimits {
        max_state_bytes: LIMIT.0,
    };
    let mut store = FileStore::open_exclusive(
        &path,
        OpenMode::CreateWithOrdinalProof(durable_bytes(held_image)),
        limits,
    )
    .unwrap();
    let old = store.recover_current().unwrap();
    let (mut node, mut entropy) = offline();
    restore(&store, &mut node, now);
    let effects = node.step(import(offered, fp), now, &mut entropy).unwrap();
    let [Effect::Persist(replace)] = effects.as_slice() else {
        panic!("verified G3/tip 1 must request Persist before Imported: {effects:?}");
    };
    assert_eq!(store.recover_current().unwrap().state, old.state);
    assert!(
        node.step(
            Input::Durable(TransactionId(replace.transaction.0 + 1)),
            now,
            &mut entropy
        )
        .unwrap()
        .is_empty()
    );
    let receipt = write_replace(&mut store, &mut node, replace.transaction);
    let effects = node.step(receipt, now, &mut entropy).unwrap();
    let [Effect::Persist(followup)] = effects.as_slice() else {
        panic!("the install receipt must lead to the existing durable followup: {effects:?}");
    };
    let receipt = write_replace(&mut store, &mut node, followup.transaction);
    let effects = node.step(receipt, now, &mut entropy).unwrap();
    let [Effect::Emit(event)] = effects.as_slice() else {
        panic!("expected Imported after durability: {effects:?}");
    };
    assert!(
        matches!(decode_event(event).unwrap(), NodeEvent::Imported { conv_id } if conv_id == id)
    );
    drop(node);
    drop(store);
    let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits).unwrap();
    let (mut node, _) = offline();
    restore(&store, &mut node, now);
    let restored = &node.state.conversations[&id].knowledge;
    assert_eq!(restored.runtime_value(), expected.runtime_value());
}

#[test]
fn wrong_clock_stale_bad_signature_and_established_replacement_stay_fenced() {
    let signer = private_receive_fixture();
    let id = signer.conv_id;
    let now = at_epoch_two(&signer);
    let fp = author_fingerprint(&signer.writers[0].card.persona_pub).unwrap();
    let held = verify_import_bundle(&bundle(&signer, 2, signer.clock, 2), fp, None).unwrap();
    let original = held.runtime_value();
    let (mut node, mut entropy) = offline();
    node.restore_archive(Snapshot::with_conversation(held, None), now)
        .unwrap();
    let mut corrupt = bundle(&signer, 3, signer.clock, 1);
    *corrupt.last_mut().unwrap() ^= 1; // Last byte of the signed tuple is in its signature.
    let wrong_clock = FamilyClock::new(4, 2, 8192).unwrap();
    for (bytes, error) in [
        (
            bundle(&signer, 3, wrong_clock, 1),
            Some(IdentityError::EpochLength),
        ),
        (bundle(&signer, 2, signer.clock, 1), None),
        (bundle(&signer, 1, signer.clock, 1), None),
        (corrupt, Some(IdentityError::Signature)),
    ] {
        let result = node.step(import(bytes, fp), now, &mut entropy);
        if let Some(error) = error {
            assert_eq!(
                result.unwrap_err(),
                StepError::CommandRejected(CommandRejection::Import(error))
            );
        } else {
            assert!(
                result.unwrap().is_empty(),
                "stale import must have no effects"
            );
        }
        assert!(node.pending.is_none());
        assert_eq!(
            node.state.conversations[&id].knowledge.runtime_value(),
            original
        );
    }

    let earlier = bundle(&signer, 3, signer.clock, 1);
    let original = signer.runtime_value();
    let (mut node, mut entropy) = offline();
    node.restore_archive(Snapshot::with_conversation(signer, None), now)
        .unwrap();
    assert_eq!(
        node.step(import(earlier, fp), now, &mut entropy)
            .unwrap_err(),
        StepError::CommandRejected(CommandRejection::Import(IdentityError::Authority))
    );
    assert!(node.pending.is_none());
    assert_eq!(
        node.state.conversations[&id].knowledge.runtime_value(),
        original
    );
}

#[test]
fn a12_held_import_command_authenticates_once() {
    use crate::identity::bundle_import_checks::{Counts, measure};
    use crate::identity::p3_bundle_sharer::a12_wrapped_bundle;

    let signer = private_receive_fixture();
    let now = at_epoch_two(&signer);
    let fp = author_fingerprint(&signer.writers[0].card.persona_pub).unwrap();
    let initial = bundle(&signer, 2, signer.clock, 2);
    let bare = bundle(&signer, 3, signer.clock, 1);
    let mut observed = Vec::new();
    for hops in [0, 1, 2, 4] {
        let held = verify_import_bundle(&initial, fp, None).unwrap();
        let (mut node, mut entropy) = offline();
        node.restore_archive(Snapshot::with_conversation(held, None), now)
            .unwrap();
        let command = import(a12_wrapped_bundle(&bare, hops), fp);
        let (result, counts) = measure(|| node.step(command, now, &mut entropy));
        println!("held-command hops={hops} {counts:?}");
        assert!(matches!(result.unwrap().as_slice(), [Effect::Persist(_)]));
        let installed = &node.state.conversations[&signer.conv_id].knowledge;
        assert_eq!(installed.generation, 3);
        assert_eq!(installed.encoded(), Some(bare.as_slice()));
        observed.push((hops, counts));
    }
    for (hops, counts) in observed {
        assert_eq!(
            counts,
            Counts {
                decodes: 1,
                validations: 1,
                signatures: hops + 2
            }
        );
    }
}

#[test]
fn a12_held_import_command_authenticates_before_state_rejection() {
    use crate::identity::p3_bundle_sharer::a12_wrapped_bundle;

    let signer = private_receive_fixture();
    let id = signer.conv_id;
    let now = at_epoch_two(&signer);
    let fp = author_fingerprint(&signer.writers[0].card.persona_pub).unwrap();
    let held = verify_import_bundle(&bundle(&signer, 2, signer.clock, 2), fp, None).unwrap();
    let original = held.runtime_value();
    let (mut node, mut entropy) = offline();
    node.restore_archive(Snapshot::with_conversation(held, None), now)
        .unwrap();
    let wrong_clock = FamilyClock::new(4, 2, 8192).unwrap();
    for hops in 0..=4 {
        for (generation, family, expected) in [
            (2, signer.clock, None),
            (3, wrong_clock, Some(IdentityError::EpochLength)),
        ] {
            for corrupt in [false, true] {
                let mut bytes = bundle(&signer, generation, family, 1);
                if corrupt {
                    *bytes.last_mut().unwrap() ^= 1;
                }
                let bytes = a12_wrapped_bundle(&bytes, hops);
                let expected = if corrupt {
                    Some(IdentityError::Signature)
                } else {
                    expected
                };
                let result = node.step(import(bytes, fp), now, &mut entropy);
                match expected {
                    Some(error) => assert_eq!(
                        result.unwrap_err(),
                        StepError::CommandRejected(CommandRejection::Import(error))
                    ),
                    None => assert!(result.unwrap().is_empty()),
                }
                assert!(node.pending.is_none());
                assert_eq!(
                    node.state.conversations[&id].knowledge.runtime_value(),
                    original
                );
            }
        }
    }
}
