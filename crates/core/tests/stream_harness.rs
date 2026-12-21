#[path = "support/kernel.rs"]
mod kernel;
mod support;
use airgraph_core::author::{Author, CommitContext, LocalIdentity, WriterIdentity};
use airgraph_core::clock::FamilyClock;
use airgraph_core::contract::*;
use airgraph_core::events::{
    COMMAND_SCHEMA, Command, Node, NodeConfig, NodeEvent, RingConfig, observed_pointer_input,
    validated_session_input,
};
use airgraph_core::identity::*;
use airgraph_core::piece_history::PieceHistory;
use airgraph_core::pull::ReaderLevers;
use airgraph_core::receiver::{
    EntryScanner, Installation, OpenedPiece, Reader, ReceiveError, verify_open_entry,
};
use airgraph_core::recovery::{PersistOperation, Snapshot, decode_persist};
use airgraph_core::stream::{Position, Tip};
use airgraph_core::tenant::VerifiedBox;
use airgraph_crypto::Secret;
use airgraph_crypto::aead::{aead_open, aead_seal};
use airgraph_crypto::digest::{hash_canonical, mine_outer_postage};
use airgraph_crypto::sign::{public_key, sign};
use airgraph_store::{DurableBytes, FileStore, OpenMode, StoreLimits};
use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{BoxFrame, Card, EntryBody, FragHeader, InnerEnvelope, Piece, b};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use support::*;

#[path = "support/distribution_centre.rs"]
mod distribution_centre;
#[path = "support/emission_harness.rs"]
mod emission_harness;
#[path = "support/pull_progress.rs"]
mod pull_progress;

fn installed_entry_ids(state: &Snapshot) -> BTreeSet<[u8; 32]> {
    state
        .conversations
        .values()
        .flat_map(|conv| conv.reader.audit_entry_ids())
        .filter_map(|(id, installed)| installed.then_some(id))
        .collect()
}

fn snapshot(secret_byte: u8) -> Snapshot {
    snapshot_for(secret_byte, [6; 32])
}

fn snapshot_for(secret_byte: u8, conv_id: [u8; 32]) -> Snapshot {
    let persona = Secret::new([1; 32]);
    let device = Secret::new([2; 32]);
    let cert = mint_device_cert(&persona, public_key(&device)).unwrap();
    let next = public_key(&Secret::new([3; 32]));
    let card = Card {
        persona_pub: cert.persona_pub,
        h_next: hash_canonical(&Value::Array(vec![b(&next)])).unwrap(),
        pq_fp: airgraph_crypto::kem::derive_pq_companion(&persona)
            .unwrap()
            .fingerprint()
            .unwrap(),
    };
    let row = WriterRow {
        card,
        generation: 1,
        cert,
        stream_index: [5; 16],
        status: 0,
        tip: Some(Tip {
            epoch: 10,
            chain: Secret::new([4; 32]),
        }),
    };
    let secret = Secret::new([secret_byte; 32]);
    let bytes = sign_knowledge_bundle(
        conv_id,
        0,
        &secret,
        FamilyClock::new(2, 2, 8192).unwrap(),
        &[row],
        &device,
        100,
    )
    .unwrap();
    let fingerprint = author_fingerprint(&cert.persona_pub).unwrap();
    Snapshot::with_conversation(
        verify_import_bundle(&bytes, fingerprint, None).unwrap(),
        Some(Author::new(
            WriterIdentity {
                local: Arc::new(LocalIdentity {
                    persona_seed: persona,
                    device_seed: device,
                    cert,
                }),
                stream_index: [5; 16],
            },
            Tip {
                epoch: 10,
                chain: Secret::new([4; 32]),
            },
            None,
            Vec::new(),
        )),
    )
}

fn knowledge(state: &Snapshot) -> &Knowledge {
    &state.sole_conversation().unwrap().knowledge
}

fn author(state: &Snapshot) -> &Author {
    state.sole_conversation().unwrap().author.as_ref().unwrap()
}

fn author_mut(state: &mut Snapshot) -> &mut Author {
    state
        .sole_conversation_mut()
        .unwrap()
        .author
        .as_mut()
        .unwrap()
}

struct Placed {
    boxed: VerifiedBox,
    position: Position,
    entry_id: [u8; 32],
}

fn placed(kernel: &kernel::Kernel, writer: usize, counter: Option<u64>) -> Placed {
    let (entry_id, blob_id, position) = kernel
        .events
        .iter()
        .find_map(|(node, event)| match event {
            NodeEvent::ContentPlaced {
                entry_id,
                blob_id,
                position,
                ..
            } if *node == writer && counter.is_none_or(|n| n == position.counter) => {
                Some((*entry_id, *blob_id, *position))
            }
            _ => None,
        })
        .expect("placed receipt");
    let recovered = kernel.recovered(writer);
    assert!(
        recovered
            .outbox
            .iter()
            .all(|entry| entry.entry_id != entry_id)
    );
    let boxed = recovered
        .held
        .into_iter()
        .find_map(|(_, boxed, _)| (boxed.id() == blob_id).then_some(boxed))
        .expect("placed box in durable tenancy");
    Placed {
        boxed,
        position,
        entry_id,
    }
}

#[test]
fn snapshot_uses_verified_conversation_id_and_restores_local_authority() {
    let mut state = snapshot(7);
    let id = knowledge(&state).conv_id;
    let bytes = state.encode(ByteLimit(8192)).unwrap();
    let old_envelope = VersionedBytes {
        version: SchemaVersion(1),
        bytes: BoundedBytes::new(bytes.bytes.as_slice().to_vec(), ByteLimit(8192)).unwrap(),
    };
    assert!(Snapshot::decode(old_envelope).is_err());
    let restored = Snapshot::decode(bytes).unwrap();
    let conversation = &restored.conversations[&id];
    assert_eq!(conversation.knowledge.conv_id, id);
    let author = conversation.author.as_ref().unwrap();
    assert_eq!(
        author.identity.local.cert,
        conversation.knowledge.writers[0].cert
    );
    assert!(author.identity.validate(&conversation.knowledge).is_ok());

    let conversation = state.conversations.remove(&id).unwrap();
    state.conversations.insert([0; 32], conversation);
    assert!(state.encode(ByteLimit(8192)).is_err());
}

fn fixture_identity(byte: u8) -> Arc<LocalIdentity> {
    let persona_seed = Secret::new([byte; 32]);
    let device_seed = Secret::new([byte + 1; 32]);
    let cert = mint_device_cert(&persona_seed, public_key(&device_seed)).unwrap();
    Arc::new(LocalIdentity {
        persona_seed,
        device_seed,
        cert,
    })
}

fn fixture_row(identity: &LocalIdentity, index: u8, root: u8, epoch: u64) -> WriterRow {
    WriterRow {
        card: Card {
            persona_pub: identity.cert.persona_pub,
            h_next: [index; 32],
            pq_fp: airgraph_crypto::kem::derive_pq_companion(&identity.persona_seed)
                .unwrap()
                .fingerprint()
                .unwrap(),
        },
        generation: 1,
        cert: identity.cert,
        stream_index: [index; 16],
        status: 0,
        tip: Some(Tip {
            epoch,
            chain: Secret::new([root; 32]),
        }),
    }
}

fn established_pair(
    id: u8,
    hours: u64,
    local: &Arc<LocalIdentity>,
    remote: &Arc<LocalIdentity>,
    now: WallTime,
) -> (Snapshot, Snapshot) {
    let clock = FamilyClock::new(hours, 2, 8192).unwrap();
    let epoch = clock.epoch(now);
    let make_side = |identity: &Arc<LocalIdentity>, index, root| {
        let knowledge = Knowledge::established(
            [id; 32],
            Secret::new([id; 32]),
            clock,
            [
                fixture_row(local, id + 1, id + 3, epoch),
                fixture_row(remote, id + 2, id + 4, epoch),
            ],
        )
        .unwrap();
        let author = Author::new(
            WriterIdentity {
                local: Arc::clone(identity),
                stream_index: [index; 16],
            },
            Tip {
                epoch,
                chain: Secret::new([root; 32]),
            },
            None,
            Vec::new(),
        );
        Snapshot::with_conversation(knowledge, Some(author))
    };
    (
        make_side(local, id + 1, id + 3),
        make_side(remote, id + 2, id + 4),
    )
}

#[test]
fn established_roster_requires_distinct_indices_and_writer_membership() {
    let now = wall(72000);
    let a = fixture_identity(10);
    let b = fixture_identity(20);
    let outsider = fixture_identity(30);
    let (state, _) = established_pair(12, 2, &a, &b, now);
    let knowledge = knowledge(&state);
    assert!(knowledge.encoded().is_none());
    assert!(matches!(
        Knowledge::established(
            [12; 32],
            Secret::new([12; 32]),
            knowledge.clock,
            [fixture_row(&a, 13, 15, 10), fixture_row(&b, 13, 16, 10)]
        ),
        Err(IdentityError::ConflictingRow)
    ));
    assert!(
        WriterIdentity {
            local: outsider,
            stream_index: [13; 16]
        }
        .validate(knowledge)
        .is_err()
    );
    let grant = sign_knowledge_bundle(
        knowledge.conv_id,
        1,
        &knowledge.secret,
        knowledge.clock,
        &knowledge.writers,
        &a.device_seed,
        0,
    )
    .unwrap();
    let fp = author_fingerprint(&a.cert.persona_pub).unwrap();
    assert!(matches!(
        verify_import_bundle(&grant, fp, Some(knowledge)),
        Err(IdentityError::Authority)
    ));
}

#[test]
fn explicit_publishes_reserve_and_commit_only_the_named_stream() {
    use kernel::Kernel;
    let now = wall(72000);
    let a = fixture_identity(10);
    let (mut state, _) = established_pair(12, 2, &a, &fixture_identity(20), now);
    let (mut ac, _) = established_pair(32, 4, &a, &fixture_identity(30), now);
    state.conversations.append(&mut ac.conversations);
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], now);
    for (id, label) in [(12, b"to B"), (32, b"to C")] {
        kernel.command(
            0,
            Command::PublishTo {
                conv_id: [id; 32],
                payload: label.to_vec(),
            },
        );
        kernel.drain();
    }
    let state = kernel.recovered(0);
    assert_eq!(state.outbox.len(), 2);
    let a = &state.conversations[&[12; 32]];
    let c = &state.conversations[&[32; 32]];
    assert!(Arc::ptr_eq(
        &a.author.as_ref().unwrap().identity.local,
        &c.author.as_ref().unwrap().identity.local
    ));
    for (entry, (id, epoch, label)) in state
        .outbox
        .iter()
        .zip([(12, 10, b"to B"), (32, 5, b"to C")])
    {
        assert_eq!(entry.conv_id, [id; 32]);
        assert_eq!(entry.position, Position { epoch, counter: 0 });
        let conversation = &state.conversations[&entry.conv_id];
        let opened =
            verify_open_entry(&conversation.knowledge, &entry.boxed, &[epoch], 0..1, 8).unwrap();
        assert_eq!(opened.entries[0].content().unwrap(), label);
        assert_eq!(
            conversation.author.as_ref().unwrap().parents(),
            &[entry.entry_id]
        );
    }
}

#[test]
fn crash_between_two_stream_commits_preserves_each_reservation_and_exact_bytes() {
    use kernel::{Kernel, Trace};
    let now = wall(72000);
    let a = fixture_identity(10);
    let (mut state, _) = established_pair(12, 2, &a, &fixture_identity(20), now);
    let (mut ac, _) = established_pair(32, 2, &a, &fixture_identity(30), now);
    state.conversations.append(&mut ac.conversations);
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], now);

    let send_to_cut = |kernel: &mut Kernel, conv_id, payload: &[u8], cut| {
        let before = kernel.trace.len();
        kernel.command(
            0,
            Command::PublishTo {
                conv_id,
                payload: payload.to_vec(),
            },
        );
        kernel.until(|kernel| {
            kernel.trace[before..].iter().any(
                |entry| matches!(entry, Trace::Durable { node: 0, operation } if *operation == cut),
            )
        });
    };
    let ab = [12; 32];
    let ac = [32; 32];
    // Cut after AB's exact image reached disk, before its acknowledgement.
    send_to_cut(&mut kernel, ab, b"AB durable", "commit");
    let first = kernel.recovered(0).outbox.pop().unwrap();
    kernel.restart(0, config());
    // AC reserves the same position independently. Cut before signing.
    send_to_cut(&mut kernel, ac, b"AC abandoned", "reserve");
    let state = kernel.recovered(0);
    assert_eq!(state.outbox.len(), 1);
    assert_eq!(state.outbox[0].boxed.bytes(), first.boxed.bytes());
    assert_eq!(
        state.conversations[&ac]
            .author
            .as_ref()
            .unwrap()
            .high_water(),
        Some(first.position)
    );
    assert!(
        state.conversations[&ac]
            .author
            .as_ref()
            .unwrap()
            .parents()
            .is_empty()
    );
    kernel.restart(0, config());

    send_to_cut(&mut kernel, ac, b"AC durable", "commit");
    let second = kernel.recovered(0).outbox.pop().unwrap();
    assert_eq!(second.conv_id, ac);
    assert!(second.position > first.position);
    kernel.restart(0, config());
    let restored = kernel.recovered(0);
    assert_eq!(restored.outbox.len(), 2);
    for exact in [&first, &second] {
        let saved = restored
            .outbox
            .iter()
            .find(|entry| entry.conv_id == exact.conv_id)
            .unwrap();
        assert_eq!(saved.boxed.bytes(), exact.boxed.bytes());
        let author = restored.conversations[&exact.conv_id]
            .author
            .as_ref()
            .unwrap();
        assert_eq!(author.parents(), &[saved.entry_id]);
        assert_eq!(saved.stream_index, author.identity.stream_index);
    }
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::ContentPlaced { .. }))
    );
}

fn limits() -> StoreLimits {
    StoreLimits {
        max_state_bytes: 4 * 1024 * 1024,
    }
}
fn state_bytes(snapshot: &Snapshot) -> DurableBytes {
    let bytes = snapshot.encode(ByteLimit(4 * 1024 * 1024)).unwrap();
    DurableBytes::new(bytes.version.0, bytes.bytes.into_vec())
}

/// Genuine disk reservation before production author signing, and genuine exact
/// commit before returning anything that can be exposed by a harness consumer.
fn commit(payload: &[u8], timestamp: u64) -> (Snapshot, airgraph_core::author::CommittedEntry) {
    commit_snapshot(snapshot(7), payload, timestamp)
}

fn commit_snapshot(
    mut snapshot: Snapshot,
    payload: &[u8],
    timestamp: u64,
) -> (Snapshot, airgraph_core::author::CommittedEntry) {
    let root = tempfile::tempdir().unwrap();
    let mut store = FileStore::open_exclusive(
        root.path().join("node"),
        OpenMode::Create(state_bytes(&snapshot)),
        limits(),
    )
    .unwrap();
    author_mut(&mut snapshot)
        .reserve_position(payload.to_vec(), 10, TransactionId(1))
        .unwrap();
    snapshot.transaction = TransactionId(1);
    store.replace_durable(state_bytes(&snapshot)).unwrap();
    let reservation = store
        .reserve_intent(DurableBytes::new(
            1,
            author(&snapshot).pending_digest().unwrap().to_vec(),
        ))
        .unwrap();
    let conversation = snapshot.sole_conversation_mut().unwrap();
    conversation
        .author
        .as_mut()
        .unwrap()
        .commit_entry(
            TransactionId(1),
            TransactionId(2),
            &conversation.knowledge,
            CommitContext {
                read_depth: 4,
                timestamp,
                now: wall(72000),
                ttl: Duration::from_secs(460800),
                maximum_derive: 8,
            },
            &mut FixedEntropy(10),
        )
        .unwrap();
    snapshot.transaction = TransactionId(2);
    let exact = author(&snapshot)
        .pending_committed()
        .unwrap()
        .boxed
        .bytes()
        .to_vec();
    let receipt = store
        .commit_exact(
            reservation,
            DurableBytes::new(1, exact.clone()),
            state_bytes(&snapshot),
        )
        .unwrap();
    assert_ne!(receipt.transaction, reservation.transaction);
    assert_eq!(
        store
            .placement_bytes(receipt.transaction)
            .unwrap()
            .as_slice(),
        exact
    );
    let entry = author_mut(&mut snapshot)
        .place_committed(TransactionId(2))
        .unwrap();
    snapshot.outbox.push(entry.clone());
    drop(store);
    let store =
        FileStore::open_exclusive(root.path().join("node"), OpenMode::Existing, limits()).unwrap();
    let recovery = store.recover_current().unwrap();
    assert_eq!(recovery.outbox[0].exact.as_slice(), entry.boxed.bytes());
    let recovered = Snapshot::decode(VersionedBytes {
        version: SchemaVersion(recovery.state.schema()),
        bytes: BoundedBytes::new(
            recovery.state.as_slice().to_vec(),
            ByteLimit(4 * 1024 * 1024),
        )
        .unwrap(),
    })
    .unwrap();
    assert_eq!(recovered.outbox[0].boxed.bytes(), entry.boxed.bytes());
    assert_eq!(author(&recovered).parents(), &[entry.entry_id]);
    (snapshot, entry)
}

#[test]
fn genuine_writer_to_read_only_knowledge_to_verified_content() {
    let (snapshot, entry) = commit(b"offline message", 100);
    let knowledge = knowledge(&snapshot);
    let mut opened = verify_open_entry(knowledge, &entry.boxed, &[10], 0..16, 8).unwrap();
    assert_eq!(opened.entries.len(), 1);
    let verified = opened.entries.remove(0);
    assert_eq!(verified.content().unwrap(), b"offline message");
    assert_eq!(verified.entry_id, entry.entry_id);
    assert_eq!(
        verified.position,
        Position {
            epoch: 10,
            counter: 0
        }
    );
    let listener = Snapshot::with_conversation(
        verify_import_bundle(
            knowledge.encoded().unwrap(),
            knowledge.bundle_fingerprint().unwrap(),
            None,
        )
        .unwrap(),
        None,
    );
    assert!(listener.sole_conversation().unwrap().author.is_none());
    let mut reader = Reader::default();
    assert_eq!(reader.record_verified(&verified), Installation::New);
    assert_eq!(reader.record_verified(&verified), Installation::Duplicate);
}

#[test]
fn import_rejects_wrong_fingerprint_tampered_cert_and_immutable_epoch_length() {
    let state = snapshot(7);
    let knowledge = knowledge(&state);
    assert_eq!(
        verify_import_bundle(knowledge.encoded().unwrap(), [0; 32], None).unwrap_err(),
        IdentityError::Fingerprint
    );
    let mut tampered = knowledge.encoded().unwrap().to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        verify_import_bundle(&tampered, knowledge.bundle_fingerprint().unwrap(), None).is_err()
    );
    let mut value = airgraph_wire::codec::decode_strict(knowledge.encoded().unwrap()).unwrap();
    if let Value::Array(fields) = &mut value {
        fields[4] = Value::Uint(4);
    }
    assert_eq!(
        verify_import_bundle(
            &encode_canonical(&value),
            knowledge.bundle_fingerprint().unwrap(),
            Some(knowledge)
        )
        .unwrap_err(),
        IdentityError::EpochLength
    );
    let mut bad_cert = author(&state).identity.local.cert;
    bad_cert.sig[0] ^= 1;
    assert!(verify_device_cert(&bad_cert).is_err());
}

#[test]
fn verified_depth_band_signal_does_not_block_delivery() {
    let now = wall(72_000);
    let writer = snapshot(7);
    let cert = cert_digest(&author(&writer).identity.local.cert).unwrap();
    let (_, committed) = commit_snapshot(writer, b"peer message", now.0.as_secs());
    let shelf = airgraph_core::tenant::Shelf::cut(0, [0; 32]).unwrap();
    for (local_depth, expect_signal) in [(0, true), (3, false), (5, false), (6, true)] {
        let mut reader = listener(&snapshot(7));
        reader.held.push((shelf, committed.boxed.clone(), now));
        let root = tempfile::tempdir().unwrap();
        let mut config = network_config(1, vec![]);
        config.read_depth = local_depth;
        let mut kernel = kernel::Kernel::new(root.path(), vec![config], vec![reader], now);
        kernel.command(0, Command::Start);
        kernel.until(|kernel| {
            kernel.events.iter().any(|(_, event)|
            matches!(event, NodeEvent::Message { payload, .. } if payload == b"peer message"))
        });
        let signals: Vec<_> = kernel
            .events
            .iter()
            .filter_map(|(_, event)| match event {
                NodeEvent::KBand {
                    conv_id,
                    author_cert,
                    local_depth,
                    peer_depth,
                } => Some((*conv_id, *author_cert, *local_depth, *peer_depth)),
                _ => None,
            })
            .collect();
        let expected = expect_signal.then_some((committed.conv_id, cert, local_depth, 4));
        assert_eq!(signals, expected.into_iter().collect::<Vec<_>>());
    }
}

#[test]
fn wrong_seal_tampered_outer_and_piece_signature_never_emit_content() {
    let (state, entry) = commit(b"checked", 100);
    let wrong = snapshot(8);
    assert_eq!(
        verify_open_entry(
            &wrong.sole_conversation().unwrap().knowledge,
            &entry.boxed,
            &[10],
            0..16,
            8
        )
        .err(),
        Some(ReceiveError::Seal)
    );
    let mut bad = entry.boxed.bytes().to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(VerifiedBox::verify(bad, entry.boxed.placement()).is_err());
    let knowledge = knowledge(&state);
    let key = airgraph_core::stream::stream_seal(&knowledge.secret, &[5; 16], 10).unwrap();
    let frame = BoxFrame::decode(entry.boxed.bytes()).unwrap();
    let plain = aead_open(&key, &[], &frame.wire_piece).unwrap();
    let mut piece = Piece::decode(plain.as_slice()).unwrap();
    piece.piece_sig[0] ^= 1;
    let wire_piece = aead_seal(&key, &[40; 24], &[], &encode_canonical(&piece.value())).unwrap();
    let seed = Secret::new([41; 32]);
    let mut changed = BoxFrame {
        outer_key: public_key(&seed),
        outer_sig: sign(&seed, &wire_piece),
        wire_piece,
        ..frame
    };
    changed.proof = mine_outer_postage(&changed).unwrap();
    let checked = VerifiedBox::verify(changed.encode(), entry.boxed.placement()).unwrap();
    assert_eq!(
        verify_open_entry(knowledge, &checked, &[10], 0..16, 8).err(),
        Some(ReceiveError::PieceSignature)
    );
}

#[test]
fn conflicting_authentic_entries_burn_instead_of_picking_a_branch() {
    let (state, first) = commit(b"first", 999);
    let (_, second) = commit(b"second", 1);
    let knowledge = knowledge(&state);
    let first = verify_open_entry(knowledge, &first.boxed, &[10], 0..16, 8).unwrap();
    let second = verify_open_entry(knowledge, &second.boxed, &[10], 0..16, 8).unwrap();
    assert_eq!(first.entries[0].position, second.entries[0].position);
    assert_ne!(first.entries[0].entry_id, second.entries[0].entry_id);
    let mut reader = Reader::default();
    let mut pieces = PieceHistory::default();
    observe_fixture_piece(&mut pieces, &first);
    assert!(!pieces.is_conflicted(first.signer, &first.piece));
    observe_fixture_piece(&mut pieces, &second);
    assert!(pieces.is_conflicted(second.signer, &second.piece));
    assert_eq!(reader.record_verified(&first.entries[0]), Installation::New);
    assert_eq!(
        reader.record_verified(&second.entries[0]),
        Installation::Fork
    );
    assert_eq!(reader.entry_forks(), 1);
}

fn observe_fixture_piece(history: &mut PieceHistory, piece: &OpenedPiece) {
    history
        .observe(
            piece.signer,
            piece.conv_id,
            piece.epoch,
            &piece.piece,
            piece.entries[0].entry_id,
            |_| false,
        )
        .unwrap();
}

#[test]
fn interrupted_reserved_snapshot_and_store_reopen_never_reuse_position() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut state = snapshot(7);
    let mut store =
        FileStore::open_exclusive(&path, OpenMode::Create(state_bytes(&state)), limits()).unwrap();
    let first = author_mut(&mut state)
        .reserve_position(b"abandoned".to_vec(), 10, TransactionId(1))
        .unwrap();
    state.transaction = TransactionId(1);
    store.replace_durable(state_bytes(&state)).unwrap(); // crash here BEFORE store reservation
    drop(store);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    let recovered = store.recover_current().unwrap();
    let mut restored = Snapshot::decode(VersionedBytes {
        version: SchemaVersion(recovered.state.schema()),
        bytes: BoundedBytes::new(
            recovered.state.as_slice().to_vec(),
            ByteLimit(4 * 1024 * 1024),
        )
        .unwrap(),
    })
    .unwrap();
    let second = author_mut(&mut restored)
        .reserve_position(b"new".to_vec(), 10, TransactionId(2))
        .unwrap();
    assert!(second > first);
    store.replace_durable(state_bytes(&restored)).unwrap();
    store.reserve_intent(DurableBytes::new(1, vec![1])).unwrap();
    drop(store); // crash AFTER reservation, before signing
    let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    assert!(store.recover_current().unwrap().outbox.is_empty());
}

fn config() -> NodeConfig {
    NodeConfig {
        rings: vec![RingConfig {
            key: context().ring,
            pointer: peer(1).pointer,
            seeds: Vec::new(),
        }],
        levers: ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
        distribution_centre: false,
        tenant_capacity: 1024 * 1024,
        deposit_capacity: 1024 * 1024,
        registration_capacity: 128,
        state_limit: ByteLimit(4 * 1024 * 1024),
        max_derive_ahead_epochs: 8,
        max_counter_trials: 16,
        prekey_policy: None,
    }
}

#[test]
fn pointer_adapter_and_wrong_durable_results_cannot_bypass_fences() {
    let mut node = Node::new(config()).unwrap();
    let clock = ClockSample {
        wall: wall(72000),
        monotonic: MonotonicTime(Duration::ZERO),
    };
    let mut entropy = FixedEntropy(1);
    let effects = node
        .step(
            Command::Start.encode(CommandId(1)).unwrap(),
            clock,
            &mut entropy,
        )
        .unwrap();
    let [Effect::Persist(persist)] = effects.as_slice() else {
        panic!("start must be durable before networking");
    };
    assert!(matches!(
        decode_persist(persist).unwrap(),
        PersistOperation::Erase { .. }
    ));
    assert!(
        node.step(
            Input::Durable(TransactionId(persist.transaction.0 + 1)),
            clock,
            &mut entropy
        )
        .unwrap()
        .is_empty()
    );
    let effects = node
        .step(Input::Durable(persist.transaction), clock, &mut entropy)
        .unwrap();
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::Send(_)))
    );
    let original = node.context_for(context().ring).unwrap();
    assert!(
        node.step(
            observed_pointer_input(original, peer(1).pointer).unwrap(),
            clock,
            &mut entropy,
        )
        .unwrap()
        .is_empty()
    );
    let changed = peer(3).pointer;
    let effects = node
        .step(
            observed_pointer_input(original, changed).unwrap(),
            clock,
            &mut entropy,
        )
        .unwrap();
    assert!(matches!(effects.as_slice(), [Effect::Persist(_)]));
    assert_ne!(node.context_for(context().ring).unwrap(), original);
    assert!(
        node.step(
            observed_pointer_input(original, peer(1).pointer).unwrap(),
            clock,
            &mut entropy
        )
        .unwrap()
        .is_empty()
    );
    assert!(validated_session_input(original, peer(2), Some([1; 16])).is_ok());
    assert!(observed_pointer_input(original, "[2001:db8::1]:1700".parse().unwrap()).is_err());
}

fn network_config(index: u8, seeds: Vec<std::net::SocketAddr>) -> NodeConfig {
    let mut config = config();
    config.rings[0].pointer = peer(index).pointer;
    config.rings[0].seeds = seeds;
    config.minimum_depth = 0;
    config.read_depth = 0;
    config.tenant_capacity = 16 * 1024 * 1024;
    config.deposit_capacity = 16 * 1024 * 1024;
    config.state_limit = ByteLimit(16 * 1024 * 1024);
    config
}

// The kernel's usual one-byte counter repeats fragment references after 256
// draws. This longer fixture must not create signed conflicts by construction.
#[derive(Default)]
struct RestartEntropy(u64);

impl Entropy for RestartEntropy {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        for chunk in destination.chunks_mut(32) {
            let serial = self.0.to_be_bytes();
            self.0 = self.0.checked_add(1).ok_or(EntropyError::Unavailable)?;
            let mut block = airgraph_crypto::digest::hash_raw(&serial);
            // Distinct fragment-reference draws cannot alias.
            block[8..16].copy_from_slice(&serial);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

#[test]
fn restart_fixture_entropy_does_not_wrap_fragment_references() {
    let mut entropy = RestartEntropy::default();
    let mut refs = BTreeSet::new();
    for _ in 0..512 {
        let mut reference = [0; 32];
        entropy.fill(&mut reference).unwrap();
        assert!(refs.insert(reference));
    }
}

#[test]
fn two_pairs_exchange_and_resume_with_verified_author_and_conversation() {
    use kernel::Kernel;
    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let a = fixture_identity(10);
    let b = fixture_identity(20);
    let c = fixture_identity(30);
    let (mut node_a, node_b) = established_pair(12, 2, &a, &b, now);
    let (mut second, node_c) = established_pair(32, 2, &a, &c, now);
    node_a.conversations.append(&mut second.conversations);
    let cert_a = cert_digest(&a.cert).unwrap();
    let cert_b = cert_digest(&b.cert).unwrap();
    let cert_c = cert_digest(&c.cert).unwrap();
    // A depth-zero read shelf forces all four streams to share one pull.
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(1, vec![]),
            network_config(2, vec![peer(1).pointer]),
            network_config(3, vec![peer(1).pointer]),
        ],
        vec![node_a, node_b, node_c],
        now,
    );
    kernel.set_entropy(RestartEntropy::default());
    for node in 0..3 {
        kernel.command(node, Command::Start);
        kernel.until(|kernel| ready(kernel, node));
    }
    for round in 0..2 {
        if round == 1 {
            let before = kernel.events.len();
            kernel.restart(0, network_config(1, vec![]));
            kernel.command(0, Command::Start);
            kernel.until(|kernel| {
                kernel.events[before..].iter().any(|(owner, event)| {
                    *owner == 0 && matches!(event, NodeEvent::LocalReady { .. })
                })
            });
        }
        for (from, to, id, cert, label) in [
            (0, 1, 12, cert_a, "A to B"),
            (1, 0, 12, cert_b, "B to A"),
            (0, 2, 32, cert_a, "A to C"),
            (2, 0, 32, cert_c, "C to A"),
        ] {
            let payload = format!("{label}, round {round}").into_bytes();
            let conv_id = [id; 32];
            let before = kernel.events.len();
            kernel.command(
                from,
                Command::PublishTo {
                    conv_id,
                    payload: payload.clone(),
                },
            );
            kernel.until(|kernel| kernel.events[before..].iter().any(|(owner, event)| {
                *owner == to && matches!(event, NodeEvent::Message { payload: received, .. } if received == &payload)
            }));
            kernel.drain();
            for (owner, event) in &kernel.events[before..] {
                if let NodeEvent::Message {
                    conv_id: actual,
                    author_cert,
                    position,
                    payload: received,
                    ..
                } = event
                    && received == &payload
                {
                    assert!(
                        *owner == from || *owner == to,
                        "unrelated node received {label}"
                    );
                    assert_eq!(
                        (*actual, *author_cert, position.counter),
                        (conv_id, cert, round)
                    );
                }
            }
        }
    }
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::ContentFlagged { .. }))
    );
}
#[test]
fn three_node_network_measures_boxes_and_stays_at_the_floor() {
    use airgraph_core::events::DepthObservation;
    use kernel::Kernel;

    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let a = fixture_identity(10);
    let b = fixture_identity(20);
    let c = fixture_identity(30);
    let (mut node_a, node_b) = established_pair(12, 2, &a, &b, now);
    let (mut second, node_c) = established_pair(32, 2, &a, &c, now);
    node_a.conversations.append(&mut second.conversations);
    let boxed =
        airgraph_core::census::make_heartbeat(0, 1, &mut RestartEntropy::default()).unwrap();
    let shelf = airgraph_core::tenant::Shelf::cut(0, [0; 32]).unwrap();
    node_a.held.push((shelf, boxed, now));
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(1, vec![]),
            network_config(2, vec![peer(1).pointer]),
            network_config(3, vec![peer(1).pointer]),
        ],
        vec![node_a, node_b, node_c],
        now,
    );
    kernel.set_entropy(RestartEntropy::default());
    for index in 0..3 {
        kernel.nodes[index].core.enable_depth_observations();
        kernel.command(index, Command::Start);
        kernel.until(|kernel| ready(kernel, index));
    }
    for epoch in 11..=12 {
        kernel.clock.wall = wall(epoch * 7200);
        for index in 0..3 {
            kernel.input(index, Input::ClockAdvanced);
        }
        kernel.drain_current();
        kernel.drain_index_bursts();
        for node in &mut kernel.nodes {
            let trace = node.core.take_depth_observations();
            assert!(
                matches!(
                    trace.as_slice(),
                    [DepthObservation::Round {
                        depth: 0,
                        measured: 1,
                        total: 1,
                        median: Some(1),
                    }]
                ),
                "{trace:?}"
            );
        }
    }
}

#[test]
fn peers_one_rung_apart_deliver_in_both_directions_in_current_and_previous_epochs() {
    use kernel::Kernel;

    for (from, to) in [(0, 1), (1, 0)] {
        let root = tempfile::tempdir().unwrap();
        let now = wall(72000);
        let (a, b) = established_pair(12, 2, &fixture_identity(10), &fixture_identity(20), now);
        let mut configs = vec![network_config(1, vec![]), network_config(2, vec![])];
        configs[1].read_depth = 1;
        configs[to].rings[0].seeds = vec![peer(from as u8 + 1).pointer];
        let mut kernel = Kernel::new(root.path(), configs, vec![a, b], now);
        kernel.set_entropy(RestartEntropy::default());
        kernel.command(from, Command::Start);
        kernel.until(|kernel| ready(kernel, from));
        kernel.command(
            from,
            Command::PublishTo {
                conv_id: [12; 32],
                payload: b"previous epoch".to_vec(),
            },
        );
        kernel.until(|kernel| {
            kernel.events.iter().any(|(owner, event)| *owner == from
            && matches!(event, NodeEvent::ContentPlaced { position, .. } if position.epoch == 10))
        });
        kernel.clock.wall = wall(79200);
        kernel.command(to, Command::Start);
        kernel.until(|kernel| {
            kernel.events.iter().any(|(owner, event)| {
                *owner == to
                    && matches!(event, NodeEvent::Message { payload, position, .. }
                if payload == b"previous epoch" && position.epoch == 10)
            })
        });
        kernel.command(
            from,
            Command::PublishTo {
                conv_id: [12; 32],
                payload: b"current epoch".to_vec(),
            },
        );
        kernel.until(|kernel| {
            kernel.events.iter().any(|(owner, event)| {
                *owner == to
                    && matches!(event, NodeEvent::Message { payload, position, .. }
                if payload == b"current epoch" && position.epoch == 11)
            })
        });
    }
}

#[test]
fn full_tenant_reads_verified_content_without_merging_it() {
    use kernel::Kernel;
    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let (writer, reader) =
        established_pair(12, 2, &fixture_identity(10), &fixture_identity(20), now);
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(1, vec![]),
            network_config(2, vec![peer(1).pointer]),
        ],
        vec![writer, reader],
        now,
    );
    for node in 0..2 {
        kernel.command(node, Command::Start);
        kernel.until(|kernel| ready(kernel, node));
    }
    kernel.nodes[1].core.set_store_room(0, 1);
    let payload = b"read without making a new holding".to_vec();
    kernel.command(
        0,
        Command::PublishTo {
            conv_id: [12; 32],
            payload: payload.clone(),
        },
    );
    kernel.until(|kernel| kernel.events.iter().any(|(owner, event)| {
        *owner == 1 && matches!(event, NodeEvent::Message { payload: observed, .. } if observed == &payload)
    }));
    assert!(kernel.recovered(1).held.is_empty());
}

#[test]
fn mixed_retention_page_delivers_both_payloads() {
    use airgraph_core::tenant::Shelf;
    use kernel::{Kernel, Trace};
    let root = tempfile::tempdir().unwrap();
    let now = wall(72000);
    let writer = snapshot(7);
    let reader = listener(&writer);
    let payloads = [b"first on the page".as_slice(), b"second on the page"];
    let boxes = [0, 1].map(|counter| {
        let tag = 80 + counter as u8;
        let mut case = inner_case(counter, 1);
        case.payload = payloads[counter as usize];
        authenticated_batch_variant(&writer, &[case], tag, [tag; 32])
    });
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let holder = Snapshot {
        held: boxes
            .iter()
            .map(|boxed| (shelf, boxed.clone(), now))
            .collect(),
        ..Snapshot::default()
    };
    let config = NodeConfig {
        tenant_capacity: boxes[0].bytes().len(),
        ..network_config(2, vec![peer(1).pointer])
    };
    let mut kernel = Kernel::new(
        root.path(),
        vec![network_config(1, vec![]), config],
        vec![holder, reader],
        now,
    );
    kernel.command(0, Command::Start);
    kernel.until(|kernel| ready(kernel, 0));
    let start = kernel.trace.len();
    kernel.command(1, Command::Start);
    let marker = kernel.until_process_marker(1, start);
    assert!(kernel.trace[start..marker].iter().any(|trace| {
        matches!(
            trace,
            Trace::Data {
                from: 0,
                to: 1,
                count: 2
            }
        )
    }));
    let snapshot = kernel.recovered(1);
    assert_eq!(snapshot.held.len(), 1);
    assert_eq!(installed_entry_ids(&snapshot).len(), payloads.len());
    kernel.drain();
    for payload in payloads {
        assert!(kernel.events.iter().any(|(owner, event)| {
            *owner == 1 && matches!(event, NodeEvent::Message { payload: observed, .. } if observed == payload)
        }));
    }
}

fn listener(writer: &Snapshot) -> Snapshot {
    let knowledge = knowledge(writer);
    Snapshot::with_conversation(
        verify_import_bundle(
            knowledge.encoded().unwrap(),
            knowledge.bundle_fingerprint().unwrap(),
            None,
        )
        .unwrap(),
        None,
    )
}
fn ready(kernel: &kernel::Kernel, node: usize) -> bool {
    kernel
        .events
        .iter()
        .any(|(owner, event)| *owner == node && matches!(event, NodeEvent::LocalReady { .. }))
}

#[test]
fn c19_restored_writer_waits_for_verified_own_history() {
    c19_restored_writer_with_history(false);
}

#[test]
fn c19_keyed_retry_after_reconciled_head_and_abandoned_reservation() {
    c19_restored_writer_with_history(true);
}

#[test]
fn c19_own_stream_does_not_wait_for_unrelated_pull() {
    c19_own_stream_barriers(true, false);
}

#[test]
fn c19_own_stream_does_not_wait_for_unrelated_process_marker() {
    c19_own_stream_barriers(false, false);
}

#[test]
fn c19_own_stream_ignores_higher_foreign_writer_row_on_shared_shelf() {
    c19_own_stream_barriers(false, true);
}

fn c19_own_stream_barriers(distinct: bool, shared_row: bool) {
    use airgraph_core::events::PolicyObservation;
    use airgraph_core::stream::stream_shelf;
    use airgraph_core::tenant::Shelf;
    use airgraph_wire::schema::{Response, Verb};
    use kernel::{Kernel, Trace};

    let now = wall(72000);
    let (mut restored, shared_foreign) = if shared_row {
        let (a, b) = established_pair(6, 2, &fixture_identity(10), &fixture_identity(20), now);
        (a, Some(b))
    } else {
        (snapshot(7), None)
    };
    let signed = if shared_row {
        established_pair(6, 2, &fixture_identity(10), &fixture_identity(20), now).0
    } else {
        snapshot(7)
    };
    let (_, previous) = commit_snapshot(signed, b"own rollback history", now.0.as_secs());
    let depth = if distinct { 4 } else { 0 };
    let shelf_for = |boxed: &VerifiedBox| Shelf::cut(depth, boxed.placement().key()).unwrap();
    let own_shelf = shelf_for(&previous.boxed);
    let mut other = shared_foreign.unwrap_or_else(|| {
        (8..=u8::MAX)
            .map(|seed| snapshot_for(seed, [8; 32]))
            .find(|state| {
                let other_shelf =
                    stream_shelf(&knowledge(state).secret, &[5; 16], 10, depth).unwrap();
                !distinct
                    || !(9..=10).any(|epoch| {
                        stream_shelf(&knowledge(&restored).secret, &[5; 16], epoch, depth).unwrap()
                            == other_shelf
                    })
            })
            .unwrap()
    });
    let foreign = authenticated_batch(&other, &[inner_case(96, 2)]);
    let foreign_shelf = shelf_for(&foreign);
    if distinct {
        author_mut(&mut other).identity.local = Arc::clone(&author(&restored).identity.local);
        restored.conversations.extend(other.conversations);
    } else {
        if !shared_row {
            restored
                .conversations
                .extend(listener(&other).conversations);
        }
        // Reopen a genuine unfinished batch. Hold its already armed PROCESS
        // deadline, not wall time or any of the author's ordinary pull inputs.
        restored.held.push((foreign_shelf, foreign.clone(), now));
        restored.batch.number = 1;
        restored.batch.remaining = Some([foreign.id()].into());
    }
    let holder = Snapshot {
        held: vec![
            (own_shelf, previous.boxed.clone(), now),
            (foreign_shelf, foreign.clone(), now),
        ],
        ..Snapshot::default()
    };
    let mut writer = network_config(2, vec![peer(129).pointer]);
    writer.read_depth = depth;
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(193, vec![peer(129).pointer]),
            writer,
            network_config(129, vec![]),
        ],
        vec![holder, restored, Snapshot::default()],
        now,
    );
    for node in [2, 0] {
        kernel.command(node, Command::Start);
        kernel.until(|kernel| ready(kernel, node));
    }
    for (shelf, boxed) in [(own_shelf, &previous.boxed), (foreign_shelf, &foreign)] {
        kernel.request(
            0,
            2,
            Verb::Register {
                shelf: shelf.placement(),
                epoch: 0,
                write_depth: boxed.placement().depth(),
            },
        );
        kernel.drain();
        assert!(matches!(
            kernel.replies.pop(),
            Some((2, _, Response::Accepted))
        ));
    }
    kernel.nodes[1].core.enable_observations();
    if distinct {
        kernel.hold_reader_lookup(1, foreign_shelf.key());
    }
    kernel.command(1, Command::Start);
    kernel.drain();
    let held_process = (!distinct).then(|| kernel.hold_due_calendar(1));
    kernel.until(|kernel| ready(kernel, 1));
    let has = |response: &Response, target: &VerifiedBox| matches!(response, Response::Data(Verb::Data { boxes, .. }) if boxes.iter().any(|bytes| bytes == target.bytes()));
    let held_own = kernel.take_paced_reply(1, |_, _, response| has(&response, &previous.boxed));
    if distinct {
        let (pre_ready, post_ready) = kernel.lookup_cut();
        assert!(pre_ready > 0, "registration lookup passed before Ready");
        assert!(post_ready > 0, "foreign reader lookup is still held");
    }
    let author_state = |kernel: &Kernel| {
        kernel.recovered(1).conversations[&previous.conv_id]
            .author
            .as_ref()
            .map(|author| (author.high_water(), author.parents().to_vec()))
            .unwrap()
    };
    let finished = |kernel: &Kernel, target| {
        kernel.trace.iter().any(|trace| matches!(trace,
        Trace::Policy { node: 1, observation: PolicyObservation::PullFinished { shelf, .. }} if *shelf == target))
    };
    let cut = kernel.trace.len();
    if distinct {
        kernel.input(1, keyed([8; 32], 5, b"unrelated blocked writer", 70));
    }
    kernel.input(1, keyed(previous.conv_id, 77, b"exact first write", 71));
    kernel.input(1, keyed(previous.conv_id, 78, b"second queued write", 72));
    kernel.drain();
    assert_eq!(author_state(&kernel).0, None);
    assert!(!finished(&kernel, own_shelf));
    if shared_row {
        kernel.nodes[1].core.set_store_room(0, 1);
    }
    kernel.input(1, Input::Network(held_own));
    if shared_row {
        kernel.drain(); // read-only DATA is tagged before the C19 task runs
        assert!(
            !kernel
                .recovered(1)
                .held
                .iter()
                .any(|(_, boxed, _)| boxed.id() == previous.boxed.id())
        );
        kernel.nodes[1].core.set_store_room(u64::MAX, 1);
    }
    kernel.drain_current_until(|kernel| {
        author_state(kernel).0.is_some() || kernel.first_process_marker(1, cut).is_some()
    });
    assert!(finished(&kernel, own_shelf));
    assert_eq!(
        author_state(&kernel),
        (Some(previous.position), vec![previous.entry_id]),
        "own author head must be durable before reserve while unrelated work is pending"
    );
    assert!(
        kernel.first_process_marker(1, cut).is_none(),
        "unrelated PROCESS marker preceded own reconciliation"
    );
    assert_eq!(
        kernel.recovered(1).conversations[&previous.conv_id].publication_result(77),
        None
    );
    let receipt = kernel.recovered(1).transaction;
    assert!(kernel.receipt_queued(1, receipt));
    kernel.input_next(1, Input::Durable(TransactionId(receipt.0 + 1)));
    assert!(kernel.step_queued());
    assert_eq!(author_state(&kernel).0, Some(previous.position));

    kernel.drain_current_until(|kernel| {
        kernel.publication_outcomes.len() >= 2 || kernel.first_process_marker(1, cut).is_some()
    });
    let [
        (
            1,
            CommandId(71),
            NodeEvent::PublishCommitted {
                position, entry_id, ..
            },
        ),
        (
            1,
            CommandId(72),
            NodeEvent::PublishCommitted {
                position: second, ..
            },
        ),
    ] = kernel.publication_outcomes.as_slice()
    else {
        panic!("own exact commit still waits for unrelated work")
    };
    assert_eq!(position.counter, previous.position.counter + 1);
    assert_eq!(second.counter, position.counter + 1, "same writer FIFO");
    let reserve = kernel.trace[cut..]
        .iter()
        .position(|record| {
            matches!(
                record,
                Trace::Durable {
                    node: 1,
                    operation: "reserve"
                }
            )
        })
        .unwrap();
    assert!(kernel.trace[cut..cut + reserve].iter().any(|record| matches!(record, Trace::Receipt { node: 1, transaction } if *transaction == receipt)));
    assert_eq!(
        kernel.recovered(1).conversations[&previous.conv_id]
            .publication_result(77)
            .unwrap()
            .entry_id,
        *entry_id
    );
    assert!(kernel.first_process_marker(1, cut).is_none());
    if distinct {
        assert!(!finished(&kernel, foreign_shelf));
        kernel.release_lookup();
    }
    if let Some(deadline) = held_process {
        assert!(
            !kernel
                .events
                .iter()
                .any(|(node, event)| *node == 1 && matches!(event, NodeEvent::Message { .. }))
        );
        kernel.release_deadline(1, deadline);
    }
    kernel.until_process_marker(1, cut);
    kernel.drain_current();
    if distinct {
        kernel.until(|kernel| kernel.publication_outcomes.len() >= 3);
        assert!(matches!(
            kernel.publication_outcomes.last(),
            Some((1, CommandId(70), NodeEvent::PublishCommitted { .. }))
        ));
    }
    kernel.drain_current();
    for expected in [
        b"own rollback history".as_slice(),
        b"authenticated".as_slice(),
    ] {
        assert_eq!(
            kernel
                .events
                .iter()
                .filter(|(node, event)| *node == 1
                    && matches!(event,
            NodeEvent::Message { payload, .. } if payload == expected))
                .count(),
            1
        );
    }
}

#[test]
fn c19_own_stream_burns_a_proved_fork_before_reserve_without_consuming_process() {
    use airgraph_core::tenant::Shelf;
    use airgraph_wire::schema::{Response, Verb};
    use kernel::{Kernel, Trace};

    let now = wall(72000);
    let (_, prior) = commit(b"first authenticated branch", now.0.as_secs());
    let mut restored = snapshot(7);
    let different = authenticated_batch(&restored, &[inner_case(0, 1)]);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    restored.held.push((shelf, prior.boxed.clone(), now));
    restored.batch.number = 1;
    restored.batch.remaining = Some([prior.boxed.id()].into());
    let holder = Snapshot {
        held: vec![(shelf, different.clone(), now)],
        ..Snapshot::default()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(193, vec![peer(129).pointer]),
            network_config(2, vec![peer(129).pointer]),
            network_config(129, vec![]),
        ],
        vec![holder, restored, Snapshot::default()],
        now,
    );
    for node in [2, 0] {
        kernel.command(node, Command::Start);
        kernel.until(|kernel| ready(kernel, node));
    }
    kernel.request(
        0,
        2,
        Verb::Register {
            shelf: shelf.placement(),
            epoch: 0,
            write_depth: different.placement().depth(),
        },
    );
    kernel.drain();
    assert!(matches!(
        kernel.replies.pop(),
        Some((2, _, Response::Accepted))
    ));
    kernel.command(1, Command::Start);
    kernel.drain();
    let process = kernel.hold_due_calendar(1);
    kernel.until(|kernel| ready(kernel, 1));
    let reply = kernel.take_reply(1, |_, response| {
        matches!(response, Response::Data(Verb::Data { boxes, .. }) if boxes.iter().any(|bytes| bytes == different.bytes()))
    });
    kernel.input(1, keyed(prior.conv_id, 99, b"must not be signed", 91));
    kernel.drain();
    assert!(kernel.publication_outcomes.is_empty());
    kernel.input(1, Input::Network(reply));
    kernel.drain_current_until(|kernel| !kernel.publication_outcomes.is_empty());
    assert!(matches!(
        kernel.publication_outcomes.as_slice(),
        [(1, CommandId(91), NodeEvent::PublishRejected { .. })]
    ));
    let durable = kernel.recovered(1);
    let conversation = durable.sole_conversation().unwrap();
    let cert = cert_digest(&author(&durable).identity.local.cert).unwrap();
    assert!(durable.certificate_burns.is_burned(&cert));
    assert_eq!(conversation.reader.entry_forks(), 1);
    assert_eq!(conversation.publication_result(99), None);
    assert_eq!(author(&durable).high_water(), None);
    assert!(durable.batch.completed.is_empty());
    assert!(!kernel.trace.iter().any(|trace| matches!(
        trace,
        Trace::Durable {
            node: 1,
            operation: "reserve"
        }
    )));
    kernel.release_deadline(1, process);
    kernel.until_process_marker(1, 0);
    kernel.drain_current();
    assert!(
        !kernel
            .events
            .iter()
            .any(|(node, event)| *node == 1 && matches!(event, NodeEvent::Message { .. }))
    );
}

fn keyed(conv_id: [u8; 32], key: u64, payload: &[u8], command: u64) -> Input {
    Command::PublishKeyed {
        conv_id,
        key,
        payload: payload.to_vec(),
    }
    .encode(CommandId(command))
    .unwrap()
}

fn c19_held_history() -> (
    tempfile::TempDir,
    kernel::Kernel,
    NodeConfig,
    NetworkEnvelope,
    airgraph_core::author::CommittedEntry,
) {
    let (_, previous) = commit(b"written after the backup", 72000);
    c19_held_history_for(previous)
}

fn c19_held_history_for(
    previous: airgraph_core::author::CommittedEntry,
) -> (
    tempfile::TempDir,
    kernel::Kernel,
    NodeConfig,
    NetworkEnvelope,
    airgraph_core::author::CommittedEntry,
) {
    use airgraph_wire::schema::{Response, Verb};
    use kernel::Kernel;

    let now = wall(72000);
    let shelf = airgraph_core::tenant::Shelf::cut(0, [0; 32]).unwrap();
    let mut holder = Snapshot::default();
    holder.held.push((shelf, previous.boxed.clone(), now));
    let root = tempfile::tempdir().unwrap();
    let writer_config = || network_config(2, vec![peer(129).pointer]);
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(193, vec![peer(129).pointer]),
            writer_config(),
            network_config(129, vec![]),
        ],
        vec![holder, snapshot(7), Snapshot::default()],
        now,
    );
    for node in [2, 0] {
        kernel.command(node, Command::Start);
        kernel.until(|kernel| ready(kernel, node));
    }
    kernel.request(
        0,
        2,
        Verb::Register {
            shelf: shelf.placement(),
            epoch: 0,
            write_depth: previous.boxed.placement().depth(),
        },
    );
    kernel.drain();
    assert!(matches!(
        kernel.replies.pop(),
        Some((2, _, Response::Accepted))
    ));
    kernel.command(1, Command::Start);
    kernel.until(|kernel| ready(kernel, 1));
    let reply = kernel.take_reply(1, |_, response| {
        matches!(response, Response::Data(Verb::Data { boxes, .. }) if boxes.iter().any(|bytes| bytes == previous.boxed.bytes()))
    });
    kernel.drain(); // even FinalDelivered is not a semantic answer
    (root, kernel, writer_config(), reply, previous)
}

fn c19_restored_writer_with_history(cut_before_exact_commit: bool) {
    use kernel::Trace;
    let (_root, mut kernel, writer_config, reply, previous) = c19_held_history();
    let begin = kernel.trace.len();
    let payload = b"new from restored writer";
    if cut_before_exact_commit {
        kernel.input(1, keyed(previous.conv_id, 9, payload, 31));
    } else {
        kernel.command(
            1,
            Command::PublishTo {
                conv_id: previous.conv_id,
                payload: payload.to_vec(),
            },
        );
    }
    kernel.drain();
    assert_eq!(
        author(&kernel.recovered(1)).high_water(),
        None,
        "held ordinary DATA must block the first durable reservation"
    );
    kernel.input(1, Input::Network(reply));
    let wrote = |items: &[Trace], expected| {
        items.iter().any(|record| {
        matches!(record, Trace::Durable { node: 1, operation } if *operation == expected)
    })
    };
    kernel.until(|kernel| author(&kernel.recovered(1)).parents() == [previous.entry_id]);
    let checkpoint = kernel.trace.len();
    let reconciliation_input = kernel.recovered(1).transaction;
    assert!(kernel.receipt_queued(1, reconciliation_input));
    assert!(!wrote(&kernel.trace[begin..], "reserve"));
    kernel.until(|kernel| {
        wrote(&kernel.trace[begin..], "reserve") || !kernel.publication_outcomes.is_empty()
    });
    assert!(
        wrote(&kernel.trace[begin..], "reserve"),
        "a reconciled head is not proof of this key's exact commit"
    );
    let reserve = kernel.trace[begin..]
        .iter()
        .position(|record| {
            matches!(
                record,
                Trace::Durable {
                    node: 1,
                    operation: "reserve"
                }
            )
        })
        .unwrap();
    assert!(checkpoint < begin + reserve);
    assert!(kernel.trace[checkpoint..begin + reserve].iter().any(|item| {
        matches!(item, Trace::Receipt { node: 1, transaction } if *transaction == reconciliation_input)
    }));
    let reserved = kernel.recovered(1);
    assert_eq!(author(&reserved).parents(), &[previous.entry_id]);
    assert_eq!(
        author(&reserved).high_water().unwrap().counter,
        previous.position.counter + 1
    );
    assert!(reserved.outbox.is_empty());
    if cut_before_exact_commit {
        assert_eq!(
            reserved.sole_conversation().unwrap().publication_result(9),
            None
        );
        assert!(kernel.publication_outcomes.is_empty());
        kernel.restart(1, writer_config);
        kernel.input(1, keyed(previous.conv_id, 9, payload, 32));
    }
    kernel.until(|kernel| {
        wrote(&kernel.trace[begin..], "commit") || !kernel.publication_outcomes.is_empty()
    });
    assert!(
        wrote(&kernel.trace[begin..], "commit"),
        "a reconciled head is not proof of this key's exact commit"
    );
    let state = kernel.recovered(1);
    let [next] = state.outbox.as_slice() else {
        panic!("one exact commit before its receipt")
    };
    assert_eq!(
        next.position,
        Position {
            epoch: previous.position.epoch,
            counter: previous.position.counter + 1 + u64::from(cut_before_exact_commit)
        }
    );
    let opened = verify_open_entry(
        knowledge(&state),
        &next.boxed,
        &[next.position.epoch],
        next.position.counter..next.position.counter + 1,
        8,
    )
    .unwrap();
    assert_eq!(opened.entries[0].parents, vec![previous.entry_id]);
    assert_eq!(opened.entries[0].content().unwrap(), payload);
    if cut_before_exact_commit {
        assert!(
            kernel.publication_outcomes.is_empty(),
            "no success before receipt"
        );
        kernel.drain();
        assert_eq!(
            kernel.publication_outcomes,
            vec![(
                1,
                CommandId(32),
                NodeEvent::PublishCommitted {
                    conv_id: previous.conv_id,
                    key: 9,
                    entry_id: next.entry_id,
                    position: next.position,
                }
            )]
        );
    }
}

#[test]
fn c19_first_write_proceeds_after_ordinary_give_up() {
    use kernel::Trace;
    let (_root, mut kernel, _, reply, previous) = c19_held_history();
    let before = kernel.trace.len();
    kernel.input(1, keyed(previous.conv_id, 9, b"no usable history", 51));
    kernel.drain();
    assert!(kernel.publication_outcomes.is_empty());
    assert_eq!(author(&kernel.recovered(1)).high_water(), None);
    kernel.input(
        1,
        Input::NetworkCompletion(NetworkCompletion {
            metadata: NetworkMetadata {
                origin: reply.metadata.recipient,
                recipient: reply.metadata.origin,
                ..reply.metadata
            },
            outcome: NetworkOutcome::GaveUp,
        }),
    );
    kernel.until(|kernel| !kernel.publication_outcomes.is_empty());
    assert!(kernel.trace[before..].iter().any(|record| matches!(
        record,
        Trace::Durable {
            node: 1,
            operation: "commit"
        }
    )));
    let [(1, CommandId(51), NodeEvent::PublishCommitted { position, .. })] =
        kernel.publication_outcomes.as_slice()
    else {
        panic!("missing correlated commit after normal give-up")
    };
    assert_eq!(*position, previous.position);
}

#[test]
fn c19_online_first_write_with_no_configured_pull_commits_locally() {
    let root = tempfile::tempdir().unwrap();
    let config = NodeConfig {
        rings: Vec::new(),
        ..config()
    };
    let mut kernel = kernel::Kernel::new(root.path(), vec![config], vec![snapshot(7)], wall(72000));
    kernel.command(0, Command::Start);
    kernel.drain();
    kernel.input(0, keyed([6; 32], 9, b"no configured pull", 51));
    kernel.drain();
    let [
        (
            0,
            CommandId(51),
            NodeEvent::PublishCommitted {
                position, entry_id, ..
            },
        ),
    ] = kernel.publication_outcomes.as_slice()
    else {
        panic!("missing exact local commit without a possible pull")
    };
    let state = kernel.recovered(0);
    let result = state
        .sole_conversation()
        .unwrap()
        .publication_result(9)
        .unwrap();
    assert_eq!((result.position, result.entry_id), (*position, *entry_id));
    assert_eq!(position.counter, 0);
}

#[test]
fn c19_deferred_signing_error_is_correlated_and_does_not_consume_key() {
    let (_root, mut kernel, _, reply, previous) = c19_held_history();
    let oversized = vec![
        0;
        airgraph_wire::schema::derive_box_geometry()
            .unwrap()
            .wire_piece_bytes
    ];
    kernel.input(1, keyed(previous.conv_id, 9, &oversized, 61));
    kernel.input(1, keyed(previous.conv_id, 9, b"follow-up", 62));
    kernel.drain();
    assert!(kernel.publication_outcomes.is_empty());
    kernel.input(1, Input::Network(reply));
    kernel.until(|kernel| kernel.publication_outcomes.len() == 2);
    let [
        (
            1,
            CommandId(61),
            NodeEvent::PublishRejected {
                rejection:
                    CommandRejection::CommitPublication(airgraph_core::author::AuthorError::Size),
                ..
            },
        ),
        (
            1,
            CommandId(62),
            NodeEvent::PublishCommitted {
                key: 9, position, ..
            },
        ),
    ] = kernel.publication_outcomes.as_slice()
    else {
        panic!("{:?}", kernel.publication_outcomes)
    };
    assert_eq!(position.counter, previous.position.counter + 2);
}

#[test]
fn c19_schema_eleven_is_rejected_without_rewriting() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("legacy");
    let legacy = b"schema 11 checkpoint bytes";
    let store = FileStore::open_exclusive(
        &path,
        OpenMode::Create(DurableBytes::new(11, legacy.to_vec())),
        limits(),
    )
    .unwrap();
    let before = store.recover_current().unwrap().state;
    let mut node = Node::new(config()).unwrap();
    let error = node
        .step(
            Input::Restore(VersionedBytes {
                version: SchemaVersion(before.schema()),
                bytes: BoundedBytes::new(before.as_slice().to_vec(), ByteLimit(1024)).unwrap(),
            }),
            ClockSample {
                wall: wall(72000),
                monotonic: MonotonicTime(Duration::ZERO),
            },
            &mut FixedEntropy(10),
        )
        .unwrap_err();
    assert_eq!(error, StepError::UnsupportedStoreSchema);
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    let after = store.recover_current().unwrap().state;
    assert_eq!(after.schema(), 11);
    assert_eq!(after.as_slice(), legacy);
}

#[test]
fn c19_keyed_result_survives_exact_commit_cut_and_outbox_retirement() {
    use kernel::{Kernel, Trace};

    let now = wall(72000);
    let a = fixture_identity(10);
    let (mut state, _) = established_pair(12, 2, &a, &fixture_identity(20), now);
    let (mut second, _) = established_pair(32, 2, &a, &fixture_identity(30), now);
    state.conversations.append(&mut second.conversations);
    let root = tempfile::tempdir().unwrap();
    let config = || network_config(1, vec![]);
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], now);
    let ab = [12; 32];
    let ac = [32; 32];
    let key = u64::MAX;
    kernel.input(0, keyed(ab, key, b"original", 41));
    kernel.until(|kernel| {
        kernel.trace.iter().any(|item| {
            matches!(
                item,
                Trace::Durable {
                    node: 0,
                    operation: "commit"
                }
            )
        })
    });
    assert!(kernel.publication_outcomes.is_empty());
    let first = kernel.recovered(0).outbox.pop().unwrap();
    let original = NodeEvent::PublishCommitted {
        conv_id: ab,
        key,
        entry_id: first.entry_id,
        position: first.position,
    };
    kernel.restart(0, config());
    kernel.nodes[0].core.set_store_room(0, 1);
    let before = kernel.recovered(0).transaction;
    kernel.input(0, keyed(ab, key, b"different bytes, same key", 42));
    kernel.input(0, keyed(ac, key, b"same key, different stream", 43));
    kernel.drain();
    assert_eq!(
        kernel.publication_outcomes,
        vec![
            (0, CommandId(42), original.clone()),
            (0, CommandId(43), NodeEvent::PublishFull { conv_id: ac })
        ]
    );
    assert_eq!(kernel.recovered(0).transaction, before);
    kernel.nodes[0].core.set_store_room(u64::MAX, 1);
    kernel.input(0, keyed(ac, key, b"same key, different stream", 44));
    kernel.input(0, keyed(ab, 0, b"different key, same stream", 45));
    kernel.drain();
    let state = kernel.recovered(0);
    assert_eq!(state.outbox.len(), 3);
    let b2 = state.conversations[&ab].publication_result(0).unwrap();
    let c1 = state.conversations[&ac].publication_result(key).unwrap();
    assert_eq!(b2.position.counter, first.position.counter + 1);
    assert_eq!(c1.position, first.position);
    assert_ne!(c1.entry_id, first.entry_id);

    kernel.command(0, Command::Start);
    kernel.until(|kernel| kernel.recovered(0).outbox.is_empty());
    kernel.drain();
    kernel.restart(0, config());
    let before = kernel.recovered(0).transaction;
    kernel.input(0, keyed(ab, key, b"retired", 46));
    kernel.drain();
    assert_eq!(
        kernel.publication_outcomes.last(),
        Some(&(0, CommandId(46), original))
    );
    assert_eq!(kernel.recovered(0).transaction, before);
    assert!(kernel.recovered(0).outbox.is_empty());
}

#[test]
fn expired_keyed_publications_retire_at_the_family_floor_and_stay_retired_on_reopen() {
    use kernel::Kernel;

    let now = wall(72000);
    let conv = [12; 32];
    let (state, _) = established_pair(12, 2, &fixture_identity(10), &fixture_identity(20), now);
    let root = tempfile::tempdir().unwrap();
    let config = || network_config(1, vec![]);
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], now);
    kernel.input(0, keyed(conv, 1, b"old message", 1));
    kernel.drain();
    let old = kernel.recovered(0).conversations[&conv]
        .publication_result(1)
        .unwrap();
    assert_eq!(old.position.epoch, 10);

    kernel.clock.wall = wall(79200);
    kernel.input(0, Input::ClockAdvanced);
    kernel.drain();
    kernel.input(0, keyed(conv, 2, b"boundary message", 2));
    kernel.drain();
    let recent = kernel.recovered(0).conversations[&conv]
        .publication_result(2)
        .unwrap();
    assert_eq!(recent.position.epoch, 11);

    kernel.clock.wall = wall(79200 + airgraph_core::clock::TENANT_TTL.as_secs() - 1);
    kernel.input(0, Input::ClockAdvanced);
    kernel.drain();
    assert_eq!(
        kernel.recovered(0).conversations[&conv].publication_result(1),
        Some(old)
    );

    kernel.clock.wall = wall(79200 + airgraph_core::clock::TENANT_TTL.as_secs());
    kernel.input(0, Input::ClockAdvanced);
    kernel.drain();
    for reopen in [false, true] {
        if reopen {
            kernel.restart(0, config());
            kernel.drain();
        }
        let saved = kernel.recovered(0);
        assert_eq!(saved.conversations[&conv].publication_result(1), None);
        assert_eq!(
            saved.conversations[&conv].publication_result(2),
            Some(recent)
        );
    }
}

#[test]
fn late_durable_author_entry_uses_open_covering_pull() {
    late_durable_write(false);
}

#[test]
fn late_durable_census_uses_open_covering_pull() {
    late_durable_write(true);
}

fn late_durable_write(census: bool) {
    use airgraph_core::events::PolicyObservation::*;
    use airgraph_core::pull::AskKind;
    use airgraph_core::tenant::Shelf;
    use airgraph_wire::recognition::{
        Recognition, fingerprint_from_digest, set_fingerprint_preimage,
    };
    use airgraph_wire::schema::{Response, Verb};
    use kernel::{Kernel, Trace};

    const WRITER: usize = 0;
    const INDEXER: usize = 1;
    const HOLDER: usize = 2;
    let root = tempfile::tempdir().unwrap();
    // A single read shelf covers both the stream and the census subtree.
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let mut writer = network_config(1, vec![peer(129).pointer]);
    writer.levers.ask_while_discovering = false;
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            writer,
            network_config(129, vec![]),
            network_config(193, vec![]),
        ],
        vec![snapshot(7), Snapshot::default(), Snapshot::default()],
        wall(72000),
    );
    kernel.nodes[WRITER].core.enable_observations();
    let mut cadence = None;
    for node in [INDEXER, HOLDER, WRITER] {
        kernel.command(node, Command::Start);
        kernel.drain();
        if node == WRITER {
            cadence = kernel
                .deadlines(node)
                .find(|d| d.token.scope == DeadlineScope::Node);
        }
        let join = kernel
            .deadlines(node)
            .find(|d| matches!(d.token.scope, DeadlineScope::Ring(_)))
            .unwrap();
        kernel.fire(node, join);
        kernel.drain();
        assert!(ready(&kernel, node));
    }
    let cadence = cadence.unwrap();
    let heartbeat = kernel
        .deadlines(WRITER)
        .find(|d| d.token.scope == DeadlineScope::Node && d.token != cadence.token)
        .unwrap();
    kernel.request(
        HOLDER,
        WRITER,
        Verb::Register {
            shelf: shelf.placement(),
            epoch: 0,
            write_depth: 2,
        },
    );
    kernel.drain();
    assert!(matches!(
        kernel.replies.pop(),
        Some((WRITER, _, Response::Accepted))
    ));

    let cut = kernel.trace.len();
    kernel.fire(WRITER, cadence);
    let indexer = kernel.nodes[INDEXER].core.peer_for(context().ring).unwrap();
    let listing = kernel.take_paced_reply(WRITER, |kernel, envelope, response| {
        envelope.metadata.origin == indexer
            && matches!(response, Response::Listing { .. })
            && kernel.trace[cut..].iter().any(|record| matches!(record,
                Trace::Policy { node: WRITER, observation: AskIssued { ask, token, .. } }
                    if *token == envelope.metadata.request && ask.shelf == shelf && matches!(ask.kind, AskKind::Index { .. })
            ))
    });
    let listing_token = listing.metadata.request;
    kernel.drain_index_bursts();
    let pull = kernel.trace[cut..]
        .iter()
        .find_map(|record| match record {
            Trace::Policy {
                node: WRITER,
                observation: AskIssued { pull, ask, token },
            } if *token == listing_token
                && ask.shelf == shelf
                && matches!(ask.kind, AskKind::Index { .. }) =>
            {
                Some(*pull)
            }
            _ => None,
        })
        .expect("withheld INDEX must own the covering pull");
    let data_token = kernel.trace[cut..]
        .iter()
        .find_map(|record| match record {
            Trace::Policy {
                node: WRITER,
                observation:
                    AskIssued {
                        pull: owner,
                        ask,
                        token,
                    },
            } if *owner == pull && matches!(ask.kind, AskKind::Get { .. }) => Some(*token),
            _ => None,
        })
        .expect("covering pull must ask its holder while INDEX is outstanding");
    assert!(kernel.trace[cut..].iter().any(|record| matches!(record,
        Trace::Policy { node: WRITER, observation: DataVerified { token, shelf: accepted, boxes, .. } }
            if *token == data_token && *accepted == shelf && boxes.is_empty()
    )));
    let finished = |trace: &[Trace]| {
        trace.iter().any(|record| matches!(record,
        Trace::Policy { node: WRITER, observation: PullFinished { pull: owner, .. } } if *owner == pull
    ))
    };
    assert!(!finished(&kernel.trace[cut..]));

    if census {
        kernel.fire(WRITER, heartbeat);
    } else {
        kernel.command(
            WRITER,
            Command::PublishTo {
                conv_id: [6; 32],
                payload: b"after empty DATA".to_vec(),
            },
        );
    }
    kernel.drain();
    assert!(!finished(&kernel.trace[cut..]));
    let durable = kernel.recovered(WRITER);
    let placed_entry;
    let boxed = if census {
        let [record] = durable.census.records.as_slice() else {
            panic!("one committed heartbeat")
        };
        assert!(durable.census.memory.blocks_post(record.cohort));
        assert_eq!(record.read_shelf(), Some(shelf));
        &record.boxed
    } else {
        placed_entry = placed(&kernel, WRITER, None);
        &placed_entry.boxed
    };
    assert!(shelf.covers(boxed.placement()));
    let empty = fingerprint_from_digest(hash_canonical(&set_fingerprint_preimage([])).unwrap());
    let get = |kernel: &mut Kernel| {
        kernel.request(
            HOLDER,
            WRITER,
            Verb::Get {
                shelf: shelf.placement(),
                recognition: Recognition::Fingerprint(empty),
            },
        );
        kernel.drain();
        let Some((WRITER, _, Response::Data(Verb::Data { boxes, .. }))) = kernel.replies.pop()
        else {
            panic!("expected DATA from the writer shelf");
        };
        boxes
    };
    let placements = |trace: &[Trace]| {
        trace
            .iter()
            .filter(|record| matches!(record, Trace::Placed { node: WRITER, .. }))
            .count()
    };
    if !census {
        // The kernel checks the placement event against the real exact commit.
        assert_eq!(
            placements(&kernel.trace[cut..]),
            1,
            "author placement cannot wait for INDEX"
        );
    }
    let visible = get(&mut kernel);
    assert_eq!(visible.len(), 1, "durable box must be visible before INDEX");
    assert!(visible[0] == boxed.bytes());
    kernel.input(WRITER, Input::Network(listing));
    kernel.drain();
    assert!(finished(&kernel.trace[cut..]));
    assert_eq!(placements(&kernel.trace[cut..]), usize::from(!census));
    let visible = get(&mut kernel);
    assert_eq!(visible.len(), 1);
    assert!(visible[0] == boxed.bytes());
}

#[test]
fn cadence_recovers_when_reader_listing_arrives_after_writer_merge() {
    listing_order(false);
}

#[test]
fn cadence_is_not_needed_when_reader_listing_arrives_before_writer_merge() {
    listing_order(true);
}

fn entry_checkpoint(
    trace: &[kernel::Trace],
    node: usize,
    entry_id: [u8; 32],
) -> Option<(usize, TransactionId)> {
    trace.iter().enumerate().find_map(|(at, item)| match item {
        kernel::Trace::EntryCheckpoint {
            node: owner,
            entry_id: id,
            transaction,
        } if *owner == node && *id == entry_id => Some((at, *transaction)),
        _ => None,
    })
}

fn assert_entry_delivery_order(
    trace: &[kernel::Trace],
    node: usize,
    entry_id: [u8; 32],
) -> (usize, usize) {
    use kernel::Trace;
    let (checkpoint, transaction) =
        entry_checkpoint(trace, node, entry_id).expect("durable checkpoint for the exact entry");
    let receipt = trace
        .iter()
        .position(|item| matches!(item, Trace::Receipt { node: owner, transaction: id } if *owner == node && *id == transaction))
        .expect("input receipt for the entry checkpoint");
    let message = trace
        .iter()
        .position(|item| matches!(item, Trace::Message { node: owner, entry_id: id } if *owner == node && *id == entry_id))
        .expect("message for the exact entry");
    assert!(checkpoint < receipt && receipt < message);
    (checkpoint, message)
}

fn listing_order(listing_first: bool) {
    use airgraph_core::events::PolicyObservation::*;
    use airgraph_core::pull::AskKind;
    use airgraph_core::tenant::Shelf;
    use airgraph_wire::schema::{Response, Verb};
    use airgraph_wire::v0::PULL_SECS;
    use kernel::{Kernel, Trace};

    const WRITER: usize = 0;
    const READER: usize = 1;
    const INDEXER: usize = 2;
    const HOLDER: usize = 3;
    const PAYLOAD: &[u8] = b"position one";

    let root = tempfile::tempdir().unwrap();
    // Carry forward the durable author position, not the previous box or any
    // active registration/pull from the old runtime.
    let (mut writer, _) = commit(b"position zero", 1);
    writer.outbox.clear();
    let reader = listener(&writer);
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let mut writer_config = network_config(1, vec![peer(129).pointer]);
    writer_config.levers.ask_while_discovering = false;
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            writer_config,
            network_config(65, vec![peer(1).pointer]),
            network_config(129, vec![]),
            network_config(193, vec![]),
        ],
        vec![writer, reader, Snapshot::default(), Snapshot::default()],
        wall(72000),
    );
    for node in [WRITER, READER] {
        kernel.nodes[node].core.enable_observations();
    }
    let start = |kernel: &mut Kernel, node| {
        kernel.command(node, Command::Start);
        kernel.drain();
        let cadence = kernel
            .deadlines(node)
            .find(|d| d.token.scope == DeadlineScope::Node)
            .unwrap();
        let join = kernel
            .deadlines(node)
            .find(|d| matches!(d.token.scope, DeadlineScope::Ring(_)))
            .unwrap();
        kernel.fire(node, join);
        kernel.drain_index_bursts();
        assert!(ready(kernel, node));
        cadence
    };
    let register = |kernel: &mut Kernel, from, to, write_depth| {
        kernel.request(
            from,
            to,
            Verb::Register {
                shelf: shelf.placement(),
                epoch: 0,
                write_depth,
            },
        );
        kernel.drain();
        assert_eq!(
            kernel
                .replies
                .pop()
                .map(|(node, _, response)| (node, response)),
            Some((to, Response::Accepted))
        );
    };
    start(&mut kernel, INDEXER);
    start(&mut kernel, HOLDER);
    start(&mut kernel, WRITER);
    // A distinct holder is available without the remote INDEX. Its original
    // write depth excludes it from root WAKE.
    register(&mut kernel, HOLDER, WRITER, 2);

    let reader_started_at = kernel.clock.wall;
    let reader_tick = start(&mut kernel, READER);
    // Seed this fixture's reciprocal listings through real directory ingress.
    // Only INDEXER lists WRITER, so the measured reader GET cannot be released
    // by a bootstrap hint, a cached name, or a listing from another seat.
    // Do not spend registration jitter or any unrelated cadence to set this up.
    register(&mut kernel, WRITER, INDEXER, 1);
    // Register only after the reader's startup pull has drained. In the late
    // case, only the remote indexer knows it. In the early case, the writer's
    // real local INDEX can name it before any local GET releases placement,
    // independently of how the walk passes busy remotes.
    register(&mut kernel, READER, INDEXER, 1);
    if listing_first {
        register(&mut kernel, READER, WRITER, 1);
    }
    let peer_id = |node: usize| kernel.nodes[node].core.peer_for(context().ring).unwrap().id;
    let (writer_id, reader_id, indexer_id) = (peer_id(WRITER), peer_id(READER), peer_id(INDEXER));
    let holder_id = peer_id(HOLDER);

    let cut = kernel.trace.len();
    kernel.command(
        WRITER,
        Command::PublishTo {
            conv_id: [6; 32],
            payload: PAYLOAD.to_vec(),
        },
    );
    let listing_token = if listing_first {
        let data = kernel.take_paced_reply(WRITER, |kernel, envelope, response| {
            envelope.metadata.origin.id == holder_id
                && matches!(response, Response::Data(Verb::Data { shelf: sent, boxes, .. }) if sent == shelf.placement() && boxes.is_empty())
                && kernel.trace[cut..].iter().any(|record| matches!(record,
                    Trace::Policy { node: WRITER, observation: AskIssued { ask, token, .. } }
                        if *token == envelope.metadata.request && ask.shelf == shelf && matches!(ask.kind, AskKind::Get { .. })
                ))
        });
        kernel.drain_index_bursts();
        let token = kernel.trace[cut..]
            .iter()
            .find_map(|record| match record {
                Trace::Policy {
                    node: WRITER,
                    observation: AskIssued { ask, token, .. },
                } if ask.remote == writer_id
                    && ask.shelf == shelf
                    && matches!(ask.kind, AskKind::Index { .. }) =>
                {
                    Some(*token)
                }
                _ => None,
            })
            .expect("writer's real local INDEX");
        kernel.input(WRITER, Input::Network(data));
        kernel.drain_index_bursts();
        token
    } else {
        let listing = kernel.take_paced_reply(WRITER, |kernel, envelope, response| {
            envelope.metadata.origin.id == indexer_id
                && matches!(response, Response::Listing { entries, .. } if entries.iter().any(|entry| entry.id == reader_id && entry.write_depth == 1))
                && kernel.trace[cut..].iter().any(|record| matches!(record,
                    Trace::Policy { node: WRITER, observation: AskIssued { ask, token, .. } }
                        if *token == envelope.metadata.request && ask.shelf == shelf && matches!(ask.kind, AskKind::Index { .. })
                ))
        });
        let listing_token = listing.metadata.request;
        kernel.drain_index_bursts();
        let entry = placed(&kernel, WRITER, Some(1));
        // Trace::Placed is recorded only after checking the exact committed
        // bytes in the real store against the placement receipt.
        assert!(kernel.trace[cut..].iter().any(|record| matches!(record, Trace::Placed { node: WRITER, entry_id } if *entry_id == entry.entry_id)), "writer placement must not wait for the open INDEX reply");
        kernel.input(WRITER, Input::Network(listing));
        kernel.drain_index_bursts();
        assert!(!kernel.trace[cut..].iter().any(|record| matches!(
            record,
            Trace::Wake { .. } | Trace::Message { node: READER, .. }
        )));
        assert!(kernel.recovered(READER).batch.completed.is_empty());
        listing_token
    };

    let index_of = |trace: &[Trace], predicate: &dyn Fn(&Trace) -> bool, label| {
        trace
            .iter()
            .position(predicate)
            .unwrap_or_else(|| panic!("missing {label}"))
    };
    let entry = placed(&kernel, WRITER, Some(1));
    let trace = &kernel.trace[cut..];
    let placement = index_of(
        trace,
        &|record| matches!(record, Trace::Placed { node: WRITER, entry_id } if *entry_id == entry.entry_id),
        "durable placement",
    );
    let listing = index_of(
        trace,
        &|record| matches!(record, Trace::Policy { node: WRITER, observation: IndexAccepted { token, shelf: accepted, holders, .. } } if *token == listing_token && *accepted == shelf && holders.contains(&reader_id)),
        "same-shelf listing naming reader",
    );
    let first_holder = index_of(
        trace,
        &|record| matches!(record, Trace::Policy { node: WRITER, observation: DataVerified { shelf: accepted, boxes, .. } } if *accepted == shelf && boxes.is_empty()),
        "first holder's empty DATA",
    );
    let finished = index_of(
        trace,
        &|record| matches!(record, Trace::Policy { node: WRITER, observation: PullFinished { shelf: finished, .. } } if *finished == shelf),
        "writer pull completion",
    );
    assert!(first_holder < placement);
    assert_eq!(listing < placement, listing_first);
    assert!(placement.max(listing) < finished);

    let pull_started = if listing_first {
        assert!(
            listing < first_holder,
            "listing must precede release, not just its notification"
        );
        let wake = index_of(
            trace,
            &|record| {
                matches!(
                    record,
                    Trace::Wake {
                        from: WRITER,
                        to: READER
                    }
                )
            },
            "real writer WAKE",
        );
        assert!(placement < wake);
        cut + wake + 1
    } else {
        let DeadlineAt::Calendar(at) = reader_tick.at else {
            panic!("calendar cadence")
        };
        assert!(
            at.0 < reader_started_at.0 + Duration::from_secs(PULL_SECS),
            "initial cadence must be phased, not armed at the full period"
        );
        assert!(
            kernel.clock.wall < at,
            "fixture must leave the reader's cadence pending"
        );
        let tick = kernel.trace.len();
        kernel.fire(READER, reader_tick);
        kernel.drain_index_bursts();
        tick
    };
    kernel.watch_entry_checkpoint(READER, entry.entry_id);
    // Entry scanning also takes a real, already due node deadline. Do not run
    // any calendar network timer other than the selected reader cadence.
    loop {
        let deadline = kernel.deadlines(READER).find(|d| {
            d.token.scope == DeadlineScope::Node
                && d.token != reader_tick.token
                && d.at == DeadlineAt::Calendar(kernel.clock.wall)
        });
        let Some(deadline) = deadline else { break };
        kernel.fire(READER, deadline);
        kernel.drain_index_bursts();
    }
    let trace = &kernel.trace[pull_started..];
    let index = index_of(
        trace,
        &|record| matches!(record, Trace::Policy { node: READER, observation: IndexAccepted { peer, shelf: accepted, holders, .. } } if peer.id == indexer_id && *accepted == shelf && holders.contains(&writer_id)),
        "reader remote INDEX reply",
    );
    let get = index_of(
        trace,
        &|record| matches!(record, Trace::Policy { node: READER, observation: AskIssued { ask, .. } } if ask.remote == writer_id && ask.shelf == shelf && matches!(ask.kind, AskKind::Get { .. })),
        "reader GET of writer",
    );
    let data = index_of(
        trace,
        &|record| matches!(record, Trace::Policy { node: READER, observation: DataVerified { peer, boxes, .. } } if peer.id == writer_id && boxes.contains(&entry.boxed.id())),
        "reader verifies writer DATA",
    );
    let marker = kernel
        .first_process_marker(READER, pull_started)
        .expect("reader durable process marker")
        - pull_started;
    let (checkpoint, message) = assert_entry_delivery_order(trace, READER, entry.entry_id);
    assert!(index < get && get < data && data < checkpoint && message < marker);
    let delivered: Vec<_> = kernel
        .events
        .iter()
        .filter_map(|(node, event)| match event {
            NodeEvent::Message {
                entry_id,
                position,
                payload,
                ..
            } if *node == READER && *position == entry.position => {
                Some((*entry_id, payload.as_slice()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(delivered, [(entry.entry_id, PAYLOAD)]);
    let recovered = kernel.recovered(READER);
    assert!(recovered.batch.marker_durable);
    assert!(installed_entry_ids(&recovered).contains(&entry.entry_id));
    assert!(
        recovered
            .held
            .iter()
            .any(|(_, boxed, _)| boxed.bytes() == entry.boxed.bytes())
    );
}

#[test]
fn node_publish_pull_decrypt_and_restart_follow_actual_store_receipts() {
    use kernel::{Kernel, Trace};
    let root = tempfile::tempdir().unwrap();
    let writer = snapshot(7);
    let reader = listener(&writer);
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(1, Vec::new()),
            network_config(2, vec![peer(1).pointer]),
        ],
        vec![writer, reader],
        wall(72000),
    );
    kernel.command(0, Command::Start);
    kernel.until(|kernel| ready(kernel, 0));
    kernel.command(
        0,
        Command::PublishTo {
            conv_id: [6; 32],
            payload: b"kernel to listener".to_vec(),
        },
    );
    kernel.until(|kernel| {
        kernel
            .events
            .iter()
            .any(|(owner, event)| *owner == 0 && matches!(event, NodeEvent::ContentPlaced { .. }))
    });
    let entry = placed(&kernel, 0, None);
    let exact = entry.boxed.bytes().to_vec();
    let entry_id = entry.entry_id;
    let position = entry.position;
    let reserve = kernel
        .trace
        .iter()
        .position(|item| {
            matches!(
                item,
                Trace::Durable {
                    node: 0,
                    operation: "reserve"
                }
            )
        })
        .unwrap();
    let committed = kernel
        .trace
        .iter()
        .position(|item| {
            matches!(
                item,
                Trace::Durable {
                    node: 0,
                    operation: "commit"
                }
            )
        })
        .unwrap();
    assert!(reserve < committed);
    let reader_start = kernel.trace.len();
    kernel.watch_entry_checkpoint(1, entry_id);
    kernel.command(1, Command::Start);
    let marker = kernel.until_process_marker(1, reader_start);
    kernel.drain();
    let (_, delivered) = assert_entry_delivery_order(&kernel.trace[reader_start..], 1, entry_id);
    assert!(reader_start + delivered < marker);
    let messages = |events: &[(usize, NodeEvent)]| {
        let mut count = 0;
        for (owner, event) in events {
            if let NodeEvent::Message {
                entry_id: id,
                position: received,
                payload,
                ..
            } = event
                && *owner == 1
            {
                assert_eq!(*id, entry_id);
                assert_eq!(*received, position);
                assert_eq!(payload, b"kernel to listener");
                count += 1;
            }
        }
        count
    };
    assert_eq!(messages(&kernel.events), 1);
    let state = kernel.recovered(1);
    assert!(state.sole_conversation().unwrap().author.is_none());
    assert!(state.batch.marker_durable);
    assert!(installed_entry_ids(&state).contains(&entry_id));
    assert!(
        state
            .held
            .iter()
            .any(|(_, boxed, _)| boxed.bytes() == exact)
    );
    assert!(
        kernel.recovered(1).rings[0]
            .seeds
            .contains(&peer(1).pointer)
    );
    let previous = kernel.nodes[1].core.peer_for(context().ring).unwrap();
    let before = kernel.events.len();
    let pieces = |events: &[(usize, NodeEvent)]| {
        events
            .iter()
            .filter(|(owner, event)| *owner == 1 && matches!(event, NodeEvent::PieceArrived { .. }))
            .count()
    };
    // Restart the published listener with an unacknowledged message. The
    // private receive-root wipe is tested separately.
    kernel.restart(1, network_config(2, Vec::new()));
    kernel.command(1, Command::Start);
    kernel.until(|kernel| messages(&kernel.events[before..]) == 1);
    kernel.drain_current();
    assert_eq!(
        pieces(&kernel.events[before..]),
        0,
        "receipt retry must not repeat PROCESS"
    );
    assert_eq!(messages(&kernel.events[before..]), 1);
    assert_eq!(
        kernel.nodes[1].core.peer_for(context().ring).unwrap(),
        previous
    );
    kernel.command(1, Command::Acknowledge { entry_id });
    kernel.until(|kernel| kernel.recovered(1).acknowledged.contains(&entry_id));
    let before = kernel.events.len();
    kernel.restart(1, network_config(2, Vec::new()));
    kernel.command(1, Command::Start);
    kernel.drain_current();
    assert_eq!(
        pieces(&kernel.events[before..]),
        0,
        "an ACKed receipt must not repeat PROCESS"
    );
    assert_eq!(messages(&kernel.events[before..]), 0);
    assert_eq!(placed(&kernel, 0, None).boxed.bytes(), exact);
    let writer_peer = kernel.nodes[0].core.peer_for(context().ring).unwrap();
    let before = kernel.events.len();
    kernel.restart(0, network_config(1, Vec::new()));
    kernel.command(0, Command::Start);
    kernel.until(|kernel| {
        kernel.events[before..]
            .iter()
            .any(|(owner, event)| *owner == 0 && matches!(event, NodeEvent::LocalReady { .. }))
    });
    assert_eq!(
        kernel.nodes[0].core.peer_for(context().ring).unwrap(),
        writer_peer
    );
    assert_eq!(placed(&kernel, 0, None).boxed.bytes(), exact);
}

#[test]
fn late_listener_recovers_retained_content_after_a_network_edition_turn() {
    use airgraph_core::events::PolicyObservation;
    use airgraph_core::stream::stream_shelf;
    use airgraph_core::tenant::Shelf;
    use airgraph_wire::v0::NETWORK_EPOCH_HOURS;
    use kernel::{Kernel, Trace};

    let root = tempfile::tempdir().unwrap();
    let writer = snapshot(7);
    let reader = listener(&writer);
    let mut writer_config = network_config(1, vec![]);
    let mut reader_config = network_config(2, vec![peer(1).pointer]);
    writer_config.read_depth = 12;
    reader_config.read_depth = 12;
    let network_boundary = NETWORK_EPOCH_HOURS * 3600;
    let payload = b"retained across the turn";
    let mut kernel = Kernel::new(
        root.path(),
        vec![writer_config, reader_config],
        vec![writer, reader],
        wall(network_boundary - 3600),
    );
    for node in &mut kernel.nodes {
        node.core.enable_observations();
    }
    kernel.command(0, Command::Start);
    kernel.until(|kernel| ready(kernel, 0));
    let old_peer = kernel.nodes[0].core.peer_for(context().ring).unwrap();
    kernel.command(
        0,
        Command::PublishTo {
            conv_id: [6; 32],
            payload: payload.to_vec(),
        },
    );
    kernel.until(|kernel| {
        kernel
            .events
            .iter()
            .any(|(node, event)| *node == 0 && matches!(event, NodeEvent::ContentPlaced { .. }))
    });
    let entry = placed(&kernel, 0, None);
    let retained = Shelf::cut(12, entry.boxed.placement().key()).unwrap();

    kernel.clock.wall = wall(network_boundary + 7200);
    kernel.input(0, Input::ClockAdvanced);
    kernel.until(|kernel| {
        kernel.trace.iter().any(|item| {
            matches!(item, Trace::Policy {
                node: 0, observation: PolicyObservation::RegisterAccepted { shelf, epoch: 1, .. }
            } if *shelf == retained)
        })
    });
    assert_ne!(
        kernel.nodes[0].core.peer_for(context().ring).unwrap(),
        old_peer
    );
    let held = kernel.recovered(0);
    assert_eq!(placed(&kernel, 0, None).boxed.bytes(), entry.boxed.bytes());
    let knowledge = knowledge(&held);
    for epoch in knowledge.clock.held_epochs(kernel.clock.wall) {
        let live = stream_shelf(&knowledge.secret, &[5; 16], epoch, 12).unwrap();
        assert_ne!(
            retained, live,
            "live prefix must not mask the missing look-back"
        );
    }

    kernel.command(1, Command::Start);
    kernel.until(|kernel| ready(kernel, 1));
    kernel.drain();
    assert!(kernel.trace.iter().any(|item| {
        matches!(item, Trace::Policy {
            node: 1, observation: PolicyObservation::DataVerified { peer, shelf, boxes, .. }
        } if peer.pointer == old_peer.pointer && *shelf == retained && boxes.contains(&entry.boxed.id()))
    }), "the new-edition reader must ask the re-registered old family shelf");
    // The authenticated piece schedules deferred local open work at this wall
    // instant. Drain that work and its durable marker, not the next cadence.
    loop {
        let deadline = kernel
            .deadlines(1)
            .find(|d| d.at == DeadlineAt::Calendar(kernel.clock.wall));
        let Some(deadline) = deadline else { break };
        kernel.fire(1, deadline);
        kernel.drain();
    }
    assert!(
        kernel.events.iter().any(|(node, event)| {
            *node == 1
                && matches!(event, NodeEvent::Message { entry_id, position, payload: actual, .. }
            if *entry_id == entry.entry_id && *position == entry.position && actual == payload)
        }),
        "the old shelf's verified DATA must open with the original grant"
    );
}

#[test]
fn actual_33_box_pull_delivers_every_payload_after_first_batch_of_32() {
    use kernel::{Kernel, Trace};
    let root = tempfile::tempdir().unwrap();
    let writer = snapshot(7);
    let reader = listener(&writer);
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(1, Vec::new()),
            network_config(2, vec![peer(1).pointer]),
        ],
        vec![writer, reader],
        wall(72000),
    );
    kernel.command(0, Command::Start);
    kernel.until(|kernel| ready(kernel, 0));
    for index in 0..33usize {
        kernel.command(
            0,
            Command::PublishTo {
                conv_id: [6; 32],
                payload: format!("box-{index}").into_bytes(),
            },
        );
        // Drive on the consumer event; reopening/verifying every prior box on
        // every queue step was redundant. Check placement retired the outbox.
        kernel.until(|kernel| {
            kernel
                .events
                .iter()
                .filter(|(owner, event)| {
                    *owner == 0 && matches!(event, NodeEvent::ContentPlaced { .. })
                })
                .count()
                == index + 1
        });
        let durable = kernel.recovered(0);
        assert!(durable.outbox.is_empty());
        assert_eq!(durable.held.len(), index + 1);
    }
    let expected: std::collections::BTreeSet<_> = kernel
        .events
        .iter()
        .filter_map(|(owner, event)| match event {
            NodeEvent::ContentPlaced { entry_id, .. } if *owner == 0 => Some(*entry_id),
            _ => None,
        })
        .collect();
    assert_eq!(expected.len(), 33);
    let reader_start = kernel.trace.len();
    kernel.command(1, Command::Start);
    let first_marker = kernel.until_process_marker(1, reader_start);
    // Read the FIRST marker checkpoint before processing its receipt or
    // waiting on delivery. The continuation belongs to this same snapshot.
    assert_eq!(installed_entry_ids(&kernel.recovered(1)), expected);
    let batches: Vec<_> = kernel.trace[reader_start..first_marker]
        .iter()
        .filter_map(|item| match item {
            Trace::Data {
                from: 0,
                to: 1,
                count,
            } => Some(*count),
            _ => None,
        })
        .collect();
    assert_eq!(batches[0], 32);
    assert!(batches[1..].iter().any(|count| *count > 0));
    kernel.drain();
    let mut received = std::collections::BTreeMap::new();
    for (owner, event) in &kernel.events {
        if let (
            1,
            NodeEvent::Message {
                position, payload, ..
            },
        ) = (*owner, event)
        {
            assert!(received.insert(position.counter, payload.clone()).is_none());
        }
    }
    assert_eq!(received.len(), expected.len());
    for index in 0..33u64 {
        assert_eq!(received[&index], format!("box-{index}").into_bytes());
    }
    let state = kernel.recovered(1);
    assert_eq!(state.held.len(), 33);
    assert_eq!(installed_entry_ids(&state), expected);
}

struct InnerCase {
    key_counter: u64,
    position: Position,
    timestamp: u64,
    payload: &'static [u8],
    bad_signature: bool,
}
fn authenticated_batch(state: &Snapshot, cases: &[InnerCase]) -> VerifiedBox {
    authenticated_batch_with_nonce(state, cases, 80)
}

fn authenticated_batch_with_nonce(
    state: &Snapshot,
    cases: &[InnerCase],
    nonce_base: u8,
) -> VerifiedBox {
    authenticated_batch_variant(state, cases, nonce_base, [71; 32])
}

fn authenticated_batch_variant(
    state: &Snapshot,
    cases: &[InnerCase],
    nonce_base: u8,
    blob_ref: [u8; 32],
) -> VerifiedBox {
    authenticated_batch_with_parents(state, cases, nonce_base, blob_ref, &[])
}

fn authenticated_batch_with_parents(
    state: &Snapshot,
    cases: &[InnerCase],
    nonce_base: u8,
    blob_ref: [u8; 32],
    parents: &[[u8; 32]],
) -> VerifiedBox {
    let author = author(state);
    let knowledge = knowledge(state);
    let tip = &author.tip;
    let frag = FragHeader {
        blob_ref,
        index: 0,
        count: 1,
        kind: 0,
    };
    let mut plaintexts = Vec::new();
    for case in cases {
        let mut inner = InnerEnvelope {
            conv_id: knowledge.conv_id,
            position: case.position,
            parents: parents.to_vec(),
            ts: case.timestamp,
            body: EntryBody::content(case.payload.to_vec()),
            k_attested: 4,
            sender_sig: [0; 64],
        };
        inner.sender_sig = sign(
            &author.identity.local.device_seed,
            &airgraph_core::stream::encode_inner_secret(&inner, false).unwrap(),
        );
        if case.bad_signature {
            inner.sender_sig[0] ^= 1;
        }
        plaintexts.push(airgraph_core::stream::encode_inner_secret(&inner, true).unwrap());
    }
    let target = airgraph_wire::schema::derive_box_geometry()
        .unwrap()
        .wire_piece_bytes;
    let overhead = airgraph_wire::v0::NONCE_BYTES + airgraph_wire::v0::AEAD_TAG_BYTES;
    loop {
        let payload = encode_canonical(&Value::Array(vec![
            Value::Uint(u64::from(airgraph_wire::v0::TYPE_ENTRIES)),
            Value::Array(
                plaintexts
                    .iter()
                    .map(|plain| Value::Bytes(vec![0; plain.len() + overhead]))
                    .collect(),
            ),
        ]));
        let measured = encode_canonical(
            &Piece {
                frag,
                payload,
                piece_sig: [0; 64],
            }
            .value(),
        )
        .len()
            + overhead;
        if measured == target {
            break;
        }
        let last = plaintexts.last_mut().unwrap();
        let length = if measured < target {
            last.len() + target - measured
        } else {
            last.len().checked_sub(measured - target).unwrap()
        };
        last.resize(length, 0);
    }
    let encrypted: Vec<_> = cases
        .iter()
        .zip(&plaintexts)
        .enumerate()
        .map(|(index, (case, plain))| {
            Value::Bytes(
                aead_seal(
                    &tip.message_key(case.key_counter).unwrap(),
                    &[nonce_base + index as u8; 24],
                    &[],
                    plain,
                )
                .unwrap(),
            )
        })
        .collect();
    let mut piece = Piece {
        frag,
        payload: encode_canonical(&Value::Array(vec![
            Value::Uint(u64::from(airgraph_wire::v0::TYPE_ENTRIES)),
            Value::Array(encrypted),
        ])),
        piece_sig: [0; 64],
    };
    piece.piece_sig = sign(
        &author.identity.local.device_seed,
        &piece.signed_preimage().unwrap(),
    );
    let seal = airgraph_core::stream::stream_seal(
        &knowledge.secret,
        &author.identity.stream_index,
        tip.epoch,
    )
    .unwrap();
    let wire_piece = aead_seal(
        &seal,
        &[nonce_base; 24],
        &[],
        &encode_canonical(&piece.value()),
    )
    .unwrap();
    let seed = Secret::new([91; 32]);
    let shelf = airgraph_core::stream::stream_shelf(
        &knowledge.secret,
        &author.identity.stream_index,
        tip.epoch,
        5,
    )
    .unwrap();
    let mut frame = BoxFrame {
        outer_key: public_key(&seed),
        outer_sig: sign(&seed, &wire_piece),
        wire_piece,
        placement: shelf.placement(),
        proof: [0; 8],
    };
    frame.proof = mine_outer_postage(&frame).unwrap();
    VerifiedBox::verify(frame.encode(), shelf).unwrap()
}
fn inner_case(counter: u64, timestamp: u64) -> InnerCase {
    InnerCase {
        key_counter: counter,
        position: Position { epoch: 10, counter },
        timestamp,
        payload: b"authenticated",
        bad_signature: false,
    }
}

#[test]
fn signed_content_not_ciphertext_identifies_reader_branches_across_restore() {
    let state = snapshot(7);
    let knowledge = knowledge(&state);
    let original = authenticated_batch_with_nonce(&state, &[inner_case(0, 1)], 80);
    let resealed = authenticated_batch_with_nonce(&state, &[inner_case(0, 1)], 90);
    let mut difference = inner_case(0, 1);
    difference.payload = b"different signed content";
    let different = authenticated_batch_with_nonce(&state, &[difference], 100);
    let [first, duplicate, other] = [original, resealed, different].map(|boxed| {
        verify_open_entry(knowledge, &boxed, &[10], 0..1, 8)
            .unwrap()
            .entries
            .pop()
            .unwrap()
    });
    assert_ne!(first.entry_id, duplicate.entry_id);
    let mut reader = Reader::default();
    assert_eq!(reader.record_verified(&first), Installation::New);
    let mut reader = Reader::restore(&reader.value()).unwrap();
    assert_eq!(reader.record_verified(&duplicate), Installation::Duplicate);
    assert_eq!(reader.entry_forks(), 0);
    assert_eq!(reader.record_verified(&other), Installation::Fork);
    let mut reader = Reader::restore(&reader.value()).unwrap();
    assert_eq!(reader.record_verified(&first), Installation::Duplicate);
    assert_eq!(reader.record_verified(&other), Installation::Duplicate);
    assert_eq!(reader.entry_forks(), 1);
}

#[test]
fn a_fork_burns_the_cert_across_conversations_after_restore() {
    use kernel::Kernel;
    let now = wall(72000);
    let sender = fixture_identity(10);
    let peer = fixture_identity(20);
    let (mut a, _) = established_pair(12, 2, &sender, &peer, now);
    let (b, _) = established_pair(24, 2, &sender, &peer, now);
    let make_box = |state, counter, tag, payload: &'static [u8]| {
        let mut case = inner_case(counter, 1);
        case.payload = payload;
        let boxed = authenticated_batch_variant(state, &[case], tag, [tag; 32]);
        (boxed.placement(), boxed, now)
    };
    let first = make_box(&a, 1, 80, b"fork A");
    let second = make_box(&a, 1, 81, b"fork B");
    let early = make_box(&a, 0, 82, b"pre-fork position");
    let later = make_box(&a, 2, 83, b"after fork position");
    let old_other = make_box(&b, 0, 84, b"before elsewhere");
    let new_other = make_box(&b, 1, 85, b"after elsewhere");

    {
        let [first_id, second_id] = [knowledge(&a).conv_id, knowledge(&b).conv_id];
        a.conversations.extend(b.conversations);
        // Process the other conversation's earlier receipt before the fork exists.
        a.held = vec![old_other.clone()];
        for (held, wanted) in [
            (a.held.clone(), b"before elsewhere".as_slice()),
            (vec![first.clone(), second.clone()], b"".as_slice()),
            (
                vec![early, later, old_other, new_other],
                b"after elsewhere".as_slice(),
            ),
        ] {
            a.held = held;
            let root = tempfile::tempdir().unwrap();
            let mut kernel = Kernel::new(root.path(), vec![config()], vec![a], now);
            kernel.command(0, Command::Start);
            kernel.until(|kernel| {
                let restored = kernel.recovered(0);
                if wanted.is_empty() {
                    restored.conversations[&first_id].reader.entry_forks() == 1
                } else {
                    kernel.events.iter().any(|(_, event)| {
                        matches!(event, NodeEvent::Message { payload, .. } if payload == wanted)
                    })
                }
            });
            if wanted == b"after elsewhere" {
                kernel.until(|kernel| {
                    [
                        b"pre-fork position".as_slice(),
                        b"after fork position",
                        b"before elsewhere",
                    ]
                    .into_iter()
                    .all(|wanted| {
                        kernel.events.iter().any(|(_, event)| {
                            matches!(event, NodeEvent::Message { payload, .. } if payload == wanted)
                        })
                    })
                });
                for id in [first_id, second_id] {
                    assert_eq!(kernel.events.iter().filter(|(_, event)| {
                        matches!(event, NodeEvent::ContentFlagged { conv_id, .. } if *conv_id == id)
                    }).count(), 1, "one newly flagged receipt in conversation {}", id[0]);
                }
                let input = Command::PublishTo {
                    conv_id: second_id,
                    payload: b"must not sign".to_vec(),
                }
                .encode(CommandId(990))
                .unwrap();
                kernel.drain();
                assert!(matches!(
                    kernel.nodes[0]
                        .core
                        .step(input, kernel.clock, &mut FixedEntropy(16)),
                    Err(StepError::CommandRejected(
                        CommandRejection::WriterIdentity(_)
                    )),
                ));
            }
            a = kernel.recovered(0);
        }
    }
}

#[test]
fn a_healthy_observer_records_heal_arming_at_its_next_publish() {
    use kernel::Kernel;
    let now = wall(72000);
    let sender = fixture_identity(10);
    let observer = fixture_identity(20);
    let (writer, mut reader) = established_pair(12, 2, &sender, &observer, now);
    for (tag, payload) in [(90, b"first".as_slice()), (91, b"second".as_slice())] {
        let mut case = inner_case(0, 1);
        case.payload = payload;
        let boxed = authenticated_batch_variant(&writer, &[case], tag, [tag; 32]);
        reader.held.push((boxed.placement(), boxed, now));
    }
    let conv_id = knowledge(&reader).conv_id;
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![reader], now);
    kernel.command(0, Command::Start);
    kernel.until(|kernel| {
        kernel.recovered(0).conversations[&conv_id]
            .reader
            .entry_forks()
            == 1
    });
    assert!(kernel.recovered(0).membership_heals_armed.is_empty());
    kernel.command(
        0,
        Command::PublishTo {
            conv_id,
            payload: b"ordinary reply".to_vec(),
        },
    );
    kernel.until(|kernel| {
        kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::ContentPlaced { .. }))
    });
    assert_eq!(kernel.recovered(0).membership_heals_armed, [conv_id].into());
}

#[test]
fn conflicting_piece_is_processed_as_evidence_without_installing_its_entry() {
    use kernel::Kernel;
    let now = wall(72000);
    let writer = snapshot(7);
    let first = authenticated_batch_with_nonce(&writer, &[inner_case(0, 1)], 93);
    let conflict = authenticated_batch_with_nonce(&writer, &[inner_case(3, 1)], 94);
    let first = verify_open_entry(knowledge(&writer), &first, &[10], 0..4, 8).unwrap();
    let other = verify_open_entry(knowledge(&writer), &conflict, &[10], 0..4, 8).unwrap();
    let mut observer = listener(&writer);
    observe_fixture_piece(&mut observer.piece_history, &first);
    let reader = &mut observer.sole_conversation_mut().unwrap().reader;
    assert_eq!(reader.record_verified(&first.entries[0]), Installation::New);
    let expected = reader.value().array().unwrap()[1].clone();
    observer.held.push((conflict.placement(), conflict, now));
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![observer], now);
    kernel.command(0, Command::Start);
    kernel.until(|kernel| {
        kernel
            .recovered(0)
            .batch
            .completed
            .contains(&other.entries[0].entry_id)
    });
    let restored = kernel.recovered(0);
    assert_eq!(
        restored
            .sole_conversation()
            .unwrap()
            .reader
            .value()
            .array()
            .unwrap()[1],
        expected,
        "a rejected piece must not change the installed tip"
    );
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
    );
}

#[test]
fn one_piece_signing_key_has_one_history_across_certs_and_conversations() {
    use kernel::Kernel;
    let now = wall(72000);
    let sender = fixture_identity(10);
    let recipient = fixture_identity(20);
    let second_persona = fixture_identity(30);
    let other_cert = Arc::new(LocalIdentity {
        persona_seed: Secret::new(*second_persona.persona_seed.as_bytes()),
        device_seed: Secret::new(*sender.device_seed.as_bytes()),
        cert: mint_device_cert(&second_persona.persona_seed, sender.cert.device_pub).unwrap(),
    });
    assert_ne!(sender.cert, other_cert.cert);
    let (a, mut reader) = established_pair(12, 2, &sender, &recipient, now);
    let (b, other_reader) = established_pair(24, 2, &other_cert, &recipient, now);
    reader.conversations.extend(other_reader.conversations);
    let first = authenticated_batch_variant(&a, &[inner_case(0, 1)], 80, [71; 32]);
    let second = authenticated_batch_variant(&b, &[inner_case(0, 2)], 81, [71; 32]);
    let id = |state, boxed| {
        verify_open_entry(knowledge(state), boxed, &[10], 0..1, 8)
            .unwrap()
            .entries[0]
            .entry_id
    };
    let expected = [
        ([12; 32], id(&a, &first), true),
        ([24; 32], id(&b, &second), false),
    ];
    reader.held = vec![(first.placement(), first, now)];
    for phase in 0..2 {
        if phase == 1 {
            reader.held = vec![(second.placement(), second.clone(), now)];
        }
        let root = tempfile::tempdir().unwrap();
        let mut kernel = Kernel::new(root.path(), vec![config()], vec![reader], now);
        kernel.command(0, Command::Start);
        // The second phase may write the first batch's marker before it can
        // process the other body. Check both durable branch dispositions, not
        // the number of IDs (including evidence-only IDs) in the active batch.
        let (conv, entry, installed) = expected[phase];
        kernel.until(|kernel| {
            kernel.recovered(0).conversations[&conv]
                .reader
                .audit_entry_ids()
                .any(|row| row == (entry, installed))
        });
        let observed: BTreeSet<_> = kernel
            .recovered(0)
            .conversations
            .iter()
            .flat_map(|(&conv, state)| {
                state
                    .reader
                    .audit_entry_ids()
                    .map(move |(id, installed)| (conv, id, installed))
            })
            .collect();
        assert_eq!(observed, expected[..=phase].iter().copied().collect());
        if phase == 1 {
            assert!(kernel.events.iter().any(|(_, event)| {
                matches!(event, NodeEvent::ContentFlagged { conv_id, .. } if *conv_id == [24; 32])
            }));
            assert!(!kernel.events.iter().any(|(_, event)| {
                matches!(event, NodeEvent::Message { conv_id, .. } if *conv_id == [24; 32])
            }));
            assert!(kernel.events.iter().any(|(_, event)| {
                matches!(event, NodeEvent::PayloadConflict { blob_ref, index: 0 } if *blob_ref == [71; 32])
            }));
            let recovered = kernel.recovered(0);
            let bodies: Vec<_> = recovered.piece_history.evidence_bodies().collect();
            assert_eq!(bodies.len(), 2);
            assert_eq!(bodies.iter().filter(|(_, available)| *available).count(), 1);
            assert!(
                !recovered
                    .certificate_burns
                    .is_burned(&cert_digest(&other_cert.cert).unwrap())
            );
        }
        reader = kernel.recovered(0);
    }
}

#[test]
fn per_entry_scanner_resumes_past_first_slice_and_orders_by_signed_position() {
    let state = snapshot(7);
    let boxed = authenticated_batch(&state, &[inner_case(18, 999), inner_case(19, 1)]);
    let knowledge = knowledge(&state);
    let mut scanner = EntryScanner::new(knowledge, &boxed, &[10], 8).unwrap();
    assert!(scanner.advance(4).unwrap().is_none());
    let mut result = None;
    for _ in 0..64 {
        if let Some(opened) = scanner.advance(4).unwrap() {
            result = Some(opened);
            break;
        }
    }
    let opened = result.expect("diagnostic bound: both entry cursors should reach 18 and 19");
    assert_eq!(
        opened
            .entries
            .iter()
            .map(|entry| entry.position.counter)
            .collect::<Vec<_>>(),
        vec![18, 19]
    );
    assert_eq!(
        opened
            .entries
            .iter()
            .map(|entry| entry.display_timestamp)
            .collect::<Vec<_>>(),
        vec![999, 1]
    );
    assert!(scanner.advance(4).is_err());
}

#[test]
fn genuine_piece_and_outer_cannot_hide_inner_signature_or_position_tampering() {
    let state = snapshot(7);
    let knowledge = knowledge(&state);
    let mut invalid = inner_case(0, 100);
    invalid.bad_signature = true;
    let boxed = authenticated_batch(&state, &[invalid]);
    assert_eq!(
        verify_open_entry(knowledge, &boxed, &[10], 0..4, 8).err(),
        Some(ReceiveError::InnerSignature)
    );
    let mut invalid = inner_case(0, 100);
    invalid.position.counter = 3;
    let boxed = authenticated_batch(&state, &[invalid]);
    assert_eq!(
        verify_open_entry(knowledge, &boxed, &[10], 0..4, 8).err(),
        Some(ReceiveError::Position)
    );
    let mut invalid = inner_case(1, 100);
    invalid.position.epoch = 11;
    let boxed = authenticated_batch(&state, &[inner_case(0, 100), invalid]);
    assert_eq!(
        verify_open_entry(knowledge, &boxed, &[10], 0..4, 8).err(),
        Some(ReceiveError::Position)
    );
}

#[test]
fn strict_batch_readers_accept_reversed_consecutive_positions() {
    let state = snapshot(7);
    let knowledge = knowledge(&state);
    let boxed = authenticated_batch(&state, &[inner_case(1, 1), inner_case(0, 999)]);
    let strict = verify_open_entry(knowledge, &boxed, &[10], 0..2, 8);
    let incremental = EntryScanner::new(knowledge, &boxed, &[10], 8)
        .unwrap()
        .advance(4);
    assert!(
        strict.is_ok() && matches!(&incremental, Ok(Some(_))),
        "range reader error: {:?}; incremental reader error: {:?}",
        strict.as_ref().err(),
        incremental.as_ref().err()
    );
    let strict = strict.unwrap();
    let incremental = incremental.unwrap().unwrap();
    for opened in [strict, incremental] {
        let counters: Vec<_> = opened
            .entries
            .iter()
            .map(|entry| entry.position.counter)
            .collect();
        assert_eq!(counters, [0, 1]);
    }
}

#[test]
fn strict_batch_readers_reject_gaps_and_duplicate_positions() {
    let state = snapshot(7);
    let knowledge = knowledge(&state);
    for counters in [[2, 0], [1, 1]] {
        let boxed = authenticated_batch(&state, &counters.map(|counter| inner_case(counter, 1)));
        assert_eq!(
            verify_open_entry(knowledge, &boxed, &[10], 0..3, 8).err(),
            Some(ReceiveError::Position)
        );
        assert_eq!(
            EntryScanner::new(knowledge, &boxed, &[10], 8)
                .unwrap()
                .advance(6)
                .err(),
            Some(ReceiveError::Position)
        );
    }
}

#[test]
fn durable_reader_restore_preserves_piece_conflicts_and_burned_entry_branches() {
    let (state, first) = commit(b"first", 1);
    let (_, second) = commit(b"second", 2);
    let knowledge = knowledge(&state);
    let first = verify_open_entry(knowledge, &first.boxed, &[10], 0..4, 8).unwrap();
    let second = verify_open_entry(knowledge, &second.boxed, &[10], 0..4, 8).unwrap();
    let mut reader = Reader::default();
    let mut pieces = PieceHistory::default();
    observe_fixture_piece(&mut pieces, &first);
    reader.record_verified(&first.entries[0]);
    observe_fixture_piece(&mut pieces, &second);
    assert!(pieces.is_conflicted(second.signer, &second.piece));
    assert_eq!(
        reader.record_verified(&second.entries[0]),
        Installation::Fork
    );
    let root = tempfile::tempdir().unwrap();
    let mut state = listener(&state);
    state.piece_history = pieces;
    state.sole_conversation_mut().unwrap().reader = reader;
    let path = root.path().join("evidence");
    let store =
        FileStore::open_exclusive(&path, OpenMode::Create(state_bytes(&state)), limits()).unwrap();
    drop(store);
    let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    let recovered = store.recover_current().unwrap();
    let mut restored = Snapshot::decode(VersionedBytes {
        version: SchemaVersion(recovered.state.schema()),
        bytes: BoundedBytes::new(
            recovered.state.as_slice().to_vec(),
            ByteLimit(4 * 1024 * 1024),
        )
        .unwrap(),
    })
    .unwrap();
    assert!(
        restored
            .piece_history
            .is_conflicted(first.signer, &first.piece)
    );
    assert!(
        restored
            .piece_history
            .is_conflicted(second.signer, &second.piece)
    );
    let reader = &mut restored.sole_conversation_mut().unwrap().reader;
    assert_eq!(
        reader.record_verified(&first.entries[0]),
        Installation::Duplicate
    );
    assert_eq!(reader.entry_forks(), 1);
}

#[test]
fn d_c10_both_entry_branches_are_signature_verifiable_after_erase_and_reopen() {
    d_c10_entry_fork_custody(true);
}

#[test]
fn d_c10_missing_first_body_retains_an_explicit_signed_hash_marker() {
    d_c10_entry_fork_custody(false);
}

fn d_c10_entry_fork_custody(archive_first: bool) {
    use kernel::Kernel;
    let now = wall(10 * 7200);
    let sender = fixture_identity(10);
    let observer = fixture_identity(20);
    let (writer, reader) = established_pair(12, 2, &sender, &observer, now);
    let cert = cert_digest(&sender.cert).unwrap();
    let mut branches = [
        (80, b"D-C10 signed branch one".as_slice()),
        (81, b"D-C10 signed branch two"),
    ]
    .map(|(tag, payload)| {
        let mut case = inner_case(18, 123);
        case.payload = payload;
        let boxed =
            authenticated_batch_variant(&writer, std::slice::from_ref(&case), tag, [tag; 32]);
        let opened = verify_open_entry(knowledge(&writer), &boxed, &[10], 18..19, 8).unwrap();
        let inner = InnerEnvelope {
            conv_id: [12; 32],
            position: case.position,
            parents: Vec::new(),
            ts: case.timestamp,
            body: EntryBody::content(payload.to_vec()),
            k_attested: 4,
            sender_sig: [0; 64],
        };
        let content_hash = airgraph_crypto::digest::body_hash(&inner.signed_preimage().unwrap());
        (boxed, opened.entries[0].entry_id, content_hash, payload)
    });
    branches.sort_by_key(|(boxed, _, _, _)| boxed.id());
    let [
        (first, first_id, first_hash, first_payload),
        (second, second_id, second_hash, second_payload),
    ] = &branches;
    let shelf = airgraph_core::tenant::Shelf::cut(0, [0; 32]).unwrap();
    let holder = Snapshot {
        held: vec![(shelf, first.clone(), now), (shelf, second.clone(), now)],
        ..Snapshot::default()
    };
    let root = tempfile::tempdir().unwrap();
    let conf = || NodeConfig {
        // Both branches are in one batch. Leave the second scanner outstanding
        // when the first commits, even when a PROCESS turn groups completions.
        max_counter_trials: 1,
        ..network_config(2, vec![peer(1).pointer])
    };
    let mut kernel = Kernel::new(
        root.path(),
        vec![network_config(1, vec![]), conf()],
        vec![holder, reader],
        now,
    );
    if archive_first {
        // Local ciphertext may already have custody independent of this reader's
        // tenant. Exercise the production hash-read seam against a real body.
        kernel
            .store(1)
            .write_box(
                airgraph_store::BoxHeader {
                    own_commit: None,
                    role: airgraph_store::BoxRole::Tenant,
                    protocol_id: first.id(),
                    shelf: [0; 34],
                    placement: [0; 34],
                    expires: (now.0 + airgraph_core::clock::TENANT_TTL).as_secs(),
                    conversation: None,
                    ring: [0; 9],
                },
                first.bytes(),
            )
            .unwrap();
    }
    kernel.command(0, Command::Start);
    kernel.until(|kernel| ready(kernel, 0));
    kernel.nodes[1].core.set_store_room(0, 1);
    kernel.command(1, Command::Start);
    kernel.until(|kernel| kernel.recovered(1).batch.completed.contains(first_id));
    let first_snapshot = kernel.store(1).recover_current().unwrap().state;
    let first_row = kernel.recovered(1);
    assert_eq!(first_row.batch.completed, BTreeSet::from([*first_id]));
    assert_eq!(first_row.batch.remaining, Some([second.id()].into()));
    assert!(first_row.batch.processing.contains_key(&second.id()));
    assert!(!first_row.batch.marker_durable);
    assert!(kernel.receipt_queued(1, first_row.transaction));
    assert_eq!(
        first_row.sole_conversation().unwrap().reader.entry_forks(),
        0
    );
    assert!(
        first_row.held.is_empty(),
        "read-only DATA must not create tenant custody"
    );
    assert!(!first_row.batch.processing.contains_key(&first.id()));
    assert_eq!(
        kernel.store(1).read_box_body(first.body_hash()).is_ok(),
        archive_first
    );
    assert!(
        !first_snapshot
            .as_slice()
            .windows(first_payload.len())
            .any(|bytes| bytes == *first_payload),
        "ordinary ingress must not store signed plaintext between sightings"
    );

    kernel.until(|kernel| kernel.recovered(1).batch.completed.contains(second_id));
    let second_row = kernel.recovered(1);
    assert_eq!(second_row.batch.number, first_row.batch.number);
    assert_eq!(second_row.batch.completed, [*first_id, *second_id].into());
    kernel.until_process_marker(1, 0);
    kernel.drain();
    assert!(kernel.recovered(1).certificate_burns.is_burned(&cert));
    assert!(!kernel.events.iter().any(|(owner, event)| {
        *owner == 1 && matches!(event, NodeEvent::PayloadConflict { .. })
    }));
    kernel.clock.wall = wall(12 * 7200);
    kernel.input(1, Input::ClockAdvanced);
    kernel.drain();
    kernel.restart(1, conf());
    let restored = kernel.recovered(1);
    assert!(
        knowledge(&restored)
            .row(&cert)
            .unwrap()
            .tip
            .as_ref()
            .unwrap()
            .epoch
            > 10
    );
    for boxed in [first, second] {
        assert!(matches!(
            verify_open_entry(knowledge(&restored), boxed, &[10], 18..19, 8),
            Err(ReceiveError::Unopenable)
        ));
    }
    let reader = &restored.sole_conversation().unwrap().reader;
    assert_eq!(reader.entry_forks(), 1);
    let saved = reader.value();
    let records = saved.array().unwrap()[0].array().unwrap();
    let [position] = records else {
        panic!("one fork position")
    };
    let rows = position.array().unwrap()[2].array().unwrap();
    assert_eq!(rows.len(), 2);
    for (digest, payload, available) in [
        (*first_hash, *first_payload, archive_first),
        (*second_hash, *second_payload, true),
    ] {
        let row = rows
            .iter()
            .map(|row| row.array().unwrap())
            .find(|row| row[0].fixed::<32>().unwrap() == digest)
            .expect("known signed hash");
        let evidence = row
            .get(5)
            .expect("explicit branch custody in the durable reader");
        if available {
            let [certificate, signed_inner] = evidence.array().unwrap() else {
                panic!("readable signed record")
            };
            let certificate = airgraph_wire::schema::DeviceCert::from_value(certificate).unwrap();
            verify_device_cert(&certificate).unwrap();
            assert_eq!(cert_digest(&certificate).unwrap(), cert);
            let bytes = signed_inner.bytes().unwrap();
            let decoded = InnerEnvelope::decode(bytes).unwrap();
            assert_eq!(decoded.encode().unwrap(), bytes);
            let signed = decoded.signed_preimage().unwrap();
            airgraph_crypto::sign::verify_strict(
                &certificate.device_pub,
                &signed,
                &decoded.sender_sig,
            )
            .unwrap();
            assert_eq!(airgraph_crypto::digest::body_hash(&signed), digest);
            assert_eq!(decoded.conv_id, [12; 32]);
            assert_eq!(
                decoded.position,
                Position {
                    epoch: 10,
                    counter: 18
                }
            );
            assert_eq!(decoded.body.as_content().unwrap(), payload);
        } else {
            assert_eq!(
                evidence,
                &Value::Bool(false),
                "known branch was unavailable"
            );
        }
    }
    let messages: Vec<_> = kernel
        .events
        .iter()
        .filter_map(|(owner, event)| match event {
            NodeEvent::Message { entry_id, .. } if *owner == 1 => Some(*entry_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        messages,
        [*first_id],
        "evidence gathering must not deliver either branch again"
    );
}

#[test]
fn genuine_census_exact_key_cohort_dedup_and_persistent_marker() {
    use airgraph_core::census::*;
    use airgraph_core::tenant::Shelf;
    let boxed = make_heartbeat(3, 5, &mut FixedEntropy(44)).unwrap();
    let key = boxed.placement().key();
    assert_eq!(open_heartbeat(&boxed, 3, key).unwrap().1, 5);
    assert!(open_heartbeat(&boxed, 2, key).is_err());
    let mut wrong = key;
    wrong[0] ^= 0x80;
    assert!(open_heartbeat(&boxed, 3, wrong).is_err());
    let read = Shelf::new(5, key).unwrap();
    let mut state = CensusState::default();
    assert!(!state.observe_box(3, read, &boxed, 2));
    // Even a wrong-cohort box registers the shelf read; the core calendar
    // closes that sample before dispatching the next epoch's DATA.
    let result = state.finalize(4).unwrap();
    assert_eq!(result.cohort, 2);
    assert_eq!(result.estimate(), (&[0][..], 1));
    assert!(state.observe_box(4, read, &boxed, 2));
    assert!(!state.observe_box(4, read, &boxed, 2));
    assert!(state.finalize(4).is_none());
    let result = state.finalize(5).unwrap();
    assert_eq!(result.cohort, 3);
    assert_eq!(result.estimate(), (&[32][..], 1));
    state.memory.record_committed(3);
    state.records.push(HeartbeatRecord {
        cohort: 3,
        boxed: boxed.clone(),
        received: wall(3 * 64 * 3600 + 100),
        released: false,
    });
    let restored = CensusState::restore(&state.value()).unwrap();
    assert!(restored.memory.blocks_post(3));
    assert_eq!(restored.records[0].boxed.bytes(), boxed.bytes());
    assert_eq!(restored.records[0].read_shelf().unwrap().depth(), 4);
    let span = airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600;
    let chosen = heartbeat_moment(wall(3 * span), 3, &mut FixedEntropy(0))
        .unwrap()
        .unwrap();
    assert!(chosen > wall(3 * span));
    assert!(chosen < wall(4 * span));
    assert_eq!(
        heartbeat_moment(wall(4 * span), 3, &mut FixedEntropy(0)).unwrap(),
        None
    );
}

#[test]
fn node_census_persists_once_then_pulls_before_merge_and_survives_pointer_rejoin() {
    use kernel::Kernel;
    let root = tempfile::tempdir().unwrap();
    let span = airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600;
    let mut kernel = Kernel::new(
        root.path(),
        vec![network_config(1, Vec::new())],
        vec![Snapshot::default()],
        wall(span + 1),
    );
    kernel.command(0, Command::Start);
    kernel.until(|kernel| ready(kernel, 0));
    kernel.until(|kernel| kernel.recovered(0).census.memory.blocks_post(1));
    let state = kernel.recovered(0);
    let exact = state.census.records[0].boxed.bytes().to_vec();
    let id = state.census.records[0].boxed.id();
    assert!(!state.census.records[0].released);
    kernel.until(|kernel| {
        kernel
            .recovered(0)
            .held
            .iter()
            .any(|(_, boxed, _)| boxed.id() == id)
    });
    let original = kernel.nodes[0].core.context_for(context().ring).unwrap();
    kernel.input(
        0,
        observed_pointer_input(original, peer(1).pointer).unwrap(),
    );
    kernel.input(
        0,
        observed_pointer_input(original, peer(3).pointer).unwrap(),
    );
    kernel.until(|kernel| kernel.nodes[0].core.context_for(context().ring) != Some(original));
    let before = kernel.events.len();
    kernel.until(|kernel| {
        kernel.events[before..]
            .iter()
            .any(|(owner, event)| *owner == 0 && matches!(event, NodeEvent::LocalReady { .. }))
    });
    let state = kernel.recovered(0);
    assert_eq!(state.census.records.len(), 1);
    assert_eq!(state.census.records[0].boxed.bytes(), exact);
    assert!(state.census.memory.blocks_post(1));
    kernel.restart(0, network_config(3, Vec::new()));
    kernel.command(0, Command::Start);
    let before = kernel.events.len();
    kernel.until(|kernel| {
        kernel.events[before..]
            .iter()
            .any(|(owner, event)| *owner == 0 && matches!(event, NodeEvent::LocalReady { .. }))
    });
    let state = kernel.recovered(0);
    assert_eq!(state.census.records.len(), 1);
    assert_eq!(state.census.records[0].boxed.bytes(), exact);
}

#[test]
fn deposit_batch_replies_once_after_durable_and_duplicate_batch_does_not_write() {
    use airgraph_core::directory::Directory;
    use airgraph_wire::recognition::{fingerprint_from_digest, set_fingerprint_preimage};
    use airgraph_wire::schema::{Response, Verb};
    use kernel::{Kernel, Trace};

    let (_, first) = commit(b"first deposit", 1);
    let (_, second) = commit(b"second deposit", 2);
    let shelf = first.boxed.placement();
    assert_eq!(shelf, second.boxed.placement());
    assert_ne!(first.boxed.id(), second.boxed.id());
    let snapshot = fingerprint_from_digest(
        hash_canonical(&set_fingerprint_preimage([
            first.boxed.id(),
            second.boxed.id(),
        ]))
        .unwrap(),
    );
    let deposit = Verb::Deposit {
        shelf: shelf.placement(),
        epoch: 0,
        snapshot,
        boxes: vec![first.boxed.bytes().to_vec(), second.boxed.bytes().to_vec()],
    };
    let mut holder = network_config(1, Vec::new());
    // Ancestor copying has its own harness case.
    holder.read_depth = shelf.depth();
    holder.minimum_depth = shelf.depth();
    let capacity = holder.deposit_capacity;
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(
        root.path(),
        vec![holder, network_config(2, Vec::new())],
        vec![Snapshot::default(), Snapshot::default()],
        wall(72000),
    );
    for node in 0..2 {
        kernel.command(node, Command::Start);
    }
    kernel.until(|kernel| ready(kernel, 0) && ready(kernel, 1));
    kernel.drain();

    let cut = kernel.trace.len();
    let request = kernel.request(1, 0, deposit.clone());
    let reply = |request: NetworkMetadata| {
        (
            0,
            NetworkMetadata {
                origin: request.recipient,
                recipient: request.origin,
                ..request
            },
            Response::Accepted,
        )
    };
    kernel.until(|kernel| {
        kernel.trace[cut..].iter().any(|step| {
            matches!(
                step,
                Trace::Durable {
                    node: 0,
                    operation: "replace"
                }
            )
        })
    });
    // The write is real, but its Durable input is still queued at this cut.
    assert!(
        kernel.replies.is_empty(),
        "reply preceded the Durable input"
    );
    kernel.drain();
    assert_eq!(
        kernel.replies,
        [reply(request)],
        "one reply for both new boxes"
    );

    let persisted = kernel.recovered(0);
    let directory = Directory::restore(&persisted.indexers[0].1, 16, 128, capacity).unwrap();
    let held = directory.held_deposits(shelf);
    assert_eq!(held.len(), 2);
    for entry in [&first, &second] {
        assert!(
            held.iter()
                .any(|boxed| boxed.bytes() == entry.boxed.bytes())
        );
    }

    kernel.replies.clear();
    let cut = kernel.trace.len();
    let duplicate = kernel.request(1, 0, deposit);
    assert_ne!(request.request, duplicate.request);
    kernel.drain();
    assert_eq!(
        kernel.replies,
        [reply(duplicate)],
        "one reply for both duplicates"
    );
    assert!(
        !kernel.trace[cut..]
            .iter()
            .any(|step| matches!(step, Trace::Durable { node: 0, .. }))
    );
    assert_eq!(kernel.recovered(0).transaction, persisted.transaction);
}

#[test]
fn node_acceptor_copies_same_paid_bytes_upward_without_tenant_acquisition() {
    use airgraph_core::directory::Directory;
    use airgraph_wire::recognition::{fingerprint_from_digest, set_fingerprint_preimage};
    use airgraph_wire::schema::Verb;
    use kernel::Kernel;
    let (_, entry) = commit(b"mailbox", 1);
    let root = tempfile::tempdir().unwrap();
    let mut first = network_config(1, Vec::new());
    first.rings[0].pointer = "192.0.2.1:1700".parse().unwrap();
    let mut second = network_config(2, vec![first.rings[0].pointer]);
    second.rings[0].pointer = "192.0.2.65:1700".parse().unwrap();
    let mut third = network_config(3, vec![first.rings[0].pointer]);
    third.rings[0].pointer = "192.0.2.129:1700".parse().unwrap();
    let mut kernel = Kernel::new(
        root.path(),
        vec![first, second, third],
        vec![
            Snapshot::default(),
            Snapshot::default(),
            Snapshot::default(),
        ],
        wall(72000),
    );
    for node in 0..3 {
        kernel.command(node, Command::Start);
    }
    kernel.until(|kernel| (0..3).all(|node| ready(kernel, node)));
    let placement = entry.boxed.placement();
    let snapshot = fingerprint_from_digest(
        hash_canonical(&set_fingerprint_preimage([entry.boxed.id()])).unwrap(),
    );
    kernel.request(
        2,
        0,
        Verb::Deposit {
            shelf: placement.placement(),
            snapshot,
            epoch: 0,
            boxes: vec![entry.boxed.bytes().to_vec()],
        },
    );
    kernel.until(|kernel| {
        let state = kernel.recovered(1);
        state.indexers.iter().any(|(_, value)| {
            let directory = Directory::restore(value, 16, 128, 16 * 1024 * 1024).unwrap();
            placement.ancestors(0).iter().skip(1).all(|shelf| {
                directory
                    .held_deposits(*shelf)
                    .iter()
                    .any(|boxed| boxed.bytes() == entry.boxed.bytes())
            })
        })
    });
    for node in [0, 1] {
        let state = kernel.recovered(node);
        assert!(state.held.is_empty());
        let directory =
            Directory::restore(&state.indexers[0].1, 16, 128, 16 * 1024 * 1024).unwrap();
        assert_eq!(directory.used(), entry.boxed.bytes().len());
        for shelf in placement.ancestors(0).into_iter().skip(1) {
            let listing = directory.index(shelf, 0).unwrap();
            assert!(listing.entries.is_empty());
            assert!(listing.holder.is_some());
        }
    }
}

#[test]
fn retained_seed_pointers_restore_without_old_book_authority() {
    use airgraph_core::recovery::SavedRing;
    let state = Snapshot {
        rings: vec![SavedRing {
            context: context(),
            peer: peer(1),
            epoch: 0,
            seeds: vec![peer(9).pointer],
        }],
        ..Snapshot::default()
    };
    let restored = Snapshot::decode(state.encode(ByteLimit(4096)).unwrap()).unwrap();
    let saved = &restored.rings[0];
    let ring = airgraph_core::ring::Ring::restore(
        saved.context,
        saved.peer,
        saved.epoch,
        saved.seeds.clone(),
        16,
        false,
    );
    assert_eq!(ring.peer(), peer(1));
    assert_eq!(ring.seeds(), &[peer(9).pointer]);
    assert!(ring.book().contacts().is_empty());
}

#[test]
fn clock_progress_prunes_old_bundle_roots_and_keeps_listener_and_writer_live() {
    let mut state = snapshot(7);
    let original_bundle = knowledge(&state).encoded().unwrap().to_vec();
    let fingerprint = knowledge(&state).bundle_fingerprint().unwrap();
    let target = wall(93 * 7200 + 1);
    let knowledge = &mut state.sole_conversation_mut().unwrap().knowledge;
    for _ in 0..8 {
        knowledge.advance_clock(target, 4).unwrap();
    }
    assert_eq!(knowledge.writers[0].tip.as_ref().unwrap().epoch, 29);
    assert!(knowledge.encoded().is_none());
    for _ in 0..24 {
        author_mut(&mut state).advance_clock(93, 4).unwrap();
    }
    assert_eq!(author(&state).tip.epoch, 93);
    let state = Snapshot::decode(state.encode(ByteLimit(4 * 1024 * 1024)).unwrap()).unwrap();
    let knowledge = &state.sole_conversation().unwrap().knowledge;
    assert!(knowledge.encoded().is_none());
    assert_eq!(knowledge.writers[0].tip.as_ref().unwrap().epoch, 29);
    assert!(
        knowledge.writers[0]
            .tip
            .as_ref()
            .unwrap()
            .advance(28, 4)
            .is_err()
    );
    assert_eq!(
        verify_import_bundle(&original_bundle, fingerprint, Some(knowledge)).unwrap_err(),
        IdentityError::Stale
    );
    let boxed = authenticated_batch(
        &state,
        &[InnerCase {
            key_counter: 0,
            position: Position {
                epoch: 93,
                counter: 0,
            },
            timestamp: 1,
            payload: b"past first derive window",
            bad_signature: false,
        }],
    );
    let opened = verify_open_entry(knowledge, &boxed, &[93, 92], 0..4, 64).unwrap();
    assert_eq!(
        opened.entries[0].content().unwrap(),
        b"past first derive window"
    );
}

#[test]
fn c06_authenticated_piece_evidence_survives_even_when_the_inner_signature_fails() {
    let writer = snapshot(7);
    let mut invalid = inner_case(0, 100);
    invalid.bad_signature = true;
    let boxed = authenticated_batch(&writer, &[invalid]);
    assert_eq!(
        verify_open_entry(knowledge(&writer), &boxed, &[10], 0..1, 8).err(),
        Some(ReceiveError::InnerSignature)
    );
    let shelf = airgraph_core::tenant::Shelf::cut(4, boxed.placement().key()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut kernel = c06_body_probe(root.path(), listener(&writer), (shelf, boxed.clone()));
    c06_assert_probe_receipt(&mut kernel, &writer);
    assert_eq!(
        kernel.recovered(0).batch.remaining,
        Some([boxed.id()].into())
    );
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c06_arrivals(&kernel.events), [([71; 32], 0, 1, 0)]);
    assert!(c07_completions(&kernel.events).is_empty());
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
    );
    let saved = kernel.recovered(0);
    let signer = knowledge(&writer).writers[0].cert.device_pub;
    assert!(saved.piece_history.has_sighting(signer, [71; 32], 0));
}

fn c06_config() -> NodeConfig {
    NodeConfig {
        rings: vec![],
        ..config()
    }
}

// Return after the real file-store write made by the body probe, but before
// delivering its receipt or firing any scanner deadline.
fn c06_body_probe(
    root: &std::path::Path,
    mut state: Snapshot,
    (shelf, boxed): (airgraph_core::tenant::Shelf, VerifiedBox),
) -> kernel::Kernel {
    let now = wall(72000);
    let body = boxed.id();
    state.held.push((shelf, boxed, now));
    let mut kernel = kernel::Kernel::new(root, vec![c06_config()], vec![state], now);
    kernel.command(0, Command::Start);
    kernel.until(|k| k.recovered(0).batch.remaining == Some([body].into()));
    kernel.drain();
    let sealed = kernel.recovered(0);
    let probe = kernel.hold_due_calendar(0);
    kernel.release_deadline(0, probe);
    kernel.fire(0, probe);
    assert!(kernel.step_queued());
    let probed = kernel.recovered(0);
    assert!(probed.transaction.0 > sealed.transaction.0);
    assert!(kernel.receipt_queued(0, probed.transaction));
    assert!(probed.batch.completed.is_empty());
    assert!(!probed.batch.marker_durable);
    assert_eq!(kernel.journal_marker(0), None);
    assert!(
        c06_arrivals(&kernel.events).is_empty(),
        "signal before probe receipt"
    );
    kernel
}

fn c06_arrivals(events: &[(usize, NodeEvent)]) -> Vec<([u8; 32], u64, u64, u8)> {
    events
        .iter()
        .filter_map(|(node, event)| match (node, event) {
            (
                0,
                NodeEvent::PieceArrived {
                    blob_ref,
                    index,
                    count,
                    kind,
                },
            ) => Some((*blob_ref, *index, *count, *kind)),
            _ => None,
        })
        .collect()
}

fn c06_assert_probe_receipt(kernel: &mut kernel::Kernel, writer: &Snapshot) {
    let transaction = kernel.recovered(0).transaction;
    kernel.input_next(0, Input::Durable(TransactionId(transaction.0 + 1)));
    assert!(kernel.step_queued());
    assert!(
        c06_arrivals(&kernel.events).is_empty(),
        "wrong receipt emitted signal"
    );
    assert!(kernel.receipt_queued(0, transaction));
    assert!(kernel.step_queued());
    assert_eq!(
        c06_arrivals(&kernel.events),
        [([71; 32], 0, 1, 0)],
        "matching probe receipt must emit exactly one arrival before scanner or marker"
    );
    assert!(kernel.recovered(0).piece_history.has_sighting(
        knowledge(writer).writers[0].cert.device_pub,
        [71; 32],
        0
    ));
    assert_eq!(kernel.journal_marker(0), None);
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
    );
}

#[test]
fn c06_piece_arrival_when_retained_tip_cannot_derive_the_seal_epoch() {
    let writer = snapshot(7);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 100)]);
    verify_open_entry(knowledge(&writer), &boxed, &[10], 0..1, 8).unwrap();
    let mut state = listener(&writer);
    let retained = &mut state.sole_conversation_mut().unwrap().knowledge;
    let row = &mut retained.writers[0];
    row.tip = Some(row.tip.as_ref().unwrap().advance(11, 1).unwrap());
    // The store checks the runtime fields against the original bundle. Use
    // a real bundle with the later tip and the same roster, seal and clock.
    let bundle = sign_knowledge_bundle(
        retained.conv_id,
        retained.generation,
        &retained.secret,
        retained.clock,
        &retained.writers,
        &author(&writer).identity.local.device_seed,
        100,
    )
    .unwrap();
    *retained =
        verify_import_bundle(&bundle, retained.bundle_fingerprint().unwrap(), None).unwrap();
    assert_eq!(
        verify_open_entry(knowledge(&state), &boxed, &[10], 0..1, 8).err(),
        Some(ReceiveError::Unopenable)
    );
    let root = tempfile::tempdir().unwrap();
    let mut kernel = c06_body_probe(root.path(), state, (boxed.placement(), boxed));
    c06_assert_probe_receipt(&mut kernel, &writer);
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c06_arrivals(&kernel.events), [([71; 32], 0, 1, 0)]);
    assert!(c07_completions(&kernel.events).is_empty());
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
    );
}

#[test]
fn c06_readable_piece_arrives_once_before_its_message() {
    let writer = snapshot(7);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let opened = verify_open_entry(knowledge(&writer), &boxed, &[10], 0..1, 8).unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut kernel = c06_body_probe(root.path(), listener(&writer), (boxed.placement(), boxed));
    c06_assert_probe_receipt(&mut kernel, &writer);
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c06_arrivals(&kernel.events), [([71; 32], 0, 1, 0)]);
    c06_assert_one_message(&kernel, &opened);
}

fn c07_completions(events: &[(usize, NodeEvent)]) -> Vec<[u8; 32]> {
    events
        .iter()
        .filter_map(|(node, event)| match (node, event) {
            (0, NodeEvent::PayloadComplete { blob_ref }) => Some(*blob_ref),
            _ => None,
        })
        .collect()
}

fn c07_scan_cut(kernel: &mut kernel::Kernel, entries: &BTreeSet<[u8; 32]>) -> TransactionId {
    kernel.until(|k| installed_entry_ids(&k.recovered(0)) == *entries);
    let state = kernel.recovered(0);
    assert!(kernel.receipt_queued(0, state.transaction));
    assert!(!state.batch.marker_durable);
    assert_eq!(kernel.journal_marker(0), None);
    assert!(c07_completions(&kernel.events).is_empty());
    state.transaction
}

fn c07_assert_scan_signal(kernel: &mut kernel::Kernel, scan: TransactionId) {
    kernel.input_next(0, Input::Durable(TransactionId(scan.0 + 1)));
    assert!(kernel.step_queued());
    assert!(kernel.receipt_queued(0, scan));
    assert!(c07_completions(&kernel.events).is_empty());
    assert!(kernel.step_queued());
    assert_eq!(kernel.journal_marker(0), None);
    assert_eq!(
        c07_completions(&kernel.events),
        [[71; 32]],
        "matching scanner receipt before marker"
    );
    kernel.input_next(0, Input::Durable(scan));
    kernel.drain();
    assert_eq!(c07_completions(&kernel.events), [[71; 32]]);
}

#[test]
fn c07_valid_piece_completes_on_matching_durable_scan_not_probe_or_marker() {
    let writer = snapshot(7);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let opened = verify_open_entry(knowledge(&writer), &boxed, &[10], 0..1, 8).unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut kernel = c06_body_probe(root.path(), listener(&writer), (boxed.placement(), boxed));
    c06_assert_probe_receipt(&mut kernel, &writer);
    assert!(c07_completions(&kernel.events).is_empty());
    let scan = c07_scan_cut(&mut kernel, &[opened.entries[0].entry_id].into());
    c07_assert_scan_signal(&mut kernel, scan);
    c06_assert_one_message(&kernel, &opened);
}

#[test]
fn c08_first_sibling_is_durable_before_the_second_slot_opens() {
    let writer = snapshot(7);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 100), inner_case(1, 101)]);
    let opened = verify_open_entry(knowledge(&writer), &boxed, &[10], 0..2, 8).unwrap();
    let mut state = listener(&writer);
    state.held.push((boxed.placement(), boxed, wall(72000)));
    let config = NodeConfig {
        max_counter_trials: 1,
        ..c06_config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = kernel::Kernel::new(root.path(), vec![config], vec![state], wall(72000));
    kernel.command(0, Command::Start);
    kernel.until(|k| !c06_arrivals(&k.events).is_empty());
    kernel.drain();
    assert_eq!(c06_arrivals(&kernel.events), [([71; 32], 0, 1, 0)]);
    let partial = kernel.hold_due_calendar(0);
    kernel.release_deadline(0, partial);
    kernel.fire(0, partial);
    assert!(kernel.step_queued());
    let partial = kernel.recovered(0);
    assert_eq!(
        installed_entry_ids(&partial),
        BTreeSet::from([opened.entries[0].entry_id])
    );
    assert!(kernel.receipt_queued(0, partial.transaction));
    assert!(c08_message_counters(&kernel).is_empty());
    kernel.drain();
    assert_eq!(
        c08_message_counters(&kernel),
        [0],
        "only the matching partial receipt releases the first entry"
    );
    assert!(c07_completions(&kernel.events).is_empty());
    let scan = c07_scan_cut(
        &mut kernel,
        &opened.entries.iter().map(|e| e.entry_id).collect(),
    );
    c07_assert_scan_signal(&mut kernel, scan);
    assert_eq!(c08_message_counters(&kernel), [0, 1]);
}

fn c08_message_counters(kernel: &kernel::Kernel) -> Vec<u64> {
    kernel
        .events
        .iter()
        .filter_map(|(owner, event)| match event {
            NodeEvent::Message { position, .. } if *owner == 0 => Some(position.counter),
            _ => None,
        })
        .collect()
}

fn message_order_boxes(writer: &Snapshot, counters_by_box_id: &[u64]) -> Vec<VerifiedBox> {
    // Select one fixture from each disjoint box-ID band so the input
    // permutation is independent of the order in which START finds the boxes.
    let band_count = counters_by_box_id.len();
    counters_by_box_id
        .iter()
        .enumerate()
        .map(|(band, &counter)| {
            (1..=200u8)
                .map(|tag| {
                    let mut blob_ref = [tag; 32];
                    blob_ref[0] = counter as u8;
                    authenticated_batch_variant(writer, &[inner_case(counter, 1)], tag, blob_ref)
                })
                .find(|boxed| usize::from(boxed.id()[0]) * band_count / 256 == band)
                .expect("a deterministic box ID in the requested fixture band")
        })
        .collect()
}

fn message_order_reader(
    mut state: Snapshot,
    boxes: Vec<VerifiedBox>,
    max_counter_trials: u64,
    root: &std::path::Path,
) -> kernel::Kernel {
    let now = wall(72000);
    state.held.extend(
        boxes
            .into_iter()
            .map(|boxed| (boxed.placement(), boxed, now)),
    );
    let config = NodeConfig {
        max_counter_trials,
        ..c06_config()
    };
    let mut kernel = kernel::Kernel::new(root, vec![config], vec![state], now);
    kernel.command(0, Command::Start);
    kernel
}

#[test]
fn message_order_lower_counter_precedes_box_that_could_open_first() {
    let writer = snapshot(7);
    let boxes = message_order_boxes(&writer, &[4, 1]);
    let root = tempfile::tempdir().unwrap();
    let mut kernel = message_order_reader(listener(&writer), boxes, 5, root.path());
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c08_message_counters(&kernel), [1, 4]);
}

#[test]
fn message_order_four_single_entry_boxes_follow_one_writer() {
    let writer = snapshot(7);
    let boxes = message_order_boxes(&writer, &[1, 3, 2, 0]);
    let root = tempfile::tempdir().unwrap();
    let mut kernel = message_order_reader(listener(&writer), boxes, 16, root.path());
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c08_message_counters(&kernel), [0, 1, 2, 3]);
}

#[test]
fn message_order_an_unopened_slot_does_not_block_another_writer() {
    let now = wall(72000);
    let a = fixture_identity(10);
    let b = fixture_identity(20);
    let (mut writer_a, writer_b) = established_pair(12, 2, &a, &b, now);
    let mut boxes = message_order_boxes(&writer_a, &[1, 0]);
    boxes.extend(message_order_boxes(&writer_b, &[1, 0]));
    let mut unresolved = inner_case(2, 1);
    unresolved.key_counter = u64::MAX;
    let unreadable = authenticated_batch_variant(&writer_a, &[unresolved], 90, [230; 32]);
    let unreadable_id = unreadable.id();
    boxes.push(unreadable);
    writer_a.sole_conversation_mut().unwrap().author = None;
    let root = tempfile::tempdir().unwrap();
    let mut kernel = message_order_reader(writer_a, boxes, 6, root.path());
    kernel.until(|k| c08_message_counters(k).len() == 4);
    for writer in [a, b] {
        let cert = cert_digest(&writer.cert).unwrap();
        let counters: Vec<_> = kernel
            .events
            .iter()
            .filter_map(|(_, event)| match event {
                NodeEvent::Message {
                    author_cert,
                    position,
                    ..
                } if *author_cert == cert => Some(position.counter),
                _ => None,
            })
            .collect();
        assert_eq!(counters, [0, 1]);
    }
    assert!(
        kernel
            .recovered(0)
            .batch
            .remaining
            .unwrap()
            .contains(&unreadable_id)
    );
    assert_eq!(kernel.journal_marker(0), None);
}

#[test]
fn c10_missing_parent_is_durable_without_blocking_delivery() {
    let writer = snapshot(7);
    let conv = knowledge(&writer).conv_id;
    let parent_box = authenticated_batch_variant(&writer, &[inner_case(0, 99)], 81, [72; 32]);
    let parent = verify_open_entry(knowledge(&writer), &parent_box, &[10], 0..1, 8)
        .unwrap()
        .entries[0]
        .entry_id;
    let boxed =
        authenticated_batch_with_parents(&writer, &[inner_case(3, 100)], 80, [71; 32], &[parent]);
    let root = tempfile::tempdir().unwrap();
    let mut kernel = c06_body_probe(root.path(), listener(&writer), (boxed.placement(), boxed));
    c06_assert_probe_receipt(&mut kernel, &writer);
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c08_message_counters(&kernel), [3]);
    kernel.restart(0, c06_config());
    assert_eq!(kernel.nodes[0].core.missing_parents(conv), [parent]);

    let mut recovered = kernel.recovered(0);
    recovered
        .held
        .push((parent_box.placement(), parent_box, wall(72000)));
    let later_root = tempfile::tempdir().unwrap();
    let mut later = kernel::Kernel::new(
        later_root.path(),
        vec![c06_config()],
        vec![recovered],
        wall(72000),
    );
    later.command(0, Command::Start);
    later.until(|k| c08_message_counters(k).contains(&0));
    later.drain();
    assert!(later.nodes[0].core.missing_parents(conv).is_empty());
    later.restart(0, c06_config());
    assert!(later.nodes[0].core.missing_parents(conv).is_empty());
}

#[test]
fn ea4_batch_policy_defers_the_first_durable_publish() {
    let state = snapshot(7);
    let conv = knowledge(&state).conv_id;
    let root = tempfile::tempdir().unwrap();
    let mut kernel = kernel::Kernel::new(root.path(), vec![config()], vec![state], wall(72000));
    let bytes = encode_canonical(&Value::Array(vec![
        Value::Uint(10),
        b(&conv),
        Value::Array(vec![Value::Uint(2), Value::Uint(3), Value::Uint(60)]),
    ]));
    let limit = ByteLimit(bytes.len());
    kernel.input(
        0,
        Input::Command(CommandEnvelope {
            id: CommandId(100),
            body: VersionedBytes {
                version: COMMAND_SCHEMA,
                bytes: BoundedBytes::new(bytes, limit).unwrap(),
            },
        }),
    );
    kernel.drain_current();
    kernel.command(
        0,
        Command::PublishTo {
            conv_id: conv,
            payload: b"first".to_vec(),
        },
    );
    kernel.drain_current();
    let state = kernel.recovered(0);
    assert!(author(&state).high_water().is_none());
    assert!(state.outbox.is_empty());
    assert!(state.held.is_empty());
}

#[test]
fn c22_forget_erases_only_the_named_listener() {
    let known = snapshot(7);
    let other = snapshot_for(8, [8; 32]);
    let forgotten = knowledge(&known).conv_id;
    let retained = knowledge(&other).conv_id;
    let now = wall(72000);
    let boxed = authenticated_batch(
        &known,
        &[inner_case(0, 1), inner_case(1, 2), inner_case(2, 3)],
    );
    let body = boxed.id();
    let mut state = listener(&known);
    state
        .conversations
        .append(&mut listener(&other).conversations);
    state.batch.number = 1;
    state.batch.remaining = Some([body].into());
    state.batch.processing.insert(body, (boxed.clone(), now));
    state.held.push((boxed.placement(), boxed, now));
    let config = || NodeConfig {
        max_counter_trials: 1,
        ..c06_config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = kernel::Kernel::new(root.path(), vec![config()], vec![state], now);
    kernel.command(0, Command::Start);
    kernel.until(|k| c08_message_counters(k) == [0]);
    let cut = kernel.events.len();
    assert!(kernel.recovered(0).batch.processing.contains_key(&body));
    assert!(kernel.recovered(0).acknowledged.is_empty());

    let bytes = encode_canonical(&Value::Array(vec![
        Value::Uint(9),
        Value::Bytes(forgotten.to_vec()),
    ]));
    kernel.input_next(
        0,
        Input::Command(CommandEnvelope {
            id: CommandId(44),
            body: VersionedBytes {
                version: COMMAND_SCHEMA,
                bytes: BoundedBytes::new(bytes, ByteLimit(64)).unwrap(),
            },
        }),
    );
    kernel.until(|k| !k.recovered(0).conversations.contains_key(&forgotten));
    assert!(kernel.events[cut..].is_empty());
    kernel.drain_current();
    assert!(kernel.events[cut..].iter().any(|(_, event)| {
        matches!(event, NodeEvent::ConversationForgotten { conv_id } if *conv_id == forgotten)
    }));
    assert_eq!(c08_message_counters(&kernel), [0]);
    let mut state = kernel.recovered(0);
    assert!(state.conversations.contains_key(&retained));
    assert!(!state.batch.processing.contains_key(&body));
    assert!(state.held.iter().any(|(_, boxed, _)| boxed.id() == body));
    let next = authenticated_batch_variant(&other, &[inner_case(0, 4)], 85, [81; 32]);
    state.held.push((next.placement(), next, now));
    let reopened = tempfile::tempdir().unwrap();
    let mut later = kernel::Kernel::new(reopened.path(), vec![config()], vec![state], now);
    later.command(0, Command::Start);
    later.until(|k| c08_message_counters(k) == [0]);
    assert!(later.events.iter().all(|(_, event)| {
        !matches!(event, NodeEvent::Message { conv_id, .. } if *conv_id != retained)
    }));
}

#[test]
fn c08_bad_inner_signature_does_not_abort_verified_siblings() {
    let writer = snapshot(7);
    let mut malformed = inner_case(1, 101);
    malformed.bad_signature = true;
    let boxed = authenticated_batch(
        &writer,
        &[inner_case(0, 100), malformed, inner_case(2, 102)],
    );
    let root = tempfile::tempdir().unwrap();
    let mut kernel = c06_body_probe(root.path(), listener(&writer), (boxed.placement(), boxed));
    c06_assert_probe_receipt(&mut kernel, &writer);
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c08_message_counters(&kernel), [0, 2]);
    assert_eq!(c07_completions(&kernel.events), [[71; 32]]);
    assert_eq!(installed_entry_ids(&kernel.recovered(0)).len(), 2);
}

#[test]
fn c08_partial_processing_custody_and_original_receipt_survive_reopen() {
    let now = wall(72000);
    let writer = snapshot(7);
    let boxed = authenticated_batch(
        &writer,
        &[inner_case(0, 100), inner_case(1, 101), inner_case(2, 102)],
    );
    let id = boxed.id();
    let opened = verify_open_entry(knowledge(&writer), &boxed, &[10], 0..3, 8).unwrap();
    let first = opened.entries[0].entry_id;
    let mut state = listener(&writer);
    state.batch.number = 1;
    state.batch.remaining = Some([id].into());
    state.batch.processing.insert(id, (boxed, now));
    let config = || NodeConfig {
        max_counter_trials: 1,
        ..c06_config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = kernel::Kernel::new(root.path(), vec![config()], vec![state], now);
    kernel.command(0, Command::Start);
    kernel.until(|k| k.recovered(0).batch.completed.contains(&first));
    let cut = kernel.recovered(0);
    assert_eq!(cut.batch.completed, BTreeSet::from([first]));
    assert!(kernel.receipt_queued(0, cut.transaction));
    assert_eq!(cut.batch.remaining, Some([id].into()));
    assert!(cut.batch.processing.contains_key(&id));
    assert_eq!(kernel.journal_marker(0), None);
    assert!(c08_message_counters(&kernel).is_empty());
    assert!(c07_completions(&kernel.events).is_empty());

    // Crash before the original partial receipt can release the Message.
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(c08_message_counters(&kernel), [0, 1, 2]);
    assert_eq!(c07_completions(&kernel.events), [[71; 32]]);
    assert!(!kernel.recovered(0).batch.processing.contains_key(&id));
}

#[test]
fn c09_process_orders_reversed_members_and_preserves_nonconsecutive_siblings() {
    let writer = snapshot(7);
    for (higher, completions) in [(1, vec![[71; 32]]), (2, Vec::new())] {
        let boxed = authenticated_batch(&writer, &[inner_case(higher, 100), inner_case(0, 101)]);
        let root = tempfile::tempdir().unwrap();
        let mut kernel = c06_body_probe(root.path(), listener(&writer), (boxed.placement(), boxed));
        c06_assert_probe_receipt(&mut kernel, &writer);
        kernel.until_process_marker(0, 0);
        kernel.drain();
        assert_eq!(c08_message_counters(&kernel), [0, higher]);
        assert_eq!(c07_completions(&kernel.events), completions);

        let since = kernel.trace.len();
        kernel.restart(0, c06_config());
        kernel.command(0, Command::Start);
        kernel.drain_current();
        assert_eq!(
            kernel.first_process_marker(0, since).is_some(),
            higher == 2,
            "only the consecutive piece is covered and skips PROCESS on reopen"
        );
    }
}

#[test]
fn c07_exact_and_rewrapped_duplicates_are_silent_but_distinct_payload_completes() {
    let writer = snapshot(7);
    let original = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let mut frame = BoxFrame::decode(original.bytes()).unwrap();
    let new_outer = Secret::new([121; 32]);
    frame.outer_key = public_key(&new_outer);
    frame.outer_sig = sign(&new_outer, &frame.wire_piece);
    frame.proof = mine_outer_postage(&frame).unwrap();
    let rewrapped = VerifiedBox::verify(frame.encode(), original.placement()).unwrap();
    assert_eq!(rewrapped.id(), original.id());
    assert_ne!(rewrapped.body_hash(), original.body_hash());
    let distinct = authenticated_batch_variant(&writer, &[inner_case(0, 100)], 83, [72; 32]);
    let mut state = listener(&writer);
    let mut completions = Vec::new();
    let mut messages = Vec::new();
    for boxed in [original.clone(), original, rewrapped, distinct] {
        state.held = vec![(boxed.placement(), boxed, wall(72000))];
        let root = tempfile::tempdir().unwrap();
        let mut k = kernel::Kernel::new(root.path(), vec![c06_config()], vec![state], wall(72000));
        k.command(0, Command::Start);
        k.drain_current();
        completions.push(c07_completions(&k.events));
        messages.push(
            k.events
                .iter()
                .filter_map(|(_, event)| match event {
                    NodeEvent::Message { entry_id, .. } => Some(*entry_id),
                    _ => None,
                })
                .collect::<Vec<_>>(),
        );
        if let Some(entry_id) = messages[0].first() {
            k.command(
                0,
                Command::Acknowledge {
                    entry_id: *entry_id,
                },
            );
            k.drain();
        }
        state = k.recovered(0);
        assert!(state.batch.marker_durable);
        assert_eq!(installed_entry_ids(&state).len(), 1);
    }
    assert_eq!(
        messages.iter().map(Vec::len).collect::<Vec<_>>(),
        [1, 0, 0, 0]
    );
    assert_eq!(
        completions,
        [vec![[71; 32]], vec![], vec![], vec![[72; 32]]]
    );
}

#[test]
fn c07_conflict_before_install_blocks_completion_but_late_conflict_preserves_it() {
    let writer = snapshot(7);
    let first = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let second = authenticated_batch(&writer, &[inner_case(1, 101)]);
    let mut completions = Vec::new();
    for early in [true, false] {
        let mut state = listener(&writer);
        state
            .held
            .push((first.placement(), first.clone(), wall(72000)));
        if early {
            state
                .held
                .push((second.placement(), second.clone(), wall(72000)));
        }
        let root = tempfile::tempdir().unwrap();
        let mut k = kernel::Kernel::new(root.path(), vec![c06_config()], vec![state], wall(72000));
        k.command(0, Command::Start);
        k.drain_current();
        let initial = c07_completions(&k.events);
        if !early {
            let mut state = k.recovered(0);
            state.held = vec![(second.placement(), second.clone(), wall(72000))];
            let later = tempfile::tempdir().unwrap();
            k = kernel::Kernel::new(later.path(), vec![c06_config()], vec![state], wall(72000));
            k.command(0, Command::Start);
            k.drain_current();
        }
        assert_eq!(
            k.events
                .iter()
                .filter(|(_, event)| matches!(event,
                    NodeEvent::PayloadConflict { blob_ref, index: 0 } if *blob_ref == [71; 32]
                ))
                .count(),
            1
        );
        assert!(
            !k.events
                .iter()
                .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
        );
        let state = k.recovered(0);
        assert_eq!(installed_entry_ids(&state).len(), usize::from(!early));
        assert!(
            !state
                .certificate_burns
                .is_burned(&cert_digest(&knowledge(&writer).writers[0].cert).unwrap())
        );
        completions.push((initial, c07_completions(&k.events)));
    }
    assert_eq!(completions, [(vec![], vec![]), (vec![[71; 32]], vec![])]);
}

#[test]
fn c07_distinct_payload_admitted_as_entry_fork_evidence_also_completes() {
    let writer = snapshot(7);
    let first = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let second = authenticated_batch_variant(&writer, &[inner_case(0, 101)], 82, [72; 32]);
    let opened = verify_open_entry(knowledge(&writer), &second, &[10], 0..1, 8).unwrap();
    let mut state = listener(&writer);
    state.held = vec![(first.placement(), first, wall(72000))];
    let root = tempfile::tempdir().unwrap();
    let mut k = kernel::Kernel::new(root.path(), vec![c06_config()], vec![state], wall(72000));
    k.command(0, Command::Start);
    k.drain_current();

    let mut state = k.recovered(0);
    state.held.push((second.placement(), second, wall(72000)));
    let other = tempfile::tempdir().unwrap();
    let mut k = kernel::Kernel::new(other.path(), vec![c06_config()], vec![state], wall(72000));
    k.command(0, Command::Start);
    k.drain_current();
    let recovered = k.recovered(0);
    let conv = recovered.sole_conversation().unwrap();
    assert!(
        conv.reader
            .audit_entry_ids()
            .any(|row| row == (opened.entries[0].entry_id, false))
    );
    assert!(recovered.certificate_burns.is_burned(&opened.cert));
    assert!(
        !k.events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::PayloadConflict { .. }))
    );
    assert!(!k.events.iter().any(|(_, event)| matches!(event, NodeEvent::Message { entry_id, .. } if *entry_id == opened.entries[0].entry_id)));
    assert_eq!(c07_completions(&k.events), [[72; 32]]);
}

#[test]
fn c07_reopen_at_probe_or_scan_cut_preserves_original_receipt_and_ack() {
    let writer = snapshot(7);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let opened = verify_open_entry(knowledge(&writer), &boxed, &[10], 0..1, 8).unwrap();
    let entry_id = opened.entries[0].entry_id;
    let mut completions = Vec::new();
    for crash_at_probe in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let mut k = c06_body_probe(
            root.path(),
            listener(&writer),
            (boxed.placement(), boxed.clone()),
        );
        if !crash_at_probe {
            c06_assert_probe_receipt(&mut k, &writer);
            c07_scan_cut(&mut k, &[entry_id].into());
        }
        k.events.clear();
        k.restart(0, c06_config());
        k.command(0, Command::Start);
        k.drain_current();
        assert!(c06_arrivals(&k.events).is_empty());
        c06_assert_one_message(&k, &opened);
        completions.push(c07_completions(&k.events));

        k.events.clear();
        k.restart(0, c06_config());
        k.command(0, Command::Start);
        k.drain_current();
        c06_assert_one_message(&k, &opened);
        assert!(c07_completions(&k.events).is_empty());
        k.command(0, Command::Acknowledge { entry_id });
        k.drain();
        assert!(k.recovered(0).acknowledged.contains(&entry_id));
        k.events.clear();
        k.restart(0, c06_config());
        k.command(0, Command::Start);
        k.drain_current();
        assert!(
            !k.events
                .iter()
                .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
        );
        assert!(c07_completions(&k.events).is_empty());
    }
    assert_eq!(completions, [vec![[71; 32]], vec![]]);
}

fn c06_assert_one_message(kernel: &kernel::Kernel, opened: &OpenedPiece) {
    let messages: Vec<_> = kernel
        .events
        .iter()
        .filter_map(|(node, event)| match (node, event) {
            (
                0,
                NodeEvent::Message {
                    entry_id, payload, ..
                },
            ) => Some((*entry_id, payload.as_slice())),
            _ => None,
        })
        .collect();
    assert_eq!(
        messages,
        [(
            opened.entries[0].entry_id,
            opened.entries[0].content().unwrap()
        )]
    );
}

#[test]
fn c06_reopen_does_not_signal_a_durable_sighting_even_before_delivery() {
    let writer = snapshot(7);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let opened = verify_open_entry(knowledge(&writer), &boxed, &[10], 0..1, 8).unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut kernel = c06_body_probe(
        root.path(),
        listener(&writer),
        (boxed.placement(), boxed.clone()),
    );
    let probed = kernel.recovered(0);
    assert_eq!(probed.batch.remaining, Some([boxed.id()].into()));
    assert!(
        probed
            .piece_history
            .has_sighting(opened.signer, [71; 32], 0)
    );
    // Crash after the image write, before acknowledging it to core.
    kernel.restart(0, c06_config());
    kernel.command(0, Command::Start);
    kernel.until_process_marker(0, 0);
    kernel.drain();
    assert_eq!(kernel.recovered(0).batch.number, probed.batch.number);
    c06_assert_one_message(&kernel, &opened);
    assert!(
        c06_arrivals(&kernel.events).is_empty(),
        "reopen offered a durable sighting again"
    );
}

#[test]
fn c06_no_arrival_for_a_seal_miss_or_bad_piece_signature() {
    let writer = snapshot(7);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 100)]);
    let frame = BoxFrame::decode(boxed.bytes()).unwrap();
    let knowledge = knowledge(&writer);
    let held_seal = airgraph_core::stream::stream_seal(&knowledge.secret, &[5; 16], 10).unwrap();
    let plaintext = aead_open(&held_seal, &[], &frame.wire_piece).unwrap();
    let mut piece = Piece::decode(plaintext.as_slice()).unwrap();
    let missed = aead_seal(&Secret::new([44; 32]), &[45; 24], &[], plaintext.as_slice()).unwrap();
    piece.piece_sig[0] ^= 1;
    let rejected = aead_seal(
        &held_seal,
        &[46; 24],
        &[],
        &encode_canonical(&piece.value()),
    )
    .unwrap();
    for (wire_piece, expected) in [
        (missed, ReceiveError::Seal),
        (rejected, ReceiveError::PieceSignature),
    ] {
        let seed = Secret::new([47; 32]);
        let mut frame = BoxFrame {
            outer_key: public_key(&seed),
            outer_sig: sign(&seed, &wire_piece),
            wire_piece,
            ..frame.clone()
        };
        // Both controls have valid outer verification and the matching paid
        // placement. The seal miss actually reaches the AEAD trial.
        frame.proof = mine_outer_postage(&frame).unwrap();
        let candidate = VerifiedBox::verify(frame.encode(), boxed.placement()).unwrap();
        assert_eq!(
            verify_open_entry(knowledge, &candidate, &[10], 0..1, 8).err(),
            Some(expected)
        );
        let root = tempfile::tempdir().unwrap();
        let mut kernel = c06_body_probe(
            root.path(),
            listener(&writer),
            (candidate.placement(), candidate),
        );
        kernel.until_process_marker(0, 0);
        kernel.drain();
        assert!(c06_arrivals(&kernel.events).is_empty(), "{expected:?}");
        assert!(
            !kernel
                .events
                .iter()
                .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
        );
        assert!(!kernel.recovered(0).piece_history.has_sighting(
            knowledge.writers[0].cert.device_pub,
            [71; 32],
            0
        ));
    }
}

#[test]
fn c15_reconnect_marker_retires_completed_ids_after_all_objects() {
    c15_marker_after_all_objects(false);
}

#[test]
fn c15_reopened_progress_retires_completed_ids_at_the_same_marker() {
    c15_marker_after_all_objects(true);
}

fn c15_marker_after_all_objects(reopen: bool) {
    use kernel::Kernel;
    let writer = snapshot(7);
    let mut snapshot = listener(&writer);
    let mut expected = BTreeSet::new();
    for (counter, tag) in [(0, 80), (1, 81)] {
        let boxed = authenticated_batch_variant(&writer, &[inner_case(counter, 1)], tag, [tag; 32]);
        let opened =
            verify_open_entry(knowledge(&writer), &boxed, &[10], counter..counter + 1, 8).unwrap();
        assert!(expected.insert(opened.entries[0].entry_id));
        snapshot.held.push((boxed.placement(), boxed, wall(72000)));
    }
    let config = || NodeConfig {
        rings: vec![],
        ..config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![snapshot], wall(72000));
    kernel.command(0, Command::Start);
    kernel.until(|k| k.recovered(0).batch.remaining == Some(BTreeSet::new()));
    let progress = kernel.recovered(0);
    assert!(!progress.batch.marker_durable);
    assert!(kernel.receipt_queued(0, progress.transaction));
    assert_eq!(kernel.journal_marker(0), None);
    assert_eq!(
        progress.batch.completed, expected,
        "the terminal progress checkpoint covered only part of the reconnect snapshot"
    );
    assert_eq!(installed_entry_ids(&progress), expected);
    if reopen {
        kernel.restart(0, config());
        kernel.command(0, Command::Start);
    }
    kernel.until_process_marker(0, 0);
    let marked = kernel.recovered(0);
    assert_eq!(marked.batch.number, progress.batch.number);
    assert!(marked.batch.processing.is_empty());
    assert!(kernel.receipt_queued(0, marked.transaction));
    assert!(
        marked.batch.completed.is_empty(),
        "durable marker still retained redundant per-entry IDs"
    );
    assert_eq!(installed_entry_ids(&marked), expected);
}

#[test]
fn c14_reopen_skips_durable_process_before_marker_and_reoffers_unacknowledged_message() {
    c14_reopen_before_marker(false);
}

#[test]
fn c14_reopen_skips_process_for_app_acknowledged_box() {
    c14_reopen_before_marker(true);
}

fn write_tenant_body(kernel: &mut kernel::Kernel, boxed: &VerifiedBox, received: WallTime) {
    use airgraph_store::{BoxHeader, BoxRole};
    let shelf = airgraph_wire::schema::encode_placement(&boxed.placement().placement());
    kernel
        .store(0)
        .write_box(
            BoxHeader {
                own_commit: None,
                role: BoxRole::Tenant,
                protocol_id: boxed.id(),
                shelf,
                placement: shelf,
                expires: (received.0 + airgraph_core::clock::TENANT_TTL).as_secs(),
                conversation: None,
                ring: [0; 9],
            },
            boxed.bytes(),
        )
        .unwrap();
}

fn c14_reopen_before_marker(ack: bool) {
    use kernel::{Kernel, Trace};
    use std::collections::BTreeSet;

    let now = wall(72000);
    let writer = snapshot(7);
    let mut state = listener(&writer);
    let mut bodies = Vec::new();
    let fixtures = [(0, 80), (1, 81)].map(|(counter, tag)| {
        let boxed = authenticated_batch_variant(&writer, &[inner_case(counter, 1)], tag, [tag; 32]);
        let opened =
            verify_open_entry(knowledge(&writer), &boxed, &[10], counter..counter + 1, 8).unwrap();
        let [entry] = opened.entries.as_slice() else {
            panic!("expected one valid entry in each retained box");
        };
        let ids = (
            entry.entry_id,
            boxed.id(),
            boxed.body_hash(),
            opened.piece.frag.blob_ref,
        );
        state
            .held
            .push((boxed.placement(), boxed.clone().into_archive(), now));
        bodies.push(boxed);
        ids
    });
    assert_ne!(fixtures[0].0, fixtures[1].0);
    assert_ne!(fixtures[0].1, fixtures[1].1);
    let config = || NodeConfig {
        rings: vec![],
        // Keep the crash cut after one durable object with another still
        // outstanding, even when a receive turn can checkpoint several.
        max_counter_trials: 1,
        ..config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], now);
    for boxed in &bodies {
        write_tenant_body(&mut kernel, boxed, now);
    }
    let messages = |events: &[(usize, NodeEvent)]| {
        events
            .iter()
            .filter_map(|(node, event)| match (node, event) {
                (0, NodeEvent::Message { entry_id, .. }) => Some(*entry_id),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    kernel.command(0, Command::Start);
    kernel.until(|kernel| !messages(&kernel.events).is_empty());
    let delivered = messages(&kernel.events);
    let [first] = delivered.as_slice() else {
        panic!("expected exactly one Message at the crash cut, got {delivered:?}");
    };
    let first = *first;
    assert_eq!(
        first, fixtures[0].0,
        "the first receipt follows chain order"
    );
    let (_, _, completed_body, completed_piece) =
        fixtures.iter().find(|f| f.0 == first).copied().unwrap();
    let (second, remaining_box, remaining_body, remaining_piece) =
        fixtures.iter().copied().find(|f| f.0 != first).unwrap();
    let mut arrivals: Vec<_> = c06_arrivals(&kernel.events)
        .iter()
        .map(|signal| signal.0)
        .collect();
    arrivals.sort();
    let mut expected_arrivals = [completed_piece, remaining_piece];
    expected_arrivals.sort();
    assert_eq!(
        arrivals, expected_arrivals,
        "both pieces arrived before the first Message"
    );

    let checkpoint = kernel.recovered(0);
    let original = checkpoint.batch.number;
    let completed = BTreeSet::from([first]);
    let remaining = Some(BTreeSet::from([remaining_box]));
    assert_eq!(checkpoint.batch.completed, completed);
    assert_eq!(checkpoint.batch.remaining, remaining);
    assert!(!checkpoint.batch.marker_durable);
    assert!(checkpoint.acknowledged.is_empty());

    // Model an app that durably stored this entry_id before acknowledging it.
    // Crash after the ACK write itself, without draining toward the marker.
    if ack {
        kernel.command(0, Command::Acknowledge { entry_id: first });
        kernel.until(|kernel| kernel.recovered(0).acknowledged.contains(&first));
        let acknowledged = kernel.recovered(0);
        assert_eq!(acknowledged.acknowledged, completed);
        assert_eq!(acknowledged.batch.number, original);
        assert_eq!(acknowledged.batch.completed, completed);
        assert_eq!(acknowledged.batch.remaining, remaining);
        assert!(!acknowledged.batch.marker_durable);
    }
    assert!(kernel.first_process_marker(0, 0).is_none());
    assert_eq!(messages(&kernel.events), [first]);

    let restart_events = kernel.events.len();
    let restart_trace = kernel.trace.len();
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.until_process_marker(0, restart_trace);
    let resumed = kernel.recovered(0);
    assert_eq!(resumed.batch.number, original);
    assert_eq!(
        installed_entry_ids(&resumed),
        BTreeSet::from([first, second])
    );
    kernel.drain_current();
    let restarted = &kernel.events[restart_events..];
    assert!(c06_arrivals(restarted).is_empty());
    let reads =
        |hash| {
            kernel.trace[restart_trace..].iter().filter(|trace| {
        matches!(trace, Trace::BodyRead { node: 0, hash: read } if *read == hash)
    }).count()
        };
    assert_eq!(
        reads(completed_body),
        usize::from(!ack),
        "completed body is read only for its unacknowledged original receipt, never PROCESS"
    );
    assert_eq!(
        reads(remaining_body),
        1,
        "unfinished body must still run PROCESS"
    );
    let required = if ack {
        vec![second]
    } else {
        vec![first, second]
    };
    assert_eq!(messages(restarted), required);
}

#[test]
fn c14_reopen_finishes_multi_entry_piece_despite_acked_member_and_durable_sighting() {
    use kernel::Kernel;
    let now = wall(72000);
    let writer = snapshot(7);
    let mut reader = listener(&writer);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 1), inner_case(1, 2)]);
    let opened = verify_open_entry(knowledge(&reader), &boxed, &[10], 0..2, 8).unwrap();
    let [first, second] = opened.entries.as_slice() else {
        panic!("two members")
    };
    reader
        .sole_conversation_mut()
        .unwrap()
        .reader
        .record_verified(first);
    reader.acknowledged.insert(first.entry_id);
    reader.held.push((boxed.placement(), boxed.clone(), now));
    let config = || NodeConfig {
        rings: vec![],
        max_counter_trials: 1,
        ..config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![reader], now);
    kernel.command(0, Command::Start);
    kernel.until(|k| {
        k.recovered(0)
            .piece_history
            .has_sighting(opened.signer, opened.piece.frag.blob_ref, 0)
    });
    kernel.drain();
    let slice = kernel
        .deadlines(0)
        .find(|d| d.at == DeadlineAt::Calendar(now))
        .unwrap();
    kernel.fire(0, slice);
    kernel.drain();
    let partial = kernel.recovered(0);
    assert_eq!(partial.batch.remaining, Some([boxed.id()].into()));
    assert!(partial.batch.completed.is_empty());
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, e)| matches!(e, NodeEvent::Message { .. }))
    );

    let cut = kernel.events.len();
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.drain_current();
    let messages: Vec<_> = kernel.events[cut..]
        .iter()
        .filter_map(|(_, event)| match event {
            NodeEvent::Message { entry_id, .. } => Some(*entry_id),
            _ => None,
        })
        .collect();
    assert_eq!(messages, [second.entry_id]);
    let recovered = kernel.recovered(0);
    assert!(recovered.batch.marker_durable && recovered.batch.remaining.is_none());
    assert_eq!(
        installed_entry_ids(&recovered),
        BTreeSet::from([first.entry_id, second.entry_id])
    );
}

#[test]
fn c14_import_evaluates_new_conversation_without_reprocessing_covered_context() {
    use kernel::Kernel;
    let now = wall(72000);
    let known = snapshot(7);
    let unknown = snapshot_for(8, [8; 32]);
    let first = authenticated_batch_variant(&known, &[inner_case(0, 1)], 71, [71; 32]);
    let second = authenticated_batch_variant(&unknown, &[inner_case(0, 2)], 72, [72; 32]);
    let mut state = listener(&known);
    for boxed in [&first, &second] {
        state.held.push((boxed.placement(), boxed.clone(), now));
    }
    let config = || NodeConfig {
        rings: vec![],
        ..config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], now);
    kernel.command(0, Command::Start);
    kernel.drain_current();
    let known_id = kernel
        .events
        .iter()
        .find_map(|(_, event)| match event {
            NodeEvent::Message {
                conv_id, entry_id, ..
            } if *conv_id == [6; 32] => Some(*entry_id),
            _ => None,
        })
        .expect("known conversation completed");
    assert!(kernel.recovered(0).batch.marker_durable);
    kernel.command(0, Command::Acknowledge { entry_id: known_id });
    kernel.drain();
    assert!(kernel.recovered(0).acknowledged.contains(&known_id));

    let cut = kernel.events.len();
    kernel.command(
        0,
        Command::ImportBundle {
            bytes: knowledge(&unknown).encoded().unwrap().to_vec(),
            author_fingerprint: knowledge(&unknown).bundle_fingerprint().unwrap(),
        },
    );
    kernel.until(|k| k.recovered(0).batch.remaining.is_some());
    kernel.drain();
    let probe = kernel.hold_due_calendar(0);
    kernel.release_deadline(0, probe);
    kernel.fire(0, probe);
    kernel.drain();
    assert_eq!(
        kernel.recovered(0).batch.remaining,
        Some([second.id()].into()),
        "the covered original body must not stage entry work for its old conversation"
    );
    assert_eq!(c06_arrivals(&kernel.events[cut..]), [([72; 32], 0, 1, 0)]);
    kernel.drain_current();
    let pieces: Vec<_> = kernel.events[cut..]
        .iter()
        .filter_map(|(_, event)| match event {
            NodeEvent::PieceArrived { blob_ref, .. } => Some(*blob_ref),
            _ => None,
        })
        .collect();
    assert_eq!(pieces, [[72; 32]]);
    assert!(kernel.events[cut..].iter().any(
        |(_, event)| matches!(event, NodeEvent::Message { conv_id, .. } if *conv_id == [8; 32])
    ));
}

#[test]
fn c14_same_protocol_id_with_changed_outer_bytes_still_runs_process() {
    use kernel::{Kernel, Trace};
    let now = wall(72000);
    let writer = snapshot(7);
    let mut reader = listener(&writer);
    let original = authenticated_batch(&writer, &[inner_case(0, 1)]);
    let mut frame = BoxFrame::decode(original.bytes()).unwrap();
    let new_outer = Secret::new([121; 32]);
    frame.outer_key = public_key(&new_outer);
    frame.outer_sig = sign(&new_outer, &frame.wire_piece);
    frame.proof = mine_outer_postage(&frame).unwrap();
    let variant = VerifiedBox::verify(frame.encode(), original.placement()).unwrap();
    assert_eq!(variant.id(), original.id());
    assert_ne!(variant.body_hash(), original.body_hash());
    reader.held.push((original.placement(), original, now));
    let config = || NodeConfig {
        rings: vec![],
        ..config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![reader], now);
    kernel.command(0, Command::Start);
    kernel.drain_current();
    let mut processed = kernel.recovered(0);
    let ids = installed_entry_ids(&processed);
    let entry_id = *ids.first().expect("durable acceptance of the original box");
    assert_eq!(ids.len(), 1);
    assert!(processed.batch.marker_durable);
    processed.acknowledged.insert(entry_id);
    // Provision a copy of the checkpoint whose holding contains the valid
    // variant, without modifying the authenticated PROCESS and ACK metadata.
    let hash = variant.body_hash();
    processed.held = vec![(variant.placement(), variant.clone().into_archive(), now)];
    let copied = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(copied.path(), vec![config()], vec![processed], now);
    write_tenant_body(&mut kernel, &variant, now);
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.drain_current();
    let reads_variant = |trace: &[Trace]| {
        trace
            .iter()
            .any(|event| matches!(event, Trace::BodyRead { node: 0, hash: read } if *read == hash))
    };
    assert!(
        reads_variant(&kernel.trace),
        "distinct exact body must run PROCESS"
    );
    assert!(
        c06_arrivals(&kernel.events).is_empty(),
        "same piece key must not signal again"
    );
    assert!(
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
    );
    let cut = kernel.trace.len();
    let batch = kernel.recovered(0).batch.number;
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.drain_current();
    assert!(
        !reads_variant(&kernel.trace[cut..]),
        "completed variant must have its own durable coverage"
    );
    assert_eq!(kernel.recovered(0).batch.number, batch);
}

#[test]
fn c14_unchanged_multiple_conversations_skip_process_before_archive_read() {
    use airgraph_store::{BoxHeader, BoxRole};
    use kernel::{Kernel, Trace};
    let now = wall(72000);
    let writer = snapshot(7);
    let mut state = listener(&writer);
    state
        .conversations
        .extend(listener(&snapshot_for(8, [8; 32])).conversations);
    state
        .conversations
        .extend(listener(&snapshot_for(9, [9; 32])).conversations);
    let boxed = authenticated_batch(&writer, &[inner_case(0, 1)]);
    let hash = boxed.body_hash();
    let shelf = boxed.placement();
    state.held.push((shelf, boxed.clone().into_archive(), now));
    let config = || NodeConfig {
        rings: vec![],
        ..config()
    };
    let root = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], now);
    let mut stored_shelf = [0; 34];
    stored_shelf[..2].copy_from_slice(&shelf.depth().to_be_bytes());
    stored_shelf[2..].copy_from_slice(&shelf.key());
    kernel
        .store(0)
        .write_box(
            BoxHeader {
                own_commit: None,
                role: BoxRole::Tenant,
                protocol_id: boxed.id(),
                shelf: stored_shelf,
                placement: stored_shelf,
                expires: (now.0 + airgraph_core::clock::TENANT_TTL).as_secs(),
                conversation: None,
                ring: [0; 9],
            },
            boxed.bytes(),
        )
        .unwrap();
    kernel.command(0, Command::Start);
    kernel.drain_current();
    assert!(
        kernel
            .trace
            .iter()
            .any(|trace| matches!(trace, Trace::BodyRead { node: 0, hash: read } if *read == hash))
    );
    let ids = installed_entry_ids(&kernel.recovered(0));
    let entry_id = *ids.first().expect("durable acceptance of the original box");
    assert_eq!(ids.len(), 1);
    kernel.command(0, Command::Acknowledge { entry_id });
    kernel.drain();
    let batch = kernel.recovered(0).batch.number;
    assert!(kernel.recovered(0).acknowledged.contains(&entry_id));

    let cut = kernel.trace.len();
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.drain_current();
    assert!(
        !kernel.trace[cut..]
            .iter()
            .any(|trace| matches!(trace, Trace::BodyRead { node: 0, hash: read } if *read == hash)),
        "reconnect reread a completed and ACKed archive body in unchanged receive scopes"
    );
    assert_eq!(kernel.recovered(0).batch.number, batch);

    // The other scopes now have an eligible epoch that the original scan
    // did not try. Their old misses must not suppress this exact read.
    let cut = kernel.trace.len();
    let messages = kernel.events.len();
    kernel.clock.wall = wall(72000 + 7200);
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.drain_current();
    assert!(
        kernel.trace[cut..]
            .iter()
            .any(|trace| matches!(trace, Trace::BodyRead { node: 0, hash: read } if *read == hash)),
        "newly eligible receive epoch must be examined"
    );
    assert!(!kernel.events[messages..].iter().any(|(_, event)| matches!(
        event,
        NodeEvent::PieceArrived { .. } | NodeEvent::Message { .. }
    )));
    let cut = kernel.trace.len();
    kernel.restart(0, config());
    kernel.command(0, Command::Start);
    kernel.drain_current();
    assert!(
        !kernel.trace[cut..]
            .iter()
            .any(|trace| matches!(trace, Trace::BodyRead { node: 0, hash: read } if *read == hash)),
        "verified examination of the expanded scope survives reopen"
    );
}

#[test]
fn full_store_restart_processes_read_only_data_in_the_original_batch() {
    use airgraph_core::events::PolicyObservation;
    use kernel::{Kernel, Trace};
    use std::collections::BTreeSet;

    let root = tempfile::tempdir().unwrap();
    let writer = snapshot(7);
    let reader = listener(&writer);
    let reader_config = || network_config(2, vec![peer(1).pointer]);
    let mut kernel = Kernel::new(
        root.path(),
        vec![network_config(1, Vec::new()), reader_config()],
        vec![writer, reader],
        wall(72000),
    );
    kernel.command(0, Command::Start);
    kernel.until(|kernel| ready(kernel, 0));
    let payload = b"read-only data in a sealed reconnect batch".to_vec();
    kernel.command(
        0,
        Command::PublishTo {
            conv_id: [6; 32],
            payload: payload.clone(),
        },
    );
    kernel.until(|kernel| {
        kernel
            .events
            .iter()
            .any(|(owner, event)| *owner == 0 && matches!(event, NodeEvent::ContentPlaced { .. }))
    });
    let Placed {
        boxed, entry_id, ..
    } = placed(&kernel, 0, None);
    let box_id = boxed.id();

    kernel.nodes[1].core.set_store_room(0, 1);
    kernel.nodes[1].core.enable_observations();
    let reader_start = kernel.trace.len();
    kernel.command(1, Command::Start);
    // Stop as soon as sealing is durable, before acknowledging that write
    // and driving any of the batch's deferred open work.
    kernel.until(|kernel| {
        kernel.recovered(1).batch.remaining.is_some()
            || kernel.first_process_marker(1, reader_start).is_some()
    });
    let checkpoint = kernel.recovered(1);
    let original = checkpoint.batch.number;
    assert_eq!(checkpoint.batch.remaining, Some(BTreeSet::from([box_id])));
    assert!(!checkpoint.batch.marker_durable);
    assert!(kernel.receipt_queued(1, checkpoint.transaction));
    assert!(checkpoint.batch.completed.is_empty());
    assert!(checkpoint.held.is_empty());
    let (pending, _) = &checkpoint.batch.processing[&box_id];
    assert_eq!(pending.bytes(), boxed.bytes());
    assert!(kernel.trace[reader_start..].iter().any(|item| matches!(item,
        Trace::Policy { node: 1, observation: PolicyObservation::DataVerified { boxes, .. } }
        if boxes.contains(&box_id)
    )));
    assert!(!kernel.events.iter().any(|(owner, event)| {
        *owner == 1
            && matches!(
                event,
                NodeEvent::PieceArrived { .. } | NodeEvent::Message { .. }
            )
    }));

    let restart_events = kernel.events.len();
    let restart_trace = kernel.trace.len();
    kernel.restart(1, reader_config());
    kernel.nodes[1].core.set_store_room(0, 1);
    kernel.command(1, Command::Start);
    kernel.until_process_marker(1, restart_trace);
    let resumed = kernel.recovered(1);
    assert_eq!(resumed.batch.number, original);
    assert!(resumed.batch.processing.is_empty());
    assert!(resumed.held.is_empty());
    // A later pull or batch must not hide loss from the original batch.
    let delivered: Vec<_> = kernel.events[restart_events..]
        .iter()
        .filter_map(|(owner, event)| match (owner, event) {
            (
                1,
                NodeEvent::Message {
                    entry_id, payload, ..
                },
            ) => Some((*entry_id, payload.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        (installed_entry_ids(&resumed), delivered),
        (BTreeSet::from([entry_id]), vec![(entry_id, payload)]),
        "original batch {original} was marked complete without processing and delivering its read-only DATA"
    );
}

#[test]
fn c16_private_wipe_follows_the_matching_live_marker_receipt() {
    c16_private_wipe_at_marker(false);
}

#[test]
fn c16_private_wipe_resumes_after_reopening_the_written_marker() {
    c16_private_wipe_at_marker(true);
}

fn c16_private_wipe_at_marker(reopen: bool) {
    use airgraph_core::receiver::ReceiveError;
    use kernel::{Kernel, Trace};
    const OLD: u64 = 10;
    const PREVIOUS: u64 = 13;
    const HOUR: u64 = 3600;
    let old_at = wall(OLD * 2 * HOUR);
    let cutoff = wall((PREVIOUS + 1) * 2 * HOUR);
    let later = wall((PREVIOUS + 2) * 2 * HOUR);
    let (mut writer, mut reader) =
        established_pair(12, 2, &fixture_identity(10), &fixture_identity(20), old_at);
    let box_at = |writer: &Snapshot, epoch, payload: &'static [u8]| {
        authenticated_batch(
            writer,
            &[InnerCase {
                key_counter: 0,
                position: Position { epoch, counter: 0 },
                timestamp: 1,
                payload,
                bad_signature: false,
            }],
        )
    };
    let old = box_at(&writer, OLD, b"old private box");
    author_mut(&mut writer).advance_clock(PREVIOUS, 8).unwrap();
    let previous = box_at(&writer, PREVIOUS, b"previous private box");
    // Isolate the receive wipe from ordinary author-tip progression.
    author_mut(&mut reader)
        .advance_clock(PREVIOUS + 2, 8)
        .unwrap();
    reader.held.push((old.placement(), old.clone(), old_at));
    let sent = verify_open_entry(knowledge(&reader), &old, &[OLD], 0..1, 8).unwrap();
    let entry_id = sent.entries[0].entry_id;

    let new_config = || NodeConfig {
        rings: vec![],
        max_derive_ahead_epochs: 1,
        ..config()
    };
    let dir = tempfile::tempdir().unwrap();
    let mut kernel = Kernel::new(dir.path(), vec![new_config()], vec![reader], cutoff);
    kernel.command(0, Command::Start);
    kernel.until(|k| k.recovered(0).batch.remaining.is_some());
    let sealed = kernel.recovered(0);
    assert_eq!(sealed.batch.remaining.unwrap(), [old.id()].into());
    assert!(kernel.receipt_queued(0, sealed.transaction));
    assert_eq!(kernel.journal_marker(0), None);
    // Reopen before the marker. The real old box must still be processed.
    kernel.restart(0, new_config());
    kernel.command(0, Command::Start);
    let marker_write = kernel.until_process_marker(0, 0);
    let marked = kernel.recovered(0);
    assert_eq!(marked.batch.number, sealed.batch.number);
    assert!(kernel.trace[..marker_write].iter().any(|item| {
        matches!(item, Trace::Message { node: 0, entry_id: id } if *id == entry_id)
    }));
    assert!(kernel.receipt_queued(0, marked.transaction));
    assert_eq!(
        knowledge(&marked).writers[0].tip.as_ref().unwrap().epoch,
        OLD
    );
    assert!(verify_open_entry(knowledge(&marked), &old, &[OLD], 0..1, 8).is_ok());

    // A later wall sample would erase PREVIOUS if mistaken for marker authority.
    assert!(later.0 < old_at.0 + airgraph_core::clock::TENANT_TTL);
    kernel.clock.wall = later;
    if reopen {
        kernel.restart(0, new_config());
        assert!(!kernel.receipt_queued(0, marked.transaction));
        assert_eq!(kernel.journal_marker(0), Some(marked.batch.number));
        kernel.input(0, Input::ClockAdvanced);
    } else {
        kernel.input_next(0, Input::Durable(sealed.transaction));
        kernel.until(|k| matches!(k.trace.last(), Some(Trace::Receipt { node: 0, transaction }) if *transaction == sealed.transaction));
        assert_eq!(kernel.recovered(0).transaction, marked.transaction);
        assert!(kernel.receipt_queued(0, marked.transaction));
        kernel.until(|k| !k.receipt_queued(0, marked.transaction));
    }
    if !reopen {
        // Check the first durable slice before its continuation receipt.
        let slice = kernel.recovered(0);
        assert_eq!(
            knowledge(&slice).writers[0].tip.as_ref().unwrap().epoch,
            OLD + 1,
            "matching marker receipt must write the first bounded private wipe slice"
        );
        assert!(kernel.receipt_queued(0, slice.transaction));
    }
    // A continuing ordinary checkpoint must not substitute for a wipe slice.
    kernel.command(0, Command::Acknowledge { entry_id });
    kernel.drain();
    let wiped = kernel.recovered(0);
    assert_eq!(
        knowledge(&wiped).writers[0].tip.as_ref().unwrap().epoch,
        PREVIOUS,
        "private wipe must reach the previous epoch of the original marker wall"
    );
    let writes: Vec<_> = kernel
        .trace
        .iter()
        .enumerate()
        .skip(marker_write + 1)
        .filter_map(|(index, item)| match item {
            Trace::Durable { node: 0, operation } => Some((index, *operation)),
            _ => None,
        })
        .collect();
    assert_eq!(
        writes
            .iter()
            .map(|(_, operation)| *operation)
            .collect::<Vec<_>>(),
        ["erase", "erase", "erase", "replace"]
    );
    assert!(wiped.acknowledged.contains(&entry_id));
    let receipt = kernel.trace.iter().position(|item| {
        matches!(item, Trace::Receipt { node: 0, transaction } if *transaction == marked.transaction)
    });
    if reopen {
        assert_eq!(receipt, None);
    } else {
        assert!(marker_write < receipt.unwrap() && receipt.unwrap() < writes[0].0);
    }
    assert_eq!(kernel.journal_marker(0), Some(marked.batch.number));
    assert_eq!(
        wiped.held[0].1.bytes(),
        old.bytes(),
        "the old ciphertext is still in TTL"
    );
    assert!(matches!(
        verify_open_entry(knowledge(&wiped), &old, &[OLD], 0..1, 8),
        Err(ReceiveError::Unopenable)
    ));
    let opened = verify_open_entry(knowledge(&wiped), &previous, &[PREVIOUS], 0..1, 8).unwrap();
    assert_eq!(
        opened.entries[0].content().unwrap(),
        b"previous private box"
    );
    assert_eq!(author(&wiped).tip.epoch, PREVIOUS + 2);
    // A completed wipe is idempotent when the same durable marker is reopened.
    kernel.restart(0, new_config());
    kernel.input(0, Input::ClockAdvanced);
    kernel.drain();
    assert_eq!(kernel.recovered(0).transaction, wiped.transaction);
}

#[test]
fn c16_private_wipe_marks_empty_inventory_only_when_a_root_needs_advancing() {
    use kernel::Kernel;
    let now = wall(14 * 7200);
    let conf = || NodeConfig {
        rings: vec![],
        ..config()
    };
    for root_epoch in [13, 10] {
        let (_, mut reader) = established_pair(
            12,
            2,
            &fixture_identity(10),
            &fixture_identity(20),
            wall(root_epoch * 7200),
        );
        author_mut(&mut reader).advance_clock(14, 8).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut kernel = Kernel::new(dir.path(), vec![conf()], vec![reader], now);
        kernel.command(0, Command::Start);
        kernel.drain();
        // Drain the existing immediately-ready inventory task, not cadence.
        loop {
            let due = kernel
                .deadlines(0)
                .find(|d| d.at == DeadlineAt::Calendar(now));
            let Some(deadline) = due else { break };
            kernel.fire(0, deadline);
            kernel.drain();
        }
        assert_eq!(kernel.journal_marker(0).is_some(), root_epoch == 10);
        assert_eq!(
            knowledge(&kernel.recovered(0)).writers[0]
                .tip
                .as_ref()
                .unwrap()
                .epoch,
            13
        );
    }
}

#[test]
fn c18_family_turn_scrubs_live_roots_and_a_partially_opened_piece() {
    c18_family_turn(false);
}

#[test]
fn c18_family_turn_retires_plaintext_awaiting_its_progress_receipt() {
    c18_family_turn(true);
}

fn c18_family_turn(delay_receipt: bool) {
    use kernel::{Kernel, Trace};
    const RECOVERY: u64 = 9;
    const RETIRING: u64 = 10;
    const PREVIOUS: u64 = 11;
    const CURRENT: u64 = 12;
    let start = wall(PREVIOUS * 7200);
    let turn = wall(CURRENT * 7200);
    let (mut writer, mut reader) = established_pair(
        12,
        2,
        &fixture_identity(10),
        &fixture_identity(20),
        wall(RECOVERY * 7200),
    );
    let box_at = |state: &Snapshot, epoch, counters: &[u64]| {
        let cases: Vec<_> = counters
            .iter()
            .map(|&counter| InnerCase {
                key_counter: counter,
                position: Position { epoch, counter },
                timestamp: 1,
                payload: b"private overlap fixture",
                bad_signature: false,
            })
            .collect();
        authenticated_batch_variant(state, &cases, 80, [epoch as u8; 32])
    };
    let [recovery, retiring, previous, current] =
        [RECOVERY, RETIRING, PREVIOUS, CURRENT].map(|epoch| {
            author_mut(&mut writer).advance_clock(epoch, 8).unwrap();
            let counters: &[u64] = if epoch == RETIRING { &[0, 1] } else { &[0] };
            box_at(&writer, epoch, counters)
        });
    for (boxed, epoch) in [(&recovery, RECOVERY), (&retiring, RETIRING)] {
        reader
            .held
            .push((boxed.placement(), boxed.clone(), wall(epoch * 7200)));
    }
    // A new Erase at the turn must be for receive state, not the author tip.
    author_mut(&mut reader).advance_clock(CURRENT, 8).unwrap();
    let private = knowledge(&reader).conv_id;
    let archived = snapshot(7);
    let listener = knowledge(&archived);
    let listener_box = box_at(&archived, RETIRING, &[0]);
    let conf = || NodeConfig {
        max_counter_trials: 1,
        ..network_config(1, vec![])
    };
    let dir = tempfile::tempdir().unwrap();
    // The retiring piece is not yet readable in the initial recovery. Import
    // after the calendar advances will give it ordinary PROCESS, rather than
    // relying on a redundant replay of an already-completed retiring piece.
    let mut kernel = Kernel::new(
        dir.path(),
        vec![conf()],
        vec![reader],
        wall(RECOVERY * 7200),
    );
    kernel.command(0, Command::Start);
    let marker = kernel.until_process_marker(0, 0);
    let marked = kernel.recovered(0);
    let recovering = &marked.conversations[&private].knowledge;
    let saved = verify_open_entry(recovering, &recovery, &[RECOVERY], 0..1, 8).unwrap();
    assert!(kernel.trace[..marker].iter().any(|item| matches!(item,
        Trace::Message { node: 0, entry_id } if *entry_id == saved.entries[0].entry_id
    )));
    assert!(kernel.receipt_queued(0, marked.transaction));
    kernel.drain();
    kernel.clock.wall = start;
    kernel.input(0, Input::ClockAdvanced);
    kernel.drain();
    assert_eq!(
        knowledge(&kernel.recovered(0)).writers[0]
            .tip
            .as_ref()
            .unwrap()
            .epoch,
        RETIRING
    );
    let network_deadlines: Vec<_> = kernel.deadlines(0).map(|d| d.token).collect();
    let retiring_entries = verify_open_entry(
        &kernel.recovered(0).conversations[&private].knowledge,
        &retiring,
        &[RETIRING],
        0..2,
        8,
    )
    .unwrap();
    let [first, second] = retiring_entries.entries.as_slice() else {
        panic!("two authenticated retiring entries")
    };
    let expected = BTreeSet::from([first.entry_id, second.entry_id]);
    let staged = |state: &Snapshot| {
        state.piece_history.has_sighting(
            retiring_entries.signer,
            retiring_entries.piece.frag.blob_ref,
            retiring_entries.piece.frag.index,
        )
    };
    assert!(!staged(&kernel.recovered(0)));
    let before = kernel.events.len();

    // Import stages retained entries for an ordinary batch. Both retiring
    // members are unacknowledged, so a stale scanner could deliver.
    kernel.command(
        0,
        Command::ImportBundle {
            bytes: listener.encoded().unwrap().to_vec(),
            author_fingerprint: listener.bundle_fingerprint().unwrap(),
        },
    );
    kernel.drain();
    let fire = |kernel: &mut Kernel| {
        let deadline = {
            let mut due = kernel.deadlines(0).filter(|d| {
                d.token.scope == DeadlineScope::Node
                    && !network_deadlines.contains(&d.token)
                    && matches!(d.at, DeadlineAt::Calendar(at) if at <= kernel.clock.wall)
            });
            let deadline = due.next().expect("due processing deadline");
            assert!(due.next().is_none());
            deadline
        };
        kernel.fire(0, deadline);
    };
    // Wait for the real retiring piece sighting. Seal and body probing need
    // not occupy a fixed number of turns before the first scanner advance.
    while !staged(&kernel.recovered(0)) {
        fire(&mut kernel);
        kernel.drain();
    }
    let scanning = kernel.recovered(0);
    assert_eq!(scanning.batch.remaining, Some([retiring.id()].into()));
    assert!(scanning.batch.completed.is_empty());
    let delayed = if delay_receipt {
        kernel.watch_entry_checkpoint(0, second.entry_id);
        let pending = loop {
            fire(&mut kernel);
            assert!(kernel.step_queued());
            if let Some((_, pending)) = entry_checkpoint(&kernel.trace, 0, second.entry_id) {
                break pending;
            }
            kernel.drain();
        };
        let progress = kernel.recovered(0);
        assert!(progress.transaction > scanning.transaction);
        assert_eq!(progress.transaction, pending);
        assert_eq!(progress.batch.number, scanning.batch.number);
        assert_eq!(progress.batch.completed, expected);
        let reader = &progress.conversations[&private].reader;
        assert_eq!(
            reader
                .audit_entry_ids()
                .filter_map(|(id, installed)| (installed && expected.contains(&id)).then_some(id))
                .collect::<BTreeSet<_>>(),
            expected
        );
        assert_eq!(progress.batch.remaining, Some(Default::default()));
        assert!(!progress.batch.marker_durable);
        assert!(kernel.receipt_queued(0, pending));
        Some(pending)
    } else {
        // One real counter trial opens the first member (counter zero),
        // leaving the second member of the same piece still unopened.
        fire(&mut kernel);
        kernel.drain();
        let partial = kernel.recovered(0);
        assert_eq!(partial.batch.remaining, scanning.batch.remaining);
        assert_eq!(partial.batch.completed, BTreeSet::from([first.entry_id]));
        None
    };
    assert_eq!(
        kernel.events[before..]
            .iter()
            .filter_map(|(_, event)| match event {
                NodeEvent::Message {
                    conv_id,
                    position,
                    entry_id,
                    ..
                } if *conv_id == private && position.epoch == RETIRING => Some(*entry_id),
                _ => None,
            })
            .collect::<Vec<_>>(),
        [first.entry_id],
        "the first sibling's durable receipt precedes the family turn"
    );
    let before_turn = kernel.events.len();
    let generation = kernel.nodes[0].core.context_for(context().ring).unwrap();
    assert_eq!(kernel.clock.wall.0.as_secs() / 7200, PREVIOUS);
    let cut = kernel.trace.len();
    kernel.clock.wall = turn;
    kernel.input_next(0, Input::ClockAdvanced);
    kernel.drain();
    if let Some(transaction) = delayed {
        assert!(kernel.trace[cut..].iter().any(|item| matches!(item,
            Trace::Receipt { node: 0, transaction: received } if *received == transaction
        )));
    }
    // Finish just the ordinary batch; do not fire cadence or any network work.
    let mut processing_turns = 0;
    while kernel.recovered(0).batch.remaining.is_some() {
        fire(&mut kernel);
        kernel.drain();
        processing_turns += 1;
    }
    assert!(!kernel.events[before_turn..].iter().any(|(_, event)| matches!(event,
        NodeEvent::Message { conv_id, position, .. } if *conv_id == private && position.epoch == RETIRING
    )), "retiring private plaintext reached the app");
    assert_eq!(
        processing_turns, 1,
        "only the marker should remain after the turn"
    );
    assert!(
        kernel.trace[cut..].iter().any(|item| matches!(
            item,
            Trace::Durable {
                node: 0,
                operation: "erase"
            }
        )),
        "a family turn must durably scrub receive keys"
    );
    assert_eq!(
        kernel.nodes[0].core.context_for(context().ring),
        Some(generation)
    );
    kernel.restart(0, conf());
    let wiped = kernel.recovered(0);
    let private = &wiped.conversations[&private].knowledge;
    for row in &private.writers {
        assert_eq!(row.tip.as_ref().unwrap().epoch, PREVIOUS);
    }
    assert!(verify_open_entry(private, &retiring, &[RETIRING], 0..2, 8).is_err());
    assert!(verify_open_entry(private, &previous, &[PREVIOUS], 0..1, 8).is_ok());
    assert!(verify_open_entry(private, &current, &[CURRENT], 0..1, 8).is_ok());
    assert!(wiped.held.iter().any(|(_, boxed, _)| boxed == &retiring));
    let saved_listener = &wiped.conversations[&listener.conv_id].knowledge;
    assert_eq!(saved_listener.encoded(), listener.encoded());
    assert!(verify_open_entry(saved_listener, &listener_box, &[RETIRING], 0..1, 8).is_ok());
}

#[test]
fn late_entry_receipt_cannot_release_expired_plaintext_or_keep_old_keys() {
    use airgraph_core::clock::TENANT_TTL;
    use airgraph_wire::v0::{NETWORK_EPOCH_HOURS, REJOIN_JITTER_SECS};
    use kernel::{Kernel, Trace};
    let (writer, entry) = commit(b"must expire before late receipt", 1);
    let mut state = listener(&writer);
    let received = wall(72000);
    let shelf = airgraph_core::tenant::Shelf::cut(4, entry.boxed.placement().key()).unwrap();
    state.held.push((shelf, entry.boxed.clone(), received));
    let root = tempfile::tempdir().unwrap();
    let holding_expiry = WallTime(received.0 + TENANT_TTL);
    // Allow the initial join jitter without crossing the holding cutoff.
    let start = WallTime(holding_expiry.0 - Duration::from_secs(REJOIN_JITTER_SECS + 1));
    let network_epoch = |time: WallTime| time.0.as_secs() / (NETWORK_EPOCH_HOURS * 3600);
    assert_eq!(network_epoch(start), network_epoch(holding_expiry));
    let mut kernel = Kernel::new(root.path(), vec![config()], vec![state], start);
    kernel.watch_entry_checkpoint(0, entry.entry_id);
    kernel.command(0, Command::Start);
    kernel.until(|kernel| {
        kernel.clock.wall >= holding_expiry
            || entry_checkpoint(&kernel.trace, 0, entry.entry_id).is_some()
    });
    assert!(
        kernel.clock.wall < holding_expiry,
        "fixture missed the pre-expiry write"
    );
    let (_, pending) = entry_checkpoint(&kernel.trace, 0, entry.entry_id).unwrap();
    let no_message = |kernel: &Kernel| {
        !kernel
            .events
            .iter()
            .any(|(_, event)| matches!(event, NodeEvent::Message { .. }))
    };
    let progress = kernel.recovered(0);
    assert!(progress.batch.completed.contains(&entry.entry_id));
    assert!(!progress.batch.marker_durable);
    assert!(
        progress
            .held
            .iter()
            .any(|(_, boxed, _)| boxed.id() == entry.boxed.id())
    );
    assert!(kernel.receipt_queued(0, pending));
    assert!(no_message(&kernel));

    // Age the holding while the per-object receipt is still queued. Require
    // a fresh erase before any marker, not just an already-true Ready event.
    let before = kernel.trace.len();
    let before_events = kernel.events.len();
    let ring = context().ring;
    let generation = kernel.nodes[0].core.context_for(ring).unwrap();
    kernel.clock.wall = holding_expiry;
    kernel.input_next(0, Input::ClockAdvanced);
    kernel.drain();
    assert_eq!(kernel.nodes[0].core.context_for(ring), Some(generation));
    assert!(
        !kernel.events[before_events..]
            .iter()
            .any(|(owner, event)| { *owner == 0 && matches!(event, NodeEvent::LocalReady { .. }) })
    );
    let erase = kernel.trace[before..]
        .iter()
        .position(|item| {
            matches!(
                item,
                Trace::Durable {
                    node: 0,
                    operation: "erase"
                }
            )
        })
        .expect("calendar must write a new erase checkpoint");
    assert!(
        kernel
            .first_process_marker(0, 0)
            .is_none_or(|marker| marker > before + erase)
    );
    assert!(!kernel.receipt_queued(0, pending));
    let expired = kernel.recovered(0);
    assert!(expired.held.is_empty());
    assert!(knowledge(&expired).encoded().is_some());
    assert_eq!(
        knowledge(&expired).writers[0].tip.as_ref().unwrap().epoch,
        entry.position.epoch
    );
    assert!(no_message(&kernel));

    // This box's receipt expired, but a placement near the end of its
    // family epoch could still be held elsewhere until the shelf ages out.
    let before = kernel.trace.len();
    let epoch_end = knowledge(&expired)
        .clock
        .boundary(entry.position.epoch + 1)
        .unwrap();
    kernel.clock.wall = WallTime(epoch_end.0 + TENANT_TTL);
    kernel.input(0, Input::ClockAdvanced);
    kernel.drain();
    assert!(kernel.trace[before..].iter().any(|item| matches!(
        item,
        Trace::Durable {
            node: 0,
            operation: "erase"
        }
    )));
    let expired = kernel.recovered(0);
    assert!(expired.held.is_empty());
    assert!(knowledge(&expired).encoded().is_none());
    let tip = knowledge(&expired).writers[0].tip.as_ref().unwrap();
    assert!(tip.epoch > entry.position.epoch && tip.advance(entry.position.epoch, 1).is_err());
    assert!(no_message(&kernel));
}

fn r2_proof(
    state: &Snapshot,
    entry: &airgraph_core::author::CommittedEntry,
) -> airgraph_store::OwnCommit {
    airgraph_store::OwnCommit {
        conversation: entry.conv_id,
        cert: cert_digest(&author(state).identity.local.cert).unwrap(),
        stream: entry.stream_index,
        epoch: entry.position.epoch,
        first_counter: entry.first_counter(),
        count: entry.count(),
        blob_ref: entry.own_blob_ref().unwrap(),
    }
}

#[test]
fn c19_r2_282_proved_bodies_need_no_gate_opens() {
    c19_r2_restore_cut(282, false);
}

// Create actual durable reservations and signed commits. Seed the retained
// holdings in a single final archive checkpoint rather than repeatedly
// copying the harness's compatibility snapshot while building the fixture.
fn r2_commit_history(
    store: &mut FileStore,
    state: &mut Snapshot,
    now: WallTime,
    count: u64,
    entropy: &mut RestartEntropy,
) -> Vec<airgraph_core::author::CommittedEntry> {
    (0..count)
        .map(|i| {
            let reserve = TransactionId(state.transaction.0 + 1);
            let commit = TransactionId(reserve.0 + 1);
            author_mut(state)
                .reserve_position(i.to_be_bytes().to_vec(), 10, reserve)
                .unwrap();
            state.transaction = reserve;
            let reservation = store
                .reserve_intent_with_state_and_facts(
                    DurableBytes::new(1, author(state).pending_digest().unwrap().to_vec()),
                    state_bytes(state),
                    airgraph_store::FactUpdate::Unchanged,
                )
                .unwrap();
            let conv = state.sole_conversation_mut().unwrap();
            conv.author
                .as_mut()
                .unwrap()
                .commit_entry(
                    reserve,
                    commit,
                    &conv.knowledge,
                    CommitContext {
                        read_depth: 4,
                        timestamp: now.0.as_secs(),
                        now,
                        ttl: Duration::from_secs(460800),
                        maximum_derive: 8,
                    },
                    entropy,
                )
                .unwrap();
            state.transaction = commit;
            let exact = author(state).pending_committed().unwrap();
            store
                .commit_own_exact_checkpoint(
                    reservation,
                    (
                        DurableBytes::new(1, exact.boxed.bytes().to_vec()),
                        r2_proof(state, exact),
                    ),
                    exact.boxed.body_hash(),
                    airgraph_store::ArchiveCheckpoint {
                        state: state_bytes(state),
                        facts: airgraph_store::FactUpdate::Unchanged,
                        writes: &[],
                        removals: &[],
                    },
                )
                .unwrap();
            author_mut(state).place_committed(commit).unwrap()
        })
        .collect()
}

#[test]
fn c19_r2_intact_2250_reserves_on_own_pull_terminal() {
    c19_r2_restore_cut(2250, false);
}

#[test]
fn c19_r2_stale_restore_authenticates_only_the_new_head_before_reserve() {
    c19_r2_restore_cut(40, true);
}

fn c19_r2_restore_cut(count: u64, stale: bool) {
    use airgraph_core::events::PolicyObservation;
    use airgraph_core::tenant::Shelf;
    use airgraph_store::{ArchiveCheckpoint, BoxBody, BoxHeader, BoxRole, BoxWrite, FactUpdate};
    use airgraph_wire::schema::{Response, Verb, encode_placement};
    use kernel::{Kernel, Trace};

    let now = wall(72000);
    let root = tempfile::tempdir().unwrap();
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let writer = || network_config(2, vec![peer(129).pointer]);
    let mut kernel = Kernel::new(
        root.path(),
        vec![
            network_config(193, vec![peer(129).pointer]),
            writer(),
            network_config(129, vec![]),
        ],
        vec![Snapshot::default(), snapshot(7), Snapshot::default()],
        now,
    );
    let mut state = snapshot(7);
    // Counters are zero-based. Abandon a genuine durable reservation at zero
    // to put exactly `count` committed entries at 1..=count without reuse.
    author_mut(&mut state)
        .reserve_position(Vec::new(), 10, TransactionId(1))
        .unwrap();
    state.transaction = TransactionId(1);
    kernel
        .store(1)
        .reserve_intent_with_state_and_facts(
            DurableBytes::new(1, author(&state).pending_digest().unwrap().to_vec()),
            state_bytes(&state),
            airgraph_store::FactUpdate::Unchanged,
        )
        .unwrap();
    kernel.restart(1, writer());
    state = kernel.recovered(1);
    assert_eq!(author(&state).high_water().unwrap().counter, 0);
    assert!(author(&state).pending_intent().is_none());
    let mut entropy = RestartEntropy::default();
    let historical = r2_commit_history(kernel.store(1), &mut state, now, count, &mut entropy);
    let at_mark = historical.last().unwrap();

    let offered = if stale {
        // Continue the exact writer on a separate file store. The restoring
        // writer will start again from the independently persisted old cut.
        let mut fork = Snapshot::decode(state.encode(ByteLimit(16 << 20)).unwrap()).unwrap();
        let mut store = FileStore::open_exclusive(
            root.path().join("later-writer"),
            OpenMode::Create(state_bytes(&fork)),
            limits(),
        )
        .unwrap();
        r2_commit_history(&mut store, &mut fork, now, 2, &mut entropy)
            .pop()
            .unwrap()
    } else {
        at_mark.clone()
    };
    let archive: Vec<_> = historical
        .iter()
        .map(|entry| BoxWrite {
            header: BoxHeader {
                own_commit: Some(r2_proof(&state, entry)),
                role: BoxRole::Own,
                protocol_id: entry.boxed.id(),
                shelf: encode_placement(&shelf.placement()),
                placement: encode_placement(&entry.boxed.placement().placement()),
                expires: entry.expires.0.as_secs(),
                conversation: Some(entry.conv_id),
                ring: [0; 9],
            },
            body: BoxBody::Existing(entry.boxed.body_hash()),
        })
        .collect();
    state.held = historical
        .iter()
        .map(|entry| (shelf, entry.boxed.clone().into_archive(), now))
        .collect();
    state.batch.number = 1;
    state.batch.remaining = Some(state.held.iter().map(|(_, boxed, _)| boxed.id()).collect());
    let encoded = state.encode(ByteLimit(16 << 20)).unwrap();
    kernel
        .store(1)
        .erase_expired_checkpoint(
            &[],
            ArchiveCheckpoint {
                state: DurableBytes::new(encoded.version.0, encoded.bytes.into_vec()),
                facts: FactUpdate::Unchanged,
                writes: &archive,
                removals: &[],
            },
        )
        .unwrap();
    kernel.restart_with_commit_proofs(1, writer());
    let restored = kernel.recovered(1);
    assert_eq!(restored.held.len() as u64, count);
    assert_eq!(author(&restored).high_water(), Some(at_mark.position));
    assert_eq!(author(&restored).parents(), &[at_mark.entry_id]);
    assert_eq!(
        at_mark.position,
        Position {
            epoch: 10,
            counter: count
        }
    );
    // Same checked placement across both boxes, even when the offered inner
    // counter is above the cut. Prove the offered bytes independently.
    assert_eq!(offered.boxed.placement(), at_mark.boxed.placement());
    let opened = verify_open_entry(
        knowledge(&restored),
        &offered.boxed,
        &[10],
        offered.position.counter..offered.position.counter + 1,
        8,
    )
    .unwrap();
    assert_eq!(opened.entries[0].position, offered.position);

    let mut holder = Snapshot::default();
    holder.held.push((shelf, offered.boxed.clone(), now));
    kernel
        .store(0)
        .replace_durable(state_bytes(&holder))
        .unwrap();
    kernel.restart(0, network_config(193, vec![peer(129).pointer]));
    kernel.set_entropy(RestartEntropy(1_000_000));
    for node in [2, 0] {
        kernel.command(node, Command::Start);
        kernel.until(|kernel| ready(kernel, node));
    }
    kernel.request(
        0,
        2,
        Verb::Register {
            shelf: shelf.placement(),
            epoch: 0,
            write_depth: offered.boxed.placement().depth(),
        },
    );
    kernel.drain();
    assert!(matches!(
        kernel.replies.pop(),
        Some((2, _, Response::Accepted))
    ));
    kernel.nodes[1].core.enable_observations();
    kernel.command(1, Command::Start);
    kernel.drain();
    let _process = kernel.hold_due_calendar(1);
    // The intact case need not force a DATA reply for already-held boxes:
    // any ordinary terminal result releases the command. The stale fixture
    // withholds the real later DATA until after observing the durable mark.
    let held = if stale {
        kernel.until(|kernel| ready(kernel, 1));
        Some(kernel.take_paced_reply(1, |_, _, reply| {
            matches!(reply, Response::Data(Verb::Data { boxes, .. }) if boxes.iter().any(|bytes| bytes == offered.boxed.bytes()))
        }))
    } else {
        None
    };
    let begin = kernel.trace.len();
    kernel.input_next(1, keyed(offered.conv_id, 9, b"first after restore", 51));
    assert!(kernel.step_queued());
    assert_eq!(
        author(&kernel.recovered(1)).high_water(),
        Some(at_mark.position)
    );

    let terminal = |kernel: &Kernel| {
        kernel.trace[begin..].iter().any(|record| matches!(record,
            Trace::Policy { node: 1, observation: PolicyObservation::PullFinished { shelf: actual, .. }} if *actual == shelf))
    };
    if let Some(held) = held {
        kernel.input(1, Input::Network(held));
    }
    kernel.until(terminal);
    kernel.drain();
    let reserved = |kernel: &Kernel| {
        kernel.trace[begin..].iter().any(|record| {
            matches!(
                record,
                Trace::Durable {
                    node: 1,
                    operation: "reserve"
                }
            )
        })
    };
    if stale {
        // No turn-count or time ceiling: observe the actual reserve and look
        // back for historical archive reads while ordinary PROCESS is held.
        kernel.drain_current_until(|kernel| {
            author(&kernel.recovered(1)).parents() == [offered.entry_id] || reserved(kernel)
        });
        let reconciled = kernel.recovered(1);
        assert_eq!(author(&reconciled).high_water(), Some(offered.position));
        assert!(!reserved(&kernel));
        assert!(kernel.receipt_queued(1, reconciled.transaction));
        kernel.drain();
    }
    if !stale && !reserved(&kernel) {
        let deadline = kernel.hold_due_calendar(1);
        kernel.release_deadline(1, deadline);
        kernel.fire(1, deadline);
        kernel.drain();
        assert!(kernel.trace[begin..].iter().any(|item| matches!(item,
            Trace::BodyRead { node: 1, hash } if *hash == historical[0].boxed.body_hash())));
        assert_eq!(
            author(&kernel.recovered(1)).high_water(),
            Some(at_mark.position)
        );
        panic!(
            "own pull ended but archived counter 1 was reopened instead of reserving {}",
            count + 1
        );
    }
    let expected = Position {
        epoch: 10,
        counter: offered.position.counter + 1,
    };
    let durable = kernel.recovered(1);
    assert_eq!(author(&durable).high_water(), Some(expected));
    assert!(kernel.first_process_marker(1, begin).is_none());
    assert!(
        kernel.publication_outcomes.iter().any(|item| matches!(item,
        (1, CommandId(51), NodeEvent::PublishCommitted { position, .. }) if *position == expected))
    );
    {
        let reserve = kernel.trace[begin..]
            .iter()
            .position(|item| {
                matches!(
                    item,
                    Trace::Durable {
                        node: 1,
                        operation: "reserve"
                    }
                )
            })
            .unwrap();
        let historical_hashes: BTreeSet<_> = historical
            .iter()
            .map(|entry| entry.boxed.body_hash())
            .collect();
        let rescanned = kernel.trace[begin..begin + reserve]
            .iter()
            .filter(|item| {
                matches!(item,
            Trace::BodyRead { node: 1, hash } if historical_hashes.contains(hash))
            })
            .count();
        assert_eq!(
            rescanned, 0,
            "authenticated counter {} reconciled and reserved at {}, but redundant history was read first",
            offered.position.counter, expected.counter
        );
    }
}
