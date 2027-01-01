use super::*;
use airgraph_core::author::{CommitContext, CommittedEntry};
use airgraph_core::first_contact::accept::{build_acceptance, open_acceptance};
use airgraph_core::first_contact::{
    AcceptanceCandidate, CandidateRoot, KnockTerms, OutboundKnock, build_knock_thread,
    open_knock_drop, seal_knock_drop,
};
use airgraph_core::identity::{Knowledge, decode_shareable_card, provision_fresh_identity};
use airgraph_core::opening::OpeningEntry;
use airgraph_core::tenant::Shelf;
use airgraph_store::{BoxHeader, BoxRole};
use airgraph_transport::driver::{OsEntropy, recover_reference_snapshot};
use airgraph_transport::{ConversationCapability, DriverError};
use airgraph_wire::schema::encode_placement;
use airgraph_wire::v0;
use std::sync::{Arc, atomic::AtomicU64};

const EPOCH: u64 = 7_000;
const CARD_DEPTH: u16 = 12;
const FAMILY_HOURS: u64 = 8;
const SPAN: u64 = v0::NETWORK_EPOCH_HOURS * 3600;
const E0: u64 = (EPOCH + 1) * (v0::NETWORK_EPOCH_HOURS / FAMILY_HOURS);
const WALL: u64 = (EPOCH + 1) * SPAN + 5 * FAMILY_HOURS * 3600;

fn candidate_fixture() -> (Snapshot, Vec<CommittedEntry>) {
    let mut entropy = OsEntropy;
    let alice = provision_fresh_identity(&Secret::new([31; 32]), Secret::new([32; 32])).unwrap();
    let bob = provision_fresh_identity(&Secret::new([33; 32]), Secret::new([34; 32])).unwrap();
    let (card, pq) = decode_shareable_card(&bob.export_card().unwrap()).unwrap();
    let thread = build_knock_thread(
        &alice,
        card,
        &pq,
        KnockTerms {
            epoch_hours: FAMILY_HOURS,
            window_hours: 192,
            intro: None,
        },
        &mut entropy,
    )
    .unwrap();
    let drop = seal_knock_drop(&thread, EPOCH + 1, CARD_DEPTH, &mut entropy).unwrap();
    let admitted = open_knock_drop(&bob, EPOCH + 1, CARD_DEPTH, &drop).unwrap();
    let output = build_acceptance(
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
    let exact_reply = output
        .recordable()
        .seal_drop(&admitted.keys, EPOCH + 1, 5, &mut entropy)
        .unwrap();
    let accepted = open_acceptance(&alice, &thread, EPOCH + 1, &exact_reply).unwrap();
    let id = accepted.keys.conv_id;
    let clock =
        FamilyClock::new(FAMILY_HOURS, v0::MIN_EPOCH_HOURS, v0::NETWORK_EPOCH_HOURS).unwrap();
    let root_a = Tip {
        epoch: E0,
        chain: Secret::new(*accepted.keys.root_a.as_bytes()),
    };
    let root_b = Tip {
        epoch: E0,
        chain: Secret::new(*accepted.keys.root_b.as_bytes()),
    };
    let knowledge = Knowledge::established(
        id,
        Secret::new(*accepted.keys.conv_secret.as_bytes()),
        clock,
        [
            WriterRow {
                card: thread.offer.sender,
                generation: 1,
                cert: thread.offer.cert,
                stream_index: thread.offer.stream_index,
                status: 0,
                tip: Some(root_a),
            },
            WriterRow {
                card,
                generation: 1,
                cert: accepted.cert,
                stream_index: accepted.stream_index,
                status: 0,
                tip: Some(root_b.advance(E0, 0).unwrap()),
            },
        ],
    )
    .unwrap();
    let mut writer = Author::new(
        WriterIdentity {
            local: bob.local().clone(),
            stream_index: accepted.stream_index,
        },
        root_b,
        None,
        Vec::new(),
    );
    let mut exact = Vec::new();
    for (index, tick) in (E0 + 1..=E0 + 2).enumerate() {
        let intent = TransactionId(2 * index as u64 + 1);
        let commit = TransactionId(intent.0 + 1);
        let now = clock.boundary(tick).unwrap();
        writer
            .reserve_position(vec![index as u8], tick, intent)
            .unwrap();
        writer
            .commit_entry(
                intent,
                commit,
                &knowledge,
                CommitContext {
                    read_depth: 4,
                    timestamp: now.0.as_secs(),
                    now,
                    ttl: airgraph_core::clock::TENANT_TTL,
                    maximum_derive: 1,
                },
                &mut entropy,
            )
            .unwrap();
        exact.push(writer.place_committed(commit).unwrap());
    }
    let thread_id = thread.keys.thread_id;
    let started = WallTime(Duration::from_secs(EPOCH * SPAN));
    let outbound = OutboundKnock {
        first_drop: Some(started),
        posted_epochs: [EPOCH, EPOCH + 1].into_iter().collect(),
        observed_epoch: Some(EPOCH + 1),
        crossed_epoch: true,
        ..OutboundKnock::queued(started, thread)
    };
    (
        Snapshot {
            airplane: true,
            self_identity: Some(alice),
            outbound_knocks: vec![outbound],
            acceptance_candidates: vec![AcceptanceCandidate {
                thread_id,
                found_epoch: EPOCH + 1,
                accepted,
                root: CandidateRoot::Pending,
            }],
            ..Snapshot::default()
        },
        exact,
    )
}

fn offline_driver(path: &Path) -> Node {
    let mut options = options(path, pointer(), false);
    options.core.rings.clear();
    options.core.max_derive_ahead_epochs = 1;
    options.core.max_counter_trials = 2;
    Node::open_with_wall_clock(options, 8 * 1024 * 1024, Arc::new(AtomicU64::new(WALL))).unwrap()
}

fn save_remote_box(store: &mut FileStore, entry: &CommittedEntry) {
    let paid = entry.boxed.placement();
    let shelf = Shelf::cut(paid.depth() - 1, paid.key()).unwrap();
    store
        .write_box(
            BoxHeader {
                own_commit: None,
                role: BoxRole::Tenant,
                protocol_id: entry.boxed.id(),
                shelf: encode_placement(&shelf.placement()),
                placement: encode_placement(&paid.placement()),
                expires: entry.received.0.as_secs() + airgraph_core::clock::TENANT_TTL.as_secs(),
                conversation: None,
                ring: [0; 9],
            },
            entry.boxed.bytes(),
        )
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn crossed_witness_reopens_before_proof_and_after_the_install_image() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("crossed");
    let (pending, exact) = candidate_fixture();
    let conv_id = exact[0].conv_id;
    drop(
        FileStore::open_exclusive(&path, OpenMode::Create(state_bytes(&pending)), limits())
            .unwrap(),
    );
    let mut node = offline_driver(&path);
    node.start().await.unwrap();
    assert!(node.list_conversations().await.unwrap().is_empty());
    assert_eq!(
        node.list_conversation_states().await.unwrap()[0].capability,
        ConversationCapability::WaitingForRoot
    );
    assert!(matches!(
        node.publish(conv_id, b"before proof".to_vec()).await,
        Err(DriverError::Core(StepError::CommandRejected(
            CommandRejection::OpeningPending
        )))
    ));
    drop(node);

    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    for entry in &exact {
        save_remote_box(&mut store, entry);
    }
    drop(store);

    let mut node = offline_driver(&path);
    node.start().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(event) = node.poll_event(Duration::from_millis(10)).await.unwrap()
                && matches!(event.event, NodeEvent::ConversationChanged(state)
                    if state.conv_id == conv_id && state.capability == ConversationCapability::Undesignated)
            {
                break;
            }
        }
    }).await.expect("crossed witness installation");
    drop(node);

    let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    assert_eq!(
        store.recover_current().unwrap().state.schema(),
        airgraph_core::recovery::STATE_SCHEMA.0
    );
    let installed = recover_reference_snapshot(&store, ByteLimit(8 * 1024 * 1024)).unwrap();
    let root = installed.acceptance_candidates[0].root;
    let CandidateRoot::Settled {
        epoch0: E0,
        witness: Some(witness),
    } = root
    else {
        panic!("expected witnessed install, found {root:?}");
    };
    assert!(exact.iter().any(|entry| witness
        == OpeningEntry {
            position: entry.position,
            entry_id: entry.entry_id
        }));
    assert!(
        installed
            .batch
            .remaining
            .as_ref()
            .is_some_and(|ids| !ids.is_empty())
    );
    drop(store);

    let mut restarted = offline_driver(&path);
    restarted.start().await.unwrap();
    assert_eq!(
        restarted.list_conversations().await.unwrap()[0].conv_id,
        conv_id
    );
    let observed = tokio::time::timeout(Duration::from_secs(10), async {
        let mut ids = std::collections::BTreeSet::new();
        while ids.len() != exact.len() {
            if let Some(event) = restarted
                .poll_event(Duration::from_millis(10))
                .await
                .unwrap()
                && let NodeEvent::Message {
                    conv_id: received,
                    entry_id,
                    ..
                } = event.event
            {
                assert_eq!(received, conv_id);
                assert!(ids.insert(entry_id));
                restarted.acknowledge(entry_id).await.unwrap();
            }
        }
        ids
    })
    .await
    .expect("durable historical work after restart");
    assert_eq!(observed, exact.iter().map(|entry| entry.entry_id).collect());
    drop(restarted);
    let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    let final_image = recover_reference_snapshot(&store, ByteLimit(8 * 1024 * 1024)).unwrap();
    assert_eq!(final_image.acceptance_candidates[0].root, root);
}
