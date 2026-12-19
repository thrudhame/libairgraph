//! Written, UNRUN driver tests. Actual CoreNode, crypto and exclusive file store;
//! no production mock stepper/authentication/durability success path.

use airgraph_core::author::{Author, LocalIdentity, WriterIdentity};
use airgraph_core::clock::FamilyClock;
use airgraph_core::contract::*;
use airgraph_core::identity::{
    WriterRow, author_fingerprint, mint_device_cert, sign_knowledge_bundle, verify_import_bundle,
};
use airgraph_core::recovery::{STATE_SCHEMA, Snapshot};
use airgraph_core::stream::Tip;
use airgraph_crypto::digest::{LocalHashPurpose, body_hash, derive32, hash_canonical, hash_local};
use airgraph_crypto::{Secret, kem::derive_pq_companion, sign::public_key};
use airgraph_store::{DurableBytes, FileStore, OpenMode, StoreLimits};
use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, PublishOutcome};
use airgraph_transport::driver::{
    Node, NodeConfig, NodeEvent, OpenOptions, ReaderLevers, RingConfig, restart_node,
};
use airgraph_wire::codec::Value;
use airgraph_wire::schema::{Card, b};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "driver_recovery/crossed.rs"]
mod crossed;

// Leave time for startup or rejoin to finish after the ring's join jitter.
const STARTUP_WAIT: Duration = Duration::from_secs(90);

fn limits() -> StoreLimits {
    StoreLimits {
        max_state_bytes: 8 * 1024 * 1024,
    }
}
fn ring() -> RingKey {
    RingKey {
        connection: ConnectionId(1),
        family: AddressFamily::Ipv4,
    }
}
fn pointer() -> std::net::SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}
fn config(pointer: std::net::SocketAddr) -> NodeConfig {
    NodeConfig {
        rings: vec![RingConfig {
            key: ring(),
            pointer,
            seeds: vec![],
        }],
        levers: ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
        tenant_capacity: 4 * 1024 * 1024,
        deposit_capacity: 4 * 1024 * 1024,
        registration_capacity: 1024,
        state_limit: ByteLimit(8 * 1024 * 1024),
        max_derive_ahead_epochs: 128,
        distribution_centre: false,
        max_counter_trials: 1024,
        prekey_policy: None,
    }
}
fn options(path: &Path, pointer: std::net::SocketAddr, create: bool) -> OpenOptions {
    OpenOptions {
        path: path.to_owned(),
        create,
        core: config(pointer),
        store_limits: limits(),
    }
}
fn blocking_writer(path: &Path) -> BlockingNode {
    BlockingNode::open(BlockingOptions {
        path: path.to_owned(),
        create: false,
        ring: Some(BlockingRing {
            bind: pointer(),
            seeds: vec![],
        }),
        levers: ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
        prekey_policy: None,
    })
    .unwrap()
}
fn state_bytes(snapshot: &Snapshot) -> DurableBytes {
    let state = snapshot.encode(ByteLimit(8 * 1024 * 1024)).unwrap();
    DurableBytes::new(state.version.0, state.bytes.into_vec())
}
fn recovered(path: &Path) -> airgraph_store::Recovery {
    let store = FileStore::open_exclusive(path, OpenMode::Existing, limits()).unwrap();
    store.recover_current().unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn open_is_no_bind_airplane_survives_restart_and_offline_closes_sockets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node");
    let pointer = pointer();
    let snapshot = Snapshot {
        airplane: true,
        ..Snapshot::default()
    };
    drop(
        FileStore::open_exclusive(&path, OpenMode::Create(state_bytes(&snapshot)), limits())
            .unwrap(),
    );
    let mut node = Node::open(options(&path, pointer, false)).unwrap();
    let status = node.status().await.unwrap();
    assert!(status.airplane);
    assert!(!status.online);
    assert!(status.bound.is_empty());
    node.start().await.unwrap();
    let status = node.status().await.unwrap();
    assert!(status.airplane);
    assert!(status.bound.is_empty());
    node.set_airplane(false).await.unwrap();
    let status = node.status().await.unwrap();
    assert!(status.online);
    assert!(!status.airplane);
    assert_eq!(status.bound.len(), 1);
    node.set_airplane(true).await.unwrap();
    let status = node.status().await.unwrap();
    assert!(status.airplane);
    assert!(!status.online);
    assert!(status.bound.is_empty());
    // Clock opportunities still run locally without reopening network.
    let _ = node.poll_event(Duration::ZERO).await.unwrap();
    assert!(node.status().await.unwrap().bound.is_empty());
    drop(node);
    let mut restarted = restart_node(options(&path, pointer, true)).unwrap();
    let status = restarted.status().await.unwrap();
    assert!(status.airplane);
    assert!(status.bound.is_empty());
    restarted.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn existing_corrupt_store_never_becomes_create_or_a_new_identity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node");
    let pointer = pointer();
    let node = Node::open(options(&path, pointer, true)).unwrap();
    drop(node);
    assert!(Node::open(options(&path, pointer, true)).is_err());
    let authoritative = path.join("current.agstore");
    std::fs::write(&authoritative, b"corrupt current image").unwrap();
    assert!(restart_node(options(&path, pointer, false)).is_err());
    assert_eq!(
        std::fs::read(authoritative).unwrap(),
        b"corrupt current image"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn old_store_schemas_request_reprovision_without_rewriting() {
    for version in [6, 7, 8, 9, 10, 11, 14] {
        assert_old_store_schema_requires_reprovision(version);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn schema_12_actual_open_requires_reprovision_without_mutation() {
    assert_old_store_schema_requires_reprovision(12);
}

#[tokio::test(flavor = "current_thread")]
async fn schema_13_actual_open_requires_reprovision_without_mutation() {
    // Complete current.agstore emitted by signed 5866a07 (schema 13), not
    // a schema-14 image relabelled with a legacy version number.
    let hex = include_str!("fixtures/schema-13.agstore.hex").trim();
    let fixture = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("copied-schema-13");
    drop(
        FileStore::open_exclusive(
            &path,
            OpenMode::Create(state_bytes(&Snapshot::default())),
            limits(),
        )
        .unwrap(),
    );
    let image = path.join("current.agstore");
    std::fs::write(&image, &fixture).unwrap();
    let error = Node::open(options(&path, pointer(), false))
        .err()
        .expect("legacy schema must not be opened");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(std::fs::read(image).unwrap(), fixture);
}

#[test]
fn r1_schema_14_actual_node_open_requires_reprovision_without_mutation() {
    // Emitted by signed 6279651, including an installed pending intent.
    let hex = include_str!("fixtures/schema-14.agstore.hex").trim();
    let fixture = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("schema-14");
    drop(FileStore::open(&path, OpenMode::Create(state_bytes(&Snapshot::default()))).unwrap());
    let current = path.join("current.agstore");
    std::fs::write(&current, &fixture).unwrap();
    let staging = path.join("current.next");
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        file.mode(0o600);
    }
    std::io::Write::write_all(&mut file.open(&staging).unwrap(), b"staged legacy scratch").unwrap();
    let before = std::fs::read_dir(&path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<std::collections::BTreeSet<_>>();
    let error = Node::open(options(&path, pointer(), false))
        .err()
        .expect("legacy open must reject");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(std::fs::read(current).unwrap(), fixture);
    assert_eq!(std::fs::read(staging).unwrap(), b"staged legacy scratch");
    assert_eq!(
        std::fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>(),
        before
    );
}

#[test]
fn c15_schema_15_open_rejects_before_removing_staging() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node");
    // A throwaway rootless image with the schema-15 tuple shape (empty
    // Readers, so no branch records to down-convert). No production migration.
    let state = state_bytes(&Snapshot::default());
    let Value::Array(mut tuple) = airgraph_wire::codec::decode_strict(state.as_slice()).unwrap()
    else {
        panic!("snapshot tuple")
    };
    tuple[0] = Value::Uint(15);
    let fixture = DurableBytes::new(
        15,
        airgraph_wire::codec::encode_canonical(&Value::Array(tuple)),
    );
    drop(FileStore::open(&path, OpenMode::Create(fixture)).unwrap());
    let image = path.join("current.agstore");
    let before = std::fs::read(&image).unwrap();
    let staging = path.join("current.next");
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        file.mode(0o600);
    }
    std::io::Write::write_all(&mut file.open(&staging).unwrap(), b"schema 15 staging").unwrap();
    let error = Node::open(options(&path, pointer(), false))
        .err()
        .expect("legacy open must reject");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(std::fs::read(image).unwrap(), before);
    assert_eq!(std::fs::read(staging).unwrap(), b"schema 15 staging");
}

#[test]
fn group_commit_actual_schema_16_store_is_rejected_without_repair() {
    // Stopped Node emitted by signed cdb1753, with an archive holding, receipt
    // head, ordinal proof, and interrupted image/ref scratch.
    let fixture = include_str!("fixtures/schema-16-stopped-store.hex");
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("node");
    let expected = copy_stopped_store_fixture(&root, fixture);
    assert_eq!(
        &expected[Path::new("current.agstore")][8..12],
        &6u32.to_be_bytes()
    );
    assert!(expected.contains_key(Path::new("current.next")));
    assert!(expected.keys().any(|p| p.starts_with("boxes/bodies")));
    assert!(expected.keys().any(|p| p.ends_with("box.next")));
    let error = Node::open(options(&root, pointer(), false))
        .err()
        .expect("old Node must require re-provisioning");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(store_tree_files(&root), expected);
}

#[test]
fn a06_actual_schema_17_store_requires_reprovision_without_repair() {
    // Captured from signed d0eca8e after stop with one exact commit and its
    // archive body. This is an actual schema-17 store, not relabelled bytes.
    let fixture = include_str!("fixtures/schema-17-stopped-store.hex");
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("node");
    let mut expected = copy_stopped_store_fixture(&root, fixture);
    // writer_fixture creates a rootless store, whose outer format is 3.
    assert_eq!(
        &expected[Path::new("current.agstore")][8..12],
        &3u32.to_be_bytes(),
    );
    assert!(expected.keys().any(|p| p.starts_with("boxes/bodies")));
    // A valid legacy image with leftover scratch must be refused before
    // repair, including before the stale scratch is unlinked.
    let staging = b"legacy scratch".to_vec();
    std::fs::write(root.join("current.next"), &staging).unwrap();
    expected.insert("current.next".into(), staging);
    let error = Node::open(options(&root, pointer(), false))
        .err()
        .expect("schema 17 must require re-provisioning");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(store_tree_files(&root), expected);
}

#[test]
fn actual_schema_18_census_store_requires_reprovision_before_repair() {
    // Generated using ec7e464's unmodified schema-18 encoder and FileStore.
    // Contains two posting markers, a finalized sample with dedup sets, and
    // an open sample. Do not simulate this by relabelling a schema-19 image.
    let fixture = include_str!("fixtures/schema-18-census-store.hex");
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("node");
    let mut expected = copy_stopped_store_fixture(&root, fixture);
    let staging = b"interrupted schema 18 write".to_vec();
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        file.mode(0o600);
    }
    std::io::Write::write_all(&mut file.open(root.join("current.next")).unwrap(), &staging)
        .unwrap();
    expected.insert("current.next".into(), staging);
    let error = Node::open(options(&root, pointer(), false))
        .err()
        .expect("schema 18 must require re-provisioning");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(store_tree_files(&root), expected);
}

#[test]
fn c10_actual_schema_19_reader_store_requires_reprovision_without_repair() {
    // Created and opened with the unmodified 404b0e2 encoder and FileStore.
    let fixture = include_str!("fixtures/schema-19-conversation-store.hex");
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node");
    let expected = copy_stopped_store_fixture(&path, fixture);
    let error = Node::open(options(&path, pointer(), false))
        .err()
        .expect("schema 19 must require re-provisioning");
    assert!(
        matches!(
            error,
            airgraph_transport::DriverError::UnsupportedStoreSchema
        ),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(store_tree_files(&path), expected);
}

#[test]
fn actual_schema_22_store_requires_reprovision_without_repair() {
    // Captured after a clean CLI stop with the encoder at da19c24.
    let fixture = include_str!("fixtures/schema-22-stopped-store.hex");
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node");
    let mut expected = copy_stopped_store_fixture(&path, fixture);
    std::fs::copy(path.join("current.agstore"), path.join("current.next")).unwrap();
    expected.insert(
        "current.next".into(),
        expected[Path::new("current.agstore")].clone(),
    );
    let error = Node::open(options(&path, pointer(), false))
        .err()
        .expect("schema 22 must require re-provisioning");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(store_tree_files(&path), expected);
}

#[test]
fn schema_24_store_requires_reprovision_without_repair() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("node");
    let state = state_bytes(&Snapshot::default());
    // The empty schema-24 snapshot had 19 fields and no dropped table.
    let Value::Array(mut fields) = airgraph_wire::codec::decode_strict(state.as_slice()).unwrap()
    else {
        panic!("snapshot tuple");
    };
    fields.truncate(19);
    fields[0] = Value::Uint(24);
    drop(
        FileStore::open(
            &root,
            OpenMode::CreateWithOrdinalProof(DurableBytes::new(
                24,
                airgraph_wire::codec::encode_canonical(&Value::Array(fields)),
            )),
        )
        .unwrap(),
    );
    std::fs::copy(root.join("current.agstore"), root.join("current.next")).unwrap();
    let before = store_tree_files(&root);
    let error = Node::open(options(&root, pointer(), false))
        .err()
        .expect("schema 24 must require re-provisioning");
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(store_tree_files(&root), before);
}

#[test]
fn rejects_schema_25_without_modifying_files() {
    // Exact Snapshot::default() bytes from 39d903a.
    assert_rejects_legacy_runtime_snapshot(
        25,
        include_str!("fixtures/schema-25-empty-runtime.hex"),
    );
}

#[test]
fn phase2_schema_26_store_is_refused_without_rewriting_the_checkpoint() {
    // Exact Snapshot::default() bytes from ea07409.
    assert_rejects_legacy_runtime_snapshot(
        26,
        include_str!("fixtures/schema-26-empty-runtime.hex"),
    );
}

#[test]
fn reply_journey_schema_27_store_is_refused_without_rewriting_the_checkpoint() {
    // Exact Snapshot::default() bytes from a59f441.
    let fixture = include_str!("fixtures/schema-27-empty-runtime.hex");
    assert_rejects_legacy_runtime_snapshot(27, fixture);
}

#[test]
fn opening_schema_28_store_is_refused_without_rewriting_the_checkpoint() {
    assert_rejects_legacy_runtime_snapshot(
        28,
        include_str!("fixtures/schema-28-empty-runtime.hex"),
    );
}

#[test]
fn opening_schema_29_store_is_refused_without_rewriting_the_checkpoint() {
    // Exact Snapshot::default() bytes from 322c35d.
    let fixture = concat!(
        "9819181d00f48080808080860080f4f680f68084",
        "f6f68082f6f6f6808080808080f6f68080808080",
    );
    assert_rejects_legacy_runtime_snapshot(29, fixture);
}

#[test]
fn blocking_accept_reports_an_unknown_invitation_without_claiming_success() {
    use airgraph_core::contract::CommandRejection;
    use airgraph_transport::blocking::{BlockingError, BlockingOptions};

    let dir = tempfile::tempdir().unwrap();
    let mut node = BlockingNode::open(BlockingOptions {
        path: dir.path().join("node"),
        create: true,
        ring: None,
        levers: ReaderLevers {
            ask_while_discovering: false,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
        prekey_policy: None,
    })
    .unwrap();
    assert!(matches!(
        node.accept_knock([8; 32]),
        Err(BlockingError::CommandRejected(
            CommandRejection::UnknownKnockThread
        ))
    ));
}

fn assert_rejects_legacy_runtime_snapshot(schema: u32, fixture: &str) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let hex = fixture.trim();
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    drop(
        FileStore::open(
            &root,
            OpenMode::CreateWithOrdinalProof(DurableBytes::new(schema, bytes)),
        )
        .unwrap(),
    );
    std::fs::copy(root.join("current.agstore"), root.join("current.next")).unwrap();
    let before = store_tree_files(&root);
    let error = Node::open(options(&root, pointer(), false))
        .err()
        .unwrap_or_else(|| panic!("schema {schema} must require re-provisioning"));
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(store_tree_files(&root), before);
}

fn copy_stopped_store_fixture(
    root: &Path,
    fixture: &str,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut expected = std::collections::BTreeMap::new();
    for entry in fixture.split('>').filter(|entry| !entry.is_empty()) {
        let (name, hex) = entry.split_once('\n').unwrap();
        let hex: String = hex.lines().collect();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        expected.insert(std::path::PathBuf::from(name), bytes);
    }
    for (name, bytes) in &expected {
        let parent = root.join(name).parent().unwrap().to_owned();
        let mut dirs = std::fs::DirBuilder::new();
        dirs.recursive(true);
        let mut file = std::fs::OpenOptions::new();
        file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            dirs.mode(0o700);
            file.mode(0o600);
        }
        dirs.create(parent).unwrap();
        std::io::Write::write_all(&mut file.open(root.join(name)).unwrap(), bytes).unwrap();
    }
    expected
}

fn store_tree_files(root: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut dirs = vec![root.to_owned()];
    let mut files = std::collections::BTreeMap::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                dirs.push(path);
            } else {
                files.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }
    files
}

fn assert_old_store_schema_requires_reprovision(version: u32) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node");
    let snapshot = if version == 11 {
        let source = directory.path().join("current-writer");
        writer_fixture(&source);
        recovered(&source).state
    } else {
        state_bytes(&Snapshot::default())
    };
    let Value::Array(mut fields) =
        airgraph_wire::codec::decode_strict(snapshot.as_slice()).unwrap()
    else {
        panic!("runtime snapshot array");
    };
    fields.truncate(17); // Schema 14 added exact PROCESS coverage.
    if version <= 7 {
        fields.truncate(14); // Schema 8 added burn and heal state.
    } else if version == 9 {
        fields.truncate(16); // Schema 10 moved piece evidence to the node.
    }
    if version < 11 {
        let Value::Array(batch) = &mut fields[8] else {
            panic!("processing batch array");
        };
        batch.truncate(3); // Schema 11 adds the remaining box inventory.
    } else if version == 11 {
        let Value::Array(conversations) = &mut fields[3] else {
            panic!("conversations array");
        };
        let [Value::Array(writer)] = conversations.as_mut_slice() else {
            panic!("one writer conversation");
        };
        assert_eq!(writer.len(), 7);
        writer.pop(); // Schema 29 adds the per-conversation prekeys.
        writer.pop(); // Schema 29 adds the first-contact opening record.
        writer.pop(); // Schema 22 adds the unsigned emission queue.
        writer.pop(); // Schema 11 conversation has no keyed publish results.
    }
    fields[0] = Value::Uint(u64::from(version));
    let legacy = DurableBytes::new(
        version,
        airgraph_wire::codec::encode_canonical(&Value::Array(fields)),
    );
    drop(FileStore::open_exclusive(&path, OpenMode::Create(legacy), limits()).unwrap());
    let image = path.join("current.agstore");
    let before = std::fs::read(&image).unwrap();
    let error = Node::open(options(&path, pointer(), false))
        .err()
        .expect("an old schema must not be opened");
    assert!(matches!(
        error,
        airgraph_transport::DriverError::UnsupportedStoreSchema
    ));
    assert_eq!(error.to_string(), "unsupported store schema, re-provision");
    assert_eq!(std::fs::read(image).unwrap(), before);
}

#[tokio::test(flavor = "current_thread")]
async fn stop_reopen_keeps_current_ring_identity_and_exclusive_owner() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("node");
    let pointer = pointer();
    let mut node = Node::open(options(&path, pointer, true)).unwrap();
    assert!(Node::open(options(&path, pointer, false)).is_err());
    node.start().await.unwrap();
    let first = node.status().await.unwrap();
    assert_eq!(first.peers.len(), 1);
    let identity = first.peers[0].1.id;
    node.stop().await.unwrap();
    assert!(node.status().await.unwrap().bound.is_empty());
    drop(node);
    let mut node = restart_node(options(&path, pointer, false)).unwrap();
    assert!(node.status().await.unwrap().bound.is_empty());
    node.start().await.unwrap();
    let second = node.status().await.unwrap();
    assert_eq!(second.peers[0].1.id, identity);
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn production_driver_bootstraps_real_udp_and_rejoins_after_airplane() {
    let directory = tempfile::tempdir().unwrap();
    let seed_pointer = pointer();
    let reader_pointer = pointer();
    let mut seed = Node::open(options(&directory.path().join("seed"), seed_pointer, true)).unwrap();
    let mut reader_options = options(&directory.path().join("reader"), reader_pointer, true);
    reader_options.core.rings[0].seeds.push(seed_pointer);
    let mut reader = Node::open(reader_options).unwrap();
    seed.start().await.unwrap();
    reader.start().await.unwrap();
    let joined = tokio::time::timeout(STARTUP_WAIT, async {
        loop {
            let (seed_event, reader_event) = tokio::join!(
                seed.poll_event(Duration::from_millis(5)),
                reader.poll_event(Duration::from_millis(5))
            );
            seed_event.unwrap();
            if let Some(event) = reader_event.unwrap()
                && let NodeEvent::RemoteJoined { peer, .. } = event.event
            {
                break peer;
            }
        }
    })
    .await
    .expect("diagnostic wait for actual UDP join expired");
    assert_eq!(joined.pointer, seed_pointer);
    assert_ne!(joined.id, [0; 32]);
    let before = reader.status().await.unwrap().peers[0].1.id;
    reader.set_airplane(true).await.unwrap();
    assert!(reader.status().await.unwrap().bound.is_empty());
    reader.set_airplane(false).await.unwrap();
    tokio::time::timeout(STARTUP_WAIT, async {
        loop {
            let (seed_event, reader_event) = tokio::join!(
                seed.poll_event(Duration::from_millis(5)),
                reader.poll_event(Duration::from_millis(5))
            );
            seed_event.unwrap();
            if let Some(event) = reader_event.unwrap()
                && matches!(event.event, NodeEvent::RemoteJoined { .. })
            {
                break;
            }
        }
    })
    .await
    .expect("diagnostic wait for revalidated rejoin expired");
    assert_eq!(reader.status().await.unwrap().peers[0].1.id, before);
    reader.stop().await.unwrap();
    seed.stop().await.unwrap();
}

/// Disposable post-genesis test material using the actual provider and core
/// verification seams. Not a product grant constructor or alternate content path.
fn writer_fixture(path: &Path) {
    let persona = Secret::new([11; 32]);
    let device = Secret::new([12; 32]);
    let master = Secret::new([13; 32]);
    let cert = mint_device_cert(&persona, public_key(&device)).unwrap();
    let pq = derive_pq_companion(&persona).unwrap();
    let next = public_key(&Secret::new([14; 32]));
    let h_next = hash_canonical(&Value::Array(vec![b(&next)])).unwrap();
    let card = Card {
        persona_pub: cert.persona_pub,
        h_next,
        pq_fp: pq.fingerprint().unwrap(),
    };
    let conv_id = hash_canonical(&Value::Array(vec![
        Value::Text("airgraph:conv-id:v0".into()),
        b(master.as_bytes()),
    ]))
    .unwrap();
    let secret = derive32(
        "airgraph:conv-secret:v0",
        &Value::Array(vec![b(master.as_bytes())]),
    )
    .unwrap();
    let family = FamilyClock::new(
        2,
        airgraph_wire::v0::MIN_EPOCH_HOURS,
        airgraph_wire::v0::MAX_EPOCH_HOURS,
    )
    .unwrap();
    let wall = WallTime(SystemTime::now().duration_since(UNIX_EPOCH).unwrap());
    let epoch = family.epoch(wall);
    let chain = [15; 32];
    let stream_index = [16; 16];
    let row = WriterRow {
        card,
        generation: 1,
        cert,
        stream_index,
        status: 0,
        tip: Some(Tip {
            epoch,
            chain: Secret::new(chain),
        }),
    };
    let bundle = sign_knowledge_bundle(
        conv_id,
        0,
        &secret,
        family,
        &[row],
        &device,
        wall.0.as_secs(),
    )
    .unwrap();
    let knowledge = verify_import_bundle(
        &bundle,
        author_fingerprint(&cert.persona_pub).unwrap(),
        None,
    )
    .unwrap();
    let author = Author::new(
        WriterIdentity {
            local: std::sync::Arc::new(LocalIdentity {
                persona_seed: persona,
                device_seed: device,
                cert,
            }),
            stream_index,
        },
        Tip {
            epoch,
            chain: Secret::new(chain),
        },
        None,
        vec![],
    );
    let snapshot = Snapshot::with_conversation(knowledge, Some(author));
    drop(
        FileStore::open_exclusive(path, OpenMode::Create(state_bytes(&snapshot)), limits())
            .unwrap(),
    );
}

#[tokio::test(flavor = "current_thread")]
async fn keyed_submit_does_not_service_restore_and_reports_each_command() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("writer");
    writer_fixture(&path);
    let mut node = Node::open(options(&path, pointer(), false)).unwrap();
    node.start().await.unwrap();
    let conv_id = node.list_conversations().await.unwrap()[0].conv_id;
    let first = node
        .publish_keyed(conv_id, 1, b"first".to_vec())
        .await
        .unwrap();
    let second = node
        .publish_keyed(conv_id, 2, b"second".to_vec())
        .await
        .unwrap();
    let rejected = node
        .publish_keyed([0; 32], 1, b"no writer".to_vec())
        .await
        .unwrap();
    assert_eq!(node.store_status().unwrap().usage.body_count, 0);
    assert_ne!(first, second);
    assert_ne!(first, rejected);
    assert_ne!(second, rejected);
    let (mut commits, mut rejection) = (Vec::new(), None);
    tokio::time::timeout(STARTUP_WAIT, async {
        while commits.len() < 2 || rejection.is_none() {
            let Some(output) = node.poll_event(Duration::from_secs(1)).await.unwrap() else {
                continue;
            };
            match output.event {
                NodeEvent::PublishCommitted {
                    conv_id: actual,
                    key,
                    position,
                    ..
                } => {
                    assert_eq!(actual, conv_id);
                    commits.push((output.command.unwrap(), key, position));
                }
                NodeEvent::PublishRejected {
                    conv_id,
                    rejection: why,
                } => {
                    assert_eq!(conv_id, [0; 32]);
                    assert_eq!(why, CommandRejection::MissingKnowledge);
                    rejection = output.command;
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(rejection, Some(rejected));
    assert_eq!((commits[0].0, commits[0].1), (first, 1));
    assert_eq!((commits[1].0, commits[1].1), (second, 2));
    assert!(commits[0].2 < commits[1].2);
}

#[test]
fn blocking_keyed_wait_keeps_unrelated_outputs_and_returns_exact_replay() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("writer");
    writer_fixture(&path);
    let mut node = blocking_writer(&path);
    node.enable_observations().unwrap();
    node.set_airplane(true).unwrap();
    node.set_airplane(false).unwrap();
    let conv_id = node.list_conversations().unwrap()[0].conv_id;
    let original = node.publish_keyed(conv_id, 7, b"first".to_vec()).unwrap();
    assert!(matches!(original, PublishOutcome::Committed(_)));
    assert!(matches!(
        node.poll_output(Duration::ZERO).unwrap(),
        Some(airgraph_transport::driver::Output::Event(event))
            if matches!(event.event, NodeEvent::Offline { airplane: true })
    ));
    let (mut ready, mut observed) = (false, false);
    while let Some(output) = node.poll_output(Duration::ZERO).unwrap() {
        match output {
            airgraph_transport::driver::Output::Event(event) => match event.event {
                NodeEvent::LocalReady { .. } => ready = true,
                NodeEvent::PublishCommitted { .. } => panic!("leaked keyed receipt"),
                _ => {}
            },
            airgraph_transport::driver::Output::Observation(_) => observed = true,
            _ => {}
        }
    }
    assert!(ready && observed);
    drop(node);
    let mut node = blocking_writer(&path);
    assert_eq!(
        node.publish_keyed(conv_id, 7, b"different".to_vec())
            .unwrap(),
        original
    );
    assert_eq!(node.store_status().unwrap().usage.body_count, 1);
}

#[test]
fn blocking_keyed_submit_allows_the_next_command_to_fill_a_batch() {
    use airgraph_transport::blocking::EmissionPolicy;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("writer");
    writer_fixture(&path);
    let mut node = blocking_writer(&path);
    let conv_id = node.list_conversations().unwrap()[0].conv_id;
    node.set_emission_policy(
        conv_id,
        EmissionPolicy::Batch {
            max_entries: 2,
            max_wait_secs: 3600,
        },
    )
    .unwrap();
    let first = node
        .submit_keyed_publish(conv_id, 11, b"first".to_vec())
        .unwrap();
    assert_eq!(node.store_status().unwrap().usage.body_count, 0);
    let second = node
        .submit_keyed_publish(conv_id, 12, b"second".to_vec())
        .unwrap();
    assert_ne!(first, second);

    let mut receipts = Vec::new();
    let deadline = std::time::Instant::now() + STARTUP_WAIT;
    while receipts.len() < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "missing exact batch receipts"
        );
        if let Some(row) = node.poll_event(Duration::from_secs(1)).unwrap()
            && let NodeEvent::PublishCommitted {
                key,
                conv_id: actual,
                entry_id,
                position,
            } = row.event
        {
            assert_eq!(actual, conv_id);
            receipts.push((row.command.unwrap(), key, entry_id, position));
        }
    }
    assert_eq!((receipts[0].0, receipts[0].1), (first, 11));
    assert_eq!((receipts[1].0, receipts[1].1), (second, 12));
    assert_ne!(receipts[0].2, receipts[1].2);
    assert!(receipts[0].3 < receipts[1].3);
}

#[tokio::test(flavor = "current_thread")]
async fn actual_author_reserve_commit_and_restart_preserve_exact_ciphertext() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("writer");
    let pointer = pointer();
    writer_fixture(&path);
    let mut node = Node::open(options(&path, pointer, false)).unwrap();
    node.start().await.unwrap();
    let conversations = node.list_conversations().await.unwrap();
    assert_eq!(conversations.len(), 1);
    let conv_id = conversations[0].conv_id;
    assert!(conversations[0].local_author.is_some());
    node.publish(conv_id, b"owned encrypted content".to_vec())
        .await
        .unwrap();
    node.stop().await.unwrap();
    drop(node);
    let before = recovered(&path);
    assert_eq!(before.outbox.len(), 1);
    let exact = before.outbox[0].exact.as_slice().to_vec();
    let image = std::fs::read(path.join("current.agstore")).unwrap();
    assert_eq!(&image[8..12], &0x603u32.to_be_bytes());
    let journal = FileStore::open_for_schema(&path, OpenMode::Existing, STATE_SCHEMA.0)
        .unwrap()
        .recover_metadata()
        .unwrap();
    let [reference] = journal.outbox.as_slice() else {
        panic!("one installed exact commit");
    };
    assert_eq!(
        reference.digest,
        hash_local(LocalHashPurpose::ExactCommit, &exact)
    );
    assert_eq!(reference.body, body_hash(&exact));
    assert_ne!(reference.digest, reference.body);
    let store_transaction = before.outbox[0].transaction;
    assert!(
        !before
            .state
            .as_slice()
            .windows(exact.len())
            .any(|window| window == exact)
    );
    let state = Snapshot::decode_reference_state(
        VersionedBytes {
            version: SchemaVersion(before.state.schema()),
            bytes: BoundedBytes::new(before.state.as_slice().to_vec(), ByteLimit(8 * 1024 * 1024))
                .unwrap(),
        },
        |digest| (airgraph_crypto::digest::body_hash(&exact) == digest).then(|| exact.clone()),
    )
    .unwrap();
    assert_eq!(state.outbox.len(), 1);
    assert_eq!(state.outbox[0].boxed.bytes(), exact);
    let first_position = state.outbox[0].position;
    let proof = reference.own_commit.expect("exact author range proof");
    assert_eq!(proof.epoch, first_position.epoch);
    assert_eq!(proof.first_counter, first_position.counter);
    assert_eq!(proof.count, 1);
    assert_ne!(state.outbox[0].transaction.0, store_transaction.0);
    let mut node = restart_node(options(&path, pointer, false)).unwrap();
    node.start().await.unwrap();
    node.stop().await.unwrap();
    drop(node);
    let after = recovered(&path);
    assert_eq!(after.outbox[0].exact.as_slice(), exact);
    assert_eq!(after.outbox[0].transaction, store_transaction);
    let mut node = restart_node(options(&path, pointer, false)).unwrap();
    node.start().await.unwrap();
    assert_eq!(node.list_conversations().await.unwrap(), conversations);
    node.publish(conv_id, b"later encrypted content".to_vec())
        .await
        .unwrap();
    node.stop().await.unwrap();
    drop(node);
    let final_state = recovered(&path);
    let state = Snapshot::decode_reference_state(
        VersionedBytes {
            version: SchemaVersion(final_state.state.schema()),
            bytes: BoundedBytes::new(
                final_state.state.as_slice().to_vec(),
                ByteLimit(8 * 1024 * 1024),
            )
            .unwrap(),
        },
        |digest| {
            final_state.outbox.iter().find_map(|record| {
                let bytes = record.exact.as_slice();
                (airgraph_crypto::digest::body_hash(bytes) == digest).then(|| bytes.to_vec())
            })
        },
    )
    .unwrap();
    assert_eq!(state.outbox.len(), 2);
    assert!(state.outbox[1].position > first_position);
    assert_eq!(state.outbox[0].boxed.bytes(), exact);
}

#[tokio::test(flavor = "current_thread")]
async fn full_shelf_reports_publish_failure_without_stopping_node() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("writer");
    writer_fixture(&path);
    // Fill the actual shelf, without overriding the node's measuring line.
    // Opaque filler is a holding only; it cannot manufacture protocol traffic.
    let line = 8 * 1024 * 1024;
    let mut store = FileStore::open(&path, OpenMode::Existing).unwrap();
    let setup_size = store.usage().unwrap().shelf_bytes;
    let padding = line - setup_size + 1;
    store
        .write_box(
            airgraph_store::BoxHeader {
                own_commit: None,
                role: airgraph_store::BoxRole::Tenant,
                protocol_id: [0; 32],
                shelf: [0; 34],
                placement: [0; 34],
                expires: u64::MAX - 1,
                conversation: None,
                ring: [0; 9],
            },
            &vec![1; padding as usize],
        )
        .unwrap();
    assert!(store.usage().unwrap().shelf_bytes > line);
    drop(store);
    let mut node = Node::open(options(&path, pointer(), false)).unwrap();
    node.start().await.unwrap();
    let conv_id = node.list_conversations().await.unwrap()[0].conv_id;
    let command = node.publish(conv_id, b"cannot fit".to_vec()).await.unwrap();
    let event = tokio::time::timeout(STARTUP_WAIT, async {
        loop {
            if let Some(event) = node.poll_event(Duration::from_secs(1)).await.unwrap()
                && event.command == Some(command)
            {
                break event.event;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(event, NodeEvent::PublishFull { conv_id });
    assert!(node.status().await.unwrap().online);
    assert!(node.store_status().unwrap().usage.shelf_bytes > line);
    assert_eq!(node.list_conversations().await.unwrap()[0].conv_id, conv_id);
    node.stop().await.unwrap();
    drop(node);
    assert!(recovered(&path).outbox.is_empty());
    let mut node = blocking_writer(&path);
    node.set_airplane(true).unwrap();
    let other = node.publish(conv_id, b"unkeyed and full".to_vec()).unwrap();
    assert_eq!(
        node.publish_keyed(conv_id, 5, b"still full".to_vec())
            .unwrap(),
        PublishOutcome::Full
    );
    let event = node.poll_event(Duration::ZERO).unwrap().unwrap();
    assert_eq!(event.event, NodeEvent::Offline { airplane: true });
    let event = node.poll_event(Duration::ZERO).unwrap().unwrap();
    assert_eq!(event.command, Some(CommandId(other)));
    assert_eq!(event.event, NodeEvent::PublishFull { conv_id });
    assert!(node.poll_event(Duration::ZERO).unwrap().is_none());
    drop(node);
    assert!(recovered(&path).outbox.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn durable_placement_leaves_one_file_and_no_journal_record() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("writer");
    let bind = pointer();
    writer_fixture(&path);
    let mut node = Node::open(options(&path, bind, false)).unwrap();
    node.start().await.unwrap();
    let conv_id = node.list_conversations().await.unwrap()[0].conv_id;
    node.publish(conv_id, b"one durable copy".to_vec())
        .await
        .unwrap();
    let blob_id = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(event) = node.poll_event(Duration::from_secs(1)).await.unwrap()
                && let NodeEvent::ContentPlaced { blob_id, .. } = event.event
            {
                break blob_id;
            }
        }
    })
    .await
    .expect("durable placement");
    node.stop().await.unwrap();
    drop(node);
    let mut store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
    let image = store.recover_current().unwrap();
    assert!(image.outbox.is_empty());
    store.recover_boxes(0).unwrap();
    let matches: Vec<_> = store
        .box_files()
        .unwrap()
        .filter(|file| file.header.protocol_id == blob_id)
        .collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].header.role, airgraph_store::BoxRole::Own);
    let exact = store.read_box(matches[0].key).unwrap();
    assert!(
        !image
            .state
            .as_slice()
            .windows(exact.len())
            .any(|window| window == exact)
    );
    drop(store);
    let mut node = restart_node(options(&path, bind, false)).unwrap();
    assert!(node.status().await.unwrap().held_boxes >= 1);
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn verified_bundle_import_rejects_wrong_fingerprint_without_network() {
    let directory = tempfile::tempdir().unwrap();
    let writer = directory.path().join("writer");
    writer_fixture(&writer);
    let saved = recovered(&writer);
    let state = Snapshot::decode(VersionedBytes {
        version: SchemaVersion(saved.state.schema()),
        bytes: BoundedBytes::new(saved.state.as_slice().to_vec(), ByteLimit(8 * 1024 * 1024))
            .unwrap(),
    })
    .unwrap();
    let knowledge = &state.sole_conversation().unwrap().knowledge;
    let bytes = knowledge
        .encoded()
        .expect("fresh fixture retains its original signed bundle")
        .to_vec();
    let fingerprint = knowledge.bundle_fingerprint().unwrap();
    let pointer = pointer();
    let path = directory.path().join("listener");
    let mut node = Node::open(options(&path, pointer, true)).unwrap();
    assert!(node.import_bundle(bytes.clone(), [0; 32]).await.is_err());
    assert!(node.status().await.unwrap().bound.is_empty());
    node.import_bundle(bytes, fingerprint).await.unwrap();
    let event = node.poll_event(Duration::ZERO).await.unwrap().unwrap();
    assert!(matches!(event.event, NodeEvent::Imported { .. }));
    assert!(node.status().await.unwrap().bound.is_empty());
    node.stop().await.unwrap();
}
