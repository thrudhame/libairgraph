use airgraph_core::contract::{BoundedBytes, ByteLimit, SchemaVersion, VersionedBytes, WallTime};
use airgraph_core::identity::{author_fingerprint, verify_import_bundle};
use airgraph_core::recovery::Snapshot;
use airgraph_m1_fixture::{FixturePaths, fixture_limits, write_post_genesis_fixture};
use airgraph_store::{FileStore, OpenMode};
use std::time::Duration;

#[test]
fn real_fixture_has_writer_state_and_only_read_capability_in_bundle() {
    let root = tempfile::tempdir().unwrap();
    let paths = FixturePaths {
        state: root.path().join("writer"),
        bundle: root.path().join("knowledge.cbor"),
        fingerprint: root.path().join("author.txt"),
    };
    write_post_genesis_fixture(&paths, WallTime(Duration::from_secs(72000))).unwrap();
    let store =
        FileStore::open_exclusive(&paths.state, OpenMode::Existing, fixture_limits()).unwrap();
    let recovered = store.recover_current().unwrap();
    let state = Snapshot::decode(VersionedBytes {
        version: SchemaVersion(recovered.state.schema()),
        bytes: BoundedBytes::new(
            recovered.state.as_slice().to_vec(),
            ByteLimit(16 * 1024 * 1024),
        )
        .unwrap(),
    })
    .unwrap();
    let conversation = state.sole_conversation().unwrap();
    let writer = conversation.author.as_ref().unwrap();
    let fingerprint = author_fingerprint(&writer.identity.local.cert.persona_pub).unwrap();
    let bytes = std::fs::read(&paths.bundle).unwrap();
    let knowledge = verify_import_bundle(&bytes, fingerprint, None).unwrap();
    assert_eq!(knowledge.conv_id, conversation.knowledge.conv_id);
    assert!(verify_import_bundle(&bytes, [0; 32], None).is_err());
    let listener = Snapshot::with_conversation(knowledge, None);
    assert!(listener.sole_conversation().unwrap().author.is_none());
    assert!(write_post_genesis_fixture(&paths, WallTime(Duration::from_secs(72001))).is_err());
    assert!(
        paths
            .state
            .with_extension("vault")
            .join("seed.cbor")
            .is_file()
    );
}
