use airgraph_chat_contacts::{Contacts, FILE_NAME};
use airgraph_core::contract::{BoundedBytes, ByteLimit, SchemaVersion, VersionedBytes, WallTime};
use airgraph_core::identity::{author_fingerprint, verify_import_bundle};
use airgraph_core::recovery::Snapshot;
use airgraph_m1_fixture::{
    FixturePaths, fixture_limits, write_pair_fixtures, write_post_genesis_fixture,
};
use airgraph_store::{FileStore, OpenMode};
use std::path::Path;
use std::time::Duration;

fn read_state(path: &Path) -> Snapshot {
    let store = FileStore::open_exclusive(path, OpenMode::Existing, fixture_limits()).unwrap();
    assert!(
        store.requires_ordinal_proof().unwrap(),
        "fixture stores must support proof-backed compaction"
    );
    let recovered = store.recover_current().unwrap();
    Snapshot::decode(VersionedBytes {
        version: SchemaVersion(recovered.state.schema()),
        bytes: BoundedBytes::new(
            recovered.state.as_slice().to_vec(),
            ByteLimit(16 * 1024 * 1024),
        )
        .unwrap(),
    })
    .unwrap()
}

#[test]
fn real_fixture_has_writer_state_and_only_read_capability_in_bundle() {
    let root = tempfile::tempdir().unwrap();
    let paths = FixturePaths {
        state: root.path().join("writer"),
        bundle: root.path().join("knowledge.cbor"),
        fingerprint: root.path().join("author.txt"),
    };
    write_post_genesis_fixture(&paths, WallTime(Duration::from_secs(72000))).unwrap();
    let state = read_state(&paths.state);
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

#[test]
fn pair_tool_reuses_one_local_identity_without_distributing_peer_authority() {
    let root = tempfile::tempdir().unwrap();
    let own = root.path().join("a");
    let peers = [root.path().join("b"), root.path().join("c")];
    let now = WallTime(Duration::from_secs(72000));
    assert!(write_pair_fixtures(&own, &[peers[0].clone(), peers[0].clone()], now).is_err());
    assert!(!own.with_extension("vault").exists());
    write_pair_fixtures(&own, &peers, now).unwrap();
    let primary = read_state(&own);
    assert_eq!(primary.conversations.len(), 2);
    let mut local_indexes = Vec::new();
    let mut local_certs = Vec::new();
    let mut peer_certs = Vec::new();
    for peer in &peers {
        let peer = read_state(peer);
        let peer_conv = peer.sole_conversation().unwrap();
        assert!(peer_conv.knowledge.is_established());
        let local_conv = &primary.conversations[&peer_conv.knowledge.conv_id];
        let author = local_conv.author.as_ref().unwrap();
        let remote = peer_conv.author.as_ref().unwrap();
        assert_eq!(
            local_conv.knowledge.secret.as_bytes(),
            peer_conv.knowledge.secret.as_bytes()
        );
        assert_eq!(local_conv.knowledge.writers.len(), 2);
        for (left, right) in local_conv
            .knowledge
            .writers
            .iter()
            .zip(&peer_conv.knowledge.writers)
        {
            assert_eq!(left.value(), right.value());
        }
        assert_ne!(author.tip.chain.as_bytes(), remote.tip.chain.as_bytes());
        assert_ne!(author.identity.stream_index, remote.identity.stream_index);
        assert_ne!(author.identity.local.cert, remote.identity.local.cert);
        local_indexes.push(author.identity.stream_index);
        local_certs.push(author.identity.local.cert);
        peer_certs.push(remote.identity.local.cert);
    }
    assert_eq!(local_certs[0], local_certs[1]);
    assert_ne!(local_indexes[0], local_indexes[1]);
    assert_ne!(peer_certs[0], peer_certs[1]);
    assert!(write_pair_fixtures(&own, &peers, now).is_err());
}

#[test]
fn pair_command_writes_reciprocal_nicknames_for_only_the_established_pairs() {
    let root = tempfile::tempdir().unwrap();
    let kits = ["Tester", "Friend B", "Friend C"].map(|name| root.path().join(name));
    for kit in &kits {
        std::fs::create_dir(kit).unwrap();
    }
    let [a, b, c] = kits.each_ref().map(|kit| kit.join("state"));
    let issue = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_airgraph-m1-fixture"))
            .arg("pair")
            .arg("--participant")
            .arg(&a)
            .arg("--peer")
            .arg(&b)
            .arg("--peer")
            .arg(&c)
            .output()
            .unwrap()
    };
    std::fs::write(kits[1].join(FILE_NAME), "# keep me\n").unwrap();
    assert!(!issue().status.success());
    assert!(!a.exists());
    assert_eq!(
        std::fs::read_to_string(kits[1].join(FILE_NAME)).unwrap(),
        "# keep me\n"
    );
    std::fs::remove_file(kits[1].join(FILE_NAME)).unwrap();
    let output = issue();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let [primary, first, second] = kits
        .each_ref()
        .map(|kit| Contacts::load(&kit.join(FILE_NAME)).unwrap());
    let id_b = read_state(&b)
        .sole_conversation()
        .unwrap()
        .knowledge
        .conv_id;
    let id_c = read_state(&c)
        .sole_conversation()
        .unwrap()
        .knowledge
        .conv_id;
    assert_eq!(primary.nickname(&id_b), Some("Friend B"));
    assert_eq!(primary.nickname(&id_c), Some("Friend C"));
    assert_eq!(first.nickname(&id_b), Some("Tester"));
    assert_eq!(second.nickname(&id_c), Some("Tester"));
    assert_eq!(first.nickname(&id_c), None);
    assert_eq!(second.nickname(&id_b), None);
}
