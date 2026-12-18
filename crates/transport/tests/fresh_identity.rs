use airgraph_core::contract::WallTime;
use airgraph_core::identity::decode_shareable_card;
use airgraph_core::recovery::STATE_SCHEMA;
use airgraph_crypto::digest::hash_canonical;
use airgraph_crypto::persona::{derive_persona, stretch_seed_once};
use airgraph_crypto::sign::public_key;
use airgraph_store::{FileStore, OpenMode};
use airgraph_transport::blocking::{BlockingNode, BlockingOptions, ReaderLevers};
use airgraph_transport::provision::provision_fresh_kit;
use airgraph_wire::codec::{Value, decode_strict};
use airgraph_wire::schema::{b, tuple};
use std::fs;
use std::path::Path;
use std::time::Duration;

const NOW: WallTime = WallTime(Duration::from_secs(1_800_000_000));

fn open(state: &Path, create: bool) -> BlockingNode {
    BlockingNode::open(BlockingOptions {
        path: state.to_owned(),
        create,
        ring: None,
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

fn assert_private_runtime(path: &Path, private: &[&[u8; 32]]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let expected = if path.is_dir() { 0o700 } else { 0o600 };
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            expected,
            "{}",
            path.display()
        );
    }
    if path.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            assert_private_runtime(&entry.unwrap().path(), private);
        }
    } else {
        let bytes = fs::read(path).unwrap();
        for forbidden in private {
            assert!(!bytes.windows(32).any(|window| window == *forbidden));
        }
    }
}

#[test]
fn fresh_kit_separates_the_vault_and_reopens_with_the_same_card() {
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("state.vault");
    let state = temp.path().join("state");
    provision_fresh_kit(temp.path(), NOW).unwrap();

    let seed_file = vault.join("seed.cbor");
    let encoded = fs::read(seed_file).unwrap();
    let value = decode_strict(&encoded).unwrap();
    let fields = tuple(&value, 3).unwrap();
    assert_eq!(fields[0].uint().unwrap(), 1);
    let seed: [u8; 32] = fields[2].fixed().unwrap();
    let stretched = stretch_seed_once(&seed, &fields[1].fixed().unwrap()).unwrap();
    let current = derive_persona(&stretched, 1).unwrap();
    let next = derive_persona(&stretched, 2).unwrap();
    assert_private_runtime(&vault, &[]);
    assert_private_runtime(&state, &[&seed, next.as_bytes()]);

    let journal = fs::read(state.join("current.agstore")).unwrap();
    assert_eq!(&journal[..12], b"AGSTORE\0\0\0\x02\x06");
    let store = FileStore::open(&state, OpenMode::Existing).unwrap();
    assert!(store.requires_ordinal_proof().unwrap());
    assert_eq!(
        store.recover_metadata().unwrap().state.schema(),
        STATE_SCHEMA.0
    );
    drop(store);

    let mut node = open(&state, false);
    assert!(node.list_conversations().unwrap().is_empty());
    let exported = node.export_card().unwrap().unwrap();
    let (card, _) = decode_shareable_card(&exported).unwrap();
    assert_eq!(card.persona_pub, public_key(&current));
    assert_eq!(
        card.h_next,
        hash_canonical(&Value::Array(vec![b(&public_key(&next))])).unwrap()
    );
    node.start().unwrap();
    node.stop().unwrap();
    drop(node);

    assert_eq!(open(&state, false).export_card().unwrap(), Some(exported));
    assert_private_runtime(&state, &[&seed, next.as_bytes()]);
    assert_eq!(fs::read(vault.join("seed.cbor")).unwrap(), encoded);
}

#[test]
fn new_kit_refuses_existing_or_partial_outputs() {
    for (existing, missing) in [("state", "state.vault"), ("state.vault", "state")] {
        let temp = tempfile::tempdir().unwrap();
        let protected = temp.path().join(existing);
        fs::create_dir(&protected).unwrap();
        fs::write(protected.join("marker"), b"untouched").unwrap();
        let error = provision_fresh_kit(temp.path(), NOW).unwrap_err();
        assert!(error.to_string().contains(existing));
        assert!(!temp.path().join(missing).exists());
        assert_eq!(fs::read(protected.join("marker")).unwrap(), b"untouched");
        assert_eq!(fs::read_dir(protected).unwrap().count(), 1);
    }
}

#[test]
fn ordinary_store_without_self_identity_has_no_export() {
    let temp = tempfile::tempdir().unwrap();
    assert_eq!(
        open(&temp.path().join("state"), true)
            .export_card()
            .unwrap(),
        None
    );
}
