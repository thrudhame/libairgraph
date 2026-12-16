//! Provision a private, receive-only C smoke fixture with one real ENTRIES box.
use airgraph_core::author::CommitContext;
use airgraph_core::clock::TENANT_TTL;
use airgraph_core::contract::{
    BoundedBytes, ByteLimit, Entropy, EntropyError, SchemaVersion, TransactionId, VersionedBytes,
    WallTime,
};
use airgraph_core::recovery::Snapshot;
use airgraph_m1_fixture::{FixturePaths, fixture_limits, write_post_genesis_fixture};
use airgraph_store::{BoxHeader, BoxRole, DurableBytes, FileStore, OpenMode};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        airgraph_crypto::fill_random(bytes).map_err(|_| EntropyError::Unavailable)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(std::env::args_os().nth(1).expect("fixture directory"));
    let now = WallTime(SystemTime::now().duration_since(UNIX_EPOCH)?);
    let paths = FixturePaths {
        state: root.join("writer"),
        bundle: root.join("knowledge.cbor"),
        fingerprint: root.join("author.txt"),
    };
    write_post_genesis_fixture(&paths, now)?;
    let limits = fixture_limits();
    let writer = FileStore::open_exclusive(&paths.state, OpenMode::Existing, limits)?;
    let recovered = writer.recover_current()?;
    let mut writer = Snapshot::decode(VersionedBytes {
        version: SchemaVersion(recovered.state.schema()),
        bytes: BoundedBytes::new(
            recovered.state.as_slice().to_vec(),
            ByteLimit(limits.max_state_bytes),
        )?,
    })?;
    let (_, mut conv) = writer
        .conversations
        .pop_first()
        .expect("fixture conversation");
    let author = conv.author.as_mut().expect("fixture writer");
    let intent = TransactionId(1);
    let commit = TransactionId(2);
    author
        .reserve_position(
            b"C payload completion".to_vec(),
            conv.knowledge.clock.epoch(now),
            intent,
        )
        .expect("fixture reservation");
    author
        .commit_entry(
            intent,
            commit,
            &conv.knowledge,
            CommitContext {
                read_depth: 4,
                timestamp: now.0.as_secs(),
                now,
                ttl: TENANT_TTL,
                maximum_derive: 8,
            },
            &mut OsEntropy,
        )
        .expect("fixture commit");
    let entry = author
        .place_committed(commit)
        .expect("verified fixture entry");
    let blob_ref = entry.own_blob_ref().expect("signed fragment reference");
    assert_ne!(blob_ref, entry.boxed.id());
    let shelf = entry.boxed.placement();
    let key = airgraph_wire::schema::encode_placement(&shelf.placement());

    let reader = Snapshot::with_conversation(conv.knowledge, None);
    let image = reader.encode(ByteLimit(limits.max_state_bytes))?;
    let mut store = FileStore::open_exclusive(
        root.join("reader"),
        OpenMode::CreateWithOrdinalProof(DurableBytes::new(
            image.version.0,
            image.bytes.into_vec(),
        )),
        limits,
    )?;
    store.write_box(
        BoxHeader {
            own_commit: None,
            role: BoxRole::Tenant,
            protocol_id: entry.boxed.id(),
            shelf: key,
            placement: key,
            expires: entry.expires.0.as_secs(),
            conversation: None,
            ring: [0; 9],
        },
        entry.boxed.bytes(),
    )?;
    std::fs::write(root.join("blob-ref"), blob_ref)?;
    Ok(())
}
