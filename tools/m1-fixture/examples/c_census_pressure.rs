//! Seed two real census cohorts for the C ABI pressure smoke.
use airgraph_core::census::make_heartbeat;
use airgraph_core::contract::{ByteLimit, Entropy, EntropyError};
use airgraph_core::recovery::Snapshot;
use airgraph_core::tenant::Shelf;
use airgraph_store::{DurableBytes, FileStore, OpenMode};
use std::time::{SystemTime, UNIX_EPOCH};

struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        airgraph_crypto::fill_random(bytes).map_err(|_| EntropyError::Unavailable)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os().nth(1).expect("disposable store path");
    let epoch = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
        / (airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600);
    let mut snapshot = Snapshot::default();
    let prior = make_heartbeat(epoch - 3, 1, &mut OsEntropy).expect("valid heartbeat");
    assert!(
        snapshot
            .census
            .observe_box(epoch - 2, prior.placement(), &prior, 0)
    );
    assert!(snapshot.census.finalize(epoch - 1).is_some());
    assert!(
        snapshot
            .census
            .observe_read(epoch - 1, Shelf::cut(1, [0; 32]).unwrap(), 0)
    );
    let state = snapshot.encode_reference_state(ByteLimit(1024 * 1024))?;
    drop(FileStore::open(
        std::path::PathBuf::from(path),
        OpenMode::CreateWithOrdinalProof(DurableBytes::new(
            state.version.0,
            state.bytes.into_vec(),
        )),
    )?);
    Ok(())
}
