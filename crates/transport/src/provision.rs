//! Initial provisioning for a new persona, with no conversations.
use airgraph_core::contract::{ByteLimit, WallTime};
use airgraph_core::identity::provision_fresh_identity;
use airgraph_core::recovery::Snapshot;
use airgraph_core::stream::erase_value;
use airgraph_crypto::persona::stretch_seed_once;
use airgraph_crypto::{Secret, fill_random};
use airgraph_store::platform::write_private_file_in_new_directory;
use airgraph_store::{DurableBytes, FileStore, OpenMode};
use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::b;
use std::path::Path;
use std::{fs, io};
use zeroize::Zeroizing;

/// Initialize a fresh kit inside an existing data directory. A failed attempt
/// leaves any already created outputs in place, so retry cannot overwrite a
/// vault or store. The initial identity and certificate carry no timestamp.
pub fn provision_fresh_kit(data_dir: &Path, _now: WallTime) -> io::Result<()> {
    let state = data_dir.join("state");
    let vault = data_dir.join("state.vault");
    ensure_absent(&state)?;
    ensure_absent(&vault)?;

    let seed = random_secret()?;
    let mut salt = [0; 16];
    fill_random(&mut salt).map_err(io::Error::other)?;
    write_vault(&vault, &seed, &salt)?;

    let stretched = stretch_seed_once(seed.as_bytes(), &salt).map_err(io::Error::other)?;
    drop(seed);
    let identity = provision_fresh_identity(&stretched, random_secret()?)
        .map_err(|error| io::Error::other(format!("provision identity: {error:?}")))?;
    drop(stretched);

    let snapshot = Snapshot {
        self_identity: Some(identity),
        ..Snapshot::default()
    };
    let runtime = snapshot
        .encode_reference_state(ByteLimit(usize::MAX))
        .map_err(io::Error::other)?;
    let store = FileStore::open(
        &state,
        OpenMode::CreateWithOrdinalProof(DurableBytes::new(
            runtime.version.0,
            runtime.bytes.into_vec(),
        )),
    )
    .map_err(io::Error::other)?;
    if !store.requires_ordinal_proof().map_err(io::Error::other)? {
        return Err(io::Error::other("new runtime store requires ordinal proof"));
    }
    Ok(())
}

fn ensure_absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("refusing to overwrite {}", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn random_secret() -> io::Result<Secret<32>> {
    let mut bytes = Zeroizing::new([0; 32]);
    fill_random(bytes.as_mut()).map_err(io::Error::other)?;
    Ok(Secret::new(*bytes))
}

fn write_vault(vault: &Path, seed: &Secret<32>, salt: &[u8; 16]) -> io::Result<()> {
    let mut value = Value::Array(vec![Value::Uint(1), b(salt), b(seed.as_bytes())]);
    let bytes = Zeroizing::new(encode_canonical(&value));
    erase_value(&mut value);
    write_private_file_in_new_directory(&vault.join("seed.cbor"), &bytes)
}
