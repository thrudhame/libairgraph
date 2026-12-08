//! Developer-only provisioning. This executable/library is not linked into the
//! product CLI and never grants writer authority through its public bundle.
use airgraph_core::author::{Author, LocalIdentity, WriterIdentity};
use airgraph_core::clock::FamilyClock;
use airgraph_core::contract::{ByteLimit, WallTime};
use airgraph_core::identity::{
    WriterRow, author_fingerprint, mint_device_cert, sign_knowledge_bundle, verify_import_bundle,
};
use airgraph_core::recovery::Snapshot;
use airgraph_core::stream::{Tip, derive_secret, erase_value};
use airgraph_crypto::digest::hash_canonical;
use airgraph_crypto::kem::derive_pq_companion;
use airgraph_crypto::persona::{derive_persona, stretch_seed_once};
use airgraph_crypto::sign::public_key;
use airgraph_crypto::{Secret, fill_random};
use airgraph_store::{DurableBytes, FileStore, OpenMode, StoreLimits};
use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{Card, b};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub type FixtureResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
pub struct FixturePaths {
    pub state: PathBuf,
    pub bundle: PathBuf,
    pub fingerprint: PathBuf,
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn write_new_durable(path: &Path, bytes: &[u8]) -> FixtureResult<()> {
    let mut file = private_options().open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn private_directory(path: &Path) -> FixtureResult<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn random_secret() -> FixtureResult<Secret<32>> {
    let mut bytes = Zeroizing::new([0; 32]);
    fill_random(bytes.as_mut())?;
    Ok(Secret::new(*bytes))
}

pub fn fixture_limits() -> StoreLimits {
    StoreLimits {
        max_state_bytes: 16 * 1024 * 1024,
        max_intent_bytes: 1024 * 1024,
        max_outbox_bytes: 16 * 1024 * 1024,
        max_outbox_entries: 1024,
    }
}

/// Seed and salt are durably chosen in a separate private cold-vault directory
/// before the one Argon2id stretch. Runtime receives K_cur/device authority only,
/// never the vault seed or K_next. The disposable conversation master dies here.
pub fn write_post_genesis_fixture(paths: &FixturePaths, now: WallTime) -> FixtureResult<()> {
    let vault = paths.state.with_extension("vault");
    for path in [&paths.state, &paths.bundle, &paths.fingerprint, &vault] {
        if path.exists() {
            return Err(format!("refusing to overwrite {}", path.display()).into());
        }
    }
    private_directory(&vault)?;
    let seed = random_secret()?;
    let mut salt = [0; 16];
    fill_random(&mut salt)?;
    let mut vault_value = Value::Array(vec![Value::Uint(1), b(&salt), b(seed.as_bytes())]);
    let vault_bytes = Zeroizing::new(encode_canonical(&vault_value));
    erase_value(&mut vault_value);
    write_new_durable(&vault.join("seed.cbor"), &vault_bytes)?;
    let stretched = stretch_seed_once(seed.as_bytes(), &salt)?;
    let persona = derive_persona(&stretched, 1)?;
    let next = derive_persona(&stretched, 2)?;
    let next_promise = hash_canonical(&Value::Array(vec![b(&public_key(&next))]))?;
    let pq = derive_pq_companion(&persona)?;
    let card = Card {
        persona_pub: public_key(&persona),
        h_next: next_promise,
        pq_fp: pq.fingerprint()?,
    };
    let device = random_secret()?;
    let cert = mint_device_cert(&persona, public_key(&device))
        .map_err(|error| format!("certificate: {error:?}"))?;
    let mut stream_index = [0; 16];
    fill_random(&mut stream_index)?;
    let master = random_secret()?;
    let mut conversation_input = Value::Array(vec![
        Value::Text("airgraph:conv-id:v0".into()),
        b(master.as_bytes()),
    ]);
    let conv_id = hash_canonical(&conversation_input)?;
    erase_value(&mut conversation_input);
    let secret = derive_secret("airgraph:conv-secret:v0", vec![b(master.as_bytes())])?;
    let chain = derive_secret(
        "airgraph:chain-root:v0",
        vec![b(master.as_bytes()), Value::Uint(0)],
    )?;
    drop(master);
    drop(next);
    drop(stretched);
    drop(seed);
    let clock = FamilyClock::new(2, 2, 8192).ok_or("fixture family clock")?;
    let epoch = clock.epoch(now);
    let row = WriterRow {
        card,
        generation: 1,
        cert,
        stream_index,
        status: 0,
        tip: Some(Tip {
            epoch,
            chain: Secret::new(*chain.as_bytes()),
        }),
    };
    let bundle = Zeroizing::new(
        sign_knowledge_bundle(conv_id, 0, &secret, clock, &[row], &device, now.0.as_secs())
            .map_err(|error| format!("bundle: {error:?}"))?,
    );
    let fingerprint = author_fingerprint(&card.persona_pub)?;
    let knowledge = verify_import_bundle(&bundle, fingerprint, None)
        .map_err(|error| format!("import: {error:?}"))?;
    let author = Author::new(
        WriterIdentity {
            local: std::sync::Arc::new(LocalIdentity {
                persona_seed: persona,
                device_seed: device,
                cert,
            }),
            stream_index,
        },
        Tip { epoch, chain },
        None,
        Vec::new(),
    );
    let snapshot = Snapshot::with_conversation(knowledge, Some(author));
    let runtime = snapshot.encode(ByteLimit(fixture_limits().max_state_bytes))?;
    let _store = FileStore::open_exclusive(
        &paths.state,
        OpenMode::Create(DurableBytes::new(
            runtime.version.0,
            runtime.bytes.into_vec(),
        )),
        fixture_limits(),
    )?;
    // Bundle/fingerprint are public-to-this-fixture read capability, not keys
    // which can mint a cert, sign an entry, or impersonate the writer.
    write_new_durable(&paths.bundle, &bundle)?;
    write_new_durable(
        &paths.fingerprint,
        format!("{}\n", hex(&fingerprint)).as_bytes(),
    )?;
    Ok(())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex_is_an_explicit_fingerprint_not_secret_debug() {
        assert_eq!(hex(&[0, 15, 255]), "000fff");
    }
}
