//! Developer-only provisioning. This executable/library is not linked into the
//! product CLI and never grants writer authority through its public bundle.
use airgraph_chat_contacts::{Contacts, FILE_NAME, Id, validate_nickname};
use airgraph_core::author::{Author, LocalIdentity, WriterIdentity};
use airgraph_core::clock::FamilyClock;
use airgraph_core::contract::{BoundedBytes, ByteLimit, SchemaVersion, VersionedBytes, WallTime};
use airgraph_core::identity::{
    Knowledge, WriterRow, author_fingerprint, mint_device_cert, sign_knowledge_bundle,
    verify_import_bundle,
};
use airgraph_core::recovery::{Conversation, Snapshot};
use airgraph_core::stream::{Tip, derive_secret, erase_value};
use airgraph_crypto::digest::hash_canonical;
use airgraph_crypto::kem::derive_pq_companion;
use airgraph_crypto::persona::{derive_persona, stretch_seed_once};
use airgraph_crypto::sign::public_key;
use airgraph_crypto::{Secret, fill_random};
use airgraph_store::{DurableBytes, FileStore, OpenMode, StoreLimits};
use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{Card, b};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

pub type FixtureResult<T> = Result<T, Box<dyn Error>>;

mod soak;
pub use soak::extend_soak_fixtures;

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
    let (local, card) = write_identity(&vault)?;
    let mut stream_index = [0; 16];
    fill_random(&mut stream_index)?;
    let (conv_id, secret, [chain, _]) = conversation_secrets()?;
    let clock = FamilyClock::new(2, 2, 8192).ok_or("fixture family clock")?;
    let epoch = clock.epoch(now);
    let row = fixture_row(card, &local, stream_index, epoch, &chain);
    let bundle = Zeroizing::new(
        sign_knowledge_bundle(
            conv_id,
            0,
            &secret,
            clock,
            &[row],
            &local.device_seed,
            now.0.as_secs(),
        )
        .map_err(|error| format!("bundle: {error:?}"))?,
    );
    let fingerprint = author_fingerprint(&card.persona_pub)?;
    let knowledge = verify_import_bundle(&bundle, fingerprint, None)
        .map_err(|error| format!("import: {error:?}"))?;
    let author = fixture_author(local, stream_index, epoch, chain);
    write_snapshot(
        &paths.state,
        &Snapshot::with_conversation(knowledge, Some(author)),
    )?;
    // A public-to-this-fixture bundle grants only read capability.
    write_new_durable(&paths.bundle, &bundle)?;
    write_new_durable(
        &paths.fingerprint,
        format!("{}\n", hex(&fingerprint)).as_bytes(),
    )?;
    Ok(())
}

fn write_identity(vault: &Path) -> FixtureResult<(Arc<LocalIdentity>, Card)> {
    private_directory(vault)?;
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
    Ok((
        Arc::new(LocalIdentity {
            persona_seed: persona,
            device_seed: device,
            cert,
        }),
        card,
    ))
}

type ConversationSecrets = ([u8; 32], Secret<32>, [Secret<32>; 2]);

fn conversation_secrets() -> FixtureResult<ConversationSecrets> {
    let master = random_secret()?;
    let mut conversation_input = Value::Array(vec![
        Value::Text("airgraph:conv-id:v0".into()),
        b(master.as_bytes()),
    ]);
    let conv_id = hash_canonical(&conversation_input)?;
    erase_value(&mut conversation_input);
    let secret = derive_secret("airgraph:conv-secret:v0", vec![b(master.as_bytes())])?;
    let chain = |role| {
        derive_secret(
            "airgraph:chain-root:v0",
            vec![b(master.as_bytes()), Value::Uint(role)],
        )
    };
    Ok((conv_id, secret, [chain(0)?, chain(1)?]))
}

fn fixture_row(
    card: Card,
    local: &LocalIdentity,
    stream_index: [u8; 16],
    epoch: u64,
    chain: &Secret<32>,
) -> WriterRow {
    WriterRow {
        card,
        generation: 1,
        cert: local.cert,
        stream_index,
        status: 0,
        tip: Some(Tip {
            epoch,
            chain: Secret::new(*chain.as_bytes()),
        }),
    }
}

fn fixture_author(
    local: Arc<LocalIdentity>,
    stream_index: [u8; 16],
    epoch: u64,
    chain: Secret<32>,
) -> Author {
    Author::new(
        WriterIdentity {
            local,
            stream_index,
        },
        Tip { epoch, chain },
        None,
        Vec::new(),
    )
}

fn write_snapshot(state: &Path, snapshot: &Snapshot) -> FixtureResult<()> {
    let runtime = snapshot.encode(ByteLimit(fixture_limits().max_state_bytes))?;
    let _store = FileStore::open_exclusive(
        state,
        OpenMode::Create(DurableBytes::new(
            runtime.version.0,
            runtime.bytes.into_vec(),
        )),
        fixture_limits(),
    )?;
    Ok(())
}

fn fresh_output_paths(primary: &Path, peers: &[PathBuf]) -> FixtureResult<Vec<PathBuf>> {
    if peers.is_empty() {
        return Err("at least one fixture peer is required".into());
    }
    let mut seen = BTreeSet::new();
    std::iter::once(primary).chain(peers.iter().map(PathBuf::as_path)).map(|path| {
        let name = path.file_name().ok_or("fixture state must name a directory")?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let state = parent.canonicalize()?.join(name);
        for target in [state.clone(), state.with_extension("vault")] {
            if !seen.insert(target.clone()) || !matches!(fs::symlink_metadata(&target), Err(error) if error.kind() == std::io::ErrorKind::NotFound) {
                return Err(format!("fixture target is not fresh: {}", target.display()).into());
            }
        }
        Ok(state)
    }).collect()
}

/// Provision independent development-only 1:1s against one new participant.
/// Each output is a new private store, never an import into an existing node.
pub fn write_pair_fixtures(primary: &Path, peers: &[PathBuf], now: WallTime) -> FixtureResult<()> {
    let states = fresh_output_paths(primary, peers)?;
    provision_pairs(&states, now).map(|_| ())
}

/// Establish pairs in distinct kit directories and store reciprocal local names.
pub fn write_chat_pair_fixtures(
    primary: &Path,
    peers: &[PathBuf],
    now: WallTime,
) -> FixtureResult<()> {
    let states = fresh_output_paths(primary, peers)?;
    let mut seen_names = BTreeSet::new();
    let mut kits = Vec::new();
    for state in &states {
        if state.file_name().and_then(|name| name.to_str()) != Some("state") {
            return Err("chat fixture state must be KIT/state".into());
        }
        let kit = state
            .parent()
            .ok_or("fixture state must have a kit directory")?;
        let name = kit
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("expected a UTF-8 kit name")?;
        validate_nickname(name)?;
        if !seen_names.insert(name) {
            return Err(format!("fixture kit names must be distinct: {name}").into());
        }
        let contacts = kit.join(FILE_NAME);
        match fs::symlink_metadata(&contacts) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(format!("refusing to overwrite {}", contacts.display()).into()),
        }
        kits.push((contacts, name));
    }
    let ids = provision_pairs(&states, now)?;
    let mut own = Contacts::default();
    let (path, name) = &kits[0];
    for (id, (peer_path, peer_name)) in ids.into_iter().zip(&kits[1..]) {
        own.set(&id, peer_name)?;
        let mut peer = Contacts::default();
        peer.set(&id, name)?;
        peer.save(peer_path, false)?;
    }
    own.save(path, false)
}

fn provision_pairs(states: &[PathBuf], now: WallTime) -> FixtureResult<Vec<Id>> {
    let (own, own_card) = write_identity(&states[0].with_extension("vault"))?;
    let clock = FamilyClock::new(2, 2, 8192).ok_or("fixture family clock")?;
    let epoch = clock.epoch(now);
    let mut local = Snapshot::default();
    let mut ids = Vec::new();
    for state in &states[1..] {
        let (peer, peer_card) = write_identity(&state.with_extension("vault"))?;
        let (id, secret, [own_chain, peer_chain]) = conversation_secrets()?;
        let mut own_index = [0; 16];
        let mut peer_index = [0; 16];
        fill_random(&mut own_index)?;
        fill_random(&mut peer_index)?;
        let make_rows = || {
            [
                fixture_row(own_card, &own, own_index, epoch, &own_chain),
                fixture_row(peer_card, &peer, peer_index, epoch, &peer_chain),
            ]
        };
        let own_knowledge =
            Knowledge::established(id, Secret::new(*secret.as_bytes()), clock, make_rows())
                .map_err(|e| format!("fixture roster: {e:?}"))?;
        let peer_knowledge = Knowledge::established(id, secret, clock, make_rows())
            .map_err(|e| format!("fixture roster: {e:?}"))?;
        let own_author = fixture_author(Arc::clone(&own), own_index, epoch, own_chain);
        let peer_author = fixture_author(peer, peer_index, epoch, peer_chain);
        if local
            .conversations
            .insert(id, Conversation::new(own_knowledge, Some(own_author)))
            .is_some()
        {
            return Err("duplicate generated conversation ID".into());
        }
        write_snapshot(
            state,
            &Snapshot::with_conversation(peer_knowledge, Some(peer_author)),
        )?;
        ids.push(id);
    }
    write_snapshot(&states[0], &local)?;
    Ok(ids)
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
