//! Extend offline copies of the three morning bots. Each store keeps its
//! exclusive handle, writer authority, and original journal/outbox.
use super::*;

struct Bot {
    home: PathBuf,
    store: FileStore,
    snapshot: Snapshot,
    contacts: Contacts,
    identity: Arc<LocalIdentity>,
    card: Card,
}

fn open_bot(home: &Path) -> FixtureResult<Bot> {
    let home = home.canonicalize()?;
    let store =
        FileStore::open_exclusive(home.join("state"), OpenMode::Existing, fixture_limits())?;
    let recovery = store.recover_current()?;
    let limit = ByteLimit(fixture_limits().max_state_bytes);
    let mut snapshot = Snapshot::decode(VersionedBytes {
        version: SchemaVersion(recovery.state.schema()),
        bytes: BoundedBytes::new(recovery.state.as_slice().to_vec(), limit)?,
    })?;
    snapshot.restore_reference_facts(store.reference_facts()?)?;
    let contacts = Contacts::load(&home.join(FILE_NAME))?;
    let conversation = snapshot
        .sole_conversation()
        .ok_or("expected only the original conversation")?;
    if contacts.nickname(&conversation.knowledge.conv_id) != Some("you") {
        return Err("original conversation is not named you".into());
    }
    let identity = Arc::clone(
        &conversation
            .author
            .as_ref()
            .ok_or("missing local author")?
            .identity
            .local,
    );
    let card = conversation
        .knowledge
        .writers
        .iter()
        .find(|row| row.cert == identity.cert)
        .ok_or("missing local roster row")?
        .card;
    Ok(Bot {
        home,
        store,
        snapshot,
        contacts,
        identity,
        card,
    })
}

fn add_pair(
    left: &mut Snapshot,
    right: &mut Snapshot,
    authors: [(&Arc<LocalIdentity>, Card); 2],
    now: WallTime,
) -> FixtureResult<Id> {
    let (id, secret, chains) = conversation_secrets()?;
    let clock = FamilyClock::new(2, 2, 8192).ok_or("fixture family clock")?;
    let epoch = clock.epoch(now);
    let mut indices = [[0; 16]; 2];
    for index in &mut indices {
        fill_random(index)?;
    }
    let rows = || {
        std::array::from_fn::<_, 2, _>(|i| {
            fixture_row(authors[i].1, authors[i].0, indices[i], epoch, &chains[i])
        })
    };
    for (i, snapshot) in [left, right].into_iter().enumerate() {
        let knowledge = Knowledge::established(id, Secret::new(*secret.as_bytes()), clock, rows())
            .map_err(|e| format!("fixture roster: {e:?}"))?;
        let author = fixture_author(
            Arc::clone(authors[i].0),
            indices[i],
            epoch,
            Secret::new(*chains[i].as_bytes()),
        );
        if snapshot
            .conversations
            .insert(id, Conversation::new(knowledge, Some(author)))
            .is_some()
        {
            return Err("duplicate fixture conversation id".into());
        }
    }
    Ok(id)
}

fn name_bot_pair(a: &mut Bot, b: &mut Bot, an: &str, bn: &str, now: WallTime) -> FixtureResult<()> {
    let id = add_pair(
        &mut a.snapshot,
        &mut b.snapshot,
        [(&a.identity, a.card), (&b.identity, b.card)],
        now,
    )?;
    a.contacts.set(&id, bn)?;
    b.contacts.set(&id, an)?;
    Ok(())
}

/// Apply to private offline copies only; the outputs are promoted together by
/// deployment after verification. On failure leave the originals untouched.
pub fn extend_soak_fixtures(homes: [&Path; 3], probe: &Path, now: WallTime) -> FixtureResult<()> {
    let canonical = homes
        .map(Path::canonicalize)
        .into_iter()
        .collect::<Result<BTreeSet<_>, _>>()?;
    let probe = probe.canonicalize()?;
    if canonical.len() != 3 || canonical.contains(&probe) {
        return Err("distinct bot and probe directories required".into());
    }
    for name in ["state", "state.vault", FILE_NAME] {
        if fs::symlink_metadata(probe.join(name)).is_ok() {
            return Err("probe kit must be fresh".into());
        }
    }
    let [ark, mac, windows] = homes.map(open_bot);
    let (mut ark, mut mac, mut windows) = (ark?, mac?, windows?);
    let (identity, card) = write_identity(&probe.join("state.vault"))?;
    let mut probe_snapshot = Snapshot::default();
    let mut probe_contacts = Contacts::default();
    name_bot_pair(&mut ark, &mut mac, "ark", "mac", now)?;
    name_bot_pair(&mut ark, &mut windows, "ark", "windows", now)?;
    name_bot_pair(&mut mac, &mut windows, "mac", "windows", now)?;
    let mut bots = [ark, mac, windows];
    for (bot, name) in bots.iter_mut().zip(["ark", "mac", "windows"]) {
        let id = add_pair(
            &mut bot.snapshot,
            &mut probe_snapshot,
            [(&bot.identity, bot.card), (&identity, card)],
            now,
        )?;
        bot.contacts.set(&id, "probe-only")?;
        probe_contacts.set(&id, name)?;
    }
    let images = bots
        .iter()
        .map(|bot| {
            bot.snapshot
                .encode_reference_state(ByteLimit(fixture_limits().max_state_bytes))
        })
        .collect::<Result<Vec<_>, _>>()?;
    write_snapshot(&probe.join("state"), &probe_snapshot)?;
    probe_contacts.save(&probe.join(FILE_NAME), false)?;
    for (mut bot, image) in bots.into_iter().zip(images) {
        bot.store
            .replace_durable(DurableBytes::new(image.version.0, image.bytes.into_vec()))?;
        bot.contacts.save(&bot.home.join(FILE_NAME), true)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn load(home: &Path) -> (Snapshot, airgraph_store::Recovery) {
        let store =
            FileStore::open_exclusive(home.join("state"), OpenMode::Existing, fixture_limits())
                .unwrap();
        let recovery = store.recover_current().unwrap();
        let mut snapshot = Snapshot::decode(VersionedBytes {
            version: SchemaVersion(recovery.state.schema()),
            bytes: BoundedBytes::new(
                recovery.state.as_slice().to_vec(),
                ByteLimit(fixture_limits().max_state_bytes),
            )
            .unwrap(),
        })
        .unwrap();
        snapshot
            .restore_reference_facts(store.reference_facts().unwrap())
            .unwrap();
        (snapshot, recovery)
    }

    #[test]
    fn extends_six_edges_and_preserves_original_store_and_contacts() {
        let temp = tempfile::tempdir().unwrap();
        let [you, ark, mac, windows, probe] =
            ["you", "ark", "mac", "windows", "probe"].map(|n| temp.path().join(n));
        for home in [&you, &ark, &mac, &windows, &probe] {
            fs::create_dir(home).unwrap();
        }
        let now = WallTime(Duration::from_secs(1_790_000_000));
        let bots = [ark.as_path(), mac.as_path(), windows.as_path()];
        write_chat_pair_fixtures(&you.join("state"), &bots.map(|p| p.join("state")), now).unwrap();
        let before = bots.map(load);
        let you_before = load(&you).1;
        extend_soak_fixtures(bots, &probe, now).unwrap();
        let after = bots.map(load);
        let probe_node = load(&probe).0;
        assert_eq!(probe_node.conversations.len(), 3);
        assert_eq!(you_before, load(&you).1);
        for i in 0..3 {
            let (start, old) = &before[i];
            let (end, new) = &after[i];
            assert_eq!(end.conversations.len(), 4);
            assert_eq!(old.position_high_water, new.position_high_water);
            assert_eq!(old.outbox, new.outbox);
            assert_eq!(old.process_marker, new.process_marker);
            let id = start.sole_conversation().unwrap().knowledge.conv_id;
            let own = start.conversations[&id]
                .author
                .as_ref()
                .unwrap()
                .identity
                .local
                .cert;
            assert!(
                end.conversations
                    .values()
                    .all(|c| c.author.as_ref().unwrap().identity.local.cert == own)
            );
            let contacts = Contacts::load(&bots[i].join(FILE_NAME)).unwrap();
            assert_eq!(contacts.nickname(&id), Some("you"));
            for j in 0..3 {
                if i != j {
                    let edge = *end
                        .conversations
                        .keys()
                        .find(|k| after[j].0.conversations.contains_key(*k))
                        .unwrap();
                    assert_eq!(contacts.nickname(&edge), Some(["ark", "mac", "windows"][j]));
                }
            }
            let edge = *end
                .conversations
                .keys()
                .find(|k| probe_node.conversations.contains_key(*k))
                .unwrap();
            assert_eq!(contacts.nickname(&edge), Some("probe-only"));
        }
        assert!(extend_soak_fixtures(bots, &probe, now).is_err());
    }
}
