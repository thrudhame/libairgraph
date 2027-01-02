//! Chat-owned records, kept outside the library store and under its writer lock.
use airgraph_chat_contacts::{Id, hex};
use airgraph_core::contract::CommandId;
use airgraph_core::stream::Position;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    Out,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Publication {
    pub action: String,
    pub key: u64,
}

fn canonical_hex(value: &str, digits: usize) -> bool {
    value.len() == digits
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn valid_action(action: &str) -> bool {
    canonical_hex(action, 32)
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Record {
    pub ts_unix: u64,
    pub dir: Direction,
    pub entry_id: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<Publication>,
}

impl Record {
    pub fn new(ts_unix: u64, dir: Direction, entry_id: Id, text: String) -> Self {
        Self {
            ts_unix,
            dir,
            entry_id: hex(&entry_id),
            text,
            author: None,
            epoch: None,
            counter: None,
            publication: None,
        }
    }

    pub fn with_position(mut self, author: Option<Id>, position: Position) -> Self {
        self.author = author.as_ref().map(hex);
        self.epoch = Some(position.epoch);
        self.counter = Some(position.counter);
        self
    }

    fn writer_position(&self) -> Option<(&str, Position)> {
        Some((
            self.author.as_deref()?,
            Position {
                epoch: self.epoch?,
                counter: self.counter?,
            },
        ))
    }
}

fn is_late(highest_for_writer: Option<Position>, position: Position) -> bool {
    highest_for_writer.is_some_and(|highest| position < highest)
}

fn place(rows: &[Record], new: &Record) -> usize {
    let Some((author, position)) = new.writer_position() else {
        return rows.len();
    };
    rows.iter()
        .position(|row| {
            row.writer_position()
                .is_some_and(|(writer, stored)| writer == author && stored > position)
        })
        .unwrap_or(rows.len())
}

pub fn unix_elapsed() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

pub fn open_directory(data: &Path) -> io::Result<PathBuf> {
    let path = data.join("history");
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    match builder.create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    ensure_private(&path, true)?;
    sync_directory(data)?;
    Ok(path)
}

fn ensure_private(path: &Path, directory: bool) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let kind = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    #[cfg(unix)]
    let kind = {
        use std::os::unix::fs::PermissionsExt;
        kind && metadata.permissions().mode() & 0o077 == 0
    };
    if !kind {
        return Err(io::Error::other(format!(
            "{} must be private and must not be a symlink",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(windows)]
fn sync_directory(_: &Path) -> io::Result<()> {
    Ok(())
}

pub struct Log {
    path: PathBuf,
    records: Vec<Record>,
    by_entry: HashMap<String, usize>,
    by_action: HashMap<String, String>,
    by_key: HashMap<u64, String>,
    highest_by_writer: HashMap<String, Position>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Append {
    Duplicate,
    Stored { late: bool },
}

impl Log {
    pub fn open(directory: &Path, id: &Id) -> io::Result<Self> {
        let path = directory.join(format!("{}.jsonl", hex(id)));
        let mut log = Self {
            path,
            records: Vec::new(),
            by_entry: HashMap::new(),
            by_action: HashMap::new(),
            by_key: HashMap::new(),
            highest_by_writer: HashMap::new(),
        };
        match ensure_private(&log.path, false) {
            Ok(()) => log.load()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(log)
    }

    fn load(&mut self) -> io::Result<()> {
        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let mut reader = BufReader::new(&file);
        let mut bytes = Vec::new();
        let mut complete = 0;
        while reader.read_until(b'\n', &mut bytes)? != 0 {
            let terminated = bytes.ends_with(b"\n");
            let parsed = serde_json::from_slice(&bytes);
            if !terminated {
                // Only the final write can be interrupted. Keep a complete
                // record even if its final newline was not written.
                drop(reader);
                match parsed {
                    Ok(record) => {
                        self.index(record)?;
                        file.seek(SeekFrom::End(0))?;
                        file.write_all(b"\n")?;
                    }
                    Err(error) if error.is_eof() => file.set_len(complete)?,
                    Err(error) => return Err(error.into()),
                }
                break;
            }
            self.index(parsed?)?;
            complete += bytes.len() as u64;
            bytes.clear();
        }
        file.sync_all()?;
        sync_directory(self.path.parent().expect("history log parent"))
    }

    pub fn action(&self, action: &str) -> Option<&Record> {
        self.by_action
            .get(action)
            .map(|id| &self.records[self.by_entry[id]])
    }

    pub fn published_action(&self, key: u64) -> Option<&str> {
        self.by_key.get(&key).map(String::as_str)
    }

    fn duplicate(&self, record: &Record) -> io::Result<bool> {
        if let Some(p) = &record.publication
            && (record.dir != Direction::Out
                || !canonical_hex(&record.entry_id, 64)
                || !valid_action(&p.action)
                || p.key == 0
                || self
                    .by_action
                    .get(&p.action)
                    .is_some_and(|entry| entry != &record.entry_id)
                || self
                    .by_key
                    .get(&p.key)
                    .is_some_and(|action| action != &p.action))
        {
            return Err(io::Error::other("conflicting history publication identity"));
        }
        let Some(&index) = self.by_entry.get(&record.entry_id) else {
            return Ok(false);
        };
        let prior = &self.records[index];
        if prior.dir != record.dir
            || prior.text != record.text
            || prior.publication != record.publication
        {
            return Err(io::Error::other("conflicting data for history entry ID"));
        }
        Ok(true)
    }

    fn index(&mut self, record: Record) -> io::Result<Append> {
        if self.duplicate(&record)? {
            return Ok(Append::Duplicate);
        }
        let mut index = self.records.len();
        if let Some((author, position)) = record.writer_position() {
            if is_late(self.highest_by_writer.get(author).copied(), position) {
                index = place(&self.records, &record);
            } else {
                self.highest_by_writer.insert(author.to_owned(), position);
            }
        }
        let late = index < self.records.len();
        for row in &self.records[index..] {
            *self
                .by_entry
                .get_mut(&row.entry_id)
                .expect("indexed history row") += 1;
        }
        if let Some(p) = &record.publication {
            self.by_action
                .insert(p.action.clone(), record.entry_id.clone());
            self.by_key.insert(p.key, p.action.clone());
        }
        self.by_entry.insert(record.entry_id.clone(), index);
        self.records.insert(index, record);
        Ok(Append::Stored { late })
    }

    pub fn append(&mut self, record: Record) -> io::Result<Append> {
        if self.duplicate(&record)? {
            return Ok(Append::Duplicate);
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&self.path)?;
        ensure_private(&self.path, false)?;
        let mut line = serde_json::to_vec(&record)?;
        line.push(b'\n');
        file.write_all(&line)?;
        file.flush()?;
        file.sync_all()?;
        sync_directory(self.path.parent().expect("history log parent"))?;
        self.index(record)
    }

    pub fn tail(&self, count: usize) -> &[Record] {
        &self.records[self.records.len().saturating_sub(count)..]
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PendingState {
    #[default]
    Queued,
    Held,
    Unknown,
}

#[derive(Deserialize, Serialize)]
pub struct PendingSend {
    pub conversation: Id,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default)]
    pub state: PendingState,
    #[serde(skip)]
    pub command: Option<CommandId>,
}

#[derive(Deserialize, Serialize)]
pub struct Rejection {
    pub conversation: Id,
    pub key: Option<u64>,
}

/// The app keeps the original text until it can attach the exact entry ID.
/// The sidecar preserves this association and monotone keys across an EOF
/// during scheduled emission, and across the commit-to-history crash window.
#[derive(Default, Deserialize, Serialize)]
pub struct PendingSends {
    highest_key: u64,
    pub items: BTreeMap<u64, PendingSend>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rejected: BTreeMap<String, Rejection>,
}

impl PendingSends {
    pub fn load(directory: &Path) -> io::Result<Self> {
        let path = directory.join("pending.json");
        match ensure_private(&path, false) {
            Ok(()) => {
                let pending: Self = serde_json::from_reader(File::open(path)?)?;
                pending.validate()?;
                Ok(pending)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    fn validate(&self) -> io::Result<()> {
        let mut actions = HashSet::new();
        let mut keys = HashSet::new();
        for (&key, item) in &self.items {
            if key == 0
                || key > self.highest_key
                || !keys.insert(key)
                || item
                    .action
                    .as_ref()
                    .is_some_and(|a| !valid_action(a) || !actions.insert(a))
            {
                return Err(io::Error::other("invalid pending publication identity"));
            }
        }
        for (action, row) in &self.rejected {
            if !valid_action(action)
                || !actions.insert(action)
                || row
                    .key
                    .is_some_and(|key| key == 0 || key > self.highest_key || !keys.insert(key))
            {
                return Err(io::Error::other("invalid rejected publication identity"));
            }
        }
        Ok(())
    }

    pub fn reconcile_committed(
        &mut self,
        directory: &Path,
        keys: &HashSet<u64>,
        completed: Vec<u64>,
    ) -> io::Result<()> {
        // Even a restored older sidecar must never allocate a committed key.
        let high = keys.iter().copied().max().unwrap_or_default();
        if high <= self.highest_key && completed.is_empty() {
            return Ok(());
        }
        self.highest_key = self.highest_key.max(high);
        for key in completed {
            self.items.remove(&key);
        }
        self.save(directory)
    }

    pub fn action(&self, action: &str) -> Option<(u64, &PendingSend)> {
        self.items.iter().find_map(|(&key, item)| {
            (item.action.as_deref() == Some(action)).then_some((key, item))
        })
    }

    pub fn stage(&mut self, directory: &Path, conversation: Id, text: String) -> io::Result<u64> {
        self.stage_action(directory, conversation, text, None)
    }

    pub fn stage_action(
        &mut self,
        directory: &Path,
        conversation: Id,
        text: String,
        action: Option<String>,
    ) -> io::Result<u64> {
        if let Some(a) = &action
            && (!valid_action(a) || self.action(a).is_some() || self.rejected.contains_key(a))
        {
            return Err(io::Error::other("invalid or reused desktop action"));
        }
        let next = self
            .highest_key
            .checked_add(1)
            .ok_or_else(|| io::Error::other("chat publish keys exhausted"))?;
        // Start above ordinary manually numbered publish-once calls; after
        // the first send the persisted high-water also handles clock rollback.
        let clock = u64::try_from(unix_elapsed().as_nanos())
            .map_err(|_| io::Error::other("clock outside chat publish key range"))?;
        self.highest_key = next.max(clock);
        self.items.insert(
            self.highest_key,
            PendingSend {
                conversation,
                text,
                action,
                state: PendingState::Queued,
                command: None,
            },
        );
        self.save(directory)?;
        Ok(self.highest_key)
    }

    pub fn remove(&mut self, directory: &Path, key: u64) -> io::Result<()> {
        self.items.remove(&key);
        self.save(directory)
    }

    pub fn set_state(&mut self, directory: &Path, key: u64, state: PendingState) -> io::Result<()> {
        let item = self.items.get_mut(&key).expect("staged publication");
        if item.state == state {
            return Ok(());
        }
        item.state = state;
        self.save(directory)
    }

    // Transition to a non-replayable disposition in the very same replacement.
    pub fn reject(
        &mut self,
        directory: &Path,
        conversation: Id,
        action: String,
        key: Option<u64>,
    ) -> io::Result<()> {
        if !valid_action(&action)
            || self.rejected.contains_key(&action)
            || self.action(&action).map(|(k, item)| (k, item.conversation))
                != key.map(|k| (k, conversation))
        {
            return Err(io::Error::other("inconsistent rejected action"));
        }
        if let Some(key) = key {
            self.items.remove(&key);
        }
        self.rejected
            .insert(action, Rejection { conversation, key });
        self.save(directory)
    }

    fn save(&self, directory: &Path) -> io::Result<()> {
        let mut stage = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(&mut stage, self)?;
        stage.flush()?;
        stage.as_file().sync_all()?;
        stage.persist(directory.join("pending.json"))?;
        sync_directory(directory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position_record(id: u8, author: u8, epoch: u64, counter: u64) -> Record {
        Record::new(0, Direction::In, [id; 32], id.to_string())
            .with_position(Some([author; 32]), Position { epoch, counter })
    }

    #[test]
    fn place_compares_only_complete_positions_from_the_same_writer() {
        let legacy = Record::new(0, Direction::In, [8; 32], "legacy".into());
        let mut partial = position_record(7, 1, 2, 9);
        partial.counter = None;
        let rows = [
            legacy,
            position_record(1, 1, 1, 3),
            position_record(2, 2, 3, 9),
            partial,
            position_record(3, 1, 2, 0),
        ];
        assert_eq!(place(&rows, &position_record(4, 1, 2, 1)), rows.len());
        assert_eq!(place(&rows, &position_record(4, 1, 1, 2)), 1);
        assert_eq!(place(&rows, &position_record(4, 1, 1, 3)), 4);
        assert_eq!(place(&rows, &position_record(4, 3, 0, 0)), rows.len());
        assert_eq!(place(&rows, &rows[3]), rows.len());
    }

    #[test]
    fn a_position_is_late_only_below_its_writers_highest() {
        let at = |epoch, counter| Position { epoch, counter };
        let highest = Some(at(2, 3));
        assert!(!is_late(None, at(1, 9)));
        assert!(is_late(highest, at(1, 9)));
        assert!(is_late(highest, at(2, 2)));
        assert!(!is_late(highest, at(2, 3)));
        assert!(!is_late(highest, at(2, 4)));
        assert!(!is_late(highest, at(3, 0)));
    }

    #[test]
    fn history_log_replays_late_placement_without_rewriting_old_rows() {
        let kit = tempfile::tempdir().unwrap();
        let directory = open_directory(kit.path()).unwrap();
        let mut log = Log::open(&directory, &[9; 32]).unwrap();
        let legacy = Record::new(0, Direction::In, [5; 32], "legacy".into());
        for row in [
            legacy,
            position_record(3, 1, 2, 3),
            position_record(6, 2, 2, 2),
        ] {
            assert_eq!(log.append(row).unwrap(), Append::Stored { late: false });
        }
        let before = fs::read(&log.path).unwrap();
        assert_eq!(
            log.append(position_record(2, 1, 2, 2)).unwrap(),
            Append::Stored { late: true },
        );
        assert!(fs::read(&log.path).unwrap().starts_with(&before));
        assert_eq!(
            log.append(position_record(6, 2, 2, 2)).unwrap(),
            Append::Duplicate,
        );
        let texts = |log: &Log| {
            log.tail(4)
                .iter()
                .map(|row| row.text.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(texts(&log), ["legacy", "2", "3", "6"]);
        let reopened = Log::open(&directory, &[9; 32]).unwrap();
        assert_eq!(texts(&reopened), texts(&log));
        let legacy = &reopened.tail(4)[0];
        assert_eq!(
            (&legacy.author, legacy.epoch, legacy.counter),
            (&None, None, None)
        );
    }

    #[test]
    fn history_fast_path_matches_place_on_a_mixed_sequence() {
        let kit = tempfile::tempdir().unwrap();
        let directory = open_directory(kit.path()).unwrap();
        let id = [9; 32];
        let mut log = Log::open(&directory, &id).unwrap();
        let rows = || {
            let mut partial = position_record(4, 1, 3, 1);
            partial.counter = None;
            [
                Record::new(0, Direction::In, [0; 32], "old-format row".into()),
                position_record(1, 1, 1, 1),
                position_record(2, 2, 1, 7),
                position_record(3, 1, 1, 9),
                partial,
                position_record(5, 1, 1, 3),
                position_record(10, 1, 1, 5),
                position_record(6, 1, 1, 9),
                position_record(7, 2, 1, 2),
                Record::new(0, Direction::In, [8; 32], "unknown writer".into()).with_position(
                    None,
                    Position {
                        epoch: 3,
                        counter: 9,
                    },
                ),
                position_record(9, 1, 2, 0),
            ]
        };
        let mut expected = Vec::new();
        for (row, reference) in rows().into_iter().zip(rows()) {
            let index = place(&expected, &reference);
            assert_eq!(
                log.append(row).unwrap(),
                Append::Stored {
                    late: index < expected.len()
                }
            );
            expected.insert(index, reference);
        }
        let entry_ids = |rows: &[Record]| {
            rows.iter()
                .map(|row| row.entry_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(entry_ids(log.tail(usize::MAX)), entry_ids(&expected));
        let log = Log::open(&directory, &id).unwrap();
        assert_eq!(entry_ids(log.tail(usize::MAX)), entry_ids(&expected));
    }

    #[test]
    fn log_reopens_deduplicates_and_recovers_an_interrupted_tail() {
        let kit = tempfile::tempdir().unwrap();
        let directory = open_directory(kit.path()).unwrap();
        let mut log = Log::open(&directory, &[1; 32]).unwrap();
        assert_eq!(
            log.append(Record::new(1, Direction::In, [2; 32], "hi".into()))
                .unwrap(),
            Append::Stored { late: false },
        );
        let path = log.path.clone();
        let first = fs::read(&path).unwrap();
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        writer.write_all(&first).unwrap();
        writer.write_all(b"{\"ts_unix\":").unwrap();
        drop(writer);
        let mut reopened = Log::open(&directory, &[1; 32]).unwrap();
        assert_eq!(reopened.tail(20).len(), 1);
        assert_eq!(
            reopened
                .append(Record::new(3, Direction::In, [2; 32], "hi".into()))
                .unwrap(),
            Append::Duplicate,
        );
        assert_eq!(
            reopened
                .append(Record::new(4, Direction::Out, [3; 32], "back".into()))
                .unwrap(),
            Append::Stored { late: false },
        );
        let reopened = Log::open(&directory, &[1; 32]).unwrap();
        assert_eq!(reopened.tail(20).len(), 2);
        assert_eq!(reopened.tail(1)[0].text, "back");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn invalid_publication_entry_is_rejected_before_append() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::open(dir.path(), &[3; 32]).unwrap();
        let mut row = Record::new(0, Direction::Out, [4; 32], "same".into());
        row.publication = Some(Publication {
            key: 1,
            action: "a".repeat(32),
        });
        row.entry_id.push('0');
        assert!(log.append(row).is_err());
        assert!(log.tail(1).is_empty());
        assert!(log.published_action(1).is_none());
        assert!(!log.path.exists());
    }

    #[test]
    fn publication_indexes_keep_adjacent_wide_keys_and_reject_aliases() {
        let root = tempfile::tempdir().unwrap();
        let dir = open_directory(root.path()).unwrap();
        let open = || Log::open(&dir, &[3; 32]).unwrap();
        let mut log = open();
        let record = |entry, key, name: &str| {
            let mut row = Record::new(0, Direction::Out, [entry; 32], "same".into());
            row.publication = Some(Publication {
                key,
                action: name.repeat(32),
            });
            row
        };
        let wide = 1_u64 << 60;
        log.append(record(1, wide, "a")).unwrap();
        log.append(record(2, wide + 1, "b")).unwrap();
        assert!(log.append(record(3, wide, "c")).is_err());
        assert!(log.append(record(3, wide + 2, "a")).is_err());
        assert!(log.append(record(1, wide + 2, "c")).is_err());
        let log = open();
        assert_eq!(log.tail(4).len(), 2);
        assert_eq!(log.published_action(wide), Some("a".repeat(32).as_str()));
        assert_eq!(
            log.published_action(wide + 1),
            Some("b".repeat(32).as_str())
        );
    }

    #[test]
    fn committed_high_water_survives_recovery_even_with_an_older_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let mut pending = PendingSends::default();
        let high = u64::MAX - 1;
        pending
            .reconcile_committed(dir.path(), &HashSet::from([high]), vec![])
            .unwrap();
        let mut pending = PendingSends::load(dir.path()).unwrap();
        assert_eq!(
            pending.stage(dir.path(), [1; 32], "next".into()).unwrap(),
            u64::MAX
        );
    }

    #[test]
    fn legacy_pending_items_remain_unattributed() {
        let dir = tempfile::tempdir().unwrap();
        let data = serde_json::json!({"highest_key":42, "items":{"42":{"conversation":vec![1u8;32], "text":"same"}}});
        let pending: PendingSends = serde_json::from_value(data).unwrap();
        pending.save(dir.path()).unwrap();
        let pending = PendingSends::load(dir.path()).unwrap();
        assert!(pending.items[&42].action.is_none());
        assert_eq!(pending.items[&42].state, PendingState::Queued);
    }

    #[test]
    fn pending_text_and_high_water_survive_reopen() {
        let kit = tempfile::tempdir().unwrap();
        let directory = open_directory(kit.path()).unwrap();
        let mut pending = PendingSends::load(&directory).unwrap();
        let first = pending.stage(&directory, [1; 32], "first".into()).unwrap();
        let mut pending = PendingSends::load(&directory).unwrap();
        assert_eq!(pending.items[&first].text, "first");
        pending.remove(&directory, first).unwrap();
        let mut pending = PendingSends::load(&directory).unwrap();
        assert!(pending.items.is_empty());
        assert!(pending.stage(&directory, [1; 32], "second".into()).unwrap() > first);
    }
}
