//! Chat-owned records, kept outside the library store and under its writer lock.
use airgraph_chat_contacts::{Id, hex};
use airgraph_core::contract::CommandId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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

#[derive(Debug, Deserialize, Serialize)]
pub struct Record {
    pub ts_unix: u64,
    pub dir: Direction,
    pub entry_id: String,
    pub text: String,
}

impl Record {
    pub fn new(ts_unix: u64, dir: Direction, entry_id: Id, text: String) -> Self {
        Self {
            ts_unix,
            dir,
            entry_id: hex(&entry_id),
            text,
        }
    }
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
    by_entry: BTreeMap<String, usize>,
}

impl Log {
    pub fn open(directory: &Path, id: &Id) -> io::Result<Self> {
        let path = directory.join(format!("{}.jsonl", hex(id)));
        let mut log = Self {
            path,
            records: Vec::new(),
            by_entry: BTreeMap::new(),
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
                if let Ok(record) = parsed {
                    self.index(record)?;
                    file.seek(SeekFrom::End(0))?;
                    file.write_all(b"\n")?;
                } else {
                    file.set_len(complete)?;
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

    fn duplicate(&self, record: &Record) -> io::Result<bool> {
        let Some(&index) = self.by_entry.get(&record.entry_id) else {
            return Ok(false);
        };
        let prior = &self.records[index];
        if prior.dir != record.dir || prior.text != record.text {
            return Err(io::Error::other(
                "conflicting text or direction for history entry ID",
            ));
        }
        Ok(true)
    }

    fn index(&mut self, record: Record) -> io::Result<()> {
        if !self.duplicate(&record)? {
            self.by_entry
                .insert(record.entry_id.clone(), self.records.len());
            self.records.push(record);
        }
        Ok(())
    }

    pub fn append(&mut self, record: Record) -> io::Result<bool> {
        if self.duplicate(&record)? {
            return Ok(false);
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
        self.index(record)?;
        Ok(true)
    }

    pub fn tail(&self, count: usize) -> &[Record] {
        &self.records[self.records.len().saturating_sub(count)..]
    }
}

#[derive(Deserialize, Serialize)]
pub struct PendingSend {
    pub conversation: Id,
    pub text: String,
    #[serde(skip)]
    pub command: Option<CommandId>,
}

/// The app keeps the original text until it can attach the exact entry ID.
/// The sidecar preserves this association and monotone keys across an EOF
/// during scheduled emission, and across the commit-to-history crash window.
#[derive(Default, Deserialize, Serialize)]
pub struct PendingSends {
    highest_key: u64,
    pub items: BTreeMap<u64, PendingSend>,
}

impl PendingSends {
    pub fn load(directory: &Path) -> io::Result<Self> {
        let path = directory.join("pending.json");
        match ensure_private(&path, false) {
            Ok(()) => Ok(serde_json::from_reader(File::open(path)?)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    pub fn stage(&mut self, directory: &Path, conversation: Id, text: String) -> io::Result<u64> {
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

    #[test]
    fn log_reopens_deduplicates_and_recovers_an_interrupted_tail() {
        let kit = tempfile::tempdir().unwrap();
        let directory = open_directory(kit.path()).unwrap();
        let mut log = Log::open(&directory, &[1; 32]).unwrap();
        assert!(
            log.append(Record::new(1, Direction::In, [2; 32], "hi".into()))
                .unwrap()
        );
        let path = log.path.clone();
        let first = fs::read(&path).unwrap();
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        writer.write_all(&first).unwrap();
        writer.write_all(b"{\"ts_unix\":").unwrap();
        drop(writer);
        let mut reopened = Log::open(&directory, &[1; 32]).unwrap();
        assert_eq!(reopened.tail(20).len(), 1);
        assert!(
            !reopened
                .append(Record::new(3, Direction::In, [2; 32], "hi".into()))
                .unwrap()
        );
        assert!(
            reopened
                .append(Record::new(4, Direction::Out, [3; 32], "back".into()))
                .unwrap()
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
