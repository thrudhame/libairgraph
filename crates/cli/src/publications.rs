//! CLI-owned idempotency journal, serialized by the writer's exclusive lock.
use crate::inbox::{sync_directory, write_atomic};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

pub type Head = Vec<[u8; 32]>;

#[derive(Deserialize, Serialize)]
struct Pending {
    conv_id: [u8; 32],
    id: u64,
    text: String,
    before: Head,
}

#[derive(Default, Deserialize, Serialize)]
struct Record {
    committed: BTreeSet<([u8; 32], u64)>,
    pending: Option<Pending>,
}

pub struct Publications {
    directory: PathBuf,
    record: Record,
}

impl Publications {
    pub fn open(directory: &Path) -> io::Result<Self> {
        let record = match File::open(directory.join("publications.journal")) {
            Ok(file) => {
                let record = serde_json::from_reader(file)?;
                sync_directory(directory)?;
                record
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Record::default(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            directory: directory.to_owned(),
            record,
        })
    }

    fn save(&self) -> io::Result<()> {
        write_atomic(
            &self.directory.join("publications.stage"),
            &self.directory.join("publications.journal"),
            &self.record,
        )
    }

    pub fn has_pending(&self) -> bool {
        self.record.pending.is_some()
    }

    fn prepare(
        &mut self,
        conv_id: [u8; 32],
        id: u64,
        text: String,
        before: Head,
    ) -> io::Result<()> {
        if self.has_pending() {
            return Err(io::Error::other("unreconciled keyed publication"));
        }
        self.record.pending = Some(Pending {
            conv_id,
            id,
            text,
            before,
        });
        self.save()
    }

    /// No other publication command may run between prepare and finish, nor
    /// before startup recovery. Census and expiry do not update the author head.
    pub fn recover(&mut self, writer: &mut impl Writer) -> io::Result<()> {
        let Some(pending) = self.record.pending.as_ref() else {
            return Ok(());
        };
        if writer.head(pending.conv_id)? == pending.before {
            writer.publish(pending.conv_id, &pending.text)?;
            if writer.head(pending.conv_id)? == pending.before {
                return Err(io::Error::other("keyed publish did not commit"));
            }
        }
        self.record.committed.insert((pending.conv_id, pending.id));
        self.record.pending = None;
        self.save()
    }

    pub fn publish_once(
        &mut self,
        writer: &mut impl Writer,
        conv_id: [u8; 32],
        id: u64,
        text: String,
    ) -> io::Result<()> {
        self.recover(writer)?;
        if !self.record.committed.contains(&(conv_id, id)) {
            self.prepare(conv_id, id, text, writer.head(conv_id)?)?;
            self.recover(writer)?;
        }
        Ok(())
    }
}

pub trait Writer {
    fn head(&mut self, conv_id: [u8; 32]) -> io::Result<Head>;
    fn publish(&mut self, conv_id: [u8; 32], text: &str) -> io::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct TestWriter(Vec<([u8; 32], String)>);

    struct CappedWriter {
        full: bool,
        writer: TestWriter,
    }

    impl Writer for CappedWriter {
        fn head(&mut self, conv_id: [u8; 32]) -> io::Result<Head> {
            self.writer.head(conv_id)
        }
        fn publish(&mut self, conv_id: [u8; 32], text: &str) -> io::Result<()> {
            if self.full {
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.writer.publish(conv_id, text)
        }
    }

    #[test]
    fn keyed_publish_stays_pending_until_archive_can_accept_it() {
        let temp = tempfile::tempdir().unwrap();
        let mut journal = Publications::open(temp.path()).unwrap();
        let mut writer = CappedWriter {
            full: true,
            writer: TestWriter::default(),
        };
        let id = [1; 32];
        let reply = || "persistent reply".to_owned();
        assert_eq!(
            journal
                .publish_once(&mut writer, id, 1, reply())
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert!(journal.has_pending());
        drop(journal);
        let mut journal = Publications::open(temp.path()).unwrap();
        assert!(journal.has_pending());
        writer.full = false;
        journal.publish_once(&mut writer, id, 1, reply()).unwrap();
        assert_eq!(writer.writer.0, [(id, reply())]);
        assert!(!journal.has_pending());
    }

    impl Writer for TestWriter {
        fn head(&mut self, conv_id: [u8; 32]) -> io::Result<Head> {
            Ok(vec![
                [self.0.iter().filter(|(id, _)| *id == conv_id).count() as u8; 32],
            ])
        }

        fn publish(&mut self, conv_id: [u8; 32], text: &str) -> io::Result<()> {
            self.0.push((conv_id, text.to_string()));
            Ok(())
        }
    }

    fn recover_cut(committed: bool) {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = TestWriter::default();
        let ab = [1; 32];
        let ac = [2; 32];
        let mut journal = Publications::open(dir.path()).unwrap();
        journal
            .prepare(
                ab,
                411,
                "Architect\non line two".into(),
                writer.head(ab).unwrap(),
            )
            .unwrap();
        if committed {
            writer.publish(ab, "Architect\non line two").unwrap();
        }
        drop(journal);

        let mut journal = Publications::open(dir.path()).unwrap();
        assert!(journal.has_pending());
        journal.recover(&mut writer).unwrap();
        drop(journal);
        let mut journal = Publications::open(dir.path()).unwrap();
        journal
            .publish_once(&mut writer, ab, 411, "Architect\non line two".into())
            .unwrap();
        journal
            .publish_once(&mut writer, ac, 411, "Architect\non line two".into())
            .unwrap();
        assert_eq!(
            writer.0,
            [
                (ab, "Architect\non line two".into()),
                (ac, "Architect\non line two".into())
            ]
        );
        assert!(!journal.has_pending());
    }

    #[test]
    fn crash_before_exact_commit_retries_once() {
        recover_cut(false);
    }

    #[test]
    fn crash_after_exact_commit_does_not_publish_again() {
        recover_cut(true);
    }
}
