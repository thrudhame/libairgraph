//! Exact installed-image authority for opaque consumed-receipt changes.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use crate::{
    Boundary, ErrorKind, FaultInjector, Operation, StoreError, Transaction, box_body_hash,
    box_files::{
        BOXES_DIR, TEMP, ensure_directory, hex_digest, inspect_optional_directory, parse_digest,
        publish_file, publish_file_with_cut, reach, read_addressed, read_data, unlink_synced,
    },
    fact_files::FactFiles,
    platform,
};

type Digest = [u8; 32];
const ZERO: Digest = [0; 32];
const HEAD: &str = "head";
const HEAD_MAGIC: &[u8; 8] = b"AGRHEAD1";
const HEAD_BYTES: usize = 112;
const MAGIC: &[u8; 8] = b"AGRACK01";
const RECORD_PREFIX: usize = 130;

/// Exact image and effective transaction observed under the exclusive handle.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReceiptCheckpoint {
    pub(crate) image: Digest,
    pub(crate) store: Transaction,
}

#[derive(Default)]
struct Head {
    image: Digest,
    store: u64,
    record: Digest,
}

impl Head {
    fn encode(&self) -> [u8; HEAD_BYTES] {
        let mut bytes = [0; HEAD_BYTES];
        bytes[..8].copy_from_slice(HEAD_MAGIC);
        bytes[8..40].copy_from_slice(&self.image);
        bytes[40..48].copy_from_slice(&self.store.to_be_bytes());
        bytes[48..80].copy_from_slice(&self.record);
        let checksum = box_body_hash(&bytes[..80]);
        bytes[80..].copy_from_slice(&checksum);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        if bytes.len() != HEAD_BYTES
            || &bytes[..8] != HEAD_MAGIC
            || bytes[80..] != box_body_hash(&bytes[..80])
        {
            return Err(corrupt("receipt head integrity"));
        }
        let head = Self {
            image: field(bytes, 8),
            store: number(bytes, 40),
            record: field(bytes, 48),
        };
        if head.store == 0 && (head.image != ZERO || head.record != ZERO)
            || head.store != 0 && head.record == ZERO
        {
            return Err(corrupt("receipt head fields"));
        }
        Ok(head)
    }
}

pub(crate) struct Patch<'a> {
    pub key: &'a [u8],
    pub row: Digest,
    pub offset: usize,
    pub old: u8,
    pub new: u8,
}

impl<'a> Patch<'a> {
    pub(crate) fn between(key: &'a [u8], before: &[u8], after: &[u8]) -> Option<Self> {
        if before.len() != after.len() || key.is_empty() {
            return None;
        }
        let mut differences = before
            .iter()
            .zip(after)
            .enumerate()
            .filter(|(_, (a, b))| a != b);
        let (offset, (&old, &new)) = differences.next()?;
        if differences.next().is_some() {
            return None;
        }
        Some(Self {
            key,
            row: box_body_hash(before),
            offset,
            old,
            new,
        })
    }
}

struct Record<'a> {
    image: Digest,
    previous: Digest,
    store: u64,
    core: u64,
    patch: Patch<'a>,
}

impl<'a> Record<'a> {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(RECORD_PREFIX + self.patch.key.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.image);
        bytes.extend_from_slice(&self.previous);
        bytes.extend_from_slice(&self.store.to_be_bytes());
        bytes.extend_from_slice(&self.core.to_be_bytes());
        bytes.extend_from_slice(&self.patch.row);
        bytes.extend_from_slice(&(self.patch.offset as u64).to_be_bytes());
        bytes.extend_from_slice(&[self.patch.old, self.patch.new]);
        bytes.extend_from_slice(self.patch.key);
        bytes
    }

    fn decode(bytes: &'a [u8]) -> Result<Self, StoreError> {
        if bytes.len() <= RECORD_PREFIX || &bytes[..8] != MAGIC || bytes[128] == bytes[129] {
            return Err(corrupt("receipt record shape"));
        }
        Ok(Self {
            image: field(bytes, 8),
            previous: field(bytes, 40),
            store: number(bytes, 72),
            core: number(bytes, 80),
            patch: Patch {
                row: field(bytes, 88),
                offset: usize::try_from(number(bytes, 120))
                    .map_err(|_| corrupt("receipt offset"))?,
                old: bytes[128],
                new: bytes[129],
                key: &bytes[RECORD_PREFIX..],
            },
        })
    }
}

fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    bytes[at..at + N]
        .try_into()
        .expect("fixed receipt frame checked")
}

fn number(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(field(bytes, at))
}

pub(crate) struct ReceiptFiles {
    archive: PathBuf,
    directory: PathBuf,
    live_head: Digest,
    live: BTreeSet<Digest>,
    physical: BTreeMap<Digest, u64>,
    obsolete: BTreeMap<Digest, u64>,
    live_bytes: u64,
    pub(crate) bytes: u64,
}

impl ReceiptFiles {
    pub(crate) fn bytes_after_image(&self) -> u64 {
        HEAD_BYTES as u64
    }

    pub(crate) fn live_bytes(&self) -> u64 {
        self.live_bytes
    }

    pub(crate) fn open(
        path: &Path,
        creating: bool,
        base: ReceiptCheckpoint,
        core: u64,
        facts: &mut FactFiles,
    ) -> Result<(Self, Transaction, u64), StoreError> {
        let archive = path.join(BOXES_DIR);
        let directory = archive.join("receipts");
        let mut files = Self {
            archive,
            directory,
            live_head: ZERO,
            live: BTreeSet::new(),
            physical: BTreeMap::new(),
            obsolete: BTreeMap::new(),
            live_bytes: HEAD_BYTES as u64,
            bytes: HEAD_BYTES as u64,
        };
        if creating {
            ensure_directory(&files.archive, path)?;
            publish_file(
                &files.archive,
                &files.directory,
                HEAD,
                &Head::default().encode(),
                || Ok(()),
            )?;
            return Ok((files, base.store, core));
        }
        if !inspect_optional_directory(&files.archive)?
            || !inspect_optional_directory(&files.directory)?
        {
            return Err(corrupt("required receipt directory missing"));
        }
        let head = Head::decode(&read_data(&files.directory.join(HEAD), Some(HEAD_BYTES))?)?;
        let (store, core) = files.restore(head, base, core, facts)?;
        files.inventory()?;
        Ok((files, store, core))
    }

    fn restore(
        &mut self,
        head: Head,
        base: ReceiptCheckpoint,
        mut core: u64,
        facts: &mut FactFiles,
    ) -> Result<(Transaction, u64), StoreError> {
        if head.store == 0 || head.image != base.image && head.store < base.store.0 {
            return Ok((base.store, core));
        }
        if head.image != base.image || head.store <= base.store.0 {
            return Err(corrupt("receipt head anchor or order"));
        }
        let mut next = head.record;
        let mut store = head.store;
        let mut frames = Vec::new();
        while next != ZERO {
            if store <= base.store.0 || !self.live.insert(next) {
                return Err(corrupt("receipt chain order"));
            }
            let frame = read_addressed(&self.path(next), next, "receipt record hash")?;
            let record = Record::decode(&frame)?;
            if record.image != base.image || record.store != store {
                return Err(corrupt("receipt record anchor or order"));
            }
            next = record.previous;
            store -= 1;
            frames.push(frame);
        }
        if store != base.store.0 {
            return Err(corrupt("missing receipt chain link"));
        }
        for frame in frames.iter().rev() {
            let record = Record::decode(frame)?;
            if record.core <= core {
                return Err(corrupt("receipt core transaction order"));
            }
            facts.apply_receipt(&record.patch)?;
            core = record.core;
        }
        self.live_head = head.record;
        Ok((Transaction(head.store), core))
    }

    fn inventory(&mut self) -> Result<(), StoreError> {
        for entry in fs::read_dir(&self.directory).map_err(|e| io("list receipts", e))? {
            let entry = entry.map_err(|e| io("read receipt filename", e))?;
            let file = platform::open_file(&entry.path(), false)
                .map_err(|e| io("inspect receipt file", e))?;
            let name = entry.file_name();
            if name == HEAD || name == TEMP {
                continue;
            }
            let digest = name
                .to_str()
                .and_then(parse_digest)
                .filter(|d| d != &ZERO)
                .ok_or_else(|| corrupt("receipt filename"))?;
            let len = file
                .metadata()
                .map_err(|e| io("stat receipt record", e))?
                .len();
            self.track(digest, len)?;
        }
        Ok(())
    }

    fn track(&mut self, digest: Digest, len: u64) -> Result<(), StoreError> {
        self.bytes = self
            .bytes
            .checked_add(len)
            .ok_or_else(|| corrupt("receipt byte count"))?;
        self.physical.insert(digest, len);
        if self.live.contains(&digest) {
            self.live_bytes += len;
        } else {
            self.obsolete.insert(digest, len);
        }
        Ok(())
    }

    fn path(&self, digest: Digest) -> PathBuf {
        self.directory.join(hex_digest(digest))
    }

    pub(crate) fn publish<'a>(
        &mut self,
        image: Digest,
        store: Transaction,
        core: u64,
        patch: Patch<'a>,
        faults: &mut dyn FaultInjector,
    ) -> Result<Patch<'a>, StoreError> {
        let record = Record {
            image,
            previous: self.live_head,
            store: store.0,
            core,
            patch,
        };
        let frame = record.encode();
        let digest = box_body_hash(&frame);
        if digest == ZERO {
            return Err(corrupt("reserved receipt digest"));
        }
        reach(faults, Operation::ReceiptRecord, Boundary::Before)?;
        if self.physical.contains_key(&digest) {
            self.sync_existing(digest, &frame)?;
        } else {
            publish_file(
                &self.archive,
                &self.directory,
                &hex_digest(digest),
                &frame,
                || reach(faults, Operation::ReceiptRecord, Boundary::During),
            )?;
            self.track(digest, frame.len() as u64)?;
        }
        reach(faults, Operation::ReceiptRecord, Boundary::After)?;
        let head = Head {
            image,
            store: store.0,
            record: digest,
        };
        reach(faults, Operation::ReceiptHead, Boundary::Before)?;
        publish_file_with_cut(
            &self.archive,
            &self.directory,
            HEAD,
            &head.encode(),
            |boundary| match boundary {
                Boundary::During => reach(faults, Operation::ReceiptHead, Boundary::During),
                Boundary::After => reach(faults, Operation::ReceiptHeadReplace, Boundary::After),
                _ => unreachable!("only partial-write and post-rename cuts"),
            },
        )?;
        reach(faults, Operation::ReceiptHead, Boundary::After)?;
        self.live_head = digest;
        self.obsolete.remove(&digest);
        if self.live.insert(digest) {
            self.live_bytes += frame.len() as u64;
        }
        Ok(record.patch)
    }

    fn sync_existing(&self, digest: Digest, frame: &[u8]) -> Result<(), StoreError> {
        let path = self.path(digest);
        if read_addressed(&path, digest, "receipt record hash")? != frame {
            return Err(corrupt("receipt record bytes"));
        }
        let file = platform::open_file(&path, false).map_err(|e| io("open reused receipt", e))?;
        platform::sync_file(&file).map_err(|e| io("sync reused receipt", e))?;
        let dir = platform::open_directory(&self.directory)
            .map_err(|e| io("open receipt directory", e))?;
        platform::sync_publication(&dir, &path)
            .map_err(|e| io("sync reused receipt publication", e))
    }

    pub(crate) fn remove_staging(&self) -> Result<(), StoreError> {
        let staging = self.directory.join(TEMP);
        match platform::open_file(&staging, false) {
            Ok(file) => {
                drop(file);
                unlink_synced(&staging)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io("inspect receipt staging", e)),
        }
    }

    pub(crate) fn installed_new_image(&mut self) {
        self.live_head = ZERO;
        self.live_bytes = HEAD_BYTES as u64;
        for digest in std::mem::take(&mut self.live) {
            self.obsolete.insert(digest, self.physical[&digest]);
        }
    }

    /// The caller has synced the currently selected image before reclamation.
    pub(crate) fn prune(
        &mut self,
        budget: usize,
        faults: &mut dyn FaultInjector,
    ) -> Result<usize, StoreError> {
        let directory = &self.directory;
        crate::cleanup::prune_groups(
            (&mut self.physical, &mut self.obsolete, &mut self.bytes),
            (budget, Operation::ReceiptPrune),
            |digest| directory.join(hex_digest(digest)),
            faults,
        )
    }

    pub(crate) fn has_cleanup(&self) -> bool {
        !self.obsolete.is_empty()
    }
}

fn corrupt(operation: &'static str) -> StoreError {
    StoreError::new(ErrorKind::Corrupt, operation)
}

fn io(operation: &'static str, error: std::io::Error) -> StoreError {
    StoreError::io(operation, error)
}
