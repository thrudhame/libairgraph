//! Opaque, immutable archive reference facts. Only the installed image owns a
//! chain; a file's presence or a higher transaction is never authority.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use minicbor::{Decoder, Encoder};

use crate::{
    Boundary, ErrorKind, FaultInjector, Operation, StoreError, box_body_hash,
    box_files::{
        BOXES_DIR, TEMP, hex_digest, inspect_optional_directory, parse_digest, publish_file, reach,
        read_addressed, unlink_synced,
    },
    platform,
    receipt_files::Patch,
};

const MAGIC: &[u8; 8] = b"AGFACT1\0";

/// Exact content address of an installed archive fact chain, not a body address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FactRoot(pub(crate) [u8; 32]);

impl FactRoot {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Byte identity and value are caller-owned. `None` explicitly deletes a key.
#[derive(Clone, Copy)]
pub struct FactChange<'a> {
    pub key: &'a [u8],
    pub value: Option<&'a [u8]>,
}

#[derive(Clone, Copy, Default)]
pub enum FactUpdate<'a> {
    /// Preserve the installed root and publish no group.
    #[default]
    Unchanged,
    /// Publish only changed rows. An empty slice publishes nothing.
    Delta(&'a [FactChange<'a>]),
    /// Apply changes, publish a complete base, then prune after image sync.
    Compact(&'a [FactChange<'a>]),
}

type Rows<'a> = BTreeMap<&'a [u8], Option<&'a [u8]>>;

pub(crate) struct PreparedFacts<'a> {
    pub root: FactRoot,
    frame: Vec<u8>,
    pub compact: bool,
    changes: Rows<'a>,
    projection_row_bytes: usize,
}

pub(crate) struct FactFiles {
    archive: PathBuf,
    directory: PathBuf,
    ready: bool,
    physical: BTreeMap<FactRoot, u64>,
    reachable: BTreeMap<FactRoot, u64>,
    obsolete: BTreeMap<FactRoot, u64>,
    reachable_bytes: u64,
    projection: BTreeMap<Vec<u8>, Vec<u8>>,
    projection_row_bytes: usize,
    receipt_dirty: BTreeSet<Vec<u8>>,
    pub bytes: u64,
}

impl FactFiles {
    pub(crate) fn staging_bytes(&self, prepared: Option<&PreparedFacts<'_>>) -> u64 {
        prepared
            .filter(|facts| !self.physical.contains_key(&facts.root))
            .map_or(0, |facts| facts.frame.len() as u64)
    }

    pub(crate) fn reachable_bytes(&self) -> u64 {
        self.reachable_bytes
    }

    /// Validate required data and inventory pending files before any repair.
    pub(crate) fn open(store: &Path, root: Option<FactRoot>) -> Result<Self, StoreError> {
        let archive = store.join(BOXES_DIR);
        let directory = archive.join("facts");
        let mut files = Self {
            archive,
            directory,
            ready: false,
            physical: BTreeMap::new(),
            reachable: BTreeMap::new(),
            obsolete: BTreeMap::new(),
            reachable_bytes: 0,
            projection: BTreeMap::new(),
            projection_row_bytes: 0,
            receipt_dirty: BTreeSet::new(),
            bytes: 0,
        };
        if !inspect_optional_directory(&files.archive)?
            || !inspect_optional_directory(&files.directory)?
        {
            return if root.is_some() {
                Err(corrupt("required fact directory missing"))
            } else {
                Ok(files)
            };
        }
        files.restore(root)?;
        files.inventory()?;
        Ok(files)
    }

    fn path(&self, root: FactRoot) -> PathBuf {
        self.directory.join(hex_digest(root.0))
    }

    fn restore(&mut self, mut next: Option<FactRoot>) -> Result<(), StoreError> {
        // Newest first: even a deletion must block all older values.
        let mut projection = BTreeMap::new();
        while let Some(root) = next {
            if self.reachable.contains_key(&root) {
                return Err(corrupt("cyclic fact group"));
            }
            let bytes = read_addressed(&self.path(root), root.0, "fact group hash")?;
            self.reachable.insert(root, bytes.len() as u64);
            self.reachable_bytes = self
                .reachable_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| corrupt("reachable fact byte count"))?;
            next = decode(&bytes, |key, value| {
                projection
                    .entry(key.to_vec())
                    .or_insert_with(|| value.map(<[u8]>::to_vec));
            })?;
        }
        self.projection = projection
            .into_iter()
            .filter_map(|(key, value)| Some((key, value?)))
            .collect();
        self.projection_row_bytes = self
            .rows()
            .map(|(key, value)| encoded_row_bytes(key, value))
            .sum();
        Ok(())
    }

    fn inventory(&mut self) -> Result<(), StoreError> {
        for entry in fs::read_dir(&self.directory).map_err(|e| io("list fact groups", e))? {
            let entry = entry.map_err(|e| io("read fact group name", e))?;
            let name = entry.file_name();
            let file = platform::open_file(&entry.path(), false)
                .map_err(|e| io("inspect fact file", e))?;
            if name == TEMP {
                continue;
            }
            let root = name
                .to_str()
                .and_then(parse_digest)
                .map(FactRoot)
                .ok_or_else(|| corrupt("fact group filename"))?;
            let len = file.metadata().map_err(|e| io("stat fact group", e))?.len();
            self.track(root, len)?;
        }
        Ok(())
    }

    fn track(&mut self, root: FactRoot, len: u64) -> Result<(), StoreError> {
        self.bytes = self
            .bytes
            .checked_add(len)
            .ok_or_else(|| corrupt("fact byte count"))?;
        self.physical.insert(root, len);
        if !self.reachable.contains_key(&root) {
            self.obsolete.insert(root, len);
        }
        Ok(())
    }

    pub(crate) fn remove_staging(&self) -> Result<(), StoreError> {
        let staging = self.directory.join(TEMP);
        match platform::open_file(&staging, false) {
            Ok(file) => {
                drop(file);
                unlink_synced(&staging)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io("inspect fact staging", error)),
        }
    }

    pub(crate) fn rows(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.projection
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice()))
    }

    pub(crate) fn row(&self, key: &[u8]) -> Option<&[u8]> {
        self.projection.get(key).map(Vec::as_slice)
    }

    pub(crate) fn apply_receipt(&mut self, patch: &Patch<'_>) -> Result<(), StoreError> {
        let row = self
            .projection
            .get_mut(patch.key)
            .ok_or_else(|| corrupt("receipt row missing"))?;
        if row.get(patch.offset) != Some(&patch.old) || box_body_hash(row) != patch.row {
            return Err(corrupt("receipt previous row"));
        }
        row[patch.offset] = patch.new;
        self.receipt_dirty.insert(patch.key.to_vec());
        Ok(())
    }

    pub(crate) fn prepare<'a>(
        &self,
        previous: Option<FactRoot>,
        update: FactUpdate<'a>,
    ) -> Result<Option<PreparedFacts<'a>>, StoreError> {
        let (compact, changes) = match update {
            FactUpdate::Unchanged => (false, &[][..]),
            FactUpdate::Delta(changes) => (false, changes),
            FactUpdate::Compact(changes) => (true, changes),
        };
        let mut rows = Rows::new();
        for &FactChange { key, value } in changes {
            if key.is_empty() || rows.insert(key, value).is_some() {
                return Err(StoreError::new(
                    ErrorKind::InvalidOperation,
                    "empty or duplicate fact key",
                ));
            }
        }
        rows.retain(|key, value| self.receipt_dirty.contains(*key) || self.row(key) != *value);
        if !compact && rows.is_empty() && self.receipt_dirty.is_empty() {
            return Ok(None);
        }
        let (count, projection_row_bytes) = self.projection_after(&rows);
        let mut compact = compact;
        let mut frame = Vec::new();
        if !compact {
            // A first delta has no parent; with an empty projection only
            // replacements survived the no-op filtering above.
            let mut folded = rows.clone();
            for key in &self.receipt_dirty {
                folded.entry(key).or_insert_with(|| self.row(key));
            }
            frame = encode(previous, &folded);
            let projected_bytes =
                MAGIC.len() + 2 + minicbor::len(count as u64) + projection_row_bytes;
            compact = should_compact_facts(
                self.reachable.len() + 1,
                self.reachable_bytes.saturating_add(frame.len() as u64),
                projected_bytes as u64,
            );
        }
        if compact {
            let mut complete: Rows<'_> = self.rows().map(|(k, v)| (k, Some(v))).collect();
            for (&key, &value) in &rows {
                if value.is_some() {
                    complete.insert(key, value);
                } else {
                    complete.remove(key);
                }
            }
            frame = encode(None, &complete);
            debug_assert_eq!(
                frame.len(),
                MAGIC.len() + 2 + minicbor::len(count as u64) + projection_row_bytes
            );
        }
        Ok(Some(PreparedFacts {
            root: FactRoot(box_body_hash(&frame)),
            frame,
            compact,
            changes: rows,
            projection_row_bytes,
        }))
    }

    fn projection_after(&self, changes: &Rows<'_>) -> (usize, usize) {
        let mut count = self.projection.len();
        let mut bytes = self.projection_row_bytes;
        for (&key, &value) in changes {
            if let Some(previous) = self.row(key) {
                count -= 1;
                bytes -= encoded_row_bytes(key, previous);
            }
            if let Some(value) = value {
                count += 1;
                bytes += encoded_row_bytes(key, value);
            }
        }
        (count, bytes)
    }

    pub(crate) fn publish(
        &mut self,
        prepared: &PreparedFacts<'_>,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        reach(faults, Operation::FactGroup, Boundary::Before)?;
        if !self.ready {
            // On a retry the directory may exist from a crash before its
            // parent sync. Reassert that link before any dependent image.
            match platform::create_directory(&self.directory) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(io("create fact directory", e)),
            }
            let archive =
                platform::open_directory(&self.archive).map_err(|e| io("open fact parent", e))?;
            platform::sync_directory(&archive).map_err(|e| io("sync fact parent", e))?;
            self.ready = true;
        }
        let root = prepared.root;
        let path = self.path(root);
        if self.physical.contains_key(&root) {
            // Reuse never rewrites a hash name, even on an orphan retry.
            verify_exact(&path, prepared)?;
            let file =
                platform::open_file(&path, false).map_err(|e| io("open reused fact group", e))?;
            platform::sync_file(&file).map_err(|e| io("sync reused fact group", e))?;
            let dir = platform::open_directory(&self.directory)
                .map_err(|e| io("open fact directory", e))?;
            platform::sync_publication(&dir, &path)
                .map_err(|e| io("sync reused fact publication", e))?;
        } else {
            publish_file(
                &self.archive,
                &self.directory,
                &hex_digest(root.0),
                &prepared.frame,
                || reach(faults, Operation::FactGroup, Boundary::During),
            )?;
            if prepared.compact {
                verify_exact(&path, prepared)?;
            }
            self.track(root, prepared.frame.len() as u64)?;
        }
        reach(faults, Operation::FactGroup, Boundary::After)
    }

    pub(crate) fn install(&mut self, prepared: PreparedFacts<'_>) {
        self.receipt_dirty.clear();
        self.projection_row_bytes = prepared.projection_row_bytes;
        if prepared.compact {
            self.obsolete.append(&mut self.reachable);
            self.reachable_bytes = 0;
        }
        let len = prepared.frame.len() as u64;
        self.obsolete.remove(&prepared.root);
        if self.reachable.insert(prepared.root, len).is_none() {
            // The reachable subset cannot exceed the checked physical total.
            self.reachable_bytes += len;
        }
        for (key, value) in prepared.changes {
            if let Some(value) = value {
                self.projection.insert(key.to_vec(), value.to_vec());
            } else {
                self.projection.remove(key);
            }
        }
    }

    /// Caller has synced the exact authoritative image before this step.
    pub(crate) fn prune(
        &mut self,
        budget: usize,
        faults: &mut dyn FaultInjector,
    ) -> Result<usize, StoreError> {
        let directory = &self.directory;
        crate::cleanup::prune_groups(
            (&mut self.physical, &mut self.obsolete, &mut self.bytes),
            (budget, Operation::FactPrune),
            |root| directory.join(hex_digest(root.0)),
            faults,
        )
    }

    pub(crate) fn has_cleanup(&self) -> bool {
        !self.obsolete.is_empty()
    }
}

fn should_compact_facts(
    reachable_groups: usize,
    reachable_bytes: u64,
    projected_bytes: u64,
) -> bool {
    reachable_groups >= 64
        || (reachable_groups >= 16 && reachable_bytes > projected_bytes.saturating_mul(2))
}

fn encoded_row_bytes(key: &[u8], value: &[u8]) -> usize {
    1 + minicbor::len(key.len() as u64)
        + key.len()
        + minicbor::len(value.len() as u64)
        + value.len()
}

fn verify_exact(path: &Path, prepared: &PreparedFacts<'_>) -> Result<(), StoreError> {
    if read_addressed(path, prepared.root.0, "fact group hash")? != prepared.frame {
        return Err(corrupt("fact group bytes"));
    }
    Ok(())
}

fn encode(previous: Option<FactRoot>, rows: &Rows<'_>) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    let mut encoder = Encoder::new(&mut bytes);
    encoder.array(2).unwrap();
    if let Some(previous) = previous {
        encoder.bytes(&previous.0).unwrap();
    } else {
        encoder.null().unwrap();
    }
    encoder.array(rows.len() as u64).unwrap();
    for (key, value) in rows {
        encoder.array(2).unwrap().bytes(key).unwrap();
        if let Some(value) = value {
            encoder.bytes(value).unwrap();
        } else {
            encoder.null().unwrap();
        }
    }
    bytes
}

fn decode(
    bytes: &[u8],
    mut row: impl FnMut(&[u8], Option<&[u8]>),
) -> Result<Option<FactRoot>, StoreError> {
    use minicbor::data::Type;
    let bad = |_| corrupt("fact group encoding");
    let Some(body) = bytes.strip_prefix(MAGIC) else {
        return Err(corrupt("fact group magic"));
    };
    let mut decoder = Decoder::new(body);
    if decoder.array().map_err(bad)? != Some(2) {
        return Err(corrupt("fact group tuple"));
    }
    let previous = if decoder.datatype().map_err(bad)? == Type::Null {
        decoder.null().map_err(bad)?;
        None
    } else {
        Some(FactRoot(
            decoder
                .bytes()
                .map_err(bad)?
                .try_into()
                .map_err(|_| corrupt("fact previous link"))?,
        ))
    };
    let count = decoder
        .array()
        .map_err(bad)?
        .ok_or_else(|| corrupt("fact group count"))?;
    if count > ((body.len() - decoder.position()) / 4) as u64 || count == 0 && previous.is_some() {
        return Err(corrupt("fact group count"));
    }
    let mut last: &[u8] = &[];
    for _ in 0..count {
        if decoder.array().map_err(bad)? != Some(2) {
            return Err(corrupt("fact change tuple"));
        }
        let key = decoder.bytes().map_err(bad)?;
        if key <= last {
            return Err(corrupt("empty, unordered or duplicate fact key"));
        }
        last = key;
        let value = if decoder.datatype().map_err(bad)? == Type::Null {
            decoder.null().map_err(bad)?;
            if previous.is_none() {
                return Err(corrupt("deletion in fact base"));
            }
            None
        } else {
            Some(decoder.bytes().map_err(bad)?)
        };
        row(key, value);
    }
    if decoder.position() != body.len() {
        return Err(corrupt("trailing fact group bytes"));
    }
    Ok(previous)
}

fn corrupt(operation: &'static str) -> StoreError {
    StoreError::new(ErrorKind::Corrupt, operation)
}

fn io(operation: &'static str, error: std::io::Error) -> StoreError {
    StoreError::io(operation, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_compaction_observes_both_thresholds() {
        assert!(!should_compact_facts(63, 200, 100));
        assert!(should_compact_facts(64, 200, 100));
        assert!(!should_compact_facts(15, 201, 100));
        assert!(!should_compact_facts(16, 200, 100));
        assert!(should_compact_facts(16, 201, 100));
    }

    #[test]
    fn c15_group_codec_distinguishes_empty_values_from_deletions() {
        let previous = FactRoot([7; 32]);
        let rows = Rows::from([(b"a".as_slice(), None), (b"b".as_slice(), Some(&[][..]))]);
        let mut decoded = Vec::new();
        assert_eq!(
            decode(&encode(Some(previous), &rows), |k, v| {
                decoded.push((k.to_vec(), v.map(<[u8]>::to_vec)));
            })
            .unwrap(),
            Some(previous),
        );
        assert_eq!(
            decoded,
            [(b"a".to_vec(), None), (b"b".to_vec(), Some(vec![]))]
        );
        assert_eq!(
            decode(&encode(None, &Rows::new()), |_, _| {}).unwrap(),
            None
        );
    }

    #[test]
    fn c15_valid_address_does_not_make_malformed_group_authoritative() {
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join(BOXES_DIR);
        platform::create_directory(&archive).unwrap();
        let facts = archive.join("facts");
        platform::create_directory(&facts).unwrap();
        for (body, operation) in [
            (
                &[
                    0x82, 0xf6, 0x82, 0x82, 0x41, b'a', 0x40, 0x82, 0x41, b'a', 0x40,
                ][..],
                "empty, unordered or duplicate fact key",
            ),
            (
                &[
                    0x82, 0xf6, 0x82, 0x82, 0x41, b'b', 0x40, 0x82, 0x41, b'a', 0x40,
                ][..],
                "empty, unordered or duplicate fact key",
            ),
            (&[0x82, 0x41, 0, 0x80][..], "fact previous link"),
            (
                &[0x82, 0xf6, 0x81, 0x82, 0x41, b'a', 0xf6][..],
                "deletion in fact base",
            ),
            (&[0x82, 0xf6, 0x80, 0][..], "trailing fact group bytes"),
        ] {
            let frame = [MAGIC.as_slice(), body].concat();
            let address = box_body_hash(&frame);
            publish_file(&archive, &facts, &hex_digest(address), &frame, || Ok(())).unwrap();
            let error = FactFiles::open(temp.path(), Some(FactRoot(address)))
                .err()
                .unwrap();
            assert_eq!(
                (error.kind(), error.operation()),
                (ErrorKind::Corrupt, operation)
            );
        }
        // The exact same malformed files are only physical bytes, not input to
        // restoration, when no installed root reaches any of them.
        let rootless = FactFiles::open(temp.path(), None).unwrap();
        assert_eq!(rootless.rows().count(), 0);
        assert_eq!(rootless.physical.len(), 5);
        assert!(rootless.bytes > 0);
    }
}
