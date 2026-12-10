//! Bodies and their expiring holding references share the exclusive store lock.

use crate::{ErrorKind, StoreError, platform};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub const BOX_FILE_HEADER_BYTES: usize = 184;
pub(crate) const BOXES_DIR: &str = "boxes";
const TEMP: &str = "box.next";
const VERSION: u8 = 2;
const HEADER: usize = BOX_FILE_HEADER_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BoxRole {
    Own = 1,
    Tenant = 2,
    Indexer = 3,
    Census = 4,
    Fork = 5,
    /// Temporary custody for reader work, not a serving holding.
    Processing = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxHeader {
    pub role: BoxRole,
    pub protocol_id: [u8; 32],
    pub shelf: [u8; 34],
    pub placement: [u8; 34],
    /// Absolute, caller-owned expiry in whole seconds. A bucket contains only
    /// files with its exact expiry, so bucket cleanup changes no TTL deadline.
    pub expires: u64,
    pub conversation: Option<[u8; 32]>,
    /// The ring owning an indexer's shelf reference; zero for other roles.
    pub ring: [u8; 9],
}

impl BoxHeader {
    fn encode(self, body: [u8; 32]) -> [u8; HEADER] {
        let mut bytes = [0; HEADER];
        bytes[0] = VERSION;
        bytes[1] = self.role as u8;
        bytes[2] = u8::from(self.conversation.is_some());
        bytes[3..35].copy_from_slice(&self.protocol_id);
        bytes[35..69].copy_from_slice(&self.shelf);
        bytes[69..103].copy_from_slice(&self.placement);
        bytes[103..111].copy_from_slice(&self.expires.to_be_bytes());
        if let Some(id) = self.conversation {
            bytes[111..143].copy_from_slice(&id);
        }
        bytes[143..152].copy_from_slice(&self.ring);
        bytes[152..].copy_from_slice(&body);
        bytes
    }

    fn decode(bytes: &[u8; HEADER]) -> Option<Self> {
        let role = match bytes[1] {
            1 => BoxRole::Own,
            2 => BoxRole::Tenant,
            3 => BoxRole::Indexer,
            4 => BoxRole::Census,
            5 => BoxRole::Fork,
            6 => BoxRole::Processing,
            _ => return None,
        };
        let conversation = match bytes[2] {
            0 if bytes[111..143] == [0; 32] => None,
            1 => Some(bytes[111..143].try_into().ok()?),
            _ => return None,
        };
        (bytes[0] == VERSION).then_some(Self {
            role,
            protocol_id: bytes[3..35].try_into().ok()?,
            shelf: bytes[35..69].try_into().ok()?,
            placement: bytes[69..103].try_into().ok()?,
            expires: u64::from_be_bytes(bytes[103..111].try_into().ok()?),
            conversation,
            ring: bytes[143..152].try_into().ok()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoxKey {
    pub expires: u64,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxFile {
    pub key: BoxKey,
    pub header: BoxHeader,
    pub file_bytes: u64,
    pub body: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxWarning {
    CorruptRemoved(BoxKey),
}

pub(crate) struct BoxFiles {
    refs: PathBuf,
    bodies: PathBuf,
    body_bytes: u64,
    index: BTreeMap<BoxKey, BoxFile>,
    bodies_live: BTreeMap<[u8; 32], BodyUse>,
}

struct BodyUse {
    len: u64,
    refs: usize,
    journal: bool,
}

impl BoxFiles {
    pub(crate) fn open(
        store: &Path,
        journal_hashes: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<(Self, Vec<BoxWarning>), StoreError> {
        let root = store.join(BOXES_DIR);
        ensure_directory(&root, store)?;
        let refs = root.join("refs");
        let bodies = root.join("bodies");
        ensure_directory(&refs, &root)?;
        ensure_directory(&bodies, &root)?;
        let mut this = Self {
            refs,
            bodies,
            body_bytes: 0,
            index: BTreeMap::new(),
            bodies_live: BTreeMap::new(),
        };
        // The installed image is authoritative. Validate its live bodies before
        // archive recovery can discard stale references or sweep any body.
        for hash in journal_hashes {
            if !this.bodies_live.contains_key(&hash) {
                let len = this
                    .read_body(hash)
                    .map_err(|error| {
                        if error.kind() == ErrorKind::Corrupt {
                            corrupt("live journal body missing or corrupt")
                        } else {
                            error
                        }
                    })?
                    .len() as u64;
                this.track_body(hash, len)?;
                this.pin_journal(hash);
            }
        }
        let warnings = this.scan()?;
        this.sweep_unused_bodies()?;
        Ok((this, warnings))
    }

    fn scan(&mut self) -> Result<Vec<BoxWarning>, StoreError> {
        let mut warnings = Vec::new();
        for entry in read_directory(&self.refs)? {
            let entry = entry.map_err(|err| io_error("read box bucket", err))?;
            let path = entry.path();
            let name = entry.file_name();
            let expires = name
                .to_str()
                .and_then(|s| s.parse::<u64>().ok().filter(|n| n.to_string() == s))
                .ok_or_else(|| corrupt("box bucket name"))?;
            let directory = open_directory(&path)?;
            let mut has_holdings = false;
            for item in read_directory(&path)? {
                let item = item.map_err(|err| io_error("read box entry", err))?;
                let name = item.file_name();
                let name = name.to_str().ok_or_else(|| corrupt("box filename"))?;
                let file = item.path();
                if name == TEMP {
                    remove_file(&file)?;
                    platform::sync_directory(&directory)
                        .map_err(|err| io_error("sync abandoned box removal", err))?;
                    continue;
                }
                let key = BoxKey {
                    expires,
                    digest: parse_digest(name).ok_or_else(|| corrupt("box filename"))?,
                };
                match self.read_reference(&file, key) {
                    Ok(meta) => {
                        self.add_reference(meta)?;
                        has_holdings = true;
                    }
                    Err(err) if err.kind() == ErrorKind::Corrupt => {
                        remove_file(&file)?;
                        platform::sync_directory(&directory)
                            .map_err(|err| io_error("sync corrupt box removal", err))?;
                        warnings.push(BoxWarning::CorruptRemoved(key));
                    }
                    Err(err) => return Err(err),
                }
            }
            if !has_holdings {
                drop(directory);
                remove_bucket(&self.refs, &path)?;
            }
        }
        Ok(warnings)
    }

    fn bucket(&self, expires: u64) -> PathBuf {
        self.refs.join(expires.to_string())
    }

    fn body_location(&self, hash: [u8; 32]) -> (PathBuf, String) {
        let file = hex_digest(hash);
        (self.bodies.join(&file[..2]), file)
    }

    fn read_body(&self, hash: [u8; 32]) -> Result<Vec<u8>, StoreError> {
        let (directory, name) = self.body_location(hash);
        platform::open_directory(&directory).map_err(missing_box)?;
        let contents = read_data(&directory.join(name), None)?;
        if hash != box_body_hash(&contents) {
            return Err(corrupt("body hash"));
        }
        Ok(contents)
    }

    fn add_reference(&mut self, meta: BoxFile) -> Result<(), StoreError> {
        if !self.bodies_live.contains_key(&meta.body) {
            self.track_body(meta.body, meta.file_bytes - HEADER as u64)?;
        }
        let body = self.bodies_live.get_mut(&meta.body).expect("tracked body");
        body.refs = body
            .refs
            .checked_add(1)
            .ok_or_else(|| corrupt("reference count"))?;
        self.index.insert(meta.key, meta);
        Ok(())
    }

    fn sweep_unused_bodies(&self) -> Result<(), StoreError> {
        for entry in read_directory(&self.bodies)? {
            let shard = entry.map_err(|err| io_error("read body shard", err))?;
            let name = shard.file_name();
            let prefix = name
                .to_str()
                .filter(|name| {
                    name.len() == 2
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                })
                .ok_or_else(|| corrupt("body shard name"))?;
            let path = shard.path();
            let directory = open_directory(&path)?;
            let mut changed = false;
            for entry in read_directory(&path)? {
                let file = entry.map_err(|err| io_error("read bodies", err))?;
                let name = file.file_name();
                let name = name.to_str().ok_or_else(|| corrupt("body filename"))?;
                if name != TEMP {
                    let hash = parse_digest(name)
                        .filter(|_| name.starts_with(prefix))
                        .ok_or_else(|| corrupt("body filename"))?;
                    if self.bodies_live.contains_key(&hash) {
                        continue;
                    }
                }
                remove_file(&file.path())?;
                changed = true;
            }
            if changed {
                platform::sync_directory(&directory)
                    .map_err(|err| io_error("sync body sweep", err))?;
            }
        }
        Ok(())
    }

    pub(crate) fn files(&self) -> impl Iterator<Item = BoxFile> + '_ {
        self.index.values().copied()
    }

    pub(crate) fn counts(&self) -> (u64, u64, u64) {
        (
            self.body_bytes,
            self.bodies_live.len() as u64,
            self.index.len() as u64,
        )
    }

    fn track_body(&mut self, hash: [u8; 32], len: u64) -> Result<(), StoreError> {
        self.body_bytes = self
            .body_bytes
            .checked_add(len)
            .ok_or_else(|| corrupt("body byte count"))?;
        self.bodies_live.insert(
            hash,
            BodyUse {
                len,
                refs: 0,
                journal: false,
            },
        );
        Ok(())
    }

    pub(crate) fn pin_journal(&mut self, hash: [u8; 32]) {
        self.bodies_live
            .get_mut(&hash)
            .expect("published journal body")
            .journal = true;
    }

    pub(crate) fn unpin_journal(&mut self, hash: [u8; 32]) -> Result<(), StoreError> {
        self.bodies_live
            .get_mut(&hash)
            .expect("pinned journal body")
            .journal = false;
        self.collect_body(hash)
    }

    pub(crate) fn put_body(
        &mut self,
        body: [u8; 32],
        bytes: &[u8],
        during: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if self.bodies_live.contains_key(&body) {
            self.read_body(body)?;
        } else {
            let (path, file) = self.body_location(body);
            publish_file(&self.bodies, &path, &file, bytes, during)?;
            self.track_body(body, bytes.len() as u64)?;
        }
        Ok(())
    }

    pub(crate) fn put_reference(
        &mut self,
        header: BoxHeader,
        body: [u8; 32],
    ) -> Result<BoxFile, StoreError> {
        let len = self
            .bodies_live
            .get(&body)
            .ok_or_else(|| corrupt("required body not held"))?
            .len;
        let encoded = header.encode(body);
        let key = BoxKey {
            expires: header.expires,
            digest: box_body_hash(&encoded),
        };
        if let Some(meta) = self.index.get(&key) {
            return Ok(*meta);
        }
        let bucket = self.bucket(header.expires);
        publish_file(
            &self.refs,
            &bucket,
            &hex_digest(key.digest),
            &encoded,
            || Ok(()),
        )?;
        let meta = BoxFile {
            key,
            header,
            file_bytes: HEADER as u64 + len,
            body,
        };
        self.add_reference(meta)?;
        Ok(meta)
    }

    pub(crate) fn get(&self, key: BoxKey) -> Result<Vec<u8>, StoreError> {
        let meta = self
            .index
            .get(&key)
            .ok_or_else(|| corrupt("required holding missing"))?;
        self.read_body(meta.body)
    }

    pub(crate) fn get_body(&self, hash: [u8; 32]) -> Result<Vec<u8>, StoreError> {
        if !self.bodies_live.contains_key(&hash) {
            return Err(corrupt("required body not held"));
        }
        self.read_body(hash)
    }

    fn read_reference(&self, path: &Path, key: BoxKey) -> Result<BoxFile, StoreError> {
        let bytes: [u8; HEADER] = read_data(path, Some(HEADER))?
            .try_into()
            .map_err(|_| corrupt("reference length"))?;
        if box_body_hash(&bytes) != key.digest {
            return Err(corrupt("reference hash"));
        }
        let header = BoxHeader::decode(&bytes)
            .filter(|h| h.expires == key.expires)
            .ok_or_else(|| corrupt("box header"))?;
        let body = bytes[152..].try_into().expect("body hash width");
        let len = match self.bodies_live.get(&body) {
            Some(tracked) => tracked.len,
            None => self.read_body(body)?.len() as u64,
        };
        Ok(BoxFile {
            key,
            header,
            body,
            file_bytes: HEADER as u64 + len,
        })
    }

    pub(crate) fn expire(&mut self, now: u64) -> Result<(), StoreError> {
        while let Some((key, _)) = self.index.first_key_value() {
            let expires = key.expires;
            if expires > now {
                break;
            }
            remove_bucket(&self.refs, &self.bucket(expires))?;
            while self
                .index
                .first_key_value()
                .is_some_and(|(key, _)| key.expires == expires)
            {
                let meta = self.index.pop_first().expect("first entry").1;
                self.bodies_live
                    .get_mut(&meta.body)
                    .expect("reference owns body")
                    .refs -= 1;
                self.collect_body(meta.body)?;
            }
        }
        Ok(())
    }

    /// Fork roots are selected by the authoritative reader checkpoint, not
    /// by the receipt clock. An interrupted image publish may leave a ref.
    pub(crate) fn prune_checkpoint_refs(
        &mut self,
        forks: &BTreeSet<[u8; 32]>,
        census: &BTreeSet<([u8; 32], u64)>,
    ) -> Result<(), StoreError> {
        self.prune_references(|file| match file.header.role {
            BoxRole::Fork => !forks.contains(&file.body),
            BoxRole::Census => !census.contains(&(file.body, file.key.expires)),
            _ => false,
        })
    }

    pub(crate) fn prune_processing_refs(
        &mut self,
        retained: &BTreeSet<([u8; 32], u64)>,
    ) -> Result<(), StoreError> {
        self.prune_references(|file| {
            file.header.role == BoxRole::Processing
                && !retained.contains(&(file.body, file.key.expires))
        })
    }

    fn prune_references(
        &mut self,
        mut is_stale: impl FnMut(&BoxFile) -> bool,
    ) -> Result<(), StoreError> {
        let stale: Vec<_> = self
            .index
            .values()
            .copied()
            .filter(|file| is_stale(file))
            .collect();
        for file in stale {
            let bucket = self.bucket(file.key.expires);
            let directory = open_directory(&bucket)?;
            remove_file(&bucket.join(hex_digest(file.key.digest)))?;
            platform::sync_directory(&directory)
                .map_err(|err| io_error("sync checkpoint reference removal", err))?;
            self.index.remove(&file.key);
            self.bodies_live
                .get_mut(&file.body)
                .expect("reference owns body")
                .refs -= 1;
            self.collect_body(file.body)?;
        }
        Ok(())
    }

    fn collect_body(&mut self, hash: [u8; 32]) -> Result<(), StoreError> {
        let body = self.bodies_live.get(&hash).expect("tracked body");
        if !body.journal && body.refs == 0 {
            let (dir, name) = self.body_location(hash);
            let lock = open_directory(&dir)?;
            match remove_file(&dir.join(name)) {
                Ok(()) => platform::sync_directory(&lock)
                    .map_err(|err| io_error("sync body removal", err))?,
                Err(error)
                    if error
                        .source
                        .as_ref()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
                Err(error) => return Err(error),
            }
            self.body_bytes -= body.len;
            self.bodies_live.remove(&hash);
        }
        Ok(())
    }
}

fn publish_file(
    parent: &Path,
    path: &Path,
    name: &str,
    bytes: &[u8],
    during: impl FnOnce() -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let directory = ensure_directory(path, parent)?;
    let stage = path.join(TEMP);
    let final_path = path.join(name);
    let mut file =
        platform::open_file(&stage, true).map_err(|err| io_error("stage box data", err))?;
    let (first, second) = bytes.split_at(bytes.len() / 2);
    file.write_all(first)
        .map_err(|err| io_error("write first half of box data", err))?;
    during()?;
    file.write_all(second)
        .map_err(|err| io_error("write box data", err))?;
    platform::sync_file(&file).map_err(|err| io_error("sync box data", err))?;
    drop(file);
    platform::replace(&stage, &final_path).map_err(|err| io_error("install box data", err))?;
    platform::sync_publication(&directory, &final_path)
        .map_err(|err| io_error("publish box data", err))
}

fn read_data(path: &Path, exact_len: Option<usize>) -> Result<Vec<u8>, StoreError> {
    let mut file = platform::open_file(path, false).map_err(missing_box)?;
    let len = usize::try_from(
        file.metadata()
            .map_err(|err| io_error("stat box data", err))?
            .len(),
    )
    .ok()
    .filter(|n| exact_len.is_none_or(|expected| expected == *n))
    .ok_or_else(|| corrupt("box data length"))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| StoreError::new(ErrorKind::Io, "allocate box data"))?;
    bytes.resize(len, 0);
    file.read_exact(&mut bytes).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            corrupt("short box data")
        } else {
            io_error("read box data", err)
        }
    })?;
    if file
        .read(&mut [0])
        .map_err(|err| io_error("read box data end", err))?
        != 0
    {
        return Err(corrupt("trailing box data"));
    }
    Ok(bytes)
}

fn missing_box(error: io::Error) -> StoreError {
    if error.kind() == io::ErrorKind::NotFound {
        corrupt("required box missing")
    } else {
        io_error("open box data", error)
    }
}

/// Local content address, not a protocol identifier.
pub fn box_body_hash(bytes: &[u8]) -> [u8; 32] {
    blake2b_simd::Params::new()
        .hash_length(32)
        .to_state()
        .update(bytes)
        .finalize()
        .as_bytes()
        .try_into()
        .expect("32-byte digest")
}

fn hex_digest(digest: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut name = String::with_capacity(64);
    for byte in digest {
        write!(name, "{byte:02x}").expect("string write");
    }
    name
}

fn parse_digest(name: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    if name.len() != 64 {
        return None;
    }
    for (slot, digits) in bytes.iter_mut().zip(name.as_bytes().chunks_exact(2)) {
        let nibble = |v| match v {
            b'0'..=b'9' => Some(v - b'0'),
            b'a'..=b'f' => Some(v - b'a' + 10),
            _ => None,
        };
        *slot = nibble(digits[0])? * 16 + nibble(digits[1])?;
    }
    Some(bytes)
}

fn ensure_directory(path: &Path, parent: &Path) -> Result<File, StoreError> {
    match platform::create_directory(path) {
        Ok(()) => platform::sync_directory(&open_directory(parent)?)
            .map_err(|err| io_error("publish new box directory", err))?,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
        Err(err) => return Err(io_error("create box directory", err)),
    }
    open_directory(path)
}

fn open_directory(path: &Path) -> Result<File, StoreError> {
    platform::open_directory(path).map_err(|err| io_error("open box directory", err))
}

fn read_directory(path: &Path) -> Result<fs::ReadDir, StoreError> {
    fs::read_dir(path).map_err(|err| io_error("list box directory", err))
}

fn remove_file(path: &Path) -> Result<(), StoreError> {
    // Do not delete links or paths the store could not have created.
    drop(
        platform::open_file(path, false)
            .map_err(|err| io_error("inspect box before removal", err))?,
    );
    fs::remove_file(path).map_err(|err| io_error("unlink box", err))
}

fn remove_bucket(root: &Path, path: &Path) -> Result<(), StoreError> {
    let directory = open_directory(path)?;
    for item in read_directory(path)? {
        let item = item.map_err(|err| io_error("read expired box entry", err))?;
        if item
            .file_name()
            .to_str()
            .is_none_or(|name| name != TEMP && parse_digest(name).is_none())
        {
            return Err(corrupt("expired box filename"));
        }
        remove_file(&item.path())?;
    }
    platform::sync_directory(&directory).map_err(|err| io_error("sync expired bucket", err))?;
    drop(directory);
    fs::remove_dir(path).map_err(|err| io_error("remove expired bucket", err))?;
    platform::sync_directory(&open_directory(root)?)
        .map_err(|err| io_error("sync expired bucket removal", err))
}

fn corrupt(operation: &'static str) -> StoreError {
    StoreError::new(ErrorKind::Corrupt, operation)
}

fn io_error(operation: &'static str, error: io::Error) -> StoreError {
    StoreError::io(operation, error)
}
