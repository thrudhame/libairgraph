//! Bodies and their expiring holding references share the exclusive store lock.

use crate::{
    Boundary, CutPoint, ErrorKind, FaultInjector, Operation, StoreError, Transaction,
    ordinal_proof::OrdinalProof, platform,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

mod body_timeline;
mod eviction;
mod expiry;
pub use expiry::ExpiryDecision;
pub(crate) mod group;

const SEMANTIC_BYTES: usize = 184;
const ADMISSION_BYTES: usize = SEMANTIC_BYTES + 8;
// Independent exact-expiry witness for a damaged live header. The directory
// carries only the hour, so the ordinal tag must authenticate this second.
const LIVE_ORDER_BYTES: usize = ADMISSION_BYTES + 8;
const ORDER_TAG_BYTES: usize = 16;
pub const BOX_FILE_HEADER_BYTES: usize = LIVE_ORDER_BYTES + ORDER_TAG_BYTES;
const REMOVAL_TAG: u8 = 0x80;
const REMOVAL_BYTES: usize = ADMISSION_BYTES + 8 + 32;
const WATERMARK_BYTES: usize = 2 + 8 + 8 + 32;
const REF_BUCKET_SECS: u64 = 3600;
pub(crate) const BOXES_DIR: &str = "boxes";
pub(crate) const TEMP: &str = "box.next";
const VERSION: u8 = 3;
const GROUP_VERSION: u8 = 4;
// Only image-owned Own references may carry an exact-commit proof. The
// full record checksum binds its suffix to the body and image owner. Legacy
// records and non-live (tombstone) records never lend a proof.
const OWN_GROUP_VERSION: u8 = 6;
const OWN_GROUP_BYTES: usize = GROUP_BYTES + crate::OwnCommit::WIDTH;
const GROUP_BYTES: usize = ADMISSION_BYTES + 8 + 32;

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
    /// Exact first-contact reply kept by its author outside the serving shelf.
    Acceptance = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxHeader {
    pub own_commit: Option<crate::OwnCommit>,
    pub role: BoxRole,
    pub protocol_id: [u8; 32],
    pub shelf: [u8; 34],
    pub placement: [u8; 34],
    /// Absolute, caller-owned expiry in whole seconds. Directory bucketing
    /// changes no TTL deadline or expiry ordering.
    pub expires: u64,
    pub conversation: Option<[u8; 32]>,
    /// The ring owning an indexer's shelf reference; zero for other roles.
    pub ring: [u8; 9],
}

impl BoxHeader {
    fn encode(self, body: [u8; 32]) -> [u8; SEMANTIC_BYTES] {
        let mut bytes = [0; SEMANTIC_BYTES];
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

    fn decode(bytes: &[u8]) -> Option<Self> {
        let role = match bytes[1] {
            1 => BoxRole::Own,
            2 => BoxRole::Tenant,
            3 => BoxRole::Indexer,
            4 => BoxRole::Census,
            5 => BoxRole::Fork,
            6 => BoxRole::Processing,
            7 => BoxRole::Acceptance,
            _ => return None,
        };
        let conversation = match bytes[2] {
            0 if bytes[111..143] == [0; 32] => None,
            1 => Some(bytes[111..143].try_into().ok()?),
            _ => return None,
        };
        (bytes[0] == VERSION).then_some(Self {
            own_commit: None,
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
    pub admission: BoxSequence,
}

/// Store-local, totally ordered admission and removal ordinals. Zero is the
/// cut before the first admission, never an installed record's ordinal.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoxSequence(pub u64);

/// Reference facts, not proof of current body custody or permission to serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxReference {
    pub key: BoxKey,
    pub header: BoxHeader,
    pub body: [u8; 32],
    pub admission: BoxSequence,
    pub removal: Option<BoxSequence>,
}

/// Changes to the authoritative reference projection since a captured ordinal.
#[doc(hidden)]
pub struct BoxReferenceDelta {
    pub from: BoxSequence,
    pub to: BoxSequence,
    pub added: Vec<BoxFile>,
    pub removed: Vec<BoxReference>,
    pub pruned: Vec<BoxReference>,
}

impl BoxReferenceDelta {
    fn empty(sequence: BoxSequence) -> Self {
        Self {
            from: sequence,
            to: sequence,
            added: Vec::new(),
            removed: Vec::new(),
            pruned: Vec::new(),
        }
    }
}

impl From<BoxFile> for BoxReference {
    fn from(file: BoxFile) -> Self {
        Self {
            key: file.key,
            header: file.header,
            body: file.body,
            admission: file.admission,
            removal: None,
        }
    }
}

enum Record {
    Reference(Box<BoxReference>),
    Grouped(Box<BoxReference>, Transaction),
    Watermark(BoxSequence),
    // The admission ordinal survived independently of damaged live metadata.
    BrokenLive(BoxSequence),
}

impl Record {
    fn live_prefix(
        header: BoxHeader,
        body: [u8; 32],
        admission: BoxSequence,
    ) -> [u8; ADMISSION_BYTES] {
        let mut bytes = [0; ADMISSION_BYTES];
        bytes[..SEMANTIC_BYTES].copy_from_slice(&header.encode(body));
        bytes[SEMANTIC_BYTES..].copy_from_slice(&admission.0.to_be_bytes());
        bytes
    }

    fn live_bytes(prefix: &[u8; ADMISSION_BYTES], key: BoxKey) -> [u8; BOX_FILE_HEADER_BYTES] {
        let mut bytes = [0; BOX_FILE_HEADER_BYTES];
        bytes[..ADMISSION_BYTES].copy_from_slice(prefix);
        bytes[ADMISSION_BYTES..LIVE_ORDER_BYTES].copy_from_slice(&key.expires.to_be_bytes());
        let tag = record_checksum(key, &bytes[SEMANTIC_BYTES..LIVE_ORDER_BYTES]);
        bytes[LIVE_ORDER_BYTES..].copy_from_slice(&tag[..ORDER_TAG_BYTES]);
        bytes
    }

    fn group_width(header: BoxHeader) -> usize {
        if header.own_commit.is_some() {
            OWN_GROUP_BYTES
        } else {
            GROUP_BYTES
        }
    }

    fn group_bytes(file: BoxFile, owner: Transaction) -> Vec<u8> {
        let mut bytes = vec![0; Self::group_width(file.header)];
        bytes[..ADMISSION_BYTES].copy_from_slice(&Self::live_prefix(
            file.header,
            file.body,
            file.admission,
        ));
        bytes[0] = GROUP_VERSION;
        let proof_start = ADMISSION_BYTES + 8;
        let checksum_start = bytes.len() - 32;
        let (data, checksum) = bytes.split_at_mut(checksum_start);
        data[ADMISSION_BYTES..proof_start].copy_from_slice(&owner.0.to_be_bytes());
        if let Some(proof) = file.header.own_commit {
            data[0] = OWN_GROUP_VERSION;
            data[proof_start..].copy_from_slice(&proof.encode());
        }
        checksum.copy_from_slice(&record_checksum(file.key, data));
        bytes
    }

    fn decode_group(bytes: &[u8], key: BoxKey) -> Result<Self, StoreError> {
        let has_proof = bytes[0] == OWN_GROUP_VERSION;
        if bytes.len()
            != if has_proof {
                OWN_GROUP_BYTES
            } else {
                GROUP_BYTES
            }
        {
            return Err(corrupt("grouped reference frame"));
        }
        let proof_start = ADMISSION_BYTES + 8;
        let (data, checksum) = bytes.split_at(bytes.len() - 32);
        if checksum != record_checksum(key, data) {
            // Without the binding, even a plausible future owner is untrusted.
            return Err(corrupt("grouped reference integrity"));
        }
        let owner = u64::from_be_bytes(
            data[ADMISSION_BYTES..proof_start]
                .try_into()
                .expect("owner width"),
        );
        if owner == 0 {
            return Err(corrupt("zero grouped reference owner"));
        }
        let mut prefix = [0; ADMISSION_BYTES];
        prefix.copy_from_slice(&data[..ADMISSION_BYTES]);
        prefix[0] = VERSION;
        let mut reference = Self::decode_prefix(&prefix, key)?;
        if has_proof {
            let proof = crate::OwnCommit::decode(&data[proof_start..])
                .filter(|proof| {
                    reference.header.role == BoxRole::Own
                        && reference.header.conversation == Some(proof.conversation)
                })
                .ok_or_else(|| corrupt("own commit reference"))?;
            reference.header.own_commit = Some(proof);
        }
        Ok(Self::Grouped(Box::new(reference), Transaction(owner)))
    }

    fn removal_bytes(file: BoxFile, removal: BoxSequence) -> [u8; REMOVAL_BYTES] {
        let mut bytes = [0; REMOVAL_BYTES];
        bytes[..ADMISSION_BYTES].copy_from_slice(&Self::live_prefix(
            file.header,
            file.body,
            file.admission,
        ));
        bytes[1] |= REMOVAL_TAG;
        bytes[ADMISSION_BYTES..ADMISSION_BYTES + 8].copy_from_slice(&removal.0.to_be_bytes());
        let digest = record_checksum(file.key, &bytes[..ADMISSION_BYTES + 8]);
        bytes[ADMISSION_BYTES + 8..].copy_from_slice(&digest);
        bytes
    }

    fn watermark_bytes(key: BoxKey, sequence: BoxSequence) -> [u8; WATERMARK_BYTES] {
        let mut bytes = [0; WATERMARK_BYTES];
        bytes[0] = VERSION;
        bytes[2..10].copy_from_slice(&sequence.0.to_be_bytes());
        bytes[10..18].copy_from_slice(&key.expires.to_be_bytes());
        let digest = record_checksum(key, &bytes[..18]);
        bytes[18..].copy_from_slice(&digest);
        bytes
    }

    fn check_version(bytes: &[u8]) -> Result<(), StoreError> {
        if let Some(&version) = bytes.first()
            && !matches!(version, VERSION | GROUP_VERSION | OWN_GROUP_VERSION)
        {
            return Err(StoreError::new(
                ErrorKind::UnsupportedVersion,
                "box reference version",
            ));
        }
        Ok(())
    }

    fn scan_key(bytes: &[u8], digest: [u8; 32], bucket: u64) -> Result<BoxKey, StoreError> {
        Self::check_version(bytes)?;
        let number = |fields: &[u8]| u64::from_be_bytes(fields.try_into().expect("expiry width"));
        let expires = if bytes.get(1) == Some(&0) && bytes.len() == WATERMARK_BYTES {
            number(&bytes[10..18])
        } else {
            let field = bytes.get(103..111).ok_or_else(|| corrupt("box expiry"))?;
            let expires = number(field);
            if bytes.len() == BOX_FILE_HEADER_BYTES {
                let witness = number(&bytes[ADMISSION_BYTES..LIVE_ORDER_BYTES]);
                if witness != expires && box_body_hash(&bytes[..ADMISSION_BYTES]) != digest {
                    witness
                } else {
                    expires
                }
            } else {
                expires
            }
        };
        if expires / REF_BUCKET_SECS != bucket {
            return Err(corrupt("box reference in wrong expiry bucket"));
        }
        Ok(BoxKey { expires, digest })
    }

    fn decode(bytes: &[u8], key: BoxKey) -> Result<Self, StoreError> {
        Self::check_version(bytes)?;
        if matches!(bytes.first(), Some(&GROUP_VERSION | &OWN_GROUP_VERSION)) {
            return Self::decode_group(bytes, key);
        }
        match bytes.get(1) {
            Some(0) if bytes.len() == WATERMARK_BYTES => {
                if bytes[18..] != record_checksum(key, &bytes[..18]) {
                    return Err(corrupt("reference watermark integrity"));
                }
                Ok(Self::Watermark(decode_sequence(&bytes[2..10])?))
            }
            Some(kind) if kind & REMOVAL_TAG != 0 && bytes.len() == REMOVAL_BYTES => {
                let (data, checksum) = bytes.split_at(ADMISSION_BYTES + 8);
                if checksum != record_checksum(key, data) {
                    return Err(corrupt("reference removal integrity"));
                }
                let mut prefix = [0; ADMISSION_BYTES];
                prefix.copy_from_slice(&data[..ADMISSION_BYTES]);
                prefix[1] &= !REMOVAL_TAG;
                let mut reference = Self::decode_prefix(&prefix, key)?;
                let removal = decode_sequence(&data[ADMISSION_BYTES..])?;
                if removal <= reference.admission {
                    return Err(corrupt("reference removal order"));
                }
                reference.removal = Some(removal);
                Ok(Self::Reference(Box::new(reference)))
            }
            Some(kind) if kind & REMOVAL_TAG == 0 && bytes.len() == BOX_FILE_HEADER_BYTES => {
                let (data, tag) = bytes.split_at(LIVE_ORDER_BYTES);
                let prefix = &data[..ADMISSION_BYTES];
                let expected = record_checksum(key, &data[SEMANTIC_BYTES..]);
                match (
                    Self::decode_prefix(prefix, key),
                    tag == &expected[..ORDER_TAG_BYTES],
                ) {
                    (Ok(reference), true) => Ok(Self::Reference(Box::new(reference))),
                    // Ordinary metadata damage must not cause ordinal reuse. If
                    // neither integrity binding survives, recovery cannot proceed.
                    (Ok(reference), false) => Ok(Self::BrokenLive(reference.admission)),
                    (Err(_), true) => Ok(Self::BrokenLive(decode_sequence(
                        &prefix[SEMANTIC_BYTES..],
                    )?)),
                    (Err(error), false) => Err(error),
                }
            }
            _ => Err(corrupt("reference frame")),
        }
    }

    fn decode_prefix(bytes: &[u8], key: BoxKey) -> Result<BoxReference, StoreError> {
        if box_body_hash(bytes) != key.digest {
            return Err(corrupt("reference path integrity"));
        }
        let header = BoxHeader::decode(bytes)
            .filter(|h| h.expires == key.expires)
            .ok_or_else(|| corrupt("box header"))?;
        Ok(BoxReference {
            key,
            header,
            body: bytes[152..SEMANTIC_BYTES]
                .try_into()
                .expect("body hash width"),
            admission: decode_sequence(&bytes[SEMANTIC_BYTES..])?,
            removal: None,
        })
    }
}

fn increment_sequence(prior: BoxSequence) -> Result<BoxSequence, StoreError> {
    prior.0.checked_add(1).map(BoxSequence).ok_or_else(|| {
        StoreError::new(
            ErrorKind::CounterExhausted,
            "archive reference high-water mark",
        )
    })
}

fn decode_sequence(bytes: &[u8]) -> Result<BoxSequence, StoreError> {
    let n = u64::from_be_bytes(bytes.try_into().expect("sequence width"));
    if n == 0 {
        return Err(corrupt("zero reference ordinal"));
    }
    Ok(BoxSequence(n))
}

fn record_checksum(key: BoxKey, bytes: &[u8]) -> [u8; 32] {
    blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"ag box ref v3")
        .to_state()
        .update(&key.expires.to_be_bytes())
        .update(&key.digest)
        .update(bytes)
        .finalize()
        .as_bytes()
        .try_into()
        .expect("32-byte digest")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxWarning {
    CorruptRemoved(BoxKey),
}

#[cfg(feature = "test-box-reads")]
pub mod test_box_reads {
    use std::cell::RefCell;

    pub type Read = ([u8; 32], bool);

    thread_local! {
        static TRACE: RefCell<Option<Vec<Read>>> = const { RefCell::new(None) };
    }

    pub fn observe<T>(run: impl FnOnce() -> T) -> (T, Vec<Read>) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                TRACE.take();
            }
        }

        assert!(TRACE.replace(Some(Vec::new())).is_none());
        let _reset = Reset;
        let result = run();
        (result, TRACE.take().unwrap())
    }

    pub fn recording() -> bool {
        TRACE.with_borrow(Option::is_some)
    }

    pub fn extend(reads: Vec<([u8; 32], bool)>) {
        TRACE.with_borrow_mut(|trace| trace.as_mut().expect("active box-read trace").extend(reads));
    }

    pub(super) fn record(hash: [u8; 32], checked: bool) {
        TRACE.with_borrow_mut(|trace| {
            if let Some(trace) = trace {
                trace.push((hash, checked));
            }
        });
    }
}

/// Receipt candidate's read-only catalog cut. It cannot see later bodies and
/// keeps exactly these files available until the last reader releases the cut.
#[doc(hidden)]
pub struct CommittedBoxReader {
    directory: PathBuf,
    timeline: Arc<RwLock<body_timeline::BodyTimeline>>,
    cut: u64,
    _lock: Arc<platform::StoreLock>,
}

impl CommittedBoxReader {
    pub fn read(&self, hash: [u8; 32]) -> Result<Vec<u8>, StoreError> {
        if !self
            .timeline
            .read()
            .expect("body timeline")
            .contains(hash, self.cut)
        {
            return Err(corrupt("body not held by committed reader"));
        }
        read_body(&self.directory, hash)
    }
}

impl Drop for CommittedBoxReader {
    fn drop(&mut self) {
        self.timeline
            .write()
            .expect("body timeline")
            .unregister(self.cut);
    }
}

pub(crate) struct BoxFiles {
    root: PathBuf,
    refs: PathBuf,
    bodies: PathBuf,
    body_bytes: u64,
    live_reference_bytes: u64,
    acceptance_overflow_bytes: u64,
    index: BTreeMap<BoxKey, BoxFile>,
    semantic: BTreeMap<[u8; 32], BoxKey>,
    removed: BTreeMap<BoxSequence, BoxReference>,
    watermarks: BTreeMap<BoxSequence, BoxKey>,
    high_water: BoxSequence,
    proof: Option<OrdinalProof>,
    complete: bool,
    reference_delta: Option<BoxReferenceDelta>,
    superseded_count: usize,
    bodies_live: BTreeMap<[u8; 32], BodyUse>,
    external_only_bodies: usize,
    body_cut: u64,
    body_timeline: Arc<RwLock<body_timeline::BodyTimeline>>,
    obsolete_bodies: BTreeMap<[u8; 32], bool>,
    obsolete_tombstones: BTreeSet<BoxKey>,
    expiry: expiry::Expiry,
}

#[derive(Default)]
struct ScanCleanup {
    buckets: Vec<PathBuf>,
    staging: Vec<PathBuf>,
    inactive: Vec<PathBuf>,
    committed_evictions: Vec<BoxReference>,
    broken: Vec<(BoxKey, BoxSequence)>,
    superseded: Vec<BoxKey>,
}

enum ScanRecord {
    Live(BoxReference, usize),
    Removed(BoxReference),
    Watermark(BoxKey, BoxSequence),
    Broken(BoxKey, BoxSequence),
}

pub(crate) type VerifyOpenBody<'a> = dyn FnMut(Vec<u8>, &[BoxFile]) + 'a;

struct OpenBodies<'a, 'b> {
    by_hash: BTreeMap<[u8; 32], Vec<BoxFile>>,
    invalid: BTreeSet<[u8; 32]>,
    verify: Option<&'a mut VerifyOpenBody<'b>>,
}

impl OpenBodies<'_, '_> {
    fn verified(&mut self, hash: [u8; 32], bytes: Vec<u8>) {
        if let Some(mut refs) = self.by_hash.remove(&hash) {
            for file in &mut refs {
                file.file_bytes += bytes.len() as u64;
            }
            self.verify.as_mut().expect("open verifier")(bytes, &refs);
        }
    }
}

struct BodyUse {
    len: u64,
    refs: usize,
    own_refs: usize,
    external_refs: usize,
    acceptance_refs: usize,
    journal: bool,
}

impl BodyUse {
    fn acceptance_only_bytes(&self) -> u64 {
        if !self.journal && self.acceptance_refs != 0 && self.refs == self.acceptance_refs {
            self.len
        } else {
            0
        }
    }

    fn external_only(&self) -> usize {
        usize::from(self.external_refs != 0 && self.own_refs == 0)
    }

    fn ownership_count(&mut self, role: BoxRole) -> Option<&mut usize> {
        match role {
            BoxRole::Own | BoxRole::Census => Some(&mut self.own_refs),
            BoxRole::Tenant | BoxRole::Indexer => Some(&mut self.external_refs),
            BoxRole::Fork | BoxRole::Processing | BoxRole::Acceptance => None,
        }
    }
}

impl BoxFiles {
    #[cfg(test)]
    pub(crate) fn open(
        store: &Path,
        proof: Option<OrdinalProof>,
        journal_hashes: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<(Self, Vec<BoxWarning>), StoreError> {
        Self::open_inner(store, proof, journal_hashes, None, None)
    }

    /// The caller validates and reasserts publication of the physical current
    /// image before recovery can retire a reference owned by that image. Never
    /// pass the transaction after overlaying compact receipts.
    #[cfg(test)]
    pub(crate) fn open_with_image(
        store: &Path,
        proof: Option<OrdinalProof>,
        journal_hashes: impl IntoIterator<Item = [u8; 32]>,
        installed: Transaction,
    ) -> Result<(Self, Vec<BoxWarning>), StoreError> {
        Self::open_inner(store, proof, journal_hashes, Some(installed), None)
    }

    pub(crate) fn open_with_verifier(
        store: &Path,
        proof: Option<OrdinalProof>,
        journal_hashes: impl IntoIterator<Item = [u8; 32]>,
        installed: Transaction,
        verify: Option<&mut VerifyOpenBody<'_>>,
    ) -> Result<(Self, Vec<BoxWarning>), StoreError> {
        Self::open_inner(store, proof, journal_hashes, Some(installed), verify)
    }

    fn open_inner(
        store: &Path,
        proof: Option<OrdinalProof>,
        journal_hashes: impl IntoIterator<Item = [u8; 32]>,
        installed: Option<Transaction>,
        verify: Option<&mut VerifyOpenBody<'_>>,
    ) -> Result<(Self, Vec<BoxWarning>), StoreError> {
        let root = store.join(BOXES_DIR);
        let refs = root.join("refs");
        let bodies = root.join("bodies");
        let mut this = Self {
            root,
            refs,
            bodies,
            body_bytes: 0,
            live_reference_bytes: 0,
            acceptance_overflow_bytes: 0,
            index: BTreeMap::new(),
            semantic: BTreeMap::new(),
            removed: BTreeMap::new(),
            watermarks: BTreeMap::new(),
            high_water: proof
                .as_ref()
                .map_or(BoxSequence::default(), OrdinalProof::high_water),
            proof,
            complete: false,
            reference_delta: None,
            superseded_count: 0,
            bodies_live: BTreeMap::new(),
            external_only_bodies: 0,
            body_cut: 0,
            body_timeline: Arc::default(),
            obsolete_bodies: BTreeMap::new(),
            obsolete_tombstones: BTreeSet::new(),
            expiry: expiry::Expiry::default(),
        };
        inspect_optional_directory(&this.bodies)?;
        // Collect opaque records to learn every reference to a body before
        // lending its bytes. Replay their checks in the old scan order. In
        // particular, a directory/record read error must not mask an earlier
        // body I/O error or the live journal check.
        let mut cleanup = ScanCleanup::default();
        let mut records = Vec::new();
        let scan = this
            .scan_buckets(&mut cleanup, &mut records, installed)
            .and_then(|()| this.expiry.recover(&this.refs, &mut records));
        let mut bodies = OpenBodies {
            by_hash: BTreeMap::new(),
            invalid: BTreeSet::new(),
            verify,
        };
        if bodies.verify.is_some() {
            for record in &records {
                if let ScanRecord::Live(reference, width) = record {
                    bodies
                        .by_hash
                        .entry(reference.body)
                        .or_default()
                        .push(BoxFile {
                            key: reference.key,
                            header: reference.header,
                            body: reference.body,
                            file_bytes: *width as u64,
                            admission: reference.admission,
                        });
                }
            }
        }
        // The installed image is authoritative. Validate its live bodies before
        // archive recovery can discard stale references or sweep any body.
        for hash in journal_hashes {
            if !this.bodies_live.contains_key(&hash) {
                let bytes = this.read_body(hash).map_err(|error| {
                    if error.kind() == ErrorKind::Corrupt {
                        corrupt("live journal body missing or corrupt")
                    } else {
                        error
                    }
                })?;
                this.track_body(hash, bytes.len() as u64)?;
                this.pin_journal(hash);
                bodies.verified(hash, bytes);
            }
        }
        // Validate the installed archive, including its versions, before any
        // repair can delete evidence or change even a mixed-format directory.
        this.check_records(records, &mut cleanup, &mut bodies)?;
        scan?;
        ensure_directory(&this.root, store)?;
        ensure_directory(&this.refs, &this.root)?;
        ensure_directory(&this.bodies, &this.root)?;
        let warnings = this.repair(cleanup, installed.is_some())?;
        this.sweep_unused_bodies()?;
        debug_assert_eq!(
            this.external_only_bodies,
            this.bodies_live.values().map(BodyUse::external_only).sum()
        );
        Ok((this, warnings))
    }

    fn check_records(
        &mut self,
        records: Vec<ScanRecord>,
        cleanup: &mut ScanCleanup,
        bodies: &mut OpenBodies<'_, '_>,
    ) -> Result<(), StoreError> {
        let mut ordinals = BTreeSet::new();
        for record in records {
            match record {
                ScanRecord::Live(reference, width) => {
                    self.observe_ordinal(&mut ordinals, reference.admission)?;
                    self.require_outside_proof(reference.admission)?;
                    let hash = reference.body;
                    let len = if let Some(body) = self.bodies_live.get(&hash) {
                        body.len
                    } else if bodies.invalid.contains(&hash) {
                        cleanup.broken.push((reference.key, reference.admission));
                        continue;
                    } else {
                        match self.read_body(hash) {
                            Ok(bytes) => {
                                let len = bytes.len() as u64;
                                bodies.verified(hash, bytes);
                                len
                            }
                            Err(error) if error.kind() == ErrorKind::Corrupt => {
                                bodies.invalid.insert(hash);
                                cleanup.broken.push((reference.key, reference.admission));
                                continue;
                            }
                            Err(error) => return Err(error),
                        }
                    };
                    self.add_reference(
                        BoxFile {
                            key: reference.key,
                            header: reference.header,
                            body: hash,
                            file_bytes: width as u64 + len,
                            admission: reference.admission,
                        },
                        width,
                    )?;
                }
                ScanRecord::Removed(reference) => {
                    let removal = reference.removal.expect("removed reference");
                    let covered = self.is_retired(reference.admission);
                    self.observe_ordinal(&mut ordinals, reference.admission)?;
                    self.observe_ordinal(&mut ordinals, removal)?;
                    if covered != self.is_retired(removal) {
                        return Err(corrupt("ordinal proof splits a removal"));
                    }
                    if covered {
                        cleanup.superseded.push(reference.key);
                    } else {
                        self.removed.insert(removal, reference);
                    }
                }
                ScanRecord::Watermark(key, sequence) => {
                    self.require_outside_proof(sequence)?;
                    self.observe_ordinal(&mut ordinals, sequence)?;
                    self.watermarks.insert(sequence, key);
                }
                ScanRecord::Broken(key, admission) => {
                    self.require_outside_proof(admission)?;
                    self.observe_ordinal(&mut ordinals, admission)?;
                    cleanup.broken.push((key, admission));
                }
            }
        }
        self.superseded_count = cleanup.superseded.len();
        // All authoritative physical ordinals were checked for uniqueness,
        // including any copies superseded by proof. Count the union without double-counting.
        let outside_proof = ordinals.len() - 2 * self.superseded_count;
        self.complete = self.proof.as_ref().is_some_and(|proof| {
            cleanup.broken.is_empty()
                && self.watermarks.is_empty()
                && proof.completes(outside_proof, self.high_water)
        });
        Ok(())
    }

    fn scan_buckets(
        &self,
        cleanup: &mut ScanCleanup,
        records: &mut Vec<ScanRecord>,
        installed: Option<Transaction>,
    ) -> Result<(), StoreError> {
        if !inspect_optional_directory(&self.refs)? {
            return Ok(());
        }
        for entry in read_directory(&self.refs)? {
            let entry = entry.map_err(|err| io_error("read box bucket", err))?;
            let path = entry.path();
            let name = entry.file_name();
            if name == expiry::DIRECTORY {
                continue;
            }
            let bucket = name
                .to_str()
                .and_then(|s| s.parse::<u64>().ok().filter(|n| n.to_string() == s))
                .ok_or_else(|| corrupt("box bucket name"))?;
            open_directory(&path)?;
            let start = records.len();
            let mut evictions = BTreeMap::new();
            for item in read_directory(&path)? {
                let item = item.map_err(|err| io_error("read box entry", err))?;
                let name = item.file_name();
                let name = name.to_str().ok_or_else(|| corrupt("box filename"))?;
                let file = item.path();
                if name == TEMP {
                    cleanup.staging.push(file);
                    continue;
                }
                if let Some(name) = name.strip_suffix(eviction::SUFFIX) {
                    let digest = parse_digest(name).ok_or_else(|| corrupt("eviction filename"))?;
                    let installed =
                        installed.ok_or_else(|| corrupt("eviction requires image authority"))?;
                    let data = read_data(&file, Some(eviction::FRAME_BYTES))?;
                    let removal = data
                        .get(..REMOVAL_BYTES)
                        .ok_or_else(|| corrupt("eviction frame"))?;
                    let key = Record::scan_key(removal, digest, bucket)?;
                    let (owner, reference) = eviction::decode(&data, key)?;
                    evictions.insert(key, (owner <= installed, reference, file));
                    continue;
                }
                let digest = parse_digest(name).ok_or_else(|| corrupt("box filename"))?;
                let data = read_reference_data(&file)?;
                let key = Record::scan_key(&data, digest, bucket)?;
                if matches!(data.first(), Some(&GROUP_VERSION | &OWN_GROUP_VERSION))
                    && installed.is_none()
                {
                    return Err(StoreError::new(
                        ErrorKind::UnsupportedVersion,
                        "grouped reference requires image authority",
                    ));
                }
                let (record, width) = match Record::decode(&data, key)? {
                    Record::Grouped(reference, owner) => {
                        if owner > installed.expect("grouped open checked") {
                            cleanup.inactive.push(file);
                            continue;
                        }
                        (Record::Reference(reference), data.len())
                    }
                    record => (record, BOX_FILE_HEADER_BYTES),
                };
                match record {
                    Record::Grouped(..) => unreachable!("grouped authority resolved"),
                    Record::Reference(reference) => {
                        let reference = *reference;
                        if reference.removal.is_some() {
                            records.push(ScanRecord::Removed(reference));
                        } else {
                            records.push(ScanRecord::Live(reference, width));
                        }
                    }
                    Record::Watermark(sequence) => {
                        records.push(ScanRecord::Watermark(key, sequence));
                    }
                    Record::BrokenLive(admission) => {
                        records.push(ScanRecord::Broken(key, admission));
                    }
                }
            }
            for record in &mut records[start..] {
                if evictions.is_empty() {
                    break;
                }
                let key = match &*record {
                    ScanRecord::Live(reference, _) | ScanRecord::Removed(reference) => {
                        reference.key
                    }
                    ScanRecord::Watermark(key, _) | ScanRecord::Broken(key, _) => *key,
                };
                if let Some((committed, removed, file)) = evictions.remove(&key) {
                    let live = BoxReference {
                        removal: None,
                        ..removed
                    };
                    match &*record {
                        ScanRecord::Live(reference, _)
                            if BoxReference {
                                header: BoxHeader {
                                    own_commit: None,
                                    ..reference.header
                                },
                                ..*reference
                            } == live => {}
                        ScanRecord::Removed(reference) if committed && *reference == removed => (),
                        _ => return Err(corrupt("eviction does not match its reference")),
                    }
                    if committed {
                        *record = ScanRecord::Removed(removed);
                        cleanup.committed_evictions.push(removed);
                    } else {
                        cleanup.inactive.push(file);
                    }
                }
            }
            if !evictions.is_empty() {
                return Err(corrupt("eviction without original reference"));
            }
            cleanup.buckets.push(path);
        }
        Ok(())
    }

    fn is_retired(&self, sequence: BoxSequence) -> bool {
        self.proof
            .as_ref()
            .is_some_and(|proof| proof.contains(sequence))
    }

    fn require_outside_proof(&self, sequence: BoxSequence) -> Result<(), StoreError> {
        if self.is_retired(sequence) {
            return Err(corrupt("ordinal proof overlaps live or damaged reference"));
        }
        Ok(())
    }

    fn observe_ordinal(
        &mut self,
        ordinals: &mut BTreeSet<BoxSequence>,
        sequence: BoxSequence,
    ) -> Result<(), StoreError> {
        if !ordinals.insert(sequence) {
            return Err(corrupt("duplicate reference ordinal"));
        }
        self.high_water = self.high_water.max(sequence);
        Ok(())
    }

    fn repair(
        &mut self,
        cleanup: ScanCleanup,
        grouped: bool,
    ) -> Result<Vec<BoxWarning>, StoreError> {
        self.expiry.sync_recovered(&self.refs)?;
        if self.proof.is_some() {
            OrdinalProof::remove_staging(&self.root)?;
        }
        for staging in cleanup.staging {
            if grouped {
                remove_file(&staging)?;
            } else {
                unlink_synced(&staging)?;
            }
        }
        if grouped {
            Self::discard_inactive(&cleanup.inactive, &cleanup.buckets)?;
        }
        for reference in cleanup.committed_evictions {
            self.finalize_eviction(reference, &mut |_| Ok(()))?;
        }
        if self.complete && !cleanup.superseded.is_empty() {
            // The prior process may have exited after rename, before sync.
            // Reestablish the installed proof's authority before deletion.
            OrdinalProof::sync_installed(&self.root)?;
            let mut batch = crate::cleanup::UnlinkBatch::default();
            for key in cleanup.superseded {
                batch.unlink(&self.reference_path(key))?;
            }
            batch.sync()?;
            self.superseded_count = 0;
        }
        let mut warnings = Vec::new();
        for (key, admission) in cleanup.broken {
            if admission == self.high_water {
                self.write_watermark(key, admission, || Ok(()))?;
            } else {
                unlink_synced(&self.reference_path(key))?;
            }
            warnings.push(BoxWarning::CorruptRemoved(key));
        }
        for bucket in cleanup.buckets {
            if grouped {
                remove_empty_directory(&bucket)?;
            } else {
                remove_empty_bucket(&self.refs, &bucket)?;
            }
        }
        if grouped {
            // The preceding process may have exited after mkdir/rmdir, before
            // publishing the parent. Reassert even when scan saw no change.
            sync_archive_directory(&self.refs, "sync recovered reference parent")?;
            sync_archive_directory(&self.bodies, "sync recovered body parent")?;
            sync_archive_directory(&self.root, "sync recovered archive root")?;
        }
        Ok(warnings)
    }

    fn discard_inactive(inactive: &[PathBuf], buckets: &[PathBuf]) -> Result<(), StoreError> {
        for path in inactive {
            #[cfg(unix)]
            remove_file(path)?;
            #[cfg(windows)]
            {
                // Windows has no directory fsync. Retire the live namespace
                // with the existing write-through move before removing scratch.
                let stage = path.with_file_name(TEMP);
                platform::replace(path, &stage)
                    .map_err(|e| io_error("retire inactive reference name", e))?;
                remove_file(&stage)?;
            }
        }
        // An earlier recovery may have exited between unlink and fsync. Its
        // deletions are no longer visible to scan, but must not reappear after
        // a later image overtakes their owner. Reassert each surviving bucket
        // once, including empty buckets, before rmdir and the root barrier.
        for bucket in buckets {
            sync_archive_directory(bucket, "sync recovered reference bucket")?;
        }
        Ok(())
    }

    fn bucket(&self, expires: u64) -> PathBuf {
        reference_bucket(&self.refs, expires)
    }

    fn reference_path(&self, key: BoxKey) -> PathBuf {
        self.bucket(key.expires).join(hex_digest(key.digest))
    }

    fn next_sequence(&self) -> Result<BoxSequence, StoreError> {
        increment_sequence(self.high_water)
    }

    fn body_location(&self, hash: [u8; 32]) -> (PathBuf, String) {
        body_location(&self.bodies, hash)
    }

    fn read_body(&self, hash: [u8; 32]) -> Result<Vec<u8>, StoreError> {
        read_body(&self.bodies, hash)
    }

    pub(crate) fn committed_reader(
        &mut self,
        lock: Arc<platform::StoreLock>,
    ) -> CommittedBoxReader {
        self.body_timeline
            .write()
            .expect("body timeline")
            .register(self.body_cut);
        CommittedBoxReader {
            directory: self.bodies.clone(),
            timeline: Arc::clone(&self.body_timeline),
            cut: self.body_cut,
            _lock: lock,
        }
    }

    fn add_reference(&mut self, meta: BoxFile, width: usize) -> Result<(), StoreError> {
        let semantic = box_body_hash(&meta.header.encode(meta.body));
        if self.semantic.insert(semantic, meta.key).is_some() {
            return Err(corrupt("duplicate live reference identity"));
        }
        if !self.bodies_live.contains_key(&meta.body) {
            self.track_body(meta.body, meta.file_bytes - width as u64)?;
        }
        let body = self.bodies_live.get_mut(&meta.body).expect("tracked body");
        let before = body.acceptance_only_bytes();
        self.live_reference_bytes = self
            .live_reference_bytes
            .checked_add(width as u64)
            .ok_or_else(|| corrupt("live reference byte count"))?;
        body.refs = body
            .refs
            .checked_add(1)
            .ok_or_else(|| corrupt("reference count"))?;
        let previous = body.external_only();
        if let Some(count) = body.ownership_count(meta.header.role) {
            *count += 1;
        }
        if meta.header.role == BoxRole::Acceptance {
            body.acceptance_refs += 1;
            self.acceptance_overflow_bytes += width as u64;
        }
        self.acceptance_overflow_bytes =
            self.acceptance_overflow_bytes - before + body.acceptance_only_bytes();
        self.external_only_bodies = self.external_only_bodies - previous + body.external_only();
        self.index.insert(meta.key, meta);
        if let Some(delta) = &mut self.reference_delta {
            delta.added.push(meta);
        }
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

    pub(crate) fn external_holding_body_count(&self) -> usize {
        self.external_only_bodies
    }

    pub(crate) fn history(&self) -> Vec<BoxReference> {
        let mut history: Vec<_> = self
            .files()
            .map(BoxReference::from)
            .chain(self.removed.values().copied())
            .collect();
        history.sort_unstable_by_key(|reference| reference.admission);
        history
    }

    pub(crate) fn high_water(&self) -> BoxSequence {
        self.high_water
    }

    pub(crate) fn complete_history(&self) -> Option<(BoxSequence, Vec<BoxReference>)> {
        self.complete.then(|| (self.high_water, self.history()))
    }

    pub(crate) fn track_reference_deltas(&mut self, enabled: bool) {
        self.reference_delta =
            (enabled && self.complete).then(|| BoxReferenceDelta::empty(self.high_water));
    }

    pub(crate) fn take_reference_delta(&mut self, from: BoxSequence) -> Option<BoxReferenceDelta> {
        let mut delta = self.reference_delta.take()?;
        delta.to = self.high_water;
        if delta.from != from
            || delta.to.0.checked_sub(from.0)
                != Some((delta.added.len() + delta.removed.len()) as u64)
        {
            return None;
        }
        self.track_reference_deltas(true);
        Some(delta)
    }

    pub(crate) fn removed_references(&self) -> impl Iterator<Item = &BoxReference> {
        self.removed.values()
    }

    pub(crate) fn has_proof(&self) -> bool {
        self.proof.is_some()
    }

    pub(crate) fn counts(&self) -> Result<(u64, u64, u64, u64), StoreError> {
        let live = self.index.len() as u64;
        let reference_bytes = [
            (self.removed.len() as u64, REMOVAL_BYTES),
            (self.superseded_count as u64, REMOVAL_BYTES),
            (self.watermarks.len() as u64, WATERMARK_BYTES),
        ]
        .into_iter()
        .try_fold(
            self.proof.as_ref().map_or(0, OrdinalProof::bytes),
            |bytes, (count, width)| {
                count
                    .checked_mul(width as u64)
                    .and_then(|n| bytes.checked_add(n))
            },
        )
        .and_then(|metadata| metadata.checked_add(self.live_reference_bytes))
        .ok_or_else(|| corrupt("reference byte count"))?;
        Ok((
            self.body_bytes,
            self.bodies_live.len() as u64,
            live,
            reference_bytes,
        ))
    }

    pub(crate) fn shelf_bytes(&self) -> Result<u64, StoreError> {
        let (_, _, _, reference_bytes) = self.counts()?;
        self.body_bytes
            .checked_add(reference_bytes)
            .and_then(|total| total.checked_sub(self.acceptance_overflow_bytes))
            .ok_or_else(|| corrupt("shelf byte count"))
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
                own_refs: 0,
                external_refs: 0,
                acceptance_refs: 0,
                journal: false,
            },
        );
        let cut = self.advance_body_cut();
        self.body_timeline
            .write()
            .expect("body timeline")
            .admit(hash, cut);
        // A later write can publish the same content address before its
        // queued unlink. It is live again only with this new ownership.
        self.obsolete_bodies.remove(&hash);
        Ok(())
    }

    fn advance_body_cut(&mut self) -> u64 {
        self.body_cut = self.body_cut.checked_add(1).expect("body cut exhausted");
        self.body_cut
    }

    pub(crate) fn pin_journal(&mut self, hash: [u8; 32]) {
        let body = self
            .bodies_live
            .get_mut(&hash)
            .expect("published journal body");
        self.acceptance_overflow_bytes -= body.acceptance_only_bytes();
        body.journal = true;
    }

    pub(crate) fn unpin_journal(&mut self, hash: [u8; 32]) {
        let body = self
            .bodies_live
            .get_mut(&hash)
            .expect("pinned journal body");
        let before = body.acceptance_only_bytes();
        body.journal = false;
        self.acceptance_overflow_bytes =
            self.acceptance_overflow_bytes - before + body.acceptance_only_bytes();
        self.queue_unused_body(hash, false);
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
        if header.own_commit.is_some() {
            return Err(corrupt("own commit proof requires grouped image"));
        }
        let len = self
            .bodies_live
            .get(&body)
            .ok_or_else(|| corrupt("required body not held"))?
            .len;
        let semantic = box_body_hash(&header.encode(body));
        if let Some(key) = self.semantic.get(&semantic) {
            let file = self.index[key];
            if file.header != header || file.body != body {
                return Err(corrupt("reference identity collision"));
            }
            return Ok(file);
        }
        let admission = self.next_sequence()?;
        let prefix = Record::live_prefix(header, body, admission);
        let key = BoxKey {
            expires: header.expires,
            digest: box_body_hash(&prefix),
        };
        let bucket = self.bucket(header.expires);
        publish_file(
            &self.refs,
            &bucket,
            &hex_digest(key.digest),
            &Record::live_bytes(&prefix, key),
            || Ok(()),
        )?;
        let meta = BoxFile {
            key,
            header,
            file_bytes: BOX_FILE_HEADER_BYTES as u64 + len,
            body,
            admission,
        };
        self.add_reference(meta, BOX_FILE_HEADER_BYTES)?;
        self.high_water = admission;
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

    pub(crate) fn expire(
        &mut self,
        now: u64,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        self.decide_expiry(now, faults)?;
        self.sweep_expiry(usize::MAX, faults)
    }

    /// Fork roots are selected by the authoritative reader checkpoint, not
    /// by the receipt clock. An interrupted image publish may leave a ref.
    pub(crate) fn prune_checkpoint_refs(
        &mut self,
        forks: &BTreeSet<[u8; 32]>,
        census: &BTreeSet<([u8; 32], u64)>,
        acceptances: &BTreeSet<([u8; 32], u64)>,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        self.prune_references(faults, |file| match file.header.role {
            BoxRole::Fork => !forks.contains(&file.body),
            BoxRole::Census => !census.contains(&(file.body, file.key.expires)),
            BoxRole::Acceptance => !acceptances.contains(&(file.body, file.key.expires)),
            _ => false,
        })
    }

    pub(crate) fn prune_processing_refs(
        &mut self,
        retained: &BTreeSet<([u8; 32], u64)>,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        self.prune_references(faults, |file| {
            file.header.role == BoxRole::Processing
                && !retained.contains(&(file.body, file.key.expires))
        })
    }

    fn prune_references(
        &mut self,
        faults: &mut dyn FaultInjector,
        mut is_stale: impl FnMut(&BoxFile) -> bool,
    ) -> Result<(), StoreError> {
        let stale: Vec<_> = self
            .index
            .values()
            .copied()
            .filter(|file| is_stale(file))
            .collect();
        for file in stale {
            self.remove_reference(file, faults)?;
        }
        Ok(())
    }

    fn remove_reference(
        &mut self,
        file: BoxFile,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        let removal = self.next_sequence()?;
        reach(faults, Operation::BoxRemove, Boundary::Before)?;
        publish_file(
            &self.refs,
            &self.bucket(file.key.expires),
            &hex_digest(file.key.digest),
            &Record::removal_bytes(file, removal),
            || reach(faults, Operation::BoxRemove, Boundary::During),
        )?;
        reach(faults, Operation::BoxRemove, Boundary::After)?;
        self.detach_reference(
            file,
            BoxReference {
                removal: Some(removal),
                ..file.into()
            },
        );
        self.queue_unused_body(file.body, false);
        Ok(())
    }

    fn detach_reference(&mut self, file: BoxFile, mut removed: BoxReference) {
        // Canonical tombstones strip live commit proof exactly as on reopen.
        removed.header.own_commit = None;
        let removal = removed.removal.expect("removal ordinal");
        self.high_water = removal;
        self.removed.insert(removal, removed);
        if let Some(delta) = &mut self.reference_delta {
            delta.removed.push(removed);
        }
        self.index.remove(&file.key);
        self.semantic
            .remove(&box_body_hash(&file.header.encode(file.body)));
        let body = self
            .bodies_live
            .get_mut(&file.body)
            .expect("reference owns body");
        let before = body.acceptance_only_bytes();
        self.live_reference_bytes -= file.file_bytes - body.len;
        body.refs -= 1;
        let previous = body.external_only();
        if let Some(count) = body.ownership_count(file.header.role) {
            *count -= 1;
        }
        if file.header.role == BoxRole::Acceptance {
            body.acceptance_refs -= 1;
            self.acceptance_overflow_bytes -= file.file_bytes - body.len;
        }
        self.acceptance_overflow_bytes =
            self.acceptance_overflow_bytes - before + body.acceptance_only_bytes();
        self.external_only_bodies = self.external_only_bodies - previous + body.external_only();
    }

    pub(crate) fn compact(
        &mut self,
        oldest_cut: BoxSequence,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        if self.has_expiry_cleanup() {
            return Err(StoreError::new(
                ErrorKind::InvalidOperation,
                "expiry materialization pending",
            ));
        }
        if oldest_cut == self.high_water
            && let Some(newest) = self.removed.get(&self.high_water)
        {
            // Preserve the sequence at the existing path before any unlink.
            reach(faults, Operation::BoxCompact, Boundary::Before)?;
            self.write_watermark(newest.key, self.high_water, || {
                reach(faults, Operation::BoxCompact, Boundary::During)
            })?;
            reach(faults, Operation::BoxCompact, Boundary::After)?;
            self.removed.remove(&self.high_water);
        }

        let stale_removals: Vec<_> = self
            .removed
            .range(..=oldest_cut)
            .map(|(&sequence, record)| (sequence, record.key))
            .collect();
        let stale_watermarks: Vec<_> = self
            .watermarks
            .range(..self.high_water)
            .map(|(&sequence, &key)| (sequence, key))
            .collect();
        for (sequence, key) in stale_removals {
            self.unlink_metadata(key)?;
            self.removed.remove(&sequence);
        }
        for (sequence, key) in stale_watermarks {
            self.unlink_metadata(key)?;
            self.watermarks.remove(&sequence);
        }
        Ok(())
    }

    pub(crate) fn select_retired(
        &self,
        removals: &[BoxSequence],
    ) -> Result<Vec<BoxReference>, StoreError> {
        if self.has_expiry_cleanup() {
            return Err(StoreError::new(
                ErrorKind::InvalidOperation,
                "expiry materialization pending",
            ));
        }
        let Some(proof) = &self.proof else {
            return Err(StoreError::new(
                ErrorKind::UnsupportedVersion,
                "ordinal proof unavailable",
            ));
        };
        if !self.complete {
            return Err(StoreError::new(
                ErrorKind::InvalidOperation,
                "incomplete box reference history",
            ));
        }
        let removals_set: BTreeSet<_> = removals.iter().copied().collect();
        if removals_set.len() != removals.len() {
            return Err(StoreError::new(
                ErrorKind::InvalidOperation,
                "duplicate selected removal",
            ));
        }
        removals_set
            .into_iter()
            .filter(|&sequence| !proof.contains(sequence))
            .map(|sequence| {
                self.removed.get(&sequence).copied().ok_or_else(|| {
                    StoreError::new(ErrorKind::InvalidOperation, "unknown selected removal")
                })
            })
            .collect()
    }

    pub(crate) fn compact_selected(
        &mut self,
        selected: &[BoxReference],
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        if selected.is_empty() {
            return Ok(());
        }
        for reference in selected {
            let path = self.reference_path(reference.key);
            if !matches!(Record::decode(&read_reference_data(&path)?, reference.key)?,
                Record::Reference(found) if *found == *reference)
            {
                return Err(corrupt("selected removal changed"));
            }
            // A prior process may have seen the removal rename without sync.
            // Its durable tombstone must precede proof, never a live reference.
            let directory = open_directory(&self.bucket(reference.key.expires))?;
            platform::sync_publication(&directory, &path)
                .map_err(|err| io_error("sync selected removal authority", err))?;
        }
        self.proof = Some(
            self.proof
                .as_ref()
                .expect("selected proof format")
                .publish_selected(&self.root, selected, faults)?,
        );
        for reference in selected {
            // The proof already provides the exact admission/removal pair.
            // Until that proof exists the checksummed tombstone is authority.
            self.obsolete_tombstones.insert(reference.key);
            self.removed
                .remove(&reference.removal.expect("selected removal"));
        }
        if let Some(delta) = &mut self.reference_delta {
            delta.pruned.extend_from_slice(selected);
        }
        Ok(())
    }

    fn write_watermark(
        &mut self,
        key: BoxKey,
        sequence: BoxSequence,
        during: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        publish_file(
            &self.refs,
            &self.bucket(key.expires),
            &hex_digest(key.digest),
            &Record::watermark_bytes(key, sequence),
            during,
        )?;
        self.watermarks.insert(sequence, key);
        Ok(())
    }

    fn unlink_metadata(&self, key: BoxKey) -> Result<(), StoreError> {
        unlink_synced(&self.reference_path(key))?;
        remove_empty_bucket(&self.refs, &self.bucket(key.expires))
    }

    fn queue_unused_body(&mut self, hash: [u8; 32], eviction: bool) {
        let body = self.bodies_live.get(&hash).expect("tracked body");
        if !body.journal && body.refs == 0 {
            self.body_bytes -= body.len;
            self.bodies_live.remove(&hash);
            let cut = self.advance_body_cut();
            self.body_timeline
                .write()
                .expect("body timeline")
                .remove(hash, cut);
            self.obsolete_bodies.insert(hash, eviction);
        }
    }

    pub(crate) fn has_cleanup(&self) -> bool {
        !self.obsolete_bodies.is_empty()
            || !self.obsolete_tombstones.is_empty()
            || self.has_expiry_cleanup()
    }

    pub(crate) fn sweep_tombstones(
        &mut self,
        budget: usize,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        let count = budget.min(self.obsolete_tombstones.len());
        if count == 0 {
            return Ok(());
        }
        let mut batch = crate::cleanup::UnlinkBatch::default();
        let mut buckets = BTreeSet::new();
        reach(faults, Operation::BoxCompactUnlink, Boundary::Before)?;
        for i in 0..count {
            let key = self
                .obsolete_tombstones
                .pop_first()
                .expect("queued tombstone");
            batch.unlink(&self.reference_path(key))?;
            buckets.insert(self.bucket(key.expires));
            if i == 0 {
                reach(faults, Operation::BoxCompactUnlink, Boundary::During)?;
            }
        }
        batch.sync()?;
        reach(faults, Operation::BoxCompactUnlink, Boundary::After)?;
        let mut removed_bucket = false;
        for bucket in buckets {
            removed_bucket |= remove_empty_directory(&bucket)?;
        }
        if removed_bucket {
            sync_archive_directory(&self.refs, "sync empty box bucket removal")?;
        }
        Ok(())
    }

    pub(crate) fn sweep_bodies(
        &mut self,
        budget: usize,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        let mut batch = crate::cleanup::UnlinkBatch::default();
        let mut evicted = false;
        let sweep: Vec<_> = {
            let timeline = self.body_timeline.read().expect("body timeline");
            self.obsolete_bodies
                .keys()
                .take(budget)
                .copied()
                .filter(|&hash| !timeline.pinned(hash))
                .collect()
        };
        for hash in sweep {
            let eviction = self.obsolete_bodies.remove(&hash).expect("queued body");
            let (dir, name) = self.body_location(hash);
            if eviction && !evicted {
                reach(faults, Operation::BoxEvictionSweep, Boundary::Before)?;
            }
            batch.unlink_optional(&dir.join(name))?;
            if eviction && !evicted {
                reach(faults, Operation::BoxEvictionSweep, Boundary::During)?;
                evicted = true;
            }
        }
        batch.sync()?;
        if evicted {
            reach(faults, Operation::BoxEvictionSweep, Boundary::After)?;
        }
        Ok(())
    }
}

fn reference_bucket(refs: &Path, expires: u64) -> PathBuf {
    refs.join((expires / REF_BUCKET_SECS).to_string())
}

fn body_location(bodies: &Path, hash: [u8; 32]) -> (PathBuf, String) {
    let file = hex_digest(hash);
    (bodies.join(&file[..2]), file)
}

fn read_body(bodies: &Path, hash: [u8; 32]) -> Result<Vec<u8>, StoreError> {
    let (directory, name) = body_location(bodies, hash);
    platform::open_directory(&directory).map_err(missing_box)?;
    let path = directory.join(name);
    let checked = read_addressed(&path, hash, "body hash");
    #[cfg(feature = "test-box-reads")]
    test_box_reads::record(hash, checked.is_ok());
    checked
}

pub(crate) fn publish_file(
    parent: &Path,
    path: &Path,
    name: &str,
    bytes: &[u8],
    during: impl FnOnce() -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let mut during = Some(during);
    publish_file_with_cut(parent, path, name, bytes, |boundary| {
        if boundary == Boundary::During {
            during.take().expect("one partial write cut")()?;
        }
        Ok(())
    })
}

pub(crate) fn publish_file_with_cut(
    parent: &Path,
    path: &Path,
    name: &str,
    bytes: &[u8],
    mut cut: impl FnMut(Boundary) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let directory = ensure_directory(path, parent)?;
    let final_path = stage_and_replace(path, name, bytes, |step, _| match step {
        StagedWrite::Half => cut(Boundary::During),
        StagedWrite::DataSynced => Ok(()),
        StagedWrite::Replaced => cut(Boundary::After),
    })?;
    platform::sync_publication(&directory, &final_path)
        .map_err(|err| io_error("publish box data", err))
}

#[derive(Clone, Copy)]
enum StagedWrite {
    Half,
    DataSynced,
    Replaced,
}

fn stage_and_replace(
    path: &Path,
    name: &str,
    bytes: &[u8],
    mut cut: impl FnMut(StagedWrite, &Path) -> Result<(), StoreError>,
) -> Result<PathBuf, StoreError> {
    let stage = path.join(TEMP);
    let final_path = path.join(name);
    let mut file =
        platform::open_file(&stage, true).map_err(|err| io_error("stage box data", err))?;
    let (first, second) = bytes.split_at(bytes.len() / 2);
    file.write_all(first)
        .map_err(|err| io_error("write first half of box data", err))?;
    cut(StagedWrite::Half, &final_path)?;
    file.write_all(second)
        .map_err(|err| io_error("write box data", err))?;
    platform::sync_file(&file).map_err(|err| io_error("sync box data", err))?;
    cut(StagedWrite::DataSynced, &final_path)?;
    drop(file);
    platform::replace(&stage, &final_path).map_err(|err| io_error("install box data", err))?;
    cut(StagedWrite::Replaced, &final_path)?;
    Ok(final_path)
}

fn read_reference_data(path: &Path) -> Result<Vec<u8>, StoreError> {
    read_data(path, Some(OWN_GROUP_BYTES))
}

pub(crate) fn read_addressed(
    path: &Path,
    hash: [u8; 32],
    operation: &'static str,
) -> Result<Vec<u8>, StoreError> {
    let contents = read_data(path, None)?;
    if hash != box_body_hash(&contents) {
        return Err(corrupt(operation));
    }
    Ok(contents)
}

pub(crate) fn read_data(path: &Path, max_len: Option<usize>) -> Result<Vec<u8>, StoreError> {
    let mut file = platform::open_file(path, false).map_err(missing_box)?;
    let len = usize::try_from(
        file.metadata()
            .map_err(|err| io_error("stat box data", err))?
            .len(),
    )
    .ok()
    .filter(|n| max_len.is_none_or(|max| *n <= max))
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

pub(crate) fn hex_digest(digest: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut name = String::with_capacity(64);
    for byte in digest {
        write!(name, "{byte:02x}").expect("string write");
    }
    name
}

pub(crate) fn parse_digest(name: &str) -> Option<[u8; 32]> {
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

pub(crate) fn ensure_directory(path: &Path, parent: &Path) -> Result<File, StoreError> {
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

pub(crate) fn inspect_optional_directory(path: &Path) -> Result<bool, StoreError> {
    match platform::open_directory(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error("inspect box directory", error)),
    }
}

fn read_directory(path: &Path) -> Result<fs::ReadDir, StoreError> {
    fs::read_dir(path).map_err(|err| io_error("list box directory", err))
}

pub(crate) fn remove_file(path: &Path) -> Result<(), StoreError> {
    // Do not delete links or paths the store could not have created.
    drop(
        platform::open_file(path, false)
            .map_err(|err| io_error("inspect box before removal", err))?,
    );
    fs::remove_file(path).map_err(|err| io_error("unlink box", err))
}

pub(crate) fn unlink_synced(path: &Path) -> Result<(), StoreError> {
    unlink_synced_with_cut(path, |_| Ok(()))
}

fn unlink_synced_with_cut(
    path: &Path,
    mut cut: impl FnMut(Boundary) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let parent = open_directory(path.parent().expect("reference directory"))?;
    cut(Boundary::Before)?;
    remove_file(path)?;
    cut(Boundary::During)?;
    platform::sync_directory(&parent).map_err(|error| io_error("sync reference unlink", error))?;
    cut(Boundary::After)
}

fn sync_archive_directory(path: &Path, operation: &'static str) -> Result<(), StoreError> {
    sync_directory_path(path, "open box directory", operation)
}

/// Retain dirty paths between mutations, not one open handle per directory.
/// The handle is closed before the caller can announce its barrier cut.
pub(crate) fn sync_directory_path(
    path: &Path,
    open_context: &'static str,
    sync_context: &'static str,
) -> Result<(), StoreError> {
    let directory = platform::open_directory(path).map_err(|err| io_error(open_context, err))?;
    platform::sync_directory(&directory).map_err(|err| io_error(sync_context, err))
}

fn remove_empty_bucket(root: &Path, path: &Path) -> Result<(), StoreError> {
    if remove_empty_directory(path)? {
        sync_archive_directory(root, "sync empty box bucket removal")?;
    }
    Ok(())
}

fn remove_empty_directory(path: &Path) -> Result<bool, StoreError> {
    let directory = open_directory(path)?;
    if read_directory(path)?
        .next()
        .transpose()
        .map_err(|err| io_error("inspect empty box bucket", err))?
        .is_some()
    {
        return Ok(false);
    }
    drop(directory);
    fs::remove_dir(path).map_err(|err| io_error("remove empty box bucket", err))?;
    Ok(true)
}

pub(crate) fn reach(
    faults: &mut dyn FaultInjector,
    operation: Operation,
    boundary: Boundary,
) -> Result<(), StoreError> {
    faults
        .reach(CutPoint {
            operation,
            boundary,
        })
        .map_err(|error| io_error("injected archive cutpoint", error))
}

fn corrupt(operation: &'static str) -> StoreError {
    StoreError::new(ErrorKind::Corrupt, operation)
}

fn io_error(operation: &'static str, error: io::Error) -> StoreError {
    StoreError::io(operation, error)
}

#[cfg(test)]
mod group_engine;
