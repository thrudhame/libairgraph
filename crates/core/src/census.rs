//! Closed-cohort, single-read-depth census. No calibrated depth controller.
use crate::contract::{Entropy, StepError, WallTime};
use crate::seats::NodeId;
use crate::stream::{derive_secret, erase_value};
use crate::tenant::{Shelf, VerifiedBox};
use airgraph_crypto::aead::{aead_open, aead_seal};
use airgraph_crypto::digest::{hash_canonical, mine_outer_postage};
use airgraph_crypto::sign::{public_key, sign};
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::{Value, WireError, decode_padded_one, decode_strict, encode_canonical};
use airgraph_wire::schema::{BoxFrame, b, tuple, validate_object};
use std::collections::BTreeSet;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
pub(crate) mod page_work {
    use std::cell::Cell;

    #[derive(Debug, Default, PartialEq, Eq)]
    pub(crate) struct Work {
        pub(crate) lookups: usize,
        pub(crate) shelf_touches: usize,
        pub(crate) derivations: usize,
        pub(crate) trials: usize,
    }

    thread_local! {
        static WORK: Cell<Work> = const { Cell::new(Work {
            lookups: 0, shelf_touches: 0, derivations: 0, trials: 0,
        }) };
    }

    pub(super) fn record(update: impl FnOnce(&mut Work)) {
        WORK.with(|work| {
            let mut counts = work.take();
            update(&mut counts);
            work.set(counts);
        });
    }

    pub(crate) fn take() -> Work {
        WORK.with(Cell::take)
    }
}

/// Little-endian accumulator internally; the event/state boundary uses canonical
/// big-endian bytes. Protocol depths through 256 cannot fit in a u128 counter.
#[derive(Debug, Default)]
struct Weight(Vec<u8>);
impl Weight {
    fn add_power(&mut self, exponent: u16) {
        let mut index = usize::from(exponent / 8);
        let mut carry = 1u16 << (exponent % 8);
        while carry != 0 {
            if index == self.0.len() {
                self.0.push(0);
            } else if index > self.0.len() {
                self.0.resize(index + 1, 0);
            }
            let sum = u16::from(self.0[index]) + carry;
            self.0[index] = sum as u8;
            carry = sum >> 8;
            index += 1;
        }
    }
    fn bytes(&self) -> Vec<u8> {
        if self.0.is_empty() {
            vec![0]
        } else {
            self.0.iter().rev().copied().collect()
        }
    }
    fn restore(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == 0) {
            return Err(WireError::Schema("census weight"));
        }
        Ok(if bytes == [0] {
            Self::default()
        } else {
            Self(bytes.iter().rev().copied().collect())
        })
    }
}

#[derive(Debug)]
struct Census {
    cohort: u64,
    read_depth: u16,
    gap_cap: u16,
    keys: BTreeSet<NodeId>,
    seen: BTreeSet<NodeId>,
    weight: Weight,
}

impl Census {
    fn value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.cohort),
            Value::Uint(u64::from(self.read_depth)),
            Value::Uint(u64::from(self.gap_cap)),
            Value::Array(self.keys.iter().map(|key| b(key)).collect()),
            Value::Array(self.seen.iter().map(|id| b(id)).collect()),
            b(&self.weight.bytes()),
        ])
    }
    fn restore(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 6)?;
        let gap = u16::try_from(fields[2].uint()?).map_err(|_| WireError::Schema("census gap"))?;
        Ok(Self {
            cohort: fields[0].uint()?,
            read_depth: read_depth(&fields[1])?,
            gap_cap: gap,
            keys: fields[3]
                .array()?
                .iter()
                .map(Value::fixed)
                .collect::<Result<_, _>>()?,
            seen: fields[4]
                .array()?
                .iter()
                .map(Value::fixed)
                .collect::<Result<_, _>>()?,
            weight: Weight::restore(fields[5].bytes()?)?,
        })
    }
    fn new(cohort: u64, read_depth: u16, gap_cap: u16) -> Self {
        Self {
            cohort,
            read_depth,
            gap_cap,
            keys: BTreeSet::new(),
            seen: BTreeSet::new(),
            weight: Weight::default(),
        }
    }
    fn observe_shelf(&mut self, key: NodeId) -> bool {
        #[cfg(test)]
        page_work::record(|work| work.shelf_touches += 1);
        self.keys.insert(key)
    }
    /// Called after actual AEAD and census r/depth exact-key verification.
    /// The key must be one read at this estimate's depth during e+1.
    fn count(&mut self, key: NodeId, blob_id: NodeId, posted_depth: u16) -> bool {
        if posted_depth > 256 || !self.keys.contains(&key) || !self.seen.insert(blob_id) {
            return false;
        }
        let exponent = posted_depth
            .max(self.read_depth)
            .min(self.read_depth.saturating_add(self.gap_cap));
        self.weight.add_power(exponent);
        true
    }

    fn heartbeat_spacing(&self) -> Option<(u64, NodeId)> {
        self.seen
            .last()
            .map(|&largest_id| (self.seen.len() as u64, largest_id))
    }

    fn finish(self) -> CensusResult {
        CensusResult {
            cohort: self.cohort,
            read_depth: self.read_depth,
            weighted_sum: self.weight.bytes(),
            shelf_keys: self.keys.len(),
            heartbeats: self.seen.len(),
        }
    }
}

fn read_depth(value: &Value) -> Result<u16, WireError> {
    match value.uint()? {
        depth @ 0..=256 => Ok(depth as u16),
        _ => Err(WireError::Schema("census depth")),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CensusResult {
    pub cohort: u64,
    pub read_depth: u16,
    weighted_sum: Vec<u8>,
    shelf_keys: usize,
    heartbeats: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CensusPressure {
    pub cohort: u64,
    pub read_depth: u16,
    pub observed_heartbeats: u64,
    pub observed_shelves: u64,
    pub expected: Option<(Vec<u8>, u64)>,
}

fn divide_depth(weight: &[u8], depth: u16) -> Vec<u8> {
    // Every term is a multiple of 2^depth for this result's read depth.
    let whole_bytes = usize::from(depth / 8);
    let bits = u32::from(depth % 8);
    let mut carry = 0;
    let mut quotient = Vec::new();
    for &byte in &weight[..weight.len().saturating_sub(whole_bytes)] {
        let pair = (u16::from(carry) << 8) | u16::from(byte);
        let next = (pair >> bits) as u8;
        if next != 0 || !quotient.is_empty() {
            quotient.push(next);
        }
        carry = byte;
    }
    if quotient.is_empty() {
        quotient.push(0);
    }
    quotient
}

impl CensusResult {
    /// The exact estimate, represented as weighted sum / distinct shelf keys.
    /// Do not round a fractional estimate or narrow a full-depth weight.
    pub fn estimate(&self) -> (&[u8], usize) {
        (&self.weighted_sum, self.shelf_keys)
    }

    fn value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.cohort),
            Value::Uint(u64::from(self.read_depth)),
            b(&self.weighted_sum),
            Value::Uint(self.shelf_keys as u64),
            Value::Uint(self.heartbeats as u64),
        ])
    }

    fn restore(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 5)?;
        let weighted_sum = fields[2].bytes()?;
        Weight::restore(weighted_sum)?;
        let shelf_keys = usize::try_from(fields[3].uint()?)
            .ok()
            .filter(|&keys| keys != 0)
            .ok_or(WireError::Schema("census distinct shelf keys"))?;
        let heartbeats = usize::try_from(fields[4].uint()?)
            .map_err(|_| WireError::Schema("census heartbeat count"))?;
        Ok(Self {
            cohort: fields[0].uint()?,
            read_depth: read_depth(&fields[1])?,
            weighted_sum: weighted_sum.to_vec(),
            shelf_keys,
            heartbeats,
        })
    }
}

#[derive(Debug, Default)]
pub struct HeartbeatMemory {
    posted_through: Option<u64>,
}

impl HeartbeatMemory {
    pub fn value(&self) -> Value {
        self.posted_through.map_or(Value::Null, Value::Uint)
    }
    pub fn restore(value: &Value) -> Result<Self, WireError> {
        Ok(Self {
            posted_through: optional(value, Value::uint)?,
        })
    }
    /// Record only with the durable heartbeat bytes. Ring turns never clear it.
    pub fn record_committed(&mut self, cohort: u64) -> bool {
        if self.blocks_post(cohort) {
            return false;
        }
        self.posted_through = Some(cohort);
        true
    }

    /// Rollback never reopens earlier posting windows, even if they were skipped.
    pub fn blocks_post(&self, cohort: u64) -> bool {
        self.posted_through.is_some_and(|posted| cohort <= posted)
    }
}

fn optional<T>(
    value: &Value,
    restore: impl FnOnce(&Value) -> Result<T, WireError>,
) -> Result<Option<T>, WireError> {
    if *value == Value::Null {
        Ok(None)
    } else {
        restore(value).map(Some)
    }
}

#[derive(Debug, Clone)]
pub struct HeartbeatRecord {
    pub cohort: u64,
    pub boxed: VerifiedBox,
    pub received: WallTime,
    pub released: bool,
}

/// An authenticated Census body reduced to archive metadata for startup.
#[derive(Clone)]
pub struct ArchivedHeartbeat {
    boxed: VerifiedBox,
    cohort: u64,
}

impl ArchivedHeartbeat {
    pub fn verify(boxed: &VerifiedBox, cohort: u64) -> Option<Self> {
        open_heartbeat(boxed, cohort, boxed.placement().key()).ok()?;
        Some(Self {
            boxed: boxed.clone().into_archive(),
            cohort,
        })
    }
}
impl HeartbeatRecord {
    pub fn read_shelf(&self) -> Option<Shelf> {
        Shelf::cut(
            self.boxed.placement().depth().checked_sub(1)?,
            self.boxed.placement().key(),
        )
    }
}

#[derive(Debug, Default)]
pub struct CensusState {
    pub memory: HeartbeatMemory,
    open: Option<Census>,
    latest: Option<CensusResult>,
    previous: Option<CensusResult>,
    pub records: Vec<HeartbeatRecord>,
    references: Vec<([u8; 32], u64, WallTime, bool)>,
}

impl CensusState {
    pub fn latest(&self) -> Option<&CensusResult> {
        self.latest.as_ref()
    }

    pub fn previous(&self) -> Option<&CensusResult> {
        self.previous.as_ref()
    }

    pub(crate) fn read_depth(&self, network_epoch: u64) -> Option<u16> {
        let cohort = network_epoch.checked_sub(1)?;
        self.open
            .as_ref()
            .filter(|sample| sample.cohort == cohort)
            .map(|sample| sample.read_depth)
    }

    pub fn pressure(&self) -> Option<CensusPressure> {
        let latest = self.latest()?;
        let expected = self
            .previous()
            .filter(|prior| prior.read_depth == latest.read_depth)
            .map(|prior| {
                (
                    divide_depth(&prior.weighted_sum, latest.read_depth),
                    prior.shelf_keys as u64,
                )
            });
        Some(CensusPressure {
            cohort: latest.cohort,
            read_depth: latest.read_depth,
            observed_heartbeats: latest.heartbeats as u64,
            observed_shelves: latest.shelf_keys as u64,
            expected,
        })
    }

    pub fn finalize(&mut self, network_epoch: u64) -> Option<&CensusResult> {
        self.finalize_with_spacing(network_epoch)
            .map(|(result, _)| result)
    }

    pub(crate) fn finalize_with_spacing(
        &mut self,
        network_epoch: u64,
    ) -> Option<(&CensusResult, Option<(u64, NodeId)>)> {
        let end = self.open.as_ref()?.cohort.checked_add(2)?;
        if network_epoch < end {
            return None;
        }
        let sample = self.open.take()?;
        let spacing = sample.heartbeat_spacing();
        self.previous = self.latest.replace(sample.finish());
        self.latest().map(|result| (result, spacing))
    }

    pub fn observe_read(&mut self, network_epoch: u64, read: Shelf, gap_cap: u16) -> bool {
        self.observe_page(network_epoch, read, gap_cap, &[]).0
    }

    /// Count one eligible read and trial each outer-verified envelope received
    /// on that page. The caller supplies inline boxes, not retained holdings.
    /// Returns whether the page added a distinct shelf or authenticated content.
    pub fn observe_data(
        &mut self,
        network_epoch: u64,
        read: Shelf,
        gap_cap: u16,
        boxes: &[VerifiedBox],
    ) -> bool {
        let (new_shelf, new_content) = self.observe_page(network_epoch, read, gap_cap, boxes);
        new_shelf || new_content
    }

    fn observe_page(
        &mut self,
        network_epoch: u64,
        read: Shelf,
        gap_cap: u16,
        boxes: &[VerifiedBox],
    ) -> (bool, bool) {
        let Some(cohort) = network_epoch.checked_sub(1) else {
            return (false, false);
        };
        #[cfg(test)]
        page_work::record(|work| work.lookups += 1);
        if self.latest().is_some_and(|latest| cohort <= latest.cohort) {
            return (false, false);
        }
        let sample = self
            .open
            .get_or_insert_with(|| Census::new(cohort, read.depth(), gap_cap));
        // Pin the sample's original depth, including across reopen. Calendar
        // closes the previous open cohort before admitting a later one's DATA.
        if (sample.cohort, sample.read_depth) != (cohort, read.depth()) {
            return (false, false);
        }
        let key_bytes = read.key();
        let new_shelf = sample.observe_shelf(key_bytes);
        let mut seal = None;
        let mut new_content = false;
        for boxed in boxes {
            if let Ok((_, depth)) = open_heartbeat_with_key(boxed, cohort, key_bytes, &mut seal) {
                new_content |= sample.count(key_bytes, boxed.id(), depth);
            }
        }
        (new_shelf, new_content)
    }
    pub fn value(&self) -> Value {
        self.checkpoint(false)
    }
    pub(crate) fn checkpoint(&self, archive: bool) -> Value {
        Value::Array(vec![
            self.memory.value(),
            self.open.as_ref().map_or(Value::Null, Census::value),
            Value::Array(
                self.records
                    .iter()
                    .map(|record| {
                        Value::Array(vec![
                            Value::Uint(record.cohort),
                            if archive || record.boxed.is_archived() {
                                b(&record.boxed.body_hash())
                            } else {
                                b(record.boxed.bytes())
                            },
                            Value::Uint(record.received.0.as_secs()),
                            Value::Bool(record.released),
                        ])
                    })
                    .chain(
                        self.references
                            .iter()
                            .map(|(hash, cohort, receipt, released)| {
                                Value::Array(vec![
                                    Value::Uint(*cohort),
                                    b(hash),
                                    Value::Uint(receipt.0.as_secs()),
                                    Value::Bool(*released),
                                ])
                            }),
                    )
                    .collect(),
            ),
            Value::Array(vec![
                self.latest().map_or(Value::Null, CensusResult::value),
                self.previous().map_or(Value::Null, CensusResult::value),
            ]),
        ])
    }
    pub fn restore(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 4)?;
        let memory = HeartbeatMemory::restore(&fields[0])?;
        let open = optional(&fields[1], Census::restore)?;
        let results = tuple(&fields[3], 2)?;
        let latest = optional(&results[0], CensusResult::restore)?;
        let previous = optional(&results[1], CensusResult::restore)?;
        if open.as_ref().is_some_and(|sample| {
            sample.keys.is_empty()
                || latest
                    .as_ref()
                    .is_some_and(|last| sample.cohort <= last.cohort)
        }) || previous.as_ref().is_some_and(|prior| {
            latest
                .as_ref()
                .is_none_or(|last| prior.cohort >= last.cohort)
        }) {
            return Err(WireError::Schema("census sample order"));
        }
        let mut records = Vec::new();
        let mut references = Vec::new();
        for value in fields[2].array()? {
            let record = tuple(value, 4)?;
            let cohort = record[0].uint()?;
            if !memory.blocks_post(cohort) {
                return Err(WireError::Schema("heartbeat marker"));
            }
            let received = WallTime(Duration::from_secs(record[2].uint()?));
            let Value::Bool(released) = record[3] else {
                return Err(WireError::Schema("heartbeat released"));
            };
            if let Ok(hash) = record[1].fixed() {
                references.push((hash, cohort, received, released));
                continue;
            }
            let bytes = record[1].bytes()?.to_vec();
            let frame = BoxFrame::decode(&bytes)?;
            let boxed = VerifiedBox::verify(bytes, Shelf::from_placement(frame.placement))
                .map_err(|_| WireError::Schema("heartbeat outer"))?;
            open_heartbeat(&boxed, cohort, *frame.placement.key())
                .map_err(|_| WireError::Schema("heartbeat body"))?;
            records.push(HeartbeatRecord {
                cohort,
                boxed,
                received,
                released,
            });
        }
        Ok(Self {
            memory,
            open,
            latest,
            previous,
            records,
            references,
        })
    }

    pub fn restore_box_references(
        &mut self,
        now: WallTime,
        mut resolve: impl FnMut([u8; 32], WallTime) -> Option<VerifiedBox>,
    ) {
        self.restore_verified_box_references(now, |hash, cohort, received| {
            ArchivedHeartbeat::verify(&resolve(hash, received)?, cohort)
        });
    }

    /// Borrow the checkpoint's unresolved trials without transferring body custody.
    pub fn box_reference_trials(&self) -> impl Iterator<Item = ([u8; 32], u64, WallTime)> + '_ {
        self.references
            .iter()
            .map(|&(hash, cohort, received, _)| (hash, cohort, received))
    }

    pub fn restore_verified_box_references(
        &mut self,
        now: WallTime,
        mut resolve: impl FnMut([u8; 32], u64, WallTime) -> Option<ArchivedHeartbeat>,
    ) {
        for (hash, cohort, received, released) in std::mem::take(&mut self.references) {
            if crate::clock::receipt_expired(received, crate::clock::TENANT_TTL, now) {
                continue;
            }
            if let Some(proof) = resolve(hash, cohort, received)
                && proof.cohort == cohort
                && proof.boxed.body_hash() == hash
            {
                self.records.push(HeartbeatRecord {
                    cohort,
                    boxed: proof.boxed,
                    received,
                    released,
                });
            } else {
                eprintln!(
                    "airgraph: skipping missing or invalid archived census body for cohort {cohort}"
                );
            }
        }
    }

    pub(crate) fn archive_committed_bodies(&mut self) {
        for record in &mut self.records {
            if !record.boxed.is_archived() {
                record.boxed = record.boxed.clone().into_archive();
            }
        }
    }

    pub fn body_references(&self) -> BTreeSet<([u8; 32], u64)> {
        let expiry = |received: WallTime| {
            received
                .0
                .as_secs()
                .saturating_add(crate::clock::TENANT_TTL.as_secs())
        };
        self.records
            .iter()
            .map(|record| (record.boxed.body_hash(), expiry(record.received)))
            .chain(
                self.references
                    .iter()
                    .map(|(hash, _, received, _)| (*hash, expiry(*received))),
            )
            .collect()
    }
    pub fn observe_box(
        &mut self,
        network_epoch: u64,
        read: Shelf,
        boxed: &VerifiedBox,
        gap_cap: u16,
    ) -> bool {
        self.observe_page(network_epoch, read, gap_cap, std::slice::from_ref(boxed))
            .1
    }
}

#[cfg(test)]
#[test]
fn census_read_depth_is_pinned_only_until_the_next_cohort() {
    let mut state = CensusState::default();
    let old = Shelf::cut(2, [0; 32]).unwrap();
    let new = Shelf::cut(3, [0; 32]).unwrap();
    assert_eq!(state.read_depth(4), None);
    assert!(state.observe_read(4, old, 2));
    assert!(!state.observe_read(4, new, 2));
    assert_eq!(state.read_depth(4), Some(2));
    assert_eq!(state.finalize(5).unwrap().estimate(), (&[0][..], 1));
    assert_eq!(state.read_depth(5), None);
    assert!(state.observe_read(5, new, 2));
    assert_eq!(state.read_depth(5), Some(3));
}

pub fn heartbeat_moment(
    now: WallTime,
    cohort: u64,
    entropy: &mut dyn Entropy,
) -> Result<Option<WallTime>, StepError> {
    let span = airgraph_wire::v0::NETWORK_EPOCH_HOURS
        .checked_mul(3600)
        .ok_or(StepError::InvalidInput)?;
    let start = Duration::from_secs(cohort.checked_mul(span).ok_or(StepError::InvalidInput)?);
    let end = start
        .checked_add(Duration::from_secs(span))
        .ok_or(StepError::InvalidInput)?;
    if now.0 < start || now.0 >= end {
        return Ok(None);
    }
    let remaining = end.saturating_sub(now.0).as_nanos();
    if remaining <= 1 {
        return Ok(None);
    }
    let mut bytes = [0; 8];
    entropy.fill(&mut bytes).map_err(StepError::Entropy)?;
    let delay = 1 + u128::from(u64::from_be_bytes(bytes)) % (remaining - 1);
    Ok(Some(WallTime(now.0.saturating_add(Duration::from_nanos(
        u64::try_from(delay).map_err(|_| StepError::InvalidInput)?,
    )))))
}

fn entropy_array<const N: usize>(entropy: &mut dyn Entropy) -> Result<[u8; N], CryptoError> {
    let mut bytes = [0; N];
    if entropy.fill(&mut bytes).is_err() {
        bytes.zeroize();
        return Err(CryptoError::Entropy);
    }
    Ok(bytes)
}
fn heartbeat_container(reference: [u8; 32], ciphertext: Vec<u8>) -> Value {
    Value::Array(vec![
        Value::Array(vec![b(&reference), Value::Uint(0), Value::Uint(1)]),
        Value::Null,
        Value::Bytes(ciphertext),
    ])
}

pub fn make_heartbeat(
    cohort: u64,
    write_depth: u16,
    entropy: &mut dyn Entropy,
) -> Result<VerifiedBox, CryptoError> {
    if write_depth == 0 {
        return Err(CryptoError::InvalidEncoding);
    }
    let r: [u8; 16] = entropy_array(entropy)?;
    let reference = entropy_array(entropy)?;
    let stamp = hash_canonical(&Value::Array(vec![
        Value::Text("airgraph:census:v0".into()),
        Value::Uint(cohort),
        b(&r),
    ]))?;
    let placement = Shelf::cut(write_depth, stamp).ok_or(CryptoError::InvalidEncoding)?;
    let key = derive_secret(
        "airgraph:census-seal:v0",
        vec![Value::Uint(cohort), b(&placement.key())],
    )?;
    let target = airgraph_wire::schema::derive_box_geometry()
        .map_err(|_| CryptoError::InvalidEncoding)?
        .wire_piece_bytes;
    let overhead = airgraph_wire::v0::NONCE_BYTES + airgraph_wire::v0::AEAD_TAG_BYTES;
    let mut capacity = target;
    loop {
        let measured = encode_canonical(&heartbeat_container(
            reference,
            vec![0; capacity + overhead],
        ))
        .len();
        if measured == target {
            break;
        }
        if measured < target {
            return Err(CryptoError::InvalidEncoding);
        }
        capacity = capacity
            .checked_sub(measured - target)
            .ok_or(CryptoError::InvalidEncoding)?;
    }
    let mut value = Value::Array(vec![
        Value::Uint(u64::from(airgraph_wire::v0::TYPE_CENSUS)),
        Value::Uint(cohort),
        b(&r),
        Value::Uint(u64::from(write_depth)),
    ]);
    let mut plaintext = Zeroizing::new(encode_canonical(&value));
    erase_value(&mut value);
    if plaintext.len() > capacity {
        return Err(CryptoError::InvalidEncoding);
    }
    let used = plaintext.len();
    plaintext.resize(capacity, 0);
    if entropy.fill(&mut plaintext[used..]).is_err() {
        return Err(CryptoError::Entropy);
    }
    let ciphertext = aead_seal(&key, &entropy_array(entropy)?, &[], &plaintext)?;
    let wire_piece = encode_canonical(&heartbeat_container(reference, ciphertext));
    let seed = Secret::new(entropy_array(entropy)?);
    let mut frame = BoxFrame {
        outer_key: public_key(&seed),
        outer_sig: sign(&seed, &wire_piece),
        placement: placement.placement(),
        proof: [0; airgraph_wire::v0::PROOF_BYTES],
        wire_piece,
    };
    frame.proof = mine_outer_postage(&frame)?;
    VerifiedBox::verify(frame.encode(), placement)
}

pub fn open_heartbeat(
    boxed: &VerifiedBox,
    cohort: u64,
    key_bytes: NodeId,
) -> Result<([u8; 16], u16), CryptoError> {
    open_heartbeat_with_key(boxed, cohort, key_bytes, &mut None)
}

fn open_heartbeat_with_key(
    boxed: &VerifiedBox,
    cohort: u64,
    key_bytes: NodeId,
    seal: &mut Option<Result<Secret<32>, CryptoError>>,
) -> Result<([u8; 16], u16), CryptoError> {
    #[cfg(test)]
    page_work::record(|work| work.trials += 1);
    let frame = boxed
        .checked_frame()
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let container = decode_strict(frame.wire_piece()).map_err(|_| CryptoError::Authentication)?;
    let fields = tuple(&container, 3).map_err(|_| CryptoError::InvalidEncoding)?;
    let frag = tuple(&fields[0], 3).map_err(|_| CryptoError::InvalidEncoding)?;
    frag[0]
        .fixed::<32>()
        .map_err(|_| CryptoError::InvalidEncoding)?;
    if frag[1].uint().map_err(|_| CryptoError::InvalidEncoding)? != 0
        || frag[2].uint().map_err(|_| CryptoError::InvalidEncoding)? != 1
        || fields[1] != Value::Null
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let key = seal
        .get_or_insert_with(|| {
            #[cfg(test)]
            page_work::record(|work| work.derivations += 1);
            derive_secret(
                "airgraph:census-seal:v0",
                vec![Value::Uint(cohort), b(&key_bytes)],
            )
        })
        .as_ref()
        .map_err(|error| *error)?;
    let plaintext = aead_open(
        key,
        &[],
        fields[2]
            .bytes()
            .map_err(|_| CryptoError::InvalidEncoding)?,
    )?;
    let (value, _) =
        decode_padded_one(plaintext.as_slice()).map_err(|_| CryptoError::InvalidEncoding)?;
    if validate_object(&value).map_err(|_| CryptoError::InvalidEncoding)?
        != airgraph_wire::v0::TYPE_CENSUS
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let fields = value.array().map_err(|_| CryptoError::InvalidEncoding)?;
    if fields[1].uint().map_err(|_| CryptoError::InvalidEncoding)? != cohort {
        return Err(CryptoError::Authentication);
    }
    let r = fields[2]
        .fixed::<16>()
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let depth = u16::try_from(fields[3].uint().map_err(|_| CryptoError::InvalidEncoding)?)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let stamp = hash_canonical(&Value::Array(vec![
        Value::Text("airgraph:census:v0".into()),
        Value::Uint(cohort),
        b(&r),
    ]))?;
    if Shelf::cut(depth, stamp).map(Shelf::key) != Some(key_bytes) {
        return Err(CryptoError::Authentication);
    }
    Ok((r, depth))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn census_spacing_reports_distinct_count_and_largest_content_id() {
        let key = [0; 32];
        let low = [0x7f; 32];
        let mut largest = [0; 32];
        largest[0] = 0x80;
        let mut sample = Census::new(3, 1, 2);
        assert_eq!(sample.heartbeat_spacing(), None);
        assert!(sample.observe_shelf(key));
        assert!(sample.count(key, low, 1));
        assert_eq!(sample.heartbeat_spacing(), Some((1, low)));
        assert!(sample.count(key, largest, 1));
        assert!(sample.count(key, [0x07; 32], 1));
        assert!(!sample.count(key, largest, 1));
        assert_eq!(sample.heartbeat_spacing(), Some((3, largest)));
    }

    #[test]
    fn pressure_summary_keeps_exact_unweighted_count() {
        let mut census = CensusState::default();
        let shelf = Shelf::cut(205, [0; 32]).unwrap();
        assert!(census.observe_read(4, shelf, 2));
        let sample = census.open.as_mut().unwrap();
        assert!(sample.count(shelf.key(), [2; 32], 205));
        assert!(sample.count(shelf.key(), [3; 32], 211));
        let result = census.finalize(5).unwrap();
        let durable = result.value();
        assert_eq!(
            durable.array().unwrap().get(4),
            Some(&Value::Uint(2)),
            "finalized pressure needs the actual count, not the weighted estimate"
        );
        assert_eq!(census.pressure().unwrap().expected, None);
        let mut census = CensusState::restore(&census.value()).unwrap();
        assert!(census.observe_read(5, shelf, 2));
        let sample = census.open.as_mut().unwrap();
        assert!(sample.count(shelf.key(), [4; 32], 205));
        census.finalize(6).unwrap();
        assert_eq!(
            census.pressure(),
            Some(CensusPressure {
                cohort: 4,
                read_depth: 205,
                observed_heartbeats: 1,
                observed_shelves: 1,
                expected: Some((vec![5], 1)),
            })
        );
        let other_depth = Shelf::cut(206, [0; 32]).unwrap();
        assert!(census.observe_read(6, other_depth, 2));
        census.finalize(7).unwrap();
        let pressure = census.pressure().unwrap();
        assert_eq!(
            (pressure.observed_heartbeats, pressure.observed_shelves),
            (0, 1)
        );
        assert_eq!(pressure.expected, None);
    }

    #[test]
    fn never_combines_depths_and_remembers_heartbeat_across_ring_turns() {
        let mut census = CensusState::default();
        assert!(census.observe_read(4, Shelf::cut(4, [0; 32]).unwrap(), 2));
        assert!(!census.observe_read(4, Shelf::cut(5, [0; 32]).unwrap(), 2));
        let sample = census.open.as_mut().unwrap();
        assert!(sample.count([0; 32], [2; 32], 8));
        assert!(!sample.count([0; 32], [2; 32], 8));
        let result = census.finalize(5).unwrap();
        assert_eq!(result.read_depth, 4);
        assert_eq!(result.estimate(), (&[64][..], 1));
        let mut memory = HeartbeatMemory::default();
        assert!(memory.record_committed(3));
        assert!(!memory.record_committed(3));
        assert!(memory.blocks_post(3));
    }
    #[test]
    fn weights_cover_full_protocol_depth_and_carry_without_machine_word_caps() {
        let mut weight = Weight::default();
        weight.add_power(256);
        weight.add_power(256);
        weight.add_power(0);
        let mut expected = vec![0; 33];
        expected[0] = 2;
        expected[32] = 1;
        assert_eq!(weight.bytes(), expected);
        assert_eq!(Weight::restore(&expected).unwrap().bytes(), expected);
        assert!(Weight::restore(&[0, 1]).is_err());
    }
}
