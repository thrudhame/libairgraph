//! Held-shelf state. Receipt TTL and union-in are independent of ring identity.
use crate::contract::WallTime;
use crate::seats::{NodeId, padded_prefix};
use airgraph_crypto::{
    CryptoError,
    digest::{body_hash, verify_outer_postage},
};
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{BoxFrame, b, tuple};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;

mod shelf_membership;
#[cfg(test)]
pub(crate) use shelf_membership::work as shelf_fingerprint_work;
pub(crate) use shelf_membership::{ReaderMembership, ReaderProjection};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Shelf {
    depth: u16,
    key: NodeId,
}

impl Shelf {
    pub fn from_placement(placement: airgraph_wire::schema::Placement) -> Self {
        Self {
            depth: placement.depth(),
            key: *placement.key(),
        }
    }
    pub fn placement(self) -> airgraph_wire::schema::Placement {
        airgraph_wire::schema::Placement::new(self.key, self.depth).expect("normalized shelf")
    }
    pub fn new(depth: u16, key: NodeId) -> Option<Self> {
        (padded_prefix(&key, depth)? == key).then_some(Self { depth, key })
    }
    pub fn cut(depth: u16, key: NodeId) -> Option<Self> {
        Some(Self {
            depth,
            key: padded_prefix(&key, depth)?,
        })
    }
    pub fn depth(self) -> u16 {
        self.depth
    }
    pub fn key(self) -> NodeId {
        self.key
    }
    pub(crate) fn value(self) -> Value {
        Value::Array(vec![Value::Uint(u64::from(self.depth)), b(&self.key)])
    }
    pub(crate) fn from_value(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 2)?;
        let depth = u16::try_from(fields[0].uint()?).map_err(|_| WireError::Schema("depth"))?;
        Self::new(depth, fields[1].fixed()?).ok_or(WireError::Schema("padded shelf"))
    }
    /// SPEC paid-prefix check has deliberately NO placement-depth comparison.
    pub fn covers(self, placement: Self) -> bool {
        padded_prefix(&placement.key, self.depth) == Some(self.key)
    }
    pub fn ancestors(self, minimum: u16) -> Vec<Self> {
        if minimum > self.depth {
            return Vec::new();
        }
        (minimum..=self.depth)
            .rev()
            .map(|depth| Self::cut(depth, self.key).expect("valid shallower depth"))
            .collect()
    }
}

#[cfg(test)]
#[test]
fn shelf_codec_rejects_a_nonzero_padding_bit() {
    let shelf = Shelf::cut(9, [0xff; 32]).unwrap();
    assert_eq!(Shelf::from_value(&shelf.value()).unwrap(), shelf);
    assert!(Shelf::from_value(&Value::Array(vec![Value::Uint(9), b(&[0xff; 32])])).is_err());
}

/// Compact expiry-only memory of boxes evicted after custody on a shelf.
type DroppedShelves = BTreeMap<Shelf, BTreeMap<NodeId, WallTime>>;

#[derive(Clone, Debug, Default)]
pub struct DroppedBoxes(Arc<DroppedShelves>);

impl DroppedBoxes {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn record_dropped(&mut self, paid: Shelf, id: NodeId, expires: WallTime) {
        // Keep the existing record shape. Full depth identifies the complete
        // padded paid key; legacy entries only identify a custody prefix.
        let key = Shelf::cut(256, paid.key()).expect("full paid key");
        let entry = Arc::make_mut(&mut self.0)
            .entry(key)
            .or_default()
            .entry(id)
            .or_insert(expires);
        *entry = (*entry).max(expires);
    }

    pub(crate) fn live_under(
        &self,
        shelf: Shelf,
        now: WallTime,
    ) -> impl Iterator<Item = (NodeId, WallTime)> + '_ {
        self.0
            .iter()
            .filter(move |(key, _)| shelf.depth() <= key.depth() && shelf.covers(**key))
            .flat_map(|(_, ids)| ids)
            .filter_map(move |(&id, &expires)| (expires > now).then_some((id, expires)))
    }

    pub(crate) fn next_expiry(&self) -> Option<WallTime> {
        self.0.values().flat_map(BTreeMap::values).copied().min()
    }

    pub(crate) fn prune_dropped(&mut self, now: WallTime) -> bool {
        if self.next_expiry().is_none_or(|expires| expires > now) {
            return false;
        }
        Arc::make_mut(&mut self.0).retain(|_, ids| {
            ids.retain(|_, expires| *expires > now);
            !ids.is_empty()
        });
        true
    }

    pub(crate) fn value(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .map(|(&shelf, ids)| {
                    Value::Array(vec![
                        shelf.value(),
                        Value::Array(
                            ids.iter()
                                .map(|(id, expires)| {
                                    Value::Array(vec![b(id), Value::Uint(expires.0.as_secs())])
                                })
                                .collect(),
                        ),
                    ])
                })
                .collect(),
        )
    }

    pub(crate) fn restore(value: &Value) -> Result<Self, WireError> {
        let mut shelves = BTreeMap::new();
        for row in value.array()? {
            let [shelf, ids] = tuple(row, 2)? else {
                unreachable!("checked dropped shelf tuple")
            };
            let mut dropped = BTreeMap::new();
            for row in ids.array()? {
                let [id, expires] = tuple(row, 2)? else {
                    unreachable!("checked dropped box tuple")
                };
                let expires = WallTime(Duration::from_secs(expires.uint()?));
                if dropped.insert(id.fixed()?, expires).is_some() {
                    return Err(WireError::Schema("duplicate dropped box"));
                }
            }
            if dropped.is_empty() || shelves.insert(Shelf::from_value(shelf)?, dropped).is_some() {
                return Err(WireError::Schema("empty or duplicate dropped shelf"));
            }
        }
        Ok(Self(Arc::new(shelves)))
    }
}

/// Inline bytes carry proof of their exact outer envelope. An archived box
/// is only a descriptor; its metadata alone establishes no receive proof.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(test), derive(Clone))]
pub struct VerifiedBox {
    id: NodeId,
    placement: Shelf,
    hash: [u8; 32],
    body: BoxBody,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BoxBody {
    Checked(Arc<Vec<u8>>),
    Archived(usize),
    #[cfg(test)]
    Fixture(Arc<Vec<u8>>),
}

/// A temporary parsed view for all seal trials of one checked work item.
/// No scanner or inventory retains this outer frame.
pub(crate) struct CheckedFrame(BoxFrame);

impl CheckedFrame {
    pub(crate) fn wire_piece(&self) -> &[u8] {
        &self.0.wire_piece
    }

    fn verify(bytes: &[u8], shelf: Option<Shelf>) -> Result<(Self, NodeId), CryptoError> {
        let frame = BoxFrame::decode(bytes).map_err(|_| CryptoError::InvalidEncoding)?;
        let requested = shelf.map_or(frame.placement, Shelf::placement);
        #[cfg(test)]
        verify_box_work::record(|work| work.outer += 1);
        let id = verify_outer_postage(&frame, &requested)?;
        Ok((Self(frame), id))
    }

    pub(crate) fn verify_original(bytes: &[u8], hash: [u8; 32]) -> Result<Self, CryptoError> {
        if body_hash(bytes) != hash {
            return Err(CryptoError::Authentication);
        }
        Self::verify(bytes, None).map(|(frame, _)| frame)
    }
}

#[derive(Debug)]
pub(crate) enum BoxReadError {
    Bytes,
    Outer,
    Metadata,
}

#[cfg(test)]
impl Clone for VerifiedBox {
    fn clone(&self) -> Self {
        get_serving_work::record(|work| work.descriptor_clones += 1);
        Self {
            body: self.body.clone(),
            ..*self
        }
    }
}

#[cfg(test)]
pub(crate) mod get_serving_work {
    use std::cell::RefCell;

    #[derive(Debug, Default)]
    pub(crate) struct Work {
        pub descriptor_clones: usize,
        pub projected: usize,
        pub serving_hashes: usize,
        pub known_ids_copied: usize,
        pub archive_rebuilds: usize,
        pub shuffled_ids: usize,
        pub selected: Vec<crate::seats::NodeId>,
    }

    thread_local! {
        static WORK: RefCell<Option<Work>> = const { RefCell::new(None) };
    }

    pub(crate) fn record(f: impl FnOnce(&mut Work)) {
        WORK.with_borrow_mut(|work| {
            if let Some(work) = work {
                f(work);
            }
        });
    }

    pub(crate) fn observe<T>(f: impl FnOnce() -> T) -> (T, Work) {
        WORK.with_borrow_mut(|work| assert!(work.replace(Work::default()).is_none()));
        let result = f();
        (result, WORK.with_borrow_mut(|work| work.take().unwrap()))
    }
}

pub type ReadBoxBody<'a> = dyn FnMut([u8; 32]) -> Option<Vec<u8>> + 'a;

#[cfg(test)]
pub(crate) mod merge_membership_work {
    use std::cell::Cell;

    thread_local! {
        static WORK: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    }

    pub(crate) fn record(id_reads: usize, rows_collected: usize) {
        if let Some((reads, rows)) = WORK.get() {
            WORK.set(Some((reads + id_reads, rows + rows_collected)));
        }
    }

    pub(crate) fn observe<T>(f: impl FnOnce() -> T) -> (T, (usize, usize)) {
        assert!(WORK.replace(Some((0, 0))).is_none());
        let result = f();
        (result, WORK.take().unwrap())
    }
}

#[cfg(test)]
pub(crate) mod verify_box_work {
    use std::cell::Cell;

    #[derive(Default, Debug, Clone, Copy)]
    pub(crate) struct Work {
        pub outer: usize,
        pub seals: usize,
    }

    thread_local! { static WORK: Cell<Work> = const { Cell::new(Work { outer: 0, seals: 0 }) }; }

    pub(crate) fn record(f: impl FnOnce(&mut Work)) {
        WORK.with(|work| {
            let mut counts = work.get();
            f(&mut counts);
            work.set(counts);
        });
    }

    pub(crate) fn take() -> Work {
        WORK.take()
    }
}

impl VerifiedBox {
    pub fn verify(bytes: Vec<u8>, shelf: Shelf) -> Result<Self, CryptoError> {
        let (frame, id) = CheckedFrame::verify(&bytes, Some(shelf))?;
        Ok(Self {
            id,
            placement: Shelf::from_placement(frame.0.placement),
            hash: body_hash(&bytes),
            body: BoxBody::Checked(Arc::new(bytes)),
        })
    }
    #[cfg(test)]
    pub(crate) fn inline(id: NodeId, placement: Shelf, bytes: Vec<u8>) -> Self {
        Self {
            id,
            placement,
            hash: body_hash(&bytes),
            body: BoxBody::Fixture(Arc::new(bytes)),
        }
    }
    pub fn id(&self) -> NodeId {
        #[cfg(test)]
        merge_membership_work::record(1, 0);
        self.id
    }
    pub fn placement(&self) -> Shelf {
        self.placement
    }
    pub fn bytes(&self) -> &[u8] {
        match &self.body {
            BoxBody::Checked(bytes) => bytes,
            #[cfg(test)]
            BoxBody::Fixture(bytes) => bytes,
            BoxBody::Archived(_) => panic!("archived box requires a body read"),
        }
    }
    #[cfg(test)]
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        match self.body {
            BoxBody::Checked(bytes) | BoxBody::Fixture(bytes) => Arc::unwrap_or_clone(bytes),
            BoxBody::Archived(_) => panic!("archived box requires a body read"),
        }
    }
    pub fn body_hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn into_archive(self) -> Self {
        if self.is_archived() {
            return self;
        }
        self.archive_descriptor()
    }
    pub(crate) fn archive_descriptor(&self) -> Self {
        Self::archive_reference(self.id, self.placement, self.body_hash(), self.byte_len())
    }
    pub(crate) fn archive_reference(
        id: NodeId,
        placement: Shelf,
        hash: [u8; 32],
        len: usize,
    ) -> Self {
        Self {
            id,
            placement,
            hash,
            body: BoxBody::Archived(len),
        }
    }
    pub fn is_archived(&self) -> bool {
        matches!(self.body, BoxBody::Archived(_))
    }
    pub(crate) fn byte_len(&self) -> usize {
        match self.body {
            BoxBody::Archived(len) => len,
            _ => self.bytes().len(),
        }
    }
    pub(crate) fn materialize(&self, read: &mut ReadBoxBody<'_>) -> Result<Self, BoxReadError> {
        let BoxBody::Archived(len) = self.body else {
            return Ok(self.clone());
        };
        let (bytes, _) = self.read_checked_frame(len, read)?;
        Ok(Self {
            body: BoxBody::Checked(Arc::new(bytes)),
            ..*self
        })
    }

    pub(crate) fn checked_frame(&self) -> Result<CheckedFrame, BoxReadError> {
        if let BoxBody::Checked(bytes) = &self.body {
            // Same immutable bytes checked at ingress; parse for this work
            // item without storing another copy of the ciphertext in custody.
            return BoxFrame::decode(bytes)
                .map(CheckedFrame)
                .map_err(|_| BoxReadError::Outer);
        }
        Err(BoxReadError::Outer)
    }

    pub(crate) fn open_frame(
        &self,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<CheckedFrame, BoxReadError> {
        match self.body {
            BoxBody::Archived(len) => self.read_checked_frame(len, read).map(|(_, frame)| frame),
            _ => self.checked_frame(),
        }
    }

    fn read_checked_frame(
        &self,
        len: usize,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<(Vec<u8>, CheckedFrame), BoxReadError> {
        let bytes = self
            .read_archived_body(len, read)
            .ok_or(BoxReadError::Bytes)?;
        // Decode/verify against its recorded prefix; match the full padded
        // placement as well. A matching short ID or prefix is not custody.
        let (frame, id) =
            CheckedFrame::verify(&bytes, Some(self.placement)).map_err(|_| BoxReadError::Outer)?;
        if id != self.id || Shelf::from_placement(frame.0.placement) != self.placement {
            return Err(BoxReadError::Metadata);
        }
        Ok((bytes, frame))
    }

    pub(crate) fn read_body(&self, read: &mut ReadBoxBody<'_>) -> Option<Vec<u8>> {
        match self.body {
            BoxBody::Archived(len) => self.read_archived_body(len, read),
            _ => Some(self.bytes().to_vec()),
        }
    }

    fn read_archived_body(&self, len: usize, read: &mut ReadBoxBody<'_>) -> Option<Vec<u8>> {
        let bytes = read(self.hash)?;
        (bytes.len() == len && body_hash(&bytes) == self.hash).then_some(bytes)
    }

    /// Transport between core and its persistence adapter. Archived rows
    /// carry metadata; newly admitted rows carry their incoming bytes.
    pub(crate) fn transfer_value(&self) -> Value {
        match self.body {
            BoxBody::Archived(len) => Value::Array(vec![
                b(&self.id),
                self.placement.value(),
                b(&self.hash),
                Value::Uint(len as u64),
            ]),
            _ => b(self.bytes()),
        }
    }

    pub(crate) fn transfer_restore(value: &Value, shelf: Shelf) -> Result<Self, WireError> {
        if let Value::Bytes(bytes) = value {
            return Self::verify(bytes.clone(), shelf).map_err(|_| WireError::Schema("held box"));
        }
        let fields = tuple(value, 4)?;
        let placement = Shelf::from_value(&fields[1])?;
        if !shelf.covers(placement) {
            return Err(WireError::Schema("held prefix"));
        }
        Ok(Self::archive_reference(
            fields[0].fixed()?,
            placement,
            fields[2].fixed()?,
            usize::try_from(fields[3].uint()?).map_err(|_| WireError::ResourceLimit)?,
        ))
    }
}

#[cfg(test)]
#[test]
fn p3_verify_box_descriptor_never_grants_proof_for_length_hash_id_or_prefix() {
    use crate::contract::{Entropy, EntropyError};

    struct Sequence(u64);
    impl Entropy for Sequence {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            for chunk in bytes.chunks_mut(32) {
                self.0 += 1;
                let hash = body_hash(&self.0.to_be_bytes());
                chunk.copy_from_slice(&hash[..chunk.len()]);
            }
            Ok(())
        }
    }

    let boxed = crate::census::make_heartbeat(0, 4, &mut Sequence(0)).unwrap();
    let full = boxed.placement();
    let shorter = Shelf::cut(full.depth() - 1, full.key()).unwrap();
    let mut other_key = full.key();
    other_key[0] ^= 0x80;
    let wrong_prefix = Shelf::cut(full.depth(), other_key).unwrap();
    let shelf = Shelf::cut(0, [0; 32]).unwrap();
    let bytes = boxed.bytes();
    let hash = boxed.body_hash();
    let id = boxed.id();
    let exact = boxed.archive_descriptor();
    let mut bad_signature = BoxFrame::decode(bytes).unwrap();
    bad_signature.outer_sig[0] ^= 1;
    let bad_signature = bad_signature.encode();
    verify_box_work::take();
    assert!(exact.checked_frame().is_err());
    assert!(matches!(
        exact.materialize(&mut |_| None),
        Err(BoxReadError::Bytes)
    ));
    assert!(matches!(
        exact.open_frame(&mut |_| Some(bad_signature.clone())),
        Err(BoxReadError::Bytes)
    ));
    assert!(matches!(
        VerifiedBox::archive_reference(id, full, hash, bytes.len() - 1)
            .open_frame(&mut |_| Some(bytes.to_vec())),
        Err(BoxReadError::Bytes)
    ));
    assert_eq!(verify_box_work::take().outer, 0);

    for (descriptor, readback, metadata) in [
        (
            VerifiedBox::archive_reference([9; 32], full, hash, bytes.len()),
            bytes,
            true,
        ),
        (
            VerifiedBox::archive_reference(id, shorter, hash, bytes.len()),
            bytes,
            true,
        ),
        (
            VerifiedBox::archive_reference(id, wrong_prefix, hash, bytes.len()),
            bytes,
            false,
        ),
        (
            VerifiedBox::archive_reference(id, full, body_hash(&bad_signature), bytes.len()),
            bad_signature.as_slice(),
            false,
        ),
    ] {
        let restored = VerifiedBox::transfer_restore(&descriptor.transfer_value(), shelf).unwrap();
        assert!(restored.checked_frame().is_err());
        let hydrated = restored.materialize(&mut |requested| {
            assert_eq!(requested, body_hash(readback));
            Some(readback.to_vec())
        });
        assert!(
            matches!(hydrated, Err(BoxReadError::Metadata)) && metadata
                || matches!(hydrated, Err(BoxReadError::Outer)) && !metadata
        );
        assert_eq!(verify_box_work::take().outer, 1);
    }
    assert!(VerifiedBox::transfer_restore(&b(&bad_signature), shelf).is_err());
    assert!(VerifiedBox::verify(bytes.to_vec(), wrong_prefix).is_err());
    assert_eq!(verify_box_work::take().outer, 2);

    let materialized = exact.materialize(&mut |_| Some(bytes.to_vec())).unwrap();
    assert_eq!(materialized, boxed);
    assert_eq!(verify_box_work::take().outer, 1);
    assert!(materialized.clone().checked_frame().is_ok());
    assert_eq!(verify_box_work::take().outer, 0);
}

/// One actual tenant reference, not a wire arrival or a serving observation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TenantOwner {
    pub(crate) paid: Shelf,
    pub(crate) id: NodeId,
}

impl From<&VerifiedBox> for TenantOwner {
    fn from(boxed: &VerifiedBox) -> Self {
        Self {
            paid: boxed.placement(),
            id: boxed.id(),
        }
    }
}

#[derive(Debug, Clone)]
struct HeldOwners {
    // Durable references are in admission order, even across backwards wall
    // samples. The first surviving reference owns the usage charge.
    first_order: u64,
    first: VerifiedBox,
    additional: BTreeMap<u64, VerifiedBox>,
}

impl HeldOwners {
    fn iter(&self) -> impl Iterator<Item = &VerifiedBox> {
        std::iter::once(&self.first).chain(self.additional.values())
    }

    fn covering(&self, shelf: Shelf) -> Option<&VerifiedBox> {
        self.iter().find(|owner| shelf.covers(owner.placement))
    }

    fn expire_due(
        &mut self,
        due: &BTreeSet<u64>,
        removed: &mut impl FnMut(TenantOwner),
    ) -> Option<(usize, Option<usize>)> {
        // B25 reports due additional references in admission order, then
        // the due primary if any, with exactly one callback for each.
        for order in due.iter().filter(|&&order| order != self.first_order) {
            let boxed = self.additional.remove(order).expect("indexed tenant owner");
            removed((&boxed).into());
        }
        if !due.contains(&self.first_order) {
            return None;
        }
        removed((&self.first).into());
        let old = self.first.byte_len();
        let new = self.additional.pop_first().map(|(order, boxed)| {
            self.first_order = order;
            self.first = boxed;
            self.first.byte_len()
        });
        Some((old, new))
    }
}

#[derive(Debug, Clone)]
pub struct Tenant {
    shelf: Shelf,
    ttl: Duration,
    capacity: usize,
    used: usize,
    boxes: BTreeMap<NodeId, HeldOwners>,
    due: BTreeSet<(WallTime, NodeId, u64)>,
    next_owner: u64,
    pulling: bool,
    dirty: bool,
    one_more: bool,
    wake_fingerprints: HashSet<[u8; 16]>,
    withheld: HashSet<NodeId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeResult {
    pub new_boxes: usize,
    pub rejected: usize,
}

impl Tenant {
    pub fn new(shelf: Shelf, ttl: Duration, capacity: usize) -> Self {
        Self {
            shelf,
            ttl,
            capacity,
            used: 0,
            boxes: BTreeMap::new(),
            due: BTreeSet::new(),
            next_owner: 0,
            pulling: false,
            dirty: false,
            one_more: false,
            wake_fingerprints: HashSet::new(),
            withheld: HashSet::new(),
        }
    }
    pub fn shelf(&self) -> Shelf {
        self.shelf
    }
    pub(crate) fn available_bytes(&self) -> usize {
        self.capacity.saturating_sub(self.used)
    }
    pub fn ids(&self) -> Vec<NodeId> {
        #[cfg(test)]
        merge_membership_work::record(0, self.boxes.len());
        self.boxes.keys().copied().collect()
    }
    pub(crate) fn contains_id(&self, id: &NodeId) -> bool {
        self.boxes.contains_key(id)
    }
    pub(crate) fn primary_is(&self, boxed: &VerifiedBox) -> bool {
        self.boxes
            .get(&boxed.id)
            .is_some_and(|held| &held.first == boxed)
    }
    pub(crate) fn holds_exact(&self, boxed: &VerifiedBox) -> bool {
        self.boxes.get(&boxed.id()).is_some_and(|held| {
            held.iter()
                .any(|owner| owner.body_hash() == boxed.body_hash())
        })
    }
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.boxes.is_empty()
    }
    pub fn boxes(&self) -> Vec<&VerifiedBox> {
        #[cfg(test)]
        merge_membership_work::record(0, self.boxes.len());
        self.boxes.values().map(|held| &held.first).collect()
    }
    pub fn serve_prefix(&self, shelf: Shelf) -> Vec<&VerifiedBox> {
        self.boxes
            .values()
            .filter_map(|held| held.covering(shelf))
            .collect()
    }
    pub fn visible_prefix(&self, shelf: Shelf) -> Vec<&VerifiedBox> {
        self.visible_members(shelf).collect()
    }
    pub(crate) fn visible_members(&self, shelf: Shelf) -> impl Iterator<Item = &VerifiedBox> {
        self.boxes
            .iter()
            .filter_map(move |(id, held)| self.visible_owner(shelf, id, held))
    }
    pub(crate) fn visible_member(&self, shelf: Shelf, id: &NodeId) -> Option<&VerifiedBox> {
        self.visible_owner(shelf, id, self.boxes.get(id)?)
    }
    fn visible_owner<'a>(
        &self,
        shelf: Shelf,
        id: &NodeId,
        held: &'a HeldOwners,
    ) -> Option<&'a VerifiedBox> {
        if self.withheld.contains(id) {
            return None;
        }
        held.covering(shelf)
    }
    /// Caller chooses a random subset of this actual merge, with no author or
    /// stream inspection. This optional live cover choice is not secret state.
    pub fn withhold_boxes(&mut self, ids: &[NodeId]) {
        self.withhold_with_owners(ids, |_| {});
    }

    pub(crate) fn withhold_with_owners(
        &mut self,
        ids: &[NodeId],
        mut hidden: impl FnMut(TenantOwner),
    ) {
        for id in ids {
            if let Some(held) = self.boxes.get(id)
                && self.withheld.insert(*id)
            {
                for boxed in held.iter() {
                    hidden(boxed.into());
                }
            }
        }
    }
    pub fn release_withheld(&mut self) {
        self.release_with_owners(|_| {});
    }

    pub(crate) fn release_with_owners(&mut self, mut shown: impl FnMut(TenantOwner)) {
        for id in self.withheld.drain() {
            for boxed in self.boxes[&id].iter() {
                shown(boxed.into());
            }
        }
    }
    pub(crate) fn restore_owner(
        &mut self,
        box_bytes: VerifiedBox,
        received: WallTime,
        mut added: impl FnMut(TenantOwner),
    ) {
        if self.boxes.contains_key(&box_bytes.id()) {
            if self.shelf.covers(box_bytes.placement) {
                self.admit_owner(box_bytes, received, &mut added);
            }
        } else {
            self.merge_with_owners(vec![box_bytes], received, added);
        }
    }

    pub fn merge_verified(&mut self, boxes: Vec<VerifiedBox>, now: WallTime) -> MergeResult {
        self.merge_with_owners(boxes, now, |_| {})
    }

    pub(crate) fn merge_with_owners(
        &mut self,
        boxes: Vec<VerifiedBox>,
        now: WallTime,
        mut added: impl FnMut(TenantOwner),
    ) -> MergeResult {
        let mut result = MergeResult {
            new_boxes: 0,
            rejected: 0,
        };
        for box_bytes in boxes {
            if !self.shelf.covers(box_bytes.placement) {
                result.rejected += 1;
                continue;
            }
            if self.boxes.contains_key(&box_bytes.id) {
                continue;
            }
            if box_bytes.byte_len() > self.capacity.saturating_sub(self.used) {
                result.rejected += 1;
                continue;
            }
            self.used += box_bytes.byte_len();
            self.admit_owner(box_bytes, now, &mut added);
            result.new_boxes += 1;
        }
        result
    }

    fn admit_owner(
        &mut self,
        boxed: VerifiedBox,
        received: WallTime,
        added: &mut impl FnMut(TenantOwner),
    ) {
        let owner = (&boxed).into();
        let id = boxed.id();
        let order = self.next_owner;
        self.next_owner = order.checked_add(1).expect("tenant owner ordinal");
        match self.boxes.entry(id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(HeldOwners {
                    first_order: order,
                    first: boxed,
                    additional: BTreeMap::new(),
                });
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                slot.get_mut().additional.insert(order, boxed);
            }
        }
        self.due
            .insert((WallTime(received.0.saturating_add(self.ttl)), id, order));
        added(owner);
    }

    pub(crate) fn next_expiry(&self) -> Option<WallTime> {
        self.due.first().map(|&(expiry, _, _)| expiry)
    }

    pub(crate) fn remove_exact_owner(
        &mut self,
        id: NodeId,
        hash: [u8; 32],
        expiry: WallTime,
        mut removed: impl FnMut(TenantOwner),
    ) -> bool {
        self.remove_owner_in(id, hash, expiry, expiry, &mut removed)
    }

    pub(crate) fn remove_archive_owner(
        &mut self,
        id: NodeId,
        hash: [u8; 32],
        expiry: u64,
        removed: impl FnMut(TenantOwner),
    ) -> bool {
        // Archive headers have second precision; in-memory admission keeps
        // the sub-second sample. Do not match a different expiry second.
        let earliest = WallTime(Duration::from_secs(expiry));
        let latest = WallTime(Duration::new(expiry, 999_999_999));
        self.remove_owner_in(id, hash, earliest, latest, removed)
    }

    fn remove_owner_in(
        &mut self,
        id: NodeId,
        hash: [u8; 32],
        earliest: WallTime,
        latest: WallTime,
        mut removed: impl FnMut(TenantOwner),
    ) -> bool {
        let Some(held) = self.boxes.get_mut(&id) else {
            return false;
        };
        let Some(&(expiry, _, order)) = self
            .due
            .range((earliest, id, 0)..=(latest, id, u64::MAX))
            .filter(|(_, candidate, _)| *candidate == id)
            .find(|&&(_, _, order)| {
                let owner = if order == held.first_order {
                    Some(&held.first)
                } else {
                    held.additional.get(&order)
                };
                owner.is_some_and(|boxed| boxed.body_hash() == hash)
            })
        else {
            return false;
        };
        self.due.remove(&(expiry, id, order));
        if let Some((old, new)) = held.expire_due(&[order].into(), &mut removed) {
            self.used -= old;
            if let Some(new) = new {
                self.used += new;
            } else {
                self.boxes.remove(&id);
                self.withheld.remove(&id);
            }
        }
        true
    }

    pub fn expire(&mut self, now: WallTime) {
        self.expire_with_owners(now, |_| {});
    }

    pub(crate) fn expire_with_owners(
        &mut self,
        now: WallTime,
        mut removed: impl FnMut(TenantOwner),
    ) {
        let mut by_id = BTreeMap::<_, BTreeSet<_>>::new();
        while self.next_expiry().is_some_and(|expiry| expiry <= now) {
            let (_, id, order) = self.due.pop_first().expect("due tenant owner");
            #[cfg(test)]
            crate::expiry_work::visit(|w| &mut w.tenant);
            by_id.entry(id).or_default().insert(order);
        }
        for (id, due) in by_id {
            let held = self.boxes.get_mut(&id).expect("indexed tenant box");
            if let Some((old, new)) = held.expire_due(&due, &mut removed) {
                self.used -= old;
                if let Some(new) = new {
                    self.used += new;
                } else {
                    self.boxes.remove(&id);
                    self.withheld.remove(&id);
                }
            }
        }
    }
    pub fn offer_wake(&mut self, shelf: Shelf, fingerprint: [u8; 16]) -> bool {
        if shelf != self.shelf || !self.wake_fingerprints.insert(fingerprint) {
            return false;
        }
        self.dirty = true;
        if self.pulling {
            self.one_more = true;
            false
        } else {
            self.begin_pull();
            true
        }
    }
    pub fn begin_pull(&mut self) {
        self.pulling = true;
        self.dirty = false;
    }
    pub fn finish_pull(&mut self) -> bool {
        self.pulling = false;
        let again = std::mem::take(&mut self.one_more);
        if again {
            self.begin_pull();
        }
        again
    }
    pub fn retire_identity(&mut self) {
        self.pulling = false;
        self.one_more = false;
        self.wake_fingerprints.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p3_ordered_expiry_preserves_b25_owner_order_and_primary_bytes() {
        let shelf = Shelf::new(0, [0; 32]).unwrap();
        let paid = |byte| Shelf::cut(8, [byte; 32]).unwrap();
        let time = |second| WallTime(Duration::from_secs(second));
        let mut tenant = Tenant::new(shelf, Duration::from_secs(10), 10);
        let mut admitted = Vec::new();
        for (byte, len, received) in [(1, 2, 4), (2, 7, 2), (3, 8, 6), (4, 9, 5)] {
            tenant.restore_owner(
                VerifiedBox::inline([1; 32], paid(byte), vec![byte; len]),
                time(received),
                |owner| {
                    admitted.push(owner.paid);
                },
            );
        }
        tenant.withhold_boxes(&[[1; 32]]);
        assert_eq!(admitted, [paid(1), paid(2), paid(3), paid(4)]);
        assert_eq!(tenant.used, 2);
        let mut removed = Vec::new();
        crate::expiry_work::take();
        for (second, due, used, first, visits) in [
            (11, vec![], 2, Some(paid(1)), 0),
            (12, vec![paid(2)], 2, Some(paid(1)), 1),
            (15, vec![paid(4), paid(1)], 8, Some(paid(3)), 2),
            (16, vec![paid(3)], 0, None, 1),
        ] {
            tenant.expire_with_owners(time(second), |owner| removed.push(owner.paid));
            assert_eq!(std::mem::take(&mut removed), due);
            assert_eq!(tenant.used, used);
            assert_eq!(tenant.boxes().first().map(|boxed| boxed.placement()), first);
            assert!(tenant.visible_prefix(shelf).is_empty());
            let work = crate::expiry_work::take();
            eprintln!("at tenant cut {second}: {work:?}, bytes={used}");
            assert_eq!(work.tenant, visits);
        }
        assert!(tenant.withheld.is_empty());
    }

    #[test]
    fn union_in_preserves_receipt_ttl_and_wake_coalesces_only_held_shelf() {
        let shelf = Shelf::new(4, [0; 32]).unwrap();
        let mut tenant = Tenant::new(shelf, Duration::from_secs(10), 4);
        let boxed = VerifiedBox::inline([1; 32], shelf, vec![1]);
        assert_eq!(
            tenant
                .merge_verified(vec![boxed.clone()], WallTime(Duration::ZERO))
                .new_boxes,
            1
        );
        assert_eq!(
            tenant
                .merge_verified(vec![boxed], WallTime(Duration::from_secs(9)))
                .new_boxes,
            0
        );
        assert!(tenant.offer_wake(shelf, [1; 16]));
        assert!(!tenant.offer_wake(shelf, [2; 16]));
        assert!(!tenant.offer_wake(shelf, [2; 16]));
        assert!(tenant.finish_pull());
        assert!(!tenant.finish_pull());
        tenant.expire(WallTime(Duration::from_secs(10)));
        assert!(tenant.ids().is_empty());
        assert!(shelf.covers(Shelf::new(3, [0; 32]).unwrap()));
    }
    #[test]
    fn optional_cover_hides_chosen_new_bytes_not_local_recognition_then_releases() {
        let shelf = Shelf::new(4, [0; 32]).unwrap();
        let mut tenant = Tenant::new(shelf, Duration::from_secs(10), 8);
        let boxes = vec![
            VerifiedBox::inline([1; 32], shelf, vec![1]),
            VerifiedBox::inline([2; 32], shelf, vec![2]),
        ];
        tenant.merge_verified(boxes, WallTime(Duration::ZERO));
        tenant.withhold_boxes(&[[1; 32]]);
        assert_eq!(tenant.ids().len(), 2);
        assert_eq!(
            tenant
                .visible_prefix(shelf)
                .iter()
                .map(|boxed| boxed.id())
                .collect::<Vec<_>>(),
            vec![[2; 32]]
        );
        tenant.release_withheld();
        assert_eq!(tenant.visible_prefix(shelf).len(), 2);
    }
}
