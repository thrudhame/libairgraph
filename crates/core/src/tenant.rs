//! Held-shelf state. Receipt TTL and union-in are independent of ring identity.
use crate::contract::WallTime;
use crate::seats::{NodeId, padded_prefix};
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{b, tuple};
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

/// Only crate verification code constructs these. Public input bytes must pass
/// outer signature/postage and prefix verification before reaching policy.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(test), derive(Clone))]
pub struct VerifiedBox {
    pub(crate) id: NodeId,
    pub(crate) placement: Shelf,
    bytes: Arc<Vec<u8>>,
    hash: [u8; 32],
    archive: Option<usize>,
}

#[cfg(test)]
impl Clone for VerifiedBox {
    fn clone(&self) -> Self {
        get_serving_work::record(|work| work.descriptor_clones += 1);
        let Self {
            id,
            placement,
            bytes,
            hash,
            archive,
        } = self;
        Self {
            id: *id,
            placement: *placement,
            bytes: Arc::clone(bytes),
            hash: *hash,
            archive: *archive,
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

impl VerifiedBox {
    pub fn verify(bytes: Vec<u8>, shelf: Shelf) -> Result<Self, airgraph_crypto::CryptoError> {
        let frame = airgraph_wire::schema::BoxFrame::decode(&bytes)
            .map_err(|_| airgraph_crypto::CryptoError::InvalidEncoding)?;
        let id = airgraph_crypto::digest::verify_outer_postage(&frame, &shelf.placement())?;
        Ok(Self::inline(
            id,
            Shelf::from_placement(frame.placement),
            bytes,
        ))
    }
    pub(crate) fn inline(id: NodeId, placement: Shelf, bytes: Vec<u8>) -> Self {
        Self {
            id,
            placement,
            hash: airgraph_crypto::digest::body_hash(&bytes),
            bytes: Arc::new(bytes),
            archive: None,
        }
    }
    pub fn id(&self) -> NodeId {
        self.id
    }
    pub fn placement(&self) -> Shelf {
        self.placement
    }
    pub fn bytes(&self) -> &[u8] {
        assert!(self.archive.is_none(), "archived box requires a body read");
        &self.bytes
    }
    #[cfg(test)]
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        assert!(!self.is_archived(), "archived box requires a body read");
        Arc::unwrap_or_clone(self.bytes)
    }
    pub fn body_hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn into_archive(self) -> Self {
        if self.archive.is_some() {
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
            archive: Some(len),
            bytes: Arc::default(),
        }
    }
    pub fn is_archived(&self) -> bool {
        self.archive.is_some()
    }
    pub(crate) fn byte_len(&self) -> usize {
        self.archive.unwrap_or(self.bytes.len())
    }
    pub(crate) fn materialize(&self, read: &mut ReadBoxBody<'_>) -> Option<Self> {
        match self.archive {
            None => Some(self.clone()),
            Some(len) => {
                let bytes = self.read_archived_body(len, read)?;
                Some(Self {
                    bytes: Arc::new(bytes),
                    archive: None,
                    ..self.clone()
                })
            }
        }
    }

    pub(crate) fn read_body(&self, read: &mut ReadBoxBody<'_>) -> Option<Vec<u8>> {
        match self.archive {
            None => Some(self.bytes.as_ref().clone()),
            Some(len) => self.read_archived_body(len, read),
        }
    }

    fn read_archived_body(&self, len: usize, read: &mut ReadBoxBody<'_>) -> Option<Vec<u8>> {
        let bytes = read(self.hash)?;
        (bytes.len() == len && airgraph_crypto::digest::body_hash(&bytes) == self.hash)
            .then_some(bytes)
    }

    /// Transport between core and its persistence adapter. Archived rows
    /// carry metadata; newly admitted rows carry their incoming bytes.
    pub(crate) fn transfer_value(&self) -> Value {
        match self.archive {
            None => b(&self.bytes),
            Some(len) => Value::Array(vec![
                b(&self.id),
                self.placement.value(),
                b(&self.hash),
                Value::Uint(len as u64),
            ]),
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

/// One actual tenant reference, not a wire arrival or a serving observation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TenantOwner {
    paid: Shelf,
    id: NodeId,
}

impl From<&VerifiedBox> for TenantOwner {
    fn from(boxed: &VerifiedBox) -> Self {
        Self {
            paid: boxed.placement(),
            id: boxed.id(),
        }
    }
}

#[derive(Debug)]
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

#[derive(Debug)]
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
    pub fn ids(&self) -> Vec<NodeId> {
        self.boxes.keys().copied().collect()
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
        for id in ids {
            if self.boxes.contains_key(id) {
                self.withheld.insert(*id);
            }
        }
    }
    pub fn release_withheld(&mut self) {
        self.withheld.clear();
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
