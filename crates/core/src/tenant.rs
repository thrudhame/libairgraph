//! Held-shelf state. Receipt TTL and union-in are independent of ring identity.
use crate::clock::receipt_expired;
use crate::contract::WallTime;
use crate::seats::{NodeId, padded_prefix};
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{b, tuple};
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBox {
    pub(crate) id: NodeId,
    pub(crate) placement: Shelf,
    pub(crate) bytes: Vec<u8>,
}

impl VerifiedBox {
    pub fn verify(bytes: Vec<u8>, shelf: Shelf) -> Result<Self, airgraph_crypto::CryptoError> {
        let frame = airgraph_wire::schema::BoxFrame::decode(&bytes)
            .map_err(|_| airgraph_crypto::CryptoError::InvalidEncoding)?;
        let id = airgraph_crypto::digest::verify_outer_postage(&frame, &shelf.placement())?;
        Ok(Self {
            id,
            placement: Shelf::from_placement(frame.placement),
            bytes,
        })
    }
    pub fn id(&self) -> NodeId {
        self.id
    }
    pub fn placement(&self) -> Shelf {
        self.placement
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug, Clone)]
struct HeldBox {
    box_bytes: VerifiedBox,
    received: WallTime,
}

#[derive(Debug)]
pub struct Tenant {
    shelf: Shelf,
    ttl: Duration,
    capacity: usize,
    used: usize,
    boxes: BTreeMap<NodeId, HeldBox>,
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
    pub(crate) fn is_empty(&self) -> bool {
        self.boxes.is_empty()
    }
    pub fn boxes(&self) -> Vec<&VerifiedBox> {
        self.boxes.values().map(|held| &held.box_bytes).collect()
    }
    pub fn serve_prefix(&self, shelf: Shelf) -> Vec<&VerifiedBox> {
        self.boxes
            .values()
            .filter(|held| shelf.covers(held.box_bytes.placement))
            .map(|held| &held.box_bytes)
            .collect()
    }
    pub fn visible_prefix(&self, shelf: Shelf) -> Vec<&VerifiedBox> {
        self.serve_prefix(shelf)
            .into_iter()
            .filter(|boxed| !self.withheld.contains(&boxed.id()))
            .collect()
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
    pub fn merge_verified(&mut self, boxes: Vec<VerifiedBox>, now: WallTime) -> MergeResult {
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
            if box_bytes.bytes.len() > self.capacity.saturating_sub(self.used) {
                result.rejected += 1;
                continue;
            }
            self.used += box_bytes.bytes.len();
            self.boxes.insert(
                box_bytes.id,
                HeldBox {
                    box_bytes,
                    received: now,
                },
            );
            result.new_boxes += 1;
        }
        result
    }
    pub fn expire(&mut self, now: WallTime) {
        self.boxes
            .retain(|_, held| !receipt_expired(held.received, self.ttl, now));
        self.withheld.retain(|id| self.boxes.contains_key(id));
        self.used = self
            .boxes
            .values()
            .map(|held| held.box_bytes.bytes.len())
            .sum();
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
    fn union_in_preserves_receipt_ttl_and_wake_coalesces_only_held_shelf() {
        let shelf = Shelf::new(4, [0; 32]).unwrap();
        let mut tenant = Tenant::new(shelf, Duration::from_secs(10), 4);
        let boxed = VerifiedBox {
            id: [1; 32],
            placement: shelf,
            bytes: vec![1],
        };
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
            VerifiedBox {
                id: [1; 32],
                placement: shelf,
                bytes: vec![1],
            },
            VerifiedBox {
                id: [2; 32],
                placement: shelf,
                bytes: vec![2],
            },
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
