//! Reader-only membership, projected by paid-key prefix. There are no bodies
//! or mailbox records here; withheld tenant owners still count as held.

use super::{DroppedBoxes, DroppedShelves, Shelf, TenantOwner};
use crate::{
    contract::{StepError, WallTime},
    seats::NodeId,
};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::recognition::{Fingerprint, fingerprint_from_digest, set_fingerprint_preimage};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
};

#[derive(Default)]
pub(crate) struct ReaderMembership {
    paid: BTreeMap<(NodeId, NodeId), usize>,
    // Only demanded shelves with a local owner. Index by active depth and
    // padded key so writing another prefix never visits its projection.
    projections: BTreeMap<u16, BTreeMap<NodeId, ReaderProjection>>,
}

#[derive(Default)]
pub(crate) struct ReaderProjection {
    owners: BTreeMap<NodeId, KnownOwner>,
    held_digest: Option<Fingerprint>,
    known_digest: Option<Fingerprint>,
    dropped: Option<Weak<DroppedShelves>>,
    next_drop_expiry: Option<WallTime>,
    // The generic ring observer can recognize the exact already-recorded cut
    // without comparing all IDs or trusting a possibly colliding digest.
    observation: Option<Arc<()>>,
}

#[derive(Default)]
pub(crate) struct KnownOwner {
    held: usize,
    dropped: bool,
}

impl ReaderProjection {
    pub(crate) fn held_digest(&mut self) -> Result<Fingerprint, StepError> {
        if let Some(digest) = self.held_digest {
            return Ok(digest);
        }
        let digest = digest(self.held_ids())?;
        self.held_digest = Some(digest);
        Ok(digest)
    }

    pub(crate) fn held_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.owners
            .iter()
            .filter_map(|(&id, owner)| (owner.held != 0).then_some(id))
    }

    pub(crate) fn known_ids(
        &mut self,
        shelf: Shelf,
        dropped: &DroppedBoxes,
        now: WallTime,
    ) -> &BTreeMap<NodeId, KnownOwner> {
        let cut = Arc::downgrade(&dropped.0);
        if !self.dropped.as_ref().is_some_and(|old| old.ptr_eq(&cut))
            || self.next_drop_expiry.is_some_and(|expires| expires <= now)
        {
            self.refresh_dropped(shelf, dropped, now);
            self.dropped = Some(cut);
        }
        &self.owners
    }

    fn refresh_dropped(&mut self, shelf: Shelf, dropped: &DroppedBoxes, now: WallTime) {
        let mut live = BTreeSet::new();
        self.next_drop_expiry = None;
        for (id, expires) in dropped.live_under(shelf, now) {
            live.insert(id);
            self.next_drop_expiry = Some(
                self.next_drop_expiry
                    .map_or(expires, |old| old.min(expires)),
            );
        }
        self.owners.retain(|id, owner| {
            owner.dropped = live.remove(id);
            let known = owner.held != 0 || owner.dropped;
            if !known {
                self.known_digest = None;
            }
            known
        });
        if !live.is_empty() {
            self.known_digest = None;
            self.owners.extend(live.into_iter().map(|id| {
                (
                    id,
                    KnownOwner {
                        held: 0,
                        dropped: true,
                    },
                )
            }));
        }
    }

    pub(crate) fn known_digest(
        &mut self,
        shelf: Shelf,
        dropped: &DroppedBoxes,
        now: WallTime,
    ) -> Result<Fingerprint, StepError> {
        self.known_ids(shelf, dropped, now);
        if let Some(digest) = self.known_digest {
            return Ok(digest);
        }
        let digest = if self.owners.values().any(|owner| owner.held == 0) {
            digest(self.owners.keys().copied())?
        } else {
            self.held_digest()?
        };
        self.known_digest = Some(digest);
        Ok(digest)
    }

    fn update_held(&mut self, id: NodeId, admit: bool) {
        let owner = self.owners.entry(id).or_default();
        let was_held = owner.held != 0;
        if admit {
            owner.held += 1;
        } else {
            owner.held -= 1;
        }
        let is_held = owner.held != 0;
        if was_held != is_held {
            self.held_digest = None;
            self.observation = None;
            if !owner.dropped {
                self.known_digest = None;
                if !is_held {
                    self.owners.remove(&id);
                }
            }
        }
    }

    pub(crate) fn observation(&mut self) -> Arc<()> {
        self.observation.get_or_insert_with(|| Arc::new(())).clone()
    }
}

fn digest(ids: impl Iterator<Item = NodeId>) -> Result<Fingerprint, StepError> {
    #[cfg(test)]
    work::record(1);
    hash_canonical(&set_fingerprint_preimage(ids))
        .map(fingerprint_from_digest)
        .map_err(|_| StepError::InvalidInput)
}

impl ReaderMembership {
    pub(crate) fn admit(&mut self, owner: TenantOwner) {
        *self.paid.entry((owner.paid.key(), owner.id)).or_default() += 1;
        self.update(owner, true);
    }

    pub(crate) fn expire(&mut self, owner: TenantOwner) {
        remove_owner(&mut self.paid, (owner.paid.key(), owner.id));
        self.update(owner, false);
    }

    fn update(&mut self, owner: TenantOwner, admit: bool) {
        for (&depth, by_key) in &mut self.projections {
            let target = Shelf::cut(depth, owner.paid.key()).expect("tracked depth");
            if let Some(shelf) = by_key.get_mut(&target.key()) {
                #[cfg(test)]
                work::record(2);
                shelf.update_held(owner.id, admit);
            }
        }
    }

    pub(crate) fn read<R>(
        &mut self,
        shelf: Shelf,
        tracked: bool,
        read: impl FnOnce(&mut ReaderProjection) -> R,
    ) -> R {
        if !tracked {
            return read(&mut project(&self.paid, shelf));
        }
        let (paid, projections) = (&self.paid, &mut self.projections);
        let projection = projections
            .entry(shelf.depth())
            .or_default()
            .entry(shelf.key())
            .or_insert_with(|| project(paid, shelf));
        read(projection)
    }

    pub(crate) fn retain(&mut self, mut owned: impl FnMut(Shelf) -> bool) {
        self.projections.retain(|&depth, by_key| {
            by_key.retain(|&key, _| owned(Shelf::new(depth, key).expect("tracked shelf")));
            !by_key.is_empty()
        });
    }
}

fn project(paid: &BTreeMap<(NodeId, NodeId), usize>, shelf: Shelf) -> ReaderProjection {
    #[cfg(test)]
    work::record(0);
    let mut projection = ReaderProjection::default();
    // Padded keys put the entire prefix in one contiguous ordered interval.
    for (&(key, id), &count) in paid.range((shelf.key(), [0; 32])..) {
        if !shelf.covers(Shelf::new(256, key).expect("full key")) {
            break;
        }
        projection.owners.entry(id).or_default().held += count;
    }
    projection
}

/// Returns true only on loss of the last owner of this key.
fn remove_owner<K: Ord>(owners: &mut BTreeMap<K, usize>, key: K) -> bool {
    let std::collections::btree_map::Entry::Occupied(mut owner) = owners.entry(key) else {
        unreachable!("expiry without an admitted owner");
    };
    *owner.get_mut() -= 1;
    if *owner.get() != 0 {
        return false;
    }
    owner.remove();
    true
}

#[cfg(test)]
pub(crate) mod work {
    thread_local! {
        static COUNTS: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) };
    }

    pub(super) fn record(op: usize) {
        let mut counts = COUNTS.get();
        counts[op] += 1;
        COUNTS.set(counts);
    }

    pub(crate) fn take() -> [usize; 3] {
        COUNTS.take()
    }
}
