//! Reader-only membership. The ordered paid-key index includes all actual
//! tenant owners, even when withheld. It contains neither body nor mailbox.

use super::{Shelf, TenantOwner};
use crate::{contract::StepError, seats::NodeId};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::recognition::{Fingerprint, fingerprint_from_digest, set_fingerprint_preimage};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Default)]
pub(crate) struct ReaderMembership {
    paid: BTreeMap<(NodeId, NodeId), usize>,
    // Only demanded shelves with a local owner. Index by active depth and
    // padded key so writing another prefix never visits its projection.
    projections: BTreeMap<u16, BTreeMap<NodeId, ReaderProjection>>,
}

#[derive(Default)]
pub(crate) struct ReaderProjection {
    owners: BTreeMap<NodeId, usize>,
    digest: Option<Fingerprint>,
    // The generic ring observer can recognize the exact already-recorded cut
    // without comparing all IDs or trusting a possibly colliding digest.
    observation: Option<Arc<()>>,
}

impl ReaderProjection {
    pub(crate) fn digest(&mut self) -> Result<Fingerprint, StepError> {
        if let Some(digest) = self.digest {
            return Ok(digest);
        }
        #[cfg(test)]
        work::record(1);
        let digest = fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage(self.owners.keys().copied()))
                .map_err(|_| StepError::InvalidInput)?,
        );
        self.digest = Some(digest);
        Ok(digest)
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.owners.keys().copied()
    }

    pub(crate) fn observation(&mut self) -> Arc<()> {
        self.observation.get_or_insert_with(|| Arc::new(())).clone()
    }
}

impl ReaderMembership {
    pub(crate) fn admit(&mut self, owner: TenantOwner) {
        *self.paid.entry((owner.paid.key(), owner.id)).or_default() += 1;
        self.update(owner, |owners, id| {
            let count = owners.entry(id).or_default();
            *count += 1;
            *count == 1
        });
    }

    pub(crate) fn expire(&mut self, owner: TenantOwner) {
        remove_owner(&mut self.paid, (owner.paid.key(), owner.id));
        self.update(owner, remove_owner);
    }

    fn update(
        &mut self,
        owner: TenantOwner,
        change: impl Fn(&mut BTreeMap<NodeId, usize>, NodeId) -> bool,
    ) {
        for (&depth, by_key) in &mut self.projections {
            let target = Shelf::cut(depth, owner.paid.key()).expect("tracked depth");
            if let Some(shelf) = by_key.get_mut(&target.key()) {
                #[cfg(test)]
                work::record(2);
                if change(&mut shelf.owners, owner.id) {
                    shelf.digest = None;
                    shelf.observation = None;
                }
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
        *projection.owners.entry(id).or_default() += count;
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
