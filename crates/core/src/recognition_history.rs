//! Ordered durable membership, separate from observed temporary visibility.

use crate::{contract::RingKey, seats::NodeId, tenant::Shelf};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::{
    recognition::{
        Fingerprint, SnapshotHistory, fingerprint_from_digest, set_fingerprint_preimage,
    },
    v0::SNAPSHOT_HISTORY,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[derive(Clone, Copy, Debug)]
pub enum ServingProjection {
    Shared { paid: Shelf },
    Mailbox { ring: RingKey, shelf: Shelf },
}

/// A verified local holding fact. It does not authorize serving any body.
#[derive(Clone, Copy, Debug)]
pub struct ServingLifetime {
    pub id: NodeId,
    pub projection: ServingProjection,
    pub admitted: u64,
    pub removed: Option<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct RecentSets(VecDeque<(Fingerprint, BTreeSet<NodeId>)>);

impl RecentSets {
    pub(crate) fn remember(&mut self, fp: Fingerprint, ids: impl IntoIterator<Item = NodeId>) {
        let ids = ids.into_iter().collect();
        if self
            .0
            .back()
            .is_some_and(|(last, set)| *last == fp && *set == ids)
        {
            return;
        }
        self.0.push_back((fp, ids));
        if self.0.len() > SNAPSHOT_HISTORY {
            self.0.pop_front();
        }
    }

    /// Supply both candidates on collision, never a preferred winner. Only
    /// matches for this request go in the selection view, so adding live sets
    /// cannot evict a durable cut or vice versa.
    pub(crate) fn matching(&self, other: Option<&Self>, fp: Fingerprint) -> SnapshotHistory {
        let mut history = SnapshotHistory::default();
        let mut first = None;
        for (candidate, ids) in self
            .0
            .iter()
            .chain(other.into_iter().flat_map(|sets| &sets.0))
        {
            if *candidate == fp && first.is_none_or(|prior| prior != ids) {
                history.remember(fp, ids.iter().copied());
                if first.replace(ids).is_some() {
                    break;
                }
            }
        }
        history
    }
}

#[derive(Default)]
pub(crate) struct ArchiveHistory {
    shared: BTreeMap<NodeId, Vec<ServingLifetime>>,
    mailbox: HashMap<(RingKey, Shelf), Vec<ServingLifetime>>,
    usable: bool,
    // One projection memo, not an unbounded cache keyed by network requests.
    last: Option<((RingKey, Shelf), RecentSets)>,
}

impl ArchiveHistory {
    pub(crate) fn replace(&mut self, facts: Option<Vec<ServingLifetime>>) {
        *self = Self::default();
        if let Some(facts) = facts {
            self.usable = true;
            for fact in facts {
                match fact.projection {
                    ServingProjection::Shared { paid } => {
                        self.shared.entry(paid.key()).or_default().push(fact)
                    }
                    ServingProjection::Mailbox { ring, shelf } => {
                        self.mailbox.entry((ring, shelf)).or_default().push(fact)
                    }
                }
            }
        }
    }

    pub(crate) fn for_shelf(&mut self, ring: RingKey, shelf: Shelf) -> Option<&RecentSets> {
        if !self.usable {
            return None;
        }
        let key = (ring, shelf);
        if self.last.as_ref().is_none_or(|(cached, _)| *cached != key) {
            let end = prefix_end(shelf);
            let facts = self
                .shared
                .range(shelf.key()..=end)
                .flat_map(|(_, facts)| facts)
                .chain(self.mailbox.get(&key).into_iter().flatten());
            self.last = Some((key, rebuild(facts)));
        }
        self.last.as_ref().map(|(_, history)| history)
    }
}

fn prefix_end(shelf: Shelf) -> NodeId {
    let mut end = shelf.key();
    let whole = usize::from(shelf.depth() / 8);
    if let Some((edge, tail)) = end[whole..].split_first_mut() {
        *edge |= 0xff >> (shelf.depth() % 8);
        tail.fill(0xff);
    }
    end
}

fn rebuild<'a>(facts: impl Iterator<Item = &'a ServingLifetime>) -> RecentSets {
    let mut owners = BTreeMap::<NodeId, usize>::new();
    let mut events = Vec::new();
    for fact in facts {
        events.push((fact.admitted, false, fact.id));
        if let Some(removed) = fact.removed {
            events.push((removed, true, fact.id));
        } else {
            *owners.entry(fact.id).or_default() += 1;
        }
    }
    events.sort_unstable_by_key(|event| event.0);
    let mut cuts = Vec::new();
    cuts.push(owners.keys().copied().collect::<BTreeSet<_>>());
    for (_, restoring_owner, id) in events.into_iter().rev() {
        if cuts.len() == SNAPSHOT_HISTORY {
            break;
        }
        let changed = if restoring_owner {
            let owners = owners.entry(id).or_default();
            *owners += 1;
            *owners == 1
        } else {
            let count = owners
                .get_mut(&id)
                .expect("admission has a live interval at this cut");
            *count -= 1;
            if *count == 0 {
                owners.remove(&id);
                true
            } else {
                false
            }
        };
        if changed {
            cuts.push(owners.keys().copied().collect());
        }
    }
    let mut history = RecentSets::default();
    for ids in cuts.into_iter().rev() {
        let fp = fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage(ids.iter().copied()))
                .expect("canonical array"),
        );
        history.remember(fp, ids);
    }
    history
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r1_durable_limit_counts_membership_changes_not_owners_or_other_shelves() {
        let paid = Shelf::cut(1, [0; 32]).unwrap();
        let projection = ServingProjection::Shared { paid };
        let mut facts = vec![ServingLifetime {
            id: [1; 32],
            projection,
            admitted: 1,
            removed: Some(3),
        }];
        facts.push(ServingLifetime {
            id: [1; 32],
            projection,
            admitted: 2,
            removed: None,
        });
        for i in 2..=16u8 {
            facts.push(ServingLifetime {
                id: [i; 32],
                projection,
                admitted: u64::from(i) + 2,
                removed: None,
            });
        }
        let history = rebuild(facts.iter());
        assert_eq!(history.0.len(), 16);
        assert_eq!(history.0.front().unwrap().1, BTreeSet::from([[1; 32]]));
        assert_eq!(history.0.back().unwrap().1.len(), 16);
        let other = Shelf::cut(1, [0xff; 32]).unwrap();
        assert!(prefix_end(paid) < other.key());
        assert_eq!(prefix_end(Shelf::cut(256, [9; 32]).unwrap()), [9; 32]);
    }

    #[test]
    fn r1_a_collision_between_live_and_durable_is_ambiguous() {
        let mut live = RecentSets::default();
        let mut durable = RecentSets::default();
        let fp = [1; 16];
        live.remember(fp, BTreeSet::from([[2; 32]]));
        durable.remember(fp, BTreeSet::from([[3; 32]]));
        assert!(live.matching(Some(&durable), fp).resolve(&fp).is_none());
        assert_eq!(
            live.matching(None, fp).resolve(&fp),
            Some(&BTreeSet::from([[2; 32]]))
        );
    }
}
