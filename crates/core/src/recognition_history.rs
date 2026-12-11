//! Ordered durable membership, separate from observed temporary visibility.

use crate::{contract::RingKey, seats::NodeId, tenant::Shelf};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::{
    recognition::{
        Fingerprint, SnapshotHistory, fingerprint_from_digest, set_fingerprint_preimage,
    },
    v0::SNAPSHOT_HISTORY,
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
};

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
    mailbox: HashMap<Shelf, HashMap<RingKey, Vec<ServingLifetime>>>,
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
                    ServingProjection::Mailbox { ring, shelf } => self
                        .mailbox
                        .entry(shelf)
                        .or_default()
                        .entry(ring)
                        .or_default()
                        .push(fact),
                }
            }
        }
    }

    fn shared_range(
        &self,
        shelf: Shelf,
    ) -> std::collections::btree_map::Range<'_, NodeId, Vec<ServingLifetime>> {
        self.shared.range(shelf.key()..=prefix_end(shelf))
    }

    fn facts(&self, ring: RingKey, shelf: Shelf) -> impl Iterator<Item = &ServingLifetime> {
        self.shared_range(shelf).flat_map(|(_, facts)| facts).chain(
            self.mailbox
                .get(&shelf)
                .and_then(|rings| rings.get(&ring))
                .into_iter()
                .flatten(),
        )
    }

    /// Order an already selected cut without granting servability. An ID's
    /// newest live owner in this projection supplies its rank; missing ranks
    /// follow all ranked IDs in their original shuffled order.
    pub(crate) fn order_for_sweep(&self, ring: RingKey, shelf: Shelf, ids: &mut [NodeId]) {
        if !self.usable {
            return;
        }
        let mut ranks = HashMap::<_, u64>::new();
        for fact in self
            .facts(ring, shelf)
            .filter(|fact| fact.removed.is_none())
        {
            let rank = ranks.entry(fact.id).or_insert(fact.admitted);
            *rank = (*rank).max(fact.admitted);
        }
        if !ranks.is_empty() {
            ids.sort_by_cached_key(|id| Reverse(ranks.get(id).copied()));
        }
    }

    pub(crate) fn for_shelf(&mut self, ring: RingKey, shelf: Shelf) -> Option<&RecentSets> {
        if !self.usable {
            return None;
        }
        let key = (ring, shelf);
        if self.last.as_ref().is_none_or(|(cached, _)| *cached != key) {
            self.last = Some((key, rebuild(self.facts(ring, shelf))));
        }
        self.last.as_ref().map(|(_, history)| history)
    }

    /// Clear volatile observations only at a real retirement. A temporary
    /// empty response due to withhold does not appear in these lifetimes.
    pub(crate) fn retired_since(&self, ring: RingKey, shelf: Shelf, previous: u64) -> bool {
        if !self.usable {
            // A removal happened but we cannot attribute its scope exactly.
            return true;
        }
        if !self
            .facts(ring, shelf)
            .any(|fact| fact.removed.is_some_and(|at| at > previous))
        {
            return false;
        }
        let mut walk = MembershipWalk::new(self.facts(ring, shelf));
        walk.owners.is_empty() || walk.crossed_empty(previous)
    }

    pub(crate) fn reclaimable_removals(&self) -> Vec<u64> {
        let mut cutoffs = Cutoffs::default();
        let mut removals = Vec::new();
        for (paid, facts) in &self.shared {
            let mut retired = facts.iter().filter_map(|fact| fact.removed).peekable();
            if retired.peek().is_some() {
                // Enumerate prefixes of the full padded key, not just the
                // prefixes at or above the advertised paid depth.
                let cutoff = (0..=256)
                    .map(|depth| {
                        let shelf = Shelf::cut(depth, *paid).expect("valid query depth");
                        cutoffs.at_shelf(self, shelf)
                    })
                    .min()
                    .expect("at least one prefix");
                removals.extend(retired.filter(|&removed| removed <= cutoff));
            }
        }
        for (&shelf, rings) in &self.mailbox {
            for (&ring, facts) in rings {
                let mut retired = facts.iter().filter_map(|fact| fact.removed).peekable();
                if retired.peek().is_some() {
                    let cutoff = cutoffs.with_mailbox(self, ring, shelf);
                    removals.extend(retired.filter(|&removed| removed <= cutoff));
                }
            }
        }
        removals.sort_unstable();
        removals
    }

    /// Called only after durable publication of the selected removal proof.
    pub(crate) fn discard(&mut self, removals: &[u64]) {
        let keep = |fact: &ServingLifetime| {
            fact.removed
                .is_none_or(|at| removals.binary_search(&at).is_err())
        };
        self.shared.retain(|_, facts| {
            facts.retain(keep);
            !facts.is_empty()
        });
        self.mailbox.retain(|_, rings| {
            rings.retain(|_, facts| {
                facts.retain(keep);
                !facts.is_empty()
            });
            !rings.is_empty()
        });
        self.last = None;
    }
}

/// Memoized for one maintenance batch. Shared prefixes selecting the same
/// nonempty range of paid keys have the same shared-only membership walk.
#[derive(Default)]
struct Cutoffs {
    shared: HashMap<(NodeId, NodeId), u64>,
    combined: HashMap<(RingKey, Shelf), u64>,
    shelf: HashMap<Shelf, u64>,
}

impl Cutoffs {
    fn with_mailbox(&mut self, archive: &ArchiveHistory, ring: RingKey, shelf: Shelf) -> u64 {
        *self
            .combined
            .entry((ring, shelf))
            .or_insert_with(|| MembershipWalk::new(archive.facts(ring, shelf)).recent(|_| {}))
    }

    fn at_shelf(&mut self, archive: &ArchiveHistory, shelf: Shelf) -> u64 {
        if let Some(&cutoff) = self.shelf.get(&shelf) {
            return cutoff;
        }
        let mut range = archive.shared_range(shelf);
        let mut cutoff = range.next().map_or(u64::MAX, |(&first, _)| {
            let last = range.next_back().map_or(first, |(&key, _)| key);
            *self.shared.entry((first, last)).or_insert_with(|| {
                MembershipWalk::new(archive.shared_range(shelf).flat_map(|(_, facts)| facts))
                    .recent(|_| {})
            })
        });
        if let Some(rings) = archive.mailbox.get(&shelf) {
            for &ring in rings.keys() {
                cutoff = cutoff.min(self.with_mailbox(archive, ring, shelf));
            }
            self.shelf.insert(shelf, cutoff);
        }
        cutoff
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

struct MembershipWalk {
    owners: BTreeMap<NodeId, usize>,
    events: Vec<(u64, bool, NodeId)>,
}

impl MembershipWalk {
    fn new<'a>(facts: impl Iterator<Item = &'a ServingLifetime>) -> Self {
        let mut owners = BTreeMap::new();
        let mut events = Vec::new();
        for fact in facts {
            events.push((fact.admitted, false, fact.id));
            if let Some(removed) = fact.removed {
                events.push((removed, true, fact.id));
            } else {
                *owners.entry(fact.id).or_default() += 1;
            }
        }
        if !owners.is_empty() {
            events.sort_unstable_by_key(|event| event.0);
        }
        Self { owners, events }
    }

    // Return the ordinal of the change just undone, not that of an owner-only
    // event. Before/after a removal belong to opposite sides of that ordinal.
    fn undo_change(&mut self, after: u64) -> Option<u64> {
        while let Some((ordinal, restoring_owner, id)) = self.events.pop() {
            if ordinal <= after {
                return None;
            }
            if restoring_owner {
                let owners = self.owners.entry(id).or_default();
                *owners += 1;
                if *owners == 1 {
                    return Some(ordinal);
                }
            } else {
                let count = self.owners.get_mut(&id).expect("live interval at this cut");
                *count -= 1;
                if *count == 0 {
                    self.owners.remove(&id);
                    return Some(ordinal);
                }
            }
        }
        None
    }

    fn crossed_empty(&mut self, after: u64) -> bool {
        while self.undo_change(after).is_some() {
            if self.owners.is_empty() {
                return true;
            }
        }
        false
    }

    // Visit at most the retained cuts and return the earliest required cut.
    // A caller interested only in the cutoff never builds or hashes a set.
    fn recent(mut self, mut visit: impl FnMut(&BTreeMap<NodeId, usize>)) -> u64 {
        visit(&self.owners);
        if self.owners.is_empty() {
            return u64::MAX; // No lifetime is needed to recover current emptiness.
        }
        for _ in 1..SNAPSHOT_HISTORY {
            let ordinal = self.undo_change(0).expect("nonempty view has an admission");
            visit(&self.owners);
            if self.owners.is_empty() {
                // Immediately before the new activation, already empty.
                return ordinal - 1;
            }
        }
        self.undo_change(0)
            .expect("oldest retained nonempty cut has a starting event")
    }
}

fn rebuild<'a>(facts: impl Iterator<Item = &'a ServingLifetime>) -> RecentSets {
    let mut cuts = Vec::new();
    MembershipWalk::new(facts)
        .recent(|owners| cuts.push(owners.keys().copied().collect::<BTreeSet<_>>()));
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
    fn r1_newest_first_ranks_only_live_owners_in_the_serving_projection() {
        use crate::contract::{AddressFamily, ConnectionId};
        let ring = RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        };
        let other_ring = RingKey {
            connection: ConnectionId(2),
            ..ring
        };
        let shelf = Shelf::cut(1, [0; 32]).unwrap();
        let shared = ServingProjection::Shared {
            paid: Shelf::cut(2, [0x40; 32]).unwrap(),
        };
        let out_of_prefix = ServingProjection::Shared {
            paid: Shelf::cut(1, [0x80; 32]).unwrap(),
        };
        let mailbox = ServingProjection::Mailbox { ring, shelf };
        let [
            overlap,
            readmitted,
            shared_only,
            mailbox_only,
            unranked_a,
            unranked_b,
            unranked_c,
        ] = [1, 2, 3, 4, 5, 6, 7].map(|id| [id; 32]);
        let facts = [
            (overlap, shared, 1, None),
            (readmitted, shared, 2, Some(3)),
            (shared_only, shared, 4, None),
            (overlap, mailbox, 5, None),
            (mailbox_only, mailbox, 6, None),
            (readmitted, shared, 7, None),
            (overlap, shared, 8, Some(9)),
            (unranked_a, shared, 10, Some(11)),
            (unranked_b, out_of_prefix, 12, None),
            (
                shared_only,
                ServingProjection::Mailbox {
                    ring: other_ring,
                    shelf,
                },
                13,
                None,
            ),
            (
                shared_only,
                ServingProjection::Mailbox {
                    ring,
                    shelf: Shelf::cut(0, [0; 32]).unwrap(),
                },
                14,
                None,
            ),
        ];
        let mut archive = ArchiveHistory::default();
        archive.replace(Some(
            facts
                .into_iter()
                .map(|(id, projection, admitted, removed)| ServingLifetime {
                    id,
                    projection,
                    admitted,
                    removed,
                })
                .collect(),
        ));
        let shuffled = [
            unranked_c,
            shared_only,
            overlap,
            unranked_a,
            mailbox_only,
            readmitted,
            unranked_b,
        ];
        let mut ids = shuffled;
        archive.order_for_sweep(ring, shelf, &mut ids);
        assert_eq!(
            ids,
            [
                readmitted,
                mailbox_only,
                overlap,
                shared_only,
                unranked_c,
                unranked_a,
                unranked_b
            ]
        );

        archive.replace(None);
        let mut ids = shuffled;
        archive.order_for_sweep(ring, shelf, &mut ids);
        assert_eq!(ids, shuffled);
    }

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

    #[test]
    fn r1_real_empty_not_an_owner_drop_retires_live_observations() {
        use crate::contract::{AddressFamily, ConnectionId};
        let ring = RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        };
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let projection = ServingProjection::Shared { paid: shelf };
        let mut archive = ArchiveHistory::default();
        let first = ServingLifetime {
            id: [1; 32],
            projection,
            admitted: 1,
            removed: Some(3),
        };
        let mut second = ServingLifetime {
            admitted: 2,
            removed: None,
            ..first
        };
        archive.replace(Some(vec![first, second]));
        assert!(
            !archive.retired_since(ring, shelf, 2),
            "last owner survived, even if temporarily withheld"
        );
        second.removed = Some(4);
        let third = ServingLifetime {
            id: [2; 32],
            admitted: 5,
            removed: None,
            ..first
        };
        archive.replace(Some(vec![first, second, third]));
        assert!(
            archive.retired_since(ring, shelf, 3),
            "removal and re-admission in one batch"
        );
        assert!(
            !archive.retired_since(ring, shelf, 4),
            "retirement already observed"
        );
        assert_eq!(archive.reclaimable_removals(), [3, 4]);
        archive.discard(&[3, 4]);
        let history = archive.for_shelf(ring, shelf).unwrap();
        assert_eq!(history.0.len(), 2);
        assert!(history.0.front().unwrap().1.is_empty());
        assert_eq!(history.0.back().unwrap().1, BTreeSet::from([[2; 32]]));
    }
}
