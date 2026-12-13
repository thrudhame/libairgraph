//! Ordered durable membership, separate from observed temporary visibility.

use crate::{contract::RingKey, seats::NodeId, tenant::Shelf};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::{
    recognition::{Fingerprint, fingerprint_from_digest, set_fingerprint_preimage_from_sorted},
    v0::SNAPSHOT_HISTORY,
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, VecDeque},
    sync::Arc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServingProjection {
    Shared { paid: Shelf },
    Mailbox { ring: RingKey, shelf: Shelf },
}

impl ServingProjection {
    pub(crate) fn includes(self, ring: RingKey, shelf: Shelf) -> bool {
        match self {
            Self::Shared { paid } => (shelf.key()..=prefix_end(shelf)).contains(&paid.key()),
            Self::Mailbox {
                ring: owner,
                shelf: held,
            } => owner == ring && held == shelf,
        }
    }
}

/// A verified local holding fact. It does not authorize serving any body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServingLifetime {
    pub id: NodeId,
    pub projection: ServingProjection,
    pub admitted: u64,
    pub removed: Option<u64>,
}

/// The store supplies exact changes between two durable reference ordinals.
#[doc(hidden)]
pub struct RecognitionDelta {
    pub from: u64,
    pub to: u64,
    pub added: Vec<ServingLifetime>,
    pub removed: Vec<ServingLifetime>,
    pub pruned: Vec<u64>,
}

pub(crate) type OrderedIds = Arc<[NodeId]>;

#[derive(Clone, Debug)]
pub(crate) struct ServingCut {
    pub(crate) fingerprint: Fingerprint,
    pub(crate) ids: OrderedIds,
}

impl ServingCut {
    pub(crate) fn new(ids: OrderedIds) -> Self {
        let fingerprint = fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage_from_sorted(&ids)).expect("canonical array"),
        );
        Self { fingerprint, ids }
    }

    fn same_ids(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.ids, &other.ids) || self.ids == other.ids
    }
}

#[derive(Debug, Default)]
pub(crate) struct RecentSets(VecDeque<ServingCut>);

impl RecentSets {
    pub(crate) fn remember(&mut self, fp: Fingerprint, ids: impl IntoIterator<Item = NodeId>) {
        let mut ids: Vec<_> = ids.into_iter().collect();
        ids.sort_unstable();
        ids.dedup();
        self.remember_cut(ServingCut {
            fingerprint: fp,
            ids: ids.into(),
        });
    }

    pub(crate) fn remember_cut(&mut self, mut cut: ServingCut) {
        self.share(&mut cut);
        if self
            .0
            .back()
            .is_some_and(|last| last.fingerprint == cut.fingerprint && last.same_ids(&cut))
        {
            return;
        }
        self.0.push_back(cut);
        if self.0.len() > SNAPSHOT_HISTORY {
            self.0.pop_front();
        }
    }

    /// Share exactly equal cuts once at publication, rather than comparing the
    /// same live and archive inventory on every recognized equal request.
    pub(crate) fn share(&self, cut: &mut ServingCut) {
        if let Some(existing) = self
            .0
            .iter()
            .find(|existing| existing.fingerprint == cut.fingerprint && existing.same_ids(cut))
        {
            cut.ids = existing.ids.clone();
        }
    }

    /// Unequal exact cuts for the same digest are ambiguous; neither wins.
    pub(crate) fn matching<'a>(
        &'a self,
        other: Option<&'a Self>,
        fp: Fingerprint,
    ) -> Option<&'a [NodeId]> {
        let mut candidates = self
            .0
            .iter()
            .chain(other.into_iter().flat_map(|sets| &sets.0))
            .filter(|cut| cut.fingerprint == fp);
        let first = candidates.next()?;
        (!candidates.any(|other| !first.same_ids(other))).then_some(&first.ids)
    }
}

type Lifetimes = BTreeMap<u64, ServingLifetime>;

#[derive(Default)]
pub(crate) struct ArchiveHistory {
    shared: BTreeMap<NodeId, Lifetimes>,
    mailbox: HashMap<Shelf, HashMap<RingKey, Lifetimes>>,
    live_admissions: HashMap<u64, ServingProjection>,
    removals: HashMap<u64, (u64, ServingProjection)>,
    usable: bool,
    sequence: Option<u64>,
    #[cfg(test)]
    touched_lifetimes: usize,
    // One projection memo, not an unbounded cache keyed by network requests.
    last: Option<((RingKey, Shelf), RecentSets)>,
}

impl ArchiveHistory {
    pub(crate) fn replace(&mut self, facts: Option<Vec<ServingLifetime>>) {
        let mut next = Self::default();
        if let Some(facts) = facts {
            next.usable = true;
            for fact in facts {
                next.insert(fact);
            }
            if let Some(((ring, shelf), _)) = &self.last
                && self.facts(*ring, *shelf).eq(next.facts(*ring, *shelf))
            {
                next.last = self.last.take();
            }
        }
        *self = next;
    }

    pub(crate) fn set_sequence(&mut self, sequence: u64) {
        self.sequence = self.usable.then_some(sequence);
    }

    fn projection_mut(&mut self, projection: ServingProjection) -> &mut Lifetimes {
        match projection {
            ServingProjection::Shared { paid } => self.shared.entry(paid.key()).or_default(),
            ServingProjection::Mailbox { ring, shelf } => self
                .mailbox
                .entry(shelf)
                .or_default()
                .entry(ring)
                .or_default(),
        }
    }

    fn invalidate(&mut self, projection: ServingProjection) {
        if self
            .last
            .as_ref()
            .is_some_and(|((ring, shelf), _)| projection.includes(*ring, *shelf))
        {
            self.last = None;
        }
    }

    fn insert(&mut self, fact: ServingLifetime) {
        #[cfg(test)]
        {
            self.touched_lifetimes += 1;
        }
        self.invalidate(fact.projection);
        match fact.removed {
            Some(removed) => {
                self.removals
                    .insert(removed, (fact.admitted, fact.projection));
            }
            None => {
                self.live_admissions.insert(fact.admitted, fact.projection);
            }
        }
        self.projection_mut(fact.projection)
            .insert(fact.admitted, fact);
    }

    pub(crate) fn apply_delta(&mut self, delta: &RecognitionDelta) -> bool {
        if self.sequence != Some(delta.from) || delta.to < delta.from {
            return false;
        }
        let new_ordinal = |ordinal| ordinal > delta.from && ordinal <= delta.to;
        let additions: HashMap<_, _> = delta
            .added
            .iter()
            .map(|fact| (fact.admitted, fact.projection))
            .collect();
        if additions.len() != delta.added.len()
            || delta
                .added
                .iter()
                .any(|fact| !new_ordinal(fact.admitted) || fact.removed.is_some())
            || delta.removed.iter().any(|fact| {
                !fact
                    .removed
                    .is_some_and(|removed| new_ordinal(removed) && removed > fact.admitted)
                    || self
                        .live_admissions
                        .get(&fact.admitted)
                        .or_else(|| additions.get(&fact.admitted))
                        != Some(&fact.projection)
            })
        {
            return false;
        }
        for &fact in &delta.added {
            self.insert(fact);
        }
        for &fact in &delta.removed {
            self.live_admissions.remove(&fact.admitted);
            self.insert(fact);
        }
        self.discard(&delta.pruned);
        self.sequence = Some(delta.to);
        true
    }

    fn shared_range(
        &self,
        shelf: Shelf,
    ) -> std::collections::btree_map::Range<'_, NodeId, Lifetimes> {
        self.shared.range(shelf.key()..=prefix_end(shelf))
    }

    fn facts(&self, ring: RingKey, shelf: Shelf) -> impl Iterator<Item = &ServingLifetime> {
        self.shared_range(shelf)
            .flat_map(|(_, facts)| facts.values())
            .chain(
                self.mailbox
                    .get(&shelf)
                    .and_then(|rings| rings.get(&ring))
                    .into_iter()
                    .flat_map(Lifetimes::values),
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

    #[cfg(test)]
    pub(crate) fn for_shelf(&mut self, ring: RingKey, shelf: Shelf) -> Option<&RecentSets> {
        self.for_observer(ring, shelf, &RecentSets::default())
    }

    pub(crate) fn for_observer(
        &mut self,
        ring: RingKey,
        shelf: Shelf,
        live: &RecentSets,
    ) -> Option<&RecentSets> {
        if !self.usable {
            return None;
        }
        let key = (ring, shelf);
        if self.last.as_ref().is_none_or(|(cached, _)| *cached != key) {
            #[cfg(test)]
            crate::tenant::get_serving_work::record(|work| work.archive_rebuilds += 1);
            let mut sets = rebuild(self.facts(ring, shelf));
            for cut in &mut sets.0 {
                live.share(cut);
            }
            self.last = Some((key, sets));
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
            let mut retired = facts.values().filter_map(|fact| fact.removed).peekable();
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
                let mut retired = facts.values().filter_map(|fact| fact.removed).peekable();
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
        for removed in removals {
            let Some((admitted, projection)) = self.removals.remove(removed) else {
                continue;
            };
            #[cfg(test)]
            {
                self.touched_lifetimes += 1;
            }
            self.invalidate(projection);
            let facts = self.projection_mut(projection);
            facts.remove(&admitted);
            if facts.is_empty() {
                match projection {
                    ServingProjection::Shared { paid } => {
                        self.shared.remove(&paid.key());
                    }
                    ServingProjection::Mailbox { ring, shelf } => {
                        let rings = self.mailbox.get_mut(&shelf).expect("mailbox projection");
                        rings.remove(&ring);
                        if rings.is_empty() {
                            self.mailbox.remove(&shelf);
                        }
                    }
                }
            }
        }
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
                MembershipWalk::new(
                    archive
                        .shared_range(shelf)
                        .flat_map(|(_, facts)| facts.values()),
                )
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
        .recent(|owners| cuts.push(owners.keys().copied().collect::<OrderedIds>()));
    let mut history = RecentSets::default();
    for ids in cuts.into_iter().rev() {
        history.remember_cut(ServingCut::new(ids));
    }
    history
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r3_incremental_lifetimes_match_full_cuts_and_touch_only_the_delta() {
        use crate::contract::{AddressFamily, ConnectionId};
        let ring = RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        };
        let other_ring = RingKey {
            connection: ConnectionId(2),
            ..ring
        };
        let prefix = Shelf::cut(1, [0; 32]).unwrap();
        let narrower = Shelf::cut(2, [0x40; 32]).unwrap();
        let other = Shelf::cut(1, [0x80; 32]).unwrap();
        let mut full: Vec<_> = (1..=128)
            .map(|admitted| ServingLifetime {
                id: [admitted as u8; 32],
                projection: ServingProjection::Shared { paid: other },
                admitted,
                removed: None,
            })
            .collect();
        let mut archive = ArchiveHistory::default();
        archive.replace(Some(full.clone()));
        archive.set_sequence(128);
        let original = ServingLifetime {
            id: [200; 32],
            projection: ServingProjection::Shared { paid: narrower },
            admitted: 129,
            removed: None,
        };
        let mailbox = ServingLifetime {
            projection: ServingProjection::Mailbox {
                ring,
                shelf: prefix,
            },
            admitted: 130,
            ..original
        };
        let assert_cuts = |archive: &mut ArchiveHistory, full: &[ServingLifetime]| {
            let mut rebuilt = ArchiveHistory::default();
            rebuilt.replace(Some(full.to_vec()));
            for queried in [ring, other_ring] {
                for shelf in [prefix, narrower, other] {
                    let facts: Vec<_> = archive.facts(queried, shelf).copied().collect();
                    assert_eq!(
                        facts,
                        rebuilt.facts(queried, shelf).copied().collect::<Vec<_>>()
                    );
                    let cuts = |history: &mut ArchiveHistory| {
                        history
                            .for_shelf(queried, shelf)
                            .unwrap()
                            .0
                            .iter()
                            .map(|cut| (cut.fingerprint, cut.ids.clone()))
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(cuts(archive), cuts(&mut rebuilt));
                }
            }
        };
        let delta = |from, to, added, removed, pruned| RecognitionDelta {
            from,
            to,
            added,
            removed,
            pruned,
        };
        archive.for_shelf(ring, other).unwrap();
        let count = archive.touched_lifetimes;
        assert!(archive.apply_delta(&delta(128, 129, vec![original], vec![], vec![])));
        assert_eq!(archive.touched_lifetimes - count, 1);
        assert!(archive.last.is_some(), "unrelated memo must survive");
        full.push(original);
        assert_cuts(&mut archive, &full);
        assert!(archive.apply_delta(&delta(129, 130, vec![mailbox], vec![], vec![])));
        full.push(mailbox);
        assert_cuts(&mut archive, &full);
        let retired = ServingLifetime {
            removed: Some(131),
            ..original
        };
        let count = archive.touched_lifetimes;
        assert!(archive.apply_delta(&delta(130, 131, vec![], vec![retired], vec![])));
        assert_eq!(archive.touched_lifetimes - count, 1);
        full[128] = retired;
        assert_cuts(&mut archive, &full);
        assert!(!archive.apply_delta(&delta(130, 131, vec![], vec![], vec![131])));
        assert!(archive.apply_delta(&delta(131, 131, vec![], vec![], vec![131])));
        full.remove(128);
        assert_cuts(&mut archive, &full);
    }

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
        assert_eq!(&*history.0.front().unwrap().ids, &[[1; 32]]);
        assert_eq!(history.0.back().unwrap().ids.len(), 16);
        let other = Shelf::cut(1, [0xff; 32]).unwrap();
        assert!(prefix_end(paid) < other.key());
        assert_eq!(prefix_end(Shelf::cut(256, [9; 32]).unwrap()), [9; 32]);
    }

    #[test]
    fn r1_a_collision_between_live_and_durable_is_ambiguous() {
        let mut live = RecentSets::default();
        let mut durable = RecentSets::default();
        let fp = [1; 16];
        live.remember(fp, [[2; 32]]);
        durable.remember(fp, [[3; 32]]);
        assert!(live.matching(Some(&durable), fp).is_none());
        assert_eq!(live.matching(None, fp), Some([[2; 32]].as_slice()));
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
        assert!(history.0.front().unwrap().ids.is_empty());
        assert_eq!(&*history.0.back().unwrap().ids, &[[2; 32]]);
    }
}
