//! Lookup arithmetic and generation-fenced connection/family lifecycle.
use crate::book::{Book, Contact, MaintenanceResult, Observation, Probe, ProbeWitness};
use crate::contract::{
    Entropy, EntropyError, Generation, GenerationContext, NetworkPath, Peer, RingKey, WallTime,
};
use crate::reach::{RouteEvidence, updated_route};
use crate::seats::{NodeId, xor_distance};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;

#[derive(Debug)]
pub struct Lookup {
    target: NodeId,
    known: Vec<Peer>,
    queried: HashSet<NodeId>,
    pending: HashSet<NodeId>,
    background: HashSet<NodeId>,
    round_nearest: Option<NodeId>,
    round_members: HashSet<NodeId>,
    settled: bool,
}

impl Lookup {
    pub fn new(target: NodeId, seeds: Vec<Peer>) -> Self {
        Self {
            target,
            known: seeds,
            queried: HashSet::new(),
            pending: HashSet::new(),
            background: HashSet::new(),
            round_nearest: None,
            round_members: HashSet::new(),
            settled: false,
        }
    }
    pub fn members(&self) -> &[Peer] {
        &self.known
    }
    pub fn add_candidates(&mut self, peers: &[Peer]) {
        for peer in peers {
            if !self.known.iter().any(|known| known.id == peer.id) {
                self.known.push(*peer);
                self.settled = false;
            }
        }
    }
    pub fn settled(&self) -> bool {
        self.settled
    }
    pub fn observe_reply(&mut self, from: NodeId, peers: &[Peer]) {
        if !self.pending.remove(&from) && !self.background.remove(&from) {
            return;
        }
        for peer in peers {
            if !self.known.iter().any(|known| known.id == peer.id) {
                self.known.push(*peer);
            }
        }
    }
    pub fn failed(&mut self, from: NodeId) {
        self.pending.remove(&from);
        self.background.remove(&from);
        self.known.retain(|peer| peer.id != from);
    }
    pub(crate) fn forget_peer(&mut self, peer: Peer) {
        if self.known.contains(&peer) {
            self.known.retain(|known| *known != peer);
            self.pending.remove(&peer.id);
            self.background.remove(&peer.id);
        }
    }
    pub(crate) fn move_to_background(&mut self, id: NodeId) {
        if self.pending.remove(&id) {
            self.background.insert(id);
        }
    }

    pub(crate) fn forget_idle_peer(&mut self, peer: Peer) {
        if !self.pending.contains(&peer.id) && !self.background.contains(&peer.id) {
            self.forget_peer(peer);
        }
    }

    fn replace_pending_peer(&mut self, peer: Peer) -> Option<Peer> {
        if self.owns_query(peer.id)
            && let Some(old) = self.known.iter_mut().find(|old| old.id == peer.id)
        {
            return Some(std::mem::replace(old, peer));
        }
        None
    }

    fn owns_query(&self, id: NodeId) -> bool {
        self.pending.contains(&id) || self.background.contains(&id)
    }

    /// A round settles only with neither a closer node NOR a new member.
    /// The candidate set is not truncated to a single bounded nodes response.
    pub fn advance_lookup(&mut self, alpha: usize) -> Vec<Peer> {
        self.advance_nearest(alpha, usize::MAX)
    }

    pub(crate) fn has_unqueried(&self) -> bool {
        self.unqueried().next().is_some()
    }

    pub(crate) fn can_issue(&self, alpha: usize, admit: impl FnMut(Peer) -> bool) -> bool {
        !self.settled && self.pending.len() < alpha && self.unqueried().any(admit)
    }

    fn unqueried(&self) -> impl Iterator<Item = Peer> + '_ {
        self.known
            .iter()
            .copied()
            .filter(|peer| !self.queried.contains(&peer.id))
    }

    pub(crate) fn advance_lookup_admitted(
        &mut self,
        alpha: usize,
        admit: impl FnMut(Peer) -> bool,
    ) -> Vec<Peer> {
        self.advance_nearest_admitted(alpha, usize::MAX, admit)
    }

    /// Point resolution walks the nearest frontier, not the full membership
    /// required by shelf discovery. Previously queried ids are never revisited.
    pub(crate) fn advance_nearest(&mut self, alpha: usize, limit: usize) -> Vec<Peer> {
        self.advance_nearest_admitted(alpha, limit, |_| true)
    }

    fn advance_nearest_admitted(
        &mut self,
        alpha: usize,
        limit: usize,
        mut admit: impl FnMut(Peer) -> bool,
    ) -> Vec<Peer> {
        if self.settled || alpha == 0 {
            return Vec::new();
        }
        self.known
            .sort_by_key(|peer| xor_distance(&peer.id, &self.target));
        if self.pending.is_empty() && self.background.is_empty() {
            let nearest = self
                .known
                .first()
                .map(|peer| xor_distance(&peer.id, &self.target));
            let members: HashSet<_> = self.known.iter().take(limit).map(|peer| peer.id).collect();
            if !self.round_members.is_empty()
                && nearest >= self.round_nearest
                && members == self.round_members
            {
                // Unqueried known members must still be visited.
                if self
                    .known
                    .iter()
                    .take(limit)
                    .all(|peer| self.queried.contains(&peer.id))
                {
                    self.settled = true;
                    return Vec::new();
                }
            }
            self.round_nearest = nearest;
            self.round_members = members;
        }
        let available = alpha.saturating_sub(self.pending.len());
        let next: Vec<_> = self
            .known
            .iter()
            .take(limit)
            .filter(|peer| !self.queried.contains(&peer.id))
            .filter(|peer| admit(**peer))
            .take(available)
            .copied()
            .collect();
        for peer in &next {
            self.queried.insert(peer.id);
            self.pending.insert(peer.id);
        }
        if self.pending.is_empty()
            && self.background.is_empty()
            && self
                .known
                .iter()
                .take(limit)
                .all(|peer| self.queried.contains(&peer.id))
        {
            self.settled = true;
        }
        next
    }
}

#[cfg(test)]
#[test]
fn lookup_admission_leaves_deferred_members_unqueried_and_settles_without_a_grant() {
    let peers = [1, 2, 3].map(|serial| Peer {
        id: [serial; 32],
        pointer: ([192, 0, 2, serial], 1700).into(),
    });
    let mut lookup = Lookup::new([0; 32], peers.to_vec());
    assert_eq!(
        lookup.advance_lookup_admitted(3, |peer| peer != peers[0]),
        peers[1..]
    );
    assert_eq!(lookup.advance_lookup_admitted(3, |_| false), []);
    lookup.observe_reply(peers[1].id, &[]);
    lookup.observe_reply(peers[2].id, &[]);
    assert_eq!(lookup.advance_lookup_admitted(3, |_| false), []);
    assert!(!lookup.settled());
    assert_eq!(lookup.advance_lookup_admitted(3, |_| true), peers[..1]);
    lookup.observe_reply(peers[0].id, &[]);
    assert_eq!(lookup.advance_lookup_admitted(3, |_| false), []);
    assert!(lookup.settled());
    assert_eq!(lookup.members(), peers);
}

#[cfg(test)]
#[test]
fn route_failure_keeps_an_active_lookup_slot_for_the_replacement_peer() {
    let first = Peer {
        id: [1; 32],
        pointer: ([192, 0, 2, 1], 1700).into(),
    };
    let replacement = Peer {
        pointer: ([192, 0, 2, 2], 1700).into(),
        ..first
    };
    let mut lookup = Lookup::new(first.id, vec![first]);
    assert_eq!(lookup.advance_lookup(1), [first]);
    lookup.move_to_background(first.id);
    lookup.forget_idle_peer(first);
    lookup.advance_lookup(1);
    assert!(
        !lookup.settled(),
        "the background query still owns its answer"
    );
    lookup.replace_pending_peer(replacement);
    lookup.observe_reply(replacement.id, &[]);
    lookup.advance_lookup(1);
    assert!(lookup.settled());
    assert_eq!(lookup.members(), [replacement]);
    lookup.forget_idle_peer(replacement);
    assert!(lookup.members().is_empty());
}

/// A walk owns the exact pointer/namer pairs it learned, even if the book
/// keeps an incumbent instead. Authorization to carry still comes from the
/// existing Attempt/Helper path.
#[derive(Debug)]
pub(crate) struct NamedLookup {
    pub(crate) lookup: Lookup,
    routes: HashMap<Peer, Contact>,
}

impl NamedLookup {
    pub(crate) fn new(target: NodeId, contacts: impl IntoIterator<Item = Contact>) -> Self {
        let contacts: Vec<_> = contacts.into_iter().collect();
        Self {
            lookup: Lookup::new(
                target,
                contacts.iter().map(|contact| contact.peer).collect(),
            ),
            routes: contacts
                .into_iter()
                .filter_map(|contact| {
                    let namer = contact.namer?;
                    Some((
                        contact.peer,
                        updated_route(None, RouteEvidence::Named(contact.peer, namer)),
                    ))
                })
                .collect(),
        }
    }

    pub(crate) fn from_lookup(lookup: Lookup) -> Self {
        Self {
            lookup,
            routes: HashMap::new(),
        }
    }

    pub(crate) fn learn(&mut self, peers: &[Peer], namer: Peer) {
        for &peer in peers {
            self.update(peer, RouteEvidence::Named(peer, namer));
        }
    }

    fn update(&mut self, peer: Peer, evidence: RouteEvidence) {
        let route = updated_route(self.routes.get(&peer).copied(), evidence);
        self.routes.insert(peer, route);
    }

    pub(crate) fn add_contact(&mut self, contact: Contact) {
        self.lookup.add_candidates(&[contact.peer]);
        if let Some(namer) = contact.namer {
            self.learn(&[contact.peer], namer);
        }
    }

    pub(crate) fn replace_pending_route(&mut self, contact: Contact) {
        if let Some(old) = self.lookup.replace_pending_peer(contact.peer) {
            self.replace_route(old, contact);
        }
    }

    pub(crate) fn replace_idle_route(&mut self, old: Peer, contact: Contact) {
        // An independent live directory query still owns the pointer it sent.
        if !self.lookup.owns_query(old.id)
            && let Some(peer) = self.lookup.known.iter_mut().find(|peer| **peer == old)
        {
            *peer = contact.peer;
            self.replace_route(old, contact);
        }
    }

    fn replace_route(&mut self, old: Peer, contact: Contact) {
        let previous = self.routes.remove(&old);
        self.routes.insert(
            contact.peer,
            updated_route(previous, RouteEvidence::Replace(contact)),
        );
    }

    pub(crate) fn observe_answer(
        &mut self,
        peer: Peer,
        path: NetworkPath,
        peers: &[Peer],
        namer: Peer,
    ) {
        // The book records direct success. The walk still owns its scoped
        // referral for the next operation (e.g. a copy GET after FIND_NODE).
        if let NetworkPath::Carried { .. } = path {
            self.update(peer, RouteEvidence::Exchange(peer, path));
        }
        self.lookup.observe_reply(peer.id, peers);
        self.learn(peers, namer);
    }

    pub(crate) fn failed(&mut self, id: NodeId) {
        self.lookup.failed(id);
        self.routes.retain(|peer, _| peer.id != id);
    }

    pub(crate) fn forget_peer(&mut self, peer: Peer) {
        self.lookup.forget_peer(peer);
        self.routes.remove(&peer);
    }

    pub(crate) fn forget_idle_peer(&mut self, peer: Peer, direct_failure: bool) {
        if direct_failure && let Some(route) = self.routes.get_mut(&peer) {
            *route = updated_route(Some(*route), RouteEvidence::DirectFailure(peer));
            if route.namer.is_some() {
                return;
            }
        }
        self.lookup.forget_idle_peer(peer);
        if !self.lookup.members().contains(&peer) {
            self.routes.remove(&peer);
        }
    }

    pub(crate) fn namer(&self, peer: Peer, own: Peer) -> Option<Peer> {
        self.routes.get(&peer)?.independent_namer(own)
    }
}

#[derive(Debug)]
pub(crate) struct OwnIdWalk {
    pub(crate) named: NamedLookup,
    seeds: VecDeque<SocketAddr>,
    seed_seen: HashSet<SocketAddr>,
    seed_pending: HashSet<SocketAddr>,
    answered_remote: bool,
    seed_fallbacks: HashSet<SocketAddr>,
}

fn usable_seed_pointer(own: SocketAddr, pointer: SocketAddr) -> bool {
    pointer != own
        && pointer.is_ipv4() == own.is_ipv4()
        && !pointer.ip().to_canonical().is_unspecified()
        && pointer.port() != 0
}

impl OwnIdWalk {
    pub(crate) fn bootstrap(own: Peer, seeds: &[SocketAddr]) -> Self {
        let mut walk = Self::refresh(own, Vec::new());
        walk.add_seeds(own.pointer, seeds);
        walk
    }

    pub(crate) fn refresh(own: Peer, contacts: Vec<Contact>) -> Self {
        Self {
            named: NamedLookup::new(own.id, contacts),
            seeds: VecDeque::new(),
            seed_seen: HashSet::new(),
            seed_pending: HashSet::new(),
            answered_remote: false,
            seed_fallbacks: HashSet::new(),
        }
    }

    pub(crate) fn reconnect(own: Peer, contacts: Vec<Contact>, seeds: &[SocketAddr]) -> Self {
        let mut walk = Self::refresh(own, contacts);
        walk.seed_seen
            .extend(walk.named.lookup.members().iter().map(|peer| peer.pointer));
        walk.seed_fallbacks
            .extend(seeds.iter().copied().filter(|pointer| {
                usable_seed_pointer(own.pointer, *pointer) && walk.seed_seen.contains(pointer)
            }));
        walk.add_seeds(own.pointer, seeds);
        walk
    }

    pub(crate) fn note_remote_answer(&mut self, pointer: SocketAddr) {
        self.answered_remote = true;
        self.seed_fallbacks.remove(&pointer);
    }

    pub(crate) fn peer_failed(&mut self, own: SocketAddr, peer: Peer) {
        self.named.failed(peer.id);
        // Prefer the known identity once. If every cached identity at this
        // configured seed failed, try its pointer without claiming an old ID.
        if !self
            .named
            .lookup
            .members()
            .iter()
            .any(|known| known.pointer == peer.pointer)
            && self.seed_fallbacks.remove(&peer.pointer)
        {
            self.seed_seen.remove(&peer.pointer);
            self.add_seeds(own, &[peer.pointer]);
        }
    }

    pub(crate) fn answered_remote(&self) -> bool {
        self.answered_remote
    }

    pub(crate) fn add_seeds(&mut self, own: SocketAddr, seeds: &[SocketAddr]) {
        self.seeds.extend(seeds.iter().copied().filter(|&pointer| {
            usable_seed_pointer(own, pointer) && self.seed_seen.insert(pointer)
        }));
    }

    pub(crate) fn advance(
        &mut self,
        alpha: usize,
        frontier: usize,
    ) -> (Vec<SocketAddr>, Vec<Peer>) {
        let available =
            alpha.saturating_sub(self.seed_pending.len() + self.named.lookup.pending.len());
        let seeds: Vec<_> = self
            .seeds
            .drain(..available.min(self.seeds.len()))
            .collect();
        self.seed_pending.extend(seeds.iter().copied());
        let peers = self
            .named
            .lookup
            .advance_nearest(alpha.saturating_sub(self.seed_pending.len()), frontier);
        (seeds, peers)
    }

    pub(crate) fn settled(&self) -> bool {
        self.seeds.is_empty() && self.seed_pending.is_empty() && self.named.lookup.settled()
    }

    pub(crate) fn seed_result(&mut self, pointer: SocketAddr, peers: &[Peer]) {
        if self.seed_pending.remove(&pointer) {
            self.named.lookup.add_candidates(peers);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingPhase {
    Joining,
    Registering,
    Ready,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathObservation {
    Unchanged,
    Adopted,
    Retired,
}

#[derive(Debug)]
pub struct Ring {
    context: GenerationContext,
    id: NodeId,
    pointer: SocketAddr,
    pointer_observed: bool,
    epoch: u64,
    phase: RingPhase,
    book: Book,
    seeds: Vec<SocketAddr>,
    bucket_capacity: usize,
}

fn draw_id(entropy: &mut dyn Entropy) -> Result<NodeId, EntropyError> {
    let mut id = [0; 32];
    if let Err(error) = entropy.fill(&mut id) {
        use zeroize::Zeroize;
        id.zeroize();
        return Err(error);
    }
    Ok(id)
}

impl Ring {
    pub fn restore(
        context: GenerationContext,
        peer: Peer,
        epoch: u64,
        seeds: Vec<SocketAddr>,
        bucket_capacity: usize,
        pointer_observed: bool,
    ) -> Self {
        Self {
            context,
            id: peer.id,
            pointer: peer.pointer,
            pointer_observed,
            epoch,
            phase: RingPhase::Joining,
            book: Book::new(peer.id, context.ring.family, bucket_capacity),
            seeds,
            bucket_capacity,
        }
    }
    pub fn own_id_join(
        key: RingKey,
        pointer: SocketAddr,
        epoch: u64,
        seeds: Vec<SocketAddr>,
        bucket_capacity: usize,
        entropy: &mut dyn Entropy,
    ) -> Result<Self, EntropyError> {
        let id = draw_id(entropy)?;
        Ok(Self {
            context: GenerationContext {
                ring: key,
                generation: Generation(1),
            },
            id,
            pointer,
            pointer_observed: false,
            epoch,
            phase: RingPhase::Joining,
            book: Book::new(id, key.family, bucket_capacity),
            seeds,
            bucket_capacity,
        })
    }
    pub fn context(&self) -> GenerationContext {
        self.context
    }
    pub fn peer(&self) -> Peer {
        Peer {
            id: self.id,
            pointer: self.pointer,
        }
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn pointer_observed(&self) -> bool {
        self.pointer_observed
    }
    pub fn phase(&self) -> RingPhase {
        self.phase
    }
    pub fn book(&self) -> &Book {
        &self.book
    }
    pub fn seeds(&self) -> &[SocketAddr] {
        &self.seeds
    }
    pub(crate) fn add_seeds(&mut self, pointers: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut distinct = HashSet::new();
        let eligible: Vec<_> = pointers
            .iter()
            .copied()
            .filter(|&pointer| {
                usable_seed_pointer(self.pointer, pointer) && distinct.insert(pointer)
            })
            .collect();
        for &pointer in &eligible {
            if !self.seeds.contains(&pointer) {
                self.seeds.push(pointer);
            }
        }
        eligible
    }

    pub fn seed_pointers(&self) -> Vec<SocketAddr> {
        let mut seeds = self.seeds.clone();
        for contact in self
            .book
            .contacts()
            .into_iter()
            .filter(|contact| contact.first_hand)
        {
            if contact.peer.pointer != self.pointer && !seeds.contains(&contact.peer.pointer) {
                seeds.push(contact.peer.pointer);
            }
        }
        seeds
    }
    pub fn accepts(&self, context: GenerationContext) -> bool {
        self.context == context && self.phase != RingPhase::Offline
    }
    pub fn observe_contact(
        &mut self,
        context: GenerationContext,
        contact: crate::book::Contact,
    ) -> crate::book::Observation {
        if !self.accepts(context) {
            return crate::book::Observation::Rejected;
        }
        self.book.observe_contact(contact)
    }
    pub fn finish_probe(
        &mut self,
        context: GenerationContext,
        probe: crate::book::Probe,
        alive: bool,
    ) -> crate::book::Observation {
        if !self.accepts(context) {
            return crate::book::Observation::Rejected;
        }
        self.book.finish_probe(probe, alive)
    }
    pub(crate) fn observe_book_contact(
        &mut self,
        context: GenerationContext,
        evidence: RouteEvidence,
        now: WallTime,
    ) -> Observation {
        if !self.accepts(context) {
            return Observation::Rejected;
        }
        self.book.observe_at(evidence, now)
    }
    pub(crate) fn finish_admission(
        &mut self,
        context: GenerationContext,
        probe: Probe,
        alive: bool,
        now: WallTime,
    ) {
        if self.accepts(context) {
            self.book.finish_admission(probe, alive, Some(now));
        }
    }
    pub(crate) fn start_due_probes(&mut self, now: WallTime) {
        self.book.start_due_probes(now);
    }
    pub(crate) fn finish_book_maintenance(
        &mut self,
        context: GenerationContext,
        probe: ProbeWitness,
        now: WallTime,
        result: MaintenanceResult,
    ) {
        if self.accepts(context) {
            self.book.finish_maintenance(probe, now, result);
        }
    }
    pub(crate) fn forget_contact(&mut self, context: GenerationContext, peer: Peer) {
        if self.accepts(context) {
            self.book.forget_contact(peer);
        }
    }
    pub(crate) fn note_direct_failure(&mut self, context: GenerationContext, peer: Peer) {
        if self.accepts(context) {
            self.book.direct_failure(peer);
        }
    }
    pub(crate) fn retire_named_route(&mut self, context: GenerationContext, witness: ProbeWitness) {
        if self.accepts(context) {
            self.book.retire_named_route(witness);
        }
    }
    /// Retire immediately, even if fresh entropy fails; old authority never revives.
    pub fn start_rejoin_fence(
        &mut self,
        pointer: SocketAddr,
        epoch: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<GenerationContext, EntropyError> {
        self.phase = RingPhase::Offline;
        self.context.generation = Generation(
            self.context
                .generation
                .0
                .checked_add(1)
                .expect("generation exhausted"),
        );
        for contact in self.book.contacts() {
            if !self.seeds.contains(&contact.peer.pointer) {
                self.seeds.push(contact.peer.pointer);
            }
        }
        self.book = Book::new([0; 32], self.context.ring.family, self.bucket_capacity);
        self.id = draw_id(entropy)?;
        self.pointer = pointer;
        self.epoch = epoch;
        self.book = Book::new(self.id, self.context.ring.family, self.bucket_capacity);
        self.phase = RingPhase::Joining;
        Ok(self.context)
    }
    pub fn apply_validated_path(
        &mut self,
        pointer: SocketAddr,
        epoch: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<PathObservation, EntropyError> {
        if epoch == self.epoch {
            if pointer == self.pointer {
                self.pointer_observed = true;
                return Ok(PathObservation::Unchanged);
            }
            if !pointer_requires_rejoin(self.pointer, pointer, self.pointer_observed) {
                self.pointer = pointer;
                self.pointer_observed = true;
                return Ok(PathObservation::Adopted);
            }
        }
        self.start_rejoin_fence(pointer, epoch, entropy)?;
        self.pointer_observed = true;
        Ok(PathObservation::Retired)
    }
    pub fn joined(&mut self, context: GenerationContext) -> bool {
        if self.accepts(context) && self.phase == RingPhase::Joining {
            self.phase = RingPhase::Registering;
            true
        } else {
            false
        }
    }
    pub fn registrations_scheduled(&mut self, context: GenerationContext) -> bool {
        if self.accepts(context) && self.phase == RingPhase::Registering {
            self.phase = RingPhase::Ready;
            true
        } else {
            false
        }
    }
    pub fn suspend(&mut self) {
        self.phase = RingPhase::Offline;
    }
}

fn pointer_requires_rejoin(
    current: SocketAddr,
    observed: SocketAddr,
    pointer_observed: bool,
) -> bool {
    pointer_observed && current.ip() != observed.ip()
}

#[cfg(test)]
#[test]
fn pointer_requires_rejoin_only_after_observed_ip_changes() {
    for (current, same_ip, new_ip) in [
        ("192.0.2.1:1700", "192.0.2.1:1701", "192.0.2.2:1700"),
        (
            "[2001:db8::1]:1700",
            "[2001:db8::1]:1701",
            "[2001:db8::2]:1700",
        ),
    ] {
        let current = current.parse().unwrap();
        let same_ip = same_ip.parse().unwrap();
        let new_ip = new_ip.parse().unwrap();
        assert!(!pointer_requires_rejoin(current, new_ip, false));
        assert!(!pointer_requires_rejoin(current, current, true));
        assert!(!pointer_requires_rejoin(current, same_ip, true));
        assert!(pointer_requires_rejoin(current, new_ip, true));
    }
}
