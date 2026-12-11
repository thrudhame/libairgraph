//! Lookup arithmetic and generation-fenced connection/family lifecycle.
use crate::book::Book;
use crate::contract::{Entropy, EntropyError, Generation, GenerationContext, Peer, RingKey};
use crate::seats::{NodeId, xor_distance};
use std::collections::HashSet;
use std::net::SocketAddr;

#[derive(Debug)]
pub struct Lookup {
    target: NodeId,
    known: Vec<Peer>,
    queried: HashSet<NodeId>,
    pending: HashSet<NodeId>,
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
        if !self.pending.remove(&from) {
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
        self.known.retain(|peer| peer.id != from);
    }
    pub(crate) fn forget_peer(&mut self, peer: Peer) {
        if self.known.contains(&peer) {
            self.known.retain(|known| *known != peer);
            self.pending.remove(&peer.id);
        }
    }
    /// A round settles only with neither a closer node NOR a new member.
    /// The candidate set is not truncated to a single bounded nodes response.
    pub fn advance_lookup(&mut self, alpha: usize) -> Vec<Peer> {
        self.advance_nearest(alpha, usize::MAX)
    }

    /// Point resolution walks the nearest frontier, not the full membership
    /// required by shelf discovery. Previously queried ids are never revisited.
    pub(crate) fn advance_nearest(&mut self, alpha: usize, limit: usize) -> Vec<Peer> {
        if self.settled || alpha == 0 {
            return Vec::new();
        }
        self.known
            .sort_by_key(|peer| xor_distance(&peer.id, &self.target));
        if self.pending.is_empty() {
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
            .take(available)
            .copied()
            .collect();
        for peer in &next {
            self.queried.insert(peer.id);
            self.pending.insert(peer.id);
        }
        if next.is_empty() && self.pending.is_empty() {
            self.settled = true;
        }
        next
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingPhase {
    Joining,
    Registering,
    Ready,
    Offline,
}

#[derive(Debug)]
pub struct Ring {
    context: GenerationContext,
    id: NodeId,
    pointer: SocketAddr,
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
    ) -> Self {
        Self {
            context,
            id: peer.id,
            pointer: peer.pointer,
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
    pub fn phase(&self) -> RingPhase {
        self.phase
    }
    pub fn book(&self) -> &Book {
        &self.book
    }
    pub fn seeds(&self) -> &[SocketAddr] {
        &self.seeds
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
    pub(crate) fn forget_contact(&mut self, context: GenerationContext, peer: Peer) {
        if self.accepts(context) {
            self.book.forget_contact(peer);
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
    ) -> Result<bool, EntropyError> {
        if pointer == self.pointer && epoch == self.epoch {
            return Ok(false);
        }
        self.start_rejoin_fence(pointer, epoch, entropy)?;
        Ok(true)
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
