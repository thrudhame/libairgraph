//! XOR lookup over known members.
use crate::contract::Peer;
use crate::seats::{NodeId, xor_distance};
use std::collections::HashSet;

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
    /// A round settles only with neither a closer node NOR a new member.
    /// The candidate set is not truncated to a single bounded nodes response.
    pub fn advance_lookup(&mut self, alpha: usize) -> Vec<Peer> {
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
            let members: HashSet<_> = self.known.iter().map(|peer| peer.id).collect();
            if !self.round_members.is_empty()
                && nearest >= self.round_nearest
                && members == self.round_members
            {
                // Unqueried known members must still be visited.
                if self
                    .known
                    .iter()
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
