//! Old-wins XOR buckets, with explicit incumbent probing and stale-probe fencing.
use crate::contract::{AddressFamily, NetworkPath, Peer, WallTime};
use crate::reach::{RouteEvidence, updated_route};
use crate::seats::{NodeId, class_of, xor_distance};
use std::time::Duration;

const T_GOOD: Duration = Duration::from_secs(2 * 60 * 60);
const T_PROBE: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contact {
    pub peer: Peer,
    pub namer: Option<Peer>,
    pub first_hand: bool,
}

impl Contact {
    fn evidence(self) -> RouteEvidence {
        match (self.first_hand, self.namer) {
            (true, _) => RouteEvidence::Exchange(self.peer, NetworkPath::Direct),
            (false, Some(namer)) => RouteEvidence::Named(self.peer, namer),
            (false, None) => RouteEvidence::Replace(self),
        }
    }

    pub(crate) fn independent_namer(self, own: Peer) -> Option<Peer> {
        self.namer.filter(|namer| {
            namer.id != own.id
                && namer.pointer != own.pointer
                && namer.id != self.peer.id
                && namer.pointer != self.peer.pointer
                && namer.pointer.is_ipv4() == self.peer.pointer.is_ipv4()
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    Filed,
    Refreshed,
    Rejected,
    Probe(Box<Probe>),
}

/// Proposed replacement. Only the live ping attempt needs to retain it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    bucket: usize,
    incumbent: ProbeWitness,
    newcomer: Contact,
    newcomer_good: Option<WallTime>,
}

impl Probe {
    pub fn incumbent(&self) -> Peer {
        self.incumbent.peer
    }
}

/// A pair can leave and be filed again. Evidence can also change at the same
/// wall time, so neither equality of the pair nor equality of time is a fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProbeWitness {
    pub(crate) peer: Peer,
    incarnation: u64,
    evidence: u64,
}

#[derive(Debug)]
struct Entry {
    contact: Contact,
    incarnation: u64,
    evidence: u64,
    filed_at: Option<WallTime>,
    last_good: Option<WallTime>,
    next_probe: Option<WallTime>,
    maintenance_pending: bool,
}

impl Entry {
    fn witness(&self) -> ProbeWitness {
        ProbeWitness {
            peer: self.contact.peer,
            incarnation: self.incarnation,
            evidence: self.evidence,
        }
    }

    fn record_good(&mut self, at: WallTime) {
        let at = self.last_good.map_or(at, |previous| previous.max(at));
        self.last_good = Some(at);
        self.next_probe = Some(WallTime(at.0.saturating_add(T_PROBE)));
        self.observe_route(RouteEvidence::Exchange(
            self.contact.peer,
            NetworkPath::Direct,
        ));
    }

    fn observe_route(&mut self, evidence: RouteEvidence) {
        let contact = updated_route(Some(self.contact), evidence);
        if contact != self.contact || matches!(evidence, RouteEvidence::Exchange(..)) {
            self.evidence = self
                .evidence
                .checked_add(1)
                .expect("book evidence exhausted");
        }
        self.contact = contact;
    }

    fn next_due(&self) -> Option<WallTime> {
        self.next_probe.filter(|_| !self.maintenance_pending)
    }
}

#[derive(Debug)]
pub struct Book {
    own_id: NodeId,
    family: AddressFamily,
    capacity: usize,
    buckets: Vec<Vec<Entry>>,
    next_incarnation: u64,
    // A lower bound: extending or removing an entry may leave one early
    // calendar wake. Only the due scan examines all the buckets.
    next_maintenance: Option<WallTime>,
}

pub fn bucket_index(own: &NodeId, other: &NodeId) -> Option<usize> {
    let distance = xor_distance(own, other);
    distance
        .iter()
        .position(|byte| *byte != 0)
        .map(|index| 255 - (index * 8 + distance[index].leading_zeros() as usize))
}

impl Book {
    pub fn new(own_id: NodeId, family: AddressFamily, capacity: usize) -> Self {
        Self {
            own_id,
            family,
            capacity,
            buckets: (0..256).map(|_| Vec::new()).collect(),
            next_incarnation: 0,
            next_maintenance: None,
        }
    }

    pub fn contacts(&self) -> Vec<Contact> {
        self.buckets
            .iter()
            .flatten()
            .map(|entry| entry.contact)
            .collect()
    }

    pub fn nearest(&self, target: &NodeId, limit: usize) -> Vec<Peer> {
        let mut peers: Vec<_> = self
            .contacts()
            .into_iter()
            .map(|contact| contact.peer)
            .collect();
        peers.sort_by_key(|peer| xor_distance(&peer.id, target));
        peers.truncate(limit);
        peers
    }

    pub(crate) fn forget_contact(&mut self, peer: Peer) {
        if let Some(index) = bucket_index(&self.own_id, &peer.id) {
            self.buckets[index].retain(|entry| entry.contact.peer != peer);
        }
    }

    pub(crate) fn direct_failure(&mut self, peer: Peer) {
        if let Some(index) = bucket_index(&self.own_id, &peer.id) {
            self.buckets[index].retain_mut(|entry| {
                if entry.contact.peer != peer {
                    return true;
                }
                entry.contact =
                    updated_route(Some(entry.contact), RouteEvidence::DirectFailure(peer));
                // With no named route, the old pointer has no fallback left.
                entry.contact.namer.is_some()
            });
        }
    }

    pub(crate) fn named_route_witness(&self, peer: Peer, carrier: Peer) -> Option<ProbeWitness> {
        let bucket = bucket_index(&self.own_id, &peer.id)?;
        self.buckets[bucket]
            .iter()
            .find(|entry| entry.contact.peer == peer && entry.contact.namer == Some(carrier))
            .map(Entry::witness)
    }

    pub(crate) fn retire_named_route(&mut self, witness: ProbeWitness) {
        if let Some(bucket) = bucket_index(&self.own_id, &witness.peer.id) {
            self.buckets[bucket].retain(|entry| entry.witness() != witness);
        }
    }

    pub fn observe_contact(&mut self, contact: Contact) -> Observation {
        self.observe(contact.evidence(), None, None)
    }

    pub(crate) fn observe_at(&mut self, evidence: RouteEvidence, now: WallTime) -> Observation {
        self.observe(
            evidence,
            Some(now),
            matches!(evidence, RouteEvidence::Exchange(_, NetworkPath::Direct)).then_some(now),
        )
    }

    fn observe(
        &mut self,
        evidence: RouteEvidence,
        now: Option<WallTime>,
        good: Option<WallTime>,
    ) -> Observation {
        let contact = updated_route(None, evidence);
        let peer = contact.peer;
        let family_matches = matches!(
            (self.family, peer.pointer),
            (AddressFamily::Ipv4, std::net::SocketAddr::V4(_))
                | (AddressFamily::Ipv6, std::net::SocketAddr::V6(_))
        );
        if !family_matches || class_of(peer.pointer.ip()).is_none() || self.capacity == 0 {
            return Observation::Rejected;
        }
        let Some(index) = bucket_index(&self.own_id, &peer.id) else {
            return Observation::Rejected;
        };
        let bucket = &mut self.buckets[index];
        let incumbent =
            if let Some(found) = bucket.iter_mut().find(|old| old.contact.peer.id == peer.id) {
                if found.contact.peer.pointer == peer.pointer {
                    if let Some(at) = good {
                        found.record_good(at);
                        let next = found.next_due();
                        self.note_due(next);
                    } else {
                        found.observe_route(evidence);
                    }
                    return Observation::Refreshed;
                }
                // Second-pointer claim MUST probe even when the bucket is sparse.
                found.witness()
            } else if bucket.len() < self.capacity {
                self.file(index, contact, now, good);
                return Observation::Filed;
            } else {
                bucket[0].witness()
            };
        Observation::Probe(Box::new(Probe {
            bucket: index,
            incumbent,
            newcomer: contact,
            newcomer_good: good,
        }))
    }

    pub fn finish_probe(&mut self, probe: Probe, alive: bool) -> Observation {
        self.finish_admission(probe, alive, None)
    }

    pub(crate) fn finish_admission(
        &mut self,
        probe: Probe,
        alive: bool,
        now: Option<WallTime>,
    ) -> Observation {
        let bucket = &mut self.buckets[probe.bucket];
        let Some(index) = bucket.iter().position(|entry| {
            entry.contact.peer == probe.incumbent.peer
                && entry.incarnation == probe.incumbent.incarnation
        }) else {
            return Observation::Rejected;
        };
        let incumbent = &mut bucket[index];
        if alive {
            if let Some(at) = now {
                incumbent.record_good(at);
                let next = incumbent.next_due();
                self.note_due(next);
            }
            return Observation::Rejected;
        }
        if incumbent.evidence != probe.incumbent.evidence {
            return Observation::Rejected;
        }
        bucket.remove(index);
        if !bucket
            .iter()
            .any(|entry| entry.contact.peer.id == probe.newcomer.peer.id)
        {
            self.file(probe.bucket, probe.newcomer, now, probe.newcomer_good);
        }
        Observation::Filed
    }

    fn file(
        &mut self,
        bucket: usize,
        contact: Contact,
        now: Option<WallTime>,
        good: Option<WallTime>,
    ) {
        let next_probe = now.map(|at| WallTime(at.0.saturating_add(T_PROBE)));
        self.buckets[bucket].push(Entry {
            contact: updated_route(None, RouteEvidence::Replace(contact)),
            incarnation: self.next_incarnation,
            evidence: 0,
            filed_at: now,
            last_good: good,
            next_probe,
            maintenance_pending: false,
        });
        self.next_incarnation = self
            .next_incarnation
            .checked_add(1)
            .expect("book incarnation exhausted");
        self.note_due(next_probe);
    }

    fn note_due(&mut self, at: Option<WallTime>) {
        if let Some(at) = at {
            self.next_maintenance = Some(self.next_maintenance.map_or(at, |next| next.min(at)));
        }
    }

    pub(crate) fn next_maintenance(&self) -> Option<WallTime> {
        self.next_maintenance
    }

    pub(crate) fn due_probes(&self, now: WallTime) -> Vec<ProbeWitness> {
        self.buckets
            .iter()
            .flatten()
            .filter_map(|entry| {
                entry
                    .next_due()
                    .filter(|at| *at <= now)
                    .map(|_| entry.witness())
            })
            .collect()
    }

    /// Called only after the mover effects for the entire due batch exist.
    pub(crate) fn start_due_probes(&mut self, now: WallTime) {
        for entry in self.buckets.iter_mut().flatten() {
            if entry.next_due().is_some_and(|at| at <= now) {
                entry.maintenance_pending = true;
                entry.next_probe = Some(WallTime(now.0.saturating_add(T_PROBE)));
            }
        }
        self.next_maintenance = self
            .buckets
            .iter()
            .flatten()
            .filter_map(Entry::next_due)
            .min();
    }

    pub(crate) fn finish_maintenance(
        &mut self,
        witness: ProbeWitness,
        now: WallTime,
        result: MaintenanceResult,
    ) {
        let Some(bucket) = bucket_index(&self.own_id, &witness.peer.id) else {
            return;
        };
        let entries = &mut self.buckets[bucket];
        let Some(index) = entries.iter().position(|entry| {
            entry.contact.peer == witness.peer
                && entry.incarnation == witness.incarnation
                && entry.maintenance_pending
        }) else {
            return;
        };
        let entry = &mut entries[index];
        entry.maintenance_pending = false;
        if entry.evidence == witness.evidence {
            match result {
                MaintenanceResult::Pong => entry.record_good(now),
                MaintenanceResult::NonAnswer
                    if entry
                        .last_good
                        .or(entry.filed_at)
                        .is_some_and(|last| now.0.saturating_sub(last.0) >= T_GOOD) =>
                {
                    entries.remove(index);
                    return;
                }
                _ => {}
            }
        }
        let next = entry.next_due();
        self.note_due(next);
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum MaintenanceResult {
    Pong,
    NonAnswer,
    Inconclusive,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn contact(value: u8, port: u16) -> Contact {
        Contact {
            peer: Peer {
                id: [value; 32],
                pointer: std::net::SocketAddr::from(([192, 0, 2, 1], port)),
            },
            namer: None,
            first_hand: true,
        }
    }

    #[test]
    fn a2_carrier_failure_retires_only_the_observation_the_leg_used() {
        let mut book = Book::new([0; 32], AddressFamily::Ipv4, 2);
        let peer = contact(32, 1700).peer;
        let helper = contact(33, 1701).peer;
        let now = WallTime(Duration::ZERO);
        let learned = RouteEvidence::Named(peer, helper);
        let carried = RouteEvidence::Exchange(peer, NetworkPath::Carried { carrier: helper });
        book.observe_at(learned, now);
        book.direct_failure(peer);
        let original = book.named_route_witness(peer, helper).expect("named route");
        book.observe_at(carried, now);
        book.retire_named_route(original);
        let fresh = book
            .named_route_witness(peer, helper)
            .expect("newer carried reply");
        assert_ne!(original, fresh);
        book.retire_named_route(fresh);
        assert!(book.contacts().is_empty());
    }

    #[test]
    fn sparse_second_pointer_and_full_bucket_keep_live_incumbent() {
        let mut book = Book::new([0; 32], AddressFamily::Ipv4, 2);
        assert_eq!(bucket_index(&[0; 32], &[0; 32]), None);
        assert_eq!(book.observe_contact(contact(128, 1700)), Observation::Filed);
        let Observation::Probe(probe) = book.observe_contact(contact(128, 1701)) else {
            panic!("must probe");
        };
        assert_eq!(probe.incumbent(), contact(128, 1700).peer);
        assert_eq!(book.finish_probe(*probe, true), Observation::Rejected);
        assert_eq!(book.nearest(&[0; 32], 32)[0].pointer.port(), 1700);
        book.observe_contact(contact(129, 1700));
        let Observation::Probe(probe) = book.observe_contact(contact(130, 1700)) else {
            panic!("must probe oldest");
        };
        let Observation::Probe(stale) = book.observe_contact(contact(131, 1700)) else {
            panic!("must probe oldest");
        };
        assert_eq!(book.finish_probe(*probe, false), Observation::Filed);
        assert_eq!(book.finish_probe(*stale, false), Observation::Rejected);
        assert_eq!(book.contacts().len(), 2);
    }
}
