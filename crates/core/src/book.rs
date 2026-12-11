//! Old-wins XOR buckets, with explicit incumbent probing and stale-probe fencing.
use crate::contract::{AddressFamily, Peer};
use crate::seats::{NodeId, class_of, xor_distance};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contact {
    pub peer: Peer,
    pub namer: Option<Peer>,
    pub first_hand: bool,
}

impl Contact {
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
    incumbent: Peer,
    newcomer: Contact,
}

impl Probe {
    pub fn incumbent(&self) -> Peer {
        self.incumbent
    }
}

#[derive(Debug)]
pub struct Book {
    own_id: NodeId,
    family: AddressFamily,
    capacity: usize,
    buckets: Vec<Vec<Contact>>,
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
            buckets: vec![Vec::new(); 256],
        }
    }

    pub fn contacts(&self) -> Vec<Contact> {
        self.buckets.iter().flatten().copied().collect()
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
            self.buckets[index].retain(|contact| contact.peer != peer);
        }
    }

    pub fn observe_contact(&mut self, contact: Contact) -> Observation {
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
        let incumbent = if let Some(found) = bucket.iter_mut().find(|old| old.peer.id == peer.id) {
            if found.peer.pointer == peer.pointer {
                if contact.first_hand {
                    found.first_hand = true;
                    found.namer = None;
                }
                return Observation::Refreshed;
            }
            // Second-pointer claim MUST probe even when the bucket is sparse.
            found.peer
        } else if bucket.len() < self.capacity {
            bucket.push(contact);
            return Observation::Filed;
        } else {
            bucket[0].peer
        };
        Observation::Probe(Box::new(Probe {
            bucket: index,
            incumbent,
            newcomer: contact,
        }))
    }

    pub fn finish_probe(&mut self, probe: Probe, alive: bool) -> Observation {
        if alive {
            return Observation::Rejected;
        }
        let bucket = &mut self.buckets[probe.bucket];
        // A second outstanding probe cannot evict a replacement admitted earlier.
        let Some(index) = bucket
            .iter()
            .position(|contact| contact.peer == probe.incumbent)
        else {
            return Observation::Rejected;
        };
        bucket.remove(index);
        if !bucket
            .iter()
            .any(|contact| contact.peer.id == probe.newcomer.peer.id)
        {
            bucket.push(probe.newcomer);
        }
        Observation::Filed
    }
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
