//! Actual-merge-only wake queue over the already-held listing.
use crate::directory::ListingEntry;
use crate::seats::NodeId;
use crate::tenant::Shelf;
use std::collections::{HashMap, VecDeque, hash_map::Entry};

#[derive(Debug)]
pub struct Recipient {
    pub id: NodeId,
    pub shelf: Shelf,
}

#[derive(Debug)]
pub struct Cascade {
    source: Shelf,
    own: NodeId,
    // Keep the selected IDs here after draining; a coalesced merge cannot
    // schedule them again. Eligible self contributes to R but never queues.
    eligible: HashMap<NodeId, Shelf>,
    remaining: VecDeque<NodeId>,
    writer: bool,
    first: bool,
}

pub fn integer_sqrt(value: usize) -> usize {
    if value < 2 {
        return value;
    }
    let mut low = 1;
    let mut high = value / 2 + 1;
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        if middle <= value / middle {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    low
}

impl Cascade {
    /// listing_order is randomized externally. R includes eligible self while
    /// destinations exclude self. Duplicate entries never create duplicate sends.
    pub fn on_merge(
        new_boxes: usize,
        own: NodeId,
        source: Shelf,
        listing_order: &[ListingEntry],
        writer: bool,
    ) -> Option<Self> {
        if new_boxes == 0 {
            return None;
        }
        let mut cascade = Self {
            source,
            own,
            eligible: HashMap::new(),
            remaining: VecDeque::new(),
            writer,
            first: true,
        };
        cascade.coalesce(listing_order, writer);
        cascade.pending().then_some(cascade)
    }
    pub fn coalesce(&mut self, listing_order: &[ListingEntry], writer: bool) {
        self.writer |= writer;
        for entry in listing_order {
            let Some(depth) = entry.write_depth.checked_sub(1) else {
                continue;
            };
            if depth != self.source.depth() && depth + 1 != self.source.depth() {
                continue;
            }
            match self.eligible.entry(entry.id) {
                Entry::Vacant(slot) => {
                    slot.insert(Shelf::cut(depth, self.source.key()).expect("eligible held rung"));
                    if entry.id != self.own {
                        self.remaining.push_back(entry.id);
                    }
                }
                // A co-tenant address takes precedence over an ancestor
                // address, independent of listing order. Never requeue a send.
                Entry::Occupied(mut slot) if depth == self.source.depth() => {
                    slot.insert(self.source);
                }
                Entry::Occupied(_) => {}
            }
        }
    }
    pub fn schedule_wake_batch(&mut self) -> Vec<Recipient> {
        let first = std::mem::take(&mut self.first);
        let count = if first {
            1
        } else {
            integer_sqrt(self.eligible.len()).max(4) - 1
        };
        let batch = self
            .remaining
            .drain(..count.min(self.remaining.len()))
            .map(|id| Recipient {
                id,
                shelf: self.eligible[&id],
            })
            .collect();
        if !first && !self.writer {
            self.remaining.clear();
        }
        batch
    }
    pub fn pending(&self) -> bool {
        !self.remaining.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn includes_self_in_r_but_never_destinations_and_no_merge_means_no_wakes() {
        let listing: Vec<_> = (0..25)
            .map(|id| ListingEntry {
                id: [id; 32],
                write_depth: 5,
            })
            .collect();
        let source = Shelf::cut(4, [0; 32]).unwrap();
        assert!(Cascade::on_merge(0, [0; 32], source, &listing, false).is_none());
        let mut cascade = Cascade::on_merge(1, [0; 32], source, &listing, false).unwrap();
        assert_eq!(cascade.schedule_wake_batch()[0].id, [1; 32]);
        let next = cascade.schedule_wake_batch();
        assert_eq!(next.len(), 4);
        assert!(
            next.iter()
                .enumerate()
                .all(|(i, r)| r.id == [i as u8 + 2; 32])
        );
        assert!(!cascade.pending());
        assert_eq!(integer_sqrt(usize::MAX), (1usize << (usize::BITS / 2)) - 1);
    }

    #[test]
    fn b04_root_has_only_co_tenants() {
        let root = Shelf::cut(0, [0xff; 32]).unwrap();
        let impossible_ancestor = ListingEntry {
            id: [1; 32],
            write_depth: 0,
        };
        assert!(Cascade::on_merge(1, [0; 32], root, &[impossible_ancestor], true).is_none());
        let co_tenant = ListingEntry {
            id: [2; 32],
            write_depth: 1,
        };
        let mut queue =
            Cascade::on_merge(1, [0; 32], root, &[impossible_ancestor, co_tenant], true).unwrap();
        let [recipient]: [Recipient; 1] = queue.schedule_wake_batch().try_into().unwrap();
        assert_eq!(recipient.id, co_tenant.id);
        assert_eq!(recipient.shelf, root);
        assert!(!queue.pending());
    }
}
