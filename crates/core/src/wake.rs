//! Actual-merge-only wake queue over the already-held listing.
use crate::directory::ListingEntry;
use crate::seats::NodeId;
use std::collections::{HashSet, VecDeque};

#[derive(Debug)]
pub struct Cascade {
    remaining: VecDeque<NodeId>,
    batch: usize,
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
        held_depth: u16,
        listing_order: &[ListingEntry],
        writer: bool,
    ) -> Option<Self> {
        if new_boxes == 0 {
            return None;
        }
        let eligible: HashSet<_> = listing_order
            .iter()
            .filter(|entry| {
                entry.write_depth == held_depth || entry.write_depth == held_depth.saturating_add(1)
            })
            .map(|entry| entry.id)
            .collect();
        let mut seen = HashSet::new();
        let remaining = listing_order
            .iter()
            .filter(|entry| {
                eligible.contains(&entry.id) && entry.id != own && seen.insert(entry.id)
            })
            .map(|entry| entry.id)
            .collect::<VecDeque<_>>();
        if remaining.is_empty() {
            return None;
        }
        Some(Self {
            remaining,
            batch: integer_sqrt(eligible.len()).max(4) - 1,
            writer,
            first: true,
        })
    }
    pub fn schedule_wake_batch(&mut self) -> Vec<NodeId> {
        let count = if std::mem::take(&mut self.first) {
            1
        } else {
            self.batch
        };
        let batch = self
            .remaining
            .drain(..count.min(self.remaining.len()))
            .collect();
        if count != 1 && !self.writer {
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
        assert!(Cascade::on_merge(0, [0; 32], 4, &listing, false).is_none());
        let mut cascade = Cascade::on_merge(1, [0; 32], 4, &listing, false).unwrap();
        assert_eq!(cascade.schedule_wake_batch().len(), 1);
        assert_eq!(cascade.schedule_wake_batch().len(), 4);
        assert!(!cascade.pending());
        assert_eq!(integer_sqrt(usize::MAX), (1usize << (usize::BITS / 2)) - 1);
    }
}
