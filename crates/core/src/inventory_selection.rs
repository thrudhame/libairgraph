//! Local, finite selection over a single inventory cut.

use std::collections::BTreeSet;

use airgraph_wire::{schema::Digest, v0::BATCH};

/// A frozen order of inventory IDs. It does not retain or read any bodies.
#[derive(Debug)]
pub struct InventoryCursor {
    ids: Vec<Digest>,
    next: usize,
}

impl InventoryCursor {
    /// Keep the first occurrence of each ID in the supplied order. The caller
    /// may prioritize a shuffled inventory before freezing it here.
    pub fn from_shuffled_ids(mut ids: Vec<Digest>) -> Self {
        let mut seen = BTreeSet::new();
        ids.retain(|id| seen.insert(*id));
        Self { ids, next: 0 }
    }

    /// Advance by up to `BATCH` IDs. Once exhausted, every call returns an
    /// empty slice. Selection does not imply the IDs are still servable.
    pub fn next_batch(&mut self) -> &[Digest] {
        let start = self.next;
        self.next += (self.ids.len() - start).min(BATCH);
        &self.ids[start..self.next]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shuffled_ids(count: usize) -> Vec<Digest> {
        let mut ids: Vec<_> = (0..count)
            .map(|n| {
                let mut id = [0; 32];
                id[..8].copy_from_slice(&(n as u64).to_be_bytes());
                id
            })
            .collect();
        // Fixed non-sorted order without entropy or I/O.
        ids.rotate_left(count / 2);
        ids
    }

    #[test]
    fn r1_local_selection_batches_are_stable_disjoint_and_complete() {
        let ids = shuffled_ids(2 * BATCH + 3);
        let mut cursor = InventoryCursor::from_shuffled_ids(ids.clone());
        let mut seen = BTreeSet::new();
        for expected in ids.chunks(BATCH) {
            let batch = cursor.next_batch();
            assert_eq!(batch, expected);
            for id in batch {
                assert!(seen.insert(*id));
            }
        }
        assert_eq!(seen.len(), ids.len());
        for _ in 0..3 {
            assert!(cursor.next_batch().is_empty());
        }
    }

    #[test]
    fn r1_local_selection_deduplicates_before_batching() {
        let ids = shuffled_ids(BATCH + 1);
        let mut repeated = ids.clone();
        repeated.splice(BATCH..BATCH, [ids[0], ids[BATCH - 1]]);
        repeated.push(ids[BATCH]);

        let mut cursor = InventoryCursor::from_shuffled_ids(repeated);
        assert_eq!(cursor.next_batch(), &ids[..BATCH]);
        assert_eq!(cursor.next_batch(), &ids[BATCH..]);
        assert!(cursor.next_batch().is_empty());
    }

    #[test]
    fn r1_local_selection_exhaustion_never_restarts() {
        let mut empty = InventoryCursor::from_shuffled_ids(Vec::new());
        let ids = shuffled_ids(BATCH);
        let mut exact = InventoryCursor::from_shuffled_ids(ids.clone());
        assert_eq!(exact.next_batch(), ids);
        for _ in 0..3 {
            assert!(empty.next_batch().is_empty());
            assert!(exact.next_batch().is_empty());
        }
    }
}
