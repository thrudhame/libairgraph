//! In-memory custody history for receipt readers. Reference ordinals have no
//! authority here: a journal pin may change custody without writing a reference.

use std::collections::{HashMap, VecDeque};

type BodyHash = [u8; 32];

struct Lifetime {
    admitted: u64,
    removed: Option<u64>,
}

#[derive(Default)]
pub(super) struct BodyTimeline {
    bodies: HashMap<BodyHash, VecDeque<Lifetime>>,
    closed: VecDeque<(u64, BodyHash)>,
    readers: HashMap<u64, usize>,
    oldest_reader: Option<u64>,
}

impl BodyTimeline {
    pub(super) fn register(&mut self, cut: u64) {
        *self.readers.entry(cut).or_default() += 1;
        self.oldest_reader.get_or_insert(cut);
    }

    pub(super) fn unregister(&mut self, cut: u64) {
        let readers = self.readers.get_mut(&cut).expect("registered body cut");
        *readers -= 1;
        if *readers == 0 {
            self.readers.remove(&cut);
            if self.oldest_reader == Some(cut) {
                self.oldest_reader = self.readers.keys().min().copied();
                self.prune_closed();
            }
        }
    }

    pub(super) fn admit(&mut self, hash: BodyHash, cut: u64) {
        self.bodies.entry(hash).or_default().push_back(Lifetime {
            admitted: cut,
            removed: None,
        });
    }

    pub(super) fn remove(&mut self, hash: BodyHash, cut: u64) {
        let lifetime = self
            .bodies
            .get_mut(&hash)
            .and_then(|history| history.back_mut())
            .expect("live body lifetime");
        debug_assert!(lifetime.removed.is_none());
        lifetime.removed = Some(cut);
        self.closed.push_back((cut, hash));
        self.prune_closed();
    }

    pub(super) fn contains(&self, hash: BodyHash, cut: u64) -> bool {
        let Some(history) = self.bodies.get(&hash) else {
            return false;
        };
        history
            .partition_point(|lifetime| lifetime.admitted <= cut)
            .checked_sub(1)
            .is_some_and(|index| history[index].removed.is_none_or(|removed| cut < removed))
    }

    pub(super) fn pinned(&self, hash: BodyHash) -> bool {
        self.readers.keys().any(|&cut| self.contains(hash, cut))
    }

    fn prune_closed(&mut self) {
        while let Some(&(removed, hash)) = self.closed.front() {
            if self.oldest_reader.is_some_and(|oldest| oldest < removed) {
                break;
            }
            let history = self.bodies.get_mut(&hash).expect("closed body history");
            let lifetime = history.pop_front().expect("closed lifetime");
            debug_assert_eq!(lifetime.removed, Some(removed));
            if history.is_empty() {
                self.bodies.remove(&hash);
            }
            self.closed.pop_front();
        }
    }
}
