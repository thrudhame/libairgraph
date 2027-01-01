//! Per-open, local display labels. Only this projection leaves the participant.
use airgraph_core::events::{ActivityFact, BoxReference};
use airgraph_core::tenant::Shelf;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const RECENT: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Held,
    Created,
    Received,
    Sent,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Ownership {
    Local,
    Incoming,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row {
    pub kind: Kind,
    pub shelf: u64,
    pub number: u64,
    pub ownership: Ownership,
    pub sequence: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    pub rows: Vec<Row>,
}

#[derive(Default)]
struct Body {
    label: u64,
    ownership: Ownership,
    seen: bool,
}

#[derive(Default)]
pub(crate) struct Activity {
    shelves: BTreeMap<Shelf, u64>,
    bodies: BTreeMap<[u8; 32], Body>,
    next_shelf: u64,
    next_box: u64,
    sequence: u64,
    recent: VecDeque<(Kind, BoxReference, u64)>,
    changes: usize,
}

impl Activity {
    pub(crate) fn restored(&mut self, holdings: impl Iterator<Item = BoxReference>) {
        for reference in holdings {
            self.bodies.entry(reference.body).or_default().seen = true;
        }
    }

    pub(crate) fn record(&mut self, fact: ActivityFact) {
        self.changes += 1;
        let (kind, reference) = match fact {
            ActivityFact::Recognized(hash) => {
                let body = self.bodies.entry(hash).or_default();
                if body.ownership != Ownership::Local {
                    body.ownership = Ownership::Incoming;
                }
                return;
            }
            ActivityFact::Created(reference) => {
                let body = self.bodies.entry(reference.body).or_default();
                if body.ownership == Ownership::Local {
                    return;
                }
                body.ownership = Ownership::Local;
                body.seen = true;
                (Kind::Created, reference)
            }
            ActivityFact::Received(reference) => {
                let body = self.bodies.entry(reference.body).or_default();
                if body.seen {
                    return;
                }
                body.seen = true;
                (Kind::Received, reference)
            }
            ActivityFact::Sent(reference) => (Kind::Sent, reference),
        };
        self.sequence += 1;
        self.recent.push_front((kind, reference, self.sequence));
        self.recent.truncate(RECENT);
    }

    pub(crate) fn needs_pruning(&self) -> bool {
        self.changes >= RECENT
    }

    pub(crate) fn prune(&mut self, held: impl Iterator<Item = BoxReference>) {
        let mut shelves = BTreeSet::new();
        let mut bodies = BTreeSet::new();
        for reference in held.chain(self.recent.iter().map(|row| row.1)) {
            shelves.insert(reference.shelf);
            bodies.insert(reference.body);
        }
        self.shelves.retain(|key, _| shelves.contains(key));
        self.bodies.retain(|key, _| bodies.contains(key));
        self.changes = 0;
    }

    fn row(&mut self, kind: Kind, reference: BoxReference, sequence: u64) -> Row {
        let shelf = *self.shelves.entry(reference.shelf).or_insert_with(|| {
            self.next_shelf += 1;
            self.next_shelf
        });
        let body = self.bodies.entry(reference.body).or_default();
        if body.label == 0 {
            self.next_box += 1;
            body.label = self.next_box;
        }
        Row {
            kind,
            shelf,
            number: body.label,
            ownership: body.ownership,
            sequence,
        }
    }

    pub(crate) fn snapshot(&mut self, holdings: impl Iterator<Item = BoxReference>) -> Snapshot {
        let held: BTreeSet<_> = holdings.collect();
        self.prune(held.iter().copied());
        let mut rows: Vec<_> = held
            .into_iter()
            .map(|r| self.row(Kind::Held, r, 0))
            .collect();
        rows.sort_unstable_by_key(|row| (row.shelf, row.number));
        for index in 0..self.recent.len() {
            let (kind, reference, sequence) = self.recent[index];
            rows.push(self.row(kind, reference, sequence));
        }
        Snapshot { rows }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(shelf: u8, body: u8) -> BoxReference {
        BoxReference {
            shelf: Shelf::cut(8, [shelf; 32]).unwrap(),
            body: [body; 32],
        }
    }

    #[test]
    fn activity_exact_body_crosses_shelves_without_transferring_ownership() {
        let mut book = Activity::default();
        let a = reference(2, 1);
        let b = reference(1, 1);
        let c = reference(1, 2);
        book.record(ActivityFact::Created(a));
        book.record(ActivityFact::Recognized(a.body));
        book.record(ActivityFact::Received(b));
        book.record(ActivityFact::Received(c));
        book.record(ActivityFact::Received(c));
        book.record(ActivityFact::Sent(a));
        let held = [a, b, c, a];
        let snapshot = book.snapshot(held.into_iter());
        assert_eq!(snapshot.rows.len(), 6);
        let rows = snapshot.rows;
        assert_eq!(rows[0].number, rows[2].number);
        assert_ne!(rows[0].shelf, rows[2].shelf);
        assert_eq!(rows[1].ownership, Ownership::Unknown);
        assert_eq!(
            rows[3],
            Row {
                kind: Kind::Sent,
                sequence: 3,
                ..rows[2]
            }
        );
        assert_eq!(rows[3].ownership, Ownership::Local);
        assert_eq!(
            rows[4],
            Row {
                kind: Kind::Received,
                sequence: 2,
                ..rows[1]
            }
        );
        assert_eq!(rows[5].kind, Kind::Created);
        book.record(ActivityFact::Recognized(c.body));
        let next = book.snapshot(held.into_iter());
        assert_eq!(next.rows[4].ownership, Ownership::Incoming);
        assert_eq!(next.rows[1].ownership, Ownership::Incoming);
        assert_eq!(next, book.snapshot(held.into_iter()));
    }

    #[test]
    fn activity_restore_is_silent_and_labels_retire_without_reuse() {
        let mut book = Activity::default();
        let old = reference(1, 2);
        let other = reference(3, 4);
        book.restored([old].into_iter());
        book.record(ActivityFact::Received(old));
        let first = book.snapshot([old].into_iter());
        assert_eq!(first.rows.len(), 1);
        assert_eq!(first.rows[0].sequence, 0);
        book.record(ActivityFact::Sent(old));
        assert_eq!(book.snapshot(std::iter::empty()).rows[0].number, 1);
        for _ in 0..RECENT {
            book.record(ActivityFact::Sent(other));
        }
        let next = book.snapshot(std::iter::empty());
        assert_eq!(next.rows.len(), RECENT);
        assert!(
            next.rows
                .windows(2)
                .all(|pair| pair[0].sequence > pair[1].sequence)
        );
        assert!(
            next.rows
                .iter()
                .all(|row| row.shelf == 2 && row.number == 2)
        );
        let restored = book.snapshot([old].into_iter());
        assert_eq!((restored.rows[0].shelf, restored.rows[0].number), (3, 3));
    }
}
