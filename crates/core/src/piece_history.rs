//! One local piece history for each verified signing key and fragment identity.
use crate::compact::SortedMap;
use airgraph_crypto::digest::body_hash;
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{Piece, b, tuple};
use std::collections::{BTreeMap, BTreeSet};

type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PieceId(Digest, Digest, u64);

impl PieceId {
    pub(crate) fn of(signer: Digest, piece: &Piece) -> Self {
        Self(signer, piece.frag.blob_ref, piece.frag.index)
    }

    pub(crate) fn fragment(self) -> (Digest, u64) {
        (self.1, self.2)
    }

    pub(crate) fn value(self) -> Value {
        Value::Array(vec![b(&self.0), b(&self.1), Value::Uint(self.2)])
    }

    pub(crate) fn restore(value: &Value) -> Result<Self, WireError> {
        let row = tuple(value, 3)?;
        Ok(Self(row[0].fixed()?, row[1].fixed()?, row[2].uint()?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sighting {
    epoch: u64,
    body: Digest,
    completed: bool,
}

#[derive(Clone, Debug, Default)]
struct Record {
    sightings: SortedMap<(Digest, Digest), Sighting>, // (conversation, signed-content digest)
    evidence: BTreeMap<Digest, bool>,                 // exact archive hash -> body available
}

#[cfg(test)]
pub(crate) fn ordinary_receive_collections(index: usize) -> impl Sized {
    let mut record = Record::default();
    record.sightings.insert(
        ([1; 32], [2; 32]),
        Sighting {
            epoch: index as u64,
            body: [3; 32],
            completed: true,
        },
    );
    record
}

#[derive(Debug, Default)]
pub struct PieceHistory(
    BTreeMap<PieceId, Record>,
    BTreeSet<PieceId>,
    BTreeMap<Digest, usize>,
);

/// A verified piece observation, without ciphertext or derived material.
pub(crate) struct PieceSighting {
    pub id: PieceId,
    version: Digest,
    pub epoch: u64,
    pub body: Digest,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PieceObservation {
    pub changed: bool,
    pub first_sighting: bool,
    pub new_conflict: bool,
}

impl PieceSighting {
    pub(crate) fn new(
        signer: Digest,
        epoch: u64,
        piece: &Piece,
        body: Digest,
    ) -> Result<Self, WireError> {
        Ok(Self {
            id: PieceId::of(signer, piece),
            version: body_hash(&piece.signed_preimage()?),
            epoch,
            body,
        })
    }
}

impl PieceHistory {
    pub fn has_sighting(&self, signer: Digest, reference: Digest, index: u64) -> bool {
        self.0.contains_key(&PieceId(signer, reference, index))
    }

    /// Production callers pass only the signer which authenticated the piece.
    /// Returns true on a new conflicting sighting, not on repeats.
    pub fn observe(
        &mut self,
        signer: Digest,
        conv: Digest,
        epoch: u64,
        piece: &Piece,
        body: Digest,
        available: impl FnMut(Digest) -> bool,
    ) -> Result<bool, WireError> {
        let sighting = PieceSighting::new(signer, epoch, piece, body)?;
        Ok(self
            .record_sighting(conv, &sighting, available)
            .new_conflict)
    }

    pub(crate) fn record_sighting(
        &mut self,
        conv: Digest,
        sighting: &PieceSighting,
        available: impl FnMut(Digest) -> bool,
    ) -> PieceObservation {
        let observed = self
            .0
            .entry(sighting.id)
            .or_default()
            .observe(conv, sighting, available);
        if observed.changed {
            self.1.insert(sighting.id);
        }
        observed
    }

    /// Test own-stream observations against the same node-wide piece rule.
    /// Ordinary watches still belong to PROCESS. Only proved conflicts are
    /// retained here, and only changes require a checkpoint.
    pub(crate) fn observe_own(
        &mut self,
        conv: Digest,
        groups: &BTreeMap<PieceId, Vec<PieceSighting>>,
        mut live: impl FnMut(&PieceSighting) -> bool,
        mut available: impl FnMut(Digest) -> bool,
    ) -> (BTreeSet<PieceId>, BTreeSet<PieceId>) {
        let mut changed = BTreeSet::new();
        let mut newly_conflicted = BTreeSet::new();
        for (&id, group) in groups {
            let mut record = self.0.get(&id).cloned().unwrap_or_default();
            for sighting in group.iter().filter(|sighting| live(sighting)) {
                if record.observe(conv, sighting, &mut available).new_conflict {
                    newly_conflicted.insert(id);
                }
            }
            if !record.evidence.is_empty()
                && self.0.get(&id).is_none_or(|previous| {
                    record.evidence != previous.evidence || record.sightings != previous.sightings
                })
            {
                self.0.insert(id, record);
                changed.insert(id);
                self.1.insert(id);
            }
        }
        (changed, newly_conflicted)
    }

    pub(crate) fn conflicted(&self, piece: PieceId) -> bool {
        self.0
            .get(&piece)
            .is_some_and(|record| !record.evidence.is_empty())
    }

    pub fn is_conflicted(&self, signer: Digest, piece: &Piece) -> bool {
        self.conflicted(PieceId::of(signer, piece))
    }

    /// Completion belongs to the authenticated watch, but the indicator is
    /// unique across all live watches for the payload reference.
    pub(crate) fn record_completion(&mut self, id: PieceId, conv: Digest) -> bool {
        let Some(record) = self.0.get_mut(&id) else {
            return false;
        };
        let Some((_, sighting)) = record
            .sightings
            .first_at_or_after_mut(&(conv, [0; 32]))
            .filter(|(key, _)| key.0 == conv)
        else {
            return false;
        };
        if !record.evidence.is_empty() || sighting.completed {
            return false;
        }
        sighting.completed = true;
        self.1.insert(id);
        let live = self.2.entry(id.1).or_default();
        *live += 1;
        *live == 1
    }
}

impl Record {
    fn observe(
        &mut self,
        conv: Digest,
        sighting: &PieceSighting,
        mut available: impl FnMut(Digest) -> bool,
    ) -> PieceObservation {
        let first_sighting = self.sightings.is_empty();
        let PieceSighting {
            version,
            epoch,
            body,
            ..
        } = *sighting;
        let new_version = !self.sightings.keys().any(|(_, digest)| *digest == version);
        let conflict = !self.evidence.is_empty() || new_version && !self.sightings.is_empty();
        use std::collections::btree_map::Entry;

        let key = (conv, version);
        let mut changed = if let Some(old) = self.sightings.get_mut(&key) {
            let changed = epoch > old.epoch;
            old.epoch = old.epoch.max(epoch);
            changed
        } else {
            self.sightings.insert(
                key,
                Sighting {
                    epoch,
                    body,
                    completed: false,
                },
            );
            true
        };
        if conflict {
            for hash in self.sightings.values().map(|s| s.body).chain([body]) {
                let available = available(hash);
                match self.evidence.entry(hash) {
                    Entry::Vacant(slot) => {
                        slot.insert(available);
                        changed = true;
                    }
                    Entry::Occupied(mut slot) => {
                        let present = slot.get_mut();
                        changed |= available && !*present;
                        *present |= available;
                    }
                }
            }
        }
        PieceObservation {
            changed,
            first_sighting,
            new_conflict: conflict && new_version,
        }
    }
}

impl PieceHistory {
    /// Individual watches age in their own family's clock. Once proved, a
    /// conflict stays disputed while any watch remains; expiry cannot pick a
    /// winner by erasing only the first variant's watch.
    pub(crate) fn expire(&mut self, mut live: impl FnMut(Digest, u64) -> bool) -> bool {
        let mut changed = false;
        self.0.retain(|id, record| {
            let before = record.sightings.len();
            record.sightings.retain(|(conv, _), sighting| {
                if live(*conv, sighting.epoch) {
                    return true;
                }
                if sighting.completed {
                    let live = self.2.get_mut(&id.1).expect("indexed completion");
                    *live -= 1;
                    if *live == 0 {
                        self.2.remove(&id.1);
                    }
                }
                false
            });
            if record.sightings.len() != before {
                changed = true;
                self.1.insert(*id);
            }
            !record.sightings.is_empty()
        });
        changed
    }

    pub fn evidence_bodies(&self) -> impl Iterator<Item = (Digest, bool)> + '_ {
        self.0.values().flat_map(|record| {
            record
                .evidence
                .iter()
                .map(|(&hash, &present)| (hash, present))
        })
    }

    pub fn mark_missing(&mut self, present: &BTreeSet<Digest>) {
        for (id, record) in &mut self.0 {
            for (hash, available) in &mut record.evidence {
                if *available && !present.contains(hash) {
                    *available = false;
                    self.1.insert(*id);
                }
            }
        }
    }

    pub(crate) fn value(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .map(|(&id, record)| Self::record_value(id, record))
                .collect(),
        )
    }

    pub(crate) fn fact_ids(&self) -> impl Iterator<Item = PieceId> + '_ {
        self.0.keys().copied()
    }

    pub(crate) fn take_dirty(&mut self) -> BTreeSet<PieceId> {
        std::mem::take(&mut self.1)
    }

    pub(crate) fn fact(&self, id: PieceId) -> Option<Value> {
        self.0.get(&id).map(|record| Self::record_value(id, record))
    }

    pub(crate) fn available_evidence(&self, id: PieceId) -> impl Iterator<Item = Digest> + '_ {
        self.0.get(&id).into_iter().flat_map(|record| {
            record
                .evidence
                .iter()
                .filter_map(|(&hash, &available)| available.then_some(hash))
        })
    }

    fn record_value(PieceId(key, reference, index): PieceId, record: &Record) -> Value {
        Value::Array(vec![
            b(&key),
            b(&reference),
            Value::Uint(index),
            Value::Array(
                record
                    .sightings
                    .iter()
                    .map(|((conv, version), sighting)| {
                        let mut fields = vec![
                            b(conv),
                            b(version),
                            Value::Uint(sighting.epoch),
                            b(&sighting.body),
                        ];
                        if sighting.completed {
                            fields.push(Value::Bool(true));
                        }
                        Value::Array(fields)
                    })
                    .collect(),
            ),
            Value::Array(
                record
                    .evidence
                    .iter()
                    .map(|(hash, present)| Value::Array(vec![b(hash), Value::Bool(*present)]))
                    .collect(),
            ),
        ])
    }

    pub(crate) fn restore(value: &Value) -> Result<Self, WireError> {
        let mut history = Self::default();
        for row in value.array()? {
            let row = tuple(row, 5)?;
            let id = PieceId(row[0].fixed()?, row[1].fixed()?, row[2].uint()?);
            let mut record = Record::default();
            for sighting in row[3].array()? {
                let (conv, version, epoch, body, completed) = match sighting.array()? {
                    [conv, version, epoch, body] => (conv, version, epoch, body, false),
                    [conv, version, epoch, body, Value::Bool(true)] => {
                        (conv, version, epoch, body, true)
                    }
                    _ => return Err(WireError::Schema("piece sighting")),
                };
                if record
                    .sightings
                    .insert(
                        (conv.fixed()?, version.fixed()?),
                        Sighting {
                            epoch: epoch.uint()?,
                            body: body.fixed()?,
                            completed,
                        },
                    )
                    .is_some()
                {
                    return Err(WireError::Schema("duplicate piece sighting"));
                }
                if completed {
                    *history.2.entry(id.1).or_default() += 1;
                }
            }
            for body in row[4].array()? {
                let fields = tuple(body, 2)?;
                let Value::Bool(present) = fields[1] else {
                    return Err(WireError::Schema("piece body availability"));
                };
                if record
                    .evidence
                    .insert(fields[0].fixed()?, present)
                    .is_some()
                {
                    return Err(WireError::Schema("duplicate piece body"));
                }
            }
            if record.sightings.is_empty() || history.0.insert(id, record).is_some() {
                return Err(WireError::Schema("piece history identity"));
            }
        }
        Ok(history)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use airgraph_wire::schema::FragHeader;

    #[test]
    fn r1_piece_observation_reports_durable_deltas_not_repeats() {
        let mut history = PieceHistory::default();
        let mut piece = Piece {
            frag: FragHeader {
                blob_ref: [2; 32],
                index: 0,
                count: 1,
                kind: 0,
            },
            payload: vec![1],
            piece_sig: [0; 64],
        };
        let conv = [3; 32];
        let first = PieceSighting::new([1; 32], 4, &piece, [5; 32]).unwrap();
        assert_eq!(
            history.record_sighting(conv, &first, |_| false),
            PieceObservation {
                changed: true,
                first_sighting: true,
                new_conflict: false
            }
        );
        assert_eq!(
            history.record_sighting(conv, &first, |_| false),
            PieceObservation::default()
        );
        let later = PieceSighting::new([1; 32], 5, &piece, [5; 32]).unwrap();
        assert_eq!(
            history.record_sighting(conv, &later, |_| false),
            PieceObservation {
                changed: true,
                first_sighting: false,
                new_conflict: false
            }
        );
        piece.payload = vec![2];
        let conflict = PieceSighting::new([1; 32], 5, &piece, [6; 32]).unwrap();
        assert_eq!(
            history.record_sighting(conv, &conflict, |_| false),
            PieceObservation {
                changed: true,
                first_sighting: false,
                new_conflict: true
            }
        );
        assert_eq!(
            history.record_sighting(conv, &conflict, |hash| hash == [6; 32]),
            PieceObservation {
                changed: true,
                first_sighting: false,
                new_conflict: false
            }
        );
        assert_eq!(
            history.record_sighting(conv, &conflict, |hash| hash == [6; 32]),
            PieceObservation::default()
        );
    }

    #[test]
    fn conflict_keeps_available_and_missing_refs_until_last_watch_expires() {
        let mut history = PieceHistory::default();
        let mut piece = Piece {
            frag: FragHeader {
                blob_ref: [2; 32],
                index: 0,
                count: 1,
                kind: 0,
            },
            payload: vec![1],
            piece_sig: [0; 64],
        };
        let signer = [1; 32];
        assert!(
            !history
                .observe(signer, [3; 32], 4, &piece, [5; 32], |_| false)
                .unwrap()
        );
        piece.payload = vec![2];
        assert!(
            history
                .observe(signer, [4; 32], 8, &piece, [6; 32], |hash| hash == [6; 32])
                .unwrap()
        );
        let mut history = PieceHistory::restore(&history.value()).unwrap();
        assert_eq!(
            history.evidence_bodies().collect::<Vec<_>>(),
            [([5; 32], false), ([6; 32], true)]
        );
        assert!(history.expire(|conv, _| conv == [4; 32]));
        assert!(history.conflicted(PieceId::of(signer, &piece)));
        history.mark_missing(&BTreeSet::new());
        assert!(history.evidence_bodies().all(|(_, present)| !present));
        assert!(history.expire(|_, _| false));
        assert!(!history.conflicted(PieceId::of(signer, &piece)));
    }

    #[test]
    fn payload_completion_reopens_and_retires_with_its_completed_watches() {
        let mut history = PieceHistory::default();
        let piece = Piece {
            frag: FragHeader {
                blob_ref: [2; 32],
                index: 0,
                count: 1,
                kind: 0,
            },
            payload: vec![1],
            piece_sig: [0; 64],
        };
        let conv = [3; 32];
        let first = PieceSighting::new([1; 32], 4, &piece, [5; 32]).unwrap();
        let second = PieceSighting::new([2; 32], 5, &piece, [6; 32]).unwrap();
        let third = PieceSighting::new([3; 32], 6, &piece, [7; 32]).unwrap();
        history.record_sighting(conv, &first, |_| false);
        history.record_sighting(conv, &second, |_| false);
        history.take_dirty();
        assert!(history.record_completion(first.id, conv));
        assert!(!history.record_completion(second.id, conv));
        assert_eq!(history.take_dirty(), BTreeSet::from([first.id, second.id]));

        let mut history = PieceHistory::restore(&history.value()).unwrap();
        assert!(!history.record_completion(first.id, conv));
        assert!(history.take_dirty().is_empty());
        history.record_sighting(conv, &third, |_| false);
        assert!(history.expire(|_, epoch| epoch > 4));
        assert_eq!(history.2[&piece.frag.blob_ref], 1);
        assert!(history.expire(|_, epoch| epoch > 5));
        assert!(history.record_completion(third.id, conv));
    }
}
