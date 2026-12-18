//! Representation and bounded progress for the working recognition format.
//! All hashes are computed in crypto/core over the explicit preimages below.

use std::collections::{BTreeSet, VecDeque, btree_map};

use crate::codec::{Value, WireError};
use crate::schema::{Digest, b, tuple};
use crate::v0::*;

pub type Fingerprint = [u8; FINGERPRINT_BYTES];

pub fn set_fingerprint_preimage(ids: impl IntoIterator<Item = Digest>) -> Value {
    let set: BTreeSet<Digest> = ids.into_iter().collect();
    ordered_fingerprint_preimage(set.iter())
}

/// The same canonical preimage for an inventory whose keys are already
/// unique and in digest order. No further sorting or deduplication.
pub fn set_fingerprint_preimage_from_keys<V>(ids: btree_map::Keys<'_, Digest, V>) -> Value {
    ordered_fingerprint_preimage(ids)
}

fn ordered_fingerprint_preimage<'a>(ids: impl Iterator<Item = &'a Digest>) -> Value {
    Value::Array(ids.map(|id| b(id)).collect())
}

/// Canonical preimage for IDs already unique and in digest order.
pub fn set_fingerprint_preimage_from_sorted(ids: &[Digest]) -> Value {
    ordered_fingerprint_preimage(ids.iter())
}

pub fn fingerprint_from_digest(digest: Digest) -> Fingerprint {
    let mut fingerprint = [0; FINGERPRINT_BYTES];
    fingerprint.copy_from_slice(&digest[..FINGERPRINT_BYTES]);
    fingerprint
}

pub fn bloom_preimage(salt: &[u8; BLOOM_SALT_BYTES], blob_id: &Digest) -> Value {
    Value::Array(vec![b(salt), b(blob_id)])
}

pub fn bloom_bits_for(inserted: usize) -> Result<usize, WireError> {
    inserted
        .checked_mul(BLOOM_BITS_PER_ID)
        .and_then(usize::checked_next_power_of_two)
        .map(|bits| bits.max(MIN_BLOOM_BITS))
        .ok_or(WireError::ResourceLimit)
}

pub(crate) fn validate_bloom_width(bytes: usize) -> Result<(), WireError> {
    if bytes < MIN_BLOOM_BITS / 8 || !bytes.is_power_of_two() {
        return Err(WireError::Schema("Bloom bitmap width"));
    }
    // The bitmap is part of a request, so it cannot consume the entire
    // existing message budget on its own.
    if bytes >= REASSEMBLY_BYTES {
        return Err(WireError::ResourceLimit);
    }
    Ok(())
}

pub fn bloom_indices(digest: &Digest, bits: usize) -> [usize; BLOOM_INDICES] {
    debug_assert!(bits.is_power_of_two());
    let mut indices = [0; BLOOM_INDICES];
    for (index, bytes) in indices.iter_mut().zip(digest.chunks_exact(4)) {
        let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        *index = word as usize & (bits - 1);
    }
    indices
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bloom {
    pub salt: [u8; BLOOM_SALT_BYTES],
    bits: Box<[u8]>,
}

impl Bloom {
    pub fn empty(salt: [u8; BLOOM_SALT_BYTES], bits: usize) -> Result<Self, WireError> {
        if !bits.is_multiple_of(8) {
            return Err(WireError::Schema("Bloom bitmap width"));
        }
        let bytes = bits / 8;
        validate_bloom_width(bytes)?;
        Ok(Self {
            salt,
            bits: vec![0; bytes].into_boxed_slice(),
        })
    }
    pub fn from_bits(salt: [u8; BLOOM_SALT_BYTES], bits: &[u8]) -> Result<Self, WireError> {
        validate_bloom_width(bits.len())?;
        Ok(Self {
            salt,
            bits: bits.into(),
        })
    }
    pub fn bits(&self) -> &[u8] {
        &self.bits
    }

    fn bit_len(&self) -> usize {
        self.bits.len() * 8
    }

    /// Working estimate (not a wire commitment): at least one expected false
    /// positive per `BATCH` independent missing-ID checks, assuming uniform
    /// indices. Compare `BATCH * (occupied / bit_len)^BLOOM_INDICES >= 1`
    /// by cross-multiplication to avoid rounding. Both sides fit in u128
    /// for a bitmap within the message budget.
    pub fn has_high_false_positive_risk(&self) -> bool {
        let occupied: u128 = self
            .bits
            .iter()
            .map(|byte| u128::from(byte.count_ones()))
            .sum();
        BATCH as u128 * occupied.pow(BLOOM_INDICES as u32)
            >= (self.bit_len() as u128).pow(BLOOM_INDICES as u32)
    }
    pub fn insert_digest(&mut self, digest: &Digest) {
        for bit in bloom_indices(digest, self.bit_len()) {
            self.bits[bit / 8] |= 1 << (bit % 8);
        }
    }
    pub fn contains_digest(&self, digest: &Digest) -> bool {
        bloom_indices(digest, self.bit_len())
            .iter()
            .all(|bit| self.bits[bit / 8] & (1 << (bit % 8)) != 0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recognition {
    Fingerprint(Fingerprint),
    Bloom {
        fingerprint: Fingerprint,
        bloom: Box<Bloom>,
    },
}

impl Recognition {
    pub fn value(&self) -> Value {
        match self {
            Self::Fingerprint(fp) => Value::Array(vec![Value::Uint(0), b(fp)]),
            Self::Bloom { fingerprint, bloom } => Value::Array(vec![
                Value::Uint(1),
                b(fingerprint),
                b(&bloom.salt),
                b(bloom.bits()),
            ]),
        }
    }
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let a = value.array()?;
        match a.first().ok_or(WireError::Schema("recognition"))?.uint()? {
            0 => {
                let a = tuple(value, 2)?;
                Ok(Self::Fingerprint(a[1].fixed()?))
            }
            1 => {
                let a = tuple(value, 4)?;
                Ok(Self::Bloom {
                    fingerprint: a[1].fixed()?,
                    bloom: Box::new(Bloom::from_bits(a[2].fixed()?, a[3].bytes()?)?),
                })
            }
            _ => Err(WireError::Schema("recognition variant")),
        }
    }
    pub fn fingerprint(&self) -> Fingerprint {
        match self {
            Self::Fingerprint(fp) => *fp,
            Self::Bloom { fingerprint, .. } => *fingerprint,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotHistory {
    sets: VecDeque<(Fingerprint, BTreeSet<Digest>)>,
}

impl SnapshotHistory {
    /// The owner computes the personalized digest; wire never substitutes a hash.
    pub fn remember(&mut self, fingerprint: Fingerprint, ids: impl IntoIterator<Item = Digest>) {
        let set = ids.into_iter().collect();
        if self
            .sets
            .back()
            .is_some_and(|(fp, previous)| *fp == fingerprint && *previous == set)
        {
            return;
        }
        // Fingerprint collisions are ambiguous, never resolved by picking one.
        self.sets.push_back((fingerprint, set));
        while self.sets.len() > SNAPSHOT_HISTORY {
            self.sets.pop_front();
        }
    }
    pub fn resolve(&self, fingerprint: &Fingerprint) -> Option<&BTreeSet<Digest>> {
        let mut matches = self
            .sets
            .iter()
            .filter(|(fp, _)| fp == fingerprint)
            .map(|(_, ids)| ids);
        let first = matches.next()?;
        if matches.any(|other| other != first) {
            None
        } else {
            Some(first)
        }
    }
    pub fn len(&self) -> usize {
        self.sets.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecognitionSelection {
    Challenge {
        token: Digest,
        salt: [u8; BLOOM_SALT_BYTES],
    },
    Boxes(Vec<Digest>),
}

/// The current shelf's fingerprint, randomized contents and retained snapshots.
#[derive(Clone, Copy)]
pub struct RecognitionShelf<'a> {
    pub fingerprint: Fingerprint,
    pub randomized_ids: &'a [Digest],
    pub history: &'a SnapshotHistory,
}

/// A same-ask Bloom challenge, without any selection progress. The caller
/// bounds the live challenges and supplies the randomized order and fresh salt.
#[derive(Debug)]
pub struct RecognitionChallenge {
    token: Digest,
    salt: Option<[u8; BLOOM_SALT_BYTES]>,
}

/// The result of checking a single ask, before visiting any inventory IDs.
pub enum SelectionBasis<'a> {
    Challenge(Option<[u8; BLOOM_SALT_BYTES]>),
    Matching,
    Difference(KnownIds<'a>),
}

pub enum KnownIds<'a> {
    Exact(&'a BTreeSet<Digest>),
    Sorted(&'a [Digest]),
    Bloom(&'a Bloom),
}

impl KnownIds<'_> {
    pub fn contains(
        &self,
        id: &Digest,
        salted_digest: &mut impl FnMut(&[u8; BLOOM_SALT_BYTES], &Digest) -> Digest,
    ) -> bool {
        match self {
            Self::Exact(ids) => ids.contains(id),
            Self::Sorted(ids) => ids.binary_search(id).is_ok(),
            Self::Bloom(bloom) => bloom.contains_digest(&salted_digest(&bloom.salt, id)),
        }
    }
}

impl RecognitionChallenge {
    pub fn new(token: Digest) -> Self {
        Self { token, salt: None }
    }

    /// Only this ask's issued challenge can authorize a Bloom continuation.
    pub fn accepts_bloom(&self, bloom: &Bloom) -> bool {
        self.salt == Some(bloom.salt)
    }

    fn check_inventory(&self, token: Digest, count: usize) -> Result<(), WireError> {
        if token != self.token {
            return Err(WireError::Schema("recognition ask token"));
        }
        if count > MAX_RECOGNITION_PROGRESS_IDS {
            return Err(WireError::ResourceLimit);
        }
        Ok(())
    }

    /// Check the shared token, inventory cap and salt without filtering IDs.
    /// A caller opening a finite sweep need not perform ordinary selection.
    pub fn validate_bloom(
        &self,
        token: Digest,
        count: usize,
        bloom: &Bloom,
    ) -> Result<(), WireError> {
        self.check_inventory(token, count)?;
        if !self.accepts_bloom(bloom) {
            return Err(WireError::Schema("unsolicited/wrong-salt fallback"));
        }
        Ok(())
    }

    /// Validate the same ask and inventory cap before resolving recognition.
    /// The owner supplies an exact, collision-aware lookup, not serving custody.
    pub fn basis<'a>(
        &self,
        token: Digest,
        request: &'a Recognition,
        count: usize,
        current: Fingerprint,
        resolve: impl FnOnce(&Fingerprint) -> Option<KnownIds<'a>>,
    ) -> Result<SelectionBasis<'a>, WireError> {
        Ok(match request {
            Recognition::Fingerprint(fp) => {
                self.check_inventory(token, count)?;
                match resolve(fp) {
                    None => SelectionBasis::Challenge(self.salt),
                    Some(_) if *fp == current => SelectionBasis::Matching,
                    Some(ids) => SelectionBasis::Difference(ids),
                }
            }
            Recognition::Bloom { bloom, .. } => {
                self.validate_bloom(token, count, bloom)?;
                // Bloom replaces fingerprint recognition, even if the holder's
                // own short fingerprint is the ambiguous one.
                SelectionBasis::Difference(KnownIds::Bloom(bloom))
            }
        })
    }

    /// Record the first issued salt, preserving the original challenge on repeat.
    pub fn issue_salt(&mut self, fresh: [u8; BLOOM_SALT_BYTES]) -> [u8; BLOOM_SALT_BYTES] {
        *self.salt.get_or_insert(fresh)
    }

    fn history_basis<'a>(
        &self,
        token: Digest,
        request: &'a Recognition,
        shelf: RecognitionShelf<'a>,
    ) -> Result<SelectionBasis<'a>, WireError> {
        self.basis(
            token,
            request,
            shelf.randomized_ids.len(),
            shelf.fingerprint,
            |fp| shelf.history.resolve(fp).map(KnownIds::Exact),
        )
    }

    /// Select a single terminal DATA batch from the supplied randomized shelf.
    /// The shelf contains unique IDs. No cursor or sent-ID state is kept.
    pub fn select_terminal(
        &mut self,
        token: Digest,
        request: &Recognition,
        shelf: RecognitionShelf<'_>,
        fresh_salt: [u8; BLOOM_SALT_BYTES],
        mut salted_digest: impl FnMut(&[u8; BLOOM_SALT_BYTES], &Digest) -> Digest,
    ) -> Result<RecognitionSelection, WireError> {
        Ok(match self.history_basis(token, request, shelf)? {
            SelectionBasis::Challenge(_) => RecognitionSelection::Challenge {
                token,
                salt: self.issue_salt(fresh_salt),
            },
            SelectionBasis::Matching => RecognitionSelection::Boxes(Vec::new()),
            SelectionBasis::Difference(known) => RecognitionSelection::Boxes(
                shelf
                    .randomized_ids
                    .iter()
                    .filter(|id| !known.contains(id, &mut salted_digest))
                    .take(BATCH)
                    .copied()
                    .collect(),
            ),
        })
    }
}

/// Progressive selection for a single live ask. No local batch state crosses
/// tokens. The owner supplies the randomized shelf and fresh salt.
#[derive(Debug)]
pub struct RecognitionAsk {
    challenge: RecognitionChallenge,
    cursor: usize,
    sent: BTreeSet<Digest>,
}

impl RecognitionAsk {
    pub fn new(token: Digest) -> Self {
        Self {
            challenge: RecognitionChallenge::new(token),
            cursor: 0,
            sent: BTreeSet::new(),
        }
    }

    /// Only this ask's issued challenge can authorize a Bloom continuation.
    pub fn accepts_bloom(&self, bloom: &Bloom) -> bool {
        self.challenge.accepts_bloom(bloom)
    }

    pub fn select(
        &mut self,
        token: Digest,
        request: &Recognition,
        shelf: RecognitionShelf<'_>,
        fresh_salt: [u8; BLOOM_SALT_BYTES],
        mut salted_digest: impl FnMut(&[u8; BLOOM_SALT_BYTES], &Digest) -> Digest,
    ) -> Result<RecognitionSelection, WireError> {
        let known = match self.challenge.history_basis(token, request, shelf)? {
            SelectionBasis::Challenge(_) => {
                return Ok(RecognitionSelection::Challenge {
                    token,
                    salt: self.challenge.issue_salt(fresh_salt),
                });
            }
            SelectionBasis::Matching => return Ok(RecognitionSelection::Boxes(Vec::new())),
            SelectionBasis::Difference(known) => known,
        };
        let randomized_ids = shelf.randomized_ids;
        let mut selected = Vec::new();
        for offset in 0..randomized_ids.len() {
            let id = randomized_ids[(self.cursor + offset) % randomized_ids.len()];
            if !known.contains(&id, &mut salted_digest) && !self.sent.contains(&id) {
                selected.push(id);
                if selected.len() == BATCH {
                    break;
                }
            }
        }
        // A Bloom positive omits the box for this ask, even when the result
        // is empty and the fingerprints differ. A later ask uses a new salt.
        if !randomized_ids.is_empty() {
            self.cursor = (self.cursor + selected.len().max(1)) % randomized_ids.len();
        }
        if self
            .sent
            .len()
            .checked_add(selected.len())
            .is_none_or(|length| length > MAX_RECOGNITION_PROGRESS_IDS)
        {
            return Err(WireError::ResourceLimit);
        }
        self.sent.extend(selected.iter().copied());
        Ok(RecognitionSelection::Boxes(selected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_inventory_has_the_same_canonical_preimage_as_a_plain_set() {
        use std::collections::BTreeMap;

        let mut inventory = BTreeMap::new();
        assert_eq!(
            set_fingerprint_preimage_from_keys(inventory.keys()),
            set_fingerprint_preimage([])
        );
        inventory.extend([([255; 32], 1), ([0; 32], 2), ([128; 32], 3)]);
        assert_eq!(
            set_fingerprint_preimage_from_keys(inventory.keys()),
            set_fingerprint_preimage([[128; 32], [255; 32], [0; 32], [128; 32]])
        );
    }

    #[test]
    fn bloom_sizing_rounds_up_without_overflow_or_clamping() {
        for (inserted, bits) in [
            (0, 4096),
            (1, 4096),
            (256, 4096),
            (257, 8192),
            (559, 16384),
            (1100, 32768),
            (2000, 32768),
            (50000, 1048576),
        ] {
            assert_eq!(bloom_bits_for(inserted), Ok(bits));
            assert_eq!(Bloom::empty([0; 16], bits).unwrap().bits().len(), bits / 8);
        }
        for inserted in [usize::MAX, usize::MAX / BLOOM_BITS_PER_ID] {
            assert_eq!(bloom_bits_for(inserted), Err(WireError::ResourceLimit));
        }
        assert!(matches!(
            Bloom::empty([0; 16], MIN_BLOOM_BITS + 1),
            Err(WireError::Schema(_))
        ));
        assert_eq!(
            Bloom::empty([0; 16], REASSEMBLY_BYTES * 8),
            Err(WireError::ResourceLimit)
        );
    }

    #[test]
    fn r1_local_selection_bloom_occupancy_boundary() {
        fn with_occupancy(occupied: usize) -> Bloom {
            let mut bits = [0; MIN_BLOOM_BITS / 8];
            for bit in 0..occupied {
                bits[bit / 8] |= 1 << (bit % 8);
            }
            Bloom::from_bits([0; BLOOM_SALT_BYTES], &bits).unwrap()
        }

        assert!(!with_occupancy(0).has_high_false_positive_risk());
        assert!(!with_occupancy(1722).has_high_false_positive_risk());
        assert!(with_occupancy(1723).has_high_false_positive_risk());
        assert!(with_occupancy(MIN_BLOOM_BITS).has_high_false_positive_risk());
    }

    #[test]
    fn p3_selection_cursor_terminal_selection_does_not_advance_progress() {
        let token = [7; 32];
        let salt = [8; 16];
        let mut ask = RecognitionAsk::new(token);
        let ids: Vec<_> = (0..BATCH + 2).rev().map(|i| [i as u8; 32]).collect();
        let mut history = SnapshotHistory::default();
        history.remember([1; 16], [ids[0]]);
        let shelf = RecognitionShelf {
            fingerprint: [2; 16],
            randomized_ids: &ids,
            history: &history,
        };
        let request = Recognition::Fingerprint([1; 16]);
        let expected = RecognitionSelection::Boxes(ids[1..=BATCH].to_vec());
        for _ in 0..2 {
            assert_eq!(
                ask.challenge
                    .select_terminal(token, &request, shelf, salt, |_, _| unreachable!())
                    .unwrap(),
                expected
            );
            assert_eq!((ask.cursor, ask.sent.len()), (0, 0));
        }
        assert_eq!(
            ask.select(token, &request, shelf, salt, |_, _| unreachable!())
                .unwrap(),
            expected
        );
        assert_eq!((ask.cursor, ask.sent.len()), (BATCH, BATCH));
        assert_eq!(
            ask.select(token, &request, shelf, salt, |_, _| unreachable!())
                .unwrap(),
            RecognitionSelection::Boxes(vec![ids[BATCH + 1]])
        );
    }

    #[test]
    fn p3_selection_cursor_finite_admission_uses_the_same_cap_and_salt() {
        let token = [7; 32];
        let salt = [8; 16];
        let mut challenge = RecognitionChallenge::new(token);
        let bloom = Bloom::from_bits(salt, &[255; MIN_BLOOM_BITS / 8]).unwrap();
        let cap = MAX_RECOGNITION_PROGRESS_IDS;
        assert!(challenge.validate_bloom(token, cap, &bloom).is_err());
        let shelf = RecognitionShelf {
            fingerprint: [2; 16],
            randomized_ids: &[],
            history: &SnapshotHistory::default(),
        };
        assert_eq!(
            challenge
                .select_terminal(
                    token,
                    &Recognition::Fingerprint([1; 16]),
                    shelf,
                    salt,
                    |_, _| unreachable!()
                )
                .unwrap(),
            RecognitionSelection::Challenge { token, salt }
        );
        assert_eq!(
            challenge.validate_bloom(token, cap + 1, &bloom),
            Err(WireError::ResourceLimit)
        );
        assert!(challenge.validate_bloom([9; 32], cap, &bloom).is_err());
        assert!(
            challenge
                .validate_bloom(token, cap, &Bloom::empty([9; 16], MIN_BLOOM_BITS).unwrap())
                .is_err()
        );
        assert!(challenge.validate_bloom(token, cap, &bloom).is_ok());
    }

    #[test]
    fn matching_colliding_fingerprint_uses_same_ask_bloom() {
        let held = [1; 32];
        let missing = [2; 32];
        let fingerprint = [3; 16];
        let token = [4; 32];
        let salt = [5; 16];
        let mut history = SnapshotHistory::default();
        history.remember(fingerprint, [held]);
        history.remember(fingerprint, [held, missing]);
        let shelf = RecognitionShelf {
            fingerprint,
            randomized_ids: &[missing, held],
            history: &history,
        };
        let digest = |_: &[u8; BLOOM_SALT_BYTES], id: &Digest| {
            if *id == held { [0; 32] } else { [255; 32] }
        };
        let mut ask = RecognitionAsk::new(token);
        assert_eq!(
            ask.select(
                token,
                &Recognition::Fingerprint(fingerprint),
                shelf,
                salt,
                digest,
            )
            .unwrap(),
            RecognitionSelection::Challenge { token, salt },
        );
        let mut bloom = Bloom::empty(salt, MIN_BLOOM_BITS).unwrap();
        bloom.insert_digest(&digest(&salt, &held));
        let fallback = Recognition::Bloom {
            fingerprint,
            bloom: Box::new(bloom),
        };
        assert_eq!(
            ask.select(token, &fallback, shelf, salt, digest).unwrap(),
            RecognitionSelection::Boxes(vec![missing]),
        );
    }
}
