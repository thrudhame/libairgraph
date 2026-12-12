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

pub fn fingerprint_from_digest(digest: Digest) -> Fingerprint {
    let mut fingerprint = [0; FINGERPRINT_BYTES];
    fingerprint.copy_from_slice(&digest[..FINGERPRINT_BYTES]);
    fingerprint
}

pub fn bloom_preimage(salt: &[u8; BLOOM_SALT_BYTES], blob_id: &Digest) -> Value {
    Value::Array(vec![b(salt), b(blob_id)])
}

pub fn bloom_indices(digest: &Digest) -> [usize; BLOOM_INDICES] {
    let mut indices = [0; BLOOM_INDICES];
    for (index, bytes) in indices
        .iter_mut()
        .zip(digest[..2 * BLOOM_INDICES].chunks_exact(2))
    {
        *index = usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) % BLOOM_BITS;
    }
    indices
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bloom {
    pub salt: [u8; BLOOM_SALT_BYTES],
    bits: [u8; BLOOM_BYTES],
}

impl Bloom {
    pub fn empty(salt: [u8; BLOOM_SALT_BYTES]) -> Self {
        Self {
            salt,
            bits: [0; BLOOM_BYTES],
        }
    }
    pub fn from_bits(salt: [u8; BLOOM_SALT_BYTES], bits: [u8; BLOOM_BYTES]) -> Self {
        Self { salt, bits }
    }
    pub fn bits(&self) -> &[u8; BLOOM_BYTES] {
        &self.bits
    }
    /// Working estimate (not a wire commitment): at least one expected false
    /// positive per `BATCH` independent missing-ID checks, assuming uniform
    /// indices. Compare `BATCH * (occupied / BLOOM_BITS)^BLOOM_INDICES >= 1`
    /// by cross-multiplication to avoid rounding.
    pub fn has_high_false_positive_risk(&self) -> bool {
        let occupied: u64 = self
            .bits
            .iter()
            .map(|byte| u64::from(byte.count_ones()))
            .sum();
        BATCH as u64 * occupied.pow(BLOOM_INDICES as u32)
            >= (BLOOM_BITS as u64).pow(BLOOM_INDICES as u32)
    }
    pub fn insert_digest(&mut self, digest: &Digest) {
        for bit in bloom_indices(digest) {
            self.bits[bit / 8] |= 1 << (bit % 8);
        }
    }
    pub fn contains_digest(&self, digest: &Digest) -> bool {
        bloom_indices(digest)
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
                    bloom: Box::new(Bloom::from_bits(a[2].fixed()?, a[3].fixed()?)),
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

/// One instance belongs to one live ask. The owner bounds how many asks exist
/// and supplies a fresh randomized shelf order and OS-random salt. No RNG or
/// cryptography lives in wire. An ask's local batch state never crosses tokens.
#[derive(Debug)]
pub struct RecognitionAsk {
    token: Digest,
    challenge: Option<[u8; BLOOM_SALT_BYTES]>,
    cursor: usize,
    sent: BTreeSet<Digest>,
}

impl RecognitionAsk {
    pub fn new(token: Digest) -> Self {
        Self {
            token,
            challenge: None,
            cursor: 0,
            sent: BTreeSet::new(),
        }
    }

    /// Only this ask's issued challenge can authorize a Bloom continuation.
    pub fn accepts_bloom(&self, bloom: &Bloom) -> bool {
        self.challenge == Some(bloom.salt)
    }
    pub fn select(
        &mut self,
        token: Digest,
        request: &Recognition,
        shelf: RecognitionShelf<'_>,
        fresh_salt: [u8; BLOOM_SALT_BYTES],
        mut salted_digest: impl FnMut(&[u8; BLOOM_SALT_BYTES], &Digest) -> Digest,
    ) -> Result<RecognitionSelection, WireError> {
        if token != self.token {
            return Err(WireError::Schema("recognition ask token"));
        }
        let randomized_ids = shelf.randomized_ids;
        if randomized_ids.len() > MAX_RECOGNITION_PROGRESS_IDS {
            return Err(WireError::ResourceLimit);
        }
        let known = shelf.history.resolve(&request.fingerprint());
        let bloom = match request {
            Recognition::Fingerprint(_) if known.is_none() => {
                let salt = *self.challenge.get_or_insert(fresh_salt);
                return Ok(RecognitionSelection::Challenge { token, salt });
            }
            Recognition::Fingerprint(fp) if *fp == shelf.fingerprint => {
                return Ok(RecognitionSelection::Boxes(vec![]));
            }
            Recognition::Fingerprint(_) => None,
            Recognition::Bloom { bloom, .. } => {
                if !self.accepts_bloom(bloom) {
                    return Err(WireError::Schema("unsolicited/wrong-salt fallback"));
                }
                Some(bloom.as_ref())
            }
        };
        let mut selected = Vec::new();
        for offset in 0..randomized_ids.len() {
            let id = randomized_ids[(self.cursor + offset) % randomized_ids.len()];
            // A fallback replaces fingerprint recognition. In particular, the
            // holder's own short fingerprint can be the ambiguous one.
            let seen = match bloom {
                Some(b) => b.contains_digest(&salted_digest(&b.salt, &id)),
                None => known.is_some_and(|ids| ids.contains(&id)),
            };
            if !seen && !self.sent.contains(&id) {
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
    fn r1_local_selection_bloom_occupancy_boundary() {
        fn with_occupancy(occupied: usize) -> Bloom {
            let mut bits = [0; BLOOM_BYTES];
            for bit in 0..occupied {
                bits[bit / 8] |= 1 << (bit % 8);
            }
            Bloom::from_bits([0; BLOOM_SALT_BYTES], bits)
        }

        assert!(!with_occupancy(0).has_high_false_positive_risk());
        assert!(!with_occupancy(1722).has_high_false_positive_risk());
        assert!(with_occupancy(1723).has_high_false_positive_risk());
        assert!(with_occupancy(BLOOM_BITS).has_high_false_positive_risk());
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
        let mut bloom = Bloom::empty(salt);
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
