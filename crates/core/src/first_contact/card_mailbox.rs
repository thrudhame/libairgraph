//! Public card-family deposits. Opening either wrap only identifies a
//! candidate: the card fingerprint or a verified succession walk decides.
mod path;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::{first_path_fixture, forward_fixture, successor_fixture};

pub use path::ContactPath;

use super::{M1_CARD_DEPTH, card_shelf, draw, invalid_wire, pay_contact_box};
use crate::contract::Entropy;
use crate::identity::{SelfIdentity, validate_shareable_card};
use crate::stream::derive_secret;
use crate::tenant::{Shelf, VerifiedBox};
use airgraph_crypto::aead::{aead_open, aead_seal};
use airgraph_crypto::digest::hash_raw;
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::{Value, decode_padded_one, decode_strict, encode_canonical};
use airgraph_wire::schema::{Card, b, derive_box_geometry, tuple, u, validate_object};
use airgraph_wire::v0::{
    AEAD_TAG_BYTES, COUNT_MAX, NONCE_BYTES, REASSEMBLY_BYTES, TYPE_FORWARD, TYPE_PQ_KEY,
};
use std::collections::{BTreeMap, VecDeque};

const SEAL: usize = NONCE_BYTES + AEAD_TAG_BYTES;
type Reference = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Posting,
    Forward,
}

impl Kind {
    fn tag(self) -> u8 {
        match self {
            Self::Posting => TYPE_PQ_KEY,
            Self::Forward => TYPE_FORWARD,
        }
    }

    fn aad(self) -> Vec<u8> {
        encode_canonical(&Value::Array(vec![u(self.tag())]))
    }

    fn key(self, card: Card, epoch: u64) -> Result<Secret<32>, CryptoError> {
        let label = match self {
            Self::Posting => "airgraph:pq-key:v0",
            Self::Forward => "airgraph:forward:v0",
        };
        derive_secret(label, vec![b(&card.persona_pub), Value::Uint(epoch)])
    }
}

fn container(reference: Reference, index: u64, count: u64, chunk: Vec<u8>) -> Value {
    Value::Array(vec![
        Value::Array(vec![b(&reference), Value::Uint(index), Value::Uint(count)]),
        Value::Null,
        Value::Bytes(chunk),
    ])
}

fn chunk_capacity(index: u64, count: u64) -> Result<usize, CryptoError> {
    let target = derive_box_geometry()
        .map_err(invalid_wire)?
        .wire_piece_bytes;
    let empty = encode_canonical(&container([0; 32], index, count, Vec::new())).len();
    // Replace the empty bstr's one-byte head. A bstr length and an
    // unsigned integer of the same value have identical CBOR head widths.
    let room = target
        .checked_sub(SEAL + empty - 1)
        .ok_or(CryptoError::InvalidEncoding)?;
    let width = encode_canonical(&Value::Uint(room as u64)).len();
    let capacity = room
        .checked_sub(width)
        .ok_or(CryptoError::InvalidEncoding)?;
    if encode_canonical(&Value::Uint(capacity as u64)).len() != width {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(capacity)
}

fn padded_count(count: u64) -> u64 {
    if count <= 1 {
        return count;
    }
    let exponent = count.ilog2();
    let significant = exponent.ilog2() + 1;
    count.next_multiple_of(1 << exponent.saturating_sub(significant))
}

/// Smallest permitted class of full boxes, accounting for both seals.
fn geometry(used: usize) -> Result<(u64, usize), CryptoError> {
    let sealed = used.checked_add(SEAL).ok_or(CryptoError::InvalidEncoding)?;
    let mut count = padded_count(sealed.div_ceil(chunk_capacity(0, 1)?) as u64);
    while count <= COUNT_MAX {
        let mut room = 0;
        for index in 0..count {
            room += chunk_capacity(index, count)?;
        }
        if room >= sealed {
            return Ok((count, room - SEAL));
        }
        count = padded_count(count + 1);
    }
    Err(CryptoError::InvalidEncoding)
}

fn seal_object(
    kind: Kind,
    card: Card,
    epoch: u64,
    object: &Value,
    entropy: &mut dyn Entropy,
) -> Result<Vec<VerifiedBox>, CryptoError> {
    let key = kind.key(card, epoch)?;
    let shelf = card_shelf(&card, epoch, M1_CARD_DEPTH)?;
    let mut padded = encode_canonical(object);
    let used = padded.len();
    let (count, capacity) = geometry(used)?;
    padded.resize(capacity, 0);
    entropy
        .fill(&mut padded[used..])
        .map_err(|_| CryptoError::Entropy)?;
    let sealed = aead_seal(&key, &draw(entropy)?, &[], &padded)?;
    let reference = draw(entropy)?;
    let mut offset = 0;
    let mut boxes = Vec::new();
    for index in 0..count {
        let end = offset + chunk_capacity(index, count)?;
        let frame = container(reference, index, count, sealed[offset..end].to_vec());
        let wire = aead_seal(
            &key,
            &draw(entropy)?,
            &kind.aad(),
            &encode_canonical(&frame),
        )?;
        boxes.push(pay_contact_box(wire, shelf, entropy)?);
        offset = end;
    }
    Ok(boxes)
}

/// Create one paid singleton for the current profile. The placement owner
/// keeps this exact box for retries within its fenced context.
pub fn seal_posting(
    identity: &SelfIdentity,
    generation: u64,
    epoch: u64,
    entropy: &mut dyn Entropy,
) -> Result<VerifiedBox, CryptoError> {
    let object = Value::Array(vec![
        u(TYPE_PQ_KEY),
        Value::Uint(generation),
        b(identity.pq_companion().public_key()),
        Value::Uint(epoch),
    ]);
    let mut boxes = seal_object(Kind::Posting, identity.card(), epoch, &object, entropy)?;
    if boxes.len() != 1 {
        return Err(CryptoError::InvalidEncoding);
    }
    boxes.pop().ok_or(CryptoError::InvalidEncoding)
}

#[derive(Debug)]
struct Fragment {
    kind: Kind,
    reference: Reference,
    index: u64,
    count: u64,
    chunk: Vec<u8>,
}

impl Fragment {
    fn open(card: Card, epoch: u64, wire: &[u8]) -> Result<Self, CryptoError> {
        for kind in [Kind::Posting, Kind::Forward] {
            let key = kind.key(card, epoch)?;
            if let Ok(plain) = aead_open(&key, &kind.aad(), wire) {
                let value = decode_strict(plain.as_slice()).map_err(invalid_wire)?;
                let fields = tuple(&value, 3).map_err(invalid_wire)?;
                let header = tuple(&fields[0], 3).map_err(invalid_wire)?;
                let reference = header[0].fixed().map_err(invalid_wire)?;
                let index = header[1].uint().map_err(invalid_wire)?;
                let count = header[2].uint().map_err(invalid_wire)?;
                let chunk = fields[2].bytes().map_err(invalid_wire)?;
                if fields[1] != Value::Null
                    || index >= count
                    || count > COUNT_MAX
                    || padded_count(count) != count
                    || (kind == Kind::Posting && count != 1)
                    || chunk.len() != chunk_capacity(index, count)?
                {
                    return Err(CryptoError::InvalidEncoding);
                }
                return Ok(Self {
                    kind,
                    reference,
                    index,
                    count,
                    chunk: chunk.to_vec(),
                });
            }
        }
        Err(CryptoError::Authentication)
    }
}

#[derive(Debug)]
enum Candidate {
    Key(Box<[u8; 1184]>),
    Walk(ContactPath),
}

fn open_object(
    held: &ContactPath,
    epoch: u64,
    kind: Kind,
    count: u64,
    sealed: &[u8],
) -> Result<Candidate, CryptoError> {
    let card = held.card();
    let key = kind.key(card, epoch)?;
    let plain = aead_open(&key, &[], sealed)?;
    let (object, used) = decode_padded_one(plain.as_slice()).map_err(invalid_wire)?;
    if validate_object(&object).map_err(invalid_wire)? != kind.tag()
        || geometry(used)? != (count, plain.as_slice().len())
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let fields = object.array().map_err(invalid_wire)?;
    let posted = match kind {
        Kind::Posting => &fields[3],
        Kind::Forward => &fields[1],
    };
    if posted.uint().map_err(invalid_wire)? != epoch {
        return Err(CryptoError::Authentication);
    }
    match kind {
        Kind::Posting => {
            // gen is unsigned. It cannot establish or change a generation.
            let key = fields[2].fixed().map_err(invalid_wire)?;
            validate_shareable_card(&card, &key).map_err(|_| CryptoError::InvalidKey)?;
            Ok(Candidate::Key(Box::new(key)))
        }
        Kind::Forward => Ok(Candidate::Walk(
            held.walk(fields[2].array().map_err(invalid_wire)?)?,
        )),
    }
}

#[derive(Debug)]
struct Assembly {
    kind: Kind,
    count: u64,
    pieces: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
}

impl Assembly {
    fn assemble(self, held: &ContactPath, epoch: u64) -> Result<Candidate, CryptoError> {
        let mut sealed = Vec::with_capacity(self.bytes);
        for chunk in self.pieces.into_values() {
            sealed.extend_from_slice(&chunk);
        }
        open_object(held, epoch, self.kind, self.count, &sealed)
    }
}

#[derive(Debug)]
struct Finished {
    kind: Kind,
    hashes: Vec<[u8; 32]>,
    // Keep piece identities even when the inner object was invalid. Otherwise
    // receiving the bad variant first could hide a later fragment dispute.
    candidate: Result<Candidate, CryptoError>,
}

/// Result only after the caller closes all discovery and holder pages.
#[derive(Debug, PartialEq, Eq)]
pub enum Selection {
    Unavailable,
    Key(Box<[u8; 1184]>),
    Successor(ContactPath),
    Conflict {
        first: ContactPath,
        second: ContactPath,
    },
}

/// One current full-card sweep, shared by every participating ring/holder.
/// The caller discards the whole observation on a context change.
#[derive(Debug)]
pub struct CardSweep {
    held: ContactPath,
    epoch: u64,
    shelf: Shelf,
    bundled: Option<Box<[u8; 1184]>>,
    partial: BTreeMap<Reference, Assembly>,
    oldest: VecDeque<Reference>,
    bytes: usize,
    complete: BTreeMap<Reference, Finished>,
    disputed: BTreeMap<Reference, ([u8; 32], [u8; 32])>,
}

impl CardSweep {
    pub fn new(
        held: &ContactPath,
        epoch: u64,
        bundled: Option<&[u8; 1184]>,
    ) -> Result<Self, CryptoError> {
        let card = held.card();
        if let Some(key) = bundled {
            validate_shareable_card(&card, key).map_err(|_| CryptoError::InvalidKey)?;
        }
        Ok(Self {
            held: held.clone(),
            epoch,
            shelf: card_shelf(&card, epoch, M1_CARD_DEPTH)?,
            bundled: bundled.copied().map(Box::new),
            partial: BTreeMap::new(),
            oldest: VecDeque::new(),
            bytes: 0,
            complete: BTreeMap::new(),
            disputed: BTreeMap::new(),
        })
    }

    pub fn shelf(&self) -> Shelf {
        self.shelf
    }

    pub(in crate::first_contact) fn matches_request(
        &self,
        path: &ContactPath,
        epoch: u64,
        bundled: Option<&[u8; 1184]>,
    ) -> bool {
        self.epoch == epoch && &self.held == path && self.bundled.as_deref() == bundled
    }

    pub fn partial_bytes(&self) -> usize {
        self.bytes
    }

    fn take_partial(&mut self, reference: Reference) -> Option<Assembly> {
        let set = self.partial.remove(&reference)?;
        self.oldest.retain(|r| *r != reference);
        self.bytes -= set.bytes;
        Some(set)
    }

    pub fn evict_oldest(&mut self) {
        if let Some(reference) = self.oldest.front().copied() {
            self.take_partial(reference);
        }
    }

    /// Errors reject this observation, not the sweep. No candidate is
    /// released here: even a completed set may later be disputed.
    pub fn observe(&mut self, boxed: &VerifiedBox) -> Result<(), CryptoError> {
        if boxed.placement() != self.shelf {
            return Err(CryptoError::Authentication);
        }
        let frame = boxed
            .checked_frame()
            .map_err(|_| CryptoError::Authentication)?;
        let fragment = Fragment::open(self.held.card(), self.epoch, frame.wire_piece())?;
        self.insert(fragment)
    }

    fn insert(&mut self, fragment: Fragment) -> Result<(), CryptoError> {
        let Fragment {
            kind,
            reference,
            index,
            count,
            chunk,
        } = fragment;
        if self.disputed.contains_key(&reference) {
            return Err(CryptoError::Authentication);
        }
        let prior = if let Some(finished) = self.complete.get(&reference) {
            let same_header = finished.kind == kind && finished.hashes.len() as u64 == count;
            let hash = finished
                .hashes
                .get(index as usize)
                .unwrap_or(&finished.hashes[0]);
            Some((same_header, *hash))
        } else if let Some(set) = self.partial.get(&reference) {
            if set.kind != kind || set.count != count {
                set.pieces
                    .values()
                    .next()
                    .map(|bytes| (false, hash_raw(bytes)))
            } else {
                set.pieces.get(&index).map(|bytes| (true, hash_raw(bytes)))
            }
        } else {
            None
        };
        if let Some((same_header, prior)) = prior {
            let hash = hash_raw(&chunk);
            if same_header && hash == prior {
                return match self.complete.get(&reference) {
                    Some(finished) => finished.candidate.as_ref().map(|_| ()).map_err(|e| *e),
                    None => Ok(()),
                };
            }
            self.take_partial(reference);
            self.complete.remove(&reference);
            self.disputed.insert(reference, (prior, hash));
            return Err(CryptoError::Authentication);
        }
        if chunk.len() > REASSEMBLY_BYTES {
            return Err(CryptoError::InvalidEncoding);
        }
        while self.bytes + chunk.len() > REASSEMBLY_BYTES {
            self.evict_oldest();
        }
        let set = self.partial.entry(reference).or_insert_with(|| {
            self.oldest.push_back(reference);
            Assembly {
                kind,
                count,
                pieces: BTreeMap::new(),
                bytes: 0,
            }
        });
        self.bytes += chunk.len();
        set.bytes += chunk.len();
        set.pieces.insert(index, chunk);
        if set.pieces.len() as u64 == count {
            let set = self
                .take_partial(reference)
                .ok_or(CryptoError::InvalidEncoding)?;
            let hashes = set.pieces.values().map(|bytes| hash_raw(bytes)).collect();
            let candidate = set.assemble(&self.held, self.epoch);
            let result = candidate.as_ref().map(|_| ()).map_err(|e| *e);
            self.complete.insert(
                reference,
                Finished {
                    kind,
                    hashes,
                    candidate,
                },
            );
            return result;
        }
        Ok(())
    }

    pub fn finish(self) -> Selection {
        self.selection()
    }

    pub(in crate::first_contact) fn selection(&self) -> Selection {
        let mut key = self.bundled.as_ref();
        let mut best = &self.held;
        for finished in self.complete.values() {
            let Ok(candidate) = &finished.candidate else {
                continue;
            };
            match candidate {
                Candidate::Key(posted) => key = Some(posted),
                Candidate::Walk(path) if path.extends(best) => best = path,
                Candidate::Walk(path) if best.extends(path) => {}
                Candidate::Walk(path) => {
                    return Selection::Conflict {
                        first: best.clone(),
                        second: path.clone(),
                    };
                }
            }
        }
        if best != &self.held {
            Selection::Successor(best.clone())
        } else {
            key.cloned().map_or(Selection::Unavailable, Selection::Key)
        }
    }
}
