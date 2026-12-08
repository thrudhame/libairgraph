//! The full verification chain ends here, before any application content event.
use crate::identity::{Knowledge, cert_digest, verify_device_cert};
use crate::stream::{Position, encode_inner_secret, erase_value, stream_seal};
use crate::tenant::VerifiedBox;
use airgraph_crypto::aead::aead_open;
use airgraph_crypto::digest::hash_raw;
use airgraph_crypto::sign::verify_strict;
use airgraph_wire::codec::{Value, decode_padded_one, decode_strict};
use airgraph_wire::schema::{BoxFrame, InnerEnvelope, Piece, tuple};
use airgraph_wire::v0::TYPE_ENTRIES;
use std::collections::BTreeMap;
use std::ops::Range;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveError {
    Outer,
    Seal,
    Shape,
    Certificate,
    PieceSignature,
    InnerSignature,
    ForeignConversation,
    NotCurrentWriter,
    Position,
    Unopenable,
    PieceConflict,
}

#[derive(Debug)]
pub struct VerifiedEntry {
    pub entry_id: [u8; 32],
    pub author_cert: [u8; 32],
    pub position: Position,
    pub parents: Vec<[u8; 32]>,
    pub display_timestamp: u64,
    pub payload: Zeroizing<Vec<u8>>,
    pub encrypted: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installation {
    New,
    Duplicate,
    Fork,
    Older,
}

type EvidenceBranches = BTreeMap<[u8; 32], Vec<u8>>;
type EntryPosition = ([u8; 32], Position);
type PiecePosition = ([u8; 32], [u8; 32], u64);

#[derive(Debug, Default)]
pub struct Reader {
    entries: BTreeMap<EntryPosition, EvidenceBranches>,
    tips: BTreeMap<[u8; 32], Position>,
    pieces: BTreeMap<PiecePosition, EvidenceBranches>,
}

impl Reader {
    pub fn record_verified(&mut self, entry: &VerifiedEntry) -> Installation {
        let branches = self
            .entries
            .entry((entry.author_cert, entry.position))
            .or_default();
        if branches.contains_key(&entry.entry_id) {
            return if branches.len() > 1 {
                Installation::Fork
            } else {
                Installation::Duplicate
            };
        }
        branches.insert(entry.entry_id, entry.encrypted.clone());
        if branches.len() > 1 {
            return Installation::Fork;
        }
        if self
            .tips
            .get(&entry.author_cert)
            .is_some_and(|tip| *tip > entry.position)
        {
            return Installation::Older;
        }
        self.tips.insert(entry.author_cert, entry.position);
        Installation::New
    }
    pub fn record_piece(&mut self, cert: [u8; 32], piece: &Piece) -> Result<(), ReceiveError> {
        let bytes = piece.signed_preimage().map_err(|_| ReceiveError::Shape)?;
        let digest = hash_raw(&bytes);
        let versions = self
            .pieces
            .entry((cert, piece.frag.blob_ref, piece.frag.index))
            .or_default();
        versions.entry(digest).or_insert(bytes);
        if versions.len() > 1 {
            Err(ReceiveError::PieceConflict)
        } else {
            Ok(())
        }
    }
    pub fn entry_forks(&self) -> usize {
        self.entries
            .values()
            .filter(|branches| branches.len() > 1)
            .count()
    }
    pub fn value(&self) -> Value {
        let entries = Value::Array(
            self.entries
                .iter()
                .map(|((cert, position), branches)| {
                    Value::Array(vec![
                        Value::Bytes(cert.to_vec()),
                        position.value(),
                        versions_value(branches),
                    ])
                })
                .collect(),
        );
        let pieces = Value::Array(
            self.pieces
                .iter()
                .map(|((cert, reference, index), versions)| {
                    Value::Array(vec![
                        Value::Bytes(cert.to_vec()),
                        Value::Bytes(reference.to_vec()),
                        Value::Uint(*index),
                        versions_value(versions),
                    ])
                })
                .collect(),
        );
        Value::Array(vec![entries, pieces])
    }
    pub fn restore(value: &Value) -> Result<Self, ReceiveError> {
        let mut reader = Self::default();
        let sections = tuple(value, 2).map_err(|_| ReceiveError::Shape)?;
        for record in sections[0].array().map_err(|_| ReceiveError::Shape)? {
            let fields = tuple(record, 3).map_err(|_| ReceiveError::Shape)?;
            let cert = fields[0].fixed().map_err(|_| ReceiveError::Shape)?;
            let position = Position::from_value(&fields[1]).map_err(|_| ReceiveError::Shape)?;
            let branches = restore_versions(&fields[2])?;
            if reader.entries.insert((cert, position), branches).is_some() {
                return Err(ReceiveError::Shape);
            }
            reader
                .tips
                .entry(cert)
                .and_modify(|tip| *tip = (*tip).max(position))
                .or_insert(position);
        }
        for record in sections[1].array().map_err(|_| ReceiveError::Shape)? {
            let fields = tuple(record, 4).map_err(|_| ReceiveError::Shape)?;
            let cert = fields[0].fixed().map_err(|_| ReceiveError::Shape)?;
            let reference = fields[1].fixed().map_err(|_| ReceiveError::Shape)?;
            let index = fields[2].uint().map_err(|_| ReceiveError::Shape)?;
            let versions = restore_versions(&fields[3])?;
            for bytes in versions.values() {
                let value = decode_strict(bytes).map_err(|_| ReceiveError::Shape)?;
                let fields = tuple(&value, 3).map_err(|_| ReceiveError::Shape)?;
                if fields[0].uint().map_err(|_| ReceiveError::Shape)?
                    != u64::from(airgraph_wire::v0::TYPE_PIECE)
                {
                    return Err(ReceiveError::Shape);
                }
                let frag = airgraph_wire::schema::FragHeader::from_value(&fields[1])
                    .map_err(|_| ReceiveError::Shape)?;
                if frag.blob_ref != reference || frag.index != index {
                    return Err(ReceiveError::Shape);
                }
                fields[2].bytes().map_err(|_| ReceiveError::Shape)?;
            }
            if reader
                .pieces
                .insert((cert, reference, index), versions)
                .is_some()
            {
                return Err(ReceiveError::Shape);
            }
        }
        Ok(reader)
    }
}

fn versions_value(versions: &BTreeMap<[u8; 32], Vec<u8>>) -> Value {
    Value::Array(
        versions
            .iter()
            .map(|(id, bytes)| {
                Value::Array(vec![Value::Bytes(id.to_vec()), Value::Bytes(bytes.clone())])
            })
            .collect(),
    )
}
fn restore_versions(value: &Value) -> Result<BTreeMap<[u8; 32], Vec<u8>>, ReceiveError> {
    let mut versions = BTreeMap::new();
    for version in value.array().map_err(|_| ReceiveError::Shape)? {
        let pair = tuple(version, 2).map_err(|_| ReceiveError::Shape)?;
        let id = pair[0].fixed().map_err(|_| ReceiveError::Shape)?;
        let bytes = pair[1].bytes().map_err(|_| ReceiveError::Shape)?.to_vec();
        if hash_raw(&bytes) != id || versions.insert(id, bytes).is_some() {
            return Err(ReceiveError::Shape);
        }
    }
    if versions.is_empty() {
        return Err(ReceiveError::Shape);
    }
    Ok(versions)
}

pub struct OpenedPiece {
    pub conv_id: [u8; 32],
    pub cert: [u8; 32],
    pub piece: Piece,
    pub epoch: u64,
    pub entries: Vec<VerifiedEntry>,
}

struct OpenContext {
    cert: [u8; 32],
    public: [u8; 32],
    conv: [u8; 32],
    piece: Piece,
    tip: crate::stream::Tip,
    encrypted: Vec<Vec<u8>>,
}

/// A work cursor is not a protocol counter ceiling. Each encrypted entry has
/// its own cursor, so batching cannot strand an entry in an earlier slice.
pub struct EntryScanner {
    context: OpenContext,
    next: Vec<Option<u64>>,
    ready: Vec<Option<VerifiedEntry>>,
    turn: usize,
    finished: bool,
}

impl EntryScanner {
    pub fn conv_id(&self) -> [u8; 32] {
        self.context.conv
    }

    pub fn epoch(&self) -> u64 {
        self.context.tip.epoch
    }
    pub fn authenticated_piece(&self) -> ([u8; 32], &Piece) {
        (self.context.cert, &self.context.piece)
    }
    pub fn new(
        knowledge: &Knowledge,
        boxed: &VerifiedBox,
        epochs: &[u64],
        maximum_derive: u64,
    ) -> Result<Self, ReceiveError> {
        let context = open_context(knowledge, boxed, epochs, maximum_derive)?;
        let count = context.encrypted.len();
        Ok(Self {
            context,
            next: vec![Some(0); count],
            ready: (0..count).map(|_| None).collect(),
            turn: 0,
            finished: false,
        })
    }
    /// At most budget actual message-key trials, across the whole piece. All
    /// staged plaintext is zeroizing and caller bounds this scanner by box TTL.
    pub fn advance(&mut self, budget: u64) -> Result<Option<OpenedPiece>, ReceiveError> {
        if self.finished {
            return Err(ReceiveError::Position);
        }
        for _ in 0..budget {
            let count = self.ready.len();
            if self.ready.iter().all(Option::is_some) {
                break;
            }
            let selected = (0..count)
                .map(|offset| (self.turn + offset) % count)
                .find(|index| self.ready[*index].is_none() && self.next[*index].is_some())
                .ok_or(ReceiveError::Unopenable)?;
            self.turn = (selected + 1) % count;
            let counter = self.next[selected].ok_or(ReceiveError::Unopenable)?;
            self.next[selected] = counter.checked_add(1);
            if let Some(entry) =
                open_inner(&self.context, counter, &self.context.encrypted[selected])?
            {
                self.ready[selected] = Some(entry);
            }
        }
        if !self.ready.iter().all(Option::is_some) {
            return Ok(None);
        }
        let mut entries: Vec<_> = self
            .ready
            .iter_mut()
            .map(|entry| entry.take().expect("complete entries"))
            .collect();
        validate_batch(&entries)?;
        entries.sort_by_key(|entry| entry.position);
        self.finished = true;
        Ok(Some(OpenedPiece {
            conv_id: self.context.conv,
            cert: self.context.cert,
            piece: self.context.piece.clone(),
            epoch: self.context.tip.epoch,
            entries,
        }))
    }
}

/// Counters are a bounded WORK SLICE, not a protocol maximum. Callers can resume
/// with the next range on Unopenable; silence or work exhaustion grants nothing.
pub fn verify_open_entry(
    knowledge: &Knowledge,
    boxed: &VerifiedBox,
    epochs: &[u64],
    counters: Range<u64>,
    maximum_derive: u64,
) -> Result<OpenedPiece, ReceiveError> {
    let context = open_context(knowledge, boxed, epochs, maximum_derive)?;
    let mut entries = Vec::new();
    for encrypted in &context.encrypted {
        let mut found = None;
        for counter in counters.clone() {
            if let Some(entry) = open_inner(&context, counter, encrypted)? {
                found = Some(entry);
                break;
            }
        }
        entries.push(found.ok_or(ReceiveError::Unopenable)?);
    }
    validate_batch(&entries)?;
    entries.sort_by_key(|entry| entry.position);
    Ok(OpenedPiece {
        conv_id: context.conv,
        cert: context.cert,
        piece: context.piece,
        epoch: context.tip.epoch,
        entries,
    })
}

fn open_context(
    knowledge: &Knowledge,
    boxed: &VerifiedBox,
    epochs: &[u64],
    maximum_derive: u64,
) -> Result<OpenContext, ReceiveError> {
    let frame = BoxFrame::decode(boxed.bytes()).map_err(|_| ReceiveError::Outer)?;
    airgraph_crypto::digest::verify_outer_postage(&frame, &boxed.placement().placement())
        .map_err(|_| ReceiveError::Outer)?;
    for row in knowledge.writers.iter().filter(|row| row.current_writer()) {
        verify_device_cert(&row.cert).map_err(|_| ReceiveError::Certificate)?;
        let cert = cert_digest(&row.cert).map_err(|_| ReceiveError::Certificate)?;
        for epoch in epochs {
            let key = stream_seal(&knowledge.secret, &row.stream_index, *epoch)
                .map_err(|_| ReceiveError::Seal)?;
            let Ok(plaintext) = aead_open(&key, &[], &frame.wire_piece) else {
                continue;
            };
            let piece = Piece::decode(plaintext.as_slice()).map_err(|_| ReceiveError::Shape)?;
            verify_strict(
                &row.cert.device_pub,
                &piece.signed_preimage().map_err(|_| ReceiveError::Shape)?,
                &piece.piece_sig,
            )
            .map_err(|_| ReceiveError::PieceSignature)?;
            if piece.frag.kind != 0 || piece.frag.count != 1 || piece.frag.index != 0 {
                return Err(ReceiveError::Shape);
            }
            let payload = decode_strict(&piece.payload).map_err(|_| ReceiveError::Shape)?;
            let fields = tuple(&payload, 2).map_err(|_| ReceiveError::Shape)?;
            if fields[0].uint().map_err(|_| ReceiveError::Shape)? != u64::from(TYPE_ENTRIES) {
                return Err(ReceiveError::Shape);
            }
            let tip = row
                .tip
                .as_ref()
                .ok_or(ReceiveError::Unopenable)?
                .advance(*epoch, maximum_derive)
                .map_err(|_| ReceiveError::Unopenable)?;
            let encrypted = fields[1]
                .array()
                .map_err(|_| ReceiveError::Shape)?
                .iter()
                .map(|entry| {
                    entry
                        .bytes()
                        .map(<[u8]>::to_vec)
                        .map_err(|_| ReceiveError::Shape)
                })
                .collect::<Result<Vec<_>, _>>()?;
            if encrypted.is_empty() {
                return Err(ReceiveError::Shape);
            }
            return Ok(OpenContext {
                cert,
                public: row.cert.device_pub,
                conv: knowledge.conv_id,
                piece,
                tip,
                encrypted,
            });
        }
    }
    Err(ReceiveError::Seal)
}

fn open_inner(
    context: &OpenContext,
    counter: u64,
    encrypted: &[u8],
) -> Result<Option<VerifiedEntry>, ReceiveError> {
    let key = context
        .tip
        .message_key(counter)
        .map_err(|_| ReceiveError::Unopenable)?;
    let Ok(inner_bytes) = aead_open(&key, &[], encrypted) else {
        return Ok(None);
    };
    let (mut value, _) =
        decode_padded_one(inner_bytes.as_slice()).map_err(|_| ReceiveError::Shape)?;
    let parsed = InnerEnvelope::from_value(&value);
    erase_value(&mut value);
    let mut inner = parsed.map_err(|_| ReceiveError::Shape)?;
    if inner.position
        != (Position {
            epoch: context.tip.epoch,
            counter,
        })
    {
        inner.payload.zeroize();
        return Err(ReceiveError::Position);
    }
    if inner.conv_id != context.conv {
        inner.payload.zeroize();
        return Err(ReceiveError::ForeignConversation);
    }
    let preimage = encode_inner_secret(&inner, false).map_err(|_| ReceiveError::Shape)?;
    if verify_strict(&context.public, &preimage, &inner.sender_sig).is_err() {
        inner.payload.zeroize();
        return Err(ReceiveError::InnerSignature);
    }
    Ok(Some(VerifiedEntry {
        entry_id: hash_raw(encrypted),
        author_cert: context.cert,
        position: inner.position,
        parents: inner.parents,
        display_timestamp: inner.ts,
        payload: Zeroizing::new(std::mem::take(&mut inner.payload)),
        encrypted: encrypted.to_vec(),
    }))
}

fn validate_batch(entries: &[VerifiedEntry]) -> Result<(), ReceiveError> {
    if entries.is_empty()
        || entries.windows(2).any(|pair| {
            pair[0].position.epoch != pair[1].position.epoch
                || pair[0].position.counter.checked_add(1) != Some(pair[1].position.counter)
        })
    {
        Err(ReceiveError::Position)
    } else {
        Ok(())
    }
}
