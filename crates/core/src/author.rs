//! Reserve -> durable intent -> sign/seal -> exact commit -> durable placement.
use crate::contract::{Entropy, TransactionId, WallTime};
use crate::identity::{Knowledge, cert_digest, verify_device_cert};
use crate::stream::{
    Position, Tip, encode_inner_secret, reserve_position, stream_seal, stream_shelf,
};
use crate::tenant::VerifiedBox;
use airgraph_crypto::aead::aead_seal;
use airgraph_crypto::digest::{LocalHashPurpose, hash_local, hash_raw, mine_outer_postage};
use airgraph_crypto::sign::{public_key, sign};
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{
    BoxFrame, DeviceCert, EntryBody, FragHeader, InnerEnvelope, Piece, b, u,
};
use airgraph_wire::v0::{AEAD_TAG_BYTES, NONCE_BYTES, TYPE_ENTRIES};
use std::sync::Arc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorError {
    Busy,
    Authority,
    Position,
    Entropy,
    Crypto,
    Size,
    WrongReceipt,
}
impl From<CryptoError> for AuthorError {
    fn from(_: CryptoError) -> Self {
        Self::Crypto
    }
}

#[derive(Debug)]
pub struct LocalIdentity {
    pub persona_seed: Secret<32>,
    pub device_seed: Secret<32>,
    pub cert: DeviceCert,
}

impl LocalIdentity {
    pub fn validate(&self) -> Result<(), AuthorError> {
        verify_device_cert(&self.cert).map_err(|_| AuthorError::Authority)?;
        if public_key(&self.device_seed) != self.cert.device_pub
            || public_key(&self.persona_seed) != self.cert.persona_pub
        {
            return Err(AuthorError::Authority);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct WriterIdentity {
    pub local: Arc<LocalIdentity>,
    pub stream_index: [u8; 16],
}

pub struct CommitContext {
    pub read_depth: u16,
    pub timestamp: u64,
    pub now: WallTime,
    pub ttl: Duration,
    pub maximum_derive: u64,
}

impl WriterIdentity {
    pub fn validate(&self, knowledge: &Knowledge) -> Result<(), AuthorError> {
        self.local.validate()?;
        let digest = cert_digest(&self.local.cert)?;
        let row = knowledge.row(&digest).ok_or(AuthorError::Authority)?;
        if !row.current_writer() || row.stream_index != self.stream_index {
            return Err(AuthorError::Authority);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct CommittedEntry {
    pub conv_id: [u8; 32],
    pub stream_index: [u8; 16],
    pub transaction: TransactionId,
    pub position: Position,
    pub(crate) preceding_ids: Vec<[u8; 32]>,
    pub(crate) control_offsets: Vec<usize>,
    pub entry_id: [u8; 32],
    pub boxed: VerifiedBox,
    pub received: WallTime,
    pub expires: WallTime,
    pub(crate) blob_ref: Option<[u8; 32]>,
}

impl CommittedEntry {
    /// Only a freshly signed local split supplies this private proof field.
    pub fn own_blob_ref(&self) -> Option<[u8; 32]> {
        self.blob_ref
    }

    pub fn first_counter(&self) -> u64 {
        self.position.counter - self.preceding_ids.len() as u64
    }

    pub fn count(&self) -> u64 {
        self.preceding_ids.len() as u64 + 1
    }

    /// Consecutive entry positions and IDs carried by this exact box.
    pub fn members(&self) -> impl Iterator<Item = (Position, [u8; 32])> + '_ {
        let first = self.first_counter();
        self.preceding_ids
            .iter()
            .copied()
            .chain([self.entry_id])
            .enumerate()
            .map(move |(i, entry_id)| {
                (
                    Position {
                        epoch: self.position.epoch,
                        counter: first + i as u64,
                    },
                    entry_id,
                )
            })
    }

    pub(crate) fn content_members(&self) -> impl Iterator<Item = (Position, [u8; 32])> + '_ {
        self.members().enumerate().filter_map(|(offset, member)| {
            self.control_offsets
                .binary_search(&offset)
                .is_err()
                .then_some(member)
        })
    }
}

#[derive(Debug)]
struct Intent {
    transaction: TransactionId,
    position: Position,
    digest: [u8; 32],
    bodies: Vec<EntryBody>,
    commit: Option<(TransactionId, CommittedEntry)>,
}

#[derive(Debug)]
pub struct Author {
    pub identity: WriterIdentity,
    pub tip: Tip,
    high_water: Option<Position>,
    head_position: Option<Position>,
    parents: Vec<[u8; 32]>,
    pending: Option<Intent>,
}

impl Author {
    pub fn new(
        identity: WriterIdentity,
        tip: Tip,
        high_water: Option<Position>,
        parents: Vec<[u8; 32]>,
    ) -> Self {
        let head_position = if parents.is_empty() { None } else { high_water };
        Self::restore(identity, tip, high_water, head_position, parents)
    }

    pub(crate) fn restore(
        identity: WriterIdentity,
        tip: Tip,
        high_water: Option<Position>,
        head_position: Option<Position>,
        parents: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            identity,
            tip,
            high_water,
            head_position,
            parents,
            pending: None,
        }
    }
    pub fn high_water(&self) -> Option<Position> {
        self.high_water
    }
    pub fn parents(&self) -> &[[u8; 32]] {
        &self.parents
    }
    pub(crate) fn head_position(&self) -> Option<Position> {
        self.head_position
    }

    /// The reader supplies its original, installed and undisputed receipt
    /// for this writer. A durable reservation need not have a signed head.
    pub(crate) fn reconcile_verified_head(
        &mut self,
        position: Position,
        entry_id: [u8; 32],
    ) -> bool {
        if self.pending.is_some() || self.head_position.is_some_and(|head| head >= position) {
            return false;
        }
        self.high_water = self.high_water.max(Some(position));
        self.head_position = Some(position);
        self.parents = vec![entry_id];
        true
    }
    pub fn pending_digest(&self) -> Option<[u8; 32]> {
        self.pending.as_ref().map(|intent| intent.digest)
    }
    pub fn pending_intent(&self) -> Option<(TransactionId, Position, [u8; 32])> {
        self.pending
            .as_ref()
            .map(|intent| (intent.transaction, intent.position, intent.digest))
    }
    pub(crate) fn pending_count(&self) -> Option<u64> {
        let intent = self.pending.as_ref()?;
        let count = intent
            .commit
            .as_ref()
            .map_or(intent.bodies.len() as u64, |(_, entry)| entry.count());
        Some(count)
    }
    pub fn pending_committed(&self) -> Option<&CommittedEntry> {
        self.pending
            .as_ref()?
            .commit
            .as_ref()
            .map(|(_, entry)| entry)
    }
    pub fn reserve_position(
        &mut self,
        payload: Vec<u8>,
        epoch: u64,
        transaction: TransactionId,
    ) -> Result<Position, AuthorError> {
        self.reserve_batch(vec![Zeroizing::new(payload)], epoch, transaction)
    }

    pub(crate) fn reserve_batch(
        &mut self,
        payloads: Vec<Zeroizing<Vec<u8>>>,
        epoch: u64,
        transaction: TransactionId,
    ) -> Result<Position, AuthorError> {
        self.reserve_entries(
            payloads.into_iter().map(EntryBody::Content).collect(),
            epoch,
            transaction,
        )
    }

    pub(crate) fn reserve_entries(
        &mut self,
        mut bodies: Vec<EntryBody>,
        epoch: u64,
        transaction: TransactionId,
    ) -> Result<Position, AuthorError> {
        if self.pending.is_some() {
            return Err(AuthorError::Busy);
        }
        let position = reserve_position(self.high_water, epoch).ok_or(AuthorError::Position)?;
        let last = batch_position(
            position,
            bodies.len().checked_sub(1).ok_or(AuthorError::Position)?,
        )?;
        for draft in &mut bodies {
            match draft {
                EntryBody::Content(_) => {}
                EntryBody::Prekey(prekey) => prekey.sig = [0; 64],
                EntryBody::Fate(fate) => fate.sig = [0; 64],
            }
        }
        let digest = intent_digest(&bodies)?;
        self.high_water = Some(last);
        self.pending = Some(Intent {
            transaction,
            position,
            digest,
            bodies,
            commit: None,
        });
        Ok(position)
    }

    pub(crate) fn fitting_prefix<'a>(
        &self,
        conv_id: [u8; 32],
        epoch: u64,
        now: WallTime,
        depth: u16,
        payloads: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<usize, AuthorError> {
        let first = reserve_position(self.high_water, epoch).ok_or(AuthorError::Position)?;
        entries_batch_fits(
            conv_id,
            first,
            &self.parents,
            now.0.as_secs(),
            depth,
            payloads,
        )
    }

    pub(crate) fn can_queue(&self, payload: &[u8]) -> Result<bool, AuthorError> {
        // Restore may supply the initial parent list. Thereafter the author
        // only changes parents to a single verified or committed head.
        let parents = vec![[0; 32]; self.parents.len().max(1)];
        Ok(entries_batch_fits(
            [0; 32],
            Position {
                epoch: u64::MAX,
                counter: u64::MAX,
            },
            &parents,
            u64::MAX,
            u16::from(u8::MAX),
            [payload],
        )? == 1)
    }

    pub(crate) fn fits_after_opening(
        &self,
        conv_id: [u8; 32],
        epoch: u64,
        now: WallTime,
        depth: u16,
        controls: usize,
        payload: &[u8],
    ) -> Result<bool, AuthorError> {
        let first = reserve_position(self.high_water, epoch).ok_or(AuthorError::Position)?;
        let first_content = batch_position(first, controls)?;
        Ok(entries_batch_fits(
            conv_id,
            first_content,
            &[[0; 32]],
            now.0.as_secs(),
            depth,
            [payload],
        )? == 1)
    }
    pub fn commit_entry(
        &mut self,
        durable_intent: TransactionId,
        commit_transaction: TransactionId,
        knowledge: &Knowledge,
        context: CommitContext,
        entropy: &mut dyn Entropy,
    ) -> Result<(), AuthorError> {
        self.commit_entries(
            durable_intent,
            commit_transaction,
            knowledge,
            context,
            entropy,
        )
        .map(drop)
    }

    pub(crate) fn commit_entries(
        &mut self,
        durable_intent: TransactionId,
        commit_transaction: TransactionId,
        knowledge: &Knowledge,
        context: CommitContext,
        entropy: &mut dyn Entropy,
    ) -> Result<Vec<EntryBody>, AuthorError> {
        self.identity.validate(knowledge)?;
        let intent = self.pending.as_mut().ok_or(AuthorError::WrongReceipt)?;
        if intent.transaction != durable_intent || intent.commit.is_some() {
            return Err(AuthorError::WrongReceipt);
        }
        let tip = self
            .tip
            .advance(intent.position.epoch, context.maximum_derive)?;
        let AuthoredBatch {
            mut ids,
            boxed,
            blob_ref,
            controls,
        } = author_entries_batch(
            &self.identity,
            knowledge,
            &tip,
            intent,
            &self.parents,
            &context,
            entropy,
        )?;
        self.tip = tip;
        let control_offsets = intent
            .bodies
            .drain(..)
            .enumerate()
            .filter_map(|(index, body)| body.as_content().is_none().then_some(index))
            .collect();
        let entry_id = ids.pop().ok_or(AuthorError::Position)?;
        let position = batch_position(intent.position, ids.len())?;
        let entry = CommittedEntry {
            conv_id: knowledge.conv_id,
            stream_index: self.identity.stream_index,
            transaction: commit_transaction,
            position,
            preceding_ids: ids,
            control_offsets,
            entry_id,
            boxed,
            blob_ref: Some(blob_ref),
            received: context.now,
            expires: WallTime(context.now.0.saturating_add(context.ttl)),
        };
        intent.commit = Some((commit_transaction, entry));
        Ok(controls)
    }
    pub fn place_committed(&mut self, durable_commit: TransactionId) -> Option<CommittedEntry> {
        if self.pending.as_ref()?.commit.as_ref()?.0 != durable_commit {
            return None;
        }
        let intent = self.pending.take()?;
        let (_, entry) = intent.commit?;
        self.head_position = Some(entry.position);
        self.parents = vec![entry.entry_id];
        Some(entry)
    }
    pub fn abandon_uncommitted(&mut self) {
        self.pending = None;
    }
    pub fn advance_clock(&mut self, epoch: u64, work: u64) -> Result<bool, AuthorError> {
        if self.pending.is_some() || epoch <= self.tip.epoch {
            return Ok(false);
        }
        self.tip = self.tip.advance(
            epoch.min(self.tip.epoch.saturating_add(work.max(1))),
            work.max(1),
        )?;
        Ok(true)
    }
}

fn intent_digest(bodies: &[EntryBody]) -> Result<[u8; 32], AuthorError> {
    if let [EntryBody::Content(payload)] = bodies {
        return Ok(hash_local(LocalHashPurpose::PublishIntent, payload));
    }
    // Preserve the existing byte-oriented intent for ordinary content batches.
    // Typed intents bind every member's tag and its unsigned canonical draft.
    let content_only = bodies.iter().all(|body| body.as_content().is_some());
    let mut value = Zeroizing::new(Value::Array(Vec::with_capacity(bodies.len())));
    let Value::Array(fields) = &mut *value else {
        unreachable!()
    };
    for body in bodies {
        fields.push(if content_only {
            b(body.as_content().expect("content-only batch"))
        } else {
            body.value().map_err(|_| AuthorError::Crypto)?
        });
    }
    let bytes = Zeroizing::new(encode_canonical(&value));
    Ok(hash_local(LocalHashPurpose::PublishBatchIntent, &bytes))
}

fn random_bytes<const N: usize>(entropy: &mut dyn Entropy) -> Result<[u8; N], AuthorError> {
    let mut bytes = [0; N];
    if entropy.fill(&mut bytes).is_err() {
        bytes.zeroize();
        return Err(AuthorError::Entropy);
    }
    Ok(bytes)
}

fn entries_piece(frag: FragHeader, encrypted: &[Vec<u8>]) -> Piece {
    Piece {
        frag,
        payload: encode_canonical(&Value::Array(vec![
            u(TYPE_ENTRIES),
            Value::Array(encrypted.iter().map(|blob| b(blob)).collect()),
        ])),
        piece_sig: [0; 64],
    }
}

fn batch_position(first: Position, index: usize) -> Result<Position, AuthorError> {
    Ok(Position {
        epoch: first.epoch,
        counter: first
            .counter
            .checked_add(index as u64)
            .ok_or(AuthorError::Position)?,
    })
}

fn entries_fragment(blob_ref: [u8; 32]) -> FragHeader {
    FragHeader {
        blob_ref,
        index: 0,
        count: 1,
        kind: 0,
    }
}

/// The enclosing piece has one variable-width byte string (its payload).
/// Derive its exact available length using the wire codec.
fn entries_capacity() -> Result<usize, AuthorError> {
    static CAPACITY: std::sync::OnceLock<Result<usize, AuthorError>> = std::sync::OnceLock::new();
    *CAPACITY.get_or_init(|| {
        let target = airgraph_wire::schema::derive_box_geometry()
            .map_err(|_| AuthorError::Size)?
            .piece_bytes;
        let mut piece = entries_piece(entries_fragment([0; 32]), &[]);
        piece.payload.resize(target, 0);
        loop {
            let size = encode_canonical(&piece.value()).len();
            if size == target {
                return Ok(piece.payload.len());
            }
            let overhead = size.checked_sub(target).ok_or(AuthorError::Size)?;
            let length = piece
                .payload
                .len()
                .checked_sub(overhead)
                .ok_or(AuthorError::Size)?;
            piece.payload.truncate(length);
        }
    })
}

fn cbor_header(n: usize) -> usize {
    minicbor::len(n as u64)
}

fn encrypted_footprint(length: usize) -> usize {
    let length = length + NONCE_BYTES + AEAD_TAG_BYTES;
    length + cbor_header(length)
}

fn inner_envelope(
    conv_id: [u8; 32],
    position: Position,
    parents: &[[u8; 32]],
    ts: u64,
    depth: u16,
    body: EntryBody,
) -> InnerEnvelope {
    InnerEnvelope {
        conv_id,
        position,
        parents: parents.to_vec(),
        ts,
        body,
        k_attested: depth,
        sender_sig: [0; 64],
    }
}

fn entries_batch_fits<'a>(
    conv_id: [u8; 32],
    first: Position,
    parents: &[[u8; 32]],
    ts: u64,
    depth: u16,
    payloads: impl IntoIterator<Item = &'a [u8]>,
) -> Result<usize, AuthorError> {
    let capacity = entries_capacity()?;
    let mut used = cbor_header(2) + cbor_header(TYPE_ENTRIES as usize);
    let mut lengths = Vec::new();
    let mut fitting = 0;
    for (i, payload) in payloads.into_iter().enumerate() {
        if payload.len() > capacity {
            break;
        }
        let Ok(position) = batch_position(first, i) else {
            break;
        };
        let parents = if i == 0 { parents } else { &[[0; 32]] };
        let inner = inner_envelope(
            conv_id,
            position,
            parents,
            ts,
            depth,
            EntryBody::content(vec![0; payload.len()]),
        );
        let length = encode_inner_secret(&inner, true)
            .map_err(|_| AuthorError::Size)?
            .len();
        used += encrypted_footprint(length);
        let Some(slack) = capacity.checked_sub(used + cbor_header(i + 1)) else {
            break;
        };
        lengths.push(length);
        if padding(&lengths, slack).is_some() {
            fitting = i + 1;
        }
    }
    Ok(fitting)
}

/// Each padding byte occupies one byte except when its encrypted blob
/// crosses a CBOR length boundary. If the last member lands in that gap,
/// try leaving the boundary byte in a different member.
fn padding(lengths: &[usize], slack: usize) -> Option<(usize, usize, usize)> {
    let (&last, rest) = lengths.split_last()?;
    let base = encrypted_footprint(last);
    let amount = (0..=slack)
        .rev()
        .find(|&n| encrypted_footprint(last + n) - base <= slack)?;
    let remainder = slack - (encrypted_footprint(last + amount) - base);
    if remainder == 0 {
        return Some((0, 0, amount));
    }
    for amount in (0..=amount).rev() {
        let remainder = slack - (encrypted_footprint(last + amount) - base);
        for (i, &len) in rest.iter().enumerate() {
            let base = encrypted_footprint(len);
            let pad = (0..=remainder)
                .rev()
                .find(|&n| encrypted_footprint(len + n) - base <= remainder)?;
            if encrypted_footprint(len + pad) - base == remainder {
                return Some((i, pad, amount));
            }
        }
    }
    None
}

struct AuthoredBatch {
    ids: Vec<[u8; 32]>,
    boxed: VerifiedBox,
    blob_ref: [u8; 32],
    controls: Vec<EntryBody>,
}

fn author_entries_batch(
    identity: &WriterIdentity,
    knowledge: &Knowledge,
    tip: &Tip,
    intent: &Intent,
    parents: &[[u8; 32]],
    context: &CommitContext,
    entropy: &mut dyn Entropy,
) -> Result<AuthoredBatch, AuthorError> {
    let first = intent.position;
    let bodies = &intent.bodies;
    let read_depth = context.read_depth;
    let dummy_parent = [[0; 32]];
    let mut inners = Vec::new();
    let mut lengths = Vec::new();
    let capacity = entries_capacity()?;
    let mut used = cbor_header(2) + cbor_header(TYPE_ENTRIES as usize) + cbor_header(bodies.len());
    for (i, body) in bodies.iter().enumerate() {
        if body
            .as_content()
            .is_some_and(|payload| payload.len() > capacity)
        {
            return Err(AuthorError::Size);
        }
        let position = batch_position(first, i)?;
        let inner = inner_envelope(
            knowledge.conv_id,
            position,
            if i == 0 { parents } else { &dummy_parent },
            context.timestamp,
            read_depth,
            sizing_body(body),
        );
        let length = encode_inner_secret(&inner, true)
            .map_err(|_| AuthorError::Size)?
            .len();
        used += encrypted_footprint(length);
        lengths.push(length);
        inners.push(inner);
    }
    let slack = capacity.checked_sub(used).ok_or(AuthorError::Size)?;
    let (other, other_pad, last_pad) = padding(&lengths, slack).ok_or(AuthorError::Size)?;
    let frag = entries_fragment(random_bytes(entropy)?);
    let mut encrypted = Vec::new();
    let mut members = Vec::new();
    let mut controls = Vec::new();
    for (i, (mut inner, body)) in inners.into_iter().zip(bodies).enumerate() {
        if let Some(id) = members.last() {
            inner.parents[0] = *id;
        }
        if let (EntryBody::Content(placeholder), EntryBody::Content(content)) =
            (&mut inner.body, body)
        {
            placeholder.copy_from_slice(content);
        }
        sign_body(&mut inner.body, &identity.local.device_seed)?;
        let preimage = encode_inner_secret(&inner, false).map_err(|_| AuthorError::Crypto)?;
        inner.sender_sig = sign(&identity.local.device_seed, &preimage);
        let mut plaintext = encode_inner_secret(&inner, true).map_err(|_| AuthorError::Crypto)?;
        if inner.body.as_content().is_none() {
            controls.push(inner.body);
        } else {
            drop(inner.body);
        }
        let pad =
            usize::from(i == other) * other_pad + usize::from(i + 1 == bodies.len()) * last_pad;
        let used = plaintext.len();
        plaintext.resize(used + pad, 0);
        if entropy.fill(&mut plaintext[used..]).is_err() {
            return Err(AuthorError::Entropy);
        }
        let blob = aead_seal(
            &tip.message_key(inner.position.counter)?,
            &random_bytes(entropy)?,
            &[],
            &plaintext,
        )?;
        members.push(hash_raw(&blob));
        encrypted.push(blob);
    }
    let mut piece = entries_piece(frag, &encrypted);
    if piece.payload.len() != capacity {
        return Err(AuthorError::Size);
    }
    piece.piece_sig = sign(
        &identity.local.device_seed,
        &piece.signed_preimage().map_err(|_| AuthorError::Crypto)?,
    );
    let seal = stream_seal(&knowledge.secret, &identity.stream_index, first.epoch)?;
    let wire_piece = aead_seal(
        &seal,
        &random_bytes(entropy)?,
        &[],
        &encode_canonical(&piece.value()),
    )?;
    let outer_seed = Secret::new(random_bytes(entropy)?);
    let placement = stream_shelf(
        &knowledge.secret,
        &identity.stream_index,
        first.epoch,
        read_depth.checked_add(1).ok_or(AuthorError::Size)?,
    )?;
    let mut frame = BoxFrame {
        outer_key: public_key(&outer_seed),
        outer_sig: sign(&outer_seed, &wire_piece),
        placement: placement.placement(),
        proof: [0; 8],
        wire_piece,
    };
    frame.proof = mine_outer_postage(&frame)?;
    let bytes = frame.encode();
    let boxed = VerifiedBox::verify(bytes, placement)?;
    Ok(AuthoredBatch {
        ids: members,
        boxed,
        blob_ref: frag.blob_ref,
        controls,
    })
}

fn sizing_body(body: &EntryBody) -> EntryBody {
    match body {
        EntryBody::Content(payload) => EntryBody::content(vec![0; payload.len()]),
        control => control.clone(),
    }
}

fn sign_body(body: &mut EntryBody, device: &Secret<32>) -> Result<(), AuthorError> {
    match body {
        EntryBody::Content(_) => {}
        EntryBody::Prekey(prekey) => {
            let preimage = prekey.signed_preimage().map_err(|_| AuthorError::Crypto)?;
            prekey.sig = sign(device, &preimage);
        }
        EntryBody::Fate(fate) => fate.sig = sign(device, &fate.signed_preimage()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FamilyClock;
    use crate::contract::EntropyError;
    use crate::identity::{WriterRow, mint_device_cert};
    use crate::receiver::verify_open_entry;
    use airgraph_crypto::agreement::EphemeralSecret;
    use airgraph_wire::schema::{Card, FateEntry, PrekeyEntry};

    struct Draws(u8);
    impl Entropy for Draws {
        fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
            self.0 += 1;
            destination.fill(self.0);
            Ok(())
        }
    }

    #[test]
    fn mixed_drafts_produce_independently_signed_consecutive_entries() {
        let persona = Secret::new([1; 32]);
        let device = Secret::new([2; 32]);
        let cert = mint_device_cert(&persona, public_key(&device)).unwrap();
        let peer_cert =
            mint_device_cert(&Secret::new([3; 32]), public_key(&Secret::new([4; 32]))).unwrap();
        let tip = || Tip {
            epoch: 3,
            chain: Secret::new([5; 32]),
        };
        let row = |cert: DeviceCert, index| WriterRow {
            cert,
            card: Card {
                persona_pub: cert.persona_pub,
                h_next: [0; 32],
                pq_fp: [0; 32],
            },
            generation: 1,
            stream_index: [index; 16],
            status: 0,
            tip: Some(tip()),
        };
        let knowledge = Knowledge::established(
            [6; 32],
            Secret::new([7; 32]),
            FamilyClock::new(2, 2, 8192).unwrap(),
            [row(cert, 1), row(peer_cert, 2)],
        )
        .unwrap();
        let mut author = Author::new(
            WriterIdentity {
                local: Arc::new(LocalIdentity {
                    persona_seed: persona,
                    device_seed: device,
                    cert,
                }),
                stream_index: [1; 16],
            },
            tip(),
            None,
            Vec::new(),
        );
        let fate = FateEntry {
            reply_entropy: [8; 16],
            accepter_ephemeral: [9; 32],
            winner: None,
            transcript_hash: [10; 32],
            sig: [0; 64],
        };
        let prekey = PrekeyEntry {
            public_key: *EphemeralSecret::from_bytes(Secret::new([11; 32]))
                .public_key()
                .as_bytes(),
            persona_pub: cert.persona_pub,
            generation: 1,
            cert_digest: cert_digest(&cert).unwrap(),
            conv_id: knowledge.conv_id,
            start_epoch: 3,
            end_epoch: 7,
            supersedes: None,
            burn: false,
            sig: [0; 64],
        };
        let drafts = vec![
            EntryBody::Fate(fate.clone()),
            EntryBody::Prekey(prekey.clone()),
            EntryBody::content(b"text".to_vec()),
        ];
        assert_ne!(
            intent_digest(&drafts).unwrap(),
            intent_digest(&drafts[1..]).unwrap()
        );
        let reserved = author.reserve_entries(drafts, 3, TransactionId(1)).unwrap();
        let context = || CommitContext {
            read_depth: 4,
            timestamp: 21600,
            now: WallTime(Duration::from_secs(21600)),
            ttl: Duration::from_secs(3600),
            maximum_derive: 2,
        };
        let mut draws = Draws(0);
        assert_eq!(
            author.commit_entry(
                TransactionId(0),
                TransactionId(2),
                &knowledge,
                context(),
                &mut draws
            ),
            Err(AuthorError::WrongReceipt)
        );
        assert_eq!(draws.0, 0);
        author
            .commit_entry(
                TransactionId(1),
                TransactionId(2),
                &knowledge,
                context(),
                &mut draws,
            )
            .unwrap();
        assert_eq!(
            author.pending_count(),
            Some(3),
            "exact WAL keeps the reserved span"
        );
        let exact = author.place_committed(TransactionId(2)).unwrap();
        let opened = verify_open_entry(&knowledge, &exact.boxed, &[3], 0..3, 2).unwrap();
        assert_eq!(opened.piece.frag.kind, 0);
        assert_eq!(opened.piece.frag.count, 1);
        let [root, genesis, content] = opened.entries.as_slice() else {
            panic!("three verified members")
        };
        for (offset, entry) in opened.entries.iter().enumerate() {
            assert_eq!(entry.position, batch_position(reserved, offset).unwrap());
        }
        assert!(root.parents.is_empty());
        assert_eq!(genesis.parents, [root.entry_id]);
        assert_eq!(content.parents, [genesis.entry_id]);
        let EntryBody::Fate(signed_fate) = &root.body else {
            panic!("expected fate")
        };
        let EntryBody::Prekey(signed_prekey) = &genesis.body else {
            panic!("expected prekey")
        };
        assert_eq!(signed_fate.signed_preimage(), fate.signed_preimage());
        assert_eq!(
            signed_prekey.signed_preimage().unwrap(),
            prekey.signed_preimage().unwrap()
        );
        assert_ne!(signed_fate.sig, [0; 64]);
        assert_ne!(signed_prekey.sig, [0; 64]);
        assert_eq!(content.content(), Some(b"text".as_slice()));
        assert_eq!(
            exact.content_members().collect::<Vec<_>>(),
            [(content.position, content.entry_id)]
        );
    }
}
