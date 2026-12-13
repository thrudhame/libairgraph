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
use airgraph_wire::schema::{BoxFrame, DeviceCert, FragHeader, InnerEnvelope, Piece, b, u};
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
}

#[derive(Debug)]
struct Intent {
    transaction: TransactionId,
    position: Position,
    digest: [u8; 32],
    payload: Zeroizing<Vec<u8>>,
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
        let payload = Zeroizing::new(payload);
        if self.pending.is_some() {
            return Err(AuthorError::Busy);
        }
        let position = reserve_position(self.high_water, epoch).ok_or(AuthorError::Position)?;
        self.high_water = Some(position);
        self.pending = Some(Intent {
            transaction,
            position,
            digest: hash_local(LocalHashPurpose::PublishIntent, &payload),
            payload,
            commit: None,
        });
        Ok(position)
    }
    pub fn commit_entry(
        &mut self,
        durable_intent: TransactionId,
        commit_transaction: TransactionId,
        knowledge: &Knowledge,
        context: CommitContext,
        entropy: &mut dyn Entropy,
    ) -> Result<(), AuthorError> {
        self.identity.validate(knowledge)?;
        let intent = self.pending.as_mut().ok_or(AuthorError::WrongReceipt)?;
        if intent.transaction != durable_intent || intent.commit.is_some() {
            return Err(AuthorError::WrongReceipt);
        }
        let tip = self
            .tip
            .advance(intent.position.epoch, context.maximum_derive)?;
        let boxed = build_entry(
            &self.identity,
            knowledge,
            &tip,
            intent,
            &self.parents,
            &context,
            entropy,
        )?;
        self.tip = tip;
        intent.payload.zeroize();
        let entry = CommittedEntry {
            conv_id: knowledge.conv_id,
            stream_index: self.identity.stream_index,
            transaction: commit_transaction,
            position: intent.position,
            entry_id: boxed.0,
            boxed: boxed.1,
            blob_ref: Some(boxed.2),
            received: context.now,
            expires: WallTime(context.now.0.saturating_add(context.ttl)),
        };
        intent.commit = Some((commit_transaction, entry));
        Ok(())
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

fn random_bytes<const N: usize>(entropy: &mut dyn Entropy) -> Result<[u8; N], AuthorError> {
    let mut bytes = [0; N];
    if entropy.fill(&mut bytes).is_err() {
        bytes.zeroize();
        return Err(AuthorError::Entropy);
    }
    Ok(bytes)
}

fn entries_piece(frag: FragHeader, encrypted: Vec<u8>, signature: [u8; 64]) -> Piece {
    Piece {
        frag,
        payload: encode_canonical(&Value::Array(vec![
            u(TYPE_ENTRIES),
            Value::Array(vec![b(&encrypted)]),
        ])),
        piece_sig: signature,
    }
}

/// Find the exact innermost padded length from actual codec widths. Dummy bytes
/// measure shape only; every production padding byte is filled by entropy.
fn inner_capacity(frag: FragHeader, wire_piece_bytes: usize) -> Result<usize, AuthorError> {
    let sealed_piece = wire_piece_bytes
        .checked_sub(NONCE_BYTES + AEAD_TAG_BYTES)
        .ok_or(AuthorError::Size)?;
    let mut inner = sealed_piece;
    loop {
        let encrypted = vec![0; inner + NONCE_BYTES + AEAD_TAG_BYTES];
        let length = encode_canonical(&entries_piece(frag, encrypted, [0; 64]).value()).len();
        if length == sealed_piece {
            return Ok(inner);
        }
        if length < sealed_piece {
            return Err(AuthorError::Size);
        }
        inner = inner
            .checked_sub(length - sealed_piece)
            .ok_or(AuthorError::Size)?;
    }
}

fn build_entry(
    identity: &WriterIdentity,
    knowledge: &Knowledge,
    tip: &Tip,
    intent: &Intent,
    parents: &[[u8; 32]],
    context: &CommitContext,
    entropy: &mut dyn Entropy,
) -> Result<([u8; 32], VerifiedBox, [u8; 32]), AuthorError> {
    let position = intent.position;
    let read_depth = context.read_depth;
    let geometry = airgraph_wire::schema::derive_box_geometry().map_err(|_| AuthorError::Size)?;
    let frag = FragHeader {
        blob_ref: random_bytes(entropy)?,
        index: 0,
        count: 1,
        kind: 0,
    };
    let mut inner = InnerEnvelope {
        conv_id: knowledge.conv_id,
        position,
        parents: parents.to_vec(),
        ts: context.timestamp,
        payload: intent.payload.to_vec(),
        k_attested: read_depth,
        sender_sig: [0; 64],
    };
    let preimage = encode_inner_secret(&inner, false).map_err(|_| AuthorError::Crypto)?;
    inner.sender_sig = sign(&identity.local.device_seed, &preimage);
    let mut plaintext = encode_inner_secret(&inner, true).map_err(|_| AuthorError::Crypto)?;
    inner.payload.zeroize();
    let capacity = inner_capacity(frag, geometry.wire_piece_bytes)?;
    if plaintext.len() > capacity {
        return Err(AuthorError::Size);
    }
    let used = plaintext.len();
    plaintext.resize(capacity, 0);
    if entropy.fill(&mut plaintext[used..]).is_err() {
        return Err(AuthorError::Entropy);
    }
    let encrypted = aead_seal(
        &tip.message_key(position.counter)?,
        &random_bytes(entropy)?,
        &[],
        &plaintext,
    )?;
    let entry_id = hash_raw(&encrypted);
    let mut piece = entries_piece(frag, encrypted, [0; 64]);
    piece.piece_sig = sign(
        &identity.local.device_seed,
        &piece.signed_preimage().map_err(|_| AuthorError::Crypto)?,
    );
    let seal = stream_seal(&knowledge.secret, &identity.stream_index, position.epoch)?;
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
        position.epoch,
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
    Ok((entry_id, boxed, frag.blob_ref))
}
