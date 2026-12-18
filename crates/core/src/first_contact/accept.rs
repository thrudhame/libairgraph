//! One-box acceptance build, sealing and authentication, with no node IO.

use super::{
    KnockKeys, KnockOffer, KnockThread, OpenedKnock, draw, draw_secret, pay_contact_box,
    reply_shelf,
};
use crate::contract::Entropy;
use crate::identity::WriterRow;
use crate::identity::{SelfIdentity, verify_device_cert};
use crate::stream::{Tip, derive_secret, erase_value};
use crate::tenant::VerifiedBox;
use airgraph_crypto::aead::{aead_open, aead_seal};
use airgraph_crypto::agreement::{EphemeralPublic, EphemeralSecret};
use airgraph_crypto::digest::{hash_canonical, mac, verify_mac};
use airgraph_crypto::kem::{CheckedEncapsulationKey, PqCompanion, decapsulate_authenticated_open};
use airgraph_crypto::persona::{PersonaPublic, agree_persona_ephemeral};
use airgraph_crypto::{CryptoError, Secret, SecretBytes};
use airgraph_wire::codec::{Value, WireError, decode_padded_one, decode_strict, encode_canonical};
use airgraph_wire::schema::{Card, DeviceCert, b, derive_box_geometry, tuple, u, validate_object};
use airgraph_wire::v0::{AEAD_TAG_BYTES, NONCE_BYTES, TYPE_ACCEPT_INNER, TYPE_ACCEPT_OUTER};
use zeroize::Zeroizing;

const SEAL_OVERHEAD: usize = NONCE_BYTES + AEAD_TAG_BYTES;

#[derive(Debug, PartialEq, Eq)]
pub enum AcceptError {
    TooLargeForOneBox,
    MultiBoxUnsupported,
    Crypto(CryptoError),
}

impl From<CryptoError> for AcceptError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<WireError> for AcceptError {
    fn from(_: WireError) -> Self {
        Self::Crypto(CryptoError::InvalidEncoding)
    }
}

pub struct AcceptBinding {
    pub reply_entropy: Secret<16>,
    pub ephemeral_public: [u8; 32],
}

pub struct AcceptKeys {
    pub master: Secret<32>,
    pub conv_secret: Secret<32>,
    pub root_a: Secret<32>,
    pub root_b: Secret<32>,
    pub mac: Secret<32>,
    pub inner: Secret<32>,
    pub conv_id: [u8; 32],
}

/// Unrecorded acceptance: write the recordable outputs and exact drop bytes
/// durably before calling [`Self::into_kept`]. Dropping an unrecorded build
/// discards it, including its zeroizing ephemeral secret.
///
/// ```compile_fail
/// use airgraph_core::first_contact::accept::BuiltAcceptance;
/// fn private_key(value: &BuiltAcceptance) {
///     let _ = &value.ephemeral;
/// }
/// ```
///
/// ```compile_fail
/// use airgraph_core::first_contact::accept::BuiltAcceptance;
/// fn debug(value: &BuiltAcceptance) {
///     let _ = format!("{value:?}");
/// }
/// ```
///
/// ```compile_fail
/// use airgraph_core::first_contact::accept::BuiltAcceptance;
/// fn serialize(value: &BuiltAcceptance) {
///     let _ = serde_json::to_vec(value);
/// }
/// ```
pub struct BuiltAcceptance {
    kept: KeptAcceptance,
    ephemeral: EphemeralSecret,
}

pub struct KeptAcceptance {
    pub binding: AcceptBinding,
    pub ct_2: [u8; 1088],
    pub keys: AcceptKeys,
    pub transcript_hash: [u8; 32],
    plaintext: SecretBytes,
}

pub struct OpenedAcceptance {
    pub binding: AcceptBinding,
    pub ct_2: [u8; 1088],
    pub transcript_hash: [u8; 32],
    pub keys: AcceptKeys,
    pub stream_index: [u8; 16],
    pub cert: DeviceCert,
    pub roster: Vec<WriterRow>,
}

impl BuiltAcceptance {
    pub fn recordable(&self) -> &KeptAcceptance {
        &self.kept
    }

    fn into_kept(self) -> KeptAcceptance {
        let Self { kept, ephemeral } = self;
        drop(ephemeral);
        kept
    }

    pub(crate) fn recorded(self, _receipt: crate::events::AcceptanceReceipt) -> KeptAcceptance {
        self.into_kept()
    }
}

impl KeptAcceptance {
    pub fn inner_plaintext(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    pub(super) fn from_record(
        record: &OpenedAcceptance,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            binding: AcceptBinding {
                reply_entropy: Secret::new(*record.binding.reply_entropy.as_bytes()),
                ephemeral_public: record.binding.ephemeral_public,
            },
            ct_2: record.ct_2,
            keys: keys_from_master(Secret::new(*record.keys.master.as_bytes()))?,
            transcript_hash: record.transcript_hash,
            plaintext: SecretBytes::new(plaintext.to_vec()),
        })
    }

    pub(super) fn open_record(&self, card: &Card) -> Result<OpenedAcceptance, AcceptError> {
        let keys = keys_from_master(Secret::new(*self.keys.master.as_bytes()))?;
        let mut value = decode_strict(self.inner_plaintext())?;
        let opened = authenticate_inner(
            &value,
            card,
            AcceptBinding {
                reply_entropy: Secret::new(*self.binding.reply_entropy.as_bytes()),
                ephemeral_public: self.binding.ephemeral_public,
            },
            self.ct_2,
            self.transcript_hash,
            keys,
        );
        erase_value(&mut value);
        opened
    }

    pub fn seal_drop(
        &self,
        knock: &KnockKeys,
        epoch: u64,
        depth: u16,
        entropy: &mut dyn Entropy,
    ) -> Result<VerifiedBox, AcceptError> {
        let placement = reply_shelf(self.binding.reply_entropy.as_bytes(), epoch, depth)?;
        let capacity = one_box_inner_capacity()?;
        let mut padded = Zeroizing::new(Vec::with_capacity(capacity));
        padded.extend_from_slice(self.inner_plaintext());
        let used = padded.len();
        padded.resize(capacity, 0);
        entropy
            .fill(&mut padded[used..])
            .map_err(|_| CryptoError::Entropy)?;
        let inner_ct = aead_seal(&self.keys.inner, &draw(entropy)?, &[], &padded)?;
        let outer = accept_outer(
            &draw(entropy)?,
            &self.binding.ephemeral_public,
            &self.ct_2,
            inner_ct,
        );
        let key = outer_seal_key(knock)?;
        let wire_piece = aead_seal(&key, &draw(entropy)?, &[], &encode_canonical(&outer))?;
        Ok(pay_contact_box(wire_piece, placement, entropy)?)
    }
}

/// The caller supplies the estate's rows using the newly chosen stream index.
/// This layer authenticates the roster and leaves the accepting row untipped.
pub fn build_acceptance(
    recipient: &SelfIdentity,
    knock: &OpenedKnock,
    roster: impl FnOnce([u8; 16]) -> Vec<WriterRow>,
    entropy: &mut dyn Entropy,
) -> Result<BuiltAcceptance, AcceptError> {
    let card = recipient.card();
    let cert = recipient.local().cert;
    let ephemeral = EphemeralSecret::from_bytes(draw_secret(entropy)?);
    let ephemeral_public = *ephemeral.public_key().as_bytes();
    let stream_index = draw(entropy)?;
    let mut rows = roster(stream_index);
    validate_roster(&mut rows, &card, &cert, &stream_index)?;

    let e_a = EphemeralPublic::from_bytes(knock.offer.ephemeral_public);
    let s_a = PersonaPublic::from_ed25519(&knock.offer.sender.persona_pub)?;
    let es = agree_persona_ephemeral(&recipient.local().persona_seed, &e_a)?;
    let se = ephemeral.agree_persona(&s_a)?;
    let ee = ephemeral.agree_ephemeral(&e_a)?;
    let pq_key = CheckedEncapsulationKey::parse(&knock.offer.pq_public)?;
    let kem = pq_key.encapsulate_with_entropy(&draw_secret(entropy)?);
    let transcript = checked_transcript_1(&knock.offer, &card, &knock.ct_1, &knock.keys)?;
    let transcript_2 = transcript_2(transcript, &ephemeral_public, &kem.ciphertext);
    let transcript_hash = hash_canonical(&transcript_2)?;
    let keys = derive_keys(&es, &se, &ee, transcript_2, &knock.pq_1, &kem.shared_secret)?;
    let plaintext = encode_inner(&stream_index, &card, &cert, &rows, &keys.mac)?;
    let binding = AcceptBinding {
        reply_entropy: Secret::new(*knock.offer.reply_entropy.as_bytes()),
        ephemeral_public,
    };
    Ok(BuiltAcceptance {
        kept: KeptAcceptance {
            binding,
            ct_2: kem.ciphertext,
            keys,
            transcript_hash,
            plaintext,
        },
        ephemeral,
    })
}

pub fn open_acceptance(
    sender: &SelfIdentity,
    thread: &KnockThread,
    epoch: u64,
    boxed: &VerifiedBox,
) -> Result<OpenedAcceptance, AcceptError> {
    let auth = CryptoError::Authentication;
    let placement = reply_shelf(
        thread.offer.reply_entropy.as_bytes(),
        epoch,
        boxed.placement().depth(),
    )?;
    if boxed.placement() != placement || sender.card() != thread.offer.sender {
        return Err(auth.into());
    }
    let frame = boxed.checked_frame().map_err(|_| auth)?;
    let outer = open_outer(&thread.keys, frame.wire_piece()).map_err(|_| auth)?;
    let fields = outer.array().map_err(|_| auth)?;
    let frag = fields[1].array().map_err(|_| auth)?;
    if frag[2].uint().map_err(|_| auth)? > 1 {
        return Err(AcceptError::MultiBoxUnsupported);
    }
    let head = fields[2].array().map_err(|_| auth)?;
    let ephemeral_public = head[0].fixed().map_err(|_| auth)?;
    let ct_2 = head[1].fixed().map_err(|_| auth)?;
    let inner_ct = fields[3].bytes().map_err(|_| auth)?;
    if inner_ct.len() != one_box_inner_capacity()? + SEAL_OVERHEAD {
        return Err(auth.into());
    }

    derive_at_a(
        sender,
        thread,
        &ephemeral_public,
        &ct_2,
        |keys, transcript_hash| {
            let plaintext = aead_open(&keys.inner, &[], inner_ct)?;
            let (mut value, _) = decode_padded_one(plaintext.as_slice()).map_err(|_| auth)?;
            let binding = AcceptBinding {
                reply_entropy: Secret::new(*thread.offer.reply_entropy.as_bytes()),
                ephemeral_public,
            };
            let opened = authenticate_inner(
                &value,
                &thread.recipient,
                binding,
                ct_2,
                transcript_hash,
                keys,
            );
            erase_value(&mut value);
            opened.map_err(|_| auth)
        },
    )
    .map_err(Into::into)
}

pub(super) fn derive_at_a<T>(
    sender: &SelfIdentity,
    thread: &KnockThread,
    ephemeral_public: &[u8; 32],
    ct_2: &[u8; 1088],
    authenticated: impl FnOnce(AcceptKeys, [u8; 32]) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    let pq = PqCompanion::from_seed(Secret::new(*thread.pq_seed.as_bytes()));
    let mut verified = None;
    decapsulate_authenticated_open(&pq, ct_2, |pq_2| {
        let e_b = EphemeralPublic::from_bytes(*ephemeral_public);
        let s_b = PersonaPublic::from_ed25519(&thread.recipient.persona_pub)?;
        let es = thread.ephemeral.agree_persona(&s_b)?;
        let se = agree_persona_ephemeral(&sender.local().persona_seed, &e_b)?;
        let ee = thread.ephemeral.agree_ephemeral(&e_b)?;
        let transcript =
            checked_transcript_1(&thread.offer, &thread.recipient, &thread.ct_1, &thread.keys)?;
        let transcript_2 = transcript_2(transcript, ephemeral_public, ct_2);
        let transcript_hash = hash_canonical(&transcript_2)?;
        let keys = derive_keys(&es, &se, &ee, transcript_2, &thread.pq_1, pq_2)?;
        verified = Some(authenticated(keys, transcript_hash)?);
        Ok(SecretBytes::new(Vec::new()))
    })?;
    verified.ok_or(CryptoError::Authentication)
}

pub(super) fn acceptance_transcript_hash(
    knock: &OpenedKnock,
    card: &Card,
    e_b: &[u8; 32],
    ct_2: &[u8; 1088],
) -> Result<[u8; 32], CryptoError> {
    let t1 = checked_transcript_1(&knock.offer, card, &knock.ct_1, &knock.keys)?;
    let mut t2 = transcript_2(t1, e_b, ct_2);
    let result = hash_canonical(&t2);
    erase_value(&mut t2);
    result
}

fn checked_transcript_1(
    offer: &KnockOffer,
    card: &Card,
    ct_1: &[u8; 1088],
    keys: &KnockKeys,
) -> Result<Value, CryptoError> {
    let mut transcript = offer.transcript_1(hash_canonical(&card.value())?, ct_1);
    if hash_canonical(&transcript) == Ok(keys.transcript_hash) {
        return Ok(transcript);
    }
    erase_value(&mut transcript);
    Err(CryptoError::Authentication)
}

fn transcript_2(transcript_1: Value, e_b: &[u8; 32], ct_2: &[u8; 1088]) -> Value {
    Value::Array(vec![transcript_1, b(e_b), b(ct_2)])
}

fn derive_keys(
    es: &Secret<32>,
    se: &Secret<32>,
    ee: &Secret<32>,
    transcript_2: Value,
    pq_1: &Secret<32>,
    pq_2: &Secret<32>,
) -> Result<AcceptKeys, CryptoError> {
    let master = derive_secret(
        "airgraph:root:v0",
        vec![
            b(es.as_bytes()),
            b(se.as_bytes()),
            b(ee.as_bytes()),
            transcript_2,
            b(pq_1.as_bytes()),
            b(pq_2.as_bytes()),
        ],
    )?;
    keys_from_master(master)
}

pub(super) fn keys_from_master(master: Secret<32>) -> Result<AcceptKeys, CryptoError> {
    let mut id_input = Value::Array(vec![
        Value::Text("airgraph:conv-id:v0".into()),
        b(master.as_bytes()),
    ]);
    let conv_id = hash_canonical(&id_input);
    erase_value(&mut id_input);
    Ok(AcceptKeys {
        conv_secret: derive_secret("airgraph:conv-secret:v0", vec![b(master.as_bytes())])?,
        root_a: derive_secret("airgraph:chain-root:v0", vec![b(master.as_bytes()), u(0)])?,
        root_b: derive_secret("airgraph:chain-root:v0", vec![b(master.as_bytes()), u(1)])?,
        mac: derive_secret("airgraph:accept-mac:v0", vec![b(master.as_bytes())])?,
        inner: derive_secret("airgraph:accept-inner:v0", vec![b(master.as_bytes())])?,
        conv_id: conv_id?,
        master,
    })
}

fn outer_seal_key(knock: &KnockKeys) -> Result<Secret<32>, CryptoError> {
    derive_secret("airgraph:accept-seal:v0", vec![b(knock.knock.as_bytes())])
}

fn accept_outer(
    blob_ref: &[u8; 32],
    e_b: &[u8; 32],
    ct_2: &[u8; 1088],
    inner_ct: Vec<u8>,
) -> Value {
    Value::Array(vec![
        u(TYPE_ACCEPT_OUTER),
        Value::Array(vec![b(blob_ref), u(0), u(1)]),
        Value::Array(vec![b(e_b), b(ct_2)]),
        Value::Bytes(inner_ct),
    ])
}

/// Maximum canonical AcceptInner bytes before its sole padding step.
pub fn one_box_inner_capacity() -> Result<usize, AcceptError> {
    let target = derive_box_geometry()?.wire_piece_bytes;
    let empty = encode_canonical(&accept_outer(&[0; 32], &[0; 32], &[0; 1088], Vec::new()));
    // A full inner ciphertext uses a three-byte bstr head instead of the
    // empty bstr's one byte. Check that the resulting width still agrees.
    let inner_ct = target
        .checked_sub(SEAL_OVERHEAD + empty.len() + 2)
        .filter(|size| (256..=u16::MAX as usize).contains(size))
        .ok_or(CryptoError::InvalidEncoding)?;
    Ok(inner_ct - SEAL_OVERHEAD)
}

fn open_outer(knock: &KnockKeys, wire_piece: &[u8]) -> Result<Value, AcceptError> {
    let key = outer_seal_key(knock)?;
    let plaintext = aead_open(&key, &[], wire_piece)?;
    let outer = decode_strict(plaintext.as_slice())?;
    if validate_object(&outer)? != TYPE_ACCEPT_OUTER {
        return Err(CryptoError::Authentication.into());
    }
    Ok(outer)
}

fn encode_inner(
    stream_index: &[u8; 16],
    card: &Card,
    cert: &DeviceCert,
    roster: &[WriterRow],
    mac_key: &Secret<32>,
) -> Result<SecretBytes, AcceptError> {
    let mut prefix = Value::Array(vec![
        u(TYPE_ACCEPT_INNER),
        b(stream_index),
        b(&card.h_next),
        cert.value(),
        Value::Array(roster.iter().map(WriterRow::value).collect()),
    ]);
    let tag = mac(mac_key.as_bytes(), &prefix);
    let result = tag.map(|tag| {
        let Value::Array(fields) = &mut prefix else {
            unreachable!("acceptance prefix is an array");
        };
        fields.push(b(&tag));
        SecretBytes::new(encode_canonical(&prefix))
    });
    erase_value(&mut prefix);
    let plaintext = result?;
    if plaintext.as_slice().len() > one_box_inner_capacity()? {
        return Err(AcceptError::TooLargeForOneBox);
    }
    Ok(plaintext)
}

fn authenticate_inner(
    value: &Value,
    card: &Card,
    binding: AcceptBinding,
    ct_2: [u8; 1088],
    transcript_hash: [u8; 32],
    keys: AcceptKeys,
) -> Result<OpenedAcceptance, AcceptError> {
    let auth = CryptoError::Authentication;
    if validate_object(value)? != TYPE_ACCEPT_INNER {
        return Err(auth.into());
    }
    let fields = value.array()?;
    let tag = fields[5].fixed()?;
    let mut prefix = Value::Array(fields[..5].to_vec());
    let mac_ok = verify_mac(keys.mac.as_bytes(), &prefix, &tag);
    erase_value(&mut prefix);
    mac_ok?;
    let stream_index = fields[1].fixed()?;
    let cert = DeviceCert::from_value(&fields[3])?;
    if fields[2].fixed::<32>()? != card.h_next || cert.persona_pub != card.persona_pub {
        return Err(auth.into());
    }
    let mut roster = fields[4]
        .array()?
        .iter()
        .map(parse_row)
        .collect::<Result<Vec<_>, _>>()?;
    validate_roster(&mut roster, card, &cert, &stream_index)?;
    Ok(OpenedAcceptance {
        binding,
        ct_2,
        transcript_hash,
        keys,
        stream_index,
        cert,
        roster,
    })
}

pub(super) fn parse_row(value: &Value) -> Result<WriterRow, WireError> {
    let fields = tuple(value, 8)?;
    Ok(WriterRow {
        card: Card {
            persona_pub: fields[0].fixed()?,
            h_next: fields[1].fixed()?,
            pq_fp: fields[2].fixed()?,
        },
        generation: fields[3].uint()?,
        cert: DeviceCert::from_value(&fields[4])?,
        stream_index: fields[5].fixed()?,
        status: u8::try_from(fields[6].uint()?).map_err(|_| WireError::Schema("status"))?,
        tip: match &fields[7] {
            Value::Null => None,
            tip => Some(Tip::from_value(tip)?),
        },
    })
}

pub(super) fn validate_roster(
    roster: &mut [WriterRow],
    own_card: &Card,
    own_cert: &DeviceCert,
    own_index: &[u8; 16],
) -> Result<(), CryptoError> {
    let auth = CryptoError::Authentication;
    let mut found_own_row = false;
    for row in roster {
        if row.generation == 0
            || row.status > 5
            || (row.status != 0 && row.tip.is_none())
            || row.cert.persona_pub != row.card.persona_pub
        {
            return Err(auth);
        }
        verify_device_cert(&row.cert).map_err(|_| auth)?;
        if row.cert == *own_cert && row.stream_index == *own_index {
            // All fields of a Card are fixed bstrs in a canonical array;
            // field equality is exactly canonical prefix byte equality.
            if row.status != 0 || row.card != *own_card {
                return Err(auth);
            }
            found_own_row = true;
            // The receiving side must not derive a start from this tip.
            row.tip = None;
        }
    }
    if !found_own_row {
        return Err(auth);
    }
    Ok(())
}

pub(super) fn validate_record_box(
    boxed: &VerifiedBox,
    accepted: &OpenedAcceptance,
    knock: &KnockKeys,
    canonical_inner: &[u8],
) -> Result<(), AcceptError> {
    let auth = CryptoError::Authentication;
    let frame = boxed.checked_frame().map_err(|_| auth)?;
    let outer = open_outer(knock, frame.wire_piece())?;
    let fields = tuple(&outer, 4)?;
    let frag = tuple(&fields[1], 3)?;
    let head = tuple(&fields[2], 2)?;
    if frag[1].uint()? != 0
        || frag[2].uint()? != 1
        || head[0].fixed::<32>()? != accepted.binding.ephemeral_public
        || head[1].fixed::<1088>()? != accepted.ct_2
        || fields[3].bytes()?.len() != one_box_inner_capacity()? + SEAL_OVERHEAD
    {
        return Err(auth.into());
    }
    let plaintext = aead_open(&accepted.keys.inner, &[], fields[3].bytes()?)?;
    if !plaintext.as_slice().starts_with(canonical_inner) {
        return Err(auth.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
