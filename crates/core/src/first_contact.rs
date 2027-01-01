//! Current-edition card mailbox and anonymous first contact.

use crate::clock::FamilyClock;
use crate::contract::Entropy;
use crate::identity::{SelfIdentity, verify_device_cert};
use crate::stream::{derive_secret, erase_value};
use crate::tenant::{Shelf, VerifiedBox};
use airgraph_crypto::aead::{aead_open, aead_seal, hpke_base_open, hpke_base_seal_with_entropy};
use airgraph_crypto::agreement::{EphemeralPublic, EphemeralSecret};
use airgraph_crypto::digest::{hash_canonical, mac, mine_outer_postage, verify_mac};
use airgraph_crypto::kem::{
    CheckedEncapsulationKey, PqCompanion, decapsulate_authenticated_open, pq_fingerprint,
};
use airgraph_crypto::persona::{PersonaPublic, agree_persona_ephemeral, persona_private_x25519};
use airgraph_crypto::pow_inner::{solve_pow_inner, verify_pow_inner};
use airgraph_crypto::sign::{public_key, sign};
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::{Value, WireError, decode_padded_one, decode_strict, encode_canonical};
use airgraph_wire::schema::{BoxFrame, Card, DeviceCert, b, derive_box_geometry, tuple, u};
use airgraph_wire::v0::{
    AEAD_TAG_BYTES, MAX_EPOCH_HOURS, MIN_EPOCH_HOURS, NONCE_BYTES, POW_INNER_WIDTH, PROOF_BYTES,
    TYPE_KNOCK,
};
use zeroize::{Zeroize, Zeroizing};

mod wal;
pub(crate) use wal::wall_epoch;
pub use wal::{
    AcceptanceCandidate, AcceptedKnock, CandidateRoot, ContactStatus, InboundKnock, OutboundKnock,
    PendingContact, ReplyDrop, TerminalKnock, TerminalReason,
};

pub mod accept;
pub mod card_mailbox;

/// Fixed contact-card profile rung; independent of conversation k-control.
pub(crate) const M1_CARD_DEPTH: u16 = 12;

pub fn card_shelf(card: &Card, epoch: u64, depth: u16) -> Result<Shelf, CryptoError> {
    contact_shelf("airgraph:card:v0", &card.encode(), epoch, depth)
}

pub fn reply_shelf(reply: &[u8; 16], epoch: u64, depth: u16) -> Result<Shelf, CryptoError> {
    contact_shelf("airgraph:reply:v0", reply, epoch, depth)
}

fn contact_shelf(
    label: &str,
    subject: &[u8],
    epoch: u64,
    depth: u16,
) -> Result<Shelf, CryptoError> {
    let mut value = Value::Array(vec![
        Value::Text(label.into()),
        b(subject),
        Value::Uint(epoch),
    ]);
    let digest = hash_canonical(&value);
    erase_value(&mut value);
    Shelf::cut(depth, digest?).ok_or(CryptoError::InvalidEncoding)
}

#[derive(Clone, PartialEq, Eq)]
pub struct KnockTerms {
    pub epoch_hours: u64,
    pub window_hours: u64,
    pub intro: Option<Vec<u8>>,
}

impl std::fmt::Debug for KnockTerms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnockTerms")
            .field("epoch_hours", &self.epoch_hours)
            .field("window_hours", &self.window_hours)
            .finish_non_exhaustive()
    }
}

impl KnockTerms {
    fn fields(&self) -> [Value; 3] {
        [
            Value::Uint(self.epoch_hours),
            Value::Uint(self.window_hours),
            self.intro.as_deref().map_or(Value::Null, b),
        ]
    }

    fn from_fields(fields: &[Value]) -> Result<Self, WireError> {
        Ok(Self {
            epoch_hours: fields[0].uint()?,
            window_hours: fields[1].uint()?,
            intro: match &fields[2] {
                Value::Null => None,
                intro => Some(intro.bytes()?.to_vec()),
            },
        })
    }
}

#[derive(Debug)]
pub struct KnockOffer {
    pub sender: Card,
    pub generation: u64,
    pub cert: DeviceCert,
    pub ephemeral_public: [u8; 32],
    pub pq_public: [u8; 1184],
    pub stream_index: [u8; 16],
    pub reply_entropy: Secret<16>,
    pub terms: KnockTerms,
}

impl KnockOffer {
    fn thread_id(&self) -> Result<[u8; 32], CryptoError> {
        let mut thread = Value::Array(vec![
            b(self.reply_entropy.as_bytes()),
            b(&self.ephemeral_public),
        ]);
        let id = hash_canonical(&thread);
        erase_value(&mut thread);
        id
    }

    fn transcript_1(&self, card_hash: [u8; 32], ct_1: &[u8; 1088]) -> Value {
        let mut transcript = vec![b(&card_hash), b(ct_1)];
        transcript.extend(self.fields());
        Value::Array(transcript)
    }

    fn fields(&self) -> Vec<Value> {
        let mut fields = vec![
            self.sender.value(),
            Value::Uint(self.generation),
            self.cert.value(),
            b(&self.ephemeral_public),
            b(&self.pq_public),
            b(&self.stream_index),
            b(self.reply_entropy.as_bytes()),
        ];
        fields.extend(self.terms.fields());
        fields
    }

    fn from_fields(fields: &[Value]) -> Result<Self, WireError> {
        Ok(Self {
            sender: Card::from_value(&fields[0])?,
            generation: fields[1].uint()?,
            cert: DeviceCert::from_value(&fields[2])?,
            ephemeral_public: fields[3].fixed()?,
            pq_public: fields[4].fixed()?,
            stream_index: fields[5].fixed()?,
            reply_entropy: Secret::new(fields[6].fixed()?),
            terms: KnockTerms::from_fields(&fields[7..])?,
        })
    }

    fn mac_fields(&self, epoch: u64, proof: &[u8; POW_INNER_WIDTH]) -> Vec<Value> {
        let mut fields = vec![u(TYPE_KNOCK)];
        fields.extend(self.fields());
        fields.extend([Value::Uint(epoch), b(proof)]);
        fields
    }
}

#[derive(Debug)]
pub struct KnockThread {
    pub recipient: Card,
    pub offer: KnockOffer,
    pub ephemeral: EphemeralSecret,
    pub pq_seed: Secret<64>,
    pub ct_1: [u8; 1088],
    pub pq_1: Secret<32>,
    pub keys: KnockKeys,
}

impl Drop for KnockThread {
    fn drop(&mut self) {
        // The private key fields zeroize themselves; ct_1 is a plain array.
        self.ct_1.zeroize();
    }
}

#[derive(Debug)]
pub struct KnockKeys {
    pub thread_id: [u8; 32],
    pub transcript_hash: [u8; 32],
    pub knock: Secret<32>,
}

impl KnockKeys {
    fn derive(
        card_hash: [u8; 32],
        ct_1: &[u8; 1088],
        offer: &KnockOffer,
        es: &Secret<32>,
        pq_1: &Secret<32>,
    ) -> Result<Self, CryptoError> {
        let transcript = offer.transcript_1(card_hash, ct_1);
        let transcript_hash = hash_canonical(&transcript);
        let knock = derive_secret(
            "airgraph:knock:v0",
            vec![b(es.as_bytes()), transcript, b(pq_1.as_bytes())],
        )?;
        Ok(Self {
            thread_id: offer.thread_id()?,
            transcript_hash: transcript_hash?,
            knock,
        })
    }

    fn pow_binding(&self, card_hash: [u8; 32], epoch: u64) -> Vec<u8> {
        encode_canonical(&Value::Array(vec![
            Value::Text("airgraph:pow-inner:v0".into()),
            b(&card_hash),
            b(&self.thread_id),
            b(&self.transcript_hash),
            Value::Uint(epoch),
        ]))
    }

    fn mac_key(&self) -> Result<Secret<32>, CryptoError> {
        derive_secret("airgraph:knock-mac:v0", vec![b(self.knock.as_bytes())])
    }
}

#[derive(Debug)]
pub struct OpenedKnock {
    pub offer: KnockOffer,
    pub posted_epoch: u64,
    pub ct_1: [u8; 1088],
    pub pq_1: Secret<32>,
    pub keys: KnockKeys,
}

// Only fixed-width byte strings are unknown at admission. Measure the real
// sender, certificate and terms with the same encoder used on every drop.
fn check_intent(
    sender: &SelfIdentity,
    recipient: Card,
    terms: &KnockTerms,
) -> Result<(), CryptoError> {
    if sender.card().persona_pub == recipient.persona_pub {
        return Err(CryptoError::InvalidKey);
    }
    check_authored_knock_terms(terms)?;
    check_offer_size(&KnockOffer {
        sender: sender.card(),
        generation: 1,
        cert: sender.local().cert,
        ephemeral_public: [0; 32],
        pq_public: [0; 1184],
        stream_index: [0; 16],
        reply_entropy: Secret::new([0; 16]),
        terms: terms.clone(),
    })
}

fn check_offer_size(offer: &KnockOffer) -> Result<(), CryptoError> {
    // Reserve the widest posted_epoch so a later re-drop still fits.
    let (capacity, _) = knock_capacity()?;
    if payload_bytes(offer, u64::MAX, &[0; POW_INNER_WIDTH], [0; 32]).len() > capacity {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(())
}

pub fn build_knock_thread(
    sender: &SelfIdentity,
    recipient: Card,
    recipient_key: &[u8; 1184],
    terms: KnockTerms,
    entropy: &mut dyn Entropy,
) -> Result<KnockThread, CryptoError> {
    check_intent(sender, recipient, &terms)?;
    let recipient_public = PersonaPublic::from_ed25519(&recipient.persona_pub)?;
    let key = CheckedEncapsulationKey::parse(recipient_key)?;
    if pq_fingerprint(recipient_key)? != recipient.pq_fp {
        return Err(CryptoError::InvalidKey);
    }
    let ephemeral = EphemeralSecret::from_bytes(draw_secret(entropy)?);
    let pq_seed = draw_secret(entropy)?;
    let pq = PqCompanion::from_seed(Secret::new(*pq_seed.as_bytes()));
    let offer = KnockOffer {
        sender: sender.card(),
        generation: 1,
        cert: sender.local().cert,
        ephemeral_public: *ephemeral.public_key().as_bytes(),
        pq_public: *pq.public_key(),
        stream_index: draw(entropy)?,
        reply_entropy: draw_secret(entropy)?,
        terms,
    };
    let encapsulation = key.encapsulate_with_entropy(&draw_secret(entropy)?);
    let es = ephemeral.agree_persona(&recipient_public)?;
    let keys = KnockKeys::derive(
        hash_canonical(&recipient.value())?,
        &encapsulation.ciphertext,
        &offer,
        &es,
        &encapsulation.shared_secret,
    )?;
    Ok(KnockThread {
        recipient,
        offer,
        ephemeral,
        pq_seed,
        ct_1: encapsulation.ciphertext,
        pq_1: encapsulation.shared_secret,
        keys,
    })
}

pub fn seal_knock_drop(
    thread: &KnockThread,
    epoch: u64,
    depth: u16,
    entropy: &mut dyn Entropy,
) -> Result<VerifiedBox, CryptoError> {
    let card_hash = hash_canonical(&thread.recipient.value())?;
    let proof = solve_pow_inner(
        &thread.keys.pow_binding(card_hash, epoch),
        u64::from_be_bytes(draw(entropy)?),
    )?;
    let tag = knock_mac(&thread.keys, &thread.offer, epoch, &proof)?;
    let plaintext = payload_bytes(&thread.offer, epoch, &proof, tag);
    seal_payload(thread, epoch, depth, plaintext, entropy)
}

pub fn open_knock_drop(
    recipient: &SelfIdentity,
    epoch: u64,
    depth: u16,
    boxed: &VerifiedBox,
) -> Result<OpenedKnock, CryptoError> {
    let card = recipient.card();
    let shelf = card_shelf(&card, epoch, depth)?;
    if boxed.placement() != shelf {
        return Err(CryptoError::Authentication);
    }
    let card_hash = hash_canonical(&card.value())?;
    let frame = boxed
        .checked_frame()
        .map_err(|_| CryptoError::Authentication)?;
    let seed = &recipient.local().persona_seed;
    let container = open_container(seed, card_hash, epoch, frame.wire_piece())?;
    let fields = tuple(&container, 3).map_err(invalid_wire)?;
    let fragment = tuple(&fields[0], 3).map_err(invalid_wire)?;
    fragment[0].fixed::<32>().map_err(invalid_wire)?;
    if fragment[1].uint().map_err(invalid_wire)? != 0
        || fragment[2].uint().map_err(invalid_wire)? != 1
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let ct_1 = fields[1].fixed().map_err(invalid_wire)?;
    let payload = fields[2].bytes().map_err(invalid_wire)?;
    let (capacity, _) = knock_capacity()?;
    if payload.len() != capacity + NONCE_BYTES + AEAD_TAG_BYTES {
        return Err(CryptoError::InvalidEncoding);
    }
    let mut pq_1 = None;
    let plaintext = decapsulate_authenticated_open(recipient.pq_companion(), &ct_1, |shared| {
        let (key, aad) = payload_context(shared, card_hash, epoch, &ct_1)?;
        let plaintext = aead_open(&key, &aad, payload)?;
        pq_1 = Some(Secret::new(*shared.as_bytes()));
        Ok(plaintext)
    })?;
    let pq_1 = pq_1.ok_or(CryptoError::Authentication)?;
    let (mut value, _) = decode_padded_one(plaintext.as_slice()).map_err(invalid_wire)?;
    let opened = authenticate_payload(&value, card, card_hash, epoch, seed, ct_1, pq_1);
    erase_value(&mut value);
    opened
}

fn invalid_wire(_: WireError) -> CryptoError {
    CryptoError::InvalidEncoding
}

fn draw<const N: usize>(entropy: &mut dyn Entropy) -> Result<[u8; N], CryptoError> {
    let mut bytes = [0; N];
    if entropy.fill(&mut bytes).is_err() {
        bytes.zeroize();
        return Err(CryptoError::Entropy);
    }
    Ok(bytes)
}

fn draw_secret<const N: usize>(entropy: &mut dyn Entropy) -> Result<Secret<N>, CryptoError> {
    let mut bytes = Zeroizing::new([0; N]);
    entropy
        .fill(bytes.as_mut())
        .map_err(|_| CryptoError::Entropy)?;
    Ok(Secret::new(*bytes))
}

fn check_terms(terms: &KnockTerms) -> Result<(), CryptoError> {
    if FamilyClock::new(terms.epoch_hours, MIN_EPOCH_HOURS, MAX_EPOCH_HOURS).is_none()
        || terms.window_hours == 0
    {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(())
}

fn check_authored_knock_terms(terms: &KnockTerms) -> Result<(), CryptoError> {
    check_terms(terms)?;
    if terms.epoch_hours > airgraph_wire::v0::NETWORK_EPOCH_HOURS {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(())
}

fn knock_mac(
    keys: &KnockKeys,
    offer: &KnockOffer,
    epoch: u64,
    proof: &[u8; POW_INNER_WIDTH],
) -> Result<[u8; 32], CryptoError> {
    let key = keys.mac_key()?;
    let mut value = Value::Array(offer.mac_fields(epoch, proof));
    let tag = mac(key.as_bytes(), &value);
    erase_value(&mut value);
    tag
}

fn payload_bytes(
    offer: &KnockOffer,
    epoch: u64,
    proof: &[u8; POW_INNER_WIDTH],
    tag: [u8; 32],
) -> Zeroizing<Vec<u8>> {
    let mut fields = offer.mac_fields(epoch, proof);
    fields.push(b(&tag));
    let mut value = Value::Array(fields);
    let bytes = Zeroizing::new(encode_canonical(&value));
    erase_value(&mut value);
    bytes
}

fn payload_context(
    pq_1: &Secret<32>,
    card_hash: [u8; 32],
    epoch: u64,
    ct_1: &[u8; 1088],
) -> Result<(Secret<32>, Vec<u8>), CryptoError> {
    let fields = [b(&card_hash), Value::Uint(epoch), b(ct_1)];
    let aad = encode_canonical(&Value::Array(fields.to_vec()));
    let mut inputs = vec![b(pq_1.as_bytes())];
    inputs.extend(fields);
    let key = derive_secret("airgraph:knock-pq-seal:v0", inputs)?;
    Ok((key, aad))
}

fn request_info(card_hash: [u8; 32], epoch: u64) -> Vec<u8> {
    encode_canonical(&Value::Array(vec![
        Value::Text("airgraph:request:v0".into()),
        b(&card_hash),
        Value::Uint(epoch),
    ]))
}

fn drop_container(reference: [u8; 32], ct_1: &[u8; 1088], payload: Vec<u8>) -> Value {
    Value::Array(vec![
        Value::Array(vec![b(&reference), Value::Uint(0), Value::Uint(1)]),
        b(ct_1),
        Value::Bytes(payload),
    ])
}

fn knock_capacity() -> Result<(usize, usize), CryptoError> {
    let target = derive_box_geometry()
        .map_err(invalid_wire)?
        .wire_piece_bytes;
    let fixed = 32 + AEAD_TAG_BYTES;
    // The measured container starts with a zero-length bstr (one byte).
    // Under M1 geometry the actual ciphertext needs a three-byte bstr head.
    let empty = encode_canonical(&drop_container([0; 32], &[0; 1088], Vec::new())).len();
    let sealed = target
        .checked_sub(fixed + empty + 2)
        .filter(|sealed| (256..=u16::MAX as usize).contains(sealed))
        .ok_or(CryptoError::InvalidEncoding)?;
    let padded = sealed
        .checked_sub(NONCE_BYTES + AEAD_TAG_BYTES)
        .ok_or(CryptoError::InvalidEncoding)?;
    Ok((padded, target))
}

fn seal_payload(
    thread: &KnockThread,
    epoch: u64,
    depth: u16,
    mut plaintext: Zeroizing<Vec<u8>>,
    entropy: &mut dyn Entropy,
) -> Result<VerifiedBox, CryptoError> {
    let (capacity, target) = knock_capacity()?;
    let used = plaintext.len();
    if used > capacity {
        return Err(CryptoError::InvalidEncoding);
    }
    plaintext.resize(capacity, 0);
    entropy
        .fill(&mut plaintext[used..])
        .map_err(|_| CryptoError::Entropy)?;
    let card_hash = hash_canonical(&thread.recipient.value())?;
    let (key, aad) = payload_context(&thread.pq_1, card_hash, epoch, &thread.ct_1)?;
    let sealed = aead_seal(&key, &draw(entropy)?, &aad, &plaintext)?;
    let container = drop_container(draw(entropy)?, &thread.ct_1, sealed);
    let placement = card_shelf(&thread.recipient, epoch, depth)?;
    wrap_container(
        &thread.recipient,
        card_hash,
        epoch,
        placement,
        target,
        &container,
        entropy,
    )
}

fn wrap_container(
    card: &Card,
    card_hash: [u8; 32],
    epoch: u64,
    placement: Shelf,
    target: usize,
    container: &Value,
    entropy: &mut dyn Entropy,
) -> Result<VerifiedBox, CryptoError> {
    let public = PersonaPublic::from_ed25519(&card.persona_pub)?;
    let (enc, ciphertext) = hpke_base_seal_with_entropy(
        public.x25519_bytes(),
        &request_info(card_hash, epoch),
        &[],
        &encode_canonical(container),
        &draw_secret(entropy)?,
    )?;
    let mut wire_piece = Vec::with_capacity(target);
    wire_piece.extend(enc);
    wire_piece.extend(ciphertext);
    pay_contact_box(wire_piece, placement, entropy)
}

fn pay_contact_box(
    wire_piece: Vec<u8>,
    placement: Shelf,
    entropy: &mut dyn Entropy,
) -> Result<VerifiedBox, CryptoError> {
    let seed = draw_secret(entropy)?;
    let mut frame = BoxFrame {
        outer_key: public_key(&seed),
        outer_sig: sign(&seed, &wire_piece),
        placement: placement.placement(),
        proof: [0; PROOF_BYTES],
        wire_piece,
    };
    frame.proof = mine_outer_postage(&frame)?;
    VerifiedBox::verify(frame.encode(), placement)
}

fn open_container(
    persona: &Secret<32>,
    card_hash: [u8; 32],
    epoch: u64,
    wire_piece: &[u8],
) -> Result<Value, CryptoError> {
    let (enc, ciphertext) = wire_piece
        .split_first_chunk()
        .ok_or(CryptoError::Authentication)?;
    let plaintext = hpke_base_open(
        &persona_private_x25519(persona),
        enc,
        &request_info(card_hash, epoch),
        &[],
        ciphertext,
    )?;
    decode_strict(plaintext.as_slice()).map_err(invalid_wire)
}

fn authenticate_payload(
    value: &Value,
    recipient: Card,
    card_hash: [u8; 32],
    epoch: u64,
    seed: &Secret<32>,
    ct_1: [u8; 1088],
    pq_1: Secret<32>,
) -> Result<OpenedKnock, CryptoError> {
    let fields = tuple(value, 14).map_err(invalid_wire)?;
    if fields[0] != u(TYPE_KNOCK) || fields[11].uint().map_err(invalid_wire)? != epoch {
        return Err(CryptoError::Authentication);
    }
    let offer = KnockOffer::from_fields(&fields[1..11]).map_err(invalid_wire)?;
    validate_offer(&offer, recipient)?;
    let ephemeral = EphemeralPublic::from_bytes(offer.ephemeral_public);
    let es = agree_persona_ephemeral(seed, &ephemeral)?;
    let keys = KnockKeys::derive(card_hash, &ct_1, &offer, &es, &pq_1)?;
    let proof = fields[12]
        .fixed::<POW_INNER_WIDTH>()
        .map_err(invalid_wire)?;
    let tag = fields[13].fixed().map_err(invalid_wire)?;
    let mac_key = keys.mac_key()?;
    let mut preimage = Value::Array(fields[..13].to_vec());
    let result = verify_mac(mac_key.as_bytes(), &preimage, &tag);
    erase_value(&mut preimage);
    result?;
    verify_pow_inner(&keys.pow_binding(card_hash, epoch), &proof)?;
    Ok(OpenedKnock {
        offer,
        posted_epoch: epoch,
        ct_1,
        pq_1,
        keys,
    })
}

fn validate_offer(offer: &KnockOffer, recipient: Card) -> Result<(), CryptoError> {
    if offer.sender.persona_pub == recipient.persona_pub
        || offer.cert.persona_pub != offer.sender.persona_pub
        || offer.generation == 0
    {
        return Err(CryptoError::InvalidKey);
    }
    check_terms(&offer.terms)?;
    verify_device_cert(&offer.cert).map_err(|_| CryptoError::InvalidSignature)?;
    CheckedEncapsulationKey::parse(&offer.pq_public)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::EntropyError;
    use crate::identity::{decode_shareable_card, provision_fresh_identity};
    use airgraph_crypto::Secret;
    use airgraph_crypto::digest::hash_canonical;
    use airgraph_wire::codec::Value;
    use std::sync::OnceLock;

    pub(super) const EPOCH: u64 = 42;
    pub(super) const DEPTH: u16 = 12;

    pub(super) struct TestEntropy(pub(super) u64);

    impl Entropy for TestEntropy {
        fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
            for byte in destination {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = self.0 as u8;
            }
            Ok(())
        }
    }

    pub(super) fn identity(n: u8) -> SelfIdentity {
        provision_fresh_identity(&Secret::new([n; 32]), Secret::new([n + 1; 32])).unwrap()
    }

    pub(super) fn terms() -> KnockTerms {
        KnockTerms {
            epoch_hours: 8,
            window_hours: 96,
            intro: Some(b"hello bob".to_vec()),
        }
    }

    pub(super) fn target(identity: &SelfIdentity) -> (Card, [u8; 1184]) {
        decode_shareable_card(&identity.export_card().unwrap()).unwrap()
    }

    pub(super) struct Fixture {
        pub(super) alice: SelfIdentity,
        pub(super) bob: SelfIdentity,
        pub(super) thread: KnockThread,
        pub(super) first: VerifiedBox,
    }

    pub(super) fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let alice = identity(1);
            let bob = identity(3);
            let (card, key) = target(&bob);
            let mut entropy = TestEntropy(17);
            let thread = build_knock_thread(&alice, card, &key, terms(), &mut entropy).unwrap();
            let first = seal_knock_drop(&thread, EPOCH, DEPTH, &mut entropy).unwrap();
            Fixture {
                alice,
                bob,
                thread,
                first,
            }
        })
    }

    #[test]
    fn round_trip_uses_a_full_verified_box() {
        let fixture = fixture();
        let opened = open_knock_drop(&fixture.bob, EPOCH, DEPTH, &fixture.first).unwrap();
        assert_eq!(opened.offer.sender, fixture.alice.card());
        assert_eq!(
            opened.offer.terms.intro.as_deref(),
            Some(b"hello bob".as_slice())
        );
        assert_eq!(opened.offer.terms.epoch_hours, 8);
        assert_eq!(opened.offer.terms.window_hours, 96);
        assert_eq!(opened.posted_epoch, EPOCH);
        let shelf = card_shelf(&fixture.bob.card(), EPOCH, DEPTH).unwrap();
        assert_eq!(fixture.first.placement(), shelf);
        assert_eq!(
            fixture.first.bytes().len(),
            airgraph_wire::schema::derive_box_geometry()
                .unwrap()
                .box_bytes
        );
        VerifiedBox::verify(fixture.first.bytes().to_vec(), shelf).unwrap();
    }

    #[test]
    fn the_core_entropy_boundary_owns_kem_and_hpke_randomness() {
        let f = fixture();
        let (card, key) = target(&f.bob);
        let mut entropy = TestEntropy(17);
        let replay = build_knock_thread(&f.alice, card, &key, terms(), &mut entropy).unwrap();
        let placement = seal_knock_drop(&replay, EPOCH, DEPTH, &mut entropy).unwrap();
        assert!(
            f.thread.ct_1 == replay.ct_1,
            "ML-KEM used entropy outside its owner"
        );
        assert!(
            f.first.bytes() == placement.bytes(),
            "HPKE used entropy outside its owner"
        );
    }

    #[test]
    fn other_cards_and_adjacent_epochs_never_open() {
        let fixture = fixture();
        for epoch in [EPOCH - 1, EPOCH + 1] {
            assert!(open_knock_drop(&fixture.bob, epoch, DEPTH, &fixture.first).is_err());
        }
        assert!(open_knock_drop(&fixture.alice, EPOCH, DEPTH, &fixture.first).is_err());
    }

    #[test]
    fn author_rejects_self_knocks_wrong_postings_and_invalid_terms() {
        let alice = identity(1);
        let (alice_card, alice_key) = target(&alice);
        let (bob_card, bob_key) = target(&identity(3));
        let mut entropy = TestEntropy(19);
        assert!(build_knock_thread(&alice, alice_card, &alice_key, terms(), &mut entropy).is_err());
        assert!(build_knock_thread(&alice, bob_card, &alice_key, terms(), &mut entropy).is_err());
        for bad in [
            KnockTerms {
                epoch_hours: 3,
                ..terms()
            },
            KnockTerms {
                epoch_hours: 1,
                ..terms()
            },
            KnockTerms {
                epoch_hours: 16384,
                ..terms()
            },
            KnockTerms {
                window_hours: 0,
                ..terms()
            },
        ] {
            assert!(build_knock_thread(&alice, bob_card, &bob_key, bad, &mut entropy).is_err());
        }
        assert!(build_knock_thread(&alice, bob_card, &bob_key, terms(), &mut entropy).is_ok());
    }

    #[test]
    fn legacy_epoch_terms_still_decode_in_offers_and_snapshots() {
        use crate::contract::{ByteLimit, WallTime};
        use crate::recovery::Snapshot;
        use std::time::Duration;

        let alice = identity(1);
        let bob = identity(3);
        let (card, key) = target(&bob);
        let mut entropy = TestEntropy(21);
        let mut thread = build_knock_thread(&alice, card, &key, terms(), &mut entropy).unwrap();
        // Reconstruct what the previous authoring policy could emit.
        thread.offer.terms.epoch_hours = 128;
        let card_hash = hash_canonical(&thread.recipient.value()).unwrap();
        let persona = PersonaPublic::from_ed25519(&thread.recipient.persona_pub).unwrap();
        thread.keys = KnockKeys::derive(
            card_hash,
            &thread.ct_1,
            &thread.offer,
            &thread.ephemeral.agree_persona(&persona).unwrap(),
            &thread.pq_1,
        )
        .unwrap();
        let boxed = seal_knock_drop(&thread, EPOCH, DEPTH, &mut entropy).unwrap();
        let opened = open_knock_drop(&bob, EPOCH, DEPTH, &boxed).unwrap();
        assert_eq!(opened.offer.terms.epoch_hours, 128);

        let received = WallTime(Duration::from_secs(
            EPOCH * airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600,
        ));
        let outbound = Snapshot {
            self_identity: Some(alice),
            outbound_knocks: vec![OutboundKnock::queued(received, thread)],
            ..Snapshot::default()
        };
        let inbound = Snapshot {
            self_identity: Some(bob),
            inbound_knocks: vec![InboundKnock {
                received,
                latest_admitted_epoch: EPOCH,
                opened,
            }],
            ..Snapshot::default()
        };
        let reopen =
            |saved: Snapshot| Snapshot::decode(saved.encode(ByteLimit(1 << 20)).unwrap()).unwrap();
        assert_eq!(
            reopen(outbound).outbound_knocks[0]
                .thread
                .offer
                .terms
                .epoch_hours,
            128
        );
        assert_eq!(
            reopen(inbound).inbound_knocks[0]
                .opened
                .offer
                .terms
                .epoch_hours,
            128
        );
    }

    #[test]
    fn redrop_reseals_the_same_thread_for_the_new_edition() {
        let fixture = fixture();
        let next =
            seal_knock_drop(&fixture.thread, EPOCH + 1, DEPTH, &mut TestEntropy(23)).unwrap();
        let a = open_knock_drop(&fixture.bob, EPOCH, DEPTH, &fixture.first).unwrap();
        let b = open_knock_drop(&fixture.bob, EPOCH + 1, DEPTH, &next).unwrap();
        assert_eq!(a.keys.thread_id, b.keys.thread_id);
        assert_eq!(a.keys.transcript_hash, b.keys.transcript_hash);
        assert_eq!(a.keys.knock.as_bytes(), b.keys.knock.as_bytes());
        assert_eq!(
            a.keys.knock.as_bytes(),
            fixture.thread.keys.knock.as_bytes()
        );
        assert_eq!(a.ct_1, b.ct_1);
        assert_eq!(a.pq_1.as_bytes(), b.pq_1.as_bytes());
        assert_eq!(a.offer.terms.intro, b.offer.terms.intro);
        assert_ne!(fixture.first.id(), next.id());
        assert_ne!(a.posted_epoch, b.posted_epoch);
        assert!(open_knock_drop(&fixture.bob, EPOCH, DEPTH, &next).is_err());
    }

    fn opened_container(boxed: &VerifiedBox, epoch: u64) -> Value {
        let fixture = fixture();
        let card_hash = hash_canonical(&fixture.bob.card().value()).unwrap();
        open_container(
            &fixture.bob.local().persona_seed,
            card_hash,
            epoch,
            boxed.checked_frame().unwrap().wire_piece(),
        )
        .unwrap()
    }

    fn unsealed_fields(container: &Value, epoch: u64) -> Value {
        let f = fixture();
        let fields = container.array().unwrap();
        let card_hash = hash_canonical(&f.bob.card().value()).unwrap();
        let (key, aad) = payload_context(
            &f.thread.pq_1,
            card_hash,
            epoch,
            &fields[1].fixed().unwrap(),
        )
        .unwrap();
        let plaintext = aead_open(&key, &aad, fields[2].bytes().unwrap()).unwrap();
        decode_padded_one(plaintext.as_slice()).unwrap().0
    }

    fn reseal_fields(value: &mut Value) -> VerifiedBox {
        let plaintext = Zeroizing::new(encode_canonical(value));
        erase_value(value);
        seal_payload(
            &fixture().thread,
            EPOCH,
            DEPTH,
            plaintext,
            &mut TestEntropy(73),
        )
        .unwrap()
    }

    #[test]
    fn redrop_freshens_enc_reference_nonce_proof_and_mac() {
        let f = fixture();
        let next = seal_knock_drop(&f.thread, EPOCH + 1, DEPTH, &mut TestEntropy(41)).unwrap();
        let original = f.first.checked_frame().unwrap();
        let replacement = next.checked_frame().unwrap();
        assert_ne!(
            &original.wire_piece()[..32],
            &replacement.wire_piece()[..32]
        );
        let original = opened_container(&f.first, EPOCH);
        let replacement = opened_container(&next, EPOCH + 1);
        let a = original.array().unwrap();
        let b = replacement.array().unwrap();
        assert_ne!(a[0], b[0]);
        assert_eq!(a[1], b[1], "the original KEM encapsulation stays");
        assert_ne!(&a[2].bytes().unwrap()[..24], &b[2].bytes().unwrap()[..24]);
        let a = unsealed_fields(&original, EPOCH);
        let b = unsealed_fields(&replacement, EPOCH + 1);
        let a = a.array().unwrap();
        let b = b.array().unwrap();
        assert_eq!(&a[..11], &b[..11]);
        assert_ne!(a[12], b[12]);
        assert_ne!(a[13], b[13]);
    }

    #[test]
    fn changed_ct_1_rejects_without_a_kem_diagnostic() {
        let f = fixture();
        let mut container = opened_container(&f.first, EPOCH);
        let Value::Array(fields) = &mut container else {
            unreachable!()
        };
        let Value::Bytes(kem) = &mut fields[1] else {
            unreachable!()
        };
        kem[0] ^= 1;
        let boxed = wrap_container(
            &f.bob.card(),
            hash_canonical(&f.bob.card().value()).unwrap(),
            EPOCH,
            f.first.placement(),
            knock_capacity().unwrap().1,
            &container,
            &mut TestEntropy(37),
        )
        .unwrap();
        assert_eq!(
            open_knock_drop(&f.bob, EPOCH, DEPTH, &boxed).unwrap_err(),
            CryptoError::Authentication
        );
    }

    #[test]
    fn changed_mac_and_valid_mac_over_bad_pow_are_both_rejected() {
        let f = fixture();
        let container = opened_container(&f.first, EPOCH);
        let Value::Array(mut fields) = unsealed_fields(&container, EPOCH) else {
            unreachable!()
        };
        let tag = fields[13].clone();
        let Value::Bytes(mac_bytes) = &mut fields[13] else {
            unreachable!()
        };
        mac_bytes[0] ^= 1;
        let boxed = reseal_fields(&mut Value::Array(fields.clone()));
        assert_eq!(
            open_knock_drop(&f.bob, EPOCH, DEPTH, &boxed).unwrap_err(),
            CryptoError::Authentication
        );

        let card_hash = hash_canonical(&f.bob.card().value()).unwrap();
        let binding = f.thread.keys.pow_binding(card_hash, EPOCH);
        let proof = (0u64..)
            .map(u64::to_be_bytes)
            .find(|proof| verify_pow_inner(&binding, proof) == Err(CryptoError::Postage))
            .unwrap();
        fields[12] = b(&proof);
        assert_ne!(
            tag,
            b(&knock_mac(&f.thread.keys, &f.thread.offer, EPOCH, &proof).unwrap())
        );
        fields[13] = b(&knock_mac(&f.thread.keys, &f.thread.offer, EPOCH, &proof).unwrap());
        let boxed = reseal_fields(&mut Value::Array(fields));
        assert_eq!(
            open_knock_drop(&f.bob, EPOCH, DEPTH, &boxed).unwrap_err(),
            CryptoError::Postage
        );
    }

    #[test]
    fn recipient_rejects_wrong_epoch_self_bad_certificate_point_and_clock() {
        let f = fixture();
        let container = opened_container(&f.first, EPOCH);
        let root = unsealed_fields(&container, EPOCH);
        let mut wrong_cert = f.thread.offer.cert;
        wrong_cert.sig[0] ^= 1;
        for (index, field, error) in [
            (11, Value::Uint(EPOCH + 1), CryptoError::Authentication),
            (1, f.bob.card().value(), CryptoError::InvalidKey),
            (2, Value::Uint(0), CryptoError::InvalidKey),
            (3, f.bob.local().cert.value(), CryptoError::InvalidKey),
            (3, wrong_cert.value(), CryptoError::InvalidSignature),
            (4, b(&[0; 32]), CryptoError::InvalidPoint),
            (8, Value::Uint(3), CryptoError::InvalidEncoding),
            (9, Value::Uint(0), CryptoError::InvalidEncoding),
        ] {
            let mut value = root.clone();
            let Value::Array(fields) = &mut value else {
                unreachable!()
            };
            fields[index] = field;
            let boxed = reseal_fields(&mut value);
            assert_eq!(
                open_knock_drop(&f.bob, EPOCH, DEPTH, &boxed).unwrap_err(),
                error
            );
        }
    }

    #[test]
    fn exact_intro_boundary_is_measured_from_the_encoded_payload() {
        let f = fixture();
        let mut offer = KnockOffer::from_fields(&f.thread.offer.fields()).unwrap();
        offer.terms.intro = Some(Vec::new());
        let encoded_len = |offer: &KnockOffer| {
            payload_bytes(offer, u64::MAX, &[0; POW_INNER_WIDTH], [0; 32]).len()
        };
        let (capacity, _) = knock_capacity().unwrap();
        let max_intro = capacity - encoded_len(&offer) - 2; // Wider bstr head.
        offer.terms.intro = Some(vec![0; max_intro]);
        assert_eq!(encoded_len(&offer), capacity);
        let (card, key) = target(&f.bob);
        let mut entropy = TestEntropy(29);
        let admitted =
            PendingContact::submit(&f.alice, card, None, offer.terms.clone(), &mut entropy)
                .unwrap();
        assert_eq!(admitted.terms, offer.terms);
        let largest = build_knock_thread(&f.alice, card, &key, offer.terms, &mut entropy).unwrap();
        let boxed = seal_knock_drop(&largest, u64::MAX, DEPTH, &mut entropy).unwrap();
        let opened = open_knock_drop(&f.bob, u64::MAX, DEPTH, &boxed).unwrap();
        assert_eq!(opened.offer.terms.intro.unwrap().len(), max_intro);
        let oversized = KnockTerms {
            intro: Some(vec![0; max_intro + 1]),
            ..terms()
        };
        let before = entropy.0;
        assert!(
            PendingContact::submit(&f.alice, card, None, oversized.clone(), &mut entropy).is_err()
        );
        assert!(build_knock_thread(&f.alice, card, &key, oversized, &mut entropy).is_err());
        assert_eq!(entropy.0, before);
    }

    #[test]
    fn card_address_uses_the_full_encoded_card_as_a_byte_string() {
        let card = Card {
            persona_pub: [1; 32],
            h_next: [2; 32],
            pq_fp: [3; 32],
        };
        let bytes = card.encode();
        assert_eq!(bytes.len(), 103);
        let expected = hash_canonical(&Value::Array(vec![
            Value::Text("airgraph:card:v0".into()),
            Value::Bytes(bytes),
            Value::Uint(42),
        ]))
        .unwrap();
        assert_eq!(
            card_shelf(&card, 42, 253).unwrap(),
            Shelf::cut(253, expected).unwrap()
        );
        assert_ne!(
            card_shelf(&card, 42, 256).unwrap(),
            card_shelf(&card, 43, 256).unwrap()
        );
        assert_ne!(
            card_shelf(&card, 42, 256).unwrap(),
            card_shelf(
                &Card {
                    pq_fp: [4; 32],
                    ..card
                },
                42,
                256
            )
            .unwrap()
        );
    }

    #[test]
    fn reply_address_uses_secret_entropy_and_current_edition() {
        let reply = [4; 16];
        let expected = hash_canonical(&Value::Array(vec![
            Value::Text("airgraph:reply:v0".into()),
            Value::Bytes(reply.to_vec()),
            Value::Uint(42),
        ]))
        .unwrap();
        assert_eq!(reply_shelf(&reply, 42, 256).unwrap().key(), expected);
        assert_ne!(
            reply_shelf(&reply, 42, 256).unwrap(),
            reply_shelf(&reply, 43, 256).unwrap()
        );
    }
}
