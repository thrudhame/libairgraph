//! Real device certificates and signed read capability import. No enrollment is
//! conferred by a bundle, even when the listener happens to have another cert.
#[cfg(test)]
mod shareable_card_tests;

use crate::author::LocalIdentity;
use crate::clock::FamilyClock;
use crate::contract::WallTime;
use crate::stream::{Tip, erase_value};
use airgraph_crypto::digest::hash_canonical;
use airgraph_crypto::kem::{
    CheckedEncapsulationKey, PqCompanion, derive_pq_companion, pq_fingerprint,
};
use airgraph_crypto::persona::{PersonaPublic, derive_persona};
use airgraph_crypto::sign::{CheckedVerifyingKey, public_key, sign, verify_strict};
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::{
    ArraySpan, Value, WireError, decode_strict, decode_strict_with_array_spans, encode_canonical,
};
use airgraph_wire::schema::{Card, DeviceCert, b, tuple, u, validate_object};
use airgraph_wire::v0::{TYPE_BUNDLE, TYPE_BUNDLE_HOP};
use base64ct::{Base64UrlUnpadded, Encoding};
use std::{collections::BTreeMap, ops::RangeInclusive, sync::Arc};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    Wire,
    Signature,
    Fingerprint,
    Authority,
    EpochLength,
    ConflictingRow,
    Stale,
}
impl From<WireError> for IdentityError {
    fn from(_: WireError) -> Self {
        Self::Wire
    }
}
impl From<CryptoError> for IdentityError {
    fn from(_: CryptoError) -> Self {
        Self::Signature
    }
}

const SHAREABLE_CARD_PREFIX: &str = "airgraph1:";
const COMPACT_CARD_BYTES: usize = 103;
// CBOR: array of two (1), Card (103), and ML-KEM-768 bstr (3 + 1184).
const SHAREABLE_CARD_BYTES: usize = 1 + COMPACT_CARD_BYTES + 3 + 1184;

fn card_text(bytes: &[u8]) -> String {
    let encoded = Base64UrlUnpadded::encode_string(bytes);
    format!("{SHAREABLE_CARD_PREFIX}{encoded}")
}

/// The text form of the raw three-field card. Binary QR carries `card.encode()`.
pub fn encode_compact_card(card: &Card) -> Result<String, IdentityError> {
    PersonaPublic::from_ed25519(&card.persona_pub)?;
    Ok(card_text(&card.encode()))
}

/// Encode the unsigned public card and its matching KEM key for sharing.
pub fn encode_shareable_card(card: &Card, pq_pk: &[u8; 1184]) -> Result<String, IdentityError> {
    validate_shareable_card(card, pq_pk)?;
    let value = Value::Array(vec![card.value(), b(pq_pk)]);
    Ok(card_text(&encode_canonical(&value)))
}

/// Parse a canonical shareable card. Trust in the persona still comes from the
/// channel that delivered the card, not from proof of possession.
pub fn decode_shareable_card(text: &str) -> Result<(Card, [u8; 1184]), IdentityError> {
    let (card, key) = decode_contact_card(text)?;
    Ok((card, key.ok_or(IdentityError::Wire)?))
}

/// Accept only a canonical raw card or the original bundled container.
pub fn decode_contact_card(text: &str) -> Result<(Card, Option<[u8; 1184]>), IdentityError> {
    let encoded = text
        .strip_prefix(SHAREABLE_CARD_PREFIX)
        .ok_or(IdentityError::Wire)?;
    let mut bytes = [0; SHAREABLE_CARD_BYTES];
    let bytes = Base64UrlUnpadded::decode(encoded, &mut bytes).map_err(|_| IdentityError::Wire)?;
    if bytes.len() == COMPACT_CARD_BYTES {
        let card = Card::decode(bytes)?;
        PersonaPublic::from_ed25519(&card.persona_pub)?;
        return Ok((card, None));
    }
    if bytes.len() != SHAREABLE_CARD_BYTES {
        return Err(IdentityError::Wire);
    }
    let value = decode_strict(bytes)?;
    let fields = tuple(&value, 2)?;
    let card = Card::from_value(&fields[0])?;
    let pq_pk = fields[1].fixed()?;
    validate_shareable_card(&card, &pq_pk)?;
    Ok((card, Some(pq_pk)))
}

pub(crate) fn validate_shareable_card(
    card: &Card,
    pq_pk: &[u8; 1184],
) -> Result<(), IdentityError> {
    PersonaPublic::from_ed25519(&card.persona_pub)?;
    CheckedEncapsulationKey::parse(pq_pk).map_err(|_| IdentityError::Wire)?;
    if pq_fingerprint(pq_pk)? != card.pq_fp {
        return Err(IdentityError::Fingerprint);
    }
    Ok(())
}

/// Hot generation authority. Only the card and local identity go into a
/// snapshot; the private KEM companion is regenerated from K_cur.
#[derive(Debug)]
pub struct SelfIdentity {
    card: Card,
    local: Arc<LocalIdentity>,
    pq: PqCompanion,
}

impl SelfIdentity {
    fn from_local(local: Arc<LocalIdentity>, h_next: [u8; 32]) -> Result<Self, IdentityError> {
        let pq = derive_pq_companion(&local.persona_seed)?;
        let card = Card {
            persona_pub: local.cert.persona_pub,
            h_next,
            pq_fp: pq.fingerprint()?,
        };
        Ok(Self { card, local, pq })
    }

    pub(crate) fn restore(card: Card, local: Arc<LocalIdentity>) -> Result<Self, IdentityError> {
        let identity = Self::from_local(local, card.h_next)?;
        if identity.card != card {
            return Err(IdentityError::Authority);
        }
        Ok(identity)
    }

    pub fn card(&self) -> Card {
        self.card
    }

    pub fn local(&self) -> &Arc<LocalIdentity> {
        &self.local
    }

    pub(crate) fn pq_companion(&self) -> &PqCompanion {
        &self.pq
    }

    pub fn export_card(&self) -> Result<String, IdentityError> {
        encode_shareable_card(&self.card, self.pq.public_key())
    }
}

/// Derive the first generation after the adapter has durably written the vault
/// and stretched its seed once. K_next is used only to compute the commitment.
pub fn provision_fresh_identity(
    stretched: &Secret<32>,
    device_seed: Secret<32>,
) -> Result<SelfIdentity, IdentityError> {
    let persona_seed = derive_persona(stretched, 1)?;
    let next_public = public_key(&derive_persona(stretched, 2)?);
    let h_next = next_commitment(&next_public)?;
    let cert = mint_device_cert(&persona_seed, public_key(&device_seed))?;
    SelfIdentity::from_local(
        Arc::new(LocalIdentity {
            persona_seed,
            device_seed,
            cert,
        }),
        h_next,
    )
}

pub(crate) fn next_commitment(public: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    hash_canonical(&Value::Array(vec![b(public)]))
}

#[derive(Debug)]
pub struct WriterRow {
    pub card: Card,
    pub generation: u64,
    pub cert: DeviceCert,
    pub stream_index: [u8; 16],
    pub status: u8,
    pub tip: Option<Tip>,
}

impl WriterRow {
    pub fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.card.persona_pub),
            b(&self.card.h_next),
            b(&self.card.pq_fp),
            Value::Uint(self.generation),
            self.cert.value(),
            b(&self.stream_index),
            u(self.status),
            self.tip.as_ref().map(Tip::value).unwrap_or(Value::Null),
        ])
    }
    fn parse(value: &Value, device_keys: &mut DeviceKeys) -> Result<Self, IdentityError> {
        let fields = tuple(value, 8)?;
        let cert = DeviceCert::from_value(&fields[4])?;
        let card = Card {
            persona_pub: fields[0].fixed()?,
            h_next: fields[1].fixed()?,
            pq_fp: fields[2].fixed()?,
        };
        if cert.persona_pub != card.persona_pub || fields[3].uint()? == 0 {
            return Err(IdentityError::Authority);
        }
        PersonaPublic::from_ed25519(&card.persona_pub)?;
        device_keys.admit(&cert)?;
        Ok(Self {
            card,
            generation: fields[3].uint()?,
            cert,
            stream_index: fields[5].fixed()?,
            status: u8::try_from(fields[6].uint()?).map_err(|_| IdentityError::Wire)?,
            tip: if fields[7] == Value::Null {
                None
            } else {
                Some(Tip::from_value(&fields[7])?)
            },
        })
    }
    pub fn current_writer(&self) -> bool {
        matches!(self.status, 0 | 1)
    }
}

#[derive(Debug)]
pub struct Knowledge {
    pub conv_id: [u8; 32],
    pub generation: u64,
    pub secret: Secret<32>,
    pub clock: FamilyClock,
    pub writers: Vec<WriterRow>,
    origin: Origin,
    device_keys: DeviceKeys,
}

// Writer rows are publicly mutable. Cache proof for the exact admitted cert,
// never for a row index, a certificate digest, or just the device key bytes.
type ExactCert = ([u8; 32], [u8; 32], [u8; 64]);

#[derive(Debug, Default)]
struct DeviceKeys(BTreeMap<ExactCert, CheckedVerifyingKey>);

impl DeviceKeys {
    fn exact(cert: &DeviceCert) -> ExactCert {
        (cert.device_pub, cert.persona_pub, cert.sig)
    }

    fn get(&self, cert: &DeviceCert) -> Option<CheckedVerifyingKey> {
        self.0.get(&Self::exact(cert)).copied()
    }

    fn verify(&self, cert: &DeviceCert) -> Result<CheckedVerifyingKey, IdentityError> {
        match self.get(cert) {
            Some(key) => Ok(key),
            None => check_device_cert(cert),
        }
    }

    fn admit(&mut self, cert: &DeviceCert) -> Result<CheckedVerifyingKey, IdentityError> {
        use std::collections::btree_map::Entry;
        match self.0.entry(Self::exact(cert)) {
            Entry::Occupied(entry) => Ok(*entry.get()),
            Entry::Vacant(entry) => Ok(*entry.insert(check_device_cert(cert)?)),
        }
    }

    fn retain_writers(&mut self, writers: &[WriterRow]) {
        // Every validated row is unique and already in the map. Leave the
        // common bare-import map alone when no sponsor-only key was added.
        if self.0.len() > writers.len() {
            self.0 = writers
                .iter()
                .map(|row| {
                    let cert = Self::exact(&row.cert);
                    (cert, self.0[&cert])
                })
                .collect();
        }
    }
}

#[derive(Debug)]
enum Origin {
    Bundle {
        sharer: [u8; 32],
        fingerprint: [u8; 32],
        encoded: Option<Zeroizing<Vec<u8>>>,
    },
    Established,
}

impl Knowledge {
    /// Accept the outcome of trusted LOCAL fixture establishment, never
    /// network bytes or a portable bundle. No signing key is part of knowledge.
    pub fn established(
        conv_id: [u8; 32],
        secret: Secret<32>,
        clock: FamilyClock,
        writers: [WriterRow; 2],
    ) -> Result<Self, IdentityError> {
        let mut device_keys = DeviceKeys::default();
        validate_established_rows(&writers, &mut device_keys)?;
        Ok(Self {
            conv_id,
            generation: 0,
            secret,
            clock,
            writers: Vec::from(writers),
            origin: Origin::Established,
            device_keys,
        })
    }

    pub(crate) fn first_contact_profile<'a>(
        offer: &crate::first_contact::KnockOffer,
        accepted: &'a crate::first_contact::accept::OpenedAcceptance,
        local: &SelfIdentity,
        origin: crate::opening::ContactOrigin,
    ) -> Result<(FamilyClock, &'a WriterRow), IdentityError> {
        let clock = FamilyClock::new(
            offer.terms.epoch_hours,
            airgraph_wire::v0::MIN_EPOCH_HOURS,
            airgraph_wire::v0::NETWORK_EPOCH_HOURS,
        )
        .ok_or(IdentityError::Authority)?;
        let [accepter] = accepted.roster.as_slice() else {
            return Err(IdentityError::Authority);
        };
        let local_generation = if origin.is_requester() {
            offer.generation
        } else {
            accepter.generation
        };
        if local_generation != 1
            || offer.generation == 0
            || accepter.generation == 0
            || accepter.status != 0
            || accepter.cert != accepted.cert
            || accepter.stream_index != accepted.stream_index
        {
            return Err(IdentityError::Authority);
        }
        if offer.sender.persona_pub == accepter.card.persona_pub
            || offer.cert.device_pub == accepter.cert.device_pub
            || offer.stream_index == accepter.stream_index
        {
            return Err(IdentityError::ConflictingRow);
        }
        let (local_card, local_cert) = if origin.is_requester() {
            (offer.sender, offer.cert)
        } else {
            (accepter.card, accepter.cert)
        };
        if local.card() != local_card || local.local().cert != local_cert {
            return Err(IdentityError::Authority);
        }
        Ok((clock, accepter))
    }

    /// Use checked first-contact authority to label both independent roots.
    pub(crate) fn from_first_contact(
        offer: &crate::first_contact::KnockOffer,
        accepted: &crate::first_contact::accept::OpenedAcceptance,
        local: &SelfIdentity,
        origin: crate::opening::ContactOrigin,
        epoch0: u64,
    ) -> Result<Self, IdentityError> {
        let (clock, accepter) = Self::first_contact_profile(offer, accepted, local, origin)?;
        if clock.boundary(epoch0).is_none() {
            return Err(IdentityError::Authority);
        }
        Self::established(
            accepted.keys.conv_id,
            Secret::new(*accepted.keys.conv_secret.as_bytes()),
            clock,
            [
                WriterRow {
                    card: offer.sender,
                    generation: offer.generation,
                    cert: offer.cert,
                    stream_index: offer.stream_index,
                    status: 0,
                    tip: Some(Tip {
                        epoch: epoch0,
                        chain: Secret::new(*accepted.keys.root_a.as_bytes()),
                    }),
                },
                WriterRow {
                    card: accepter.card,
                    generation: accepter.generation,
                    cert: accepter.cert,
                    stream_index: accepter.stream_index,
                    status: 0,
                    tip: Some(Tip {
                        epoch: epoch0,
                        chain: Secret::new(*accepted.keys.root_b.as_bytes()),
                    }),
                },
            ],
        )
    }

    pub fn is_established(&self) -> bool {
        matches!(self.origin, Origin::Established)
    }

    pub fn bundle_fingerprint(&self) -> Option<[u8; 32]> {
        match &self.origin {
            Origin::Bundle { fingerprint, .. } => Some(*fingerprint),
            Origin::Established => None,
        }
    }

    /// A transferable signed bundle exists only until its original chain keys
    /// retire. Never reconstruct a signature or retain retired roots for export.
    pub fn encoded(&self) -> Option<&[u8]> {
        match &self.origin {
            Origin::Bundle { encoded, .. } => encoded.as_ref().map(|bytes| bytes.as_slice()),
            Origin::Established => None,
        }
    }

    /// Apply held-state policy to a bundle that has already been authenticated.
    pub(crate) fn check_bundle_replacement(&self, held: &Self) -> Result<(), IdentityError> {
        check_bundle_replacement(self.conv_id, self.clock, self.generation, held)
    }

    pub fn row(&self, cert: &[u8; 32]) -> Option<&WriterRow> {
        self.writers
            .iter()
            .find(|row| cert_digest(&row.cert).ok().as_ref() == Some(cert))
    }

    pub(crate) fn admitted_device_key(&self, cert: &DeviceCert) -> Option<CheckedVerifyingKey> {
        self.device_keys.get(cert)
    }

    pub(crate) fn verify_device_key(
        &self,
        cert: &DeviceCert,
    ) -> Result<CheckedVerifyingKey, IdentityError> {
        self.device_keys.verify(cert)
    }

    pub fn advance_clock(&mut self, now: WallTime, work: u64) -> Result<bool, IdentityError> {
        // Ordinary calendar retention is independent of recovery completion.
        self.advance_receive_clock(now, work, false)
    }

    pub(crate) fn receive_epochs(&self, now: WallTime, private_live: bool) -> RangeInclusive<u64> {
        if let Some(floor) = self.private_overlap_floor(now).filter(|_| private_live) {
            floor..=self.clock.epoch(now)
        } else {
            self.clock.recovery_epochs(now)
        }
    }

    pub(crate) fn advance_receive_clock(
        &mut self,
        now: WallTime,
        work: u64,
        private_live: bool,
    ) -> Result<bool, IdentityError> {
        self.advance_receive_base(*self.receive_epochs(now, private_live).start(), work)
    }

    fn private_overlap_floor(&self, cutoff: WallTime) -> Option<u64> {
        self.is_established()
            .then(|| self.clock.epoch(cutoff).saturating_sub(1))
    }

    pub(crate) fn needs_private_wipe(&self, cutoff: WallTime) -> bool {
        self.private_overlap_floor(cutoff).is_some_and(|floor| {
            self.writers
                .iter()
                .any(|row| row.tip.as_ref().is_some_and(|tip| tip.epoch < floor))
        })
    }

    pub(crate) fn wipe_private_slice(
        &mut self,
        cutoff: WallTime,
        work: u64,
    ) -> Result<bool, IdentityError> {
        match self.private_overlap_floor(cutoff) {
            Some(floor) => self.advance_receive_base(floor, work),
            None => Ok(false),
        }
    }

    fn advance_receive_base(&mut self, floor: u64, work: u64) -> Result<bool, IdentityError> {
        let mut changed = false;
        for row in &mut self.writers {
            let Some(tip) = row.tip.as_ref().filter(|tip| tip.epoch < floor) else {
                continue;
            };
            let target = floor.min(tip.epoch.saturating_add(work.max(1)));
            row.tip = Some(tip.advance(target, work.max(1))?);
            changed = true;
        }
        if changed && let Origin::Bundle { encoded, .. } = &mut self.origin {
            *encoded = None;
        }
        Ok(changed)
    }
    fn runtime_fields(&self) -> Vec<Value> {
        vec![
            b(&self.conv_id),
            Value::Uint(self.generation),
            b(self.secret.as_bytes()),
            Value::Uint(self.clock.hours()),
            Value::Array(self.writers.iter().map(WriterRow::value).collect()),
            match &self.origin {
                Origin::Bundle {
                    sharer,
                    fingerprint,
                    ..
                } => Value::Array(vec![b(sharer), b(fingerprint)]),
                Origin::Established => Value::Null,
            },
        ]
    }
    pub(crate) fn runtime_value(&self) -> Value {
        let mut fields = self.runtime_fields();
        fields.push(self.encoded().map(b).unwrap_or(Value::Null));
        Value::Array(fields)
    }
    /// This is a PRIVATE LOCAL snapshot format, not a wire import capability.
    /// The exclusive integrity-checked store owns its provenance. Untrusted
    /// imports still always pass verify_import_bundle and real signature checks.
    pub(crate) fn restore_runtime(value: &Value) -> Result<Self, IdentityError> {
        let fields = tuple(value, 7)?;
        let clock = FamilyClock::new(
            fields[3].uint()?,
            airgraph_wire::v0::MIN_EPOCH_HOURS,
            airgraph_wire::v0::MAX_EPOCH_HOURS,
        )
        .ok_or(IdentityError::EpochLength)?;
        let mut device_keys = DeviceKeys::default();
        let writers = fields[4]
            .array()?
            .iter()
            .map(|value| WriterRow::parse(value, &mut device_keys))
            .collect::<Result<Vec<_>, _>>()?;
        validate_rows(&writers)?;
        let origin = if fields[5] == Value::Null {
            if fields[6] != Value::Null || fields[1].uint()? != 0 {
                return Err(IdentityError::Authority);
            }
            validate_established_rows(&writers, &mut device_keys)?;
            Origin::Established
        } else {
            let provenance = tuple(&fields[5], 2)?;
            let sharer = provenance[0].fixed()?;
            let fingerprint = provenance[1].fixed()?;
            bare_bundle_sharer(&writers, sharer, fingerprint)?;
            let encoded = if fields[6] == Value::Null {
                None
            } else {
                Some(Zeroizing::new(fields[6].bytes()?.to_vec()))
            };
            Origin::Bundle {
                sharer,
                fingerprint,
                encoded,
            }
        };
        let mut knowledge = Self {
            conv_id: fields[0].fixed()?,
            generation: fields[1].uint()?,
            secret: Secret::new(fields[2].fixed()?),
            clock,
            writers,
            origin,
            device_keys: DeviceKeys::default(),
        };
        if let (Some(bytes), Some(fingerprint)) =
            (knowledge.encoded(), knowledge.bundle_fingerprint())
        {
            // Still check the original bundle signature and compare all its
            // fields. Only exact certs validated above can reuse their proof.
            let mut original =
                verify_import_bundle_with_keys(bytes, fingerprint, None, device_keys)?;
            let mut original_fields = Value::Array(original.runtime_fields());
            let mut saved_fields = Value::Array(knowledge.runtime_fields());
            let equal = original_fields == saved_fields;
            erase_value(&mut original_fields);
            erase_value(&mut saved_fields);
            if !equal {
                return Err(IdentityError::Authority);
            }
            device_keys = std::mem::take(&mut original.device_keys);
        }
        knowledge.device_keys = device_keys;
        Ok(knowledge)
    }
}

fn validate_rows(writers: &[WriterRow]) -> Result<(), IdentityError> {
    let mut certs = std::collections::HashSet::new();
    let mut indexes = std::collections::HashSet::new();
    for row in writers {
        if !certs.insert(cert_digest(&row.cert)?) || !indexes.insert(row.stream_index) {
            return Err(IdentityError::ConflictingRow);
        }
    }
    Ok(())
}

fn validate_established_rows(
    writers: &[WriterRow],
    device_keys: &mut DeviceKeys,
) -> Result<(), IdentityError> {
    let [a, b] = writers else {
        return Err(IdentityError::Authority);
    };
    validate_rows(writers)?;
    if a.card.persona_pub == b.card.persona_pub || a.cert.device_pub == b.cert.device_pub {
        return Err(IdentityError::ConflictingRow);
    }
    for row in writers {
        if row.status != 0
            || row.tip.is_none()
            || row.generation == 0
            || row.card.persona_pub != row.cert.persona_pub
        {
            return Err(IdentityError::Authority);
        }
        device_keys.admit(&row.cert)?;
    }
    Ok(())
}

pub fn mint_device_cert(
    persona: &Secret<32>,
    device_pub: [u8; 32],
) -> Result<DeviceCert, IdentityError> {
    PersonaPublic::from_ed25519(&device_pub)?;
    let mut cert = DeviceCert {
        persona_pub: public_key(persona),
        device_pub,
        sig: [0; 64],
    };
    cert.sig = sign(persona, &cert.signed_preimage());
    Ok(cert)
}

pub fn verify_device_cert(cert: &DeviceCert) -> Result<(), IdentityError> {
    check_device_cert(cert).map(|_| ())
}

pub(crate) fn check_device_cert(cert: &DeviceCert) -> Result<CheckedVerifyingKey, IdentityError> {
    PersonaPublic::from_ed25519(&cert.persona_pub)?;
    let key = check_device_signing_key(&cert.device_pub)?;
    #[cfg(test)]
    bundle_import_checks::signature();
    verify_strict(&cert.persona_pub, &cert.signed_preimage(), &cert.sig)?;
    Ok(key)
}

pub(crate) fn check_device_signing_key(
    public: &[u8; 32],
) -> Result<CheckedVerifyingKey, CryptoError> {
    #[cfg(test)]
    device_key_checks::record(public);
    CheckedVerifyingKey::from_bytes(public)
}

#[cfg(test)]
pub(crate) mod device_key_checks {
    use std::cell::Cell;

    thread_local! {
        static WATCH: Cell<Option<([u8; 32], usize)>> = const { Cell::new(None) };
    }

    pub(crate) fn watch(public: [u8; 32]) {
        WATCH.set(Some((public, 0)));
    }

    pub(crate) fn count() -> usize {
        WATCH.get().expect("watched device key").1
    }

    pub(super) fn record(public: &[u8; 32]) {
        if let Some((key, count)) = WATCH.get()
            && key == *public
        {
            WATCH.set(Some((key, count + 1)));
        }
    }
}

#[cfg(test)]
pub(crate) mod bundle_import_checks {
    use std::cell::Cell;

    #[derive(Debug, Default, PartialEq, Eq)]
    pub(crate) struct Counts {
        pub decodes: usize,
        pub validations: usize,
        pub signatures: usize,
    }

    thread_local! {
        static WATCH: Cell<Option<Counts>> = const { Cell::new(None) };
    }

    pub(crate) fn measure<T>(f: impl FnOnce() -> T) -> (T, Counts) {
        assert!(WATCH.replace(Some(Counts::default())).is_none());
        let result = f();
        (result, WATCH.take().unwrap())
    }

    fn record(f: impl FnOnce(&mut Counts)) {
        if let Some(mut counts) = WATCH.take() {
            f(&mut counts);
            WATCH.set(Some(counts));
        }
    }

    pub(super) fn decode() {
        record(|counts| counts.decodes += 1);
    }

    pub(super) fn validate() {
        record(|counts| counts.validations += 1);
    }

    pub(super) fn signature() {
        record(|counts| counts.signatures += 1);
    }
}

pub fn cert_digest(cert: &DeviceCert) -> Result<[u8; 32], CryptoError> {
    hash_canonical(&cert.value())
}
pub fn author_fingerprint(persona_pub: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    hash_canonical(&Value::Array(vec![b(persona_pub)]))
}

// Reject undefined wire statuses even if typed restore no longer has the
// original bytes. No defined status confers or denies bare-bundle provenance.
const MAX_BUNDLE_ROW_STATUS: u8 = 5;

fn bare_bundle_sharer(
    writers: &[WriterRow],
    sharer: [u8; 32],
    fingerprint: [u8; 32],
) -> Result<&WriterRow, IdentityError> {
    let signer = writers
        .iter()
        .find(|row| cert_digest(&row.cert).ok() == Some(sharer))
        .filter(|row| row.status <= MAX_BUNDLE_ROW_STATUS)
        .ok_or(IdentityError::Authority)?;
    if author_fingerprint(&signer.card.persona_pub)? != fingerprint {
        return Err(IdentityError::Fingerprint);
    }
    Ok(signer)
}

pub fn verify_import_bundle(
    bytes: &[u8],
    expected_fingerprint: [u8; 32],
    held: Option<&Knowledge>,
) -> Result<Knowledge, IdentityError> {
    verify_import_bundle_with_keys(bytes, expected_fingerprint, held, DeviceKeys::default())
}

fn check_bundle_replacement(
    conv_id: [u8; 32],
    clock: FamilyClock,
    generation: u64,
    held: &Knowledge,
) -> Result<(), IdentityError> {
    if held.conv_id != conv_id {
        return Err(IdentityError::Authority);
    }
    if clock != held.clock {
        return Err(IdentityError::EpochLength);
    }
    if held.is_established() {
        return Err(IdentityError::Authority);
    }
    if generation <= held.generation {
        return Err(IdentityError::Stale);
    }
    Ok(())
}

fn verify_import_bundle_with_keys(
    bytes: &[u8],
    expected_fingerprint: [u8; 32],
    held: Option<&Knowledge>,
    device_keys: DeviceKeys,
) -> Result<Knowledge, IdentityError> {
    #[cfg(test)]
    bundle_import_checks::decode();
    // Field 1 of a BundleHop is the embedded signed object. The bare Bundle's
    // field 1 is a byte string, so the span walk ends at that array.
    let (mut value, spans) = decode_strict_with_array_spans(bytes, 1)?;
    let result = verify_bundle_value(&value, &spans, expected_fingerprint, held, device_keys);
    erase_value(&mut value);
    result
}

fn verify_bundle_value(
    mut value: &Value,
    spans: &[ArraySpan<'_>],
    expected_fingerprint: [u8; 32],
    held: Option<&Knowledge>,
    mut device_keys: DeviceKeys,
) -> Result<Knowledge, IdentityError> {
    #[cfg(test)]
    bundle_import_checks::validate();
    let mut tag = u64::from(validate_object(value)?);
    let mut spans = spans.iter();
    while tag == u64::from(TYPE_BUNDLE_HOP) {
        let fields = value.array()?;
        let sponsor = DeviceCert::from_value(&fields[2])?;
        let key = device_keys.admit(&sponsor)?;
        let span = spans.next().ok_or(IdentityError::Wire)?;
        verify_bundle_signature(key, span, &fields[3])?;
        value = &fields[1];
        // validate_object already checked the full inner shape and its tag.
        tag = value.array()?[0].uint()?;
    }
    if tag != u64::from(TYPE_BUNDLE) {
        return Err(IdentityError::Wire);
    }
    let span = spans.next().ok_or(IdentityError::Wire)?;
    let fields = value.array()?;
    let conv_id = fields[1].fixed()?;
    let generation = fields[2].uint()?;
    let hours = fields[4].uint()?;
    let clock = FamilyClock::new(
        hours,
        airgraph_wire::v0::MIN_EPOCH_HOURS,
        airgraph_wire::v0::MAX_EPOCH_HOURS,
    )
    .ok_or(IdentityError::EpochLength)?;
    if let Some(held) = held {
        // Public direct import historically checks held state after the hops
        // but before any bare-bundle authority or signature checks.
        check_bundle_replacement(conv_id, clock, generation, held)?;
    }
    let writers: Vec<_> = fields[5]
        .array()?
        .iter()
        .map(|value| WriterRow::parse(value, &mut device_keys))
        .collect::<Result<_, _>>()?;
    validate_rows(&writers)?;
    let sharer = fields[6].fixed()?;
    let signer = bare_bundle_sharer(&writers, sharer, expected_fingerprint)?;
    let key = device_keys
        .get(&signer.cert)
        .expect("parsed writer certificate was admitted");
    verify_bundle_signature(key, span, &fields[8])?;
    device_keys.retain_writers(&writers);
    Ok(Knowledge {
        conv_id,
        generation,
        secret: Secret::new(fields[3].fixed()?),
        clock,
        writers,
        origin: Origin::Bundle {
            sharer,
            fingerprint: expected_fingerprint,
            encoded: Some(Zeroizing::new(span.encoded().to_vec())),
        },
        device_keys,
    })
}

fn verify_bundle_signature(
    key: CheckedVerifyingKey,
    span: &ArraySpan<'_>,
    signature: &Value,
) -> Result<(), IdentityError> {
    let preimage = Zeroizing::new(span.encode_without_last().ok_or(IdentityError::Wire)?);
    let signature = signature.fixed()?;
    #[cfg(test)]
    bundle_import_checks::signature();
    Ok(key.verify_strict(&preimage, &signature)?)
}

/// Bare-bundle signing only, not a grant of stream-writing authority. The
/// signing seed must match the device key of a listed writer row.
pub fn sign_knowledge_bundle(
    conv_id: [u8; 32],
    generation: u64,
    secret: &Secret<32>,
    clock: FamilyClock,
    writers: &[WriterRow],
    device: &Secret<32>,
    timestamp: u64,
) -> Result<Vec<u8>, IdentityError> {
    let device_pub = public_key(device);
    let signer = writers
        .iter()
        .find(|row| row.cert.device_pub == device_pub && row.status <= MAX_BUNDLE_ROW_STATUS)
        .ok_or(IdentityError::Authority)?;
    let fields = vec![
        u(TYPE_BUNDLE),
        b(&conv_id),
        Value::Uint(generation),
        b(secret.as_bytes()),
        Value::Uint(clock.hours()),
        Value::Array(writers.iter().map(WriterRow::value).collect()),
        b(&cert_digest(&signer.cert)?),
        Value::Uint(timestamp),
    ];
    let mut value = Value::Array(fields);
    let preimage = Zeroizing::new(encode_canonical(&value));
    if let Value::Array(fields) = &mut value {
        fields.push(b(&sign(device, &preimage)));
    }
    let result = encode_canonical(&value);
    erase_value(&mut value);
    Ok(result)
}

#[cfg(test)]
pub(crate) mod p3_bundle_sharer {
    use super::*;
    use crate::author::{Author, AuthorError, CommitContext, LocalIdentity, WriterIdentity};
    use crate::contract::{Entropy, EntropyError, TransactionId};
    use crate::receiver::{EntryScanner, ReceiveError, verify_open_entry};
    use crate::tenant::VerifiedBox;
    use airgraph_wire::codec::decode_strict;
    use std::sync::Arc;
    use std::time::Duration;

    const CONV: [u8; 32] = [6; 32];
    const DEPARTED: u8 = 2;

    fn identity(persona: u8, device: u8) -> LocalIdentity {
        let persona_seed = Secret::new([persona; 32]);
        let device_seed = Secret::new([device; 32]);
        let cert = mint_device_cert(&persona_seed, public_key(&device_seed)).unwrap();
        LocalIdentity {
            persona_seed,
            device_seed,
            cert,
        }
    }

    fn row(local: &LocalIdentity, status: u8, stream: u8) -> WriterRow {
        WriterRow {
            card: Card {
                persona_pub: local.cert.persona_pub,
                h_next: [3; 32],
                pq_fp: [4; 32],
            },
            generation: 1,
            cert: local.cert,
            stream_index: [stream; 16],
            status,
            tip: Some(Tip {
                epoch: 1,
                chain: Secret::new([5; 32]),
            }),
        }
    }

    fn clock(hours: u64) -> FamilyClock {
        FamilyClock::new(hours, 2, 8192).unwrap()
    }

    fn fingerprint(local: &LocalIdentity) -> [u8; 32] {
        author_fingerprint(&local.cert.persona_pub).unwrap()
    }

    fn sign_fields(mut fields: Vec<Value>, device: &Secret<32>) -> Value {
        let signed = sign(device, &encode_canonical(&Value::Array(fields.clone())));
        fields.push(b(&signed));
        Value::Array(fields)
    }

    // Construct real signed bytes independently of the helper under test.
    fn bare(
        generation: u64,
        hours: u64,
        writers: &[WriterRow],
        sharer: &DeviceCert,
        device: &Secret<32>,
    ) -> Value {
        sign_fields(
            vec![
                u(TYPE_BUNDLE),
                b(&CONV),
                Value::Uint(generation),
                b(&[7; 32]),
                Value::Uint(hours),
                Value::Array(writers.iter().map(WriterRow::value).collect()),
                b(&cert_digest(sharer).unwrap()),
                Value::Uint(100),
            ],
            device,
        )
    }

    fn hop(inner: Value, sponsor: &LocalIdentity) -> Value {
        sign_fields(
            vec![u(TYPE_BUNDLE_HOP), inner, sponsor.cert.value()],
            &sponsor.device_seed,
        )
    }

    pub(crate) fn a12_wrapped_bundle(bare: &[u8], hops: usize) -> Vec<u8> {
        a12_wrap(decode_strict(bare).unwrap(), hops, None)
    }

    fn a12_wrap(mut value: Value, hops: usize, bad_hop: Option<usize>) -> Vec<u8> {
        // The C21 fixture uses these seeds. Using its exact cert as sponsor
        // makes every hop add just one signature, not another cert check.
        let sponsor = identity(10, 11);
        for index in 0..hops {
            value = hop(value, &sponsor);
            if bad_hop == Some(index) {
                value = corrupt_signature(value);
            }
        }
        encode_canonical(&value)
    }

    #[test]
    fn a12_direct_import_counts_and_keeps_exact_bare_bytes() {
        use bundle_import_checks::{Counts, measure};

        let signer = identity(10, 11);
        let fp = fingerprint(&signer);
        let bare = encode_canonical(&bare(
            3,
            2,
            &[row(&signer, 0, 5)],
            &signer.cert,
            &signer.device_seed,
        ));
        let mut observed = Vec::new();
        for hops in [0, 1, 2, 4] {
            let bytes = a12_wrapped_bundle(&bare, hops);
            let (result, counts) = measure(|| verify_import_bundle(&bytes, fp, None));
            println!("direct hops={hops} {counts:?}");
            assert_eq!(result.unwrap().encoded(), Some(bare.as_slice()));
            observed.push((hops, counts));
        }
        for (hops, counts) in observed {
            assert_eq!(
                counts,
                Counts {
                    decodes: 1,
                    validations: 1,
                    signatures: hops + 2
                }
            );
        }
    }

    fn corrupt_signature(mut value: Value) -> Value {
        let Value::Array(fields) = &mut value else {
            panic!("expected signed tuple");
        };
        let sig = fields.last_mut().unwrap();
        let mut bytes = sig.fixed::<64>().unwrap();
        bytes[0] ^= 1;
        *sig = b(&bytes);
        value
    }

    #[test]
    fn a12_direct_import_keeps_signed_outcomes_and_error_order() {
        use IdentityError::{Authority, EpochLength, Fingerprint, Signature, Stale, Wire};

        let signer = identity(10, 11);
        let fp = fingerprint(&signer);
        let signed = |generation, hours, epoch| {
            let mut writer = row(&signer, 0, 5);
            writer.tip = Some(writer.tip.as_ref().unwrap().advance(epoch, 1).unwrap());
            bare(
                generation,
                hours,
                &[writer],
                &signer.cert,
                &signer.device_seed,
            )
        };
        let held = verify_import_bundle(&encode_canonical(&signed(2, 2, 2)), fp, None).unwrap();
        let candidate = signed(3, 2, 1);
        let original = encode_canonical(&candidate);
        let mut other_conversation =
            verify_import_bundle(&encode_canonical(&signed(2, 2, 2)), fp, None).unwrap();
        other_conversation.conv_id = [9; 32];
        let established = Knowledge::established(
            CONV,
            Secret::new([8; 32]),
            clock(2),
            [row(&signer, 0, 5), row(&identity(20, 21), 0, 6)],
        )
        .unwrap();

        for hops in 0..=4 {
            let valid = a12_wrap(candidate.clone(), hops, None);
            let bad_bare = a12_wrap(corrupt_signature(candidate.clone()), hops, None);
            let stale = a12_wrap(signed(2, 2, 1), hops, None);
            let wrong_clock = a12_wrap(signed(3, 4, 1), hops, None);
            let stale_bad_bare = a12_wrap(corrupt_signature(signed(2, 2, 1)), hops, None);
            let wrong_clock_bad_bare = a12_wrap(corrupt_signature(signed(3, 4, 1)), hops, None);
            let mut noncanonical = valid.clone();
            let inner = valid
                .windows(original.len())
                .position(|bytes| bytes == original)
                .unwrap();
            // Same bare tuple, but with a non-shortest array head.
            noncanonical.splice(inner..inner + 1, [0x98, 9]);
            let mut trailing = valid.clone();
            trailing.push(0);
            let mut wrong_shape = candidate.clone();
            let Value::Array(fields) = &mut wrong_shape else {
                unreachable!()
            };
            fields.pop();
            let wrong_shape = a12_wrap(wrong_shape, hops, None);

            let check = |bytes: &[u8], fingerprint, prior, expected| {
                let result = verify_import_bundle(bytes, fingerprint, prior);
                assert_eq!(result.as_ref().err().copied(), expected, "hops={hops}");
                if let Ok(imported) = result {
                    assert_eq!(imported.runtime_value(), saved_bundle(&candidate, fp, true));
                    assert_eq!(imported.encoded(), Some(original.as_slice()));
                }
            };
            check(&valid, fp, None, None);
            check(&valid, fp, Some(&held), None);
            check(&valid, [0; 32], None, Some(Fingerprint));
            check(&bad_bare, fp, None, Some(Signature));
            check(&bad_bare, fp, Some(&other_conversation), Some(Authority));
            check(&bad_bare, fp, Some(&established), Some(Authority));
            check(&wrong_clock, fp, Some(&held), Some(EpochLength));
            check(&wrong_clock_bad_bare, fp, Some(&held), Some(EpochLength));
            check(&stale, fp, Some(&held), Some(Stale));
            check(&stale_bad_bare, fp, Some(&held), Some(Stale));
            check(&noncanonical, fp, Some(&held), Some(Wire));
            check(&wrong_shape, fp, Some(&held), Some(Wire));
            check(&trailing, fp, Some(&held), Some(Wire));
            for index in 0..hops {
                let bad = a12_wrap(signed(2, 2, 1), hops, Some(index));
                check(&bad, fp, None, Some(Signature));
                check(&bad, fp, Some(&held), Some(Signature));
            }
        }
    }

    fn saved_bundle(value: &Value, fingerprint: [u8; 32], encoded: bool) -> Value {
        let fields = value.array().unwrap();
        let mut saved = fields[1..6].to_vec();
        saved.push(Value::Array(vec![fields[6].clone(), b(&fingerprint)]));
        saved.push(if encoded {
            b(&encode_canonical(value))
        } else {
            Value::Null
        });
        Value::Array(saved)
    }

    #[test]
    fn a05_rejects_device_keys_at_cert_admission_and_restore() {
        let local = identity(1, 2);
        let mut small_order = [0; 32];
        small_order[0] = 1;
        let mut noncanonical = [255; 32];
        noncanonical[0] = 238;
        noncanonical[31] = 127;
        // Compressed basepoint plus (0, -1): canonical, not small-order, but
        // outside the prime-order subgroup (asserted against Dalek in crypto).
        let mut off_subgroup = [0x99; 32];
        off_subgroup[0] = 0x95;
        for key in [small_order, noncanonical, off_subgroup] {
            let mut writer = row(&local, 0, 5);
            writer.cert.device_pub = key;
            writer.cert.sig = sign(&local.persona_seed, &writer.cert.signed_preimage());
            let cert = writer.cert;
            let bundle = bare(1, 2, &[writer], &cert, &local.device_seed);
            assert_eq!(verify_device_cert(&cert), Err(IdentityError::Signature));
            assert_eq!(
                verify_import_bundle(&encode_canonical(&bundle), fingerprint(&local), None)
                    .unwrap_err(),
                IdentityError::Signature
            );
            assert_eq!(
                Knowledge::restore_runtime(&saved_bundle(&bundle, fingerprint(&local), false))
                    .unwrap_err(),
                IdentityError::Signature
            );
        }
    }

    #[test]
    fn a05_bundle_hops_check_repeated_sponsor_once_and_keep_only_roster_keys() {
        let sharer = identity(1, 2);
        let relay = identity(8, 9);
        let bare = bare(
            1,
            2,
            &[row(&sharer, 0, 5)],
            &sharer.cert,
            &sharer.device_seed,
        );
        for sponsor in [&relay, &sharer] {
            let wrapped = hop(hop(bare.clone(), sponsor), sponsor);
            device_key_checks::watch(sponsor.cert.device_pub);
            let imported =
                verify_import_bundle(&encode_canonical(&wrapped), fingerprint(&sharer), None)
                    .expect("both authentic hops import");
            assert_eq!(
                imported.runtime_value(),
                saved_bundle(&bare, fingerprint(&sharer), true)
            );
            assert_eq!(device_key_checks::count(), 1, "repeated sponsor key checks");
            assert!(imported.admitted_device_key(&sharer.cert).is_some());
            assert!(imported.admitted_device_key(&relay.cert).is_none());
        }
    }

    #[test]
    fn a05_bundle_hops_reject_each_bad_signature_and_a_different_cert_for_the_same_key() {
        let sharer = identity(1, 2);
        let sponsor = identity(8, 9);
        let bare = bare(
            1,
            2,
            &[row(&sharer, 0, 5)],
            &sharer.cert,
            &sharer.device_seed,
        );
        let inner = hop(bare.clone(), &sponsor);
        let mut different_cert = sponsor.cert;
        different_cert.sig[0] ^= 1;
        // Every hop signature is valid in this case, but the inner cert is not
        // the exact cert checked by the outer hop, despite sharing its key.
        let invalid_cert_hop = sign_fields(
            vec![u(TYPE_BUNDLE_HOP), bare, different_cert.value()],
            &sponsor.device_seed,
        );
        for wrapped in [
            corrupt_signature(hop(inner.clone(), &sponsor)),
            hop(corrupt_signature(inner), &sponsor),
            hop(invalid_cert_hop, &sponsor),
        ] {
            assert_eq!(
                verify_import_bundle(&encode_canonical(&wrapped), fingerprint(&sharer), None)
                    .unwrap_err(),
                IdentityError::Signature
            );
        }
    }

    struct FixtureEntropy(u8);

    impl Entropy for FixtureEntropy {
        fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
            self.0 += 1;
            destination.fill(self.0);
            Ok(())
        }
    }

    fn a05_boxes(local: Arc<LocalIdentity>, knowledge: &Knowledge) -> Vec<VerifiedBox> {
        let mut author = Author::new(
            WriterIdentity {
                local,
                stream_index: [5; 16],
            },
            knowledge.writers[0]
                .tip
                .as_ref()
                .unwrap()
                .advance(1, 1)
                .unwrap(),
            None,
            Vec::new(),
        );
        let mut entropy = FixtureEntropy(40);
        (0..3)
            .map(|index| {
                let intent = TransactionId(index * 2 + 1);
                let commit = TransactionId(index * 2 + 2);
                author.reserve_position(vec![42], 1, intent).unwrap();
                author
                    .commit_entry(
                        intent,
                        commit,
                        knowledge,
                        CommitContext {
                            read_depth: 1,
                            timestamp: 100,
                            now: clock(2).boundary(1).unwrap(),
                            ttl: Duration::from_secs(60),
                            maximum_derive: 1,
                        },
                        &mut entropy,
                    )
                    .unwrap();
                author.place_committed(commit).unwrap().boxed
            })
            .collect()
    }

    #[test]
    fn a05_checks_device_key_once_per_admission_and_restore_not_per_signature() {
        let local = Arc::new(identity(1, 2));
        let peer = identity(3, 4);
        let fp = fingerprint(&local);
        let bundle = encode_canonical(&bare(
            1,
            2,
            &[row(&local, 0, 5)],
            &local.cert,
            &local.device_seed,
        ));
        let establish = || {
            Knowledge::established(
                CONV,
                Secret::new([7; 32]),
                clock(2),
                [row(&local, 0, 5), row(&peer, 0, 6)],
            )
        };
        let fixture = establish().unwrap();
        let boxes = a05_boxes(Arc::clone(&local), &fixture);
        let public = local.cert.device_pub;
        let check = |knowledge: &Knowledge| {
            assert_eq!(device_key_checks::count(), 1, "admission");
            for (counter, boxed) in boxes.iter().enumerate() {
                let opened = verify_open_entry(knowledge, boxed, &[1], 0..3, 1).unwrap();
                assert_eq!(opened.signer, public);
                assert_eq!(opened.entries.len(), 1);
                assert_eq!(opened.entries[0].position.counter, counter as u64);
                assert_eq!(opened.entries[0].content().unwrap(), &[42]);
            }
            assert_eq!(device_key_checks::count(), 1, "after six signature checks");
        };
        let import = || verify_import_bundle(&bundle, fp, None);
        let builders: [&dyn Fn() -> Result<Knowledge, IdentityError>; 2] = [&establish, &import];
        for build in builders {
            device_key_checks::watch(public);
            let knowledge = build().unwrap();
            check(&knowledge);

            device_key_checks::watch(public);
            let encoded = knowledge.runtime_value();
            let restored = Knowledge::restore_runtime(&encoded).unwrap();
            assert_eq!(restored.runtime_value(), encoded);
            check(&restored);
        }
    }

    #[test]
    fn a05_public_row_edits_do_not_reuse_admitted_cert_proof() {
        let local = Arc::new(identity(1, 2));
        let peer = identity(3, 4);
        let mut knowledge = Knowledge::established(
            CONV,
            Secret::new([7; 32]),
            clock(2),
            [row(&local, 0, 5), row(&peer, 0, 6)],
        )
        .unwrap();
        let boxes = a05_boxes(Arc::clone(&local), &knowledge);
        let boxed = &boxes[0];
        let frame = boxed.checked_frame().unwrap();
        let stream = knowledge.writers[0].stream_index;

        // Same key, different cert. The full path must still reject, while
        // the scoped probe retains its prior piece-only key authorization.
        knowledge.writers[0].cert.sig[0] ^= 1;
        let changed = knowledge.writers[0].cert;
        assert!(knowledge.admitted_device_key(&changed).is_none());
        assert!(matches!(
            verify_open_entry(&knowledge, boxed, &[1], 0..1, 1),
            Err(ReceiveError::Certificate)
        ));
        let digest = cert_digest(&changed).unwrap();
        device_key_checks::watch(changed.device_pub);
        assert!(
            EntryScanner::probe_row(&knowledge, digest, stream, &frame, &[2], 1)
                .unwrap()
                .is_none()
        );
        assert_eq!(device_key_checks::count(), 0, "no matching seal");
        let mut scanner = EntryScanner::probe_row(&knowledge, digest, stream, &frame, &[1], 1)
            .unwrap()
            .unwrap();
        assert_eq!(
            scanner.advance(1).unwrap().unwrap().entries[0]
                .content()
                .unwrap(),
            &[42]
        );
        assert_eq!(
            device_key_checks::count(),
            1,
            "matched piece uses uncached check"
        );

        // Different, valid certificate: keep the existing PieceSignature
        // verdict rather than verifying the exact same bytes with a stale key.
        knowledge.writers[0].cert = identity(1, 9).cert;
        assert!(matches!(
            verify_open_entry(&knowledge, boxed, &[1], 0..1, 1),
            Err(ReceiveError::PieceSignature)
        ));
    }

    #[test]
    fn signs_with_listed_non_current_device() {
        let sharer = identity(1, 2);
        let writers = [row(&sharer, DEPARTED, 5)];
        let bytes = sign_knowledge_bundle(
            CONV,
            1,
            &Secret::new([7; 32]),
            clock(2),
            &writers,
            &sharer.device_seed,
            100,
        )
        .expect("listed departed device can sign a bare bundle");
        let expected = bare(1, 2, &writers, &sharer.cert, &sharer.device_seed);
        assert_eq!(bytes, encode_canonical(&expected));
    }

    #[test]
    fn imports_bare_and_nested_non_current_sharer() {
        let sharer = identity(1, 2);
        let writers = [row(&sharer, DEPARTED, 5)];
        let bare = bare(1, 2, &writers, &sharer.cert, &sharer.device_seed);
        let wrapped = hop(hop(bare.clone(), &identity(8, 9)), &identity(10, 11));
        for value in [&bare, &wrapped] {
            let imported =
                verify_import_bundle(&encode_canonical(value), fingerprint(&sharer), None)
                    .expect("authentic departed sharer imports");
            assert_eq!(
                imported.runtime_value(),
                saved_bundle(&bare, fingerprint(&sharer), true)
            );
        }
    }

    #[test]
    fn restores_non_current_sharer_before_and_after_retiring_original_bytes() {
        let sharer = identity(1, 2);
        let writers = [row(&sharer, DEPARTED, 5)];
        let value = bare(1, 2, &writers, &sharer.cert, &sharer.device_seed);
        let saved = saved_bundle(&value, fingerprint(&sharer), true);
        let mut restored =
            Knowledge::restore_runtime(&saved).expect("signed departed sharer restores");
        assert_eq!(restored.runtime_value(), saved);
        let later = restored.clock.boundary(1000).unwrap();
        assert!(restored.advance_clock(later, 1).unwrap());
        assert!(restored.encoded().is_none());
        let retired = restored.runtime_value();
        let restored = Knowledge::restore_runtime(&retired)
            .expect("departed provenance restores without retired bytes");
        assert_eq!(restored.runtime_value(), retired);
        assert_eq!(restored.writers[0].tip.as_ref().unwrap().epoch, 2);
    }

    #[test]
    fn rejects_unlisted_digest_wrong_key_fingerprint_and_invalid_rows() {
        let sharer = identity(1, 2);
        let other_device = identity(1, 8);
        let foreign_cert = identity(9, 2); // Same key; different (unlisted) cert.
        let writers = [row(&sharer, 0, 5), row(&other_device, 0, 6)];
        let fp = fingerprint(&sharer);
        let good = bare(1, 2, &writers, &sharer.cert, &sharer.device_seed);
        let mut invalid = row(&sharer, 0, 5);
        invalid.cert.sig[0] ^= 1;
        let absent = bare(1, 2, &[], &sharer.cert, &sharer.device_seed);
        let wrong_cert = bare(1, 2, &writers, &foreign_cert.cert, &sharer.device_seed);
        let invalid_status = bare(
            1,
            2,
            &[row(&sharer, 6, 5)],
            &sharer.cert,
            &sharer.device_seed,
        );
        for (value, expected_fp, error) in [
            (absent.clone(), fp, IdentityError::Authority),
            (wrong_cert.clone(), fp, IdentityError::Authority),
            (
                bare(1, 2, &writers, &other_device.cert, &sharer.device_seed),
                fp,
                IdentityError::Signature,
            ),
            (
                good.clone(),
                fingerprint(&foreign_cert),
                IdentityError::Fingerprint,
            ),
            (
                bare(1, 2, &[invalid], &sharer.cert, &sharer.device_seed),
                fp,
                IdentityError::Signature,
            ),
            (
                bare(
                    1,
                    2,
                    &[row(&sharer, 0, 5), row(&other_device, 0, 5)],
                    &sharer.cert,
                    &sharer.device_seed,
                ),
                fp,
                IdentityError::ConflictingRow,
            ),
            (invalid_status.clone(), fp, IdentityError::Wire),
        ] {
            assert_eq!(
                verify_import_bundle(&encode_canonical(&value), expected_fp, None).unwrap_err(),
                error
            );
        }
        for value in [&absent, &wrong_cert, &invalid_status] {
            assert_eq!(
                Knowledge::restore_runtime(&saved_bundle(value, fp, false)).unwrap_err(),
                IdentityError::Authority
            );
        }
        assert_eq!(
            Knowledge::restore_runtime(&saved_bundle(&good, fingerprint(&foreign_cert), false))
                .unwrap_err(),
            IdentityError::Fingerprint
        );
        assert_eq!(
            sign_knowledge_bundle(
                CONV,
                1,
                &Secret::new([7; 32]),
                clock(2),
                &writers,
                &Secret::new([12; 32]),
                100
            )
            .unwrap_err(),
            IdentityError::Authority
        );
    }

    #[test]
    fn rejects_corrupted_bare_and_each_corrupted_hop() {
        let sharer = identity(1, 2);
        let sponsor = identity(8, 9);
        let bare = bare(
            1,
            2,
            &[row(&sharer, 0, 5)],
            &sharer.cert,
            &sharer.device_seed,
        );
        let bad_bare = corrupt_signature(bare.clone());
        let one_hop = hop(bare, &sponsor);
        for value in [
            bad_bare.clone(),
            hop(bad_bare.clone(), &sponsor),
            hop(corrupt_signature(one_hop.clone()), &identity(10, 11)),
            corrupt_signature(hop(one_hop, &identity(10, 11))),
        ] {
            assert_eq!(
                verify_import_bundle(&encode_canonical(&value), fingerprint(&sharer), None)
                    .unwrap_err(),
                IdentityError::Signature
            );
        }
        assert_eq!(
            Knowledge::restore_runtime(&saved_bundle(&bad_bare, fingerprint(&sharer), true))
                .unwrap_err(),
            IdentityError::Signature
        );
    }

    #[test]
    fn held_clock_and_generation_guard_a_newer_signed_earlier_tip() {
        let sharer = identity(1, 2);
        let fp = fingerprint(&sharer);
        let mut writer = row(&sharer, 0, 5);
        writer.tip = Some(writer.tip.as_ref().unwrap().advance(2, 1).unwrap());
        let held_bundle = bare(2, 2, &[writer], &sharer.cert, &sharer.device_seed);
        let held = verify_import_bundle(&encode_canonical(&held_bundle), fp, None).unwrap();
        assert_eq!(held.generation, 2);
        assert_eq!(held.writers[0].tip.as_ref().unwrap().epoch, 2);
        for (generation, hours, error) in [
            (3, 4, IdentityError::EpochLength),
            (1, 2, IdentityError::Stale),
            (2, 2, IdentityError::Stale),
        ] {
            let candidate = bare(
                generation,
                hours,
                &[row(&sharer, DEPARTED, 5)],
                &sharer.cert,
                &sharer.device_seed,
            );
            assert_eq!(
                verify_import_bundle(&encode_canonical(&candidate), fp, Some(&held)).unwrap_err(),
                error
            );
        }
        // SPEC 3.14 and 4906-4908: the earlier state is a signed grant, not
        // a backwards derivation. A matching-clock newer generation installs it.
        let writer = row(&sharer, DEPARTED, 5);
        let offered_tip = writer.tip.as_ref().unwrap().value();
        let candidate = bare(3, 2, &[writer], &sharer.cert, &sharer.device_seed);
        let bytes = encode_canonical(&candidate);
        let offered = verify_import_bundle(&bytes, fp, None).unwrap();
        assert_eq!(offered.writers[0].tip.as_ref().unwrap().epoch, 1);
        assert_eq!(offered.writers[0].cert, held.writers[0].cert);
        let imported = verify_import_bundle(&bytes, fp, Some(&held))
            .expect("G3's signed tip 1 must replace G2's tip 2 on the same clock");
        assert_eq!(imported.generation, 3);
        assert_eq!(
            imported.writers[0].tip.as_ref().unwrap().value(),
            offered_tip
        );
        assert_eq!(imported.runtime_value(), saved_bundle(&candidate, fp, true));
    }

    struct NoEntropy;

    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
            panic!("departed stream must not reach authoring entropy");
        }
    }

    #[test]
    fn rejects_ordinary_entry_authoring_for_departed_row() {
        let sharer = identity(1, 2);
        // A current co-signer authenticates this roster even before C20.
        let current = identity(8, 9);
        let writers = [row(&sharer, DEPARTED, 5), row(&current, 0, 6)];
        let signed = bare(1, 2, &writers, &current.cert, &current.device_seed);
        let knowledge =
            verify_import_bundle(&encode_canonical(&signed), fingerprint(&current), None).unwrap();
        let mut author = Author::new(
            WriterIdentity {
                local: Arc::new(sharer),
                stream_index: [5; 16],
            },
            writers[0].tip.as_ref().unwrap().advance(1, 1).unwrap(),
            None,
            Vec::new(),
        );
        assert_eq!(
            author.identity.validate(&knowledge),
            Err(AuthorError::Authority)
        );
        author
            .reserve_position(vec![7], 1, TransactionId(1))
            .unwrap();
        assert_eq!(
            author.commit_entry(
                TransactionId(1),
                TransactionId(2),
                &knowledge,
                CommitContext {
                    read_depth: 1,
                    timestamp: 100,
                    now: clock(2).boundary(1).unwrap(),
                    ttl: Duration::from_secs(60),
                    maximum_derive: 1,
                },
                &mut NoEntropy
            ),
            Err(AuthorError::Authority),
        );
    }
}
