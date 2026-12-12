//! Real device certificates and signed read capability import. No enrollment is
//! conferred by a bundle, even when the listener happens to have another cert.
use crate::clock::FamilyClock;
use crate::contract::WallTime;
use crate::stream::{Tip, erase_value};
use airgraph_crypto::digest::hash_canonical;
use airgraph_crypto::persona::PersonaPublic;
use airgraph_crypto::sign::{public_key, sign, verify_strict};
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::{Value, WireError, decode_strict, encode_canonical};
use airgraph_wire::schema::{Card, DeviceCert, b, tuple, u, validate_object};
use airgraph_wire::v0::{TYPE_BUNDLE, TYPE_BUNDLE_HOP};
use std::ops::RangeInclusive;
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
    fn parse(value: &Value) -> Result<Self, IdentityError> {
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
        verify_device_cert(&cert)?;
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
        validate_established_rows(&writers)?;
        Ok(Self {
            conv_id,
            generation: 0,
            secret,
            clock,
            writers: Vec::from(writers),
            origin: Origin::Established,
        })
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
    pub fn row(&self, cert: &[u8; 32]) -> Option<&WriterRow> {
        self.writers
            .iter()
            .find(|row| cert_digest(&row.cert).ok().as_ref() == Some(cert))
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
        let writers = fields[4]
            .array()?
            .iter()
            .map(WriterRow::parse)
            .collect::<Result<Vec<_>, _>>()?;
        validate_rows(&writers)?;
        let origin = if fields[5] == Value::Null {
            if fields[6] != Value::Null || fields[1].uint()? != 0 {
                return Err(IdentityError::Authority);
            }
            validate_established_rows(&writers)?;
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
        let knowledge = Self {
            conv_id: fields[0].fixed()?,
            generation: fields[1].uint()?,
            secret: Secret::new(fields[2].fixed()?),
            clock,
            writers,
            origin,
        };
        if let (Some(bytes), Some(fingerprint)) =
            (knowledge.encoded(), knowledge.bundle_fingerprint())
        {
            let original = verify_import_bundle(bytes, fingerprint, None)?;
            let mut original_fields = Value::Array(original.runtime_fields());
            let mut saved_fields = Value::Array(knowledge.runtime_fields());
            let equal = original_fields == saved_fields;
            erase_value(&mut original_fields);
            erase_value(&mut saved_fields);
            if !equal {
                return Err(IdentityError::Authority);
            }
        }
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

fn validate_established_rows(writers: &[WriterRow]) -> Result<(), IdentityError> {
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
        verify_device_cert(&row.cert)?;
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
    PersonaPublic::from_ed25519(&cert.persona_pub)?;
    PersonaPublic::from_ed25519(&cert.device_pub)?;
    verify_strict(&cert.persona_pub, &cert.signed_preimage(), &cert.sig)?;
    Ok(())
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
    let mut value = decode_strict(bytes)?;
    let result = verify_bundle_value(&value, bytes, expected_fingerprint, held);
    erase_value(&mut value);
    result
}

fn verify_bundle_value(
    value: &Value,
    bytes: &[u8],
    expected_fingerprint: [u8; 32],
    held: Option<&Knowledge>,
) -> Result<Knowledge, IdentityError> {
    let tag = validate_object(value)?;
    if tag == TYPE_BUNDLE_HOP {
        let fields = value.array()?;
        let sponsor = DeviceCert::from_value(&fields[2])?;
        verify_device_cert(&sponsor)?;
        let preimage = bundle_preimage(fields);
        verify_strict(&sponsor.device_pub, &preimage, &fields[3].fixed()?)?;
        let inner = Zeroizing::new(encode_canonical(&fields[1]));
        return verify_import_bundle(&inner, expected_fingerprint, held);
    }
    if tag != TYPE_BUNDLE {
        return Err(IdentityError::Wire);
    }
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
    }
    let writers: Vec<_> = fields[5]
        .array()?
        .iter()
        .map(WriterRow::parse)
        .collect::<Result<_, _>>()?;
    validate_rows(&writers)?;
    let sharer = fields[6].fixed()?;
    let signer = bare_bundle_sharer(&writers, sharer, expected_fingerprint)?;
    verify_strict(
        &signer.cert.device_pub,
        &bundle_preimage(fields),
        &fields[8].fixed()?,
    )?;
    Ok(Knowledge {
        conv_id,
        generation,
        secret: Secret::new(fields[3].fixed()?),
        clock,
        writers,
        origin: Origin::Bundle {
            sharer,
            fingerprint: expected_fingerprint,
            encoded: Some(Zeroizing::new(bytes.to_vec())),
        },
    })
}

fn bundle_preimage(fields: &[Value]) -> Zeroizing<Vec<u8>> {
    let mut value = Value::Array(fields[..fields.len() - 1].to_vec());
    let bytes = Zeroizing::new(encode_canonical(&value));
    erase_value(&mut value);
    bytes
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
mod p3_bundle_sharer {
    use super::*;
    use crate::author::{Author, AuthorError, CommitContext, LocalIdentity, WriterIdentity};
    use crate::contract::{Entropy, EntropyError, TransactionId};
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
