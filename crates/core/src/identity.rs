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
            let signer = writers
                .iter()
                .find(|row| cert_digest(&row.cert).ok() == Some(sharer) && row.current_writer())
                .ok_or(IdentityError::Authority)?;
            if author_fingerprint(&signer.card.persona_pub)? != fingerprint {
                return Err(IdentityError::Fingerprint);
            }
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
    if let Some(held) = held {
        for row in &writers {
            if let Some(previous) = held.row(&cert_digest(&row.cert)?)
                && let (Some(old), Some(new)) = (&previous.tip, &row.tip)
                && new.epoch < old.epoch
            {
                return Err(IdentityError::Stale);
            }
        }
    }
    let sharer = fields[6].fixed()?;
    let signer = writers
        .iter()
        .find(|row| cert_digest(&row.cert).ok() == Some(sharer) && row.current_writer())
        .ok_or(IdentityError::Authority)?;
    if author_fingerprint(&signer.card.persona_pub)? != expected_fingerprint {
        return Err(IdentityError::Fingerprint);
    }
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

/// Authoring helper, not a listener grant of authority. The signing seed must
/// match a current writer row before a genuine bundle can be produced.
pub fn sign_knowledge_bundle(
    conv_id: [u8; 32],
    generation: u64,
    secret: &Secret<32>,
    clock: FamilyClock,
    writers: &[WriterRow],
    device: &Secret<32>,
    timestamp: u64,
) -> Result<Vec<u8>, IdentityError> {
    let signer = writers
        .iter()
        .find(|row| row.cert.device_pub == public_key(device) && row.current_writer())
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
