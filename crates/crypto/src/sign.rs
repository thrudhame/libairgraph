//! Ed25519 over exact caller-selected preimage bytes, without implicit hashing.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

use crate::{CryptoError, Secret};

pub fn public_key(seed: &Secret<32>) -> [u8; 32] {
    SigningKey::from_bytes(seed.as_bytes())
        .verifying_key()
        .to_bytes()
}

pub fn sign(seed: &Secret<32>, message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed.as_bytes())
        .sign(message)
        .to_bytes()
}

/// Canonical, on-curve, prime-subgroup and non-small-order point validation.
pub(crate) fn checked_edwards(bytes: &[u8; 32]) -> Result<EdwardsPoint, CryptoError> {
    let point = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or(CryptoError::InvalidPoint)?;
    if point.compress().to_bytes() != *bytes || point.is_small_order() || !point.is_torsion_free() {
        return Err(CryptoError::InvalidPoint);
    }
    Ok(point)
}

pub fn verify_strict(
    public: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    CheckedVerifyingKey::from_bytes(public)?.verify_strict(message, signature)
}

/// A fully checked Ed25519 public key for repeated strict verification.
#[derive(Debug, Clone, Copy)]
pub struct CheckedVerifyingKey(VerifyingKey);

impl CheckedVerifyingKey {
    pub fn from_bytes(public: &[u8; 32]) -> Result<Self, CryptoError> {
        let point = checked_edwards(public).map_err(|_| CryptoError::InvalidSignature)?;
        // The point constructor compresses but does not decompress. The full
        // check above established that its canonical encoding is exactly public.
        Ok(Self(VerifyingKey::from(point)))
    }

    pub fn verify_strict(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError> {
        self.0
            .verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject_changed_message() {
        let seed = Secret::new([42; 32]);
        let key = public_key(&seed);
        let signature = sign(&seed, b"message");
        verify_strict(&key, b"message", &signature).unwrap();
        assert_eq!(
            verify_strict(&key, b"other", &signature),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn point_check_rejects_identity_and_noncanonical_identity() {
        let mut identity = [0; 32];
        identity[0] = 1;
        assert!(checked_edwards(&identity).is_err());
        let mut noncanonical = [255; 32];
        noncanonical[0] = 238;
        noncanonical[31] = 127;
        assert!(checked_edwards(&noncanonical).is_err());
    }

    #[test]
    fn strict_signature_acceptance_for_raw_and_checked_keys() {
        use airgraph_wire::schema::{BoxFrame, Placement, derive_box_geometry};
        use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};

        let seed = Secret::new([42; 32]);
        let key = public_key(&seed);
        let other = public_key(&Secret::new([43; 32]));
        let wire = vec![8; derive_box_geometry().unwrap().wire_piece_bytes];
        let sig = sign(&seed, &wire);
        let mut noncanonical_s = sig;
        noncanonical_s[63] |= 0x80;
        let mut small_order = [0; 32];
        small_order[0] = 1;
        let mut noncanonical = [255; 32];
        noncanonical[0] = 238;
        noncanonical[31] = 127;
        let off_subgroup = ED25519_BASEPOINT_POINT + EIGHT_TORSION[4];
        assert!(!off_subgroup.is_small_order() && !off_subgroup.is_torsion_free());
        let mut off_subgroup_bytes = [0x99; 32];
        off_subgroup_bytes[0] = 0x95;
        assert_eq!(off_subgroup.compress().to_bytes(), off_subgroup_bytes);

        let mut changed_wire = wire.clone();
        changed_wire[0] ^= 1;
        let placement = Placement::new([0; 32], 1).unwrap();
        for (case, public, message, signature, valid) in [
            ("valid", key, &wire, sig, true),
            ("other key", other, &wire, sig, false),
            ("changed message", key, &changed_wire, sig, false),
            ("small-order key", small_order, &wire, sig, false),
            ("noncanonical key", noncanonical, &wire, sig, false),
            ("off-subgroup key", off_subgroup_bytes, &wire, sig, false),
            ("bad signature", key, &wire, [0; 64], false),
            ("noncanonical S", key, &wire, noncanonical_s, false),
        ] {
            let expected = if valid {
                Ok(())
            } else {
                Err(CryptoError::InvalidSignature)
            };
            assert_eq!(
                verify_strict(&public, message, &signature),
                expected,
                "raw: {case}"
            );
            assert_eq!(
                CheckedVerifyingKey::from_bytes(&public)
                    .and_then(|key| key.verify_strict(message, &signature)),
                expected,
                "checked: {case}"
            );
            let mut frame = BoxFrame {
                outer_key: public,
                outer_sig: signature,
                placement,
                proof: [0; airgraph_wire::v0::PROOF_BYTES],
                wire_piece: message.clone(),
            };
            let expected = if valid {
                frame.proof = crate::digest::mine_outer_postage(&frame).unwrap();
                Ok(crate::digest::hash_raw(message))
            } else {
                Err(CryptoError::InvalidSignature)
            };
            assert_eq!(
                crate::digest::verify_outer_postage(&frame, &placement),
                expected,
                "outer: {case}"
            );
        }
    }
}
