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
    checked_edwards(public).map_err(|_| CryptoError::InvalidSignature)?;
    let key = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::InvalidSignature)?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
        .map_err(|_| CryptoError::InvalidSignature)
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
}
