//! X25519 with explicit ephemeral operands and all-zero rejection.
//!
//! The type distinction prevents a persona/persona agreement API. Imported
//! ephemeral bytes are assertions of peer role, not cryptographic proof of it.

use subtle::ConstantTimeEq;

use crate::{CryptoError, Secret, fill_random};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EphemeralPublic([u8; 32]);

impl EphemeralPublic {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Reject points that cannot contribute to a clamped X25519 agreement.
    /// The probe scalar is public; actual agreements also check the result.
    pub fn validate(&self) -> Result<(), CryptoError> {
        checked_agreement(&[0; 32], &self.0).map(drop)
    }
}

#[derive(Debug)]
pub struct EphemeralSecret(Secret<32>);

impl EphemeralSecret {
    /// Import only a key whose protocol role is ephemeral, never a persona key.
    pub fn from_bytes(bytes: Secret<32>) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = Secret::new([0; 32]);
        fill_random(bytes.0.as_mut())?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn public_key(&self) -> EphemeralPublic {
        EphemeralPublic(
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*self.as_bytes()))
                .to_bytes(),
        )
    }

    pub fn agree_ephemeral(&self, peer: &EphemeralPublic) -> Result<Secret<32>, CryptoError> {
        checked_agreement(self.as_bytes(), peer.as_bytes())
    }

    pub fn agree_persona(
        &self,
        peer: &crate::persona::PersonaPublic,
    ) -> Result<Secret<32>, CryptoError> {
        checked_agreement(self.as_bytes(), peer.x25519_bytes())
    }
}

pub(crate) fn checked_agreement(
    secret: &[u8; 32],
    public: &[u8; 32],
) -> Result<Secret<32>, CryptoError> {
    let secret = x25519_dalek::StaticSecret::from(*secret);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*public));
    if bool::from(shared.as_bytes().ct_eq(&[0; 32])) {
        return Err(CryptoError::InvalidPoint);
    }
    Ok(Secret::new(shared.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_dh_is_symmetric_and_rejects_zero() {
        let a = EphemeralSecret::from_bytes(Secret::new([1; 32]));
        let b = EphemeralSecret::from_bytes(Secret::new([2; 32]));
        assert_eq!(
            a.agree_ephemeral(&b.public_key()).unwrap().as_bytes(),
            b.agree_ephemeral(&a.public_key()).unwrap().as_bytes()
        );
        assert!(
            a.agree_ephemeral(&EphemeralPublic::from_bytes([0; 32]))
                .is_err()
        );
        assert_eq!(EphemeralPublic::from_bytes([3; 32]).as_bytes(), &[3; 32]);
    }

    #[test]
    fn rejects_unusable_public_keys_at_admission() {
        let mut one = [0; 32];
        one[0] = 1;
        for unusable in [[0; 32], one] {
            assert!(EphemeralPublic::from_bytes(unusable).validate().is_err());
        }
        let private = EphemeralSecret::from_bytes(Secret::new([1; 32]));
        private.public_key().validate().unwrap();
    }

    #[test]
    fn os_generated_ephemeral_can_contribute_to_agreement() {
        let generated = EphemeralSecret::generate().unwrap();
        let other = EphemeralSecret::from_bytes(Secret::new([5; 32]));
        assert_eq!(
            generated
                .agree_ephemeral(&other.public_key())
                .unwrap()
                .as_bytes(),
            other
                .agree_ephemeral(&generated.public_key())
                .unwrap()
                .as_bytes()
        );
    }
}
