//! Vault creation stretch and validated Ed25519-to-X25519 persona conversion.

use airgraph_wire::codec::Value;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::agreement::{EphemeralPublic, checked_agreement};
use crate::digest::{derive32, erase_value};
use crate::sign::checked_edwards;
use crate::{CryptoError, Secret};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonaPublic {
    edwards: [u8; 32],
    montgomery: [u8; 32],
}

impl PersonaPublic {
    pub fn from_ed25519(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        Ok(Self {
            edwards: *bytes,
            montgomery: persona_to_x25519(bytes)?,
        })
    }

    pub fn ed25519_bytes(&self) -> &[u8; 32] {
        &self.edwards
    }
    pub fn x25519_bytes(&self) -> &[u8; 32] {
        &self.montgomery
    }
}

pub fn persona_to_x25519(public: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    Ok(checked_edwards(public)?.to_montgomery().to_bytes())
}

/// SHA-512 expansion of the Ed25519 seed, then RFC 7748 clamping.
pub fn persona_private_x25519(seed: &Secret<32>) -> Secret<32> {
    let mut expanded = Sha512::digest(seed.as_bytes());
    let mut private = Zeroizing::new([0; 32]);
    private.copy_from_slice(&expanded[..32]);
    expanded.as_mut_slice().zeroize();
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    Secret::new(*private)
}

/// Persona secret can meet only a peer explicitly identified as ephemeral.
pub fn agree_persona_ephemeral(
    seed: &Secret<32>,
    ephemeral: &EphemeralPublic,
) -> Result<Secret<32>, CryptoError> {
    checked_agreement(
        persona_private_x25519(seed).as_bytes(),
        ephemeral.as_bytes(),
    )
}

pub fn derive_persona(
    stretched_seed: &Secret<32>,
    generation: u64,
) -> Result<Secret<32>, CryptoError> {
    if generation == 0 {
        return Err(CryptoError::InvalidEncoding);
    }
    let mut input = Value::Array(vec![
        Value::Bytes(stretched_seed.as_bytes().to_vec()),
        Value::Uint(generation),
    ]);
    let result = derive32("airgraph:persona:v0", &input);
    erase_value(&mut input);
    result
}

/// M1 vault-format Argon2id v19: m=65536 KiB, t=3, p=1, 32-byte output.
/// Call ONCE at creation, after durably choosing a random 16-byte salt. This
/// function does not write a vault, generate the salt, or calibrate POW_INNER.
pub fn stretch_seed_once(
    seed: &[u8],
    persisted_salt: &[u8; 16],
) -> Result<Secret<32>, CryptoError> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| CryptoError::Derivation)?;
    stretch_with_params(seed, persisted_salt, params, None, &[])
}

fn stretch_with_params(
    seed: &[u8],
    salt: &[u8],
    params: Params,
    secret: Option<&[u8]>,
    associated_data: &[u8],
) -> Result<Secret<32>, CryptoError> {
    let mut builder = argon2::ParamsBuilder::new();
    builder
        .m_cost(params.m_cost())
        .t_cost(params.t_cost())
        .p_cost(params.p_cost())
        .output_len(32);
    if !associated_data.is_empty() {
        builder.data(
            argon2::AssociatedData::new(associated_data).map_err(|_| CryptoError::Derivation)?,
        );
    }
    let params = builder.build().map_err(|_| CryptoError::Derivation)?;
    let mut memory = Zeroizing::new(vec![Block::new(); params.block_count()]);
    let argon = match secret {
        Some(secret) => {
            Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        }
        None => Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params)),
    }
    .map_err(|_| CryptoError::Derivation)?;
    let mut output = Zeroizing::new([0; 32]);
    argon
        .hash_password_into_with_memory(seed, salt, output.as_mut(), memory.as_mut_slice())
        .map_err(|_| CryptoError::Derivation)?;
    Ok(Secret::new(*output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_public_conversion_agree() {
        let seed = Secret::new([42; 32]);
        let public = crate::sign::public_key(&seed);
        let persona = PersonaPublic::from_ed25519(&public).unwrap();
        assert_eq!(persona.ed25519_bytes(), &public);
        let ephemeral = crate::agreement::EphemeralSecret::from_bytes(Secret::new([3; 32]));
        assert_eq!(
            ephemeral.agree_persona(&persona).unwrap().as_bytes(),
            agree_persona_ephemeral(&seed, &ephemeral.public_key())
                .unwrap()
                .as_bytes()
        );
        assert!(persona_to_x25519(&[0; 32]).is_err());
    }

    #[test]
    fn persona_generation_zero_is_not_a_generation() {
        assert!(derive_persona(&Secret::new([1; 32]), 0).is_err());
        assert_ne!(
            derive_persona(&Secret::new([1; 32]), 1).unwrap().as_bytes(),
            derive_persona(&Secret::new([1; 32]), 2).unwrap().as_bytes()
        );
    }

    #[test]
    fn rfc9106_section_5_3_argon2id() {
        let params = Params::new(32, 3, 4, Some(32)).unwrap();
        let output =
            stretch_with_params(&[1; 32], &[2; 16], params, Some(&[3; 8]), &[4; 12]).unwrap();
        let expected = [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ];
        assert_eq!(output.as_bytes(), &expected);
    }

    #[test]
    fn vault_stretch_binds_persisted_salt() {
        let a = stretch_seed_once(b"vault seed", &[2; 16]).unwrap();
        let b = stretch_seed_once(b"vault seed", &[3; 16]).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}
