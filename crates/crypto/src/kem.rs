//! FIPS 203 ML-KEM-768 with checked public keys and silent authenticated open.

use airgraph_wire::codec::Value;
use ml_kem::{Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport};
use zeroize::{Zeroize, Zeroizing};

use crate::digest::{derive64, erase_value, hash_canonical};
use crate::{CryptoError, Secret, SecretBytes, fill_random};

/// Regenerable private companion. Only the seed is retained between operations.
#[derive(Debug)]
pub struct PqCompanion {
    seed: Secret<64>,
    public: [u8; 1184],
}

impl PqCompanion {
    /// SPEC's deterministic 64-byte seed regeneration, not a production RNG.
    pub fn from_seed(seed: Secret<64>) -> Self {
        let key = DecapsulationKey768::from_seed((*seed.as_bytes()).into());
        Self {
            public: key.encapsulation_key().to_bytes().into(),
            seed,
        }
    }

    pub fn public_key(&self) -> &[u8; 1184] {
        &self.public
    }

    pub fn fingerprint(&self) -> Result<[u8; 32], CryptoError> {
        pq_fingerprint(&self.public)
    }
}

/// SPEC 2.7/5.3 fingerprint for a persona's ML-KEM-768 public key.
pub fn pq_fingerprint(public: &[u8; 1184]) -> Result<[u8; 32], CryptoError> {
    hash_canonical(&Value::Array(vec![
        Value::Text("airgraph:pq-fp:v0".into()),
        Value::Bytes(public.to_vec()),
    ]))
}

pub fn derive_pq_companion(persona_seed: &Secret<32>) -> Result<PqCompanion, CryptoError> {
    let mut value = Value::Array(vec![Value::Bytes(persona_seed.as_bytes().to_vec())]);
    let seed = derive64("airgraph:pq-persona:v0", &value);
    erase_value(&mut value);
    Ok(PqCompanion::from_seed(seed?))
}

/// Successful construction includes FIPS 203 section 7.2's modulus check.
pub struct CheckedEncapsulationKey(EncapsulationKey768);

impl CheckedEncapsulationKey {
    pub fn parse(bytes: &[u8]) -> Result<Self, CryptoError> {
        let encoded = ml_kem::Key::<EncapsulationKey768>::try_from(bytes)
            .map_err(|_| CryptoError::InvalidKey)?;
        EncapsulationKey768::new(&encoded)
            .map(Self)
            .map_err(|_| CryptoError::InvalidKey)
    }

    pub fn encapsulate(&self) -> Result<Encapsulation, CryptoError> {
        let mut randomness = Zeroizing::new([0; 32]);
        fill_random(randomness.as_mut())?;
        Ok(encapsulate_with_random(self, &randomness))
    }

    /// Encapsulate with one fresh, uniformly random input from the caller.
    pub fn encapsulate_with_entropy(&self, entropy: &Secret<32>) -> Encapsulation {
        encapsulate_with_random(self, entropy.as_bytes())
    }
}

impl std::fmt::Debug for CheckedEncapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CheckedEncapsulationKey(ML-KEM-768)")
    }
}

#[derive(Debug)]
pub struct Encapsulation {
    pub ciphertext: [u8; 1088],
    pub shared_secret: Secret<32>,
}

fn encapsulate_with_random(key: &CheckedEncapsulationKey, randomness: &[u8; 32]) -> Encapsulation {
    let mut m = ml_kem::B32::from(*randomness);
    let (ciphertext, mut shared) = key.0.encapsulate_deterministic(&m);
    let result = Encapsulation {
        ciphertext: ciphertext.into(),
        shared_secret: Secret::new(shared.into()),
    };
    m.as_mut_slice().zeroize();
    shared.as_mut_slice().zeroize();
    result
}

fn decapsulate_candidate(key: &PqCompanion, ciphertext: &[u8]) -> Result<Secret<32>, CryptoError> {
    let encoded = ml_kem::ml_kem_768::Ciphertext::try_from(ciphertext)
        .map_err(|_| CryptoError::Authentication)?;
    let private = DecapsulationKey768::from_seed((*key.seed.as_bytes()).into());
    // FIPS 203 implicit rejection stays inside the provider. It is deliberately
    // not classified as a distinct outcome or returned as an authentication fact.
    let mut shared = private.decapsulate(&encoded);
    let result = Secret::new(shared.into());
    shared.as_mut_slice().zeroize();
    Ok(result)
}

/// The callback must derive the SPEC context-bound seal key and authenticate
/// the payload using that key. It must not publish the candidate KEM secret.
/// Both malformed ciphertexts and implicit rejection end as Authentication;
/// there is no raw public decapsulate API, KEM-failure event or downgrade path.
pub fn decapsulate_authenticated_open(
    key: &PqCompanion,
    ciphertext: &[u8],
    open: impl FnOnce(&Secret<32>) -> Result<SecretBytes, CryptoError>,
) -> Result<SecretBytes, CryptoError> {
    let shared = decapsulate_candidate(key, ciphertext)?;
    open(&shared).map_err(|_| CryptoError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_regeneration_checked_key_and_authenticated_rejection() {
        let a = PqCompanion::from_seed(Secret::new([3; 64]));
        let b = PqCompanion::from_seed(Secret::new([3; 64]));
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
        let key = CheckedEncapsulationKey::parse(a.public_key()).unwrap();
        let encapsulated = encapsulate_with_random(&key, &[9; 32]);
        let sealed = crate::aead::aead_seal(
            &encapsulated.shared_secret,
            &[4; 24],
            b"binding",
            b"payload",
        )
        .unwrap();
        let opened = decapsulate_authenticated_open(&a, &encapsulated.ciphertext, |shared| {
            crate::aead::aead_open(shared, b"binding", &sealed)
        })
        .unwrap();
        assert_eq!(opened.as_slice(), b"payload");
        let mut corrupt = encapsulated.ciphertext;
        corrupt[0] ^= 1;
        let rejected = decapsulate_authenticated_open(&a, &corrupt, |shared| {
            crate::aead::aead_open(shared, b"binding", &sealed)
        });
        assert_eq!(rejected.unwrap_err(), CryptoError::Authentication);
        let malformed = decapsulate_authenticated_open(&a, &corrupt[..1087], |shared| {
            crate::aead::aead_open(shared, b"binding", &sealed)
        });
        assert_eq!(malformed.unwrap_err(), CryptoError::Authentication);
        let wrong_key = PqCompanion::from_seed(Secret::new([4; 64]));
        assert_eq!(
            decapsulate_authenticated_open(&wrong_key, &encapsulated.ciphertext, |shared| {
                crate::aead::aead_open(shared, b"binding", &sealed)
            })
            .unwrap_err(),
            CryptoError::Authentication
        );
        assert_eq!(
            decapsulate_authenticated_open(&a, &encapsulated.ciphertext, |shared| {
                crate::aead::aead_open(shared, b"wrong aad", &sealed)
            })
            .unwrap_err(),
            CryptoError::Authentication
        );
        let fresh = key.encapsulate().unwrap();
        let fresh_sealed =
            crate::aead::aead_seal(&fresh.shared_secret, &[5; 24], b"binding", b"fresh").unwrap();
        assert_eq!(
            decapsulate_authenticated_open(&a, &fresh.ciphertext, |shared| crate::aead::aead_open(
                shared,
                b"binding",
                &fresh_sealed
            ))
            .unwrap()
            .as_slice(),
            b"fresh"
        );
        assert!(derive_pq_companion(&Secret::new([5; 32])).is_ok());
    }

    #[test]
    fn rejects_wrong_length_and_modulus_invalid_public_key() {
        assert!(CheckedEncapsulationKey::parse(&[0; 1183]).is_err());
        let mut invalid = [0; 1184];
        // First 12-bit coefficient is q=3329 (0xD01), not in [0,q-1].
        invalid[0] = 1;
        invalid[1] = 13;
        assert!(CheckedEncapsulationKey::parse(&invalid).is_err());
    }

    fn fixture_hex(value: &serde_json::Value, field: &str) -> Vec<u8> {
        let text = value[field].as_str().expect("published hex field");
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn nist_acvp_fips203_encapsulation_tg2_tc26() {
        let root: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/mlkem768-acvp.json")).unwrap();
        let vector = &root["encapsulation"];
        let key = CheckedEncapsulationKey::parse(&fixture_hex(vector, "ek")).unwrap();
        let m: [u8; 32] = fixture_hex(vector, "m").try_into().unwrap();
        let encapsulation = encapsulate_with_random(&key, &m);
        assert_eq!(
            encapsulation.ciphertext.as_slice(),
            fixture_hex(vector, "c")
        );
        assert_eq!(
            encapsulation.shared_secret.as_bytes().as_slice(),
            fixture_hex(vector, "k")
        );
    }
}
