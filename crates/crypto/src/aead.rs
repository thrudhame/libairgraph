//! XChaCha20-Poly1305 and actual RFC 9180 Base single-shot HPKE.
//!
//! These primitives do not implement SPEC's multi-recipient heal construction.
//! Private-state erasure in the unpatched M1 secretstream provider is deferred
//! to release (release-todo item 1).

pub use crate::secretstream::{SecretStreamPull, SecretStreamPush, SecretStreamTag};

use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
use hpke::{Deserializable, Serializable, kem::Kem};
use rand_core_09::RngCore;
use zeroize::Zeroizing;

use crate::{CryptoError, Secret, SecretBytes, fill_random};

type HpkeKem = hpke::kem::X25519HkdfSha256;
type HpkeAead = hpke::aead::ChaCha20Poly1305;
type HpkeKdf = hpke::kdf::HkdfSha256;

/// Caller must supply a fresh 24-byte nonce for every use of a key.
/// Returns the SPEC layout: nonce || ciphertext || 16-byte tag.
pub fn aead_seal(
    key: &Secret<32>,
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let mut body = Zeroizing::new(plaintext.to_vec());
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, body.as_mut_slice())
        .map_err(|_| CryptoError::Authentication)?;
    let mut sealed = Vec::with_capacity(24 + body.len() + 16);
    sealed.extend_from_slice(nonce);
    sealed.extend_from_slice(&body);
    sealed.extend_from_slice(&tag);
    Ok(sealed)
}

/// Authenticates before returning plaintext; every failure has one error class.
pub fn aead_open(key: &Secret<32>, aad: &[u8], sealed: &[u8]) -> Result<SecretBytes, CryptoError> {
    if sealed.len() < 24 + 16 {
        return Err(CryptoError::Authentication);
    }
    let (nonce, body) = sealed.split_at(24);
    let (ciphertext, tag) = body.split_at(body.len() - 16);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let mut plaintext = SecretBytes::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            aad,
            plaintext.0.as_mut_slice(),
            tag.into(),
        )
        .map_err(|_| CryptoError::Authentication)?;
    Ok(plaintext)
}

pub fn aead_seal_random(
    key: &Secret<32>,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0; 24];
    fill_random(&mut nonce)?;
    aead_seal(key, &nonce, aad, plaintext)
}

/// RFC 9180 Base (0x0020,0x0001,0x0003), sequence zero, no PSK or sender auth.
pub fn hpke_base_open(
    recipient_private: &Secret<32>,
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let private = <HpkeKem as Kem>::PrivateKey::from_bytes(recipient_private.as_bytes())
        .map_err(|_| CryptoError::Authentication)?;
    let enc =
        <HpkeKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| CryptoError::Authentication)?;
    let mut context = hpke::setup_receiver::<HpkeAead, HpkeKdf, HpkeKem>(
        &hpke::OpModeR::Base,
        &private,
        &enc,
        info,
    )
    .map_err(|_| CryptoError::Authentication)?;
    if ciphertext.len() < 16 {
        return Err(CryptoError::Authentication);
    }
    let (body, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let tag = hpke::aead::AeadTag::<HpkeAead>::from_bytes(tag)
        .map_err(|_| CryptoError::Authentication)?;
    let mut plaintext = SecretBytes::new(body.to_vec());
    context
        .open_in_place_detached(plaintext.0.as_mut_slice(), aad, &tag)
        .map_err(|_| CryptoError::Authentication)?;
    Ok(plaintext)
}

/// Fresh single-recipient HPKE. NOT the fixed-ephemeral heal sender.
pub fn hpke_base_seal(
    recipient_public: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 32], Vec<u8>), CryptoError> {
    let mut bytes = Zeroizing::new([0; 32]);
    fill_random(bytes.as_mut())?;
    hpke_base_seal_with_entropy(recipient_public, info, aad, plaintext, &Secret::new(*bytes))
}

/// Base-mode sealing with fresh HPKE key-generation entropy from the caller.
/// Never use the same entropy for two seals.
pub fn hpke_base_seal_with_entropy(
    recipient_public: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    entropy: &Secret<32>,
) -> Result<([u8; 32], Vec<u8>), CryptoError> {
    let mut rng = HpkeEntropy::new(Zeroizing::new(*entropy.as_bytes()));
    let result = hpke_seal_with_rng(recipient_public, info, aad, plaintext, &mut rng);
    if rng.failed {
        return Err(CryptoError::Entropy);
    }
    result
}

fn hpke_seal_with_rng(
    recipient_public: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut HpkeEntropy,
) -> Result<([u8; 32], Vec<u8>), CryptoError> {
    let public = <HpkeKem as Kem>::PublicKey::from_bytes(recipient_public)
        .map_err(|_| CryptoError::InvalidKey)?;
    let (enc, ciphertext) = hpke::single_shot_seal::<HpkeAead, HpkeKdf, HpkeKem, _>(
        &hpke::OpModeS::Base,
        &public,
        info,
        plaintext,
        aad,
        rng,
    )
    .map_err(|_| CryptoError::Authentication)?;
    Ok((enc.to_bytes().into(), ciphertext))
}

// HPKE 0.13's X25519 Kem::gen_keypair reads exactly 32 IKM bytes. Prefetch
// fallibly from the OS instead of panicking on OS errors in an infallible
// provider RNG trait. Exhaustion invalidates the entire result, never success.
struct HpkeEntropy {
    bytes: Zeroizing<[u8; 32]>,
    used: usize,
    failed: bool,
}

impl HpkeEntropy {
    fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self {
            bytes,
            used: 0,
            failed: false,
        }
    }
}

impl rand_core_09::CryptoRng for HpkeEntropy {}

impl RngCore for HpkeEntropy {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        let Some(end) = self.used.checked_add(destination.len()) else {
            self.failed = true;
            destination.fill(0);
            return;
        };
        if let Some(source) = self.bytes.get(self.used..end) {
            destination.copy_from_slice(source);
            self.used = end;
        } else {
            self.failed = true;
            destination.fill(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_authenticates_key_aad_tag_and_nonce() {
        let key = Secret::new([2; 32]);
        let sealed = aead_seal(&key, &[3; 24], b"aad", b"plaintext").unwrap();
        assert_eq!(
            aead_open(&key, b"aad", &sealed).unwrap().as_slice(),
            b"plaintext"
        );
        assert!(aead_open(&Secret::new([4; 32]), b"aad", &sealed).is_err());
        assert!(aead_open(&key, b"wrong", &sealed).is_err());
        for offset in [0, 24, sealed.len() - 1] {
            let mut corrupt = sealed.clone();
            corrupt[offset] ^= 1;
            assert!(aead_open(&key, b"aad", &corrupt).is_err());
        }
        assert!(aead_open(&key, b"aad", &[0; 39]).is_err());
    }

    #[test]
    fn hpke_base_is_a_real_context_bound_single_shot() {
        let private = Secret::new([7; 32]);
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private.as_bytes()))
                .to_bytes();
        let mut rng = HpkeEntropy::new(Zeroizing::new([8; 32]));
        let (enc, ciphertext) =
            hpke_seal_with_rng(&public, b"info", b"aad", b"message", &mut rng).unwrap();
        assert!(!rng.failed);
        assert_eq!(
            hpke_base_open(&private, &enc, b"info", b"aad", &ciphertext)
                .unwrap()
                .as_slice(),
            b"message"
        );
        assert!(hpke_base_open(&private, &enc, b"other", b"aad", &ciphertext).is_err());
        assert!(hpke_base_open(&private, &enc, b"info", b"other", &ciphertext).is_err());
        assert!(hpke_base_open(&private, &[0; 32], b"info", b"aad", &ciphertext).is_err());
        assert!(hpke_base_open(&private, &enc, b"info", b"aad", &ciphertext[..15]).is_err());
    }

    #[test]
    fn provider_entropy_consumption_and_exhaustion_are_observable() {
        let mut rng = HpkeEntropy::new(Zeroizing::new([9; 32]));
        assert_eq!(rng.next_u32(), u32::from_le_bytes([9; 4]));
        assert_eq!(rng.next_u64(), u64::from_le_bytes([9; 8]));
        let mut tail = [0; 20];
        rng.fill_bytes(&mut tail);
        assert_eq!(tail, [9; 20]);
        assert!(!rng.failed);
        let mut extra = [1];
        rng.fill_bytes(&mut extra);
        assert!(rng.failed);
        assert_eq!(extra, [0]);
    }

    fn fixture_hex(value: &serde_json::Value, field: &str) -> Vec<u8> {
        value[field]
            .as_str()
            .expect("published hex field")
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc9180_base_sender_matches_published_ikme_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/hpke-rfc9180.json")).unwrap();
        let public: [u8; 32] = fixture_hex(&vector, "pkRm").try_into().unwrap();
        let mut rng = HpkeEntropy::new(Zeroizing::new(
            fixture_hex(&vector, "ikmE").try_into().unwrap(),
        ));
        let (enc, ciphertext) = hpke_seal_with_rng(
            &public,
            &fixture_hex(&vector, "info"),
            &fixture_hex(&vector, "aad"),
            &fixture_hex(&vector, "pt"),
            &mut rng,
        )
        .unwrap();
        assert!(!rng.failed);
        assert_eq!(enc.as_slice(), fixture_hex(&vector, "enc"));
        assert_eq!(ciphertext, fixture_hex(&vector, "ct"));
    }

    #[test]
    fn fresh_os_backed_seal_entry_points_return_openable_bytes() {
        let private = Secret::new([17; 32]);
        let sealed = aead_seal_random(&private, b"aad", b"message").unwrap();
        assert_eq!(
            aead_open(&private, b"aad", &sealed).unwrap().as_slice(),
            b"message"
        );
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private.as_bytes()))
                .to_bytes();
        let (enc, ciphertext) = hpke_base_seal(&public, b"info", b"aad", b"message").unwrap();
        assert_eq!(
            hpke_base_open(&private, &enc, b"info", b"aad", &ciphertext)
                .unwrap()
                .as_slice(),
            b"message"
        );
    }
}
