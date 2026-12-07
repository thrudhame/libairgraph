//! M1 uses unpatched crypto_secretstream 0.2.0. Erasure of its private Key/Stream
//! copies is deferred to release (libairgraph release-todo.md item 1).
//!
//! This is real crypto_secretstream 0.2.0 API integration, not a successful
//! stub or an alternative AEAD stream. Caller/plaintext buffers erase, but the
//! CURRENT selected provider does NOT erase its private key/state copies.
//! Dropping a wrapper or observing Final is therefore NOT an erasure guarantee.

use crypto_secretstream::{Header, Key, PullStream, PushStream, Tag};
use rand_core_06::RngCore;
use zeroize::Zeroizing;

use crate::{CryptoError, Secret, SecretBytes, fill_random};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretStreamTag {
    Message,
    Push,
    Rekey,
    Final,
}

/// Sequenced sender. Provider private-state erasure is deferred to release.
pub struct SecretStreamPush {
    inner: Option<PushStream>,
}

/// Sequenced receiver. Provider private-state erasure is deferred to release.
pub struct SecretStreamPull {
    inner: Option<PullStream>,
}

impl std::fmt::Debug for SecretStreamPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStreamPush")
            .field("finalized", &self.is_finalized())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for SecretStreamPull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStreamPull")
            .field("finalized", &self.is_finalized())
            .finish_non_exhaustive()
    }
}

impl SecretStreamPush {
    pub fn init(key: &Secret<32>) -> Result<([u8; 24], Self), CryptoError> {
        let mut header = Zeroizing::new([0; 24]);
        fill_random(header.as_mut())?;
        init_push_with_header(key, *header)
    }

    /// No output is released on an error. A Final chunk closes the sender.
    /// Caller supplies SPEC's aad = canonical(blob_ref), not raw blob_ref.
    pub fn push(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        tag: SecretStreamTag,
    ) -> Result<Vec<u8>, CryptoError> {
        let stream = self.inner.as_mut().ok_or(CryptoError::Authentication)?;
        // Reserve the tag/MAC space before placing plaintext in the allocation,
        // so provider append cannot reallocate a secret-bearing Vec.
        let capacity = plaintext
            .len()
            .checked_add(crypto_secretstream::Stream::ABYTES)
            .ok_or(CryptoError::Authentication)?;
        let mut buffer = Zeroizing::new(Vec::with_capacity(capacity));
        buffer.extend_from_slice(plaintext);
        stream
            .push(&mut *buffer, aad, to_provider_tag(tag))
            .map_err(|_| CryptoError::Authentication)?;
        if tag == SecretStreamTag::Final {
            self.inner = None;
        }
        // Only authenticated ciphertext leaves the zeroizing temporary.
        Ok(std::mem::take(&mut *buffer))
    }

    pub fn is_finalized(&self) -> bool {
        self.inner.is_none()
    }
}

impl SecretStreamPull {
    pub fn init(key: &Secret<32>, header: &[u8; 24]) -> Self {
        let provider_key = Key::from(*key.as_bytes());
        Self {
            inner: Some(PullStream::init(Header::from(*header), &provider_key)),
        }
    }

    /// Returns only authenticated plaintext. Wrong tag/AAD/order leave the
    /// provider's sequence unadvanced, so a correct retransmission can be tried.
    pub fn pull(
        &mut self,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<(SecretBytes, SecretStreamTag), CryptoError> {
        let stream = self.inner.as_mut().ok_or(CryptoError::Authentication)?;
        let mut plaintext = SecretBytes::new(ciphertext.to_vec());
        let tag = stream
            .pull(&mut *plaintext.0, aad)
            .map_err(|_| CryptoError::Authentication)?;
        let tag = from_provider_tag(tag);
        if tag == SecretStreamTag::Final {
            self.inner = None;
        }
        Ok((plaintext, tag))
    }

    pub fn is_finalized(&self) -> bool {
        self.inner.is_none()
    }
}

fn init_push_with_header(
    key: &Secret<32>,
    header: [u8; 24],
) -> Result<([u8; 24], SecretStreamPush), CryptoError> {
    // This is a provider-private adapter for already OS-filled bytes, not a
    // seeded production PRNG. Fixture headers reach it only inside test code.
    let mut entropy = HeaderEntropy {
        bytes: header,
        used: 0,
        failed: false,
    };
    let provider_key = Key::from(*key.as_bytes());
    let (header, inner) = PushStream::init(&mut entropy, &provider_key);
    if entropy.failed {
        return Err(CryptoError::Entropy);
    }
    Ok((*header.as_ref(), SecretStreamPush { inner: Some(inner) }))
}

fn to_provider_tag(tag: SecretStreamTag) -> Tag {
    match tag {
        SecretStreamTag::Message => Tag::Message,
        SecretStreamTag::Push => Tag::Push,
        SecretStreamTag::Rekey => Tag::Rekey,
        SecretStreamTag::Final => Tag::Final,
    }
}

fn from_provider_tag(tag: Tag) -> SecretStreamTag {
    match tag {
        Tag::Message => SecretStreamTag::Message,
        Tag::Push => SecretStreamTag::Push,
        Tag::Rekey => SecretStreamTag::Rekey,
        Tag::Final => SecretStreamTag::Final,
    }
}

struct HeaderEntropy {
    bytes: [u8; 24],
    used: usize,
    failed: bool,
}

impl rand_core_06::CryptoRng for HeaderEntropy {}

impl RngCore for HeaderEntropy {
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
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(destination);
        if self.failed {
            Err(rand_core_06::Error::from(
                std::num::NonZeroU32::new(rand_core_06::Error::CUSTOM_START)
                    .expect("nonzero custom error"),
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_push_rekey_and_final_are_sequenced() {
        let key = Secret::new([7; 32]);
        let (header, mut push) = init_push_with_header(&key, [3; 24]).unwrap();
        let mut pull = SecretStreamPull::init(&key, &header);
        assert!(!push.is_finalized());
        assert!(!pull.is_finalized());
        for (number, tag) in [
            SecretStreamTag::Message,
            SecretStreamTag::Push,
            SecretStreamTag::Rekey,
            SecretStreamTag::Final,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(from_provider_tag(to_provider_tag(tag)), tag);
            assert_eq!(fixture_tag(number as u64), tag);
            let ciphertext = push.push(b"chunk", b"canonical blob_ref", tag).unwrap();
            let (plaintext, received_tag) = pull.pull(&ciphertext, b"canonical blob_ref").unwrap();
            assert_eq!(received_tag, tag);
            assert_eq!(plaintext.as_slice(), b"chunk");
        }
        assert!(push.is_finalized());
        assert!(pull.is_finalized());
        assert!(push.push(b"late", b"", SecretStreamTag::Message).is_err());
        assert!(pull.pull(&[0; 17], b"").is_err());
        assert!(format!("{push:?}").contains("finalized"));
        assert!(format!("{pull:?}").contains("finalized"));
    }

    #[test]
    fn authentication_failure_allows_correct_retry_but_replay_and_reorder_fail() {
        let key = Secret::new([1; 32]);
        let (header, mut push) = init_push_with_header(&key, [2; 24]).unwrap();
        let first = push
            .push(b"first", b"aad", SecretStreamTag::Message)
            .unwrap();
        let last = push.push(b"last", b"aad", SecretStreamTag::Final).unwrap();
        let mut pull = SecretStreamPull::init(&key, &header);
        assert!(pull.pull(&last, b"aad").is_err());
        assert!(pull.pull(&first, b"wrong").is_err());
        let mut corrupt = first.clone();
        corrupt[0] ^= 1;
        assert!(pull.pull(&corrupt, b"aad").is_err());
        assert!(pull.pull(&first[..16], b"aad").is_err());
        assert_eq!(pull.pull(&first, b"aad").unwrap().0.as_slice(), b"first");
        assert!(pull.pull(&first, b"aad").is_err());
        assert_eq!(pull.pull(&last, b"aad").unwrap().0.as_slice(), b"last");
        let mut wrong_key = SecretStreamPull::init(&Secret::new([8; 32]), &header);
        assert!(wrong_key.pull(&first, b"aad").is_err());
    }

    #[test]
    fn production_header_generation_uses_the_os_entry_point() {
        let key = Secret::new([4; 32]);
        let (header, mut push) = SecretStreamPush::init(&key).unwrap();
        let final_chunk = push.push(b"", b"", SecretStreamTag::Final).unwrap();
        let mut pull = SecretStreamPull::init(&key, &header);
        let (plaintext, tag) = pull.pull(&final_chunk, b"").unwrap();
        assert!(plaintext.as_slice().is_empty());
        assert_eq!(tag, SecretStreamTag::Final);
    }

    #[test]
    fn header_entropy_adapter_cannot_report_exhaustion_as_success() {
        let mut entropy = HeaderEntropy {
            bytes: [9; 24],
            used: 0,
            failed: false,
        };
        assert_eq!(entropy.next_u32(), u32::from_le_bytes([9; 4]));
        assert_eq!(entropy.next_u64(), u64::from_le_bytes([9; 8]));
        let mut remaining = [0; 12];
        entropy.try_fill_bytes(&mut remaining).unwrap();
        assert_eq!(remaining, [9; 12]);
        assert!(entropy.try_fill_bytes(&mut [0; 1]).is_err());
        assert!(entropy.failed);
    }

    // The unpatched M1 provider cannot pass this check; see release-todo.md item 1.
    #[cfg(feature = "release-gates")]
    #[test]
    fn selected_provider_must_have_state_destructors_before_acceptance() {
        // EXPECTED TO FAIL against unpatched 0.2.0. This necessary structural
        // gate is NOT proof that destructors actually erase bytes. The proposed
        // provider patch adds in-module field-erasure tests for that contract.
        assert!(
            std::mem::needs_drop::<Key>(),
            "unresolved provider Key erasure binding"
        );
        assert!(
            std::mem::needs_drop::<crypto_secretstream::Stream>(),
            "unresolved provider Stream erasure binding"
        );
        assert!(std::mem::needs_drop::<PushStream>());
        assert!(std::mem::needs_drop::<PullStream>());
    }

    fn fixture_hex(value: &serde_json::Value, field: &str) -> Vec<u8> {
        value[field]
            .as_str()
            .expect("published hex")
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn fixture_tag(value: u64) -> SecretStreamTag {
        match value {
            0 => SecretStreamTag::Message,
            1 => SecretStreamTag::Push,
            2 => SecretStreamTag::Rekey,
            3 => SecretStreamTag::Final,
            _ => panic!("unknown fixture tag"),
        }
    }

    #[test]
    fn published_libsodium_binding_vectors_match_the_sender_and_receiver() {
        let root: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/secretstream-pynacl.json"))
                .unwrap();
        for case in root["cases"].as_array().unwrap() {
            let key = Secret::new(fixture_hex(case, "key").try_into().unwrap());
            let header: [u8; 24] = fixture_hex(case, "header").try_into().unwrap();
            let (actual_header, mut push) = init_push_with_header(&key, header).unwrap();
            assert_eq!(actual_header, header);
            let mut pull = SecretStreamPull::init(&key, &header);
            for chunk in case["chunks"].as_array().unwrap() {
                let message = fixture_hex(chunk, "message");
                let ciphertext = fixture_hex(chunk, "ciphertext");
                let aad = fixture_hex(chunk, "ad");
                let tag = fixture_tag(chunk["tag"].as_u64().unwrap());
                assert_eq!(push.push(&message, &aad, tag).unwrap(), ciphertext);
                let (plaintext, actual_tag) = pull.pull(&ciphertext, &aad).unwrap();
                assert_eq!(plaintext.as_slice(), message);
                assert_eq!(actual_tag, tag);
            }
            assert_eq!(pull.is_finalized(), case["finalized"].as_bool().unwrap());
        }
    }
}
