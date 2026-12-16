//! SPEC 5.3's distinct canonical/raw domains and labeled derivations.
//!
//! Canonical productions accept an ARRAY value, encoded as itself by wire.
//! A single scalar argument must be explicitly wrapped in a one-element array.
//! Callers own any secret copies in their input Value; encoded temporaries erase.

use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{BoxFrame, Placement, derive_box_geometry};
use airgraph_wire::v0::{POW_OUTER_LEADING_BITS, PROOF_BYTES};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{CryptoError, Secret};

const HASH_PERSONAL: &[u8; 16] = b"airgraph:hash:v0";
const RAW_PERSONAL: &[u8; 16] = b"airgraph:raw:v0\0";

fn personalized_hash(personal: &[u8; 16], bytes: &[u8]) -> [u8; 32] {
    let result = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personal)
        .hash(bytes);
    let mut output = [0; 32];
    output.copy_from_slice(result.as_bytes());
    output
}

pub fn hash_raw(bytes: &[u8]) -> [u8; 32] {
    personalized_hash(RAW_PERSONAL, bytes)
}

/// Use-specific labels for digests that are not protocol identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalHashPurpose {
    PublishIntent,
    PublishBatchIntent,
    ExactCommit,
    TransferBody,
    TraceFrame,
}

/// SPEC 5.3 `hash(label, bytes)` with a local purpose label.
pub fn hash_local(purpose: LocalHashPurpose, bytes: &[u8]) -> [u8; 32] {
    let label = match purpose {
        LocalHashPurpose::PublishIntent => "airgraph:local:publish-intent:v0",
        LocalHashPurpose::PublishBatchIntent => "airgraph:local:publish-batch-intent:v0",
        LocalHashPurpose::ExactCommit => "airgraph:local:exact-commit:v0",
        LocalHashPurpose::TransferBody => "airgraph:local:transfer-body:v0",
        LocalHashPurpose::TraceFrame => "airgraph:local:trace-frame:v0",
    };
    hash_labeled_bytes(label, bytes)
}

/// Body digest in the working carried-result authentication transcript.
pub fn hash_carried_result(body: &[u8]) -> [u8; 32] {
    hash_labeled_bytes("airgraph:carried-result:v0", body)
}

fn hash_labeled_bytes(label: &str, bytes: &[u8]) -> [u8; 32] {
    let mut input = Value::Array(vec![
        Value::Text(label.into()),
        Value::Bytes(bytes.to_vec()),
    ]);
    let digest = hash_canonical(&input).expect("explicit canonical array");
    erase_value(&mut input);
    digest
}

/// Local archive address; not a protocol identity or a wire hash domain.
pub fn body_hash(bytes: &[u8]) -> [u8; 32] {
    let result = blake2b_simd::Params::new().hash_length(32).hash(bytes);
    result.as_bytes().try_into().expect("32-byte digest")
}

pub fn hash_canonical(value: &Value) -> Result<[u8; 32], CryptoError> {
    let bytes = canonical_array(value)?;
    Ok(personalized_hash(HASH_PERSONAL, &bytes))
}

pub(crate) fn canonical_array(value: &Value) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if !matches!(value, Value::Array(_)) {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(Zeroizing::new(encode_canonical(value)))
}

/// Raw RFC 5869 primitive, also used to test the provider independently of CBOR.
pub fn hkdf_sha256<const N: usize>(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<Secret<N>, CryptoError> {
    let mut output = Zeroizing::new([0; N]);
    hkdf::Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, output.as_mut())
        .map_err(|_| CryptoError::Derivation)?;
    Ok(Secret::new(*output))
}

pub fn derive32(label: &str, value: &Value) -> Result<Secret<32>, CryptoError> {
    derive_labeled(label, value)
}

pub fn derive64(label: &str, value: &Value) -> Result<Secret<64>, CryptoError> {
    derive_labeled(label, value)
}

fn derive_labeled<const N: usize>(label: &str, value: &Value) -> Result<Secret<N>, CryptoError> {
    if !label.is_ascii() {
        return Err(CryptoError::InvalidEncoding);
    }
    let bytes = canonical_array(value)?;
    hkdf_sha256(label.as_bytes(), &bytes, b"")
}

/// Raw HMAC for mover headers/payloads. Not SPEC's canonical MAC production.
pub fn mac_raw(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts every key length");
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}

pub fn verify_mac_raw(key: &[u8], bytes: &[u8], tag: &[u8; 32]) -> Result<(), CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts every key length");
    mac.update(bytes);
    mac.verify_slice(tag)
        .map_err(|_| CryptoError::Authentication)
}

pub fn mac(key: &[u8], value: &Value) -> Result<[u8; 32], CryptoError> {
    Ok(mac_raw(key, &canonical_array(value)?))
}

pub fn verify_mac(key: &[u8], value: &Value, tag: &[u8; 32]) -> Result<(), CryptoError> {
    verify_mac_raw(key, &canonical_array(value)?, tag)
}

pub fn outer_postage_challenge(frame: &BoxFrame) -> Result<[u8; 32], CryptoError> {
    hash_canonical(&frame.postage_preimage(hash_raw(&frame.wire_piece)))
}

fn postage_meets_floor(
    challenge: &[u8; 32],
    proof: &[u8; PROOF_BYTES],
) -> Result<bool, CryptoError> {
    let digest = hash_canonical(&Value::Array(vec![
        Value::Bytes(challenge.to_vec()),
        Value::Bytes(proof.to_vec()),
    ]))?;
    Ok(has_leading_zero_bits(&digest, POW_OUTER_LEADING_BITS))
}

pub(crate) fn has_leading_zero_bits(bytes: &[u8; 32], bits: u8) -> bool {
    let whole = usize::from(bits / 8);
    let remainder = bits % 8;
    bytes[..whole].iter().all(|byte| *byte == 0)
        && (remainder == 0 || bytes[whole] >> (8 - remainder) == 0)
}

/// Work over the exact raw sealed bytes and paid Placement already in frame.
/// Sets no fields itself; the caller persists the chosen nonce with exact bytes.
pub fn mine_outer_postage(frame: &BoxFrame) -> Result<[u8; PROOF_BYTES], CryptoError> {
    let challenge = outer_postage_challenge(frame)?;
    let mut nonce = 0u64;
    loop {
        let proof = nonce.to_be_bytes();
        if postage_meets_floor(&challenge, &proof)? {
            return Ok(proof);
        }
        nonce = nonce.checked_add(1).ok_or(CryptoError::Postage)?;
    }
}

/// Verify frame shape, strict outer signature, paid padded prefix and the
/// sender-version working work floor. Returns blob_id only after every gate.
/// This does not open a seal, authorize an author or verify a piece signature.
pub fn verify_outer_postage(frame: &BoxFrame, shelf: &Placement) -> Result<[u8; 32], CryptoError> {
    let geometry = derive_box_geometry().map_err(|_| CryptoError::InvalidEncoding)?;
    if frame.wire_piece.len() != geometry.wire_piece_bytes
        || frame.encode().len() != geometry.box_bytes
    {
        return Err(CryptoError::InvalidEncoding);
    }
    crate::sign::verify_strict(
        &frame.outer_key,
        frame.outer_signature_preimage(),
        &frame.outer_sig,
    )?;
    // covers compares the requested shelf's bits against the PAID placement.
    // SPEC deliberately has no comparison between paid and requested depths.
    if !shelf.covers(&frame.placement) {
        return Err(CryptoError::Postage);
    }
    let blob_id = hash_raw(&frame.wire_piece);
    if !postage_meets_floor(
        &hash_canonical(&frame.postage_preimage(blob_id))?,
        &frame.proof,
    )? {
        return Err(CryptoError::Postage);
    }
    Ok(blob_id)
}

/// Erase secret-bearing locally constructed Value copies after encoding.
pub(crate) fn erase_value(value: &mut Value) {
    match value {
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Text(text) => text.zeroize(),
        Value::Array(values) => {
            for child in values.iter_mut() {
                erase_value(child);
            }
            values.clear();
        }
        Value::Uint(n) => *n = 0,
        Value::Bool(b) => *b = false,
        Value::Null => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a06_labeled_hashes_match_independent_cbor_and_blake2b_vectors() {
        use std::collections::BTreeSet;
        use std::fmt::Write;

        // Independent vectors: 82 78 <label length> <ASCII label> 43 00 41 ff,
        // digested by Python hashlib.blake2b with the general hash personal.
        let bytes = [0x00, 0x41, 0xff];
        let cases = [
            (
                hash_local(LocalHashPurpose::PublishIntent, &bytes),
                "206a99213cf9bf5cfe2a6d07f52b4c01f24cc69b2a4ea28b3859fa80215d56f5",
            ),
            (
                hash_local(LocalHashPurpose::ExactCommit, &bytes),
                "aa87e3f9b45c5e1f73cc472d853952fcd95212762b5e48645f218e292931f5dc",
            ),
            (
                hash_local(LocalHashPurpose::TransferBody, &bytes),
                "616ba49c19aef76ef8c5bcbcbb86a0d3e1567b40e5160be5b5c54c54bcad8d3d",
            ),
            (
                hash_local(LocalHashPurpose::TraceFrame, &bytes),
                "65339eff9fee11ab30b426e9c09b061813c9e52b735f9dbd0e75778ec3100ee6",
            ),
            (
                hash_carried_result(&bytes),
                "82381faeccb97cd69de2e4844e49604200f1d567b03bca52a29c44d271a622ea",
            ),
        ];
        let mut seen = BTreeSet::from([hash_raw(&bytes)]);
        for (digest, expected) in cases {
            assert!(seen.insert(digest));
            let mut actual = String::new();
            for byte in digest {
                write!(actual, "{byte:02x}").unwrap();
            }
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn canonical_production_requires_explicit_array() {
        assert_eq!(
            hash_canonical(&Value::Uint(1)),
            Err(CryptoError::InvalidEncoding)
        );
        let array = Value::Array(vec![Value::Uint(1)]);
        assert_ne!(
            hash_canonical(&array).unwrap(),
            hash_raw(&encode_canonical(&array))
        );
        assert_eq!(canonical_array(&array).unwrap().as_slice(), &[0x81, 1]);
    }

    #[test]
    fn labels_lengths_and_mac_are_bound() {
        let input = Value::Array(vec![Value::Bytes(vec![1, 2])]);
        let a = derive32("airgraph:msg:v0", &input).unwrap();
        let b = derive32("airgraph:chain:v0", &input).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_eq!(
            &derive64("airgraph:msg:v0", &input).unwrap().as_bytes()[..32],
            a.as_bytes()
        );
        assert!(derive32("non-ascii-\u{e9}", &input).is_err());
        let tag = mac(a.as_bytes(), &input).unwrap();
        verify_mac(a.as_bytes(), &input, &tag).unwrap();
        assert!(verify_mac(b.as_bytes(), &input, &tag).is_err());
    }

    #[test]
    fn erase_value_recurses_through_secret_copies() {
        let mut input = Value::Array(vec![Value::Array(vec![Value::Bytes(vec![123; 32])])]);
        erase_value(&mut input);
        assert_eq!(input, Value::Array(vec![]));
    }

    #[test]
    fn zero_bit_floor_tests_whole_and_partial_bytes() {
        assert!(has_leading_zero_bits(&[0; 32], 255));
        let mut value = [0; 32];
        value[1] = 0x40;
        assert!(has_leading_zero_bits(&value, 9));
        assert!(!has_leading_zero_bits(&value, 10));
        assert!(has_leading_zero_bits(&[255; 32], 0));
    }

    #[test]
    fn outer_postage_checks_raw_bytes_and_paid_prefix() {
        let seed = Secret::new([7; 32]);
        let geometry = derive_box_geometry().unwrap();
        let wire_piece = vec![8; geometry.wire_piece_bytes];
        let mut paid = [0; 32];
        paid[0] = 0xa0;
        let mut frame = BoxFrame {
            outer_key: crate::sign::public_key(&seed),
            outer_sig: crate::sign::sign(&seed, &wire_piece),
            placement: Placement::new(paid, 4).unwrap(),
            proof: [0; PROOF_BYTES],
            wire_piece,
        };
        frame.proof = mine_outer_postage(&frame).unwrap();
        assert_eq!(
            verify_outer_postage(&frame, &Placement::new(paid, 4).unwrap()).unwrap(),
            hash_raw(&frame.wire_piece)
        );
        let mut ancestor = [0; 32];
        ancestor[0] = 0x80;
        verify_outer_postage(&frame, &Placement::new(ancestor, 1).unwrap()).unwrap();
        assert_eq!(
            verify_outer_postage(&frame, &Placement::new([0; 32], 1).unwrap()),
            Err(CryptoError::Postage)
        );
        let challenge = outer_postage_challenge(&frame).unwrap();
        let mut invalid_nonce = 0u64;
        while postage_meets_floor(&challenge, &invalid_nonce.to_be_bytes()).unwrap() {
            invalid_nonce += 1;
        }
        let valid_proof = frame.proof;
        frame.proof = invalid_nonce.to_be_bytes();
        assert_eq!(
            verify_outer_postage(&frame, &Placement::new(paid, 4).unwrap()),
            Err(CryptoError::Postage)
        );
        frame.proof = valid_proof;
        frame.outer_sig = crate::sign::sign(
            &seed,
            &encode_canonical(&Value::Bytes(frame.wire_piece.clone())),
        );
        assert_eq!(
            verify_outer_postage(&frame, &Placement::new(paid, 4).unwrap()),
            Err(CryptoError::InvalidSignature)
        );
        frame.outer_sig = crate::sign::sign(&seed, &frame.wire_piece);
        frame.wire_piece[24] ^= 1;
        assert!(verify_outer_postage(&frame, &Placement::new(paid, 4).unwrap()).is_err());
        frame.wire_piece.pop();
        assert_eq!(
            verify_outer_postage(&frame, &Placement::new(paid, 4).unwrap()),
            Err(CryptoError::InvalidEncoding)
        );
    }
}
