//! Offline published KATs plus mandatory reviewer-owned SPEC derivations.
//! Expected outputs here are standards/upstream data, never libairgraph output.

use airgraph_crypto::{
    CryptoError, Secret, aead, agreement, digest, kem, persona, secretstream, sign,
};
use airgraph_wire::codec::{Value, decode_strict, encode_canonical};
use airgraph_wire::schema::{BoxFrame, Placement};

fn hex(text: &str) -> Vec<u8> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    assert_eq!(compact.len() % 2, 0, "odd hex length");
    compact
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex ASCII");
            u8::from_str_radix(text, 16).expect("valid hex")
        })
        .collect()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    hex(text)
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes"))
}

fn string<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

#[test]
fn fixture_hex_reader_handles_case_whitespace_and_width() {
    assert_eq!(hex("00 7f\nA0 FF"), vec![0, 127, 160, 255]);
    assert_eq!(fixed::<2>("0001"), [0, 1]);
    assert_eq!(string(&serde_json::json!({"a":"b"}), "a"), "b");
}

#[test]
fn rfc8032_section_7_1_test_1_ed25519() {
    let seed = Secret::new(fixed(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let public = fixed("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let signature = fixed(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f
        b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(sign::public_key(&seed), public);
    assert_eq!(sign::sign(&seed, b""), signature);
    sign::verify_strict(&public, b"", &signature).unwrap();
    assert!(sign::verify_strict(&public, b"changed", &signature).is_err());
    let mut noncanonical_s = signature;
    noncanonical_s[63] |= 0x80;
    assert!(sign::verify_strict(&public, b"", &noncanonical_s).is_err());
    let mut sign_flipped = public;
    sign_flipped[31] ^= 0x80;
    assert!(sign::verify_strict(&sign_flipped, b"", &signature).is_err());
}

#[test]
fn strict_point_validation_rejects_off_subgroup_and_invalid_encodings() {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    let off_subgroup = (ED25519_BASEPOINT_POINT + EIGHT_TORSION[1])
        .compress()
        .to_bytes();
    assert!(persona::persona_to_x25519(&off_subgroup).is_err());
    for point in EIGHT_TORSION {
        assert!(persona::persona_to_x25519(&point.compress().to_bytes()).is_err());
    }
    let mut noncanonical = [255; 32];
    noncanonical[0] = 237;
    noncanonical[31] = 127;
    assert!(persona::persona_to_x25519(&noncanonical).is_err());
}

#[test]
fn rfc7748_section_6_1_x25519() {
    let alice = agreement::EphemeralSecret::from_bytes(Secret::new(fixed(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    )));
    let bob = agreement::EphemeralSecret::from_bytes(Secret::new(fixed(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    )));
    assert_eq!(
        alice.public_key().as_bytes(),
        &fixed::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public_key().as_bytes(),
        &fixed::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let expected = fixed::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(
        alice.agree_ephemeral(&bob.public_key()).unwrap().as_bytes(),
        &expected
    );
    assert_eq!(
        bob.agree_ephemeral(&alice.public_key()).unwrap().as_bytes(),
        &expected
    );
    assert!(
        alice
            .agree_ephemeral(&agreement::EphemeralPublic::from_bytes([0; 32]))
            .is_err()
    );
    let mut one = [0; 32];
    one[0] = 1;
    assert!(
        alice
            .agree_ephemeral(&agreement::EphemeralPublic::from_bytes(one))
            .is_err()
    );
}

#[test]
fn rfc5869_appendix_a_1_hkdf_sha256() {
    let output = digest::hkdf_sha256::<42>(
        &hex("000102030405060708090a0b0c"),
        &[0x0b; 22],
        &hex("f0f1f2f3f4f5f6f7f8f9"),
    )
    .unwrap();
    assert_eq!(
        output.as_bytes().as_slice(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

#[test]
fn rfc4231_case_1_hmac_sha256() {
    let expected = fixed("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert_eq!(digest::mac_raw(&[0x0b; 20], b"Hi There"), expected);
    digest::verify_mac_raw(&[0x0b; 20], b"Hi There", &expected).unwrap();
    assert_eq!(
        digest::verify_mac_raw(&[0x0b; 20], b"Hi there", &expected),
        Err(CryptoError::Authentication)
    );
}

#[test]
fn rfc7693_blake2b_core_and_output_parameterization() {
    let expected = hex(
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1
        7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    );
    let full = blake2b_simd::Params::new().hash_length(64).hash(b"abc");
    assert_eq!(full.as_bytes(), expected);
    let short = blake2b_simd::Params::new().hash_length(32).hash(b"abc");
    assert_ne!(short.as_bytes(), &full.as_bytes()[..32]);
    // Exact personalized wrapper outputs are independently supplied below.
}

#[test]
fn xchacha_draft_03_appendix_a_3_1() {
    let key = Secret::new(fixed(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    ));
    let nonce = fixed("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let ciphertext_and_tag = hex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
        731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
        2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
        21f9664c97637da9768812f615c68b13b52e
        c0875924c1c7987947deafd8780acf49",
    );
    let sealed = aead::aead_seal(&key, &nonce, &aad, plaintext).unwrap();
    assert_eq!(&sealed[..24], &nonce);
    assert_eq!(&sealed[24..], ciphertext_and_tag);
    assert_eq!(
        aead::aead_open(&key, &aad, &sealed).unwrap().as_slice(),
        plaintext
    );
    assert!(aead::aead_open(&key, b"wrong", &sealed).is_err());
}

#[test]
fn rfc9180_base_x25519_sha256_chacha20poly1305_sequence_zero() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/hpke-rfc9180.json")).unwrap();
    let private = Secret::new(fixed(string(&vector, "skRm")));
    let enc = fixed(string(&vector, "enc"));
    let info = hex(string(&vector, "info"));
    let aad = hex(string(&vector, "aad"));
    let ciphertext = hex(string(&vector, "ct"));
    let opened = aead::hpke_base_open(&private, &enc, &info, &aad, &ciphertext).unwrap();
    assert_eq!(opened.as_slice(), hex(string(&vector, "pt")));
    assert!(aead::hpke_base_open(&private, &enc, b"wrong", &aad, &ciphertext).is_err());
    assert!(aead::hpke_base_open(&Secret::new([0; 32]), &enc, &info, &aad, &ciphertext).is_err());
    let mut corrupt = ciphertext;
    corrupt[0] ^= 1;
    assert!(aead::hpke_base_open(&private, &enc, &info, &aad, &corrupt).is_err());
}

#[test]
fn nist_acvp_fips203_mlkem768_keygen_and_checked_parse() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/mlkem768-acvp.json")).unwrap();
    let keygen = &vector["keygen"];
    let mut seed = [0; 64];
    seed[..32].copy_from_slice(&hex(string(keygen, "d")));
    seed[32..].copy_from_slice(&hex(string(keygen, "z")));
    let companion = kem::PqCompanion::from_seed(Secret::new(seed));
    assert_eq!(companion.public_key().as_slice(), hex(string(keygen, "ek")));
    kem::CheckedEncapsulationKey::parse(companion.public_key()).unwrap();
    let mut invalid = *companion.public_key();
    invalid[0] = 1;
    invalid[1] = (invalid[1] & 0xf0) | 13;
    assert!(kem::CheckedEncapsulationKey::parse(&invalid).is_err());
    assert!(kem::CheckedEncapsulationKey::parse(&invalid[..1183]).is_err());
}

#[test]
fn published_pynacl_libsodium_secretstream_receiver_vectors() {
    // Crypto compatibility only. Passing this would NOT discharge the pending
    // provider private-state erasure correction or the provider erasure tests.
    let root: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/secretstream-pynacl.json")).unwrap();
    for case in root["cases"].as_array().unwrap() {
        let key = Secret::new(fixed(string(case, "key")));
        let mut pull = secretstream::SecretStreamPull::init(&key, &fixed(string(case, "header")));
        for chunk in case["chunks"].as_array().unwrap() {
            let (plaintext, tag) = pull
                .pull(&hex(string(chunk, "ciphertext")), &hex(string(chunk, "ad")))
                .unwrap();
            assert_eq!(plaintext.as_slice(), hex(string(chunk, "message")));
            let tag_number = match tag {
                secretstream::SecretStreamTag::Message => 0,
                secretstream::SecretStreamTag::Push => 1,
                secretstream::SecretStreamTag::Rekey => 2,
                secretstream::SecretStreamTag::Final => 3,
            };
            assert_eq!(tag_number, chunk["tag"].as_u64().unwrap());
        }
        assert_eq!(pull.is_finalized(), case["finalized"].as_bool().unwrap());
    }
}

#[test]
fn independent_spec_derivations_are_required_not_self_generated() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/spec-derivations.json");
    let text = std::fs::read_to_string(path).expect(
        "parent must supply reviewer-owned SPEC vectors; never generate them from libairgraph",
    );
    let root: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(!string(&root, "source").is_empty());
    let cases = root["cases"].as_array().expect("cases array");
    assert!(!cases.is_empty(), "independent cases must not be empty");
    for case in cases {
        check_spec_case(case);
    }
    for required in [
        "raw_hash",
        "canonical_hash",
        "derive32",
        "derive64",
        "mac",
        "persona",
        "vault_stretch",
        "outer_postage",
    ] {
        assert!(
            cases
                .iter()
                .any(|case| case["kind"].as_str() == Some(required)),
            "missing required SPEC vector group {required}"
        );
    }
}

fn check_spec_case(case: &serde_json::Value) {
    let name = string(case, "name");
    match string(case, "kind") {
        "raw_hash" => assert_eq!(
            digest::hash_raw(&hex(string(case, "input_hex"))).as_slice(),
            hex(string(case, "expected_hex")),
            "{name}"
        ),
        "canonical_hash" | "derive32" | "derive64" | "mac" => {
            let canonical = hex(string(case, "canonical_hex"));
            let value =
                decode_strict(&canonical).expect("independently hand-encoded canonical input");
            assert_eq!(
                encode_canonical(&value),
                canonical,
                "{name}: exact preimage"
            );
            let expected = hex(string(case, "expected_hex"));
            match string(case, "kind") {
                "canonical_hash" => assert_eq!(
                    digest::hash_canonical(&value).unwrap().as_slice(),
                    expected,
                    "{name}"
                ),
                "derive32" => assert_eq!(
                    digest::derive32(string(case, "label"), &value)
                        .unwrap()
                        .as_bytes()
                        .as_slice(),
                    expected,
                    "{name}"
                ),
                "derive64" => assert_eq!(
                    digest::derive64(string(case, "label"), &value)
                        .unwrap()
                        .as_bytes()
                        .as_slice(),
                    expected,
                    "{name}"
                ),
                "mac" => {
                    let key = hex(string(case, "key_hex"));
                    assert_eq!(
                        digest::mac(&key, &value).unwrap().as_slice(),
                        expected,
                        "{name}"
                    );
                    digest::verify_mac(&key, &value, &fixed(string(case, "expected_hex"))).unwrap();
                }
                _ => unreachable!(),
            }
        }
        "persona" => {
            let seed = Secret::new(fixed(string(case, "seed_hex")));
            assert_eq!(
                sign::public_key(&seed),
                fixed::<32>(string(case, "ed25519_hex")),
                "{name}"
            );
            assert_eq!(
                persona::persona_private_x25519(&seed).as_bytes(),
                &fixed::<32>(string(case, "x25519_private_hex")),
                "{name}"
            );
            assert_eq!(
                persona::persona_to_x25519(&sign::public_key(&seed)).unwrap(),
                fixed::<32>(string(case, "x25519_public_hex")),
                "{name}"
            );
        }
        "vault_stretch" => {
            let output = persona::stretch_seed_once(
                &hex(string(case, "seed_hex")),
                &fixed(string(case, "salt_hex")),
            )
            .unwrap();
            assert_eq!(
                output.as_bytes().as_slice(),
                hex(string(case, "expected_hex")),
                "{name}"
            );
        }
        "outer_postage" => {
            let shelf = Placement::new(
                fixed(string(case, "shelf_key_hex")),
                u16::try_from(case["shelf_depth"].as_u64().unwrap()).unwrap(),
            )
            .unwrap();
            let outcome = BoxFrame::decode(&hex(string(case, "frame_hex")))
                .map_err(|_| CryptoError::InvalidEncoding)
                .and_then(|frame| digest::verify_outer_postage(&frame, &shelf));
            assert_eq!(outcome.is_ok(), case["valid"].as_bool().unwrap(), "{name}");
            if let Ok(blob_id) = outcome {
                assert_eq!(blob_id, fixed::<32>(string(case, "blob_id_hex")), "{name}");
            }
        }
        kind => panic!("unknown independent fixture kind {kind}: {name}"),
    }
}

#[test]
fn independent_fixture_dispatch_rejects_unknown_case_kinds() {
    // This is a dispatch unit test, NOT an independent golden. It deliberately
    // tests only rejection for an unknown kind, without blessing product output.
    let result = std::panic::catch_unwind(|| {
        check_spec_case(&serde_json::json!({
            "name":"unknown kind", "kind":"not-allocated"
        }))
    });
    assert!(result.is_err());
    assert!(digest::hash_canonical(&Value::Bytes(vec![])).is_err());
}
