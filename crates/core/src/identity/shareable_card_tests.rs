use super::*;
use airgraph_crypto::kem::derive_pq_companion;

fn card_and_key() -> (Card, [u8; 1184]) {
    let persona = Secret::new([1; 32]);
    let companion = derive_pq_companion(&persona).unwrap();
    (
        Card {
            persona_pub: public_key(&persona),
            h_next: [2; 32],
            pq_fp: companion.fingerprint().unwrap(),
        },
        *companion.public_key(),
    )
}

fn raw_shareable(card: Card, key: &[u8]) -> String {
    let bytes = encode_canonical(&Value::Array(vec![card.value(), b(key)]));
    format!("airgraph1:{}", Base64UrlUnpadded::encode_string(&bytes))
}

#[test]
fn compact_and_bundled_forms_have_distinct_canonical_payloads() {
    let (card, key) = card_and_key();
    let compact = encode_compact_card(&card).unwrap();
    assert_eq!(card.encode().len(), 103);
    assert_eq!(
        compact,
        format!(
            "airgraph1:{}",
            Base64UrlUnpadded::encode_string(&card.encode())
        )
    );
    assert_eq!(decode_contact_card(&compact), Ok((card, None)));
    assert_eq!(decode_shareable_card(&compact), Err(IdentityError::Wire));
    let bundled = encode_shareable_card(&card, &key).unwrap();
    assert_eq!(decode_contact_card(&bundled), Ok((card, Some(key))));
}

#[test]
fn compact_input_checks_point_exact_cbor_and_base64_tail() {
    let (card, _) = card_and_key();
    let weak = Card {
        persona_pub: [0; 32],
        ..card
    };
    assert!(encode_compact_card(&weak).is_err());
    assert!(decode_contact_card(&card_text(&weak.encode())).is_err());
    let mut bytes = card.encode();
    bytes.push(0);
    assert!(decode_contact_card(&card_text(&bytes)).is_err());
    bytes.pop();
    bytes.splice(..1, [0x98, 3]);
    assert!(decode_contact_card(&card_text(&bytes)).is_err());
    let mut text = encode_compact_card(&card).unwrap();
    assert!(decode_contact_card(&format!("{text}=")).is_err());
    assert!(decode_contact_card(&format!(" {text}")).is_err());
    text.pop();
    text.push('B');
    assert!(decode_contact_card(&text).is_err());
}

#[test]
fn shareable_card_round_trips_the_spec_fingerprint_preimage() {
    let (card, key) = card_and_key();
    let expected = hash_canonical(&Value::Array(vec![
        Value::Text("airgraph:pq-fp:v0".into()),
        b(&key),
    ]))
    .unwrap();
    assert_eq!(card.pq_fp, expected);
    assert!(hash_canonical(&b(&key)).is_err());
    let encoded = encode_shareable_card(&card, &key).unwrap();
    assert_eq!(encoded, raw_shareable(card, &key));
    assert_eq!(decode_shareable_card(&encoded).unwrap(), (card, key));
}

#[test]
fn shareable_card_rejects_bad_prefix_base64_and_noncanonical_cbor() {
    let (card, key) = card_and_key();
    let encoded = raw_shareable(card, &key);
    assert!(decode_shareable_card(&encoded.replacen("airgraph1:", "airgraph2:", 1)).is_err());
    let mut corrupt = encoded.clone();
    corrupt.replace_range(10..11, "+");
    assert!(decode_shareable_card(&corrupt).is_err());
    assert!(decode_shareable_card(&format!("{encoded}=")).is_err());
    let mut nonzero_tail = encoded.into_bytes();
    *nonzero_tail.last_mut().unwrap() = b'B';
    assert!(decode_shareable_card(str::from_utf8(&nonzero_tail).unwrap()).is_err());
    let mut bytes = encode_canonical(&Value::Array(vec![card.value(), b(&key)]));
    // The same array length encoded with an extra initial byte.
    bytes.splice(..1, [0x98, 0x02]);
    let noncanonical = format!("airgraph1:{}", Base64UrlUnpadded::encode_string(&bytes));
    assert!(decode_shareable_card(&noncanonical).is_err());
}

#[test]
fn shareable_card_checks_ed25519_ml_kem_and_the_fingerprint() {
    let (card, key) = card_and_key();
    let weak = Card {
        persona_pub: [0; 32],
        ..card
    };
    assert!(decode_shareable_card(&raw_shareable(weak, &key)).is_err());
    assert!(encode_shareable_card(&weak, &key).is_err());

    let mut invalid_key = key;
    invalid_key[0] = 1;
    invalid_key[1] = (invalid_key[1] & 0xf0) | 13;
    let matching_invalid = Card {
        pq_fp: hash_canonical(&Value::Array(vec![
            Value::Text("airgraph:pq-fp:v0".into()),
            b(&invalid_key),
        ]))
        .unwrap(),
        ..card
    };
    assert!(decode_shareable_card(&raw_shareable(matching_invalid, &invalid_key)).is_err());
    assert!(decode_shareable_card(&raw_shareable(card, &key[..1183])).is_err());

    let no_domain = Card {
        pq_fp: hash_canonical(&Value::Array(vec![b(&key)])).unwrap(),
        ..card
    };
    assert_eq!(
        decode_shareable_card(&raw_shareable(no_domain, &key)),
        Err(IdentityError::Fingerprint)
    );
}
