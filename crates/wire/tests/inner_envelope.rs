use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{InnerEnvelope, Position, b};
use airgraph_wire::v0::{TYPE_MANIFEST, WIRE_VERSION};

fn content() -> InnerEnvelope {
    InnerEnvelope {
        conv_id: [1; 32],
        position: Position {
            epoch: 7,
            counter: 9,
        },
        parents: vec![[2; 32]],
        ts: 3,
        payload: b"content".to_vec(),
        k_attested: 4,
        sender_sig: [5; 64],
    }
}

#[test]
fn inner_content_has_one_owner_and_signs_encrypted_position() {
    let inner = content();
    let bytes = inner.encode().unwrap();
    assert_eq!(InnerEnvelope::decode(&bytes).unwrap(), inner);
    let fields = inner.value().unwrap().array().unwrap().to_vec();
    assert_eq!(
        inner.signed_preimage().unwrap(),
        encode_canonical(&Value::Array(fields[..7].to_vec()))
    );
    assert_eq!(fields[0], Value::Uint(u64::from(WIRE_VERSION)));
    let mut later = inner.clone();
    later.position.counter += 1;
    assert_ne!(
        later.signed_preimage().unwrap(),
        inner.signed_preimage().unwrap()
    );
    later = inner.clone();
    later.position.epoch += 1;
    assert_ne!(
        later.signed_preimage().unwrap(),
        inner.signed_preimage().unwrap()
    );
    later = inner.clone();
    later.sender_sig = [9; 64];
    assert_eq!(
        later.signed_preimage().unwrap(),
        inner.signed_preimage().unwrap()
    );
    // Ordering is by authenticated position, not display-only ts.
    later = inner.clone();
    later.position.counter += 1;
    later.ts = 0;
    assert!(later.position > inner.position);
}

#[test]
fn strict_inner_rejects_wrong_width_missing_position_and_protocol_alias() {
    let inner = content();
    let valid = inner.value().unwrap().array().unwrap().to_vec();
    let mut missing = valid.clone();
    missing.remove(2);
    assert!(InnerEnvelope::decode(&encode_canonical(&Value::Array(missing))).is_err());
    let mut wrong = valid.clone();
    wrong[2] = Value::Array(vec![Value::Uint(1)]);
    assert!(InnerEnvelope::decode(&encode_canonical(&Value::Array(wrong))).is_err());
    let mut wrong = valid.clone();
    wrong[7] = b(&[0; 63]);
    assert!(InnerEnvelope::decode(&encode_canonical(&Value::Array(wrong))).is_err());
    let mut wrong = valid.clone();
    wrong[5] = Value::Array(vec![
        Value::Uint(u64::from(TYPE_MANIFEST)),
        b(b"not content"),
    ]);
    assert!(InnerEnvelope::decode(&encode_canonical(&Value::Array(wrong))).is_err());
    let mut wrong = valid.clone();
    wrong[5] = b(b"untyped application bytes");
    assert!(InnerEnvelope::decode(&encode_canonical(&Value::Array(wrong))).is_err());
    let mut wrong = valid;
    wrong[0] = Value::Uint(1);
    assert!(InnerEnvelope::decode(&encode_canonical(&Value::Array(wrong))).is_err());
    let mut trailing = inner.encode().unwrap();
    trailing.push(0);
    assert!(InnerEnvelope::decode(&trailing).is_err());
}
