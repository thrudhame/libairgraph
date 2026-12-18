use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{EntryBody, InnerEnvelope, Position, TypedObject, b, u};
use airgraph_wire::v0::{TYPE_FATE, TYPE_MANIFEST, TYPE_PREKEY_ENTRY, WIRE_VERSION};

fn content() -> InnerEnvelope {
    InnerEnvelope {
        conv_id: [1; 32],
        position: Position {
            epoch: 7,
            counter: 9,
        },
        parents: vec![[2; 32]],
        ts: 3,
        body: EntryBody::content(b"content".to_vec()),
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
fn legacy_content_envelope_and_preimage_stay_byte_exact() {
    let inner = content();
    let expected = format!(
        "88005820{}820709815820{}03820147636f6e74656e74045840{}",
        "01".repeat(32),
        "02".repeat(32),
        "05".repeat(64),
    );
    let preimage = format!(
        "87005820{}820709815820{}03820147636f6e74656e7404",
        "01".repeat(32),
        "02".repeat(32),
    );
    for (bytes, expected) in [
        (inner.encode().unwrap(), expected),
        (inner.signed_preimage().unwrap(), preimage),
    ] {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, expected);
    }
}

fn control_bodies() -> [Value; 2] {
    [
        Value::Array(vec![
            u(TYPE_PREKEY_ENTRY),
            b(&[7; 32]),
            b(&[8; 32]),
            u(1),
            b(&[9; 32]),
            b(&[1; 32]),
            Value::Array(vec![u(7), u(13)]),
            u(1),
            Value::Null,
            Value::Bool(false),
            b(&[10; 64]),
        ]),
        Value::Array(vec![
            u(TYPE_FATE),
            u(0),
            b(&[7; 16]),
            b(&[8; 32]),
            Value::Null,
            b(&[9; 32]),
            b(&[10; 64]),
        ]),
    ]
}

#[test]
fn control_body_is_signed_directly_and_does_not_alias_content() {
    for control in control_bodies() {
        let standalone = TypedObject::new(control.clone()).unwrap();
        let mut envelope = content().value().unwrap().array().unwrap().to_vec();
        envelope[5] = control.clone();
        let encoded = encode_canonical(&Value::Array(envelope.clone()));
        let decoded = InnerEnvelope::decode(&encoded).unwrap();
        assert_eq!(decoded.encode().unwrap(), encoded);
        let prefix = match &decoded.body {
            EntryBody::Prekey(prekey) => prekey.signed_preimage().unwrap(),
            EntryBody::Fate(fate) => fate.signed_preimage(),
            EntryBody::Content(_) => panic!("control decoded as content"),
        };
        assert_eq!(prefix.as_slice(), standalone.signed_preimage().unwrap());
        assert_eq!(
            decoded.signed_preimage().unwrap(),
            encode_canonical(&Value::Array(envelope[..7].to_vec()))
        );
        let mut aliased = content();
        aliased.body = EntryBody::content(standalone.encode());
        assert_ne!(
            aliased.signed_preimage().unwrap(),
            decoded.signed_preimage().unwrap()
        );
        assert_eq!(
            InnerEnvelope::decode(&aliased.encode().unwrap()).unwrap(),
            aliased
        );
        assert!(!format!("{decoded:?}").contains("7, 7, 7"));
    }
}

#[test]
fn malformed_control_bodies_are_rejected_by_both_inner_paths() {
    let [prekey, fate] = control_bodies();
    for (mut fields, index, invalid) in [
        (prekey.array().unwrap().to_vec(), 1, b(&[7; 31])),
        (
            prekey.array().unwrap().to_vec(),
            6,
            Value::Array(vec![u(7), u(7)]),
        ),
        (prekey.array().unwrap().to_vec(), 7, u(2)),
        (prekey.array().unwrap().to_vec(), 9, Value::Bool(true)),
        (fate.array().unwrap().to_vec(), 4, b(&[8; 32])),
        (fate.array().unwrap().to_vec(), 1, u(2)),
        (fate.array().unwrap().to_vec(), 6, b(&[10; 63])),
    ] {
        fields[index] = invalid;
        let mut envelope = content().value().unwrap().array().unwrap().to_vec();
        envelope[5] = Value::Array(fields);
        let value = Value::Array(envelope);
        assert!(InnerEnvelope::from_value(&value).is_err());
        assert!(InnerEnvelope::decode(&encode_canonical(&value)).is_err());
    }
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
