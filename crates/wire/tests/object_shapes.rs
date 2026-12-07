//! Structural roster checks only. These shape fixtures have dummy key/signature
//! bytes and are NOT independent byte vectors or crypto validity evidence.
use airgraph_wire::codec::{Value, encode_canonical};
use airgraph_wire::schema::{TypedObject, b, u};
use airgraph_wire::v0::*;

fn array(values: Vec<Value>) -> Value {
    Value::Array(values)
}
fn object_samples() -> Vec<Value> {
    let d = b(&[0; 32]);
    let s = b(&[0; 64]);
    let n = b(&[0; 16]);
    let card = array(vec![d.clone(), d.clone(), d.clone()]);
    let cert = array(vec![u(TYPE_DEVICE_CERT), d.clone(), d.clone(), s.clone()]);
    let succession = array(vec![
        u(TYPE_SUCCESSION_EVENT),
        u(1),
        d.clone(),
        d.clone(),
        d.clone(),
        d.clone(),
        s.clone(),
    ]);
    let prekey = array(vec![
        u(TYPE_PREKEY_ENTRY),
        d.clone(),
        d.clone(),
        u(1),
        d.clone(),
        d.clone(),
        array(vec![u(0), u(1)]),
        u(1),
        Value::Null,
        Value::Bool(false),
        s.clone(),
    ]);
    let manifest = array(vec![
        u(TYPE_MANIFEST),
        d.clone(),
        u(1),
        u(0),
        d.clone(),
        b(&[0; 24]),
    ]);
    let position = array(vec![u(0), u(0)]);
    let row = array(vec![
        d.clone(),
        d.clone(),
        d.clone(),
        u(1),
        cert.clone(),
        n.clone(),
        u(0),
        Value::Null,
    ]);
    let rows = array(vec![row]);
    let bundle = array(vec![
        u(TYPE_BUNDLE),
        d.clone(),
        u(0),
        d.clone(),
        u(2),
        rows.clone(),
        d.clone(),
        u(0),
        s.clone(),
    ]);
    let request = array(vec![
        u(TYPE_REANCHOR_REQ),
        d.clone(),
        d.clone(),
        n.clone(),
        u(1),
        prekey.clone(),
        n.clone(),
        u(1),
        s.clone(),
    ]);
    vec![
        array(vec![u(TYPE_CONTENT), b(b"application")]),
        cert.clone(),
        succession.clone(),
        prekey.clone(),
        manifest.clone(),
        array(vec![
            u(TYPE_PIECE),
            array(vec![d.clone(), u(0), u(1), u(0)]),
            b(b"opaque payload"),
            s.clone(),
        ]),
        array(vec![u(TYPE_ENTRIES), array(vec![b(&[0; 40])])]),
        array(vec![
            u(TYPE_HEAL_HEAD),
            array(vec![d.clone(), d.clone(), u(1), d.clone(), u(1), d.clone()]),
            u(1),
            b(&[0; 40]),
        ]),
        array(vec![u(TYPE_HEAL_PAGE), d.clone(), b(&[0; 49])]),
        array(vec![
            u(TYPE_HEAL_BODY_PT),
            position.clone(),
            array(vec![]),
            u(0),
            u(4),
            u(1),
            array(vec![Value::Null, Value::Null, array(vec![])]),
        ]),
        array(vec![
            u(TYPE_FOLD_CONTRIB),
            d.clone(),
            d.clone(),
            u(1),
            u(0),
            d.clone(),
            d.clone(),
            d.clone(),
        ]),
        bundle.clone(),
        array(vec![u(TYPE_BUNDLE_HOP), bundle, cert.clone(), s.clone()]),
        array(vec![
            u(TYPE_NOTICE),
            d.clone(),
            u(1),
            n.clone(),
            u(0),
            array(vec![position]),
        ]),
        array(vec![
            u(TYPE_WRITER_ADD),
            d.clone(),
            u(0),
            rows.clone(),
            s.clone(),
        ]),
        array(vec![u(TYPE_WRITER_LEAVE), d.clone(), u(0), s.clone()]),
        request.clone(),
        array(vec![
            u(TYPE_FATE),
            u(0),
            n.clone(),
            d.clone(),
            Value::Null,
            d.clone(),
            s.clone(),
        ]),
        array(vec![
            u(TYPE_CLAIM),
            n.clone(),
            d.clone(),
            d.clone(),
            array(vec![
                card.clone(),
                u(1),
                cert.clone(),
                n.clone(),
                u(2),
                u(1),
            ]),
            manifest,
            s.clone(),
        ]),
        array(vec![u(TYPE_STOP), d.clone(), u(1), s.clone()]),
        array(vec![u(TYPE_SELF_REVOKE), d.clone(), d.clone(), s.clone()]),
        array(vec![
            u(TYPE_KNOCK),
            card,
            u(1),
            cert.clone(),
            d.clone(),
            b(&[0; 1184]),
            n.clone(),
            n.clone(),
            u(2),
            u(1),
            Value::Null,
            u(0),
            b(&[]),
            d.clone(),
        ]),
        array(vec![
            u(TYPE_ACCEPT_OUTER),
            array(vec![d.clone(), u(0), u(1)]),
            array(vec![d.clone(), b(&[0; 1088])]),
            b(&[0; 40]),
        ]),
        array(vec![
            u(TYPE_ACCEPT_INNER),
            n.clone(),
            d.clone(),
            cert,
            rows,
            d.clone(),
        ]),
        array(vec![u(TYPE_REANCHOR_DROP), request, u(0), b(&[])]),
        array(vec![u(TYPE_FORWARD), u(0), array(vec![succession])]),
        array(vec![u(TYPE_PQ_KEY), u(1), b(&[0; 1184]), u(0)]),
        array(vec![u(TYPE_CENSUS), u(0), n, u(5)]),
    ]
}

#[test]
fn all_28_printed_schemas_are_exact_and_round_trip() {
    let samples = object_samples();
    assert_eq!(samples.len(), 28);
    for (offset, value) in samples.into_iter().enumerate() {
        let tag = (offset + 1) as u8;
        let object = TypedObject::new(value.clone()).unwrap();
        assert_eq!(object.tag(), tag);
        assert_eq!(TypedObject::decode(&object.encode()).unwrap(), object);
        let mut short = value.array().unwrap().to_vec();
        short.pop();
        assert!(
            TypedObject::decode(&encode_canonical(&array(short))).is_err(),
            "type {tag}"
        );
        let mut long = value.array().unwrap().to_vec();
        long.push(Value::Null);
        assert!(TypedObject::new(array(long)).is_err(), "type {tag}");
    }
}

#[test]
fn schema_constraints_precede_any_signature_operation() {
    let samples = object_samples();
    let mut wrong = samples[3].array().unwrap().to_vec();
    wrong[9] = Value::Bool(true);
    assert!(TypedObject::new(array(wrong)).is_err());
    let mut wrong = samples[8].array().unwrap().to_vec();
    let mut slot = [0; 49];
    slot[0] = 1;
    wrong[2] = b(&slot);
    assert!(TypedObject::new(array(wrong)).is_err());
    let mut wrong = samples[11].array().unwrap().to_vec();
    wrong[4] = u(3);
    assert!(TypedObject::new(array(wrong)).is_err());
    let mut wrong = samples[17].array().unwrap().to_vec();
    wrong[1] = u(1);
    assert!(TypedObject::new(array(wrong)).is_err());
    let mut wrong = samples[1].array().unwrap().to_vec();
    wrong[3] = b(&[0; 63]);
    assert!(TypedObject::new(array(wrong)).is_err());
    assert!(TypedObject::new(array(vec![u(TYPE_ENTRIES), array(vec![b(&[])])])).is_err());
    for sample in [samples[0].clone(), samples[7].clone(), samples[26].clone()] {
        assert!(TypedObject::new(sample).unwrap().signed_preimage().is_err());
    }
}
