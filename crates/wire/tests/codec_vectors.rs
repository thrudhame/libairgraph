//! Independent expected bytes are derived by conformance/reference/codec.py.

use airgraph_wire::codec::{Value, WireError, decode_padded_one, decode_strict, encode_canonical};
use airgraph_wire::mover_frame::{Frame, FrameKind, SelectiveAck, decode_frame};
use airgraph_wire::recognition::*;
use airgraph_wire::schema::*;
use airgraph_wire::v0::*;

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn independent_reviewer_vectors() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/codec.json");
    let bytes =
        std::fs::read(path).expect("independent reviewer codec.json is required, not skipped");
    let vectors: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(!vectors["source"].as_str().unwrap().is_empty());
    let cases = vectors["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let bytes = unhex(case["hex"].as_str().unwrap());
        let result = match case["kind"].as_str().unwrap() {
            "object" => TypedObject::decode(&bytes).map(|v| v.encode()),
            "verb" => decode_verb(&bytes).and_then(|v| v.encode()),
            "frame" => decode_frame(&bytes).and_then(|v| v.encode()),
            "placement" => decode_placement(&bytes).map(|v| encode_placement(&v).to_vec()),
            "canonical" => decode_strict(&bytes).map(|v| encode_canonical(&v)),
            other => panic!("unknown vector kind {other}"),
        };
        if case["valid"].as_bool().unwrap() {
            assert_eq!(result.unwrap(), bytes, "{}", case["name"]);
        } else {
            assert!(result.is_err(), "{}", case["name"]);
        }
        if let Some(expected) = case["signed_preimage_hex"].as_str() {
            assert_eq!(
                TypedObject::decode(&bytes)
                    .unwrap()
                    .signed_preimage()
                    .unwrap(),
                unhex(expected)
            );
        }
    }
    check_independent_geometry_and_recognition(&vectors);
}

fn check_independent_geometry_and_recognition(vectors: &serde_json::Value) {
    let geometry = derive_box_geometry().unwrap();
    for (name, actual) in [
        ("page", geometry.piece_payload_bytes),
        ("piece", geometry.piece_bytes),
        ("wire_piece", geometry.wire_piece_bytes),
        ("box", geometry.box_bytes),
        ("outer_overhead", geometry.outer_overhead_bytes),
    ] {
        assert_eq!(
            actual as u64,
            vectors["geometry"][name].as_u64().unwrap(),
            "{name}"
        );
    }
    let recognition = &vectors["recognition"];
    let ids: Vec<Digest> = recognition["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| unhex(id.as_str().unwrap()).try_into().unwrap())
        .collect();
    let salt = unhex(recognition["salt_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let digest = unhex(recognition["bloom_digest_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    assert_eq!(
        encode_canonical(&set_fingerprint_preimage(ids.iter().copied())),
        unhex(recognition["fingerprint_preimage_hex"].as_str().unwrap())
    );
    assert_eq!(
        encode_canonical(&bloom_preimage(&salt, &ids[1])),
        unhex(recognition["bloom_preimage_hex"].as_str().unwrap())
    );
    for vector in recognition["bloom_positions"].as_array().unwrap() {
        let bits = vector["bits"].as_u64().unwrap() as usize;
        assert_eq!(
            serde_json::json!(bloom_indices(&digest, bits)),
            vector["indices"]
        );
    }
}

#[test]
fn rfc_8949_shortest_boundaries_and_rejections() {
    // Literal RFC 8949 Appendix A cases, not bytes emitted by this implementation.
    for (number, hex) in [
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65535, "19ffff"),
        (65536, "1a00010000"),
        (4294967296, "1b0000000100000000"),
        (u64::MAX, "1bffffffffffffffff"),
    ] {
        assert_eq!(decode_strict(&unhex(hex)).unwrap(), Value::Uint(number));
        assert_eq!(encode_canonical(&Value::Uint(number)), unhex(hex));
    }
    for hex in [
        "1800",
        "190018",
        "1a00000100",
        "1b0000000000010000",
        "9f00ff",
        "5f40ff",
        "a0",
        "c000",
        "f9fc00",
        "20",
        "f7",
        "81",
        "5bffffffffffffffff",
        "61ff",
    ] {
        assert!(decode_strict(&unhex(hex)).is_err(), "{hex}");
    }
    assert_eq!(decode_strict(&[0, 1]), Err(WireError::TrailingBytes));
    assert_eq!(
        decode_padded_one(&[0, 0xff, 0xfe]).unwrap(),
        (Value::Uint(0), 1)
    );
    assert_eq!(decode_strict(&[0xf4]).unwrap(), Value::Bool(false));
    assert_eq!(decode_strict(&[0xf5]).unwrap(), Value::Bool(true));
    assert_eq!(decode_strict(&[0xf6]).unwrap(), Value::Null);
}

#[test]
fn card_cert_piece_preimages_and_fixed_geometry() {
    let card = Card {
        persona_pub: [1; 32],
        h_next: [2; 32],
        pq_fp: [3; 32],
    };
    assert_eq!(card.encode().len(), 103);
    assert_eq!(Card::decode(&card.encode()).unwrap(), card);
    let cert = DeviceCert {
        persona_pub: [1; 32],
        device_pub: [2; 32],
        sig: [3; 64],
    };
    assert_eq!(
        TypedObject::new(cert.value())
            .unwrap()
            .signed_preimage()
            .unwrap(),
        cert.signed_preimage()
    );
    let piece = Piece {
        frag: FragHeader {
            blob_ref: [7; 32],
            index: 0,
            count: 1,
            kind: 0,
        },
        payload: vec![9],
        piece_sig: [3; 64],
    };
    assert_eq!(
        Piece::decode(&encode_canonical(&piece.value())).unwrap(),
        piece
    );
    assert_eq!(
        TypedObject::new(piece.value())
            .unwrap()
            .signed_preimage()
            .unwrap(),
        piece.signed_preimage().unwrap()
    );
    let geometry = derive_box_geometry().unwrap();
    // Width arithmetic from SPEC 5.5.4 + RFC array/bstr heads. Independent
    // reviewer vectors must separately cover this full-page calculation.
    assert_eq!(
        geometry.piece_payload_bytes,
        1 + 1 + 3 + 21 * 32 + 3 + 208 * 49
    );
    assert_eq!(
        geometry.wire_piece_bytes,
        NONCE_BYTES + geometry.piece_bytes + AEAD_TAG_BYTES
    );
    assert_eq!(
        geometry.box_bytes,
        geometry.wire_piece_bytes + geometry.outer_overhead_bytes
    );
    let frame = BoxFrame {
        outer_key: [1; 32],
        outer_sig: [2; 64],
        placement: Placement::new([0; 32], 256).unwrap(),
        proof: 7u64.to_be_bytes(),
        wire_piece: vec![3; geometry.wire_piece_bytes],
    };
    assert_eq!(BoxFrame::decode(&frame.encode()).unwrap(), frame);
    assert_eq!(frame.outer_signature_preimage(), frame.wire_piece);
    let mut wrong = frame.clone();
    wrong.wire_piece.pop();
    assert!(BoxFrame::decode(&wrong.encode()).is_err());
}

#[test]
fn placement_is_fixed_be_and_ancestor_prefix_not_depth_order() {
    let mut key = [0; 32];
    key[0] = 0xa0;
    let paid = Placement::new(key, 3).unwrap();
    let bytes = encode_placement(&paid);
    assert_eq!(bytes.len(), 34);
    assert_eq!(&bytes[32..], &[0, 3]);
    assert_eq!(decode_placement(&bytes).unwrap(), paid);
    assert!(Placement::new(key, 2).is_err());
    assert!(Placement::new([0; 32], 257).is_err());
    let mut ancestor = [0; 32];
    ancestor[0] = 0x80;
    assert!(Placement::new(ancestor, 1).unwrap().covers(&paid));
    assert!(!Placement::new([0; 32], 1).unwrap().covers(&paid));
    // A zero suffix permits a deeper prefix match even when paid depth is less.
    assert!(
        Placement::new([0; 32], 8)
            .unwrap()
            .covers(&Placement::new([0; 32], 0).unwrap())
    );
}

#[test]
fn all_eight_verbs_epoch_and_register_shapes() {
    let shelf = Placement::new([0; 32], 4).unwrap();
    let verbs = [
        Verb::Get {
            shelf,
            recognition: Recognition::Fingerprint([0; 16]),
        },
        Verb::Data {
            shelf,
            snapshot: [0; 16],
            boxes: vec![],
        },
        Verb::Register {
            shelf,
            write_depth: 5,
            epoch: 7,
        },
        Verb::Index { shelf, epoch: 7 },
        Verb::Wake {
            shelf,
            fingerprint: [0; 16],
        },
        Verb::FindNode { target: [0; 32] },
        Verb::Ping,
        Verb::Forward {
            to: "[::1]:1700".parse().unwrap(),
            hops_left: 6,
            message: Box::new(Verb::Ping),
        },
    ];
    for (offset, verb) in verbs.iter().enumerate() {
        assert_eq!(usize::from(verb.opcode()), offset + 1);
        assert_eq!(decode_verb(&verb.encode().unwrap()).unwrap(), *verb);
    }
    let mut register = verbs[2].value().array().unwrap().to_vec();
    register.push(b(&[3; 32]));
    assert!(decode_verb(&encode_canonical(&Value::Array(register))).is_err());
    let mut ordinary = verbs[4].value().array().unwrap().to_vec();
    ordinary.push(Value::Uint(7));
    assert!(decode_verb(&encode_canonical(&Value::Array(ordinary))).is_err());
    let deposit = Verb::Deposit {
        shelf,
        snapshot: [0; 16],
        epoch: 7,
        boxes: vec![],
    };
    assert_eq!(decode_verb(&deposit.encode().unwrap()).unwrap(), deposit);
    for tag in 0..=TYPE_COUNT + 1 {
        if tag == 0 || tag > TYPE_COUNT {
            assert!(TypedObject::new(Value::Array(vec![u(tag)])).is_err());
        }
    }
    assert_eq!(
        [
            TYPE_CONTENT,
            TYPE_DEVICE_CERT,
            TYPE_SUCCESSION_EVENT,
            TYPE_PREKEY_ENTRY,
            TYPE_MANIFEST,
            TYPE_PIECE,
            TYPE_ENTRIES,
            TYPE_HEAL_HEAD,
            TYPE_HEAL_PAGE,
            TYPE_HEAL_BODY_PT,
            TYPE_FOLD_CONTRIB,
            TYPE_BUNDLE,
            TYPE_BUNDLE_HOP,
            TYPE_NOTICE,
            TYPE_WRITER_ADD,
            TYPE_WRITER_LEAVE,
            TYPE_REANCHOR_REQ,
            TYPE_FATE,
            TYPE_CLAIM,
            TYPE_STOP,
            TYPE_SELF_REVOKE,
            TYPE_KNOCK,
            TYPE_ACCEPT_OUTER,
            TYPE_ACCEPT_INNER,
            TYPE_REANCHOR_DROP,
            TYPE_FORWARD,
            TYPE_PQ_KEY,
            TYPE_CENSUS
        ],
        std::array::from_fn::<_, 28, _>(|i| (i + 1) as u8)
    );
}

#[test]
fn ipv6_nodes_and_contextual_replies() {
    let nodes = (1..=32)
        .map(|n| NodeInfo {
            pointer: format!("[2001:db8::{n}]:1700").parse().unwrap(),
            id: [n; 32],
        })
        .collect::<Vec<_>>();
    let reply = Response::Nodes(nodes);
    assert_eq!(Response::decode(&reply.encode().unwrap()).unwrap(), reply);
    assert!(reply.encode().unwrap().len() > 1232);
    for reply in [
        Response::Accepted,
        Response::Refused {
            closer: vec![[1; 32]],
        },
        Response::Pong,
        Response::RecognitionChallenge { salt: [7; 16] },
        Response::Listing {
            entries: vec![ListingEntry {
                id: [3; 32],
                write_depth: 5,
            }],
            holder: Some([4; 32]),
        },
    ] {
        assert_eq!(Response::decode(&reply.encode().unwrap()).unwrap(), reply);
    }
}

#[test]
fn frame_exact_lengths_controls_ack_and_authentication_is_not_decoding() {
    let frame = Frame {
        kind: FrameKind::ReplyPart,
        session: [1; 16],
        sequence: 2,
        token: [3; 32],
        part_index: 0,
        part_count: 1,
        payload: vec![4; PART_PAYLOAD_BYTES + PART_ROUND_BYTES],
        mac: Some([5; 32]),
    };
    let bytes = frame.encode().unwrap();
    assert_eq!(bytes.len(), 1232);
    assert_eq!(decode_frame(&bytes).unwrap(), frame);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_frame(&trailing).is_err());
    let mut wrong = bytes;
    wrong[66] -= 1;
    assert!(decode_frame(&wrong).is_err());
    for kind in 1..=15 {
        let decoded = FrameKind::from_byte(kind).unwrap();
        assert_eq!(decoded as u8, kind);
        assert_eq!(decoded.authenticated(), kind > 2);
    }
    assert!(FrameKind::from_byte(0).is_err());
    let ack = SelectiveAck { base: 64, bits: 5 };
    assert_eq!(SelectiveAck::decode(&ack.encode()).unwrap(), ack);
    assert!(ack.acknowledges(64));
    assert!(!ack.acknowledges(65));
    assert!(ack.acknowledges(66));
    assert!(!ack.acknowledges(63));
}

#[test]
fn bloom_get_round_trips_each_size_class() {
    for bits in [
        4096,
        8192,
        16384,
        32768,
        1048576,
        8 * (REASSEMBLY_BYTES / 2),
    ] {
        let mut bitmap = vec![0; bits / 8];
        *bitmap.last_mut().unwrap() = 128;
        let raw = bloom_get_bytes(&bitmap);
        let get = decode_verb(&raw).unwrap();
        let Verb::Get {
            recognition: Recognition::Bloom { bloom, .. },
            ..
        } = &get
        else {
            panic!("expected Bloom GET");
        };
        assert_eq!(bloom.bits(), bitmap);
        assert_eq!(get.encode().unwrap(), raw);
    }
}

#[test]
fn bloom_get_rejects_invalid_bitmap_widths() {
    for bits in [4000, 6144, 0, 2048] {
        assert!(matches!(
            decode_verb(&bloom_get_bytes(&vec![0; bits / 8])),
            Err(WireError::Schema(_))
        ));
    }
}

fn bloom_get_bytes(bitmap: &[u8]) -> Vec<u8> {
    encode_canonical(&Value::Array(vec![
        Value::Uint(OP_GET.into()),
        Value::Uint(4),
        b(&[0; KEY_BYTES]),
        Value::Array(vec![
            Value::Uint(1),
            b(&[6; FINGERPRINT_BYTES]),
            b(&[8; BLOOM_SALT_BYTES]),
            b(bitmap),
        ]),
    ]))
}

#[test]
fn bloom_large_occupancy_boundary_uses_the_decoded_width() {
    for (ones, high_risk) in [(1723, false), (3444, false), (3445, true)] {
        let mut bitmap = vec![0; 1024];
        for bit in 0..ones {
            bitmap[bit / 8] |= 1 << (bit % 8);
        }
        let Verb::Get {
            recognition: Recognition::Bloom { bloom, .. },
            ..
        } = decode_verb(&bloom_get_bytes(&bitmap)).unwrap()
        else {
            panic!("expected Bloom GET");
        };
        assert_eq!(bloom.has_high_false_positive_risk(), high_risk);
    }
}

#[test]
fn recognition_collision_same_token_and_bounded_batches() {
    let ids = (0..40).map(|n| [n; 32]).collect::<Vec<_>>();
    let canonical = set_fingerprint_preimage([ids[2], ids[1], ids[2]]);
    assert_eq!(canonical, Value::Array(vec![b(&ids[1]), b(&ids[2])]));
    assert_eq!(fingerprint_from_digest([9; 32]), [9; 16]);
    assert_eq!(bloom_indices(&[0xff; 32], MIN_BLOOM_BITS), [4095; 4]);
    let mut history = SnapshotHistory::default();
    history.remember([1; 16], [ids[0]]);
    history.remember([1; 16], [ids[1]]);
    assert!(history.resolve(&[1; 16]).is_none());
    for n in 0..20 {
        history.remember([n; 16], [ids[0]]);
    }
    assert_eq!(history.len(), 16);
    assert!(!history.is_empty());
    let mut ask = RecognitionAsk::new([7; 32]);
    let fp = Recognition::Fingerprint([99; 16]);
    let shelf = RecognitionShelf {
        fingerprint: [2; 16],
        randomized_ids: &ids,
        history: &history,
    };
    assert_eq!(
        ask.select([7; 32], &fp, shelf, [8; 16], |_, _| [0; 32])
            .unwrap(),
        RecognitionSelection::Challenge {
            token: [7; 32],
            salt: [8; 16]
        }
    );
    let mut bloom = Bloom::empty([8; 16], MIN_BLOOM_BITS).unwrap();
    bloom.insert_digest(&[0; 32]);
    assert!(bloom.contains_digest(&[0; 32]));
    let fallback = Recognition::Bloom {
        fingerprint: [99; 16],
        bloom: Box::new(bloom),
    };
    assert_eq!(
        Recognition::from_value(&fallback.value()).unwrap(),
        fallback
    );
    assert!(
        ask.select([6; 32], &fallback, shelf, [8; 16], |_, _| [0; 32])
            .is_err()
    );
    let first = ask
        .select([7; 32], &fallback, shelf, [8; 16], |_, _| [0xff; 32])
        .unwrap();
    let second = ask
        .select([7; 32], &fallback, shelf, [8; 16], |_, _| [0xff; 32])
        .unwrap();
    let (RecognitionSelection::Boxes(first), RecognitionSelection::Boxes(second)) = (first, second)
    else {
        panic!("fallback must produce boxes")
    };
    assert_eq!(first.len(), 32);
    assert_eq!(second.len(), 8);
    assert!(first.iter().all(|id| !second.contains(id)));
}

#[test]
fn bloom_omits_held_and_false_positive_boxes_until_a_fresh_salt() {
    let held = [10; 32];
    let missing = [11; 32];
    let extra = [12; 32];
    let history = SnapshotHistory::default();
    let digest = |salt: &[u8; 16], id: &Digest| {
        if *id == missing && salt[0] != 1 {
            [0xff; 32]
        } else {
            [0; 32]
        }
    };
    let run = |token: [u8; 32], salt: [u8; 16], holder: &[Digest], reader: &[Digest]| {
        let mut ask = RecognitionAsk::new(token);
        let shelf = RecognitionShelf {
            fingerprint: [30; 16],
            randomized_ids: holder,
            history: &history,
        };
        let fingerprint = [31; 16];
        let choice = ask
            .select(
                token,
                &Recognition::Fingerprint(fingerprint),
                shelf,
                salt,
                digest,
            )
            .unwrap();
        assert_eq!(choice, RecognitionSelection::Challenge { token, salt });
        let mut bloom = Bloom::empty(salt, MIN_BLOOM_BITS).unwrap();
        for id in reader {
            bloom.insert_digest(&digest(&salt, id));
        }
        let fallback = Recognition::Bloom {
            fingerprint,
            bloom: Box::new(bloom),
        };
        ask.select(token, &fallback, shelf, [255; 16], digest)
            .unwrap()
    };
    assert_eq!(
        run([1; 32], [1; 16], &[held], &[held, extra]),
        RecognitionSelection::Boxes(vec![])
    );
    assert_eq!(
        run([2; 32], [1; 16], &[held, missing], &[held]),
        RecognitionSelection::Boxes(vec![])
    );
    assert_eq!(
        run([3; 32], [2; 16], &[held, missing], &[held]),
        RecognitionSelection::Boxes(vec![missing])
    );
}
