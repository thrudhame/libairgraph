mod support;
use airgraph_core::book::{Book, Contact, Observation};
use airgraph_core::contract::AddressFamily;
use airgraph_core::ring::Lookup;
use airgraph_core::seats::*;
use support::peer;

#[test]
fn classes_run_short_and_stripe_by_writer_not_key() {
    let a = peer(10);
    let b = peer(20);
    let mut c = peer(30);
    c.pointer = "192.0.2.65:1700".parse().unwrap();
    let seats = seat_members(&[0; 32], &[a, b, c], 16);
    assert_eq!(seats.len(), 2);
    assert_eq!(seats[0].members.len(), 2);
    assert_eq!(stripe_member(&seats[0], &b.id), Some(b));
    let mut book = Book::new([0; 32], AddressFamily::Ipv4, 32);
    for id in 128..160 {
        assert_eq!(
            book.observe_contact(Contact {
                peer: peer(id),
                namer: None,
                first_hand: true
            }),
            Observation::Filed
        );
    }
    assert_eq!(book.contacts().len(), 32); // no routing class cap
}

#[test]
fn lookup_keeps_new_member_even_without_a_closer_node() {
    let a = peer(1);
    let b = peer(2);
    let c = peer(3);
    let mut lookup = Lookup::new([0; 32], vec![a]);
    assert_eq!(lookup.advance_lookup(3), vec![a]);
    lookup.observe_reply(a.id, &[b]);
    assert_eq!(lookup.advance_lookup(3), vec![b]);
    lookup.observe_reply(b.id, &[c]);
    assert_eq!(lookup.advance_lookup(3), vec![c]);
    lookup.observe_reply(c.id, &[]);
    assert!(lookup.advance_lookup(3).is_empty());
    assert!(lookup.settled());
}

#[test]
fn xor_and_prefix_edges_are_big_endian() {
    let mut id = [0; 32];
    id[0] = 0x80;
    id[31] = 1;
    assert_eq!(xor_distance(&id, &[0; 32]), id);
    assert_eq!(padded_prefix(&id, 1).unwrap()[0], 0x80);
    assert_eq!(padded_prefix(&id, 255).unwrap()[31], 0);
    assert_eq!(padded_prefix(&id, 256), Some(id));
    assert_eq!(padded_prefix(&id, 257), None);
}

fn hex_id(value: &serde_json::Value) -> [u8; 32] {
    let value = value.as_str().expect("hex id");
    assert_eq!(value.len(), 64);
    std::array::from_fn(|index| {
        u8::from_str_radix(&value[2 * index..2 * index + 2], 16).expect("hex octet")
    })
}
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn independently_derived_vectors_are_mandatory() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/id-seating.json");
    let bytes = std::fs::read(path).expect("independent reviewer seating fixture is required");
    let fixture: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        !fixture["source"]
            .as_str()
            .expect("source provenance")
            .is_empty()
    );
    let cases = fixture["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().expect("case name");
        match case["kind"].as_str().expect("case kind") {
            "xor" => assert_eq!(
                xor_distance(&hex_id(&case["left"]), &hex_id(&case["right"])),
                hex_id(&case["expected"]),
                "{name}"
            ),
            "prefix" => {
                let actual = padded_prefix(
                    &hex_id(&case["key"]),
                    u16::try_from(case["depth"].as_u64().unwrap()).unwrap(),
                );
                let expected = if case["expected"].is_null() {
                    None
                } else {
                    Some(hex_id(&case["expected"]))
                };
                assert_eq!(actual, expected, "{name}");
            }
            "class" => {
                let actual =
                    class_of(case["ip"].as_str().unwrap().parse().unwrap()).map(
                        |class| match class {
                            AddressClass::Ipv4(prefix) => format!("ipv4:{}", hex_bytes(&prefix)),
                            AddressClass::Ipv6(prefix) => format!("ipv6:{}", hex_bytes(&prefix)),
                        },
                    );
                assert_eq!(actual.as_deref(), case["expected"].as_str(), "{name}");
            }
            "seating" | "stripe" => {
                let peers: Vec<_> = case["peers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|peer| airgraph_core::contract::Peer {
                        id: hex_id(&peer["id"]),
                        pointer: peer["pointer"].as_str().unwrap().parse().unwrap(),
                    })
                    .collect();
                let seats = seat_members(
                    &hex_id(&case["target"]),
                    &peers,
                    usize::try_from(case["count"].as_u64().unwrap()).unwrap(),
                );
                if case["kind"] == "seating" {
                    let actual: Vec<Vec<_>> = seats
                        .iter()
                        .map(|seat| {
                            seat.members
                                .iter()
                                .map(|peer| hex_bytes(&peer.id))
                                .collect()
                        })
                        .collect();
                    assert_eq!(
                        serde_json::to_value(actual).unwrap(),
                        case["expected"],
                        "{name}"
                    );
                } else {
                    let actual: Vec<_> = seats
                        .iter()
                        .map(|seat| {
                            hex_bytes(&stripe_member(seat, &hex_id(&case["writer"])).unwrap().id)
                        })
                        .collect();
                    assert_eq!(
                        serde_json::to_value(actual).unwrap(),
                        case["expected"],
                        "{name}"
                    );
                }
            }
            _ => panic!("unrecognized independent case {name}"),
        }
    }
}
