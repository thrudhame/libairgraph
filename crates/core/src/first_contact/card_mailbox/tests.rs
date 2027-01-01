use super::*;
use crate::first_contact::tests::{EPOCH, TestEntropy, identity, target};
use crate::identity::next_commitment;
use airgraph_crypto::kem::derive_pq_companion;
use airgraph_crypto::persona::derive_persona;
use airgraph_crypto::sign::{public_key, sign};
use airgraph_wire::v0::TYPE_SUCCESSION_EVENT;

mod intent;

fn seed(generation: u64) -> Secret<32> {
    if generation == 0 {
        Secret::new([0; 32])
    } else {
        derive_persona(&Secret::new([7; 32]), generation).unwrap()
    }
}

fn card(generation: u64) -> Card {
    Card {
        persona_pub: public_key(&seed(generation)),
        h_next: next_commitment(&public_key(&seed(generation + 1))).unwrap(),
        pq_fp: derive_pq_companion(&seed(generation))
            .unwrap()
            .fingerprint()
            .unwrap(),
    }
}

fn signed(generation: u64, previous: [u8; 32], next: Card, signer: &Secret<32>) -> Value {
    let mut fields = vec![
        u(TYPE_SUCCESSION_EVENT),
        Value::Uint(generation),
        b(&previous),
        b(&next.persona_pub),
        b(&next.h_next),
        b(&next.pq_fp),
    ];
    let preimage = encode_canonical(&Value::Array(fields.clone()));
    fields.push(b(&sign(signer, &preimage)));
    Value::Array(fields)
}

fn event(generation: u64, next: Card) -> Value {
    signed(
        generation,
        public_key(&seed(generation - 1)),
        next,
        &seed(generation),
    )
}

fn chain(last: u64) -> Vec<Value> {
    (1..=last).map(|g| event(g, card(g))).collect()
}

pub(crate) fn first_path_fixture() -> ContactPath {
    ContactPath::new(card(0)).unwrap().walk(&chain(1)).unwrap()
}

pub(crate) fn successor_fixture() -> (ContactPath, SelfIdentity) {
    let path = ContactPath::new(card(1)).unwrap().walk(&chain(2)).unwrap();
    let persona_seed = seed(2);
    let device_seed = Secret::new([44; 32]);
    let cert = crate::identity::mint_device_cert(&persona_seed, public_key(&device_seed)).unwrap();
    let local = crate::author::LocalIdentity {
        persona_seed,
        device_seed,
        cert,
    };
    let identity = SelfIdentity::restore(path.card(), std::sync::Arc::new(local)).unwrap();
    (path, identity)
}

pub(crate) fn forward_fixture(epoch: u64, fork: bool, rng: &mut dyn Entropy) -> VerifiedBox {
    let mut events = chain(2);
    if fork {
        let mut next = card(2);
        next.pq_fp[0] ^= 1;
        events[1] = event(2, next);
    }
    let value = Value::Array(vec![
        u(TYPE_FORWARD),
        Value::Uint(epoch),
        Value::Array(events),
    ]);
    seal_object(Kind::Forward, card(1), epoch, &value, rng)
        .unwrap()
        .remove(0)
}

fn notice(old: Card, epoch: u64, events: Vec<Value>, rng: &mut TestEntropy) -> Vec<VerifiedBox> {
    let value = Value::Array(vec![
        u(TYPE_FORWARD),
        Value::Uint(epoch),
        Value::Array(events),
    ]);
    seal_object(Kind::Forward, old, EPOCH, &value, rng).unwrap()
}

fn sweep(old: Card) -> CardSweep {
    CardSweep::new(&ContactPath::new(old).unwrap(), EPOCH, None).unwrap()
}

fn fragment(old: Card, boxed: &VerifiedBox) -> Fragment {
    Fragment::open(old, EPOCH, boxed.checked_frame().unwrap().wire_piece()).unwrap()
}

#[test]
fn full_paid_postings_use_fresh_references_and_current_context_only() {
    let owner = identity(7);
    let (old, key) = target(&owner);
    let mut rng = TestEntropy(234);
    let a = seal_posting(&owner, 1, EPOCH, &mut rng).unwrap();
    let b = seal_posting(&owner, u64::MAX, EPOCH, &mut rng).unwrap();
    assert_eq!(a.byte_len(), derive_box_geometry().unwrap().box_bytes);
    assert_eq!(a.placement(), card_shelf(&old, EPOCH, 12).unwrap());
    assert_ne!(a.id(), b.id());
    let first = fragment(old, &a);
    let second = fragment(old, &b);
    assert_ne!(first.reference, second.reference);
    assert_ne!(&first.chunk[..NONCE_BYTES], &second.chunk[..NONCE_BYTES]);
    assert_eq!((first.index, first.count), (0, 1));
    let mut current = sweep(old);
    for boxed in [&b, &a, &b] {
        current.observe(boxed).unwrap();
    }
    assert_eq!(current.held.generation(), None);
    assert_eq!(current.finish(), Selection::Key(Box::new(key)));
    for epoch in [EPOCH - 1, EPOCH + 1] {
        let mut adjacent = CardSweep::new(&ContactPath::new(old).unwrap(), epoch, None).unwrap();
        assert!(adjacent.observe(&a).is_err());
        assert!(Fragment::open(old, epoch, a.checked_frame().unwrap().wire_piece()).is_err());
        assert_eq!(adjacent.finish(), Selection::Unavailable);
    }
    for changed in [
        Card {
            h_next: [42; 32],
            ..old
        },
        Card {
            pq_fp: [11; 32],
            ..old
        },
    ] {
        let mut other = sweep(changed);
        assert_ne!(other.shelf(), a.placement());
        assert!(other.observe(&a).is_err());
        assert_eq!(other.finish(), Selection::Unavailable);
    }
}

#[test]
fn posting_checks_the_opened_epoch_key_and_exact_object_even_with_a_valid_wrap() {
    let (old, key) = target(&identity(7));
    let (_, wrong) = target(&identity(8));
    let mut rng = TestEntropy(55);
    let mut current = sweep(old);
    assert!(CardSweep::new(&current.held, EPOCH, Some(&wrong)).is_err());
    for (epoch, pk) in [
        (EPOCH - 1, &key[..]),
        (EPOCH, &wrong[..]),
        (EPOCH, &key[..1183]),
    ] {
        let value = Value::Array(vec![u(TYPE_PQ_KEY), u(1), b(pk), Value::Uint(epoch)]);
        let boxes = seal_object(Kind::Posting, old, EPOCH, &value, &mut rng).unwrap();
        assert!(current.observe(&boxes[0]).is_err());
    }
    assert_eq!(current.finish(), Selection::Unavailable);
    let mut invalid = key;
    invalid[0] = 1;
    invalid[1] = (invalid[1] & 0xf0) | 13;
    let matching = Card {
        pq_fp: airgraph_crypto::digest::hash_canonical(&Value::Array(vec![
            Value::Text("airgraph:pq-fp:v0".into()),
            b(&invalid),
        ]))
        .unwrap(),
        ..old
    };
    let value = Value::Array(vec![u(TYPE_PQ_KEY), u(1), b(&invalid), Value::Uint(EPOCH)]);
    let boxes = seal_object(Kind::Posting, matching, EPOCH, &value, &mut rng).unwrap();
    assert!(sweep(matching).observe(&boxes[0]).is_err());
}

#[test]
fn successor_beats_bundled_and_posted_keys_in_both_orders_then_requires_its_own_key() {
    let owner = identity(7);
    let (old, key) = target(&owner);
    assert_eq!(old, card(1));
    let held = ContactPath::new(old).unwrap();
    let mut rng = TestEntropy(23);
    let posting = seal_posting(&owner, 1, EPOCH, &mut rng).unwrap();
    let short = notice(old, EPOCH, chain(2), &mut rng);
    let long = notice(old, EPOCH, chain(5), &mut rng);
    for order in [
        [&posting, &short[0], &long[0]],
        [&long[0], &short[0], &posting],
    ] {
        let mut current = CardSweep::new(&held, EPOCH, Some(&key)).unwrap();
        for boxed in order {
            current.observe(boxed).unwrap();
        }
        let Selection::Successor(next) = current.finish() else {
            panic!("expected succession")
        };
        assert_eq!(next.card(), card(5));
        assert_eq!(next.generation(), Some(5));
        assert_eq!(ContactPath::from_value(&next.value()).unwrap(), next);
        assert!(CardSweep::new(&next, EPOCH, Some(&key)).is_err());
        let mut follow = CardSweep::new(&next, EPOCH, None).unwrap();
        assert!(follow.observe(&posting).is_err());
        assert_eq!(follow.finish(), Selection::Unavailable);
    }
    assert_eq!(
        CardSweep::new(&held, EPOCH, Some(&key)).unwrap().finish(),
        Selection::Key(Box::new(key))
    );
}

#[test]
fn bare_generation_two_walk_skips_prefix_signatures_but_checks_all_later_links() {
    let held = ContactPath::new(card(2)).unwrap();
    let mut events = chain(5);
    events[0] = signed(1, public_key(&seed(0)), card(1), &seed(9));
    let verified = held.walk(&events).unwrap();
    assert_eq!(verified.card(), card(5));
    assert_eq!(
        verified.value().array().unwrap()[1].array().unwrap().len(),
        3
    );
    assert!(held.walk(&events[1..]).is_err());
    assert!(held.walk(&events[..2]).is_err());
    for i in 2..5 {
        let mut bad = events.clone();
        bad[i] = signed(
            i as u64 + 1,
            card(i as u64).persona_pub,
            card(i as u64 + 1),
            &seed(9),
        );
        assert!(held.walk(&bad).is_err());
    }
    let wrong = Card {
        pq_fp: [0; 32],
        ..card(2)
    };
    events[1] = event(2, wrong);
    assert!(held.walk(&events).is_err());
    assert!(ContactPath::new(wrong).unwrap().walk(&chain(5)).is_err());
    let mut disconnected = chain(5);
    disconnected[3] = signed(4, card(1).persona_pub, card(4), &seed(4));
    assert!(held.walk(&disconnected).is_err());
    let mut broken = chain(5);
    broken[3] = event(
        4,
        Card {
            h_next: [0; 32],
            ..card(4)
        },
    );
    assert!(held.walk(&broken).is_err());
    let mut jump = chain(5);
    jump.remove(3);
    assert!(held.walk(&jump).is_err());
    let mut cycle = chain(3);
    cycle[2] = event(
        3,
        Card {
            h_next: next_commitment(&card(2).persona_pub).unwrap(),
            ..card(3)
        },
    );
    cycle.push(signed(4, card(3).persona_pub, card(2), &seed(2)));
    assert!(held.walk(&cycle).is_err());
}

#[test]
fn installed_generation_and_signed_bytes_survive_followup_and_restore() {
    let root = ContactPath::new(card(1)).unwrap();
    let installed = root.walk(&chain(3)).unwrap();
    let mut rng = TestEntropy(123);
    let mut current = CardSweep::new(&installed, EPOCH, None).unwrap();
    let mut changed = chain(5);
    changed[2] = event(
        3,
        Card {
            pq_fp: [9; 32],
            ..card(3)
        },
    );
    current
        .observe(&notice(card(3), EPOCH, changed, &mut rng)[0])
        .unwrap();
    let Selection::Conflict { first, second } = current.finish() else {
        panic!("lost fork")
    };
    assert_eq!(first, installed);
    assert_ne!(first.value(), second.value());
    let shifted = vec![
        signed(1, public_key(&seed(0)), card(9), &seed(9)),
        signed(2, card(9).persona_pub, card(1), &seed(1)),
        signed(3, card(1).persona_pub, card(2), &seed(2)),
        signed(4, card(2).persona_pub, card(3), &seed(3)),
        signed(5, card(3).persona_pub, card(4), &seed(4)),
    ];
    assert!(root.walk(&shifted).is_ok());
    assert!(installed.walk(&shifted).is_err());
    let later = installed.walk(&chain(5)).unwrap();
    assert!(later.extends(&installed));
    let forged = Value::Array(vec![
        card(1).value(),
        Value::Array(vec![signed(2, card(1).persona_pub, card(2), &seed(8))]),
    ]);
    assert!(ContactPath::from_value(&forged).is_err());
}

#[test]
fn valid_forks_keep_both_verified_paths_and_invalid_notices_do_not_vote() {
    let old = card(1);
    let mut rng = TestEntropy(543);
    let mut changed = chain(3);
    changed[1] = event(
        2,
        Card {
            pq_fp: [99; 32],
            ..card(2)
        },
    );
    let a = notice(old, EPOCH, chain(5), &mut rng);
    let b = notice(old, EPOCH, changed, &mut rng);
    for order in [[&a[0], &b[0]], [&b[0], &a[0]]] {
        let mut current = sweep(old);
        for boxed in order {
            current.observe(boxed).unwrap();
        }
        let Selection::Conflict { first, second } = current.finish() else {
            panic!("lost fork")
        };
        assert!(!first.extends(&second) && !second.extends(&first));
        for path in [first, second] {
            assert_eq!(ContactPath::from_value(&path.value()).unwrap(), path);
        }
    }
    let mut current = sweep(old);
    let mut invalid = chain(3);
    invalid[1] = signed(2, old.persona_pub, card(2), &seed(6));
    for bad in [
        notice(old, EPOCH, invalid, &mut rng),
        notice(old, EPOCH + 1, chain(3), &mut rng),
    ] {
        assert!(current.observe(&bad[0]).is_err());
    }
    current.observe(&a[0]).unwrap();
    assert!(matches!(current.finish(), Selection::Successor(_)));
}

#[test]
fn reversed_multibox_walk_deduplicates_and_late_conflict_revokes_the_set() {
    let old = card(2);
    let mut rng = TestEntropy(223);
    let boxes = notice(old, EPOCH, chain(56), &mut rng);
    assert_eq!(boxes.len(), 2);
    for conflict in [false, true] {
        let mut current = sweep(old);
        current.observe(&boxes[1]).unwrap();
        let bytes = current.partial_bytes();
        assert_eq!(bytes, chunk_capacity(1, 2).unwrap());
        current.observe(&boxes[1]).unwrap();
        assert_eq!(current.partial_bytes(), bytes);
        assert!(current.complete.is_empty());
        current.observe(&boxes[0]).unwrap();
        assert_eq!(current.partial_bytes(), 0);
        current.observe(&boxes[1]).unwrap();
        if conflict {
            let mut different = fragment(old, &boxes[1]);
            different.chunk[0] ^= 1;
            assert!(current.insert(different).is_err());
            assert!(current.observe(&boxes[1]).is_err());
            assert_eq!(current.finish(), Selection::Unavailable);
        } else {
            let Selection::Successor(path) = current.finish() else {
                panic!("missing walk")
            };
            assert_eq!(path.card(), card(56));
        }
    }
}

#[test]
fn disputed_reference_never_wins_even_if_invalid_bytes_arrive_first() {
    let owner = identity(7);
    let old = owner.card();
    let valid = seal_posting(&owner, 1, EPOCH, &mut TestEntropy(19)).unwrap();
    for invalid_first in [true, false] {
        let mut current = sweep(old);
        let mut bad = fragment(old, &valid);
        bad.chunk[55] ^= 1;
        if !invalid_first {
            current.observe(&valid).unwrap();
        }
        assert!(current.insert(bad).is_err());
        assert!(current.observe(&valid).is_err());
        assert_eq!(current.disputed.len(), 1);
        assert_eq!(current.finish(), Selection::Unavailable);
    }
    let mut current = sweep(old);
    let mut piece = fragment(old, &valid);
    piece.kind = Kind::Forward;
    piece.count = 2;
    current.insert(piece).unwrap();
    assert!(current.observe(&valid).is_err());
    assert_eq!(current.partial_bytes(), 0);
    assert_eq!(current.finish(), Selection::Unavailable);
}

#[test]
fn exact_geometry_tracks_cbor_widths_padme_and_sparse_budget() {
    let target = derive_box_geometry().unwrap().wire_piece_bytes;
    for (index, count) in [(0, 1), (23, 24), (24, 32), (255, 256), (256, COUNT_MAX)] {
        let cap = chunk_capacity(index, count).unwrap();
        let frame = container([0; 32], index, count, vec![0; cap]);
        assert_eq!(encode_canonical(&frame).len() + SEAL, target);
    }
    let single = chunk_capacity(0, 1).unwrap() - SEAL;
    assert_eq!(geometry(single).unwrap(), (1, single));
    assert_eq!(geometry(single + 1).unwrap().0, 2);
    assert_eq!(padded_count(17), 18);
    assert_eq!(geometry(16 * chunk_capacity(0, 16).unwrap()).unwrap().0, 18);
    let mut current = sweep(card(2));
    let size = chunk_capacity(COUNT_MAX - 1, COUNT_MAX).unwrap();
    let limit = REASSEMBLY_BYTES / size;
    for i in 0..=limit {
        let mut reference = [0; 32];
        reference[..8].copy_from_slice(&(i as u64).to_be_bytes());
        current
            .insert(Fragment {
                kind: Kind::Forward,
                reference,
                index: COUNT_MAX - 1,
                count: COUNT_MAX,
                chunk: vec![0; size],
            })
            .unwrap();
    }
    assert_eq!(current.partial_bytes(), limit * size);
    assert!(!current.partial.contains_key(&[0; 32]));
    assert!(current.partial.values().all(|set| set.pieces.len() == 1));
}

#[test]
fn outer_layer_requires_type_aad_canonical_head_and_bounded_index() {
    let old = card(2);
    let key = Kind::Forward.key(old, EPOCH).unwrap();
    let aad = encode_canonical(&Value::Array(vec![u(TYPE_FORWARD)]));
    let chunk = vec![0; chunk_capacity(0, 1).unwrap()];
    let good = container([8; 32], 0, 1, chunk.clone());
    for wrong in [Vec::new(), Kind::Posting.aad()] {
        let wire = aead_seal(&key, &[4; 24], &wrong, &encode_canonical(&good)).unwrap();
        assert!(Fragment::open(old, EPOCH, &wire).is_err());
    }
    let mut bad_head = good.array().unwrap().to_vec();
    bad_head[1] = u(0);
    for bad in [
        Value::Array(bad_head),
        container([8; 32], 1, 1, chunk.clone()),
        container([8; 32], 0, 0, chunk.clone()),
        container([8; 32], 0, COUNT_MAX + 1, chunk.clone()),
        container([8; 32], 0, 17, chunk),
        container([8; 32], 0, 1, vec![1]),
    ] {
        let wire = aead_seal(&key, &[7; 24], &aad, &encode_canonical(&bad)).unwrap();
        assert!(Fragment::open(old, EPOCH, &wire).is_err());
    }
}
