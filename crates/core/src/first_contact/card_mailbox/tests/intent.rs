use super::*;
use crate::contract::WallTime;
use crate::first_contact::{ContactStatus, OutboundKnock, PendingContact, tests::terms};
use std::time::Duration;

fn now() -> WallTime {
    WallTime(Duration::from_secs(
        EPOCH * airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600,
    ))
}

#[test]
fn pending_successor_drops_bundled_key_and_promotes_with_verified_path_only() {
    let alice = identity(5);
    let (old, key) = target(&identity(7));
    let mut rng = TestEntropy(125);
    let mut request = PendingContact::submit(&alice, old, Some(key), terms(), &mut rng).unwrap();
    let id = request.request_id;
    let stale = request.sweep(EPOCH).unwrap();
    let mut current = request.sweep(EPOCH).unwrap();
    current
        .observe(&notice(old, EPOCH, chain(3), &mut rng)[0])
        .unwrap();
    assert!(
        request
            .resolve(&alice, now(), current, &mut rng)
            .unwrap()
            .is_none()
    );
    let mut restored = PendingContact::restore(&request.value(), &alice).unwrap();
    assert_eq!(restored.request_id, id);
    assert_eq!(restored.status(), ContactStatus::Checking);
    assert_eq!(restored.path.generation(), Some(3));
    assert_eq!(restored.path.card(), card(3));
    assert!(restored.resolve(&alice, now(), stale, &mut rng).is_err());
    assert_eq!(
        restored.sweep(EPOCH).unwrap().finish(),
        Selection::Unavailable
    );
    let mut fresh = restored.sweep(EPOCH).unwrap();
    let public = derive_pq_companion(&seed(3)).unwrap();
    let posting = Value::Array(vec![
        u(TYPE_PQ_KEY),
        u(9),
        b(public.public_key()),
        Value::Uint(EPOCH),
    ]);
    fresh
        .observe(&seal_object(Kind::Posting, card(3), EPOCH, &posting, &mut rng).unwrap()[0])
        .unwrap();
    let outbound = restored
        .resolve(&alice, now(), fresh, &mut rng)
        .unwrap()
        .unwrap();
    let reopened = OutboundKnock::restore(&outbound.value(), &alice).unwrap();
    assert_eq!(reopened.path, restored.path);
    assert_eq!(reopened.thread.recipient, card(3));
    assert_eq!(reopened.thread.offer.terms, terms());
    let Value::Array(mut fields) = request.value() else {
        unreachable!()
    };
    fields[2] = b(public.public_key());
    assert!(PendingContact::restore(&Value::Array(fields), &alice).is_err());
}

#[test]
fn pending_conflict_requires_two_signed_competing_paths_and_blocks_another_sweep() {
    let alice = identity(5);
    let (old, key) = target(&identity(7));
    let mut rng = TestEntropy(205);
    let mut request = PendingContact::submit(&alice, old, Some(key), terms(), &mut rng).unwrap();
    let mut current = request.sweep(EPOCH).unwrap();
    let mut fork = chain(3);
    fork[1] = event(
        2,
        Card {
            pq_fp: [99; 32],
            ..card(2)
        },
    );
    for events in [chain(4), fork] {
        current
            .observe(&notice(old, EPOCH, events, &mut rng)[0])
            .unwrap();
    }
    assert!(
        request
            .resolve(&alice, now(), current, &mut rng)
            .unwrap()
            .is_none()
    );
    let reopened = PendingContact::restore(&request.value(), &alice).unwrap();
    assert_eq!(reopened.status(), ContactStatus::Conflict);
    assert_eq!(reopened.conflict(), request.conflict());
    assert!(reopened.sweep(EPOCH + 1).is_err());
    let (first, second) = reopened.conflict().unwrap();
    let Value::Array(mut forged) = second.value() else {
        unreachable!()
    };
    let Value::Array(steps) = &mut forged[1] else {
        unreachable!()
    };
    let Value::Array(event) = &mut steps[0] else {
        unreachable!()
    };
    event[6] = b(&[0; 64]);
    for evidence in [
        Value::Null,
        Value::Array(vec![first.value(), first.value()]),
        Value::Array(vec![first.value(), request.path.value()]),
        Value::Array(vec![first.value(), Value::Array(forged)]),
    ] {
        let Value::Array(mut row) = request.value() else {
            unreachable!()
        };
        row[5] = evidence;
        assert!(PendingContact::restore(&Value::Array(row), &alice).is_err());
    }
}

#[test]
fn pending_restore_revalidates_local_authority_terms_status_and_supplied_key() {
    let alice = identity(5);
    let bob = identity(7);
    let (old, key) = target(&bob);
    let mut rng = TestEntropy(333);
    let request = PendingContact::submit(&alice, old, Some(key), terms(), &mut rng).unwrap();
    assert!(PendingContact::restore(&request.value(), &bob).is_err());
    for (index, invalid) in [
        (0, b(&[1; 31])),
        (2, b(&target(&alice).1)),
        (3, Value::Array(vec![u(128), u(1), Value::Null])),
        (3, Value::Array(vec![u(8), u(1), b(&[0; 12_000])])),
        (4, ContactStatus::Unavailable.value()),
        (4, u(3)),
        (5, Value::Array(vec![])),
    ] {
        let Value::Array(mut row) = request.value() else {
            unreachable!()
        };
        row[index] = invalid;
        assert!(PendingContact::restore(&Value::Array(row), &alice).is_err());
    }
}
