mod support;
use airgraph_core::contract::OriginValidation;
use airgraph_core::directory::*;
use airgraph_core::registration::*;
use airgraph_core::seats::*;
use airgraph_core::tenant::Shelf;
use support::*;

#[test]
fn carried_registration_requires_origin_validation_and_original_write_depth() {
    let shelf = Shelf::new(4, [0; 32]).unwrap();
    let mut directory = Directory::new(1, peer(9), 16, 100, 100);
    assert_eq!(
        directory.register_validated_sender(
            shelf,
            1,
            peer(1),
            OriginValidation::Unvalidated,
            8,
            &[]
        ),
        Admission::Unvalidated
    );
    assert_eq!(
        directory.register_validated_sender(
            shelf,
            2,
            peer(1),
            OriginValidation::ReturnRoutable,
            8,
            &[]
        ),
        Admission::WrongEdition
    );
    assert_eq!(
        directory.register_validated_sender(
            shelf,
            1,
            peer(1),
            OriginValidation::ReturnRoutable,
            8,
            &[]
        ),
        Admission::Accepted
    );
    assert_eq!(
        directory.index(shelf, 1).unwrap().entries,
        vec![ListingEntry {
            id: peer(1).id,
            write_depth: 8
        }]
    );
    assert_eq!(directory.index(shelf, 1).unwrap().holder, None);
}

#[test]
fn confirmations_follow_current_stripe_targets_and_retry_only_at_opportunities() {
    let shelf = Shelf::new(4, [0; 32]).unwrap();
    let mut jobs = Registrations::default();
    let first = Seat {
        class: class_of(peer(1).pointer.ip()).unwrap(),
        members: vec![peer(1), peer(2)],
    };
    jobs.refresh_seats(context(), 1, shelf, 8, peer(2).id, &[first]);
    let attempts = jobs.opportunity(context(), || token(1));
    assert_eq!(attempts[0].member, peer(2));
    assert!(jobs.observe_confirmation(token(1), true));
    assert!(jobs.opportunity(context(), || token(2)).is_empty());
    let changed = Seat {
        class: class_of(peer(1).pointer.ip()).unwrap(),
        members: vec![peer(1)],
    };
    jobs.refresh_seats(context(), 1, shelf, 8, peer(2).id, &[changed]);
    assert!(!jobs.observe_confirmation(token(1), true));
    assert_eq!(jobs.opportunity(context(), || token(2))[0].member, peer(1));
    jobs.release_shelf(shelf);
    assert!(jobs.jobs().is_empty());
}

#[test]
fn upward_copies_use_original_depositor_and_one_check_per_member() {
    let placement = Shelf::new(6, [0; 32]).unwrap();
    let seat = Seat {
        class: class_of(peer(1).pointer.ip()).unwrap(),
        members: vec![peer(1), peer(2)],
    };
    let checks = plan_ancestor_copies(peer(2).id, placement, 4, [7; 32], |_| vec![seat.clone()]);
    assert_eq!(checks.len(), 2);
    assert!(checks.iter().all(|check| check.member == peer(2)));
    assert!(!finish_copy_check(&checks[0], &[[7; 32]]));
    assert!(finish_copy_check(&checks[1], &[]));
}

#[test]
fn independent_rings_keep_registration_ownership_and_confirmations_separate() {
    use airgraph_core::contract::{ConnectionId, RequestToken};
    let shelf = Shelf::new(4, [0; 32]).unwrap();
    let mut jobs = Registrations::default();
    let first = context();
    let mut second = first;
    second.ring.connection = ConnectionId(2);
    let seats = [Seat {
        class: class_of(peer(1).pointer.ip()).unwrap(),
        members: vec![peer(1)],
    }];
    jobs.refresh_seats(first, 1, shelf, 5, peer(9).id, &seats);
    jobs.refresh_seats(second, 1, shelf, 5, peer(9).id, &seats);
    assert_eq!(jobs.jobs().len(), 2);
    let first_token = token(1);
    let second_token = RequestToken {
        context: second,
        ..token(2)
    };
    assert!(jobs.begin_attempt(shelf, peer(1).id, first_token));
    assert!(jobs.begin_attempt(shelf, peer(1).id, second_token));
    assert!(jobs.observe_confirmation(first_token, true));
    jobs.retire_context(first);
    assert_eq!(jobs.jobs().len(), 1);
    assert!(jobs.observe_confirmation(second_token, true));
}
