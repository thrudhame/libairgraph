mod support;
use airgraph_core::book::Contact;
use airgraph_core::contract::*;
use airgraph_core::helper::*;
use airgraph_core::ring::{PathObservation, Ring, RingPhase};
use std::time::Duration;
use support::*;

#[test]
fn ip_change_and_epoch_retire_authority_while_port_change_adopts() {
    let mut entropy = FixedEntropy(1);
    let key = context().ring;
    let pointer = peer(1).pointer;
    let mut ring =
        Ring::own_id_join(key, pointer, 0, vec![peer(9).pointer], 32, &mut entropy).unwrap();
    let old = ring.context();
    assert_eq!(ring.peer().id, [1; 32]);
    ring.observe_contact(
        old,
        Contact {
            peer: peer(2),
            namer: None,
            first_hand: true,
        },
    );
    assert!(ring.joined(old));
    assert!(ring.registrations_scheduled(old));
    assert_eq!(
        ring.apply_validated_path(pointer, 0, &mut entropy).unwrap(),
        PathObservation::Unchanged
    );
    let contacts = ring.book().contacts();
    let mut port_change = pointer;
    port_change.set_port(1701);
    assert_eq!(
        ring.apply_validated_path(port_change, 0, &mut entropy)
            .unwrap(),
        PathObservation::Adopted
    );
    assert_eq!(ring.context(), old);
    assert_eq!(ring.peer().id, [1; 32]);
    assert_eq!(ring.peer().pointer, port_change);
    assert_eq!(ring.book().contacts(), contacts);
    assert_eq!(ring.phase(), RingPhase::Ready);

    let ip_change = std::net::SocketAddr::new(peer(3).pointer.ip(), port_change.port());
    assert_eq!(
        ring.apply_validated_path(ip_change, 0, &mut entropy)
            .unwrap(),
        PathObservation::Retired
    );
    assert!(!ring.accepts(old));
    assert_eq!(ring.peer().id, [2; 32]);
    assert_eq!(ring.peer().pointer, ip_change);
    assert!(ring.book().contacts().is_empty());
    assert!(ring.seeds().contains(&peer(2).pointer));
    assert_eq!(ring.phase(), RingPhase::Joining);
    assert!(!ring.joined(old));
    let new = ring.context();
    assert!(ring.joined(new));
    assert!(ring.registrations_scheduled(new));
    assert_eq!(ring.phase(), RingPhase::Ready); // scheduling, not acceptance barrier
    assert_eq!(
        ring.apply_validated_path(ip_change, 1, &mut entropy)
            .unwrap(),
        PathObservation::Retired
    );
    assert!(!ring.accepts(new));
    assert_eq!(ring.peer().id, [3; 32]);
}

#[test]
fn helper_scope_is_validated_per_requester_absolute_and_old_wins() {
    let session = RequesterSession {
        requester: peer(1),
        session: [1; 16],
    };
    let target = peer(3);
    let mut helper = Helper::new(context(), peer(2), 1, Duration::from_secs(10), None);
    assert_eq!(
        helper.observe_find_node(
            session,
            OriginValidation::Unvalidated,
            [9; 32],
            &[target],
            wall(0)
        ),
        ScopeUpdate::Unvalidated
    );
    assert_eq!(
        helper.observe_find_node(
            session,
            OriginValidation::ReturnRoutable,
            [9; 32],
            &[target],
            wall(0)
        ),
        ScopeUpdate::Replaced
    );
    assert_eq!(
        helper.observe_carried_nodes(
            session,
            OriginValidation::ReturnRoutable,
            &[peer(4)],
            wall(1)
        ),
        ScopeUpdate::Busy
    );
    let admission = helper
        .admit_forward(
            session,
            OriginValidation::ReturnRoutable,
            target.pointer,
            1,
            true,
            wall(9),
        )
        .unwrap();
    assert_eq!(admission.hops_left, 0);
    assert_eq!(admission.forwarded_for, session.requester);
    assert_eq!(
        helper.admit_forward(
            session,
            OriginValidation::ReturnRoutable,
            target.pointer,
            0,
            true,
            wall(9)
        ),
        Err(ForwardRefusal::HopLimit)
    );
    helper.retire_failed_pair(session, target);
    assert_eq!(
        helper.admit_forward(
            session,
            OriginValidation::ReturnRoutable,
            target.pointer,
            6,
            true,
            wall(9)
        ),
        Err(ForwardRefusal::Unnamed)
    );
    assert_eq!(
        helper.admit_forward(
            session,
            OriginValidation::ReturnRoutable,
            target.pointer,
            6,
            true,
            wall(10)
        ),
        Err(ForwardRefusal::MissingScope)
    );
}

#[test]
fn six_helpers_decrement_once_and_carrier_acceptance_is_not_a_reply() {
    let session = RequesterSession {
        requester: peer(1),
        session: [1; 16],
    };
    let target = peer(9);
    let mut remaining = 6;
    for id in 2..8 {
        let mut helper = Helper::new(context(), peer(id), 128, Duration::from_secs(3600), None);
        helper.observe_find_node(
            session,
            OriginValidation::ReturnRoutable,
            target.id,
            &[target],
            wall(0),
        );
        remaining = helper
            .admit_forward(
                session,
                OriginValidation::ReturnRoutable,
                target.pointer,
                remaining,
                true,
                wall(1),
            )
            .unwrap()
            .hops_left;
    }
    assert_eq!(remaining, 0); // final recipient dispatch does not call helper admission
    let mut resolution = Resolution::new(token(1), target.id, wall(100));
    assert_eq!(
        resolution.learned(target, Some(peer(2)), wall(1)),
        ReachAction::Dial(target)
    );
    assert_eq!(
        resolution.resolve_or_carry(token(1), NetworkOutcome::DirectUnreachable, 6, wall(2)),
        ReachAction::Carry {
            namer: peer(2),
            target,
            hops_left: 6
        }
    );
    assert_eq!(
        resolution.resolve_or_carry(
            token(1),
            NetworkOutcome::IntermediateAccepted { by: peer(2) },
            6,
            wall(3)
        ),
        ReachAction::AwaitReply
    );
    assert_eq!(resolution.replied(token(1)), ReachAction::Finished);
}
