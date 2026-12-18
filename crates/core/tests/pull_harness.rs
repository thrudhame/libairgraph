mod support;
use airgraph_core::contract::NetworkOutcome;
use airgraph_core::directory::{Listing, ListingEntry};
use airgraph_core::pull::*;
use airgraph_core::tenant::Shelf;
use support::*;

fn ask(remote: u8, fingerprint: u8) -> Ask {
    Ask {
        context: context(),
        remote: peer(remote).id,
        shelf: Shelf::new(4, [0; 32]).unwrap(),
        kind: AskKind::Get {
            fingerprint: [fingerprint; 16],
        },
    }
}

#[test]
fn unreachable_and_delivered_asks_move_on_but_keep_reply_ownership() {
    let mut pool = AskPool::new(1);
    assert_eq!(
        pool.reserve_remote_ask(PullId(1), ask(1, 0), token(1)),
        Reservation::Started(token(1))
    );
    assert_eq!(
        pool.offer_reach_event(token(1), NetworkOutcome::DirectUnreachable),
        ReachProgress::CarryAndAdvance
    );
    assert_eq!(pool.foreground(), 0);
    assert!(pool.owns(PullId(1)));
    assert_eq!(
        pool.reserve_remote_ask(PullId(2), ask(2, 0), token(2)),
        Reservation::Started(token(2))
    );
    assert_eq!(
        pool.offer_reach_event(token(2), NetworkOutcome::FinalDelivered),
        ReachProgress::Advance
    );
    assert_eq!(pool.close(token(1)), vec![PullId(1)]);
    assert!(!pool.owns(PullId(1)));
    assert_eq!(
        pool.offer_reach_event(token(1), NetworkOutcome::FinalDelivered),
        ReachProgress::Stale
    );
}

#[test]
fn one_remote_across_shelves_and_verbs_matching_shares_different_waits() {
    let mut pool = AskPool::new(8);
    pool.reserve_remote_ask(PullId(1), ask(1, 0), token(1));
    assert_eq!(
        pool.reserve_remote_ask(PullId(2), ask(1, 0), token(2)),
        Reservation::Shared(token(1))
    );
    let mut other = ask(1, 0);
    other.kind = AskKind::Index { epoch: 1 };
    assert_eq!(
        pool.reserve_remote_ask(PullId(3), other, token(3)),
        Reservation::Waiting
    );
    assert!(pool.advance_recognition(token(1)));
    assert!(!pool.advance_recognition(token(1)));
    pool.close(token(1));
    let ready = pool.take_ready_waiter().unwrap();
    assert_eq!(ready.consumer, PullId(3));
    assert_eq!(ready.ask, other);
}

#[test]
fn paranoid_waits_for_settle_and_all_index_issued_not_all_answers() {
    let shelf = ask(1, 0).shelf;
    let levers = ReaderLevers {
        ask_while_discovering: false,
        withhold: false,
    };
    let mut pull = Pull::new(PullId(1), context(), shelf, 1, levers, vec![peer(9).id]);
    pull.discover_members(&[peer(1).id, peer(2).id], true);
    pull.index_issued(peer(1).id);
    assert!(
        pull.resume_pull([0; 16])
            .iter()
            .all(|ask| matches!(ask.kind, AskKind::Index { .. }))
    );
    pull.index_issued(peer(2).id);
    assert_eq!(pull.phase(), PullPhase::Asking);
    assert!(
        pull.resume_pull([0; 16])
            .iter()
            .any(|ask| matches!(ask.kind, AskKind::Get { .. }))
    );
    pull.observe_listing(Listing {
        entries: vec![ListingEntry {
            id: peer(8).id,
            write_depth: 5,
        }],
        holder: None,
    });
    pull.holder_issued(peer(9).id, [0; 16]);
    assert!(!pull.observe_data(peer(9).id, true, false, true, [1; 16]));
    assert!(
        pull.resume_pull([1; 16])
            .iter()
            .any(|ask| ask.remote == peer(8).id)
    );
    assert!(pull.observe_data(peer(9).id, true, true, true, [2; 16]));
    assert!(pull.writes_released());
    assert_ne!(pull.phase(), PullPhase::Complete);
}

#[test]
fn relaxed_asks_known_holder_before_discovery_and_33_boxes_need_another_ask() {
    let mut pull = Pull::new(
        PullId(1),
        context(),
        ask(1, 0).shelf,
        1,
        ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        vec![peer(9).id],
    );
    assert!(
        pull.resume_pull([0; 16])
            .iter()
            .any(|ask| matches!(ask.kind, AskKind::Get { .. }))
    );
    pull.holder_issued(peer(9).id, [0; 16]);
    // Serving's first 32 of 33 boxes is nonempty and unequal, not a new fullness field.
    assert!(!pull.observe_data(peer(9).id, true, false, true, [1; 16]));
    assert!(!pull.writes_released());
    pull.holder_issued(peer(9).id, [1; 16]);
    assert!(pull.observe_data(peer(9).id, true, true, true, [2; 16]));
    pull.discover_members(&[], true);
    assert!(pull.finish_if_terminal(&AskPool::new(8)));
}

#[test]
fn terminal_pull_does_not_reopen_when_other_shelves_advance() {
    let mut pull = Pull::new(
        PullId(1),
        context(),
        ask(1, 0).shelf,
        1,
        ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        Vec::new(),
    );
    pull.discover_members(&[], true);
    assert!(pull.finish_if_terminal(&AskPool::new(8)));
    assert!(pull.writes_released());
    pull.discover_members(&[], true);
    assert_eq!(pull.phase(), PullPhase::Complete);
    assert!(pull.resume_pull([0; 16]).is_empty());
    assert!(!pull.finish_if_terminal(&AskPool::new(8)));
}

#[test]
fn recipes_keep_independent_early_ask_and_withhold_levers() {
    let relaxed = include_str!("../../../profiles/relaxed.toml");
    let paranoid = include_str!("../../../profiles/paranoid.toml");
    assert!(relaxed.contains("ask_while_discovering = true"));
    assert!(paranoid.contains("ask_while_discovering = false"));
    assert!(relaxed.contains("withhold = false"));
    assert!(paranoid.contains("withhold = false"));
}
