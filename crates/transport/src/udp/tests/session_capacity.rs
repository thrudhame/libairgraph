use super::*;

#[tokio::test(flavor = "current_thread")]
async fn session_retirement_releases_burst_capacity_and_preserves_other_sessions() {
    let (mut mover, metadata, session) = transfer_pair();
    let survivor = [23; 16];
    assert_ne!(session, survivor);
    let mut retiring_peer = Session::slot_fixture(session, metadata.origin.pointer, NOW);
    let mut surviving_peer = Session::slot_fixture(survivor, metadata.origin.pointer, NOW);
    mover.sessions.insert(
        survivor,
        Session::slot_fixture(survivor, metadata.origin.pointer, NOW),
    );
    for index in 0..1_100u64 {
        completed_request(&mut mover, metadata, &mut retiring_peer, index);
    }
    let (surviving_key, reverse) =
        completed_request(&mut mover, metadata, &mut surviving_peer, 1_100);
    let capacities = |mover: &UdpMover| {
        let (by_key, by_reverse) = mover.incoming.index_capacities();
        let (finished, used) = mover.assembly.replay_capacities();
        [by_key, by_reverse, finished, used]
    };
    let before = capacities(&mover);
    assert!(before.iter().all(|&capacity| capacity > 1_024));
    mover.retire_session(session, NOW);
    assert_eq!(mover.incoming.iter().count(), 1);
    assert!(
        mover
            .incoming
            .resolve(metadata.reverse_path.unwrap())
            .is_none()
    );
    assert_eq!(
        mover.incoming.resolve(reverse).map(|(key, _)| *key),
        Some(surviving_key),
    );
    assert_eq!(
        mover
            .assembly
            .admit_request(
                surviving_key,
                1,
                surviving_peer.path(NOW).unwrap(),
                NOW,
                NOW,
            )
            .unwrap(),
        Admission::AlreadyComplete
    );
    let after = capacities(&mover);
    eprintln!("retired burst capacities: {before:?} -> {after:?}");
    assert!(after.iter().all(|&capacity| capacity <= 256));
}

fn completed_request(
    mover: &mut UdpMover,
    mut metadata: NetworkMetadata,
    peer: &mut Session,
    index: u64,
) -> (MessageKey, ReversePathToken) {
    let mut token = [0; 32];
    token[..8].copy_from_slice(&index.to_be_bytes());
    metadata.request.id = RequestId(token);
    let key = MessageKey {
        session: peer.id(),
        token,
        reply: false,
        round: 0,
    };
    let reverse = ReversePath::direct(metadata.request, metadata.origin, peer, NOW).unwrap();
    let handle = reverse.token();
    let path = reverse.path();
    metadata.reverse_path = Some(handle);
    mover
        .incoming
        .insert(key, delivered_request(metadata, reverse, key.round, NOW))
        .unwrap();
    assert_eq!(
        mover
            .assembly
            .admit_request(key, 1, path, NOW, NOW)
            .unwrap(),
        Admission::New,
    );
    let mut payload = key.round.to_be_bytes().to_vec();
    payload.push(42);
    let frame = peer
        .sign_frame(
            Frame {
                kind: FrameKind::RequestPart,
                session: key.session,
                sequence: 0,
                token,
                part_index: 0,
                part_count: 1,
                payload,
                mac: None,
            },
            NOW,
        )
        .unwrap();
    let authenticated = peer.authenticate(peer.peer(), &frame, NOW).unwrap();
    assert!(matches!(
        mover.assembly.receive(&authenticated, NOW).unwrap(),
        Assembly::Complete { bytes, .. } if bytes == [42],
    ));
    (key, handle)
}
