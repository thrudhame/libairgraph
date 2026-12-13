use super::*;
use crate::udp::Datagram;
use airgraph_wire::{
    mover_frame::{FrameKind, decode_frame},
    schema::{Response, Verb},
    v0::NETWORK_EPOCH_HOURS,
};

async fn send(mover: &UdpMover, datagrams: &[Datagram]) {
    mover
        .dispatch_poll(datagrams, |result| {
            assert!(matches!(result, DatagramSent::Sent(_)))
        })
        .await
        .unwrap();
}

async fn drain(node: &mut Node) {
    while node.poll_output(Duration::ZERO).await.unwrap().is_some() {}
}

fn queue_find_node(peer: &mut UdpMover, ask: NetworkMetadata, now: Duration) {
    let bytes = Verb::FindNode {
        target: ask.origin.id,
    }
    .encode()
    .unwrap();
    let limit = ByteLimit(bytes.len());
    peer.queue(
        NetworkEnvelope {
            metadata: ask,
            body: BoundedBytes::new(bytes, limit).unwrap(),
        },
        now,
    )
    .unwrap();
}

async fn read_peer(peer: &mut UdpMover, clock: ClockSample) -> MoverOutput {
    let (bytes, from) = peer.receive_datagram().await.unwrap();
    peer.ingest(&bytes, from, clock.wall.0.as_secs(), clock.monotonic.0)
        .unwrap()
}

async fn installed_transaction(node: &Node) -> TransactionId {
    node.worker
        .submit(false, |durable| {
            recover_reference_snapshot(&durable.store, ByteLimit(1024 * 1024))
                .unwrap()
                .transaction
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn r3_epoch_rejoin_commits_ingress_step_and_answers_reask() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (_root, mut node, mut peer, _, remote) = request_path_nodes(false).await;
        let ring = context(0).ring;
        let span = NETWORK_EPOCH_HOURS * 3600;
        let wall = node.clock.sample().unwrap().wall.0.as_secs();
        let turn = (wall / span + 1) * span;
        // Only the wall clock jumps; UDP session and ask lifetimes stay real.
        let wall = Arc::new(AtomicU64::new(turn - 1));
        node.clock.wall_override = Some(Arc::clone(&wall));
        make_join_due(&mut node, ring);
        drain(&mut node).await;
        let old = node.core.context_for(ring).unwrap();
        let recipient = node.core.peer_for(ring).unwrap();
        let committed = installed_transaction(&node).await;
        let ask = NetworkMetadata {
            request: RequestToken {
                context: old,
                id: RequestId([0x32; 32]),
            },
            origin: remote,
            recipient,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        };
        peer.activate(old, remote.id).unwrap();
        let clock = node.clock.sample().unwrap();
        queue_find_node(&mut peer, ask, clock.monotonic.0);
        let hello = peer.tick(clock.monotonic.0).unwrap();
        send(&peer, &hello.datagrams).await;
        // Complete Hello/Confirm/OPEN, but leave the exact final request part
        // readable in the receiver's real socket until the wall clock turns.
        for _ in 0..3 {
            drain(&mut node).await;
            let output = read_peer(&mut peer, clock).await;
            send(&peer, &output.datagrams).await;
        }
        let (bytes, from) = node.movers[&ring].peek_datagram_for_test().await;
        let part = decode_frame(&bytes).unwrap();
        assert_eq!(
            (from, part.kind, part.token),
            (remote.pointer, FrameKind::RequestPart, ask.request.id.0)
        );
        assert_eq!((part.part_index, part.part_count), (0, 1));
        wall.store(turn, Ordering::Relaxed);
        drain(&mut node).await;

        let current = node.core.context_for(ring).unwrap();
        assert_eq!(current.generation.0, old.generation.0 + 1);
        assert_eq!(node.movers[&ring].active_context(), Some(current));
        assert!(installed_transaction(&node).await > committed);
        assert!(node.parked.is_none());
        assert_eq!(node.retired_request_ops, 1);
        assert_eq!(node.movers[&ring].retired_request_count(), 0);

        let recipient = node.core.peer_for(ring).unwrap();
        assert_ne!(recipient.id, ask.recipient.id);
        peer.activate(current, remote.id).unwrap();
        let reask = NetworkMetadata {
            request: RequestToken {
                context: current,
                id: RequestId([0x34; 32]),
            },
            recipient,
            ..ask
        };
        let now = node.clock.monotonic().0;
        queue_find_node(&mut peer, reask, now);
        let output = peer.tick(now).unwrap();
        send(&peer, &output.datagrams).await;
        loop {
            drain(&mut node).await;
            let (bytes, from) = peer.receive_datagram().await.unwrap();
            // A datagram already on the wire before the turn may still
            // arrive; the test peer has retired that exact original ask.
            if decode_frame(&bytes).unwrap().token == ask.request.id.0 {
                continue;
            }
            let clock = node.clock.sample().unwrap();
            let output = peer
                .ingest(&bytes, from, clock.wall.0.as_secs(), clock.monotonic.0)
                .unwrap();
            send(&peer, &output.datagrams).await;
            if let Some(reply) = output.events.into_iter().find_map(|event| match event {
                MoverEvent::Network(reply) => Some(reply),
                _ => None,
            }) {
                assert_eq!(reply.metadata.request, reask.request);
                assert_eq!(reply.metadata.origin, recipient);
                assert!(matches!(
                    Response::decode(reply.body.as_slice()).unwrap(),
                    Response::Nodes(_)
                ));
                peer.finish_request(reply.metadata, true, node.clock.monotonic().0)
                    .unwrap();
                break;
            }
        }
    })
    .await
    .expect("the real request/rejoin/re-ask path did not finish");
}

#[tokio::test(flavor = "current_thread")]
async fn r3_retired_reply_and_refusal_require_exact_outstanding_owner() {
    use crate::udp::tests::{response, seed_reply_test};

    let (_root, mut node, _peer, _, _) = request_path_nodes(false).await;
    let span = NETWORK_EPOCH_HOURS * 3600;
    let before = node.clock.sample().unwrap().wall.0.as_secs();
    let turn = (before / span + 1) * span;
    let wall = Arc::new(AtomicU64::new(turn - 1));
    node.clock.wall_override = Some(Arc::clone(&wall));
    let ring = context(0).ring;
    make_join_due(&mut node, ring);
    drain(&mut node).await;
    let old = node.core.context_for(ring).unwrap();
    let now = node.clock.monotonic().0;
    let mover = node.movers.get_mut(&old.ring).unwrap();
    let (metadata, _) = seed_reply_test(mover, now);
    let first = mover.retain_request_work(metadata).unwrap();
    let last = mover.retain_request_work(metadata).unwrap();
    wall.store(turn, Ordering::Relaxed);
    drain(&mut node).await;
    assert_eq!(
        node.core.context_for(ring).unwrap().generation.0,
        old.generation.0 + 1
    );
    assert_eq!(node.movers[&ring].retired_request_count(), 1);
    drop(first);
    let never_issued = NetworkMetadata {
        reverse_path: Some(ReversePathToken([99; 32])),
        ..metadata
    };
    let refusal = || Response::Refused { closer: Vec::new() };
    assert!(matches!(
        node.queue_send(response(never_issued, refusal()), Producer::MoverApi),
        Err(DriverError::Mover(MoverError::UnknownRequest))
    ));
    assert!(
        node.queue_send(
            response(metadata, Response::Nodes(Vec::new())),
            Producer::MoverApi
        )
        .unwrap()
        .is_none()
    );
    assert!(
        node.queue_send(response(metadata, refusal()), Producer::MoverApi)
            .unwrap()
            .is_none()
    );
    assert_eq!(node.retired_request_ops, 2);
    assert_eq!(node.outbound_transfers(), 0);
    drop(last);
    assert_eq!(node.movers[&old.ring].retired_request_count(), 0);
    assert!(matches!(
        node.queue_send(response(metadata, refusal()), Producer::MoverApi),
        Err(DriverError::Mover(MoverError::UnknownRequest))
    ));
}
