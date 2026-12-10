use super::*;
use airgraph_wire::{
    mover_frame::{FrameKind, decode_frame},
    schema::Verb,
    v0::SESSION_LIFETIME_SECS,
};

const EXPIRY: Duration = Duration::from_secs(SESSION_LIFETIME_SECS);

fn ping(context: GenerationContext, origin: Peer, recipient: Peer) -> NetworkEnvelope {
    let body = Verb::Ping.encode().unwrap();
    let len = body.len();
    NetworkEnvelope {
        metadata: NetworkMetadata {
            request: RequestToken {
                context,
                id: RequestId([0x33; 32]),
            },
            origin,
            recipient,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        },
        body: BoundedBytes::new(body, ByteLimit(len)).unwrap(),
    }
}

async fn live_join() -> (tempfile::TempDir, Node, UdpMover, RequestToken) {
    let directory = tempfile::tempdir().unwrap();
    let ring = context(0).ring;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pointer = socket.local_addr().unwrap();
    drop(socket);
    let mut peer = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
    let remote = Peer {
        id: [0x43; 32],
        pointer: peer.start().unwrap(),
    };
    let mut node = network_node(
        directory.path().join("reader"),
        RingConfig {
            key: ring,
            pointer,
            seeds: vec![remote.pointer],
        },
    );
    node.enable_observations();
    node.start().await.unwrap();
    let ctx = node.core.context_for(ring).unwrap();
    let local = node.core.peer_for(ring).unwrap();
    peer.activate(ctx, remote.id).unwrap();

    // Exchange only exact mover-generated loopback datagrams. The normal Ping
    // opener proves the responder session before the core issues its own ask.
    let now = Duration::ZERO;
    let mut packet = peer
        .queue(ping(ctx, remote, local), now)
        .and_then(|()| peer.tick(now))
        .unwrap()
        .datagrams
        .pop()
        .unwrap();
    for kind in [FrameKind::Hello, FrameKind::Confirm, FrameKind::RequestOpen] {
        assert_eq!(decode_frame(&packet.bytes).unwrap().kind, kind);
        let mut output = node
            .movers
            .get_mut(&ring)
            .unwrap()
            .ingest(&packet.bytes, remote.pointer, 300, now)
            .unwrap();
        let response = output.datagrams.pop().unwrap();
        node.handle_output(ring, Some(ctx), output).await.unwrap();
        packet = peer
            .ingest(&response.bytes, pointer, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
    }

    // Leave a real core-owned FIND_NODE open on that session one second before
    // expiry, well within its separate request lifetime. No reply is supplied.
    make_join_due(&mut node, ring);
    node.advance_calendar().unwrap();
    let mover = node.movers.get_mut(&ring).unwrap();
    let output = mover.tick(EXPIRY - Duration::from_secs(1)).unwrap();
    let open = decode_frame(&output.datagrams[0].bytes).unwrap();
    assert_eq!(open.kind, FrameKind::RequestOpen);
    assert_eq!(mover.outbound_transfers(), 1);
    let token = RequestToken {
        context: ctx,
        id: RequestId(open.token),
    };
    (directory, node, peer, token)
}

fn expire_at_enqueue(node: &mut Node, peer: &UdpMover, ctx: GenerationContext) {
    let local = node.core.peer_for(ctx.ring).unwrap();
    let remote = Peer {
        id: [0x43; 32],
        pointer: peer.local_addr().unwrap(),
    };
    let mover = node.movers.get_mut(&ctx.ring).unwrap();
    mover.queue(ping(ctx, local, remote), EXPIRY).unwrap();
    assert_eq!(
        mover.outbound_transfers(),
        1,
        "only the newly queued Ping remains"
    );
}

async fn assert_join_completed_once(node: &mut Node, token: RequestToken) {
    let ring = token.context.ring;
    for _ in 0..2 {
        let output = node.movers.get_mut(&ring).unwrap().tick(EXPIRY).unwrap();
        node.handle_output(ring, Some(token.context), output)
            .await
            .unwrap();
    }
    let facts = request_path_facts(node);
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact.stage == "completion" && fact.token == Some(token.id.0))
            .map(|fact| (fact.context, fact.reason))
            .collect::<Vec<_>>(),
        [(Some(token.context), "gave_up")],
        "the core must receive the original completion exactly once"
    );
    assert_eq!(
        node.events.iter().filter(|event| matches!(event, Output::Event(OwnedEvent { event: NodeEvent::LocalReady { ring: ready, .. }, .. }) if *ready == ring)).count(),
        1,
        "the owning join must settle on the resulting GaveUp"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn enqueue_expiry_survives_driver_session_sync() {
    let (_directory, mut node, peer, token) = live_join().await;
    expire_at_enqueue(&mut node, &peer, token.context);
    let before = node.step_sequence;
    node.sync_network().unwrap();
    assert_eq!(
        node.step_sequence,
        before + 1,
        "driver applied the invalidation before tick"
    );
    assert_join_completed_once(&mut node, token).await;
}

#[tokio::test(flavor = "current_thread")]
async fn tick_expiry_completes_join_without_intervening_sync() {
    let (_directory, mut node, _peer, token) = live_join().await;
    assert_join_completed_once(&mut node, token).await;
}

#[tokio::test(flavor = "current_thread")]
async fn generation_retirement_discards_pending_session_completion() {
    let (_directory, mut node, peer, token) = live_join().await;
    expire_at_enqueue(&mut node, &peer, token.context);
    let local = node.core.peer_for(token.context.ring).unwrap();
    let mover = node.movers.get_mut(&token.context.ring).unwrap();
    let successor = context(token.context.generation.0 + 1);
    mover.activate(successor, local.id).unwrap();
    assert_eq!(mover.active_context(), Some(successor));
    assert!(!mover.tick(EXPIRY).unwrap().events.iter().any(|event| matches!(event, MoverEvent::Completion(completion) if completion.metadata.request == token)), "no completion may cross the generation fence");
}
