use super::*;
use airgraph_wire::{recognition::Recognition, schema::Placement};

struct Chat {
    peers: [Peer; 4],
    movers: [UdpMover; 4],
    context: GenerationContext,
    now: Duration,
    id: u64,
    bodies: [Vec<u8>; 2],
}

impl Chat {
    fn new() -> Self {
        let context = GenerationContext {
            ring: RingKey {
                connection: ConnectionId(1),
                family: AddressFamily::Ipv4,
            },
            generation: Generation(1),
        };
        let movers = std::array::from_fn(|i| {
            let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
            mover.start().unwrap();
            mover.activate(context, [i as u8 + 1; 32]).unwrap();
            mover
        });
        let peers = std::array::from_fn(|i| Peer {
            pointer: movers[i].local_addr().unwrap(),
            id: [i as u8 + 1; 32],
        });
        let shelf = Placement::new([0; 32], 0).unwrap();
        Self {
            peers,
            movers,
            context,
            now: Duration::from_secs(1),
            id: 0,
            bodies: [
                Verb::Get {
                    shelf,
                    recognition: Recognition::Fingerprint([1; FINGERPRINT_BYTES]),
                }
                .encode()
                .unwrap(),
                Response::Data(Verb::Data {
                    shelf,
                    snapshot: [2; FINGERPRINT_BYTES],
                    boxes: vec![],
                })
                .encode()
                .unwrap(),
            ],
        }
    }

    fn get(&mut self, peer: usize) -> Result<(), MoverError> {
        self.get_from(0, peer)
    }

    fn get_from(&mut self, from: usize, peer: usize) -> Result<(), MoverError> {
        self.id += 1;
        let mut token = [0; 32];
        token[..8].copy_from_slice(&self.id.to_be_bytes());
        self.movers[from].queue(
            NetworkEnvelope {
                metadata: NetworkMetadata {
                    request: RequestToken {
                        context: self.context,
                        id: RequestId(token),
                    },
                    origin: self.peers[from],
                    recipient: self.peers[peer],
                    path: NetworkPath::Direct,
                    origin_validation: OriginValidation::Unvalidated,
                    reverse_path: None,
                },
                body: BoundedBytes::new(self.bodies[0].clone(), ByteLimit(self.bodies[0].len()))
                    .unwrap(),
            },
            self.now,
        )
    }

    fn pump(&mut self, replies: bool) -> (Vec<(usize, NetworkMetadata)>, usize) {
        let mut wire = VecDeque::new();
        let mut inputs = Vec::new();
        let mut delivered = 0;
        for (i, mover) in self.movers.iter_mut().enumerate() {
            let output = mover.tick(self.now).unwrap();
            assert!(
                output
                    .events
                    .iter()
                    .all(|e| !matches!(e, MoverEvent::Completion(_)))
            );
            wire.extend(output.datagrams.into_iter().map(|packet| (i, packet)));
        }
        while let Some((src, packet)) = wire.pop_front() {
            let dst = self
                .peers
                .iter()
                .position(|peer| peer.pointer == packet.to)
                .unwrap();
            let mover = &mut self.movers[dst];
            let mut output = mover.ingest(&packet.bytes, self.peers[src].pointer, 300 + self.now.as_secs(), self.now).unwrap_or_else(|error| {
                let frame = decode_frame(&packet.bytes).unwrap();
                panic!("{error:?} handling {:?} at {:?}, node {dst} session slots={}, handshakes={}", frame.kind, self.now, mover.sessions.len(), mover.handshakes.len());
            });
            for event in std::mem::take(&mut output.events) {
                match event {
                    MoverEvent::Network(input) => {
                        assert_eq!(input.body.as_slice(), self.bodies[usize::from(replies)]);
                        output.append(
                            mover
                                .finish_request(input.metadata, true, self.now)
                                .unwrap(),
                        );
                        inputs.push((dst, input.metadata));
                    }
                    MoverEvent::Completion(completion) => {
                        assert_eq!(completion.outcome, NetworkOutcome::FinalDelivered);
                        delivered += 1;
                    }
                    _ => {}
                }
            }
            wire.extend(output.datagrams.into_iter().map(|packet| (dst, packet)));
        }
        (inputs, delivered)
    }

    fn reply(&mut self, input: (usize, NetworkMetadata)) {
        self.movers[input.0]
            .queue(
                NetworkEnvelope {
                    metadata: input.1,
                    body: BoundedBytes::new(
                        self.bodies[1].clone(),
                        ByteLimit(self.bodies[1].len()),
                    )
                    .unwrap(),
                },
                self.now,
            )
            .unwrap();
    }

    fn sample(&mut self, label: &str) -> (usize, usize) {
        let hub = &mut self.movers[0];
        let slots = hub.sessions.len() + hub.handshakes.len();
        let transfers =
            hub.queued.len() + hub.outgoing.values().filter(|o| o.send.is_some()).count();
        eprintln!(
            "{label}: t={}s, hub session slots={slots}, queued or in flight={transfers}, bytes={}",
            self.now.as_secs(),
            hub.queued_bytes + hub.outgoing_bytes
        );
        (slots, transfers)
    }
}

#[tokio::test]
async fn chat_delivery_releases_body_capacity_before_semantic_reply() {
    let mut chat = Chat::new();
    chat.sample("initial");
    for peer in 1..=3 {
        for _ in 0..(if peer == 1 { 22 } else { 21 }) {
            chat.get(peer).unwrap();
        }
    }
    assert!(matches!(chat.get(1), Err(MoverError::Limit)));
    chat.sample("queued");
    let (requests, delivered) = chat.pump(false);
    assert_eq!(delivered, MAX_SESSION_MESSAGES);
    assert_eq!(requests.len(), delivered);
    let awaiting_reply = chat.sample("received final deliveries, DATA withheld");
    let next = chat.get(1);
    let mut requests = requests;
    if next.is_ok() {
        let (extra, delivered) = chat.pump(false);
        assert_eq!(delivered, 1);
        requests.extend(extra);
    }
    for request in requests {
        chat.reply(request);
    }
    assert_eq!(
        chat.pump(true).0.len(),
        delivered + usize::from(next.is_ok())
    );
    assert_eq!(awaiting_reply.1, 0);
    assert!(next.is_ok(), "new transfer after delivery: {next:?}");
    assert_eq!(chat.sample("DATA received").1, 0);
}

#[tokio::test]
async fn chat_session_turnover_keeps_serving_the_same_peers() {
    let mut chat = Chat::new();
    chat.sample("initial");
    let mut peak = 0;
    for turn in 0..160 {
        chat.now += Duration::from_secs(1);
        for peer in 1..=3 {
            for _ in 0..18 {
                if let Err(error) = chat.get(peer) {
                    chat.sample(&format!("turn {turn} admission failed"));
                    panic!("existing peer {peer} could not be served: {error:?}");
                }
            }
        }
        let (requests, delivered) = chat.pump(false);
        assert_eq!(requests.len(), 54);
        assert_eq!(delivered, 54);
        for request in requests {
            chat.reply(request);
        }
        assert_eq!(chat.pump(true).0.len(), delivered);
        peak = peak.max(chat.movers[0].sessions.len());
        assert!(chat.movers.iter().all(|mover| mover.queued.is_empty()
            && mover.outgoing.is_empty()
            && mover.outgoing_bytes == 0));
        if turn % 20 == 0 || turn == 159 {
            chat.sample(&format!("turn {turn} drained"));
        }
    }
    assert!(peak > 3, "exercise overlapping old and new keys");
    let preferred = chat.movers.each_ref().map(|mover| mover.peers.clone());
    // Drive actual scheduled wakes until only the same preferred cache
    // remains. This is simulated protocol progress, not a time budget.
    while chat
        .movers
        .iter()
        .any(|mover| mover.sessions.len() > mover.peers.len())
    {
        let wake = chat
            .movers
            .iter()
            .filter_map(|mover| mover.next_deadline(chat.now))
            .min()
            .unwrap();
        assert!(
            wake > chat.now,
            "a drained mover must not schedule a busy wake"
        );
        chat.now = wake;
        assert_eq!(chat.pump(false), (vec![], 0));
        assert_eq!(
            chat.movers.each_ref().map(|mover| &mover.peers),
            preferred.each_ref()
        );
    }
    assert_eq!(
        chat.movers.each_ref().map(|mover| mover.sessions.len()),
        [3, 1, 1, 1]
    );
    assert_eq!(chat.sample("quiescent cache"), (3, 0));
    assert!(chat.movers.iter().all(|mover| mover.handshakes.is_empty()));
}

#[tokio::test]
async fn crossed_handshakes_keep_both_peers_sendable() {
    let mut chat = Chat::new();
    for _ in 0..2 {
        chat.get_from(0, 1).unwrap();
        chat.get_from(1, 0).unwrap();
        let (requests, delivered) = chat.pump(false);
        assert_eq!(requests.len(), 2);
        assert_eq!(delivered, 2);
        for request in requests {
            chat.reply(request);
        }
        assert_eq!(chat.pump(true).0.len(), 2);
        assert!(
            chat.movers[..2]
                .iter()
                .all(|mover| mover.sessions.len() == 2)
        );
        chat.now += Duration::from_secs(REQUEST_LIFETIME_SECS);
        assert_eq!(chat.pump(false), (vec![], 0));
    }
}

fn confirm(
    responder: &mut UdpMover,
    initiator_ptr: SocketAddr,
    now: Duration,
) -> (Initiator, Frame, Datagram) {
    let server = responder.bind;
    let mut initiator = Initiator::begin(server, now).unwrap();
    let challenge = responder
        .ingest(
            &initiator.hello().encode().unwrap(),
            initiator_ptr,
            300,
            now,
        )
        .unwrap()
        .datagrams
        .pop()
        .unwrap();
    let confirm = initiator
        .accept_challenge(server, &decode_frame(&challenge.bytes).unwrap(), now)
        .unwrap();
    let ready = responder
        .ingest(&confirm.encode().unwrap(), initiator_ptr, 300, now)
        .unwrap()
        .datagrams
        .pop()
        .unwrap();
    (initiator, confirm, ready)
}

#[tokio::test]
async fn retire_only_after_peer_use_and_keep_confirm_replay_fenced() {
    let mut chat = Chat::new();
    let ptr = chat.peers[0].pointer;
    let responder = &mut chat.movers[1];
    let (old, old_confirm, ready) = confirm(responder, ptr, chat.now);
    let server = responder.bind;
    let probe = |session: &mut Session, now| {
        let payload = encode_canonical(&Value::Array(vec![
            b(&[1; 32]),
            b(&chat.peers[1].id),
            b(&[2; 32]),
            Value::Uint(0),
        ]));
        session
            .control(FrameKind::OriginChallenge, [1; 32], payload, now)
            .unwrap()
            .encode()
            .unwrap()
    };
    let mut old = old
        .finish_ready(server, &decode_frame(&ready.bytes).unwrap(), chat.now)
        .unwrap();
    responder
        .ingest(&probe(&mut old, chat.now), ptr, 300, chat.now)
        .unwrap();

    let (new, new_confirm, _lost_ready) = confirm(responder, ptr, chat.now);
    chat.now += Duration::from_secs(REQUEST_LIFETIME_SECS);
    responder.tick(chat.now).unwrap();
    assert_eq!(
        responder.sessions.len(),
        2,
        "sending Ready was not proof of receipt"
    );
    let retry = responder
        .ingest(&new_confirm.encode().unwrap(), ptr, 300, chat.now)
        .unwrap();
    let retry = decode_frame(&retry.datagrams[0].bytes).unwrap();
    let mut new = new.finish_ready(server, &retry, chat.now).unwrap();
    responder
        .ingest(&probe(&mut new, chat.now), ptr, 300, chat.now)
        .unwrap();
    let drain = responder.next_deadline(chat.now).unwrap();
    responder.tick(drain).unwrap();
    assert_eq!(responder.sessions.len(), 1);
    assert_eq!(responder.peers[&ptr], new.id());
    assert!(matches!(
        responder.ingest(&old_confirm.encode().unwrap(), ptr, 300, drain),
        Err(MoverError::Replay)
    ));
    assert_eq!(responder.sessions.len(), 1);
}
