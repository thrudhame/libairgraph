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

    fn scripted_pump(
        &mut self,
        mut wire: VecDeque<(usize, Datagram)>,
        held: &mut Vec<(usize, Datagram)>,
        mut delay: impl FnMut(usize, usize, &Frame) -> bool,
    ) -> Vec<(usize, NetworkMetadata, Vec<u8>)> {
        let mut inputs = Vec::new();
        for (src, mover) in self.movers.iter_mut().enumerate() {
            let output = mover.tick(self.now).unwrap();
            wire.extend(output.datagrams.into_iter().map(|packet| (src, packet)));
        }
        while let Some((src, packet)) = wire.pop_front() {
            let dst = self
                .peers
                .iter()
                .position(|peer| peer.pointer == packet.to)
                .unwrap();
            let frame = decode_frame(&packet.bytes).unwrap();
            if delay(src, dst, &frame) {
                held.push((src, packet));
                continue;
            }
            let mover = &mut self.movers[dst];
            let mut output = mover
                .ingest(&packet.bytes, self.peers[src].pointer, 300, self.now)
                .unwrap();
            for event in std::mem::take(&mut output.events) {
                match event {
                    MoverEvent::Network(input) => {
                        output.append(
                            mover
                                .finish_request(input.metadata, true, self.now)
                                .unwrap(),
                        );
                        if input.body.as_slice() == self.bodies[0] {
                            mover
                                .queue(
                                    NetworkEnvelope {
                                        metadata: input.metadata,
                                        body: BoundedBytes::new(
                                            self.bodies[1].clone(),
                                            ByteLimit(self.bodies[1].len()),
                                        )
                                        .unwrap(),
                                    },
                                    self.now,
                                )
                                .unwrap();
                            output.append(mover.tick(self.now).unwrap());
                        }
                        inputs.push((dst, input.metadata, input.body.into_vec()));
                    }
                    MoverEvent::Completion(completion) => {
                        assert_eq!(completion.outcome, NetworkOutcome::FinalDelivered)
                    }
                    _ => {}
                }
            }
            wire.extend(output.datagrams.into_iter().map(|packet| (dst, packet)));
        }
        inputs
    }

    fn begin_turnover_at_capacity(&mut self, from: usize, to: usize) -> Datagram {
        let peer = self.peers[to].pointer;
        let old = self.movers[from].session_id(peer, self.now).unwrap();
        for _ in 0..MAX_SESSION_MESSAGES {
            self.get_from(from, to).unwrap();
        }
        let mover = &mut self.movers[from];
        let opens = mover.tick(self.now).unwrap().datagrams;
        assert_eq!(opens.len(), MAX_SESSION_MESSAGES);
        assert_eq!(mover.session_active_sends(old), MAX_SESSION_MESSAGES);
        // The count guard still rejects another ordinary enqueue. Exercise
        // route discovery with real live sends, without inventing a 65th.
        assert!(mover.try_ensure_handshake(peer, self.now).unwrap());
        assert!(mover.handshakes.contains_key(&peer));
        let mut ready = Vec::new();
        let delivered = self.scripted_pump(
            opens.into_iter().map(|open| (from, open)).collect(),
            &mut ready,
            |src, dst, frame| (src, dst, frame.kind) == (to, from, FrameKind::Ready),
        );
        assert_eq!(delivered.len(), 2 * MAX_SESSION_MESSAGES);
        assert_eq!(self.movers[from].session_active_sends(old), 0);
        let [(_, ready)] = <[_; 1]>::try_from(ready).unwrap();
        assert_ne!(decode_frame(&ready.bytes).unwrap().session, old);
        ready
    }
}

#[tokio::test]
async fn activity_reports_only_complete_acknowledged_data() {
    for (enabled, complete) in [(false, true), (true, false), (true, true)] {
        let mut chat = Chat::new();
        if enabled {
            chat.movers[1].enable_activity();
        }
        let shelf = Placement::new([0; 32], 0).unwrap();
        let bytes = vec![
            42;
            airgraph_wire::schema::derive_box_geometry()
                .unwrap()
                .box_bytes
        ];
        chat.bodies[1] = Response::Data(Verb::Data {
            shelf,
            snapshot: [2; FINGERPRINT_BYTES],
            boxes: vec![bytes.clone()],
        })
        .encode()
        .unwrap();
        chat.get(1).unwrap();
        let mut delayed = vec![];
        chat.scripted_pump(VecDeque::new(), &mut delayed, |_, _, frame| {
            frame.kind == FrameKind::ReplyPart && frame.part_index == 1
        });
        assert_eq!(delayed.len(), 1);
        let reply = chat.movers[1].outgoing.values().find(|o| o.reply).unwrap();
        let send = reply.send.as_ref().unwrap();
        assert!(send.admitted && !send.window.complete());
        assert!(chat.movers[1].take_served().is_empty());
        if complete {
            chat.scripted_pump(delayed.into(), &mut Vec::new(), |_, _, _| false);
        } else {
            chat.now += Duration::from_secs(REQUEST_LIFETIME_SECS + 1);
            chat.movers[1].tick(chat.now).unwrap();
        }
        assert!(!chat.movers[1].outgoing.values().any(|o| o.reply));
        let served = chat.movers[1].take_served();
        if enabled && complete {
            assert_eq!(
                served,
                [BoxReference {
                    shelf: Shelf::from_placement(shelf),
                    body: body_hash(&bytes)
                }]
            );
        } else {
            assert!(served.is_empty());
        }
        assert!(chat.movers[1].take_served().is_empty());
    }
}

#[tokio::test]
async fn sequential_exchanges_reuse_one_session_beyond_64_messages() {
    let mut chat = Chat::new();
    let mut session = None;
    for _ in 0..(MAX_SESSION_MESSAGES * 3) {
        chat.get(1).unwrap();
        let (requests, delivered) = chat.pump(false);
        assert_eq!(delivered, 1);
        assert_eq!(requests.len(), 1);
        let active = chat.movers[0].peers[&chat.peers[1].pointer];
        assert_eq!(*session.get_or_insert(active), active);
        chat.reply(requests[0]);
        assert_eq!(chat.pump(true).0.len(), 1);
        assert!(chat.movers[..2].iter().all(|mover| {
            mover.sessions.len() == 1
                && mover.queued.is_empty()
                && mover.outgoing.is_empty()
                && mover.outgoing_active == 0
                && mover.outgoing_bytes == 0
        }));
    }
}

#[tokio::test]
async fn full_reverse_session_queues_reply_until_a_send_completes() {
    let mut chat = Chat::new();
    chat.get(1).unwrap();
    let (requests, delivered) = chat.pump(false);
    assert_eq!(delivered, 1);
    let ask = requests[0].1;
    let session = chat.movers[0].peers[&chat.peers[1].pointer];
    // Use this same authenticated route for 64 genuinely in-flight requests.
    chat.movers[1].peers.insert(chat.peers[0].pointer, session);
    for _ in 0..MAX_SESSION_MESSAGES {
        chat.get_from(1, 0).unwrap();
    }
    let held = chat.movers[1].tick(chat.now).unwrap().datagrams;
    assert_eq!(held.len(), MAX_SESSION_MESSAGES);
    assert_eq!(chat.movers[1].outgoing_active, MAX_SESSION_MESSAGES);
    chat.reply((1, ask));
    let output = chat.movers[1].tick(chat.now).unwrap();
    assert!(output.datagrams.is_empty());
    assert_eq!(chat.movers[1].queued.len(), 1);
    assert_eq!(
        chat.movers[1].queued[0].reply_path.unwrap().session(),
        session
    );
    assert!(chat.movers[1].handshakes.is_empty());
    assert!(chat.movers[1].next_deadline(chat.now).unwrap() > chat.now);
    // A real delivery frees a slot, without changing the route or the clock.
    let mut held = held.into_iter();
    let first = held.next().unwrap();
    let check_route = |_, _, frame: &Frame| {
        assert!(!matches!(
            frame.kind,
            FrameKind::Hello | FrameKind::Challenge | FrameKind::Confirm | FrameKind::Ready
        ));
        if frame.kind == FrameKind::ReplyOpen && frame.token == ask.request.id.0 {
            assert_eq!(frame.session, session);
        }
        false
    };
    let mut received = chat.scripted_pump([(1, first)].into(), &mut Vec::new(), check_route);
    assert_eq!(chat.movers[1].outgoing_active, MAX_SESSION_MESSAGES - 1);
    assert_eq!(chat.movers[1].next_deadline(chat.now), Some(chat.now));
    // The receive path releases the send; the owner promotes on its next tick.
    received.extend(chat.scripted_pump(VecDeque::new(), &mut Vec::new(), check_route));
    assert_eq!(
        received
            .iter()
            .filter(|(dst, metadata, body)| {
                *dst == 0 && metadata.request == ask.request && body == &chat.bodies[1]
            })
            .count(),
        1,
    );
    assert!(chat.movers[1].queued.is_empty());
    assert_eq!(chat.movers[1].outgoing_active, MAX_SESSION_MESSAGES - 1);
    assert!(chat.movers[1].handshakes.is_empty());
    assert_eq!(held.count(), MAX_SESSION_MESSAGES - 1);
}

#[tokio::test]
async fn reply_preserves_validated_reverse_session() {
    let mut chat = Chat::new();
    let requester = chat.peers[0];
    let responder = chat.peers[1];

    // Establish the responder's independently initiated send key first.
    chat.get_from(1, 0).unwrap();
    let (requests, delivered) = chat.pump(false);
    assert_eq!(delivered, 1);
    chat.reply(requests[0]);
    assert_eq!(chat.pump(true).0.len(), 1);
    let predecessor = chat.movers[1].peers[&requester.pointer];
    assert!(chat.movers[0].sessions.contains_key(&predecessor));

    // Restart only the requester, keeping its exact socket pointer.
    chat.movers[0].suspend_network().unwrap();
    let mut restarted = UdpMover::offline(requester.pointer).unwrap();
    assert_eq!(restarted.start().unwrap(), requester.pointer);
    restarted.activate(chat.context, requester.id).unwrap();
    chat.movers[0] = restarted;

    chat.get(1).unwrap();
    let (requests, delivered) = chat.pump(false);
    assert_eq!(delivered, 1);
    let [(1, ask)] = requests.as_slice() else {
        panic!("expected one validated request at the responder")
    };
    let (request_key, incoming) = chat.movers[1]
        .incoming
        .iter()
        .find(|(_, incoming)| incoming.metadata == *ask)
        .unwrap();
    let reverse = incoming.path.path();
    let session = reverse.session();
    assert_eq!(reverse.peer(), requester.pointer);
    assert_eq!(request_key.session, session);
    assert_ne!(session, predecessor);
    assert_eq!(
        chat.movers[1].session_id(requester.pointer, chat.now),
        Some(predecessor),
        "new sends still prefer the predecessor"
    );
    assert!(!chat.movers[0].sessions.contains_key(&predecessor));
    assert!(chat.movers[0].outgoing.contains_key(request_key));

    chat.reply((1, *ask));
    let mut opens = 0;
    let mut held = Vec::new();
    let replies = chat.scripted_pump(VecDeque::new(), &mut held, |src, dst, frame| {
        if frame.kind == FrameKind::ReplyOpen {
            assert_eq!((src, dst), (1, 0));
            assert_eq!(frame.token, ask.request.id.0);
            assert_eq!(frame.session, session, "reply must use the reverse session");
            opens += 1;
        }
        false
    });
    assert_eq!(opens, 1);
    let [(0, received, body)] = replies.as_slice() else {
        panic!("expected exactly one reply at the restarted requester")
    };
    assert_eq!(body, &chat.bodies[1]);
    assert_eq!(received.request, ask.request);
    assert_eq!(received.origin, responder);
    assert_eq!(received.recipient, requester);
    assert_eq!(received.path, NetworkPath::Direct);
    assert_eq!(received.origin_validation, OriginValidation::ReturnRoutable);
    assert!(chat.movers[0].outgoing.is_empty());
    assert_eq!(chat.pump(true), (vec![], 0));
}

#[tokio::test]
async fn field_delivery_wrong_peer_refuses_on_the_existing_session() {
    let mut chat = Chat::new();
    chat.get(1).unwrap();
    chat.scripted_pump(VecDeque::new(), &mut vec![], |_, _, _| false);
    let [requester, responder, ..] = chat.peers;
    let [a, b, ..] = &mut chat.movers;
    let session = a.peers[&responder.pointer];
    let metadata = NetworkMetadata {
        request: RequestToken {
            context: chat.context,
            id: RequestId([0x71; 32]),
        },
        origin: requester,
        recipient: Peer {
            id: [0x72; 32],
            ..responder
        },
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    };
    a.queue(
        NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(chat.bodies[0].clone(), ByteLimit(chat.bodies[0].len()))
                .unwrap(),
        },
        chat.now,
    )
    .unwrap();
    b.enable_observations();
    let open = a.tick(chat.now).unwrap().datagrams.pop().unwrap();
    let mut refusal = b
        .ingest(&open.bytes, requester.pointer, 300, chat.now)
        .expect("authenticated wrong recipient must get a refusal");
    assert!(refusal.events.is_empty());
    assert_eq!(refusal.datagrams.len(), 1);
    let refusal = refusal.datagrams.pop().unwrap();
    let frame = decode_frame(&refusal.bytes).unwrap();
    assert_eq!((frame.kind, frame.session), (FrameKind::Refused, session));
    assert!(
        b.take_observations().iter().any(|fact| {
            fact.reason == "wrong_peer" && fact.token == Some(metadata.request.id.0)
        })
    );
    assert!(!b.incoming.iter().any(|(key, _)| key.token == frame.token));
    let completed = a
        .ingest(&refusal.bytes, responder.pointer, 300, chat.now)
        .unwrap();
    assert!(matches!(
        completed.events.as_slice(),
        [MoverEvent::Completion(done)] if done.metadata == metadata
            && done.outcome == NetworkOutcome::Refused
    ));
    assert!(a.outgoing.is_empty());
    let later = chat.now + retransmission_timeout(Duration::ZERO);
    assert!(a.tick(later).unwrap().datagrams.is_empty());
    assert!(a.handshakes.is_empty());
    assert!(a.stale_request_paths.is_empty());
    assert_eq!(a.peers[&responder.pointer], session);
    assert_eq!(a.sessions.len(), 1);
}

#[tokio::test]
async fn field_delivery_unadmitted_open_redials_only_once_then_reports_unreachable() {
    let mut chat = Chat::new();
    chat.get(1).unwrap();
    chat.scripted_pump(VecDeque::new(), &mut vec![], |_, _, _| false);
    let first_session = chat.movers[0].peers[&chat.peers[1].pointer];
    chat.get(1).unwrap();
    let [a, b, ..] = &mut chat.movers;
    let [requester, responder, ..] = chat.peers;
    let mut completed = Vec::new();
    let mut opens = Vec::new();
    let mut hellos = 0;
    let mut now = chat.now;
    for _ in 0..3 * (usize::from(MOVER_RETRIES) + 3) {
        let mut output = a.tick(now).unwrap();
        loop {
            completed.extend(output.events.into_iter().filter_map(|event| match event {
                MoverEvent::Completion(done) => Some(done),
                _ => None,
            }));
            let Some(packet) = output.datagrams.pop() else {
                break;
            };
            assert!(output.datagrams.is_empty());
            let frame = decode_frame(&packet.bytes).unwrap();
            if frame.kind == FrameKind::RequestOpen {
                opens.push((
                    frame.session,
                    frame.token,
                    MessageOpen::decode(&frame.payload).unwrap().round,
                ));
                break;
            }
            hellos += usize::from(frame.kind == FrameKind::Hello);
            let mut reply = b
                .ingest(&packet.bytes, requester.pointer, 300, now)
                .unwrap();
            assert_eq!(reply.datagrams.len(), 1);
            output = a
                .ingest(
                    &reply.datagrams.pop().unwrap().bytes,
                    responder.pointer,
                    300,
                    now,
                )
                .unwrap();
        }
        if !completed.is_empty() || hellos > 1 {
            break;
        }
        now = a.next_deadline(now).unwrap();
    }
    assert_eq!(hellos, 1, "OPEN exhaustion must trigger only one redial");
    let [done] = completed.as_slice() else {
        panic!("expected exactly one path verdict: {completed:?}; OPENs {opens:?}");
    };
    assert_eq!(done.outcome, NetworkOutcome::DirectUnreachable);
    let second_session = a.peers[&responder.pointer];
    assert_ne!(first_session, second_session);
    assert_eq!(opens.len(), 2 * (usize::from(MOVER_RETRIES) + 1));
    assert!(opens.iter().all(|(session, token, round)| {
        [first_session, second_session].contains(session)
            && *token == done.metadata.request.id.0
            && *round == opens[0].2
    }));
    assert!(a.outgoing.is_empty() && a.queued.is_empty() && a.handshakes.is_empty());
    assert!(
        !a.stale_request_paths
            .contains(&(second_session, responder.pointer))
    );
}

#[tokio::test]
async fn request_reresolves_after_peer_restart() {
    let mut chat = Chat::new();
    let requester = chat.peers[0];
    let responder = chat.peers[1];

    chat.get(1).unwrap();
    let (prior, delivered) = chat.pump(false);
    assert_eq!(delivered, 1);
    let stale = chat.movers[0].peers[&responder.pointer];
    assert!(chat.movers[1].sessions.contains_key(&stale));
    let prior_key = chat.movers[0]
        .outgoing
        .keys()
        .find(|key| key.token == prior[0].1.request.id.0)
        .copied()
        .unwrap();

    chat.get(1).unwrap();
    let first = chat.movers[0].tick(chat.now).unwrap();
    let [open] = first.datagrams.as_slice() else {
        panic!("expected a single opener before the restart");
    };
    let open = decode_frame(&open.bytes).unwrap();
    assert_eq!(open.kind, FrameKind::RequestOpen);
    assert_eq!(open.session, stale);
    let old_key = MessageKey {
        session: stale,
        token: open.token,
        reply: false,
        round: MessageOpen::decode(&open.payload).unwrap().round,
    };
    assert!(
        !chat.movers[0].outgoing[&old_key]
            .send
            .as_ref()
            .unwrap()
            .admitted
    );

    chat.movers[1].suspend_network().unwrap();
    let mut restarted = UdpMover::offline(responder.pointer).unwrap();
    assert_eq!(restarted.start().unwrap(), responder.pointer);
    restarted.activate(chat.context, responder.id).unwrap();
    chat.movers[1] = restarted;
    assert!(!chat.movers[1].sessions.contains_key(&stale));

    let mut missed = vec![(0, first.datagrams.into_iter().next().unwrap())];
    let mut inputs = Vec::new();
    let mut fresh_opens = Vec::new();
    let rto = retransmission_timeout(Duration::ZERO);
    for _ in 0..(2 * usize::from(MOVER_RETRIES) + 4) {
        chat.now += rto;
        inputs.extend(
            chat.scripted_pump(VecDeque::new(), &mut missed, |src, dst, frame| {
                if (src, dst, frame.kind) == (0, 1, FrameKind::RequestOpen) {
                    assert_eq!(frame.token, old_key.token);
                    assert_eq!(
                        MessageOpen::decode(&frame.payload).unwrap().round,
                        old_key.round
                    );
                    if frame.session == stale {
                        // The restarted endpoint cannot admit work on the old route.
                        return true;
                    }
                    fresh_opens.push(frame.session);
                }
                false
            }),
        );
    }
    assert_eq!(missed.len(), usize::from(MOVER_RETRIES) + 1);
    let [(1, received, request), (0, answered, reply)] = inputs.as_slice() else {
        panic!("expected one request and one semantic reply after restart, got {inputs:?}");
    };
    assert_eq!(request, &chat.bodies[0]);
    assert_eq!(reply, &chat.bodies[1]);
    assert_eq!(received.request, answered.request);
    assert_eq!(received.request.id.0, old_key.token);
    assert_eq!(received.request.context, chat.context);
    assert_eq!(
        (received.origin, received.recipient),
        (requester, responder)
    );
    assert_eq!(received.path, NetworkPath::Direct);
    assert_eq!(received.origin_validation, OriginValidation::ReturnRoutable);
    let [fresh] = fresh_opens.as_slice() else {
        panic!("expected one opener on the fresh route");
    };
    assert_ne!(*fresh, stale);
    assert!(chat.movers[0].sessions.contains_key(fresh));
    assert!(chat.movers[1].sessions.contains_key(fresh));
    assert!(chat.movers[0].outgoing.contains_key(&prior_key));
    assert_eq!(chat.movers[0].outbound_transfers(), 0);
    assert_eq!(
        chat.movers[0].queued_bytes + chat.movers[0].outgoing_bytes,
        0
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemapFailure {
    Parts,
    Delivery,
    Lifetime,
}

fn remap_frame(output: MoverOutput, kind: FrameKind) -> Datagram {
    output
        .datagrams
        .into_iter()
        .find(|datagram| decode_frame(&datagram.bytes).unwrap().kind == kind)
        .unwrap_or_else(|| panic!("missing {kind:?}"))
}

fn cgnat_transfer_remap(failure: RemapFailure, session_still_live: bool) {
    let mut chat = Chat::new();
    let old_source = "127.0.0.1:41001".parse().unwrap();
    let new_source = "127.0.0.2:41002".parse().unwrap();
    chat.peers[0].pointer = old_source;
    chat.get(1).unwrap();
    chat.scripted_pump(VecDeque::new(), &mut vec![], |_, _, _| false);
    let hub = chat.peers[1].pointer;
    let old_session = chat.movers[0].peers[&hub];
    chat.movers[0].enable_observations();

    let birth = chat.now + Duration::from_secs(1);
    chat.now = birth;
    chat.get(1).unwrap();
    let [client, server, ..] = &mut chat.movers;
    let open = remap_frame(client.tick(birth).unwrap(), FrameKind::RequestOpen);
    let failed_token = decode_frame(&open.bytes).unwrap().token;
    let admitted = remap_frame(
        server.ingest(&open.bytes, old_source, 300, birth).unwrap(),
        FrameKind::MessageAdmitted,
    );
    chat.now += Duration::from_millis(10);
    let part = remap_frame(
        client.ingest(&admitted.bytes, hub, 300, chat.now).unwrap(),
        FrameKind::RequestPart,
    );
    if failure == RemapFailure::Delivery {
        let mut output = server
            .ingest(&part.bytes, old_source, 300, chat.now)
            .unwrap();
        let request = output.events.pop().unwrap();
        let MoverEvent::Network(request) = request else {
            panic!("the server must receive the request before its delivery receipt is lost");
        };
        let ack = remap_frame(output, FrameKind::SelectiveAck);
        remap_frame(
            server
                .finish_request(request.metadata, true, chat.now)
                .unwrap(),
            FrameKind::FinalDelivered,
        );
        chat.now += Duration::from_millis(10);
        client.ingest(&ack.bytes, hub, 300, chat.now).unwrap();
    } else if !session_still_live {
        assert!(matches!(
            server.ingest(&part.bytes, new_source, 300, chat.now),
            Err(MoverError::WrongPeer)
        ));
    }

    if session_still_live {
        chat.now += Duration::from_millis(10);
        chat.get_from(1, 0).unwrap();
        let [client, server, ..] = &mut chat.movers;
        let concurrent = remap_frame(server.tick(chat.now).unwrap(), FrameKind::RequestOpen);
        assert_eq!(
            decode_frame(&concurrent.bytes).unwrap().session,
            old_session
        );
        // This exact session still receives unrelated authenticated traffic.
        client
            .ingest(&concurrent.bytes, hub, 300, chat.now)
            .unwrap();
    }
    let [client, server, ..] = &mut chat.movers;
    if failure == RemapFailure::Lifetime {
        chat.now = birth + Duration::from_secs(REQUEST_LIFETIME_SECS);
    }
    let mut terminal = Vec::new();
    for _ in 0..usize::from(MOVER_RETRIES) + 3 {
        let output = client.tick(chat.now).unwrap();
        terminal.extend(output.events.into_iter().filter_map(|event| match event {
            MoverEvent::Completion(done) if done.metadata.request.id.0 == failed_token => {
                Some(done)
            }
            _ => None,
        }));
        if !session_still_live {
            for packet in output.datagrams {
                assert!(matches!(
                    server.ingest(&packet.bytes, new_source, 300, chat.now),
                    Err(MoverError::WrongPeer)
                ));
            }
        }
        if !terminal.is_empty() {
            break;
        }
        chat.now = client.next_deadline(chat.now).unwrap();
    }
    assert_eq!(terminal.len(), 1);
    let reason = match failure {
        RemapFailure::Parts => "part_retries",
        RemapFailure::Delivery => "delivery_retries",
        RemapFailure::Lifetime => "request_lifetime",
    };
    assert!(
        client
            .take_observations()
            .iter()
            .any(|event| { event.reason == reason && event.token == Some(failed_token) })
    );

    if session_still_live {
        chat.get(1).unwrap();
        let fresh = remap_frame(
            chat.movers[0].tick(chat.now).unwrap(),
            FrameKind::RequestOpen,
        );
        assert_eq!(decode_frame(&fresh.bytes).unwrap().session, old_session);
        return;
    }
    chat.peers[0].pointer = new_source;
    chat.get(1).unwrap();
    let [client, server, ..] = &mut chat.movers;
    let first = client.tick(chat.now).unwrap();
    let [hello] = first.datagrams.as_slice() else {
        panic!("fresh work should begin with a single HELLO after {reason}");
    };
    assert_eq!(
        decode_frame(&hello.bytes).unwrap().kind,
        FrameKind::Hello,
        "{reason}"
    );
    let challenge = remap_frame(
        server
            .ingest(&hello.bytes, new_source, 300, chat.now)
            .unwrap(),
        FrameKind::Challenge,
    );
    assert_eq!(challenge.to, new_source);
    let confirm = remap_frame(
        client.ingest(&challenge.bytes, hub, 300, chat.now).unwrap(),
        FrameKind::Confirm,
    );
    let ready = remap_frame(
        server
            .ingest(&confirm.bytes, new_source, 300, chat.now)
            .unwrap(),
        FrameKind::Ready,
    );
    let output = client.ingest(&ready.bytes, hub, 300, chat.now).unwrap();
    assert!(output.events.iter().any(|event| matches!(
        event, MoverEvent::ObservedPointer { context, pointer }
            if *context == chat.context && *pointer == new_source
    )));
    let open = remap_frame(output, FrameKind::RequestOpen);
    let frame = decode_frame(&open.bytes).unwrap();
    assert_ne!(frame.session, old_session);
    assert_ne!(frame.token, failed_token);
    let received = chat.scripted_pump(VecDeque::from([(0, open)]), &mut vec![], |_, _, _| false);
    assert!(received.iter().any(|(i, metadata, body)| {
        *i == 1
            && metadata.request.id.0 == frame.token
            && metadata.origin.pointer == new_source
            && body == &chat.bodies[0]
    }));
    assert!(received.iter().any(|(i, metadata, body)| {
        *i == 0 && metadata.request.id.0 == frame.token && body == &chat.bodies[1]
    }));
}

#[tokio::test]
async fn cgnat_remap_during_request_parts_redials_next_request() {
    cgnat_transfer_remap(RemapFailure::Parts, false);
}

#[tokio::test]
async fn cgnat_remap_during_final_delivery_wait_redials_next_request() {
    cgnat_transfer_remap(RemapFailure::Delivery, false);
}

#[tokio::test]
async fn cgnat_remap_at_request_lifetime_redials_next_request() {
    cgnat_transfer_remap(RemapFailure::Lifetime, false);
}

#[tokio::test]
async fn cgnat_authenticated_concurrent_traffic_keeps_the_route() {
    cgnat_transfer_remap(RemapFailure::Parts, true);
}

fn strict_reply_pair() -> (Chat, NetworkMetadata, MessageKey, [u8; 16]) {
    let mut chat = Chat::new();
    chat.get(1).unwrap();
    chat.get_from(1, 0).unwrap();
    let (requests, delivered) = chat.pump(false);
    assert_eq!(delivered, 2);
    let ask = requests.iter().find(|(dst, _)| *dst == 1).unwrap().1;
    let request = *chat.movers[0]
        .outgoing
        .keys()
        .find(|key| key.token == ask.request.id.0)
        .unwrap();
    let alternate = chat.movers[1]
        .session_id(chat.peers[0].pointer, chat.now)
        .unwrap();
    assert_ne!(request.session, alternate);
    assert!(chat.movers[..2].iter().all(|mover| {
        [request.session, alternate]
            .iter()
            .all(|id| mover.sessions[id].is_current(chat.now))
    }));
    (chat, ask, request, alternate)
}

#[tokio::test]
async fn b23_reply_owner_survives_send_retirement_but_not_its_expired_receive_path() {
    let mut chat = Chat::new();
    chat.get(1).unwrap();
    let (requests, delivered) = chat.pump(false);
    assert_eq!(delivered, 1);
    chat.reply(requests[0]);
    assert_eq!(chat.pump(true).0.len(), 1);
    let session = chat.movers[0].peers[&chat.peers[1].pointer];
    let expires = chat.movers[0].sessions[&session].expires_at();

    chat.now = expires - Duration::from_secs(1);
    chat.get(1).unwrap();
    let (requests, delivered) = chat.pump(false);
    assert_eq!(delivered, 1);
    let token = requests[0].1.request.id.0;
    let key = *chat.movers[0]
        .outgoing
        .keys()
        .find(|key| key.token == token)
        .unwrap();
    assert_eq!(key.session, session);
    chat.reply(requests[0]);
    let open = chat.movers[1]
        .tick(chat.now)
        .unwrap()
        .datagrams
        .pop()
        .unwrap();
    let admission = chat.movers[0]
        .ingest(&open.bytes, chat.peers[1].pointer, 300, chat.now)
        .unwrap()
        .datagrams
        .pop()
        .unwrap();
    let part = chat.movers[1]
        .ingest(&admission.bytes, chat.peers[0].pointer, 300, chat.now)
        .unwrap()
        .datagrams
        .pop()
        .unwrap();

    let reader = &mut chat.movers[0];
    assert_eq!(reader.reassembly_bytes(), chat.bodies[1].len());
    let output = reader.tick(expires).unwrap();
    assert!(output.datagrams.is_empty());
    assert!(
        output
            .events
            .iter()
            .all(|event| !matches!(event, MoverEvent::Completion(_)))
    );
    assert_eq!(reader.reassembly_bytes(), 0);
    assert!(reader.outgoing[&key].send.is_none());
    assert_eq!(reader.outbound_transfers(), 0);
    assert!(!reader.sessions.contains_key(&session));
    assert!(matches!(
        reader.ingest(&part.bytes, chat.peers[1].pointer, 300, expires),
        Err(MoverError::Unvalidated)
    ));

    let mut successor = chat.context;
    successor.generation.0 += 1;
    reader.activate(successor, chat.peers[0].id).unwrap();
    assert!(reader.outgoing.is_empty());
    assert!(
        reader
            .tick(expires + Duration::from_secs(REQUEST_LIFETIME_SECS))
            .unwrap()
            .events
            .is_empty()
    );
}

#[tokio::test]
async fn strict_direct_reply_correlates_the_original_session() {
    let (mut chat, ask, request, alternate) = strict_reply_pair();
    chat.reply((1, ask));
    let mut packets = chat.movers[1].tick(chat.now).unwrap().datagrams;
    assert_eq!(packets.len(), 1);
    let Some(normal) = packets.pop() else {
        panic!("expected one normal reply opener");
    };
    let frame = decode_frame(&normal.bytes).unwrap();
    assert_eq!(frame.kind, FrameKind::ReplyOpen);
    assert_eq!(frame.session, request.session);

    // Same normal reply and round, authenticated by the same peer on the
    // other jointly established session. Address and identity still match.
    let misrouted = chat.movers[1]
        .sessions
        .get_mut(&alternate)
        .unwrap()
        .sign_frame(frame, chat.now)
        .unwrap();
    let result = chat.movers[0].ingest(
        &misrouted.encode().unwrap(),
        chat.peers[1].pointer,
        300,
        chat.now,
    );
    assert!(
        matches!(result, Err(MoverError::UnknownRequest)),
        "ordinary direct reply on the alternate session: {result:?}"
    );
    assert!(chat.movers[0].outgoing.contains_key(&request));
    assert!(!chat.movers[0].incoming.contains_key(&MessageKey {
        session: alternate,
        reply: true,
        ..request
    }));

    let replies = chat.scripted_pump([(1, normal)].into(), &mut Vec::new(), |_, _, _| false);
    let [(0, received, body)] = replies.as_slice() else {
        panic!("expected exactly one normal semantic reply");
    };
    assert_eq!(received.request, ask.request);
    assert_eq!(received.origin, chat.peers[1]);
    assert_eq!(received.recipient, chat.peers[0]);
    assert_eq!(body, &chat.bodies[1]);
    assert!(!chat.movers[0].outgoing.contains_key(&request));
}

#[tokio::test]
async fn strict_direct_reply_refuses_unserviceable_bound_route() {
    for state in ["absent", "expired", "expired after enqueue"] {
        let (mut chat, ask, request, alternate) = strict_reply_pair();
        if state == "expired after enqueue" {
            chat.reply((1, ask));
        }
        let responder = &mut chat.movers[1];
        match state {
            "absent" => {
                responder.sessions.remove(&request.session).unwrap();
            }
            "expired" | "expired after enqueue" => {
                chat.now = responder.sessions[&request.session].expires_at();
            }
            _ => unreachable!(),
        }
        let alternate_count = responder.session_sent.get(&alternate).copied();
        if state != "expired after enqueue" {
            assert!(
                matches!(
                    responder.queue(tests::response(ask, Response::Pong), chat.now),
                    Err(MoverError::Limit)
                ),
                "local admission must fail when the reverse session is {state}"
            );
        }
        let output = responder.tick(chat.now).unwrap();
        assert!(output.datagrams.is_empty(), "reply escaped when {state}");
        assert!(responder.queued.is_empty());
        assert!(responder.handshakes.is_empty());
        if state == "absent" {
            assert_eq!(
                responder.session_sent.get(&alternate).copied(),
                alternate_count
            );
        }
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
    chat.get(1).unwrap();
    assert_eq!(chat.movers[0].queued.len(), MAX_SESSION_MESSAGES + 1);
    assert_eq!(chat.movers[0].outgoing_active, 0);
    chat.sample("queued");
    let (mut requests, delivered) = chat.pump(false);
    assert_eq!(delivered, MAX_SESSION_MESSAGES + 1);
    assert_eq!(requests.len(), delivered);
    assert_eq!(chat.sample("received final deliveries, DATA withheld").1, 0);
    assert_eq!(chat.movers[0].outgoing_active, 0);
    chat.get(1).unwrap();
    let (extra, new_deliveries) = chat.pump(false);
    assert_eq!(new_deliveries, 1);
    requests.extend(extra);
    for request in requests {
        chat.reply(request);
    }
    assert_eq!(chat.pump(true).0.len(), delivered + new_deliveries);
    assert_eq!(chat.sample("DATA received").1, 0);
}

#[tokio::test]
async fn chat_session_turnover_keeps_serving_the_same_peers() {
    let mut chat = Chat::new();
    chat.sample("initial");
    let mut peak = 0;
    for turn in 0..160 {
        chat.now += Duration::from_secs(SESSION_LIFETIME_SECS / 40);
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
        if turn == 0 {
            let ready = chat.begin_turnover_at_capacity(0, 1);
            assert!(
                chat.scripted_pump([(1, ready)].into(), &mut Vec::new(), |_, _, _| false)
                    .is_empty()
            );
        }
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

fn authenticate_probe(
    responder: &mut UdpMover,
    session: &mut Session,
    pointer: SocketAddr,
    now: Duration,
) {
    let payload = encode_canonical(&Value::Array(vec![
        b(&[1; 32]),
        b(&[2; 32]),
        b(&[3; 32]),
        Value::Uint(0),
    ]));
    let frame = session
        .control(FrameKind::OriginChallenge, [1; 32], payload, now)
        .unwrap();
    responder
        .ingest(&frame.encode().unwrap(), pointer, 300, now)
        .unwrap();
}

#[tokio::test]
async fn displaced_authenticated_candidates_return_to_peer_baseline() {
    let mut chat = Chat::new();
    let ptr = chat.peers[0].pointer;
    let responder = &mut chat.movers[1];
    let server = responder.bind;
    let now = chat.now;
    let (first, retired_confirm, ready) = confirm(responder, ptr, now);
    let mut delayed = first
        .finish_ready(server, &decode_frame(&ready.bytes).unwrap(), now)
        .unwrap();
    let baseline = responder.session_slots(now).slots.len();
    assert_eq!(baseline, 1);
    // Each replacement overtakes authenticated use of its predecessor. All
    // admitted keys receive real authenticated traffic, as in the Mac trace.
    for _ in 0..MAX_SESSIONS - 1 {
        let (next, _, ready) = confirm(responder, ptr, now);
        authenticate_probe(responder, &mut delayed, ptr, now);
        delayed = next
            .finish_ready(server, &decode_frame(&ready.bytes).unwrap(), now)
            .unwrap();
    }
    let drain = now + Duration::from_secs(REQUEST_LIFETIME_SECS);
    eprintln!(
        "before drain: {:?}",
        responder
            .session_slots(now)
            .slots
            .iter()
            .fold([0usize; 3], |mut n, s| {
                match s.state {
                    SessionSlotState::Established { draining: true, .. } => n[0] += 1,
                    SessionSlotState::Established {
                        preferred: false,
                        proven: false,
                        candidate: false,
                        ..
                    } => n[1] += 1,
                    _ => n[2] += 1,
                };
                n
            })
    );
    responder.tick(drain).unwrap();
    eprintln!("after drain: {} occupied", responder.sessions.len());
    assert!(
        responder.sessions.len() <= 2,
        "only the send key and pending candidate may retain slots after drain"
    );
    authenticate_probe(responder, &mut delayed, ptr, drain);
    let settled = drain + Duration::from_secs(REQUEST_LIFETIME_SECS);
    responder.tick(settled).unwrap();
    assert_eq!(responder.session_slots(settled).slots.len(), baseline);
    eprintln!(
        "settled: {} occupied (baseline {baseline})",
        responder.sessions.len()
    );
    assert!(matches!(
        responder.ingest(&retired_confirm.encode().unwrap(), ptr, 300, settled),
        Err(MoverError::Replay)
    ));
    confirm(responder, ptr, settled);
}

#[tokio::test]
async fn chat_session_turnover_under_asymmetric_load_preserves_get() {
    let mut chat = Chat::new();
    chat.get(1).unwrap();
    let (requests, _) = chat.pump(false);
    chat.reply(requests[0]);
    chat.pump(true);
    let old_key = chat.movers[0].peers[&chat.peers[1].pointer];
    let ptr = chat.peers[0].pointer;
    let mut delayed = None;
    let mut retired_confirm = None;
    for _ in 0..MAX_SESSIONS - 1 {
        let responder = &mut chat.movers[1];
        let (next, confirm_frame, ready) = confirm(responder, ptr, chat.now);
        retired_confirm.get_or_insert(confirm_frame);
        if let Some(mut old) = delayed.take() {
            authenticate_probe(responder, &mut old, ptr, chat.now);
        }
        delayed = Some(
            next.finish_ready(
                responder.bind,
                &decode_frame(&ready.bytes).unwrap(),
                chat.now,
            )
            .unwrap(),
        );
    }
    assert_eq!(chat.movers[1].sessions.len(), MAX_SESSIONS);
    chat.now += Duration::from_secs(REQUEST_LIFETIME_SECS);
    // Eligible slots must be reclaimed at admission, not only by a prior tick.
    let (_next, _, _delayed_ready) = confirm(&mut chat.movers[1], ptr, chat.now);
    // Begin turnover on a genuinely full reader route, then let the traffic
    // drain while withholding the new READY. Old DATA can still use its key.
    let delayed_ready = chat.begin_turnover_at_capacity(0, 1);
    chat.get(1).unwrap();
    let (requests, _) = chat.pump(false);
    let old_token = requests[0].1.request.id;
    let old_data = chat.bodies[1].clone();
    chat.reply(requests[0]);
    let mut held = Vec::new();
    let mut inputs = chat.scripted_pump(VecDeque::new(), &mut held, |_, _, frame| {
        frame.kind == FrameKind::ReplyPart && frame.token == old_token.0
    });
    assert!(
        !held.is_empty(),
        "delay actual old DATA parts, not a core GET intent"
    );
    assert!(chat.movers[0].sessions[&old_key].is_current(chat.now));
    chat.bodies[1] = Response::Data(Verb::Data {
        shelf: Placement::new([0; 32], 0).unwrap(),
        snapshot: [0x77; FINGERPRINT_BYTES],
        boxes: vec![vec![
            0x6a;
            airgraph_wire::schema::derive_box_geometry()
                .unwrap()
                .box_bytes
        ]],
    })
    .encode()
    .unwrap();
    chat.get(1).unwrap();
    let fresh_token = RequestId({
        let mut id = [0; 32];
        id[..8].copy_from_slice(&chat.id.to_be_bytes());
        id
    });
    let ready_id = decode_frame(&delayed_ready.bytes).unwrap().session;
    assert!(!chat.movers[0].sessions.contains_key(&ready_id));
    let fresh = chat.movers[0]
        .ingest(&delayed_ready.bytes, chat.peers[1].pointer, 300, chat.now)
        .unwrap();
    assert!(fresh.datagrams.iter().any(|datagram| {
        let frame = decode_frame(&datagram.bytes).unwrap();
        (frame.kind, frame.token, frame.session)
            == (FrameKind::RequestOpen, fresh_token.0, ready_id)
    }));
    chat.get_from(1, 0).unwrap();
    chat.get_from(2, 3).unwrap();
    inputs.extend(
        chat.scripted_pump(
            fresh
                .datagrams
                .into_iter()
                .map(|datagram| (0, datagram))
                .collect(),
            &mut Vec::new(),
            |_, _, _| false,
        ),
    );
    assert!(
        chat.movers[0].sessions.contains_key(&ready_id),
        "the intended renewal reached READY"
    );
    inputs.extend(chat.scripted_pump(held.into(), &mut Vec::new(), |_, _, _| false));
    assert_eq!(
        inputs
            .iter()
            .filter(|(dst, metadata, body)| *dst == 1
                && metadata.request.id == fresh_token
                && body == &chat.bodies[0])
            .count(),
        1,
        "GET body reached writer"
    );
    assert_eq!(
        inputs
            .iter()
            .filter(|(dst, metadata, body)| *dst == 0
                && metadata.request.id == fresh_token
                && body == &chat.bodies[1])
            .count(),
        1,
        "exact fresh DATA reached reader once"
    );
    assert_eq!(
        inputs
            .iter()
            .filter(|(dst, metadata, body)| *dst == 0
                && metadata.request.id == old_token
                && body == &old_data)
            .count(),
        1,
        "delayed old DATA survived turnover once"
    );
    assert_eq!(
        chat.now,
        Duration::from_secs(1 + REQUEST_LIFETIME_SECS),
        "no next pull cadence was advanced"
    );
    assert!(matches!(
        chat.movers[1].ingest(
            &retired_confirm.unwrap().encode().unwrap(),
            ptr,
            300,
            chat.now
        ),
        Err(MoverError::Replay)
    ));
    let anchors = chat.movers.each_ref().map(|mover| {
        mover
            .sessions
            .values()
            .filter(|s| {
                UdpMover::is_session_anchor(
                    mover.peers.get(&s.peer()).copied(),
                    mover.responder.get(&s.peer()),
                    s.id(),
                )
            })
            .count()
    });
    while chat
        .movers
        .iter()
        .zip(anchors)
        .any(|(m, count)| m.sessions.len() > count)
    {
        let wake = chat
            .movers
            .iter()
            .filter_map(|m| m.next_deadline(chat.now))
            .min()
            .unwrap();
        assert!(wake >= chat.now);
        chat.now = wake;
        chat.scripted_pump(VecDeque::new(), &mut Vec::new(), |_, _, _| false);
    }
    assert_eq!(chat.movers.each_ref().map(|m| m.sessions.len()), anchors);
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
