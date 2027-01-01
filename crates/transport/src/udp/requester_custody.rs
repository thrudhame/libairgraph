use super::*;

const BORN: Duration = Duration::from_secs(1);
const NOW: Duration = Duration::from_secs(2);
const SIZE: usize = 2 * PART_PAYLOAD_BYTES;

struct Fixture {
    mover: UdpMover,
    request: MessageKey,
    recipient_session: [u8; 16],
}

impl Fixture {
    fn new() -> Self {
        let mut mover = UdpMover::offline("127.0.0.1:1701".parse().unwrap()).unwrap();
        let context = GenerationContext {
            ring: RingKey {
                connection: ConnectionId(1),
                family: AddressFamily::Ipv4,
            },
            generation: Generation(1),
        };
        let origin = Peer {
            id: [1; 32],
            pointer: mover.bind,
        };
        let carrier = Peer {
            id: [2; 32],
            pointer: "127.0.0.1:1702".parse().unwrap(),
        };
        let recipient = Peer {
            id: [3; 32],
            pointer: "127.0.0.1:1703".parse().unwrap(),
        };
        mover.activate(context, origin.id).unwrap();
        let request = MessageKey {
            session: [2; 16],
            token: [4; 32],
            reply: false,
            round: 1,
        };
        let recipient_session = [3; 16];
        for (id, peer) in [(request.session, carrier), (recipient_session, recipient)] {
            mover
                .sessions
                .insert(id, Session::slot_fixture(id, peer.pointer, BORN));
        }
        let metadata = NetworkMetadata {
            request: RequestToken {
                context,
                id: RequestId(request.token),
            },
            origin,
            recipient,
            path: NetworkPath::Carried { carrier },
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        };
        mover.outgoing_active = 1;
        mover.outgoing_bytes = SIZE;
        mover.session_sent.insert(request.session, 1);
        mover.outgoing.insert(
            request,
            Outbound {
                served: Vec::new(),
                metadata,
                open: MessageOpen {
                    sender_id: origin.id,
                    recipient_id: carrier.id,
                    body_bytes: SIZE,
                    forwarded_for: None,
                    carrier_id: None,
                    round: request.round,
                },
                target: carrier.pointer,
                origin: EnqueueOrigin {
                    producer: Producer::MoverApi,
                    verb: "FORWARD",
                    initial_request: true,
                },
                body_digest: [0; 32],
                send: Some(SendState {
                    window: SendWindow::new(&[0; SIZE], Duration::ZERO).unwrap(),
                    admitted: false,
                    open_last: None,
                    open_attempts: 0,
                }),
                reply: false,
                outcome: None,
                reply_refused: false,
                result_proof: None,
                relay: None,
                endpoint_paths: Vec::new(),
                born: BORN,
                phase_started: BORN,
                redialed: false,
            },
        );
        Self {
            mover,
            request,
            recipient_session,
        }
    }

    fn admit(&mut self, from_carrier: bool, owner: MessageKey) -> MessageKey {
        let metadata = self.mover.outgoing[&self.request].metadata;
        let NetworkPath::Carried { carrier } = metadata.path else {
            unreachable!();
        };
        let (session, origin) = if from_carrier {
            (self.request.session, carrier)
        } else {
            (self.recipient_session, metadata.recipient)
        };
        let reply = MessageKey {
            session,
            reply: true,
            ..owner
        };
        let receive_session = &self.mover.sessions[&session];
        let path = ReversePath::direct(metadata.request, origin, receive_session, NOW).unwrap();
        self.mover
            .assembly
            .admit_reply(reply, SIZE, path.path(), NOW, owner)
            .unwrap();
        self.mover
            .incoming
            .insert(
                reply,
                Incoming {
                    metadata: NetworkMetadata {
                        origin,
                        recipient: metadata.origin,
                        path: NetworkPath::Direct,
                        origin_validation: OriginValidation::ReturnRoutable,
                        reverse_path: Some(path.token()),
                        ..metadata
                    },
                    open: MessageOpen {
                        sender_id: origin.id,
                        recipient_id: metadata.origin.id,
                        body_bytes: SIZE,
                        forwarded_for: None,
                        carrier_id: None,
                        round: reply.round,
                    },
                    reply_to: Some(ReplyTo {
                        request: owner,
                        from_carrier,
                    }),
                    path,
                    accepted: None,
                    body_delivered: false,
                    forward: false,
                    result_proof: None,
                    result_digest: None,
                    relay_birth: None,
                    opened_at: BORN,
                    relay_closed: false,
                },
            )
            .unwrap();
        reply
    }

    fn refusal(&self, from_carrier: bool) -> Option<NetworkOutcome> {
        self.mover
            .requester_disposition(self.request, NetworkOutcome::Refused, from_carrier, NOW)
    }

    fn carrier_refusal(&self) -> Option<NetworkOutcome> {
        let NetworkPath::Carried { carrier } = self.mover.outgoing[&self.request].metadata.path
        else {
            unreachable!()
        };
        Some(NetworkOutcome::CarrierRefused { by: carrier })
    }
}

#[test]
fn r1_requester_custody_preserves_the_exact_admitted_final_reply() {
    let mut f = Fixture::new();
    let reply = f.admit(false, f.request);
    assert_eq!(
        f.refusal(true),
        None,
        "an admitted final reply owns the ask's disposition"
    );
    assert_eq!(f.mover.outgoing[&f.request].born, BORN);
    assert_eq!(f.mover.outgoing[&f.request].outcome, None);
    assert_eq!(f.mover.outgoing_bytes, SIZE);
    assert!(f.mover.assembly.pending(&reply));
    assert_eq!(f.mover.assembly.reserved_bytes(), SIZE);

    // The exact original request key still owns the reply even after its
    // send session retires. Only the reply session must still be live.
    assert!(f.mover.sessions.remove(&f.request.session).is_some());
    f.mover.release_outgoing_body(f.request);
    assert_eq!(f.refusal(true), None);

    // The recipient's own outcome still passes through the decision seam.
    assert_eq!(f.refusal(false), Some(NetworkOutcome::Refused));
    assert_eq!(
        f.mover
            .requester_disposition(f.request, NetworkOutcome::FinalDelivered, false, NOW),
        Some(NetworkOutcome::FinalDelivered)
    );
    assert!(f.mover.remove_outgoing(f.request).is_some());
    assert_eq!(f.mover.assembly.reserved_bytes(), 0);
}

#[test]
fn p2_reach_exhaustion_keeps_an_accepted_carrier_or_an_exact_partial_reply() {
    for accepted in [false, true] {
        let mut f = Fixture::new();
        let metadata = f.mover.outgoing[&f.request].metadata;
        let reply = if accepted {
            let NetworkPath::Carried { carrier } = metadata.path else {
                unreachable!()
            };
            f.mover.outgoing.get_mut(&f.request).unwrap().outcome =
                Some(NetworkOutcome::IntermediateAccepted { by: carrier });
            None
        } else {
            Some(f.admit(false, f.request))
        };
        let mut output = MoverOutput::default();
        f.mover
            .retire_failed_send(f.request, Some("part_retries"), NOW, &mut output);
        assert!(output.events.is_empty());
        assert_eq!(f.mover.outgoing_bytes, 0);
        assert_eq!(f.mover.outgoing[&f.request].born, BORN);
        if let Some(reply) = reply {
            assert!(f.mover.assembly.pending(&reply));
            assert_eq!(f.mover.assembly.reserved_bytes(), SIZE);
        }
        f.mover.retire_send(
            f.request,
            Some("request_lifetime"),
            NetworkOutcome::GaveUp,
            &mut output,
        );
        assert!(
            matches!(output.events.as_slice(), [MoverEvent::Completion(completion)]
            if completion.metadata == metadata && completion.outcome == NetworkOutcome::GaveUp)
        );
        assert!(!f.mover.outgoing.contains_key(&f.request));
        assert_eq!(f.mover.assembly.reserved_bytes(), 0);
    }
}

#[test]
fn r1_requester_custody_preserves_pre_handoff_and_excludes_unrelated_admissions() {
    let mut f = Fixture::new();
    let apply = f.carrier_refusal();
    assert_eq!(f.refusal(true), apply);

    f.admit(true, f.request);
    assert_eq!(f.refusal(true), apply, "carrier work is not final custody");

    let other_round = MessageKey {
        round: f.request.round + 1,
        ..f.request
    };
    f.admit(false, other_round);
    assert_eq!(f.refusal(true), apply, "the round must match exactly");

    let wrong_send_session = MessageKey {
        session: [9; 16],
        ..f.request
    };
    let reply = f.admit(false, wrong_send_session);
    assert_eq!(f.refusal(true), apply, "the original owner key must match");
    f.mover.incoming.get_mut(&reply).unwrap().reply_to = Some(ReplyTo {
        request: f.request,
        from_carrier: false,
    });
    assert_eq!(f.refusal(true), apply, "assembly must own the same ask");
}

#[test]
fn r1_requester_custody_requires_live_session_generation_peer_and_reservation() {
    let mut f = Fixture::new();
    let apply = f.carrier_refusal();
    f.admit(false, f.request);
    assert!(f.mover.sessions.remove(&f.recipient_session).is_some());
    assert_eq!(f.refusal(true), apply);

    let mut f = Fixture::new();
    f.admit(false, f.request);
    let (context, id) = f.mover.owner.unwrap();
    f.mover.owner = Some((
        GenerationContext {
            generation: Generation(context.generation.0 + 1),
            ..context
        },
        id,
    ));
    assert_eq!(f.refusal(true), Some(NetworkOutcome::Refused));

    let mut f = Fixture::new();
    let reply = f.admit(false, f.request);
    f.mover.incoming.get_mut(&reply).unwrap().path.origin.id = [9; 32];
    assert_eq!(f.refusal(true), apply);

    let mut f = Fixture::new();
    let reply = f.admit(false, f.request);
    f.mover.incoming.get_mut(&reply).unwrap().reply_to = Some(ReplyTo {
        request: f.request,
        from_carrier: true,
    });
    assert_eq!(f.refusal(true), apply);

    let mut f = Fixture::new();
    let reply = f.admit(false, f.request);
    assert_eq!(f.mover.assembly.retire_replies_to(f.request), [reply]);
    assert!(f.mover.incoming.contains_key(&reply));
    assert_eq!(f.refusal(true), apply);
}

#[test]
fn carried_result_dispatch_uses_only_its_exact_owner() {
    let mut f = Fixture::new();
    let reply = f.admit(false, f.request);
    let other_owner = MessageKey {
        round: f.request.round + 1,
        ..f.request
    };
    let mut other = Fixture::new();
    other.mover.release_outgoing_body(other.request);
    let mut other = other.mover.remove_outgoing(other.request).unwrap();
    other.open.round = other_owner.round;
    f.mover.outgoing.insert(other_owner, other);
    let unrelated = f.admit(false, other_owner);
    // Model completed records retained past their assembly reservation. The
    // routed-chain test exercises actual proof validation before dispatch.
    for (key, owner) in [(reply, f.request), (unrelated, other_owner)] {
        assert_eq!(f.mover.assembly.retire_replies_to(owner), [key]);
        let incoming = f.mover.incoming.get_mut(&key).unwrap();
        incoming.body_delivered = true;
        incoming.result_proof = Some(CarriedResultProof {
            session: f.recipient_session,
            tag: [0; FRAME_MAC_BYTES],
        });
    }
    let exact = f.mover.incoming.get(&reply).unwrap().metadata;
    let unrelated = f.mover.incoming.get(&unrelated).unwrap().metadata;
    assert!(!f.mover.closed_result_dispatch(exact));
    assert!(f.mover.remove_outgoing(f.request).is_some());
    assert!(f.mover.outgoing.contains_key(&other_owner));
    assert!(f.mover.closed_result_dispatch(exact));
    assert!(!f.mover.closed_result_dispatch(unrelated));
    let mismatched = NetworkMetadata {
        origin_validation: OriginValidation::Unvalidated,
        ..exact
    };
    assert!(matches!(
        f.mover.finish_request(mismatched, true, NOW),
        Err(MoverError::UnknownRequest)
    ));
    assert!(f.mover.closed_result_dispatch(exact));
}
