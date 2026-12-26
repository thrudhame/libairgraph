use super::*;
use crate::udp::tests::{response, seed_reply_test};
use airgraph_wire::schema::{Response, Verb};
use std::sync::Mutex;

fn completion(id: u64) -> Box<NetworkCompletion> {
    let peer = Peer {
        id: [1; 32],
        pointer: "127.0.0.1:1718".parse().unwrap(),
    };
    let mut request = RequestToken {
        context: context(0),
        id: RequestId([0; 32]),
    };
    request.id.0[..8].copy_from_slice(&id.to_be_bytes());
    Box::new(NetworkCompletion {
        metadata: NetworkMetadata {
            request,
            origin: peer,
            recipient: peer,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        },
        outcome: NetworkOutcome::GaveUp,
    })
}

fn assert_completion(action: DrainAction, id: u64) {
    let DrainAction::Feedback(DriverFeedback::Completion(completion)) = action else {
        panic!("expected completion {id}");
    };
    assert_eq!(&completion.metadata.request.id.0[..8], &id.to_be_bytes());
}

#[test]
fn continuation_runs_pre_send_feedback_then_send_effects_completions_and_one_sync() {
    let mut frame = DrainFrame::feedback([DriverFeedback::Completion(completion(1))].into());
    frame.pending_send = Some(PendingSend {
        envelope: Box::new(response(
            completion(2).metadata,
            Response::Nodes(Vec::new()),
        )),
        origin: Producer::MoverApi,
        _work: None,
    });
    frame.effects.push_back((
        7,
        Effect::CancelDeadline(DeadlineToken {
            scope: DeadlineScope::Node,
            id: DeadlineId(3),
        }),
    ));
    frame.end_completions.push_back(completion(4));
    frame.end_completions.push_back(completion(5));
    frame.sync_at_end = true;
    assert_completion(frame.next_action(), 1);
    assert!(matches!(frame.next_action(), DrainAction::Send(_)));
    assert!(matches!(
        frame.next_action(),
        DrainAction::Effect(7, Effect::CancelDeadline(_))
    ));
    assert_completion(frame.next_action(), 4);
    assert_completion(frame.next_action(), 5);
    assert!(matches!(frame.next_action(), DrainAction::Sync));
    frame
        .pending_inputs
        .push_back(DriverFeedback::Completion(completion(6)));
    assert_completion(frame.next_action(), 6);
    assert!(matches!(frame.next_action(), DrainAction::Done));
    assert!(matches!(frame.next_action(), DrainAction::Done));
}

#[test]
fn suspension_feedback_finishes_before_the_original_failure_without_running_the_tail() {
    let mut frame = DrainFrame::feedback([DriverFeedback::Completion(completion(1))].into());
    frame.failure = Some(DrainFailure {
        transaction: TransactionId(3),
        error: DriverError::PersistenceProtocol,
        suspension_error: None,
    });
    frame.end_completions.push_back(completion(2));
    assert_completion(frame.next_action(), 1);
    assert!(matches!(
        frame.next_action(),
        DrainAction::Fail(DrainFailure {
            transaction: TransactionId(3),
            error: DriverError::PersistenceProtocol,
            suspension_error: None,
        })
    ));
    assert_eq!(frame.end_completions.len(), 1);
}

#[test]
fn mover_feedback_keeps_only_the_original_synchronous_fact_kinds() {
    let completion = *completion(1);
    let context = completion.metadata.request.context;
    let peer = completion.metadata.recipient;
    assert!(matches!(
        DriverFeedback::from_mover(MoverEvent::Completion(completion)),
        Some(DriverFeedback::Completion(_))
    ));
    assert!(matches!(
        DriverFeedback::from_mover(MoverEvent::ValidatedSession {
            context,
            peer,
            session: None,
        }),
        Some(DriverFeedback::ValidatedSession(owner, remote, None))
            if owner == context && remote == peer
    ));
    assert!(
        DriverFeedback::from_mover(MoverEvent::ObservedPointer {
            context,
            pointer: peer.pointer,
        })
        .is_none()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pre_send_feedback_finishes_before_handoff_and_the_next_effect() {
    let (_root, mut node, _peer, context, remote) = request_path_nodes(true).await;
    let send = NetworkMetadata {
        request: RequestToken {
            context,
            id: RequestId([0x77; 32]),
        },
        origin: node.core.peer_for(context.ring).unwrap(),
        recipient: remote,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    };
    let mut sync = 0;
    node.network_feedback_fixture = Some(Box::new(move || {
        sync += 1;
        match sync {
            1 => vec![
                MoverEvent::Completion(*completion(1)),
                MoverEvent::Completion(*completion(3)),
            ],
            2 => vec![MoverEvent::Completion(*completion(2))],
            _ => Vec::new(),
        }
    }));
    let mut produced = node
        .step(Command::ListKnocks.encode(CommandId(99)).unwrap())
        .unwrap();
    let bytes = Verb::Ping.encode().unwrap();
    produced.effects.insert(
        0,
        Effect::Send(Box::new(NetworkEnvelope {
            metadata: send,
            body: BoundedBytes::new(bytes, ByteLimit(64)).unwrap(),
        })),
    );
    node.drive_effects(produced).unwrap();
    let order: Vec<_> = node
        .events
        .iter()
        .filter_map(|output| match output {
            Output::Observation(Trace::Request(fact)) if fact.stage == "completion" => Some(
                u64::from_be_bytes(fact.token.unwrap()[..8].try_into().unwrap()),
            ),
            Output::Observation(Trace::Request(fact))
                if fact.stage == "driver_handoff" && fact.token == Some(send.request.id.0) =>
            {
                Some(4)
            }
            Output::Event(OwnedEvent {
                command: Some(CommandId(99)),
                ..
            }) => Some(5),
            _ => None,
        })
        .collect();
    assert_eq!(order, [1, 2, 3, 4, 5]);
}

#[tokio::test(flavor = "current_thread")]
async fn frame_request_work_survives_descendants_and_is_released_on_return_or_error() {
    for fail in [false, true] {
        let (_root, mut node, _peer, context, _) = request_path_nodes(false).await;
        let mover = node.movers.get_mut(&context.ring).unwrap();
        let (metadata, _) = seed_reply_test(mover, node.clock.monotonic().0);
        let mut frame = node.effect_frame(
            ProducedEffects {
                input: CoreInput::ClockAdvanced,
                step: 0,
                effects: vec![Effect::Send(Box::new(response(
                    metadata,
                    Response::Nodes(Vec::new()),
                )))],
            },
            false,
        );
        assert_eq!(frame._work.len(), 1);
        // Isolate the ledger from further mover synchronization. The frame's
        // real RequestWork still shares this mover's exact retirement owner.
        let mut mover = node.movers.remove(&context.ring).unwrap();
        mover
            .activate(
                GenerationContext {
                    generation: Generation(context.generation.0 + 1),
                    ..context
                },
                metadata.recipient.id,
            )
            .unwrap();
        assert_eq!(mover.retired_request_count(), 1);
        let ledger = Arc::new(Mutex::new(mover));
        let retained = Arc::clone(&ledger);
        let syncs = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&syncs);
        let mut child = true;
        node.network_feedback_fixture = Some(Box::new(move || {
            assert_eq!(retained.lock().unwrap().retired_request_count(), 1);
            observed.fetch_add(1, Ordering::Relaxed);
            if std::mem::take(&mut child) {
                vec![MoverEvent::Completion(*completion(11))]
            } else {
                Vec::new()
            }
        }));
        frame.effects.clear();
        frame
            .pending_inputs
            .push_back(DriverFeedback::Completion(completion(10)));
        if fail {
            // Decode failure must abandon the entire continuation stack after
            // the nested feedback, not process this frame's remaining tail.
            frame.effects.push_back((
                1,
                Effect::Emit(EventEnvelope {
                    command: None,
                    kind: EventKind::Signal,
                    body: VersionedBytes {
                        version: SchemaVersion(u32::MAX),
                        bytes: BoundedBytes::new(Vec::new(), ByteLimit(0)).unwrap(),
                    },
                }),
            ));
            frame.end_completions.push_back(completion(12));
        }
        let result = node.run_effect_drain(frame, |_, prepared| prepared);
        assert_eq!(result.is_err(), fail);
        assert!(syncs.load(Ordering::Relaxed) >= 2);
        assert_eq!(ledger.lock().unwrap().retired_request_count(), 0);
    }
}
