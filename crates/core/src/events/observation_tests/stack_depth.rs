use super::*;

fn fenced_queue() -> (Node, Sequence, Input) {
    let config = pull_input().0.config;
    let mut node = Node::new(config).unwrap();
    let receipt = persistence_receipt(node.persist(AfterDurable::Effects(Vec::new())).unwrap());
    (node, Sequence(0), receipt)
}

fn queue_command(node: &mut Node, entropy: &mut Sequence, command: Command, id: u64) {
    let effects = node
        .step(
            command.encode(CommandId(id)).unwrap(),
            node.last_clock,
            entropy,
        )
        .unwrap();
    assert!(
        effects.is_empty(),
        "the durable owner must retain the input"
    );
}

fn drain_deep_queue() {
    let (mut node, mut entropy, receipt) = fenced_queue();
    for id in 0..2_000 {
        queue_command(&mut node, &mut entropy, Command::ListKnocks, id);
    }
    assert_eq!(node.queued.len(), 2_000);
    let effects = node.step(receipt, node.last_clock, &mut entropy).unwrap();
    let commands: Vec<_> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Emit(event) => event.command,
            _ => None,
        })
        .collect();
    assert_eq!(commands, (0..2_000).map(CommandId).collect::<Vec<_>>());
    assert!(node.queued.is_empty());
    assert!(node.pending.is_none());
}

fn drain_deep_loopbacks() {
    let (mut node, mut entropy, _, _) = pull_input();
    node.online = true;
    let context = node.rings.values().next().unwrap().ring.context();
    let own = node.peer_for(context.ring).unwrap();
    let sends = (0_u64..2_000)
        .map(|id| {
            let mut token = [0; 32];
            token[..8].copy_from_slice(&id.to_be_bytes());
            let bytes = Verb::Ping.encode().unwrap();
            Effect::Send(Box::new(NetworkEnvelope {
                metadata: NetworkMetadata {
                    request: RequestToken {
                        context,
                        id: RequestId(token),
                    },
                    origin: own,
                    recipient: own,
                    path: NetworkPath::Direct,
                    origin_validation: OriginValidation::Unvalidated,
                    reverse_path: None,
                },
                body: BoundedBytes::new(bytes, ByteLimit(64)).unwrap(),
            }))
        })
        .collect();
    assert!(node.loopback_effects(sends).is_empty());
    assert_eq!(node.queued.len(), 2_000);
    // Every request produces a local Pong behind the already queued requests.
    // This exercises a replenishing queue as well as the fenced-command burst.
    let effects = node
        .step(
            Input::Durable(TransactionId(0)),
            node.last_clock,
            &mut entropy,
        )
        .unwrap();
    assert!(node.queued.is_empty());
    assert!(node.pending.is_none());
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::Send(_)))
    );
}

fn drain_deep_inputs() {
    drain_deep_queue();
    drain_deep_loopbacks();
}

// A baseline overflow must fail this test, not abort unrelated tests. Run this
// exact test in a child process, where an overflowing worker may safely abort.
#[test]
fn queued_inputs_fit_a_small_native_stack() {
    const CHILD: &str = "AIRGRAPH_CORE_STACK_CHILD";
    if std::env::var_os(CHILD).is_some() {
        std::thread::Builder::new()
            .name("core-small-stack".into())
            .stack_size(512 * 1024)
            .spawn(drain_deep_inputs)
            .unwrap()
            .join()
            .unwrap();
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "events::observation_tests::stack_depth::queued_inputs_fit_a_small_native_stack",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "small-stack child failed: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the child must run the selected test"
    );
}

#[test]
fn queued_siblings_and_early_children_preserve_effect_order() {
    let (mut node, mut entropy, receipt) = fenced_queue();
    queue_command(&mut node, &mut entropy, Command::ListKnocks, 1);
    // Diagnostic commands normally bypass the fence; place one in the queued
    // child position to exercise the dispatcher's early-return continuation.
    node.queued
        .push_back((Command::Status.encode(CommandId(2)).unwrap(), None));
    queue_command(&mut node, &mut entropy, Command::ListKnocks, 3);
    let effects = node.step(receipt, node.last_clock, &mut entropy).unwrap();
    let commands: Vec<_> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Emit(event) => event.command,
            _ => None,
        })
        .collect();
    assert_eq!(commands, [CommandId(1), CommandId(2), CommandId(3)]);
    assert!(node.queued.is_empty());
}

#[test]
fn waiting_publication_runs_before_the_next_queued_input() {
    let (mut node, mut entropy, receipt) = fenced_queue();
    queue_command(&mut node, &mut entropy, Command::ListKnocks, 2);
    // A deferred rejection is observable without setting up signing/network IO.
    node.waiting_publications.push_back((
        Publication {
            conv_id: [99; 32],
            command: CommandId(1),
            key: None,
            deferred: true,
        },
        Zeroizing::new(vec![1]),
    ));
    let effects = node.step(receipt, node.last_clock, &mut entropy).unwrap();
    let commands: Vec<_> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Emit(event) => event.command,
            _ => None,
        })
        .collect();
    assert_eq!(commands, [CommandId(1), CommandId(2)]);
    assert!(node.waiting_publications.is_empty());
}

#[test]
fn deeper_queued_error_discards_prefix_and_released_receive_arms() {
    let config = pull_input().0.config;
    let mut node = Node::new(config).unwrap();
    let held = node
        .arm(DeadlineScope::Node, node.current_wall(), Task::OpenEntries)
        .unwrap();
    let Effect::ArmDeadline(deadline) = &held else {
        panic!("receive arm");
    };
    let token = deadline.token;
    let receipt = persistence_receipt(node.persist(AfterDurable::Effects(vec![held])).unwrap());
    let mut entropy = Sequence(0);
    for id in 0..16 {
        queue_command(&mut node, &mut entropy, Command::ListKnocks, id);
    }
    queue_command(
        &mut node,
        &mut entropy,
        Command::ImportBundle {
            bytes: Vec::new(),
            author_fingerprint: [0; 32],
        },
        17,
    );
    queue_command(&mut node, &mut entropy, Command::ListKnocks, 18);
    let next = node.next_deadline;
    let result = node.step(receipt, node.last_clock, &mut entropy);
    assert!(matches!(result, Err(StepError::CommandRejected(_))));
    assert!(!node.deadlines.contains_key(&token));
    assert_eq!(node.next_deadline, next, "IDs are never rewound on error");
    assert!(node.pending.is_none());
    assert_eq!(node.queued.len(), 1, "the failed child is not retried");
}
