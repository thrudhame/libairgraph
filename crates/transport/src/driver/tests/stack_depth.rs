use super::*;

fn recovery_completion(metadata: NetworkMetadata, id: u64) -> MoverEvent {
    let mut request = metadata.request;
    request.id.0[..8].copy_from_slice(&id.to_be_bytes());
    MoverEvent::Completion(NetworkCompletion {
        metadata: NetworkMetadata {
            request,
            ..metadata
        },
        outcome: NetworkOutcome::GaveUp,
    })
}

fn metadata(node: &Node, context: GenerationContext, remote: Peer) -> NetworkMetadata {
    NetworkMetadata {
        request: RequestToken {
            context,
            id: RequestId([0; 32]),
        },
        origin: node.core.peer_for(context.ring).unwrap(),
        recipient: remote,
        path: NetworkPath::Direct,
        origin_validation: OriginValidation::Unvalidated,
        reverse_path: None,
    }
}

fn completion_ids(node: &Node) -> Vec<u64> {
    request_path_facts(node)
        .into_iter()
        .filter(|fact| fact.stage == "completion")
        .map(|fact| u64::from_be_bytes(fact.token.unwrap()[..8].try_into().unwrap()))
        .collect()
}

fn drain_deep_recovery() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Set up sockets/store on the ordinary test stack. Only the synchronous
    // effect/recovery chain runs on the deliberately small worker stack.
    let (_root, mut node, _peer, context, remote) = runtime.block_on(request_path_nodes(true));
    let metadata = metadata(&node, context, remote);
    let mut first = true;
    let mut descendants = 1..1_000;
    node.network_feedback_fixture = Some(Box::new(move || {
        if std::mem::take(&mut first) {
            vec![
                recovery_completion(metadata, 0),
                recovery_completion(metadata, 1_000),
            ]
        } else {
            descendants
                .next()
                .map(|id| recovery_completion(metadata, id))
                .into_iter()
                .collect()
        }
    }));
    std::thread::Builder::new()
        .name("driver-small-stack".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let _guard = runtime.enter();
            node.drive_effects(ProducedEffects {
                input: CoreInput::ClockAdvanced,
                step: 0,
                effects: Vec::new(),
            })
            .unwrap();
            // The second sibling must not jump ahead of the first sibling's
            // entire nested recovery chain, even though all child lists are empty.
            assert_eq!(completion_ids(&node), (0..=1_000).collect::<Vec<_>>());
            assert!(node.deferred.is_empty());
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn recovery_feedback_fits_a_small_native_stack() {
    const CHILD: &str = "AIRGRAPH_DRIVER_STACK_CHILD";
    if std::env::var_os(CHILD).is_some() {
        drain_deep_recovery();
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "driver::tests::stack_depth::recovery_feedback_fits_a_small_native_stack",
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

#[tokio::test(flavor = "current_thread")]
async fn recovery_feedback_respects_the_store_fence() {
    let (_root, mut node, _peer, context, remote) = request_path_nodes(true).await;
    let metadata = metadata(&node, context, remote);
    let mut once = true;
    node.network_feedback_fixture = Some(Box::new(move || {
        if std::mem::take(&mut once) {
            vec![
                recovery_completion(metadata, 42),
                MoverEvent::ValidatedSession {
                    context,
                    peer: remote,
                    session: None,
                },
            ]
        } else {
            Vec::new()
        }
    }));
    let effects = node
        .step(Command::Stop.encode(CommandId(99)).unwrap())
        .unwrap();
    node.drive_effects(effects).unwrap();
    assert!(node.store_busy());
    let origins: Vec<_> = node
        .deferred
        .iter()
        .filter_map(|input| match input {
            DeferredInput::Input(_, origin) => Some(*origin),
            _ => None,
        })
        .collect();
    let mut request = metadata.request;
    request.id.0[..8].copy_from_slice(&42_u64.to_be_bytes());
    assert_eq!(
        origins,
        [
            CoreInput::NetworkCompletion(request, NetworkOutcome::GaveUp),
            CoreInput::ValidatedSession(context, remote.pointer, None),
        ]
    );
    assert!(completion_ids(&node).is_empty());
    node.wait_foreground().await.unwrap();
    assert!(completion_ids(&node).contains(&42));
}
