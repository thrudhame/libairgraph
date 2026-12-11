fn sends(effects: &Effects, accepts: impl Fn(&Verb) -> bool) -> Vec<NetworkMetadata> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send(send)
                if airgraph_wire::decode_verb(send.body.as_slice()).is_ok_and(|v| accepts(&v)) =>
            {
                Some(send.metadata)
            }
            _ => None,
        })
        .collect()
}

fn find(effects: &Effects, target: NodeId) -> Vec<NetworkMetadata> {
    sends(effects, |verb| *verb == Verb::FindNode { target })
}

fn ready(effect: &Effect) -> bool {
    matches!(effect, Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::LocalReady { .. })))
}

fn answer(
    node: &mut Node,
    entropy: &mut Sequence,
    request: NetworkMetadata,
    from: Peer,
    response: Response,
) -> Effects {
    let bytes = response.encode().unwrap();
    let body = BoundedBytes::new(bytes, ByteLimit(4096)).unwrap();
    node.step(
        Input::Network(NetworkEnvelope {
            metadata: NetworkMetadata {
                origin: from,
                recipient: request.origin,
                origin_validation: OriginValidation::ReturnRoutable,
                ..request
            },
            body,
        }),
        node.last_clock,
        entropy,
    )
    .unwrap()
}

fn remote(id: u8, subnet: u8) -> Peer {
    Peer {
        id: [id; 32],
        pointer: ([192, 0, subnet, 5], 1700).into(),
    }
}

#[test]
fn b14_pointer_seeds_share_alpha_and_keep_unknown_identity() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    node.pulls.clear();
    node.online = true;
    let seeds: Vec<_> = (3..=3 + v0::LOOKUP_ALPHA as u8)
        .map(|n| remote(n, n))
        .collect();
    node.config.rings[0].seeds = seeds.iter().map(|p| p.pointer).collect();
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    let own = node.peer_for(key).unwrap();
    let start = node.begin_join(key, &mut entropy).unwrap();
    let first = find(&start, own.id);
    assert_eq!(
        first.len(),
        v0::LOOKUP_ALPHA,
        "bootstrap exceeded shared ALPHA"
    );
    assert!(
        first
            .iter()
            .all(|meta| meta.origin == own && meta.recipient.id == [0; 32])
    );
    let spoke = seeds
        .iter()
        .find(|p| p.pointer == first[0].recipient.pointer)
        .unwrap();
    let next = answer(
        &mut node,
        &mut entropy,
        first[0],
        *spoke,
        Response::Nodes(vec![]),
    );
    let next = find(&next, own.id);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].recipient.id, [0; 32]);
    assert_eq!(next[0].recipient.pointer, seeds.last().unwrap().pointer);
}

#[test]
fn b14_refresh_uses_current_contacts() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    let old = remote(3, 3);
    let current = remote(4, 4);
    node.pulls.clear();
    node.online = true;
    node.config.rings[0].seeds = vec![old.pointer];
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    wake_contact(&mut node, key, current);
    let joined = node.finish_join(key, &mut entropy).unwrap();
    let refresh = joined
        .iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(d) if matches!(node.deadlines[&d.token], Task::Refresh(_)) => {
                Some(*d)
            }
            _ => None,
        })
        .unwrap();
    let refresh = node
        .deadline(refresh.token, &mut entropy, &mut |_| None)
        .unwrap();
    let own = node.peer_for(key).unwrap();
    let lookups = find(&refresh, own.id);
    assert_eq!(
        lookups.iter().map(|m| m.recipient).collect::<Vec<_>>(),
        [current]
    );
    assert!(!refresh.iter().any(ready), "refresh leaves Ready unchanged");
    let refresh_again = refresh
        .iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(d) if matches!(node.deadlines[&d.token], Task::Refresh(_)) => {
                Some(d.token)
            }
            _ => None,
        })
        .unwrap();
    let concurrent = node
        .deadline(refresh_again, &mut entropy, &mut |_| None)
        .unwrap();
    assert!(
        find(&concurrent, own.id).is_empty(),
        "a live refresh owns its frontier"
    );
    let changed = observed_pointer_input(lookups[0].request.context, remote(9, 9).pointer).unwrap();
    let change = node.step(changed, node.last_clock, &mut entropy).unwrap();
    let durable = persistence_receipt(change);
    node.step(durable, node.last_clock, &mut entropy).unwrap();
    let stale = remote(5, 5);
    let effects = answer(
        &mut node,
        &mut entropy,
        lookups[0],
        current,
        b03_nodes(stale),
    );
    assert!(!effects.iter().any(ready));
    assert!(
        !node.rings[&key]
            .ring
            .book()
            .contacts()
            .iter()
            .any(|c| c.peer == stale)
    );
}

#[test]
fn b14_named_join_hop_can_use_exact_namer() {
    let (mut node, mut entropy, _, _) = pull_input();
    let key = node.config.rings[0].key;
    let seed = remote(3, 3);
    let named = remote(4, 4);
    node.pulls.clear();
    node.online = true;
    node.config.rings[0].seeds = vec![seed.pointer];
    node.initialize_rings(node.last_clock, &mut entropy)
        .unwrap();
    let own = node.peer_for(key).unwrap();
    let boot = node.begin_join(key, &mut entropy).unwrap();
    let asked = answer(
        &mut node,
        &mut entropy,
        find(&boot, own.id)[0],
        seed,
        b03_nodes(named),
    );
    let hop = find(&asked, own.id)[0];
    assert_eq!(hop.recipient, named);
    let fallback = b03_complete(
        &mut node,
        &mut entropy,
        hop,
        NetworkOutcome::DirectUnreachable,
    );
    let forwarded = sends(&fallback, |verb| {
        matches!(verb, Verb::Forward { to, message, .. }
        if *to == named.pointer && **message == Verb::FindNode { target: own.id })
    });
    assert_eq!(forwarded.len(), 1, "learned hop lost the exact namer");
    assert_eq!(forwarded[0].recipient, seed);
    assert_eq!(forwarded[0].request, hop.request);
}
