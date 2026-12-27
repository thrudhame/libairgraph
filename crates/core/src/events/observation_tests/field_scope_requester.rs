use super::*;

#[test]
fn field_scope_carrier_refusal_releases_the_armed_wake() {
    let (mut writer, mut writer_entropy, key) = wake_node(10);
    let (mut reader, mut entropy, _) = wake_node(40);
    let holder = writer.peer_for(key).unwrap();
    let recipient = reader.peer_for(key).unwrap();
    let carrier = holder_peer(55);
    let fresh = make_heartbeat(0, 5, &mut writer_entropy).unwrap();
    let shelf = Shelf::cut(3, fresh.placement().key()).unwrap();
    let kept = b06_hold(&mut reader, shelf, 1);
    let find = |effects: Effects, reader: &mut Node, entropy: &mut Sequence| {
        let query = wake_requests(&effects)
            .find_map(|(send, verb)| {
                (verb
                    == Verb::FindNode {
                        target: shelf.key(),
                    })
                .then_some(send.metadata)
            })
            .expect("exact shelf lookup");
        let index = receive_answer(reader, query, Response::Nodes(vec![]), entropy);
        let index = wake_requests(&index)
            .find_map(|(send, verb)| {
                matches!(verb, Verb::Index { shelf: target, .. } if target == shelf.placement())
                    .then_some(send.metadata)
            })
            .expect("holder index request");
        let get = receive_answer(
            reader,
            index,
            Response::Listing {
                entries: vec![],
                holder: Some(holder.id),
            },
            entropy,
        );
        wake_requests(&get)
            .find_map(|(send, verb)| {
                matches!(verb, Verb::Get { shelf: target, .. } if target == shelf.placement())
                    .then_some(send.metadata)
            })
            .expect("holder GET")
    };
    let first = b06_send_wake(&mut writer, key, recipient, shelf, 1);
    let effects = wake_deliver(&mut reader, &mut entropy, &first);
    let first_pull = *reader.pulls.keys().next().unwrap();
    let allocated = reader.next_pull;
    let get = find(effects, &mut reader, &mut entropy);
    reader.attempts.get_mut(&get.request).unwrap().route.namer = Some(carrier);
    let carried = step_completion(
        &mut reader,
        &mut entropy,
        NetworkCompletion {
            metadata: get,
            outcome: NetworkOutcome::DirectUnreachable,
        },
    );
    assert_eq!(only_send(&carried).metadata.recipient, carrier);
    let carried = NetworkMetadata {
        path: NetworkPath::Carried { carrier },
        ..get
    };
    assert!(
        step_completion(
            &mut reader,
            &mut entropy,
            NetworkCompletion {
                metadata: carried,
                outcome: NetworkOutcome::IntermediateAccepted { by: carrier },
            }
        )
        .is_empty()
    );
    let pending = b06_send_wake(&mut writer, key, recipient, shelf, 2);
    assert!(wake_deliver(&mut reader, &mut entropy, &pending).is_empty());
    assert!(reader.pulls.contains_key(&first_pull));

    // A newly observed pair is eligible for the repeat. The old ask
    // must not redial its already failed pair during recovery.
    wake_contact(&mut reader, key, holder);
    let repeat = step_completion(
        &mut reader,
        &mut entropy,
        NetworkCompletion {
            metadata: carried,
            outcome: NetworkOutcome::CarrierRefused { by: carrier },
        },
    );
    assert!(reader.asks.ask(get.request).is_none());
    assert!(!reader.pulls.contains_key(&first_pull));
    assert_eq!(reader.pulls.len(), 1);
    assert_eq!(reader.next_pull, allocated + 1);

    let get = find(repeat, &mut reader, &mut entropy);
    let snapshot = fingerprint_from_digest(
        hash_canonical(&set_fingerprint_preimage([kept, fresh.id()])).unwrap(),
    );
    let received = receive_answer(
        &mut reader,
        get,
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot,
            boxes: vec![fresh.bytes().to_vec()],
        }),
        &mut entropy,
    );
    reader
        .step(
            persistence_receipt(received),
            reader.last_clock,
            &mut entropy,
        )
        .unwrap();
    assert!(reader.tenants[&shelf].contains_id(&fresh.id()));
    assert!(reader.pulls.is_empty());
    assert_eq!(reader.next_pull, allocated + 1);
}
