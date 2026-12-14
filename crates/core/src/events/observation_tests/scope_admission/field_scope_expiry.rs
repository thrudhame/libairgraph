use super::*;

#[test]
fn field_scope_expiry_refuses_but_upstream_invalidation_is_silent() {
    for expire in [true, false] {
        let (mut relay, mut entropy, ring) = wake_node(2);
        let context = relay.context_for(ring).unwrap();
        let requester = holder_peer(90);
        let target = holder_peer(33);
        wake_contact(&mut relay, ring, target);
        select(&mut relay, &mut entropy, ring, requester, Some([9; 16]));
        let named = ingress(
            &mut relay,
            &mut entropy,
            ring,
            requester,
            1,
            Verb::FindNode { target: target.id },
        );
        assert!(
            matches!(Response::decode(only_send(&named).body.as_slice()).unwrap(),
            Response::Nodes(nodes) if nodes.iter().any(|node| node.id == target.id))
        );
        let carried = ingress(
            &mut relay,
            &mut entropy,
            ring,
            requester,
            2,
            Verb::Forward {
                to: target.pointer,
                hops_left: v0::MAX_HELPERS,
                message: Box::new(Verb::Ping),
            },
        );
        let pending = only_send(&carried).metadata;
        assert_eq!(pending.recipient, target);
        let clock = ClockSample {
            wall: if expire {
                WallTime(relay.last_clock.wall.0 + Duration::from_secs(v0::HELPER_ABSOLUTE_SECS))
            } else {
                relay.last_clock.wall
            },
            ..relay.last_clock
        };
        let input = if expire {
            Input::ClockAdvanced
        } else {
            validated_session_input(context, requester, None).unwrap()
        };
        let output = relay.step(input, clock, &mut entropy).unwrap();
        let replies: Vec<_> = output
            .iter()
            .filter_map(|effect| {
                if let Effect::Send(send) = effect
                    && send.metadata.request == pending.request
                {
                    Some(send)
                } else {
                    None
                }
            })
            .collect();
        if expire {
            let [refusal] = replies.as_slice() else {
                panic!("a live upstream must receive one expiry refusal: {output:?}");
            };
            assert_eq!(refusal.metadata.recipient, requester);
            assert_eq!(refusal.metadata.reverse_path, pending.reverse_path);
            assert_eq!(
                Response::decode(refusal.body.as_slice()).unwrap(),
                Response::Refused { closer: vec![] }
            );
        } else {
            assert!(replies.is_empty());
        }
        assert!(!relay.attempts.contains_key(&pending.request));
        assert!(receive_answer(&mut relay, pending, Response::Pong, &mut entropy).is_empty());
    }
}
