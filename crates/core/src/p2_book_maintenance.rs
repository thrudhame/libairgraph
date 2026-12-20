const PROBE_SECS: u64 = 15 * 60;
const GOOD_SECS: u64 = 2 * 60 * 60;

struct Harness {
    node: Node,
    entropy: Sequence,
    key: RingKey,
    deadlines: HashMap<DeadlineToken, WallTime>,
}

impl Harness {
    fn new(seed: Option<Peer>) -> (Self, Effects) {
        let (mut node, entropy, _, _) = pull_input();
        node.pulls.clear();
        node.config.rings[0].seeds = seed.into_iter().map(|p| p.pointer).collect();
        let key = node.config.rings[0].key;
        let mut h = Self {
            node,
            entropy,
            key,
            deadlines: HashMap::new(),
        };
        let start = h.step(Command::Start.encode(CommandId(0)).unwrap());
        h.step(persistence_receipt(start));
        let effects = h.advance(30);
        (h, effects)
    }

    fn step(&mut self, input: Input) -> Effects {
        self.step_at(input, self.node.last_clock)
    }

    fn step_at(&mut self, input: Input, clock: ClockSample) -> Effects {
        let effects = self.node.step(input, clock, &mut self.entropy).unwrap();
        for effect in &effects {
            match effect {
                Effect::ArmDeadline(Deadline {
                    token,
                    at: DeadlineAt::Calendar(at),
                }) => {
                    self.deadlines.insert(*token, *at);
                }
                Effect::CancelDeadline(token) => {
                    self.deadlines.remove(token);
                }
                _ => {}
            }
        }
        effects
    }

    fn advance(&mut self, wall_secs: u64) -> Effects {
        let wall = WallTime(Duration::from_secs(wall_secs));
        let mut effects = self.step_at(
            Input::ClockAdvanced,
            ClockSample {
                wall,
                ..self.node.last_clock
            },
        );
        let mut due: Vec<_> = self
            .deadlines
            .iter()
            .filter_map(|(token, at)| (*at <= wall).then_some((*at, *token)))
            .collect();
        due.sort_by_key(|(at, token)| (*at, token.id.0));
        for (_, token) in due {
            if self.deadlines.remove(&token).is_some() {
                effects.extend(self.step(Input::Deadline(token)));
            }
        }
        effects
    }

    fn own(&self) -> Peer {
        self.node.peer_for(self.key).unwrap()
    }

    fn contact(&self, peer: Peer) -> Option<Contact> {
        self.node.rings[&self.key]
            .ring
            .book()
            .contacts()
            .into_iter()
            .find(|c| c.peer == peer)
    }

    fn request(&mut self, origin: Peer, serial: u8, verb: Verb) -> Effects {
        let metadata = NetworkMetadata {
            request: RequestToken {
                context: self.node.context_for(self.key).unwrap(),
                id: RequestId([serial; 32]),
            },
            origin,
            recipient: self.own(),
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(ReversePathToken([serial; 32])),
        };
        self.deliver(metadata, verb.encode().unwrap())
    }

    fn answer(&mut self, request: NetworkMetadata, origin: Peer, response: Response) -> Effects {
        self.deliver(
            NetworkMetadata {
                origin,
                recipient: request.origin,
                origin_validation: OriginValidation::ReturnRoutable,
                reverse_path: Some(ReversePathToken(request.request.id.0)),
                ..request
            },
            response.encode().unwrap(),
        )
    }

    fn deliver(&mut self, metadata: NetworkMetadata, bytes: Vec<u8>) -> Effects {
        self.step(Input::Network(NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(bytes, ByteLimit(4096)).unwrap(),
        }))
    }

    fn complete(&mut self, metadata: NetworkMetadata, outcome: NetworkOutcome) -> Effects {
        self.step(Input::NetworkCompletion(NetworkCompletion {
            metadata,
            outcome,
        }))
    }
}

fn peer(id: u8) -> Peer {
    Peer {
        id: [id; 32],
        pointer: ([192, 0, 2, id], 1700).into(),
    }
}

fn requests(effects: &Effects, wanted: Verb) -> Vec<NetworkMetadata> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send(send)
                if airgraph_wire::decode_verb(send.body.as_slice()).is_ok_and(|v| v == wanted) =>
            {
                Some(send.metadata)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn established_silence_expires_only_on_exact_aged_probe_failure() {
    let (mut h, _) = Harness::new(None);
    let established = peer(42);
    h.request(established, 1, Verb::Ping);
    assert!(h.contact(established).unwrap().first_hand);
    let mut did_refresh = false;
    for offset in (PROBE_SECS..=GOOD_SECS).step_by(PROBE_SECS as usize) {
        let effects = h.advance(30 + offset);
        did_refresh |= requests(&effects, Verb::FindNode { target: h.own().id })
            .iter()
            .any(|m| m.recipient == established);
        for ping in requests(&effects, Verb::Ping) {
            assert_eq!(ping.recipient, established);
            assert_eq!(ping.path, NetworkPath::Direct);
            assert!(h.node.attempts.contains_key(&ping.request));
            let mut wrong = ping;
            wrong.recipient.pointer.set_port(1701);
            h.complete(wrong, NetworkOutcome::DirectUnreachable);
            assert!(h.node.attempts.contains_key(&ping.request));
            assert!(h.contact(established).is_some());
            h.complete(ping, NetworkOutcome::DirectUnreachable);
            assert!(!h.node.attempts.contains_key(&ping.request));
            h.answer(ping, established, Response::Pong);
        }
        if offset < GOOD_SECS {
            assert!(
                h.contact(established).is_some(),
                "early non-answer is not expiry"
            );
        }
    }
    assert!(did_refresh, "the ordinary own-ID refresh still ran");
    assert!(
        h.contact(established).is_none(),
        "aged established entry remained after wall-driven maintenance and non-answer"
    );
}

#[test]
fn learned_contact_gets_its_own_due_ping_before_self_refresh() {
    let namer = peer(42);
    let learned = peer(43);
    let (mut h, first) = Harness::new(Some(namer));
    let find = Verb::FindNode { target: h.own().id };
    let boot = requests(&first, find.clone());
    assert_eq!(boot[0].recipient.pointer, namer.pointer);
    let next = h.answer(boot[0], namer, b03_nodes(learned));
    let hop = requests(&next, find.clone());
    assert_eq!(hop[0].recipient, learned);
    h.complete(hop[0], NetworkOutcome::GaveUp);
    let hearsay = h.contact(learned).unwrap();
    assert!(!hearsay.first_hand);
    assert_eq!(hearsay.namer, Some(namer));
    let early = h.advance(30 + PROBE_SECS - 1);
    assert!(requests(&early, Verb::Ping).is_empty());
    let due = h.advance(30 + PROBE_SECS);
    assert!(
        requests(&due, find).is_empty(),
        "maintenance is not self-refresh"
    );
    let pings: Vec<_> = requests(&due, Verb::Ping)
        .into_iter()
        .filter(|m| m.recipient == learned)
        .collect();
    assert_eq!(
        pings.len(),
        1,
        "learned pair has no independent wall-deadline PING"
    );
    assert!(h.node.attempts.contains_key(&pings[0].request));
    h.answer(pings[0], learned, Response::Pong);
    let now = h.contact(learned).unwrap();
    assert!(now.first_hand);
    assert_eq!(now.namer, None);
    assert!(!h.node.attempts.contains_key(&pings[0].request));
}

fn ping_to(effects: &Effects, target: Peer) -> NetworkMetadata {
    let exact: Vec<_> = requests(effects, Verb::Ping)
        .into_iter()
        .filter(|m| m.recipient == target)
        .collect();
    assert_eq!(exact.len(), 1, "exactly one PING for {target:?}");
    exact[0]
}

#[test]
fn hearsay_keeps_old_due_and_only_direct_evidence_supersedes_failure() {
    let namer = peer(42);
    let established = peer(43);
    let (mut h, first) = Harness::new(Some(namer));
    h.request(established, 1, Verb::Ping);
    let find = Verb::FindNode { target: h.own().id };
    let seed = requests(&first, find.clone())[0];
    h.advance(30 + PROBE_SECS - 1);
    h.answer(seed, namer, b03_nodes(established));
    let due = h.advance(30 + PROBE_SECS);
    let first = ping_to(&due, established);
    assert!(h.contact(established).unwrap().first_hand);
    h.complete(first, NetworkOutcome::DirectUnreachable);

    // Advance wall over multiple missed slots without any catch-up sends.
    let aged = h.advance(30 + GOOD_SECS);
    let ping = ping_to(&aged, established);
    h.request(established, 2, Verb::Ping);
    h.complete(ping, NetworkOutcome::DirectUnreachable);
    assert!(
        h.contact(established).is_some(),
        "new direct proof wins at the same clock sample"
    );
    let early = h.advance(30 + GOOD_SECS + PROBE_SECS - 1);
    assert!(
        !requests(&early, Verb::Ping)
            .iter()
            .any(|m| m.recipient == established)
    );
    let next = ping_to(&h.advance(30 + GOOD_SECS + PROBE_SECS), established);
    h.complete(next, NetworkOutcome::DirectUnreachable);
    assert!(h.contact(established).is_some());
}

#[test]
fn maintenance_and_sparse_admission_keep_exact_owners_across_refile() {
    let (mut h, _) = Harness::new(None);
    let old = peer(42);
    let mut replacement = old;
    replacement.pointer.set_port(1701);
    h.request(old, 1, Verb::Ping);
    let upkeep = ping_to(&h.advance(30 + PROBE_SECS), old);
    let first_claim = ping_to(&h.request(replacement, 2, Verb::Ping), old);
    assert_ne!(first_claim.request, upkeep.request);
    h.answer(first_claim, old, Response::Pong);
    assert!(h.contact(old).is_some());
    assert!(h.contact(replacement).is_none());

    let winner = ping_to(&h.request(replacement, 3, Verb::Ping), old);
    let obsolete = ping_to(&h.request(replacement, 4, Verb::Ping), old);
    h.complete(winner, NetworkOutcome::DirectUnreachable);
    assert!(h.contact(old).is_none());
    assert!(h.contact(replacement).unwrap().first_hand);
    assert!(h.node.attempts.contains_key(&upkeep.request));
    assert!(requests(&h.answer(upkeep, old, Response::Pong), Verb::Ping).is_empty());
    assert!(!h.node.attempts.contains_key(&upkeep.request));
    assert!(h.contact(old).is_none());

    let return_claim = ping_to(&h.request(old, 5, Verb::Ping), replacement);
    h.complete(return_claim, NetworkOutcome::DirectUnreachable);
    assert!(h.contact(old).is_some());
    assert!(h.contact(replacement).is_none());
    h.complete(obsolete, NetworkOutcome::DirectUnreachable);
    assert!(
        h.contact(old).is_some(),
        "exact-pair refile is a new incarnation"
    );
    assert!(h.contact(replacement).is_none());
}

#[test]
fn full_bucket_admission_still_pings_the_oldest_during_maintenance() {
    let (mut h, _) = Harness::new(None);
    let make = |n: u8| {
        let mut p = peer(n);
        p.id[0] = h.own().id[0] ^ 0x80;
        p
    };
    let candidates: Vec<_> = (1..=(v0::K_REPLY + 1) as u8).map(make).collect();
    let (new, incumbents) = candidates.split_last().unwrap();
    let oldest = incumbents[0];
    for (serial, incumbent) in incumbents.iter().copied().enumerate() {
        assert!(
            requests(
                &h.request(incumbent, (serial + 1) as u8, Verb::Ping),
                Verb::Ping
            )
            .is_empty()
        );
    }
    let due = h.advance(30 + PROBE_SECS);
    assert_eq!(requests(&due, Verb::Ping).len(), v0::K_REPLY);
    let maintenance = ping_to(&due, oldest);
    let admission = ping_to(&h.request(*new, 101, Verb::Ping), oldest);
    assert_ne!(maintenance.request, admission.request);
    h.answer(maintenance, oldest, Response::Pong);
    h.complete(admission, NetworkOutcome::DirectUnreachable);
    assert!(h.contact(oldest).is_some());
    assert!(h.contact(*new).is_none());
}

#[test]
fn local_give_up_is_not_non_answer_but_delivered_ping_can_expire() {
    let (mut h, _) = Harness::new(None);
    let remote = peer(42);
    h.request(remote, 1, Verb::Ping);
    let aged = ping_to(&h.advance(30 + GOOD_SECS), remote);
    h.complete(aged, NetworkOutcome::GaveUp);
    assert!(h.contact(remote).is_some());
    assert!(!h.node.attempts.contains_key(&aged.request));

    let next = ping_to(&h.advance(30 + GOOD_SECS + PROBE_SECS), remote);
    h.complete(next, NetworkOutcome::FinalDelivered);
    assert!(h.node.attempts.contains_key(&next.request));
    assert!(h.contact(remote).is_some());
    h.complete(next, NetworkOutcome::GaveUp);
    assert!(h.contact(remote).is_none());
}

#[test]
fn cgnat_periodic_tasks_recover_after_maintenance_evicts_last_contact() {
    for refresh in [false, true] {
        let seed = peer(42);
        let (mut h, joined) = Harness::new(Some(seed));
        let own_lookup = Verb::FindNode { target: h.own().id };
        let [first]: [NetworkMetadata; 1] = requests(&joined, own_lookup.clone()).try_into().unwrap();
        h.answer(first, seed, Response::Nodes(vec![]));
        assert_eq!(h.node.rings[&h.key].ring.phase(), RingPhase::Ready);
        assert!(h.contact(seed).is_some());

        for elapsed in (PROBE_SECS..=GOOD_SECS).step_by(PROBE_SECS as usize) {
            let due = h.advance(30 + elapsed);
            for lookup in requests(&due, own_lookup.clone()) {
                h.complete(lookup, NetworkOutcome::GaveUp);
            }
            let ping = ping_to(&due, seed);
            h.complete(ping, NetworkOutcome::DirectUnreachable);
        }
        assert!(h.contact(seed).is_none());
        assert_eq!(h.node.rings[&h.key].ring.phase(), RingPhase::Ready);
        assert!(h.node.rings[&h.key].join.is_none());

        let (&token, &wall) = h.deadlines.iter().find(|(token, _)| match h.node.deadlines.get(token) {
            Some(Task::Refresh(_)) => refresh,
            Some(Task::Pulls) => !refresh,
            _ => false,
        }).unwrap();
        let recovered = h.step_at(Input::Deadline(token), ClockSample {
            wall: wall.max(h.node.current_wall()),
            ..h.node.last_clock
        });
        let [retry]: [NetworkMetadata; 1] = requests(&recovered, own_lookup).try_into()
            .expect("maintenance eviction must lead to a fresh seed lookup");
        assert_eq!(retry.recipient, Peer { id: [0; 32], pointer: seed.pointer });
        assert_ne!(retry.request, first.request);
        h.answer(retry, seed, Response::Nodes(vec![]));
        assert!(h.contact(seed).is_some());
    }
}

#[test]
fn retired_probe_and_calendar_cannot_populate_pointer_only_rejoin() {
    let (mut h, _) = Harness::new(None);
    let remote = peer(42);
    let filed = h.request(remote, 1, Verb::Ping);
    assert!(
        filed
            .iter()
            .all(|effect| !matches!(effect, Effect::ArmDeadline(_)))
    );
    let calendar = h.step(Input::ClockAdvanced);
    let token = calendar
        .iter()
        .find_map(|effect| match effect {
            Effect::ArmDeadline(Deadline {
                token,
                at: DeadlineAt::Calendar(at),
            }) if *at == WallTime(Duration::from_secs(30 + PROBE_SECS)) => Some(*token),
            _ => None,
        })
        .expect("filing owns its 15-minute calendar deadline");
    let premature = h.step(Input::Deadline(token));
    assert!(requests(&premature, Verb::Ping).is_empty());
    let old = ping_to(&h.advance(30 + PROBE_SECS), remote);
    let own = h.own();
    assert!(
        h.step(observed_pointer_input(old.request.context, own.pointer).unwrap())
            .is_empty()
    );
    let diff = observed_pointer_input(old.request.context, peer(99).pointer).unwrap();
    let effects = h.step(diff);
    h.step(persistence_receipt(effects));
    assert_ne!(h.node.context_for(h.key), Some(old.request.context));
    assert!(h.contact(remote).is_none());
    assert!(h.step(Input::Deadline(token)).is_empty());
    assert!(h.answer(old, remote, Response::Pong).is_empty());
    assert!(
        h.complete(old, NetworkOutcome::DirectUnreachable)
            .is_empty()
    );
    let join = h.advance(60 + PROBE_SECS);
    let joins = requests(&join, Verb::FindNode { target: h.own().id });
    assert!(joins.iter().any(|m| m.recipient
        == Peer {
            id: [0; 32],
            pointer: remote.pointer
        }));
    assert!(requests(&join, Verb::Ping).is_empty());
    assert!(h.contact(remote).is_none());
}
