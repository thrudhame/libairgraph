//! Measure completed family shelves for the per-device depth controller.

use super::*;
use crate::kcontrol::{Decision, census_cap_from_estimate};

/// Opt-in local diagnostics for sampling and depth transitions.
#[derive(Debug, PartialEq, Eq)]
pub enum DepthObservation {
    Round {
        depth: u16,
        measured: usize,
        total: usize,
        median: Option<usize>,
    },
    Changed {
        from: u16,
        to: u16,
        census_cap: Option<usize>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    Waiting,
    Walking(PullId),
    Done(Option<usize>),
}

#[derive(Default)]
pub(super) struct DepthWork {
    rounds: BTreeMap<WallTime, BTreeMap<Shelf, Reading>>,
    parent: Option<Reading>,
    pub(super) refresh_after_checkpoint: bool,
}

pub(super) struct MeasurementPage {
    pub(super) attempt: Attempt,
    pub(super) ask: Ask,
    pub(super) snapshot: Fingerprint,
    pub(super) nonempty: bool,
    pub(super) all_valid: bool,
    pub(super) verified: Vec<VerifiedBox>,
}

pub(super) fn measurement_fingerprint(ids: &BTreeSet<NodeId>) -> Result<Fingerprint, StepError> {
    hash_canonical(&set_fingerprint_preimage(ids.iter().copied()))
        .map(fingerprint_from_digest)
        .map_err(|_| StepError::InvalidInput)
}

impl DepthWork {
    fn track_sample(&mut self, shelf: Shelf, id: PullId) {
        self.rounds
            .first_entry()
            .expect("owned round")
            .get_mut()
            .insert(shelf, Reading::Walking(id));
    }

    fn track_parent(&mut self, id: PullId) {
        self.parent = Some(Reading::Walking(id));
    }

    fn readings(&mut self) -> impl Iterator<Item = &mut Reading> {
        self.rounds
            .values_mut()
            .flat_map(|round| round.values_mut())
            .chain(self.parent.iter_mut())
    }

    pub(super) fn finish_measurement(&mut self, pull: &Pull) {
        let walking = Reading::Walking(pull.id);
        let reading = if self.parent == Some(walking) {
            self.parent.as_mut()
        } else {
            self.rounds
                .first_entry()
                .and_then(|round| round.into_mut().get_mut(&pull.shelf))
                .filter(|reading| **reading == walking)
        };
        if let Some(reading) = reading {
            *reading = Reading::Done(pull.completed_measurement());
        }
    }

    pub(super) fn retire(
        &mut self,
        context: GenerationContext,
        pulls: &HashMap<PullId, Discovery>,
    ) {
        for reading in self.readings() {
            if let Reading::Walking(id) = *reading
                && pulls
                    .get(&id)
                    .is_some_and(|work| work.pull.context == context)
            {
                *reading = Reading::Done(None);
            }
        }
    }
}

impl Node {
    pub(super) fn finish_measurement_page(
        &mut self,
        id: PullId,
        page: MeasurementPage,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let MeasurementPage {
            mut attempt,
            ask,
            snapshot,
            nonempty,
            all_valid,
            verified,
        } = page;
        let token = attempt.metadata.request;
        let pull = &mut self.pulls.get_mut(&id).expect("measurement owner").pull;
        pull.remember_measured(verified.iter().map(VerifiedBox::id));
        let current = measurement_fingerprint(pull.measurement_ids().expect("measurement read"))?;
        let equal = current == snapshot && all_valid;
        let mut effects = Vec::new();
        if attempt.finite_get() && nonempty && all_valid {
            pull.observe_continued_data(equal);
            attempt.delivered = false;
            effects.push(attempt.send_current_round()?);
            self.attempts.insert(token, attempt);
        } else {
            pull.observe_data(ask.remote, nonempty, equal, all_valid, current);
            self.asks.close(token);
            let decision = if all_valid {
                AskDecision::Answered(token)
            } else {
                AskDecision::Failed(token)
            };
            self.observe_ask(id, ask, decision);
        }
        effects.extend(self.advance_pulls(entropy)?);
        effects.extend(self.advance_copies(ask.context.ring, entropy)?);
        Ok(effects)
    }

    pub fn enable_depth_observations(&mut self) {
        self.depth_observations.get_or_insert_with(Vec::new);
    }

    pub fn take_depth_observations(&mut self) -> Vec<DepthObservation> {
        self.depth_observations
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    fn observe_depth(&mut self, observation: DepthObservation) {
        if let Some(log) = &mut self.depth_observations {
            log.push(observation);
        }
    }

    pub(super) fn record_completed_epochs(
        &mut self,
        previous: WallTime,
        now: WallTime,
    ) -> Result<(), StepError> {
        if !self.online || self.state.airplane || previous >= now {
            return Ok(());
        }
        for conversation in self.state.conversations.values() {
            let knowledge = &conversation.knowledge;
            let current = knowledge.clock.epoch(now);
            if knowledge.clock.epoch(previous) >= current {
                continue;
            }
            let boundary = knowledge
                .clock
                .boundary(current)
                .expect("elapsed family boundary");
            if self.kcontrol.has_sampled_boundary(boundary) {
                continue;
            }
            for row in &knowledge.writers {
                let shelf = stream_shelf(
                    &knowledge.secret,
                    &row.stream_index,
                    current - 1,
                    self.kcontrol.read_depth(),
                )
                .map_err(|_| StepError::InvalidInput)?;
                self.depth_work
                    .rounds
                    .entry(boundary)
                    .or_default()
                    .entry(shelf)
                    .or_insert(Reading::Waiting);
            }
        }
        Ok(())
    }

    pub(super) fn census_depth_cap(&self) -> Option<usize> {
        self.state.census.latest().map(|estimate| {
            census_cap_from_estimate(estimate.estimate(), self.kcontrol.minimum_depth())
        })
    }

    pub(super) fn clamp_census_depth(&mut self, cap: Option<usize>) -> bool {
        let from = self.kcontrol.read_depth();
        let Some(decision) = self.kcontrol.clamp_to_census(cap) else {
            return false;
        };
        self.record_depth_change(from, decision);
        true
    }

    pub(super) fn advance_depth_work(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let previous = self.kcontrol.read_depth();
        let cap = self.census_depth_cap();
        if self.clamp_census_depth(cap)
            || std::mem::take(&mut self.depth_work.refresh_after_checkpoint)
        {
            return self.refresh_depth_after_change(entropy);
        }
        match self.depth_work.parent {
            Some(Reading::Done(count)) => {
                self.depth_work.parent = None;
                if let Some(count) = count {
                    let decision = self.kcontrol.evaluate(cap, Some(count));
                    if self.kcontrol.read_depth() != previous {
                        return self.apply_depth_change(previous, decision, entropy);
                    }
                }
            }
            Some(Reading::Walking(_)) => return Ok(Vec::new()),
            Some(Reading::Waiting) => unreachable!("parent measurement starts immediately"),
            None => {}
        }

        if !self.online || self.state.airplane {
            return Ok(Vec::new());
        }
        let Some(ring) = self
            .rings
            .keys()
            .copied()
            .filter(|key| self.rings[key].ring.phase() == RingPhase::Ready)
            .min_by_key(|key| (key.connection.0, key.family == AddressFamily::Ipv6))
            .and_then(|key| self.reader_pull_ring(key))
        else {
            return Ok(Vec::new());
        };
        while let Some((&boundary, round)) = self.depth_work.rounds.first_key_value() {
            let waiting: Vec<_> = round
                .iter()
                .filter_map(|(&shelf, &reading)| (reading == Reading::Waiting).then_some(shelf))
                .collect();
            if !waiting.is_empty() {
                let mut started = false;
                for shelf in waiting {
                    if self.pulls.values().any(|work| {
                        work.pull.shelf == shelf
                            && !work.pull.is_measurement()
                            && work.pull.phase() != crate::pull::PullPhase::Complete
                    }) {
                        continue;
                    }
                    let id = self.start_shelf_measurement(&ring, shelf, entropy)?;
                    self.depth_work.track_sample(shelf, id);
                    started = true;
                }
                return if started {
                    self.advance_pulls(entropy)
                } else {
                    Ok(Vec::new())
                };
            }
            if round
                .values()
                .any(|state| matches!(state, Reading::Walking(_)))
            {
                return Ok(Vec::new());
            }
            let measures: BTreeMap<_, _> = self
                .depth_work
                .rounds
                .pop_first()
                .expect("owned round")
                .1
                .into_iter()
                .map(|(shelf, reading)| {
                    let Reading::Done(count) = reading else {
                        unreachable!("round finished")
                    };
                    (shelf, count)
                })
                .collect();
            let representative = self.kcontrol.record_round(&measures);
            self.kcontrol.finish_sampling(boundary);
            self.observe_depth(DepthObservation::Round {
                depth: previous,
                measured: measures.values().flatten().count(),
                total: measures.len(),
                median: representative.and_then(|shelf| measures[&shelf]),
            });
            let Some(shelf) = representative else {
                continue;
            };
            let decision = self.kcontrol.evaluate(cap, None);
            if self.kcontrol.read_depth() != previous {
                return self.apply_depth_change(previous, decision, entropy);
            }
            if decision == Decision::MeasureParent {
                let parent = Shelf::cut(previous - 1, shelf.key()).expect("shallower shelf");
                let id = self.start_shelf_measurement(&ring, parent, entropy)?;
                self.depth_work.track_parent(id);
                return self.advance_pulls(entropy);
            }
        }
        Ok(Vec::new())
    }

    fn apply_depth_change(
        &mut self,
        from: u16,
        decision: Decision,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        self.record_depth_change(from, decision);
        self.refresh_depth_after_change(entropy)
    }

    fn record_depth_change(&mut self, from: u16, decision: Decision) {
        self.depth_work = DepthWork::default();
        let measurements = self
            .pulls
            .iter()
            .filter_map(|(&id, work)| work.pull.is_measurement().then_some(id))
            .collect();
        self.retire_reader_pulls(measurements);
        self.observe_depth(DepthObservation::Changed {
            from,
            to: self.kcontrol.read_depth(),
            census_cap: if let Decision::CensusFall { cap, .. } = decision {
                Some(cap)
            } else {
                None
            },
        });
    }

    fn refresh_depth_after_change(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        self.retire_inactive_reply_reads()?;
        let mut keys: Vec<_> = self.rings.keys().copied().collect();
        keys.sort_by_key(|key| (key.connection.0, key.family == AddressFamily::Ipv6));
        let mut effects = Vec::new();
        for key in keys {
            effects.extend(self.schedule_pulls(key, PullScope::AllHeld, entropy)?);
        }
        Ok(effects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::observation_tests::{
        BoxEntropy, private_receive_fixture, receive_answer, wake_node,
    };

    fn inventory(shelf: Shelf, count: usize, entropy: &mut BoxEntropy) -> Vec<VerifiedBox> {
        std::iter::from_fn(|| Some(make_heartbeat(0, shelf.depth() + 1, entropy).unwrap()))
            .filter(|boxed| shelf.covers(boxed.placement()))
            .take(count)
            .collect()
    }

    fn measurement_fixture(depth: u16) -> (Node, BoxEntropy, RingKey, Peer) {
        let (mut node, _, ring) = wake_node(1);
        let peer = Peer {
            id: [61; 32],
            pointer: ([192, 0, 2, 61], 1700).into(),
        };
        let work = &mut node.rings.get_mut(&ring).unwrap().ring;
        work.observe_contact(
            work.context(),
            Contact {
                peer,
                namer: None,
                first_hand: true,
            },
        );
        node.kcontrol = KControl::new(depth, 0);
        node.state = Snapshot::with_conversation(private_receive_fixture(), None);
        node.enable_depth_observations();
        (node, BoxEntropy(100_000), ring, peer)
    }

    fn start_child_sample(node: &mut Node, epoch: u64, entropy: &mut dyn Entropy) -> Effects {
        let clock = node
            .state
            .conversations
            .values()
            .next()
            .unwrap()
            .knowledge
            .clock;
        let boundary = clock.boundary(epoch).unwrap();
        node.last_clock.wall = boundary;
        node.record_completed_epochs(clock.boundary(epoch - 1).unwrap(), boundary)
            .unwrap();
        node.advance_depth_work(entropy).unwrap()
    }

    fn inventory_fingerprint(ids: &BTreeSet<NodeId>) -> Fingerprint {
        fingerprint_from_digest(
            hash_canonical(&set_fingerprint_preimage(ids.iter().copied())).unwrap(),
        )
    }

    fn answer_measurement(
        node: &mut Node,
        entropy: &mut dyn Entropy,
        peer: Peer,
        initial: Effects,
        registrants: usize,
        mut get: impl FnMut(&Node, Shelf, Recognition) -> Response,
    ) {
        let starting_depth = node.kcontrol.read_depth();
        let mut pending = VecDeque::from(initial);
        while let Some(effect) = pending.pop_front() {
            let next = match effect {
                Effect::Persist(write) => node
                    .step(Input::Durable(write.transaction), node.last_clock, entropy)
                    .unwrap(),
                Effect::Send(send)
                    if send.metadata.recipient == peer
                        && node.attempts.contains_key(&send.metadata.request) =>
                {
                    let reply = match airgraph_wire::decode_verb(send.body.as_slice()).unwrap() {
                        Verb::FindNode { .. } => Response::Nodes(vec![]),
                        Verb::Index { shelf, .. } => Response::Listing {
                            entries: (0..registrants)
                                .map(|serial| {
                                    let mut id = [100; 32];
                                    id[0] = serial as u8;
                                    airgraph_wire::schema::ListingEntry {
                                        id,
                                        write_depth: shelf.depth() + 1,
                                    }
                                })
                                .collect(),
                            holder: Some(peer.id),
                        },
                        Verb::Get { shelf, recognition } => {
                            let shelf = Shelf::from_placement(shelf);
                            if node.kcontrol.read_depth() == starting_depth {
                                get(node, shelf, recognition)
                            } else {
                                data_page(shelf, empty_fingerprint().unwrap(), [])
                            }
                        }
                        Verb::Register { .. } => Response::Accepted,
                        verb => panic!("unexpected measurement request {verb:?}"),
                    };
                    receive_answer(node, send.metadata, reply, entropy)
                }
                _ => Vec::new(),
            };
            pending.extend(next);
        }
    }

    fn data_page(
        shelf: Shelf,
        snapshot: Fingerprint,
        boxes: impl IntoIterator<Item = VerifiedBox>,
    ) -> Response {
        Response::Data(Verb::Data {
            shelf: shelf.placement(),
            snapshot,
            boxes: boxes.into_iter().map(VerifiedBox::into_bytes).collect(),
        })
    }

    #[test]
    fn local_eviction_does_not_change_the_density_sample() {
        let (mut node, mut entropy, _, peer) = measurement_fixture(0);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let boxes = inventory(shelf, 2 * v0::BATCH + 2, &mut BoxEntropy(0));
        let evicted = &boxes[0];
        let received = node.current_wall();
        node.config.tenant_capacity = evicted.byte_len();
        node.hold_box((shelf, evicted.archive_descriptor(), received));
        node.restore_tenants();
        node.retire_archived_holding(
            shelf,
            evicted.placement(),
            evicted.id(),
            evicted.body_hash(),
            WallTime(received.0 + Node::ttl()),
        );
        assert!(node.state.held.is_empty());
        node.set_store_room(0, 1);
        let mut seen = BTreeSet::from([evicted.id()]);
        let snapshot = inventory_fingerprint(&boxes.iter().map(VerifiedBox::id).collect());
        let mut pages = boxes[1..].chunks(v0::BATCH);
        let initial = start_child_sample(&mut node, 1, &mut entropy);
        answer_measurement(
            &mut node,
            &mut entropy,
            peer,
            initial,
            0,
            |_, target, recognition| {
                assert_eq!(target, shelf);
                assert!(
                    matches!(recognition, Recognition::Fingerprint(fp) if fp == inventory_fingerprint(&seen))
                );
                let page = pages.next().unwrap_or_default();
                seen.extend(page.iter().map(VerifiedBox::id));
                data_page(shelf, snapshot, page.iter().cloned())
            },
        );
        assert_eq!(
            seen.len(),
            boxes.len(),
            "only a full walk reaches the last page"
        );
        assert_eq!(
            node.take_depth_observations(),
            vec![DepthObservation::Round {
                depth: 0,
                measured: 1,
                total: 1,
                median: Some(boxes.len())
            }],
        );
        assert!(node.state.held.is_empty());
    }

    #[test]
    fn read_without_a_successful_holder_is_unmeasured() {
        for (succeeds, expected) in [(false, None), (true, Some(0))] {
            let (mut node, mut entropy, _, peer) = measurement_fixture(0);
            let initial = start_child_sample(&mut node, 1, &mut entropy);
            answer_measurement(&mut node, &mut entropy, peer, initial, 0, |_, shelf, _| {
                if succeeds {
                    data_page(shelf, empty_fingerprint().unwrap(), [])
                } else {
                    Response::Refused { closer: vec![] }
                }
            });
            assert_eq!(
                node.take_depth_observations(),
                vec![DepthObservation::Round {
                    depth: 0,
                    measured: usize::from(succeeds),
                    total: 1,
                    median: expected
                }],
            );
        }
    }

    #[test]
    fn measurement_read_leaves_no_tenancy_custody_or_registration() {
        let (mut node, mut entropy, _, peer) = measurement_fixture(0);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let mut offered = inventory(shelf, 1, &mut BoxEntropy(0));
        let snapshot = inventory_fingerprint(&offered.iter().map(VerifiedBox::id).collect());
        let initial = start_child_sample(&mut node, 1, &mut entropy);
        answer_measurement(&mut node, &mut entropy, peer, initial, 0, |_, shelf, _| {
            data_page(shelf, snapshot, std::mem::take(&mut offered))
        });
        assert!(node.tenants.is_empty());
        assert!(node.state.held.is_empty());
        assert!(node.registrations.jobs().is_empty());
        assert!(
            node.state
                .census
                .read_depth(Node::network_epoch(node.last_clock))
                .is_none()
        );
        assert_eq!(node.kcontrol.read_depth(), 0);
    }

    #[test]
    fn measurement_read_of_an_own_shelf_counts_and_parent_read_does_not() {
        let (mut node, mut entropy, key, peer) = measurement_fixture(1);
        let family_clock = node
            .state
            .conversations
            .values()
            .next()
            .unwrap()
            .knowledge
            .clock;
        let network_start = WallTime(Duration::from_secs(v0::NETWORK_EPOCH_HOURS * 3600));
        let family_epoch = family_clock.epoch(network_start) + 1;
        node.last_clock.wall = family_clock.boundary(family_epoch - 1).unwrap();
        node.rings.clear();
        node.initialize_rings(node.last_clock, &mut entropy)
            .unwrap();
        let ring = &mut node.rings.get_mut(&key).unwrap().ring;
        assert!(ring.joined(ring.context()));
        assert!(ring.registrations_scheduled(ring.context()));
        ring.observe_contact(
            ring.context(),
            Contact {
                peer,
                namer: None,
                first_hand: true,
            },
        );
        let mut heartbeat_entropy = BoxEntropy(0);
        let mut reads = Vec::new();
        let mut answer = |_: &Node, shelf: Shelf, _| {
            let heartbeat =
                std::iter::from_fn(|| Some(make_heartbeat(0, 1, &mut heartbeat_entropy).unwrap()))
                    .find(|boxed| boxed.placement().key() == shelf.key())
                    .unwrap();
            reads.push(shelf);
            data_page(
                shelf,
                inventory_fingerprint(&BTreeSet::from([heartbeat.id()])),
                [heartbeat],
            )
        };
        let initial = start_child_sample(&mut node, family_epoch, &mut entropy);
        assert_eq!(Node::network_epoch(node.last_clock), 1);
        answer_measurement(&mut node, &mut entropy, peer, initial, 0, &mut answer);
        let parent = Shelf::cut(0, [0; 32]).unwrap();
        let ring = node.reader_pull_ring(key).unwrap();
        let id = node
            .start_shelf_measurement(&ring, parent, &mut entropy)
            .unwrap();
        node.depth_work.track_parent(id);
        let initial = node.advance_pulls(&mut entropy).unwrap();
        answer_measurement(&mut node, &mut entropy, peer, initial, 0, answer);
        assert!(reads.iter().any(|shelf| shelf.depth() == 1));
        assert!(reads.contains(&parent));
        let result = node.state.census.finalize(2).expect("own shelf sample");
        assert_eq!(result.read_depth, 1);
        assert_eq!(result.estimate(), (&[2][..], 1));
        let pressure = node.state.census.pressure().unwrap();
        assert_eq!(
            (pressure.observed_heartbeats, pressure.observed_shelves),
            (1, 1)
        );
    }

    #[test]
    fn child_measurement_waits_for_an_active_ordinary_pull() {
        let (mut node, mut entropy, ring, _) = measurement_fixture(0);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let context = node.context_for(ring).unwrap();
        let id = node.allocate_pull_id().unwrap();
        node.pulls.insert(
            id,
            Discovery::new(
                Lookup::new(shelf.key(), vec![]),
                Pull::new(id, context, shelf, 0, node.config.levers, vec![]),
            ),
        );
        assert!(start_child_sample(&mut node, 1, &mut entropy).is_empty());
        assert!(
            node.depth_work
                .rounds
                .values()
                .all(|round| round[&shelf] == Reading::Waiting)
        );
        node.pulls.remove(&id);
        node.advance_depth_work(&mut entropy).unwrap();
        assert!(node.pulls.values().any(|work| work.pull.is_measurement()));
    }

    fn measure_inventory_round(
        node: &mut Node,
        entropy: &mut dyn Entropy,
        peer: Peer,
        epoch: u64,
        registrants: usize,
        boxes: &[VerifiedBox],
    ) {
        let snapshot = inventory_fingerprint(&boxes.iter().map(VerifiedBox::id).collect());
        let mut pages = boxes.chunks(v0::BATCH);
        let initial = start_child_sample(node, epoch, entropy);
        answer_measurement(node, entropy, peer, initial, registrants, |_, shelf, _| {
            let page = if shelf.depth() == 0 {
                pages.next().unwrap_or_default()
            } else {
                &[]
            };
            data_page(shelf, snapshot, page.iter().cloned())
        });
    }

    #[test]
    fn registrant_count_does_not_move_depth() {
        let (mut node, mut entropy, _, peer) = measurement_fixture(0);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let boxes = inventory(shelf, 128, &mut BoxEntropy(0));
        for epoch in 1..=2 {
            measure_inventory_round(&mut node, &mut entropy, peer, epoch, 40, &boxes[..1]);
            assert_eq!(node.kcontrol.read_depth(), 0);
        }
        for epoch in 3..=4 {
            measure_inventory_round(&mut node, &mut entropy, peer, epoch, 1, &boxes);
            assert_eq!(node.kcontrol.read_depth(), u16::from(epoch == 4));
        }
    }

    fn complete_round(node: &mut Node, context: GenerationContext, epoch: u64, count: u8) {
        let clock = node
            .state
            .conversations
            .values()
            .next()
            .unwrap()
            .knowledge
            .clock;
        let boundary = clock.boundary(epoch).unwrap();
        node.record_completed_epochs(clock.boundary(epoch - 1).unwrap(), boundary)
            .unwrap();
        let shelves: Vec<_> = node.depth_work.rounds[&boundary].keys().copied().collect();
        for shelf in shelves {
            complete_walk(node, context, boundary, shelf, count);
        }
    }

    fn complete_walk(
        node: &mut Node,
        context: GenerationContext,
        boundary: WallTime,
        shelf: Shelf,
        count: u8,
    ) {
        let id = node.allocate_pull_id().unwrap();
        node.depth_work
            .rounds
            .get_mut(&boundary)
            .unwrap()
            .insert(shelf, Reading::Walking(id));
        let ids: BTreeSet<_> = (0..count).map(|serial| [serial; 32]).collect();
        let snapshot = inventory_fingerprint(&ids);
        let mut pull =
            Pull::new(id, context, shelf, 0, node.config.levers, vec![]).with_measurement_ids(ids);
        let member = node.peer_for(context.ring).unwrap().id;
        let holder = [255; 32];
        pull.discover_members(&[member], true);
        pull.index_issued(member);
        pull.observe_listing(Listing {
            entries: vec![],
            holder: Some(holder),
        });
        pull.finish_index(member);
        let asks = AskPool::new(1);
        assert!(!pull.finish_if_terminal(&asks));
        assert_eq!(pull.completed_measurement(), None);
        pull.holder_issued(holder, snapshot);
        pull.observe_data(holder, false, true, true, snapshot);
        assert!(pull.finish_if_terminal(&asks));
        node.depth_work.finish_measurement(&pull);
        assert!(
            node.depth_work.rounds[&boundary][&shelf] == Reading::Done(Some(usize::from(count)))
        );
    }

    #[test]
    fn completed_box_reads_raise_one_rung_after_two_rounds() {
        let (mut node, mut entropy, _, peer) = measurement_fixture(0);
        let shelf = Shelf::cut(0, [0; 32]).unwrap();
        let boxes = inventory(shelf, 128, &mut BoxEntropy(0));
        for epoch in 1..=2 {
            let initial = start_child_sample(&mut node, epoch, &mut entropy);
            let mut pages = boxes.chunks(v0::BATCH);
            let mut holder_answered = false;
            let snapshot = inventory_fingerprint(&boxes.iter().map(VerifiedBox::id).collect());
            answer_measurement(
                &mut node,
                &mut entropy,
                peer,
                initial,
                1,
                |node, shelf, _| {
                    if !holder_answered {
                        assert_eq!(
                            node.depth_observations.as_ref().unwrap().len(),
                            epoch as usize - 1
                        );
                    }
                    holder_answered |= shelf.depth() == 0;
                    let page = if shelf.depth() == 0 {
                        pages.next().unwrap_or_default()
                    } else {
                        &[]
                    };
                    data_page(shelf, snapshot, page.iter().cloned())
                },
            );
            assert!(holder_answered);
            assert_eq!(node.kcontrol.read_depth(), if epoch == 1 { 0 } else { 1 });
        }
        assert!(
            node.registration_ladders()
                .unwrap()
                .iter()
                .any(|(shelf, rung)| shelf.depth() == 2 && *rung == 2)
        );
        assert!(
            node.registrations
                .jobs()
                .iter()
                .any(|job| job.write_depth == 2)
        );
        let trace = node.take_depth_observations();
        assert_eq!(
            trace
                .iter()
                .filter(|entry| matches!(
                    entry,
                    DepthObservation::Round {
                        median: Some(128),
                        ..
                    }
                ))
                .count(),
            2
        );
    }

    #[test]
    fn reopened_store_keeps_read_depth_and_hysteresis() {
        let (mut node, mut entropy, ring) = wake_node(1);
        node.kcontrol = KControl::new(0, 0);
        node.state = Snapshot::with_conversation(private_receive_fixture(), None);
        let context = node.context_for(ring).unwrap();
        for epoch in 1..=3 {
            complete_round(&mut node, context, epoch, 128);
            node.advance_depth_work(&mut entropy).unwrap();
        }
        assert_eq!(node.kcontrol.read_depth(), 1);
        let effects = node.persist(AfterDurable::Effects(Vec::new())).unwrap();

        let (mut restarted, _, _) = wake_node(1);
        restarted.online = false;
        restarted.kcontrol = KControl::new(0, 0);
        restarted
            .step(
                Input::Restore(reopen_checkpoint(&effects)),
                node.last_clock,
                &mut entropy,
            )
            .unwrap();
        assert_eq!(restarted.kcontrol.read_depth(), 1);
        assert_eq!(restarted.kcontrol.evaluate(None, None), Decision::Hold);
        let shelf = Shelf::cut(1, [0; 32]).unwrap();
        restarted
            .kcontrol
            .record_round(&BTreeMap::from([(shelf, Some(128))]));
        assert_eq!(restarted.kcontrol.evaluate(None, None), Decision::Rise(2));
    }

    fn reopen_checkpoint(effects: &Effects) -> VersionedBytes {
        use crate::recovery::{PersistOperation, decode_persist};
        use airgraph_store::{DurableBytes, FileStore, OpenMode, StoreLimits};

        let [Effect::Persist(write)] = effects.as_slice() else {
            panic!("expected checkpoint")
        };
        let PersistOperation::Replace { state } = decode_persist(write).unwrap() else {
            panic!("expected replacement")
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        let limits = StoreLimits {
            max_state_bytes: 128 * 1024,
        };
        let initial = Snapshot::default()
            .encode(ByteLimit(limits.max_state_bytes))
            .unwrap();
        let mut store = FileStore::open_exclusive(
            &path,
            OpenMode::Create(DurableBytes::new(
                initial.version.0,
                initial.bytes.into_vec(),
            )),
            limits,
        )
        .unwrap();
        store
            .replace_durable(DurableBytes::new(state.version.0, state.bytes.into_vec()))
            .unwrap();
        drop(store);
        let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits).unwrap();
        let recovered = store.recover_current().unwrap().state;
        VersionedBytes {
            version: SchemaVersion(recovered.schema()),
            bytes: BoundedBytes::new(
                recovered.as_slice().to_vec(),
                ByteLimit(limits.max_state_bytes),
            )
            .unwrap(),
        }
    }

    fn rollback_and_recross(node: &mut Node, boundary: WallTime, entropy: &mut dyn Entropy) {
        let before = node.kcontrol.checkpoint();
        node.enable_depth_observations();
        node.take_depth_observations();
        for wall in [WallTime(boundary.0 - Duration::from_secs(1)), boundary] {
            let clock = ClockSample {
                wall,
                ..node.last_clock
            };
            node.step(Input::ClockAdvanced, clock, entropy).unwrap();
        }
        assert!(
            node.depth_work.rounds.is_empty(),
            "already sampled boundary queued again"
        );
        assert!(
            node.take_depth_observations().is_empty(),
            "already sampled boundary evaluated again"
        );
        assert_eq!(node.kcontrol.checkpoint(), before);
    }

    #[test]
    fn sampled_boundary_is_not_replayed_on_wall_clock_rollback() {
        let (mut node, mut entropy, ring) = wake_node(1);
        node.kcontrol = KControl::new(0, 0);
        let knowledge = private_receive_fixture();
        let boundary = knowledge.clock.boundary(1).unwrap();
        node.state = Snapshot::with_conversation(knowledge, None);
        let context = node.context_for(ring).unwrap();
        complete_round(&mut node, context, 1, 128);
        node.last_clock.wall = boundary;
        node.advance_depth_work(&mut entropy).unwrap();
        rollback_and_recross(&mut node, boundary, &mut entropy);
    }

    #[test]
    fn sampled_boundary_is_not_replayed_on_wall_clock_rollback_after_reopen() {
        for counted in [true, false] {
            let (mut node, mut entropy, ring) = wake_node(1);
            node.kcontrol = KControl::new(0, 0);
            let knowledge = private_receive_fixture();
            let boundary = knowledge.clock.boundary(1).unwrap();
            node.state = Snapshot::with_conversation(knowledge, None);
            let context = node.context_for(ring).unwrap();
            complete_round(&mut node, context, 1, 128);
            if !counted {
                for reading in node
                    .depth_work
                    .rounds
                    .get_mut(&boundary)
                    .unwrap()
                    .values_mut()
                {
                    *reading = Reading::Done(None);
                }
            }
            node.last_clock.wall = boundary;
            let effects = node
                .step(Input::ClockAdvanced, node.last_clock, &mut entropy)
                .unwrap();

            let (mut restarted, mut entropy, _) = wake_node(1);
            restarted.online = false;
            restarted.kcontrol = KControl::new(0, 0);
            restarted
                .step(
                    Input::Restore(reopen_checkpoint(&effects)),
                    node.last_clock,
                    &mut entropy,
                )
                .unwrap();
            restarted.online = true;
            rollback_and_recross(&mut restarted, boundary, &mut entropy);
        }
    }

    #[test]
    fn a_counted_round_requests_its_own_checkpoint() {
        let (mut node, mut entropy, ring) = wake_node(1);
        node.kcontrol = KControl::new(0, 0);
        node.state = Snapshot::with_conversation(private_receive_fixture(), None);
        let context = node.context_for(ring).unwrap();
        complete_round(&mut node, context, 1, 128);
        let effects = node
            .step(Input::ClockAdvanced, node.last_clock, &mut entropy)
            .unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Persist(_)]));
    }

    #[test]
    fn two_low_rounds_need_a_direct_parent_read() {
        for (count, expected_depth) in [(Some(64), 0), (Some(65), 1), (None, 1)] {
            let (mut node, mut entropy, ring, peer) = measurement_fixture(1);
            let context = node.context_for(ring).unwrap();
            complete_round(&mut node, context, 1, 32);
            assert!(node.advance_depth_work(&mut entropy).unwrap().is_empty());
            complete_round(&mut node, context, 2, 32);
            let initial = node.advance_depth_work(&mut entropy).unwrap();
            assert_eq!(node.kcontrol.read_depth(), 1);
            let parent = Shelf::cut(0, [0; 32]).unwrap();
            let boxes = inventory(parent, count.unwrap_or(0), &mut BoxEntropy(0));
            let snapshot = inventory_fingerprint(&boxes.iter().map(VerifiedBox::id).collect());
            let mut pages = boxes.chunks(v0::BATCH);
            let mut asked_parent = false;
            answer_measurement(&mut node, &mut entropy, peer, initial, 0, |_, shelf, _| {
                if shelf != parent {
                    return data_page(shelf, empty_fingerprint().unwrap(), []);
                }
                asked_parent = true;
                if count.is_none() {
                    Response::Refused { closer: vec![] }
                } else {
                    data_page(
                        parent,
                        snapshot,
                        pages.next().unwrap_or_default().iter().cloned(),
                    )
                }
            });
            assert!(asked_parent);
            assert_eq!(node.kcontrol.read_depth(), expected_depth);
            assert!(node.state.held.is_empty());
            if expected_depth == 1 {
                assert!(!node.tenants.contains_key(&parent));
                assert!(node.registrations.jobs().is_empty());
            }
        }
    }

    #[test]
    fn parent_read_does_not_refetch_known_boxes() {
        for depth in [0, 1] {
            let (mut node, mut entropy, ring, peer) = measurement_fixture(depth);
            let shelf = Shelf::cut(0, [0; 32]).unwrap();
            let boxed = inventory(shelf, 1, &mut BoxEntropy(0)).pop().unwrap();
            node.state.dropped_boxes.record_dropped(
                boxed.placement(),
                boxed.id(),
                WallTime(node.current_wall().0 + Node::ttl()),
            );
            let initial = if depth == 0 {
                start_child_sample(&mut node, 1, &mut entropy)
            } else {
                let context = node.context_for(ring).unwrap();
                complete_round(&mut node, context, 1, 32);
                node.advance_depth_work(&mut entropy).unwrap();
                complete_round(&mut node, context, 2, 32);
                node.advance_depth_work(&mut entropy).unwrap()
            };
            let snapshot = inventory_fingerprint(&BTreeSet::from([boxed.id()]));
            let mut same_cut = false;
            answer_measurement(
                &mut node,
                &mut entropy,
                peer,
                initial,
                0,
                |node, target, recognition| {
                    if target == shelf {
                        assert_eq!(node.kcontrol.read_depth(), depth);
                        match recognition {
                            Recognition::Fingerprint(fp) => {
                                assert_eq!(fp, snapshot);
                                return Response::RecognitionChallenge {
                                    salt: [3; v0::BLOOM_SALT_BYTES],
                                };
                            }
                            Recognition::Bloom { fingerprint, bloom } => {
                                assert_eq!(fingerprint, snapshot);
                                let digest =
                                    hash_canonical(&bloom_preimage(&bloom.salt, &boxed.id()))
                                        .unwrap();
                                assert!(bloom.contains_digest(&digest));
                                same_cut = true;
                            }
                        }
                    }
                    data_page(target, snapshot, [])
                },
            );
            assert!(same_cut, "measurement asks the holder with the known cut");
        }
    }

    #[test]
    fn finalized_census_caps_rise_and_clamps_at_once() {
        let (mut node, mut entropy, ring) = wake_node(1);
        node.kcontrol = KControl::new(6, 0);
        node.enable_depth_observations();
        let heartbeat = make_heartbeat(1, 2, &mut entropy).unwrap();
        let shelf = heartbeat.placement();
        assert!(node.state.census.observe_data(2, shelf, 2, &[heartbeat]));
        let close = ClockSample {
            wall: WallTime(Duration::from_secs(3 * v0::NETWORK_EPOCH_HOURS * 3600)),
            ..node.last_clock
        };
        let effects = node
            .step(Input::ClockAdvanced, close, &mut entropy)
            .unwrap();
        assert_eq!(node.kcontrol.read_depth(), 2);
        assert_eq!(node.census_depth_cap(), Some(2));
        let receipt = assert_depth_checkpoint(&node, &effects);
        let effects = node.step(receipt, close, &mut entropy).unwrap();
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::CensusPressure { .. }))
        )));
        assert_eq!(node.rings[&ring].ring.epoch(), 3);
        for _ in 0..2 {
            node.kcontrol
                .record_round(&BTreeMap::from([(shelf, Some(128))]));
        }
        assert_eq!(
            node.kcontrol.evaluate(node.census_depth_cap(), None),
            Decision::Hold
        );
        assert_eq!(
            node.take_depth_observations(),
            vec![DepthObservation::Changed {
                from: 6,
                to: 2,
                census_cap: Some(2)
            }]
        );
    }

    #[test]
    fn census_spacing_is_emitted_once_per_finalized_cohort_and_feeds_nothing() {
        fn spacing(effects: &Effects) -> Vec<Value> {
            effects
                .iter()
                .filter_map(|effect| match effect {
                    Effect::Emit(event) => {
                        let value = decode_strict(event.body.bytes.as_slice()).unwrap();
                        (value.array().unwrap()[0] == Value::Uint(25)).then_some(value)
                    }
                    _ => None,
                })
                .collect()
        }

        let mut outcomes = Vec::new();
        for consumer in [false, true] {
            let (mut node, mut entropy, _) = wake_node(1);
            node.rings.clear();
            node.kcontrol = KControl::new(6, 0);
            let mut boxes = BoxEntropy(0);
            let first = make_heartbeat(1, 2, &mut boxes).unwrap();
            let shelf = first.placement();
            let second = std::iter::from_fn(|| Some(make_heartbeat(1, 2, &mut boxes).unwrap()))
                .find(|boxed| boxed.placement() == shelf)
                .unwrap();
            let largest_id = first.id().max(second.id());
            assert!(
                node.state
                    .census
                    .observe_data(2, shelf, 2, &[first.clone(), second, first])
            );
            let close = ClockSample {
                wall: WallTime(Duration::from_secs(3 * v0::NETWORK_EPOCH_HOURS * 3600)),
                ..node.last_clock
            };
            let effects = node
                .step(Input::ClockAdvanced, close, &mut entropy)
                .unwrap();
            assert!(spacing(&effects).is_empty());
            let receipt = assert_depth_checkpoint(&node, &effects);
            let effects = node.step(receipt, close, &mut entropy).unwrap();
            if consumer {
                assert_eq!(
                    spacing(&effects),
                    [Value::Array(vec![
                        Value::Uint(25),
                        Value::Uint(1),
                        Value::Uint(2),
                        b(&largest_id)
                    ])]
                );
            }
            let repeat = node
                .step(Input::ClockAdvanced, close, &mut entropy)
                .unwrap();
            assert!(spacing(&repeat).is_empty());
            let (num, den) = node.state.census.latest().unwrap().estimate();
            outcomes.push((
                num.to_vec(),
                den,
                node.census_depth_cap(),
                node.kcontrol.read_depth(),
            ));

            assert!(node.state.census.observe_read(3, shelf, 2));
            let empty_close = ClockSample {
                wall: WallTime(Duration::from_secs(4 * v0::NETWORK_EPOCH_HOURS * 3600)),
                ..close
            };
            let effects = node
                .step(Input::ClockAdvanced, empty_close, &mut entropy)
                .unwrap();
            let receipt = assert_depth_checkpoint(&node, &effects);
            let effects = node.step(receipt, empty_close, &mut entropy).unwrap();
            assert!(spacing(&effects).is_empty());
            assert!(effects.iter().any(|effect| matches!(
                effect,
                Effect::Emit(event) if matches!(decode_event(event), Ok(NodeEvent::CensusPressure {
                    cohort: 2, observed_heartbeats: 0, ..
                }))
            )));
        }
        assert_eq!(
            outcomes,
            [(vec![8], 1, Some(3), 3), (vec![8], 1, Some(3), 3)]
        );
    }

    fn assert_depth_checkpoint(node: &Node, effects: &Effects) -> Input {
        use crate::recovery::{PersistOperation, decode_persist};

        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, Effect::Send(_)))
        );
        let mut writes = effects.iter().filter_map(|effect| match effect {
            Effect::Persist(write) => Some(write),
            _ => None,
        });
        let write = writes.next().expect("expected one checkpoint");
        assert!(writes.next().is_none(), "expected only one checkpoint");
        let (PersistOperation::Erase { state, .. } | PersistOperation::Replace { state }) =
            decode_persist(write).unwrap()
        else {
            panic!("expected a full checkpoint");
        };
        assert_eq!(
            Snapshot::decode(state).unwrap().depth_checkpoint,
            Some(node.kcontrol.checkpoint())
        );
        Input::Durable(write.transaction)
    }

    fn empty_census(state: &mut Snapshot) {
        let shelf = Shelf::cut(2, [0; 32]).unwrap();
        assert!(state.census.observe_read(2, shelf, 2));
        assert_eq!(state.census.finalize(3).unwrap().estimate(), (&[0][..], 1));
    }

    #[test]
    fn restored_depth_above_the_census_ceiling_is_clamped_on_start() {
        let (mut node, mut entropy, _) = wake_node(1);
        let mut snapshot = Snapshot::default();
        empty_census(&mut snapshot);
        snapshot.depth_checkpoint = Some(KControl::new(6, 2).checkpoint());
        node.online = false;
        node.kcontrol = KControl::new(4, 2);
        node.enable_depth_observations();
        let saved = snapshot.encode(node.config.state_limit).unwrap();
        let clock = node.last_clock;
        let restored = node
            .step(Input::Restore(saved), clock, &mut entropy)
            .unwrap();
        assert_eq!(node.kcontrol.read_depth(), 2);
        let receipt = assert_depth_checkpoint(&node, &restored);
        node.step(receipt, clock, &mut entropy).unwrap();

        let start = Command::Start.encode(CommandId(1)).unwrap();
        let starting = node.step(start, clock, &mut entropy).unwrap();
        let receipt = assert_depth_checkpoint(&node, &starting);
        node.step(receipt, clock, &mut entropy).unwrap();
        assert_eq!(node.kcontrol.read_depth(), 2);
        assert_eq!(
            node.take_depth_observations(),
            vec![DepthObservation::Changed {
                from: 6,
                to: 2,
                census_cap: Some(2)
            }]
        );
    }

    #[test]
    fn no_finalized_census_means_no_ceiling() {
        let (mut node, mut entropy, _) = wake_node(1);
        node.online = false;
        node.kcontrol = KControl::new(6, 2);
        let clock = node.last_clock;
        let start = || Command::Start.encode(CommandId(1)).unwrap();
        let shelf = Shelf::cut(2, [0; 32]).unwrap();
        assert!(node.state.census.observe_read(2, shelf, 2));
        assert_eq!(node.census_depth_cap(), None);
        let before = node.step(start(), clock, &mut entropy).unwrap();
        assert_eq!(node.kcontrol.read_depth(), 6);
        let receipt = assert_depth_checkpoint(&node, &before);
        node.step(receipt, clock, &mut entropy).unwrap();
        let stop = Command::Stop.encode(CommandId(2)).unwrap();
        let stopping = node.step(stop, clock, &mut entropy).unwrap();
        let receipt = assert_depth_checkpoint(&node, &stopping);
        node.step(receipt, clock, &mut entropy).unwrap();

        assert!(node.state.census.finalize(3).is_some());
        assert_eq!(node.census_depth_cap(), Some(2));
        let after = node.step(start(), clock, &mut entropy).unwrap();
        assert_eq!(node.kcontrol.read_depth(), 2);
        assert_depth_checkpoint(&node, &after);
    }

    #[test]
    fn census_evaluation_clamps_before_pending_parent_measurement() {
        let (mut node, mut entropy, ring, _) = measurement_fixture(6);
        empty_census(&mut node.state);
        let shelf = Shelf::cut(5, [0; 32]).unwrap();
        node.tenants
            .insert(shelf, Tenant::new(shelf, Node::ttl(), 1024));
        node.schedule_pulls(ring, PullScope::Wake(shelf), &mut entropy)
            .unwrap();
        let reader_ring = node.reader_pull_ring(ring).unwrap();
        let ordinary = node.active_reader_pull(reader_ring.context, shelf).unwrap();
        let parent = node
            .start_shelf_measurement(&reader_ring, shelf, &mut entropy)
            .unwrap();
        node.depth_work.track_parent(parent);

        let clock = node.last_clock;
        let effects = node
            .step(Input::ClockAdvanced, clock, &mut entropy)
            .unwrap();
        assert_eq!(node.kcontrol.read_depth(), 0);
        assert!(node.depth_work.parent.is_none());
        assert!(!node.pulls.contains_key(&parent));
        let receipt = assert_depth_checkpoint(&node, &effects);
        node.step(receipt, clock, &mut entropy).unwrap();
        assert!(node.pulls.contains_key(&ordinary));
        assert!(
            !node
                .tenants
                .get_mut(&shelf)
                .unwrap()
                .offer_wake(shelf, [1; 16])
        );
        assert!(
            node.pulls
                .values()
                .any(|work| { !work.pull.is_measurement() && work.pull.shelf.depth() == 0 })
        );
        assert!(
            node.registration_lookups
                .keys()
                .any(|&(_, (_, rung))| rung == 1)
                || node
                    .registrations
                    .jobs()
                    .iter()
                    .any(|job| job.write_depth == 1)
        );
    }
}
