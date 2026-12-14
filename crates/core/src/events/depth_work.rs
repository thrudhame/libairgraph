//! Connect completed INDEX walks to the per-device depth controller.

use super::*;
use crate::kcontrol::{Decision, census_cap_from_estimate};

/// Opt-in local diagnostics for sampling and one-rung transitions.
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
}

impl DepthWork {
    fn readings(&mut self) -> impl Iterator<Item = &mut Reading> {
        self.rounds
            .values_mut()
            .flat_map(|round| round.values_mut())
            .chain(self.parent.iter_mut())
    }

    pub(super) fn finish_index(&mut self, pull: &Pull) {
        let walking = Reading::Walking(pull.id);
        let reading = if self.parent == Some(walking) {
            self.parent.as_mut()
        } else {
            self.rounds
                .first_entry()
                .and_then(|round| round.into_mut().get_mut(&pull.shelf))
                .filter(|reading| **reading == walking)
        };
        if let Some(reading) = reading
            && let Some(count) = pull.finished_listing_count()
        {
            *reading = Reading::Done(count);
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

    fn begin_parent_listing(
        &mut self,
        ring: ReaderPullRing,
        shelf: Shelf,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let id = self.allocate_pull_id()?;
        let pull = Pull::new(
            id,
            ring.context,
            shelf,
            ring.epoch,
            self.config.levers,
            vec![],
        )
        .listing_only();
        self.pulls.insert(
            id,
            Discovery::new(Lookup::new(shelf.key(), ring.candidates), pull),
        );
        self.depth_work.parent = Some(Reading::Walking(id));
        self.advance_pulls(entropy)
    }

    fn census_depth_cap(&self) -> Option<usize> {
        self.state.census.latest().map(|estimate| {
            census_cap_from_estimate(estimate.estimate(), self.kcontrol.minimum_depth())
        })
    }

    pub(super) fn advance_depth_work(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let previous = self.kcontrol.read_depth();
        let cap = self.census_depth_cap();
        if cap.is_some_and(|cap| usize::from(previous) > cap) {
            let decision = self.kcontrol.evaluate(cap, None);
            if matches!(decision, Decision::CensusFall { .. }) {
                return self.apply_depth_change(previous, decision, entropy);
            }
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
            Some(Reading::Waiting) => unreachable!("parent listing starts immediately"),
            None => {}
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
                for shelf in waiting {
                    let id = self.ensure_reader_pull(&ring, shelf, true, false, entropy)?;
                    self.depth_work
                        .rounds
                        .get_mut(&boundary)
                        .expect("owned round")
                        .insert(shelf, Reading::Walking(id));
                }
                return self.advance_pulls(entropy);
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
                return self.begin_parent_listing(ring, parent, entropy);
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
        let to = self.kcontrol.read_depth();
        self.depth_work = DepthWork::default();
        self.observe_depth(DepthObservation::Changed {
            from,
            to,
            census_cap: if let Decision::CensusFall { cap, .. } = decision {
                Some(cap)
            } else {
                None
            },
        });
        let mut keys: Vec<_> = self.rings.keys().copied().collect();
        keys.sort_by_key(|key| (key.connection.0, key.family == AddressFamily::Ipv6));
        let mut effects = Vec::new();
        for key in keys {
            effects.extend(self.begin_pulls(key, entropy)?);
        }
        Ok(effects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::observation_tests::{private_receive_fixture, receive_answer, wake_node};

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
        let own = node.peer_for(context.ring).unwrap().id;
        let mut entries: Vec<_> = (1..=u8::MAX)
            .map(|id| [id; 32])
            .filter(|id| *id != own)
            .take(usize::from(count - 1))
            .map(|id| ListingEntry {
                id,
                write_depth: shelf.depth() + 1,
            })
            .collect();
        entries.push(ListingEntry {
            id: own,
            write_depth: shelf.depth() + 1,
        });
        entries.push(ListingEntry {
            id: own,
            write_depth: shelf.depth() + 2,
        });
        let id = node.allocate_pull_id().unwrap();
        node.depth_work
            .rounds
            .get_mut(&boundary)
            .unwrap()
            .insert(shelf, Reading::Walking(id));
        let mut pull = Pull::new(id, context, shelf, 0, node.config.levers, vec![]);
        let second = [99; 32];
        pull.discover_members(&[own, second], true);
        pull.index_issued(own);
        pull.observe_listing(Listing {
            entries,
            holder: Some([255; 32]),
        });
        pull.finish_index(own);
        assert!(pull.finished_listing_count().is_none());
        node.depth_work.finish_index(&pull);
        assert!(node.depth_work.rounds[&boundary][&shelf] == Reading::Walking(id));
        pull.index_issued(second);
        pull.finish_index(second);
        assert_eq!(
            pull.finished_listing_count(),
            Some(Some(usize::from(count)))
        );
        node.depth_work.finish_index(&pull);
        assert!(
            node.depth_work.rounds[&boundary][&shelf] == Reading::Done(Some(usize::from(count)))
        );
    }

    #[test]
    fn forty_distinct_registrants_raise_one_rung_after_two_rounds() {
        let (mut node, mut entropy, ring) = wake_node(1);
        node.kcontrol = KControl::new(0, 0);
        node.state = Snapshot::with_conversation(private_receive_fixture(), None);
        let context = node.context_for(ring).unwrap();
        node.enable_depth_observations();
        for epoch in 1..=2 {
            complete_round(&mut node, context, epoch, 40);
            node.advance_depth_work(&mut entropy).unwrap();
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
                        median: Some(40),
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
            complete_round(&mut node, context, epoch, 40);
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
            .record_round(&BTreeMap::from([(shelf, Some(40))]));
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
        complete_round(&mut node, context, 1, 40);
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
            complete_round(&mut node, context, 1, 40);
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
        complete_round(&mut node, context, 1, 40);
        let effects = node
            .step(Input::ClockAdvanced, node.last_clock, &mut entropy)
            .unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Persist(_)]));
    }

    #[test]
    fn two_low_rounds_need_a_direct_parent_listing() {
        let (mut node, mut entropy, ring) = wake_node(1);
        node.kcontrol = KControl::new(1, 0);
        node.state = Snapshot::with_conversation(private_receive_fixture(), None);
        let context = node.context_for(ring).unwrap();
        complete_round(&mut node, context, 1, 8);
        assert!(node.advance_depth_work(&mut entropy).unwrap().is_empty());
        complete_round(&mut node, context, 2, 8);
        let effects = node.advance_depth_work(&mut entropy).unwrap();
        let [Effect::Send(index)] = effects.as_slice() else {
            panic!("expected direct parent INDEX")
        };
        assert_eq!(node.kcontrol.read_depth(), 1);
        assert_eq!(
            airgraph_wire::decode_verb(index.body.as_slice()).unwrap(),
            Verb::Index {
                shelf: Shelf::cut(0, [0; 32]).unwrap().placement(),
                epoch: 0
            }
        );
        let write_depth = 2;
        let entries = (1..=16)
            .map(|id| airgraph_wire::schema::ListingEntry {
                id: [id; 32],
                write_depth,
            })
            .collect();
        let effects = receive_answer(
            &mut node,
            index.metadata,
            Response::Listing {
                entries,
                holder: None,
            },
            &mut entropy,
        );
        assert_eq!(node.kcontrol.read_depth(), 0);
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, Effect::Send(send)
            if matches!(airgraph_wire::decode_verb(send.body.as_slice()), Ok(Verb::Get { .. })) ))
        );
    }

    #[test]
    fn finalized_census_caps_rise_and_paces_descent() {
        let (mut node, mut entropy, ring) = wake_node(1);
        node.kcontrol = KControl::new(2, 0);
        node.state = Snapshot::with_conversation(private_receive_fixture(), None);
        node.enable_depth_observations();
        let context = node.context_for(ring).unwrap();
        let (shelf, heartbeat) = loop {
            let heartbeat = make_heartbeat(1, 6, &mut entropy).unwrap();
            let key = heartbeat.placement().key();
            let shelf = Shelf::cut(4, key).unwrap();
            if shelf.key() == key {
                break (shelf, heartbeat);
            }
        };
        assert!(node.state.census.observe_data(2, shelf, 2, &[heartbeat]));
        assert!(node.state.census.finalize(3).is_some());
        assert_eq!(node.census_depth_cap(), Some(2));
        for epoch in 1..=2 {
            complete_round(&mut node, context, epoch, 40);
            node.advance_depth_work(&mut entropy).unwrap();
            assert_eq!(node.kcontrol.read_depth(), 2);
        }
        node.kcontrol = KControl::new(4, 0);
        for (epoch, expected) in [(3, 4), (4, 3), (5, 3), (6, 2)] {
            complete_round(&mut node, context, epoch, 40);
            node.advance_depth_work(&mut entropy).unwrap();
            assert_eq!(node.kcontrol.read_depth(), expected);
        }
        assert_eq!(
            node.take_depth_observations()
                .into_iter()
                .filter(|entry| matches!(
                    entry,
                    DepthObservation::Changed {
                        census_cap: Some(2),
                        ..
                    }
                ))
                .count(),
            2
        );
    }
}
