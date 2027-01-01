//! Volatile oldest-first witness passes and the durable handoff to PROCESS.
use super::*;
use crate::receiver::WitnessTrials;
use crate::stream::Tip;

type BodyHash = [u8; 32];

#[derive(Default)]
pub(in crate::events) struct CandidateWitnesses {
    passes: BTreeMap<ConversationId, WitnessPass>,
    last: Option<ConversationId>,
}

#[derive(Default)]
struct WitnessPass {
    // New posts or bodies join the next cut, after every posted root in
    // this cut gets its slice. The cursors survive across successive cuts.
    posted: VecDeque<u64>,
    bodies: Vec<BodyHash>,
    roots: BTreeMap<u64, RootProgress>,
    #[cfg(test)]
    visits: Vec<u64>,
}

#[derive(Default)]
struct RootProgress {
    turn: usize,
    trials: BTreeMap<BodyHash, BodyTrials>,
}

enum BodyTrials {
    Deriving(Tip),
    Entries(WitnessTrials),
}

impl BodyTrials {
    fn advance(
        &mut self,
        source: &CandidateBody,
        owner: &CandidateRead<'_>,
        derive: &mut u64,
        counters: &mut u64,
    ) -> Result<Option<OpeningEntry>, StepError> {
        if let Self::Deriving(tip) = self {
            let steps = (source.tick - tip.epoch).min(*derive);
            if steps != 0 {
                *tip = tip
                    .advance(tip.epoch + steps, steps)
                    .map_err(|_| StepError::InvalidInput)?;
                *derive -= steps;
            }
            if tip.epoch != source.tick {
                return Ok(None);
            }
            let at_tick = tip
                .advance(source.tick, 0)
                .map_err(|_| StepError::InvalidInput)?;
            *self = Self::Entries(source.piece.trials(
                owner.candidate.accepted.keys.conv_id,
                owner.row,
                at_tick,
            ));
        }
        let Self::Entries(trials) = self else {
            unreachable!("tip reached the signed piece's tick");
        };
        Ok(trials.advance(counters, |entry| classify_first_b_entry(entry).installs()))
    }

    fn exhausted(&self) -> bool {
        matches!(self, Self::Entries(trials) if trials.exhausted())
    }
}

struct WitnessProof {
    posted: u64,
    epoch0: u64,
    body: BodyHash,
    entry: OpeningEntry,
}

struct WitnessInput<'a> {
    scope: &'a CandidateReadCut,
    bodies: &'a BTreeMap<BodyHash, CandidateBody>,
    history: &'a crate::piece_history::PieceHistory,
}

impl WitnessInput<'_> {
    fn ready(&self, pass: Option<&WitnessPass>) -> bool {
        pass.is_some_and(|pass| !pass.posted.is_empty())
            || self.scope.posted.iter().any(|&posted| {
                first_contact_epoch(posted, self.scope.clock.hours()).is_some_and(|epoch0| {
                    self.bodies.iter().any(|(hash, body)| {
                        body.tick >= epoch0
                            && !self.history.conflicted(body.piece.piece_id())
                            && pass
                                .and_then(|pass| pass.roots.get(&posted))
                                .and_then(|progress| progress.trials.get(hash))
                                .is_none_or(|trial| !trial.exhausted())
                    })
                })
            })
    }
}

impl WitnessPass {
    fn advance(
        &mut self,
        input: WitnessInput<'_>,
        owner: &CandidateRead<'_>,
        mut derive: u64,
        mut counters: u64,
    ) -> Result<Option<WitnessProof>, StepError> {
        if self.posted.is_empty() {
            self.posted = input.scope.posted.iter().copied().collect();
            self.bodies = input.bodies.keys().copied().collect();
            for progress in self.roots.values_mut() {
                progress
                    .trials
                    .retain(|hash, _| input.bodies.contains_key(hash));
            }
        }
        let Some(posted) = self.posted.pop_front() else {
            return Ok(None);
        };
        #[cfg(test)]
        self.visits.push(posted);
        let Some(epoch0) = first_contact_epoch(posted, owner.clock.hours()) else {
            return Ok(None);
        };
        let root = self.roots.entry(posted).or_default();
        for left in (1..=self.bodies.len().min(v0::BATCH)).rev() {
            if derive == 0 && counters == 0 {
                break;
            }
            let hash = self.bodies[root.turn % self.bodies.len()];
            root.turn = root.turn.wrapping_add(1);
            let Some(body) = input.bodies.get(&hash).filter(|body| {
                body.tick >= epoch0 && !input.history.conflicted(body.piece.piece_id())
            }) else {
                continue;
            };
            let trial = root.trials.entry(hash).or_insert_with(|| {
                BodyTrials::Deriving(Tip {
                    epoch: epoch0,
                    chain: airgraph_crypto::Secret::new(
                        *owner.candidate.accepted.keys.root_b.as_bytes(),
                    ),
                })
            });
            let slice = counters.div_ceil(left as u64);
            let mut slice_left = slice;
            if let Some(entry) = trial.advance(body, owner, &mut derive, &mut slice_left)? {
                return Ok(Some(WitnessProof {
                    posted,
                    epoch0,
                    body: hash,
                    entry,
                }));
            }
            counters -= slice - slice_left;
        }
        Ok(None)
    }
}

impl Node {
    #[cfg(test)]
    pub(in crate::events) fn candidate_witness_visits(&self, id: ConversationId) -> &[u64] {
        self.candidate_witnesses
            .passes
            .get(&id)
            .map_or(&[], |pass| &pass.visits)
    }

    pub(in crate::events) fn prune_candidate_witnesses(&mut self) {
        self.candidate_witnesses
            .passes
            .retain(|id, _| self.candidate_bodies.contains_key(id));
    }

    fn witness_input(&self, id: ConversationId) -> Option<WitnessInput<'_>> {
        Some(WitnessInput {
            scope: self.candidate_read_cut.get(&id)?,
            bodies: self.candidate_bodies.get(&id)?,
            history: &self.state.piece_history,
        })
    }

    fn next_witness_candidate(&self) -> Option<ConversationId> {
        let mut ready = self.candidate_bodies.keys().copied().filter(|&id| {
            !self.state.conversations.contains_key(&id)
                && self
                    .witness_input(id)
                    .is_some_and(|input| input.ready(self.candidate_witnesses.passes.get(&id)))
        });
        let first = ready.next()?;
        let Some(last) = self.candidate_witnesses.last else {
            return Some(first);
        };
        if first > last {
            return Some(first);
        }
        ready.find(|&id| id > last).or(Some(first))
    }

    pub(in crate::events) fn schedule_candidate_witness(&mut self) -> Result<Effects, StepError> {
        if self
            .deadlines
            .values()
            .any(|task| matches!(task, Task::CandidateWitness))
            || self.candidate_retained.is_empty() && self.next_witness_candidate().is_none()
        {
            return Ok(Vec::new());
        }
        Ok(vec![Effect::ArmDeadline(self.arm_at(
            DeadlineScope::Node,
            DeadlineAt::Monotonic(self.last_clock.monotonic),
            Task::CandidateWitness,
        )?)])
    }

    pub(in crate::events) fn advance_candidate_witness(
        &mut self,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        // Deadline dispatch precedes the step drain. Let it reconcile the
        // fence first; surviving witnesses are rearmed in the epilogue.
        if self.contact_gate.completed().is_some() {
            return Ok(Vec::new());
        }
        self.probe_candidate_retained(read);
        if !self.candidate_retained.is_empty() {
            return Ok(Vec::new());
        }
        let Some(id) = self.next_witness_candidate() else {
            return Ok(Vec::new());
        };
        self.candidate_witnesses.last = Some(id);
        let Some(index) = self
            .state
            .acceptance_candidates
            .iter()
            .position(|candidate| {
                candidate.accepted.keys.conv_id == id && candidate.root == CandidateRoot::Pending
            })
        else {
            return Ok(Vec::new());
        };
        if self.state.conversations.contains_key(&id) {
            return Ok(Vec::new());
        }
        let candidate = &self.state.acceptance_candidates[index];
        let Some((owner, _)) = candidate_read(&self.state, candidate, self.current_wall()) else {
            return Ok(Vec::new());
        };
        let bodies = &self.candidate_bodies[&id];
        if bodies
            .values()
            .any(|body| self.candidate_body_busy(&body.source))
        {
            return Ok(Vec::new());
        }
        let input = WitnessInput {
            scope: &self.candidate_read_cut[&id],
            bodies,
            history: &self.state.piece_history,
        };
        let pass = self.candidate_witnesses.passes.entry(id).or_default();
        let Some(proof) = pass.advance(
            input,
            &owner,
            self.config.max_derive_ahead_epochs.max(1),
            self.config.max_counter_trials,
        )?
        else {
            return Ok(Vec::new());
        };
        self.settle_candidate_witness(index, proof, read)
    }

    fn candidate_body_busy(&self, source: &BodyWork) -> bool {
        let id = source.boxed.id();
        let hash = source.boxed.body_hash();
        self.state
            .batch
            .processing
            .get(&id)
            .is_some_and(|(boxed, _)| boxed.body_hash() != hash)
            || self
                .batch_bodies
                .iter()
                .any(|work| work.boxed.id() == id && work.boxed.body_hash() != hash)
            || self
                .pending_open
                .iter()
                .any(|(key, work)| key.blob == id && work.source.body_hash() != hash)
    }

    fn live_witness_source(&self, source: &BodyWork) -> bool {
        if receipt_expired(source.received, Self::ttl(), self.current_wall()) {
            return false;
        }
        let id = source.boxed.id();
        let hash = source.boxed.body_hash();
        !source.boxed.is_archived()
            || self
                .holding_index
                .original(&self.state.held, id, hash)
                .is_some()
            || self
                .state
                .batch
                .processing
                .get(&id)
                .is_some_and(|(boxed, _)| boxed.body_hash() == hash)
    }

    fn settle_candidate_witness(
        &mut self,
        index: usize,
        proof: WitnessProof,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let candidate = &self.state.acceptance_candidates[index];
        let id = candidate.accepted.keys.conv_id;
        let Some((owner, posted)) = candidate_read(&self.state, candidate, self.current_wall())
        else {
            return Ok(Vec::new());
        };
        if !posted.contains(&proof.posted) || self.state.conversations.contains_key(&id) {
            return Ok(Vec::new());
        }
        let body = &self.candidate_bodies[&id][&proof.body];
        if !owner.matches(proof.entry.position.epoch, body.source.boxed.placement())
            || !self.live_witness_source(&body.source)
            || self.state.piece_history.conflicted(body.piece.piece_id())
            || body.source.boxed.is_archived() && body.source.boxed.open_frame(read).is_err()
        {
            self.candidate_bodies
                .get_mut(&id)
                .unwrap()
                .remove(&proof.body);
            return Ok(Vec::new());
        }
        let outbound = self
            .state
            .outbound_knocks
            .iter()
            .find(|outbound| outbound.thread.keys.thread_id == candidate.thread_id)
            .expect("checked candidate thread");
        let Some(conv) = candidate_conversation(
            candidate,
            &outbound.thread.offer,
            self.state.self_identity.as_ref().unwrap(),
            proof.epoch0,
        ) else {
            return Ok(Vec::new());
        };

        let mut sources: Vec<_> = self.candidate_bodies[&id]
            .values()
            .filter(|body| {
                body.tick >= proof.epoch0
                    && owner.epochs.contains(&body.tick)
                    && self.live_witness_source(&body.source)
            })
            .collect();
        sources.sort_by_key(|body| (body.tick, body.source.boxed.id()));
        let mut distinct = BTreeSet::new();
        let sources: Vec<_> = sources
            .into_iter()
            .filter(|body| distinct.insert(body.source.boxed.id()))
            .map(|body| body.source.clone())
            .collect();

        // The recovery marker must own all selected exact bodies in the
        // same image as the root. Reopen then makes the same receive cut.
        let before = self.state.batch.clone();
        let before_expiry = self.snapshot_expiry;
        let prior_recovery = self.recovery_batch;
        let queued = self.batch_bodies.len();
        self.stage_witness_drain(sources)?;
        let install =
            self.finish_candidate_preparation(index, conv, proof.epoch0, Some(proof.entry));
        if install.is_err() {
            self.state.batch = before;
            self.snapshot_expiry = before_expiry;
            self.recovery_batch = prior_recovery;
            self.batch_bodies.truncate(queued);
            // The next proof must be rediscovered without the successful
            // slot's volatile cursor, which was consumed by preparation.
            self.candidate_witnesses.passes.remove(&id);
        } else {
            for id in distinct {
                self.next_batch.remove(&id);
            }
        }
        install
    }

    fn stage_witness_drain(&mut self, sources: Vec<BodyWork>) -> Result<(), StepError> {
        if self.state.batch.remaining.is_none() {
            self.state.batch.number = self
                .state
                .batch
                .number
                .checked_add(1)
                .ok_or(StepError::InvalidInput)?;
            self.state.batch.marker_durable = false;
            self.state.batch.wipe_cutoff = None;
        }
        self.recovery_batch = true;
        let first = self.batch_bodies.len();
        let mut queued: BTreeSet<_> = self
            .batch_bodies
            .iter()
            .map(|work| work.boxed.id())
            .collect();
        let ids = self.state.batch.remaining.get_or_insert_with(BTreeSet::new);
        for source in sources {
            let id = source.boxed.id();
            ids.insert(id);
            // Re-probe the new scope even if an old scanner already opened
            // this body. open_box_at preserves its existing OpenKey owners.
            if queued.insert(id) {
                self.batch_bodies.push_back(source);
            }
        }
        self.retain_processing_bodies_from(first);
        Ok(())
    }
}
