use super::*;
use crate::first_contact::AcceptanceCandidate;
use crate::first_contact::accept::open_acceptance;
use crate::first_contact::reply_shelf;
use crate::recovery::same_acceptance_candidate;

#[derive(Debug)]
pub(in crate::events) struct KnockDeposit {
    pub(in crate::events) thread: NodeId,
    pub(in crate::events) context: GenerationContext,
    pub(in crate::events) route: Route,
    pub(in crate::events) epoch: u64,
    pub(in crate::events) boxed: VerifiedBox,
}

impl KnockDeposit {
    pub(in crate::events) fn post(&self) -> PrimaryPost {
        sealed_knock_key(self.context, self.epoch, self.thread)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::events) struct ReplyOwner {
    pub(super) thread: NodeId,
    epoch: u64,
}

impl Node {
    pub(in crate::events) fn knock_post_is_live(&self, id: NodeId, epoch: u64) -> bool {
        epoch == Self::network_epoch(self.last_clock)
            && self.state.outbound_knocks.iter().any(|row| {
                row.thread.keys.thread_id == id
                    && self.knock_edition_is_live(row, epoch, self.current_wall())
            })
    }

    fn live_knock_deposit(&self, deposit: &KnockDeposit) -> bool {
        self.primary_post_is_live(deposit.post())
    }

    pub(in crate::events) fn advance_knock_deposits(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let deposits: Vec<_> = std::mem::take(&mut self.knock_deposits)
            .into_iter()
            .filter(|deposit| self.live_knock_deposit(deposit))
            .collect();
        let now = self.current_wall();
        let mut inserted = Vec::new();
        for deposit in &deposits {
            let row = self
                .state
                .outbound_knocks
                .iter_mut()
                .find(|row| row.thread.keys.thread_id == deposit.thread)
                .expect("current deposit has a thread");
            let prior = (row.observed_epoch, row.crossed_epoch);
            if row.record_release(deposit.epoch, now) {
                inserted.push((deposit.thread, deposit.epoch, prior));
            }
        }
        if inserted.is_empty() {
            return self.release_knock_deposits(deposits, entropy);
        }
        if let Some(until) = self
            .state
            .outbound_knocks
            .iter()
            .filter(|row| !row.window_closed)
            .filter_map(OutboundKnock::post_until)
            .min()
        {
            self.note_snapshot_expiry(until);
        }
        let result = self.persist(AfterDurable::KnockDeposits(deposits));
        if result.is_err() {
            for (thread, epoch, prior) in inserted {
                let row = self
                    .state
                    .outbound_knocks
                    .iter_mut()
                    .find(|row| row.thread.keys.thread_id == thread)
                    .expect("staged release");
                row.posted_epochs.remove(&epoch);
                (row.observed_epoch, row.crossed_epoch) = prior;
                if row.posted_epochs.is_empty() {
                    row.first_drop = None;
                }
            }
        }
        result
    }

    pub(in crate::events) fn release_knock_deposits(
        &mut self,
        deposits: Vec<KnockDeposit>,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if self.pending.is_some() || self.contact_gate.completed().is_some() {
            self.knock_deposits.extend(deposits);
            return Ok(Vec::new());
        }
        let mut effects = Vec::new();
        let mut rings = Vec::new();
        for deposit in deposits {
            if !self.live_knock_deposit(&deposit) {
                continue;
            }
            let ring = deposit.context.ring;
            if !rings.contains(&ring) {
                rings.push(ring);
            }
            let snapshot = fingerprint_from_digest(
                hash_canonical(&set_fingerprint_preimage([deposit.boxed.id()]))
                    .map_err(|_| StepError::InvalidInput)?,
            );
            effects.push(self.send_request(
                ring,
                deposit.route,
                Verb::Deposit {
                    shelf: deposit.boxed.placement().placement(),
                    snapshot,
                    epoch: deposit.epoch,
                    boxes: vec![deposit.boxed.bytes().to_vec()],
                },
                Pending::PrimaryDeposit(deposit.post()),
                entropy,
            )?);
        }
        for key in rings {
            effects.extend(self.schedule_new_reply_pulls(key, entropy)?);
        }
        Ok(effects)
    }

    pub(in crate::events) fn knock_edition_is_live(
        &self,
        row: &OutboundKnock,
        epoch: u64,
        now: WallTime,
    ) -> bool {
        row.can_post(epoch, now)
            && !self.state.acceptance_candidates.iter().any(|candidate| {
                candidate.thread_id == row.thread.keys.thread_id && candidate.found_epoch > epoch
            })
    }

    pub(in crate::events) fn reply_shelves(
        &self,
        epoch: u64,
    ) -> Result<BTreeMap<Shelf, Vec<ReplyOwner>>, StepError> {
        let mut shelves: BTreeMap<Shelf, Vec<ReplyOwner>> = BTreeMap::new();
        let now = self.current_wall();
        let depth = self.kcontrol.read_depth();
        for row in
            self.state.outbound_knocks.iter().filter(|row| {
                row.first_drop.is_some() && self.knock_edition_is_live(row, epoch, now)
            })
        {
            let shelf = reply_shelf(row.thread.offer.reply_entropy.as_bytes(), epoch, depth)
                .map_err(|_| StepError::InvalidInput)?;
            shelves.entry(shelf).or_default().push(ReplyOwner {
                thread: row.thread.keys.thread_id,
                epoch,
            });
        }
        Ok(shelves)
    }

    pub(in crate::events) fn prune_reply_pulls(&mut self) {
        self.reply_pulls.retain(|id, _| self.pulls.contains_key(id));
        self.reply_only_pulls
            .retain(|id| self.pulls.contains_key(id));
        self.candidate_pulls
            .retain(|id, _| self.pulls.contains_key(id));
    }

    pub(in crate::events) fn retire_inactive_reply_reads(&mut self) -> Result<(), StepError> {
        if self.reply_only_pulls.is_empty() {
            return Ok(());
        }
        let epoch = Self::network_epoch(self.last_clock);
        let shelves = self.reply_shelves(epoch)?;
        let retired: HashSet<_> = self
            .reply_only_pulls
            .iter()
            .copied()
            .filter(|id| {
                let Some(pull) = self.pulls.get(id) else {
                    return true;
                };
                !shelves.get(&pull.pull.shelf).is_some_and(|live| {
                    self.reply_pulls
                        .get(id)
                        .is_some_and(|owners| owners.iter().any(|owner| live.contains(owner)))
                })
            })
            .collect();
        self.retire_reader_pulls(retired);
        Ok(())
    }

    pub(in crate::events) fn retire_reader_pulls(&mut self, retired: HashSet<PullId>) {
        if retired.is_empty() {
            return;
        }
        let attempts: HashSet<_> = self
            .asks
            .trace_owners()
            .filter_map(|(id, _, token)| retired.contains(&id).then_some(token))
            .collect();
        for id in retired {
            self.reply_only_pulls.remove(&id);
            self.reply_pulls.remove(&id);
            self.candidate_pulls.remove(&id);
            self.asks.cancel_pull(id);
            if let Some(discovery) = self.pulls.remove(&id) {
                if let Some(deadline) = discovery.pull.index_pause() {
                    self.deadlines.remove(&deadline.token);
                }
                if !discovery.pull.is_measurement()
                    && let Some(tenant) = self.tenants.get_mut(&discovery.pull.shelf)
                {
                    tenant.finish_pull();
                }
            }
        }
        self.attempts.retain(|token, work| {
            !matches!(work.purpose, Pending::Reader)
                || self.asks.ask(*token).is_some()
                || !attempts.contains(token)
        });
        self.prune_directory_owners();
        self.prune_ask_observations();
        self.prune_reader_projections();
    }

    pub(in crate::events) fn read_reply_boxes(
        &mut self,
        consumers: &[PullId],
        shelf: Shelf,
        verified: &[VerifiedBox],
    ) -> Result<Effects, StepError> {
        let epoch = Self::network_epoch(self.last_clock);
        let now = self.current_wall();
        if shelf.depth() != self.kcontrol.read_depth() || verified.is_empty() {
            return Ok(Vec::new());
        }
        let owners: BTreeSet<_> = consumers
            .iter()
            .filter(|id| self.pulls.contains_key(id))
            .filter_map(|id| self.reply_pulls.get(id))
            .flatten()
            .filter(|owner| owner.epoch == epoch)
            .copied()
            .collect();
        if owners.is_empty() {
            return Ok(Vec::new());
        }
        let local = self
            .state
            .self_identity
            .as_ref()
            .ok_or(StepError::InvalidInput)?;
        let mut effects = Vec::new();
        let mut candidates = Vec::new();
        for owner in owners {
            let Some(row) = self.state.outbound_knocks.iter().find(|row| {
                row.thread.keys.thread_id == owner.thread
                    && row.first_drop.is_some()
                    && self.knock_edition_is_live(row, epoch, now)
            }) else {
                continue;
            };
            if reply_shelf(
                row.thread.offer.reply_entropy.as_bytes(),
                epoch,
                shelf.depth(),
            )
            .map_err(|_| StepError::InvalidInput)?
                != shelf
            {
                continue;
            }
            for boxed in verified {
                let Ok(accepted) = open_acceptance(local, &row.thread, epoch, boxed) else {
                    continue;
                };
                if !row.path.accepts(&accepted) {
                    continue;
                }
                if let Some(facts) = &mut self.activity {
                    facts.push(ActivityFact::Recognized(boxed.body_hash()));
                }
                let candidate = AcceptanceCandidate {
                    thread_id: owner.thread,
                    found_epoch: epoch,
                    accepted,
                    root: crate::first_contact::CandidateRoot::Pending,
                };
                if self
                    .state
                    .acceptance_candidates
                    .iter()
                    .chain(&candidates)
                    .any(|old| same_acceptance_candidate(old, &candidate))
                {
                    continue;
                }
                effects.push(Self::emit(
                    NodeEvent::AcceptanceCandidate {
                        thread_id: candidate.thread_id,
                        e_b: candidate.accepted.binding.ephemeral_public,
                        conv_id: candidate.accepted.keys.conv_id,
                        found_epoch: epoch,
                    },
                    None,
                ));
                candidates.push(candidate);
            }
        }
        self.state.acceptance_candidates.extend(candidates);
        Ok(effects)
    }
}
