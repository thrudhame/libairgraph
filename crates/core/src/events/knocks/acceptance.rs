use super::*;
use crate::first_contact::accept::{AcceptError, BuiltAcceptance, build_acceptance};
use crate::first_contact::{AcceptedKnock, ReplyDrop};
use crate::identity::WriterRow;
use crate::opening::{ContactOrigin, first_contact_epoch};
use crate::recovery::Conversation;

type Edition = ([u8; 32], u64);

pub(in crate::events) struct PendingAcceptance {
    edition: Edition,
    built: Option<BuiltAcceptance>,
}

impl std::fmt::Debug for PendingAcceptance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAcceptance").finish_non_exhaustive()
    }
}

impl PendingAcceptance {
    pub(in crate::events) fn installing_thread(&self) -> Option<[u8; 32]> {
        self.built.as_ref().map(|_| self.edition.0)
    }
}

#[derive(Debug)]
pub(in crate::events) struct PendingPlacement {
    edition: Edition,
    holding: HeldBox,
    new: bool,
    first_placement: bool,
}

impl PendingPlacement {
    pub(in crate::events) fn new_holding(&self) -> Option<&HeldBox> {
        self.new.then_some(&self.holding)
    }
}

fn accept_error(error: AcceptError) -> StepError {
    match error {
        AcceptError::Crypto(CryptoError::Entropy) => StepError::Entropy(EntropyError::Unavailable),
        _ => StepError::CommandRejected(CommandRejection::AcceptanceRejected),
    }
}

fn live_drop(row: &AcceptedKnock, epoch: u64, now: WallTime) -> Option<&ReplyDrop> {
    let (&latest, drop) = row.drops().last_key_value()?;
    (latest == epoch && now >= drop.sealed_at && now < row.reanswer_until).then_some(drop)
}

impl Node {
    fn acceptance_gate_current(&self, context: GenerationContext) -> bool {
        self.rings
            .get(&context.ring)
            .is_some_and(|work| work.ring.phase() == RingPhase::Ready && work.ring.accepts(context))
    }

    fn reply_drop<'a>(
        &self,
        row: &'a AcceptedKnock,
        epoch: u64,
        now: WallTime,
    ) -> Option<&'a ReplyDrop> {
        let inbound = self
            .state
            .inbound_knocks
            .iter()
            .find(|thread| thread.opened.keys.thread_id == row.thread_id)?;
        if inbound.latest_admitted_epoch > epoch {
            return None;
        }
        live_drop(row, epoch, now)
    }

    pub(in crate::events) fn accept_knock(
        &mut self,
        thread_id: [u8; 32],
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if self
            .state
            .accepted_knocks
            .iter()
            .any(|row| row.thread_id == thread_id)
        {
            return Ok(Vec::new());
        }
        let thread = self
            .state
            .inbound_knocks
            .iter()
            .find(|row| row.opened.keys.thread_id == thread_id)
            .ok_or(StepError::CommandRejected(
                CommandRejection::UnknownKnockThread,
            ))?;
        let now = self.current_wall();
        let epoch = Self::network_epoch(self.last_clock);
        if now >= thread.accept_until() {
            return Err(StepError::CommandRejected(
                CommandRejection::KnockLifetimeOver,
            ));
        }
        if epoch < thread.latest_admitted_epoch || now < thread.received {
            return Err(StepError::CommandRejected(
                CommandRejection::AcceptanceRejected,
            ));
        }
        let hours = thread.opened.offer.terms.epoch_hours;
        let epoch0 = first_contact_epoch(epoch, hours).ok_or(StepError::CommandRejected(
            CommandRejection::UnsupportedContactEpoch,
        ))?;
        let clock =
            crate::clock::FamilyClock::new(hours, v0::MIN_EPOCH_HOURS, v0::NETWORK_EPOCH_HOURS)
                .ok_or(StepError::CommandRejected(
                    CommandRejection::UnsupportedContactEpoch,
                ))?;
        if self
            .config
            .prekey_policy
            .and_then(|policy| policy.bounds(clock, clock.epoch(now)))
            .is_none()
        {
            return Err(StepError::CommandRejected(
                CommandRejection::PrekeyPolicyRequired,
            ));
        }
        let local = self
            .state
            .self_identity
            .as_ref()
            .ok_or(StepError::InvalidInput)?;
        let built = build_acceptance(
            local,
            &thread.opened,
            |stream_index| {
                vec![WriterRow {
                    card: local.card(),
                    generation: 1,
                    cert: local.local().cert,
                    stream_index,
                    status: 0,
                    tip: None,
                }]
            },
            entropy,
        )
        .map_err(accept_error)?;
        let boxed = built
            .recordable()
            .seal_drop(
                &thread.opened.keys,
                epoch,
                self.kcontrol.read_depth() + 1,
                entropy,
            )
            .map_err(accept_error)?;
        let row = AcceptedKnock::new(thread, local, built.recordable(), now, boxed)
            .map_err(accept_error)?;
        let conv = Conversation::from_first_contact(
            &thread.opened.offer,
            &row.accepted,
            local,
            ContactOrigin::Accepter { thread_id },
            epoch0,
        )
        .map_err(|_| StepError::CommandRejected(CommandRejection::AcceptanceRejected))?;
        let conv_id = conv.knowledge.conv_id;
        if self.state.conversations.contains_key(&conv_id) {
            return Err(StepError::CommandRejected(
                CommandRejection::AcceptanceRejected,
            ));
        }
        self.note_snapshot_expiry(row.reanswer_until);
        self.state.conversations.insert(conv_id, conv);
        self.state.accepted_knocks.push(row);
        let work = PendingAcceptance {
            edition: (thread_id, epoch),
            built: Some(built),
        };
        let result = self.persist(AfterDurable::AcceptanceRecorded(Box::new(work)));
        if result.is_err() {
            self.state.accepted_knocks.pop();
            self.state.conversations.remove(&conv_id);
        }
        result
    }

    pub(in crate::events) fn pending_reply_shelves(&self) -> Result<BTreeSet<Shelf>, StepError> {
        let epoch = Self::network_epoch(self.last_clock);
        let now = self.current_wall();
        self.state
            .accepted_knocks
            .iter()
            .filter_map(|row| self.reply_drop(row, epoch, now))
            .filter(|drop| drop.placement_pending)
            .map(|drop| covering_read_shelf(drop.boxed.placement()))
            .collect()
    }

    pub(in crate::events) fn collect_ready_acceptances(&mut self) {
        let epoch = Self::network_epoch(self.last_clock);
        let now = self.current_wall();
        let ready: Vec<_> = self
            .state
            .accepted_knocks
            .iter()
            .filter_map(|row| {
                let edition = (row.thread_id, epoch);
                let drop = self
                    .reply_drop(row, epoch, now)
                    .filter(|drop| drop.placement_pending)?;
                let read = covering_read_shelf(drop.boxed.placement()).ok()?;
                let gate = self.write_gate(read)?;
                if self.acceptance_write_gates.get(&edition) == Some(&gate) {
                    return None;
                }
                let context = self.pulls[&gate].pull.context;
                self.acceptance_gate_current(context)
                    .then_some((edition, gate, context))
            })
            .collect();
        for (edition, gate, context) in ready {
            self.acceptance_write_gates.insert(edition, gate);
            self.acceptance_ready.insert(edition, context);
        }
    }

    pub(in crate::events) fn finish_acceptance_record(
        &mut self,
        work: PendingAcceptance,
        receipt: AcceptanceReceipt,
    ) -> Result<(), StepError> {
        if let Some(built) = work.built {
            drop(built.recorded(receipt));
        }
        let epoch = Self::network_epoch(self.last_clock);
        let now = self.current_wall();
        let archive = self.new_archive_boxes.is_some();
        if let Some(row) = self
            .state
            .accepted_knocks
            .iter_mut()
            .find(|row| row.thread_id == work.edition.0)
            && let Some(drop) = row.drop_mut(work.edition.1)
        {
            if archive {
                drop.boxed = drop.boxed.archive_descriptor();
            }
            if row.reanswer_until > now && work.edition.1 == epoch {
                let drop = &row.drops()[&epoch];
                self.acceptance_pulls
                    .insert(covering_read_shelf(drop.boxed.placement())?);
            }
        }
        Ok(())
    }

    pub(in crate::events) fn repeat_accepted_knock(
        &mut self,
        id: [u8; 32],
        epoch: u64,
    ) -> Result<bool, StepError> {
        let now = self.current_wall();
        let Some(row) = self
            .state
            .accepted_knocks
            .iter_mut()
            .find(|row| row.thread_id == id)
        else {
            return Ok(false);
        };
        if !row.cached()
            || now >= row.reanswer_until
            || row
                .drops()
                .last_key_value()
                .is_some_and(|(&latest, _)| epoch < latest)
        {
            return Ok(false);
        }
        self.acceptance_refused.remove(&(id, epoch));
        if let Some(drop) = row.drop_mut(epoch) {
            let shelf = covering_read_shelf(drop.boxed.placement())?;
            if !drop.placement_pending
                && !self
                    .tenants
                    .get(&shelf)
                    .is_some_and(|t| t.holds_exact(&drop.boxed))
            {
                drop.placement_pending = true;
                self.acceptance_write_gates.remove(&(id, epoch));
                self.acceptance_pulls.insert(shelf);
                return Ok(true);
            }
            if drop.placement_pending {
                self.acceptance_pulls.insert(shelf);
            }
        }
        Ok(false)
    }

    pub(in crate::events) fn advance_acceptances(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if !self.online || self.state.airplane || self.rejoin_pending || self.scrub_pending {
            return Ok(Vec::new());
        }
        let rings: Vec<_> = self
            .rings
            .keys()
            .copied()
            .filter(|&key| self.reader_pull_ring(key).is_some())
            .collect();
        if rings.is_empty() {
            return Ok(Vec::new());
        }
        let epoch = Self::network_epoch(self.last_clock);
        if let Some(effects) = self.reseal_admitted_acceptance(epoch, entropy)? {
            return Ok(effects);
        }
        let mut effects = Vec::new();
        let pending = self.pending_reply_shelves()?;
        for shelf in std::mem::take(&mut self.acceptance_pulls) {
            if pending.contains(&shelf) {
                for &key in &rings {
                    effects.extend(self.schedule_pulls(
                        key,
                        PullScope::BeforeWrite(shelf),
                        entropy,
                    )?);
                }
            }
        }
        while let Some((edition, context)) = self.acceptance_ready.pop_first() {
            if edition.1 == epoch
                && self.acceptance_gate_current(context)
                && let Some(persist) = self.checkpoint_acceptance_placement(edition)?
            {
                effects.extend(persist);
                break;
            }
        }
        Ok(effects)
    }

    fn reseal_admitted_acceptance(
        &mut self,
        epoch: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<Option<Effects>, StepError> {
        let now = self.current_wall();
        for row in &mut self.state.accepted_knocks {
            let edition = (row.thread_id, epoch);
            if !row.cached()
                || now >= row.reanswer_until
                || row
                    .drops()
                    .last_key_value()
                    .is_some_and(|(&last, _)| epoch <= last)
                || self.acceptance_refused.contains(&edition)
            {
                continue;
            }
            let Some(inbound) = self.state.inbound_knocks.iter().find(|thread| {
                thread.opened.keys.thread_id == edition.0 && thread.latest_admitted_epoch == epoch
            }) else {
                continue;
            };
            let boxed = row
                .seal_drop(
                    &inbound.opened,
                    epoch,
                    self.kcontrol.read_depth() + 1,
                    entropy,
                )
                .map_err(accept_error)?;
            row.add_drop(ReplyDrop {
                boxed,
                sealed_at: WallTime(Duration::from_secs(now.0.as_secs())),
                placement_pending: true,
            })
            .map_err(accept_error)?;
            let result = self.persist(AfterDurable::AcceptanceRecorded(Box::new(
                PendingAcceptance {
                    edition,
                    built: None,
                },
            )));
            if result.is_err() {
                self.rollback_reseal(edition);
            }
            return result.map(Some);
        }
        Ok(None)
    }

    fn checkpoint_acceptance_placement(
        &mut self,
        edition: Edition,
    ) -> Result<Option<Effects>, StepError> {
        let now = self.current_wall();
        let Some(index) = self
            .state
            .accepted_knocks
            .iter()
            .position(|row| row.thread_id == edition.0)
        else {
            return Ok(None);
        };
        if self
            .reply_drop(&self.state.accepted_knocks[index], edition.1, now)
            .is_none_or(|drop| !drop.placement_pending)
        {
            return Ok(None);
        }
        let row = &mut self.state.accepted_knocks[index];
        let conv_id = row.accepted.keys.conv_id;
        let drop = row.drop_mut(edition.1).expect("current drop");
        let shelf = covering_read_shelf(drop.boxed.placement())?;
        let tenant = self.tenants.get(&shelf).ok_or(StepError::InvalidInput)?;
        let new = !tenant.holds_exact(&drop.boxed);
        if new && drop.boxed.byte_len() > tenant.available_bytes() {
            return Ok(None);
        }
        let holding = (shelf, drop.boxed.clone(), drop.sealed_at);
        let opening = self
            .state
            .conversations
            .get_mut(&conv_id)
            .and_then(|conv| conv.opening.as_mut())
            .ok_or(StepError::InvalidInput)?;
        let first_placement = !std::mem::replace(&mut opening.reply_placed, true);
        drop.placement_pending = false;
        let inline = self.new_archive_boxes.is_none();
        if new {
            if let Some(uploads) = &mut self.new_archive_boxes {
                uploads.push(holding.clone());
            } else {
                self.state.held.push(holding.clone());
            }
        }
        let result = self.persist(AfterDurable::AcceptancePlaced(Box::new(PendingPlacement {
            edition,
            holding,
            new,
            first_placement,
        })));
        if new && inline {
            self.state.held.pop();
        }
        if result.is_err() {
            self.mark_reply_pending(edition, first_placement);
        }
        result.map(Some)
    }

    pub(in crate::events) fn finish_acceptance_placement(
        &mut self,
        work: PendingPlacement,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let (shelf, boxed, received) = work.holding;
        let mut effects = Vec::new();
        let paid = boxed.placement();
        if work.new && !crate::clock::receipt_expired(received, Self::ttl(), self.current_wall()) {
            let boxed = self.holding(&boxed);
            let id = boxed.id();
            let merged = self.merge_tenant(shelf, vec![boxed.clone()], received);
            if merged.new_boxes != 1 || merged.rejected != 0 {
                return Err(StepError::InvalidInput);
            }
            activity::created(&mut self.activity, shelf, &boxed);
            self.hold_box((shelf, boxed, received));
            self.withhold_merge(shelf, &[id], entropy)?;
            effects.extend(self.cascade_merge(shelf, merged.new_boxes, true, entropy)?);
        }
        if self.online
            && !self.state.airplane
            && !self.rejoin_pending
            && work.edition.1 == Self::network_epoch(self.last_clock)
            && self
                .tenants
                .get(&shelf)
                .is_some_and(|tenant| tenant.holds_exact(&boxed))
        {
            effects.extend(self.ensure_write_ladder_for_custody([paid].into(), entropy)?);
        }
        Ok(effects)
    }

    fn mark_reply_pending(&mut self, edition: Edition, first_placement: bool) {
        if let Some(row) = self
            .state
            .accepted_knocks
            .iter_mut()
            .find(|row| row.thread_id == edition.0)
        {
            if let Some(drop) = row.drop_mut(edition.1) {
                drop.placement_pending = true;
            }
            if first_placement {
                self.state
                    .conversations
                    .get_mut(&row.accepted.keys.conv_id)
                    .and_then(|conv| conv.opening.as_mut())
                    .expect("linked opening")
                    .reply_placed = false;
            }
        }
    }

    fn rollback_reseal(&mut self, edition: Edition) {
        if let Some(row) = self
            .state
            .accepted_knocks
            .iter_mut()
            .find(|row| row.thread_id == edition.0)
        {
            row.forget_uncommitted_drop(edition.1);
        }
    }

    pub(in crate::events) fn refuse_acceptance(
        &mut self,
        after: AfterDurable,
    ) -> Result<Effects, StepError> {
        match after {
            AfterDurable::AcceptancePlaced(work) => {
                self.mark_reply_pending(work.edition, work.first_placement)
            }
            AfterDurable::AcceptanceRecorded(work) if work.built.is_some() => {
                let removed = self
                    .state
                    .accepted_knocks
                    .iter()
                    .position(|row| row.thread_id == work.edition.0)
                    .ok_or(StepError::InvalidInput)?;
                let row = self.state.accepted_knocks.remove(removed);
                self.state.conversations.remove(&row.accepted.keys.conv_id);
                return Err(StepError::CommandRejected(CommandRejection::AcceptanceFull));
            }
            AfterDurable::AcceptanceRecorded(work) => {
                self.rollback_reseal(work.edition);
                self.acceptance_refused.insert(work.edition);
            }
            _ => return Err(StepError::InvalidInput),
        }
        Ok(Vec::new())
    }
}
