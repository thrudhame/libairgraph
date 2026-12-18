//! The writer's unsigned queue and the receipt boundaries that consume it.
use super::*;

impl Node {
    pub(super) fn set_emission_policy(
        &mut self,
        conv_id: ConversationId,
        policy: EmissionPolicy,
    ) -> Result<Effects, StepError> {
        self.validate_publication(conv_id)
            .map_err(StepError::CommandRejected)?;
        let queue = &mut self.state.conversations.get_mut(&conv_id).unwrap().emission;
        if queue.policy == policy {
            return Ok(Vec::new());
        }
        let old = std::mem::replace(&mut queue.policy, policy);
        let result = self.persist(AfterDurable::Effects(Vec::new()));
        if result.is_err() {
            self.state
                .conversations
                .get_mut(&conv_id)
                .unwrap()
                .emission
                .policy = old;
        }
        result
    }

    pub(super) fn flush_emission(&mut self, conv_id: ConversationId) -> Result<Effects, StepError> {
        self.validate_publication(conv_id)
            .map_err(StepError::CommandRejected)?;
        let queue = &mut self.state.conversations.get_mut(&conv_id).unwrap().emission;
        if queue.items.is_empty() {
            return Ok(Vec::new());
        }
        self.emission_retry.insert(conv_id);
        let old = std::mem::replace(&mut queue.forced, queue.items.len());
        let result = self.persist(AfterDurable::Effects(Vec::new()));
        if result.is_err() {
            self.state
                .conversations
                .get_mut(&conv_id)
                .unwrap()
                .emission
                .forced = old;
            self.emission_retry.remove(&conv_id);
        }
        result
    }

    pub(super) fn enqueue_emission(
        &mut self,
        publication: Publication,
        payload: Zeroizing<Vec<u8>>,
    ) -> Result<Effects, StepError> {
        let conv_id = publication.conv_id;
        let wall = self.current_wall();
        let conv = self.state.conversations.get_mut(&conv_id).unwrap();
        if publication
            .key
            .is_some_and(|key| conv.emission.items.iter().any(|item| item.key == Some(key)))
        {
            self.wait_for_emission_key(publication);
            return Ok(Vec::new());
        }
        let author = conv.author.as_ref().unwrap();
        let fits = if conv.emission.policy == EmissionPolicy::Now
            && let Some(opening) = &conv.opening
            && opening.origin.is_requester()
            && !matches!(opening.local, crate::opening::LocalOpening::Placed(_))
        {
            let controls = if opening.local == crate::opening::LocalOpening::Due {
                2
            } else {
                0
            };
            author.fits_after_opening(
                conv_id,
                conv.knowledge.clock.epoch(wall),
                wall,
                self.kcontrol.read_depth(),
                controls,
                &payload,
            )
        } else {
            author.can_queue(&payload)
        };
        match fits {
            Ok(true) => {}
            Ok(false) | Err(AuthorError::Size) => {
                return publication
                    .rejected(CommandRejection::CommitPublication(AuthorError::Size));
            }
            Err(error) => return publication.rejected(CommandRejection::CommitPublication(error)),
        }
        conv.emission.items.push_back(QueuedEmission {
            key: publication.key,
            wall,
            payload,
        });
        let result = self.persist(AfterDurable::EmissionEnqueue(publication));
        if result.is_err() {
            self.state
                .conversations
                .get_mut(&conv_id)
                .unwrap()
                .emission
                .items
                .pop_back();
        }
        result
    }

    pub(super) fn wait_for_emission_key(&mut self, publication: Publication) {
        if let Some(key) = publication.key {
            self.emission_waiters
                .entry((publication.conv_id, key))
                .or_default()
                .push(publication);
        }
    }

    fn emission_can_try(&self, id: &ConversationId, blocked_at: Option<u64>) -> bool {
        blocked_at.is_none_or(|bytes| self.emission_store_usage < bytes)
            || self.emission_retry.contains(id)
    }

    pub(super) fn ready_emission(&self) -> Result<Option<EmissionRelease>, StepError> {
        let now = self.current_wall();
        for &conv_id in &self.emission_active {
            let conv = &self.state.conversations[&conv_id];
            let queue = &conv.emission;
            if queue.items.is_empty()
                || !self.emission_can_try(&conv_id, queue.blocked_at)
                || self.publication_waits(&conv_id)
                || self.validate_publication(conv_id).is_err()
                || !self.emission_release_allowed(conv_id)
            {
                continue;
            }
            let len = queue.items.len();
            let timed = queue.deadline().is_some_and(|at| at <= now);
            let due = if queue.forced > 0 {
                queue.forced
            } else {
                match queue.policy {
                    EmissionPolicy::Now => len,
                    EmissionPolicy::Quiet { .. } if timed => len,
                    EmissionPolicy::Quiet { .. } => continue,
                    EmissionPolicy::Batch { max_entries, .. } if len >= max_entries => max_entries,
                    EmissionPolicy::Batch { .. } if timed => len,
                    EmissionPolicy::Batch { .. } => 0,
                }
            };
            let epoch = conv.knowledge.clock.epoch(now);
            let author = conv.author.as_ref().unwrap();
            let inspected = if due == 0 { len } else { due };
            let count = match author.fitting_prefix(
                conv_id,
                epoch,
                now,
                self.kcontrol.read_depth(),
                queue
                    .items
                    .iter()
                    .take(inspected)
                    .map(|item| item.payload.as_slice()),
            ) {
                Ok(count) => count,
                Err(AuthorError::Position) => continue, // Calendar advances the conversation epoch.
                Err(_) => return Err(StepError::InvalidInput),
            };
            if count == 0 {
                if conv.opening.is_some() {
                    continue;
                }
                return Err(StepError::InvalidInput);
            }
            if due != 0 || count < len {
                return Ok(Some(EmissionRelease {
                    conv_id,
                    count,
                    target: due.max(count),
                    epoch,
                    wall: now,
                    usage: self.emission_store_usage,
                    blocked_at: queue.blocked_at,
                }));
            }
        }
        Ok(None)
    }

    pub(super) fn schedule_emission(&mut self) -> Result<Effects, StepError> {
        let now = self.current_wall();
        let next = self
            .emission_active
            .iter()
            .filter_map(|id| {
                let conv = &self.state.conversations[id];
                let due = conv.emission.deadline()?;
                if self.publication_waits(id)
                    || self.validate_publication(*id).is_err()
                    || !self.emission_release_allowed(*id)
                    || !self.emission_can_try(id, conv.emission.blocked_at)
                {
                    return None;
                }
                (due > now).then_some(due)
            })
            .min();
        if let Some(deadline) = self.emission_deadline
            && self.deadlines.contains_key(&deadline.token)
            && next.map(DeadlineAt::Calendar) == Some(deadline.at)
        {
            return Ok(Vec::new());
        }
        let mut effects = Vec::new();
        if let Some(deadline) = self.emission_deadline.take()
            && self.deadlines.remove(&deadline.token).is_some()
        {
            effects.push(Effect::CancelDeadline(deadline.token));
        }
        if let Some(next) = next {
            let deadline = self.arm_at(
                DeadlineScope::Node,
                DeadlineAt::Calendar(next),
                Task::Emission,
            )?;
            self.emission_deadline = Some(deadline);
            effects.push(Effect::ArmDeadline(deadline));
        }
        Ok(effects)
    }

    pub(super) fn reserve_emission(
        &mut self,
        release: EmissionRelease,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let conv_id = release.conv_id;
        if self.requester_opening_due(conv_id) {
            return self.reserve_opening(conv_id, release.target, entropy);
        }
        let transaction = TransactionId(
            self.state
                .transaction
                .0
                .checked_add(1)
                .ok_or(StepError::InvalidInput)?,
        );
        let conv = self.state.conversations.get_mut(&conv_id).unwrap();
        let author = conv.author.as_mut().unwrap();
        let payloads = conv
            .emission
            .items
            .iter()
            .take(release.count)
            .map(|item| item.payload.clone())
            .collect();
        author
            .reserve_batch(payloads, release.epoch, transaction)
            .map_err(|_| StepError::InvalidInput)?;
        conv.emission.forced = conv.emission.forced.max(release.target);
        self.emission_retry.remove(&conv_id);
        if self
            .state
            .certificate_burns
            .requires_membership_heal(&conv.knowledge)
        {
            self.state.membership_heals_armed.insert(conv_id);
        }
        let effects = self.persist(AfterDurable::EmissionIntent(release));
        if effects.is_ok() {
            self.restored_writers.remove(&conv_id);
        } else {
            self.state
                .conversations
                .get_mut(&conv_id)
                .unwrap()
                .author
                .as_mut()
                .unwrap()
                .abandon_uncommitted();
        }
        effects
    }

    fn emission_release_allowed(&self, id: ConversationId) -> bool {
        if self.requester_opening_due(id) {
            self.opening_can_start(id)
        } else {
            self.validate_content_lane(id).is_ok()
        }
    }

    pub(super) fn commit_emission(
        &mut self,
        release: EmissionRelease,
        intent: TransactionId,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let now = self.current_wall();
        let transaction = TransactionId(
            self.state
                .transaction
                .0
                .checked_add(1)
                .ok_or(StepError::InvalidInput)?,
        );
        let conv = self.state.conversations.get_mut(&release.conv_id).unwrap();
        let author = conv.author.as_mut().unwrap();
        if conv.knowledge.clock.epoch(now) != release.epoch {
            author.abandon_uncommitted();
            return self.persist_scrub(Vec::new());
        }
        author
            .commit_entry(
                intent,
                transaction,
                &conv.knowledge,
                CommitContext {
                    read_depth: self.kcontrol.read_depth(),
                    timestamp: release.wall.0.as_secs(),
                    now,
                    ttl: Self::ttl(),
                    maximum_derive: self.config.max_derive_ahead_epochs,
                },
                entropy,
            )
            .map_err(|_| StepError::InvalidInput)?;
        debug_assert!(self.emission_drained.is_empty());
        self.emission_drained
            .extend(conv.emission.items.drain(..release.count));
        conv.emission.forced -= release.count;
        conv.emission.blocked_at = None;
        let exact = author.pending_committed().ok_or(StepError::InvalidInput)?;
        let results: Vec<_> = self
            .emission_drained
            .iter()
            .zip(exact.members())
            .filter_map(|(item, (position, entry_id))| {
                item.key
                    .map(|key| (key, PublicationResult { position, entry_id }))
            })
            .collect();
        for (key, result) in results {
            conv.record_publication(key, result);
        }
        let conv_id = release.conv_id;
        let blocked_at = release.blocked_at;
        let effects = self.persist(AfterDurable::EmissionExact(release));
        if effects.is_err() {
            self.restore_emission_prefix(conv_id, blocked_at);
        }
        effects
    }

    fn restore_emission_prefix(&mut self, conv_id: ConversationId, blocked_at: Option<u64>) {
        let conv = self.state.conversations.get_mut(&conv_id).unwrap();
        conv.emission.forced += self.emission_drained.len();
        for item in self.emission_drained.drain(..).rev() {
            if let Some(key) = item.key {
                conv.undo_publication(key);
            }
            conv.emission.items.push_front(item);
        }
        conv.emission.blocked_at = blocked_at;
        conv.author.as_mut().unwrap().abandon_uncommitted();
    }

    pub(super) fn refuse_emission(&mut self, id: TransactionId) -> Result<Effects, StepError> {
        if self.archive_checkpoint.is_some()
            || self.pending.as_ref().is_none_or(|(token, _)| *token != id)
        {
            return Err(StepError::InvalidInput);
        }
        let (_, after) = self.pending.take().unwrap();
        match after {
            AfterDurable::EmissionEnqueue(publication) => {
                let queue = &mut self
                    .state
                    .conversations
                    .get_mut(&publication.conv_id)
                    .unwrap()
                    .emission;
                queue.items.pop_back().ok_or(StepError::InvalidInput)?;
                Ok(vec![Self::emit(
                    NodeEvent::PublishFull {
                        conv_id: publication.conv_id,
                    },
                    Some(publication.command),
                )])
            }
            AfterDurable::EmissionExact(release) => {
                self.restore_emission_prefix(release.conv_id, Some(release.usage));
                let effects = release
                    .blocked_at
                    .is_none()
                    .then(|| {
                        Self::emit(
                            NodeEvent::EmissionBlocked {
                                conv_id: release.conv_id,
                            },
                            None,
                        )
                    })
                    .into_iter()
                    .collect();
                self.persist_scrub(effects)
            }
            _ => Err(StepError::InvalidInput),
        }
    }

    pub(super) fn finish_emission(
        &mut self,
        release: EmissionRelease,
        transaction: TransactionId,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let conv = self.state.conversations.get_mut(&release.conv_id).unwrap();
        let mut entry = conv
            .author
            .as_mut()
            .and_then(|author| author.place_committed(transaction))
            .ok_or(StepError::InvalidInput)?;
        if self.new_archive_boxes.is_some() {
            entry.boxed = entry.boxed.into_archive();
        }
        let mut effects = Vec::new();
        for key in self.emission_drained.drain(..).filter_map(|item| item.key) {
            let result = conv
                .publication_result(key)
                .ok_or(StepError::InvalidInput)?;
            for waiter in self
                .emission_waiters
                .remove(&(release.conv_id, key))
                .into_iter()
                .flatten()
            {
                effects.push(waiter.committed(key, result));
            }
        }
        if conv.emission.items.is_empty() {
            self.emission_active.remove(&release.conv_id);
        }
        let read_shelf = covering_read_shelf(entry.boxed.placement())?;
        self.note_snapshot_expiry(self.state.outbox_expiry(&entry, self.current_wall()));
        self.state.outbox.push(entry);
        let rings: Vec<_> = self.rings.keys().copied().collect();
        for key in rings {
            effects.extend(self.schedule_pulls(
                key,
                PullScope::BeforeWrite(read_shelf),
                entropy,
            )?);
        }
        Ok(effects)
    }
}
