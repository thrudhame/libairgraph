//! Opening controls use the same intent, exact commit and placement cuts as content.
use super::*;
use crate::opening::{ContactOrigin, LocalOpening, OpeningEntry, OwnPrekey, StoredPrekey};
use airgraph_crypto::{Secret, agreement::EphemeralSecret};
use airgraph_wire::schema::{EntryBody, FateEntry, PrekeyEntry};

#[derive(Debug)]
pub(super) struct OpeningDraft {
    epoch: u64,
    erase_at: WallTime,
    settle_epochs: u64,
    private: EphemeralSecret,
}

impl Node {
    pub(super) fn validate_content_lane(&self, id: ConversationId) -> Result<(), CommandRejection> {
        let Some(opening) = self
            .state
            .conversations
            .get(&id)
            .and_then(|conv| conv.opening.as_ref())
        else {
            return Ok(());
        };
        if opening.peer.failed || matches!(opening.local, LocalOpening::Failed(_)) {
            return Err(CommandRejection::OpeningFailed);
        }
        if !matches!(opening.local, LocalOpening::Placed(_)) {
            return Err(CommandRejection::OpeningPending);
        }
        Ok(())
    }

    pub(super) fn advance_openings(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Option<Effects>, StepError> {
        let ready = self
            .state
            .conversations
            .keys()
            .copied()
            .find(|&id| self.accepter_genesis_due(id) && self.opening_can_start(id));
        let Some(conv_id) = ready else {
            return Ok(None);
        };
        self.reserve_opening(conv_id, 0, entropy).map(Some)
    }

    pub(super) fn accepter_genesis_due(&self, id: ConversationId) -> bool {
        self.state
            .conversations
            .get(&id)
            .and_then(|conv| conv.opening.as_ref())
            .is_some_and(|opening| {
                !opening.origin.is_requester()
                    && opening.reply_placed
                    && opening.local == LocalOpening::Due
                    && !opening.peer.failed
            })
    }

    pub(super) fn requester_opening_due(&self, id: ConversationId) -> bool {
        self.state
            .conversations
            .get(&id)
            .and_then(|conv| conv.opening.as_ref())
            .is_some_and(|opening| {
                opening.origin.is_requester() && opening.local == LocalOpening::Due
            })
    }

    pub(super) fn opening_can_start(&self, id: ConversationId) -> bool {
        let conv = &self.state.conversations[&id];
        let Some(opening) = &conv.opening else {
            return false;
        };
        let epoch = conv.knowledge.clock.epoch(self.current_wall());
        self.online
            && !self.state.airplane
            && !self.rejoin_pending
            && !self.scrub_pending
            && self
                .rings
                .keys()
                .any(|&ring| self.reader_pull_ring(ring).is_some())
            && opening.local == LocalOpening::Due
            && !opening.peer.failed
            && !self.publication_waits(&id)
            && self.validate_publication(id).is_ok()
            && self
                .config
                .prekey_policy
                .and_then(|policy| policy.bounds(conv.knowledge.clock, epoch))
                .is_some()
            && crate::stream::reserve_position(conv.author.as_ref().unwrap().high_water(), epoch)
                .is_some()
            && self
                .opening_refused
                .get(&id)
                .is_none_or(|&(usage, held_epoch)| {
                    self.emission_store_usage < usage
                        || epoch > held_epoch
                        || self.emission_retry.contains(&id)
                })
    }

    pub(super) fn opening_queues_publication(
        &self,
        id: ConversationId,
    ) -> Result<bool, CommandRejection> {
        let Some(opening) = self
            .state
            .conversations
            .get(&id)
            .and_then(|conv| conv.opening.as_ref())
        else {
            if self
                .state
                .acceptance_candidates
                .iter()
                .any(|row| row.accepted.keys.conv_id == id)
            {
                return Err(CommandRejection::OpeningPending);
            }
            return Ok(false);
        };
        if opening.origin.is_requester() && !opening.peer.failed {
            match opening.local {
                LocalOpening::Due => {
                    let conv = &self.state.conversations[&id];
                    let clock = conv.knowledge.clock;
                    self.config
                        .prekey_policy
                        .and_then(|policy| policy.bounds(clock, clock.epoch(self.current_wall())))
                        .ok_or(CommandRejection::PrekeyPolicyRequired)?;
                    return Ok(true);
                }
                LocalOpening::Committed(..) => return Ok(true),
                _ => {}
            }
        }
        self.validate_content_lane(id)?;
        Ok(false)
    }

    pub(super) fn reserve_opening(
        &mut self,
        conv_id: ConversationId,
        release: usize,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let conv = &self.state.conversations[&conv_id];
        let opening = conv.opening.as_ref().ok_or(StepError::InvalidInput)?;
        let epoch = conv.knowledge.clock.epoch(self.current_wall());
        let policy = self.config.prekey_policy.ok_or(StepError::InvalidInput)?;
        let (end_epoch, erase_at) = policy
            .bounds(conv.knowledge.clock, epoch)
            .ok_or(StepError::InvalidInput)?;
        let mut drafts = if let ContactOrigin::Requester { thread_id, e_b } = opening.origin {
            let row = self
                .state
                .acceptance_candidates
                .iter()
                .find(|row| {
                    row.thread_id == thread_id
                        && row.accepted.keys.conv_id == conv_id
                        && row.accepted.binding.ephemeral_public == e_b
                        && matches!(
                            row.root,
                            crate::first_contact::CandidateRoot::Settled { .. }
                        )
                })
                .ok_or(StepError::InvalidInput)?;
            vec![EntryBody::Fate(FateEntry {
                reply_entropy: *row.accepted.binding.reply_entropy.as_bytes(),
                accepter_ephemeral: e_b,
                winner: None,
                transcript_hash: row.accepted.transcript_hash,
                sig: [0; 64],
            })]
        } else {
            Vec::new()
        };
        let tx = TransactionId(
            self.state
                .transaction
                .0
                .checked_add(1)
                .ok_or(StepError::InvalidInput)?,
        );
        let conv = self
            .state
            .conversations
            .get_mut(&conv_id)
            .expect("eligible opening");
        let author = conv.author.as_mut().expect("validated author");
        let mut bytes = Zeroizing::new([0; 32]);
        entropy.fill(&mut *bytes).map_err(StepError::Entropy)?;
        let private = EphemeralSecret::from_bytes(Secret::new(*bytes));
        let certificate = author.identity.local.cert;
        let cert_digest =
            crate::identity::cert_digest(&certificate).map_err(|_| StepError::InvalidInput)?;
        let row = conv
            .knowledge
            .row(&cert_digest)
            .ok_or(StepError::InvalidInput)?;
        let prekey = EntryBody::Prekey(PrekeyEntry {
            public_key: *private.public_key().as_bytes(),
            persona_pub: certificate.persona_pub,
            generation: row.generation,
            cert_digest,
            conv_id,
            start_epoch: epoch,
            end_epoch,
            supersedes: None,
            burn: false,
            sig: [0; 64],
        });
        drafts.push(prekey);
        author
            .reserve_entries(drafts, epoch, tx)
            .map_err(|_| StepError::InvalidInput)?;
        let old_forced = conv.emission.forced;
        conv.emission.forced = old_forced.max(release);
        self.emission_retry.remove(&conv_id);
        let effect = self.persist(AfterDurable::OpeningIntent {
            conv_id,
            draft: Box::new(OpeningDraft {
                epoch,
                erase_at,
                settle_epochs: policy.settle_epochs,
                private,
            }),
        });
        if effect.is_err() {
            self.abandon_opening(conv_id);
            self.state
                .conversations
                .get_mut(&conv_id)
                .unwrap()
                .emission
                .forced = old_forced;
        } else {
            self.restored_writers.remove(&conv_id);
        }
        effect
    }

    pub(super) fn commit_opening(
        &mut self,
        conv_id: ConversationId,
        draft: OpeningDraft,
        intent: TransactionId,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let now = self.current_wall();
        let tx = TransactionId(
            self.state
                .transaction
                .0
                .checked_add(1)
                .ok_or(StepError::InvalidInput)?,
        );
        let allowed =
            self.validate_publication(conv_id).is_ok() && !self.state.airplane && self.online;
        let conv = self
            .state
            .conversations
            .get_mut(&conv_id)
            .ok_or(StepError::InvalidInput)?;
        let opening = conv.opening.as_mut().ok_or(StepError::InvalidInput)?;
        let author = conv.author.as_mut().ok_or(StepError::InvalidInput)?;
        if !allowed
            || !opening.origin.is_requester() && !opening.reply_placed
            || opening.peer.failed
            || opening.local != LocalOpening::Due
            || conv.knowledge.clock.epoch(now) != draft.epoch
        {
            self.abandon_opening(conv_id);
            return self.persist_scrub(Vec::new());
        }
        let mut controls = match author.commit_entries(
            intent,
            tx,
            &conv.knowledge,
            CommitContext {
                read_depth: self.kcontrol.read_depth(),
                timestamp: now.0.as_secs(),
                now,
                ttl: Self::ttl(),
                maximum_derive: self.config.max_derive_ahead_epochs,
            },
            entropy,
        ) {
            Ok(controls) => controls,
            Err(_) => {
                self.opening_refused
                    .insert(conv_id, (self.emission_store_usage, draft.epoch));
                self.abandon_opening(conv_id);
                return self.persist_scrub(Vec::new());
            }
        };
        let Some(EntryBody::Prekey(body)) = controls.pop() else {
            return Err(StepError::InvalidInput);
        };
        let exact = author.pending_committed().ok_or(StepError::InvalidInput)?;
        let entry = OpeningEntry {
            position: exact.position,
            entry_id: exact.entry_id,
        };
        let saved = StoredPrekey::from_genesis(body, entry.position)
            .map_err(|_| StepError::InvalidInput)?;
        conv.prekeys.own = Some(OwnPrekey {
            saved,
            private: Some(draft.private),
            erase_at: draft.erase_at,
            settle_epochs: draft.settle_epochs,
        });
        opening.local = LocalOpening::Committed(tx, entry);
        let effects = self.persist(AfterDurable::OpeningExact { conv_id });
        if effects.is_err() {
            self.abandon_opening(conv_id);
        }
        effects
    }

    pub(super) fn finish_opening_exact(
        &mut self,
        conv_id: ConversationId,
        tx: TransactionId,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let conv = self
            .state
            .conversations
            .get_mut(&conv_id)
            .ok_or(StepError::InvalidInput)?;
        let mut entry = conv
            .author
            .as_mut()
            .and_then(|author| author.place_committed(tx))
            .ok_or(StepError::InvalidInput)?;
        let erase_at = conv.prekeys.next_expiry().ok_or(StepError::InvalidInput)?;
        let requester = conv
            .opening
            .as_ref()
            .is_some_and(|opening| opening.origin.is_requester());
        if self.new_archive_boxes.is_some() {
            entry.boxed = entry.boxed.into_archive();
        }
        let read_shelf = covering_read_shelf(entry.boxed.placement())?;
        self.note_snapshot_expiry(
            erase_at.min(self.state.outbox_expiry(&entry, self.current_wall())),
        );
        self.state.outbox.push(entry);
        self.opening_refused.remove(&conv_id);
        let mut effects = Vec::new();
        if requester {
            effects.push(Self::emit(
                NodeEvent::ConversationChanged(self.conversation_state(conv_id)),
                None,
            ));
        }
        for key in self.rings.keys().copied().collect::<Vec<_>>() {
            effects.extend(self.schedule_pulls(
                key,
                PullScope::BeforeWrite(read_shelf),
                entropy,
            )?);
        }
        Ok(effects)
    }

    fn abandon_opening(&mut self, conv_id: ConversationId) {
        let conv = self
            .state
            .conversations
            .get_mut(&conv_id)
            .expect("pending opening");
        conv.author
            .as_mut()
            .expect("opening author")
            .abandon_uncommitted();
        conv.opening.as_mut().expect("opening phase").local = LocalOpening::Due;
        conv.prekeys.own = None;
    }

    pub(super) fn refuse_opening_exact(&mut self) -> Result<Effects, StepError> {
        let Some((_, AfterDurable::OpeningExact { conv_id })) = self.pending.take() else {
            return Err(StepError::InvalidInput);
        };
        let epoch = self.state.conversations[&conv_id]
            .knowledge
            .clock
            .epoch(self.current_wall());
        self.opening_refused
            .insert(conv_id, (self.emission_store_usage, epoch));
        self.abandon_opening(conv_id);
        let blocked = self
            .requester_opening_due(conv_id)
            .then(|| Self::emit(NodeEvent::EmissionBlocked { conv_id }, None));
        self.persist_scrub(blocked.into_iter().collect())
    }
}
