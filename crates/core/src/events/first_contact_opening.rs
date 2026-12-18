//! Ties the durable first-contact records to installed stream state.
use super::*;
use crate::first_contact::CandidateRoot;
use crate::first_contact::accept::OpenedAcceptance;
use crate::opening::{
    ContactOrigin, LocalOpening, Opening, OpeningEntry, OpeningPredecessor, StoredPrekey,
    first_contact_epoch,
};
use crate::recovery::Conversation;
use airgraph_wire::schema::EntryBody;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationCapability {
    Listener,
    WaitingForRoot,
    Undesignated,
    GenesisPending,
    Writable,
    OpeningFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationState {
    pub conv_id: [u8; 32],
    pub capability: ConversationCapability,
    pub peer_proven: bool,
    pub peer_genesis: bool,
}

impl ConversationState {
    pub(super) fn installed(conv: &Conversation) -> Self {
        use ConversationCapability::*;
        let conv_id = conv.knowledge.conv_id;
        let Some(opening) = &conv.opening else {
            let capability = if conv.author.is_some() {
                Writable
            } else {
                Listener
            };
            return Self {
                conv_id,
                capability,
                peer_proven: false,
                peer_genesis: false,
            };
        };
        let capability = match opening.local {
            _ if opening.peer.failed => OpeningFailed,
            LocalOpening::Failed(_) => OpeningFailed,
            LocalOpening::Placed(_) => Writable,
            LocalOpening::Due if opening.origin.is_requester() => Undesignated,
            LocalOpening::Due | LocalOpening::Committed(..) => GenesisPending,
        };
        let peer_genesis = opening.peer.genesis.is_some();
        let peer_proven = if opening.origin.is_requester() {
            peer_genesis
        } else {
            opening.peer.fate.is_some()
        };
        Self {
            conv_id,
            capability,
            peer_proven,
            peer_genesis,
        }
    }

    pub(super) fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.conv_id),
            Value::Uint(u64::from(self.capability as u8)),
            Value::Bool(self.peer_proven),
            Value::Bool(self.peer_genesis),
        ])
    }

    pub(super) fn parse(value: &Value) -> Result<Self, StepError> {
        let bad = |_| StepError::InvalidInput;
        let fields = tuple(value, 4).map_err(bad)?;
        let capability = match fields[1].uint().map_err(bad)? {
            0 => ConversationCapability::Listener,
            1 => ConversationCapability::WaitingForRoot,
            2 => ConversationCapability::Undesignated,
            3 => ConversationCapability::GenesisPending,
            4 => ConversationCapability::Writable,
            5 => ConversationCapability::OpeningFailed,
            _ => return Err(StepError::InvalidInput),
        };
        let (Value::Bool(peer_proven), Value::Bool(peer_genesis)) = (&fields[2], &fields[3]) else {
            return Err(StepError::InvalidInput);
        };
        Ok(Self {
            conv_id: fields[0].fixed().map_err(bad)?,
            capability,
            peer_proven: *peer_proven,
            peer_genesis: *peer_genesis,
        })
    }
}

impl Node {
    pub(super) fn observe_contact_epoch(&mut self) {
        let epoch = Self::network_epoch(self.last_clock);
        for thread in &mut self.state.outbound_knocks {
            if !thread.window_closed || !thread.crossed_epoch {
                self.scrub_pending |= thread.observe_epoch(epoch);
            }
        }
    }

    pub(super) fn install_candidate(&mut self) -> Result<Option<Effects>, StepError> {
        let Some(local) = &self.state.self_identity else {
            return Ok(None);
        };
        let now = Self::network_epoch(self.last_clock);
        for (index, candidate) in self.state.acceptance_candidates.iter().enumerate() {
            if candidate.root != CandidateRoot::Pending
                || self
                    .state
                    .conversations
                    .contains_key(&candidate.accepted.keys.conv_id)
            {
                continue;
            }
            let Some(outbound) = self
                .state
                .outbound_knocks
                .iter()
                .find(|thread| thread.thread.keys.thread_id == candidate.thread_id)
            else {
                continue;
            };
            let posted = candidate.found_epoch;
            if outbound.crossed_epoch
                || outbound.posted_epochs.len() != 1
                || !outbound.posted_epochs.contains(&posted)
                || now != posted
            {
                continue;
            }
            let offer = &outbound.thread.offer;
            let Some(epoch0) = first_contact_epoch(posted, offer.terms.epoch_hours) else {
                continue;
            };
            let origin = ContactOrigin::Requester {
                thread_id: candidate.thread_id,
                e_b: candidate.accepted.binding.ephemeral_public,
            };
            let Ok(conv) =
                Conversation::from_first_contact(offer, &candidate.accepted, local, origin, epoch0)
            else {
                continue;
            };
            let id = conv.knowledge.conv_id;
            self.state.conversations.insert(id, conv);
            self.state.acceptance_candidates[index].root = CandidateRoot::Settled {
                epoch0,
                witness: None,
            };
            let result = self.persist(AfterDurable::CandidateInstalled(id));
            if result.is_err() {
                self.state.conversations.remove(&id);
                self.state.acceptance_candidates[index].root = CandidateRoot::Pending;
            }
            return result.map(Some);
        }
        Ok(None)
    }

    pub(super) fn finish_contact_install(
        &mut self,
        id: ConversationId,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let mut effects = vec![Self::emit(
            NodeEvent::ConversationChanged(self.conversation_state(id)),
            None,
        )];
        self.stage_retained_entries(true, Some(id), read)?;
        effects.extend(self.schedule_open_entries()?);
        for ring in self.rings.keys().copied().collect::<Vec<_>>() {
            effects.extend(self.schedule_pulls(ring, PullScope::RejoinReaders, entropy)?);
        }
        Ok(effects)
    }

    pub(super) fn conversation_state(&self, conv_id: ConversationId) -> ConversationState {
        use ConversationCapability::*;
        let Some(conv) = self.state.conversations.get(&conv_id) else {
            return ConversationState {
                conv_id,
                capability: WaitingForRoot,
                peer_proven: false,
                peer_genesis: false,
            };
        };
        let mut state = ConversationState::installed(conv);
        if conv.opening.is_some() && self.validate_publication(conv_id).is_err() {
            state.capability = OpeningFailed;
        }
        state
    }

    pub(super) fn conversation_states(&self) -> Vec<ConversationState> {
        let ids: BTreeSet<_> = self
            .state
            .conversations
            .keys()
            .copied()
            .chain(
                self.state
                    .acceptance_candidates
                    .iter()
                    .map(|candidate| candidate.accepted.keys.conv_id),
            )
            .collect();
        ids.into_iter()
            .map(|id| self.conversation_state(id))
            .collect()
    }

    pub(super) fn release_failed_opening_waiters(&mut self) -> Result<Effects, StepError> {
        let mut failed = Vec::new();
        self.emission_waiters.retain(|&(conv_id, _), waiters| {
            let terminal = self
                .state
                .conversations
                .get(&conv_id)
                .and_then(|conv| conv.opening.as_ref())
                .is_some_and(|opening| {
                    opening.peer.failed || matches!(opening.local, LocalOpening::Failed(_))
                });
            if terminal {
                failed.append(waiters);
            }
            !terminal
        });
        let mut effects = Vec::new();
        for waiter in failed {
            effects.extend(waiter.rejected(CommandRejection::OpeningFailed)?);
        }
        Ok(effects)
    }

    pub(super) fn opening_body_blocked(&self, id: [u8; 32]) -> bool {
        self.state
            .conversations
            .values()
            .filter_map(|conv| conv.opening.as_ref())
            .any(|opening| opening.blocked.values().any(|link| link.box_id == id))
    }

    pub(super) fn queue_ready_opening_bodies(&mut self) {
        let ready: BTreeSet<_> = self
            .state
            .conversations
            .values()
            .filter_map(|conv| conv.opening.as_ref())
            .flat_map(|opening| {
                opening
                    .blocked
                    .values()
                    .filter(|link| opening.parent_ready(link))
            })
            .map(|link| link.box_id)
            .collect();
        for id in ready {
            if let Some((boxed, received)) = self.state.batch.processing.get(&id)
                && !self.pending_open.keys().any(|key| key.blob == id)
                && !self
                    .state
                    .batch
                    .remaining
                    .as_ref()
                    .is_some_and(|ids| ids.contains(&id))
            {
                self.next_batch.entry(id).or_insert_with(|| BodyWork {
                    boxed: boxed.clone(),
                    received: *received,
                    replay: false,
                });
            }
        }
    }
}

pub(super) enum OpeningAction {
    Ordinary,
    Designate,
    Genesis(Box<StoredPrekey>),
    FirstContent,
    Wait([u8; 32], OpeningPredecessor),
    Reject,
    Fail,
}

impl OpeningAction {
    pub(super) fn installs(&self) -> bool {
        !matches!(self, Self::Wait(..) | Self::Reject | Self::Fail)
    }

    pub(super) fn apply(self, conv: &mut Conversation, entry: OpeningEntry) {
        let Some(opening) = &mut conv.opening else {
            return;
        };
        match self {
            Self::Designate => opening.peer.fate = Some(entry),
            Self::Genesis(prekey) => {
                opening.peer.genesis = Some(entry);
                conv.prekeys.peer = Some(*prekey);
            }
            Self::FirstContent => opening.peer.first_content = Some(entry),
            Self::Fail => opening.peer.failed = true,
            _ => {}
        }
    }
}

fn predecessor(
    entry: &VerifiedEntry,
    anchor: Option<OpeningEntry>,
    expected: OpeningPredecessor,
    install: OpeningAction,
) -> OpeningAction {
    let [parent] = entry.parents.as_slice() else {
        return OpeningAction::Reject;
    };
    match anchor {
        Some(known) if known.entry_id == *parent => {
            if known.position < entry.position {
                install
            } else {
                OpeningAction::Reject
            }
        }
        Some(_) if matches!(expected, OpeningPredecessor::Designation) => OpeningAction::Reject,
        _ => OpeningAction::Wait(*parent, expected),
    }
}

pub(super) fn classify_contact_entry(
    opening: Option<&Opening>,
    acceptance: Option<&OpenedAcceptance>,
    entry: &VerifiedEntry,
) -> OpeningAction {
    use OpeningAction::*;
    let Some(opening) = opening else {
        return Ordinary;
    };
    if opening.peer.failed || entry.position.epoch < opening.epoch0 {
        return Reject;
    }
    match &entry.body {
        EntryBody::Fate(fate) => {
            let Some(accepted) = acceptance.filter(|_| !opening.origin.is_requester()) else {
                return Reject;
            };
            if !airgraph_crypto::constant_time_eq(
                accepted.binding.reply_entropy.as_bytes(),
                &fate.reply_entropy,
            ) || accepted.binding.ephemeral_public != fate.accepter_ephemeral
                || accepted.transcript_hash != fate.transcript_hash
            {
                return Reject;
            }
            if !entry.parents.is_empty() {
                return Reject;
            }
            if let Some(previous) = opening.peer.fate {
                return if previous.entry_id == entry.entry_id {
                    Ordinary
                } else {
                    Fail
                };
            }
            if fate.winner.is_some() {
                Fail
            } else {
                Designate
            }
        }
        EntryBody::Prekey(body) => {
            if let Some(previous) = opening.peer.genesis {
                return if previous.entry_id == entry.entry_id {
                    Ordinary
                } else {
                    Reject
                };
            }
            let Ok(prekey) = StoredPrekey::from_genesis(body.clone(), entry.position) else {
                return Reject;
            };
            let install = Genesis(Box::new(prekey));
            if opening.origin.is_requester() {
                if entry.parents.is_empty() {
                    install
                } else {
                    Reject
                }
            } else {
                predecessor(
                    entry,
                    opening.peer.fate,
                    OpeningPredecessor::Designation,
                    install,
                )
            }
        }
        EntryBody::Content(_) if opening.origin.is_requester() => Ordinary,
        EntryBody::Content(_) => {
            if opening
                .peer
                .genesis
                .is_some_and(|genesis| entry.position <= genesis.position)
                || opening
                    .peer
                    .fate
                    .is_some_and(|fate| entry.parents.contains(&fate.entry_id))
            {
                Reject
            } else if let Some(first) = opening.peer.first_content {
                if entry.entry_id == first.entry_id || entry.position > first.position {
                    Ordinary
                } else {
                    Reject
                }
            } else {
                predecessor(
                    entry,
                    opening.peer.genesis,
                    OpeningPredecessor::Genesis,
                    FirstContent,
                )
            }
        }
    }
}
