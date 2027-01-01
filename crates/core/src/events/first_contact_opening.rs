//! Ties the durable first-contact records to installed stream state.
use super::*;
use crate::clock::{FamilyClock, receipt_expired};
use crate::first_contact::accept::OpenedAcceptance;
use crate::first_contact::{AcceptanceCandidate, CandidateRoot};
use crate::identity::{Knowledge, WriterRow};
use crate::opening::{
    ContactOrigin, LocalOpening, Opening, OpeningEntry, OpeningPredecessor, StoredPrekey,
    first_contact_epoch,
};
use crate::recovery::Conversation;
use airgraph_wire::schema::EntryBody;
use std::ops::RangeInclusive;

mod witness;
pub(super) use witness::CandidateWitnesses;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct CandidateReadCut {
    epochs: RangeInclusive<u64>,
    posted: BTreeSet<u64>,
    depth: u16,
    clock: FamilyClock,
}

struct CandidateRead<'a> {
    candidate: &'a AcceptanceCandidate,
    row: &'a WriterRow,
    clock: FamilyClock,
    epochs: RangeInclusive<u64>,
}

impl CandidateRead<'_> {
    fn shelf(&self, tick: u64, depth: u16) -> Shelf {
        stream_shelf(
            &self.candidate.accepted.keys.conv_secret,
            &self.row.stream_index,
            tick,
            depth,
        )
        .expect("checked shelf depth")
    }

    fn matches(&self, tick: u64, paid: Shelf) -> bool {
        self.epochs.contains(&tick) && self.shelf(tick, paid.depth()) == paid
    }
}

#[derive(Default)]
pub(super) struct CandidateShelf {
    pub(super) live: bool,
    pub(super) newest: u64,
    pub(super) owners: BTreeMap<ConversationId, Vec<u64>>,
}

pub(super) struct CandidatePull {
    pub(super) owners: BTreeMap<ConversationId, Vec<u64>>,
    pub(super) exclusive: bool,
    pub(super) seen: Option<BTreeSet<NodeId>>,
}

pub(super) struct CandidateBody {
    pub(super) source: BodyWork,
    pub(super) tick: u64,
    piece: crate::receiver::WitnessPiece,
}

fn candidate_read<'a>(
    state: &'a Snapshot,
    candidate: &'a AcceptanceCandidate,
    now: WallTime,
) -> Option<(CandidateRead<'a>, &'a BTreeSet<u64>)> {
    if candidate.root != CandidateRoot::Pending {
        return None;
    }
    let local = state.self_identity.as_ref()?;
    let thread = state
        .outbound_knocks
        .iter()
        .find(|thread| thread.thread.keys.thread_id == candidate.thread_id)?;
    if !thread.path.accepts(&candidate.accepted) {
        return None;
    }
    let offer = &thread.thread.offer;
    let oldest = first_contact_epoch(*thread.posted_epochs.first()?, offer.terms.epoch_hours)?;
    let origin = ContactOrigin::Requester {
        thread_id: candidate.thread_id,
        e_b: candidate.accepted.binding.ephemeral_public,
    };
    let (clock, row) =
        Knowledge::first_contact_profile(offer, &candidate.accepted, local, origin).ok()?;
    let recovery = clock.recovery_epochs(now);
    let epochs = oldest.max(*recovery.start())..=*recovery.end();
    Some((
        CandidateRead {
            candidate,
            row,
            clock,
            epochs,
        },
        &thread.posted_epochs,
    ))
}

fn stage_candidate_body(
    bodies: &mut BTreeMap<[u8; 32], CandidateBody>,
    owner: &CandidateRead<'_>,
    ticks: impl IntoIterator<Item = u64>,
    boxed: &VerifiedBox,
    received: WallTime,
    read: &mut ReadBoxBody<'_>,
    room: &mut usize,
) -> bool {
    let hash = boxed.body_hash();
    if let Some(body) = bodies.get_mut(&hash) {
        body.source.received = body.source.received.min(received);
        if body.source.boxed.is_archived() && !boxed.is_archived() {
            let Some(remaining) = room.checked_sub(boxed.byte_len()) else {
                return false;
            };
            *room = remaining;
            body.source.boxed = boxed.clone();
        }
        return true;
    }
    let mut ticks = ticks
        .into_iter()
        .filter(|&tick| owner.matches(tick, boxed.placement()))
        .peekable();
    if ticks.peek().is_none() {
        return true;
    }
    let Ok(frame) = boxed.open_frame(read) else {
        return true;
    };
    for tick in ticks {
        let Ok(Some(piece)) = crate::receiver::WitnessPiece::authenticate(
            &owner.candidate.accepted.keys.conv_secret,
            owner.row,
            tick,
            &frame,
        ) else {
            continue;
        };
        if !boxed.is_archived() {
            let Some(remaining) = room.checked_sub(boxed.byte_len()) else {
                return false;
            };
            *room = remaining;
        }
        bodies.insert(
            hash,
            CandidateBody {
                source: BodyWork {
                    boxed: boxed.clone(),
                    received,
                    replay: false,
                },
                tick,
                piece,
            },
        );
        break;
    }
    true
}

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
pub enum ContactRole {
    Requester,
    Accepter,
}

/// Local provenance, without any of the handshake's key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactOriginInfo {
    pub thread_id: [u8; 32],
    pub role: ContactRole,
}

impl From<ContactOrigin> for ContactOriginInfo {
    fn from(origin: ContactOrigin) -> Self {
        match origin {
            ContactOrigin::Requester { thread_id, .. } => Self {
                thread_id,
                role: ContactRole::Requester,
            },
            ContactOrigin::Accepter { thread_id } => Self {
                thread_id,
                role: ContactRole::Accepter,
            },
        }
    }
}

impl ContactOriginInfo {
    fn value(self) -> Value {
        let role = match self.role {
            ContactRole::Requester => 0,
            ContactRole::Accepter => 1,
        };
        Value::Array(vec![b(&self.thread_id), Value::Uint(role)])
    }

    fn parse(value: &Value) -> Result<Self, StepError> {
        let bad = |_| StepError::InvalidInput;
        let fields = tuple(value, 2).map_err(bad)?;
        let role = match fields[1].uint().map_err(bad)? {
            0 => ContactRole::Requester,
            1 => ContactRole::Accepter,
            _ => return Err(StepError::InvalidInput),
        };
        Ok(Self {
            thread_id: fields[0].fixed().map_err(bad)?,
            role,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationState {
    pub conv_id: [u8; 32],
    pub capability: ConversationCapability,
    pub peer_proven: bool,
    pub peer_genesis: bool,
    /// Digest of the local device certificate, when a writer is installed.
    pub local_author: Option<[u8; 32]>,
    pub contact_origin: Option<ContactOriginInfo>,
}

impl ConversationState {
    pub(super) fn installed(conv: &Conversation) -> Self {
        use ConversationCapability::*;
        let conv_id = conv.knowledge.conv_id;
        let local_author = conv.author.as_ref().map(|author| {
            // DeviceCert::value is always a canonical array.
            crate::identity::cert_digest(&author.identity.local.cert)
                .expect("device certificate has an array encoding")
        });
        let Some(opening) = &conv.opening else {
            let capability = if local_author.is_some() {
                Writable
            } else {
                Listener
            };
            return Self {
                conv_id,
                capability,
                peer_proven: false,
                peer_genesis: false,
                local_author,
                contact_origin: None,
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
            local_author,
            contact_origin: Some(opening.origin.into()),
        }
    }

    fn awaiting_root(conv_id: ConversationId, thread_id: Option<[u8; 32]>) -> Self {
        Self {
            conv_id,
            capability: ConversationCapability::WaitingForRoot,
            peer_proven: false,
            peer_genesis: false,
            local_author: None,
            contact_origin: thread_id.map(|thread_id| ContactOriginInfo {
                thread_id,
                role: ContactRole::Requester,
            }),
        }
    }

    pub(super) fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.conv_id),
            Value::Uint(u64::from(self.capability as u8)),
            Value::Bool(self.peer_proven),
            Value::Bool(self.peer_genesis),
            self.local_author.map_or(Value::Null, |id| b(&id)),
            self.contact_origin
                .map_or(Value::Null, ContactOriginInfo::value),
        ])
    }

    pub(super) fn parse(value: &Value) -> Result<Self, StepError> {
        let bad = |_| StepError::InvalidInput;
        let fields = tuple(value, 6).map_err(bad)?;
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
            local_author: match &fields[4] {
                Value::Null => None,
                id => Some(id.fixed().map_err(bad)?),
            },
            contact_origin: match &fields[5] {
                Value::Null => None,
                origin => Some(ContactOriginInfo::parse(origin)?),
            },
        })
    }
}

impl Node {
    pub(super) fn candidate_shelves(&self) -> BTreeMap<Shelf, CandidateShelf> {
        let now = self.current_wall();
        let mut shelves = BTreeMap::<_, CandidateShelf>::new();
        for candidate in &self.state.acceptance_candidates {
            let Some((plan, _)) = candidate_read(&self.state, candidate, now) else {
                continue;
            };
            let current = plan.clock.epoch(now);
            for tick in plan.epochs.clone().rev() {
                let shelf = plan.shelf(tick, self.kcontrol.read_depth());
                let owners = shelves.entry(shelf).or_default();
                owners.live |= tick >= current.saturating_sub(1);
                owners.newest = owners.newest.max(tick);
                owners
                    .owners
                    .entry(candidate.accepted.keys.conv_id)
                    .or_default()
                    .push(tick);
            }
        }
        shelves
    }

    fn candidate_body_room(&self) -> usize {
        let used = self
            .candidate_bodies
            .values()
            .flatten()
            .map(|(_, body)| &body.source.boxed)
            .filter(|boxed| !boxed.is_archived())
            .map(VerifiedBox::byte_len)
            .sum::<usize>();
        v0::REASSEMBLY_BYTES.saturating_sub(used)
    }

    fn stage_candidate_retained(&mut self, read: &mut ReadBoxBody<'_>) {
        let now = self.current_wall();
        self.candidate_retained.clear();
        for candidate in &self.state.acceptance_candidates {
            let Some((owner, _)) = candidate_read(&self.state, candidate, now) else {
                continue;
            };
            let id = candidate.accepted.keys.conv_id;
            let known = self.candidate_bodies.entry(id).or_default();
            let mut depths = BTreeMap::<u16, BTreeSet<Shelf>>::new();
            let mut selected = BTreeMap::<[u8; 32], BodyWork>::new();
            let held = self
                .state
                .held
                .iter()
                .map(|(_, boxed, received)| (boxed, received));
            let processing = self
                .state
                .batch
                .processing
                .values()
                .map(|(boxed, received)| (boxed, received));
            for (boxed, &received) in held.chain(processing) {
                let hash = boxed.body_hash();
                if receipt_expired(received, Self::ttl(), now) {
                    continue;
                }
                if let Some(body) = known.get_mut(&hash) {
                    body.source.received = body.source.received.min(received);
                    continue;
                }
                let paid = boxed.placement();
                let stamps = depths.entry(paid.depth()).or_insert_with(|| {
                    owner
                        .epochs
                        .clone()
                        .map(|tick| owner.shelf(tick, paid.depth()))
                        .collect()
                });
                if stamps.contains(&paid) {
                    selected
                        .entry(hash)
                        .and_modify(|body| {
                            body.received = body.received.min(received);
                        })
                        .or_insert_with(|| BodyWork {
                            boxed: boxed.clone(),
                            received,
                            replay: false,
                        });
                }
            }
            self.candidate_retained
                .extend(selected.into_values().map(|work| (id, work)));
        }
        self.probe_candidate_retained(read);
    }

    fn probe_candidate_retained(&mut self, read: &mut ReadBoxBody<'_>) {
        if self.candidate_retained.is_empty() {
            return;
        }
        let now = self.current_wall();
        let mut room = self.candidate_body_room();
        for _ in 0..self.candidate_retained.len().min(v0::BATCH) {
            let (id, work) = self
                .candidate_retained
                .pop_front()
                .expect("finite retained cut");
            let Some((owner, _)) = self
                .state
                .acceptance_candidates
                .iter()
                .find(|candidate| candidate.accepted.keys.conv_id == id)
                .and_then(|candidate| candidate_read(&self.state, candidate, now))
            else {
                continue;
            };
            if !receipt_expired(work.received, Self::ttl(), now) {
                stage_candidate_body(
                    self.candidate_bodies.entry(id).or_default(),
                    &owner,
                    owner.epochs.clone(),
                    &work.boxed,
                    work.received,
                    read,
                    &mut room,
                );
            }
        }
    }

    pub(super) fn observe_candidate_data(
        &mut self,
        ask: Ask,
        consumers: &[PullId],
        verified: &[VerifiedBox],
        read: &mut ReadBoxBody<'_>,
    ) -> bool {
        let now = self.current_wall();
        let mut room = self.candidate_body_room();
        let mut fits = true;
        for &id in consumers {
            let Some(pull) = self.pulls.get(&id).map(|work| &work.pull) else {
                continue;
            };
            if pull.context != ask.context || pull.shelf != ask.shelf {
                continue;
            }
            let Some(owner) = self.candidate_pulls.get_mut(&id) else {
                continue;
            };
            for candidate in &self.state.acceptance_candidates {
                let id = candidate.accepted.keys.conv_id;
                let Some(ticks) = owner.owners.get(&id) else {
                    continue;
                };
                let Some((plan, _)) = candidate_read(&self.state, candidate, now) else {
                    continue;
                };
                let bodies = self.candidate_bodies.entry(id).or_default();
                for boxed in verified {
                    let (boxed, received) = self
                        .holding_index
                        .original(&self.state.held, boxed.id(), boxed.body_hash())
                        .map_or((boxed, now), |(_, boxed, received)| (boxed, *received));
                    if !receipt_expired(received, Self::ttl(), now) {
                        fits &= stage_candidate_body(
                            bodies,
                            &plan,
                            ticks.iter().copied(),
                            boxed,
                            received,
                            read,
                            &mut room,
                        );
                    }
                }
            }
            if fits && let Some(seen) = &mut owner.seen {
                seen.extend(verified.iter().map(VerifiedBox::id));
            }
        }
        fits
    }

    pub(super) fn candidate_body_only(&self, boxed: &VerifiedBox) -> bool {
        let now = self.current_wall();
        let paid = boxed.placement();
        // Skip ordinary PROCESS only when no installed receive scope can
        // claim this paid stamp. Pending custody never counts as that scope.
        self.state.acceptance_candidates.iter().any(|candidate| {
            candidate_read(&self.state, candidate, now)
                .is_some_and(|(plan, _)| plan.epochs.clone().any(|tick| plan.matches(tick, paid)))
        }) && !self.state.conversations.values().any(|conv| {
            conv.knowledge
                .writers
                .iter()
                .filter(|row| row.current_writer())
                .any(|row| {
                    conv.receive_epochs(now, self.private_receive_is_live())
                        .any(|tick| {
                            stream_shelf(
                                &conv.knowledge.secret,
                                &row.stream_index,
                                tick,
                                paid.depth(),
                            )
                            .is_ok_and(|shelf| shelf == paid)
                        })
                })
        })
    }

    pub(super) fn refresh_candidate_reads(
        &mut self,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let now = self.current_wall();
        let depth = self.kcontrol.read_depth();
        let cut: BTreeMap<_, _> = self
            .state
            .acceptance_candidates
            .iter()
            .filter_map(|candidate| {
                let (plan, posted) = candidate_read(&self.state, candidate, now)?;
                Some((
                    candidate.accepted.keys.conv_id,
                    CandidateReadCut {
                        epochs: plan.epochs,
                        posted: posted.clone(),
                        depth,
                        clock: plan.clock,
                    },
                ))
            })
            .collect();
        self.candidate_bodies.retain(|id, bodies| {
            let Some(scope) = cut.get(id) else {
                return false;
            };
            bodies.retain(|_, body| {
                scope.epochs.contains(&body.tick)
                    && !receipt_expired(body.source.received, Self::ttl(), now)
            });
            !bodies.is_empty()
        });
        self.prune_candidate_witnesses();
        if self.candidate_read_cut == cut {
            return Ok(Vec::new());
        }
        self.candidate_read_cut = cut;
        self.stage_candidate_retained(read);
        self.refresh_candidate_pulls(entropy)
    }

    pub(super) fn observe_contact_epoch(&mut self) {
        let epoch = Self::network_epoch(self.last_clock);
        for thread in &mut self.state.outbound_knocks {
            if !thread.window_closed || !thread.crossed_epoch {
                self.scrub_pending |= thread.observe_epoch(epoch);
            }
        }
    }

    pub(super) fn install_candidate(&mut self) -> Result<Option<Effects>, StepError> {
        if self.contact_gate.completed().is_some() {
            return Ok(None);
        }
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
            if !outbound.path.accepts(&candidate.accepted)
                || outbound.crossed_epoch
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
            if let Some(conv) = candidate_conversation(candidate, offer, local, epoch0) {
                return self
                    .finish_candidate_preparation(index, conv, epoch0, None)
                    .map(Some);
            }
        }
        Ok(None)
    }

    fn finish_candidate_preparation(
        &mut self,
        index: usize,
        conv: Conversation,
        epoch0: u64,
        witness: Option<OpeningEntry>,
    ) -> Result<Effects, StepError> {
        let id = conv.knowledge.conv_id;
        self.state.conversations.insert(id, conv);
        self.state.acceptance_candidates[index].root = CandidateRoot::Settled { epoch0, witness };
        let result = self.persist(AfterDurable::CandidateInstalled(id));
        if result.is_err() {
            self.state.conversations.remove(&id);
            self.state.acceptance_candidates[index].root = CandidateRoot::Pending;
        }
        result
    }

    pub(super) fn requester_root_held(&self, conv_id: ConversationId) -> bool {
        matches!(&self.pending,
            Some((_, AfterDurable::CandidateInstalled(id))) if *id == conv_id
        ) || self.state.acceptance_candidates.iter().any(|candidate| {
            candidate.accepted.keys.conv_id == conv_id && candidate.root == CandidateRoot::Pending
        })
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
        effects.extend(self.stage_retained_entries(true, Some(id), read)?);
        effects.extend(self.schedule_open_entries()?);
        for ring in self.rings.keys().copied().collect::<Vec<_>>() {
            effects.extend(self.schedule_pulls(ring, PullScope::RejoinReaders, entropy)?);
        }
        Ok(effects)
    }

    pub(super) fn conversation_state(&self, conv_id: ConversationId) -> ConversationState {
        use ConversationCapability::*;
        let Some(conv) = self
            .state
            .conversations
            .get(&conv_id)
            .filter(|_| !self.requester_root_held(conv_id))
        else {
            return ConversationState::awaiting_root(
                conv_id,
                self.state
                    .acceptance_candidates
                    .iter()
                    .find(|candidate| candidate.accepted.keys.conv_id == conv_id)
                    .map(|candidate| candidate.thread_id),
            );
        };
        let mut state = ConversationState::installed(conv);
        if conv.opening.is_some() && self.validate_publication(conv_id).is_err() {
            state.capability = OpeningFailed;
        }
        state
    }

    pub(super) fn conversation_states(&self) -> Vec<ConversationState> {
        let mut rows: BTreeMap<_, _> = self
            .state
            .conversations
            .keys()
            .map(|&id| (id, self.conversation_state(id)))
            .collect();
        for candidate in &self.state.acceptance_candidates {
            let id = candidate.accepted.keys.conv_id;
            rows.entry(id)
                .or_insert_with(|| ConversationState::awaiting_root(id, Some(candidate.thread_id)));
        }
        rows.into_values().collect()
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

fn candidate_conversation(
    candidate: &AcceptanceCandidate,
    offer: &crate::first_contact::KnockOffer,
    local: &crate::identity::SelfIdentity,
    epoch0: u64,
) -> Option<Conversation> {
    let origin = ContactOrigin::Requester {
        thread_id: candidate.thread_id,
        e_b: candidate.accepted.binding.ephemeral_public,
    };
    Conversation::from_first_contact(offer, &candidate.accepted, local, origin, epoch0).ok()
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
    if opening.origin.is_requester() {
        if matches!(entry.body, EntryBody::Prekey(_))
            && let Some(previous) = opening.peer.genesis
        {
            return if previous.entry_id == entry.entry_id {
                Ordinary
            } else {
                Reject
            };
        }
        return classify_first_b_entry(entry);
    }
    match &entry.body {
        EntryBody::Fate(fate) => {
            let Some(accepted) = acceptance else {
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
            predecessor(
                entry,
                opening.peer.fate,
                OpeningPredecessor::Designation,
                Genesis(Box::new(prekey)),
            )
        }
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

fn classify_first_b_entry(entry: &VerifiedEntry) -> OpeningAction {
    match &entry.body {
        EntryBody::Content(_) => OpeningAction::Ordinary,
        EntryBody::Prekey(body) if entry.parents.is_empty() => {
            match StoredPrekey::from_genesis(body.clone(), entry.position) {
                Ok(prekey) => OpeningAction::Genesis(Box::new(prekey)),
                Err(_) => OpeningAction::Reject,
            }
        }
        _ => OpeningAction::Reject,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_conversation_events_round_trip_local_metadata() {
        let accepter = ConversationState {
            conv_id: [1; 32],
            capability: ConversationCapability::GenesisPending,
            peer_proven: false,
            peer_genesis: false,
            local_author: Some([2; 32]),
            contact_origin: Some(ContactOriginInfo {
                thread_id: [3; 32],
                role: ContactRole::Accepter,
            }),
        };
        let listener = ConversationState {
            conv_id: [4; 32],
            capability: ConversationCapability::Listener,
            local_author: None,
            contact_origin: None,
            ..accepter
        };
        for event in [
            NodeEvent::ConversationChanged(accepter),
            NodeEvent::ConversationStates(vec![accepter, listener]),
        ] {
            let Effect::Emit(envelope) = Node::emit(event.clone(), None) else {
                panic!("expected a Rust conversation event");
            };
            assert_eq!(decode_event(&envelope), Ok(event));
        }
    }
}
