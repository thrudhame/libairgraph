//! The node's first-contact WAL, placement, and current-edition reader.
use super::*;
use crate::first_contact::{
    InboundKnock, KnockTerms, M1_CARD_DEPTH, OutboundKnock, PendingContact, TerminalReason,
    card_mailbox::{CardSweep, seal_posting},
    card_shelf, open_knock_drop, seal_knock_drop,
};
use crate::identity::{author_fingerprint, decode_contact_card};
use airgraph_crypto::CryptoError;

mod acceptance;
mod gate;
mod replies;
mod succession;
pub(super) use acceptance::{PendingAcceptance, PendingPlacement};
pub(super) use gate::ContactGate;
pub(super) use replies::{KnockDeposit, ReplyOwner};

#[derive(Default)]
pub(super) struct CardPage {
    pub(super) effects: Effects,
    pub(super) changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnockInfo {
    pub thread_id: [u8; 32],
    pub persona_fingerprint: [u8; 32],
    pub intro: Option<Vec<u8>>,
    pub disposition: KnockDisposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnockDisposition {
    Normal,
    // A window can close on an accepted invitation. Verified succession
    // retires the thread even when the conversation remains installed.
    Expired { retired: bool },
    Conflict,
}

impl KnockDisposition {
    fn window(closed: bool) -> Self {
        if closed {
            Self::Expired { retired: false }
        } else {
            Self::Normal
        }
    }

    fn value(self) -> Value {
        Value::Uint(match self {
            Self::Normal => 0,
            Self::Expired { retired: false } => 1,
            Self::Expired { retired: true } => 2,
            Self::Conflict => 3,
        })
    }

    fn parse(value: &Value, retired_allowed: bool) -> Result<Self, StepError> {
        match value {
            Value::Uint(0) => Ok(Self::Normal),
            Value::Uint(1) => Ok(Self::Expired { retired: false }),
            Value::Uint(2) if retired_allowed => Ok(Self::Expired { retired: true }),
            Value::Uint(3) if retired_allowed => Ok(Self::Conflict),
            _ => Err(StepError::InvalidInput),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Knocks {
    pub outbound: Vec<KnockInfo>,
    pub inbound: Vec<KnockInfo>,
    pub waiting: Vec<WaitingContact>,
    pub links: Vec<ContactLink>,
}

/// Local correlation survives promotion and retirement. Never sent to peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactLink {
    pub request_id: NodeId,
    pub thread_id: NodeId,
}

impl ContactLink {
    pub(super) fn value(&self) -> Value {
        Value::Array(vec![b(&self.request_id), b(&self.thread_id)])
    }

    pub(super) fn parse(value: &Value) -> Result<Self, StepError> {
        let bad = |_| StepError::InvalidInput;
        let fields = tuple(value, 2).map_err(bad)?;
        Ok(Self {
            request_id: fields[0].fixed().map_err(bad)?,
            thread_id: fields[1].fixed().map_err(bad)?,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WaitingContact {
    pub request_id: NodeId,
    pub persona_fingerprint: NodeId,
    pub intro: Option<Vec<u8>>,
    pub status: ContactStatus,
}

impl std::fmt::Debug for WaitingContact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WaitingContact")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl WaitingContact {
    fn new(request: &PendingContact) -> Result<Self, StepError> {
        Ok(Self {
            request_id: request.request_id,
            persona_fingerprint: author_fingerprint(&request.path.card().persona_pub)
                .map_err(|_| StepError::InvalidInput)?,
            intro: request.terms.intro.clone(),
            status: request.status(),
        })
    }

    pub(super) fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.request_id),
            b(&self.persona_fingerprint),
            self.intro.as_deref().map_or(Value::Null, b),
            self.status.value(),
        ])
    }
}

pub(super) fn parse_waiting(value: &Value) -> Result<Vec<WaitingContact>, StepError> {
    let bad = |_| StepError::InvalidInput;
    value
        .array()
        .map_err(bad)?
        .iter()
        .map(|row| {
            let fields = tuple(row, 4).map_err(bad)?;
            Ok(WaitingContact {
                request_id: fields[0].fixed().map_err(bad)?,
                persona_fingerprint: fields[1].fixed().map_err(bad)?,
                intro: parse_intro(&fields[2])?,
                status: ContactStatus::parse(&fields[3]).map_err(bad)?,
            })
        })
        .collect()
}

impl KnockInfo {
    fn new(
        thread_id: NodeId,
        persona: &NodeId,
        intro: Option<&[u8]>,
        disposition: KnockDisposition,
    ) -> Result<Self, StepError> {
        let persona_fingerprint =
            author_fingerprint(persona).map_err(|_| StepError::InvalidInput)?;
        Ok(Self {
            thread_id,
            persona_fingerprint,
            intro: intro.map(<[u8]>::to_vec),
            disposition,
        })
    }

    pub(super) fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.thread_id),
            b(&self.persona_fingerprint),
            self.intro.as_deref().map_or(Value::Null, b),
            self.disposition.value(),
        ])
    }
}

pub(super) fn parse_intro(value: &Value) -> Result<Option<Vec<u8>>, StepError> {
    match value {
        Value::Null => Ok(None),
        Value::Bytes(bytes) => Ok(Some(bytes.clone())),
        _ => Err(StepError::InvalidInput),
    }
}

pub(super) fn parse_knocks(value: &Value, role: ContactRole) -> Result<Vec<KnockInfo>, StepError> {
    let bad = |_| StepError::InvalidInput;
    value
        .array()
        .map_err(bad)?
        .iter()
        .map(|row| {
            let fields = tuple(row, 4).map_err(bad)?;
            let intro = parse_intro(&fields[2])?;
            let retired_allowed = role == ContactRole::Requester && intro.is_none();
            Ok(KnockInfo {
                thread_id: fields[0].fixed().map_err(bad)?,
                persona_fingerprint: fields[1].fixed().map_err(bad)?,
                intro,
                disposition: KnockDisposition::parse(&fields[3], retired_allowed)?,
            })
        })
        .collect()
}

pub(super) struct CardRead {
    pub(super) epoch: u64,
    shelf: Shelf,
    pub(super) seen: BTreeSet<NodeId>,
}

impl CardRead {
    pub(super) fn read_only(read: &Option<Self>, shelf: Shelf, has_tenant: bool) -> Option<&Self> {
        read.as_ref()
            .filter(|read| read.shelf == shelf && !has_tenant)
    }

    pub(super) fn fingerprint(&self) -> Result<Fingerprint, StepError> {
        hash_canonical(&set_fingerprint_preimage(self.seen.iter().copied()))
            .map(fingerprint_from_digest)
            .map_err(|_| StepError::InvalidInput)
    }
}

fn knock_error(error: CryptoError) -> StepError {
    match error {
        CryptoError::Entropy => StepError::Entropy(EntropyError::Unavailable),
        _ => StepError::CommandRejected(CommandRejection::KnockRejected),
    }
}

pub(super) fn sealed_knock_key(
    context: GenerationContext,
    epoch: u64,
    thread: NodeId,
) -> PrimaryPost {
    PrimaryPost {
        context,
        epoch,
        owner: PrimaryOwner::Knock(thread),
    }
}

fn sealed_post(
    posts: &mut HashMap<PrimaryPost, VerifiedBox>,
    activity: &mut Option<Vec<ActivityFact>>,
    post: PrimaryPost,
    seal: impl FnOnce() -> Result<VerifiedBox, CryptoError>,
) -> Result<VerifiedBox, StepError> {
    if let Some(boxed) = posts.get(&post) {
        return Ok(boxed.clone());
    }
    let boxed = seal().map_err(|err| match post.owner {
        PrimaryOwner::OwnKey if err != CryptoError::Entropy => StepError::InvalidInput,
        _ => knock_error(err),
    })?;
    activity::created(activity, boxed.placement(), &boxed);
    posts.insert(post, boxed.clone());
    Ok(boxed)
}

impl Node {
    fn contact_id_in_use(&self, id: NodeId) -> bool {
        self.state.requester_id_in_use(id)
            || self
                .state
                .inbound_knocks
                .iter()
                .any(|row| row.opened.keys.thread_id == id)
    }

    pub(super) fn queue_knock(
        &mut self,
        command: CommandId,
        card_text: &str,
        terms: KnockTerms,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let identity = self
            .state
            .self_identity
            .as_ref()
            .ok_or(StepError::CommandRejected(
                CommandRejection::KnockRequiresIdentity,
            ))?;
        let (card, pq) = decode_contact_card(card_text)
            .map_err(|_| StepError::CommandRejected(CommandRejection::KnockRejected))?;
        let request =
            PendingContact::submit(identity, card, pq, terms, entropy).map_err(knock_error)?;
        if self.contact_id_in_use(request.request_id) {
            return Err(StepError::Entropy(EntropyError::Unavailable));
        }
        let request_id = request.request_id;
        let reply = Self::emit(NodeEvent::KnockQueued { request_id }, Some(command));
        self.state.pending_contacts.push(request);
        self.persist(AfterDurable::Effects(vec![reply]))
            .inspect_err(|_| {
                self.state.pending_contacts.pop();
            })
    }

    fn pending_contact_index(&self, request_id: NodeId) -> Result<usize, StepError> {
        self.state
            .pending_contacts
            .iter()
            .position(|row| row.request_id == request_id)
            .ok_or(StepError::CommandRejected(CommandRejection::KnockRejected))
    }

    pub(super) fn cancel_knock(&mut self, request_id: NodeId) -> Result<Effects, StepError> {
        let index = self.pending_contact_index(request_id)?;
        let request = self.state.pending_contacts.remove(index);
        self.persist(AfterDurable::Effects(Vec::new()))
            .inspect_err(|_| {
                self.state.pending_contacts.insert(index, request);
            })
    }

    pub(super) fn finish_pending_contact(
        &mut self,
        request_id: NodeId,
        sweep: CardSweep,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if self.pending.is_some() {
            return Err(StepError::InvalidInput);
        }
        let index = self.pending_contact_index(request_id)?;
        let now = self.current_wall();
        let local = self
            .state
            .self_identity
            .as_ref()
            .ok_or(StepError::InvalidInput)?;
        let mut staged = self.state.pending_contacts[index].clone();
        let Some(row) = staged
            .resolve(local, now, sweep, entropy)
            .map_err(knock_error)?
        else {
            if staged.status() == ContactStatus::Unavailable
                && self.state.pending_contacts[index].status() == ContactStatus::Unavailable
            {
                return Ok(Vec::new());
            }
            let previous = std::mem::replace(&mut self.state.pending_contacts[index], staged);
            return self
                .persist(AfterDurable::Effects(Vec::new()))
                .inspect_err(|_| {
                    self.state.pending_contacts[index] = previous;
                });
        };
        if self.contact_id_in_use(row.thread.keys.thread_id) {
            return Err(StepError::Entropy(EntropyError::Unavailable));
        }
        let request = self.state.pending_contacts.remove(index);
        self.state.outbound_knocks.push(row);
        self.persist(AfterDurable::KnockQueued).inspect_err(|_| {
            self.state.outbound_knocks.pop();
            self.state.pending_contacts.insert(index, request);
        })
    }

    pub(super) fn knock_output(&self, id: CommandId) -> Result<Effects, StepError> {
        let now = self.current_wall();
        let outbound = self
            .state
            .outbound_knocks
            .iter()
            .map(|row| {
                KnockInfo::new(
                    row.thread.keys.thread_id,
                    &row.thread.recipient.persona_pub,
                    row.thread.offer.terms.intro.as_deref(),
                    KnockDisposition::window(
                        row.window_closed || row.post_until().is_some_and(|until| now >= until),
                    ),
                )
            })
            .chain(self.state.terminal_knocks.iter().map(|row| {
                KnockInfo::new(
                    row.thread_id,
                    &row.path.card().persona_pub,
                    None,
                    match &row.reason {
                        TerminalReason::Expired(_) => KnockDisposition::Expired { retired: true },
                        TerminalReason::Conflict(..) => KnockDisposition::Conflict,
                    },
                )
            }))
            .collect::<Result<_, _>>()?;
        let inbound = self
            .state
            .inbound_knocks
            .iter()
            .map(|row| {
                KnockInfo::new(
                    row.opened.keys.thread_id,
                    &row.opened.offer.sender.persona_pub,
                    row.opened.offer.terms.intro.as_deref(),
                    KnockDisposition::window(now >= row.accept_until()),
                )
            })
            .collect::<Result<_, _>>()?;
        let waiting = self
            .state
            .pending_contacts
            .iter()
            .map(WaitingContact::new)
            .collect::<Result<_, _>>()?;
        let links = self
            .state
            .outbound_knocks
            .iter()
            .map(|row| (row.request_id, row.thread.keys.thread_id))
            .chain(
                self.state
                    .terminal_knocks
                    .iter()
                    .map(|row| (row.request_id, row.thread_id)),
            )
            .filter_map(|(request_id, thread_id)| {
                Some(ContactLink {
                    request_id: request_id?,
                    thread_id,
                })
            })
            .collect();
        Ok(vec![Self::emit(
            NodeEvent::Knocks(Knocks {
                outbound,
                inbound,
                waiting,
                links,
            }),
            Some(id),
        )])
    }

    pub(super) fn schedule_all_knock_posts(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let rings: Vec<_> = self.rings.keys().copied().collect();
        let mut effects = Vec::new();
        for key in rings {
            effects.extend(self.schedule_knock_posts(key, entropy)?);
        }
        Ok(effects)
    }

    pub(super) fn primary_post_is_live(&self, post: PrimaryPost) -> bool {
        self.online
            && !self.state.airplane
            && self.rings.get(&post.context.ring).is_some_and(|work| {
                work.ring.context() == post.context
                    && work.ring.phase() == RingPhase::Ready
                    && work.ring.epoch() == post.epoch
            })
            && match post.owner {
                PrimaryOwner::OwnKey => {
                    self.state.self_identity.is_some()
                        && post.epoch == Self::network_epoch(self.last_clock)
                        && self.sealed_posts.contains_key(&post)
                }
                PrimaryOwner::Knock(thread) => self.knock_post_is_live(thread, post.epoch),
            }
    }

    pub(super) fn schedule_card_posts(
        &mut self,
        ring: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        self.schedule_primary_posts(ring, true, entropy)
    }

    pub(super) fn schedule_knock_posts(
        &mut self,
        ring: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        // A knock WAL receipt releases only invitation work. It is not a
        // retry opportunity for the standing key.
        self.schedule_primary_posts(ring, false, entropy)
    }

    fn schedule_primary_posts(
        &mut self,
        ring: RingKey,
        include_key: bool,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if self.state.outbound_knocks.is_empty()
            && !(include_key && self.state.self_identity.is_some())
        {
            return Ok(Vec::new());
        }
        let Some(ready) = self.reader_pull_ring(ring) else {
            return Ok(Vec::new());
        };
        if ready.candidates.is_empty() || ready.epoch != Self::network_epoch(self.last_clock) {
            return Ok(Vec::new());
        }
        let own = self.peer_for(ring).ok_or(StepError::InvalidInput)?;
        let now = self.current_wall();
        let mut started = false;
        let key = PrimaryPost {
            context: ready.context,
            epoch: ready.epoch,
            owner: PrimaryOwner::OwnKey,
        };
        if include_key
            && let Some(identity) = &self.state.self_identity
            && ready
                .candidates
                .iter()
                .any(|peer| peer.pointer != own.pointer)
            && !self.primary_post_pending(key)
        {
            // The pilot provisions a single generation-1 persona.
            let boxed = sealed_post(&mut self.sealed_posts, &mut self.activity, key, || {
                seal_posting(identity, 1, ready.epoch, entropy)
            })?;
            self.begin_deposit_work(ring, own.id, ready.epoch, boxed, Some(key.owner))?;
            started = true;
        }
        for index in 0..self.state.outbound_knocks.len() {
            let row = &self.state.outbound_knocks[index];
            let post = sealed_knock_key(ready.context, ready.epoch, row.thread.keys.thread_id);
            if self.knock_edition_is_live(row, ready.epoch, now) && !self.primary_post_pending(post)
            {
                let boxed = sealed_post(&mut self.sealed_posts, &mut self.activity, post, || {
                    seal_knock_drop(&row.thread, ready.epoch, M1_CARD_DEPTH, entropy)
                })?;
                self.begin_deposit_work(ring, own.id, ready.epoch, boxed, Some(post.owner))?;
                started = true;
            }
        }
        if started {
            self.advance_copies(ring, entropy)
        } else {
            Ok(Vec::new())
        }
    }

    pub(super) fn prepare_card_read(&mut self, epoch: u64) -> Result<Option<Shelf>, StepError> {
        let Some(identity) = &self.state.self_identity else {
            return Ok(None);
        };
        if let Some(read) = &self.card_read
            && read.epoch == epoch
        {
            return Ok(Some(read.shelf));
        }
        let shelf = card_shelf(&identity.card(), epoch, M1_CARD_DEPTH)
            .map_err(|_| StepError::InvalidInput)?;
        self.card_read = Some(CardRead {
            epoch,
            shelf,
            seen: BTreeSet::new(),
        });
        Ok(Some(shelf))
    }

    pub(super) fn read_only_card(&self, shelf: Shelf) -> Option<&CardRead> {
        CardRead::read_only(&self.card_read, shelf, self.tenants.contains_key(&shelf))
    }

    pub(super) fn read_card_boxes(
        &mut self,
        shelf: Shelf,
        boxes: &[VerifiedBox],
    ) -> Result<CardPage, StepError> {
        let now = self.current_wall();
        let epoch = Self::network_epoch(self.last_clock);
        let Some(read) = self
            .card_read
            .as_mut()
            .filter(|read| read.epoch == epoch && read.shelf == shelf)
        else {
            return Ok(CardPage::default());
        };
        let identity = self
            .state
            .self_identity
            .as_ref()
            .ok_or(StepError::InvalidInput)?;
        let mut page = CardPage::default();
        let mut repeated = Vec::new();
        let previous_knocks = self.state.inbound_knocks.len();
        for boxed in boxes {
            if !read.seen.insert(boxed.id()) {
                continue;
            }
            let Ok(opened) = open_knock_drop(identity, epoch, M1_CARD_DEPTH, boxed) else {
                continue;
            };
            if let Some(facts) = &mut self.activity {
                facts.push(ActivityFact::Recognized(boxed.body_hash()));
            }
            let thread_id = opened.keys.thread_id;
            if self.state.requester_id_in_use(thread_id) {
                continue;
            }
            if let Some(old) = self
                .state
                .inbound_knocks
                .iter_mut()
                .find(|row| row.opened.keys.thread_id == thread_id)
            {
                if opened.keys.transcript_hash == old.opened.keys.transcript_hash
                    && now < old.accept_until()
                    && epoch >= old.latest_admitted_epoch
                {
                    page.changed |= old.latest_admitted_epoch != epoch;
                    old.latest_admitted_epoch = epoch;
                    repeated.push(thread_id);
                }
                continue;
            }
            let knock = KnockInfo::new(
                thread_id,
                &opened.offer.sender.persona_pub,
                opened.offer.terms.intro.as_deref(),
                KnockDisposition::Normal,
            )?;
            self.state.inbound_knocks.push(InboundKnock {
                received: now,
                latest_admitted_epoch: epoch,
                opened,
            });
            page.changed = true;
            page.effects.push(Self::emit(
                NodeEvent::KnockReceived {
                    thread_id,
                    persona_fingerprint: knock.persona_fingerprint,
                    intro: knock.intro,
                },
                None,
            ));
        }
        if let Some(prune_at) = self.state.inbound_knocks[previous_knocks..]
            .iter()
            .map(crate::recovery::inbound_knock_prune_at)
            .min()
        {
            self.note_snapshot_expiry(prune_at);
        }
        for thread in repeated {
            page.changed |= self.repeat_accepted_knock(thread, epoch)?;
        }
        Ok(page)
    }
}
