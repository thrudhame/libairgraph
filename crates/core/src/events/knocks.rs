//! The node's first-contact WAL, placement, and current-edition reader.
use super::*;
use crate::first_contact::{
    InboundKnock, KnockTerms, KnockThread, M1_CARD_DEPTH, OutboundKnock, build_knock_thread,
    card_shelf, open_knock_drop, seal_knock_drop,
};
use crate::identity::{author_fingerprint, decode_shareable_card};
use airgraph_crypto::CryptoError;

mod acceptance;
mod replies;
pub(super) use acceptance::{PendingAcceptance, PendingPlacement};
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Knocks {
    pub outbound: Vec<KnockInfo>,
    pub inbound: Vec<KnockInfo>,
}

impl KnockInfo {
    fn new(thread_id: NodeId, persona: &NodeId, intro: Option<&[u8]>) -> Result<Self, StepError> {
        let persona_fingerprint =
            author_fingerprint(persona).map_err(|_| StepError::InvalidInput)?;
        Ok(Self {
            thread_id,
            persona_fingerprint,
            intro: intro.map(<[u8]>::to_vec),
        })
    }

    pub(super) fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.thread_id),
            b(&self.persona_fingerprint),
            self.intro.as_deref().map_or(Value::Null, b),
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

pub(super) fn parse_knocks(value: &Value) -> Result<Vec<KnockInfo>, StepError> {
    let bad = |_| StepError::InvalidInput;
    value
        .array()
        .map_err(bad)?
        .iter()
        .map(|row| {
            let fields = tuple(row, 3).map_err(bad)?;
            Ok(KnockInfo {
                thread_id: fields[0].fixed().map_err(bad)?,
                persona_fingerprint: fields[1].fixed().map_err(bad)?,
                intro: parse_intro(&fields[2])?,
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

pub(super) type SealedKnockKey = (GenerationContext, u64, NodeId);

pub(super) fn sealed_knock_key(
    ring: GenerationContext,
    epoch: u64,
    thread: NodeId,
) -> SealedKnockKey {
    (ring, epoch, thread)
}

fn sealed_knock_drop(
    sealed_knocks: &mut HashMap<SealedKnockKey, VerifiedBox>,
    ring: GenerationContext,
    epoch: u64,
    thread: &KnockThread,
    entropy: &mut dyn Entropy,
) -> Result<VerifiedBox, StepError> {
    let owner = sealed_knock_key(ring, epoch, thread.keys.thread_id);
    if let Some(boxed) = sealed_knocks.get(&owner) {
        return Ok(boxed.clone());
    }
    let boxed = seal_knock_drop(thread, epoch, M1_CARD_DEPTH, entropy).map_err(knock_error)?;
    sealed_knocks.insert(owner, boxed.clone());
    Ok(boxed)
}

impl Node {
    pub(super) fn queue_knock(
        &mut self,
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
        let (card, pq) = decode_shareable_card(card_text)
            .map_err(|_| StepError::CommandRejected(CommandRejection::KnockRejected))?;
        let thread =
            build_knock_thread(identity, card, &pq, terms, entropy).map_err(knock_error)?;
        if self
            .state
            .outbound_knocks
            .iter()
            .any(|row| row.thread.keys.thread_id == thread.keys.thread_id)
        {
            return Err(StepError::Entropy(EntropyError::Unavailable));
        }
        let started = WallTime(Duration::from_secs(self.current_wall().0.as_secs()));
        self.state
            .outbound_knocks
            .push(OutboundKnock::queued(started, thread));
        self.persist(AfterDurable::KnockQueued)
    }

    pub(super) fn knock_output(&self, id: CommandId) -> Result<Effects, StepError> {
        let outbound = self
            .state
            .outbound_knocks
            .iter()
            .map(|row| {
                KnockInfo::new(
                    row.thread.keys.thread_id,
                    &row.thread.recipient.persona_pub,
                    row.thread.offer.terms.intro.as_deref(),
                )
            })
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
                )
            })
            .collect::<Result<_, _>>()?;
        Ok(vec![Self::emit(
            NodeEvent::Knocks(Knocks { outbound, inbound }),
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

    pub(super) fn schedule_knock_posts(
        &mut self,
        ring: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if self.state.outbound_knocks.is_empty() {
            return Ok(Vec::new());
        }
        let Some(ready) = self.reader_pull_ring(ring) else {
            return Ok(Vec::new());
        };
        if ready.candidates.is_empty() {
            return Ok(Vec::new());
        }
        let own = self.peer_for(ring).ok_or(StepError::InvalidInput)?;
        let now = self.current_wall();
        let mut started = false;
        for index in 0..self.state.outbound_knocks.len() {
            let row = &self.state.outbound_knocks[index];
            let thread = row.thread.keys.thread_id;
            if self.knock_edition_is_live(row, ready.epoch, now)
                && !self.knock_post_pending(ready.context, ready.epoch, thread)
            {
                let boxed = sealed_knock_drop(
                    &mut self.sealed_knocks,
                    ready.context,
                    ready.epoch,
                    &row.thread,
                    entropy,
                )?;
                self.begin_deposit_work(ring, own.id, ready.epoch, boxed, Some(thread))?;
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
            let thread_id = opened.keys.thread_id;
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
