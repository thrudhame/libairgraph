//! Private snapshot rows. Rebuild the derived keys from their stable inputs.
use super::card_mailbox::ContactPath;
use super::*;
use crate::contract::WallTime;
use std::collections::BTreeSet;
use std::time::Duration;

mod acceptance;
mod intent;
mod terminal;
pub use acceptance::{AcceptanceCandidate, AcceptedKnock, CandidateRoot, ReplyDrop};
pub use intent::{ContactStatus, PendingContact};
pub use terminal::{TerminalKnock, TerminalReason};

pub(crate) fn wall_epoch(wall: WallTime) -> u64 {
    wall.0.as_secs() / (airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600)
}

fn restore_posting_history(
    value: &Value,
    first: Option<WallTime>,
    terms: &KnockTerms,
) -> Result<BTreeSet<u64>, WireError> {
    let mut posted = BTreeSet::new();
    for epoch in value.array()? {
        let epoch = epoch.uint()?;
        if posted.last().is_some_and(|&last| last >= epoch) {
            return Err(WireError::Schema("posted knock order"));
        }
        posted.insert(epoch);
    }
    if posted.first().copied() != first.map(wall_epoch) {
        return Err(WireError::Schema("first knock post"));
    }
    if let (Some(first), Some(last)) = (first, posted.last()) {
        let end = first
            .0
            .as_secs()
            .saturating_add(terms.window_hours.saturating_mul(3600));
        if last.saturating_mul(airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600) >= end {
            return Err(WireError::Schema("posted knock lifetime"));
        }
    }
    Ok(posted)
}

#[derive(Debug)]
pub struct OutboundKnock {
    pub request_id: Option<[u8; 32]>,
    pub path: ContactPath,
    pub started: WallTime,
    pub first_drop: Option<WallTime>,
    pub posted_epochs: BTreeSet<u64>,
    pub observed_epoch: Option<u64>,
    pub crossed_epoch: bool,
    pub window_closed: bool,
    pub thread: KnockThread,
}

impl OutboundKnock {
    pub fn queued(started: WallTime, thread: KnockThread) -> Self {
        let path = ContactPath::from_checked_card(thread.recipient);
        Self::with_path(started, thread, path)
    }

    fn with_path(started: WallTime, thread: KnockThread, path: ContactPath) -> Self {
        Self {
            request_id: None,
            path,
            started,
            first_drop: None,
            posted_epochs: BTreeSet::new(),
            observed_epoch: None,
            crossed_epoch: false,
            window_closed: false,
            thread,
        }
    }

    pub(crate) fn in_window(&self, now: WallTime) -> bool {
        !self.window_closed
            && match self.first_drop {
                Some(first) => now >= first && self.post_until().is_some_and(|until| now < until),
                None => now >= self.started,
            }
    }

    pub(crate) fn post_until(&self) -> Option<WallTime> {
        let first = self.first_drop?;
        let seconds = self.thread.offer.terms.window_hours.saturating_mul(3600);
        Some(WallTime(Duration::from_secs(
            first.0.as_secs().saturating_add(seconds),
        )))
    }

    pub(crate) fn can_post(&self, epoch: u64, now: WallTime) -> bool {
        self.in_window(now) && self.posted_epochs.last().is_none_or(|&last| epoch >= last)
    }

    pub(crate) fn record_release(&mut self, epoch: u64, now: WallTime) -> bool {
        if !self.can_post(epoch, now) || epoch != wall_epoch(now) {
            return false;
        }
        self.first_drop
            .get_or_insert(WallTime(Duration::from_secs(now.0.as_secs())));
        self.observed_epoch = self.observed_epoch.max(Some(epoch));
        self.crossed_epoch |= self
            .first_drop
            .is_some_and(|first| epoch != wall_epoch(first));
        self.posted_epochs.insert(epoch)
    }

    pub(crate) fn observe_epoch(&mut self, epoch: u64) -> bool {
        let Some(first) = self.first_drop else {
            return false;
        };
        let changed = (!self.crossed_epoch && epoch != wall_epoch(first))
            || self.observed_epoch.is_none_or(|old| epoch > old);
        self.crossed_epoch |= epoch != wall_epoch(first);
        self.observed_epoch = self.observed_epoch.max(Some(epoch));
        changed
    }

    pub(crate) fn close_window(&mut self, now: WallTime) -> bool {
        if !self.window_closed && self.post_until().is_some_and(|until| now >= until) {
            self.window_closed = true;
            return true;
        }
        false
    }

    pub(crate) fn value(&self) -> Value {
        let thread = &self.thread;
        Value::Array(vec![
            Value::Uint(self.started.0.as_secs()),
            thread.recipient.value(),
            Value::Array(thread.offer.fields()),
            b(thread.ephemeral.as_bytes()),
            b(thread.pq_seed.as_bytes()),
            b(&thread.ct_1),
            b(thread.pq_1.as_bytes()),
            self.first_drop
                .map_or(Value::Null, |wall| Value::Uint(wall.0.as_secs())),
            Value::Array(
                self.posted_epochs
                    .iter()
                    .copied()
                    .map(Value::Uint)
                    .collect(),
            ),
            Value::Bool(self.window_closed),
            self.observed_epoch.map_or(Value::Null, Value::Uint),
            Value::Bool(self.crossed_epoch),
            self.path.value(),
            self.request_id.as_ref().map_or(Value::Null, |id| b(id)),
        ])
    }

    pub(crate) fn restore(value: &Value, local: &SelfIdentity) -> Result<Self, WireError> {
        let a = tuple(value, 14)?;
        let bad = |_| WireError::Schema("outbound knock authority");
        let recipient = Card::from_value(&a[1])?;
        let path = ContactPath::from_value(&a[12]).map_err(bad)?;
        if path.card() != recipient || path.contains_persona(&local.card().persona_pub) {
            return Err(WireError::Schema("outbound contact path"));
        }
        let offer = KnockOffer::from_fields(tuple(&a[2], 10)?)?;
        validate_offer(&offer, recipient).map_err(bad)?;
        check_offer_size(&offer).map_err(bad)?;
        let ephemeral = EphemeralSecret::from_bytes(Secret::new(a[3].fixed()?));
        let pq_seed = Secret::<64>::new(a[4].fixed()?);
        let pq = PqCompanion::from_seed(Secret::new(*pq_seed.as_bytes()));
        if offer.generation != 1
            || offer.sender != local.card()
            || offer.cert != local.local().cert
            || ephemeral.public_key().as_bytes() != &offer.ephemeral_public
            || pq.public_key() != &offer.pq_public
        {
            return Err(WireError::Schema("outbound knock ownership"));
        }
        let ct_1 = a[5].fixed()?;
        let pq_1 = Secret::new(a[6].fixed()?);
        let public = PersonaPublic::from_ed25519(&recipient.persona_pub).map_err(bad)?;
        let es = ephemeral.agree_persona(&public).map_err(bad)?;
        let keys = KnockKeys::derive(
            hash_canonical(&recipient.value()).map_err(bad)?,
            &ct_1,
            &offer,
            &es,
            &pq_1,
        )
        .map_err(bad)?;
        let started = WallTime(Duration::from_secs(a[0].uint()?));
        let first_drop = match &a[7] {
            Value::Null => None,
            wall => Some(WallTime(Duration::from_secs(wall.uint()?))),
        };
        let posted_epochs = restore_posting_history(&a[8], first_drop, &offer.terms)?;
        let Value::Bool(window_closed) = a[9] else {
            return Err(WireError::Schema("posted knock lifetime"));
        };
        let observed_epoch = match a[10] {
            Value::Null => None,
            ref epoch => Some(epoch.uint()?),
        };
        let Value::Bool(crossed_epoch) = a[11] else {
            return Err(WireError::Schema("observed invitation epoch"));
        };
        let valid = match first_drop {
            None => observed_epoch.is_none() && !crossed_epoch && !window_closed,
            Some(first) => {
                (crossed_epoch || observed_epoch == Some(wall_epoch(first)))
                    && posted_epochs.last().copied() <= observed_epoch
            }
        };
        if !valid {
            return Err(WireError::Schema("posted knock lifetime"));
        }
        Ok(Self {
            request_id: match &a[13] {
                Value::Null => None,
                id => Some(id.fixed()?),
            },
            path,
            started,
            first_drop,
            posted_epochs,
            observed_epoch,
            crossed_epoch,
            window_closed,
            thread: KnockThread {
                recipient,
                offer,
                ephemeral,
                pq_seed,
                ct_1,
                pq_1,
                keys,
            },
        })
    }
}

#[derive(Debug)]
pub struct InboundKnock {
    pub received: WallTime,
    pub latest_admitted_epoch: u64,
    pub opened: OpenedKnock,
}

impl InboundKnock {
    pub(crate) fn value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.received.0.as_secs()),
            Value::Uint(self.opened.posted_epoch),
            Value::Array(self.opened.offer.fields()),
            b(&self.opened.ct_1),
            b(self.opened.pq_1.as_bytes()),
            Value::Uint(self.latest_admitted_epoch),
        ])
    }

    pub(crate) fn restore(value: &Value, local: &SelfIdentity) -> Result<Self, WireError> {
        let a = tuple(value, 6)?;
        let received = WallTime(Duration::from_secs(a[0].uint()?));
        let posted_epoch = a[1].uint()?;
        let latest_admitted_epoch = a[5].uint()?;
        if latest_admitted_epoch < posted_epoch || wall_epoch(received) != posted_epoch {
            return Err(WireError::Schema("admitted knock epoch"));
        }
        let offer = KnockOffer::from_fields(tuple(&a[2], 10)?)?;
        let ct_1 = a[3].fixed()?;
        let pq_1 = Secret::new(a[4].fixed()?);
        let bad = |_| WireError::Schema("inbound knock authority");
        validate_offer(&offer, local.card()).map_err(bad)?;
        let es = agree_persona_ephemeral(
            &local.local().persona_seed,
            &EphemeralPublic::from_bytes(offer.ephemeral_public),
        )
        .map_err(bad)?;
        let keys = KnockKeys::derive(
            hash_canonical(&local.card().value()).map_err(bad)?,
            &ct_1,
            &offer,
            &es,
            &pq_1,
        )
        .map_err(bad)?;
        Ok(Self {
            received,
            latest_admitted_epoch,
            opened: OpenedKnock {
                offer,
                posted_epoch,
                ct_1,
                pq_1,
                keys,
            },
        })
    }
}
