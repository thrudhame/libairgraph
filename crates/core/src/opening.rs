//! Durable first-contact state. The handshake records and stream owner have
//! separate lifetimes; an opening stores links into them, not their secrets.
use crate::clock::FamilyClock;
use crate::contract::{TransactionId, WallTime};
use crate::first_contact::{CandidateRoot, KnockOffer, accept::OpenedAcceptance};
use crate::identity::{Knowledge, WriterRow, cert_digest};
use crate::recovery::{Conversation, Snapshot};
use airgraph_crypto::Secret;
use airgraph_crypto::agreement::{EphemeralPublic, EphemeralSecret};
use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{PrekeyEntry, b, tuple, u};
use airgraph_wire::v0::NETWORK_EPOCH_HOURS;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::stream::Position;

const BAD: WireError = WireError::Schema("first-contact opening");

#[derive(Debug, Clone, Copy)]
pub struct PrekeyPolicy {
    pub window_epochs: u64,
    pub settle_epochs: u64,
}

impl PrekeyPolicy {
    pub(crate) fn bounds(self, clock: FamilyClock, start: u64) -> Option<(u64, WallTime)> {
        if self.window_epochs == 0 || self.settle_epochs == 0 {
            return None;
        }
        let end = start.checked_add(self.window_epochs)?;
        Some((end, clock.boundary(end.checked_add(self.settle_epochs)?)?))
    }
}

pub(crate) fn first_contact_epoch(network_epoch: u64, hours: u64) -> Option<u64> {
    if hours == 0 || !NETWORK_EPOCH_HOURS.is_multiple_of(hours) {
        return None;
    }
    let epoch = network_epoch.checked_mul(NETWORK_EPOCH_HOURS / hours)?;
    network_epoch.checked_mul(NETWORK_EPOCH_HOURS * 3600)?;
    Some(epoch)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpeningEntry {
    pub position: Position,
    pub entry_id: [u8; 32],
}

impl OpeningEntry {
    pub(crate) fn value(self) -> Value {
        Value::Array(vec![self.position.value(), b(&self.entry_id)])
    }

    pub(crate) fn restore(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 2)?;
        Ok(Self {
            position: Position::from_value(&fields[0])?,
            entry_id: fields[1].fixed()?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContactOrigin {
    Accepter { thread_id: [u8; 32] },
    Requester { thread_id: [u8; 32], e_b: [u8; 32] },
}

impl ContactOrigin {
    pub(crate) fn is_requester(self) -> bool {
        matches!(self, Self::Requester { .. })
    }

    fn value(self) -> Value {
        match self {
            Self::Accepter { thread_id } => Value::Array(vec![u(0), b(&thread_id)]),
            Self::Requester { thread_id, e_b } => Value::Array(vec![u(1), b(&thread_id), b(&e_b)]),
        }
    }

    fn restore(value: &Value) -> Result<Self, WireError> {
        match value.array()? {
            [Value::Uint(0), thread] => Ok(Self::Accepter {
                thread_id: thread.fixed()?,
            }),
            [Value::Uint(1), thread, e_b] => Ok(Self::Requester {
                thread_id: thread.fixed()?,
                e_b: e_b.fixed()?,
            }),
            _ => Err(BAD),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalOpening {
    Due,
    Committed(TransactionId, OpeningEntry),
    Placed(OpeningEntry),
    Failed(OpeningEntry),
}

impl LocalOpening {
    pub(crate) fn genesis(self) -> Option<OpeningEntry> {
        match self {
            Self::Due => None,
            Self::Committed(_, entry) | Self::Placed(entry) | Self::Failed(entry) => Some(entry),
        }
    }

    fn value(self) -> Value {
        match self {
            Self::Due => Value::Array(vec![u(0)]),
            Self::Committed(tx, entry) => {
                Value::Array(vec![u(1), Value::Uint(tx.0), entry.value()])
            }
            Self::Placed(entry) => Value::Array(vec![u(2), entry.value()]),
            Self::Failed(entry) => Value::Array(vec![u(3), entry.value()]),
        }
    }

    fn restore(value: &Value) -> Result<Self, WireError> {
        match value.array()? {
            [Value::Uint(0)] => Ok(Self::Due),
            [Value::Uint(1), tx, entry] => Ok(Self::Committed(
                TransactionId(tx.uint()?),
                OpeningEntry::restore(entry)?,
            )),
            [Value::Uint(2), entry] => Ok(Self::Placed(OpeningEntry::restore(entry)?)),
            [Value::Uint(3), entry] => Ok(Self::Failed(OpeningEntry::restore(entry)?)),
            _ => Err(BAD),
        }
    }
}

#[derive(Default)]
pub(crate) struct PeerOpening {
    pub(crate) fate: Option<OpeningEntry>,
    pub(crate) genesis: Option<OpeningEntry>,
    pub(crate) first_content: Option<OpeningEntry>,
    pub(crate) failed: bool,
}

fn optional_entry(value: &Value) -> Result<Option<OpeningEntry>, WireError> {
    match value {
        Value::Null => Ok(None),
        value => OpeningEntry::restore(value).map(Some),
    }
}

impl PeerOpening {
    fn value(&self) -> Value {
        Value::Array(vec![
            self.fate.map_or(Value::Null, OpeningEntry::value),
            self.genesis.map_or(Value::Null, OpeningEntry::value),
            self.first_content.map_or(Value::Null, OpeningEntry::value),
            Value::Bool(self.failed),
        ])
    }

    fn restore(value: &Value, origin: ContactOrigin, epoch0: u64) -> Result<Self, WireError> {
        let fields = tuple(value, 4)?;
        let Value::Bool(failed) = fields[3] else {
            return Err(BAD);
        };
        let peer = Self {
            fate: optional_entry(&fields[0])?,
            genesis: optional_entry(&fields[1])?,
            first_content: optional_entry(&fields[2])?,
            failed,
        };
        if [peer.fate, peer.genesis, peer.first_content]
            .into_iter()
            .flatten()
            .any(|entry| entry.position.epoch < epoch0)
            || origin.is_requester() && peer.fate.is_some()
            || !origin.is_requester()
                && peer.genesis.is_some_and(|genesis| {
                    peer.fate
                        .is_none_or(|fate| fate.position >= genesis.position)
                })
            || peer.first_content.is_some_and(|content| {
                peer.genesis
                    .is_none_or(|genesis| genesis.position >= content.position)
            })
        {
            return Err(BAD);
        }
        Ok(peer)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum OpeningPredecessor {
    Designation,
    Genesis,
}

pub(crate) struct BlockedOpening {
    pub(crate) parent: [u8; 32],
    pub(crate) box_id: [u8; 32],
    pub(crate) predecessor: OpeningPredecessor,
}

pub(crate) struct Opening {
    pub(crate) origin: ContactOrigin,
    pub(crate) epoch0: u64,
    pub(crate) reply_placed: bool,
    pub(crate) local: LocalOpening,
    pub(crate) peer: PeerOpening,
    pub(crate) blocked: BTreeMap<(Position, [u8; 32]), BlockedOpening>,
}

impl std::fmt::Debug for Opening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opening").finish_non_exhaustive()
    }
}

impl Opening {
    pub(crate) fn new(origin: ContactOrigin, epoch0: u64) -> Self {
        Self {
            origin,
            epoch0,
            reply_placed: false,
            local: LocalOpening::Due,
            peer: PeerOpening::default(),
            blocked: BTreeMap::new(),
        }
    }

    pub(crate) fn parent_ready(&self, link: &BlockedOpening) -> bool {
        if self.peer.failed {
            return false;
        }
        match link.predecessor {
            OpeningPredecessor::Designation => self
                .peer
                .fate
                .is_some_and(|entry| entry.entry_id == link.parent),
            OpeningPredecessor::Genesis => {
                self.peer.first_content.is_some()
                    || self
                        .peer
                        .genesis
                        .is_some_and(|entry| entry.entry_id == link.parent)
            }
        }
    }

    pub(crate) fn value(&self) -> Value {
        Value::Array(vec![
            self.origin.value(),
            Value::Uint(self.epoch0),
            Value::Bool(self.reply_placed),
            self.local.value(),
            self.peer.value(),
            Value::Array(
                self.blocked
                    .iter()
                    .map(|((position, id), blocked)| {
                        Value::Array(vec![
                            position.value(),
                            b(id),
                            b(&blocked.parent),
                            b(&blocked.box_id),
                            u(match blocked.predecessor {
                                OpeningPredecessor::Designation => 0,
                                OpeningPredecessor::Genesis => 1,
                            }),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    pub(crate) fn restore(value: &Value) -> Result<Option<Self>, WireError> {
        if *value == Value::Null {
            return Ok(None);
        }
        let fields = tuple(value, 6)?;
        let origin = ContactOrigin::restore(&fields[0])?;
        let epoch0 = fields[1].uint()?;
        let Value::Bool(reply_placed) = fields[2] else {
            return Err(BAD);
        };
        let local = LocalOpening::restore(&fields[3])?;
        if local
            .genesis()
            .is_some_and(|entry| entry.position.epoch < epoch0)
            || origin.is_requester() && reply_placed
            || !origin.is_requester() && !reply_placed && local != LocalOpening::Due
        {
            return Err(BAD);
        }
        let peer = PeerOpening::restore(&fields[4], origin, epoch0)?;
        let mut blocked = BTreeMap::new();
        for row in fields[5].array()? {
            let row = tuple(row, 5)?;
            let position = Position::from_value(&row[0])?;
            let id = row[1].fixed()?;
            let parent = row[2].fixed()?;
            if origin.is_requester()
                || position.epoch < epoch0
                || id == parent
                || blocked
                    .insert(
                        (position, id),
                        BlockedOpening {
                            parent,
                            box_id: row[3].fixed()?,
                            predecessor: match row[4].uint()? {
                                0 => OpeningPredecessor::Designation,
                                1 => OpeningPredecessor::Genesis,
                                _ => return Err(BAD),
                            },
                        },
                    )
                    .is_some()
            {
                return Err(BAD);
            }
        }
        Ok(Some(Self {
            origin,
            epoch0,
            reply_placed,
            local,
            peer,
            blocked,
        }))
    }
}

pub(crate) struct StoredPrekey {
    pub(crate) body: PrekeyEntry,
    pub(crate) digest: [u8; 32],
}

impl StoredPrekey {
    pub(crate) fn from_genesis(body: PrekeyEntry, position: Position) -> Result<Self, WireError> {
        if body.start_epoch != position.epoch || body.supersedes.is_some() || body.burn {
            return Err(BAD);
        }
        let digest = hash_canonical(&body.value()?).map_err(|_| BAD)?;
        Ok(Self { body, digest })
    }

    fn value(&self) -> Value {
        Value::Array(vec![
            self.body.value().expect("validated prekey"),
            b(&self.digest),
        ])
    }

    fn restore(
        value: &Value,
        knowledge: &Knowledge,
        row: &WriterRow,
        genesis: OpeningEntry,
    ) -> Result<Self, WireError> {
        let fields = tuple(value, 2)?;
        let body = PrekeyEntry::from_value(&fields[0])?;
        let digest = fields[1].fixed()?;
        if body.start_epoch != genesis.position.epoch
            || body.supersedes.is_some()
            || body.burn
            || body.conv_id != knowledge.conv_id
            || body.persona_pub != row.card.persona_pub
            || body.cert_digest != cert_digest(&row.cert).map_err(|_| BAD)?
            || body.generation != row.generation
            || digest != hash_canonical(&fields[0]).map_err(|_| BAD)?
        {
            return Err(BAD);
        }
        EphemeralPublic::from_bytes(body.public_key)
            .validate()
            .map_err(|_| BAD)?;
        knowledge
            .verify_device_key(&row.cert)
            .map_err(|_| BAD)?
            .verify_strict(&body.signed_preimage()?, &body.sig)
            .map_err(|_| BAD)?;
        Ok(Self { body, digest })
    }
}

pub(crate) struct OwnPrekey {
    pub(crate) saved: StoredPrekey,
    pub(crate) private: Option<EphemeralSecret>,
    pub(crate) erase_at: WallTime,
    pub(crate) settle_epochs: u64,
}

impl OwnPrekey {
    fn value(&self) -> Value {
        Value::Array(vec![
            self.saved.value(),
            self.private
                .as_ref()
                .map_or(Value::Null, |key| b(key.as_bytes())),
            Value::Uint(self.erase_at.0.as_secs()),
            Value::Uint(self.settle_epochs),
        ])
    }

    fn restore(
        value: &Value,
        knowledge: &Knowledge,
        row: &WriterRow,
        genesis: OpeningEntry,
    ) -> Result<Self, WireError> {
        let fields = tuple(value, 4)?;
        let saved = StoredPrekey::restore(&fields[0], knowledge, row, genesis)?;
        let erase_at = WallTime(Duration::from_secs(fields[2].uint()?));
        let settle_epochs = fields[3].uint()?;
        let policy = PrekeyPolicy {
            window_epochs: saved.body.end_epoch - saved.body.start_epoch,
            settle_epochs,
        };
        if policy.bounds(knowledge.clock, saved.body.start_epoch)
            != Some((saved.body.end_epoch, erase_at))
        {
            return Err(BAD);
        }
        let private = if fields[1] == Value::Null {
            None
        } else {
            let secret = EphemeralSecret::from_bytes(Secret::new(fields[1].fixed()?));
            if secret.public_key().as_bytes() != &saved.body.public_key {
                return Err(BAD);
            }
            Some(secret)
        };
        Ok(Self {
            saved,
            private,
            erase_at,
            settle_epochs,
        })
    }
}

#[derive(Default)]
pub(crate) struct Prekeys {
    pub(crate) own: Option<OwnPrekey>,
    pub(crate) peer: Option<StoredPrekey>,
}

impl std::fmt::Debug for Prekeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prekeys").finish_non_exhaustive()
    }
}

impl Prekeys {
    pub(crate) fn value(&self) -> Value {
        Value::Array(vec![
            self.own.as_ref().map_or(Value::Null, OwnPrekey::value),
            self.peer.as_ref().map_or(Value::Null, StoredPrekey::value),
        ])
    }

    pub(crate) fn restore(
        value: &Value,
        opening: Option<&Opening>,
        knowledge: &Knowledge,
        local: Option<&WriterRow>,
    ) -> Result<Self, WireError> {
        let fields = tuple(value, 2)?;
        let Some(opening) = opening else {
            return if fields == [Value::Null, Value::Null] {
                Ok(Self::default())
            } else {
                Err(BAD)
            };
        };
        let own_row = local.ok_or(BAD)?;
        let peer_row = knowledge
            .writers
            .iter()
            .find(|row| row.cert != own_row.cert)
            .ok_or(BAD)?;
        let own = match (opening.local.genesis(), &fields[0]) {
            (None, Value::Null) => None,
            (Some(genesis), value) => Some(OwnPrekey::restore(value, knowledge, own_row, genesis)?),
            _ => return Err(BAD),
        };
        let peer = match (opening.peer.genesis, &fields[1]) {
            (None, Value::Null) => None,
            (Some(genesis), value) => {
                Some(StoredPrekey::restore(value, knowledge, peer_row, genesis)?)
            }
            _ => return Err(BAD),
        };
        Ok(Self { own, peer })
    }

    pub(crate) fn next_expiry(&self) -> Option<WallTime> {
        let own = self.own.as_ref()?;
        own.private.as_ref()?;
        Some(own.erase_at)
    }

    pub(crate) fn erase_due(&mut self, now: WallTime) -> bool {
        self.own
            .as_mut()
            .is_some_and(|own| now >= own.erase_at && own.private.take().is_some())
    }
}

impl Snapshot {
    pub(crate) fn retire_unowned_processing(&mut self) {
        let blocked: BTreeSet<_> = self
            .conversations
            .values()
            .filter_map(|conv| conv.opening.as_ref())
            .flat_map(|opening| opening.blocked.values().map(|link| link.box_id))
            .collect();
        self.batch.processing.retain(|id, _| {
            blocked.contains(id)
                || self
                    .batch
                    .remaining
                    .as_ref()
                    .is_some_and(|ids| ids.contains(id))
        });
    }

    pub(crate) fn validate_openings(&self) -> Result<(), WireError> {
        for accepted in &self.accepted_knocks {
            let origin = ContactOrigin::Accepter {
                thread_id: accepted.thread_id,
            };
            if self
                .conversations
                .get(&accepted.accepted.keys.conv_id)
                .and_then(|conv| conv.opening.as_ref())
                .is_none_or(|opening| opening.origin != origin)
            {
                return Err(BAD);
            }
        }
        for candidate in &self.acceptance_candidates {
            let expected = ContactOrigin::Requester {
                thread_id: candidate.thread_id,
                e_b: candidate.accepted.binding.ephemeral_public,
            };
            let opening = self
                .conversations
                .get(&candidate.accepted.keys.conv_id)
                .and_then(|conv| conv.opening.as_ref());
            match (candidate.root, opening) {
                (CandidateRoot::Pending, None) => {}
                (CandidateRoot::Settled { epoch0, .. }, Some(opening))
                    if opening.origin == expected && opening.epoch0 == epoch0 => {}
                _ => return Err(BAD),
            }
        }
        for (&conv_id, conv) in &self.conversations {
            let Some(opening) = &conv.opening else {
                if self
                    .outbox
                    .iter()
                    .any(|entry| entry.conv_id == conv_id && !entry.control_offsets.is_empty())
                {
                    return Err(BAD);
                }
                continue;
            };
            let (offer, accepted) = self.opening_handshake(conv_id, opening)?;
            let local = self.self_identity.as_ref().ok_or(BAD)?;
            let expected = Knowledge::from_first_contact(
                offer,
                accepted,
                local,
                opening.origin,
                opening.epoch0,
            )
            .map_err(|_| BAD)?;
            validate_opening_author(conv, opening, &expected, local.local().cert)?;
            self.validate_exact_opening(conv_id, opening)?;
            if opening
                .blocked
                .values()
                .any(|link| !self.batch.processing.contains_key(&link.box_id))
            {
                return Err(BAD);
            }
        }
        Ok(())
    }

    fn opening_handshake(
        &self,
        conv_id: [u8; 32],
        opening: &Opening,
    ) -> Result<(&KnockOffer, &OpenedAcceptance), WireError> {
        match opening.origin {
            ContactOrigin::Accepter { thread_id } => {
                let row = self
                    .accepted_knocks
                    .iter()
                    .find(|row| row.thread_id == thread_id && row.accepted.keys.conv_id == conv_id)
                    .ok_or(BAD)?;
                let inbound = self
                    .inbound_knocks
                    .iter()
                    .find(|thread| thread.opened.keys.thread_id == thread_id)
                    .ok_or(BAD)?;
                if first_contact_epoch(row.accept_epoch, inbound.opened.offer.terms.epoch_hours)
                    != Some(opening.epoch0)
                    || !opening.reply_placed
                        && row.drops().values().any(|drop| !drop.placement_pending)
                {
                    return Err(BAD);
                }
                Ok((&inbound.opened.offer, &row.accepted))
            }
            ContactOrigin::Requester { thread_id, e_b } => {
                let row = self.acceptance_candidates.iter().find(|row|
                    row.thread_id == thread_id
                    && row.accepted.keys.conv_id == conv_id
                    && row.accepted.binding.ephemeral_public == e_b
                    && matches!(row.root, CandidateRoot::Settled { epoch0, .. } if epoch0 == opening.epoch0)
                ).ok_or(BAD)?;
                let offer = self
                    .outbound_knocks
                    .iter()
                    .find(|thread| thread.thread.keys.thread_id == thread_id)
                    .map(|live| &live.thread.offer)
                    .or_else(|| {
                        self.terminal_knocks
                            .iter()
                            .find(|terminal| terminal.thread_id == thread_id)?
                            .offer()
                    })
                    .ok_or(BAD)?;
                Ok((offer, &row.accepted))
            }
        }
    }

    fn validate_exact_opening(
        &self,
        conv_id: [u8; 32],
        opening: &Opening,
    ) -> Result<(), WireError> {
        let mut controls = self
            .outbox
            .iter()
            .filter(|entry| entry.conv_id == conv_id && !entry.control_offsets.is_empty());
        match (opening.local, controls.next()) {
            (LocalOpening::Committed(transaction, last), Some(exact)) => {
                let count = if opening.origin.is_requester() { 2 } else { 1 };
                if transaction != exact.transaction
                    || last.position != exact.position
                    || last.entry_id != exact.entry_id
                    || exact.count() != count
                    || exact.control_offsets.len() as u64 != count
                    || controls.next().is_some()
                {
                    return Err(BAD);
                }
            }
            (LocalOpening::Committed(..), None) | (_, Some(_)) => return Err(BAD),
            _ => {}
        }
        Ok(())
    }
}

impl Conversation {
    pub(crate) fn opening_needs_history(&self) -> bool {
        self.opening.as_ref().is_some_and(|opening| {
            !opening.peer.failed
                && (opening.peer.genesis.is_none()
                    || !opening.origin.is_requester() && opening.peer.first_content.is_none())
        })
    }

    pub(crate) fn private_live_receive(&self, private_live: bool) -> bool {
        private_live && !self.opening_needs_history()
    }

    pub(crate) fn receive_epochs(
        &self,
        now: WallTime,
        private_live: bool,
    ) -> std::ops::RangeInclusive<u64> {
        let epochs = self
            .knowledge
            .receive_epochs(now, self.private_live_receive(private_live));
        if let Some(opening) = &self.opening {
            (*epochs.start()).max(opening.epoch0)..=*epochs.end()
        } else {
            epochs
        }
    }

    pub(crate) fn from_first_contact(
        offer: &KnockOffer,
        accepted: &OpenedAcceptance,
        identity: &crate::identity::SelfIdentity,
        origin: ContactOrigin,
        epoch0: u64,
    ) -> Result<Self, WireError> {
        use crate::author::{Author, WriterIdentity};
        let knowledge = Knowledge::from_first_contact(offer, accepted, identity, origin, epoch0)
            .map_err(|_| BAD)?;
        let local = knowledge
            .writers
            .iter()
            .find(|row| row.cert == identity.local().cert)
            .ok_or(BAD)?;
        let tip = local
            .tip
            .as_ref()
            .ok_or(BAD)?
            .advance(epoch0, 0)
            .map_err(|_| BAD)?;
        let author = Author::new(
            WriterIdentity {
                local: identity.local().clone(),
                stream_index: local.stream_index,
            },
            tip,
            None,
            Vec::new(),
        );
        let mut conv = Self::new(knowledge, Some(author));
        conv.opening = Some(Opening::new(origin, epoch0));
        Ok(conv)
    }
}

fn validate_opening_author(
    conv: &Conversation,
    opening: &Opening,
    expected: &Knowledge,
    local: airgraph_wire::schema::DeviceCert,
) -> Result<(), WireError> {
    let author = conv.author.as_ref().ok_or(BAD)?;
    let knowledge = &conv.knowledge;
    if !knowledge.is_established()
        || knowledge.clock != expected.clock
        || !airgraph_crypto::constant_time_eq(
            knowledge.secret.as_bytes(),
            expected.secret.as_bytes(),
        )
        || knowledge.writers.len() != expected.writers.len()
        || author.identity.local.cert != local
        || author.tip.epoch < opening.epoch0
        || author
            .high_water()
            .is_some_and(|mark| mark.epoch < opening.epoch0)
        || opening.local.genesis().is_some_and(|genesis| {
            author
                .head_position()
                .is_none_or(|head| head < genesis.position)
        })
    {
        return Err(BAD);
    }
    for (row, original) in knowledge.writers.iter().zip(&expected.writers) {
        if row.card != original.card
            || row.cert != original.cert
            || row.stream_index != original.stream_index
            || row.generation != original.generation
            || row.status != original.status
            || row.tip.as_ref().is_none_or(|tip| {
                tip.epoch < opening.epoch0
                    || tip.epoch == opening.epoch0
                        && !airgraph_crypto::constant_time_eq(
                            tip.chain.as_bytes(),
                            original
                                .tip
                                .as_ref()
                                .expect("first-contact root")
                                .chain
                                .as_bytes(),
                        )
            })
            || row.cert == local && author.identity.stream_index != row.stream_index
        {
            return Err(BAD);
        }
    }
    Ok(())
}
