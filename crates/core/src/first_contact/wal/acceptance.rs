use super::*;
use crate::first_contact::accept::{
    AcceptBinding, AcceptError, KeptAcceptance, OpenedAcceptance, acceptance_transcript_hash,
    derive_at_a, keys_from_master, one_box_inner_capacity, parse_row, validate_record_box,
    validate_roster,
};
use crate::identity::WriterRow;
use airgraph_crypto::{SecretBytes, constant_time_eq as secret_eq};
use std::collections::BTreeMap;

const BAD: WireError = WireError::Schema("acceptance record");

/// The exact body and its independent tenant placement duty.
#[derive(Debug)]
pub struct ReplyDrop {
    pub boxed: VerifiedBox,
    pub sealed_at: WallTime,
    pub placement_pending: bool,
}

struct ReplyCache {
    plaintext: SecretBytes,
    drops: BTreeMap<u64, ReplyDrop>,
}

/// B's durable output. The admitted thread stays in the same checkpoint.
pub struct AcceptedKnock {
    pub thread_id: [u8; 32],
    pub accepted: OpenedAcceptance,
    pub accept_epoch: u64,
    pub first_seen: WallTime,
    pub reanswer_until: WallTime,
    cache: Option<ReplyCache>,
}

impl std::fmt::Debug for AcceptedKnock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedKnock").finish_non_exhaustive()
    }
}

impl AcceptedKnock {
    pub fn new(
        thread: &InboundKnock,
        local: &SelfIdentity,
        kept: &KeptAcceptance,
        now: WallTime,
        boxed: VerifiedBox,
    ) -> Result<Self, AcceptError> {
        let accepted = kept.open_record(&local.card())?;
        if !secret_eq(
            accepted.binding.reply_entropy.as_bytes(),
            thread.opened.offer.reply_entropy.as_bytes(),
        ) || accepted.cert != local.local().cert
        {
            return Err(BAD.into());
        }
        validate_record_box(
            &boxed,
            &accepted,
            &thread.opened.keys,
            kept.inner_plaintext(),
        )?;
        let received = WallTime(Duration::from_secs(thread.received.0.as_secs()));
        let sealed_at = WallTime(Duration::from_secs(now.0.as_secs()));
        let mut row = Self {
            thread_id: thread.opened.keys.thread_id,
            accepted,
            accept_epoch: wall_epoch(now),
            first_seen: received,
            reanswer_until: thread.accept_until(),
            cache: Some(ReplyCache {
                plaintext: SecretBytes::new(kept.inner_plaintext().to_vec()),
                drops: BTreeMap::new(),
            }),
        };
        row.add_drop(ReplyDrop {
            boxed,
            sealed_at,
            placement_pending: true,
        })?;
        Ok(row)
    }

    pub fn cached(&self) -> bool {
        self.cache.is_some()
    }

    pub fn drops(&self) -> &BTreeMap<u64, ReplyDrop> {
        static EMPTY: BTreeMap<u64, ReplyDrop> = BTreeMap::new();
        self.cache.as_ref().map_or(&EMPTY, |cache| &cache.drops)
    }

    pub fn drop_mut(&mut self, epoch: u64) -> Option<&mut ReplyDrop> {
        self.cache.as_mut()?.drops.get_mut(&epoch)
    }

    pub(crate) fn forget_uncommitted_drop(&mut self, epoch: u64) {
        if epoch != self.accept_epoch
            && let Some(cache) = &mut self.cache
        {
            cache.drops.remove(&epoch);
        }
    }

    pub fn add_drop(&mut self, drop: ReplyDrop) -> Result<(), AcceptError> {
        let epoch = wall_epoch(drop.sealed_at);
        check_placement(&drop.boxed, &self.accepted, epoch)?;
        if epoch < self.accept_epoch
            || drop.sealed_at < self.first_seen
            || drop.sealed_at >= self.reanswer_until
        {
            return Err(BAD.into());
        }
        let cache = self.cache.as_mut().ok_or(BAD)?;
        if cache
            .drops
            .last_key_value()
            .is_some_and(|(&last, _)| last >= epoch)
        {
            return Err(BAD.into());
        }
        cache.drops.insert(epoch, drop);
        Ok(())
    }

    pub fn seal_drop(
        &self,
        knock: &OpenedKnock,
        epoch: u64,
        depth: u16,
        entropy: &mut dyn Entropy,
    ) -> Result<VerifiedBox, AcceptError> {
        let cache = self.cache.as_ref().ok_or(BAD)?;
        KeptAcceptance::from_record(&self.accepted, cache.plaintext.as_slice())?.seal_drop(
            &knock.keys,
            epoch,
            depth,
            entropy,
        )
    }

    pub fn expire(&mut self, now: WallTime) -> bool {
        now >= self.reanswer_until && self.cache.take().is_some()
    }

    pub(crate) fn value(&self, archive: bool) -> Value {
        let cache = self.cache.as_ref().map_or(Value::Null, |cache| {
            Value::Array(vec![
                b(cache.plaintext.as_slice()),
                Value::Array(
                    cache
                        .drops
                        .iter()
                        .map(|(&epoch, drop)| {
                            let descriptor = if archive {
                                drop.boxed.archive_descriptor().transfer_value()
                            } else {
                                drop.boxed.transfer_value()
                            };
                            Value::Array(vec![
                                Value::Uint(epoch),
                                Value::Uint(drop.sealed_at.0.as_secs()),
                                drop.boxed.placement().value(),
                                descriptor,
                                Value::Bool(drop.placement_pending),
                            ])
                        })
                        .collect(),
                ),
            ])
        });
        Value::Array(vec![
            b(&self.thread_id),
            output_value(&self.accepted),
            Value::Uint(self.accept_epoch),
            Value::Uint(self.first_seen.0.as_secs()),
            Value::Uint(self.reanswer_until.0.as_secs()),
            cache,
        ])
    }

    pub(crate) fn restore(
        value: &Value,
        local: &SelfIdentity,
        thread: &InboundKnock,
    ) -> Result<Self, WireError> {
        let a = tuple(value, 6)?;
        let accepted = parse_output(&a[1], &local.card())?;
        let accept_epoch = a[2].uint()?;
        let first_seen = WallTime(Duration::from_secs(a[3].uint()?));
        let reanswer_until = WallTime(Duration::from_secs(a[4].uint()?));
        if first_seen.0.as_secs() != thread.received.0.as_secs()
            || reanswer_until != thread.accept_until()
            || accept_epoch < thread.opened.posted_epoch
            || accepted.cert != local.local().cert
            || !secret_eq(
                accepted.binding.reply_entropy.as_bytes(),
                thread.opened.offer.reply_entropy.as_bytes(),
            )
            || acceptance_transcript_hash(
                &thread.opened,
                &local.card(),
                &accepted.binding.ephemeral_public,
                &accepted.ct_2,
            )
            .map_err(|_| BAD)?
                != accepted.transcript_hash
        {
            return Err(BAD);
        }
        let mut row = Self {
            thread_id: a[0].fixed()?,
            accepted,
            accept_epoch,
            first_seen,
            reanswer_until,
            cache: None,
        };
        if a[5] != Value::Null {
            row.restore_cache(&a[5], local, thread)?;
        }
        Ok(row)
    }

    fn restore_cache(
        &mut self,
        value: &Value,
        local: &SelfIdentity,
        thread: &InboundKnock,
    ) -> Result<(), WireError> {
        let fields = tuple(value, 2)?;
        let plaintext = fields[0].bytes()?;
        if plaintext.len() > one_box_inner_capacity().map_err(|_| BAD)? {
            return Err(BAD);
        }
        let kept = KeptAcceptance::from_record(&self.accepted, plaintext).map_err(|_| BAD)?;
        let checked = kept.open_record(&local.card()).map_err(|_| BAD)?;
        let expected = self.accepted.roster.iter().map(WriterRow::value).collect();
        let actual = checked.roster.iter().map(WriterRow::value).collect();
        let mut expected = Value::Array(expected);
        let mut actual = Value::Array(actual);
        let same = expected == actual;
        erase_value(&mut expected);
        erase_value(&mut actual);
        if !same
            || checked.stream_index != self.accepted.stream_index
            || checked.cert != self.accepted.cert
        {
            return Err(BAD);
        }
        self.cache = Some(ReplyCache {
            plaintext: SecretBytes::new(plaintext.to_vec()),
            drops: BTreeMap::new(),
        });
        for value in fields[1].array()? {
            let d = tuple(value, 5)?;
            let epoch = d[0].uint()?;
            let sealed_at = WallTime(Duration::from_secs(d[1].uint()?));
            let paid = Shelf::from_value(&d[2])?;
            let boxed = VerifiedBox::transfer_restore(&d[3], paid)?;
            let Value::Bool(placement_pending) = d[4] else {
                return Err(BAD);
            };
            if epoch != wall_epoch(sealed_at)
                || boxed.placement() != paid
                || (epoch != self.accept_epoch && epoch > thread.latest_admitted_epoch)
            {
                return Err(BAD);
            }
            if !boxed.is_archived() {
                validate_record_box(&boxed, &self.accepted, &thread.opened.keys, plaintext)
                    .map_err(|_| BAD)?;
            }
            self.add_drop(ReplyDrop {
                boxed,
                sealed_at,
                placement_pending,
            })
            .map_err(|_| BAD)?;
        }
        if self.drops().first_key_value().map(|(&epoch, _)| epoch) != Some(self.accept_epoch) {
            return Err(BAD);
        }
        Ok(())
    }

    pub(crate) fn validate_body(
        &self,
        thread: &InboundKnock,
        body: &VerifiedBox,
    ) -> Result<(), WireError> {
        let plaintext = self.cache.as_ref().ok_or(BAD)?.plaintext.as_slice();
        validate_record_box(body, &self.accepted, &thread.opened.keys, plaintext).map_err(|_| BAD)
    }
}

impl InboundKnock {
    pub fn accept_until(&self) -> WallTime {
        let first = self.received.0.as_secs();
        let seconds = self.opened.offer.terms.window_hours.saturating_mul(3600);
        WallTime(Duration::from_secs(first.saturating_add(seconds)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateRoot {
    Pending,
    Settled {
        epoch0: u64,
        witness: Option<crate::opening::OpeningEntry>,
    },
}

impl CandidateRoot {
    fn value(self) -> Value {
        match self {
            Self::Pending => Value::Null,
            Self::Settled { epoch0, witness } => Value::Array(vec![
                Value::Uint(epoch0),
                witness.map_or(Value::Null, crate::opening::OpeningEntry::value),
            ]),
        }
    }

    fn restore(value: &Value, owner: &PostedOffer<'_>) -> Result<Self, WireError> {
        if *value == Value::Null {
            return Ok(Self::Pending);
        }
        let fields = tuple(value, 2)?;
        let epoch0 = fields[0].uint()?;
        let hours = owner.offer.terms.epoch_hours;
        if !owner
            .posted_epochs
            .iter()
            .any(|&posted| crate::opening::first_contact_epoch(posted, hours) == Some(epoch0))
        {
            return Err(BAD);
        }
        let witness = if fields[1] == Value::Null {
            None
        } else {
            let witness = crate::opening::OpeningEntry::restore(&fields[1])?;
            if witness.position.epoch < epoch0 {
                return Err(BAD);
            }
            Some(witness)
        };
        Ok(Self::Settled { epoch0, witness })
    }
}

pub(super) struct PostedOffer<'a> {
    pub path: &'a ContactPath,
    pub offer: &'a KnockOffer,
    pub first_drop: WallTime,
    pub posted_epochs: &'a BTreeSet<u64>,
}

impl ContactPath {
    // Only signed succession events anchor a generation. For a bare card
    // the authenticated active row supplies it, never the mailbox posting.
    pub(crate) fn accepts(&self, accepted: &OpenedAcceptance) -> bool {
        matches!(accepted.roster.as_slice(), [row]
            if row.card == self.card()
                && row.generation != 0
                && self.generation().is_none_or(|g| g == row.generation)
                && row.status == 0
                && row.cert == accepted.cert
                && row.stream_index == accepted.stream_index)
    }
}

pub struct AcceptanceCandidate {
    pub thread_id: [u8; 32],
    pub found_epoch: u64,
    pub accepted: OpenedAcceptance,
    pub root: CandidateRoot,
}

impl std::fmt::Debug for AcceptanceCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptanceCandidate")
            .finish_non_exhaustive()
    }
}

impl AcceptanceCandidate {
    pub(crate) fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.thread_id),
            Value::Uint(self.found_epoch),
            output_value(&self.accepted),
            self.root.value(),
        ])
    }

    pub(crate) fn restore(
        value: &Value,
        local: &SelfIdentity,
        thread: &OutboundKnock,
    ) -> Result<Self, WireError> {
        let candidate = Self::parse(
            value,
            PostedOffer {
                path: &thread.path,
                offer: &thread.thread.offer,
                first_drop: thread.first_drop.ok_or(BAD)?,
                posted_epochs: &thread.posted_epochs,
            },
        )?;
        candidate.check_live(local, thread)?;
        Ok(candidate)
    }

    pub(super) fn parse(value: &Value, owner: PostedOffer<'_>) -> Result<Self, WireError> {
        let a = tuple(value, 4)?;
        let accepted = parse_output(&a[2], &owner.path.card())?;
        let first = owner.first_drop;
        let found_epoch = a[1].uint()?;
        if !owner.path.accepts(&accepted)
            || found_epoch < wall_epoch(first)
            || found_epoch.saturating_mul(airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600)
                >= first
                    .0
                    .as_secs()
                    .saturating_add(owner.offer.terms.window_hours.saturating_mul(3600))
            || !secret_eq(
                accepted.binding.reply_entropy.as_bytes(),
                owner.offer.reply_entropy.as_bytes(),
            )
        {
            return Err(BAD);
        }
        Ok(Self {
            thread_id: a[0].fixed()?,
            found_epoch,
            accepted,
            root: CandidateRoot::restore(&a[3], &owner)?,
        })
    }

    pub(super) fn check_live(
        &self,
        local: &SelfIdentity,
        thread: &OutboundKnock,
    ) -> Result<(), WireError> {
        let accepted = &self.accepted;
        if self.thread_id != thread.thread.keys.thread_id
            || thread.path.card() != thread.thread.recipient
            || !thread.path.accepts(accepted)
            || !secret_eq(
                accepted.binding.reply_entropy.as_bytes(),
                thread.thread.offer.reply_entropy.as_bytes(),
            )
        {
            return Err(BAD);
        }
        derive_at_a(
            local,
            &thread.thread,
            &accepted.binding.ephemeral_public,
            &accepted.ct_2,
            |keys, hash| {
                if hash != accepted.transcript_hash
                    || !secret_eq(keys.master.as_bytes(), accepted.keys.master.as_bytes())
                {
                    return Err(CryptoError::Authentication);
                }
                Ok(())
            },
        )
        .map_err(|_| BAD)
    }
}

fn check_placement(
    boxed: &VerifiedBox,
    accepted: &OpenedAcceptance,
    epoch: u64,
) -> Result<(), AcceptError> {
    let paid = boxed.placement();
    if paid.depth() == 0
        || paid
            != reply_shelf(
                accepted.binding.reply_entropy.as_bytes(),
                epoch,
                paid.depth(),
            )?
    {
        return Err(BAD.into());
    }
    Ok(())
}

fn output_value(accepted: &OpenedAcceptance) -> Value {
    Value::Array(vec![
        b(accepted.binding.reply_entropy.as_bytes()),
        b(&accepted.binding.ephemeral_public),
        b(&accepted.ct_2),
        b(&accepted.transcript_hash),
        b(&accepted.keys.conv_id),
        b(accepted.keys.master.as_bytes()),
        b(&accepted.stream_index),
        accepted.cert.value(),
        Value::Array(accepted.roster.iter().map(WriterRow::value).collect()),
    ])
}

fn parse_output(value: &Value, card: &Card) -> Result<OpenedAcceptance, WireError> {
    let a = tuple(value, 9)?;
    let keys = keys_from_master(Secret::new(a[5].fixed()?)).map_err(|_| BAD)?;
    let stream_index = a[6].fixed()?;
    let cert = DeviceCert::from_value(&a[7])?;
    if keys.conv_id != a[4].fixed::<32>()? || cert.persona_pub != card.persona_pub {
        return Err(BAD);
    }
    let mut roster = a[8]
        .array()?
        .iter()
        .map(parse_row)
        .collect::<Result<Vec<_>, _>>()?;
    if roster
        .iter()
        .any(|row| row.cert == cert && row.stream_index == stream_index && row.tip.is_some())
    {
        return Err(BAD);
    }
    validate_roster(&mut roster, card, &cert, &stream_index).map_err(|_| BAD)?;
    Ok(OpenedAcceptance {
        binding: AcceptBinding {
            reply_entropy: Secret::new(a[0].fixed()?),
            ephemeral_public: a[1].fixed()?,
        },
        ct_2: a[2].fixed()?,
        transcript_hash: a[3].fixed()?,
        keys,
        stream_index,
        cert,
        roster,
    })
}
