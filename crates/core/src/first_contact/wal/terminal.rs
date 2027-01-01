//! A terminal fact owns no sending material. Only an already installed
//! opening can retain the public offer and its checked outcome binding.
use super::acceptance::PostedOffer;
use super::*;
use crate::first_contact::card_mailbox::{CardSweep, Selection};

const BAD: WireError = WireError::Schema("terminal knock");

#[derive(Debug)]
pub enum TerminalReason {
    Expired(ContactPath),
    Conflict(ContactPath, ContactPath),
}

#[derive(Debug)]
struct OpeningReceipt {
    offer: KnockOffer,
    first_drop: WallTime,
    posted_epochs: BTreeSet<u64>,
}

#[derive(Debug)]
pub struct TerminalKnock {
    pub thread_id: [u8; 32],
    pub request_id: Option<[u8; 32]>,
    pub path: ContactPath,
    pub reason: TerminalReason,
    receipt: Option<Box<OpeningReceipt>>,
    binding: [u8; 32],
}

impl TerminalKnock {
    pub(crate) fn observe(
        live: &OutboundKnock,
        epoch: u64,
        sweep: &CardSweep,
        local: &SelfIdentity,
        candidates: &[AcceptanceCandidate],
    ) -> Result<Option<Self>, WireError> {
        if !sweep.matches_request(&live.path, epoch, None) {
            return Ok(None);
        }
        let reason = match sweep.selection() {
            Selection::Successor(path) => TerminalReason::Expired(path),
            Selection::Conflict { first, second } => TerminalReason::Conflict(first, second),
            _ => return Ok(None),
        };
        let mut row = Self {
            thread_id: live.thread.keys.thread_id,
            request_id: live.request_id,
            path: live.path.clone(),
            reason,
            receipt: None,
            binding: [0; 32],
        };
        for candidate in candidates {
            if candidate.thread_id == row.thread_id && candidate.root != CandidateRoot::Pending {
                candidate.check_live(local, live)?;
                if row.receipt.is_none() {
                    let mut fields = Value::Array(live.thread.offer.fields());
                    let offer = KnockOffer::from_fields(fields.array()?);
                    erase_value(&mut fields);
                    row.receipt = Some(Box::new(OpeningReceipt {
                        offer: offer?,
                        first_drop: live.first_drop.ok_or(BAD)?,
                        posted_epochs: live.posted_epochs.clone(),
                    }));
                }
            }
        }
        row.binding = row.outcome_binding(candidates)?;
        Ok(Some(row))
    }

    pub(crate) fn offer(&self) -> Option<&KnockOffer> {
        Some(&self.receipt.as_ref()?.offer)
    }

    fn fields(&self) -> Vec<Value> {
        let reason = match &self.reason {
            TerminalReason::Expired(next) => vec![next.value()],
            TerminalReason::Conflict(first, second) => vec![first.value(), second.value()],
        };
        vec![
            b(&self.thread_id),
            self.request_id.as_ref().map_or(Value::Null, |id| b(id)),
            self.path.value(),
            Value::Array(reason),
            self.receipt.as_ref().map_or(Value::Null, |receipt| {
                Value::Array(vec![
                    Value::Array(receipt.offer.fields()),
                    Value::Uint(receipt.first_drop.0.as_secs()),
                    Value::Array(
                        receipt
                            .posted_epochs
                            .iter()
                            .copied()
                            .map(Value::Uint)
                            .collect(),
                    ),
                ])
            }),
        ]
    }

    // Local consistency only. The authenticated transcript includes ct_1;
    // after erasure it is an outcome, not a reconstructible preimage.
    fn outcome_binding(&self, candidates: &[AcceptanceCandidate]) -> Result<[u8; 32], WireError> {
        let mut fields = self.fields();
        let outcomes: Vec<_> = candidates
            .iter()
            .filter(|c| c.thread_id == self.thread_id && c.root != CandidateRoot::Pending)
            .map(AcceptanceCandidate::value)
            .collect();
        let has_outcome = !outcomes.is_empty();
        fields.push(Value::Array(outcomes));
        let mut value = Value::Array(fields);
        let digest = hash_canonical(&value);
        erase_value(&mut value);
        if self.receipt.is_some() != has_outcome {
            return Err(BAD);
        }
        digest.map_err(|_| BAD)
    }

    pub(crate) fn bind_late_witness(
        &mut self,
        candidates: &[AcceptanceCandidate],
    ) -> Result<(), WireError> {
        self.binding = self.outcome_binding(candidates)?;
        Ok(())
    }

    pub(crate) fn check_binding(
        &self,
        candidates: &[AcceptanceCandidate],
    ) -> Result<(), WireError> {
        if self.outcome_binding(candidates)? != self.binding {
            return Err(BAD);
        }
        Ok(())
    }

    pub(crate) fn value(&self) -> Value {
        let mut fields = self.fields();
        fields.push(b(&self.binding));
        Value::Array(fields)
    }

    pub(crate) fn restore(value: &Value, local: &SelfIdentity) -> Result<Self, WireError> {
        let a = tuple(value, 6)?;
        let thread_id = a[0].fixed()?;
        let request_id = match &a[1] {
            Value::Null => None,
            id => Some(id.fixed()?),
        };
        let parse = |value: &Value| ContactPath::from_value(value).map_err(|_| BAD);
        let path = parse(&a[2])?;
        if path.contains_persona(&local.card().persona_pub) {
            return Err(BAD);
        }
        let reason = match a[3].array()? {
            [next] => {
                let next = parse(next)?;
                if !next.extends(&path) || next == path {
                    return Err(BAD);
                }
                TerminalReason::Expired(next)
            }
            [first, second] => {
                let (first, second) = (parse(first)?, parse(second)?);
                if !path.verifies_conflict(&first, &second) {
                    return Err(BAD);
                }
                TerminalReason::Conflict(first, second)
            }
            _ => return Err(BAD),
        };
        let receipt = match &a[4] {
            Value::Null => None,
            value => {
                let fields = tuple(value, 3)?;
                let offer = KnockOffer::from_fields(tuple(&fields[0], 10)?)?;
                validate_offer(&offer, path.card()).map_err(|_| BAD)?;
                check_offer_size(&offer).map_err(|_| BAD)?;
                if offer.thread_id().map_err(|_| BAD)? != thread_id
                    || offer.sender != local.card()
                    || offer.cert != local.local().cert
                    || offer.generation != 1
                {
                    return Err(BAD);
                }
                let first_drop = WallTime(Duration::from_secs(fields[1].uint()?));
                let posted_epochs =
                    restore_posting_history(&fields[2], Some(first_drop), &offer.terms)?;
                Some(Box::new(OpeningReceipt {
                    offer,
                    first_drop,
                    posted_epochs,
                }))
            }
        };
        Ok(Self {
            thread_id,
            request_id,
            path,
            reason,
            receipt,
            binding: a[5].fixed()?,
        })
    }

    pub(crate) fn restore_candidate(
        &self,
        value: &Value,
    ) -> Result<AcceptanceCandidate, WireError> {
        let receipt = self.receipt.as_ref().ok_or(BAD)?;
        let candidate = AcceptanceCandidate::parse(
            value,
            PostedOffer {
                path: &self.path,
                offer: &receipt.offer,
                first_drop: receipt.first_drop,
                posted_epochs: &receipt.posted_epochs,
            },
        )?;
        if candidate.thread_id != self.thread_id || candidate.root == CandidateRoot::Pending {
            return Err(BAD);
        }
        Ok(candidate)
    }
}
