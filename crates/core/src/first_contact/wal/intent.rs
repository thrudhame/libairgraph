//! The pre-thread WAL holds only the submitted terms and public authority.
use super::*;
use crate::first_contact::card_mailbox::{CardSweep, Selection};
use crate::identity::validate_shareable_card;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactStatus {
    Checking,
    Unavailable,
    Conflict,
}

impl ContactStatus {
    pub(crate) fn value(self) -> Value {
        Value::Uint(match self {
            Self::Checking => 0,
            Self::Unavailable => 1,
            Self::Conflict => 2,
        })
    }

    pub(crate) fn parse(value: &Value) -> Result<Self, WireError> {
        match value.uint()? {
            0 => Ok(Self::Checking),
            1 => Ok(Self::Unavailable),
            2 => Ok(Self::Conflict),
            _ => Err(WireError::Schema("pending contact status")),
        }
    }
}

#[derive(Clone)]
enum State {
    Checking,
    Unavailable,
    Conflict(Box<(ContactPath, ContactPath)>),
}

#[derive(Clone)]
pub struct PendingContact {
    pub request_id: [u8; 32],
    pub path: ContactPath,
    pub terms: KnockTerms,
    bundled: Option<Box<[u8; 1184]>>,
    state: State,
}

impl std::fmt::Debug for PendingContact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingContact")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl PendingContact {
    pub(crate) fn submit(
        local: &SelfIdentity,
        card: Card,
        bundled: Option<[u8; 1184]>,
        terms: KnockTerms,
        entropy: &mut dyn Entropy,
    ) -> Result<Self, CryptoError> {
        check_intent(local, card, &terms)?;
        let path = ContactPath::new(card)?;
        if let Some(key) = &bundled {
            validate_shareable_card(&card, key).map_err(|_| CryptoError::InvalidKey)?;
        }
        Ok(Self {
            request_id: draw(entropy)?,
            path,
            bundled: bundled.map(Box::new),
            terms,
            state: State::Checking,
        })
    }

    pub fn status(&self) -> ContactStatus {
        match self.state {
            State::Checking => ContactStatus::Checking,
            State::Unavailable => ContactStatus::Unavailable,
            State::Conflict(..) => ContactStatus::Conflict,
        }
    }

    pub fn conflict(&self) -> Option<(&ContactPath, &ContactPath)> {
        match &self.state {
            State::Conflict(pair) => Some((&pair.0, &pair.1)),
            _ => None,
        }
    }

    pub fn sweep(&self, epoch: u64) -> Result<CardSweep, CryptoError> {
        if self.conflict().is_some() {
            return Err(CryptoError::Authentication);
        }
        CardSweep::new(&self.path, epoch, self.bundled.as_deref())
    }

    // Only the owner of the completed, fenced sweep can initiate this
    // transition. A raw key or a selection supplied by the app cannot.
    pub(crate) fn resolve(
        &mut self,
        local: &SelfIdentity,
        now: WallTime,
        sweep: CardSweep,
        entropy: &mut dyn Entropy,
    ) -> Result<Option<OutboundKnock>, CryptoError> {
        if self.conflict().is_some()
            || !sweep.matches_request(&self.path, wall_epoch(now), self.bundled.as_deref())
        {
            return Err(CryptoError::Authentication);
        }
        match sweep.finish() {
            Selection::Key(key) => {
                let thread =
                    build_knock_thread(local, self.path.card(), &key, self.terms.clone(), entropy)?;
                let started = WallTime(Duration::from_secs(now.0.as_secs()));
                let mut row = OutboundKnock::with_path(started, thread, self.path.clone());
                row.request_id = Some(self.request_id);
                return Ok(Some(row));
            }
            Selection::Unavailable => self.state = State::Unavailable,
            Selection::Successor(path) => {
                if path.contains_persona(&local.card().persona_pub) {
                    return Err(CryptoError::InvalidKey);
                }
                self.path = path;
                self.bundled = None;
                self.state = State::Checking;
            }
            Selection::Conflict { first, second } => {
                self.bundled = None;
                self.state = State::Conflict(Box::new((first, second)));
            }
        }
        Ok(None)
    }

    pub(crate) fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.request_id),
            self.path.value(),
            self.bundled.as_deref().map_or(Value::Null, |key| b(key)),
            Value::Array(self.terms.fields().into()),
            self.status().value(),
            self.conflict().map_or(Value::Null, |(first, second)| {
                Value::Array(vec![first.value(), second.value()])
            }),
        ])
    }

    pub(crate) fn restore(value: &Value, local: &SelfIdentity) -> Result<Self, WireError> {
        let a = tuple(value, 6)?;
        let bad = WireError::Schema("pending contact authority");
        let path = ContactPath::from_value(&a[1]).map_err(|_| bad)?;
        let terms = KnockTerms::from_fields(tuple(&a[3], 3)?)?;
        check_intent(local, path.card(), &terms).map_err(|_| bad)?;
        if path.contains_persona(&local.card().persona_pub) {
            return Err(bad);
        }
        let state = match (ContactStatus::parse(&a[4])?, &a[5]) {
            (ContactStatus::Checking, Value::Null) => State::Checking,
            (ContactStatus::Unavailable, Value::Null) => State::Unavailable,
            (ContactStatus::Conflict, evidence) => {
                let pair = tuple(evidence, 2)?;
                let first = ContactPath::from_value(&pair[0]).map_err(|_| bad)?;
                let second = ContactPath::from_value(&pair[1]).map_err(|_| bad)?;
                if !path.verifies_conflict(&first, &second) {
                    return Err(bad);
                }
                State::Conflict(Box::new((first, second)))
            }
            _ => return Err(bad),
        };
        let bundled = match &a[2] {
            Value::Null => None,
            key if matches!(state, State::Checking) && path.generation().is_none() => {
                let key = key.fixed()?;
                validate_shareable_card(&path.card(), &key).map_err(|_| bad)?;
                Some(Box::new(key))
            }
            _ => return Err(bad),
        };
        Ok(Self {
            request_id: a[0].fixed()?,
            path,
            terms,
            bundled,
            state,
        })
    }
}
