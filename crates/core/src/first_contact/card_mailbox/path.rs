//! Persist only the walk authenticated from the supplied card. A notice's
//! earlier history is needed to locate that anchor, not to replace it.
use crate::identity::next_commitment;
use airgraph_crypto::CryptoError;
use airgraph_crypto::persona::PersonaPublic;
use airgraph_crypto::sign::verify_strict;
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{Card, TypedObject, tuple};
use airgraph_wire::v0::TYPE_SUCCESSION_EVENT;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    generation: u64,
    previous: [u8; 32],
    card: Card,
    signed: TypedObject,
}

impl Step {
    fn parse(value: &Value) -> Result<Self, WireError> {
        let signed = TypedObject::new(value.clone())?;
        if signed.tag() != TYPE_SUCCESSION_EVENT {
            return Err(WireError::Schema("succession event"));
        }
        let fields = tuple(value, 7)?;
        Ok(Self {
            generation: fields[1].uint()?,
            previous: fields[2].fixed()?,
            card: Card {
                persona_pub: fields[3].fixed()?,
                h_next: fields[4].fixed()?,
                pq_fp: fields[5].fixed()?,
            },
            signed,
        })
    }

    fn verify(&self, held: Card) -> Result<(), CryptoError> {
        let public = &self.card.persona_pub;
        PersonaPublic::from_ed25519(public)?;
        if self.previous != held.persona_pub || next_commitment(public)? != held.h_next {
            return Err(CryptoError::Authentication);
        }
        let fields = self.signed.value().array().map_err(super::invalid_wire)?;
        verify_strict(
            public,
            &self.signed.signed_preimage().map_err(super::invalid_wire)?,
            &fields[6].fixed().map_err(super::invalid_wire)?,
        )
    }
}

/// A trusted input card and zero or more verified, successor-signed links.
/// The bare card itself makes no generation claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactPath {
    anchor: Card,
    steps: Vec<Step>,
}

impl ContactPath {
    pub fn new(anchor: Card) -> Result<Self, CryptoError> {
        PersonaPublic::from_ed25519(&anchor.persona_pub)?;
        Ok(Self::from_checked_card(anchor))
    }

    pub(in crate::first_contact) fn from_checked_card(anchor: Card) -> Self {
        Self {
            anchor,
            steps: Vec::new(),
        }
    }

    pub(in crate::first_contact) fn contains_persona(&self, persona: &[u8; 32]) -> bool {
        self.anchor.persona_pub == *persona
            || self
                .steps
                .iter()
                .any(|step| step.card.persona_pub == *persona)
    }

    pub(in crate::first_contact) fn verifies_conflict(&self, first: &Self, second: &Self) -> bool {
        // `finish` starts with the held path as best. Its replacement
        // must extend it; the other walk may dispute an installed event.
        first.extends(self)
            && second.anchor == self.anchor
            && !first.extends(second)
            && !second.extends(first)
            && (self.steps.is_empty()
                || (second.steps.len() > self.steps.len()
                    && second.steps[self.steps.len() - 1].generation == self.generation().unwrap()
                    && second.steps[self.steps.len()].previous == self.card().persona_pub))
    }

    pub fn card(&self) -> Card {
        self.steps.last().map_or(self.anchor, |step| step.card)
    }

    pub fn generation(&self) -> Option<u64> {
        self.steps.last().map(|step| step.generation)
    }

    pub fn value(&self) -> Value {
        Value::Array(vec![
            self.anchor.value(),
            Value::Array(
                self.steps
                    .iter()
                    .map(|step| step.signed.value().clone())
                    .collect(),
            ),
        ])
    }

    pub fn from_value(value: &Value) -> Result<Self, CryptoError> {
        let fields = tuple(value, 2).map_err(super::invalid_wire)?;
        let anchor = Card::from_value(&fields[0]).map_err(super::invalid_wire)?;
        let events = fields[1].array().map_err(super::invalid_wire)?;
        let steps = parse_steps(events)?;
        Self::verified(anchor, steps)
    }

    fn verified(anchor: Card, steps: Vec<Step>) -> Result<Self, CryptoError> {
        let mut path = Self::new(anchor)?;
        let mut seen = BTreeSet::from([anchor.persona_pub]);
        for step in steps {
            if step.generation == 0
                || !seen.insert(step.card.persona_pub)
                || path
                    .generation()
                    .is_some_and(|g| g.checked_add(1) != Some(step.generation))
            {
                return Err(CryptoError::Authentication);
            }
            step.verify(path.card())?;
            path.steps.push(step);
        }
        Ok(path)
    }

    pub(super) fn walk(&self, events: &[Value]) -> Result<Self, CryptoError> {
        let mut steps = parse_steps(events)?;
        let mut seen = BTreeSet::new();
        let mut start = None;
        for (index, step) in steps.iter().enumerate() {
            if step.generation != index as u64 + 1
                || (index > 0 && steps[index - 1].card.persona_pub != step.previous)
                || !seen.insert(step.previous)
            {
                return Err(CryptoError::InvalidEncoding);
            }
            if step.previous == self.anchor.persona_pub {
                if index > 0 && steps[index - 1].card != self.anchor {
                    return Err(CryptoError::Authentication);
                }
                start = Some(index);
            }
        }
        let start = start.ok_or(CryptoError::Authentication)?;
        if seen.contains(
            &steps
                .last()
                .ok_or(CryptoError::InvalidEncoding)?
                .card
                .persona_pub,
        ) {
            return Err(CryptoError::Authentication);
        }
        // Re-verify from the original card, so a changed installed event
        // must itself be valid before it can ever become fork evidence.
        if let Some(generation) = self.generation() {
            let held = usize::try_from(generation).map_err(|_| CryptoError::InvalidEncoding)?;
            if start + self.steps.len() != held
                || steps
                    .get(held)
                    .is_none_or(|next| next.previous != self.card().persona_pub)
            {
                return Err(CryptoError::Authentication);
            }
        }
        Self::verified(self.anchor, steps.split_off(start))
    }

    pub(in crate::first_contact) fn extends(&self, other: &Self) -> bool {
        self.anchor == other.anchor && self.steps.starts_with(&other.steps)
    }
}

fn parse_steps(events: &[Value]) -> Result<Vec<Step>, CryptoError> {
    events
        .iter()
        .map(|event| Step::parse(event).map_err(super::invalid_wire))
        .collect()
}
