use std::fmt;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::*;

/// A closed set of whole entry bodies carried by a v0 inner envelope.
#[derive(Clone, PartialEq, Eq)]
pub enum EntryBody {
    Content(Zeroizing<Vec<u8>>),
    Prekey(PrekeyEntry),
    Fate(FateEntry),
}

impl fmt::Debug for EntryBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Content(content) => f.debug_tuple("Content").field(&content.len()).finish(),
            Self::Prekey(_) => f.write_str("Prekey(..)"),
            Self::Fate(_) => f.write_str("Fate(..)"),
        }
    }
}

impl EntryBody {
    pub(super) const TAGS: &'static [u8] = &[TYPE_CONTENT, TYPE_PREKEY_ENTRY, TYPE_FATE];

    pub fn content(bytes: Vec<u8>) -> Self {
        Self::Content(Zeroizing::new(bytes))
    }

    pub fn as_content(&self) -> Option<&[u8]> {
        match self {
            Self::Content(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let tag = value
            .array()?
            .first()
            .ok_or(WireError::Schema("entry body"))?;
        match byte(tag)? {
            TYPE_CONTENT => Ok(Self::content(tuple(value, 2)?[1].bytes()?.to_vec())),
            TYPE_PREKEY_ENTRY => Ok(Self::Prekey(PrekeyEntry::from_value(value)?)),
            TYPE_FATE => Ok(Self::Fate(FateEntry::from_value(value)?)),
            _ => Err(WireError::Schema("entry body")),
        }
    }

    pub fn value(&self) -> Result<Value, WireError> {
        match self {
            Self::Content(content) => Ok(Value::Array(vec![u(TYPE_CONTENT), b(content)])),
            Self::Prekey(prekey) => prekey.value(),
            Self::Fate(fate) => Ok(fate.value()),
        }
    }
}

/// A suite-1 PREKEY_ENTRY. Local policy and authority are checked by core.
#[derive(Clone, PartialEq, Eq)]
pub struct PrekeyEntry {
    pub public_key: Digest,
    pub persona_pub: Digest,
    pub generation: u64,
    pub cert_digest: Digest,
    pub conv_id: Digest,
    pub start_epoch: u64,
    pub end_epoch: u64,
    pub supersedes: Option<Vec<Digest>>,
    pub burn: bool,
    pub sig: Signature,
}

impl fmt::Debug for PrekeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrekeyEntry").finish_non_exhaustive()
    }
}

impl PrekeyEntry {
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let a = tuple(value, 11)?;
        if byte(&a[0])? != TYPE_PREKEY_ENTRY {
            return Err(WireError::Schema("prekey type"));
        }
        let window = tuple(&a[6], 2)?;
        if a[7].uint()? != 1 {
            return Err(WireError::Schema("suite"));
        }
        let Value::Bool(burn) = a[9] else {
            return Err(WireError::Schema("burn bool"));
        };
        let prekey = Self {
            public_key: a[1].fixed()?,
            persona_pub: a[2].fixed()?,
            generation: a[3].uint()?,
            cert_digest: a[4].fixed()?,
            conv_id: a[5].fixed()?,
            start_epoch: window[0].uint()?,
            end_epoch: window[1].uint()?,
            supersedes: if a[8] == Value::Null {
                None
            } else {
                Some(digest_list(&a[8])?)
            },
            burn,
            sig: a[10].fixed()?,
        };
        prekey.validate()?;
        Ok(prekey)
    }

    fn validate(&self) -> Result<(), WireError> {
        if self.start_epoch >= self.end_epoch {
            return Err(WireError::Schema("prekey window"));
        }
        if self.burn && self.supersedes.as_ref().is_none_or(Vec::is_empty) {
            return Err(WireError::Schema("burn supersedes"));
        }
        Ok(())
    }

    fn unsigned_fields(&self) -> Result<Vec<Value>, WireError> {
        self.validate()?;
        Ok(vec![
            u(TYPE_PREKEY_ENTRY),
            b(&self.public_key),
            b(&self.persona_pub),
            Value::Uint(self.generation),
            b(&self.cert_digest),
            b(&self.conv_id),
            Value::Array(vec![
                Value::Uint(self.start_epoch),
                Value::Uint(self.end_epoch),
            ]),
            u(1),
            self.supersedes.as_ref().map_or(Value::Null, |ids| {
                Value::Array(ids.iter().map(|id| b(id)).collect())
            }),
            Value::Bool(self.burn),
        ])
    }

    pub fn value(&self) -> Result<Value, WireError> {
        let mut fields = self.unsigned_fields()?;
        fields.push(b(&self.sig));
        Ok(Value::Array(fields))
    }

    pub fn signed_preimage(&self) -> Result<Zeroizing<Vec<u8>>, WireError> {
        Ok(Zeroizing::new(encode_canonical(&Zeroizing::new(
            Value::Array(self.unsigned_fields()?),
        ))))
    }
}

/// DESIGNATE has no winner; REDIRECT names the winner's ephemeral key.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct FateEntry {
    pub reply_entropy: [u8; 16],
    pub accepter_ephemeral: Digest,
    pub winner: Option<Digest>,
    pub transcript_hash: Digest,
    pub sig: Signature,
}

impl fmt::Debug for FateEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FateEntry").finish_non_exhaustive()
    }
}

impl FateEntry {
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let a = tuple(value, 7)?;
        if byte(&a[0])? != TYPE_FATE {
            return Err(WireError::Schema("fate type"));
        }
        let winner = match a[1].uint()? {
            0 if a[4] == Value::Null => None,
            1 => Some(a[4].fixed()?),
            _ => return Err(WireError::Schema("fate verb/winner")),
        };
        Ok(Self {
            reply_entropy: a[2].fixed()?,
            accepter_ephemeral: a[3].fixed()?,
            winner,
            transcript_hash: a[5].fixed()?,
            sig: a[6].fixed()?,
        })
    }

    fn unsigned_fields(&self) -> Vec<Value> {
        vec![
            u(TYPE_FATE),
            u(u8::from(self.winner.is_some())),
            b(&self.reply_entropy),
            b(&self.accepter_ephemeral),
            self.winner.as_ref().map_or(Value::Null, |winner| b(winner)),
            b(&self.transcript_hash),
        ]
    }

    pub fn value(&self) -> Value {
        let mut fields = self.unsigned_fields();
        fields.push(b(&self.sig));
        Value::Array(fields)
    }

    pub fn signed_preimage(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(encode_canonical(&Zeroizing::new(Value::Array(
            self.unsigned_fields(),
        ))))
    }
}
