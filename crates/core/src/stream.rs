//! Position ordering and explicit, zeroizing forward chain derivation.
use crate::tenant::Shelf;
use airgraph_crypto::digest::{derive32, hash_canonical};
use airgraph_crypto::{CryptoError, Secret};
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{b, tuple};
use zeroize::Zeroize;

// The representation/codec lives in the single wire owner; core owns ordering.
pub use airgraph_wire::schema::Position;

#[derive(Debug)]
pub struct Tip {
    pub epoch: u64,
    pub chain: Secret<32>,
}

impl Tip {
    pub fn advance(&self, epoch: u64, maximum: u64) -> Result<Self, CryptoError> {
        let delta = epoch
            .checked_sub(self.epoch)
            .ok_or(CryptoError::Derivation)?;
        if delta > maximum {
            return Err(CryptoError::Derivation);
        }
        let mut chain = Secret::new(*self.chain.as_bytes());
        for _ in 0..delta {
            chain = derive_secret("airgraph:chain:v0", vec![b(chain.as_bytes())])?;
        }
        Ok(Self { epoch, chain })
    }
    pub fn message_key(&self, counter: u64) -> Result<Secret<32>, CryptoError> {
        derive_secret(
            "airgraph:msg:v0",
            vec![b(self.chain.as_bytes()), Value::Uint(counter)],
        )
    }
    pub fn value(&self) -> Value {
        Value::Array(vec![Value::Uint(self.epoch), b(self.chain.as_bytes())])
    }
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 2)?;
        Ok(Self {
            epoch: fields[0].uint()?,
            chain: Secret::new(fields[1].fixed()?),
        })
    }
}

pub fn erase_value(value: &mut Value) {
    match value {
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Text(text) => text.zeroize(),
        Value::Array(values) => {
            for value in values.iter_mut() {
                erase_value(value);
            }
            values.clear();
        }
        Value::Uint(number) => *number = 0,
        Value::Bool(boolean) => *boolean = false,
        Value::Null => {}
    }
}

pub fn derive_secret(label: &str, fields: Vec<Value>) -> Result<Secret<32>, CryptoError> {
    let mut value = Value::Array(fields);
    let result = derive32(label, &value);
    erase_value(&mut value);
    result
}

pub fn encode_inner_secret(
    inner: &airgraph_wire::schema::InnerEnvelope,
    include_signature: bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>, WireError> {
    let mut value = inner.value()?;
    if !include_signature && let Value::Array(fields) = &mut value {
        fields.pop();
    }
    let bytes = zeroize::Zeroizing::new(airgraph_wire::codec::encode_canonical(&value));
    erase_value(&mut value);
    Ok(bytes)
}

pub fn stream_seal(
    secret: &Secret<32>,
    index: &[u8; 16],
    epoch: u64,
) -> Result<Secret<32>, CryptoError> {
    derive_secret(
        "airgraph:stream-seal:v0",
        vec![b(secret.as_bytes()), b(index), Value::Uint(epoch)],
    )
}

pub fn stream_shelf(
    secret: &Secret<32>,
    index: &[u8; 16],
    epoch: u64,
    depth: u16,
) -> Result<Shelf, CryptoError> {
    let mut value = Value::Array(vec![
        Value::Text("airgraph:stamp:v0".into()),
        b(secret.as_bytes()),
        b(index),
        Value::Uint(epoch),
    ]);
    let result = hash_canonical(&value);
    erase_value(&mut value);
    Shelf::cut(depth, result?).ok_or(CryptoError::InvalidEncoding)
}

pub fn reserve_position(high_water: Option<Position>, epoch: u64) -> Option<Position> {
    match high_water {
        Some(previous) if epoch < previous.epoch => None,
        Some(previous) if epoch == previous.epoch => Some(Position {
            epoch,
            counter: previous.counter.checked_add(1)?,
        }),
        _ => Some(Position { epoch, counter: 0 }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reservations_skip_abandoned_positions_and_never_follow_display_time() {
        let first = reserve_position(None, 4).unwrap();
        assert_eq!(first.counter, 0);
        assert_eq!(reserve_position(Some(first), 4).unwrap().counter, 1);
        assert_eq!(reserve_position(Some(first), 3), None);
        assert_eq!(Position::from_value(&first.value()).unwrap(), first);
        let tip = Tip {
            epoch: 4,
            chain: Secret::new([7; 32]),
        };
        assert!(tip.advance(3, 8).is_err());
        assert!(tip.advance(6, 1).is_err());
        assert_ne!(
            tip.message_key(0).unwrap().as_bytes(),
            tip.message_key(1).unwrap().as_bytes()
        );
    }
}
