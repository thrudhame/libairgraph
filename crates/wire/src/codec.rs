//! Strict RFC 8949 subset. No maps, CBOR tags, floats, negative integers,
//! indefinite lengths or non-shortest heads are accepted. Schema is a separate
//! check: `schema::TypedObject::new` and `schema::decode_verb` own semantic shape.

use std::fmt;

use minicbor::{Decoder, Encoder};

use crate::v0::LOCAL_DECODE_DEPTH;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    NonCanonical,
    UnsupportedType,
    TrailingBytes,
    ResourceLimit,
    Schema(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wire: {self:?}")
    }
}

impl std::error::Error for WireError {}

impl Value {
    pub fn uint(&self) -> Result<u64, WireError> {
        match self {
            Self::Uint(n) => Ok(*n),
            _ => Err(WireError::Schema("uint")),
        }
    }

    pub fn bytes(&self) -> Result<&[u8], WireError> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err(WireError::Schema("bstr")),
        }
    }

    pub fn array(&self) -> Result<&[Value], WireError> {
        match self {
            Self::Array(values) => Ok(values),
            _ => Err(WireError::Schema("array")),
        }
    }

    pub fn fixed<const N: usize>(&self) -> Result<[u8; N], WireError> {
        self.bytes()?
            .try_into()
            .map_err(|_| WireError::Schema("bstr width"))
    }
}

/// Encodes the value itself; callers of hash(a,b,...) pass Value::Array.
pub fn encode_canonical(value: &Value) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encode_value(&mut encoder, value);
    encoder.into_writer()
}

fn encode_value(encoder: &mut Encoder<Vec<u8>>, value: &Value) {
    // Vec's minicbor writer is infallible. These expects do not process an IO error.
    match value {
        Value::Uint(n) => {
            encoder.u64(*n).expect("Vec write");
        }
        Value::Bytes(bytes) => {
            encoder.bytes(bytes).expect("Vec write");
        }
        Value::Text(text) => {
            encoder.str(text).expect("Vec write");
        }
        Value::Bool(value) => {
            encoder.bool(*value).expect("Vec write");
        }
        Value::Null => {
            encoder.null().expect("Vec write");
        }
        Value::Array(values) => {
            encoder.array(values.len() as u64).expect("Vec write");
            for value in values {
                encode_value(encoder, value);
            }
        }
    }
}

pub fn decode_strict(bytes: &[u8]) -> Result<Value, WireError> {
    let (value, used) = decode_padded_one(bytes)?;
    if used != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(value)
}

/// ONLY for an explicitly decrypted padded plaintext. Returns consumed length;
/// no schema or padding source is inferred by this function.
pub fn decode_padded_one(bytes: &[u8]) -> Result<(Value, usize), WireError> {
    // Preflight the entire item without allocation. Each array element must have
    // at least one input byte, and the depth bound is local decoder protection.
    let mut cursor = 0;
    scan_item(bytes, &mut cursor, 0)?;
    let mut decoder = Decoder::new(&bytes[..cursor]);
    let value = read_value(&mut decoder)?;
    Ok((value, cursor))
}

pub(crate) fn preflight_canonical(bytes: &[u8]) -> Result<(), WireError> {
    let mut cursor = 0;
    scan_item(bytes, &mut cursor, 0)?;
    if cursor != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(())
}

fn scan_item(bytes: &[u8], cursor: &mut usize, depth: usize) -> Result<(), WireError> {
    if depth > LOCAL_DECODE_DEPTH {
        return Err(WireError::ResourceLimit);
    }
    let head = *bytes.get(*cursor).ok_or(WireError::Truncated)?;
    *cursor += 1;
    if matches!(head, 0xf4..=0xf6) {
        return Ok(());
    }
    let major = head >> 5;
    if !matches!(major, 0 | 2 | 3 | 4) {
        return Err(WireError::UnsupportedType);
    }
    let additional = head & 31;
    let number = match additional {
        0..=23 => u64::from(additional),
        24..=27 => {
            let width = 1usize << (additional - 24);
            let end = cursor.checked_add(width).ok_or(WireError::ResourceLimit)?;
            let raw = bytes.get(*cursor..end).ok_or(WireError::Truncated)?;
            *cursor = end;
            let mut number = 0u64;
            for byte in raw {
                number = (number << 8) | u64::from(*byte);
            }
            let minimum = match width {
                1 => 24,
                2 => 256,
                4 => 65536,
                _ => 1u64 << 32,
            };
            if number < minimum {
                return Err(WireError::NonCanonical);
            }
            number
        }
        _ => return Err(WireError::NonCanonical),
    };
    if major == 0 {
        return Ok(());
    }
    let length = usize::try_from(number).map_err(|_| WireError::ResourceLimit)?;
    if length > bytes.len().saturating_sub(*cursor) {
        return Err(WireError::Truncated);
    }
    if major == 4 {
        for _ in 0..length {
            scan_item(bytes, cursor, depth + 1)?;
        }
    } else {
        *cursor = cursor.checked_add(length).ok_or(WireError::ResourceLimit)?;
    }
    Ok(())
}

fn read_value(decoder: &mut Decoder<'_>) -> Result<Value, WireError> {
    // scan_item has checked every head, count, length and recursion level.
    let head = decoder.input()[decoder.position()];
    match head {
        0xf4 | 0xf5 => decoder
            .bool()
            .map(Value::Bool)
            .map_err(|_| WireError::Truncated),
        0xf6 => {
            decoder.null().map_err(|_| WireError::Truncated)?;
            Ok(Value::Null)
        }
        _ => match head >> 5 {
            0 => decoder
                .u64()
                .map(Value::Uint)
                .map_err(|_| WireError::Truncated),
            2 => decoder
                .bytes()
                .map(|b| Value::Bytes(b.to_vec()))
                .map_err(|_| WireError::Truncated),
            3 => decoder
                .str()
                .map(|s| Value::Text(s.to_owned()))
                .map_err(|_| WireError::Schema("UTF-8")),
            4 => {
                let length = decoder
                    .array()
                    .map_err(|_| WireError::Truncated)?
                    .ok_or(WireError::NonCanonical)?;
                let mut values = Vec::new();
                for _ in 0..length {
                    values.push(read_value(decoder)?);
                }
                Ok(Value::Array(values))
            }
            _ => Err(WireError::UnsupportedType),
        },
    }
}
