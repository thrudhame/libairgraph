//! Strict RFC 8949 subset. No maps, CBOR tags, floats, negative integers,
//! indefinite lengths or non-shortest heads are accepted. Schema is a separate
//! check: `schema::TypedObject::new` and `schema::decode_verb` own semantic shape.

use std::fmt;

use minicbor::{Decoder, Encoder};
use zeroize::Zeroize;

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

impl Zeroize for Value {
    fn zeroize(&mut self) {
        match self {
            Self::Bytes(bytes) => bytes.zeroize(),
            Self::Text(text) => text.zeroize(),
            Self::Array(values) => {
                for value in values.iter_mut() {
                    value.zeroize();
                }
                values.clear();
            }
            Self::Uint(number) => number.zeroize(),
            Self::Bool(boolean) => boolean.zeroize(),
            Self::Null => {}
        }
    }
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
    require_end(bytes, used)?;
    Ok(value)
}

fn require_end(bytes: &[u8], used: usize) -> Result<(), WireError> {
    if used != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(())
}

/// Exact byte slices of one array in a strictly decoded input.
pub struct ArraySpan<'a> {
    encoded: &'a [u8],
    arity: u64,
    prefix_fields: &'a [u8],
}

impl<'a> ArraySpan<'a> {
    pub fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// Canonical array with the final field omitted. Only the head is encoded;
    /// the remaining fields are copied verbatim from the original input.
    pub fn encode_without_last(&self) -> Option<Vec<u8>> {
        let arity = self.arity.checked_sub(1)?;
        let mut encoder = Encoder::new(Vec::with_capacity(self.prefix_fields.len() + 9));
        encoder.array(arity).expect("Vec write");
        encoder.writer_mut().extend_from_slice(self.prefix_fields);
        Some(encoder.into_writer())
    }
}

/// Strictly decode one item and report original array spans, outside in,
/// starting at the root and following `child_field` while it is an array.
/// Nothing is recorded for other subtrees, which use the ordinary decoder.
pub fn decode_strict_with_array_spans(
    bytes: &[u8],
    child_field: usize,
) -> Result<(Value, Vec<ArraySpan<'_>>), WireError> {
    let mut spans = Vec::new();
    let (value, used) = decode_one(bytes, |decoder| {
        read_value_with_array_spans(decoder, child_field, &mut spans)
    })?;
    require_end(bytes, used)?;
    spans.reverse();
    Ok((value, spans))
}

/// ONLY for an explicitly decrypted padded plaintext. Returns consumed length;
/// no schema or padding source is inferred by this function.
pub fn decode_padded_one(bytes: &[u8]) -> Result<(Value, usize), WireError> {
    decode_one(bytes, read_value)
}

fn decode_one<'a>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Decoder<'a>) -> Result<Value, WireError>,
) -> Result<(Value, usize), WireError> {
    // Preflight the entire item without allocation. Each array element must have
    // at least one input byte, and the depth bound is local decoder protection.
    let mut cursor = 0;
    scan_item(bytes, &mut cursor, 0)?;
    let mut decoder = Decoder::new(&bytes[..cursor]);
    let value = read(&mut decoder)?;
    Ok((value, cursor))
}

pub(crate) fn preflight_canonical(bytes: &[u8]) -> Result<(), WireError> {
    let mut cursor = 0;
    scan_item(bytes, &mut cursor, 0)?;
    require_end(bytes, cursor)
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

fn read_array_length(decoder: &mut Decoder<'_>) -> Result<u64, WireError> {
    decoder
        .array()
        .map_err(|_| WireError::Truncated)?
        .ok_or(WireError::NonCanonical)
}

fn read_value_with_array_spans<'a>(
    decoder: &mut Decoder<'a>,
    child_field: usize,
    spans: &mut Vec<ArraySpan<'a>>,
) -> Result<Value, WireError> {
    // Like read_value, this is only called after scan_item has bounded and
    // checked the full item. Decoder positions are offsets in that input.
    let start = decoder.position();
    if decoder.input()[start] >> 5 != 4 {
        return read_value(decoder);
    }
    let arity = read_array_length(decoder)?;
    let fields_start = decoder.position();
    let mut last_start = fields_start;
    let mut values = Vec::new();
    for index in 0..arity {
        last_start = decoder.position();
        values.push(if index == child_field as u64 {
            read_value_with_array_spans(decoder, child_field, spans)?
        } else {
            read_value(decoder)?
        });
    }
    spans.push(ArraySpan {
        encoded: &decoder.input()[start..decoder.position()],
        arity,
        prefix_fields: &decoder.input()[fields_start..last_start],
    });
    Ok(Value::Array(values))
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
                let length = read_array_length(decoder)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a12_array_spans_borrow_exact_nested_arrays_and_frame_preimages() {
        // [24, [25, [26, h'01', null], "sponsor", true], [false], h'02']
        let input = [
            0x84, 0x18, 24, 0x84, 0x18, 25, 0x83, 0x18, 26, 0x41, 1, 0xf6, 0x67, b's', b'p', b'o',
            b'n', b's', b'o', b'r', 0xf5, 0x81, 0xf4, 0x41, 2,
        ];
        let (decoded, spans) = decode_strict_with_array_spans(&input, 1).unwrap();
        assert_eq!(decoded, decode_strict(&input).unwrap());
        assert_eq!(spans.len(), 3);
        for (span, start, end, last, head) in [
            (&spans[0], 0, 25, 23, 0x83),
            (&spans[1], 3, 21, 20, 0x83),
            (&spans[2], 6, 12, 11, 0x82),
        ] {
            assert!(std::ptr::eq(span.encoded(), &input[start..end]));
            let expected = [&[head], &input[start + 1..last]].concat();
            assert_eq!(span.encode_without_last().unwrap(), expected);
        }
        let mut wide = vec![0x98, 24];
        wide.extend([0xf6; 24]);
        let (_, spans) = decode_strict_with_array_spans(&wide, 1).unwrap();
        assert_eq!(
            spans[0].encode_without_last().unwrap(),
            [&[0x97][..], &[0xf6; 23]].concat()
        );
    }

    #[test]
    fn a12_array_spans_enforce_the_same_strict_boundaries() {
        for (input, expected) in [
            (&[0x82, 0, 0x98, 1, 0xf6][..], WireError::NonCanonical),
            (&[0x82, 0, 0x81][..], WireError::Truncated),
            (&[0x82, 0, 0x81, 0x20][..], WireError::UnsupportedType),
            (&[0x82, 0, 0x81, 0xf6, 0][..], WireError::TrailingBytes),
            (&[0x82, 0, 0x81, 0x61, 0xff][..], WireError::Schema("UTF-8")),
        ] {
            assert_eq!(decode_strict(input).err(), Some(expected));
            assert_eq!(
                decode_strict_with_array_spans(input, 1).err(),
                Some(expected)
            );
        }
        let mut at_limit = vec![0x81; LOCAL_DECODE_DEPTH];
        at_limit.push(0xf6);
        let (decoded, spans) = decode_strict_with_array_spans(&at_limit, 0).unwrap();
        assert_eq!(decoded, decode_strict(&at_limit).unwrap());
        assert_eq!(spans.len(), LOCAL_DECODE_DEPTH);
        at_limit.insert(0, 0x81);
        assert_eq!(
            decode_strict(&at_limit).err(),
            Some(WireError::ResourceLimit)
        );
        assert_eq!(
            decode_strict_with_array_spans(&at_limit, 0).err(),
            Some(WireError::ResourceLimit)
        );
    }
}
