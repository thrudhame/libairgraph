//! Private M1 snapshot format, independent of signed protocol CBOR and wire v0.
//! SHA-256 detects damage, not malicious disk rollback. No backup image exists.

use minicbor::{Decoder, Encoder, data::Type};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    Committed, DurableBytes, ErrorKind, Position, Recovery, Reservation, StoreError, StoreLimits,
    Transaction,
};

const MAGIC: &[u8; 8] = b"AGSTORE\0";
const FORMAT: u32 = 1;
const HEADER_LEN: usize = 52;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub reservation: Reservation,
    pub intent: DurableBytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Image {
    pub current: Recovery,
    pub pending: Option<Pending>,
}

impl Image {
    pub fn initial(state: DurableBytes) -> Self {
        Self {
            current: Recovery {
                transaction_high_water: Transaction(1),
                position_high_water: Position(0),
                state,
                outbox: Vec::new(),
                process_marker: None,
            },
            pending: None,
        }
    }
}

/// Bound the entire frame BEFORE reading or allocating declared lengths.
pub(crate) fn frame_limit(limits: StoreLimits) -> Result<usize, StoreError> {
    limits
        .max_outbox_entries
        .checked_mul(64)
        .and_then(|n| n.checked_add(256))
        .and_then(|n| n.checked_add(limits.max_state_bytes))
        .and_then(|n| n.checked_add(limits.max_intent_bytes))
        .and_then(|n| n.checked_add(limits.max_outbox_bytes))
        .filter(|n| u64::try_from(*n).is_ok() && *n < isize::MAX as usize)
        .ok_or_else(|| StoreError::new(ErrorKind::LimitExceeded, "frame budget"))
}

pub(crate) fn validate(image: &Image, limits: StoreLimits) -> Result<(), StoreError> {
    frame_limit(limits)?;
    let state = &image.current;
    if state.state.as_slice().len() > limits.max_state_bytes
        || state.outbox.len() > limits.max_outbox_entries
        || image
            .pending
            .as_ref()
            .is_some_and(|p| p.intent.as_slice().len() > limits.max_intent_bytes)
    {
        return Err(StoreError::new(ErrorKind::LimitExceeded, "image budget"));
    }
    if state.transaction_high_water.0 == 0
        || state.position_high_water.0 >= state.transaction_high_water.0
    {
        return Err(corrupt());
    }
    let (mut total, mut last_transaction, mut last_position) = (0usize, 0, 0);
    for entry in &state.outbox {
        total = total
            .checked_add(entry.exact.as_slice().len())
            .ok_or_else(|| StoreError::new(ErrorKind::LimitExceeded, "outbox budget"))?;
        if entry.transaction.0 <= last_transaction
            || entry.transaction > state.transaction_high_water
            || entry.reservation.transaction.0 <= last_transaction
            || entry.reservation.transaction >= entry.transaction
            || entry.reservation.position.0 <= last_position
            || entry.reservation.position.0 >= entry.reservation.transaction.0
            || entry.reservation.position > state.position_high_water
        {
            return Err(corrupt());
        }
        last_transaction = entry.transaction.0;
        last_position = entry.reservation.position.0;
    }
    if total > limits.max_outbox_bytes {
        return Err(StoreError::new(ErrorKind::LimitExceeded, "outbox budget"));
    }
    if let Some(pending) = &image.pending {
        let r = pending.reservation;
        if r.transaction.0 == 0
            || r.transaction > state.transaction_high_water
            || r.transaction.0 <= last_transaction
            || r.position != state.position_high_water
            || r.position.0 <= last_position
            || r.position.0 >= r.transaction.0
        {
            return Err(corrupt());
        }
    }
    Ok(())
}

type EncodeError = minicbor::encode::Error<std::convert::Infallible>;

fn encode_bytes(e: &mut Encoder<&mut Vec<u8>>, bytes: &DurableBytes) -> Result<(), EncodeError> {
    e.array(2)?.u32(bytes.schema())?.bytes(bytes.as_slice())?;
    Ok(())
}

fn encode_body(image: &Image, body: &mut Vec<u8>) -> Result<(), EncodeError> {
    let mut e = Encoder::new(body);
    e.array(6)?
        .u64(image.current.transaction_high_water.0)?
        .u64(image.current.position_high_water.0)?;
    encode_bytes(&mut e, &image.current.state)?;
    if let Some(p) = &image.pending {
        e.array(3)?
            .u64(p.reservation.transaction.0)?
            .u64(p.reservation.position.0)?;
        encode_bytes(&mut e, &p.intent)?;
    } else {
        e.null()?;
    }
    if let Some(marker) = image.current.process_marker {
        e.u64(marker)?;
    } else {
        e.null()?;
    }
    e.array(image.current.outbox.len() as u64)?;
    for entry in &image.current.outbox {
        e.array(4)?
            .u64(entry.transaction.0)?
            .u64(entry.reservation.transaction.0)?
            .u64(entry.reservation.position.0)?;
        encode_bytes(&mut e, &entry.exact)?;
    }
    Ok(())
}

fn checksum(prefix: &[u8], body: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update(body);
    hash.finalize().into()
}

pub(crate) fn encode(image: &Image, limits: StoreLimits) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    validate(image, limits)?;
    // Reserve once so secret-bearing CBOR never leaves superseded allocator
    // buffers behind during Vec growth. The bound includes all encoding heads.
    let mut body = Zeroizing::new(Vec::with_capacity(frame_limit(limits)?));
    encode_body(image, &mut body).map_err(|_| corrupt())?;
    let mut frame = Zeroizing::new(Vec::with_capacity(HEADER_LEN + body.len()));
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&FORMAT.to_be_bytes());
    frame.extend_from_slice(&(body.len() as u64).to_be_bytes());
    let digest = checksum(&frame, &body);
    frame.extend_from_slice(&digest);
    frame.extend_from_slice(&body);
    if frame.len() > frame_limit(limits)? {
        return Err(StoreError::new(ErrorKind::LimitExceeded, "encoded frame"));
    }
    Ok(frame)
}

fn corrupt() -> StoreError {
    StoreError::new(ErrorKind::Corrupt, "snapshot format")
}

fn array(d: &mut Decoder<'_>, length: u64) -> Result<(), StoreError> {
    if d.array().map_err(|_| corrupt())? != Some(length) {
        return Err(corrupt());
    }
    Ok(())
}

fn uint(d: &mut Decoder<'_>) -> Result<u64, StoreError> {
    d.u64().map_err(|_| corrupt())
}

fn is_null(d: &mut Decoder<'_>) -> Result<bool, StoreError> {
    if d.datatype().map_err(|_| corrupt())? == Type::Null {
        d.null().map_err(|_| corrupt())?;
        return Ok(true);
    }
    Ok(false)
}

fn decode_bytes(d: &mut Decoder<'_>, limit: usize) -> Result<DurableBytes, StoreError> {
    array(d, 2)?;
    let schema = d.u32().map_err(|_| corrupt())?;
    let bytes = d.bytes().map_err(|_| corrupt())?;
    if bytes.len() > limit {
        return Err(StoreError::new(ErrorKind::LimitExceeded, "decoded bytes"));
    }
    Ok(DurableBytes::new(schema, bytes.to_vec()))
}

fn decode_body(body: &[u8], limits: StoreLimits) -> Result<Image, StoreError> {
    let mut d = Decoder::new(body);
    array(&mut d, 6)?;
    let transaction_high_water = Transaction(uint(&mut d)?);
    let position_high_water = Position(uint(&mut d)?);
    let state = decode_bytes(&mut d, limits.max_state_bytes)?;
    let pending = if is_null(&mut d)? {
        None
    } else {
        array(&mut d, 3)?;
        Some(Pending {
            reservation: Reservation {
                transaction: Transaction(uint(&mut d)?),
                position: Position(uint(&mut d)?),
            },
            intent: decode_bytes(&mut d, limits.max_intent_bytes)?,
        })
    };
    let process_marker = if is_null(&mut d)? {
        None
    } else {
        Some(uint(&mut d)?)
    };
    let count = d.array().map_err(|_| corrupt())?.ok_or_else(corrupt)?;
    if count > limits.max_outbox_entries as u64 {
        return Err(StoreError::new(ErrorKind::LimitExceeded, "decoded outbox"));
    }
    let mut outbox = Vec::new();
    let mut remaining = limits.max_outbox_bytes;
    for _ in 0..count {
        array(&mut d, 4)?;
        let transaction = Transaction(uint(&mut d)?);
        let reservation = Reservation {
            transaction: Transaction(uint(&mut d)?),
            position: Position(uint(&mut d)?),
        };
        let exact = decode_bytes(&mut d, remaining)?;
        remaining -= exact.as_slice().len();
        outbox.push(Committed {
            transaction,
            reservation,
            exact,
        });
    }
    if d.position() != body.len() {
        return Err(corrupt());
    }
    let image = Image {
        current: Recovery {
            transaction_high_water,
            position_high_water,
            state,
            outbox,
            process_marker,
        },
        pending,
    };
    validate(&image, limits)?;
    Ok(image)
}

pub(crate) fn decode(frame: &[u8], limits: StoreLimits) -> Result<Image, StoreError> {
    if frame.len() < HEADER_LEN || frame.len() > frame_limit(limits)? || &frame[..8] != MAGIC {
        return Err(corrupt());
    }
    let version = u32::from_be_bytes(frame[8..12].try_into().map_err(|_| corrupt())?);
    if version != FORMAT {
        return Err(StoreError::new(
            ErrorKind::UnsupportedVersion,
            "snapshot version",
        ));
    }
    let length = u64::from_be_bytes(frame[12..20].try_into().map_err(|_| corrupt())?);
    if length != (frame.len() - HEADER_LEN) as u64 {
        return Err(corrupt());
    }
    let digest = checksum(&frame[..20], &frame[HEADER_LEN..]);
    if digest.as_slice() != &frame[20..HEADER_LEN] {
        return Err(corrupt());
    }
    decode_body(&frame[HEADER_LEN..], limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> StoreLimits {
        StoreLimits {
            max_state_bytes: 128,
            max_intent_bytes: 128,
            max_outbox_bytes: 128,
            max_outbox_entries: 4,
        }
    }

    fn sample() -> Image {
        let mut image = Image::initial(DurableBytes::new(9, b"runtime".to_vec()));
        image.current.transaction_high_water = Transaction(5);
        image.current.position_high_water = Position(2);
        image.current.process_marker = Some(42);
        image.current.outbox.push(Committed {
            transaction: Transaction(3),
            reservation: Reservation {
                transaction: Transaction(2),
                position: Position(1),
            },
            exact: DurableBytes::new(8, b"fixed-box".to_vec()),
        });
        image.pending = Some(Pending {
            reservation: Reservation {
                transaction: Transaction(5),
                position: Position(2),
            },
            intent: DurableBytes::new(7, b"digest".to_vec()),
        });
        image
    }

    #[test]
    fn framed_roundtrip_preserves_state_pending_marker_and_exact_bytes() {
        for image in [Image::initial(DurableBytes::new(1, Vec::new())), sample()] {
            assert_eq!(
                decode(&encode(&image, limits()).unwrap(), limits()).unwrap(),
                image
            );
        }
    }

    #[test]
    fn partial_corrupt_trailing_and_future_images_fail_closed() {
        let frame = encode(&sample(), limits()).unwrap();
        for end in 0..frame.len() {
            assert!(decode(&frame[..end], limits()).is_err());
        }
        for index in 0..frame.len() {
            let mut bad = frame.to_vec();
            bad[index] ^= 1;
            assert!(decode(&bad, limits()).is_err());
        }
        let mut future = frame.to_vec();
        future[11] = 99;
        assert_eq!(
            decode(&future, limits()).unwrap_err().kind(),
            ErrorKind::UnsupportedVersion
        );
        let mut trailing = frame.to_vec();
        trailing.push(0);
        assert!(decode(&trailing, limits()).is_err());
    }

    #[test]
    fn budgets_and_counter_invariants_are_checked() {
        let image = sample();
        let frame = encode(&image, limits()).unwrap();
        let small = StoreLimits {
            max_outbox_bytes: 1,
            ..limits()
        };
        assert_eq!(
            decode(&frame, small).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );
        let mut bad = image.clone();
        bad.current.outbox.push(bad.current.outbox[0].clone());
        assert_eq!(
            validate(&bad, limits()).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        let mut bad = image;
        bad.pending.as_mut().unwrap().reservation.position = Position(1);
        assert_eq!(
            validate(&bad, limits()).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        let mut bad = sample();
        bad.current.outbox[0].reservation.transaction = Transaction(1);
        assert_eq!(
            validate(&bad, limits()).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        assert!(
            frame_limit(StoreLimits {
                max_state_bytes: usize::MAX,
                ..limits()
            })
            .is_err()
        );
    }

    #[test]
    fn fixed_shapes_reject_indefinite_arrays_and_unbounded_counts() {
        assert!(decode_body(&[0x9f, 0xff], limits()).is_err());
        assert!(decode_body(&[0x80], limits()).is_err());
        // [1, 0, [1, h''], null, null, array(2^64-1)]
        let bad = [
            0x86, 1, 0, 0x82, 1, 0x40, 0xf6, 0xf6, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff,
        ];
        assert_eq!(
            decode_body(&bad, limits()).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );
    }
}
