//! Private snapshot format, independent of signed protocol CBOR and wire v0.
//! SHA-256 detects damage, not malicious disk rollback. No backup image exists.

use minicbor::{Decoder, Encoder, data::Type};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    CommittedRef, DurableBytes, ErrorKind, FactRoot, OwnCommit, Position, RecoveryMetadata,
    Reservation, StoreError, Transaction,
};

const MAGIC: &[u8; 8] = b"AGSTORE\0";
// Version 3 fences earlier archives before any staging or archive repair.
const FORMAT: u32 = 3;
// Rootless frames stay byte-for-byte format 3. An installed root is never
// accepted by a pre-fact opener, including when its projection is empty.
const FACT_FORMAT: u32 = 4;
const RECEIPT_FORMAT: u32 = 5;
const ORDINAL_PROOF_FORMAT: u32 = 6;
// Feature bit fences old openers without conflating proof support with
// receipt/fact/ordinal format variants. Rows without this bit stay unchanged.
const OWN_COMMIT_FORMAT: u32 = 0x400;
// The reference layout is chosen before any archive is opened or repaired.
const HOURLY_REFS_FORMAT: u32 = 0x200;
const HEADER_LEN: usize = 52;
// A definite array of four integers and two 32-byte strings.
const MIN_RECORD_LEN: usize = 1 + 4 + 2 * (2 + 32);
const MAX_RECORD_LEN: usize = 1 + 3 * 9 + 5 + 2 * (2 + 32) + 2 + OwnCommit::WIDTH;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ImageLengths {
    pub checksum: [u8; 32],
    pub frame: u64,
    pub journal: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub reservation: Reservation,
    pub intent: DurableBytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Image {
    pub current: RecoveryMetadata,
    pub pending: Option<Pending>,
    pub fact_root: Option<FactRoot>,
    pub receipt_core: Option<u64>,
    pub ordinal_proof: bool,
}

impl Image {
    pub fn initial(state: DurableBytes) -> Self {
        Self {
            current: RecoveryMetadata {
                transaction_high_water: Transaction(1),
                position_high_water: Position(0),
                state,
                outbox: Vec::new(),
                process_marker: None,
            },
            pending: None,
            fact_root: None,
            receipt_core: None,
            ordinal_proof: false,
        }
    }
}

pub(crate) fn validate(image: &Image) -> Result<(), StoreError> {
    let state = &image.current;
    if (image.ordinal_proof && image.receipt_core.is_none())
        || state.transaction_high_water.0 == 0
        || state.position_high_water.0 >= state.transaction_high_water.0
    {
        return Err(corrupt());
    }
    let (mut last_transaction, mut last_position) = (0, 0);
    for entry in &state.outbox {
        if entry.transaction.0 <= last_transaction
            || entry.transaction > state.transaction_high_water
            || entry.reservation.transaction.0 <= last_transaction
            || entry.reservation.transaction >= entry.transaction
            || entry.reservation.position.0 <= last_position
            || entry.reservation.position.0 >= entry.reservation.transaction.0
            || entry.reservation.position > state.position_high_water
            || entry
                .own_commit
                .is_some_and(|proof| proof.last_counter().is_none())
        {
            return Err(corrupt());
        }
        last_transaction = entry.transaction.0;
        last_position = entry.reservation.position.0;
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

fn encode_body(image: &Image, proofs: bool, body: &mut Vec<u8>) -> Result<usize, EncodeError> {
    let mut e = Encoder::new(body);
    let fields = if image.receipt_core.is_some() {
        8
    } else {
        6 + u64::from(image.fact_root.is_some())
    };
    e.array(fields)?
        .u64(image.current.transaction_high_water.0)?
        .u64(image.current.position_high_water.0)?;
    encode_bytes(&mut e, &image.current.state)?;
    let pending_start = e.writer().len();
    let pending_len = if let Some(p) = &image.pending {
        e.array(3)?
            .u64(p.reservation.transaction.0)?
            .u64(p.reservation.position.0)?;
        encode_bytes(&mut e, &p.intent)?;
        e.writer().len() - pending_start
    } else {
        e.null()?;
        0
    };
    if let Some(marker) = image.current.process_marker {
        e.u64(marker)?;
    } else {
        e.null()?;
    }
    e.array(image.current.outbox.len() as u64)?;
    let records_start = e.writer().len();
    for entry in &image.current.outbox {
        e.array(6 + u64::from(proofs))?
            .u64(entry.transaction.0)?
            .u64(entry.reservation.transaction.0)?
            .u64(entry.reservation.position.0)?
            .u32(entry.schema)?
            .bytes(&entry.digest)?
            .bytes(&entry.body)?;
        if proofs {
            if let Some(proof) = entry.own_commit {
                e.bytes(&proof.encode())?;
            } else {
                e.null()?;
            }
        }
    }
    let journal_len = pending_len + (e.writer().len() - records_start);
    if let Some(root) = image.fact_root {
        e.bytes(root.as_bytes())?;
    } else if image.receipt_core.is_some() {
        e.null()?;
    }
    if let Some(core) = image.receipt_core {
        e.u64(core)?;
    }
    Ok(journal_len)
}

fn checksum(prefix: &[u8], body: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update(body);
    hash.finalize().into()
}

pub(crate) fn encode(image: &Image) -> Result<(Zeroizing<Vec<u8>>, ImageLengths), StoreError> {
    validate(image)?;
    // Reserve once so secret-bearing CBOR never leaves superseded allocator
    // buffers behind during Vec growth. Bound heads from the actual data sizes.
    let capacity = image
        .current
        .outbox
        .len()
        .checked_mul(MAX_RECORD_LEN)
        .and_then(|n| n.checked_add(HEADER_LEN + 128 + 34 + 9))
        .and_then(|n| n.checked_add(image.current.state.as_slice().len()))
        .and_then(|n| {
            n.checked_add(
                image
                    .pending
                    .as_ref()
                    .map_or(0, |p| p.intent.as_slice().len()),
            )
        })
        .ok_or_else(corrupt)?;
    let mut frame = Zeroizing::new(Vec::new());
    frame
        .try_reserve_exact(capacity)
        .map_err(|_| allocation())?;
    frame.extend_from_slice(MAGIC);
    let version = if image.ordinal_proof {
        ORDINAL_PROOF_FORMAT
    } else if image.receipt_core.is_some() {
        RECEIPT_FORMAT
    } else if image.fact_root.is_some() {
        FACT_FORMAT
    } else {
        FORMAT
    };
    let proofs = image
        .current
        .outbox
        .iter()
        .any(|row| row.own_commit.is_some());
    let version = if proofs {
        version | OWN_COMMIT_FORMAT
    } else {
        version
    };
    frame.extend_from_slice(&(version | HOURLY_REFS_FORMAT).to_be_bytes());
    frame.resize(HEADER_LEN, 0);
    let journal = encode_body(image, proofs, &mut frame).map_err(|_| corrupt())? as u64;
    let frame_len = frame.len() as u64;
    frame[12..20].copy_from_slice(&(frame_len - HEADER_LEN as u64).to_be_bytes());
    let digest = checksum(&frame[..20], &frame[HEADER_LEN..]);
    frame[20..HEADER_LEN].copy_from_slice(&digest);
    Ok((
        frame,
        ImageLengths {
            checksum: digest,
            frame: frame_len,
            journal,
        },
    ))
}

pub(crate) fn allocation() -> StoreError {
    StoreError::new(ErrorKind::Io, "allocate snapshot bytes")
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

fn decode_bytes(d: &mut Decoder<'_>) -> Result<DurableBytes, StoreError> {
    array(d, 2)?;
    let schema = d.u32().map_err(|_| corrupt())?;
    let bytes = d.bytes().map_err(|_| corrupt())?;
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| allocation())?;
    owned.extend_from_slice(bytes);
    Ok(DurableBytes::new(schema, owned))
}

fn hash(d: &mut Decoder<'_>) -> Result<[u8; 32], StoreError> {
    d.bytes()
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(corrupt)
}

fn decode_body(body: &[u8], version: u32, proofs: bool) -> Result<(Image, u64), StoreError> {
    let mut d = Decoder::new(body);
    let receipts = matches!(version, RECEIPT_FORMAT | ORDINAL_PROOF_FORMAT);
    array(
        &mut d,
        if receipts {
            8
        } else {
            6 + u64::from(version == FACT_FORMAT)
        },
    )?;
    let transaction_high_water = Transaction(uint(&mut d)?);
    let position_high_water = Position(uint(&mut d)?);
    let state = decode_bytes(&mut d)?;
    let pending_start = d.position();
    let pending = if is_null(&mut d)? {
        None
    } else {
        array(&mut d, 3)?;
        Some(Pending {
            reservation: Reservation {
                transaction: Transaction(uint(&mut d)?),
                position: Position(uint(&mut d)?),
            },
            intent: decode_bytes(&mut d)?,
        })
    };
    let pending_len = if pending.is_some() {
        d.position() - pending_start
    } else {
        0
    };
    let process_marker = if is_null(&mut d)? {
        None
    } else {
        Some(uint(&mut d)?)
    };
    let count = d.array().map_err(|_| corrupt())?.ok_or_else(corrupt)?;
    let records_start = d.position();
    let count = usize::try_from(count)
        .ok()
        .filter(|n| *n <= (body.len() - records_start) / MIN_RECORD_LEN)
        .ok_or_else(corrupt)?;
    let mut outbox = Vec::new();
    outbox.try_reserve_exact(count).map_err(|_| allocation())?;
    for _ in 0..count {
        array(&mut d, 6 + u64::from(proofs))?;
        let transaction = Transaction(uint(&mut d)?);
        let reservation = Reservation {
            transaction: Transaction(uint(&mut d)?),
            position: Position(uint(&mut d)?),
        };
        outbox.push(CommittedRef {
            transaction,
            reservation,
            schema: d.u32().map_err(|_| corrupt())?,
            digest: hash(&mut d)?,
            body: hash(&mut d)?,
            own_commit: if proofs && !is_null(&mut d)? {
                Some(OwnCommit::decode(d.bytes().map_err(|_| corrupt())?).ok_or_else(corrupt)?)
            } else {
                None
            },
        });
    }
    let journal_len = pending_len + (d.position() - records_start);
    let fact_root = match version {
        FACT_FORMAT => Some(FactRoot(hash(&mut d)?)),
        _ if receipts && !is_null(&mut d)? => Some(FactRoot(hash(&mut d)?)),
        _ => None,
    };
    let receipt_core = if receipts { Some(uint(&mut d)?) } else { None };
    if d.position() != body.len() {
        return Err(corrupt());
    }
    let image = Image {
        current: RecoveryMetadata {
            transaction_high_water,
            position_high_water,
            state,
            outbox,
            process_marker,
        },
        pending,
        fact_root,
        receipt_core,
        ordinal_proof: version == ORDINAL_PROOF_FORMAT,
    };
    validate(&image)?;
    Ok((image, journal_len as u64))
}

pub(crate) fn decode(frame: &[u8]) -> Result<(Image, ImageLengths), StoreError> {
    if frame.len() < HEADER_LEN || &frame[..8] != MAGIC {
        return Err(corrupt());
    }
    let version = u32::from_be_bytes(frame[8..12].try_into().map_err(|_| corrupt())?);
    let hourly = version & HOURLY_REFS_FORMAT != 0;
    let proofs = version & OWN_COMMIT_FORMAT != 0;
    let version = version & !(OWN_COMMIT_FORMAT | HOURLY_REFS_FORMAT);
    if !matches!(
        version,
        FORMAT | FACT_FORMAT | RECEIPT_FORMAT | ORDINAL_PROOF_FORMAT
    ) {
        return Err(StoreError::new(
            ErrorKind::UnsupportedVersion,
            "snapshot version",
        ));
    }
    if !hourly {
        return Err(StoreError::new(
            ErrorKind::UnsupportedVersion,
            "unsupported store schema, re-provision",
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
    let (image, journal) = decode_body(&frame[HEADER_LEN..], version, proofs)?;
    Ok((
        image,
        ImageLengths {
            checksum: digest,
            frame: frame.len() as u64,
            journal,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Image {
        let mut image = Image::initial(DurableBytes::new(9, b"runtime".to_vec()));
        image.current.transaction_high_water = Transaction(5);
        image.current.position_high_water = Position(2);
        image.current.process_marker = Some(42);
        image.current.outbox.push(CommittedRef {
            own_commit: None,
            transaction: Transaction(3),
            reservation: Reservation {
                transaction: Transaction(2),
                position: Position(1),
            },
            schema: 8,
            digest: [11; 32],
            body: [12; 32],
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
    fn framed_roundtrip_preserves_state_pending_marker_and_body_reference() {
        for image in [Image::initial(DurableBytes::new(1, Vec::new())), sample()] {
            let (frame, lengths) = encode(&image).unwrap();
            assert_eq!(lengths.frame, frame.len() as u64);
            assert_eq!(decode(&frame).unwrap(), (image, lengths));
        }
    }

    #[test]
    fn c15_root_is_a_fixed_width_image_field_not_a_journal_record() {
        let mut image = sample();
        let (before, before_lengths) = encode(&image).unwrap();
        assert_eq!(&before[8..12], &(FORMAT | HOURLY_REFS_FORMAT).to_be_bytes());
        image.fact_root = Some(FactRoot([13; 32]));
        let (after, after_lengths) = encode(&image).unwrap();
        assert_eq!(
            &after[8..12],
            &(FACT_FORMAT | HOURLY_REFS_FORMAT).to_be_bytes()
        );
        assert_eq!(after_lengths.frame, before_lengths.frame + 34);
        assert_eq!(after_lengths.journal, before_lengths.journal);
        assert_eq!(decode(&after).unwrap(), (image, after_lengths));
    }

    #[test]
    fn partial_corrupt_trailing_and_future_images_fail_closed() {
        let (frame, _) = encode(&sample()).unwrap();
        for end in 0..frame.len() {
            assert!(decode(&frame[..end]).is_err());
        }
        for index in 0..frame.len() {
            let mut bad = frame.to_vec();
            bad[index] ^= 1;
            assert!(decode(&bad).is_err());
        }
        let mut future = frame.to_vec();
        future[11] = 99;
        assert_eq!(
            decode(&future).unwrap_err().kind(),
            ErrorKind::UnsupportedVersion
        );
        let mut trailing = frame.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err());
    }

    #[test]
    fn counters_and_record_order_are_checked() {
        let image = sample();
        let mut bad = image.clone();
        bad.current.outbox.push(bad.current.outbox[0]);
        assert_eq!(validate(&bad).unwrap_err().kind(), ErrorKind::Corrupt);
        let mut bad = image;
        bad.pending.as_mut().unwrap().reservation.position = Position(1);
        assert_eq!(validate(&bad).unwrap_err().kind(), ErrorKind::Corrupt);
        let mut bad = sample();
        bad.current.outbox[0].reservation.transaction = Transaction(1);
        assert_eq!(validate(&bad).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn fixed_shapes_reject_indefinite_arrays_and_unbounded_counts() {
        assert!(decode_body(&[0x9f, 0xff], FORMAT, false).is_err());
        assert!(decode_body(&[0x80], FORMAT, false).is_err());
        // [1, 0, [1, h''], null, null, array(2^64-1)]
        let bad = [
            0x86, 1, 0, 0x82, 1, 0x40, 0xf6, 0xf6, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff,
        ];
        assert_eq!(
            decode_body(&bad, FORMAT, false).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        // A declared state byte string larger than the remaining slice.
        let bad = [
            0x86, 1, 0, 0x82, 1, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert_eq!(
            decode_body(&bad, FORMAT, false).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }
}
