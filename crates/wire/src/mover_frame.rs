//! Working packet representation only. MAC, path and replay checks live in
//! transport. A successfully decoded Frame is NOT authenticated.

use crate::codec::{Value, WireError, decode_strict, encode_canonical};
use crate::schema::{Digest, b, parse_pointer, pointer_value, tuple};
use crate::v0::*;
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameKind {
    Hello = 1,
    Challenge = 2,
    Confirm = 3,
    Ready = 4,
    RequestPart = 5,
    ReplyPart = 6,
    SelectiveAck = 7,
    FinalDelivered = 8,
    Refused = 9,
    OriginChallenge = 10,
    OriginProof = 11,
    IntermediateAccepted = 12,
    RequestOpen = 13,
    ReplyOpen = 14,
    MessageAdmitted = 15,
}

impl FrameKind {
    pub fn from_byte(byte: u8) -> Result<Self, WireError> {
        match byte {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Challenge),
            3 => Ok(Self::Confirm),
            4 => Ok(Self::Ready),
            5 => Ok(Self::RequestPart),
            6 => Ok(Self::ReplyPart),
            7 => Ok(Self::SelectiveAck),
            8 => Ok(Self::FinalDelivered),
            9 => Ok(Self::Refused),
            10 => Ok(Self::OriginChallenge),
            11 => Ok(Self::OriginProof),
            12 => Ok(Self::IntermediateAccepted),
            13 => Ok(Self::RequestOpen),
            14 => Ok(Self::ReplyOpen),
            15 => Ok(Self::MessageAdmitted),
            _ => Err(WireError::Schema("frame kind")),
        }
    }
    pub fn authenticated(self) -> bool {
        !matches!(self, Self::Hello | Self::Challenge)
    }
    pub fn is_part(self) -> bool {
        matches!(self, Self::RequestPart | Self::ReplyPart)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub session: [u8; SESSION_ID_BYTES],
    pub sequence: u64,
    pub token: Digest,
    pub part_index: u16,
    pub part_count: u16,
    pub payload: Vec<u8>,
    pub mac: Option<[u8; FRAME_MAC_BYTES]>,
}

impl Frame {
    pub fn authenticated_bytes(&self) -> Result<Vec<u8>, WireError> {
        self.validate_shape()?;
        let mut out = Vec::with_capacity(FRAME_HEADER_BYTES + self.payload.len());
        out.extend(FRAME_MAGIC);
        out.push(self.kind as u8);
        out.extend(self.session);
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.token);
        out.extend(self.part_index.to_be_bytes());
        out.extend(self.part_count.to_be_bytes());
        out.extend((self.payload.len() as u16).to_be_bytes());
        out.extend(&self.payload);
        Ok(out)
    }
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.kind.authenticated() != self.mac.is_some() {
            return Err(WireError::Schema("frame MAC presence"));
        }
        let mut out = self.authenticated_bytes()?;
        if let Some(mac) = self.mac {
            out.extend(mac);
        }
        Ok(out)
    }
    fn validate_shape(&self) -> Result<(), WireError> {
        let overhead = FRAME_HEADER_BYTES
            + if self.kind.authenticated() {
                FRAME_MAC_BYTES
            } else {
                0
            };
        if self.payload.len() > MAX_DATAGRAM_BYTES - overhead {
            return Err(WireError::ResourceLimit);
        }
        if self.kind.is_part() {
            let max = REASSEMBLY_BYTES.div_ceil(PART_PAYLOAD_BYTES);
            if self.part_count == 0
                || usize::from(self.part_count) > max
                || self.part_index >= self.part_count
                || self.payload.len() <= PART_ROUND_BYTES
            {
                return Err(WireError::Schema("part declaration"));
            }
            if self.part_index + 1 < self.part_count
                && self.payload.len() != PART_PAYLOAD_BYTES + PART_ROUND_BYTES
            {
                return Err(WireError::Schema("nonfinal part width"));
            }
        } else if self.part_index != 0 || self.part_count != 1 {
            return Err(WireError::Schema("control parts"));
        }
        Ok(())
    }
}

pub fn decode_frame(bytes: &[u8]) -> Result<Frame, WireError> {
    if bytes.len() < FRAME_HEADER_BYTES {
        return Err(WireError::Truncated);
    }
    if bytes.len() > MAX_DATAGRAM_BYTES {
        return Err(WireError::ResourceLimit);
    }
    if bytes[..4] != FRAME_MAGIC {
        return Err(WireError::Schema("frame magic"));
    }
    let kind = FrameKind::from_byte(bytes[4])?;
    let payload_len = usize::from(u16::from_be_bytes([bytes[65], bytes[66]]));
    let expected = FRAME_HEADER_BYTES
        + payload_len
        + if kind.authenticated() {
            FRAME_MAC_BYTES
        } else {
            0
        };
    if expected != bytes.len() {
        return Err(WireError::Schema("datagram exact length"));
    }
    let frame = Frame {
        kind,
        session: bytes[5..21].try_into().map_err(|_| WireError::Truncated)?,
        sequence: u64::from_be_bytes(bytes[21..29].try_into().map_err(|_| WireError::Truncated)?),
        token: bytes[29..61].try_into().map_err(|_| WireError::Truncated)?,
        part_index: u16::from_be_bytes([bytes[61], bytes[62]]),
        part_count: u16::from_be_bytes([bytes[63], bytes[64]]),
        payload: bytes[67..67 + payload_len].to_vec(),
        mac: if kind.authenticated() {
            Some(
                bytes[67 + payload_len..]
                    .try_into()
                    .map_err(|_| WireError::Truncated)?,
            )
        } else {
            None
        },
    };
    frame.validate_shape()?;
    Ok(frame)
}

/// Authenticated session request envelope. No advertised source pointer on a
/// direct request. forwarded_for is added by a carrier, never trusted as proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestMessage {
    pub sender_id: Digest,
    pub recipient_id: Digest,
    pub forwarded_for: Option<SocketAddr>,
    pub body: Vec<u8>,
}

impl RequestMessage {
    pub fn encode(&self) -> Vec<u8> {
        encode_canonical(&Value::Array(vec![
            b(&self.sender_id),
            b(&self.recipient_id),
            self.forwarded_for.map(pointer_value).unwrap_or(Value::Null),
            b(&self.body),
        ]))
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let value = decode_strict(bytes)?;
        let a = tuple(&value, 4)?;
        Ok(Self {
            sender_id: a[0].fixed()?,
            recipient_id: a[1].fixed()?,
            forwarded_for: if a[2] == Value::Null {
                None
            } else {
                Some(parse_pointer(&a[2])?)
            },
            body: a[3].bytes()?.to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectiveAck {
    pub base: u16,
    pub bits: u64,
}

impl SelectiveAck {
    pub fn encode(self) -> [u8; 10] {
        let mut out = [0; 10];
        out[..2].copy_from_slice(&self.base.to_be_bytes());
        out[2..].copy_from_slice(&self.bits.to_be_bytes());
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != 10 {
            return Err(WireError::Schema("ACK width"));
        }
        Ok(Self {
            base: u16::from_be_bytes([bytes[0], bytes[1]]),
            bits: u64::from_be_bytes(bytes[2..].try_into().map_err(|_| WireError::Truncated)?),
        })
    }
    pub fn acknowledges(self, index: u16) -> bool {
        index
            .checked_sub(self.base)
            .is_some_and(|offset| offset < 64 && self.bits & (1u64 << offset) != 0)
    }
}

/// Small pre-bulk declaration. The mover validates carried origin before
/// admitting parts or reserving a reassembly allocation for this declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageOpen {
    pub sender_id: Digest,
    pub recipient_id: Digest,
    pub forwarded_for: Option<SocketAddr>,
    pub carrier_id: Option<Digest>,
    pub body_bytes: usize,
    pub round: u64,
}

impl MessageOpen {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.body_bytes == 0 || self.body_bytes > REASSEMBLY_BYTES {
            return Err(WireError::ResourceLimit);
        }
        if self.forwarded_for.is_some() != self.carrier_id.is_some() {
            return Err(WireError::Schema("carrier/origin pair"));
        }
        Ok(encode_canonical(&Value::Array(vec![
            b(&self.sender_id),
            b(&self.recipient_id),
            self.forwarded_for.map(pointer_value).unwrap_or(Value::Null),
            self.carrier_id.map(|id| b(&id)).unwrap_or(Value::Null),
            Value::Uint(self.body_bytes as u64),
            Value::Uint(self.round),
        ])))
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let value = decode_strict(bytes)?;
        let a = tuple(&value, 6)?;
        let body_bytes = usize::try_from(a[4].uint()?).map_err(|_| WireError::ResourceLimit)?;
        let open = Self {
            sender_id: a[0].fixed()?,
            recipient_id: a[1].fixed()?,
            forwarded_for: if a[2] == Value::Null {
                None
            } else {
                Some(parse_pointer(&a[2])?)
            },
            carrier_id: if a[3] == Value::Null {
                None
            } else {
                Some(a[3].fixed()?)
            },
            body_bytes,
            round: a[5].uint()?,
        };
        open.encode()?;
        Ok(open)
    }
}
