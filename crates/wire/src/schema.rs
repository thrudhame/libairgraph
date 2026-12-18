//! Schema validation, not signature/authority verification. Private validated
//! object storage keeps an arbitrary Value from masquerading as a checked object.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::codec::{Value, WireError, decode_strict, encode_canonical};
use crate::recognition::{Fingerprint, Recognition};
use crate::v0::*;

pub type Digest = [u8; 32];
pub type Signature = [u8; 64];

/// Authenticated chain order, never a fragment index or display timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub epoch: u64,
    pub counter: u64,
}

impl Position {
    pub fn value(self) -> Value {
        Value::Array(vec![Value::Uint(self.epoch), Value::Uint(self.counter)])
    }
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let a = tuple(value, 2)?;
        Ok(Self {
            epoch: a[0].uint()?,
            counter: a[1].uint()?,
        })
    }
}

/// M1 content-only inner plaintext. Being decoded does not verify sender_sig.
/// The stream owner encrypts the entire canonical array under the message key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerEnvelope {
    pub conv_id: Digest,
    pub position: Position,
    pub parents: Vec<Digest>,
    pub ts: u64,
    pub payload: Vec<u8>,
    pub k_attested: u16,
    pub sender_sig: Signature,
}

impl InnerEnvelope {
    fn unsigned_fields(&self) -> Result<Vec<Value>, WireError> {
        depth(&Value::Uint(u64::from(self.k_attested)))?;
        Ok(vec![
            u(WIRE_VERSION),
            b(&self.conv_id),
            self.position.value(),
            Value::Array(self.parents.iter().map(|id| b(id)).collect()),
            Value::Uint(self.ts),
            Value::Array(vec![u(TYPE_CONTENT), b(&self.payload)]),
            Value::Uint(u64::from(self.k_attested)),
        ])
    }
    pub fn signed_preimage(&self) -> Result<Vec<u8>, WireError> {
        Ok(encode_canonical(&Value::Array(self.unsigned_fields()?)))
    }
    pub fn value(&self) -> Result<Value, WireError> {
        let mut fields = self.unsigned_fields()?;
        fields.push(b(&self.sender_sig));
        Ok(Value::Array(fields))
    }
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        Ok(encode_canonical(&self.value()?))
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        preflight_layout(
            bytes,
            Layout::Tuple(&[
                Layout::Uint,
                Layout::Fixed(32),
                Layout::Tuple(&[Layout::Uint, Layout::Uint]),
                Layout::List(&Layout::Fixed(32), usize::MAX),
                Layout::Uint,
                Layout::Object(TYPE_CONTENT, TYPE_CONTENT),
                Layout::Uint,
                Layout::Fixed(64),
            ]),
        )?;
        Self::from_value(&decode_strict(bytes)?)
    }
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let a = tuple(value, 8)?;
        if byte(&a[0])? != WIRE_VERSION {
            return Err(WireError::Schema("inner version"));
        }
        require_tag(&a[5], TYPE_CONTENT)?;
        let body = tuple(&a[5], 2)?;
        Ok(Self {
            conv_id: a[1].fixed()?,
            position: Position::from_value(&a[2])?,
            parents: digest_list(&a[3])?,
            ts: a[4].uint()?,
            payload: body[1].bytes()?.to_vec(),
            k_attested: depth(&a[6])?,
            sender_sig: a[7].fixed()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedObject {
    value: Value,
    tag: u8,
}

impl TypedObject {
    pub fn new(value: Value) -> Result<Self, WireError> {
        let tag = validate_object(&value)?;
        Ok(Self { value, tag })
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        preflight_layout(bytes, Layout::Object(0, 0))?;
        Self::new(decode_strict(bytes)?)
    }
    pub fn tag(&self) -> u8 {
        self.tag
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn into_value(self) -> Value {
        self.value
    }
    pub fn encode(&self) -> Vec<u8> {
        encode_canonical(&self.value)
    }
    /// Exact canonical fields excluding the last signature or MAC. It does NOT
    /// prefix a label or CBOR-wrap already encoded bytes.
    pub fn signed_preimage(&self) -> Result<Vec<u8>, WireError> {
        if !matches!(
            self.tag,
            TYPE_DEVICE_CERT
                | TYPE_SUCCESSION_EVENT
                | TYPE_PREKEY_ENTRY
                | TYPE_PIECE
                | TYPE_BUNDLE
                | TYPE_BUNDLE_HOP
                | TYPE_WRITER_ADD
                | TYPE_WRITER_LEAVE
                | TYPE_REANCHOR_REQ
                | TYPE_FATE
                | TYPE_CLAIM
                | TYPE_STOP
                | TYPE_SELF_REVOKE
                | TYPE_KNOCK
                | TYPE_ACCEPT_INNER
        ) {
            return Err(WireError::Schema("object has no terminal signature/MAC"));
        }
        let fields = self.value.array()?;
        Ok(encode_canonical(&Value::Array(
            fields[..fields.len() - 1].to_vec(),
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Card {
    pub persona_pub: Digest,
    pub h_next: Digest,
    pub pq_fp: Digest,
}

impl Card {
    pub fn value(&self) -> Value {
        Value::Array(vec![b(&self.persona_pub), b(&self.h_next), b(&self.pq_fp)])
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        preflight_layout(
            bytes,
            Layout::Tuple(&[Layout::Fixed(32), Layout::Fixed(32), Layout::Fixed(32)]),
        )?;
        Self::from_value(&decode_strict(bytes)?)
    }
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let a = tuple(value, 3)?;
        Ok(Self {
            persona_pub: a[0].fixed()?,
            h_next: a[1].fixed()?,
            pq_fp: a[2].fixed()?,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        encode_canonical(&self.value())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceCert {
    pub persona_pub: Digest,
    pub device_pub: Digest,
    pub sig: Signature,
}

impl DeviceCert {
    pub fn value(&self) -> Value {
        Value::Array(vec![
            u(TYPE_DEVICE_CERT),
            b(&self.persona_pub),
            b(&self.device_pub),
            b(&self.sig),
        ])
    }
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        require_tag(value, TYPE_DEVICE_CERT)?;
        let a = tuple(value, 4)?;
        Ok(Self {
            persona_pub: a[1].fixed()?,
            device_pub: a[2].fixed()?,
            sig: a[3].fixed()?,
        })
    }
    pub fn signed_preimage(&self) -> Vec<u8> {
        encode_canonical(&Value::Array(vec![
            u(TYPE_DEVICE_CERT),
            b(&self.persona_pub),
            b(&self.device_pub),
        ]))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragHeader {
    pub blob_ref: Digest,
    pub index: u64,
    pub count: u64,
    pub kind: u8,
}

impl FragHeader {
    pub fn validate(&self) -> Result<(), WireError> {
        fragment_bounds(self.index, self.count)?;
        if self.kind > 5 || (self.kind == 0 && self.count != 1) {
            return Err(WireError::Schema("piece kind/count"));
        }
        if (self.kind == 1 && self.index != 0) || (matches!(self.kind, 2 | 3) && self.index == 0) {
            return Err(WireError::Schema("heal piece index"));
        }
        Ok(())
    }
    pub fn value(&self) -> Value {
        Value::Array(vec![
            b(&self.blob_ref),
            Value::Uint(self.index),
            Value::Uint(self.count),
            u(self.kind),
        ])
    }
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let a = tuple(value, 4)?;
        let frag = Self {
            blob_ref: a[0].fixed()?,
            index: a[1].uint()?,
            count: a[2].uint()?,
            kind: byte(&a[3])?,
        };
        frag.validate()?;
        Ok(frag)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    pub frag: FragHeader,
    pub payload: Vec<u8>,
    pub piece_sig: Signature,
}

impl Piece {
    pub fn value(&self) -> Value {
        Value::Array(vec![
            u(TYPE_PIECE),
            self.frag.value(),
            b(&self.payload),
            b(&self.piece_sig),
        ])
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let object = TypedObject::decode(bytes)?;
        require_tag(object.value(), TYPE_PIECE)?;
        let a = object.value().array()?;
        Ok(Self {
            frag: FragHeader::from_value(&a[1])?,
            payload: a[2].bytes()?.to_vec(),
            piece_sig: a[3].fixed()?,
        })
    }
    pub fn signed_preimage(&self) -> Result<Vec<u8>, WireError> {
        self.frag.validate()?;
        Ok(encode_canonical(&Value::Array(vec![
            u(TYPE_PIECE),
            self.frag.value(),
            b(&self.payload),
        ])))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Placement {
    key: Digest,
    depth: u16,
}

impl Placement {
    pub fn new(key: Digest, depth: u16) -> Result<Self, WireError> {
        // Representation width is u16; a 256-bit ring has only 0..256 meaningful cuts.
        if depth > 256 || !is_padded_prefix(&key, depth) {
            return Err(WireError::Schema("padded shelf key/depth"));
        }
        Ok(Self { key, depth })
    }
    pub fn key(&self) -> &Digest {
        &self.key
    }
    pub fn depth(&self) -> u16 {
        self.depth
    }
    pub fn covers(&self, paid: &Self) -> bool {
        prefix_equal(&self.key, &paid.key, self.depth)
    }
}

pub fn encode_placement(placement: &Placement) -> [u8; PLACEMENT_BYTES] {
    let mut bytes = [0; PLACEMENT_BYTES];
    bytes[..32].copy_from_slice(&placement.key);
    bytes[32..].copy_from_slice(&placement.depth.to_be_bytes());
    bytes
}

pub fn decode_placement(bytes: &[u8]) -> Result<Placement, WireError> {
    if bytes.len() != PLACEMENT_BYTES {
        return Err(WireError::Schema("placement width"));
    }
    Placement::new(
        bytes[..32]
            .try_into()
            .map_err(|_| WireError::Schema("placement key"))?,
        u16::from_be_bytes([bytes[32], bytes[33]]),
    )
}

pub fn prefix_equal(left: &Digest, right: &Digest, depth: u16) -> bool {
    if depth > 256 {
        return false;
    }
    let whole = usize::from(depth / 8);
    let remainder = depth % 8;
    left[..whole] == right[..whole]
        && (remainder == 0 || ((left[whole] ^ right[whole]) >> (8 - remainder)) == 0)
}

fn is_padded_prefix(key: &Digest, depth: u16) -> bool {
    let whole = usize::from(depth / 8);
    let remainder = depth % 8;
    if remainder == 0 {
        return key[whole..].iter().all(|b| *b == 0);
    }
    key[whole] & (0xff >> remainder) == 0 && key[whole + 1..].iter().all(|b| *b == 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxFrame {
    pub outer_key: Digest,
    pub outer_sig: Signature,
    pub placement: Placement,
    pub proof: [u8; PROOF_BYTES],
    pub wire_piece: Vec<u8>,
}

impl BoxFrame {
    pub fn value(&self) -> Value {
        Value::Array(vec![
            u(WIRE_VERSION),
            b(&self.outer_key),
            b(&self.outer_sig),
            b(&encode_placement(&self.placement)),
            b(&self.proof),
            b(&self.wire_piece),
        ])
    }
    pub fn encode(&self) -> Vec<u8> {
        encode_canonical(&self.value())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let geometry = derive_box_geometry()?;
        if bytes.len() != geometry.box_bytes {
            return Err(WireError::Schema("fixed box length"));
        }
        preflight_layout(
            bytes,
            Layout::Tuple(&[
                Layout::Uint,
                Layout::Fixed(32),
                Layout::Fixed(64),
                Layout::Fixed(PLACEMENT_BYTES),
                Layout::Fixed(PROOF_BYTES),
                Layout::Fixed(geometry.wire_piece_bytes),
            ]),
        )?;
        let value = decode_strict(bytes)?;
        let a = tuple(&value, 6)?;
        if byte(&a[0])? != WIRE_VERSION {
            return Err(WireError::Schema("wire version"));
        }
        let frame = Self {
            outer_key: a[1].fixed()?,
            outer_sig: a[2].fixed()?,
            placement: decode_placement(a[3].bytes()?)?,
            proof: a[4].fixed()?,
            wire_piece: a[5].bytes()?.to_vec(),
        };
        if frame.wire_piece.len() < NONCE_BYTES + AEAD_TAG_BYTES {
            return Err(WireError::Schema("sealed piece length"));
        }
        Ok(frame)
    }
    /// Raw bytes, deliberately NOT canonical(bstr(wire_piece)).
    pub fn outer_signature_preimage(&self) -> &[u8] {
        &self.wire_piece
    }
    pub fn postage_preimage(&self, blob_id: Digest) -> Value {
        Value::Array(vec![
            Value::Text("airgraph:pow:v0".into()),
            b(&blob_id),
            b(&encode_placement(&self.placement)),
        ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxGeometry {
    pub box_bytes: usize,
    pub wire_piece_bytes: usize,
    pub piece_payload_bytes: usize,
    pub piece_bytes: usize,
    pub outer_overhead_bytes: usize,
}

pub fn derive_box_geometry() -> Result<BoxGeometry, WireError> {
    static GEOMETRY: std::sync::OnceLock<Result<BoxGeometry, WireError>> =
        std::sync::OnceLock::new();
    *GEOMETRY.get_or_init(compute_box_geometry)
}

fn compute_box_geometry() -> Result<BoxGeometry, WireError> {
    #[cfg(test)]
    geometry_tests::COMPUTATIONS.set(geometry_tests::COMPUTATIONS.get() + 1);

    // Encode the actual full-page shape at widest legal index/count, never an
    // overhead estimate from the historical ladder. Zeroes here measure widths,
    // not production padding or cryptographic material.
    let mut slots = vec![0; HEAL_PAGE_SLOTS * HEAL_SLOT_BYTES];
    for slot in slots.chunks_exact_mut(HEAL_SLOT_BYTES) {
        slot[0] = (HEAL_PAGE_KEYS - 1) as u8;
    }
    let page = TypedObject::new(Value::Array(vec![
        u(TYPE_HEAL_PAGE),
        b(&vec![0; HEAL_PAGE_KEYS * KEY_BYTES]),
        b(&slots),
    ]))?;
    let payload = page.encode();
    let piece = Piece {
        frag: FragHeader {
            blob_ref: [0; 32],
            index: COUNT_MAX - 1,
            count: COUNT_MAX,
            kind: 3,
        },
        payload: payload.clone(),
        piece_sig: [0; 64],
    };
    let piece_bytes = encode_canonical(&piece.value()).len();
    let wire_piece_bytes = NONCE_BYTES + piece_bytes + AEAD_TAG_BYTES;
    let frame = BoxFrame {
        outer_key: [0; 32],
        outer_sig: [0; 64],
        placement: Placement::new([0; 32], 256)?,
        proof: [0; PROOF_BYTES],
        wire_piece: vec![0; wire_piece_bytes],
    };
    let box_bytes = frame.encode().len();
    Ok(BoxGeometry {
        box_bytes,
        wire_piece_bytes,
        piece_payload_bytes: payload.len(),
        piece_bytes,
        outer_overhead_bytes: box_bytes - wire_piece_bytes,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeInfo {
    pub pointer: SocketAddr,
    pub id: Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListingEntry {
    pub id: Digest,
    pub write_depth: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verb {
    Get {
        shelf: Placement,
        recognition: Recognition,
    },
    Data {
        shelf: Placement,
        snapshot: Fingerprint,
        boxes: Vec<Vec<u8>>,
    },
    Deposit {
        shelf: Placement,
        snapshot: Fingerprint,
        epoch: u64,
        boxes: Vec<Vec<u8>>,
    },
    Register {
        shelf: Placement,
        write_depth: u16,
        epoch: u64,
    },
    Index {
        shelf: Placement,
        epoch: u64,
    },
    Wake {
        shelf: Placement,
        fingerprint: Fingerprint,
    },
    FindNode {
        target: Digest,
    },
    Ping,
    Forward {
        to: SocketAddr,
        hops_left: u8,
        message: Box<Verb>,
    },
}

impl Verb {
    pub fn opcode(&self) -> u8 {
        match self {
            Self::Get { .. } => OP_GET,
            Self::Data { .. } | Self::Deposit { .. } => OP_DATA,
            Self::Register { .. } => OP_REGISTER,
            Self::Index { .. } => OP_INDEX,
            Self::Wake { .. } => OP_WAKE,
            Self::FindNode { .. } => OP_FIND_NODE,
            Self::Ping => OP_PING,
            Self::Forward { .. } => OP_FORWARD,
        }
    }
    pub fn value(&self) -> Value {
        let mut a = vec![u(self.opcode())];
        match self {
            Self::Get { shelf, recognition } => {
                shelf_fields(&mut a, shelf);
                a.push(recognition.value());
            }
            Self::Data {
                shelf,
                snapshot,
                boxes,
            } => {
                shelf_fields(&mut a, shelf);
                a.push(b(snapshot));
                a.push(Value::Array(boxes.iter().map(|v| b(v)).collect()));
            }
            Self::Deposit {
                shelf,
                snapshot,
                epoch,
                boxes,
            } => {
                shelf_fields(&mut a, shelf);
                a.push(b(snapshot));
                a.push(Value::Array(boxes.iter().map(|v| b(v)).collect()));
                a.push(Value::Uint(*epoch));
            }
            Self::Register {
                shelf,
                write_depth,
                epoch,
            } => {
                shelf_fields(&mut a, shelf);
                a.extend([Value::Uint(u64::from(*write_depth)), Value::Uint(*epoch)]);
            }
            Self::Index { shelf, epoch } => {
                shelf_fields(&mut a, shelf);
                a.push(Value::Uint(*epoch));
            }
            Self::Wake { shelf, fingerprint } => {
                shelf_fields(&mut a, shelf);
                a.push(b(fingerprint));
            }
            Self::FindNode { target } => a.push(b(target)),
            Self::Ping => {}
            Self::Forward {
                to,
                hops_left,
                message,
            } => {
                a.extend([pointer_value(*to), u(*hops_left), message.value()]);
            }
        }
        Value::Array(a)
    }
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let value = self.value();
        verb_from_value(&value)?;
        Ok(encode_canonical(&value))
    }
}

pub fn decode_verb(bytes: &[u8]) -> Result<Verb, WireError> {
    preflight_layout(bytes, Layout::Verb)?;
    verb_from_value(&decode_strict(bytes)?)
}

fn verb_from_value(value: &Value) -> Result<Verb, WireError> {
    let a = value.array()?;
    let op = a.first().ok_or(WireError::Schema("empty verb"))?.uint()?;
    match op as u8 {
        OP_GET if op == u64::from(OP_GET) => {
            arity(a, 4)?;
            Ok(Verb::Get {
                shelf: read_shelf(a)?,
                recognition: Recognition::from_value(&a[3])?,
            })
        }
        OP_DATA if op == u64::from(OP_DATA) => {
            if a.len() != 5 && a.len() != 6 {
                return Err(WireError::Schema("DATA arity"));
            }
            let shelf = read_shelf(a)?;
            let snapshot = a[3].fixed()?;
            let boxes = a[4]
                .array()?
                .iter()
                .map(|v| Ok(v.bytes()?.to_vec()))
                .collect::<Result<Vec<_>, WireError>>()?;
            if boxes.len() > BATCH {
                return Err(WireError::Schema("DATA batch"));
            }
            let size = derive_box_geometry()?.box_bytes;
            if boxes.iter().any(|v| v.len() != size) {
                return Err(WireError::Schema("DATA box width"));
            }
            if a.len() == 6 {
                Ok(Verb::Deposit {
                    shelf,
                    snapshot,
                    boxes,
                    epoch: a[5].uint()?,
                })
            } else {
                Ok(Verb::Data {
                    shelf,
                    snapshot,
                    boxes,
                })
            }
        }
        OP_REGISTER if op == u64::from(OP_REGISTER) => {
            arity(a, 5)?;
            let shelf = read_shelf(a)?;
            let write_depth = depth(&a[3])?;
            if write_depth < shelf.depth {
                return Err(WireError::Schema("original write depth"));
            }
            Ok(Verb::Register {
                shelf,
                write_depth,
                epoch: a[4].uint()?,
            })
        }
        OP_INDEX if op == u64::from(OP_INDEX) => {
            arity(a, 4)?;
            Ok(Verb::Index {
                shelf: read_shelf(a)?,
                epoch: a[3].uint()?,
            })
        }
        OP_WAKE if op == u64::from(OP_WAKE) => {
            arity(a, 4)?;
            Ok(Verb::Wake {
                shelf: read_shelf(a)?,
                fingerprint: a[3].fixed()?,
            })
        }
        OP_FIND_NODE if op == u64::from(OP_FIND_NODE) => {
            arity(a, 2)?;
            Ok(Verb::FindNode {
                target: a[1].fixed()?,
            })
        }
        OP_PING if op == u64::from(OP_PING) => {
            arity(a, 1)?;
            Ok(Verb::Ping)
        }
        OP_FORWARD if op == u64::from(OP_FORWARD) => {
            arity(a, 4)?;
            let hops_left = byte(&a[2])?;
            if hops_left > MAX_HELPERS {
                return Err(WireError::Schema("helper count"));
            }
            let message = verb_from_value(&a[3])?;
            if matches!(message, Verb::Forward { .. }) {
                return Err(WireError::Schema("nested FORWARD"));
            }
            Ok(Verb::Forward {
                to: parse_pointer(&a[1])?,
                hops_left,
                message: Box::new(message),
            })
        }
        _ => Err(WireError::Schema("verb opcode")),
    }
}

/// Reply variants are contextual, not ninth core verbs. DATA is its ordinary verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Accepted,
    Refused {
        closer: Vec<Digest>,
    },
    Nodes(Vec<NodeInfo>),
    Listing {
        entries: Vec<ListingEntry>,
        holder: Option<Digest>,
    },
    Data(Verb),
    RecognitionChallenge {
        salt: [u8; BLOOM_SALT_BYTES],
    },
    Pong,
}

impl Response {
    /// Canonical `[1, []]`, also the fallback for an owned relay failure.
    pub const EMPTY_REFUSAL_BYTES: usize = 3;

    pub fn listing_bytes(depths: impl ExactSizeIterator<Item = u16>, holder: bool) -> usize {
        let head = cbor_head_bytes(depths.len());
        let entries = depths.map(|depth| 1 + 2 + KEY_BYTES + cbor_head_bytes(depth.into()));
        // Outer tuple, tag, array head, entries, holder bstr or null.
        entries.fold(
            2 + head + if holder { 2 + KEY_BYTES } else { 1 },
            usize::saturating_add,
        )
    }

    pub fn reply_bound(request: &Verb) -> usize {
        match request {
            // Tuple and variant, DATA tuple and fields, BATCH fixed-width bstrs.
            Verb::Get { .. } => *std::sync::OnceLock::get_or_init(&MAX_DATA_REPLY, || {
                let bytes = derive_box_geometry()
                    .expect("fixed wire geometry")
                    .box_bytes;
                2 + 2
                    + 3
                    + 2
                    + KEY_BYTES
                    + 1
                    + FINGERPRINT_BYTES
                    + cbor_head_bytes(BATCH)
                    + BATCH * (cbor_head_bytes(bytes) + bytes)
            }),
            Verb::FindNode { .. } => {
                // Each node is [ [ family, bstr(ipv6), port ], bstr(id) ].
                2 + cbor_head_bytes(K_REPLY) + K_REPLY * (1 + 1 + 1 + 1 + 16 + 3 + 2 + KEY_BYTES)
            }
            Verb::Register { .. } | Verb::Deposit { .. } => {
                2 + cbor_head_bytes(K_REPLY) + K_REPLY * (2 + KEY_BYTES)
            }
            Verb::Ping => 2,
            Verb::Forward { .. } => Self::EMPTY_REFUSAL_BYTES,
            Verb::Wake { .. } | Verb::Data { .. } => 0,
            Verb::Index { .. } => REASSEMBLY_BYTES, // Live cardinality is owned by core.
        }
    }

    pub fn value(&self) -> Value {
        let (kind, fields) = match self {
            Self::Accepted => (0, vec![]),
            Self::Refused { closer } => {
                (1, vec![Value::Array(closer.iter().map(|v| b(v)).collect())])
            }
            Self::Nodes(nodes) => (
                2,
                vec![Value::Array(
                    nodes
                        .iter()
                        .map(|n| Value::Array(vec![pointer_value(n.pointer), b(&n.id)]))
                        .collect(),
                )],
            ),
            Self::Listing { entries, holder } => (
                3,
                vec![
                    Value::Array(
                        entries
                            .iter()
                            .map(|e| {
                                Value::Array(vec![b(&e.id), Value::Uint(u64::from(e.write_depth))])
                            })
                            .collect(),
                    ),
                    holder.map(|h| b(&h)).unwrap_or(Value::Null),
                ],
            ),
            Self::Data(verb) => (4, vec![verb.value()]),
            Self::RecognitionChallenge { salt } => (5, vec![b(salt)]),
            Self::Pong => (6, vec![]),
        };
        let mut a = vec![Value::Uint(kind)];
        a.extend(fields);
        Value::Array(a)
    }
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if let Self::Data(Verb::Data {
            shelf,
            snapshot,
            boxes,
        }) = self
        {
            return encode_data_response(shelf, snapshot, boxes);
        }
        let bytes = encode_canonical(&self.value());
        Self::decode(&bytes)?;
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        #[cfg(test)]
        response_tests::DECODE_CALLS.with(|calls| calls.set(calls.get() + 1));
        preflight_layout(bytes, Layout::Reply)?;
        let value = decode_strict(bytes)?;
        let a = value.array()?;
        match a.first().ok_or(WireError::Schema("reply"))?.uint()? {
            0 => {
                arity(a, 1)?;
                Ok(Self::Accepted)
            }
            1 => {
                arity(a, 2)?;
                let closer = digest_list(&a[1])?;
                if closer.len() > K_REPLY {
                    return Err(WireError::Schema("closer cap"));
                }
                Ok(Self::Refused { closer })
            }
            2 => {
                arity(a, 2)?;
                let mut nodes = Vec::new();
                for n in a[1].array()? {
                    let n = tuple(n, 2)?;
                    nodes.push(NodeInfo {
                        pointer: parse_pointer(&n[0])?,
                        id: n[1].fixed()?,
                    });
                }
                if nodes.len() > K_REPLY {
                    return Err(WireError::Schema("nodes cap"));
                }
                if let Some(first) = nodes.first()
                    && nodes
                        .iter()
                        .any(|n| n.pointer.is_ipv4() != first.pointer.is_ipv4())
                {
                    return Err(WireError::Schema("mixed ring family"));
                }
                Ok(Self::Nodes(nodes))
            }
            3 => {
                arity(a, 3)?;
                let mut entries = Vec::new();
                for e in a[1].array()? {
                    let e = tuple(e, 2)?;
                    entries.push(ListingEntry {
                        id: e[0].fixed()?,
                        write_depth: depth(&e[1])?,
                    });
                }
                let holder = if a[2] == Value::Null {
                    None
                } else {
                    Some(a[2].fixed()?)
                };
                Ok(Self::Listing { entries, holder })
            }
            4 => {
                arity(a, 2)?;
                let data = verb_from_value(&a[1])?;
                if !matches!(data, Verb::Data { .. }) {
                    return Err(WireError::Schema("reply DATA only"));
                }
                Ok(Self::Data(data))
            }
            5 => {
                arity(a, 2)?;
                Ok(Self::RecognitionChallenge {
                    salt: a[1].fixed()?,
                })
            }
            6 => {
                arity(a, 1)?;
                Ok(Self::Pong)
            }
            _ => Err(WireError::Schema("reply kind")),
        }
    }
}

// Only the typed DATA reply takes this path. Match the inbound layout's
// count and width errors without encoding or decoding the bodies to check them.
fn encode_data_response(
    shelf: &Placement,
    snapshot: &Fingerprint,
    boxes: &[Vec<u8>],
) -> Result<Vec<u8>, WireError> {
    let box_bytes = derive_box_geometry()?.box_bytes;
    if boxes.len() > BATCH {
        return Err(WireError::ResourceLimit);
    }
    if boxes.iter().any(|body| body.len() != box_bytes) {
        return Err(WireError::Schema("bstr width"));
    }

    let mut encoder = minicbor::Encoder::new(Vec::new());
    // Vec's minicbor writer is infallible, as in encode_canonical.
    encoder
        .array(2)
        .and_then(|e| e.u8(4))
        .and_then(|e| e.array(5))
        .and_then(|e| e.u8(OP_DATA))
        .and_then(|e| e.u16(shelf.depth()))
        .and_then(|e| e.bytes(shelf.key()))
        .and_then(|e| e.bytes(snapshot))
        .and_then(|e| e.array(boxes.len() as u64))
        .expect("Vec write");
    // Reserve before writing any body so Vec growth never moves a body.
    encoder
        .writer_mut()
        .reserve(boxes.len() * (cbor_head_bytes(box_bytes) + box_bytes));
    for body in boxes {
        encoder.bytes(body).expect("Vec write");
    }
    Ok(encoder.into_writer())
}

static MAX_DATA_REPLY: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

fn cbor_head_bytes(value: usize) -> usize {
    match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

pub fn pointer_value(pointer: SocketAddr) -> Value {
    let (family, bytes) = match pointer.ip() {
        IpAddr::V4(ip) => (4, ip.octets().to_vec()),
        IpAddr::V6(ip) => (6, ip.octets().to_vec()),
    };
    Value::Array(vec![
        Value::Uint(family),
        Value::Bytes(bytes),
        Value::Uint(u64::from(pointer.port())),
    ])
}

pub fn parse_pointer(value: &Value) -> Result<SocketAddr, WireError> {
    let a = tuple(value, 3)?;
    let ip = match a[0].uint()? {
        4 => IpAddr::V4(Ipv4Addr::from(a[1].fixed::<4>()?)),
        6 => IpAddr::V6(Ipv6Addr::from(a[1].fixed::<16>()?)),
        _ => return Err(WireError::Schema("IP family")),
    };
    let port = u16::try_from(a[2].uint()?).map_err(|_| WireError::Schema("port"))?;
    if port == 0 {
        return Err(WireError::Schema("zero port"));
    }
    Ok(SocketAddr::new(ip, port))
}

fn shelf_fields(a: &mut Vec<Value>, shelf: &Placement) {
    a.extend([Value::Uint(u64::from(shelf.depth)), b(&shelf.key)]);
}
fn read_shelf(a: &[Value]) -> Result<Placement, WireError> {
    Placement::new(a[2].fixed()?, depth(&a[1])?)
}
pub fn b(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}
pub fn u(value: u8) -> Value {
    Value::Uint(u64::from(value))
}
pub fn tuple(value: &Value, length: usize) -> Result<&[Value], WireError> {
    let a = value.array()?;
    arity(a, length)?;
    Ok(a)
}
fn arity(a: &[Value], length: usize) -> Result<(), WireError> {
    if a.len() != length {
        Err(WireError::Schema("arity"))
    } else {
        Ok(())
    }
}
fn byte(value: &Value) -> Result<u8, WireError> {
    u8::try_from(value.uint()?).map_err(|_| WireError::Schema("uint8"))
}
fn depth(value: &Value) -> Result<u16, WireError> {
    let d = u16::try_from(value.uint()?).map_err(|_| WireError::Schema("uint16 depth"))?;
    if d > 256 {
        return Err(WireError::Schema("ring depth"));
    }
    Ok(d)
}
fn fragment_bounds(index: u64, count: u64) -> Result<(), WireError> {
    if count == 0 || count > COUNT_MAX || index >= count {
        Err(WireError::Schema("fragment bounds"))
    } else {
        Ok(())
    }
}
fn width(value: &Value, length: usize) -> Result<(), WireError> {
    if value.bytes()?.len() != length {
        Err(WireError::Schema("bstr width"))
    } else {
        Ok(())
    }
}
fn digest_list(value: &Value) -> Result<Vec<Digest>, WireError> {
    value.array()?.iter().map(Value::fixed).collect()
}
fn require_tag(value: &Value, expected: u8) -> Result<(), WireError> {
    if validate_object(value)? != expected {
        Err(WireError::Schema("object type"))
    } else {
        Ok(())
    }
}
fn epoch_length(value: &Value) -> Result<(), WireError> {
    let n = value.uint()?;
    if !(MIN_EPOCH_HOURS..=MAX_EPOCH_HOURS).contains(&n) || !n.is_power_of_two() {
        return Err(WireError::Schema("epoch ladder"));
    }
    Ok(())
}
fn position(value: &Value) -> Result<(), WireError> {
    for v in tuple(value, 2)? {
        v.uint()?;
    }
    Ok(())
}
fn optional(value: &Value, check: fn(&Value) -> Result<(), WireError>) -> Result<(), WireError> {
    if *value == Value::Null {
        Ok(())
    } else {
        check(value)
    }
}
fn digests(value: &Value) -> Result<(), WireError> {
    digest_list(value).map(|_| ())
}
fn cert(value: &Value) -> Result<(), WireError> {
    require_tag(value, TYPE_DEVICE_CERT)
}
fn bundle(value: &Value) -> Result<(), WireError> {
    require_tag(value, TYPE_BUNDLE)
}
fn prekey(value: &Value) -> Result<(), WireError> {
    require_tag(value, TYPE_PREKEY_ENTRY)
}
fn manifest(value: &Value) -> Result<(), WireError> {
    require_tag(value, TYPE_MANIFEST)
}
fn succession(value: &Value) -> Result<(), WireError> {
    require_tag(value, TYPE_SUCCESSION_EVENT)
}
fn tip(value: &Value) -> Result<(), WireError> {
    let a = tuple(value, 2)?;
    a[0].uint()?;
    width(&a[1], 32)
}
fn row(value: &Value) -> Result<(), WireError> {
    let a = tuple(value, 8)?;
    for v in &a[..3] {
        width(v, 32)?;
    }
    a[3].uint()?;
    cert(&a[4])?;
    width(&a[5], 16)?;
    let status = byte(&a[6])?;
    if status > 5 {
        return Err(WireError::Schema("status"));
    }
    optional(&a[7], tip)?;
    if status == 1 && a[7] == Value::Null {
        return Err(WireError::Schema("pending row tip"));
    }
    Ok(())
}
fn rows(value: &Value) -> Result<(), WireError> {
    for r in value.array()? {
        row(r)?;
    }
    Ok(())
}
fn prefrag(value: &Value) -> Result<u64, WireError> {
    let a = tuple(value, 3)?;
    width(&a[0], 32)?;
    fragment_bounds(a[1].uint()?, a[2].uint()?)?;
    a[1].uint()
}

/// Checks every printed roster schema. Dynamic authority, matching a held row,
/// cryptography and unsupported product operations remain crypto/core duties.
pub fn validate_object(value: &Value) -> Result<u8, WireError> {
    let a = value.array()?;
    let tag = byte(a.first().ok_or(WireError::Schema("empty object"))?)?;
    let length = match tag {
        1 => 2,
        2 => 4,
        3 => 7,
        4 => 11,
        5 => 6,
        6 => 4,
        7 => 2,
        8 => 4,
        9 => 3,
        10 => 7,
        11 => 8,
        12 => 9,
        13 => 4,
        14 => 6,
        15 => 5,
        16 => 4,
        17 => 9,
        18 => 7,
        19 => 7,
        20 => 4,
        21 => 4,
        22 => 14,
        23 => 4,
        24 => 6,
        25 => 4,
        26 => 3,
        27 => 4,
        28 => 4,
        _ => return Err(WireError::Schema("type tag")),
    };
    arity(a, length)?;
    match tag {
        TYPE_CONTENT => {
            a[1].bytes()?;
        }
        TYPE_DEVICE_CERT => {
            width(&a[1], 32)?;
            width(&a[2], 32)?;
            width(&a[3], 64)?;
        }
        TYPE_SUCCESSION_EVENT => {
            if a[1].uint()? == 0 {
                return Err(WireError::Schema("generation"));
            }
            for v in &a[2..6] {
                width(v, 32)?;
            }
            width(&a[6], 64)?;
        }
        TYPE_PREKEY_ENTRY => {
            width(&a[1], 32)?;
            width(&a[2], 32)?;
            a[3].uint()?;
            width(&a[4], 32)?;
            width(&a[5], 32)?;
            let w = tuple(&a[6], 2)?;
            if w[0].uint()? >= w[1].uint()? {
                return Err(WireError::Schema("prekey window"));
            }
            if a[7].uint()? != 1 {
                return Err(WireError::Schema("suite"));
            }
            optional(&a[8], digests)?;
            let Value::Bool(burn) = a[9] else {
                return Err(WireError::Schema("burn bool"));
            };
            if burn && (a[8] == Value::Null || a[8].array()?.is_empty()) {
                return Err(WireError::Schema("burn supersedes"));
            }
            width(&a[10], 64)?;
        }
        TYPE_MANIFEST => {
            width(&a[1], 32)?;
            let count = a[2].uint()?;
            if count == 0 || count > COUNT_MAX {
                return Err(WireError::Schema("manifest count"));
            }
            a[3].uint()?;
            width(&a[4], 32)?;
            width(&a[5], 24)?;
        }
        TYPE_PIECE => {
            FragHeader::from_value(&a[1])?;
            a[2].bytes()?;
            width(&a[3], 64)?;
        }
        TYPE_ENTRIES => {
            let entries = a[1].array()?;
            if entries.is_empty() {
                return Err(WireError::Schema("empty entries"));
            }
            for entry in entries {
                if entry.bytes()?.len() < NONCE_BYTES + AEAD_TAG_BYTES {
                    return Err(WireError::Schema("encrypted inner length"));
                }
            }
        }
        TYPE_HEAL_HEAD => {
            let h = tuple(&a[1], 6)?;
            width(&h[0], 32)?;
            width(&h[1], 32)?;
            h[2].uint()?;
            width(&h[3], 32)?;
            if h[4].uint()? != 1 {
                return Err(WireError::Schema("suite"));
            }
            width(&h[5], 32)?;
            let n = a[2].uint()?;
            if n == 0 || n > COUNT_MAX {
                return Err(WireError::Schema("n_body"));
            }
            a[3].bytes()?;
        }
        TYPE_HEAL_PAGE => {
            let keys = a[1].bytes()?;
            let slots = a[2].bytes()?;
            if keys.is_empty()
                || !keys.len().is_multiple_of(32)
                || slots.is_empty()
                || !slots.len().is_multiple_of(HEAL_SLOT_BYTES)
            {
                return Err(WireError::Schema("packed heal page"));
            }
            let k = keys.len() / 32;
            let m = slots.len() / HEAL_SLOT_BYTES;
            if k > m
                || k > 256
                || slots
                    .chunks_exact(HEAL_SLOT_BYTES)
                    .any(|s| usize::from(s[0]) >= k)
            {
                return Err(WireError::Schema("heal slot index"));
            }
        }
        TYPE_HEAL_BODY_PT => {
            position(&a[1])?;
            digests(&a[2])?;
            a[3].uint()?;
            depth(&a[4])?;
            let flags = byte(&a[5])?;
            if flags == 0 || (flags & 16 != 0 && flags != 16) {
                return Err(WireError::Schema("heal flags"));
            }
            let p = tuple(&a[6], 3)?;
            optional(&p[0], |v| require_tag(v, TYPE_FOLD_CONTRIB))?;
            optional(&p[1], |v| {
                let a = tuple(v, 2)?;
                a[0].uint()?;
                width(&a[1], 32)
            })?;
            digests(&p[2])?;
        }
        TYPE_FOLD_CONTRIB => {
            width(&a[1], 32)?;
            width(&a[2], 32)?;
            a[3].uint()?;
            a[4].uint()?;
            for v in &a[5..8] {
                width(v, 32)?;
            }
        }
        TYPE_BUNDLE => {
            width(&a[1], 32)?;
            a[2].uint()?;
            width(&a[3], 32)?;
            epoch_length(&a[4])?;
            rows(&a[5])?;
            width(&a[6], 32)?;
            a[7].uint()?;
            width(&a[8], 64)?;
        }
        TYPE_BUNDLE_HOP => {
            let inner = validate_object(&a[1])?;
            if inner != TYPE_BUNDLE && inner != TYPE_BUNDLE_HOP {
                return Err(WireError::Schema("bundle hop inner"));
            }
            cert(&a[2])?;
            width(&a[3], 64)?;
        }
        TYPE_NOTICE => {
            width(&a[1], 32)?;
            width(&a[3], 16)?;
            a[4].uint()?;
            match a[2].uint()? {
                1 => {
                    position(&tuple(&a[5], 1)?[0])?;
                }
                2 => {
                    let body = tuple(&a[5], 2)?;
                    position(&body[0])?;
                    bundle(&body[1])?;
                }
                3 => {
                    let body = tuple(&a[5], 3)?;
                    for event in body[0].array()? {
                        succession(event)?;
                    }
                    let r = tuple(&body[1], 2)?;
                    cert(&r[0])?;
                    width(&r[1], 16)?;
                    optional(&body[2], bundle)?;
                }
                _ => return Err(WireError::Schema("notice kind")),
            }
        }
        TYPE_WRITER_ADD => {
            width(&a[1], 32)?;
            a[2].uint()?;
            let rs = a[3].array()?;
            if rs.is_empty() {
                return Err(WireError::Schema("writer add rows"));
            }
            for r in rs {
                row(r)?;
                if r.array()?[6].uint()? > 1 {
                    return Err(WireError::Schema("writer add status"));
                }
            }
            width(&a[4], 64)?;
        }
        TYPE_WRITER_LEAVE | TYPE_STOP => {
            width(&a[1], 32)?;
            a[2].uint()?;
            width(&a[3], 64)?;
        }
        TYPE_REANCHOR_REQ => {
            width(&a[1], 32)?;
            width(&a[2], 32)?;
            width(&a[3], 16)?;
            a[4].uint()?;
            prekey(&a[5])?;
            width(&a[6], 16)?;
            a[7].uint()?;
            width(&a[8], 64)?;
        }
        TYPE_FATE => {
            width(&a[2], 16)?;
            width(&a[3], 32)?;
            match a[1].uint()? {
                0 if a[4] == Value::Null => {}
                1 => width(&a[4], 32)?,
                _ => return Err(WireError::Schema("fate verb/winner")),
            }
            width(&a[5], 32)?;
            width(&a[6], 64)?;
        }
        TYPE_CLAIM => {
            width(&a[1], 16)?;
            width(&a[2], 32)?;
            width(&a[3], 32)?;
            let t = tuple(&a[4], 6)?;
            Card::from_value(&t[0])?;
            t[1].uint()?;
            cert(&t[2])?;
            width(&t[3], 16)?;
            epoch_length(&t[4])?;
            if t[5].uint()? == 0 {
                return Err(WireError::Schema("thread window"));
            }
            manifest(&a[5])?;
            width(&a[6], 64)?;
        }
        TYPE_SELF_REVOKE => {
            width(&a[1], 32)?;
            width(&a[2], 32)?;
            width(&a[3], 64)?;
        }
        TYPE_KNOCK => {
            Card::from_value(&a[1])?;
            a[2].uint()?;
            cert(&a[3])?;
            width(&a[4], 32)?;
            width(&a[5], 1184)?;
            width(&a[6], 16)?;
            width(&a[7], 16)?;
            epoch_length(&a[8])?;
            if a[9].uint()? == 0 {
                return Err(WireError::Schema("thread window"));
            }
            optional(&a[10], |v| v.bytes().map(|_| ()))?;
            a[11].uint()?;
            a[12].bytes()?;
            width(&a[13], 32)?;
        }
        TYPE_ACCEPT_OUTER => {
            let index = prefrag(&a[1])?;
            if index == 0 {
                let h = tuple(&a[2], 2)?;
                width(&h[0], 32)?;
                width(&h[1], 1088)?;
            } else if a[2] != Value::Null {
                return Err(WireError::Schema("continuation head"));
            }
            a[3].bytes()?;
        }
        TYPE_ACCEPT_INNER => {
            width(&a[1], 16)?;
            width(&a[2], 32)?;
            cert(&a[3])?;
            rows(&a[4])?;
            width(&a[5], 32)?;
        }
        TYPE_REANCHOR_DROP => {
            require_tag(&a[1], TYPE_REANCHOR_REQ)?;
            a[2].uint()?;
            a[3].bytes()?;
        }
        TYPE_FORWARD => {
            a[1].uint()?;
            for event in a[2].array()? {
                succession(event)?;
            }
        }
        TYPE_PQ_KEY => {
            a[1].uint()?;
            width(&a[2], 1184)?;
            a[3].uint()?;
        }
        TYPE_CENSUS => {
            a[1].uint()?;
            width(&a[2], 16)?;
            depth(&a[3])?;
        }
        _ => return Err(WireError::Schema("type tag")),
    }
    Ok(tag)
}

// Schema preflight borrows input fields without allocating their representation.
// Geometry measurement, when needed, has fixed trusted inputs. Only after this
// pass may the owned semantic representation allocate peer-supplied fields.
// Cross-field rules and authority remain in the validators/crypto/core above.
#[derive(Clone, Copy)]
enum Layout<'a> {
    Uint,
    Bytes,
    Fixed(usize),
    Bool,
    Tuple(&'a [Layout<'a>]),
    List(&'a Layout<'a>, usize),
    Optional(&'a Layout<'a>),
    Object(u8, u8),
    Pointer,
    Recognition,
    Verb,
    Reply,
}

fn preflight_layout(bytes: &[u8], layout: Layout<'_>) -> Result<(), WireError> {
    crate::codec::preflight_canonical(bytes)?;
    let mut decoder = minicbor::Decoder::new(bytes);
    walk_layout(&mut decoder, layout)?;
    if decoder.position() != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(())
}

fn read_array(
    decoder: &mut minicbor::Decoder<'_>,
    expected: Option<usize>,
) -> Result<usize, WireError> {
    let count = decoder
        .array()
        .map_err(|_| WireError::Schema("array"))?
        .ok_or(WireError::NonCanonical)?;
    let count = usize::try_from(count).map_err(|_| WireError::ResourceLimit)?;
    if expected.is_some_and(|expected| count != expected) {
        return Err(WireError::Schema("arity"));
    }
    Ok(count)
}

fn walk_fields(
    decoder: &mut minicbor::Decoder<'_>,
    fields: &[Layout<'_>],
) -> Result<(), WireError> {
    for field in fields {
        walk_layout(decoder, *field)?;
    }
    Ok(())
}

fn walk_layout(decoder: &mut minicbor::Decoder<'_>, layout: Layout<'_>) -> Result<(), WireError> {
    use Layout::*;
    let bad = |_| WireError::Schema("preflight field");
    match layout {
        Uint => {
            decoder.u64().map_err(bad)?;
        }
        Bytes => {
            decoder.bytes().map_err(bad)?;
        }
        Fixed(width) => {
            if decoder.bytes().map_err(bad)?.len() != width {
                return Err(WireError::Schema("bstr width"));
            }
        }
        Bool => {
            decoder.bool().map_err(bad)?;
        }
        Tuple(fields) => {
            read_array(decoder, Some(fields.len()))?;
            walk_fields(decoder, fields)?;
        }
        List(item, maximum) => {
            let count = read_array(decoder, None)?;
            if count > maximum {
                return Err(WireError::ResourceLimit);
            }
            for _ in 0..count {
                walk_layout(decoder, *item)?;
            }
        }
        Optional(item) => {
            if decoder.input().get(decoder.position()) == Some(&0xf6) {
                decoder.null().map_err(bad)?;
            } else {
                walk_layout(decoder, *item)?;
            }
        }
        Pointer => {
            read_array(decoder, Some(3))?;
            let family = decoder.u64().map_err(bad)?;
            let width = match family {
                4 => 4,
                6 => 16,
                _ => return Err(WireError::Schema("IP family")),
            };
            walk_fields(decoder, &[Fixed(width), Uint])?;
        }
        Recognition => {
            let count = read_array(decoder, None)?;
            let kind = decoder.u64().map_err(bad)?;
            match (kind, count) {
                (0, 2) => walk_fields(decoder, &[Fixed(FINGERPRINT_BYTES)])?,
                (1, 4) => {
                    walk_fields(
                        decoder,
                        &[Fixed(FINGERPRINT_BYTES), Fixed(BLOOM_SALT_BYTES)],
                    )?;
                    crate::recognition::validate_bloom_width(decoder.bytes().map_err(bad)?.len())?;
                }
                _ => return Err(WireError::Schema("recognition shape")),
            }
        }
        Object(first, second) => {
            let count = read_array(decoder, None)?;
            let tag = decoder.u8().map_err(bad)?;
            if first != 0 && tag != first && tag != second {
                return Err(WireError::Schema("object type"));
            }
            if tag == TYPE_NOTICE {
                if count != 6 {
                    return Err(WireError::Schema("notice arity"));
                }
                walk_layout(decoder, Fixed(32))?;
                let kind = decoder.u8().map_err(bad)?;
                walk_fields(decoder, &[Fixed(16), Uint])?;
                match kind {
                    1 => walk_layout(decoder, Tuple(&[POSITION_LAYOUT]))?,
                    2 => walk_layout(
                        decoder,
                        Tuple(&[POSITION_LAYOUT, Object(TYPE_BUNDLE, TYPE_BUNDLE)]),
                    )?,
                    3 => walk_layout(
                        decoder,
                        Tuple(&[
                            List(
                                &Object(TYPE_SUCCESSION_EVENT, TYPE_SUCCESSION_EVENT),
                                usize::MAX,
                            ),
                            Tuple(&[Object(TYPE_DEVICE_CERT, TYPE_DEVICE_CERT), Fixed(16)]),
                            Optional(&Object(TYPE_BUNDLE, TYPE_BUNDLE)),
                        ]),
                    )?,
                    _ => return Err(WireError::Schema("notice kind")),
                }
                return Ok(());
            }
            let fields = object_layout(tag)?;
            if count != fields.len() + 1 {
                return Err(WireError::Schema("object arity"));
            }
            walk_fields(decoder, fields)?;
        }
        Verb => {
            let count = read_array(decoder, None)?;
            let op = decoder.u8().map_err(bad)?;
            if op == OP_DATA {
                if count != 5 && count != 6 {
                    return Err(WireError::Schema("DATA arity"));
                }
                let box_bytes = derive_box_geometry()?.box_bytes;
                walk_fields(
                    decoder,
                    &[
                        Uint,
                        Fixed(32),
                        Fixed(FINGERPRINT_BYTES),
                        List(&Fixed(box_bytes), BATCH),
                    ],
                )?;
                if count == 6 {
                    walk_layout(decoder, Uint)?;
                }
                return Ok(());
            }
            let fields: &[Layout<'_>] = match (op, count) {
                (OP_GET, 4) => &[Uint, Fixed(32), Recognition],
                (OP_REGISTER, 5) => &[Uint, Fixed(32), Uint, Uint],
                (OP_INDEX, 4) => &[Uint, Fixed(32), Uint],
                (OP_WAKE, 4) => &[Uint, Fixed(32), Fixed(FINGERPRINT_BYTES)],
                (OP_FIND_NODE, 2) => &[Fixed(32)],
                (OP_PING, 1) => &[],
                (OP_FORWARD, 4) => &[Pointer, Uint, Verb],
                _ => return Err(WireError::Schema("verb arity")),
            };
            walk_fields(decoder, fields)?;
        }
        Reply => {
            let count = read_array(decoder, None)?;
            let kind = decoder.u8().map_err(bad)?;
            let fields: &[Layout<'_>] = match (kind, count) {
                (0, 1) | (6, 1) => &[],
                (1, 2) => &[List(&Fixed(32), K_REPLY)],
                (2, 2) => &[List(&Tuple(&[Pointer, Fixed(32)]), K_REPLY)],
                (3, 3) => &[
                    List(&Tuple(&[Fixed(32), Uint]), usize::MAX),
                    Optional(&Fixed(32)),
                ],
                (4, 2) => &[Verb],
                (5, 2) => &[Fixed(BLOOM_SALT_BYTES)],
                _ => return Err(WireError::Schema("reply arity")),
            };
            walk_fields(decoder, fields)?;
        }
    }
    Ok(())
}

const CARD_LAYOUT: Layout<'static> =
    Layout::Tuple(&[Layout::Fixed(32), Layout::Fixed(32), Layout::Fixed(32)]);
const POSITION_LAYOUT: Layout<'static> = Layout::Tuple(&[Layout::Uint, Layout::Uint]);
const ROW_LAYOUT: Layout<'static> = Layout::Tuple(&[
    Layout::Fixed(32),
    Layout::Fixed(32),
    Layout::Fixed(32),
    Layout::Uint,
    Layout::Object(TYPE_DEVICE_CERT, TYPE_DEVICE_CERT),
    Layout::Fixed(16),
    Layout::Uint,
    Layout::Optional(&Layout::Tuple(&[Layout::Uint, Layout::Fixed(32)])),
]);
const PREFRAG_LAYOUT: Layout<'static> =
    Layout::Tuple(&[Layout::Fixed(32), Layout::Uint, Layout::Uint]);

fn object_layout(tag: u8) -> Result<&'static [Layout<'static>], WireError> {
    use Layout::*;
    Ok(match tag {
        TYPE_CONTENT => &[Bytes],
        TYPE_DEVICE_CERT => &[Fixed(32), Fixed(32), Fixed(64)],
        TYPE_SUCCESSION_EVENT => &[Uint, Fixed(32), Fixed(32), Fixed(32), Fixed(32), Fixed(64)],
        TYPE_PREKEY_ENTRY => &[
            Fixed(32),
            Fixed(32),
            Uint,
            Fixed(32),
            Fixed(32),
            POSITION_LAYOUT,
            Uint,
            Optional(&List(&Fixed(32), usize::MAX)),
            Bool,
            Fixed(64),
        ],
        TYPE_MANIFEST => &[Fixed(32), Uint, Uint, Fixed(32), Fixed(24)],
        TYPE_PIECE => &[Tuple(&[Fixed(32), Uint, Uint, Uint]), Bytes, Fixed(64)],
        TYPE_ENTRIES => &[List(&Bytes, usize::MAX)],
        TYPE_HEAL_HEAD => &[
            Tuple(&[Fixed(32), Fixed(32), Uint, Fixed(32), Uint, Fixed(32)]),
            Uint,
            Bytes,
        ],
        TYPE_HEAL_PAGE => &[Bytes, Bytes],
        TYPE_HEAL_BODY_PT => &[
            POSITION_LAYOUT,
            List(&Fixed(32), usize::MAX),
            Uint,
            Uint,
            Uint,
            Tuple(&[
                Optional(&Object(TYPE_FOLD_CONTRIB, TYPE_FOLD_CONTRIB)),
                Optional(&Tuple(&[Uint, Fixed(32)])),
                List(&Fixed(32), usize::MAX),
            ]),
        ],
        TYPE_FOLD_CONTRIB => &[
            Fixed(32),
            Fixed(32),
            Uint,
            Uint,
            Fixed(32),
            Fixed(32),
            Fixed(32),
        ],
        TYPE_BUNDLE => &[
            Fixed(32),
            Uint,
            Fixed(32),
            Uint,
            List(&ROW_LAYOUT, usize::MAX),
            Fixed(32),
            Uint,
            Fixed(64),
        ],
        TYPE_BUNDLE_HOP => &[
            Object(TYPE_BUNDLE, TYPE_BUNDLE_HOP),
            Object(TYPE_DEVICE_CERT, TYPE_DEVICE_CERT),
            Fixed(64),
        ],
        TYPE_NOTICE => return Err(WireError::Schema("notice requires discriminated preflight")),
        TYPE_WRITER_ADD => &[Fixed(32), Uint, List(&ROW_LAYOUT, usize::MAX), Fixed(64)],
        TYPE_WRITER_LEAVE | TYPE_STOP => &[Fixed(32), Uint, Fixed(64)],
        TYPE_REANCHOR_REQ => &[
            Fixed(32),
            Fixed(32),
            Fixed(16),
            Uint,
            Object(TYPE_PREKEY_ENTRY, TYPE_PREKEY_ENTRY),
            Fixed(16),
            Uint,
            Fixed(64),
        ],
        TYPE_FATE => &[
            Uint,
            Fixed(16),
            Fixed(32),
            Optional(&Fixed(32)),
            Fixed(32),
            Fixed(64),
        ],
        TYPE_CLAIM => &[
            Fixed(16),
            Fixed(32),
            Fixed(32),
            Tuple(&[
                CARD_LAYOUT,
                Uint,
                Object(TYPE_DEVICE_CERT, TYPE_DEVICE_CERT),
                Fixed(16),
                Uint,
                Uint,
            ]),
            Object(TYPE_MANIFEST, TYPE_MANIFEST),
            Fixed(64),
        ],
        TYPE_SELF_REVOKE => &[Fixed(32), Fixed(32), Fixed(64)],
        TYPE_KNOCK => &[
            CARD_LAYOUT,
            Uint,
            Object(TYPE_DEVICE_CERT, TYPE_DEVICE_CERT),
            Fixed(32),
            Fixed(1184),
            Fixed(16),
            Fixed(16),
            Uint,
            Uint,
            Optional(&Bytes),
            Uint,
            Bytes,
            Fixed(32),
        ],
        TYPE_ACCEPT_OUTER => &[
            PREFRAG_LAYOUT,
            Optional(&Tuple(&[Fixed(32), Fixed(1088)])),
            Bytes,
        ],
        TYPE_ACCEPT_INNER => &[
            Fixed(16),
            Fixed(32),
            Object(TYPE_DEVICE_CERT, TYPE_DEVICE_CERT),
            List(&ROW_LAYOUT, usize::MAX),
            Fixed(32),
        ],
        TYPE_REANCHOR_DROP => &[Object(TYPE_REANCHOR_REQ, TYPE_REANCHOR_REQ), Uint, Bytes],
        TYPE_FORWARD => &[
            Uint,
            List(
                &Object(TYPE_SUCCESSION_EVENT, TYPE_SUCCESSION_EVENT),
                usize::MAX,
            ),
        ],
        TYPE_PQ_KEY => &[Uint, Fixed(1184), Uint],
        TYPE_CENSUS => &[Uint, Fixed(16), Uint],
        _ => return Err(WireError::Schema("type tag")),
    })
}

#[cfg(test)]
mod geometry_tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        pub(super) static COMPUTATIONS: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn p3_fixed_geometry_hot_paths_reuse_warmed_geometry() {
        let geometry = derive_box_geometry().unwrap();
        let shelf = Placement::new([0x34; KEY_BYTES], 256).unwrap();
        let frame = BoxFrame {
            outer_key: [1; KEY_BYTES],
            outer_sig: [2; 64],
            placement: shelf,
            proof: [3; PROOF_BYTES],
            wire_piece: vec![4; geometry.wire_piece_bytes],
        };
        let frame_bytes = frame.encode();
        let snapshot = [5; FINGERPRINT_BYTES];
        let reply = Response::Data(Verb::Data {
            shelf,
            snapshot,
            boxes: vec![frame_bytes.clone(); BATCH],
        });
        let request = Verb::Get {
            shelf,
            recognition: Recognition::Fingerprint(snapshot),
        };

        COMPUTATIONS.set(0);
        assert_eq!(BoxFrame::decode(&frame_bytes), Ok(frame));
        let box_decode = COMPUTATIONS.replace(0);
        let reply_bytes = reply.encode().unwrap();
        let data_encode = COMPUTATIONS.replace(0);
        assert_eq!(Response::decode(&reply_bytes), Ok(reply));
        let data_decode = COMPUTATIONS.replace(0);
        // In this focused run the GET bound itself has not been warmed yet.
        assert_eq!(Response::reply_bound(&request), reply_bytes.len());
        assert_eq!(Response::reply_bound(&request), reply_bytes.len());
        let reply_bound = COMPUTATIONS.replace(0);
        assert_eq!(
            [box_decode, data_encode, data_decode, reply_bound],
            [0; 4],
            "synthetic geometry work after warmup: BoxFrame decode, DATA encode, DATA decode, GET reply bound"
        );
    }

    #[test]
    fn p3_fixed_geometry_matches_uncached_widths_and_keeps_rejections() {
        let geometry = derive_box_geometry().unwrap();
        let before = COMPUTATIONS.get();
        assert_eq!(Ok(geometry), compute_box_geometry());
        assert_eq!(COMPUTATIONS.get(), before + 1);

        let shelf = Placement::new([0; KEY_BYTES], 0).unwrap();
        for width in [geometry.wire_piece_bytes - 1, geometry.wire_piece_bytes + 1] {
            let frame = BoxFrame {
                outer_key: [0; KEY_BYTES],
                outer_sig: [0; 64],
                placement: shelf,
                proof: [0; PROOF_BYTES],
                wire_piece: vec![0; width],
            };
            let body = frame.encode();
            assert_eq!(
                BoxFrame::decode(&body),
                Err(WireError::Schema("fixed box length"))
            );
            let reply = Response::Data(Verb::Data {
                shelf,
                snapshot: [0; FINGERPRINT_BYTES],
                boxes: vec![body],
            });
            let error = WireError::Schema("bstr width");
            assert_eq!(reply.encode(), Err(error));
            assert_eq!(
                Response::decode(&encode_canonical(&reply.value())),
                Err(error)
            );
        }
    }
}

#[cfg(test)]
mod response_tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        pub(super) static DECODE_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn p3_data_encode_does_not_decode_its_own_reply() {
        let response = Response::Data(Verb::Data {
            shelf: Placement::new([0; KEY_BYTES], 0).unwrap(),
            snapshot: [7; FINGERPRINT_BYTES],
            boxes: vec![vec![9; derive_box_geometry().unwrap().box_bytes]],
        });
        DECODE_CALLS.set(0);
        let bytes = response.encode().unwrap();
        assert_eq!(DECODE_CALLS.get(), 0, "Response::encode self-decode count");
        assert_eq!(Response::decode(&bytes), Ok(response));
        assert_eq!(DECODE_CALLS.get(), 1, "inbound decode reaches the witness");
    }

    #[test]
    fn p3_data_encode_matches_canonical_bytes_and_ordered_bodies() {
        let width = derive_box_geometry().unwrap().box_bytes;
        let snapshot = [0x3c; FINGERPRINT_BYTES];
        for depth in [0, 23, 24, 255, 256] {
            let mut key = [0; KEY_BYTES];
            if depth != 0 {
                key[0] = 0xa5;
            }
            if depth == 256 {
                key[31] = 0x5a;
            }
            let shelf = Placement::new(key, depth).unwrap();
            let bound = Response::reply_bound(&Verb::Get {
                shelf,
                recognition: Recognition::Fingerprint(snapshot),
            });
            for count in [0, 1, 23, 24, BATCH] {
                let boxes: Vec<_> = (0..count).map(|i| vec![i as u8; width]).collect();
                let reference = encode_canonical(&Value::Array(vec![
                    Value::Uint(4),
                    Value::Array(vec![
                        Value::Uint(u64::from(OP_DATA)),
                        Value::Uint(u64::from(depth)),
                        Value::Bytes(key.to_vec()),
                        Value::Bytes(snapshot.to_vec()),
                        Value::Array(boxes.iter().cloned().map(Value::Bytes).collect()),
                    ]),
                ]));
                let response = Response::Data(Verb::Data {
                    shelf,
                    snapshot,
                    boxes,
                });
                let encoded = response.encode().unwrap();
                assert_eq!(encoded, reference, "depth {depth}, count {count}");
                assert_eq!(Response::decode(&encoded), Ok(response));
                assert!(encoded.len() <= bound);
                if depth == 256 && count == BATCH {
                    assert_eq!(encoded.len(), bound);
                }
            }
        }
    }

    #[test]
    fn p3_data_encode_rejects_invalid_typed_replies() {
        let width = derive_box_geometry().unwrap().box_bytes;
        let shelf = Placement::new([0; KEY_BYTES], 0).unwrap();
        let snapshot = [7; FINGERPRINT_BYTES];
        for (verb, expected) in [
            (
                Verb::Data {
                    shelf,
                    snapshot,
                    boxes: vec![vec![0; width - 1]],
                },
                WireError::Schema("bstr width"),
            ),
            (
                Verb::Data {
                    shelf,
                    snapshot,
                    boxes: vec![vec![0; width + 1]],
                },
                WireError::Schema("bstr width"),
            ),
            (
                Verb::Data {
                    shelf,
                    snapshot,
                    boxes: vec![vec![0; width]; BATCH + 1],
                },
                WireError::ResourceLimit,
            ),
            (
                Verb::Data {
                    shelf,
                    snapshot,
                    boxes: vec![Vec::new(); BATCH + 1],
                },
                WireError::ResourceLimit,
            ),
            (
                Verb::Deposit {
                    shelf,
                    snapshot,
                    epoch: 42,
                    boxes: vec![vec![0; width]],
                },
                WireError::Schema("reply DATA only"),
            ),
            (
                Verb::Deposit {
                    shelf,
                    snapshot,
                    epoch: 42,
                    boxes: vec![Vec::new()],
                },
                WireError::Schema("bstr width"),
            ),
            (Verb::Ping, WireError::Schema("reply DATA only")),
        ] {
            let response = Response::Data(verb);
            let reference = encode_canonical(&response.value());
            assert_eq!(Response::decode(&reference), Err(expected));
            assert_eq!(response.encode(), Err(expected));
        }
    }
}
