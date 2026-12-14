//! M1 working choices, NOT an interoperability freeze. See docs/wire-v0-working.md.

pub const WIRE_VERSION: u8 = 0;
pub const TYPE_CONTENT: u8 = 1;
pub const TYPE_DEVICE_CERT: u8 = 2;
pub const TYPE_SUCCESSION_EVENT: u8 = 3;
pub const TYPE_PREKEY_ENTRY: u8 = 4;
pub const TYPE_MANIFEST: u8 = 5;
pub const TYPE_PIECE: u8 = 6;
pub const TYPE_ENTRIES: u8 = 7;
pub const TYPE_HEAL_HEAD: u8 = 8;
pub const TYPE_HEAL_PAGE: u8 = 9;
pub const TYPE_HEAL_BODY_PT: u8 = 10;
pub const TYPE_FOLD_CONTRIB: u8 = 11;
pub const TYPE_BUNDLE: u8 = 12;
pub const TYPE_BUNDLE_HOP: u8 = 13;
pub const TYPE_NOTICE: u8 = 14;
pub const TYPE_WRITER_ADD: u8 = 15;
pub const TYPE_WRITER_LEAVE: u8 = 16;
pub const TYPE_REANCHOR_REQ: u8 = 17;
pub const TYPE_FATE: u8 = 18;
pub const TYPE_CLAIM: u8 = 19;
pub const TYPE_STOP: u8 = 20;
pub const TYPE_SELF_REVOKE: u8 = 21;
pub const TYPE_KNOCK: u8 = 22;
pub const TYPE_ACCEPT_OUTER: u8 = 23;
pub const TYPE_ACCEPT_INNER: u8 = 24;
pub const TYPE_REANCHOR_DROP: u8 = 25;
pub const TYPE_FORWARD: u8 = 26;
pub const TYPE_PQ_KEY: u8 = 27;
pub const TYPE_CENSUS: u8 = 28;
pub const TYPE_COUNT: u8 = 28;

pub const OP_GET: u8 = 1;
pub const OP_DATA: u8 = 2;
pub const OP_REGISTER: u8 = 3;
pub const OP_INDEX: u8 = 4;
pub const OP_WAKE: u8 = 5;
pub const OP_FIND_NODE: u8 = 6;
pub const OP_PING: u8 = 7;
pub const OP_FORWARD: u8 = 8;

pub const KEY_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 64;
pub const PLACEMENT_BYTES: usize = 34;
pub const PROOF_BYTES: usize = 8;
pub const POW_OUTER_LEADING_BITS: u8 = 8;
pub const NONCE_BYTES: usize = 24;
pub const AEAD_TAG_BYTES: usize = 16;
pub const COUNT_MAX: u64 = 4096;
pub const HEAL_PAGE_SLOTS: usize = 208;
pub const HEAL_PAGE_KEYS: usize = 21;
pub const HEAL_SLOT_BYTES: usize = 49;
pub const BATCH: usize = 32;
pub const K_REPLY: usize = 32;
pub const N_IDX: usize = 16;
pub const MAX_HELPERS: u8 = 6;
pub const NETWORK_EPOCH_HOURS: u64 = 64;
pub const LOOKUP_ALPHA: usize = 3;
pub const DEVICE_CONNECTIONS: usize = 8;
pub const REJOIN_JITTER_SECS: u64 = 30;
pub const REGISTRATION_JITTER_SECS: u64 = 5;
pub const REFRESH_SECS: u64 = 3600;
pub const PULL_SECS: u64 = 300;
pub const WAKE_JITTER_MIN_SECS: u64 = 2;
pub const WAKE_JITTER_MAX_SECS: u64 = 10;
pub const HELPER_PAIRS: usize = 4 * K_REPLY;
pub const HELPER_ABSOLUTE_SECS: u64 = 3600;
// SPEC 5.4 GAP_CAP: uncalibrated draft-9 working value, not depth control.
pub const CENSUS_GAP_CAP: u16 = 2;
// SPEC 2.5 D*: working target in distinct registered devices per read shelf.
pub const REGISTRANT_DENSITY_TARGET: usize = 16;
pub const MIN_EPOCH_HOURS: u64 = 2;
pub const MAX_EPOCH_HOURS: u64 = 8192;

pub const FINGERPRINT_BYTES: usize = 16;
pub const SNAPSHOT_HISTORY: usize = 16;
pub const BLOOM_SALT_BYTES: usize = 16;
pub const BLOOM_BITS: usize = 4096;
pub const BLOOM_BYTES: usize = BLOOM_BITS / 8;
pub const BLOOM_INDICES: usize = 4;

pub const FRAME_MAGIC: [u8; 4] = *b"AGW0";
pub const SESSION_ID_BYTES: usize = 16;
pub const FRAME_HEADER_BYTES: usize = 67;
pub const FRAME_MAC_BYTES: usize = 32;
pub const MAX_DATAGRAM_BYTES: usize = 1232;
pub const PART_ROUND_BYTES: usize = 8;
pub const PART_PAYLOAD_BYTES: usize =
    MAX_DATAGRAM_BYTES - FRAME_HEADER_BYTES - FRAME_MAC_BYTES - PART_ROUND_BYTES;
pub const MOVER_WINDOW: usize = 64;
pub const MOVER_RETRIES: u8 = 5;
pub const MIN_RTO_MILLIS: u64 = 200;
pub const REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RECOGNITION_PROGRESS_IDS: usize = REASSEMBLY_BYTES / KEY_BYTES;
// M1 local resource choices, not protocol-wide object-size ceilings.
pub const MAX_SESSION_MESSAGES: usize = 64;
pub const MAX_SESSIONS: usize = 128;
pub const SESSION_LIFETIME_SECS: u64 = 3600;
pub const COOKIE_EPOCH_SECS: u64 = 300;
pub const REQUEST_LIFETIME_SECS: u64 = 75;
pub const HELLO_BYTES: usize = 256;
pub const REPLAY_WINDOW: usize = 64;
pub const LOCAL_DECODE_DEPTH: usize = 64;
