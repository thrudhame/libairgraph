# M1 v0 working wire register

This is an implementation choice register, not an interoperability freeze.
SPEC.md draft-10 is normative. `crates/wire/src/v0.rs` is the only definition
site for working constants. Reproduce the independent RFC/SPEC and working
layout vectors with `conformance/reference/codec.py` (Python 3 and `cbor2`).

| # | Area | Working bytes and source | Freeze obligation |
|---|---|---|---|
| 1 | CBOR | RFC 8949 shortest heads, definite arrays, uint/bstr/tstr/bool/null only. Preflight lengths/depth before allocating. No maps, tags, floats or indefinite forms. Typed objects additionally validate exact schema. | Independent vectors and complete hostile-input review |
| 2 | Objects | SPEC 5.1 provisional roster assigned 1..28, zero invalid. Untyped interior tuples remain untyped. Every printed schema has a shape check. Shape validation proves neither signature nor authority. | Approve tag allocation and ranges |
| 3 | Signatures and MACs | Canonical object minus terminal sig/MAC; Piece signs [6,frag,payload]. Outer signature and blob_id use raw sealed bytes, not a bstr wrapper. hash(a,b,...) takes one Value::Array; an existing array is not wrapped again. SPEC 2.2/5.3. | Independent signed and raw preimages |
| 4 | Placement | 32 padded key bytes then BE u16 depth, encoded as bstr[34] in the outer frame. Meaningful ring cuts are 0..256. Ancestor admission compares its padded prefix, not paid depth. SPEC 2.4/5.7.3. | Exact paid-prefix vectors |
| 5 | Boxes | [0,key32,sig64,R34,proof8,wire_piece]. proof is BE u64 bytes. Outer work preimage is ["airgraph:pow:v0",blob_id,bstr(R)]; 8 leading zero bits of hash([challenge,proof]). B is derived by encoding a 208-slot/21-key HealPage, a Piece at index 4095/count 4096, seal overhead and full outer frame. No ladder B/O imported. | Independent geometry and proof review; no POW_INNER tuple assigned |
| 6 | Verbs | Opcodes 1..8 in SPEC 5.1 order. [op,depth,K,...]. REGISTER [3,depth,K,write_depth,epoch], never sender id. Ordinary DATA [2,depth,K,fp,boxes], deposit adds epoch at the end. No epochs on GET/WAKE/FIND_NODE/PING/FORWARD. | Approve arrays and response variants |
| 7 | Replies | Contextual [kind,...]: 0 accepted, 1 closer ids, 2 nodes, 3 listing/optional holder, 4 ordinary DATA, 5 recognition salt challenge, 6 pong. They are not extra core verbs. Node = [pointer,id], pointer = [4/6,raw IP,port]. Same-family nodes only. | Approve contextual reply encoding |
| 8 | Recognition | fp = first 16 bytes of personalized canonical hash(sorted unique blob-id array), 16 immutable snapshots. GET recognition is `[0,fp]` or `[1,fp,salt16,bitmap]`. The bitmap is a byte string whose bit length is a power of two, at least 4,096, and fits the existing message budget. The reader uses the smallest valid length at least 16 bits per inserted ID. Four big-endian 32-bit words from the first 16 bytes of the salted hash give the positions, masked by the bit length minus one. Bits are numbered low bit first in each byte. Hash inputs supplied explicitly to crypto; no wire->crypto dependency. WAKE carries unsalted fp. | Approve hash/width/history/salt/errors |
| 9 | Recognition progress | Salt fallback remains under the same token; wrong token/salt fails. The fallback uses the Bloom, even if both short fingerprints match. A low-risk Bloom selects only negative boxes; all positives can leave an empty reply. When `BATCH * (occupied_bits / bitmap_bits)^4 >= 1`, the holder ignores the Bloom and serves the ordinary finite sweep. A later ask has a fresh salt; no progress cursor crosses tokens. Immutable snapshot collision is unresolved, not first-wins. Owner supplies random shelf order and OS salt. Local progress cap is reassembly budget / key width. | Independent collision/progress worked examples |
| 10 | Datagram | AGW0, kind u8, session[16], seq BE u64, token[32], part index/count BE u16, payload length BE u16. Header 67 bytes. Authenticated frames append HMAC-SHA256(header+payload), 32 bytes. Exact lengths, max 1232 incl header/MAC; nonfinal parts fill remaining payload. | Approve full format/security review |
| 11 | Kind table | 1 hello, 2 challenge, 3 confirm, 4 ready, 5 request part, 6 reply part, 7 selective ACK, 8 final delivered, 9 refused, 10 origin challenge, 11 origin proof, 12 intermediate accepted, 13 request-open, 14 reply-open, 15 message-admitted. Only hello/challenge lack frame MAC. Confirm carries stateless cookie and key proof. | Independent frame examples and handshake review |
| 12 | Request envelope | [sender_id,recipient_id,forwarded_for-or-null,body-bstr]. Direct source is observed, not encoded. A carried pointer is hearsay until independent origin validation. Local generation is never serialized. | Full origin/carrier/reverse-path vectors |
| 13 | ACK and limits | ACK is base BE u16 + 64 bits BE u64. SPEC working window 64, retries 5, RTO max(200ms,2*RTT), aggregate reassembly 4 MiB. Local M1 max sessions 128, active messages per session 64; session lifetime 1h, cookie-key epoch 5min, padded hello 256B. | Calibrate slots and approve bounded state lifetimes |

Pre-bulk open frames carry `[sender_id,recipient_id,forwarded_for-or-null,
carrier_id-or-null,body_bytes,round]`. The carrier id and carried pointer occur
together; the visible carrier pointer is always socket-observed. A direct open
has neither. This small declaration is necessary before any bulk reassembly
reservation: a carried origin must finish its own small checked session/probe
before message-admitted permits bulk. Message-admitted and selective ACK are
not final delivery. A round is a mover-local u64 transfer discriminator within
the SAME request token, not a new core ask. It permits a recognition challenge
then Bloom fallback without colliding with earlier part dedup. Parts prefix each
chunk with BE u64 round; the max datagram remains 1232 including this prefix.
ACK payloads prefix 0=request/1=reply plus BE u64 round before the fixed 10-byte
ACK. Message-admitted has that 9-byte direction/round prefix alone. Request and
reply part namespaces remain separate. Final/refusal receipt payload is
`[acceptor_id,original_sender_id,round]`. Origin probe/proof is
`[request_token,origin_id,random_nonce32,round]` on a checked origin session.

The core receives a trusted local Some(actual session id) fact before the
corresponding inbound request, and None on expiry/invalidation. A per-request
reverse token is never substituted for that stable session identity. On a carried
request the actual visible carrier session and the separately validated origin
session are both reported, with distinct observed peers. The driver uses the
core's named local adapter, not a shared-contract change or peer-claimed fact.

An independently validated final target can send a delivery-only receipt on the
origin session. An intermediate carrier cannot emit final delivery. A carried
semantic result returns only via the exact authenticated carrier hop; direct
requests and their replies retain the six-field open. A carried result uses
`ReplyOpen` with a seventh field `[endpoint_session_id: bstr[16], tag: bstr[32]]`.
The sender id is the original final peer, recipient id is the next upstream
peer, and the two request-only origin fields are null. The tag uses the current
directional session MAC over canonical CBOR
`["airgraph:carried-result:v0", endpoint_session_id, original_sender_id,
final_id, request_token, round, body_digest]`.
This is HMAC-SHA256 with the directional frame key. The body digest is
`hash("airgraph:carried-result:v0", exact semantic body)`: BLAKE2b-256
personalized with `airgraph:hash:v0` over the canonical two-element CBOR
array `["airgraph:carried-result:v0", body]`, with a text label and a byte
string body. The working B17 field shape is unchanged, but tags produced by
the former `hash_raw(exact semantic body)` transcript do not verify.
This extension does not count against the existing semantic body limit.

The final peer authenticates with the session that verified the small origin
proof. The requester matches its exact carried ask and only a final endpoint
session for which it sent that round's origin proof. Actual carrier provenance
comes from the authenticated hop and stays distinct from the endpoint. A
carrier releases its send slot on the exact hop ACK, retaining the bounded
semantic-reply owner for the original lifetime. It forwards the exact result
bytes and proof, recording the full NODES list before return or using ordinary
carrier refusal if that exact scope cannot admit it. A carrier's existing
admitted ingress owns at most one queued or live downstream successor and
its original lifetime; a complete request returns assembly bytes but does
not take a separate relay quota. Scope pairs become authority only after
the matching named result is locally admitted. On exact scope or ingress
retirement the corresponding queued send or partial result is released;
other live session keys remain independent. Plain routing refusal is
distinct from final semantic refusal protected by the carried result proof.
Missing or bad proof cannot deliver a result or consume the ask. These working
bytes remain subject to independent freeze review.

Hello payload is exactly 189 raw bytes: nonce32, initiator X25519 public32,
then OS-random padding, for 256 total datagram bytes. Challenge/confirm payload
is canonical `[cookie_epoch,nonce32,initiator_public32,responder_public32,
cookie32,observed_pointer]`. Cookie binds local/observed tuples, session id,
epoch, nonce and both public values. Its independently OS-random current and
previous epoch keys erase on rotation; responder ephemeral material is derived
from the epoch secret and this exact hello context, allowing stateless retries.
Directional HKDF-SHA256 uses the personalized hash of
`["AGW0 transcript",session_id,challenge-array]` as salt, checked ephemeral DH
as IKM and distinct `AGW0 initiator -> responder` / reverse info strings.
Ready is empty and authenticated. There is no persona/static-static claim.

The initiator seeds RTT from the observed hello/challenge exchange. Authenticated
selective ACKs update the session and send-window RTO from newly acknowledged
parts sent exactly once; duplicate ACK bits and retransmitted parts never supply
an RTT sample. Opens, origin probes, part retry deadlines and reassembly expiry
use that measured RTO. A responder without a sample uses the 200ms minimum.
Session expiry and partial reassembly deadlines wake the driver even when no
outbound part is pending, so helper-session invalidation is not traffic-driven.

`CENSUS_GAP_CAP=2` is the reader-only GAP_CAP working slot in SPEC 5.4
(uncalibrated draft-9 value). It is not a new wire field or a depth controller.
Each shelf walk offers its outer-verified DATA to the local census. Its
single-depth sample excludes reads at any other rung, including fixed card
shelves when the sample depth differs. A mailbox check of one named copy
does not sample a shelf. Both use the existing GET and DATA formats.
The optional spacing readout is a local event emitted at finalization if any
heartbeats counted. It exposes the cohort, count and largest counted content
ID. It adds no wire field, store field or controller input.

`DENSITY_TARGET=64` is the working `D*` for SPEC 2.5, measured in distinct
boxes per read shelf. The working census ceiling uses
`k_census = max(k_min, floor(log2(N-hat)))`, or `k_min` when the exact latest
finalized estimate is below 1. The SPEC's census coefficient and `M` have no
assigned values and are not applied. These choices are local policy and are
not serialized or negotiated.

M1 mover request retention uses the SPEC 5.4 working 75-second overall give-up,
not a reader fast-fail timer. Final delivery releases foreground ownership but
does not fabricate a semantic answer; the pending reply retains its original
context until reply/refusal/give-up/offline/retirement. Bootstrap id zero is an
unknown-id descriptor permitted only for direct FIND_NODE/PING at the exact
authenticated dialled pointer. The actual peer self-name from the reply fills
that descriptor without changing the request token's local generation.

`decode_padded_one` may be called only on an explicitly decrypted padded
plaintext. All ordinary objects, verbs, frames and boxes use strict full-input
decoding. No outer layer adds random padding: core/crypto supplies randomness
at the innermost prescribed plaintext. Size-measurement zeroes in geometry are
not production padding. In the M1 contact profile, POW_INNER is Argon2id v19
with 16384 KiB, 2 passes, 1 lane and 32 bytes of output, of which the leading
8 bits must be zero. The canonical `airgraph:pow-inner:v0` context is the
Argon2 password and the 8-byte proof nonce is the salt. The solver walks
big-endian nonce values from a fresh random start.

The pilot exchanges the canonical 103-byte Card, or `airgraph1:` followed
by its 138 unpadded base64url characters. The card carries the required
KEM fingerprint. The library also supports `[Card, public_key]`; neither
profile skips the completed current-epoch forwarding check.
PQ_KEY and FORWARD use the corresponding card-family wrap key for a
single padded object seal with empty AAD. Each `[PreFrag, null, chunk]`
is sealed independently with a fresh nonce and canonical `[TYPE_PQ_KEY]`
or `[TYPE_FORWARD]` AAD. An unsigned generation is not authority. The
key must match the card fingerprint and succession requires verified
signatures and committed next keys.

A KNOCK uses its full 103-byte canonical card as a byte-string shelf input
and nests that card shape where the transcript requires a Card array. The
M1 intro budget is the largest intro whose payload fits the measured one-box
`C_knock`, including room for the widest posted epoch so a re-drop can fit
the same intro. Only the inner plaintext is padded. The outer HPKE and
POW_OUTER envelopes fill the ordinary fixed box without padding.

One-box `C_accept` is 9,777 bytes of canonical `AcceptInner` before padding.
`derive_box_geometry()` gives 11,025 bytes for the sealed wire piece inside
the full 11,175-byte box. The canonical one-box `AcceptOuter` uses 1,168
bytes before the inner ciphertext bytes: its array head and tag (2),
`PreFrag` (37), `[pub(E_B), ct_2]` (1,126), and the ciphertext byte-string
head (3). The outer and inner seals each use another 40 bytes for their
nonce and tag. Only the inner plaintext is padded.

The prototype uses a fixed 12-bit card shelf rung and the current Network Epoch
for both placement and reads. `airgraph-chat` authors a 2-hour conversation
clock and uses `CONTACT_WINDOW_HOURS` for the knock retry window. Private
runtime schema 31 records pending requests, live and retired threads,
acceptance cache, reply candidates, first-contact opening state and depth
samples in box counts. Request IDs are local only. Use fresh stores.
The single-device profile authors locally at generation 1 and checks
remote generations against authenticated evidence. B authors its
genesis PREKEY after reply placement and A's DESIGNATE and genesis PREKEY
before its first text. First contact uses aligned family clocks of at most
64 hours and requires an explicit local prekey policy. Crossed epochs
require a signed stream witness for root selection. Recurring prekeys
and local persona rotation are outside this profile.

The bootstrap dial uses the SPEC 2.1 BIP-39 English alphabet and hash recipes.
M1 lowercases ASCII DNS labels (including existing A-labels), strips one final
root dot and obtains the registrable domain from the pinned Mozilla Public
Suffix List (2026-08-29_12-33-06_UTC). It does not perform UTS-46 normalization.
The dial namespaces come from exact rules in the snapshot's PRIVATE section,
plus the three SPEC exceptions `com`, `net` and `org`. Each TXT resource record
is parsed independently: `airgraph1` and valid address tokens must be separated
by exactly one ASCII space. An invalid token rejects the whole record.

Unassigned/unexercised freeze slots: POW_INNER calibration, exact dial Unicode
processing, PSL version-skew and record grammar, held-line maintenance, full
heal/contact/governance product flows, native IPv6 acceptance and external
crypto review. Store/ABI schemas are independent namespaces and are never
inferred from v0.

## M1 stream inner envelope

The single typed `schema::InnerEnvelope` working plaintext is
`[v,conv_id,[epoch,counter],parents,ts,body,k_attested,sender_sig]`.
The exact signature preimage is the canonical first seven fields, including
position. This array is untyped; no new object tag is allocated. It is entirely
inside content encryption. The decoder accepts `[TYPE_CONTENT,payload]`,
`TYPE_PREKEY_ENTRY`, and `TYPE_FATE` in the body slot. CONTENT preserves
its original encoding. PREKEY and FATE carry their existing independent
body signatures as well as the envelope sender signature, and use ordinary
ENTRIES pieces. Genesis PREKEY has a signed half-open window beginning at
the entry's epoch, no superseded key, and no burn flag. DESIGNATE uses the
existing FATE verb and binds the exact acceptance transcript.
`k_attested` reports the device's live read depth at signing time. `k-band`
is a local receive signal and adds no field to this envelope.

Source: SPEC 2.2 lines 861-867 distinguishes encrypted entry position from
fragment index; 2.2.1 lines 873-874 signs every inner field except the signature;
lines 886-890 keep timestamps display-only; layer map line 997 explicitly
includes position; 3.3 lines 1760-1783 defines the position pair/ordering. The
shorter roster at lines 871-872 is not a reason to omit that explicit position.
This resolves the working representation, not a SPEC edit or wire freeze. Parent
authorization is recorded in streams/code-first/s4-core/2026-12-07_0342-answer.md
outside this repository. The named tests are in `crates/wire/tests/inner_envelope.rs`.
