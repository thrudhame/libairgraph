//! Owned C events; no consumer sees Rust storage layouts.

use crate::{
    AG_INTERNAL_ERROR, AgAddress, AgBytes, AgSessionSlots, Failure, release,
    session_slots::SessionSlotsAllocation,
};
use airgraph_transport::provenance::{AdmissionOutcome, TransferAdmission};
use airgraph_transport::trace::{
    AskDecision, AskKind, AskPath, PolicyObservation, RequestObservation, Trace,
};
use airgraph_transport::udp::SocketError;
use airgraph_transport::{NodeEvent, OwnedEvent};
use std::ptr;

pub const AG_LOCAL_READY: u32 = 1;
pub const AG_REMOTE_JOINED: u32 = 2;
pub const AG_IMPORTED: u32 = 3;
pub const AG_CONTENT_PLACED: u32 = 4;
pub const AG_MESSAGE: u32 = 5;
pub const AG_OFFLINE: u32 = 6;
pub const AG_STATUS: u32 = 7;
pub const AG_PIECE_ARRIVED: u32 = 8;
pub const AG_CONTENT_FLAGGED: u32 = 9;
pub const AG_CENSUS_PRESSURE: u32 = 10;
pub const AG_TRACE_UDP_SENT: u32 = 11;
pub const AG_TRACE_UDP_RECEIVED: u32 = 12;
pub const AG_TRACE_JOIN: u32 = 13;
pub const AG_TRACE_DIRECTORY: u32 = 14;
pub const AG_TRACE_INDEX_ISSUED: u32 = 15;
pub const AG_TRACE_GET_ISSUED: u32 = 16;
pub const AG_TRACE_PULL_FINISHED: u32 = 17;
pub const AG_TRACE_REGISTER: u32 = 18;
pub const AG_TRACE_LISTING: u32 = 19;
pub const AG_TRACE_DATA: u32 = 20;
pub const AG_TRACE_STATE: u32 = 21;
pub const AG_TRACE_RING: u32 = 22;
pub const AG_TRACE_EXACT: u32 = 23;
pub const AG_POLL_WARNING: u32 = 24;
pub const AG_TRANSFER_ADMISSION: u32 = 25;
pub const AG_TRACE_REQUEST: u32 = 26;
pub const AG_TRACE_SESSION_SLOTS: u32 = 27;
pub const AG_PUBLISH_FULL: u32 = 28;
pub const AG_PAYLOAD_CONFLICT: u32 = 29;
pub const AG_REGISTRANTS_PER_SHELF: u32 = 30;
pub const AG_PAYLOAD_COMPLETE: u32 = 31;
pub const AG_CONVERSATION_FORGOTTEN: u32 = 32;
pub const AG_EMISSION_BLOCKED: u32 = 33;
pub const AG_K_BAND: u32 = 34;

/// Census epoch in cohort, distinct heartbeat count in observed_heartbeats,
/// and largest content ID in blob_id. Informational, no command ID or payload.
pub const AG_CENSUS_SPACING: u32 = 35;

pub const AG_REQUEST_CONTEXT: u64 = 1;
pub const AG_REQUEST_TOKEN: u64 = 2;
pub const AG_REQUEST_ASK: u64 = 4;
pub const AG_REQUEST_OWNER: u64 = 8;
pub const AG_REQUEST_SESSION: u64 = 16;
pub const AG_REQUEST_ROUND: u64 = 32;
pub const AG_REQUEST_OCCUPANCY: u64 = 64;
pub const AG_REQUEST_OS_ERROR: u64 = 128;

/// Read-only view, valid until `ag_event_free`; independent of node lifetime.
/// Absent members are zero, except `command_id` is UINT64_MAX when absent.
/// See the event code for the interpretation of the fields that are present.
#[repr(C)]
#[derive(Debug, Default)]
pub struct AgEvent {
    pub kind: u32,
    pub ring_family: u8,
    pub airplane: u8,
    pub online: u8,
    pub piece_kind: u8,
    pub command_id: u64,
    pub connection_id: u64,
    pub network_epoch: u64,
    pub position_epoch: u64,
    pub position_counter: u64,
    pub index: u64,
    pub count: u64,
    pub cohort: u64,
    pub held_boxes: u64,
    pub open_foreground: u64,
    pub id: [u8; 32],
    pub blob_id: [u8; 32],
    pub pointer: AgAddress,
    pub payload: AgBytes,
    pub request: [u8; 32],
    pub shelf: [u8; 32],
    pub shelf_depth: u16,
    pub generation: u64,
    pub pull_id: u64,
    pub exact_digest: [u8; 32],
    pub conv_id: [u8; 32],
    pub author_cert: [u8; 32],
    pub read_depth: u16,
    pub has_expected: u8,
    pub observed_heartbeats: u64,
    pub observed_shelves: u64,
    pub expected_denominator: u64,
}

#[repr(C)]
struct EventAllocation {
    // First field so the stable view has the same address as the allocation.
    view: AgEvent,
    data: Box<[u8]>,
    session_slots: Option<Box<SessionSlotsAllocation>>,
}

fn encode_event(event: OwnedEvent, ring_family: u8) -> Result<(AgEvent, Vec<u8>), Failure> {
    let mut view = AgEvent {
        command_id: event.command.map_or(u64::MAX, |id| id.0),
        ..AgEvent::default()
    };
    let mut data = Vec::new();
    match event.event {
        NodeEvent::KBand {
            conv_id,
            author_cert,
            local_depth,
            peer_depth,
        } => {
            view.kind = AG_K_BAND;
            view.conv_id = conv_id;
            view.author_cert = author_cert;
            view.index = u64::from(local_depth);
            view.count = u64::from(peer_depth);
        }
        NodeEvent::EmissionBlocked { conv_id } => {
            view.kind = AG_EMISSION_BLOCKED;
            view.conv_id = conv_id;
        }
        NodeEvent::Conversations(_) => unreachable!("the driver owns list command replies"),
        NodeEvent::NoContact => unreachable!("the C poll loop skips Rust-only discovery events"),
        NodeEvent::Knocks(_)
        | NodeEvent::KnockQueued { .. }
        | NodeEvent::ConversationChanged(_)
        | NodeEvent::ConversationStates(_)
        | NodeEvent::KnockReceived { .. }
        | NodeEvent::AcceptanceCandidate { .. } => {
            unreachable!("first-contact events are Rust-only")
        }
        NodeEvent::LocalReady { ring, id, epoch } => {
            view.kind = AG_LOCAL_READY;
            view.ring_family = ring_family;
            view.connection_id = ring.connection.0;
            view.id = id;
            view.network_epoch = epoch;
        }
        NodeEvent::RemoteJoined { ring, peer } => {
            view.kind = AG_REMOTE_JOINED;
            view.connection_id = ring.connection.0;
            view.id = peer.id;
            view.pointer = AgAddress::from_socket(peer.pointer);
            view.ring_family = view.pointer.family;
        }
        NodeEvent::Imported { conv_id } => {
            view.kind = AG_IMPORTED;
            view.id = conv_id;
            view.conv_id = conv_id;
        }
        NodeEvent::ConversationForgotten { conv_id } => {
            view.kind = AG_CONVERSATION_FORGOTTEN;
            view.id = conv_id;
            view.conv_id = conv_id;
        }
        NodeEvent::PublishFull { conv_id } => {
            view.kind = AG_PUBLISH_FULL;
            view.conv_id = conv_id;
        }
        NodeEvent::PublishCommitted { .. } => {
            return Err(Failure::new(
                AG_INTERNAL_ERROR,
                "keyed publish result escaped the Rust-only call",
            ));
        }
        NodeEvent::PublishRejected { rejection, .. } => {
            // The existing C publish never requests a keyed reply, but a
            // deferred unkeyed submission can fail during a poll. Keep the
            // existing invalid-input code and report the original command.
            return Err(Failure::invalid(format!(
                "publish command {}: {rejection}",
                view.command_id,
            )));
        }
        NodeEvent::ContentPlaced {
            conv_id,
            entry_id,
            blob_id,
            position,
        } => {
            view.kind = AG_CONTENT_PLACED;
            view.conv_id = conv_id;
            view.id = entry_id;
            view.blob_id = blob_id;
            (view.position_epoch, view.position_counter) = (position.epoch, position.counter);
        }
        NodeEvent::Message {
            conv_id,
            author_cert,
            entry_id,
            position,
            payload,
        } => {
            view.kind = AG_MESSAGE;
            view.conv_id = conv_id;
            view.author_cert = author_cert;
            view.id = entry_id;
            (view.position_epoch, view.position_counter) = (position.epoch, position.counter);
            data = payload;
        }
        NodeEvent::Offline { airplane } => {
            view.kind = AG_OFFLINE;
            view.airplane = u8::from(airplane);
        }
        NodeEvent::Status {
            online,
            airplane,
            held_boxes,
            open_foreground,
        } => {
            view.kind = AG_STATUS;
            view.online = u8::from(online);
            view.airplane = u8::from(airplane);
            view.held_boxes = held_boxes as u64;
            view.open_foreground = open_foreground as u64;
        }
        NodeEvent::PieceArrived {
            blob_ref,
            index,
            count,
            kind,
        } => {
            view.kind = AG_PIECE_ARRIVED;
            view.blob_id = blob_ref;
            view.index = index;
            view.count = count;
            view.piece_kind = kind;
        }
        NodeEvent::ContentFlagged {
            conv_id,
            author_cert,
        } => {
            view.kind = AG_CONTENT_FLAGGED;
            view.conv_id = conv_id;
            view.author_cert = author_cert;
            view.id = author_cert;
        }
        NodeEvent::PayloadConflict { blob_ref, index } => {
            view.kind = AG_PAYLOAD_CONFLICT;
            view.blob_id = blob_ref;
            view.index = index;
        }
        NodeEvent::PayloadComplete { blob_ref } => {
            view.kind = AG_PAYLOAD_COMPLETE;
            view.blob_id = blob_ref;
        }
        NodeEvent::CensusPressure {
            cohort,
            read_depth,
            observed_heartbeats,
            observed_shelves,
            expected_numerator,
            expected_denominator,
        } => {
            view.kind = AG_CENSUS_PRESSURE;
            view.cohort = cohort;
            view.read_depth = read_depth;
            view.observed_heartbeats = observed_heartbeats;
            view.observed_shelves = observed_shelves;
            if let Some((numerator, denominator)) = expected_numerator.zip(expected_denominator) {
                view.has_expected = 1;
                view.expected_denominator = denominator;
                data = numerator;
            }
        }
        NodeEvent::CensusSpacing {
            cohort,
            observed_heartbeats,
            largest_id,
        } => {
            view.kind = AG_CENSUS_SPACING;
            view.cohort = cohort;
            view.observed_heartbeats = observed_heartbeats;
            view.blob_id = largest_id;
        }
        NodeEvent::RegistrantsPerShelf {
            ring,
            epoch,
            shelf,
            count,
        } => {
            view.kind = AG_REGISTRANTS_PER_SHELF;
            view.ring_family = request_family(matches!(
                ring.family,
                airgraph_transport::trace::AddressFamily::Ipv4
            ));
            view.connection_id = ring.connection.0;
            view.network_epoch = epoch;
            (view.shelf, view.shelf_depth) = (shelf.key(), shelf.depth());
            view.count = count as u64;
        }
    }
    Ok((view, data))
}

fn allocate_event(view: AgEvent, data: Vec<u8>) -> Result<*const AgEvent, Failure> {
    allocate_event_with_slots(view, data, None)
}

fn allocate_event_with_slots(
    mut view: AgEvent,
    data: Vec<u8>,
    session_slots: Option<Box<SessionSlotsAllocation>>,
) -> Result<*const AgEvent, Failure> {
    let data = data.into_boxed_slice();
    view.payload = AgBytes {
        data: if data.is_empty() {
            ptr::null()
        } else {
            data.as_ptr()
        },
        len: u32::try_from(data.len()).map_err(|_| {
            Failure::new(AG_INTERNAL_ERROR, "event data exceeds the ABI length limit")
        })?,
    };
    Ok(Box::into_raw(Box::new(EventAllocation {
        view,
        data,
        session_slots,
    }))
    .cast())
}

pub(crate) fn own_event(event: OwnedEvent, ring_family: u8) -> Result<*const AgEvent, Failure> {
    let (view, data) = encode_event(event, ring_family)?;
    allocate_event(view, data)
}

fn encode_policy(fact: PolicyObservation, view: &mut AgEvent) -> Vec<u8> {
    match fact {
        PolicyObservation::AskPath(fact) => return encode_ask_path(fact, view),
        PolicyObservation::PrimaryAccepted { .. } | PolicyObservation::PrimaryHeld { .. } => {
            unreachable!("Rust-only observation")
        }
        PolicyObservation::JoinAccepted { token, peer } => {
            view.kind = AG_TRACE_JOIN;
            view.request = token.id.0;
            view.generation = token.context.generation.0;
            view.id = peer.id;
            view.pointer = AgAddress::from_socket(peer.pointer);
        }
        PolicyObservation::DirectorySettled {
            pull,
            context,
            shelf,
            members,
        } => {
            view.kind = AG_TRACE_DIRECTORY;
            view.pull_id = pull.0;
            view.generation = context.generation.0;
            (view.shelf, view.shelf_depth) = (shelf.key(), shelf.depth());
            return members.into_iter().flatten().collect();
        }
        PolicyObservation::AskIssued { pull, ask, token } => {
            view.kind = match ask.kind {
                AskKind::Index { .. } => AG_TRACE_INDEX_ISSUED,
                AskKind::Get { .. } => AG_TRACE_GET_ISSUED,
            };
            view.pull_id = pull.0;
            view.generation = token.context.generation.0;
            view.id = ask.remote;
            view.request = token.id.0;
            (view.shelf, view.shelf_depth) = (ask.shelf.key(), ask.shelf.depth());
        }
        PolicyObservation::PullFinished {
            pull,
            context,
            shelf,
        } => {
            view.kind = AG_TRACE_PULL_FINISHED;
            view.pull_id = pull.0;
            view.generation = context.generation.0;
            (view.shelf, view.shelf_depth) = (shelf.key(), shelf.depth());
        }
        PolicyObservation::RegisterAccepted {
            token,
            peer,
            shelf,
            epoch,
        } => {
            view.kind = AG_TRACE_REGISTER;
            view.request = token.id.0;
            view.generation = token.context.generation.0;
            view.id = peer.id;
            view.pointer = AgAddress::from_socket(peer.pointer);
            (view.shelf, view.shelf_depth) = (shelf.key(), shelf.depth());
            view.network_epoch = epoch;
        }
        PolicyObservation::IndexAccepted {
            token,
            peer,
            shelf,
            holders,
        } => {
            view.kind = AG_TRACE_LISTING;
            view.request = token.id.0;
            view.generation = token.context.generation.0;
            view.id = peer.id;
            view.pointer = AgAddress::from_socket(peer.pointer);
            (view.shelf, view.shelf_depth) = (shelf.key(), shelf.depth());
            return holders.into_iter().flatten().collect();
        }
        PolicyObservation::DataVerified {
            token,
            peer,
            shelf,
            boxes,
            ..
        } => {
            view.kind = AG_TRACE_DATA;
            view.request = token.id.0;
            view.generation = token.context.generation.0;
            view.id = peer.id;
            view.pointer = AgAddress::from_socket(peer.pointer);
            (view.shelf, view.shelf_depth) = (shelf.key(), shelf.depth());
            return boxes.into_iter().flatten().collect();
        }
    }
    Vec::new()
}

fn request_labels(view: &mut AgEvent, stage: &str, reason: &str) -> Vec<u8> {
    view.kind = AG_TRACE_REQUEST;
    let mut labels = Vec::with_capacity(stage.len() + 1 + reason.len());
    labels.extend(stage.bytes());
    labels.push(0);
    labels.extend(reason.bytes());
    labels
}

fn request_family(ipv4: bool) -> u8 {
    if ipv4 { 4 } else { 6 }
}

fn encode_ask_path(fact: AskPath, view: &mut AgEvent) -> Vec<u8> {
    use AskDecision::*;
    view.cohort = AG_REQUEST_CONTEXT | AG_REQUEST_ASK;
    view.connection_id = fact.context.ring.connection.0;
    view.generation = fact.context.generation.0;
    view.ring_family = request_family(matches!(
        fact.context.ring.family,
        airgraph_transport::trace::AddressFamily::Ipv4
    ));
    view.id = fact.remote;
    view.pull_id = fact.pull.0;
    (view.shelf, view.shelf_depth) = (fact.shelf.key(), fact.shelf.depth());
    view.piece_kind = if fact.index { 1 } else { 2 };
    view.online = u8::from(fact.copy);
    let (stage, reason) = match fact.decision {
        Asked => ("asked", "scheduled"),
        RouteStarted => ("route_wait", "lookup_started"),
        RouteWaiting => ("route_wait", "lookup_shared"),
        RouteFailed => ("route_failed", "lookup_settled"),
        RouteQuery(token, pointer) => {
            view.pointer = AgAddress::from_socket(pointer);
            view.request = token.id.0;
            view.cohort |= AG_REQUEST_TOKEN;
            ("route_query", "find_node")
        }
        Resolved(pointer) => {
            view.pointer = AgAddress::from_socket(pointer);
            ("route_resolved", "contact")
        }
        Reserved(token) | Shared(token) | Retired(token) | Answered(token) | Failed(token) => {
            view.request = token.id.0;
            view.cohort |= AG_REQUEST_TOKEN;
            match fact.decision {
                Reserved(_) => ("reserved", "new_owner"),
                Shared(_) => ("reserved", "shared_owner"),
                Retired(_) => ("ask_retired", "generation"),
                Answered(_) => ("ask_closed", "answer"),
                _ => ("ask_closed", "failure"),
            }
        }
        RemoteBusy(owner) => {
            view.blob_id = owner.id.0;
            view.position_epoch = owner.context.generation.0;
            view.cohort |= AG_REQUEST_OWNER;
            ("reservation_wait", "remote_owner")
        }
        ForegroundFull { occupied, bound } => {
            view.count = occupied as u64;
            view.held_boxes = bound as u64;
            view.cohort |= AG_REQUEST_OCCUPANCY;
            ("reservation_wait", "foreground_b")
        }
        Resumed => ("ask_resumed", "remote_released"),
        Stale => ("ask_skipped", "stale_generation"),
    };
    request_labels(view, stage, reason)
}

fn encode_request(fact: RequestObservation, view: &mut AgEvent) -> Vec<u8> {
    view.ring_family = request_family(fact.pointer.is_ipv4());
    view.pointer = AgAddress::from_socket(fact.pointer);
    if let Some(context) = fact.context {
        view.connection_id = context.ring.connection.0;
        view.generation = context.generation.0;
        view.ring_family = request_family(matches!(
            context.ring.family,
            airgraph_transport::trace::AddressFamily::Ipv4
        ));
        view.cohort |= AG_REQUEST_CONTEXT;
    }
    if let Some(token) = fact.token {
        view.request = token;
        view.cohort |= AG_REQUEST_TOKEN;
    }
    if let Some(session) = fact.session {
        view.exact_digest[..16].copy_from_slice(&session);
        view.cohort |= AG_REQUEST_SESSION;
    }
    if let Some(round) = fact.round {
        view.index = round;
        view.cohort |= AG_REQUEST_ROUND;
    }
    if let Some(occupied) = fact.occupied {
        view.count = occupied as u64;
        view.held_boxes = fact.bound.unwrap_or(0) as u64;
        view.cohort |= AG_REQUEST_OCCUPANCY;
    }
    if let Some(error) = fact.os_error {
        view.position_counter = i64::from(error) as u64;
        view.cohort |= AG_REQUEST_OS_ERROR;
    }
    view.piece_kind = fact.reply.map_or(0, |reply| if reply { 2 } else { 1 });
    request_labels(view, fact.stage, fact.reason)
}

pub(crate) fn own_trace(trace: Trace) -> Result<*const AgEvent, Failure> {
    let mut view = AgEvent {
        command_id: u64::MAX,
        ..AgEvent::default()
    };
    let mut data = Vec::new();
    match trace {
        Trace::Policy(fact) => data = encode_policy(fact, &mut view),
        Trace::Request(fact) => data = encode_request(fact, &mut view),
        Trace::EvictedHoldings { count } => {
            view.count = count;
            data = request_labels(&mut view, "evicted_holdings", "measuring_line");
        }
        Trace::SessionSlots { ring, snapshot } => {
            view.kind = AG_TRACE_SESSION_SLOTS;
            let slots = SessionSlotsAllocation::new([(ring, snapshot)])?;
            return allocate_event_with_slots(view, data, Some(Box::new(slots)));
        }
        Trace::UdpSent { token, to, reply } => {
            view.kind = AG_TRACE_UDP_SENT;
            view.request = token;
            view.pointer = AgAddress::from_socket(to);
            view.count = u64::from(reply);
        }
        Trace::UdpReceived { token, from } => {
            view.kind = AG_TRACE_UDP_RECEIVED;
            view.request = token.id.0;
            view.generation = token.context.generation.0;
            view.pointer = AgAddress::from_socket(from);
        }
        Trace::State {
            airplane,
            conversation,
            author,
        } => {
            view.kind = AG_TRACE_STATE;
            view.airplane = u8::from(airplane);
            if let Some(conversation) = conversation {
                view.id = conversation;
                view.conv_id = conversation;
                view.count = 1;
            }
            if let Some((persona, device)) = author {
                data.extend(persona);
                data.extend(device);
            }
        }
        Trace::Ring {
            context,
            epoch,
            own,
        } => {
            view.kind = AG_TRACE_RING;
            view.generation = context.generation.0;
            view.connection_id = context.ring.connection.0;
            view.network_epoch = epoch;
            view.id = own.id;
            view.pointer = AgAddress::from_socket(own.pointer);
        }
        Trace::Exact {
            conv_id,
            entry,
            blob,
            digest,
            epoch,
            counter,
        } => {
            view.kind = AG_TRACE_EXACT;
            view.conv_id = conv_id;
            view.id = entry;
            view.blob_id = blob;
            view.exact_digest = digest;
            (view.position_epoch, view.position_counter) = (epoch, counter);
        }
    }
    allocate_event(view, data)
}

pub(crate) fn own_warning(warning: SocketError) -> Result<*const AgEvent, Failure> {
    allocate_event(
        AgEvent {
            kind: AG_POLL_WARNING,
            command_id: u64::MAX,
            ..AgEvent::default()
        },
        warning.to_string().into_bytes(),
    )
}

pub(crate) fn own_transfer_admission(
    admission: TransferAdmission,
) -> Result<*const AgEvent, Failure> {
    allocate_transfer_admission(
        admission.original.request.id.0,
        admission.original.open.round,
        admission.outcome,
        admission.to_string(),
    )
}

fn allocate_transfer_admission(
    token: [u8; 32],
    round: u64,
    outcome: AdmissionOutcome,
    detail: String,
) -> Result<*const AgEvent, Failure> {
    allocate_event(
        AgEvent {
            kind: AG_TRANSFER_ADMISSION,
            command_id: u64::MAX,
            request: token,
            index: round,
            count: u64::from(outcome == AdmissionOutcome::Conflict),
            ..AgEvent::default()
        },
        detail.into_bytes(),
    )
}

/// Borrow the typed slot snapshot from a trace event. Returns null for null or
/// a different event kind. The snapshot expires with the event; do not free it.
///
/// # Safety
/// Pass null or a still-live event pointer returned by `ag_poll_event`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_event_session_slots(event: *const AgEvent) -> *const AgSessionSlots {
    if event.is_null() || unsafe { (*event).kind } != AG_TRACE_SESSION_SLOTS {
        return ptr::null();
    }
    let allocation = unsafe { &*event.cast::<EventAllocation>() };
    allocation
        .session_slots
        .as_deref()
        .map_or(ptr::null(), |slots| &raw const slots.view)
}

/// Release the event and all borrowed views together. Null is a no-op.
///
/// # Safety
/// Pass null or the unique pointer returned by `ag_poll_event` once. Do not
/// retain or access this event or any payload view after releasing it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_event_free(event: *const AgEvent) {
    release("ag_event_free", || {
        if !event.is_null() {
            unsafe { drop(Box::from_raw(event.cast_mut().cast::<EventAllocation>())) };
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
    use airgraph_transport::udp::{SessionSlot, SessionSlotState, SocketOperation};
    use std::io;
    use std::time::Duration;

    #[test]
    fn session_slots_trace_owns_its_typed_view_without_a_byte_payload() {
        let root = tempfile::tempdir().unwrap();
        // An offline ring supplies the real ring type without binding a socket.
        let pointer = "127.0.0.1:1700".parse().unwrap();
        let mut node = BlockingNode::open(BlockingOptions {
            path: root.path().join("node"),
            create: true,
            ring: Some(BlockingRing {
                bind: pointer,
                seeds: vec![],
            }),
            levers: ReaderLevers {
                ask_while_discovering: false,
                withhold: false,
            },
            read_depth: 4,
            minimum_depth: 4,
            prekey_policy: None,
        })
        .unwrap();
        let (ring, mut snapshot) = node.session_slots().unwrap().pop().unwrap();
        snapshot.slots.push(SessionSlot {
            id: [9; 16],
            pointer,
            age: Duration::from_millis(12),
            state: SessionSlotState::Hello,
        });
        let event = own_trace(Trace::SessionSlots { ring, snapshot }).unwrap();
        drop(node);

        unsafe {
            let view = &*event;
            assert_eq!(view.kind, AG_TRACE_SESSION_SLOTS);
            assert_eq!(view.command_id, u64::MAX);
            assert!(view.payload.data.is_null());
            let snapshot = ag_event_session_slots(event).as_ref().unwrap();
            assert_eq!(snapshot.mover_count, 1);
            let mover = &*snapshot.movers;
            assert_eq!((mover.ring_family, mover.has_generation), (4, 0));
            assert_eq!(mover.occupied, 1);
            let slot = &*mover.slots;
            assert_eq!(slot.id, [9; 16]);
            assert_eq!((slot.age_ms, slot.roles), (12, crate::AG_SLOT_HELLO));
            ag_event_free(event);
        }
    }

    #[test]
    fn request_path_c_event_owns_only_labels_and_structured_fields() {
        let pointer = "127.0.0.1:1234".parse().unwrap();
        let event = own_trace(Trace::Request(RequestObservation {
            stage: "udp_failed",
            reason: "open",
            context: None,
            token: Some([0; 32]),
            pointer,
            session: Some([7; 16]),
            reply: Some(false),
            round: Some(0),
            occupied: None,
            bound: None,
            os_error: Some(-17),
        }))
        .unwrap();
        unsafe {
            let view = &*event;
            assert_eq!(view.kind, AG_TRACE_REQUEST);
            assert_eq!(
                view.cohort,
                AG_REQUEST_TOKEN | AG_REQUEST_SESSION | AG_REQUEST_ROUND | AG_REQUEST_OS_ERROR
            );
            assert_eq!((view.request, view.index, view.piece_kind), ([0; 32], 0, 1));
            assert_eq!(view.exact_digest[..16], [7; 16]);
            assert_eq!(view.exact_digest[16..], [0; 16]);
            assert_eq!(view.position_counter as i64, -17);
            assert_eq!(
                std::slice::from_raw_parts(view.payload.data, view.payload.len as usize),
                b"udp_failed\0open"
            );
            ag_event_free(event);
        }
    }

    #[test]
    fn k_band_c_event_has_both_depths_and_no_command_or_payload() {
        let raw = own_event(
            OwnedEvent {
                command: None,
                event: NodeEvent::KBand {
                    conv_id: [1; 32],
                    author_cert: [2; 32],
                    local_depth: 1,
                    peer_depth: 3,
                },
            },
            4,
        )
        .unwrap();
        let view = unsafe { &*raw };
        assert_eq!((view.kind, view.index, view.count), (AG_K_BAND, 1, 3));
        assert_eq!(view.conv_id, [1; 32]);
        assert_eq!(view.author_cert, [2; 32]);
        assert_eq!(view.command_id, u64::MAX);
        assert!(view.payload.data.is_null());
        assert_eq!(view.payload.len, 0);
        unsafe { ag_event_free(raw) };
    }

    #[test]
    fn census_spacing_c_event_has_exact_operands_and_no_command_or_payload() {
        let mut largest_id = [0xab; 32];
        largest_id[0] = 0;
        largest_id[31] = 0xff;
        let raw = own_event(
            OwnedEvent {
                command: None,
                event: NodeEvent::CensusSpacing {
                    cohort: 42,
                    observed_heartbeats: u64::MAX,
                    largest_id,
                },
            },
            4,
        )
        .unwrap();
        let view = unsafe { &*raw };
        assert_eq!(view.kind, 35);
        assert_eq!(view.kind, AG_CENSUS_SPACING);
        assert_eq!(view.cohort, 42);
        assert_eq!(view.observed_heartbeats, u64::MAX);
        assert_eq!(view.blob_id, largest_id);
        assert_eq!(view.command_id, u64::MAX);
        assert_eq!(view.ring_family, 0);
        assert!(view.payload.data.is_null());
        assert_eq!(view.payload.len, 0);
        unsafe { ag_event_free(raw) };
    }

    #[test]
    fn poll_warning_owns_utf8_until_event_free() {
        let warning = own_warning(SocketError {
            operation: SocketOperation::Receive,
            error: io::Error::new(io::ErrorKind::ConnectionReset, "r\u{e9}seau"),
        })
        .unwrap();
        unsafe {
            let view = &*warning;
            assert_eq!(view.kind, AG_POLL_WARNING);
            assert_eq!(view.command_id, u64::MAX);
            assert_eq!(view.ring_family, 0);
            let bytes = std::slice::from_raw_parts(view.payload.data, view.payload.len as usize);
            assert_eq!(
                std::str::from_utf8(bytes).unwrap(),
                "UDP recv_from: ConnectionReset: r\u{e9}seau"
            );
            ag_event_free(warning);
        }
    }

    #[test]
    fn transfer_admission_c_event_owns_both_enqueuers_until_free() {
        let detail = "original {input=Network step=8 effect_index=0}; competing {input=Durable step=9 effect_index=1}";
        for (outcome, count) in [
            (AdmissionOutcome::Duplicate, 0),
            (AdmissionOutcome::Conflict, 1),
        ] {
            let event =
                allocate_transfer_admission([0x29; 32], 17, outcome, detail.into()).unwrap();
            unsafe {
                let view = &*event;
                assert_eq!(view.kind, AG_TRANSFER_ADMISSION);
                assert_eq!(view.command_id, u64::MAX);
                assert_eq!(view.request, [0x29; 32]);
                assert_eq!((view.index, view.count), (17, count));
                let bytes =
                    std::slice::from_raw_parts(view.payload.data, view.payload.len as usize);
                assert_eq!(std::str::from_utf8(bytes).unwrap(), detail);
                ag_event_free(event);
            }
        }
    }

    #[test]
    fn event_payload_has_one_owner_and_empty_is_null() {
        let first = allocate_event(
            AgEvent {
                kind: AG_MESSAGE,
                ..AgEvent::default()
            },
            vec![7, 0, 9],
        )
        .unwrap();
        let second = own_event(
            OwnedEvent {
                command: None,
                event: NodeEvent::Offline { airplane: true },
            },
            4,
        )
        .unwrap();
        unsafe {
            assert_eq!((*second).kind, AG_OFFLINE);
            assert_eq!((*second).command_id, u64::MAX);
            assert!((*second).payload.data.is_null());
            ag_event_free(second);
            assert_eq!((*first).kind, AG_MESSAGE);
            assert_eq!(
                std::slice::from_raw_parts((*first).payload.data, (*first).payload.len as usize),
                &[7, 0, 9]
            );
            ag_event_free(first);
        }
    }
}
