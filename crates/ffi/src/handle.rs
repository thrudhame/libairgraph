//! C pointer validation and translation into the synchronous transport facade.

use crate::{
    AG_INVALID_INPUT, AG_NO_EVENT, AG_NODE_ERROR, AG_STORE_ERROR, AG_WORKER_ERROR, AgBytes,
    AgEvent, AgResult, AgSessionSlots, Diagnostic, Failure, boundary, diagnostic_ptr,
    events::{own_event, own_trace, own_transfer_admission, own_warning},
    release,
    session_slots::SessionSlotsAllocation,
    thread_diagnostic,
};
pub use airgraph_transport::blocking::PublishOutcome;
use airgraph_transport::blocking::{
    BlockingError, BlockingNode, BlockingOptions, BlockingRing, EmissionPolicy, ReaderLevers,
};
use airgraph_transport::driver::Output;
use airgraph_transport::trace::{PolicyObservation, Trace};
use airgraph_transport::{DriverError, NodeStatus};
use std::ffi::c_char;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::{mem, ptr, slice, time::Duration};

/// Owned opaque handle. One caller at a time, including poll, stop and free.
pub struct AgNode {
    node: BlockingNode,
    ring_family: u8,
    diagnostic: Diagnostic,
}

pub const AG_EMIT_NOW: u32 = 0;
pub const AG_EMIT_QUIET: u32 = 1;
pub const AG_EMIT_BATCH: u32 = 2;

/// Set a writer's durable emission policy. For NOW both arguments must be
/// zero; for QUIET pass zero entries and positive seconds; for BATCH both
/// arguments must be positive.
///
/// # Safety
/// Pass a live exclusively used handle and an initialized conversation ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_set_emission_policy(
    handle: *mut AgNode,
    conv_id: AgBytes,
    mode: u32,
    max_entries: u64,
    wait_secs: u64,
) -> AgResult {
    unsafe {
        node_boundary("ag_set_emission_policy", handle, |live| {
            let (node, _) = require_node(live)?;
            let conv_id = digest("conversation ID", conv_id)?;
            let policy = match (mode, max_entries, wait_secs) {
                (AG_EMIT_NOW, 0, 0) => EmissionPolicy::Now,
                (AG_EMIT_QUIET, 0, window_secs) if window_secs > 0 => {
                    EmissionPolicy::Quiet { window_secs }
                }
                (AG_EMIT_BATCH, entries, max_wait_secs) if entries > 0 && max_wait_secs > 0 => {
                    let max_entries = usize::try_from(entries).map_err(|_| {
                        Failure::new(AG_INVALID_INPUT, "emission count out of range")
                    })?;
                    EmissionPolicy::Batch {
                        max_entries,
                        max_wait_secs,
                    }
                }
                _ => return Err(Failure::new(AG_INVALID_INPUT, "invalid emission policy")),
            };
            node.set_emission_policy(conv_id, policy)?;
            Ok(())
        })
    }
}

/// Release a writer's queued entries through the usual exact commit path.
/// Placement remains asynchronous; AG_EMISSION_BLOCKED signals a retryable
/// store refusal without dropping any accepted items.
///
/// # Safety
/// Pass a live exclusively used handle and an initialized conversation ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_flush_emission_queue(
    handle: *mut AgNode,
    conv_id: AgBytes,
) -> AgResult {
    unsafe {
        node_boundary("ag_flush_emission_queue", handle, |live| {
            let (node, _) = require_node(live)?;
            node.flush_emission_queue(digest("conversation ID", conv_id)?)?;
            Ok(())
        })
    }
}

/// `family` is 4 or 6, or 0 for absence (all fields zero).
/// Octets are in network order; IPv4 uses the first four and zeroes the rest.
/// Port is a host-order integer. No IPv6 scope or flow info crosses this ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgAddress {
    pub bytes: [u8; 16],
    pub port: u16,
    pub family: u8,
    pub reserved: u8,
}

/// One local ring, or absent bind for local import. Seeds are socket pointers,
/// not identities. `create`, `ask_while_discovering`, `withhold` are 0 or 1.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AgNodeOptions {
    pub state_path: AgBytes,
    pub bind: AgAddress,
    pub seeds: *const AgAddress,
    pub seed_count: u32,
    pub read_depth: u16,
    pub minimum_depth: u16,
    pub create: u8,
    pub ask_while_discovering: u8,
    pub withhold: u8,
    pub reserved: u8,
}

/// Local facts only. `bound.family == 0` means there is no open UDP socket.
/// `own_pointer.family == 0` means there is no current ring identity.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AgNodeStatus {
    pub held_boxes: u64,
    pub open_foreground: u64,
    pub own_id: [u8; 32],
    pub own_pointer: AgAddress,
    pub bound: AgAddress,
    pub online: u8,
    pub airplane: u8,
}

impl AgAddress {
    fn socket(self) -> Result<Option<SocketAddr>, &'static str> {
        if self == Self::default() {
            return Ok(None);
        }
        if self.reserved != 0 || self.port == 0 {
            return Err("address requires a nonzero port and zero reserved field");
        }
        let address = match self.family {
            4 if self.bytes[4..] == [0; 12] => IpAddr::V4(Ipv4Addr::new(
                self.bytes[0],
                self.bytes[1],
                self.bytes[2],
                self.bytes[3],
            )),
            6 => IpAddr::V6(Ipv6Addr::from(self.bytes)),
            _ => return Err("invalid address family or nonzero IPv4 padding"),
        };
        Ok(Some(SocketAddr::new(address, self.port)))
    }

    pub(crate) fn from_socket(pointer: SocketAddr) -> Self {
        let (family, bytes) = match pointer.ip() {
            IpAddr::V4(ip) => {
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&ip.octets());
                (4, bytes)
            }
            IpAddr::V6(ip) => (6, ip.octets()),
        };
        Self {
            bytes,
            port: pointer.port(),
            family,
            reserved: 0,
        }
    }
}

fn flag(name: &str, value: u8) -> Result<bool, Failure> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Failure::invalid(format!("{name} must be 0 or 1"))),
    }
}

// Pointer provenance, allocation bounds, non-aliasing and initialization are
// the caller's obligations. Only representation and null checks are possible.
unsafe fn copy_array<T: Copy>(name: &str, data: *const T, count: u32) -> Result<Vec<T>, Failure> {
    let invalid_length = || Failure::invalid(format!("{name} length is not representable"));
    let count = usize::try_from(count).map_err(|_| invalid_length())?;
    if count == 0 {
        return Ok(Vec::new());
    }
    if data.is_null() || !data.is_aligned() {
        return Err(Failure::invalid(format!(
            "{name} data pointer is null or misaligned for a nonempty slice"
        )));
    }
    if count > isize::MAX as usize / mem::size_of::<T>() {
        return Err(invalid_length());
    }
    Ok(unsafe { slice::from_raw_parts(data, count) }.to_vec())
}

unsafe fn options(raw: AgNodeOptions) -> Result<BlockingOptions, Failure> {
    if raw.reserved != 0 {
        return Err(Failure::invalid("options reserved field must be zero"));
    }
    let create = flag("create", raw.create)?;
    let levers = ReaderLevers {
        ask_while_discovering: flag("ask_while_discovering", raw.ask_while_discovering)?,
        withhold: flag("withhold", raw.withhold)?,
    };
    let path = String::from_utf8(unsafe {
        copy_array("state_path", raw.state_path.data, raw.state_path.len)
    }?)
    .map_err(|_| Failure::invalid("state_path is not UTF-8"))?;
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(Failure::invalid(
            "state_path must be nonempty and contain no NUL",
        ));
    }
    let seeds = unsafe { copy_array("seeds", raw.seeds, raw.seed_count) }?
        .into_iter()
        .map(|seed| {
            seed.socket()
                .map_err(|detail| Failure::invalid(format!("seed: {detail}")))?
                .ok_or_else(|| Failure::invalid("seed address must be present"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ring = match raw
        .bind
        .socket()
        .map_err(|detail| Failure::invalid(format!("bind: {detail}")))?
    {
        Some(bind) => Some(BlockingRing { bind, seeds }),
        None if seeds.is_empty() => None,
        None => {
            return Err(Failure::invalid(
                "a bind address is required when seeds are supplied",
            ));
        }
    };
    Ok(BlockingOptions {
        path: PathBuf::from(path),
        create,
        ring,
        levers,
        read_depth: raw.read_depth,
        minimum_depth: raw.minimum_depth,
        prekey_policy: None,
    })
}

impl From<BlockingError> for Failure {
    fn from(error: BlockingError) -> Self {
        let code = match &error {
            BlockingError::InvalidInput
            | BlockingError::InvalidOptions(_)
            | BlockingError::CommandRejected(_) => AG_INVALID_INPUT,
            BlockingError::Node(DriverError::Store(_) | DriverError::UnsupportedStoreSchema) => {
                AG_STORE_ERROR
            }
            BlockingError::Node(_) => AG_NODE_ERROR,
            BlockingError::WorkerIo(_) | BlockingError::WorkerStopped => AG_WORKER_ERROR,
        };
        Self::new(code, error.to_string())
    }
}

fn output<T>(value: *mut T) -> Result<*mut T, Failure> {
    if value.is_null() || !value.is_aligned() {
        return Err(Failure::invalid("out pointer is null or misaligned"));
    }
    Ok(value)
}

type LiveNode<'a> = Option<(&'a mut BlockingNode, u8)>;

unsafe fn node_boundary(
    operation: &str,
    handle: *mut AgNode,
    run: impl FnOnce(LiveNode<'_>) -> Result<(), Failure>,
) -> AgResult {
    if handle.is_null() || !handle.is_aligned() {
        boundary(operation, None, || run(None))
    } else {
        // Split the handle's fields so the result slot remains live and
        // distinct from the worker borrowed by the operation.
        let handle = unsafe { &mut *handle };
        let live = Some((&mut handle.node, handle.ring_family));
        boundary(operation, Some(&mut handle.diagnostic), || run(live))
    }
}

fn require_node(live: LiveNode<'_>) -> Result<(&mut BlockingNode, u8), Failure> {
    live.ok_or_else(|| Failure::invalid("node handle is null or misaligned"))
}

unsafe fn digest(name: &str, bytes: AgBytes) -> Result<[u8; 32], Failure> {
    let invalid_length = || Failure::invalid(format!("{name} must be 32 bytes"));
    if bytes.len != 32 {
        return Err(invalid_length());
    }
    unsafe { copy_array(name, bytes.data, bytes.len) }?
        .try_into()
        .map_err(|_| invalid_length())
}

fn status_from(status: NodeStatus) -> AgNodeStatus {
    let mut result = AgNodeStatus {
        held_boxes: status.held_boxes as u64,
        open_foreground: status.open_foreground as u64,
        online: u8::from(status.online),
        airplane: u8::from(status.airplane),
        ..AgNodeStatus::default()
    };
    if let Some((_, peer)) = status.peers.first() {
        result.own_id = peer.id;
        result.own_pointer = AgAddress::from_socket(peer.pointer);
    }
    if let Some((_, bound)) = status.bound.first() {
        result.bound = AgAddress::from_socket(*bound);
    }
    result
}

/// Opens UTF-8 path bytes (no NUL). Creates only when requested; no fallback
/// on open errors. No UDP socket is bound on open. Failure leaves `out` null.
///
/// # Safety
/// `options` and its slices are initialized and valid through this call; `out`
/// is aligned, writable and disjoint. Returned handle belongs to this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_open(
    options_in: *const AgNodeOptions,
    out: *mut *mut AgNode,
) -> AgResult {
    boundary("ag_node_open", None, || {
        let out = output(out)?;
        unsafe { out.write(ptr::null_mut()) };
        if options_in.is_null() || !options_in.is_aligned() {
            return Err(Failure::invalid("options pointer is null or misaligned"));
        }
        let raw = unsafe { options_in.read() };
        let options = unsafe { options(raw) }?;
        let node = BlockingNode::open(options)?;
        unsafe {
            out.write(Box::into_raw(Box::new(AgNode {
                node,
                ring_family: raw.bind.family,
                diagnostic: None,
            })))
        };
        Ok(())
    })
}

/// Start or recover the node; poll for readiness. Does not clear airplane mode.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_start(handle: *mut AgNode) -> AgResult {
    unsafe {
        node_boundary("ag_node_start", handle, |live| {
            require_node(live)?.0.start()?;
            Ok(())
        })
    }
}

/// Write a local status snapshot. Failure leaves `out` unchanged.
///
/// # Safety
/// Pass a live, exclusively used handle and a disjoint aligned writable `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_status(handle: *mut AgNode, out: *mut AgNodeStatus) -> AgResult {
    unsafe {
        node_boundary("ag_node_status", handle, |live| {
            let out = output(out)?;
            let status = require_node(live)?.0.status()?;
            out.write(status_from(status));
            Ok(())
        })
    }
}

/// Return an owned snapshot without polling, changing deadlines, or consuming
/// events. Failure leaves `out` unchanged. Release with `ag_session_slots_free`.
///
/// # Safety
/// Pass a live, exclusively used handle and a disjoint aligned writable `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_session_slots(
    handle: *mut AgNode,
    out: *mut *const AgSessionSlots,
) -> AgResult {
    unsafe {
        node_boundary("ag_node_session_slots", handle, |live| {
            let out = output(out)?;
            let allocation = SessionSlotsAllocation::new(require_node(live)?.0.session_slots()?)?;
            out.write(Box::into_raw(Box::new(allocation)).cast());
            Ok(())
        })
    }
}

/// Stop and close sockets. The handle is still owned until `ag_node_free`.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_stop(handle: *mut AgNode) -> AgResult {
    unsafe {
        node_boundary("ag_node_stop", handle, |live| {
            require_node(live)?.0.stop()?;
            Ok(())
        })
    }
}

/// Release the handle and its store. Null is a no-op; not an implicit Stop.
///
/// # Safety
/// Pass null or the unique live pointer from `ag_node_open` once. Do not
/// call concurrently with any other operation on the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_free(handle: *mut AgNode) {
    release("ag_node_free", || {
        if !handle.is_null() {
            unsafe { drop(Box::from_raw(handle)) };
        }
    });
}

/// Read the addressed result diagnostic. NULL selects the calling thread's
/// slot; an open call also addresses that slot. A live node addresses only its
/// own slot. AG_OK clears the addressed slot; AG_NO_EVENT records an empty poll.
/// Returns NULL when clear or if the handle is misaligned. Does not change slots.
/// The borrowed, NUL-terminated UTF-8 string is valid until the next result
/// call addressing that slot, node free, or (for the thread slot) thread exit.
/// Copy before then; do not mutate or free it.
///
/// # Safety
/// Pass NULL or a live handle; serialize access, including use of the borrowed
/// string. Aligned invalid pointers (including freed handles) are not checked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_last_error(handle: *const AgNode) -> *const c_char {
    if handle.is_null() {
        thread_diagnostic()
    } else if !handle.is_aligned() {
        ptr::null()
    } else {
        diagnostic_ptr(unsafe { &(*handle).diagnostic })
    }
}

/// Copy and verify a signed bundle against the 32-byte author fingerprint.
///
/// # Safety
/// Pass a live exclusively used handle and initialized, non-aliasing inputs
/// valid during the call. Slices are not retained by reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_import_bundle(
    handle: *mut AgNode,
    bundle: AgBytes,
    author_fingerprint: AgBytes,
) -> AgResult {
    unsafe {
        node_boundary("ag_import_bundle", handle, |live| {
            let (node, _) = require_node(live)?;
            let author = digest("author fingerprint", author_fingerprint)?;
            let bytes = copy_array("bundle", bundle.data, bundle.len)?;
            node.import_bundle(bytes, author)?;
            Ok(())
        })
    }
}

/// Forget an imported listener conversation by its 32-byte ID.
///
/// # Safety
/// The handle must be valid for a call, and the ID slice must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_forget_conversation(handle: *mut AgNode, conv_id: AgBytes) -> AgResult {
    unsafe {
        node_boundary("ag_forget_conversation", handle, |live| {
            let (node, _) = require_node(live)?;
            node.forget_conversation(digest("conversation ID", conv_id)?)?;
            Ok(())
        })
    }
}

/// Fixed-width conversation metadata. `has_writer == 0` means read-only;
/// in that case `local_author` is zero. Author identifiers are cert digests.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AgConversation {
    pub conv_id: [u8; 32],
    pub local_author: [u8; 32],
    pub has_writer: u8,
}

/// Write an ordered list into caller storage. Use null rows and zero capacity
/// to query its length. The handle does not retain the caller buffers.
///
/// # Safety
/// The handle must be live and exclusively used. `count` points to writable
/// storage. Non-null `rows` points to `capacity` writable rows, disjoint from
/// both the handle and `count`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_list_conversations(
    handle: *mut AgNode,
    rows: *mut AgConversation,
    capacity: u64,
    count: *mut u64,
) -> AgResult {
    unsafe {
        node_boundary("ag_list_conversations", handle, |live| {
            let (node, _) = require_node(live)?;
            if count.is_null() || (rows.is_null() && capacity != 0) {
                return Err(Failure::invalid("conversation list output"));
            }
            let list = node.list_conversations()?;
            count.write(list.len() as u64);
            if rows.is_null() {
                return Ok(());
            }
            if (list.len() as u64) > capacity {
                return Err(Failure::invalid("conversation list capacity"));
            }
            for (index, item) in list.into_iter().enumerate() {
                rows.add(index).write(AgConversation {
                    conv_id: item.conv_id,
                    local_author: item.local_author.unwrap_or_default(),
                    has_writer: u8::from(item.local_author.is_some()),
                });
            }
            Ok(())
        })
    }
}

/// Copy and submit content to the given conversation ID. Success is not
/// placement; poll for ContentPlaced.
///
/// # Safety
/// Pass a live exclusively used handle and an initialized non-aliasing input
/// slice valid during the call. No referenced input storage is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_publish(
    handle: *mut AgNode,
    conv_id: AgBytes,
    payload: AgBytes,
) -> AgResult {
    unsafe {
        node_boundary("ag_publish", handle, |live| {
            let (node, _) = require_node(live)?;
            let conv_id = digest("conversation ID", conv_id)?;
            let bytes = copy_array("payload", payload.data, payload.len)?;
            node.publish(conv_id, bytes)?;
            Ok(())
        })
    }
}

/// Rust-only immediate admission for unkeyed CLI submission. The owned
/// PublishFull event remains queued for normal delivery.
///
/// # Safety
/// Pass a live node handle and serialize access to it.
pub unsafe fn publish_with_capacity(
    handle: *mut AgNode,
    conv_id: [u8; 32],
    bytes: Vec<u8>,
) -> Result<bool, AgResult> {
    let mut accepted = false;
    let code = unsafe {
        node_boundary("ag_publish", handle, |live| {
            let (node, _) = require_node(live)?;
            accepted = node.publish_with_capacity(conv_id, bytes)?;
            Ok(())
        })
    };
    if code == crate::AG_OK {
        Ok(accepted)
    } else {
        Err(code)
    }
}

/// Rust-only snapshot for the CLI's soak resource log.
///
/// # Safety
/// Pass a live node handle and serialize access to it.
pub unsafe fn store_status(
    handle: *mut AgNode,
) -> Result<airgraph_transport::driver::StoreStatus, AgResult> {
    let mut status = None;
    let code = unsafe {
        node_boundary("store_status", handle, |live| {
            status = Some(require_node(live)?.0.store_status()?);
            Ok(())
        })
    };
    status.ok_or(code)
}

/// Rust-only CLI status diagnostic; not part of the public C ABI.
///
/// # Safety
/// Pass a live node handle and serialize access to it.
pub unsafe fn outbound_transfers(handle: *mut AgNode) -> Result<usize, AgResult> {
    let mut count = 0;
    let code = unsafe {
        node_boundary("outbound_transfers", handle, |live| {
            let (node, _) = require_node(live)?;
            count = node.outbound_transfers()?;
            Ok(())
        })
    };
    if code == crate::AG_OK {
        Ok(count)
    } else {
        Err(code)
    }
}

/// Rust-only keyed publication for the CLI. Returns an exact durable result
/// or full, leaving unrelated outputs queued for normal delivery.
///
/// # Safety
/// Pass a live node handle and serialize access to it.
pub unsafe fn publish_keyed(
    handle: *mut AgNode,
    conv_id: [u8; 32],
    key: u64,
    bytes: Vec<u8>,
) -> Result<PublishOutcome, AgResult> {
    let mut outcome = None;
    let code = unsafe {
        node_boundary("publish_keyed", handle, |live| {
            outcome = Some(require_node(live)?.0.publish_keyed(conv_id, key, bytes)?);
            Ok(())
        })
    };
    outcome.ok_or(code)
}

/// Persist airplane mode (0 or 1). On entry to airplane, close all UDP sockets.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_set_airplane(handle: *mut AgNode, on: u8) -> AgResult {
    unsafe {
        node_boundary("ag_set_airplane", handle, |live| {
            let (node, _) = require_node(live)?;
            node.set_airplane(flag("on", on)?)?;
            Ok(())
        })
    }
}

/// Drive network/calendar processing and return one event, or `AG_NO_EVENT`.
/// Non-success leaves `out` null. Release with `ag_event_free`, never `free`.
///
/// # Safety
/// Pass a live, exclusively used handle and a disjoint aligned writable `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_poll_event(
    handle: *mut AgNode,
    wait_ms: u32,
    out: *mut *const AgEvent,
) -> AgResult {
    unsafe {
        node_boundary("ag_poll_event", handle, |live| {
            let out = output(out)?;
            out.write(ptr::null());
            let (node, ring_family) = require_node(live)?;
            let budget = Duration::from_millis(u64::from(wait_ms));
            let start = std::time::Instant::now();
            let event = loop {
                let event = node.poll_output(budget.saturating_sub(start.elapsed()))?;
                if matches!(
                    &event,
                    Some(Output::Observation(Trace::Policy(
                        PolicyObservation::PrimaryAccepted { .. }
                            | PolicyObservation::PrimaryHeld { .. }
                    )))
                ) {
                    continue;
                }
                if !matches!(
                    &event,
                    Some(Output::Event(row))
                        if matches!(&row.event, airgraph_transport::NodeEvent::KnockReceived { .. }
                            | airgraph_transport::NodeEvent::KnockQueued { .. }
                            | airgraph_transport::NodeEvent::AcceptanceCandidate { .. }
                            | airgraph_transport::NodeEvent::ConversationChanged(_)
                            | airgraph_transport::NodeEvent::ConversationStates(_)
                            | airgraph_transport::NodeEvent::NoContact)
                ) {
                    break event;
                }
            };
            let Some(event) = event else {
                return Err(Failure::new(AG_NO_EVENT, "no event available"));
            };
            let view = match event {
                Output::Event(event) => own_event(event, ring_family)?,
                Output::Observation(trace) => own_trace(trace)?,
                Output::PollWarning(warning) => own_warning(warning)?,
                Output::TransferAdmission(admission) => own_transfer_admission(*admission)?,
            };
            out.write(view);
            Ok(())
        })
    }
}

/// Enable opt-in diagnostics on this handle. Status emits durable state facts.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_enable_trace(handle: *mut AgNode) -> AgResult {
    unsafe {
        node_boundary("ag_enable_trace", handle, |live| {
            require_node(live)?.0.enable_observations()?;
            Ok(())
        })
    }
}

/// Acknowledge the 32-byte entry id after committing it to app-owned storage.
///
/// # Safety
/// Pass a live, exclusively used handle and an initialized, non-aliasing slice
/// valid during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_ack_entry(handle: *mut AgNode, entry_id: AgBytes) -> AgResult {
    unsafe {
        node_boundary("ag_ack_entry", handle, |live| {
            let (node, _) = require_node(live)?;
            node.acknowledge(digest("entry id", entry_id)?)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_not_native_sockaddr_layouts() {
        for address in ["192.0.2.1:1700", "[2001:db8::1]:1700"] {
            let address = address.parse().unwrap();
            assert_eq!(AgAddress::from_socket(address).socket(), Ok(Some(address)));
        }
        let mut ipv4 = AgAddress::from_socket("192.0.2.1:1700".parse().unwrap());
        assert_eq!(&ipv4.bytes[..4], &[192, 0, 2, 1]);
        ipv4.bytes[15] = 1;
        assert!(ipv4.socket().is_err());
        assert_eq!(AgAddress::default().socket(), Ok(None));
    }
}
