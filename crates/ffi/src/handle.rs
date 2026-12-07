//! C pointer validation and translation into the synchronous transport facade.

use crate::{
    AG_INVALID_INPUT, AG_NO_EVENT, AG_NODE_ERROR, AG_OK, AG_STORE_ERROR, AG_WORKER_ERROR, AgBytes,
    AgEvent, AgResult, boundary,
    events::{own_event, own_trace},
};
use airgraph_transport::blocking::{
    BlockingError, BlockingNode, BlockingOptions, BlockingRing, ReaderLevers,
};
use airgraph_transport::driver::Output;
use airgraph_transport::{DriverError, NodeStatus};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::{mem, ptr, slice, time::Duration};

/// Owned opaque handle. One caller at a time, including poll, stop and free.
pub struct AgNode {
    node: BlockingNode,
    ring_family: u8,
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
    fn socket(self) -> Result<Option<SocketAddr>, AgResult> {
        if self == Self::default() {
            return Ok(None);
        }
        if self.reserved != 0 || self.port == 0 {
            return Err(AG_INVALID_INPUT);
        }
        let address = match self.family {
            4 if self.bytes[4..] == [0; 12] => IpAddr::V4(Ipv4Addr::new(
                self.bytes[0],
                self.bytes[1],
                self.bytes[2],
                self.bytes[3],
            )),
            6 => IpAddr::V6(Ipv6Addr::from(self.bytes)),
            _ => return Err(AG_INVALID_INPUT),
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

fn flag(value: u8) -> Result<bool, AgResult> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(AG_INVALID_INPUT),
    }
}

// Pointer provenance, allocation bounds, non-aliasing and initialization are
// the caller's obligations. Only representation and null checks are possible.
unsafe fn copy_array<T: Copy>(data: *const T, count: u32) -> Result<Vec<T>, AgResult> {
    let count = usize::try_from(count).map_err(|_| AG_INVALID_INPUT)?;
    if count == 0 {
        return Ok(Vec::new());
    }
    if data.is_null() || !data.is_aligned() || count > isize::MAX as usize / mem::size_of::<T>() {
        return Err(AG_INVALID_INPUT);
    }
    Ok(unsafe { slice::from_raw_parts(data, count) }.to_vec())
}

unsafe fn options(raw: AgNodeOptions) -> Result<BlockingOptions, AgResult> {
    if raw.reserved != 0 {
        return Err(AG_INVALID_INPUT);
    }
    let create = flag(raw.create)?;
    let levers = ReaderLevers {
        ask_while_discovering: flag(raw.ask_while_discovering)?,
        withhold: flag(raw.withhold)?,
    };
    let path = String::from_utf8(unsafe { copy_array(raw.state_path.data, raw.state_path.len) }?)
        .map_err(|_| AG_INVALID_INPUT)?;
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(AG_INVALID_INPUT);
    }
    let seeds = unsafe { copy_array(raw.seeds, raw.seed_count) }?
        .into_iter()
        .map(|seed| seed.socket()?.ok_or(AG_INVALID_INPUT))
        .collect::<Result<Vec<_>, _>>()?;
    let ring = match raw.bind.socket()? {
        Some(bind) => Some(BlockingRing { bind, seeds }),
        None if seeds.is_empty() => None,
        None => return Err(AG_INVALID_INPUT),
    };
    Ok(BlockingOptions {
        path: PathBuf::from(path),
        create,
        ring,
        levers,
        read_depth: raw.read_depth,
        minimum_depth: raw.minimum_depth,
    })
}

fn result_code(error: BlockingError) -> AgResult {
    match error {
        BlockingError::InvalidInput => AG_INVALID_INPUT,
        BlockingError::Node(DriverError::Store(_)) => AG_STORE_ERROR,
        BlockingError::Node(_) => AG_NODE_ERROR,
        BlockingError::WorkerIo(_) | BlockingError::WorkerStopped => AG_WORKER_ERROR,
    }
}

fn output<T>(value: *mut T) -> Result<*mut T, AgResult> {
    if value.is_null() || !value.is_aligned() {
        return Err(AG_INVALID_INPUT);
    }
    Ok(value)
}

unsafe fn node_call<T>(
    handle: *mut AgNode,
    run: impl FnOnce(&mut BlockingNode) -> Result<T, BlockingError>,
) -> Result<T, AgResult> {
    let handle = output(handle)?;
    run(&mut unsafe { &mut *handle }.node).map_err(result_code)
}

unsafe fn digest(bytes: AgBytes) -> Result<[u8; 32], AgResult> {
    if bytes.len != 32 {
        return Err(AG_INVALID_INPUT);
    }
    unsafe { copy_array(bytes.data, bytes.len) }?
        .try_into()
        .map_err(|_| AG_INVALID_INPUT)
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
    boundary(|| {
        let out = output(out)?;
        unsafe { out.write(ptr::null_mut()) };
        if options_in.is_null() || !options_in.is_aligned() {
            return Err(AG_INVALID_INPUT);
        }
        let raw = unsafe { options_in.read() };
        let options = unsafe { options(raw) }?;
        let node = BlockingNode::open(options).map_err(result_code)?;
        unsafe {
            out.write(Box::into_raw(Box::new(AgNode {
                node,
                ring_family: raw.bind.family,
            })))
        };
        Ok(AG_OK)
    })
}

/// Start or recover the node; poll for readiness. Does not clear airplane mode.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_start(handle: *mut AgNode) -> AgResult {
    boundary(|| {
        unsafe { node_call(handle, BlockingNode::start) }?;
        Ok(AG_OK)
    })
}

/// Write a local status snapshot. Failure leaves `out` unchanged.
///
/// # Safety
/// Pass a live, exclusively used handle and a disjoint aligned writable `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_status(handle: *mut AgNode, out: *mut AgNodeStatus) -> AgResult {
    boundary(|| {
        let out = output(out)?;
        let status = unsafe { node_call(handle, BlockingNode::status) }?;
        unsafe { out.write(status_from(status)) };
        Ok(AG_OK)
    })
}

/// Stop and close sockets. The handle is still owned until `ag_node_free`.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_stop(handle: *mut AgNode) -> AgResult {
    boundary(|| {
        unsafe { node_call(handle, BlockingNode::stop) }?;
        Ok(AG_OK)
    })
}

/// Release the handle and its store. Null is a no-op; not an implicit Stop.
///
/// # Safety
/// Pass null or the unique live pointer from `ag_node_open` once. Do not
/// call concurrently with any other operation on the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_node_free(handle: *mut AgNode) {
    let _ = boundary(|| {
        if !handle.is_null() {
            unsafe { drop(Box::from_raw(handle)) };
        }
        Ok(AG_OK)
    });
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
    boundary(|| {
        let author = unsafe { digest(author_fingerprint) }?;
        let bytes = unsafe { copy_array(bundle.data, bundle.len) }?;
        unsafe { node_call(handle, move |node| node.import_bundle(bytes, author)) }?;
        Ok(AG_OK)
    })
}

/// Copy and submit content. Success is not placement; poll for ContentPlaced.
///
/// # Safety
/// Pass a live exclusively used handle and an initialized non-aliasing input
/// slice valid during the call. No referenced input storage is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_publish(handle: *mut AgNode, payload: AgBytes) -> AgResult {
    boundary(|| {
        let bytes = unsafe { copy_array(payload.data, payload.len) }?;
        unsafe { node_call(handle, move |node| node.publish(bytes)) }?;
        Ok(AG_OK)
    })
}

/// Persist airplane mode (0 or 1). On entry to airplane, close all UDP sockets.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_set_airplane(handle: *mut AgNode, on: u8) -> AgResult {
    boundary(|| {
        let on = flag(on)?;
        unsafe { node_call(handle, move |node| node.set_airplane(on)) }?;
        Ok(AG_OK)
    })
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
    boundary(|| {
        let out = output(out)?;
        unsafe { out.write(ptr::null()) };
        let handle = unsafe { &mut *output(handle)? };
        let event = handle
            .node
            .poll_output(Duration::from_millis(u64::from(wait_ms)))
            .map_err(result_code)?;
        let Some(event) = event else {
            return Ok(AG_NO_EVENT);
        };
        let view = match event {
            Output::Event(event) => own_event(event, handle.ring_family)?,
            Output::Observation(trace) => own_trace(trace)?,
        };
        unsafe { out.write(view) };
        Ok(AG_OK)
    })
}

/// Enable opt-in diagnostics on this handle. Status emits durable state facts.
///
/// # Safety
/// Pass a live handle and serialize all access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_enable_trace(handle: *mut AgNode) -> AgResult {
    boundary(|| {
        unsafe { node_call(handle, BlockingNode::enable_observations) }?;
        Ok(AG_OK)
    })
}

/// Acknowledge the 32-byte entry id after committing it to app-owned storage.
///
/// # Safety
/// Pass a live, exclusively used handle and an initialized, non-aliasing slice
/// valid during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_ack_entry(handle: *mut AgNode, entry_id: AgBytes) -> AgResult {
    boundary(|| {
        let id = unsafe { digest(entry_id) }?;
        unsafe { node_call(handle, move |node| node.acknowledge(id)) }?;
        Ok(AG_OK)
    })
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
        assert_eq!(ipv4.socket(), Err(AG_INVALID_INPUT));
        assert_eq!(AgAddress::default().socket(), Ok(None));
    }
}
