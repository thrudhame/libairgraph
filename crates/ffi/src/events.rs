//! Owned C events; no consumer sees Rust storage layouts.

use crate::{AG_INTERNAL_ERROR, AG_OK, AgAddress, AgBytes, AgResult, boundary};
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
}

#[repr(C)]
struct EventAllocation {
    // First field so the stable view has the same address as the allocation.
    view: AgEvent,
    data: Box<[u8]>,
}

fn encode_event(event: OwnedEvent, ring_family: u8) -> (AgEvent, Vec<u8>) {
    let mut view = AgEvent {
        command_id: event.command.map_or(u64::MAX, |id| id.0),
        ..AgEvent::default()
    };
    let mut data = Vec::new();
    match event.event {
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
        }
        NodeEvent::ContentPlaced {
            entry_id,
            blob_id,
            position,
        } => {
            view.kind = AG_CONTENT_PLACED;
            view.id = entry_id;
            view.blob_id = blob_id;
            (view.position_epoch, view.position_counter) = (position.epoch, position.counter);
        }
        NodeEvent::Message {
            entry_id,
            position,
            payload,
        } => {
            view.kind = AG_MESSAGE;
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
        NodeEvent::ContentFlagged { author_cert } => {
            view.kind = AG_CONTENT_FLAGGED;
            view.id = author_cert;
        }
        NodeEvent::CensusPressure {
            cohort,
            weighted_sum,
            shelf_keys,
        } => {
            view.kind = AG_CENSUS_PRESSURE;
            view.cohort = cohort;
            view.count = shelf_keys as u64;
            data = weighted_sum;
        }
    }
    (view, data)
}

fn allocate_event(mut view: AgEvent, data: Vec<u8>) -> Result<*const AgEvent, AgResult> {
    let data = data.into_boxed_slice();
    view.payload = AgBytes {
        data: if data.is_empty() {
            ptr::null()
        } else {
            data.as_ptr()
        },
        len: u32::try_from(data.len()).map_err(|_| AG_INTERNAL_ERROR)?,
    };
    Ok(Box::into_raw(Box::new(EventAllocation { view, data })).cast())
}

pub(crate) fn own_event(event: OwnedEvent, ring_family: u8) -> Result<*const AgEvent, AgResult> {
    let (view, data) = encode_event(event, ring_family);
    allocate_event(view, data)
}

/// Release the event and payload together. Null is a no-op.
///
/// # Safety
/// Pass null or the unique pointer returned by `ag_poll_event` once. Do not
/// retain or access this event or any payload view after releasing it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_event_free(event: *const AgEvent) {
    let _ = boundary(|| {
        if !event.is_null() {
            unsafe { drop(Box::from_raw(event.cast_mut().cast::<EventAllocation>())) };
        }
        Ok(AG_OK)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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
