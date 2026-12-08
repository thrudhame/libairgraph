//! Typed, owned C diagnostics for the mover slot tables.

use crate::{AG_INTERNAL_ERROR, AgAddress, Failure};
use airgraph_transport::trace::{AddressFamily, RingKey};
use airgraph_transport::udp::{SessionSlot, SessionSlotState, SessionSlotsSnapshot};
use std::ptr;

pub const AG_SLOT_HELLO: u8 = 1;
pub const AG_SLOT_CONFIRM: u8 = 2;
pub const AG_SLOT_PREFERRED: u8 = 4;
pub const AG_SLOT_PROVEN: u8 = 8;
pub const AG_SLOT_CANDIDATE: u8 = 16;
pub const AG_SLOT_DRAINING: u8 = 32;
pub const AG_SLOT_UNOWNED: u8 = 64;

/// Read-only slot. Roles are an AG_SLOT_* bitmask. HELLO and CONFIRM are
/// exclusive handshake reservation phases. PROVEN denotes the responder's
/// proven anchor. DRAINING means marked for drain, not necessarily reclaimable.
/// UNOWNED means neither anchored nor marked to drain; work can still pin it.
/// Age is monotonic, in whole milliseconds since handshake or key creation.
#[repr(C)]
pub struct AgSessionSlot {
    pub id: [u8; 16],
    pub pointer: AgAddress,
    pub age_ms: u64,
    pub roles: u8,
}

/// Read-only mover view. The slots array has `occupied` entries (null when
/// empty). `generation` is meaningful only when `has_generation` is 1.
#[repr(C)]
pub struct AgMoverSessionSlots {
    pub slots: *const AgSessionSlot,
    pub occupied: u32,
    pub limit: u32,
    pub connection_id: u64,
    pub generation: u64,
    pub ring_family: u8,
    pub has_generation: u8,
}

/// Read-only snapshot. The movers array has `mover_count` entries (null when
/// empty). A status snapshot is owned until `ag_session_slots_free`; a trace
/// snapshot is borrowed until `ag_event_free`. Neither depends on node life.
#[repr(C)]
pub struct AgSessionSlots {
    pub movers: *const AgMoverSessionSlots,
    pub mover_count: u32,
}

#[repr(C)]
pub(crate) struct SessionSlotsAllocation {
    // First field so the status view and owned allocation share an address.
    pub(crate) view: AgSessionSlots,
    _movers: Box<[AgMoverSessionSlots]>,
    _slots: Vec<Box<[AgSessionSlot]>>,
}

impl From<SessionSlot> for AgSessionSlot {
    fn from(slot: SessionSlot) -> Self {
        let roles = match slot.state {
            SessionSlotState::Hello => AG_SLOT_HELLO,
            SessionSlotState::Confirm => AG_SLOT_CONFIRM,
            SessionSlotState::Established {
                preferred,
                proven,
                candidate,
                draining,
            } => {
                let mut roles = 0;
                for (set, role) in [
                    (preferred, AG_SLOT_PREFERRED),
                    (proven, AG_SLOT_PROVEN),
                    (candidate, AG_SLOT_CANDIDATE),
                    (draining, AG_SLOT_DRAINING),
                ] {
                    if set {
                        roles |= role;
                    }
                }
                if roles == 0 { AG_SLOT_UNOWNED } else { roles }
            }
        };
        Self {
            id: slot.id,
            pointer: AgAddress::from_socket(slot.pointer),
            age_ms: u64::try_from(slot.age.as_millis()).unwrap_or(u64::MAX),
            roles,
        }
    }
}

fn abi_count(count: usize) -> Result<u32, Failure> {
    u32::try_from(count).map_err(|_| {
        Failure::new(
            AG_INTERNAL_ERROR,
            "session slot count exceeds the ABI limit",
        )
    })
}

fn view_ptr<T>(items: &[T]) -> *const T {
    if items.is_empty() {
        ptr::null()
    } else {
        items.as_ptr()
    }
}

impl SessionSlotsAllocation {
    pub(crate) fn new(
        snapshots: impl IntoIterator<Item = (RingKey, SessionSlotsSnapshot)>,
    ) -> Result<Self, Failure> {
        let mut movers = Vec::new();
        let mut slots = Vec::new();
        for (ring, snapshot) in snapshots {
            let entries: Box<[_]> = snapshot
                .slots
                .into_iter()
                .map(AgSessionSlot::from)
                .collect();
            movers.push(AgMoverSessionSlots {
                slots: view_ptr(&entries),
                occupied: abi_count(entries.len())?,
                limit: abi_count(snapshot.limit)?,
                connection_id: ring.connection.0,
                generation: snapshot.context.map_or(0, |ctx| ctx.generation.0),
                ring_family: match ring.family {
                    AddressFamily::Ipv4 => 4,
                    AddressFamily::Ipv6 => 6,
                },
                has_generation: u8::from(snapshot.context.is_some()),
            });
            slots.push(entries);
        }
        let movers = movers.into_boxed_slice();
        Ok(Self {
            view: AgSessionSlots {
                movers: view_ptr(&movers),
                mover_count: abi_count(movers.len())?,
            },
            _movers: movers,
            _slots: slots,
        })
    }
}

/// Release an owned status snapshot; null is a no-op.
///
/// # Safety
/// Pass null or the unique pointer returned by `ag_node_session_slots` once.
/// Do not pass a snapshot borrowed from an event or access any view after free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ag_session_slots_free(snapshot: *const AgSessionSlots) {
    crate::release("ag_session_slots_free", || {
        if !snapshot.is_null() {
            unsafe {
                drop(Box::from_raw(
                    snapshot.cast_mut().cast::<SessionSlotsAllocation>(),
                ))
            };
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn session_slot_abi_preserves_roles_pointer_and_monotonic_age() {
        let mut slot = SessionSlot {
            id: [0x43; 16],
            pointer: "[::1]:1700".parse().unwrap(),
            state: SessionSlotState::Established {
                preferred: true,
                proven: true,
                candidate: false,
                draining: true,
            },
            age: Duration::from_micros(2800),
        };
        let converted = AgSessionSlot::from(slot);
        assert_eq!(converted.id, slot.id);
        assert_eq!(
            (converted.pointer.family, converted.pointer.port),
            (6, 1700)
        );
        assert_eq!(converted.age_ms, 2);
        assert_eq!(
            converted.roles,
            AG_SLOT_PREFERRED | AG_SLOT_PROVEN | AG_SLOT_DRAINING
        );
        slot.state = SessionSlotState::Established {
            preferred: false,
            proven: false,
            candidate: false,
            draining: false,
        };
        assert_eq!(AgSessionSlot::from(slot).roles, AG_SLOT_UNOWNED);
    }
}
