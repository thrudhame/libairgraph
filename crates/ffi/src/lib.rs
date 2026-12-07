//! Unpublished C ABI. Layout and codes are independent of the wire version.

mod events;
mod handle;

pub use events::*;
pub use handle::*;

use std::panic::{AssertUnwindSafe, catch_unwind};

pub type AgResult = u32;
pub const AG_OK: AgResult = 0;
pub const AG_NO_EVENT: AgResult = 1;
pub const AG_INVALID_INPUT: AgResult = 2;
pub const AG_STORE_ERROR: AgResult = 3;
pub const AG_NODE_ERROR: AgResult = 4;
pub const AG_WORKER_ERROR: AgResult = 5;
pub const AG_INTERNAL_ERROR: AgResult = 6;

/// An input slice (borrowed for the call) or an output event's borrowed view.
/// Zero length permits null. Nonzero length requires initialized readable memory.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AgBytes {
    pub data: *const u8,
    pub len: u32,
}

impl Default for AgBytes {
    fn default() -> Self {
        Self {
            data: std::ptr::null(),
            len: 0,
        }
    }
}

fn boundary(run: impl FnOnce() -> Result<AgResult, AgResult>) -> AgResult {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(Ok(code) | Err(code)) => code,
        Err(panic) => {
            // A caller must never see a second panic from a panic payload's Drop.
            std::mem::forget(panic);
            AG_INTERNAL_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panics_do_not_cross_result_boundary() {
        assert_eq!(boundary(|| panic!("boundary probe")), AG_INTERNAL_ERROR);
        assert_eq!(boundary(|| Err(AG_INVALID_INPUT)), AG_INVALID_INPUT);
        assert_eq!(boundary(|| Ok(AG_NO_EVENT)), AG_NO_EVENT);
    }
}
