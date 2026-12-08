//! Unpublished C ABI. Layout and codes are independent of the wire version.

mod events;
mod handle;
mod session_slots;

pub use events::*;
pub use handle::*;
pub use session_slots::*;

use std::cell::RefCell;
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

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

type Diagnostic = Option<CString>;

thread_local! {
    static THREAD_ERROR: RefCell<Diagnostic> = const { RefCell::new(None) };
}

#[derive(Debug)]
struct Failure {
    code: AgResult,
    detail: String,
}

impl Failure {
    fn new(code: AgResult, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    fn invalid(detail: impl Into<String>) -> Self {
        Self::new(AG_INVALID_INPUT, detail)
    }
}

fn contained<T>(run: impl FnOnce() -> T) -> Result<T, Failure> {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(result) => Ok(result),
        Err(panic) => {
            // A caller must never see a second panic from a panic payload's Drop.
            std::mem::forget(panic);
            Err(Failure::new(AG_INTERNAL_ERROR, "internal panic"))
        }
    }
}

fn finish(operation: &str, slot: Option<&mut Diagnostic>, result: Result<(), Failure>) -> AgResult {
    let (code, diagnostic) = match result {
        Ok(()) => (AG_OK, None),
        Err(failure) => {
            let text = format!("{operation}: {}", failure.detail).replace('\0', "\\0");
            (
                failure.code,
                Some(CString::new(text).expect("NULs escaped")),
            )
        }
    };
    if let Some(slot) = slot {
        *slot = diagnostic;
    } else {
        let _ = THREAD_ERROR.try_with(|slot| *slot.borrow_mut() = diagnostic);
    }
    code
}

fn boundary(
    operation: &str,
    slot: Option<&mut Diagnostic>,
    run: impl FnOnce() -> Result<(), Failure>,
) -> AgResult {
    finish(operation, slot, contained(run).and_then(|result| result))
}

fn release(operation: &str, run: impl FnOnce()) {
    // There is no live owner if a destructor panics. A successful void
    // release is not a result call and leaves diagnostics alone.
    if let Err(failure) = contained(run) {
        finish(operation, None, Err(failure));
    }
}

fn diagnostic_ptr(slot: &Diagnostic) -> *const c_char {
    slot.as_ref().map_or(ptr::null(), |text| text.as_ptr())
}

fn thread_diagnostic() -> *const c_char {
    THREAD_ERROR
        .try_with(|slot| diagnostic_ptr(&slot.borrow()))
        .unwrap_or(ptr::null())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panics_do_not_cross_result_boundary() {
        let mut slot = None;
        assert_eq!(
            boundary("probe", Some(&mut slot), || panic!("untrusted value")),
            AG_INTERNAL_ERROR
        );
        assert_eq!(
            slot.as_ref().unwrap().to_str().unwrap(),
            "probe: internal panic"
        );
        assert_eq!(
            boundary("probe", Some(&mut slot), || Err(Failure::invalid(
                "bad input"
            ))),
            AG_INVALID_INPUT
        );
        assert_eq!(slot.as_ref().unwrap().to_str().unwrap(), "probe: bad input");
        assert_eq!(boundary("probe", Some(&mut slot), || Ok(())), AG_OK);
        assert!(slot.is_none());
    }
}
