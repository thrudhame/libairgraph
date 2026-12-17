//! Test-only accounting of live nested allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

const RECORDS: usize = 1_000;

thread_local! {
    static LIVE_BYTES: Cell<Option<isize>> = const { Cell::new(None) };
}

struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn account(bytes: isize) {
    let _ = LIVE_BYTES.try_with(|live| {
        if let Some(total) = live.get() {
            live.set(Some(total.wrapping_add(bytes)));
        }
    });
}

// SAFETY: Allocation and deallocation are forwarded to System with the
// original layout. Thread-local accounting does not allocate or unwind.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            account(layout.size() as isize);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        account(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn retained_bytes<T>(make: impl Fn(usize) -> T) -> usize {
    // Allocate the outer container first; count only live nested storage.
    let mut records = Vec::with_capacity(RECORDS);
    LIVE_BYTES.set(Some(0));
    for index in 0..RECORDS {
        records.push(make(index));
    }
    std::hint::black_box(&records);
    let bytes = LIVE_BYTES.take().unwrap();
    usize::try_from(bytes).unwrap()
}

#[test]
fn ordinary_receives_use_compact_nested_allocations() {
    let reader = retained_bytes(crate::receiver::ordinary_receive_collections);
    let piece = retained_bytes(crate::piece_history::ordinary_receive_collections);
    let process = retained_bytes(crate::recovery::ordinary_receive_collections);
    let total = reader + piece + process;
    assert_eq!(total % RECORDS, 0);
    eprintln!(
        "nested bytes per receive: Reader {}, PieceHistory {}, ProcessProof {}, total {}",
        reader / RECORDS,
        piece / RECORDS,
        process / RECORDS,
        total / RECORDS,
    );
    assert!(
        total <= 1_024 * RECORDS,
        "1000 ordinary receives retained {total} nested bytes"
    );
}
