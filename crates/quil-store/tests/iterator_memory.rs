//! A store iterator copies what its caller reads, not its whole range: a
//! caller reading a few entries of a large range takes heap for those
//! alone. The allocations of this test's own thread are counted, so other
//! threads of the process do not move the measure.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use quil_store::RocksDb;
use quil_types::store::KvDb;

struct CountingAllocator;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn account(delta: isize) {
    let _ = LIVE.try_with(|live| {
        live.set(live.get() + delta);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
    });
}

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
        unsafe { System.dealloc(ptr, layout) };
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, size) };
        if !new.is_null() {
            account(size as isize - layout.size() as isize);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// `f`'s value and the most heap this thread held above its start while
/// `f` ran.
fn measured<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(base));
    let value = f();
    (value, (PEAK.with(Cell::get) - base).max(0) as usize)
}

/// Entries of the range, each of a staged witness coin's size.
const ENTRIES: usize = 2_000;
const VALUE_BYTES: usize = 14_048;
/// Heap a read of a few entries stays within: the range is 28 MB.
const BOUND: usize = 1 << 20;

fn key(i: usize) -> Vec<u8> {
    format!("e557/{i:06}").into_bytes()
}

#[test]
fn reading_a_few_entries_of_a_large_range_copies_those_alone() {
    let rocks = RocksDb::open_in_memory().unwrap();
    let db: &dyn KvDb = &rocks;
    for i in 0..ENTRIES {
        db.set(&key(i), &vec![i as u8; VALUE_BYTES]).unwrap();
    }
    let (lower, upper) = (b"e557/".as_slice(), b"e5570".as_slice());
    let range = ENTRIES * VALUE_BYTES;

    let (first, peak) = measured(|| {
        let mut iter = db.new_iter(lower, upper).unwrap();
        assert!(iter.first());
        (iter.key().to_vec(), iter.value().len())
    });
    assert_eq!(first, (key(0), VALUE_BYTES));
    assert!(
        peak < BOUND,
        "LAZY-FIRST: reading 1 of {ENTRIES} entries took {peak} bytes of heap; the range is {range}"
    );

    let (read, peak) = measured(|| {
        let mut iter = db.new_iter(lower, upper).unwrap();
        let mut keys = Vec::new();
        let mut valid = iter.seek_ge(&key(ENTRIES / 2));
        while valid && keys.len() < 8 {
            keys.push(iter.key().to_vec());
            valid = iter.next();
        }
        keys
    });
    let expected: Vec<_> = (ENTRIES / 2..ENTRIES / 2 + 8).map(key).collect();
    assert_eq!(read, expected);
    assert!(
        peak < BOUND,
        "LAZY-SEEK: reading 8 of {ENTRIES} entries after a seek took {peak} bytes of heap; the range is {range}"
    );
}
