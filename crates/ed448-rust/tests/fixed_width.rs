//! Signing is fixed-width: every signature makes the same allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use ed448_rust::{PrivateKey, SIG_LENGTH};

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call goes to the system allocator as it came; the counter
// is a thread-local without a destructor and allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        System.realloc(ptr, layout, size)
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

type Sign = fn(&PrivateKey, &[u8], Option<&[u8]>) -> ed448_rust::Result<[u8; SIG_LENGTH]>;

/// The fewest and the most allocations of one signature over 32 keys and 32
/// messages of one length.
fn allocations(sign: Sign) -> (u64, u64) {
    let (mut fewest, mut most) = (u64::MAX, 0);
    // What the first signature sets up once is not the signature's own.
    sign(&PrivateKey::from([1; 57]), &[1; 64], None).unwrap();
    for key in 0..32u8 {
        let key = PrivateKey::from([key.wrapping_mul(0x4d) ^ 0xa5; 57]);
        for message in 0..32u8 {
            let message = [message.wrapping_mul(0x35) ^ 0x1c; 64];
            let before = ALLOCATIONS.with(Cell::get);
            let signature = sign(&key, &message, None);
            let made = ALLOCATIONS.with(Cell::get) - before;
            signature.unwrap();
            fewest = fewest.min(made);
            most = most.max(made);
        }
    }
    (fewest, most)
}

#[test]
fn every_signature_makes_the_same_allocations() {
    let before = ALLOCATIONS.with(Cell::get);
    drop(std::hint::black_box(vec![0u8; 64]));
    assert!(
        ALLOCATIONS.with(Cell::get) > before,
        "setup: allocations are counted"
    );
    let ways: [(&str, Sign); 2] = [("sign", PrivateKey::sign), ("sign_ph", PrivateKey::sign_ph)];
    for (name, sign) in ways {
        let (fewest, most) = allocations(sign);
        assert_eq!(
            fewest, most,
            "{name}: signatures differ in their allocations"
        );
    }
}
