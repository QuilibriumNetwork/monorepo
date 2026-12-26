//! What the prover registry holds per row of its shard. A regular node holds
//! millions of rows, nearly all of them rewards and records no registry pass
//! reads; each once took the space of a decoded allocation. One test keeps
//! the allocator's count to itself.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;

use quil_execution::global_intrinsic::materialize::{
    create_allocation_vertex_tree, create_leaf_root_vertex_tree, create_prover_vertex_tree,
    set_reward_balance,
};
use quil_execution::global_intrinsic::storage_seat::Seat;
use quil_execution::prover_registry::{vertex_tree_to_blob, InMemoryProverRegistry};
use quil_store::{RocksDb, RocksHypergraphStore};
use quil_tries::VectorCommitmentTree;
use quil_types::store::HypergraphStore;

struct CountingAllocator;
static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const ROWS: u64 = 20_000;
/// 1,000 MB over the 2.83 million rows a regular node holds.
const MAX_BYTES_PER_ROW: usize = 353;

fn address(n: u64) -> [u8; 32] {
    let mut address = [0u8; 32];
    for (word, chunk) in address.chunks_mut(8).enumerate() {
        let mixed = (n * 4 + word as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        chunk.copy_from_slice(&(mixed ^ (mixed >> 29)).to_be_bytes());
    }
    address
}

/// Of each thousand rows: one prover, four allocations, seven storage seats,
/// eighteen leaf roots; the rest rewards, untyped trees and undecodable bytes.
fn row(n: u64) -> Vec<u8> {
    let (seed, filter) = (n.to_be_bytes(), vec![(n / 1000) as u8; 33]);
    let tree = match n % 1000 {
        0 => create_prover_vertex_tree(&[(n / 1000) as u8; 585], n).unwrap(),
        1..=4 => create_allocation_vertex_tree(&address(n - n % 1000), &filter, n).unwrap(),
        5..=11 => {
            let mut seat = Seat::new(address(n), filter);
            seat.register(2, &[vec![1]], 10);
            seat.to_tree().unwrap()
        }
        12..=29 => {
            create_leaf_root_vertex_tree(&address(n), &filter, &[1], 2, &[3; 74], 9, 10).unwrap()
        }
        rest if rest % 3 == 0 => return seed.to_vec(),
        rest => {
            let mut tree = VectorCommitmentTree::new();
            if rest % 3 == 1 {
                set_reward_balance(&mut tree, &seed).unwrap();
            } else {
                tree.insert(&[0], &seed, &[], &num_bigint::BigInt::from(1))
                    .unwrap();
            }
            tree
        }
    };
    vertex_tree_to_blob(&tree)
}

#[test]
fn a_row_the_registry_does_not_read_costs_no_decoded_record() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(RocksHypergraphStore::new(
        RocksDb::open(dir.path()).unwrap().inner(),
    ));
    let shard = quil_store::encoding::prover_registry_shard();
    let txn = store.new_transaction(false).unwrap();
    for n in 0..ROWS {
        let mut vertex = shard.l2.to_vec();
        vertex.extend_from_slice(&address(n));
        let key =
            quil_store::encoding::hypergraph_vertex_data_key("vertex", "adds", &shard, &vertex);
        txn.set(&key, &row(n)).unwrap();
    }
    txn.commit().unwrap();

    let mut registry = InMemoryProverRegistry::new();
    // The first refresh also fills what the process keeps (schema tables).
    registry.refresh(store.as_ref()).unwrap();
    drop(std::mem::take(&mut registry));
    let before = LIVE.load(Ordering::Relaxed);
    registry.refresh(store.as_ref()).unwrap();
    let held = (LIVE.load(Ordering::Relaxed) - before) as usize;

    let thousands = (ROWS / 1000) as usize;
    assert_eq!(registry.provers_visited(), thousands);
    assert_eq!(registry.allocations_visited(), 4 * thousands);
    assert_eq!(registry.rewards_visited(), 323 * thousands);
    assert_eq!(registry.unknown_visited(), 323 * thousands);
    let per_row = held / ROWS as usize;
    println!("{ROWS} rows hold {held} bytes, {per_row} each");
    assert!(
        per_row < MAX_BYTES_PER_ROW,
        "a registry row holds {per_row} bytes, at most {MAX_BYTES_PER_ROW}"
    );
}
