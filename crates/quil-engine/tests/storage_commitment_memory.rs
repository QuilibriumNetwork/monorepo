//! What one frame's storage commitment (`storage_snapshot::commitment`)
//! allocates and returns, against the replica it opens. Every frame a seat
//! proposes computes one, for every seat at once, so it must hold a bounded
//! share of the replica (the cap and the subtrees it opens), not the replica.
//! One allocator-measuring test per binary run keeps the accounting isolated
//! (nextest runs each test in its own process).
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use quil_crypto::storage_proof::{
    opening_index, openings_root, MerkleTree, Node, Tree, CAP_HEIGHT, NODE_BYTES,
};
use quil_execution::global_intrinsic::leaf_id_bytes;
use quil_execution::global_intrinsic::storage_epoch_proof as epoch_proof;
use quil_store::replica_store::ReplicaStore;
use quil_types::consensus::{StorageSeatSlot, STORAGE_QUERIES_PER_LEAF};

struct CountingAllocator;
static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);
static MEASURING: AtomicBool = AtomicBool::new(false);

fn account(delta: isize) {
    let live = LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
    if MEASURING.load(Ordering::Relaxed) {
        PEAK.fetch_max(live, Ordering::Relaxed);
    }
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

/// `f`'s result and the most it held allocated above what was live before.
fn measured<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    MEASURING.store(true, Ordering::Relaxed);
    let value = f();
    MEASURING.store(false, Ordering::Relaxed);
    (value, (PEAK.load(Ordering::Relaxed) - base).max(0) as usize)
}

/// `n` canonical serialized nodes (every element below 2^30).
fn replica(n: usize, seed: u32) -> Vec<u8> {
    let mut nodes = vec![0u8; n * NODE_BYTES];
    let mut x = seed.wrapping_mul(0x9E37_79B9) | 1;
    for word in nodes.chunks_exact_mut(4) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        word.copy_from_slice(&(x >> 2).to_le_bytes());
    }
    nodes
}

/// The registration root a member registered `tree`'s replica with.
fn registration_root(tree: &MerkleTree) -> Vec<u8> {
    let mut root = vec![0u8; 2 * NODE_BYTES];
    root.extend_from_slice(&tree.commitment(Tree::Replica));
    root
}

const MEMBER: [u8; 32] = [0x5A; 32];
const FILTER: [u8; 35] = [0x3C; 35];

/// Count the raw input too: ownership should release it before the packed
/// replica is serialized. Check actual allocations, not just the estimate.
#[test]
fn owned_snapshot_encoding_reduces_the_measured_peak() {
    use quil_crypto::{storage_hash, storage_proof};
    let n = 1 << 18;
    let raw = vec![17u8; n * storage_hash::DATA_BYTES_PER_NODE];
    let labels = vec![storage_hash::ZERO; n];
    let encode = |owned: bool| {
        let input = raw.clone();
        if owned {
            storage_proof::encode_owned_with_labels(input, n as u64, &labels, [0; 32])
        } else {
            storage_proof::encode_with_labels(&input, n as u64, &labels, [0; 32])
        }
        .unwrap()
    };
    // Initialize Rayon and lazy hash tables before counting either path.
    drop(encode(false));
    let (borrowed, before) = measured(|| encode(false));
    let (owned, after) = measured(|| encode(true));
    assert_eq!(owned.replica, borrowed.replica);
    assert_eq!(owned.registration_root(), borrowed.registration_root());
    assert!(
        before >= after + raw.len() / 2,
        "owned encode did not release its raw payload: borrowed peak {before}, owned {after}"
    );
    eprintln!(
        "snapshot encode peak: borrowed={before} owned={after} payload={}",
        raw.len()
    );
}

struct Leaf {
    leaf_id: Vec<u8>,
    nodes: Vec<u8>,
    tree: MerkleTree,
}

/// Leaves of the seat `slot` stores at `epoch`, put as `put` stores them.
fn seat(
    sizes: &[usize],
    epoch: u64,
    put: &dyn Fn(&Leaf, &[u8], &[u8]),
) -> (Vec<Leaf>, StorageSeatSlot) {
    let mut leaves = Vec::new();
    let mut prefixes = Vec::new();
    for (i, &n) in sizes.iter().enumerate() {
        let prefix = vec![i as u32 * 7, 3];
        let nodes = replica(n, i as u32 + 1);
        let tree = MerkleTree::from_nodes(&nodes).unwrap();
        let leaf = Leaf {
            leaf_id: leaf_id_bytes(&FILTER, &prefix),
            nodes,
            tree,
        };
        let cap = leaf.tree.cap(CAP_HEIGHT).to_bytes();
        put(&leaf, &cap, &registration_root(&leaf.tree));
        leaves.push(leaf);
        prefixes.push(prefix);
    }
    let slot = StorageSeatSlot {
        epoch,
        leaves: prefixes,
        registered_at: 900,
        sealed_at: Some(901),
        frames: 0,
        accumulator: [0; 32],
        chained: vec![],
        open: true,
    };
    (leaves, slot)
}

/// The root from whole trees, every path read off the full tree: what the
/// commitment must equal however it reads the replica.
fn reference_root(leaves: &[Leaf], epoch: u64, frame_number: u64, rho_n: &[u8]) -> [u8; 32] {
    let mut values: Vec<Node> = Vec::new();
    for leaf in leaves {
        let n = leaf.tree.n();
        for query in 0..STORAGE_QUERIES_PER_LEAF {
            let index = opening_index(rho_n, &leaf.leaf_id, epoch, &MEMBER, query, n);
            let at = index as usize * NODE_BYTES;
            values.push(leaf.nodes[at..at + NODE_BYTES].try_into().unwrap());
            // The whole tree's path verifies the value the root takes.
            assert!(quil_crypto::storage_proof::verify_path(
                Tree::Replica,
                n,
                &leaf.tree.commitment(Tree::Replica),
                index,
                &values[values.len() - 1],
                &leaf.tree.path(index),
            ));
        }
    }
    openings_root(frame_number, &values).unwrap()
}

/// The root by the epoch proof's own opening of whole replicas
/// (`frame_openings`), as a settlement recomputes it.
fn whole_replica_root(leaves: &[Leaf], epoch: u64, frame_number: u64, rho_n: &[u8]) -> [u8; 32] {
    let caps: Vec<_> = leaves
        .iter()
        .map(|leaf| leaf.tree.cap(CAP_HEIGHT))
        .collect();
    let held: Vec<_> = leaves
        .iter()
        .map(|leaf| epoch_proof::HeldLeaf {
            leaf_id: leaf.leaf_id.clone(),
            n: leaf.tree.n(),
            comm_r: leaf.tree.commitment(Tree::Replica),
        })
        .collect();
    let replicas: Vec<_> = leaves
        .iter()
        .zip(&caps)
        .map(|(leaf, cap)| epoch_proof::HeldReplica {
            replica: &leaf.nodes,
            cap,
        })
        .collect();
    let opened = epoch_proof::frame_openings(&MEMBER, epoch, &held, &replicas, rho_n).unwrap();
    epoch_proof::openings_root(frame_number, &opened).unwrap()
}

fn store() -> ReplicaStore {
    ReplicaStore::new(Arc::new(quil_store::RocksDb::open_in_memory().unwrap()))
}

/// The commitment's root is the one the whole replicas give, byte for
/// byte, for leaves of one cap subtree, several, and a short last one
/// (leaves an earlier build stored whole: `storage_commitment_legacy.rs`).
#[test]
fn a_frame_commitment_equals_the_whole_replica_root() {
    let epoch = 1400;
    let sizes = [3 * (1usize << CAP_HEIGHT) + 77, 5, 1 << CAP_HEIGHT];
    let current = store();
    let (leaves, slot) = seat(&sizes, epoch, &|leaf, cap, root| {
        current
            .put_hash(epoch, &leaf.leaf_id, &leaf.nodes, cap, root)
            .unwrap()
    });
    for (frame_number, rho_n) in [(77u64, [0x11u8; 32]), (78, [0x12; 32]), (79, [0x13; 32])] {
        let expected = reference_root(&leaves, epoch, frame_number, &rho_n);
        assert_eq!(
            whole_replica_root(&leaves, epoch, frame_number, &rho_n),
            expected
        );
        let root = quil_engine::storage_snapshot::commitment(
            &current,
            &MEMBER,
            &FILTER,
            &slot,
            frame_number,
            &rho_n,
        )
        .unwrap();
        assert_eq!(root, expected, "frame {frame_number}");
    }
}

/// A frame's commitment holds a bounded share of the replica: the cap and
/// the subtrees it opens. Before the chunked layout it copied the whole
/// replica twice (the store's read, then its decode).
#[test]
fn a_frame_commitment_allocates_a_bounded_share_of_the_replica() {
    let epoch = 1400;
    let n = 1usize << 18; // an 8 MiB replica
    let replicas = store();
    let (leaves, slot) = seat(&[n], epoch, &|leaf, cap, root| {
        replicas
            .put_hash(epoch, &leaf.leaf_id, &leaf.nodes, cap, root)
            .unwrap()
    });
    let cap_bytes = leaves[0].tree.cap(CAP_HEIGHT).to_bytes().len();
    let subtree_bytes = (1usize << CAP_HEIGHT) * NODE_BYTES;
    let replica_bytes = n * NODE_BYTES;
    let bound = 8 * (cap_bytes + subtree_bytes);
    for (frame_number, rho_n) in [(77u64, [0x21u8; 32]), (78, [0x22; 32])] {
        let (root, peak) = measured(|| {
            quil_engine::storage_snapshot::commitment(
                &replicas,
                &MEMBER,
                &FILTER,
                &slot,
                frame_number,
                &rho_n,
            )
            .unwrap()
        });
        println!(
            "frame={frame_number} replica_bytes={replica_bytes} cap_bytes={cap_bytes} \
             peak_bytes={peak} bound={bound}"
        );
        assert_eq!(root, reference_root(&leaves, epoch, frame_number, &rho_n));
        assert!(
            peak <= bound,
            "a commitment over a {replica_bytes}-byte replica allocated {peak} bytes at its \
             peak, beyond {bound} (8 x (cap {cap_bytes} + subtree {subtree_bytes}))"
        );
    }
}

/// GLOBAL's record of two frames `slot`'s member committed from its whole
/// replicas ([`reference_root`]): the frames chained, their accumulator,
/// the frames' beacons and roots.
fn chain_frames(leaves: &[Leaf], slot: &mut StorageSeatSlot) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let frames = [(40u64, [0x31u8; 32]), (47, [0x33; 32])];
    let roots: Vec<[u8; 32]> = frames
        .iter()
        .map(|(frame, rho_n)| reference_root(leaves, slot.epoch, *frame, rho_n))
        .collect();
    slot.frames = frames.len() as u64;
    slot.chained = frames
        .iter()
        .map(|(frame, _)| (*frame, frame + 290))
        .collect();
    slot.accumulator = quil_execution::global_intrinsic::storage_seat::chain(
        frames
            .iter()
            .zip(&roots)
            .map(|((frame, rho_n), root)| (*frame, &rho_n[..], root)),
    );
    (frames.iter().map(|(_, rho_n)| *rho_n).collect(), roots)
}

/// A settlement opens its held leaves where its frames' queries fall, from
/// a store reopened as after a restart: it holds less than one replica,
/// read whole (`replica_load_bytes`) or allocated. Before, it read every
/// held replica whole at once (a macOS node's settlement of 3.5 GiB of
/// replicas waited for that memory with no end).
#[test]
fn a_settlement_holds_less_than_one_replica() {
    let epoch = 1400;
    let n = 1usize << 18; // 8 MiB replicas
    let dir = tempfile::tempdir().unwrap();
    let open = || ReplicaStore::new(Arc::new(quil_store::RocksDb::open(dir.path()).unwrap()));
    let replicas = open();
    let (leaves, mut slot) = seat(&[n, n, n], epoch, &|leaf, cap, root| {
        replicas
            .put_hash(epoch, &leaf.leaf_id, &leaf.nodes, cap, root)
            .unwrap()
    });
    replicas
        .put_partition(epoch, &FILTER, &slot.leaves)
        .unwrap();
    replicas
        .put_leaf_nodes(epoch, &FILTER, &[n as u64; 3])
        .unwrap();
    let (beacons, roots) = chain_frames(&leaves, &mut slot);
    drop(replicas);
    let reopened = open();
    let replica_bytes = n * NODE_BYTES;
    quil_store::replica_store::replica_load_bytes();
    let (seat, peak) = measured(|| {
        quil_engine::storage_snapshot::prepare_member_seat(
            &reopened,
            &MEMBER,
            &FILTER,
            epoch,
            None,
            Some((&slot, &beacons)),
        )
    });
    let (_, loaded) = quil_store::replica_store::replica_load_bytes();
    let seat = seat.unwrap_or_else(|error| panic!("SETTLE-FAILED: {error}"));
    assert_eq!(
        seat.part.frames.iter().map(|f| f.root).collect::<Vec<_>>(),
        roots
    );
    println!(
        "settlement leaves={} replica_bytes={replica_bytes} loaded_peak={loaded} \
         alloc_peak={peak}",
        leaves.len()
    );
    assert!(
        (loaded as usize) < replica_bytes && peak < replica_bytes,
        "SETTLE-PEAK: a settlement of {} replicas of {replica_bytes} bytes held {loaded} bytes \
         of replicas read whole and allocated {peak} bytes at its peak: one replica or more",
        leaves.len()
    );
}

/// The value builds before the chunked layout stored a hash leaf as, under
/// `[STORAGE_REPLICA][epoch BE][leaf_id]` (`storage_commitment_legacy.rs`).
fn put_whole(db: &dyn quil_types::store::KvDb, epoch: u64, leaf: &Leaf, cap: &[u8], root: &[u8]) {
    let mut key = vec![quil_store::encoding::STORAGE_REPLICA];
    key.extend_from_slice(&epoch.to_be_bytes());
    key.extend_from_slice(&leaf.leaf_id);
    let mut value = vec![0xA5];
    value.extend_from_slice(&(cap.len() as u32).to_be_bytes());
    value.extend_from_slice(cap);
    value.extend_from_slice(&(root.len() as u32).to_be_bytes());
    value.extend_from_slice(root);
    value.extend_from_slice(&leaf.nodes);
    db.set(&key, &value).unwrap();
}

static CONVERSIONS: AtomicUsize = AtomicUsize::new(0);
static UNRESERVED: AtomicU64 = AtomicU64::new(0);

/// Each conversion of a leaf stored whole: the bytes it holds beyond what
/// the storage jobs reserved then.
fn conversion_probe(bytes: u64) {
    CONVERSIONS.fetch_add(1, Ordering::Relaxed);
    let held = quil_engine::storage_jobs::held_bytes();
    UNRESERVED.fetch_max(bytes.saturating_sub(held), Ordering::Relaxed);
}

/// Leaves an earlier build stored whole that no frame of this build opened
/// (it started once their epoch's frames were over): the settlement converts
/// them, reading each whole, one at a time and within memory it reserved,
/// then opens them as their frames committed. Their store is on disk and
/// flushed, as after an upgrade.
#[test]
fn a_settlement_reserves_converting_leaves_stored_whole() {
    quil_store::replica_store::on_whole_conversion(conversion_probe);
    let epoch = 1400;
    let n = 1usize << 18;
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (leaves, mut slot) = seat(&[n, n], epoch, &|leaf, cap, root| {
        put_whole(&*db, epoch, leaf, cap, root)
    });
    db.inner().flush().unwrap();
    replicas
        .put_partition(epoch, &FILTER, &slot.leaves)
        .unwrap();
    replicas
        .put_leaf_nodes(epoch, &FILTER, &[n as u64; 2])
        .unwrap();
    for leaf in &leaves {
        assert!(replicas.get(epoch, &leaf.leaf_id).unwrap().is_some());
    }
    let (beacons, roots) = chain_frames(&leaves, &mut slot);
    let replica_bytes = (n * NODE_BYTES) as u64;
    quil_store::replica_store::replica_load_bytes();
    let seat = quil_engine::storage_snapshot::prepare_member_seat(
        &replicas,
        &MEMBER,
        &FILTER,
        epoch,
        None,
        Some((&slot, &beacons)),
    )
    .unwrap_or_else(|error| panic!("CONVERT-SETTLE: settling leaves stored whole failed: {error}"));
    let (_, loaded) = quil_store::replica_store::replica_load_bytes();
    assert_eq!(
        seat.part.frames.iter().map(|f| f.root).collect::<Vec<_>>(),
        roots
    );
    let unreserved = UNRESERVED.load(Ordering::Relaxed);
    println!(
        "settlement converting leaves={} replica_bytes={replica_bytes} loaded_peak={loaded} \
         conversions={} unreserved={unreserved}",
        leaves.len(),
        CONVERSIONS.load(Ordering::Relaxed)
    );
    assert_eq!(CONVERSIONS.load(Ordering::Relaxed), leaves.len());
    for leaf in &leaves {
        assert!(replicas.get(epoch, &leaf.leaf_id).unwrap().is_none());
    }
    assert!(
        loaded < 2 * replica_bytes,
        "CONVERT-ONE: converting {} leaves held {loaded} bytes of replicas at once",
        leaves.len()
    );
    assert_eq!(
        unreserved, 0,
        "CONVERT-RESERVED: converting a leaf stored whole held {unreserved} bytes beyond the \
         storage jobs' reservations"
    );
}

/// Bytes this process has read from files so far (`rchar`, page-cache hits
/// included): RocksDB's buffers are not the counted allocator's.
#[cfg(target_os = "linux")]
fn bytes_read() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .ok()
        .and_then(|io| {
            io.lines()
                .find_map(|line| line.strip_prefix("rchar: ")?.trim().parse().ok())
        })
        .expect("/proc/self/io")
}

/// File bytes a lookup of the key an earlier build stored `leaf_id` whole
/// under reads.
#[cfg(target_os = "linux")]
fn read_by_whole_key(db: &dyn quil_types::store::KvDb, epoch: u64, leaf_id: &[u8]) -> u64 {
    let mut key = vec![quil_store::encoding::STORAGE_REPLICA];
    key.extend_from_slice(&epoch.to_be_bytes());
    key.extend_from_slice(leaf_id);
    let mut end = key.clone();
    end.push(0);
    let before = bytes_read();
    db.first_key_in(&key, &end).unwrap();
    bytes_read() - before
}

/// File bytes a settlement of `slot` reads that gets none of the memory it
/// asks for: its leaves are recorded larger than any host's memory, beside a
/// job holding some, until its window closes.
#[cfg(target_os = "linux")]
fn read_without_memory(replicas: &ReplicaStore, slot: &StorageSeatSlot) -> u64 {
    replicas
        .put_partition(slot.epoch, &FILTER, &slot.leaves)
        .unwrap();
    replicas
        .put_leaf_nodes(slot.epoch, &FILTER, &vec![1u64 << 45; slot.leaves.len()])
        .unwrap();
    let _job = quil_engine::storage_jobs::reserve(1);
    let (_, closed) = quil_execution::global_intrinsic::storage_seat::settlement_window(slot.epoch);
    quil_engine::storage_snapshot::note_global_frame(closed);
    let before = bytes_read();
    let settled = quil_engine::storage_snapshot::prepare_member_seat(
        replicas,
        &MEMBER,
        &FILTER,
        slot.epoch,
        None,
        Some((slot, &[])),
    );
    let read = bytes_read() - before;
    let Err(error) = settled else {
        panic!("a settlement given no memory was prepared");
    };
    let error = error.to_string();
    assert!(error.contains("gave up waiting for memory"), "{error}");
    read
}

/// Finding the leaves an earlier build stored whole reads none of them: on
/// disk each is one block, read whole by any lookup of its key, so a
/// settlement looks them up only within the memory it reserved.
#[cfg(target_os = "linux")]
#[test]
fn a_settlement_waiting_for_memory_reads_no_leaf_stored_whole() {
    let epoch = 1400;
    let n = 1usize << 18; // 8 MiB replicas
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (leaves, slot) = seat(&[n, n], epoch, &|leaf, cap, root| {
        put_whole(&*db, epoch, leaf, cap, root)
    });
    // Stored beside the leaves by those builds too. Its key sorts between
    // theirs and the store's `MIGRATION` key: without one there, a lookup of
    // any replica record that is not stored reads the last whole replica.
    replicas
        .put_partition(epoch, &FILTER, &slot.leaves)
        .unwrap();
    db.inner().flush().unwrap();
    let replica_bytes = (n * NODE_BYTES) as u64;
    let whole = read_by_whole_key(&*db, epoch, &leaves[0].leaf_id);
    assert!(
        whole >= replica_bytes,
        "the control: a lookup of a replica stored whole read {whole} bytes"
    );
    let read = read_without_memory(&replicas, &slot);
    println!("settlement waiting replica_bytes={replica_bytes} whole={whole} read={read}");
    assert!(
        read < replica_bytes / 2,
        "WHOLE-UNRESERVED: a settlement given no memory read {read} bytes of replicas of \
         {replica_bytes} bytes stored whole"
    );
}

/// A leaf stored chunked is not looked up as an earlier build stored it:
/// that lookup reads the replica stored whole that sorts beside its key.
#[cfg(target_os = "linux")]
#[test]
fn settling_a_chunked_leaf_reads_no_replica_stored_whole_beside_it() {
    let epoch = 1400;
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (leaves, slot) = seat(&[1 << CAP_HEIGHT], epoch, &|leaf, cap, root| {
        replicas
            .put_hash(epoch, &leaf.leaf_id, &leaf.nodes, cap, root)
            .unwrap()
    });
    let nodes = replica(1 << 18, 5); // 8 MiB
    let replica_bytes = nodes.len() as u64;
    let tree = MerkleTree::from_nodes(&nodes).unwrap();
    let (cap, root) = (tree.cap(CAP_HEIGHT).to_bytes(), registration_root(&tree));
    let mut leaf_id = leaves[0].leaf_id.clone();
    leaf_id.push(1);
    let beside = Leaf {
        leaf_id,
        nodes,
        tree,
    };
    put_whole(&*db, epoch, &beside, &cap, &root);
    db.inner().flush().unwrap();
    let whole = read_by_whole_key(&*db, epoch, &leaves[0].leaf_id);
    assert!(
        whole >= replica_bytes,
        "the control: a lookup beside a replica stored whole read {whole} bytes"
    );
    let read = read_without_memory(&replicas, &slot);
    println!("settlement beside replica_bytes={replica_bytes} whole={whole} read={read}");
    assert!(
        read < replica_bytes / 2,
        "WHOLE-BESIDE: settling a chunked leaf read {read} bytes beside a replica of \
         {replica_bytes} bytes stored whole"
    );
}

/// Full scale (run with `--run-ignored only`; `QUIL_REPLICA_MIB` sets the
/// size, default 929 MiB, the replica size seen on mainnet): time and peak
/// memory of storing a replica and of a frame's commitment over it, on disk
/// with the node's store options. Peak RSS covers RocksDB's own buffers,
/// which the allocator count does not.
#[test]
#[ignore = "full-scale measurement: about 3 GiB of memory and a minute or more"]
fn full_scale_frame_commitment_cost() {
    let mib: usize = std::env::var("QUIL_REPLICA_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(929);
    let n = (mib << 20) / NODE_BYTES;
    let epoch = 1400;
    let dir = std::env::temp_dir().join(format!("replica-cost-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let replicas = ReplicaStore::new(Arc::new(quil_store::RocksDb::open(&dir).unwrap()));
    let started = std::time::Instant::now();
    let nodes = replica(n, 9);
    let tree = MerkleTree::from_nodes(&nodes).unwrap();
    let cap = tree.cap(CAP_HEIGHT).to_bytes();
    let root = registration_root(&tree);
    println!("generated n={n} nodes in {:?}", started.elapsed());
    let prefix = vec![1u32, 3];
    let leaf_id = leaf_id_bytes(&FILTER, &prefix);
    let started = std::time::Instant::now();
    let ((), put_peak) = measured(|| {
        replicas
            .put_hash(epoch, &leaf_id, &nodes, &cap, &root)
            .unwrap()
    });
    println!(
        "put_hash replica_mib={mib} ms={} peak_alloc_mib={:.1}",
        started.elapsed().as_millis(),
        put_peak as f64 / 1048576.0
    );
    let leaves = [Leaf {
        leaf_id,
        nodes,
        tree,
    }];
    let slot = StorageSeatSlot {
        epoch,
        leaves: vec![prefix],
        registered_at: 900,
        sealed_at: Some(901),
        frames: 0,
        accumulator: [0; 32],
        chained: vec![],
        open: true,
    };
    let expected: Vec<_> = (0..4u64)
        .map(|i| reference_root(&leaves, epoch, 100 + i, &[i as u8 + 1; 32]))
        .collect();
    // The generated replica and tree stay allocated; RSS growth is measured
    // above them.
    for (i, expected) in expected.iter().enumerate() {
        let rss_before = status_kib("VmRSS:");
        reset_peak_rss();
        let started = std::time::Instant::now();
        let (root, peak) = measured(|| {
            quil_engine::storage_snapshot::commitment(
                &replicas,
                &MEMBER,
                &FILTER,
                &slot,
                100 + i as u64,
                &[i as u8 + 1; 32],
            )
            .unwrap()
        });
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let hwm = status_kib("VmHWM:");
        println!(
            "commitment call={i} replica_mib={mib} ms={ms:.1} peak_alloc_mib={:.2} \
             peak_rss_growth_mib={:.1}",
            peak as f64 / 1048576.0,
            hwm.saturating_sub(rss_before) as f64 / 1024.0
        );
        assert_eq!(&root, expected);
    }
    drop(replicas);
    let _ = std::fs::remove_dir_all(&dir);
}

fn status_kib(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with(field))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|kib| kib.parse().ok())
        })
        .unwrap_or(0)
}

/// Restart VmHWM from the current RSS.
fn reset_peak_rss() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}
