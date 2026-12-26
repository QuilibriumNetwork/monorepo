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

/// `slot`'s commitment of frame 77 once its leaves are readable: a frame
/// that finds them not yet converted commits no root, and a later one asks
/// again.
fn commit_once_readable(replicas: &ReplicaStore, slot: &StorageSeatSlot) -> [u8; 32] {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        match quil_engine::storage_snapshot::commitment(
            replicas,
            &MEMBER,
            &FILTER,
            slot,
            77,
            &[0x41; 32],
        ) {
            Ok(root) => return root,
            Err(error) => assert!(
                std::time::Instant::now() < deadline,
                "FRAME-NEVER: no frame committed a root: {error}"
            ),
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Wait out the background lookups before their stores close.
fn wait_for_lookups() {
    let left =
        quil_store::replica_store::wait_for_background_work(std::time::Duration::from_secs(120));
    assert_eq!(left, 0, "background lookups still running");
}

/// The threads whose reservation found no memory when it asked, since
/// [`count_waits`].
static WAITING: std::sync::Mutex<Vec<std::thread::ThreadId>> = std::sync::Mutex::new(Vec::new());

fn waits() -> usize {
    WAITING.lock().unwrap().len()
}

/// Notes the thread of the line a reservation logs as it begins to wait:
/// near its window's end, the one naming what refuses it.
struct WaitLines;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WaitLines {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Waits(bool);
        impl tracing::field::Visit for Waits {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let line = format!("{value:?}");
                self.0 |= field.name() == "message"
                    && (line.starts_with("storage job waits to start")
                        || line.starts_with("storage job due now is refused near"));
            }
        }
        let mut line = Waits(false);
        event.record(&mut line);
        let thread = std::thread::current().id();
        let mut waiting = WAITING.lock().unwrap();
        if line.0 && !waiting.contains(&thread) {
            waiting.push(thread);
        }
    }
}

fn count_waits() {
    use tracing_subscriber::layer::SubscriberExt;
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(WaitLines));
}

/// Wait until every background lookup has ended or waits for memory, while
/// none is free: how many wait. One that asks for none ends, its reads done,
/// however long they take.
fn lookups_ended_or_waiting() -> usize {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        let running = quil_store::replica_store::wait_for_background_work(
            std::time::Duration::from_millis(20),
        );
        if running <= waits() {
            return running;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{running} background lookups neither end nor wait for memory"
        );
    }
}

/// Every conversion so far (`expected` of them) held no more than the
/// storage jobs had reserved.
fn assert_conversions_reserved(expected: usize, what: &str) {
    assert_eq!(CONVERSIONS.load(Ordering::Relaxed), expected);
    let unreserved = UNRESERVED.load(Ordering::Relaxed);
    assert_eq!(
        unreserved, 0,
        "{what}: converting a leaf stored whole held {unreserved} bytes beyond the storage \
         jobs' reservations"
    );
}

/// The first frame after an upgrade converts the leaves it opens within
/// memory the storage jobs reserved, and frames then commit the same root.
#[test]
fn a_frame_reserves_converting_leaves_stored_whole() {
    quil_store::replica_store::on_whole_conversion(conversion_probe);
    let epoch = 1400;
    let n = 1usize << CAP_HEIGHT;
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (leaves, slot) = seat(&[n, n], epoch, &|leaf, cap, root| {
        put_whole(&*db, epoch, leaf, cap, root)
    });
    db.inner().flush().unwrap();
    let root = commit_once_readable(&replicas, &slot);
    assert_eq!(root, reference_root(&leaves, epoch, 77, &[0x41; 32]));
    assert_conversions_reserved(leaves.len(), "FRAME-RESERVED");
    wait_for_lookups();
}

/// A frame's conversion given no memory waits for it in the background,
/// its leaf unread, and frames commit their root once the memory is free.
#[test]
fn a_frame_given_no_memory_converts_its_leaf_once_it_is_free() {
    let epoch = 1400;
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (leaves, slot) = seat(&[1 << CAP_HEIGHT], epoch, &|leaf, cap, root| {
        put_whole(&*db, epoch, leaf, cap, root)
    });
    replicas
        .put_partition(epoch, &FILTER, &slot.leaves)
        .unwrap();
    // Larger than any host's memory: it starts only once no job holds any.
    replicas.put_leaf_nodes(epoch, &FILTER, &[1 << 45]).unwrap();
    count_waits();
    let job = quil_engine::storage_jobs::reserve(1);
    assert!(quil_engine::storage_snapshot::commitment(
        &replicas,
        &MEMBER,
        &FILTER,
        &slot,
        77,
        &[0x41; 32]
    )
    .is_err());
    let waiting = lookups_ended_or_waiting();
    assert!(
        waiting > 0 && replicas.get(epoch, &leaves[0].leaf_id).unwrap().is_some(),
        "FRAME-WAITS: a leaf stored whole was converted without memory for it"
    );
    drop(job);
    let root = commit_once_readable(&replicas, &slot);
    assert_eq!(root, reference_root(&leaves, epoch, 77, &[0x41; 32]));
    wait_for_lookups();
}

fn empty_crdt() -> Arc<quil_hypergraph::HypergraphCrdt> {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        Arc::new(quil_hypergraph::testing::StubProver),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE.to_vec(),
    ));
    crdt.set_unified_tree(true);
    crdt
}

/// The registrations a renewal at `frame` gives the seat for `epoch`.
fn confirm(
    replicas: &ReplicaStore,
    epoch: u64,
    frame: u64,
) -> quil_types::error::Result<
    Vec<quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots>,
> {
    confirm_seat(replicas, &FILTER, epoch, frame)
}

/// [`confirm`], of the seat on `filter`.
fn confirm_seat(
    replicas: &ReplicaStore,
    filter: &[u8],
    epoch: u64,
    frame: u64,
) -> quil_types::error::Result<
    Vec<quil_execution::global_intrinsic::leaf_root_registration::ConfirmLeafRoots>,
> {
    quil_engine::app_shard_metadata::compute_storage_confirm(
        &empty_crdt(),
        replicas,
        &[filter.to_vec()],
        &MEMBER,
        epoch,
        64,
        &quil_crypto::sdr::SdrParams::default(),
        frame,
        &[],
    )
}

/// A renewal of an epoch an earlier build encoded converts its leaves
/// within memory the storage jobs reserved: until then its seat is pending,
/// as one not encoded yet, so a node's other seats renew without it, and a
/// later try registers every leaf.
#[test]
fn a_renewal_reserves_converting_leaves_stored_whole() {
    quil_store::replica_store::on_whole_conversion(conversion_probe);
    let epoch = 1400;
    let n = 1usize << CAP_HEIGHT;
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (leaves, slot) = seat(&[n, n], epoch, &|leaf, cap, root| {
        put_whole(&*db, epoch, leaf, cap, root)
    });
    replicas
        .put_partition(epoch, &FILTER, &slot.leaves)
        .unwrap();
    db.inner().flush().unwrap();
    let frame = quil_types::consensus::storage_snapshot_frame(epoch) + 1;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let confirmed = loop {
        match confirm(&replicas, epoch, frame) {
            Ok(confirmed) => break confirmed,
            Err(quil_types::error::QuilError::StorageSnapshotPending(why)) => {
                assert!(std::time::Instant::now() < deadline, "RENEW-NEVER: {why}")
            }
            Err(error) => panic!("RENEW-ERROR: {error}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let registered: Vec<_> = confirmed[0]
        .entries
        .iter()
        .map(|entry| (entry.leaf_root.clone(), entry.num_blocks))
        .collect();
    let expected: Vec<_> = leaves
        .iter()
        .map(|leaf| (registration_root(&leaf.tree), leaf.tree.n()))
        .collect();
    assert_eq!(registered, expected);
    assert_conversions_reserved(leaves.len(), "RENEW-RESERVED");
    wait_for_lookups();
}

/// A seal of leaves an earlier build stored whole converts them within
/// memory the storage jobs reserved. Theirs are no persistent
/// registrations, so its part is refused afterwards.
#[test]
fn a_seal_reserves_converting_leaves_stored_whole() {
    quil_store::replica_store::on_whole_conversion(conversion_probe);
    let (epoch, sealed) = (1500, 1502);
    assert!(quil_types::consensus::persistent_storage_at(sealed));
    let dir = tempfile::tempdir().unwrap();
    quil_engine::storage_labels::install(dir.path().join("labels"));
    let crdt = empty_crdt();
    crdt.add_vertex(
        &quil_hypergraph::Location {
            app_address: FILTER[..32].try_into().unwrap(),
            data_address: [1; 32],
        },
        &vec![7; 400],
    )
    .unwrap();
    crdt.commit(1).unwrap();
    let source = quil_engine::storage_snapshot::current_source(&crdt, &FILTER[..32], sealed);
    let captured =
        quil_engine::storage_snapshot::capture_at(&crdt, &FILTER[..32], sealed, &[source]).unwrap();
    let db = Arc::new(quil_store::RocksDb::open(&dir.path().join("store")).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (_, mut slot) = seat(&[1 << CAP_HEIGHT], sealed, &|leaf, cap, root| {
        let leaf = Leaf {
            leaf_id: leaf_id_bytes(&FILTER[..32], &[0, 3]),
            nodes: leaf.nodes.clone(),
            tree: MerkleTree::from_nodes(&leaf.nodes).unwrap(),
        };
        put_whole(&*db, sealed, &leaf, cap, root)
    });
    slot.sealed_at = None;
    db.inner().flush().unwrap();
    let prepared = quil_engine::storage_snapshot::prepare_member_seat(
        &replicas,
        &MEMBER,
        &FILTER[..32],
        epoch,
        Some((&slot, &[0x77; 516], &captured)),
        None,
    );
    let Err(error) = prepared else {
        panic!("a registration that is not persistent was sealed");
    };
    assert!(
        error.to_string().contains("not a persistent registration"),
        "SEAL-REACHED: {error}"
    );
    assert_conversions_reserved(1, "SEAL-RESERVED");
}

/// A store holding another leaf's replica whole (160 MiB) and none of the
/// records beside it, in one table file with the keys after them: on disk
/// the replica is one block, which a lookup of any of those records reads.
/// And its size. The lookup showing that is of a store like it: the block it
/// reads stays in the block cache, where a second lookup reads no file.
#[cfg(target_os = "linux")]
fn whole_beside_no_records(dir: &std::path::Path) -> (Arc<quil_store::RocksDb>, ReplicaStore, u64) {
    let nodes = replica((160 << 20) / NODE_BYTES, 5);
    let bytes = nodes.len() as u64;
    let stored = |name: &str| {
        let db = Arc::new(quil_store::RocksDb::open(&dir.join(name)).unwrap());
        let mut key = vec![quil_store::encoding::STORAGE_REPLICA];
        key.extend_from_slice(&1400u64.to_be_bytes());
        key.extend_from_slice(&[0xEE; 40]);
        quil_types::store::KvDb::set(&*db, &key, &nodes).unwrap();
        quil_types::store::KvDb::set(&*db, &[0xF0, 0xFF, 1], &[1]).unwrap();
        db.inner().flush().unwrap();
        let replicas = ReplicaStore::new(db.clone());
        (db, replicas)
    };
    let (_control, control) = stored("control");
    let before = bytes_read();
    assert_eq!(control.get_partition(1401, &FILTER).unwrap(), None);
    let read = bytes_read() - before;
    assert!(
        read >= bytes,
        "the control: a lookup beside a replica stored whole read {read} bytes"
    );
    let (db, replicas) = stored("store");
    (db, replicas, bytes)
}

/// All the memory storage jobs may hold: granted alone, and nothing beside,
/// a reservation of no bytes included. Those waiting for it are counted.
#[cfg(target_os = "linux")]
fn all_memory() -> quil_engine::storage_jobs::Reservation {
    count_waits();
    quil_engine::storage_jobs::reserve(1 << 60)
}

#[cfg(target_os = "linux")]
fn unstored_slot(epoch: u64) -> StorageSeatSlot {
    seat(&[5, 5], epoch, &|_, _, _| {}).1
}

/// A frame opening a leaf that is not stored reads no replica stored whole
/// beside its records without memory for it, nor to name the leaf missing.
#[cfg(target_os = "linux")]
#[test]
fn a_frame_given_no_memory_reads_no_replica_beside_its_records() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, replicas, bytes) = whole_beside_no_records(dir.path());
    let slot = unstored_slot(1400);
    let all = all_memory();
    let before = bytes_read();
    assert!(quil_engine::storage_snapshot::commitment(
        &replicas,
        &MEMBER,
        &FILTER,
        &slot,
        77,
        &[0x41; 32]
    )
    .is_err());
    lookups_ended_or_waiting();
    let read = bytes_read() - before;
    drop(all);
    wait_for_lookups();
    assert!(
        read < bytes / 2,
        "FRAME-BESIDE: a frame given no memory read {read} bytes beside a replica of {bytes}"
    );
}

/// Naming why a leaf is missing, and the epochs held, reads no replica
/// stored whole beside the records.
#[cfg(target_os = "linux")]
#[test]
fn naming_a_missing_replica_reads_none_stored_whole_beside_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, replicas, bytes) = whole_beside_no_records(dir.path());
    let before = bytes_read();
    let error = quil_engine::storage_snapshot::missing_replica(&replicas, &FILTER, 1401, b"leaf");
    let read = bytes_read() - before;
    assert!(quil_engine::storage_snapshot::is_missing_replica(&error));
    assert!(
        read < bytes / 2,
        "MISSING-BESIDE: naming a missing replica read {read} bytes beside a replica of {bytes}"
    );
}

/// A renewal given no memory reads no replica stored whole beside its
/// partition: it is pending, to be tried again.
#[cfg(target_os = "linux")]
#[test]
fn a_renewal_given_no_memory_reads_no_replica_beside_its_partition() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, replicas, bytes) = whole_beside_no_records(dir.path());
    let all = all_memory();
    let before = bytes_read();
    let frame = before_grace(1400);
    let (renewed, _) = within_frame(frame, || confirm(&replicas, 1400, frame));
    lookups_ended_or_waiting();
    let read = bytes_read() - before;
    assert!(
        matches!(
            renewed,
            Err(quil_types::error::QuilError::StorageSnapshotPending(_))
        ),
        "RENEW-PENDING: {renewed:?}"
    );
    assert!(
        read < bytes / 2,
        "RENEW-BESIDE: a renewal given no memory read {read} bytes beside a replica of {bytes}"
    );
    drop(all);
    wait_for_lookups();
}

/// The last frame a renewal for `epoch` waits for its snapshot at.
fn before_grace(epoch: u64) -> u64 {
    quil_types::consensus::storage_snapshot_frame(epoch)
        + quil_engine::app_shard_metadata::storage_snapshot_grace()
        - 1
}

/// What `renewals` gives, and whether it ended with GLOBAL at `frame`: one
/// that waits for GLOBAL to move on is let go after ten seconds.
fn within_frame<T: Send>(frame: u64, renewals: impl FnOnce() -> T + Send) -> (T, bool) {
    quil_engine::storage_snapshot::note_global_frame(frame);
    std::thread::scope(|scope| {
        let renewals = scope.spawn(renewals);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !renewals.is_finished() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let ended = renewals.is_finished();
        let mut frame = frame;
        while !renewals.is_finished() {
            frame += 1;
            quil_engine::storage_snapshot::note_global_frame(frame);
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        (renewals.join().unwrap(), ended)
    })
}

/// A seat whose partition cannot be looked up for want of memory is pending
/// until the renewal's grace frame, and renews there without a registration
/// rather than expire.
#[cfg(target_os = "linux")]
#[test]
fn a_renewal_past_grace_whose_partition_has_no_memory_renews_unregistered() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, replicas, _) = whole_beside_no_records(dir.path());
    let all = all_memory();
    let last = before_grace(1400);
    for frame in [last - 1, last] {
        let (waiting, _) = within_frame(frame, || confirm(&replicas, 1400, frame));
        assert!(
            matches!(
                waiting,
                Err(quil_types::error::QuilError::StorageSnapshotPending(_))
            ),
            "at {frame}: {waiting:?}"
        );
    }
    let (renewed, _) = within_frame(last + 1, || confirm(&replicas, 1400, last + 1));
    drop(all);
    wait_for_lookups();
    let renewed = renewed.unwrap_or_else(|error| {
        panic!("PARTITION-GRACE: a seat past the grace does not renew: {error}")
    });
    assert_eq!(renewed.len(), 1);
    assert_eq!(renewed[0].filter, FILTER);
    assert!(renewed[0].entries.is_empty());
}

/// So does a seat with a leaf stored whole that has no memory to be
/// converted; one first tried past the grace has two frames for it. Once
/// converted, it registers the leaf.
#[test]
fn a_renewal_past_grace_whose_leaf_has_no_memory_renews_unregistered() {
    let epoch = 1400;
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
    let replicas = ReplicaStore::new(db.clone());
    let (_, slot) = seat(&[1 << CAP_HEIGHT], epoch, &|leaf, cap, root| {
        put_whole(&*db, epoch, leaf, cap, root)
    });
    replicas
        .put_partition(epoch, &FILTER, &slot.leaves)
        .unwrap();
    // Larger than any host's memory: it starts only once no job holds any.
    replicas.put_leaf_nodes(epoch, &FILTER, &[1 << 45]).unwrap();
    let job = quil_engine::storage_jobs::reserve(1);
    let first = before_grace(epoch) + 1;
    for frame in [first, first + 1] {
        let waiting = confirm(&replicas, epoch, frame);
        assert!(
            matches!(
                waiting,
                Err(quil_types::error::QuilError::StorageSnapshotPending(_))
            ),
            "LEAF-FIRST: at {frame}: {waiting:?}"
        );
    }
    let renewed = confirm(&replicas, epoch, first + 2);
    drop(job);
    wait_for_lookups();
    let renewed = renewed.unwrap_or_else(|error| {
        panic!("LEAF-GRACE: a seat past the grace does not renew: {error}")
    });
    assert_eq!(renewed.len(), 1);
    assert!(renewed[0].entries.is_empty());
    let registered = confirm(&replicas, epoch, first + 3).unwrap();
    assert_eq!(registered[0].entries.len(), 1);
}

/// Seats whose partitions wait for memory hold up no round of renewals:
/// asking for their snapshots and preparing each ends within the frame.
#[cfg(target_os = "linux")]
#[test]
fn seats_whose_partitions_wait_for_memory_hold_up_no_round() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, replicas, _) = whole_beside_no_records(dir.path());
    let all = all_memory();
    let frame = quil_types::consensus::storage_snapshot_frame(1400) + 1;
    let seats = [FILTER.to_vec(), vec![0x5A; 32]];
    let (prepared, ended) = within_frame(frame, || {
        let crdt = empty_crdt();
        for filter in &seats {
            let _ = quil_engine::app_shard_metadata::request_storage_snapshots(
                &crdt,
                &replicas,
                std::slice::from_ref(filter),
                &MEMBER,
                1400,
                &[(filter.clone(), Vec::new())],
            );
        }
        seats
            .iter()
            .map(|filter| confirm_seat(&replicas, filter, 1400, frame))
            .collect::<Vec<_>>()
    });
    drop(all);
    wait_for_lookups();
    assert!(
        ended,
        "ROUND-WAITS: a round waits for GLOBAL to move on beside seats without memory"
    );
    for prepared in prepared {
        assert!(
            matches!(
                prepared,
                Err(quil_types::error::QuilError::StorageSnapshotPending(_))
            ),
            "{prepared:?}"
        );
    }
}

/// A partition looked up beside a replica stored whole is looked up once: a
/// later renewal needs no memory for it, nor one after it was stored.
#[cfg(target_os = "linux")]
#[test]
fn a_partition_looked_up_once_needs_no_memory_again() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, replicas, _) = whole_beside_no_records(dir.path());
    let frame = quil_types::consensus::storage_snapshot_frame(1400) + 1;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        let error = confirm(&replicas, 1400, frame).unwrap_err().to_string();
        if error.contains("not encoded yet") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never looked up: {error}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let all = all_memory();
    let (absent, _) = within_frame(frame, || confirm(&replicas, 1400, frame));
    let absent = absent.unwrap_err().to_string();
    replicas.put_partition(1400, &FILTER, &[]).unwrap();
    let (stored, _) = within_frame(frame, || confirm(&replicas, 1400, frame));
    drop(all);
    wait_for_lookups();
    assert!(
        absent.contains("not encoded yet"),
        "PARTITION-AGAIN: looked up again: {absent}"
    );
    assert!(stored.is_ok(), "PARTITION-STORED: {stored:?}");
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
