//! A boot step whose stores fail leaves them as they were, and a retry ends
//! with the store a run without the fault leaves.

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use quil_execution::global_intrinsic::materialize::quil_prover_reset_v5_frame;
use quil_types::error::Result;
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use quil_types::store::{BackingStoreIdentity, ShardChangeKind, Transaction};

use super::*;

/// The QUIL grid of a network that is not mainnet is one shard.
const NETWORK: u8 = 1;
const QUIL: [u8; 32] = quil_execution::domains::QUIL_TOKEN;

/// Which of the next calls of one kind fail.
#[derive(Default)]
struct Fault {
    /// The calls that succeed first.
    after: AtomicUsize,
    failures: AtomicUsize,
}

impl Fault {
    fn set(&self, after: usize, failures: usize) {
        self.after.store(after, Ordering::SeqCst);
        self.failures.store(failures, Ordering::SeqCst);
    }

    fn call(&self) -> Result<()> {
        let take = |left: &AtomicUsize| {
            left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        };
        if !take(&self.after) && take(&self.failures) {
            return Err(QuilError::Store("injected shard store fault".into()));
        }
        Ok(())
    }
}

/// The shards store, with faults in its reads and its puts.
pub(crate) struct FaultyShards {
    inner: quil_store::RocksShardsStore,
    reads: Fault,
    puts: Fault,
}

impl FaultyShards {
    pub(crate) fn new(db: quil_forest::CoordinatedDb) -> Self {
        Self {
            inner: quil_store::RocksShardsStore::new(db),
            reads: Fault::default(),
            puts: Fault::default(),
        }
    }

    /// Fail `failures` reads, after `after` that succeed.
    pub(crate) fn fail_reads(&self, after: usize, failures: usize) {
        self.reads.set(after, failures);
    }

    /// How many reads are still to fail.
    pub(crate) fn failing_reads(&self) -> usize {
        self.reads.failures.load(Ordering::SeqCst)
    }
}

impl ShardsStore for FaultyShards {
    fn backing_store_identity(&self) -> Option<BackingStoreIdentity> {
        self.inner.backing_store_identity()
    }
    fn range_app_shards(&self) -> Result<Vec<ShardInfo>> {
        self.reads.call()?;
        self.inner.range_app_shards()
    }
    fn get_app_shards(&self, shard_key: &[u8], prefix: &[u32]) -> Result<Vec<ShardInfo>> {
        self.inner.get_app_shards(shard_key, prefix)
    }
    fn put_app_shard(&self, txn: &dyn Transaction, shard: &ShardInfo) -> Result<()> {
        self.puts.call()?;
        self.inner.put_app_shard(txn, shard)
    }
    fn delete_app_shard(&self, txn: &dyn Transaction, key: &[u8], prefix: &[u32]) -> Result<()> {
        self.inner.delete_app_shard(txn, key, prefix)
    }
    fn put_pending_shard_change(
        &self,
        txn: &dyn Transaction,
        change: &PendingShardChange,
    ) -> Result<()> {
        self.inner.put_pending_shard_change(txn, change)
    }
    fn get_pending_shard_changes(&self, epoch: u64) -> Result<Vec<PendingShardChange>> {
        self.inner.get_pending_shard_changes(epoch)
    }
    fn all_pending_shard_changes(&self) -> Result<Vec<PendingShardChange>> {
        self.reads.call()?;
        self.inner.all_pending_shard_changes()
    }
    fn delete_pending_shard_change(
        &self,
        txn: &dyn Transaction,
        parent: &[u8],
        epoch: u64,
    ) -> Result<()> {
        self.inner.delete_pending_shard_change(txn, parent, epoch)
    }
}

/// A node before its boot steps: its QUIL token is split in two, each half
/// holds coins, one more change is pending, and its head is `head`.
struct Node {
    db: Arc<quil_store::RocksDb>,
    hg: Arc<quil_store::RocksHypergraphStore>,
    clock: quil_store::RocksClockStore,
    shards: FaultyShards,
    crdt: Arc<HypergraphCrdt>,
}

impl Node {
    fn at(head: u64) -> Self {
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let hg = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let clock = quil_store::RocksClockStore::new(db.inner());
        let shards = FaultyShards::new(db.inner());
        let crdt = Arc::new(HypergraphCrdt::new(
            hg.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let halves = [false, true].map(|bit| quil_forest::bit_path_to_prefix(&[bit]));
        crdt.refresh_app_shard_prefixes(QUIL, halves.to_vec())
            .unwrap();
        for id in 0..16u8 {
            let coin = quil_hypergraph::Location {
                app_address: QUIL,
                data_address: [id * 16; 32],
            };
            crdt.add_vertex(&coin, b"coin").unwrap();
        }
        crdt.commit(1).unwrap();

        let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&QUIL, 256, 3);
        let txn = clock.new_transaction(false).unwrap();
        for prefix in &halves {
            let row = ShardInfo {
                shard_key: [l1.as_slice(), QUIL.as_slice()].concat(),
                prefix: prefix.clone(),
                size: Vec::new(),
                data_shards: 0,
                commitment: Vec::new(),
            };
            shards.put_app_shard(txn.as_ref(), &row).unwrap();
        }
        let change = PendingShardChange {
            kind: ShardChangeKind::Split,
            parent: quil_forest::shard_prefix_to_filter(&QUIL, &halves[0]),
            children: Vec::new(),
            effective_epoch: 9,
            proposed_frame: 1,
        };
        shards
            .put_pending_shard_change(txn.as_ref(), &change)
            .unwrap();
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: head,
                output: vec![7; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        clock.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        Self {
            db,
            hg,
            clock,
            shards,
            crdt,
        }
    }

    /// Everything the store holds.
    fn dump(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let db = self.db.inner();
        let mut rows = db.raw_iterator();
        let mut dump = Vec::new();
        rows.seek_to_first();
        while let (Some(key), Some(value)) = (rows.key(), rows.value()) {
            dump.push((key.to_vec(), value.to_vec()));
            rows.next();
        }
        rows.status().unwrap();
        dump
    }

    fn quil_prefixes(&self) -> Vec<Vec<u32>> {
        let rows = self.shards.inner.range_app_shards().unwrap();
        rows.into_iter().map(|row| row.prefix).collect()
    }

    fn cutover(&self) -> anyhow::Result<bool> {
        // One genesis prover.
        let seed = "aa".repeat(897);
        boot_apply_cutover_reset(
            &self.hg,
            &self.crdt,
            &self.shards,
            self.db.as_ref(),
            &self.clock,
            NETWORK,
            &seed,
        )
    }

    fn v5(&self) -> anyhow::Result<bool> {
        boot_apply_v5_grid_reset(
            &self.hg,
            &self.shards,
            self.db.as_ref(),
            &self.clock,
            NETWORK,
        )
    }

    fn consolidate(&self) -> anyhow::Result<bool> {
        boot_consolidate_and_gate(&self.hg, &self.shards, &self.clock, &self.crdt)
    }
}

type Step = fn(&Node) -> anyhow::Result<bool>;

/// The seconds a run of `step` waits between its tries, and how it ended.
fn start(node: &Node, step: Step) -> (Vec<u64>, anyhow::Result<bool>) {
    let waits = RefCell::new(Vec::new());
    let ended = retry_boot_step(
        "test",
        &|wait| waits.borrow_mut().push(wait.as_secs()),
        || step(node),
    );
    (waits.into_inner(), ended)
}

/// `step`, which reads the shards store `reads` times, under a fault at each
/// of those reads that lasts one try, two tries or for good.
fn faulted_reads_change_nothing(step: Step, reads: usize) {
    let clean = Node::at(quil_prover_reset_v5_frame());
    assert!(step(&clean).unwrap());
    let done = clean.dump();
    for at in 0..reads {
        let node = Node::at(quil_prover_reset_v5_frame());
        let before = node.dump();
        assert!(before != done, "the step writes");
        node.shards.fail_reads(at, usize::MAX);
        let (waits, ended) = start(&node, step);
        let error = ended.expect_err("a step ran on rows it did not read");
        let error = format!("{error:#}");
        assert!(error.contains("injected shard store fault"), "{error}");
        assert!(error.contains("8 times"), "{error}");
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60]);
        assert!(node.dump() == before, "read {at}: a refused step wrote");
        assert!(!node.crdt.unified_tree(), "read {at}: a refused step gated");
        // The next start.
        node.shards.fail_reads(0, 0);
        assert_eq!(start(&node, step).0, [0u64; 0]);
        assert!(node.dump() == done, "read {at}: the next start differs");

        for (failures, expected) in [(1, vec![1]), (2, vec![1, 2])] {
            let node = Node::at(quil_prover_reset_v5_frame());
            // The second fault meets the first read of the second try.
            node.shards.fail_reads(at, failures);
            let (waits, ended) = start(&node, step);
            assert!(ended.unwrap());
            assert_eq!(waits, expected, "read {at}");
            assert!(node.dump() == done, "read {at}: the retry differs");
        }
    }
}

#[test]
fn a_cutover_reset_that_cannot_read_the_grid_writes_nothing() {
    // The rows, the pending changes, and the rows again to consolidate.
    faulted_reads_change_nothing(Node::cutover, 3);
}

#[test]
fn a_grid_reset_that_cannot_read_the_grid_writes_nothing() {
    faulted_reads_change_nothing(Node::v5, 2);
}

#[test]
fn a_consolidation_that_cannot_read_the_grid_past_the_cutover_does_not_gate() {
    faulted_reads_change_nothing(Node::consolidate, 1);
}

/// One shard replaces the split grid, and its pending change is gone.
#[test]
fn a_grid_reset_whose_put_fails_keeps_the_old_grid_whole() {
    for step in [Node::cutover as Step, Node::v5] {
        let clean = Node::at(quil_prover_reset_v5_frame());
        assert!(step(&clean).unwrap());
        assert_eq!(clean.quil_prefixes(), [Vec::<u32>::new()]);
        assert!(clean.shards.all_pending_shard_changes().unwrap().is_empty());

        let node = Node::at(quil_prover_reset_v5_frame());
        let old = node.quil_prefixes();
        assert_eq!(old.len(), 2);
        node.shards.puts.set(0, 1);
        assert!(step(&node).is_err(), "a grid without its shard was written");
        assert_eq!(node.quil_prefixes(), old);
        assert_eq!(node.shards.all_pending_shard_changes().unwrap().len(), 1);
        assert!(!boot_reset_applied(&node.hg) && !prover_reset_v5_applied(&node.hg));
        assert!(step(&node).unwrap());
        assert!(node.dump() == clean.dump(), "the retry differs");
    }
}

/// Before the cutover legacy commitments are the network's, and the node
/// starts with them.
#[test]
fn a_consolidation_that_fails_before_the_cutover_stays_legacy() {
    let node = Node::at(unified_tree_cutover_frame() - 1);
    node.shards.fail_reads(0, 1);
    assert!(!node.consolidate().unwrap());
    assert!(!is_consolidated(&node.hg));
}

/// A head that does not read is not the head of an empty store, with which a
/// node past the cutover would skip its steps.
#[test]
fn a_head_that_does_not_read_is_not_an_empty_store() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let no_frames = quil_store::RocksClockStore::new(db.inner());
    assert_eq!(head_frame(&no_frames).unwrap(), 0);

    let head = quil_prover_reset_v5_frame();
    let node = Node::at(head);
    let key = quil_store::encoding::clock_global_frame_key(head);
    let stored = node.db.inner().get(&key).unwrap().unwrap();
    node.db.inner().put(&key, b"\xff").unwrap();
    assert!(node.v5().is_err(), "a step was skipped on an unread head");
    assert!(node.consolidate().is_err());
    node.db.inner().delete(&key).unwrap();
    assert!(node.v5().is_err(), "a step was skipped on a missing head");
    assert!(node.consolidate().is_err());
    node.db.inner().put(&key, &stored).unwrap();
    assert!(node.v5().unwrap());
}

/// A fault that every start meets needs more than another start.
#[test]
fn a_step_that_keeps_failing_names_the_recovery() {
    let log = crate::util::log_capture::Capture::default();
    let _installed = log.install();
    let ended = retry_boot_step("test", &|_| {}, || -> anyhow::Result<()> {
        anyhow::bail!("vertex blob does not decode")
    });
    assert!(ended.is_err());
    let lines = log.lines_with("boot step failed at every try");
    assert_eq!(lines.len(), 1, "one line says the start failed: {lines:?}");
    assert!(
        lines[0].contains("move the master store's directory aside"),
        "the line names the recovery step: {}",
        lines[0]
    );
}
