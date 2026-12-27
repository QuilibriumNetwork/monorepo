//! A shard layout refresh that fails at the end of a committed frame is made up
//! before anything executes on that frame's state.
use super::*;
use crate::outage::test_logs::CapturedLogs;
use quil_types::error::Result;
use quil_types::store::{PendingShardChange, ShardInfo, ShardsStore, Transaction};

const APP: [u8; 32] = [0x3c; 32];

/// The shards store, failing the next `failures` reads of its rows.
struct FailingShards {
    inner: quil_store::RocksShardsStore,
    failures: AtomicUsize,
}

impl ShardsStore for FailingShards {
    fn backing_store_identity(&self) -> Option<quil_types::store::BackingStoreIdentity> {
        self.inner.backing_store_identity()
    }
    fn range_app_shards(&self) -> Result<Vec<ShardInfo>> {
        let fail = |left: usize| left.checked_sub(1);
        if self
            .failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, fail)
            .is_ok()
        {
            return Err(QuilError::Store("injected shard row failure".into()));
        }
        self.inner.range_app_shards()
    }
    fn get_app_shards(&self, shard_key: &[u8], prefix: &[u32]) -> Result<Vec<ShardInfo>> {
        self.inner.get_app_shards(shard_key, prefix)
    }
    fn put_app_shard(&self, txn: &dyn Transaction, shard: &ShardInfo) -> Result<()> {
        self.inner.put_app_shard(txn, shard)
    }
    fn delete_app_shard(
        &self,
        txn: &dyn Transaction,
        shard_key: &[u8],
        prefix: &[u32],
    ) -> Result<()> {
        self.inner.delete_app_shard(txn, shard_key, prefix)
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

fn half(bit: bool) -> Vec<u32> {
    quil_forest::bit_path_to_prefix(&[bit])
}

/// The leaves and size a layout gives each half of the application.
type Halves = [Option<(u64, String)>; 2];

fn halves(crdt: &quil_hypergraph::HypergraphCrdt) -> Halves {
    [false, true].map(|bit| {
        crdt.sub_shard_metadata_for_filter(&quil_forest::shard_prefix_to_filter(&APP, &half(bit)))
            .map(|half| (half.leaf_count, half.size.to_string()))
    })
}

/// A node whose frame 1 splits an application in two and then fails `failures`
/// reads of the shard rows, the first right after the frame committed.
struct Split {
    fixture: Fixture,
    shards: Arc<FailingShards>,
    /// The halves as each frame executed on them, noted before that frame's
    /// own layout refresh.
    executed_on: Arc<std::sync::Mutex<Vec<Halves>>>,
}

impl Split {
    fn new(failures: usize) -> Self {
        let mut fixture = Fixture::seeded(None, |crdt| {
            for id in 0..32u8 {
                let at = quil_hypergraph::Location {
                    app_address: APP,
                    data_address: [id * 8; 32],
                };
                crdt.add_vertex(&at, b"application state").unwrap();
            }
        });
        let db = fixture.db.clone();
        let crdt = fixture.source.hypergraph.clone();
        crdt.refresh_app_shard_prefixes(APP, vec![vec![]]).unwrap();
        let shards = Arc::new(FailingShards {
            inner: quil_store::RocksShardsStore::new(db.inner()),
            failures: AtomicUsize::new(0),
        });
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        fixture.source.execution_manager = Arc::new(
            quil_execution::ExecutionEngineManager::new_with_shards(
                Arc::new(quil_tries::ShaInclusionProver),
                stubs.key_manager,
                crdt.clone(),
                stubs.circuit_compiler,
                fixture.clock.clone(),
                Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
                true,
                Some(shards.clone()),
                Some(db),
            )
            .with_pricing_network(1),
        );
        let txn = fixture.clock.new_transaction(false).unwrap();
        for bit in [false, true] {
            let row = ShardInfo {
                shard_key: [vec![0; 3], APP.to_vec()].concat(),
                prefix: half(bit),
                size: vec![],
                data_shards: 0,
                commitment: vec![],
            };
            shards.put_app_shard(txn.as_ref(), &row).unwrap();
        }
        txn.commit().unwrap();
        // The admission refresh runs once the frame has committed, just before
        // its layout refresh.
        let executed_on = Arc::new(std::sync::Mutex::new(Vec::new()));
        fixture.source.shard_admission_refresh = Some({
            let (shards, executed_on) = (shards.clone(), executed_on.clone());
            Arc::new(move |frame| {
                executed_on.lock().unwrap().push(halves(&crdt));
                if frame == 1 {
                    shards.failures.store(failures, Ordering::SeqCst);
                }
                Ok(())
            })
        });
        let split = Self {
            fixture,
            shards,
            executed_on,
        };
        split.materialize(1).unwrap();
        assert_eq!(split.source().last_materialized_frame(), 1);
        let left = split.shards.failures.load(Ordering::SeqCst);
        assert_eq!(left, failures.saturating_sub(1));
        if failures > 0 {
            assert_eq!(halves(&split.source().hypergraph), [None, None]);
        }
        split
    }

    fn source(&self) -> &FrameMaterializer {
        &self.fixture.source
    }

    fn materialize(&self, number: u64) -> Result<MaterializeResult> {
        let root = self
            .source()
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)?;
        self.source().materialize(&frame(number, root))
    }

    /// Bring this node to frame 2 as the materializer worker does, passing over
    /// its waits. Returns the seconds of each, and why the node stopped if it
    /// did.
    fn work(&self) -> (Vec<u64>, Result<()>) {
        let mut waits = Vec::new();
        loop {
            match self.source().retry_owed_layouts() {
                OwedLayouts::Settled => {}
                OwedLayouts::Retry(wait) => {
                    // Rounded up: a wait begun by an earlier try has run on.
                    waits.push(wait.as_secs_f64().ceil() as u64);
                    let mut hold = self.source().layout_hold.lock().unwrap();
                    assert!(hold.next_try.take().is_some());
                    continue;
                }
                OwedLayouts::GaveUp(why) => {
                    return (waits, Err(QuilError::ExecutionUnavailable(why)))
                }
            }
            match self.materialize(2) {
                Ok(_) => return (waits, Ok(())),
                Err(_) if self.source().held_in_place() => {
                    assert!(!self.source().hypergraph.has_staged_mutations());
                }
                Err(error) => return (waits, Err(error)),
            }
        }
    }

    /// The prover and application roots.
    fn roots(&self) -> [[u8; 32]; 2] {
        [[0xff; 32], APP].map(|app| {
            let hypergraph = &self.source().hypergraph;
            hypergraph.current_forest_phase_root(&app, 0).unwrap()
        })
    }
}

/// Both halves hold leaves, 32 together.
fn assert_split(halves: &Halves, what: &str) {
    let leaves: Vec<u64> = halves.iter().flatten().map(|half| half.0).collect();
    assert_eq!(leaves.len(), 2, "{what}: {halves:?}");
    assert_eq!(leaves.iter().sum::<u64>(), 32, "{what}: {halves:?}");
}

const STARTED: &str = "shard layout refresh after a GLOBAL commit failed; retrying";
const ENDED: &str = "shard layout refresh after a GLOBAL commit succeeded after failures";

#[test]
fn the_frame_after_a_failed_layout_read_executes_on_the_new_layout() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let split = Split::new(1);
    split.materialize(2).unwrap();
    let executed_on = split.executed_on.lock().unwrap();
    assert_eq!(executed_on.len(), 2);
    assert_split(&executed_on[1], "the next frame executed on the old layout");
    let started = logs.lines_with(STARTED);
    assert_eq!(started.len(), 1, "{started:?}");
    assert!(
        started[0].contains("injected shard row failure"),
        "{started:?}"
    );
    assert_eq!(logs.lines_with(ENDED).len(), 1);
}

#[test]
fn a_capture_after_a_failed_layout_read_holds_the_new_layout() {
    let split = Split::new(1);
    let branch = split.source().capture_execution_branch(limits()).unwrap();
    assert_split(
        &halves(&branch.materializer.hypergraph),
        "a proposal or vote executes on the old layout",
    );
}

/// While the rows stay unreadable nothing executes and nothing is staged; the
/// first read that succeeds lets execution go on.
#[test]
fn nothing_executes_until_the_layouts_are_read() {
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    let split = Split::new(6);
    for _ in 0..3 {
        let refused = split.materialize(2).err().map(|error| error.to_string());
        assert!(
            refused.as_ref().is_some_and(|e| e.contains("injected")),
            "a frame executed on a layout that was not read: {refused:?}"
        );
        assert!(!split.source().hypergraph.has_staged_mutations());
        split.source().ensure_no_pending_execution().unwrap();
    }
    for _ in 0..2 {
        assert!(split.source().capture_execution_branch(limits()).is_err());
    }
    assert_eq!(split.source().last_materialized_frame(), 1);
    assert_eq!(
        logs.lines_with(STARTED).len(),
        1,
        "one line for all retries"
    );
    split.materialize(2).unwrap();
    assert_eq!(split.source().last_materialized_frame(), 2);
    assert_split(&split.executed_on.lock().unwrap()[1], "the recovered frame");
    let ended = logs.lines_with(ENDED);
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(ended[0].contains("attempts=6"), "{ended:?}");
}

/// A fault of one read costs no wait, one of two a single wait, and the frame
/// then has the roots and the layout of a node without the fault.
#[test]
fn a_brief_layout_fault_costs_the_worker_a_wait() {
    let clean = Split::new(0);
    assert_eq!(clean.work().0, [0u64; 0]);
    for (failures, expected) in [(1, vec![]), (2, vec![1]), (4, vec![1, 2, 4])] {
        let split = Split::new(failures);
        let (waits, ended) = split.work();
        ended.expect("a brief read fault stopped the node");
        assert_eq!(waits, expected);
        assert_eq!(split.source().last_materialized_frame(), 2);
        assert_eq!(split.roots(), clean.roots());
        assert_eq!(
            split.executed_on.lock().unwrap()[1],
            clean.executed_on.lock().unwrap()[1]
        );
    }
}

/// The schedule ends after its longest wait, with the step that helps; rows
/// that read again by its last try let the node go on.
#[test]
fn a_lasting_layout_fault_stops_the_node_after_the_longest_wait() {
    let split = Split::new(usize::MAX);
    let (waits, ended) = split.work();
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60]);
    let why = ended.unwrap_err().to_string();
    for part in [
        "after GLOBAL frame 1",
        "8 tries",
        "nothing is staged",
        "injected shard row failure",
        "check this node's disk",
    ] {
        assert!(why.contains(part), "{part}: {why}");
    }
    assert_eq!(split.source().last_materialized_frame(), 1);
    assert!(!split.source().hypergraph.has_staged_mutations());
    let left = split.shards.failures.load(Ordering::SeqCst);
    assert!(matches!(
        split.source().retry_owed_layouts(),
        OwedLayouts::GaveUp(_)
    ));
    assert_eq!(split.shards.failures.load(Ordering::SeqCst), left);

    let split = Split::new(8);
    let (waits, ended) = split.work();
    ended.expect("the last try succeeds");
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60]);
}

/// However often a new frame asks, the rows are not read before the wait ends.
#[test]
fn a_layout_wait_is_kept_however_often_the_worker_asks() {
    let split = Split::new(100);
    let retry = || split.source().retry_owed_layouts();
    assert!(matches!(retry(), OwedLayouts::Retry(_)));
    let left = split.shards.failures.load(Ordering::SeqCst);
    // No real wait can end meanwhile.
    let later = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    split.source().layout_hold.lock().unwrap().next_try = Some(later);
    for _ in 0..3 {
        assert!(matches!(retry(), OwedLayouts::Retry(wait) if wait.as_secs() > 1800));
    }
    assert_eq!(split.shards.failures.load(Ordering::SeqCst), left);
}

/// The first frame of the exact state-size epoch reads the shard rows too.
#[test]
fn a_frame_whose_exact_sizes_do_not_load_waits_in_place() {
    for failures in [1, 2, 3] {
        let split = Split::new(0);
        quil_types::consensus::set_exact_state_size_epoch_for_thread(Some(0));
        split.shards.failures.store(failures, Ordering::SeqCst);
        let (waits, ended) = split.work();
        let exact = split.source().hypergraph.exact_sizes();
        quil_types::consensus::set_exact_state_size_epoch_for_thread(None);
        ended.expect("a brief read fault stopped the node");
        // The refused frame's fault, then those of the tries in place.
        assert_eq!(waits, [1, 2][..failures - 1]);
        assert!(exact);
        assert_eq!(split.source().last_materialized_frame(), 2);
    }
}

/// Only the frame refused for its layouts waits: one that fails for another
/// reason after it stops the node, as before.
#[test]
fn a_frame_refused_for_another_reason_does_not_wait_in_place() {
    let split = Split::new(3);
    assert!(split.materialize(2).is_err());
    assert!(split.source().held_in_place());
    let headless = quil_types::proto::global::GlobalFrame::default();
    assert!(split.source().materialize(&headless).is_err());
    assert!(!split.source().held_in_place());
}
