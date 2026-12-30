//! The worker's loop over a real archive's stores and execution.
use super::*;
use crate::master_node::archive_sync::fh_r1_tests::Rig;
use quil_forest::{Forest, Phase, PHASES};
use quil_types::proto::global::GlobalFrame;
use quil_types::store::{ClockStore as _, ShardsStore as _};
use std::time::Duration;

const APP: [u8; 32] = [0x44; 32];
/// The duty the materializer follows a refused layout under.
const LAYOUT_REFRESH: &str = "shard layout refresh after a GLOBAL commit";

/// Register `prefixes` as the shards of the application, and no others.
fn register(rig: &Rig, prefixes: &[Vec<u32>]) {
    let shards = quil_store::RocksShardsStore::new(rig.db.inner());
    let txn = rig.clock.new_transaction(false).unwrap();
    for row in shards.range_app_shards().unwrap() {
        shards
            .delete_app_shard(txn.as_ref(), &row.shard_key, &row.prefix)
            .unwrap();
    }
    for prefix in prefixes {
        let shard = quil_types::store::ShardInfo {
            shard_key: [vec![0; 3], APP.to_vec()].concat(),
            prefix: prefix.clone(),
            size: vec![],
            data_shards: 1,
            commitment: vec![],
        };
        shards.put_app_shard(txn.as_ref(), &shard).unwrap();
    }
    txn.commit().unwrap();
}

/// The row of the application's vertex adds root, and what it held before it
/// was overwritten so that no read decodes it. Its record and the stored sizes,
/// which could make up for it, are dropped.
fn damage_root(rig: &Rig) -> (Vec<u8>, Vec<u8>) {
    let db = rig.db.inner();
    let phase = Phase::VertexAdds;
    let forest = Forest::with_namespace(db.clone(), quil_store::FOREST_NAMESPACE);
    let head = forest.read_head_version(&APP, phase).unwrap().unwrap();
    let root = forest.shard_phase_root(&APP, phase, head).unwrap().unwrap();
    let record = quil_store::encoding::hypergraph_root_version_key("vertex", "adds", &APP, &root);
    db.delete(record).unwrap();
    for phase in PHASES {
        forest.clear_size_index(&APP, phase).unwrap();
    }
    let mut prefix = quil_store::FOREST_NAMESPACE.to_vec();
    prefix.extend_from_slice(&[3, 33, phase as u8]);
    prefix.extend_from_slice(&APP);
    prefix.push(b'n');
    // Then the node's version and its depth, eight bytes each.
    let depth = prefix.len() + 8;
    let mut rows = db.raw_iterator();
    rows.seek(&prefix);
    let mut newest = None;
    while let Some((key, node)) = rows.item().filter(|(key, _)| key.starts_with(&prefix)) {
        if key[depth..depth + 8] == [0; 8] {
            newest = Some((key.to_vec(), node.to_vec()));
        }
        rows.next();
    }
    rows.status().unwrap();
    let (row, held) = newest.expect("a root node");
    db.put(&row, b"bad").unwrap();
    (row, held)
}

fn worker(rig: &Rig) -> GlobalMaterializer {
    let prover_only = Arc::new(std::sync::atomic::AtomicBool::new(false));
    GlobalMaterializer {
        m: rig.source.clone(),
        cov: Arc::new(quil_engine::coverage::CoverageMonitor::new(
            rig.registry.clone(),
            Arc::new(quil_engine::event_distributor::InMemoryEventDistributor::new()),
            quil_engine::coverage::CoverageThresholds::mainnet(),
            prover_only,
        )),
        mc: Arc::new(quil_engine::message_collector::MessageCollector::new()),
        cf: quil_engine::current_frame::CurrentFrame::new(),
        pa: Vec::new(),
        cs: rig.clock.clone(),
        crdt: rig.crdt.clone(),
        shards_store: Arc::new(quil_store::RocksShardsStore::new(rig.db.inner())),
        sizes: Default::default(),
        registry: rig.registry.clone(),
        finalization: Default::default(),
        ingest: None,
        app_ingest: Default::default(),
        records: Default::default(),
        record_floor: None,
        materializer_probe: quil_types::thread_probe::ThreadProbe::new(),
    }
}

/// A frame that split a shard whose sizes the store refuses stands; the next
/// one waits, the worker with it, and executes without another signal once the
/// row reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_waits_for_an_owed_layout_and_goes_on_by_itself() {
    let rig = Rig::new();
    for key in [0x01, 0x02, 0x81, 0x82] {
        let vertex = quil_hypergraph::Location {
            app_address: APP,
            data_address: [key; 32],
        };
        rig.crdt.add_vertex(&vertex, &[key; 48]).unwrap();
    }
    rig.crdt.commit(0).unwrap();
    register(&rig, &[vec![]]);
    rig.manager.try_refresh_shard_prefixes().unwrap();
    let store = |frame: &GlobalFrame| rig.clock.put_global_frame(frame, None).unwrap();
    let executed = || rig.source.last_materialized_frame();
    let failures = || quil_engine::bounded_warn::failing_attempts(LAYOUT_REFRESH);

    let (row, held) = damage_root(&rig);
    register(&rig, &[vec![0], vec![128]]);
    let first = rig.next_frame(&rig.genesis, Vec::new());
    store(&first);
    let (signal, signals) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn(worker(&rig).run(signals));
    signal.send((first.clone(), 1)).unwrap();
    while executed() < 1 && !running.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(executed(), 1, "the frame that split the shard stands");

    let second = rig.next_frame(&first, Vec::new());
    store(&second);
    // A worker that stopped takes no frame: the check below names that.
    let _ = signal.send((second, 2));
    while failures() < Some(3) && !running.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !running.is_finished(),
        "LAYOUT-STOPS: the worker stopped over a layout it owes"
    );
    assert_eq!(executed(), 1, "a frame executed on the old layout");

    rig.db.inner().put(&row, &held).unwrap();
    while executed() < 2 && !running.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(executed(), 2, "LAYOUT-STUCK: the row reads");
    assert_eq!(failures(), None);
    drop(signal);
    running.await.unwrap().unwrap();
}

/// The splits this node proposes at frame 1, which it led, when the newest
/// frame it knows is `newest`.
async fn splits_proposed(newest: u64) -> usize {
    use quil_types::consensus::{ControlEventType, EventDistributor as _};
    let rig = Rig::new();
    let frame = rig.next_frame(&rig.genesis, Vec::new());
    rig.clock.put_global_frame(&frame, None).unwrap();

    let registry = quil_engine::test_support::TestProverRegistry::new();
    registry.set_summaries(
        (0..20u8)
            .map(|shard| quil_types::consensus::ProverShardSummary {
                filter: vec![shard; 32],
                status_counts: [(quil_types::consensus::ProverStatus::Active, 40)].into(),
                total_size: 0,
            })
            .collect(),
    );
    let events = Arc::new(quil_engine::event_distributor::InMemoryEventDistributor::new());
    let mut proposed = events.subscribe("test");
    let mut worker = worker(&rig);
    worker.pa = frame.header.as_ref().unwrap().prover.clone();
    worker.cov = Arc::new(quil_engine::coverage::CoverageMonitor::new(
        Arc::new(registry),
        events.clone(),
        quil_engine::coverage::CoverageThresholds::mainnet(),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    ));
    worker.cf.observe(newest);

    let (signal, signals) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn(worker.run(signals));
    signal.send((frame, 1)).unwrap();
    while rig.source.last_materialized_frame() < 1 && !running.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The worker ends its pass, the proposals with it, before it stops.
    drop(signal);
    running.await.unwrap().unwrap();
    assert_eq!(rig.source.last_materialized_frame(), 1);
    std::iter::from_fn(|| proposed.try_recv().ok())
        .filter(|event| event.event_type == ControlEventType::ShardSplitEligible)
        .count()
}

/// A split is signed at the newest frame, not at the one executed: a node that
/// executes the frames it led again would give its places back before the state
/// it counts from shows their splits, and propose a full cap each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_proposes_splits_only_from_a_recent_state() {
    let lag = 20;
    assert_eq!(
        splits_proposed(1 + lag).await,
        quil_engine::coverage::MAX_SPLITS_PER_EPOCH as usize,
        "REPLAY-RECENT: a leader with a recent state proposes"
    );
    assert_eq!(
        splits_proposed(2 + lag).await,
        0,
        "REPLAY-SPLITS: a leader proposed splits from an old state"
    );
}

/// While a stopped pull leaves the prover tree partly written the worker
/// neither ingests nor executes the finalized frame, but stores it, since the
/// repair is pinned by the frames stored. Once a pull ends whole it goes on
/// without another signal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_worker_waits_for_a_whole_prover_tree_and_goes_on_by_itself() {
    use super::super::partial_pull_tests::{pull, stopped, DyingArchive};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let rig = Rig::new();
    let (archive, whole) = stopped(&rig).await;
    let first = archive.next_frame(&rig.genesis, Vec::new());
    let ingested = Arc::new(AtomicUsize::new(0));
    let counted = ingested.clone();
    let hook = quil_engine::global_finalization::SequencedIngest::new(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    });
    let pipeline = Arc::new(rig.pipeline_with(hook.clone()));
    assert!(pipeline.offer(first.clone()));
    let mut held = worker(&rig);
    held.ingest = Some(hook);
    assert!(held.finalization.set(pipeline).is_ok());
    let executed = || rig.source.last_materialized_frame();

    let (signal, signals) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn(held.run(signals));
    signal.send((first, 1)).unwrap();
    while rig.clock.get_global_frame(1).is_err() && !running.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!running.is_finished(), "the worker waits for the tree");
    assert_eq!(
        ingested.load(Ordering::SeqCst),
        0,
        "INGESTED_ON_MIX: the worker ran a frame's ingest on a partly pulled tree"
    );
    assert_eq!(executed(), 0);

    let pulled = pull(&rig.crdt, DyingArchive::alive(&archive.crdt), whole).await;
    assert!(matches!(pulled, Ok(Some(_))), "SETUP: whole: {pulled:?}");
    while executed() < 1 && !running.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(executed(), 1, "the tree is whole");
    drop(signal);
    running.await.unwrap().unwrap();
}
