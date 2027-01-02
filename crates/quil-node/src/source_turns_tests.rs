//! Which archives a worker's sources ask, over real peer listeners: requests
//! retried in step each get to every archive, those of a request whose
//! archives are passed over or whose place is forgotten too, and workers that
//! want one GLOBAL frame at once do not all ask one archive.

use crate::delivery_wiring_tests::{global_frame, peer_listener};
use crate::prover_tree_syncer_prod::ProdProverTreeSyncer;
use quil_engine::prover_tree_syncer::ProverTreeSyncer as _;
use quil_types::proto::global::{
    app_shard_service_server::AppShardServiceServer, global_service_server::GlobalServiceServer,
    AppShardFrame, FrameHeader, GlobalFrame,
};
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ARCHIVES: usize = 4;
/// Requests retried in step: as many as there are archives.
const REQUESTS: u64 = ARCHIVES as u64;
/// The number of a shard frame no archive has.
const UNHELD: u64 = 1000;

/// What was asked of which archive: a frame's number, or the first byte of a
/// proof's address.
type Asked = Arc<Mutex<Vec<(usize, u64)>>>;

/// One archive. It serves any GLOBAL frame, holds no historical proof, and
/// has the frame `n` of a shard, [`UNHELD`] apart, when `n + shift` falls on
/// it.
#[derive(Clone)]
struct Archive {
    index: usize,
    shift: usize,
    asked: Asked,
}

impl Archive {
    fn note(&self, what: u64) {
        self.asked.lock().unwrap().push((self.index, what));
    }
}

impl quil_rpc::FrameLookup for Archive {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        Err("no latest frame".into())
    }
    fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
        self.note(number);
        Ok(global_frame(number, &[&[0, 0, 5, 18, 1]]))
    }
}

#[async_trait::async_trait]
impl quil_rpc::stub_services::AppShardFrameProvider for Archive {
    async fn get_app_shard_frame(
        &self,
        filter: Vec<u8>,
        number: u64,
    ) -> Result<Option<AppShardFrame>, tonic::Status> {
        self.note(number);
        let held = number != UNHELD && (number as usize + self.shift) % ARCHIVES == self.index;
        Ok(held.then(|| AppShardFrame {
            header: Some(FrameHeader {
                address: filter,
                frame_number: number,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }
}

impl quil_rpc::global_service::ForestServer for Archive {
    fn global_vertex_proof(&self, _root: [u8; 32], address: [u8; 32]) -> Option<Vec<u8>> {
        self.note(address[0].into());
        None
    }
    fn serve_node(&self, _: &[u8], _: u32, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn serve_value(&self, _: &[u8], _: u32, _: u64, _: [u8; 32]) -> Option<Vec<u8>> {
        None
    }
    fn serve_head(&self, _: &[u8], _: u32) -> Option<(u64, [u8; 32])> {
        None
    }
    fn serve_preimage(&self, _: &[u8], _: u32, _: [u8; 32]) -> Option<Vec<u8>> {
        None
    }
    fn serve_vertex_blob(&self, _: &[u8], _: u32, _: &[u8], _: Option<u64>) -> Option<Vec<u8>> {
        None
    }
    fn resolve_root(&self, _: &[u8], _: u32, _: [u8; 32]) -> Option<(u64, u64)> {
        None
    }
    fn serve_app_manifest(
        &self,
        _: &[u8],
        _: u32,
        _: [u8; 32],
    ) -> Option<Vec<(Vec<u8>, [u8; 32], u64)>> {
        None
    }
}

/// A pool of [`ARCHIVES`] archives, and what they are asked.
async fn archives(shift: usize) -> (Arc<quil_rpc::ArchiveEndpointPool>, Asked) {
    let asked = Asked::default();
    let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
    for index in 0..ARCHIVES {
        let archive = Archive {
            index,
            shift,
            asked: asked.clone(),
        };
        let provider = Arc::new(archive.clone());
        let shard = quil_rpc::stub_services::AppShardRpcServer::with_provider(provider);
        let forest = Arc::new(archive.clone());
        let global = quil_rpc::GlobalRpcServer::new(Arc::new(archive)).with_forest_server(forest);
        let services = tonic::transport::Server::builder()
            .add_service(GlobalServiceServer::new(global))
            .add_service(AppShardServiceServer::new(shard));
        pool.add(peer_listener(services).await).await;
    }
    (pool, asked)
}

/// Asks `source` for the frames `1..=REQUESTS` of one shard, those not
/// obtained again and again in the same order, as often as there are
/// archives. Each frame is held by one archive, for each shard another.
async fn every_shard_frame_is_found<Ask, Asking>(
    case: &str,
    source: impl Fn(Arc<quil_rpc::ArchiveEndpointPool>, [u8; 32]) -> Ask,
) where
    Ask: Fn(u64) -> Asking,
    Asking: Future<Output = Option<AppShardFrame>>,
{
    for shift in 0..ARCHIVES {
        let (pool, asked) = archives(shift).await;
        let ask = source(pool, [shift as u8 + 1; 32]);
        let mut waiting: Vec<u64> = (1..=REQUESTS).collect();
        for _ in 0..ARCHIVES {
            let mut unserved = Vec::new();
            for number in waiting {
                if ask(number).await.is_none() {
                    unserved.push(number);
                }
            }
            waiting = unserved;
        }
        assert!(
            waiting.is_empty(),
            "{case}: frames {waiting:?} are never asked of the archive that has them; asked \
             (archive, frame): {:?}",
            asked.lock().unwrap()
        );
    }
}

/// A worker in the node's process.
#[tokio::test]
async fn a_thread_workers_shard_frames_each_reach_every_archive() {
    every_shard_frame_is_found("SHARD-THREAD", |pool, filter| {
        let key = quil_p2p::generate_falcon_signing_key();
        let (shard, _) = crate::master_node::worker_manager::delivery_sources(pool, Some(key));
        let shard = shard.unwrap();
        move |number| shard(filter.to_vec(), number)
    })
    .await;
}

/// What a cluster worker reads shard frames from the archives of `pool` with.
fn syncer(pool: Arc<quil_rpc::ArchiveEndpointPool>) -> Arc<ProdProverTreeSyncer> {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let hg_store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
    Arc::new(ProdProverTreeSyncer {
        master_stream_addr: String::new(),
        hg_store: hg_store.clone(),
        falcon_signing_key: quil_p2p::generate_falcon_signing_key(),
        crdt: Arc::new(quil_hypergraph::HypergraphCrdt::new(
            hg_store,
            Arc::new(quil_types::crypto::NoopInclusionProver),
        )),
        archive_pool: Some(pool),
        discover_archives_from_master: false,
    })
}

/// A cluster worker, whose archives other readers of its process pick too.
#[tokio::test]
async fn a_cluster_workers_shard_frames_each_reach_every_archive() {
    every_shard_frame_is_found("SHARD-CLUSTER", |pool, filter| {
        let syncer = syncer(pool);
        move |number| {
            let syncer = syncer.clone();
            async move { syncer.get_app_shard_frame(&filter, number).await.unwrap() }
        }
    })
    .await;
}

/// The archives asked, in turn, by `reads` reads of a frame of the shard
/// `filter` that none has.
async fn asked_in_turn(
    syncer: &ProdProverTreeSyncer,
    asked: &Asked,
    filter: [u8; 32],
    reads: usize,
) -> Vec<usize> {
    asked.lock().unwrap().clear();
    for _ in 0..reads {
        let frame = syncer.get_app_shard_frame(&filter, UNHELD).await.unwrap();
        assert!(frame.is_none());
    }
    let asked = asked.lock().unwrap();
    asked.iter().map(|(archive, _)| *archive).collect()
}

/// As many reads in a row as there are archives not passed over ask each of
/// those once: one passed over costs the reads no other archive.
#[tokio::test]
async fn reads_past_a_failed_archive_reach_every_other() {
    let (pool, asked) = archives(0).await;
    let failed = pool.get_all().await[0].clone();
    let syncer = syncer(pool);
    // A start that ignores which archive was picked passes once in 2^32 runs.
    for shard in 1..=32 {
        crate::prover_tree_syncer_prod::source_failed(&failed);
        let order = asked_in_turn(&syncer, &asked, [shard; 32], ARCHIVES - 1).await;
        let reached: BTreeSet<usize> = order.iter().copied().collect();
        assert!(
            reached.into_iter().eq(1..ARCHIVES),
            "PASSED-OVER: shard {shard}: archive 0 failed; asked {order:?}"
        );
    }
}

/// Any reads in a row, as many as there are archives, ask each once, however
/// many came before.
#[tokio::test]
async fn reads_in_a_row_reach_every_archive_from_any_read_on() {
    let (pool, asked) = archives(0).await;
    let syncer = syncer(pool);
    for shard in 1..=32 {
        let order = asked_in_turn(&syncer, &asked, [shard; 32], 2 * ARCHIVES).await;
        for row in order.windows(ARCHIVES) {
            assert_eq!(
                row.iter().collect::<BTreeSet<_>>().len(),
                ARCHIVES,
                "ROUND-SEAM: shard {shard}: {row:?} in {order:?}"
            );
        }
    }
}

/// A proof asked for again only after so many others that its place is
/// forgotten: it starts at random, not at the same three archives.
#[tokio::test]
async fn a_proof_forgotten_between_its_tries_reaches_every_archive() {
    const OTHERS: u16 = 8192;
    let (pool, asked) = archives(0).await;
    let key = quil_p2p::generate_falcon_signing_key();
    let source = crate::storage_history::from_pool(pool, key);
    // A right build misses an archive once in 4^23 runs.
    for _ in 0..24 {
        assert!(source([9; 32], [1; 32]).await.is_err());
        for other in 0..OTHERS {
            let mut address = [2; 32];
            address[30..].copy_from_slice(&other.to_be_bytes());
            drop(source([9; 32], address));
        }
    }
    let asked = asked.lock().unwrap();
    let reached: BTreeSet<usize> = asked.iter().map(|(archive, _)| *archive).collect();
    assert_eq!(
        reached.len(),
        ARCHIVES,
        "FORGOTTEN: the proof was asked of the archives {reached:?} only"
    );
}

/// Proofs no archive holds, retried in step: each is asked of every archive,
/// three per attempt.
#[tokio::test]
async fn historical_proofs_each_reach_every_archive() {
    let (pool, asked) = archives(0).await;
    let key = quil_p2p::generate_falcon_signing_key();
    let source = crate::storage_history::from_pool(pool, key);
    for _ in 0..ARCHIVES {
        for proof in 1..=REQUESTS {
            assert!(source([9; 32], [proof as u8; 32]).await.is_err());
        }
    }
    let asked = asked.lock().unwrap();
    for proof in 1..=REQUESTS {
        let of = asked.iter().filter(|(_, what)| *what == proof);
        let reached: BTreeSet<usize> = of.map(|(archive, _)| *archive).collect();
        assert_eq!(
            reached.len(),
            ARCHIVES,
            "PROOF-TURNS: proof {proof} was asked of the archives {reached:?} only"
        );
    }
}

/// Workers that want one GLOBAL frame at once, each through its own source.
#[tokio::test]
async fn workers_wanting_one_global_frame_start_at_different_archives() {
    const WORKERS: usize = 32;
    let (pool, asked) = archives(0).await;
    let key = quil_p2p::generate_falcon_signing_key();
    for _ in 0..WORKERS {
        let (_, global) =
            crate::master_node::worker_manager::delivery_sources(pool.clone(), Some(key.clone()));
        assert!(global.unwrap()(40, Vec::new(), 0).await.is_some());
    }
    let mut first = [0; ARCHIVES];
    for (archive, _) in asked.lock().unwrap().iter() {
        first[*archive] += 1;
    }
    assert_eq!(first.iter().sum::<usize>(), WORKERS);
    // A right build has all start at one of four once in 4^31 runs.
    assert!(
        first.iter().all(|&workers| workers < WORKERS),
        "GLOBAL-BURST: workers that asked each archive first: {first:?}"
    );
}
