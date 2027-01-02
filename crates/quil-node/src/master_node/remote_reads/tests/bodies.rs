//! Forwarded coin scans with kept bodies, against an archive's own handler.

use std::sync::atomic::AtomicBool;

use prost::Message;
use quil_execution::token_intrinsic::coin_blocks::{
    block_for_address, creation_width, position, INITIAL_BLOCK_BITS,
};
use quil_execution::token_intrinsic::state::{coin_identity, network_identifier};
use quil_lattice_ct::confidential::coin_tree::RootRecord;
use quil_lattice_ct::confidential::relation::membership::{Node, NODE_BYTES};
use quil_lattice_ct::confidential::transfer::{parameter_context, Output};
use quil_lattice_ct::confidential::AmountCommitment;
use quil_rpc::stub_services::AppShardRpcServer;
use quil_store::coin_bodies::{CoinBodyCache, COIN_BODY_BYTES, COIN_BODY_ENTRY_BYTES};
use quil_types::store::CoinWitnessProvider;

use super::*;

type Id = [u8; 32];

const DOMAIN: Id = [3; 32];
/// Coins of the scans below: three pages of 64 and one of 8.
const COINS: u64 = 200;
const PAGES: usize = 4;

fn context() -> Id {
    parameter_context(&network_identifier(1), &DOMAIN)
}

/// `output` as a coin of `frame` at the address it has, in the block of that
/// address at `width`.
fn placed(frame: u64, output: &Output, width: u8, local: u64) -> CoinData {
    let (address, _) = coin_identity(&context(), frame, output).unwrap();
    let block = block_for_address(width, &address).unwrap();
    CoinData {
        address,
        frame_number: frame,
        position: position(width, block, local).unwrap(),
        owner: output.owner.to_vec(),
        commitment: output.commitment.to_bytes().to_vec(),
        memo: output.memo.to_vec(),
    }
}

/// The `index`-th made-up coin.
fn coin(index: u64) -> CoinData {
    let mut commitment = vec![0; 10368];
    commitment[0] = 1 + (index % 7) as u8;
    let mut owner = [0; 3648];
    owner[..8].copy_from_slice(&index.to_be_bytes());
    let output = Output {
        owner,
        commitment: AmountCommitment::from_bytes(&commitment).unwrap(),
        memo: [index as u8; 1115],
    };
    placed(1 + index, &output, INITIAL_BLOCK_BITS, index)
}

fn coins(indices: std::ops::Range<u64>) -> Vec<CoinData> {
    indices.map(coin).collect()
}

/// The `back`-th address before `coin`'s, held by an escrow: a record that
/// takes a place in an archive's read and is no coin.
fn escrow_before(coin: &CoinData, back: u64) -> CoinData {
    let mut address = coin.address;
    let end = u64::from_be_bytes(address[24..].try_into().unwrap());
    address[24..].copy_from_slice(&(end - back).to_be_bytes());
    CoinData {
        address,
        frame_number: 0,
        position: 0,
        owner: Vec::new(),
        commitment: Vec::new(),
        memo: Vec::new(),
    }
}

fn copy(coin: &CoinData) -> CoinData {
    CoinData {
        address: coin.address,
        frame_number: coin.frame_number,
        position: coin.position,
        owner: coin.owner.clone(),
        commitment: coin.commitment.clone(),
        memo: coin.memo.clone(),
    }
}

/// A snapshot's records: coins, and escrows, which have no body here.
type Snapshot = (Id, Vec<CoinData>);

/// An archive's store: its snapshots, the last one current.
#[derive(Clone, Default)]
struct Snapshots(Arc<parking_lot::Mutex<Vec<Snapshot>>>);

impl Snapshots {
    fn add(&self, mut coins: Vec<CoinData>) {
        coins.sort_by_key(|coin| coin.address);
        let mut snapshots = self.0.lock();
        let id = [snapshots.len() as u8 + 1; 32];
        snapshots.push((id, coins));
    }

    /// The current snapshot's coins.
    fn current(&self) -> Vec<CoinData> {
        self.0.lock().last().unwrap().1.iter().map(copy).collect()
    }
}

impl CoinWitnessProvider for Snapshots {
    fn coin_page(
        &self,
        domain: &Id,
        id: Option<&Id>,
        after: Option<&Id>,
    ) -> quil_types::error::Result<Option<CoinPageData>> {
        assert_eq!(domain, &DOMAIN);
        let snapshots = self.0.lock();
        let (id, coins) = match id {
            Some(id) => snapshots.iter().find(|(held, _)| held == id).unwrap(),
            None => snapshots.last().unwrap(),
        };
        let first = after.map_or(0, |after| {
            coins.partition_point(|coin| coin.address <= *after)
        });
        let end = coins.len().min(first + 8);
        let root = RootRecord {
            context: context(),
            depth: 32,
            coins: coins.len() as u64,
            root: Node::from_bytes(&[id[0]; NODE_BYTES]).unwrap(),
        };
        Ok(Some(CoinPageData {
            change_cursor: Vec::new(),
            network: network_identifier(1),
            snapshot_id: *id,
            root_record: root.encode().unwrap().to_vec(),
            coins: (coins[first..end].iter())
                .filter(|record| !record.owner.is_empty())
                .map(copy)
                .collect(),
            cursor: coins[..end].last().map(|coin| coin.address),
            has_more: end < coins.len(),
        }))
    }

    fn coin_scan_remaining(&self, _: &Id, _: &Id) -> Option<Duration> {
        Some(Duration::from_secs(3600))
    }
}

type Change = Box<dyn Fn(&mut ListShardCoinsResponse) + Send + Sync>;

type Refuses = Box<dyn Fn(&ListShardCoinsRequest) -> bool + Send + Sync>;

/// An archive's handler over [`Snapshots`], with what it was asked and sent.
struct ArchiveState {
    handler: AppShardRpcServer,
    asked: parking_lot::Mutex<Vec<ListShardCoinsRequest>>,
    sent_bytes: AtomicU64,
    /// It runs a build that knows no lists.
    old: AtomicBool,
    change: parking_lot::Mutex<Option<Change>>,
    /// The requests it fails.
    refuses: parking_lot::Mutex<Option<Refuses>>,
}

#[derive(Clone)]
struct Archive {
    snapshots: Snapshots,
    state: Arc<ArchiveState>,
    endpoint: String,
}

impl Archive {
    /// An archive holding `coins`, serving on a local port.
    async fn of(coins: Vec<CoinData>) -> Self {
        let snapshots = Snapshots::default();
        snapshots.add(coins);
        let handler = AppShardRpcServer::with_provider(Arc::new(NoFrames))
            .with_coin_scan(Arc::new(snapshots.clone()), Arc::new(|_| true));
        let state = Arc::new(ArchiveState {
            handler,
            asked: Default::default(),
            sent_bytes: AtomicU64::new(0),
            old: AtomicBool::new(false),
            change: Default::default(),
            refuses: Default::default(),
        });
        let (endpoint, _) = serve(Served(state.clone())).await;
        Self {
            snapshots,
            state,
            endpoint,
        }
    }

    fn change(&self, change: impl Fn(&mut ListShardCoinsResponse) + Send + Sync + 'static) {
        *self.state.change.lock() = Some(Box::new(change));
    }

    fn refuse(&self, refuses: impl Fn(&ListShardCoinsRequest) -> bool + Send + Sync + 'static) {
        *self.state.refuses.lock() = Some(Box::new(refuses));
    }

    /// Fail the next `count` requests that are `of` a kind.
    fn refuse_next(&self, count: u64, of: fn(&ListShardCoinsRequest) -> bool) {
        let failed = AtomicU64::new(0);
        self.refuse(move |request| of(request) && failed.fetch_add(1, Ordering::SeqCst) < count);
    }

    /// The requests since the last call.
    fn asked(&self) -> Vec<ListShardCoinsRequest> {
        std::mem::take(&mut self.state.asked.lock())
    }

    /// A node that forwards its wallet's reads here and keeps `limit` bytes
    /// of bodies.
    async fn node(&self, limit: u64) -> ForwardingNode {
        let dir = tempfile::tempdir().unwrap();
        // A build host's disk can be fuller than the floor a node keeps.
        let cache = CoinBodyCache::new(dir.path().join("coin-bodies"), limit)
            .unwrap()
            .with_free_disk_floor(0);
        self.node_with(dir, cache).await
    }

    async fn node_with(&self, dir: tempfile::TempDir, cache: CoinBodyCache) -> ForwardingNode {
        let cache = Arc::new(cache);
        let reader = plaintext_reader(&self.endpoint, Duration::from_secs(2))
            .await
            .with_coin_bodies(Some(cache.clone()));
        ForwardingNode {
            reader: Arc::new(reader),
            cache,
            _dir: dir,
        }
    }

    /// A node that keeps no bodies: what it passes on is the archive's page.
    async fn plain(&self) -> PeerCoinReader {
        plaintext_reader(&self.endpoint, Duration::from_secs(2)).await
    }

    /// The archive's own full pages of its current snapshot.
    async fn full_pages(&self) -> Vec<Vec<u8>> {
        let pages = scan(&self.plain().await).await.unwrap();
        self.asked();
        pages
    }
}

struct ForwardingNode {
    reader: Arc<PeerCoinReader>,
    cache: Arc<CoinBodyCache>,
    _dir: tempfile::TempDir,
}

impl ForwardingNode {
    /// Scan once, so that the next scan asks for lists.
    async fn warm(&self, archive: &Archive) {
        scan(&self.reader).await.unwrap();
        archive.asked();
    }
}

struct Served(Arc<ArchiveState>);

#[tonic::async_trait]
impl AppShardService for Served {
    async fn list_shard_coins(
        &self,
        request: Request<ListShardCoinsRequest>,
    ) -> Result<Response<ListShardCoinsResponse>, Status> {
        let old = self.0.old.load(Ordering::SeqCst);
        let mut asked = request.into_inner();
        self.0.asked.lock().push(asked.clone());
        if (self.0.refuses.lock().as_ref()).is_some_and(|refuses| refuses(&asked)) {
            return Err(Status::internal("refused by the test"));
        }
        asked.omit_bodies &= !old;
        let mut page = self
            .0
            .handler
            .list_shard_coins(Request::new(asked))
            .await?
            .into_inner();
        if let Some(change) = &*self.0.change.lock() {
            change(&mut page);
        }
        let bytes = page.encoded_len() as u64;
        self.0.sent_bytes.fetch_add(bytes, Ordering::SeqCst);
        Ok(Response::new(page))
    }

    async fn get_app_shard_frame(
        &self,
        _: Request<GetAppShardFrameRequest>,
    ) -> Result<Response<AppShardFrameResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }

    async fn get_app_shard_proposal(
        &self,
        _: Request<GetAppShardProposalRequest>,
    ) -> Result<Response<AppShardProposalResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }

    async fn list_shard_coin_changes(
        &self,
        _: Request<quil_types::proto::global::ListShardCoinChangesRequest>,
    ) -> Result<Response<quil_types::proto::global::ListShardCoinChangesResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }

    async fn list_shard_legacy_coins(
        &self,
        _: Request<ListLegacyCoinsRequest>,
    ) -> Result<Response<ListLegacyCoinsResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }

    async fn get_shard_coin_witnesses(
        &self,
        _: Request<GetShardCoinWitnessesRequest>,
    ) -> Result<Response<GetShardCoinWitnessesResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }

    async fn list_shard_escrows(
        &self,
        _: Request<ListShardCoinsRequest>,
    ) -> Result<Response<ListShardEscrowsResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }

    async fn get_shard_vertex(
        &self,
        _: Request<GetShardVertexRequest>,
    ) -> Result<Response<GetShardVertexResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }

    async fn get_shard_outgoing_history(
        &self,
        _: Request<GetShardOutgoingHistoryRequest>,
    ) -> Result<Response<GetShardOutgoingHistoryResponse>, Status> {
        Err(Status::unimplemented("not served"))
    }
}

/// Every byte a wallet gets of `page`.
fn encoded(page: &CoinPageData) -> Vec<u8> {
    let coins = (page.coins.iter())
        .map(|coin| ShardCoin {
            address: coin.address.to_vec(),
            frame_number: coin.frame_number,
            position: coin.position,
            owner: coin.owner.clone(),
            commitment: coin.commitment.clone(),
            memo: coin.memo.clone(),
        })
        .collect();
    ListShardCoinsResponse {
        network: page.network.to_vec(),
        snapshot_id: page.snapshot_id.to_vec(),
        root_record: page.root_record.clone(),
        coins,
        cursor: page.cursor.map(|id| id.to_vec()).unwrap_or_default(),
        has_more: page.has_more,
        change_cursor: page.change_cursor.clone(),
        ..Default::default()
    }
    .encode_to_vec()
}

/// A wallet's whole scan through `reader`, each page as the wallet gets it.
async fn scan(reader: &PeerCoinReader) -> Result<Vec<Vec<u8>>, String> {
    let (mut pages, mut snapshot, mut after) = (Vec::new(), None, None);
    loop {
        let page = reader.coin_page(DOMAIN, snapshot, after, 64).await?;
        pages.push(encoded(&page));
        if !page.has_more {
            return Ok(pages);
        }
        snapshot = Some(page.snapshot_id);
        after = page.cursor;
    }
}

fn lists(asked: &[ListShardCoinsRequest]) -> usize {
    asked.iter().filter(|request| request.omit_bodies).count()
}

fn without_snapshot(asked: &[ListShardCoinsRequest]) -> usize {
    (asked.iter())
        .filter(|request| request.snapshot_id.is_empty())
        .count()
}

/// Room for every coin of a test.
const AMPLE: u64 = 1 << 30;

#[tokio::test]
async fn a_page_from_a_list_is_the_archives_full_page() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    let full = archive.full_pages().await;
    assert_eq!(full.len(), PAGES);

    assert!(scan(&node.reader).await.unwrap() == full, "a cold cache");
    let asked = archive.asked();
    assert_eq!((asked.len(), lists(&asked)), (PAGES, 0), "a cold cache");

    assert!(scan(&node.reader).await.unwrap() == full, "a warm cache");
    let asked = archive.asked();
    assert_eq!((asked.len(), lists(&asked)), (PAGES, PAGES), "a warm cache");

    archive.snapshots.add(coins(0..COINS + 3));
    let full = archive.full_pages().await;
    let partly = scan(&node.reader).await.unwrap();
    assert!(partly == full, "a partly warm cache");
    let asked = archive.asked();
    assert_eq!(lists(&asked), PAGES);
    assert!((1..=3).contains(&(asked.len() - PAGES)), "{}", asked.len());
    for fetch in asked.iter().filter(|request| !request.omit_bodies) {
        assert_eq!(fetch.max_coins, 8);
        assert_eq!(fetch.snapshot_id, vec![2; 32], "of the scan's snapshot");
    }
}

/// A warm scan over a snapshot with one new coin right behind `escrows`
/// escrows is the scan by full pages.
async fn a_new_coin_behind(escrows: u64) {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    node.warm(&archive).await;
    let new = coin(COINS);
    let mut records = coins(0..COINS + 1);
    records.extend((1..=escrows).map(|back| escrow_before(&new, back)));
    archive.snapshots.add(records);
    let full = archive.full_pages().await;
    let warm = scan(&node.reader).await;
    let warm = warm.unwrap_or_else(|error| panic!("{escrows} escrows stop the scan: {error}"));
    assert!(warm == full, "{escrows} escrows: another scan");
    // The small page that ended before the coin, then the whole one.
    let asked = archive.asked();
    assert_eq!(
        (asked.len(), lists(&asked)),
        (full.len() + 2, full.len()),
        "requests with {escrows} escrows"
    );
    assert!(scan(&node.reader).await.unwrap() == full);
    assert_eq!(archive.asked().len(), full.len(), "the body was not kept");
}

#[tokio::test]
async fn a_new_coin_behind_eight_escrows_is_scanned() {
    a_new_coin_behind(8).await;
}

#[tokio::test]
async fn a_new_coin_behind_nine_escrows_is_scanned() {
    a_new_coin_behind(9).await;
}

/// A page that lacks many bodies is fetched whole, once, and the rest of the
/// scan asks for full pages.
#[tokio::test]
async fn a_list_of_mostly_new_coins_becomes_full_pages() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    node.warm(&archive).await;
    archive.snapshots.add(coins(COINS..2 * COINS));
    let full = archive.full_pages().await;
    assert!(scan(&node.reader).await.unwrap() == full);
    let asked = archive.asked();
    assert_eq!((asked.len(), lists(&asked)), (PAGES + 1, 1));
}

#[tokio::test]
async fn a_damaged_kept_body_is_fetched_again() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    let full = archive.full_pages().await;
    node.warm(&archive).await;
    let damaged = copy(&archive.snapshots.current()[70]);
    let mut body = [damaged.owner, damaged.commitment, damaged.memo].concat();
    body[COIN_BODY_BYTES - 1] ^= 1;
    node.cache.damage(&DOMAIN, &damaged.address, &body);
    for fetches in [1, 0] {
        let whole = scan(&node.reader).await.unwrap() == full;
        assert!(whole, "a damaged body was passed on, {fetches} to fetch");
        let asked = archive.asked();
        assert_eq!((asked.len(), lists(&asked)), (PAGES + fetches, PAGES));
    }
}

#[tokio::test]
async fn a_page_carries_the_position_its_snapshot_lists() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    node.warm(&archive).await;
    let mut moved = archive.snapshots.current();
    for coin in &mut moved {
        coin.position += 1000;
    }
    archive.snapshots.add(moved);
    let full = archive.full_pages().await;
    assert!(
        scan(&node.reader).await.unwrap() == full,
        "other positions than the snapshot's"
    );
    let asked = archive.asked();
    assert_eq!((asked.len(), lists(&asked)), (PAGES, PAGES));
}

#[tokio::test]
async fn a_coin_that_left_the_snapshot_is_not_returned() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    node.warm(&archive).await;
    let mut left = archive.snapshots.current();
    let gone = left.remove(5);
    archive.snapshots.add(left);
    let full = archive.full_pages().await;
    let page = node.reader.coin_page(DOMAIN, None, None, 64).await.unwrap();
    assert!(
        page.coins.iter().all(|coin| coin.address != gone.address),
        "a coin came back from the cache"
    );
    assert!(
        encoded(&page) == full[0],
        "another page than the snapshot's"
    );
}

#[tokio::test]
async fn a_body_its_address_does_not_cover_fails_the_page_and_is_not_kept() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    archive.change(|page| {
        if let Some(coin) = page.coins.last_mut().filter(|coin| !coin.memo.is_empty()) {
            coin.memo[0] ^= 1;
        }
    });
    let refusal = node.reader.coin_page(DOMAIN, None, None, 64).await;
    let refusal = (refusal.err()).expect("a page with a wrong body was passed on");
    assert!(refusal.contains("does not match its address"), "{refusal}");
    assert_eq!(node.cache.bodies(), 0, "bodies of a failed page were kept");

    // The same from a page that fetches what a list names.
    *archive.state.change.lock() = None;
    node.warm(&archive).await;
    let kept = node.cache.bodies();
    archive.snapshots.add(coins(0..COINS + 1));
    let new = coin(COINS).address.to_vec();
    archive.change(move |page| {
        for coin in &mut page.coins {
            if coin.address == new && !coin.memo.is_empty() {
                coin.memo[0] ^= 1;
            }
        }
    });
    let refusal = scan(&node.reader).await.expect_err("a wrong fetched body");
    assert!(refusal.contains("does not match its address"), "{refusal}");
    assert_eq!(node.cache.bodies(), kept, "a wrong fetched body was kept");
}

/// An archive of an older build ignores the field and answers in full.
#[tokio::test]
async fn an_archive_without_lists_serves_the_scan() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    let full = archive.full_pages().await;
    node.warm(&archive).await;
    archive.state.old.store(true, Ordering::SeqCst);
    assert!(
        scan(&node.reader).await.expect("the scan ends") == full,
        "other pages from an older archive"
    );
    let asked = archive.asked();
    assert_eq!((asked.len(), lists(&asked)), (PAGES, PAGES));
}

#[tokio::test]
async fn a_full_or_failing_cache_leaves_every_page_whole() {
    let archive = Archive::of(coins(0..COINS)).await;
    let full = archive.full_pages().await;
    let small = archive.node(20 * COIN_BODY_ENTRY_BYTES).await;
    for _ in 0..2 {
        assert!(scan(&small.reader).await.expect("at the limit") == full);
        assert!(small.cache.bodies() <= 20, "{}", small.cache.bodies());
    }
    for warm in [true, false] {
        let failing = archive.node(AMPLE).await;
        if warm {
            failing.warm(&archive).await;
        }
        // Its disk fails once the scan has begun, and the next scan finds it
        // failing.
        let cache = failing.cache.clone();
        archive.change(move |_| cache.refuse_writes(true));
        for _ in 0..2 {
            assert!(scan(&failing.reader).await.expect("a failing disk") == full);
        }
        archive.change(|_| {});
    }
}

/// Bodies nobody asks for again, filling the cache, do not keep a wallet's
/// own scan from being kept.
#[tokio::test]
async fn bodies_no_finished_scan_listed_make_room() {
    let archive = Archive::of(coins(1000..1300)).await;
    let node = archive.node(250 * COIN_BODY_ENTRY_BYTES).await;
    let (mut snapshot, mut after) = (None, None);
    for _ in 0..4 {
        let page = node.reader.coin_page(DOMAIN, snapshot, after, 64).await;
        let page = page.unwrap();
        assert!(page.has_more, "premise: that scan is never finished");
        (snapshot, after) = (Some(page.snapshot_id), page.cursor);
    }
    assert!(node.cache.bodies() >= 240, "premise: the cache is full");
    archive.snapshots.add(coins(0..COINS));
    let full = archive.full_pages().await;
    assert!(scan(&node.reader).await.unwrap() == full);
    archive.asked();
    assert!(scan(&node.reader).await.unwrap() == full);
    let asked = archive.asked();
    assert_eq!(
        (asked.len(), lists(&asked)),
        (PAGES, PAGES),
        "the second scan of the same coins fetched bodies"
    );
}

/// Every request without a snapshot id starts a scan on the archive, so a
/// first page that cannot be completed must not be asked for again and again.
#[tokio::test]
async fn a_first_page_without_bodies_or_mark_starts_one_scan() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    archive.change(|page| {
        for coin in &mut page.coins {
            coin.owner.clear();
            coin.commitment.clear();
            coin.memo.clear();
        }
        page.bodies_omitted = false;
    });
    let plain = archive.plain().await;
    let as_today = plain.coin_page(DOMAIN, None, None, 64).await.unwrap();
    assert_eq!(as_today.coins.len(), 64);
    let today = without_snapshot(&archive.asked());
    assert_eq!(today, 1);
    let refusal = node.reader.coin_page(DOMAIN, None, None, 64).await;
    assert!(refusal.is_err(), "a page without bodies was passed on");
    assert_eq!(
        without_snapshot(&archive.asked()),
        today,
        "scans one wallet call started on the archive"
    );
    assert_eq!(node.cache.bodies(), 0);
}

#[tokio::test]
async fn a_cache_that_cannot_keep_asks_for_full_pages_once() {
    let archive = Archive::of(coins(0..COINS)).await;
    let unwritable = archive.node(AMPLE).await;
    unwritable.cache.refuse_writes(true);
    let dir = tempfile::tempdir().unwrap();
    let cache = CoinBodyCache::new(dir.path().join("coin-bodies"), AMPLE)
        .unwrap()
        .with_free_disk_floor(u64::MAX);
    let at_floor = archive.node_with(dir, cache).await;
    let too_small = archive.node(20 * COIN_BODY_ENTRY_BYTES).await;
    let off = archive.plain().await;
    for (what, reader) in [
        ("off", &off),
        ("not writable", &unwritable.reader),
        ("at the disk floor", &at_floor.reader),
        ("full", &too_small.reader),
    ] {
        for round in 0..2 {
            assert_eq!(scan(reader).await.unwrap().len(), PAGES);
            let asked = archive.asked();
            assert_eq!(
                (asked.len(), lists(&asked)),
                (PAGES, 0),
                "requests for {PAGES} wallet pages, scan {round}, cache {what}"
            );
        }
    }
    assert!(
        CoinBodyCache::new(std::path::PathBuf::from("unused"), 0).is_none(),
        "a limit of 0 turns the cache off"
    );
}

#[tokio::test]
async fn fetched_bodies_are_not_pages_of_the_scan() {
    let logs = Capture::default();
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    node.warm(&archive).await;
    archive.snapshots.add(coins(0..COINS + 3));
    let sent = archive.state.sent_bytes.load(Ordering::SeqCst);
    let _guard = logs.install();
    scan(&node.reader).await.unwrap();
    let sent = archive.state.sent_bytes.load(Ordering::SeqCst) - sent;
    assert!(
        archive.asked().len() > PAGES,
        "premise: bodies were fetched"
    );
    let ends = logs.lines_with("forwarded coin scan");
    assert_eq!(ends.len(), 1, "{ends:?}");
    for part in [
        "forwarded coin scan finished",
        "pages=4 ",
        "coins=203 ",
        "asked_per_page=64 ",
        "bodies_from_cache=200 ",
        "bodies_fetched=3 ",
        &format!("bytes={sent}"),
    ] {
        assert!(ends[0].contains(part), "no {part:?} in {}", ends[0]);
    }
}

/// A list held while its whole page does not get through is completed by a
/// smaller page; it was asked for before the page size shrank.
#[tokio::test]
async fn a_held_list_is_completed_by_a_smaller_page() {
    let archive = Archive::of(coins(0..COINS)).await;
    let node = archive.node(AMPLE).await;
    node.warm(&archive).await;
    archive.snapshots.add(coins(COINS..2 * COINS));
    let plain = archive.plain().await;
    let expected = plain.coin_page(DOMAIN, None, None, 16).await.unwrap();
    archive.asked();
    // A list and 16 whole coins get through on a connection, 64 do not.
    let limit = Arc::new(AtomicU64::new(500_000));
    let path = cutting_path(archive.endpoint.clone(), limit).await;
    let reader = plaintext_reader(&path, Duration::from_secs(20))
        .await
        .with_coin_bodies(Some(node.cache.clone()));
    let page = reader.coin_page(DOMAIN, None, None, 64).await;
    let page = page.expect("the smaller page completes the list");
    assert!(encoded(&page) == encoded(&expected));
    assert_eq!(without_snapshot(&archive.asked()), 1);
}

/// Whether a request is for bodies a list named.
fn fetches(request: &ListShardCoinsRequest) -> bool {
    !request.omit_bodies && !request.snapshot_id.is_empty()
}

/// A new coin that stands at place `from` or later, before `to`, among `coins`
/// once it is added.
fn new_coin_at(coins: &[CoinData], (from, to): (usize, usize)) -> CoinData {
    (COINS..)
        .map(coin)
        .find(|new| (from..to).contains(&coins.partition_point(|coin| coin.address < new.address)))
        .unwrap()
}

/// Two archives with the same coins, and a node that asks the first one first
/// and lacks the bodies of some new coins.
struct TwoArchives {
    first: Archive,
    second: Archive,
    node: ForwardingNode,
    reader: PeerCoinReader,
    new: Vec<Vec<u8>>,
}

impl TwoArchives {
    /// A new coin at each of `places`, in ascending order.
    async fn with_new_coins(places: &[(usize, usize)]) -> Self {
        let first = Archive::of(coins(0..COINS)).await;
        let node = first.node(AMPLE).await;
        node.warm(&first).await;
        let mut all = first.snapshots.current();
        let mut new = Vec::new();
        for place in places {
            let coin = new_coin_at(&all, *place);
            new.push(coin.address.to_vec());
            all.push(coin);
            all.sort_by_key(|coin| coin.address);
        }
        let second = Archive::of(all.iter().map(copy).collect()).await;
        first.snapshots.add(all);
        // Longer than any test needs, so that a loaded host ends none.
        let reader = plaintext_reader(&first.endpoint, Duration::from_secs(20))
            .await
            .with_coin_bodies(Some(node.cache.clone()));
        reader.archive_pool.add(second.endpoint.clone()).await;
        Self {
            first,
            second,
            node,
            reader,
            new,
        }
    }

    /// One new coin, on the first page.
    async fn with_a_new_coin() -> Self {
        Self::with_new_coins(&[(20, 40)]).await
    }
}

/// A peer that lists and never delivers bodies, beside one that serves both:
/// the list is completed once more, then the other peer gives the page.
#[tokio::test]
async fn a_list_whose_bodies_never_come_is_left_for_another_peer() {
    let two = TwoArchives::with_a_new_coin().await;
    let full = two.second.full_pages().await;
    two.first.refuse(fetches);
    let scanned = scan(&two.reader).await;
    let scanned = scanned.unwrap_or_else(|error| panic!("the scan stays on one peer: {error}"));
    assert!(scanned == full, "other pages than the second peer's");
    let asked = two.first.asked();
    assert_eq!((asked.len(), lists(&asked)), (3, 1), "of the first peer");
}

/// One failed fetch costs a peer neither its list nor the scan.
#[tokio::test]
async fn a_list_is_kept_through_one_failed_fetch() {
    let two = TwoArchives::with_a_new_coin().await;
    let full = two.first.full_pages().await;
    two.first.refuse_next(1, fetches);
    let scanned = scan(&two.reader).await.expect("the scan ends");
    assert!(
        scanned == full && two.second.asked().is_empty(),
        "one failed fetch moved the scan"
    );
    assert_eq!(
        lists(&two.first.asked()),
        PAGES,
        "one failed fetch cost the peer its list"
    );
}

/// A later page's snapshot is on one peer alone: its list is completed there
/// however often that fails.
#[tokio::test]
async fn a_pinned_page_keeps_its_list_and_its_peer() {
    let two = TwoArchives::with_new_coins(&[(80, 100)]).await;
    let full = two.first.full_pages().await;
    two.first.refuse_next(5, fetches);
    let scanned = scan(&two.reader).await.expect("the scan ends");
    assert!(scanned == full && two.second.asked().is_empty());
    let asked = two.first.asked();
    assert_eq!(
        (asked.len(), lists(&asked)),
        (PAGES + 6, PAGES),
        "a pinned list was dropped"
    );
}

/// A peer that failed to complete its list twice is asked after the others,
/// and serves the scan when they do not.
#[tokio::test]
async fn a_peer_that_failed_its_list_is_asked_last() {
    let two = TwoArchives::with_a_new_coin().await;
    let full = two.first.full_pages().await;
    two.first.refuse_next(2, fetches);
    two.second.refuse(|_| true);
    let scanned = scan(&two.reader).await;
    let scanned = scanned.unwrap_or_else(|error| panic!("the peer is never asked again: {error}"));
    assert!(scanned == full);
    assert_eq!(without_snapshot(&two.first.asked()), 2);
    assert_eq!(
        two.second.asked().len(),
        1,
        "the peer that failed was not asked last"
    );
}

/// A body fetched for a list that is dropped is not fetched again.
#[tokio::test]
async fn bodies_of_a_dropped_list_stay_kept() {
    // Further apart than one small page reaches.
    let two = TwoArchives::with_new_coins(&[(5, 15), (35, 50)]).await;
    let full = two.second.full_pages().await;
    let served = AtomicBool::new(false);
    two.first
        .refuse(move |request| fetches(request) && served.swap(true, Ordering::SeqCst));
    assert!(scan(&two.reader).await.expect("the scan ends") == full);
    let asked = two.second.asked();
    assert_eq!(
        asked.iter().filter(|request| fetches(request)).count(),
        1,
        "a fetched body was lost with its list"
    );
}

/// A peer that completes its list with a wrong body is not asked for another:
/// each starts a scan there.
#[tokio::test]
async fn a_list_completed_wrongly_is_not_asked_for_again() {
    let two = TwoArchives::with_a_new_coin().await;
    let kept = two.node.cache.bodies();
    two.first.refuse_next(1, fetches);
    let new = two.new[0].clone();
    two.first.change(move |page| {
        for coin in &mut page.coins {
            if coin.address == new && !coin.memo.is_empty() {
                coin.memo[0] ^= 1;
            }
        }
    });
    two.second.refuse(|_| true);
    let refusal = scan(&two.reader).await.expect_err("a wrong body");
    assert!(refusal.contains("does not match its address"), "{refusal}");
    assert_eq!(
        (
            without_snapshot(&two.first.asked()),
            two.second.asked().len()
        ),
        (1, 1),
        "lists asked for after a wrong body"
    );
    assert_eq!(two.node.cache.bodies(), kept, "a wrong body was kept");
}

/// What checking a whole scan's bodies costs this node, in the addresses
/// recomputed for one scan of a 38,013-coin application.
#[test]
fn a_whole_scans_addresses_are_recomputed() {
    let page = coins(0..64);
    let began = Instant::now();
    let whole = (page.iter().cycle().take(38_013))
        .filter(|coin| super::super::bodies::has_its_body(&context(), coin))
        .count();
    let took = began.elapsed();
    println!("38013 addresses recomputed in {} ms", took.as_millis());
    assert_eq!(whole, 38_013);
}

mod wallet {
    use std::path::{Path, PathBuf};

    use quil_lattice_ct::confidential::address::RecipientAddress;
    use quil_lattice_ct::confidential::memo::create_output;
    use quil_types::proto::node::node_service_server::NodeServiceServer;

    use super::*;

    /// A wallet's keys on disk, and the `qclient` this workspace built.
    struct Wallet {
        dir: tempfile::TempDir,
        qclient: PathBuf,
    }

    impl Wallet {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut config = quil_config::Config::default();
            config.p2p.network = 1;
            config.key.key_store_file.path =
                dir.path().join("keys.yml").to_string_lossy().into_owned();
            let key = hex::encode([7; 32]);
            config.key.key_store_file.encryption_key = key.clone();
            let seed = [7; 57];
            let public = quil_crypto::Ed448Signer::derive_public(&seed).unwrap();
            config.p2p.peer_priv_key = hex::encode([&seed[..], &public[..]].concat());
            quil_config::save_config(dir.path(), &config).unwrap();
            let keys = quil_keys::FileKeyManager::new(
                dir.path().join("keys.yml"),
                &key,
                "q-prover-key".to_string(),
                Box::new(quil_crypto::FalconKeyConstructor),
            )
            .unwrap();
            keys.create_falcon_key("q-prover-key").unwrap();
            keys.create_agreement_key("q-onion-key", 9).unwrap();
            // Tests run from `<target>/deps`, beside the workspace's binaries.
            let qclient = std::env::current_exe().unwrap();
            let qclient = qclient.parent().unwrap().parent().unwrap().join("qclient");
            assert!(qclient.exists(), "a workspace test build makes qclient");
            Self { dir, qclient }
        }

        /// What `qclient token <args>` prints, started without any scan state.
        async fn run(&self, args: &[&str]) -> String {
            let home = tempfile::tempdir().unwrap();
            let config = home.path().join("config");
            copy_files(self.dir.path(), &config);
            let mut command = tokio::process::Command::new(&self.qclient);
            command
                .args(["token", "--config"])
                .arg(&config)
                .args(["--application", &hex::encode(DOMAIN)])
                .args(args)
                .env("HOME", home.path())
                .env("QUILIBRIUM_SIGNATURE_CHECK", "false")
                .env_remove("SUDO_USER")
                .env_remove("QUILIBRIUM_NETWORK");
            let output = command.output().await.unwrap();
            let printed = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(
                output.status.success(),
                "{args:?}: {printed}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            printed
        }

        async fn address(&self) -> RecipientAddress {
            let printed = self.run(&["confidential-address"]).await;
            let address = (printed.split_whitespace())
                .find_map(|word| word.strip_prefix("0x"))
                .unwrap_or_else(|| panic!("no address in {printed}"));
            RecipientAddress::decode(&hex::decode(address).unwrap(), &context()).unwrap()
        }

        /// The balance line of a whole scan through the node at `port`.
        async fn balance(&self, port: u16) -> String {
            let node = format!("/ip4/127.0.0.1/tcp/{port}");
            let printed = self.run(&["--read-rpc", &node, "balance"]).await;
            (printed.lines())
                .find(|line| line.contains("Confidential coins"))
                .unwrap_or_else(|| panic!("no balance in {printed}"))
                .to_string()
        }
    }

    fn copy_files(from: &Path, to: &Path) {
        std::fs::create_dir(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }

    type Address = Vec<u8>;

    /// The records present on the network, and those asked for.
    #[derive(Clone, Default)]
    struct Records(Arc<parking_lot::Mutex<(HashSet<Address>, Vec<Address>)>>);

    /// Serve `reader` to wallets as a node that covers no application; its
    /// port.
    async fn serve_wallets(reader: Arc<PeerCoinReader>, records: Records) -> u16 {
        let node = quil_rpc::node_service::NodeRpcServer::new()
            .with_application_coverage(Arc::new(|_| false))
            .with_remote_coin_page(Arc::new(move |domain, snapshot, after, max_coins| {
                let reader = reader.clone();
                Box::pin(async move { reader.coin_page(domain, snapshot, after, max_coins).await })
            }))
            .with_remote_vertex(Arc::new(move |_, address| {
                let mut records = records.0.lock();
                let present = records.0.contains(&address);
                records.1.push(address);
                Box::pin(async move { Some((present, Vec::new())) })
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let stream = listener.accept().await.map(|(stream, _)| stream);
            Some((stream, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(NodeServiceServer::new(node))
                .serve_with_incoming(Box::pin(incoming)),
        );
        port
    }

    /// The released wallet reads one balance through a node that keeps
    /// bodies and one that does not, before and after a spend and a split.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_wallets_balance_is_the_same_from_kept_bodies() {
        let wallet = Wallet::new();
        let address = wallet.address().await;
        let paid = |amount: u128, width: u8, local: u64| {
            let output = create_output(&context(), &address, amount).unwrap().output;
            placed(9, &output, width, local)
        };
        let mut held = coins(0..70);
        for (local, amount) in [1000, 200, 30].into_iter().enumerate() {
            held.push(paid(amount, INITIAL_BLOCK_BITS, 100 + local as u64));
        }
        let archive = Archive::of(held).await;
        let records = Records::default();
        let kept = archive.node(AMPLE).await;
        let (off, on) = (
            serve_wallets(Arc::new(archive.plain().await), records.clone()).await,
            serve_wallets(kept.reader.clone(), records.clone()).await,
        );
        let first = wallet.balance(off).await;
        assert!(first.contains("1230 base units in 3 coins"), "{first}");
        let mut asked = std::mem::take(&mut records.0.lock().1);
        archive.asked();
        assert_eq!(wallet.balance(on).await, first, "a cold cache");
        assert_eq!(lists(&archive.asked()), 0);
        assert_eq!(wallet.balance(on).await, first, "a warm cache");
        assert_eq!(lists(&archive.asked()), 2);

        // A spend: its coin stays in the set, its marker and change appear.
        // The marker is the record whose presence takes a coin away.
        records.0.lock().1.clear();
        let strangers = Archive::of(coins(0..70)).await.plain().await;
        let strangers = serve_wallets(Arc::new(strangers), records.clone()).await;
        wallet.balance(strangers).await;
        let others = std::mem::take(&mut records.0.lock().1);
        asked.retain(|record| !others.contains(record));
        let mut spent = None;
        for record in asked {
            records.0.lock().0 = HashSet::from([record.clone()]);
            if wallet.balance(off).await.contains("in 2 coins") {
                spent = Some(record);
                break;
            }
        }
        assert!(spent.is_some(), "no record marks a coin as spent");
        let mut held = archive.snapshots.current();
        held.push(paid(7, INITIAL_BLOCK_BITS, 110));
        archive.snapshots.add(held);
        let after_spend = wallet.balance(off).await;
        assert!(after_spend.contains("in 3 coins"), "{after_spend}");
        assert_ne!(after_spend, first, "premise: a coin was spent");
        archive.asked();
        assert_eq!(wallet.balance(on).await, after_spend, "after a spend");
        assert_eq!(lists(&archive.asked()), 2);

        // A split: new coins land in the blocks of a wider tree.
        let wider = INITIAL_BLOCK_BITS + 1;
        let new = paid(5000, wider, 3);
        let block = quil_execution::token_intrinsic::coin_blocks::locate(new.position).0;
        assert_eq!(creation_width(block), wider, "premise");
        let mut held = archive.snapshots.current();
        held.push(new);
        archive.snapshots.add(held);
        let after_split = wallet.balance(off).await;
        assert!(after_split.contains("in 4 coins"), "{after_split}");
        archive.asked();
        for round in 0..2 {
            assert_eq!(wallet.balance(on).await, after_split, "round {round}");
            assert_eq!(lists(&archive.asked()), 2);
        }
    }
}
