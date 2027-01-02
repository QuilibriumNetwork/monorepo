use super::*;
use crate::node_service::COIN_SCAN_WORKERS;
use crate::stub_services::{AppShardFrameProvider, AppShardRpcServer};
use quil_hypergraph::snapshot::SCAN_MAX_AGE;
use quil_p2p::PeerId;
use quil_types::proto::global::app_shard_service_server::AppShardService;
use quil_types::store::{CoinData, CoinPageData, CoinWitnessProvider};
use tonic::Request;

/// A coin's bytes in a page.
const COIN_BYTES: u64 = 15_190;
const DOMAIN: Id = [7; 32];
const SNAPSHOT: Id = [8; 32];

/// A pacer whose callers are past their budget after one page.
fn no_burst(mode: ScanPacing, bytes_per_hour: u64) -> Arc<ScanPacer> {
    ScanPacer::new(mode, 1, bytes_per_hour).unwrap()
}

fn visitor(index: u32) -> Visitor {
    let source = std::net::Ipv4Addr::from(index).into();
    Visitor {
        caller: Caller::Address(source),
        source: Some(source),
    }
}

fn id(coin: u64) -> Id {
    let mut id = [0; 32];
    id[24..].copy_from_slice(&coin.to_be_bytes());
    id
}

fn page_after(coin: u64, snapshot: Id, entries: u64) -> global::ListShardCoinsRequest {
    let first = coin == 0;
    global::ListShardCoinsRequest {
        domain: DOMAIN.to_vec(),
        snapshot_id: if first { Vec::new() } else { snapshot.to_vec() },
        after: if first { Vec::new() } else { id(coin).to_vec() },
        max_coins: entries as u32,
        omit_bodies: false,
    }
}

/// Page a scan of `coins`, each page after the turn it waited for taking what
/// `takes` says of its first coin. How long it took, or `None` when the
/// snapshot was released first.
async fn scan(
    pacer: &Arc<ScanPacer>,
    visitor: Visitor,
    snapshot: Id,
    coins: u64,
    entries: u64,
    takes: impl Fn(u64) -> Duration,
) -> Option<Duration> {
    let began = Instant::now();
    let mut read = 0;
    while read < coins {
        let request = page_after(read, snapshot, entries);
        let turn = pacer.turn(visitor.clone(), &request).await;
        tokio::time::sleep(takes(read)).await;
        if began.elapsed() >= SCAN_MAX_AGE {
            return None;
        }
        let page = entries.min(coins - read);
        read += page;
        let page = Page {
            snapshot,
            cursor: Some(id(read)),
            coins: page,
            total: Some(coins),
            bytes: page * COIN_BYTES,
            has_more: read < coins,
            omitted: 0,
        };
        turn.served(page, |_| Some(SCAN_MAX_AGE - began.elapsed()));
    }
    Some(began.elapsed())
}

/// A scan that ends within its snapshot's age unpaced also does when every
/// page is past the budget, at the default refill, and uses the time it has.
#[tokio::test(start_paused = true)]
async fn a_paced_scan_ends_within_its_snapshots_age() {
    for (coins, entries) in [(36_669_u64, 64), (100_000, 64), (200_000, 64), (36_669, 8)] {
        // The last pages take twice as long in the third case.
        for (early, late) in [(350, 350), (710, 710), (350, 710)] {
            let takes =
                move |read| Duration::from_millis(if read < coins / 2 { early } else { late });
            let shape = format!("{coins} coins, {entries} a page of {early} then {late} ms");
            let unpaced = coins.div_ceil(entries) * late;
            assert!(
                unpaced < 3_600_000,
                "premise, {shape}: {unpaced} ms unpaced"
            );
            let pacer = no_burst(ScanPacing::On, 0);
            let took = scan(&pacer, visitor(1), SNAPSHOT, coins, entries, takes).await;
            let took = took.unwrap_or_else(|| panic!("{shape}: paced past the snapshot's age"));
            assert!(
                took > Duration::from_secs(3_300),
                "{shape}: not spread out, took {took:?}"
            );
        }
    }
}

/// Four scans at once of one caller send at the rate of one.
#[tokio::test(start_paused = true)]
async fn parallel_scans_of_a_caller_share_one_rate() {
    const COINS: u64 = 2_000;
    // A burst of two pages: with none, a scan alone is never paid for the
    // time its own page takes.
    let pacer = || ScanPacer::new(ScanPacing::On, 16 * COIN_BYTES, 0).unwrap();
    let takes = |_| Duration::from_millis(350);
    let alone = pacer();
    let one = scan(&alone, visitor(1), [0; 32], COINS, 8, takes)
        .await
        .unwrap();
    let shared = pacer();
    let began = Instant::now();
    let scans = (0..4).map(|n| scan(&shared, visitor(1), [n; 32], COINS, 8, takes));
    let ended = futures::future::join_all(scans).await;
    assert!(ended.iter().all(Option::is_some), "a scan outlived its age");
    let four = began.elapsed();
    let rate =
        |scans: u64, took: Duration| (scans * COINS * COIN_BYTES) as f64 / took.as_secs_f64();
    assert!(
        rate(4, four) <= 1.05 * rate(1, one),
        "four scans sent {:.0} bytes/s, one {:.0}",
        rate(4, four),
        rate(1, one)
    );
    assert_eq!(shared.take(&Traffic::new()).unwrap().scans_at_once_max, 4);
}

/// Four scans of the QUIL shard's size at once cannot share the default
/// refill within their snapshots' age: all still end, at about four times it.
#[tokio::test(start_paused = true)]
async fn parallel_scans_too_large_to_share_one_rate_all_end() {
    const COINS: u64 = 36_669;
    let pacer = no_burst(ScanPacing::On, 0);
    let takes = |_| Duration::from_millis(350);
    let began = Instant::now();
    let scans = (0..4).map(|n| scan(&pacer, visitor(1), [n; 32], COINS, 64, takes));
    let ended = futures::future::join_all(scans).await;
    assert!(
        ended.iter().all(Option::is_some),
        "a full-size scan outlived its age: {ended:?}"
    );
    let sent = (4 * COINS * COIN_BYTES) as f64 / began.elapsed().as_secs_f64();
    let refills = sent / pacer.bytes_per_sec;
    assert!(
        (3.8..4.4).contains(&refills),
        "four scans sent {refills:.2} times the refill"
    );
}

/// The page a caller asks for after its idle time, and is refused.
#[derive(Clone, Copy, PartialEq)]
enum Stale {
    None,
    /// Of an abandoned scan the pacer has dropped.
    Pruned,
    /// Of an abandoned scan the pacer has yet to drop.
    Unpruned,
}

const ABANDONED: Id = [9; 32];

async fn abandon_a_scan(pacer: &Arc<ScanPacer>) {
    let turn = pacer.turn(visitor(1), &page_after(0, ABANDONED, 8)).await;
    let page = Page {
        snapshot: ABANDONED,
        cursor: Some(id(8)),
        coins: 8,
        total: Some(COINS),
        bytes: 8 * COIN_BYTES,
        has_more: true,
        omitted: 0,
    };
    turn.served(page, |_| Some(SCAN_MAX_AGE));
}

/// Whether the pacer still keeps a scan of `snapshot`.
fn holds(pacer: &ScanPacer, snapshot: Id) -> bool {
    (pacer.state.lock().accounts.values())
        .flat_map(|account| &account.scans)
        .any(|scan| scan.snapshot == snapshot)
}

/// Ask for the abandoned scan's next page; `kept` is whether the pacer still
/// holds that scan.
async fn ask_for_a_stale_page(pacer: &Arc<ScanPacer>, kept: bool) {
    let held = holds(pacer, ABANDONED);
    assert_eq!(held, kept, "premise: whether the scan is pruned");
    let turn = pacer.turn(visitor(1), &page_after(8, ABANDONED, 8)).await;
    turn.answered(&Err(Status::unavailable("expired")), 0, |_| None);
}

/// A caller scanning on a schedule makes up for the waits while it is idle,
/// so counting reports the delays pacing makes, scan by scan, also when it
/// asks for a `stale` page before each new scan.
async fn scheduled_scans_are_counted_as_paced(stale: Stale) {
    const COINS: u64 = 2_000;
    // A scan's bytes take 1,900 s to refill, and the burst holds one scan.
    const BYTES: u64 = COINS * COIN_BYTES;
    // The gap before the last scan leaves less debt than the scan before it
    // was delayed.
    const STARTS: [u64; 8] = [0, 1_800, 3_600, 5_400, 7_200, 9_000, 11_050, 13_000];
    let takes = |_| Duration::from_millis(350);
    let mut delays = Vec::new();
    for mode in [ScanPacing::Count, ScanPacing::On] {
        let pacer = ScanPacer::new(mode, BYTES, BYTES * 3_600 / 1_900).unwrap();
        let began = Instant::now();
        let mut waited = Vec::new();
        for next in &STARTS[1..] {
            let took = scan(&pacer, visitor(1), SNAPSHOT, COINS, 8, takes).await;
            assert!(took.is_some(), "premise: the scan ends");
            let next = began + Duration::from_secs(*next);
            assert!(
                Instant::now() + SCAN_IDLE < next,
                "premise: the caller is idle until its scans are forgotten"
            );
            if stale != Stale::None {
                abandon_a_scan(&pacer).await;
            }
            tokio::time::sleep_until(next).await;
            if stale == Stale::Unpruned {
                ask_for_a_stale_page(&pacer, true).await;
            }
            let report = pacer.take(&Traffic::new()).unwrap();
            waited.push(report.delay.as_secs());
            if stale == Stale::Pruned {
                ask_for_a_stale_page(&pacer, false).await;
            }
        }
        delays.push(waited);
    }
    let (counted, paced) = (&delays[0], &delays[1]);
    assert!(
        paced[5] > 200 && paced[6] > 50,
        "premise: pacing delayed the scans {paced:?} s"
    );
    assert!(
        (counted.iter().zip(paced)).all(|(counted, paced)| counted.abs_diff(*paced) <= 10),
        "idle time was credited: counted {counted:?} s, paced {paced:?} s"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_time_between_scans_is_not_counted_as_refill() {
    scheduled_scans_are_counted_as_paced(Stale::None).await;
}

#[tokio::test(start_paused = true)]
async fn idle_time_before_a_stale_page_is_not_counted_as_refill() {
    scheduled_scans_are_counted_as_paced(Stale::Pruned).await;
}

#[tokio::test(start_paused = true)]
async fn idle_time_before_an_unpruned_scans_page_is_not_counted_as_refill() {
    scheduled_scans_are_counted_as_paced(Stale::Unpruned).await;
}

/// What the pacer knows of an older scan.
#[derive(Clone, Copy, PartialEq)]
enum Older {
    Paceable,
    /// Not when its snapshot is released, so it sets no wait.
    Ageless,
    /// Nothing: the caller had [`MAX_SCANS`] others running when it started.
    Untracked,
}

/// A caller far behind after two scans goes on with an older one that is not
/// late, a coin a page, each taking `takes` and followed by `gap`. That time
/// goes into the waits as idle time does, so counting reports the delay pacing
/// makes for the scan after it.
async fn an_older_scans_pages_use_up_the_waits(older: Older, takes: Duration, gap: Duration) {
    const COINS: u64 = 2_000;
    // A scan's bytes take 1,900 s to refill, and the burst holds one scan.
    const BYTES: u64 = COINS * COIN_BYTES;
    const OLDER: Id = [10; 32];
    const LAST_START: Duration = Duration::from_secs(2_100);
    let mut delays = Vec::new();
    for mode in [ScanPacing::Count, ScanPacing::On] {
        let pacer = ScanPacer::new(mode, BYTES, BYTES * 3_600 / 1_900).unwrap();
        let began = Instant::now();
        let page_older = |read: u64| {
            let pacer = pacer.clone();
            async move {
                let turn = pacer.turn(visitor(1), &page_after(read, OLDER, 1)).await;
                tokio::time::sleep(takes).await;
                let page = Page {
                    snapshot: OLDER,
                    cursor: Some(id(read + 1)),
                    coins: 1,
                    total: Some(COINS),
                    bytes: COIN_BYTES,
                    has_more: true,
                    omitted: 0,
                };
                turn.served(page, |_| {
                    (older == Older::Paceable).then(|| SCAN_MAX_AGE - began.elapsed())
                });
            }
        };
        let whole = || {
            let takes = |_| Duration::from_millis(350);
            scan(&pacer, visitor(1), SNAPSHOT, COINS, 8, takes)
        };
        if older == Older::Untracked {
            for _ in 0..MAX_SCANS {
                abandon_a_scan(&pacer).await;
            }
        }
        page_older(0).await;
        if older == Older::Untracked {
            // The abandoned scans make room for the next ones.
            tokio::time::sleep(RUNNING).await;
        }
        for _ in 0..2 {
            assert!(whole().await.is_some(), "premise: the scan ends");
        }
        let behind = pacer.take(&Traffic::new()).unwrap().delay;
        assert!(
            behind > Duration::from_secs(1_000) && began.elapsed() + SCAN_IDLE < LAST_START,
            "premise: far behind, by {behind:?}, with time to make up for it"
        );
        let mut read = 1;
        while began.elapsed() + takes + gap + MAX_PAUSE < LAST_START {
            page_older(read).await;
            tokio::time::sleep(gap).await;
            read += 1;
        }
        if !pacer.waits {
            assert_eq!(
                holds(&pacer, OLDER),
                older != Older::Untracked,
                "premise: whether the older scan is known"
            );
        }
        tokio::time::sleep_until(began + LAST_START).await;
        pacer.take(&Traffic::new());
        assert!(whole().await.is_some(), "premise: the last scan ends");
        delays.push(pacer.take(&Traffic::new()).unwrap().delay.as_secs());
    }
    let (counted, paced) = (delays[0], delays[1]);
    assert!(
        paced > 200,
        "premise: pacing delayed the last scan {paced} s"
    );
    assert!(
        counted.abs_diff(paced) <= 10,
        "an older scan's pages kept the waits: counted {counted} s, paced {paced} s"
    );
}

#[tokio::test(start_paused = true)]
async fn time_between_an_older_scans_pages_is_not_counted_as_refill() {
    let (takes, gap) = (Duration::from_millis(350), Duration::from_secs(60));
    an_older_scans_pages_use_up_the_waits(Older::Paceable, takes, gap).await;
}

#[tokio::test(start_paused = true)]
async fn time_between_pages_without_a_wait_is_not_counted_as_refill() {
    let (takes, gap) = (Duration::from_millis(350), Duration::from_secs(60));
    an_older_scans_pages_use_up_the_waits(Older::Ageless, takes, gap).await;
}

#[tokio::test(start_paused = true)]
async fn time_an_older_scans_pages_take_is_not_counted_as_refill() {
    let takes = Duration::from_secs(5);
    an_older_scans_pages_use_up_the_waits(Older::Ageless, takes, Duration::ZERO).await;
}

#[tokio::test(start_paused = true)]
async fn time_an_untracked_scans_pages_take_is_not_counted_as_refill() {
    let takes = Duration::from_secs(5);
    an_older_scans_pages_use_up_the_waits(Older::Untracked, takes, Duration::ZERO).await;
}

struct NoFrames;

#[tonic::async_trait]
impl AppShardFrameProvider for NoFrames {
    async fn get_app_shard_frame(
        &self,
        _: Vec<u8>,
        _: u64,
    ) -> Result<Option<global::AppShardFrame>, Status> {
        Err(Status::unimplemented("no frames"))
    }
}

const COINS: u64 = 100;

/// [`COINS`] coins in one snapshot an hour from its release.
struct Coins {
    /// Asking for the snapshot's age panics.
    broken: bool,
}

impl CoinWitnessProvider for Coins {
    fn coin_page(
        &self,
        _: &Id,
        _: Option<&Id>,
        after: Option<&Id>,
    ) -> quil_types::error::Result<Option<CoinPageData>> {
        let after = after.map_or(0, |id| u64::from_be_bytes(id[24..].try_into().unwrap()));
        let listed: Vec<u64> = (after + 1..=COINS).take(8).collect();
        let mut root_record = vec![0; 8 + 32 + 1 + 8 + 4 * 1216];
        root_record[..8].copy_from_slice(b"QCT3RT\0\x02");
        root_record[40] = 1;
        root_record[ROOT_COINS].copy_from_slice(&COINS.to_le_bytes());
        let last = listed.last().copied().unwrap_or(after);
        Ok(Some(CoinPageData {
            change_cursor: Vec::new(),
            network: [0; 32],
            snapshot_id: SNAPSHOT,
            root_record,
            coins: listed
                .iter()
                .map(|coin| CoinData {
                    address: id(*coin),
                    frame_number: 1,
                    position: *coin,
                    owner: vec![0; 3648],
                    commitment: vec![0; 10368],
                    memo: vec![0; 1115],
                })
                .collect(),
            cursor: Some(id(last)),
            has_more: last < COINS,
        }))
    }

    fn coin_scan_remaining(&self, domain: &Id, snapshot: &Id) -> Option<Duration> {
        assert!(!self.broken, "the pacer failed");
        assert_eq!((domain, snapshot), (&DOMAIN, &SNAPSHOT));
        Some(SCAN_MAX_AGE)
    }
}

fn archive(pacer: &Arc<ScanPacer>, broken: bool) -> Arc<AppShardRpcServer> {
    Arc::new(
        AppShardRpcServer::with_provider(Arc::new(NoFrames))
            .with_coin_scan(Arc::new(Coins { broken }), Arc::new(|_| true))
            .with_scan_pacer(Some(pacer.clone())),
    )
}

fn peer(own: bool) -> PqConnectInfo {
    PqConnectInfo {
        peer_id: PeerId::random(),
        source: Some([203, 0, 113, 7].into()),
        budget: None,
        standing: Arc::default(),
        own,
        closer: Arc::default(),
    }
}

/// `by`'s page after coin `after`, of 8 coins.
async fn page(
    archive: &AppShardRpcServer,
    by: &PqConnectInfo,
    after: u64,
) -> Result<global::ListShardCoinsResponse, Status> {
    let mut request = Request::new(page_after(after, SNAPSHOT, 8));
    request.extensions_mut().insert(by.clone());
    let answer = archive.list_shard_coins(request).await?;
    Ok(answer.into_inner())
}

/// Page a whole scan; how long it took.
async fn whole_scan(archive: &AppShardRpcServer, by: &PqConnectInfo) -> Duration {
    let began = Instant::now();
    for after in (0..COINS).step_by(8) {
        let page = page(archive, by, after).await.expect("no page is refused");
        assert_eq!(page.coins.len() as u64, 8.min(COINS - after));
        assert_eq!(page.has_more, after + 8 < COINS);
    }
    began.elapsed()
}

/// The pages of [`whole_scan`].
const PAGES: u64 = COINS.div_ceil(8);

/// More pages wait than there are scan slots, and another caller's page is
/// read at once.
#[tokio::test(start_paused = true)]
async fn waiting_pages_hold_no_scan_slot() {
    let pacer = no_burst(ScanPacing::On, 1_000_000);
    let archive = archive(&pacer, false);
    let (busy, other) = (peer(false), peer(false));
    for _ in 0..12 {
        page(&archive, &busy, 0).await.unwrap();
    }
    let began = Instant::now();
    let waiting: Vec<_> = (0..12)
        .map(|_| {
            let (archive, busy) = (archive.clone(), busy.clone());
            tokio::spawn(async move { page(&archive, &busy, 8).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let read = page(&archive, &other, 0).await;
    assert!(read.is_ok(), "another caller found no slot: {read:?}");
    assert_eq!(
        began.elapsed().as_secs(),
        1,
        "another caller waited for a slot"
    );
    assert!(
        waiting.iter().all(|page| !page.is_finished()),
        "premise: the first caller's pages still wait"
    );
    for page in waiting {
        page.await.unwrap().expect("a page that waited is read");
    }
    assert_eq!(began.elapsed().as_secs(), MAX_PAUSE.as_secs());
}

/// A page that waited its longest, then for a slot as long as one can, still
/// has time for a slow read before the forwarding node gives up on it.
#[tokio::test(start_paused = true)]
async fn the_longest_waits_leave_a_slow_read_its_time() {
    const SLOW_READ: Duration = Duration::from_secs(4);
    let pacer = no_burst(ScanPacing::On, 1_000_000);
    let archive = archive(&pacer, false);
    let by = peer(false);
    page(&archive, &by, 0).await.unwrap();
    let mut held = Vec::new();
    while let Ok(slot) = COIN_SCAN_WORKERS.try_acquire() {
        held.push(slot);
    }
    let asked = Instant::now();
    let refused = page(&archive, &by, 8).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    // The page could have had a slot until now.
    let waited = asked.elapsed();
    assert!(waited > COIN_READ_WAIT, "premise: no pause in {waited:?}");
    assert!(
        waited + SLOW_READ <= REQUEST_TIMEOUT + Duration::from_millis(10),
        "a slow read outlasts the request: it starts after {waited:?}"
    );
}

/// Counting delays nothing, and reports the delays pacing makes.
#[tokio::test(start_paused = true)]
async fn counting_reports_the_delays_and_makes_none() {
    // A page's bytes take about 0.9 s to refill.
    let mut reports = [ScanPacing::Count, ScanPacing::On].into_iter().map(|mode| {
        let pacer = no_burst(mode, 500_000_000);
        let archive = archive(&pacer, false);
        async move {
            let took = whole_scan(&archive, &peer(false)).await;
            (took, pacer.take(&Traffic::new()).unwrap())
        }
    });
    let (took, counted) = reports.next().unwrap().await;
    assert_eq!(took, Duration::ZERO, "counting delayed a scan");
    let (took, paced) = reports.next().unwrap().await;
    assert!(
        took > Duration::from_secs(5),
        "premise: pacing took {took:?}"
    );
    assert_eq!((counted.pages_wait, paced.pages_wait), (false, true));
    assert_eq!(counted.delayed_pages, PAGES - 1, "{counted:?}");
    assert_eq!(
        (counted.delayed_pages, counted.delayed_bytes),
        (paced.delayed_pages, paced.delayed_bytes)
    );
    let apart = counted.delay.abs_diff(paced.delay);
    assert!(
        apart < Duration::from_millis(100),
        "counted {:?}, paced {:?}",
        counted.delay,
        paced.delay
    );
    for report in [counted, paced] {
        assert_eq!((report.scans_started, report.scans_finished), (1, 1));
        assert_eq!((report.callers, report.unpaced_pages), (1, 0));
    }
}

/// The median, 90th percentile and largest of the bytes callers took.
fn bytes_per_caller(report: &ScanReport) -> [u64; 3] {
    [
        report.bytes_per_caller_p50,
        report.bytes_per_caller_p90,
        report.bytes_per_caller_max,
    ]
}

/// Bytes are added up by caller over all its pages, and each interval's
/// figures are of its own callers and pages.
#[tokio::test(start_paused = true)]
async fn bytes_are_reported_by_caller() {
    let pacer = no_burst(ScanPacing::Count, 0);
    // The most coins, in five pages, of a caller neither first nor last.
    for (caller, coins) in (1..).zip([3, 9, 1, 7, 50, 2, 8, 4, 6, 5]) {
        let ended = scan(&pacer, visitor(caller), SNAPSHOT, coins, 10, |_| {
            Duration::ZERO
        });
        assert!(ended.await.is_some(), "premise: the scan ends");
    }
    let uneven = pacer.take(&Traffic::new()).unwrap();
    assert_eq!(uneven.callers, 10);
    assert_eq!(
        bytes_per_caller(&uneven),
        [5, 9, 50].map(|coins| coins * COIN_BYTES),
        "uneven callers"
    );

    // One of the same callers alone, which leaves its scan unfinished.
    let first = pacer.turn(visitor(5), &page_after(0, SNAPSHOT, 8)).await;
    let page = Page {
        snapshot: SNAPSHOT,
        cursor: Some(id(8)),
        coins: 8,
        total: Some(COINS),
        bytes: 8 * COIN_BYTES,
        has_more: true,
        omitted: 0,
    };
    first.served(page, |_| Some(Duration::from_secs(10)));
    let one = pacer.take(&Traffic::new()).unwrap();
    assert_eq!(one.callers, 1);
    assert_eq!(bytes_per_caller(&one), [8 * COIN_BYTES; 3], "one caller");

    // No caller takes a page, and that scan expires.
    tokio::time::advance(Duration::from_secs(10)).await;
    let turn = pacer.turn(visitor(5), &page_after(8, SNAPSHOT, 8)).await;
    turn.answered(&Err(Status::unavailable("expired")), 0, |_| None);
    let none = pacer.take(&Traffic::new()).unwrap();
    assert_eq!((none.callers, none.scans_expired), (0, 1));
    assert_eq!(bytes_per_caller(&none), [0; 3], "no caller");
    assert_eq!((none.callers_delayed, none.delay_max), (0, Duration::ZERO));
    assert_eq!(pacer.take(&Traffic::new()), None);
}

/// The longest delay is of one page, whichever caller's, and a caller is
/// counted once however many of its pages were delayed.
#[tokio::test(start_paused = true)]
async fn the_longest_delay_and_the_callers_delayed_are_reported() {
    for mode in [ScanPacing::Count, ScanPacing::On] {
        // Eight coins take 2 s to refill.
        let pacer = no_burst(mode, 8 * COIN_BYTES * 1_800);
        // Each page past a scan's first waits for the one before it.
        for (caller, coins, entries) in [(1, 32, 16), (2, 40, 8), (3, 8, 8)] {
            let ended = scan(&pacer, visitor(caller), SNAPSHOT, coins, entries, |_| {
                Duration::ZERO
            });
            assert!(ended.await.is_some(), "premise: the scan ends");
        }
        let report = pacer.take(&Traffic::new()).unwrap();
        assert_eq!((report.callers, report.delayed_pages), (3, 5), "{report:?}");
        assert_eq!(report.callers_delayed, 2, "callers delayed, {mode:?}");
        let near = |delay: Duration, secs| {
            delay.abs_diff(Duration::from_secs(secs)) < Duration::from_millis(50)
        };
        assert!(near(report.delay, 12), "premise: {report:?}");
        assert!(
            near(report.delay_max, 4),
            "longest delay {:?}, {mode:?}",
            report.delay_max
        );

        // The next interval starts both anew: a scan's first page never waits.
        let ended = scan(&pacer, visitor(1), SNAPSHOT, 8, 8, |_| Duration::ZERO);
        assert!(ended.await.is_some(), "premise: the scan ends");
        let later = pacer.take(&Traffic::new()).unwrap();
        assert_eq!(
            (later.callers, later.callers_delayed, later.delay_max),
            (1, 0, Duration::ZERO),
            "the next interval, {mode:?}"
        );
    }
}

/// One caller's scans never delay another's, nor this node's own wallet.
#[tokio::test(start_paused = true)]
async fn callers_have_budgets_of_their_own_and_the_own_wallet_none() {
    // A scan is 1.5 MB.
    let pacer = ScanPacer::new(ScanPacing::On, 1_600_000, 100_000_000).unwrap();
    let archive = archive(&pacer, false);
    let (busy, other, own) = (peer(false), peer(false), peer(true));
    assert_eq!(whole_scan(&archive, &busy).await, Duration::ZERO);
    let second = whole_scan(&archive, &busy).await;
    assert!(second > Duration::from_secs(30), "premise: took {second:?}");
    assert_eq!(
        whole_scan(&archive, &other).await,
        Duration::ZERO,
        "another caller's scan was delayed"
    );
    for _ in 0..3 {
        assert_eq!(
            whole_scan(&archive, &own).await,
            Duration::ZERO,
            "the node's own wallet was delayed"
        );
    }
    let report = pacer.take(&Traffic::new()).unwrap();
    assert_eq!((report.callers, report.scans_started), (2, 3), "{report:?}");
    assert_eq!(report.scans_per_caller_max, 2);
    assert_eq!(report.callers_sharing_an_address, 2);
}

/// A caller the pacer has no room for is served at once, and counted.
#[tokio::test(start_paused = true)]
async fn a_full_table_serves_the_page() {
    let pacer = no_burst(ScanPacing::On, 0);
    for index in 0..MAX_CALLERS as u32 {
        let turn = pacer
            .turn(visitor(index), &page_after(0, SNAPSHOT, 8))
            .await;
        let page = Page {
            snapshot: SNAPSHOT,
            cursor: Some(id(8)),
            coins: 8,
            total: Some(COINS),
            bytes: 8 * COIN_BYTES,
            has_more: true,
            omitted: 0,
        };
        turn.served(page, |_| Some(SCAN_MAX_AGE));
    }
    let archive = archive(&pacer, false);
    assert_eq!(whole_scan(&archive, &peer(false)).await, Duration::ZERO);
    let report = pacer.take(&Traffic::new()).unwrap();
    assert_eq!(report.unpaced_pages, PAGES, "{report:?}");
    assert_eq!(report.callers, MAX_CALLERS);
    // Once the table's scans are abandoned the caller has room again.
    tokio::time::advance(Duration::from_secs(400)).await;
    pacer.take(&Traffic::new());
    assert!(whole_scan(&archive, &peer(false)).await > Duration::ZERO);
}

/// The pacer's own failure serves the page, and is counted.
#[tokio::test(start_paused = true)]
async fn a_pacer_fault_serves_the_page() {
    let pacer = no_burst(ScanPacing::On, 0);
    let archive = archive(&pacer, true);
    assert_eq!(whole_scan(&archive, &peer(false)).await, Duration::ZERO);
    let report = pacer.take(&Traffic::new()).unwrap();
    assert!(report.unpaced_pages >= PAGES - 1, "{report:?}");
    assert_eq!(report.scans_finished, 1);
}

/// A page asked again after its answer was lost counts its coins once, so
/// the scan is not taken for further along than it is.
#[tokio::test(start_paused = true)]
async fn a_page_asked_again_counts_its_coins_once() {
    let pacer = no_burst(ScanPacing::On, 0);
    let archive = archive(&pacer, false);
    let by = peer(false);
    for after in [0, 8, 8, 8, 16] {
        page(&archive, &by, after).await.unwrap();
    }
    let state = pacer.state.lock();
    let scans: Vec<_> = state.accounts.values().flat_map(|a| &a.scans).collect();
    assert_eq!(scans.len(), 1);
    assert_eq!(
        (scans[0].pages, scans[0].coins, scans[0].in_flight),
        (3, 24, 0),
        "a repeated page was counted again"
    );
}

/// A page failing once its snapshot is past its age is an expired scan; an
/// earlier failure is not.
#[tokio::test(start_paused = true)]
async fn a_scan_cut_at_its_snapshots_age_is_counted() {
    let pacer = no_burst(ScanPacing::Count, 0);
    let by = visitor(1);
    let first = pacer.turn(by.clone(), &page_after(0, SNAPSHOT, 64)).await;
    let page = Page {
        snapshot: SNAPSHOT,
        cursor: Some(id(64)),
        coins: 64,
        total: Some(COINS),
        bytes: 64 * COIN_BYTES,
        has_more: true,
        omitted: 0,
    };
    first.served(page, |_| Some(Duration::from_secs(10)));
    for (after, expired) in [(1, 0), (10, 1), (1, 0)] {
        tokio::time::advance(Duration::from_secs(after)).await;
        let turn = pacer.turn(by.clone(), &page_after(64, SNAPSHOT, 64)).await;
        turn.answered(&Err(Status::unavailable("expired")), 0, |_| None);
        let report = pacer.take(&Traffic::new());
        let counted = report.map_or(0, |report| report.scans_expired);
        assert_eq!(counted, expired, "after {after} s more");
    }
}

/// The legacy listing's bytes come out of the same budget.
#[tokio::test(start_paused = true)]
async fn legacy_listings_spend_the_scan_budget() {
    let pacer = ScanPacer::new(ScanPacing::On, 200_000, 1_000_000).unwrap();
    let archive = archive(&pacer, false);
    let by = peer(false);
    page(&archive, &by, 0).await.unwrap();
    let mut extensions = http::Extensions::new();
    extensions.insert(by.clone());
    let listing = global::ListLegacyCoinsResponse {
        cursor: vec![0; 500_000],
        ..Default::default()
    };
    pacer.listed_legacy(&Visitor::of(&extensions).unwrap(), &listing);
    let began = Instant::now();
    page(&archive, &by, 8).await.unwrap();
    assert!(!began.elapsed().is_zero(), "the listing's bytes were free");
}

#[test]
fn percentiles_are_the_nearest_rank() {
    let sorted: Vec<u64> = (1..=20).collect();
    assert_eq!(percentile(&sorted, 50), 10);
    assert_eq!(percentile(&sorted, 95), 19);
    assert_eq!(percentile(&sorted[..1], 95), 1);
    assert_eq!(percentile::<u64>(&[], 50), 0);
}

#[test]
fn off_has_no_pacer_and_an_unset_budget_is_the_default() {
    assert!(ScanPacer::new(ScanPacing::Off, 0, 0).is_none());
    let pacer = ScanPacer::new(ScanPacing::Count, 0, 0).unwrap();
    assert_eq!(pacer.burst.as_secs_f64().round(), 6.0 * 3600.0);
}

/// A node that keeps bodies lists 64 coins a page and fetches the few bodies
/// it lacks: those pages are not the scan's. Another caller leaves its scan
/// after one page.
#[tokio::test(start_paused = true)]
async fn body_pages_and_unfinished_scans_are_counted_apart() {
    let pacer = no_burst(ScanPacing::Count, 1_000_000);
    let archive = archive(&pacer, false);
    let (keeps, leaves) = (peer(false), peer(false));
    let ask = |by: &PqConnectInfo, request: global::ListShardCoinsRequest| {
        let mut request = Request::new(request);
        request.extensions_mut().insert(by.clone());
        let archive = archive.clone();
        async move {
            archive
                .list_shard_coins(request)
                .await
                .unwrap()
                .into_inner()
        }
    };
    let list = |after| global::ListShardCoinsRequest {
        omit_bodies: true,
        ..page_after(after, SNAPSHOT, 64)
    };
    let mut sent = 0;
    for (request, coins) in [
        (list(0), 64),
        // The bodies of the list's first and fourth coin.
        (
            global::ListShardCoinsRequest {
                after: Vec::new(),
                ..page_after(8, SNAPSHOT, 8)
            },
            8,
        ),
        (page_after(3, SNAPSHOT, 8), 8),
        (list(64), 36),
    ] {
        let page = ask(&keeps, request).await;
        assert_eq!(page.coins.len(), coins);
        sent += prost::Message::encoded_len(&page) as u64;
    }
    ask(&leaves, page_after(0, SNAPSHOT, 8)).await;
    ask(&leaves, page_after(0, SNAPSHOT, 8)).await;
    tokio::time::advance(SCAN_IDLE).await;
    let report = pacer.take(&Traffic::new()).unwrap();
    assert_eq!((report.scans_started, report.scans_finished), (3, 1));
    assert_eq!(report.body_pages, 2);
    assert_eq!((report.unfinished_pages, report.one_page_scans), (2, 2));
    assert_eq!(report.busiest_starter, Some(leaves.peer_id));
    let bodies = COINS * (3648 + 10368 + 1115);
    let omitted = report.omitted_bytes;
    assert!(
        (bodies..bodies + COINS * 16).contains(&omitted),
        "{omitted}"
    );
    assert!(sent < 17 * COIN_BYTES + 12_000, "{sent}");
}

/// Answer `request` by `visitor` at once, with every coin it asks for.
async fn answer(
    pacer: &Arc<ScanPacer>,
    visitor: Visitor,
    snapshot: Id,
    request: &global::ListShardCoinsRequest,
    has_more: bool,
) {
    let after = <[u8; 8]>::try_from(request.after.get(24..).unwrap_or(&[0; 8])).unwrap();
    let coins = u64::from(request.max_coins);
    let turn = pacer.turn(visitor, request).await;
    let page = Page {
        snapshot,
        cursor: Some(id(u64::from_be_bytes(after) + coins)),
        coins,
        total: None,
        bytes: coins * COIN_BYTES,
        omitted: 0,
        has_more,
    };
    turn.served(page, |_| Some(SCAN_MAX_AGE));
}

/// The page of a scan that lists 64 coins after coin `after`.
fn list_after(after: u64, snapshot: Id) -> global::ListShardCoinsRequest {
    global::ListShardCoinsRequest {
        omit_bodies: true,
        ..page_after(after, snapshot, 64)
    }
}

/// A page of bodies for a list: it names the snapshot also for the first coin.
fn bodies_after(after: u64, entries: u64) -> global::ListShardCoinsRequest {
    global::ListShardCoinsRequest {
        snapshot_id: SNAPSHOT.to_vec(),
        ..page_after(after, SNAPSHOT, entries)
    }
}

/// The last list ends its scan before its bodies are fetched, one by one or
/// as a whole page, also when the counts are read in between.
#[tokio::test(start_paused = true)]
async fn the_last_lists_bodies_are_body_pages() {
    for lists in [1, 3] {
        let pacer = no_burst(ScanPacing::Count, 0);
        for list in 0..lists {
            let request = list_after(list * 64, SNAPSHOT);
            answer(&pacer, visitor(1), SNAPSHOT, &request, list + 1 < lists).await;
        }
        let ended = pacer.take(&Traffic::new()).unwrap();
        assert_eq!((ended.scans_started, ended.scans_finished), (1, 1));
        let last = (lists - 1) * 64;
        for (after, entries) in [(last, 8), (last + 30, 8), (last, 64)] {
            let request = bodies_after(after, entries);
            answer(&pacer, visitor(1), SNAPSHOT, &request, true).await;
        }
        let report = pacer.take(&Traffic::new()).unwrap();
        assert_eq!(
            (report.unpaced_pages, report.body_pages),
            (0, 3),
            "unpaced and body pages after a scan of {lists} lists"
        );
    }
}

/// Each fetch keeps an ended scan known for as long as a page keeps an open
/// one; then it goes away.
#[tokio::test(start_paused = true)]
async fn an_ended_scan_goes_away_once_idle() {
    let pacer = no_burst(ScanPacing::Count, 0);
    answer(
        &pacer,
        visitor(1),
        SNAPSHOT,
        &list_after(0, SNAPSHOT),
        false,
    )
    .await;
    let second = Duration::from_secs(1);
    for idle in [SCAN_IDLE - second, SCAN_IDLE - second, SCAN_IDLE] {
        tokio::time::advance(idle).await;
        answer(&pacer, visitor(1), SNAPSHOT, &bodies_after(0, 8), true).await;
    }
    let report = pacer.take(&Traffic::new()).unwrap();
    assert_eq!(
        (report.unpaced_pages, report.body_pages),
        (1, 2),
        "an idle ended scan is still known"
    );
    assert!(pacer.state.lock().ended.is_empty(), "it was not dropped");
}

/// Scans that ended with a list leave their caller all its open scans.
#[tokio::test(start_paused = true)]
async fn ended_scans_are_not_open_ones() {
    let pacer = no_burst(ScanPacing::Count, 0);
    for index in 0..=MAX_SCANS as u8 {
        let snapshot = [100 + index; 32];
        let list = list_after(0, snapshot);
        answer(&pacer, visitor(1), snapshot, &list, false).await;
    }
    let report = pacer.take(&Traffic::new()).unwrap();
    assert_eq!(
        (report.scans_at_once_max, report.unpaced_pages),
        (1, 0),
        "ended scans count as open"
    );
}

/// A scan of whole pages waits the same whether the one before it, of the
/// same snapshot, ended with a list or not.
#[tokio::test(start_paused = true)]
async fn an_ended_list_changes_no_open_scans_wait() {
    let mut took = Vec::new();
    for omit_bodies in [false, true] {
        let pacer = no_burst(ScanPacing::On, 500_000_000);
        let request = global::ListShardCoinsRequest {
            omit_bodies,
            ..page_after(0, SNAPSHOT, 64)
        };
        answer(&pacer, visitor(1), SNAPSHOT, &request, false).await;
        let ended = scan(&pacer, visitor(1), SNAPSHOT, COINS, 8, |_| Duration::ZERO);
        let time = ended.await.expect("premise: the scan ends");
        let report = pacer.take(&Traffic::new()).unwrap();
        took.push((time, report.scans_finished));
    }
    assert!(!took[0].0.is_zero(), "premise: the scan waits");
    assert_eq!(took[0].1, 2, "premise: both scans end");
    assert_eq!(took[0], took[1], "a list that ended changed the waits");
}

/// Nothing is fetched for a scan that ended with a page of whole coins: a
/// later page of it is of a scan not known.
#[tokio::test(start_paused = true)]
async fn a_page_past_a_whole_last_page_is_no_body_page() {
    let pacer = no_burst(ScanPacing::Count, 0);
    let whole = page_after(0, SNAPSHOT, 64);
    answer(&pacer, visitor(1), SNAPSHOT, &whole, false).await;
    answer(&pacer, visitor(1), SNAPSHOT, &bodies_after(0, 8), true).await;
    let report = pacer.take(&Traffic::new()).unwrap();
    assert_eq!(
        (report.unpaced_pages, report.body_pages),
        (1, 0),
        "a page of no list counts as its bodies"
    );
}
