//! An archive refills the frame records its own execution needs, however far
//! below the head they are, and leaves alone the history below its cursor
//! that no execution has failed on.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use quil_types::proto::global::{
    global_service_server::GlobalServiceServer, FrameHeader, GlobalFrame, GlobalFrameHeader,
};

use super::{
    archive_gap_window, backfill_awaited_records, backfill_execution_gaps,
    canonical_atomic_attempts, canonical_hole_frame, executed_record_gaps, execution_record_gaps,
    execution_refuses,
    fh_r1_tests::{frame_carrying, open_crdt, single, Rig},
    first_archive, gap_backfill_pass, note_shard_info_failure, read_last_frame, records_to_fill,
    resume_execution, run_all_gap_backfill, run_record_only_backfill, run_state_jump,
    LastFrameOfEpoch, LongWait, RecordWait, StateClaim, StateWriter, UnservedRecord,
    EXECUTION_GAP_PASS, FIRST_ARCHIVE, LAST_FRAME_REFETCH, RUNTIME_GAP_CHECK, SHARD_INFO,
    START_WAIT, STATE_JUMP_RETRY_BACKOFF,
};

fn output(number: u64) -> Vec<u8> {
    let mut output = vec![0; 516];
    output[..8].copy_from_slice(&number.to_be_bytes());
    output
}

/// Frame `number`, linked to the one below it as a consensus candidate is.
fn frame(number: u64) -> GlobalFrame {
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: number,
            output: output(number),
            parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&output(number - 1))
                .unwrap()
                .to_vec(),
            ..Default::default()
        }),
        requests: Vec::new(),
    }
}

/// An archive that executed through a cursor, with the records it holds. What
/// it can obtain is stored as candidates, or served by a peer in its pool.
struct Archive {
    clock: Arc<quil_store::RocksClockStore>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    key: Vec<u8>,
}

/// A peer archive holding `0`'s frames and the count of those it served.
struct Peer(std::ops::Range<u64>, Arc<AtomicUsize>);

impl quil_rpc::FrameLookup for Peer {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        self.get_frame(self.0.end - 1)
    }
    fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
        if !self.0.contains(&number) {
            return Err("frame not held".into());
        }
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(frame(number))
    }
}

/// A peer archive that serves another frame than the canonical one at every
/// height, and the count of those it served.
struct WrongPeer(Arc<AtomicUsize>);

impl quil_rpc::FrameLookup for WrongPeer {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        self.get_frame(1)
    }
    fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut wrong = frame(number);
        wrong.header.as_mut().unwrap().output[9] ^= 1;
        Ok(wrong)
    }
}

/// Frame `number` whole, its header committing to its requests.
fn committed(number: u64) -> GlobalFrame {
    let mut frame = frame(number);
    frame.requests = vec![quil_types::proto::global::MessageBundle {
        timestamp: 1,
        ..Default::default()
    }];
    let header = frame.header.as_mut().unwrap();
    header.requests_root = requests_root(&frame.requests);
    header.prover_tree_commitment = vec![0; 32];
    frame
}

/// What a header commits to for `requests`.
fn requests_root(requests: &[quil_types::proto::global::MessageBundle]) -> Vec<u8> {
    let bytes: Vec<_> = requests
        .iter()
        .map(|bundle| {
            quil_engine::consensus_wire::proto_message_bundle_to_canonical_bytes(bundle).unwrap()
        })
        .collect();
    quil_engine::leader_provider::compute_global_requests_root(
        &bytes,
        &quil_tries::ShaInclusionProver,
    )
}

/// The same frame without the requests its header commits to.
fn bare(number: u64) -> GlobalFrame {
    let mut frame = committed(number);
    frame.requests.clear();
    frame
}

/// The head of a [`Shaped`] peer: far enough above an empty store to jump to.
const SHAPED_HEAD: u64 = 5_000;

/// A peer archive that serves `0`'s frame at every height, and the count of
/// those it served.
struct Shaped(fn(u64) -> GlobalFrame, Arc<AtomicUsize>);

impl quil_rpc::FrameLookup for Shaped {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        self.get_frame(SHAPED_HEAD)
    }
    fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok((self.0)(number))
    }
}

/// Serves `peer` on the authenticated listener archives dial: its address.
async fn serve(peer: impl quil_rpc::FrameLookup + 'static) -> String {
    serve_service(quil_rpc::GlobalRpcServer::new(Arc::new(peer))).await
}

/// The same of a whole `service`.
async fn serve_service(service: quil_rpc::GlobalRpcServer) -> String {
    let key = quil_p2p::generate_falcon_signing_key();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (streams_tx, streams) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            if let Ok(stream) = quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &key).await {
                let _ = streams_tx.send(stream);
            }
        }
    });
    let incoming = futures::stream::unfold(streams, |mut streams| async move {
        let stream = streams.recv().await?;
        Some((Ok::<_, std::io::Error>(stream), streams))
    });
    tokio::spawn(
        quil_rpc::pqnoise_channel::peer_server()
            .add_service(GlobalServiceServer::new(service))
            .serve_with_incoming(incoming),
    );
    addr
}

impl Archive {
    fn new(executed: u64, records: impl IntoIterator<Item = u64>) -> Self {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        clock.put_global_materialized_cursor(executed).unwrap();
        for number in records {
            clock.put_global_frame(&frame(number), None).unwrap();
        }
        Self {
            clock,
            pool: Arc::new(quil_rpc::ArchiveEndpointPool::new(
                std::time::Duration::from_secs(60),
            )),
            key: quil_p2p::generate_falcon_signing_key(),
        }
    }

    fn obtainable(&self, numbers: impl IntoIterator<Item = u64>) {
        use quil_types::store::ClockStore as _;
        let txn = self.clock.new_transaction(false).unwrap();
        for number in numbers {
            self.clock
                .put_global_clock_frame_candidate(&frame(number), txn.as_ref())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    fn holds(&self, number: u64) -> bool {
        self.clock.get_global_frame(number).is_ok()
    }

    async fn restart_scan(&self) {
        run_all_gap_backfill(
            self.pool.clone(),
            self.clock.clone(),
            Arc::new(|_: &GlobalFrame| true),
            self.key.clone(),
            1,
            tokio_util::sync::CancellationToken::new(),
        )
        .await;
    }

    async fn runtime_pass(&self, unserved: &mut Option<UnservedRecord>) {
        gap_backfill_pass(
            self.pool.clone(),
            self.clock.clone(),
            Arc::new(|_: &GlobalFrame| true),
            vec![0; 32],
            1,
            tokio_util::sync::CancellationToken::new(),
            unserved,
        )
        .await;
    }

    /// One fill once execution failed for want of GLOBAL frame `missing`.
    async fn awaited_pass(&self, missing: u64, unserved: &mut Option<UnservedRecord>) {
        self.awaited_pass_above(1, missing, unserved).await;
    }

    /// The same where nothing below `floor_frame` is fetched.
    async fn awaited_pass_above(
        &self,
        floor_frame: u64,
        missing: u64,
        unserved: &mut Option<UnservedRecord>,
    ) {
        let validate: quil_rpc::frame_sync::FrameValidator = Arc::new(|_: &GlobalFrame| true);
        backfill_execution_gaps(
            &self.pool,
            &self.clock,
            &validate,
            &self.key,
            floor_frame,
            &tokio_util::sync::CancellationToken::new(),
            Some(missing),
            unserved,
        )
        .await;
    }
}

// A devnet archive executed 631 of 826 frames and lacked 632-745; its scan
// began at 706, so it never asked for 632 and never executed again.
#[tokio::test]
async fn a_hole_execution_needs_below_the_window_is_filled() {
    let head = 45 + archive_gap_window();
    let archive = Archive::new(20, (1..=20).chain([60, head]));
    archive.obtainable(21..60);
    archive.restart_scan().await;
    let missing: Vec<u64> = (21..60).filter(|n| !archive.holds(*n)).collect();
    assert!(
        missing.is_empty(),
        "execution_hole_not_filled: {} frames from {:?}",
        missing.len(),
        missing.first()
    );
}

// The hole is fetched from a peer archive over the network, as on mainnet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hole_execution_needs_is_filled_from_a_peer() {
    let head = 45 + archive_gap_window();
    let archive = Archive::new(20, (1..=20).chain([60, head]));
    let served = Arc::new(AtomicUsize::new(0));
    let peer = serve(Peer(1..60, served.clone())).await;
    archive.pool.add(peer).await;
    archive.restart_scan().await;
    let missing = (21..60).filter(|n| !archive.holds(*n)).count();
    assert_eq!(missing, 0, "execution_hole_not_filled from the peer");
    assert_eq!(served.load(Ordering::SeqCst), 39, "each record once");
}

// Scanning the whole chain had a lagging archive retry history no peer serves.
#[tokio::test]
async fn a_hole_below_the_execution_cursor_is_not_asked_for() {
    let head = 100 + archive_gap_window();
    let archive = Archive::new(20, [1].into_iter().chain(10..=30).chain([head]));
    archive.obtainable(2..10);
    archive.restart_scan().await;
    assert!(
        (2..10).all(|n| !archive.holds(n)),
        "executed_history_asked_for"
    );
}

#[tokio::test]
async fn a_pass_asks_for_a_bounded_number_of_records() {
    let top = EXECUTION_GAP_PASS + 100;
    let head = top + 100 + archive_gap_window();
    let archive = Archive::new(1, [1, top + 1, head]);
    archive.obtainable(2..=top);
    let mut unserved = None;
    archive.runtime_pass(&mut unserved).await;
    let filled = (2..=top).filter(|n| archive.holds(*n)).count() as u64;
    assert_eq!(filled, EXECUTION_GAP_PASS, "pass_not_bounded");
    assert!(unserved.is_none(), "a pass that filled its share waits");
    archive.runtime_pass(&mut unserved).await;
    assert!((2..=top).all(|n| archive.holds(n)), "the next continues");
}

#[tokio::test(start_paused = true)]
async fn a_record_no_archive_serves_is_asked_for_ever_less_often() {
    let head = 100 + archive_gap_window();
    let archive = Archive::new(1, [1, 10, head]);
    let mut unserved = None;
    archive.runtime_pass(&mut unserved).await;
    let first = unserved.as_ref().expect("the record is unserved");
    assert_eq!((first.frame, first.wait), (9, 2 * RUNTIME_GAP_CHECK));

    tokio::time::advance(2 * RUNTIME_GAP_CHECK).await;
    archive.runtime_pass(&mut unserved).await;
    let second = unserved.as_ref().expect("the record is unserved");
    assert_eq!((second.frame, second.wait), (9, 4 * RUNTIME_GAP_CHECK));

    // Obtainable now, but not asked for before its time; then it is.
    archive.obtainable(2..10);
    tokio::time::advance(3 * RUNTIME_GAP_CHECK).await;
    archive.runtime_pass(&mut unserved).await;
    assert!(!archive.holds(9), "unserved_record_asked_for_early");
    tokio::time::advance(RUNTIME_GAP_CHECK).await;
    archive.runtime_pass(&mut unserved).await;
    assert!((2..10).all(|n| archive.holds(n)), "asked for again");
    assert!(unserved.is_some_and(|record| record.frame > 10));
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_an_unserved_record_stops_growing_at_fifteen_minutes() {
    let archive = Archive::new(1, [1, 10, 100 + archive_gap_window()]);
    let mut unserved = None;
    let mut waits = Vec::new();
    for _ in 0..5 {
        archive.runtime_pass(&mut unserved).await;
        let wait = unserved.as_ref().expect("the record is unserved").wait;
        waits.push(wait.as_secs() / 60);
        tokio::time::advance(wait).await;
    }
    assert_eq!(waits, [2, 4, 8, 15, 15], "unserved_wait_not_capped");
}

// Every stalled minute repeats the scan, so it stays between the floor and
// the window; a hole below the floor must not use up the pass either.
#[test]
fn the_scan_stays_between_the_floor_and_the_window() {
    let floor = EXECUTION_GAP_PASS + 100;
    let start = floor + 20;
    let head = start + archive_gap_window();
    let archive = Archive::new(1, [1, floor + 10, start, head]);
    assert_eq!(
        execution_record_gaps(&archive.clock, floor),
        [(floor, floor + 9), (floor + 11, start - 1)],
        "scan_out_of_bounds"
    );
}

#[test]
fn the_scan_ends_once_the_holes_fill_a_pass() {
    let top = EXECUTION_GAP_PASS + 1;
    let head = top + 100 + archive_gap_window();
    let archive = Archive::new(1, [1, top + 1, top + 10, head]);
    assert_eq!(
        execution_record_gaps(&archive.clock, 1),
        [(2, top)],
        "scan_past_a_full_pass"
    );
}

// Execution passes the filled hole on the signal alone: no new GLOBAL frame
// arrives and nothing restarts.
#[tokio::test]
async fn execution_passes_a_filled_hole_without_a_restart() {
    use quil_types::store::ClockStore as _;
    let rig = Rig::new();
    let mut parent = rig.next_frame(&rig.genesis, Vec::new());
    let txn = rig.clock.new_transaction(false).unwrap();
    for _ in 1..4 {
        rig.clock
            .put_global_clock_frame_candidate(&parent, txn.as_ref())
            .unwrap();
        parent = rig.next_frame(&parent, Vec::new());
    }
    txn.commit().unwrap();
    rig.clock.put_global_frame(&parent, None).unwrap();
    rig.hold(100 + archive_gap_window());

    // The signals the materializer's worker waits on.
    let (signal, mut signals) = tokio::sync::mpsc::unbounded_channel();
    rig.source.set_catchup_sender(signal);
    resume_execution(&rig.clock, &rig.source);
    assert!(signals.try_recv().is_err(), "signalled with nothing to run");

    run_all_gap_backfill(
        Arc::new(quil_rpc::ArchiveEndpointPool::new(
            std::time::Duration::from_secs(60),
        )),
        rig.clock.clone(),
        Arc::new(|_: &GlobalFrame| true),
        vec![0; 32],
        1,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    assert!(
        rig.clock.get_global_frame(1).is_ok(),
        "execution_hole_not_filled"
    );
    resume_execution(&rig.clock, &rig.source);
    let (_, target) = signals.try_recv().expect("execution_not_signalled");
    while rig.source.last_materialized_frame() < target {
        let next = rig.source.last_materialized_frame() + 1;
        let Ok(frame) = rig.clock.get_global_frame(next) else {
            break;
        };
        rig.source.materialize(&frame).unwrap();
        assert_eq!(rig.source.last_materialized_frame(), next);
    }
    assert_eq!(rig.source.last_materialized_frame(), 4);
}

// A message may anchor to a record far below the cursor and the window: the
// record its execution failed on is fetched, the rest of the hole only above
// it, where the chain down to it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_record_execution_failed_on_is_fetched() {
    let head = 100 + archive_gap_window();
    let archive = Archive::new(40, (1..10).chain(20..=60).chain([head]));
    let served = Arc::new(AtomicUsize::new(0));
    archive
        .pool
        .add(serve(Peer(1..60, served.clone())).await)
        .await;
    archive.awaited_pass(12, &mut None).await;
    assert!(archive.holds(12), "awaited_record_not_fetched");
    assert!((12..20).all(|n| archive.holds(n)));
    assert!(!archive.holds(11), "fetched a record nothing asked for");
    assert_eq!(served.load(Ordering::SeqCst), 8, "each record once");
}

#[test]
fn the_holes_a_message_may_anchor_to_are_reported_before_execution_meets_them() {
    let archive = Archive::new(
        40,
        (1..5)
            .chain(8..10)
            .chain(20..30)
            .chain(31..=35)
            .chain(50..=60),
    );
    assert_eq!(
        executed_record_gaps(&archive.clock, 8),
        vec![(10, 19), (30, 30), (36, 49)]
    );
    let archive = Archive::new(40, (1..30).chain(31..=45).chain(50..=60));
    assert_eq!(
        executed_record_gaps(&archive.clock, 8),
        vec![(30, 30)],
        "reported_above_the_cursor"
    );
}

// Only descent from the record above decides what is canonical: a peer's
// other frame is refused and the next peer asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_record_is_refused_and_another_peer_asked() {
    let archive = Archive::new(
        40,
        (1..10).chain(20..=60).chain([100 + archive_gap_window()]),
    );
    let (wrong, served) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    archive
        .pool
        .add(serve(WrongPeer(wrong.clone())).await)
        .await;
    archive
        .pool
        .add(serve(Peer(1..60, served.clone())).await)
        .await;
    archive.awaited_pass(12, &mut None).await;
    assert!(wrong.load(Ordering::SeqCst) > 0, "setup: not asked");
    for number in 12..20 {
        assert_eq!(
            archive.clock.get_global_frame(number).ok(),
            Some(frame(number)),
            "wrong_record_stored at {number}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_awaited_record_no_archive_serves_is_asked_for_ever_less_often() {
    let archive = Archive::new(
        40,
        (1..10).chain(20..=60).chain([100 + archive_gap_window()]),
    );
    let mut unserved = None;
    archive.awaited_pass(12, &mut unserved).await;
    let first = unserved.as_ref().expect("the record is unserved");
    assert_eq!((first.frame, first.wait), (19, 2 * RUNTIME_GAP_CHECK));
    archive.obtainable(10..20);
    tokio::time::advance(RUNTIME_GAP_CHECK).await;
    archive.awaited_pass(12, &mut unserved).await;
    assert!(!archive.holds(12), "awaited_record_asked_for_early");
    tokio::time::advance(RUNTIME_GAP_CHECK).await;
    archive.awaited_pass(12, &mut unserved).await;
    assert!(archive.holds(12), "asked for again");
    assert!(unserved.is_none());
}

#[tokio::test]
async fn an_awaited_record_below_the_floor_is_not_asked_for() {
    let archive = Archive::new(
        40,
        (1..10).chain(20..=60).chain([100 + archive_gap_window()]),
    );
    archive.obtainable(10..20);
    let mut unserved = None;
    archive.awaited_pass_above(15, 12, &mut unserved).await;
    assert!((10..20).all(|n| !archive.holds(n)), "asked_below_the_floor");
    assert!(unserved.is_none());
}

/// An archive at GLOBAL frame 4, far behind the head, that holds frame 5 but
/// not frame 2, which a shard header in frame 5 anchors to and which is only
/// obtainable; and frame 5.
fn rig_without_an_anchor() -> (Rig, GlobalFrame) {
    use quil_types::store::ClockStore as _;
    let rig = Rig::new();
    let parent = rig.publish_through(&rig.pipeline(), 4);
    let shard_frame = rig.certified(1, 2);
    let input = rig.next_frame(&parent, vec![single(shard_frame.clone())]);
    rig.admit_body(&shard_frame);
    assert!(matches!((rig.hook)(&input), Ok(true)), "setup: ingested");
    rig.clock.put_global_frame(&input, None).unwrap();

    rig.hold(100 + archive_gap_window());
    let anchor = rig.clock.get_global_frame(2).unwrap();
    rig.clock.delete_global_frame_range(2, 2).unwrap();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame_candidate(&anchor, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    (rig, input)
}

// The same from the execution's side: a GLOBAL frame whose shard header
// anchors to a missing record fails on every retry, and executes once filled.
#[tokio::test]
async fn a_frame_that_needs_an_old_record_executes_once_it_is_filled() {
    use quil_engine::frame_materializer::CanonicalAttempt;
    let (rig, input) = rig_without_an_anchor();
    let mut failures = Vec::new();
    for _ in 0..3 {
        match canonical_atomic_attempts(&rig.source, &input, 1) {
            Some(CanonicalAttempt::Unavailable(error)) => failures.push(error.to_string()),
            Some(CanonicalAttempt::Published(_)) => break,
            _ => panic!("setup: the frame was not attempted"),
        }
        fill_for_execution(&rig).await;
    }
    assert!(
        failures[0].contains("anchored global frame 2 unavailable"),
        "setup: {failures:?}"
    );
    assert_eq!(
        rig.source.last_materialized_frame(),
        5,
        "execution_waits_for_ever: {failures:?}"
    );
    assert_eq!(failures.len(), 1, "one fill is enough");
}

/// The runtime fill of the archive `rig` is, as its gap task runs it.
async fn fill_for_execution(rig: &Rig) {
    for record in wanted(rig) {
        fill(rig, record).await;
    }
}

async fn fill(rig: &Rig, record: u64) {
    let validate: quil_rpc::frame_sync::FrameValidator = Arc::new(|_: &GlobalFrame| true);
    backfill_execution_gaps(
        &Arc::new(quil_rpc::ArchiveEndpointPool::new(
            std::time::Duration::from_secs(60),
        )),
        &rig.clock,
        &validate,
        &[0; 32],
        1,
        &tokio_util::sync::CancellationToken::new(),
        Some(record),
        &mut None,
    )
    .await;
}

/// The records the gap task of the archive `rig` is fetches for execution.
fn wanted(rig: &Rig) -> Vec<u64> {
    records_to_fill(&rig.clock, &rig.source, &rig.wanted)
}

fn record_wait(rig: &Rig, floor_frame: Option<u64>) -> RecordWait {
    RecordWait::new(floor_frame, rig.clock.clone(), rig.wanted.clone())
}

fn holds(
    wait: &mut RecordWait,
    source: &quil_engine::frame_materializer::FrameMaterializer,
) -> quil_types::error::Result<bool> {
    wait.holds(source)
}

/// Make GLOBAL frame `number`'s stored record one that does not decode.
fn garble(clock: &quil_store::RocksClockStore, number: u64) {
    use quil_types::store::ClockStore as _;
    clock.delete_global_frame_range(number, number).unwrap();
    let txn = clock.new_transaction(false).unwrap();
    txn.set(
        &quil_store::encoding::clock_global_frame_key(number),
        &[0xff; 12],
    )
    .unwrap();
    txn.commit().unwrap();
    let error = clock.get_global_frame(number).unwrap_err();
    assert!(
        !matches!(error, quil_types::error::QuilError::NotFound(_)),
        "setup: {error}"
    );
}

// An in-place attempt on a missing record stops the node, so execution waits
// for the fill instead; where none runs it must not.
#[tokio::test]
async fn execution_waits_for_a_record_only_while_the_fill_can_bring_it() {
    let (rig, input) = rig_without_an_anchor();
    let mut wait = record_wait(&rig, Some(1));
    assert!(!holds(&mut wait, &rig.source).unwrap(), "waits too early");
    let _ = canonical_atomic_attempts(&rig.source, &input, 1);
    assert_eq!(rig.source.awaited_record(), Some((5, 2)));
    assert!(
        holds(&mut wait, &rig.source).unwrap(),
        "execution_does_not_wait"
    );
    assert!(holds(&mut wait, &rig.source).unwrap());
    assert!(
        !holds(&mut record_wait(&rig, None), &rig.source).unwrap(),
        "no fill runs"
    );
    fill_for_execution(&rig).await;
    assert!(
        !holds(&mut wait, &rig.source).unwrap(),
        "waits for a stored record"
    );
    assert!(wait.waiting.is_none());
}

#[tokio::test]
async fn execution_stops_for_a_record_below_the_floor() {
    let (rig, input) = rig_without_an_anchor();
    let _ = canonical_atomic_attempts(&rig.source, &input, 1);
    let error = holds(&mut record_wait(&rig, Some(3)), &rig.source)
        .expect_err("no_stop_for_a_record_below_the_floor")
        .to_string();
    assert!(
        error.contains("GLOBAL frame 5") && error.contains("GLOBAL frame 2"),
        "{error}"
    );
}

// The fill authenticates a record by the one above it: with none, it can
// fetch nothing, and waiting would never end.
#[tokio::test]
async fn execution_stops_for_a_record_with_none_above_it() {
    let (rig, input) = rig_without_an_anchor();
    let _ = canonical_atomic_attempts(&rig.source, &input, 1);
    let head = 100 + archive_gap_window();
    rig.clock.delete_global_frame_range(3, head).unwrap();
    fill_for_execution(&rig).await;
    assert!(rig.clock.get_global_frame(2).is_err(), "setup: fetched");
    let error = holds(&mut record_wait(&rig, Some(1)), &rig.source)
        .expect_err("execution_waits_for_ever")
        .to_string();
    assert!(
        error.contains("GLOBAL frame 2") && error.contains("restore"),
        "{error}"
    );
}

// A stored record that does not decode is no hole in the keys, but execution
// fails on it all the same: it is fetched again, and execution goes on.
#[tokio::test]
async fn an_undecodable_record_execution_failed_on_is_fetched_again() {
    use quil_engine::frame_materializer::CanonicalAttempt;
    let (rig, input) = rig_without_an_anchor();
    garble(&rig.clock, 2);
    let mut wait = record_wait(&rig, Some(1));
    assert!(matches!(
        canonical_atomic_attempts(&rig.source, &input, 1),
        Some(CanonicalAttempt::Unavailable(_))
    ));
    assert!(holds(&mut wait, &rig.source).unwrap());
    fill_for_execution(&rig).await;
    assert!(
        !holds(&mut wait, &rig.source).unwrap(),
        "undecodable_record_waited_for_ever"
    );
    assert!(matches!(
        canonical_atomic_attempts(&rig.source, &input, 1),
        Some(CanonicalAttempt::Published(_))
    ));
}

// Nor does a record whose header alone decodes serve what reads all of it.
#[tokio::test]
async fn a_record_with_an_undecodable_request_is_still_awaited() {
    use quil_types::store::ClockStore as _;
    let (rig, input) = rig_without_an_anchor();
    let _ = canonical_atomic_attempts(&rig.source, &input, 1);
    let anchor = rig_anchor(&rig);
    let txn = rig.clock.new_transaction(false).unwrap();
    txn.set(
        &quil_store::encoding::clock_global_frame_key(2),
        &prost::Message::encode_to_vec(&anchor.header.unwrap()),
    )
    .unwrap();
    txn.set(
        &quil_store::encoding::clock_global_frame_request_key(2, 0),
        &[0xff; 12],
    )
    .unwrap();
    txn.commit().unwrap();
    assert!(
        rig.clock.get_global_clock_frame_header(2).is_ok(),
        "setup: the header decodes"
    );
    assert_eq!(
        rig.source.awaited_record(),
        Some((5, 2)),
        "undecodable_request_counts_as_held"
    );
}

// Neither does an undecodable record above the awaited one link anything: the
// fill starts from the first that reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undecodable_record_above_the_awaited_one_is_fetched_too() {
    let archive = Archive::new(
        40,
        (1..10).chain(20..=60).chain([100 + archive_gap_window()]),
    );
    garble(&archive.clock, 20);
    let served = Arc::new(AtomicUsize::new(0));
    archive
        .pool
        .add(serve(Peer(1..60, served.clone())).await)
        .await;
    archive.awaited_pass(12, &mut None).await;
    assert!(archive.holds(12), "undecodable_link_not_fetched");
    assert!((12..=20).all(|n| archive.holds(n)));
    assert_eq!(served.load(Ordering::SeqCst), 9, "each record once");
}

// The frame executed next is read by number too: undecodable, it is no hole.
#[tokio::test]
async fn an_undecodable_next_frame_is_fetched_again() {
    use quil_types::store::ClockStore as _;
    let rig = Rig::new();
    let parent = rig.publish_through(&rig.pipeline(), 2);
    let next = rig.next_frame(&parent, Vec::new());
    let above = rig.next_frame(&next, Vec::new());
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame_candidate(&next, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    rig.clock.put_global_frame(&above, None).unwrap();
    assert!(wanted(&rig).is_empty(), "a hole is the gap scans' work");
    garble(&rig.clock, 3);
    fill_for_execution(&rig).await;
    let stored = rig.clock.get_global_frame(3);
    assert!(stored.is_ok(), "undecodable_next_frame_not_fetched");
    rig.source.materialize(&stored.unwrap()).unwrap();
    assert_eq!(rig.source.last_materialized_frame(), 3);
}

/// Store `frame`'s header as the whole of its record, as a regular node does.
fn hold_header_alone(clock: &quil_store::RocksClockStore, frame: &GlobalFrame) {
    use quil_types::store::ClockStore as _;
    let header = frame.header.as_ref().unwrap();
    let txn = clock.new_transaction(false).unwrap();
    txn.set(
        &quil_store::encoding::clock_global_frame_key(header.frame_number),
        &prost::Message::encode_to_vec(header),
    )
    .unwrap();
    txn.commit().unwrap();
}

fn holds_whole(clock: &quil_store::RocksClockStore, number: u64) -> bool {
    clock
        .get_global_frame(number)
        .is_ok_and(|frame| !frame.requests.is_empty())
}

// A regular node made an archive holds the frames above its cursor by their
// headers alone. Execution refuses such a frame, so it is fetched whole.
#[tokio::test]
async fn a_next_frame_held_without_its_requests_is_fetched_whole() {
    use quil_types::store::ClockStore as _;
    let rig = Rig::new();
    let parent = rig.publish_through(&rig.pipeline(), 2);
    let mut next = rig.next_frame(&parent, Vec::new());
    next.requests = committed(3).requests;
    next.header.as_mut().unwrap().requests_root = requests_root(&next.requests);
    let above = rig.next_frame(&next, Vec::new());
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame_candidate(&next, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    hold_header_alone(&rig.clock, &next);
    assert_eq!(wanted(&rig), [3], "BARE-NEXT-UNSEEN: at the head");
    rig.clock.put_global_frame(&above, None).unwrap();
    assert_eq!(wanted(&rig), [3], "BARE-NEXT-UNSEEN");
    fill_for_execution(&rig).await;
    assert!(holds_whole(&rig.clock, 3), "BARE-RECORD-KEPT: next frame");
    assert!(wanted(&rig).is_empty(), "fetched for ever");
}

// Every frame such a node has yet to execute is fetched in one pass, or it
// would fall further behind: up to the first whole one, or through the head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_held_without_requests_is_fetched_in_one_pass() {
    for whole_above in [true, false] {
        let archive = Archive::new(20, 1..=20);
        for number in 21..=29 {
            hold_header_alone(&archive.clock, &bare(number));
        }
        if whole_above {
            archive
                .clock
                .put_global_frame(&committed(30), None)
                .unwrap();
        }
        let served = Arc::new(AtomicUsize::new(0));
        archive
            .pool
            .add(serve(Shaped(committed, served.clone())).await)
            .await;
        let mut unserved = None;
        archive.awaited_pass(21, &mut unserved).await;
        let kept: Vec<u64> = (21..=29)
            .filter(|n| !holds_whole(&archive.clock, *n))
            .collect();
        assert!(kept.is_empty(), "BARE-RECORD-KEPT: {kept:?}");
        assert!(unserved.is_none());
        assert_eq!(served.load(Ordering::SeqCst), 9, "each record once");
    }
}

/// An archive that held frames 21 to 29 by their headers as a regular node,
/// and refuses every frame below 30.
fn archive_kept_from_thirty() -> Archive {
    use quil_types::store::ClockStore as _;
    let archive = Archive::new(20, 1..=20);
    for number in 21..=29 {
        hold_header_alone(&archive.clock, &bare(number));
    }
    archive
        .clock
        .put_global_frame(&committed(30), None)
        .unwrap();
    let txn = archive.clock.new_transaction(false).unwrap();
    txn.set(
        &quil_store::encoding::clock_global_requests_retained_index(),
        &30u64.to_be_bytes(),
    )
    .unwrap();
    txn.commit().unwrap();
    archive
}

/// The frames of 20 to 30 that `archive` hands to a peer.
fn served_to_peers(archive: &Archive) -> Vec<u64> {
    use quil_rpc::FrameLookup as _;
    let lookup = super::super::grpc::ClockStoreFrameLookup(archive.clock.clone());
    (20..=30)
        .filter(|n| lookup.get_frame(*n).is_ok_and(|f| f == committed(*n)))
        .collect()
}

// Such an archive serves the frames it fetched whole, and still refuses those
// below them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_fetched_whole_again_are_served() {
    let archive = archive_kept_from_thirty();
    assert_eq!(served_to_peers(&archive), [30], "the control");
    let peer = Shaped(committed, Arc::new(AtomicUsize::new(0)));
    archive.pool.add(serve(peer).await).await;
    let validate: quil_rpc::frame_sync::FrameValidator = Arc::new(|_: &GlobalFrame| true);
    backfill_awaited_records(
        &archive.pool,
        &archive.clock,
        &validate,
        &archive.key,
        1,
        &tokio_util::sync::CancellationToken::new(),
        vec![24],
        &mut Default::default(),
    )
    .await;
    let served: Vec<u64> = (24..=30).collect();
    assert_eq!(served_to_peers(&archive), served, "REFETCHED-REFUSED");
    assert_eq!(archive.clock.global_requests_retained_from(), Some(24));
}

// A node stopped after the fetch serves them after its restart.
#[tokio::test]
async fn frames_fetched_before_a_restart_are_served_after_it() {
    let archive = archive_kept_from_thirty();
    for number in 26..=29 {
        archive
            .clock
            .put_global_frame(&committed(number), None)
            .unwrap();
    }
    archive.restart_scan().await;
    assert_eq!(
        served_to_peers(&archive),
        [26, 27, 28, 29, 30],
        "REFETCHED-REFUSED: after a restart"
    );
}

// Nothing links the head's record to the chain: the header held there names
// the only frame that may complete it, and at every height the body has to be
// the one that header commits to.
#[test]
fn only_the_frame_a_held_header_names_completes_it() {
    let valid: quil_rpc::frame_sync::FrameValidator = Arc::new(|_: &GlobalFrame| true);
    let invalid: quil_rpc::frame_sync::FrameValidator = Arc::new(|_: &GlobalFrame| false);
    let archive = Archive::new(20, 1..=20);
    let served = committed(21);
    let judged =
        |frame: &GlobalFrame, valid| canonical_hole_frame(&archive.clock, 21, frame, valid);
    assert!(judged(&served, &valid).is_err(), "nothing names frame 21");
    hold_header_alone(&archive.clock, &bare(21));

    let mut other = served.clone();
    other.header.as_mut().unwrap().output[9] ^= 1;
    assert!(judged(&other, &valid).is_err(), "OTHER-FRAME-TAKEN");
    let mut changed = served.clone();
    changed.requests[0].timestamp = 2;
    assert!(judged(&changed, &valid).is_err(), "OTHER-BODY-TAKEN");
    assert!(judged(&served, &invalid).is_err(), "validity still decides");
    assert_eq!(judged(&served, &valid), Ok(()));

    archive
        .clock
        .put_global_frame(&committed(22), None)
        .unwrap();
    assert!(
        judged(&changed, &valid).is_err(),
        "OTHER-BODY-TAKEN: below a record that links it"
    );
    assert_eq!(judged(&served, &valid), Ok(()));
}

/// Sets the GLOBAL sync authentication frame until dropped.
struct AuthenticatedFrom;

impl AuthenticatedFrom {
    fn set(frame: u64) -> Self {
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(Some(frame));
        Self
    }
}

impl Drop for AuthenticatedFrom {
    fn drop(&mut self) {
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(None);
    }
}

/// An archive at GLOBAL frame 2, frame 3, which moves its shard, and the state
/// an archive that held frame 3 whole all along leaves.
fn rig_before_a_shard_header() -> (Rig, GlobalFrame, State) {
    let rig = Rig::new();
    let parent = rig.publish_through(&rig.pipeline(), 2);
    let shard_frame = rig.certified(1, 2);
    rig.admit_body(&shard_frame);
    let next = rig.next_frame(&parent, vec![single(shard_frame.clone())]);

    let twin = rig.twin();
    for number in 1..=2 {
        let frame = rig.clock.get_global_frame(number).unwrap();
        twin.clock.put_global_frame(&frame, None).unwrap();
        twin.source.materialize(&frame).unwrap();
    }
    twin.admit_body(&shard_frame);
    assert!(matches!((twin.hook)(&next), Ok(true)), "setup: ingested");
    twin.source.materialize(&next).unwrap();
    let state = state(&twin);
    (rig, next, state)
}

type State = (Vec<Vec<u8>>, [[u8; 32]; 3], String);

fn state(rig: &Rig) -> State {
    (
        rig.crdt.global_commitments_checked().unwrap(),
        [0, 1, 3].map(|phase| {
            rig.crdt
                .current_forest_phase_root(&[0xff; 32], phase)
                .unwrap()
        }),
        rig.crdt.total_size().to_string(),
    )
}

/// Bring the records `rig` waits for from a peer that serves `frame` only.
async fn fill_from_a_peer(rig: &Rig, frame: &GlobalFrame) {
    struct Holds(GlobalFrame);
    impl quil_rpc::FrameLookup for Holds {
        fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
            Ok(self.0.clone())
        }
        fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
            match &self.0.header {
                Some(header) if header.frame_number == number => Ok(self.0.clone()),
                _ => Err("frame not held".into()),
            }
        }
    }
    let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
        std::time::Duration::from_secs(60),
    ));
    pool.add(serve(Holds(frame.clone())).await).await;
    backfill_awaited_records(
        &pool,
        &rig.clock,
        &(Arc::new(|_: &GlobalFrame| true) as quil_rpc::frame_sync::FrameValidator),
        &quil_p2p::generate_falcon_signing_key(),
        1,
        &tokio_util::sync::CancellationToken::new(),
        wanted(rig),
        &mut Default::default(),
    )
    .await;
}

// A regular node restarted as an archive executed the frames it held by their
// headers as frames without requests, wherever the body was not compared with
// the header: below the authentication frame, and everywhere without one.
#[tokio::test(flavor = "current_thread")]
async fn a_header_alone_is_never_executed_and_its_whole_frame_is() {
    use quil_engine::frame_materializer::CanonicalAttempt;
    // Unset, above the frame, at it.
    for authenticated_from in [u64::MAX, 4, 3] {
        let _authenticated = AuthenticatedFrom::set(authenticated_from);
        let (rig, next, whole_all_along) = rig_before_a_shard_header();
        hold_header_alone(&rig.clock, &next);
        let held = rig.clock.get_global_frame(3).unwrap();
        assert!(held.requests.is_empty(), "setup: held by its header");
        let before = state(&rig);
        assert!(execution_refuses(&held), "HEADER-ALONE-ACCEPTED");
        assert!(
            matches!(
                canonical_atomic_attempts(&rig.source, &held, 1),
                Some(CanonicalAttempt::Unavailable(_))
            ),
            "HEADER-ALONE-EXECUTED: atomically"
        );
        assert!(
            rig.source.materialize(&held).is_err(),
            "HEADER-ALONE-EXECUTED: in place"
        );
        assert_eq!(rig.source.last_materialized_frame(), 2);
        assert_eq!(state(&rig), before, "a refusal changes nothing");
        assert!(!rig.source.execution_unfinished(), "and stages nothing");

        fill_from_a_peer(&rig, &next).await;
        let filled = rig.clock.get_global_frame(3).unwrap();
        assert_eq!(filled, next, "HEAD-NOT-FETCHED");
        assert!(wanted(&rig).is_empty(), "fetched for ever");
        assert!(!execution_refuses(&filled), "WHOLE-FRAME-REFUSED");
        assert!(matches!((rig.hook)(&filled), Ok(true)));
        rig.source.materialize(&filled).unwrap();
        assert_eq!(rig.source.last_materialized_frame(), 3);
        assert_eq!(state(&rig), whole_all_along, "another state than at once");
    }
}

// An empty list is the whole body of a frame whose header commits to none.
#[test]
fn a_frame_that_commits_to_no_requests_executes() {
    for authenticated_from in [u64::MAX, 4, 3] {
        let _authenticated = AuthenticatedFrom::set(authenticated_from);
        let rig = Rig::new();
        let parent = rig.publish_through(&rig.pipeline(), 2);
        let next = rig.next_frame(&parent, Vec::new());
        rig.clock.put_global_frame(&next, None).unwrap();
        assert!(!execution_refuses(&next), "EMPTY-FRAME-REFUSED");
        assert!(wanted(&rig).is_empty(), "EMPTY-FRAME-FETCHED");
        rig.source.materialize(&next).unwrap();
        assert_eq!(rig.source.last_materialized_frame(), 3);
    }
}

// Other requests than the header's are refused where the body is compared.
#[test]
fn a_body_the_header_does_not_commit_to_is_refused_from_the_authentication_frame() {
    let _authenticated = AuthenticatedFrom::set(21);
    let mut changed = committed(21);
    changed.requests[0].timestamp = 2;
    assert!(execution_refuses(&changed), "OTHER-BODY-EXECUTED");
    assert!(!execution_refuses(&committed(21)));
}

// The operator is told what ends the wait, and that it is not theirs to end.
#[test]
fn a_record_with_other_requests_is_said_to_be_fetched_again() {
    let _authenticated = AuthenticatedFrom::set(21);
    let logs = crate::util::log_capture::Capture::default();
    let _logs = logs.install();
    assert!(execution_refuses(&another_body(21)), "setup: refused");
    let said = logs.lines_with("GLOBAL execution waits");
    assert_eq!(said.len(), 1, "setup: {said:?}");
    assert!(
        said[0].contains("other requests than its header commits to")
            && said[0].contains("the whole frame is asked for within a minute"),
        "OTHER-BODY-MISTOLD: {said:?}"
    );
}

// Execution refuses such a next frame, so the gap task has to look for it;
// where the body is not compared it executes, and nothing is asked for.
#[test]
fn a_next_frame_held_with_other_requests_is_looked_for() {
    let rig = Rig::new();
    let parent = rig.publish_through(&rig.pipeline(), 2);
    let mut next = rig.next_frame(&parent, Vec::new());
    next.requests = committed(3).requests;
    next.header.as_mut().unwrap().requests_root = requests_root(&next.requests);
    let mut other = next.clone();
    other.requests[0].timestamp += 1;
    rig.clock.put_global_frame(&other, None).unwrap();
    {
        let _authenticated = AuthenticatedFrom::set(4);
        assert!(wanted(&rig).is_empty(), "fetched though it executes");
    }
    let _authenticated = AuthenticatedFrom::set(3);
    assert_eq!(wanted(&rig), [3], "OTHER-BODY-UNSEEN");
    rig.clock.put_global_frame(&next, None).unwrap();
    assert!(wanted(&rig).is_empty(), "fetched for ever");
}

/// A frame from which mainnet compares bodies, on every thread: the fills
/// read records on blocking ones, which no test's own setting reaches.
const COMPARED: u64 = 1_000_000;

/// The finalized frame with its requests and one more.
fn surplus_body(number: u64) -> GlobalFrame {
    let mut frame = committed(number);
    let mut surplus = frame.requests[0].clone();
    surplus.timestamp += 1;
    frame.requests.push(surplus);
    frame
}

/// An archive that executed through [`COMPARED`] and holds the three frames
/// above it as `held` shapes them, with a whole one above those or none.
fn archive_holding(held: fn(u64) -> GlobalFrame, whole_above: bool) -> Archive {
    assert!(
        quil_types::consensus::global_sync_authenticated_at(COMPARED),
        "setup: bodies are compared there"
    );
    let archive = Archive::new(COMPARED, [COMPARED]);
    let above = whole_above.then(|| committed(COMPARED + 4));
    for frame in (COMPARED + 1..COMPARED + 4).map(held).chain(above) {
        archive.clock.put_global_frame(&frame, None).unwrap();
        let number = frame.header.as_ref().unwrap().frame_number;
        let stored = archive.clock.get_global_frame(number).unwrap();
        assert_eq!(stored, frame, "setup: held as shaped");
    }
    archive
}

/// Each of those records is asked for once, and then is the finalized frame.
async fn is_fetched_whole(held: fn(u64) -> GlobalFrame, told: &str) {
    for whole_above in [true, false] {
        let archive = archive_holding(held, whole_above);
        let served = Arc::new(AtomicUsize::new(0));
        let peer = Shaped(committed, served.clone());
        archive.pool.add(serve(peer).await).await;
        let mut unserved = None;
        archive.awaited_pass(COMPARED + 1, &mut unserved).await;
        for number in COMPARED + 1..COMPARED + 4 {
            let stored = archive.clock.get_global_frame(number).unwrap();
            assert_eq!(stored, committed(number), "{told}: {whole_above}");
            assert!(!execution_refuses(&stored), "WHOLE-FRAME-REFUSED");
        }
        assert!(unserved.is_none(), "fetched for ever");
        assert_eq!(served.load(Ordering::SeqCst), 3, "each record once");
    }
}

// Nothing but a restored store ended the wait for such a record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_with_another_request_is_fetched_again() {
    is_fetched_whole(another_body, "OTHER-BODY-KEPT").await;
}

// Storing the finalized frame over it leaves the row beyond its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_with_a_surplus_request_loses_it() {
    is_fetched_whole(surplus_body, "SURPLUS-BODY-KEPT").await;
}

// No archive is asked for a frame this one still holds as a candidate.
#[tokio::test]
async fn a_record_with_a_surplus_request_is_replaced_by_its_candidate() {
    use quil_types::store::ClockStore as _;
    let archive = archive_holding(surplus_body, true);
    let txn = archive.clock.new_transaction(false).unwrap();
    for number in COMPARED + 1..COMPARED + 4 {
        archive
            .clock
            .put_global_clock_frame_candidate(&committed(number), txn.as_ref())
            .unwrap();
    }
    txn.commit().unwrap();
    archive.awaited_pass(COMPARED + 1, &mut None).await;
    for number in COMPARED + 1..COMPARED + 4 {
        let stored = archive.clock.get_global_frame(number).unwrap();
        assert_eq!(stored, committed(number), "CANDIDATE-UNUSED");
    }
}

// The last executed frame's requests are read again: to move shards before
// the next frame, and to vote on it as the head's.
#[tokio::test]
async fn the_executed_head_held_without_its_requests_is_fetched_whole() {
    let (rig, next, _) = rig_before_a_shard_header();
    assert!(matches!((rig.hook)(&next), Ok(true)), "setup: ingested");
    rig.source.materialize(&next).unwrap();
    hold_header_alone(&rig.clock, &next);
    assert_eq!(wanted(&rig), [3], "BARE-CURSOR-UNSEEN");
    fill_from_a_peer(&rig, &next).await;
    assert_eq!(rig.clock.get_global_frame(3).unwrap(), next);
    assert!(wanted(&rig).is_empty(), "fetched for ever");
}

// A failed in-place execution leaves its mutations staged, so the node must
// stop, not wait. Its restart, still far behind the head, must fail the frame
// with nothing staged, wait, and execute it as an archive that held the record
// all along does.
#[tokio::test]
async fn an_in_place_failure_stops_the_node_and_its_restart_waits_for_the_record() {
    use quil_engine::frame_materializer::CanonicalAttempt;
    let (rig, input) = rig_without_an_anchor();
    let twin = rig.twin();
    for number in 1..5 {
        let frame = match number {
            2 => rig_anchor(&rig),
            _ => rig.clock.get_global_frame(number).unwrap(),
        };
        twin.clock.put_global_frame(&frame, None).unwrap();
        twin.source.materialize(&frame).unwrap();
    }
    twin.admit_body(&rig.certified(1, 2));
    assert!(matches!((twin.hook)(&input), Ok(true)), "setup: ingested");
    twin.source.materialize(&input).unwrap();

    let error = rig.source.materialize(&input).unwrap_err();
    assert_eq!(error.missing_global_record_frame(), Some(2), "{error}");
    assert_eq!(
        rig.source.awaited_record(),
        Some((5, 2)),
        "in_place_failure_not_recorded"
    );
    let stop = holds(&mut record_wait(&rig, Some(1)), &rig.source)
        .expect_err("waits_with_mutations_staged")
        .to_string();
    assert!(
        stop.contains("GLOBAL frame 2") && stop.contains("restart"),
        "{stop}"
    );

    let (crdt, source) = rig.restarted();
    let recovered = source.recover_unfinished_execution().unwrap();
    assert!(recovered.is_some(), "setup: the execution was cut off");
    assert_eq!(source.last_materialized_frame(), 4);
    let mut wait = record_wait(&rig, Some(1));
    assert!(
        holds(&mut wait, &source).unwrap(),
        "restart_forgets_the_record"
    );
    // It may need further records: no attempt in place, which stops the node.
    let Some(CanonicalAttempt::Unavailable(error)) = canonical_atomic_attempts(&source, &input, 0)
    else {
        panic!("restart_executes_in_place_again");
    };
    assert_eq!(error.missing_global_record_frame(), Some(2), "{error}");
    fill(&rig, 2).await;
    assert!(!holds(&mut wait, &source).unwrap());
    assert!(matches!(
        canonical_atomic_attempts(&source, &input, 0),
        Some(CanonicalAttempt::Published(_))
    ));
    assert_eq!(source.last_materialized_frame(), 5);
    let state = |crdt: &quil_hypergraph::HypergraphCrdt| {
        (
            crdt.global_commitments_checked().unwrap(),
            [0, 1, 3].map(|phase| crdt.current_forest_phase_root(&[0xff; 32], phase).unwrap()),
            crdt.total_size(),
        )
    };
    assert_eq!(
        state(&crdt),
        state(&twin.crdt),
        "another state than at once"
    );
}

/// GLOBAL frame 2 of [`rig_without_an_anchor`], held as a candidate only.
fn rig_anchor(rig: &Rig) -> GlobalFrame {
    use quil_types::store::ClockStore as _;
    let above = rig.clock.get_global_frame(3).unwrap();
    rig.clock
        .get_global_clock_frame_candidate(2, &above.header.unwrap().parent_selector)
        .unwrap()
}

// The ingest runs before execution, so a record it waits for is never an
// execution failure: its fill must be named by the hook.
#[tokio::test]
async fn the_record_a_shard_header_anchors_to_is_fetched_for_the_ingest() {
    let (rig, input) = rig_without_an_anchor();
    assert!(matches!((rig.hook)(&input), Ok(false)), "setup: waits");
    fill_for_execution(&rig).await;
    assert!(
        matches!((rig.hook)(&input), Ok(true)),
        "ingest_waits_for_ever"
    );
    assert!(wanted(&rig).is_empty());
}

/// A rig at GLOBAL frame 4 that lacks frame 2, and GLOBAL frame 5 carrying
/// only the header of the shard's frame 2, anchored to frame 3; and the
/// headers of the shard's frames 1, anchored to frame 2, and 2.
fn rig_behind_a_header() -> (Rig, GlobalFrame, FrameHeader, FrameHeader) {
    use quil_types::store::ClockStore as _;
    let rig = Rig::new();
    rig.publish_through(&rig.pipeline(), 4);
    let anchor = rig.clock.get_global_frame(2).unwrap();
    rig.clock.delete_global_frame_range(2, 2).unwrap();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame_candidate(&anchor, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let first = rig.certified(1, 2);
    let parent = quil_crypto::poseidon::hash_bytes_to_32(&first.output).unwrap();
    let second = rig.certified_over(2, 3, parent.to_vec());
    let input = frame_carrying(5, vec![second.clone()]);
    (rig, input, first, second)
}

// A frame below the named one parks until its own anchor is stored.
#[tokio::test]
async fn the_record_a_parked_frame_anchors_to_is_fetched_for_the_ingest() {
    let (rig, input, _, _) = rig_behind_a_header();
    rig.park(1, 2);
    assert!(matches!((rig.hook)(&input), Ok(false)), "setup: waits");
    fill_for_execution(&rig).await;
    assert!(
        rig.clock.get_global_frame(2).is_ok(),
        "parked_anchor_not_fetched"
    );
}

// An admitted frame whose materialization reads a record this archive lost
// waits for it, where the hook failed for ever.
#[tokio::test]
async fn the_record_an_admitted_frame_needs_is_fetched_for_the_ingest() {
    let (rig, input, first, second) = rig_behind_a_header();
    rig.admit_body(&first);
    rig.admit_body(&second);
    let waits = (rig.hook)(&input);
    assert!(!matches!(waits, Ok(true)), "setup: waits");
    fill_for_execution(&rig).await;
    assert!(
        rig.clock.get_global_frame(2).is_ok(),
        "named_record_not_fetched: {waits:?}, height {}",
        rig.height()
    );
    assert!(matches!((rig.hook)(&input), Ok(true)));
    assert_eq!(rig.height(), 2);
}

// A forged application frame may name a record no archive serves: it must not
// hold up the one execution needs.
#[tokio::test]
async fn an_unserved_record_holds_up_no_other() {
    let archive = Archive::new(
        40,
        (1..10)
            .chain(20..30)
            .chain(35..=60)
            .chain([100 + archive_gap_window()]),
    );
    archive.obtainable(30..35);
    let validate: quil_rpc::frame_sync::FrameValidator = Arc::new(|_: &GlobalFrame| true);
    backfill_awaited_records(
        &archive.pool,
        &archive.clock,
        &validate,
        &archive.key,
        1,
        &tokio_util::sync::CancellationToken::new(),
        vec![12, 30],
        &mut Default::default(),
    )
    .await;
    assert!(!archive.holds(12), "setup: no archive serves it");
    assert!(archive.holds(30), "another_record_held_up");
}

/// Keep GLOBAL frame `number`, stored as canonical, as a candidate too.
fn also_candidate(rig: &Rig, number: u64) {
    use quil_types::store::ClockStore as _;
    let stored = rig.clock.get_global_frame(number).unwrap();
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame_candidate(&stored, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
}

/// Store request row `index` of GLOBAL frame `number`, beyond its frame's own.
fn stray_request(rig: &Rig, number: u64, index: u16, row: &[u8]) {
    let key = quil_store::encoding::clock_global_frame_request_key(number, index);
    rig.db.inner().put(key, row).unwrap();
}

/// Damage a block of the store's table files that holds request rows of GLOBAL
/// frames `low` and `low + 1`: neither record reads. Replaced, the upper one
/// does, as nothing above it is in the block; the lower one does not. A block
/// before it holds frame 0's row, so a seek over the header keys meets that.
fn damage_a_block_of(rig: &Rig, low: u64) {
    let db = rig.db.inner();
    db.flush().unwrap();
    let rows: Vec<[u8; 32]> = (low..=low + 1)
        .map(|number| quil_crypto::poseidon::hash_bytes_to_32(&[number as u8; 40]).unwrap())
        .collect();
    stray_request(rig, 0, 0, &[0xff; 8192]);
    stray_request(rig, low, 0, &rows[0]);
    stray_request(rig, low + 1, 0, &rows[1]);
    db.flush().unwrap();
    let mut damaged = 0;
    for entry in std::fs::read_dir(db.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "sst") {
            continue;
        }
        let mut bytes = std::fs::read(&path).unwrap();
        if let Some(at) = bytes.windows(32).position(|window| window == rows[0]) {
            bytes[at] ^= 0xff;
            // In place: the store holds the file open.
            let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            std::io::Write::write_all(&mut file, &bytes).unwrap();
            damaged += 1;
        }
    }
    assert_eq!(damaged, 1, "setup: the rows are in one table file");
    for number in [low, low + 1] {
        assert!(
            rig.clock.get_global_frame(number).is_err(),
            "setup: frame {number} reads"
        );
    }
}

/// The stop of an archive whose next frame needs the record of GLOBAL frame
/// `record`, stored and still unreadable.
fn assert_stops_for(rig: &Rig, record: u64) {
    let error = holds(&mut record_wait(rig, Some(1)), &rig.source)
        .expect_err("unrepaired_record_waited_for_ever")
        .to_string();
    assert!(
        error.contains(&format!("the record of GLOBAL frame {record}"))
            && error.contains("still does not read")
            && error.contains("restore"),
        "{error}"
    );
}

// The fill kept request rows beyond the fetched frame's own, so one that does
// not decode outlived it: the fill succeeded and the wait never ended.
#[tokio::test]
async fn an_undecodable_surplus_request_is_replaced_with_its_record() {
    use quil_engine::frame_materializer::CanonicalAttempt;
    let (rig, input) = rig_without_an_anchor();
    let mut wait = record_wait(&rig, Some(1));
    assert!(matches!(
        canonical_atomic_attempts(&rig.source, &input, 1),
        Some(CanonicalAttempt::Unavailable(_))
    ));
    let anchor = rig_anchor(&rig);
    rig.clock.put_global_frame(&anchor, None).unwrap();
    stray_request(&rig, 2, anchor.requests.len() as u16 + 1, &[0xff; 12]);
    assert!(holds(&mut wait, &rig.source).unwrap(), "setup: waits");
    fill_for_execution(&rig).await;
    assert!(
        matches!(holds(&mut wait, &rig.source), Ok(false)),
        "surplus_request_waited_for_ever"
    );
    assert_eq!(rig.clock.get_global_frame(2).unwrap(), anchor);
    assert!(matches!(
        canonical_atomic_attempts(&rig.source, &input, 1),
        Some(CanonicalAttempt::Published(_))
    ));
}

// Where the store is damaged beyond the record, storing it again does not help
// either, and nothing but the stop ends the wait.
#[tokio::test]
async fn execution_stops_for_a_stored_record_that_still_does_not_read() {
    let (rig, input) = rig_without_an_anchor();
    also_candidate(&rig, 3);
    let _ = canonical_atomic_attempts(&rig.source, &input, 1);
    assert_eq!(rig.source.awaited_record(), Some((5, 2)), "setup");
    damage_a_block_of(&rig, 2);
    fill_for_execution(&rig).await;
    assert_stops_for(&rig, 2);
}

// The fill goes down from the first record above that reads: one between them
// that cannot be repaired keeps it from ever reaching the awaited one.
#[tokio::test]
async fn execution_stops_for_a_record_below_one_that_still_does_not_read() {
    let (rig, input) = rig_without_an_anchor();
    also_candidate(&rig, 3);
    also_candidate(&rig, 4);
    let _ = canonical_atomic_attempts(&rig.source, &input, 1);
    assert_eq!(rig.source.awaited_record(), Some((5, 2)), "setup");
    damage_a_block_of(&rig, 3);
    fill_for_execution(&rig).await;
    assert_stops_for(&rig, 3);
}

#[tokio::test]
async fn execution_stops_for_a_next_frame_that_still_does_not_read() {
    let rig = Rig::new();
    let mut parent = rig.publish_through(&rig.pipeline(), 2);
    for number in 3..=5 {
        parent = rig.next_frame(&parent, Vec::new());
        rig.clock.put_global_frame(&parent, None).unwrap();
        also_candidate(&rig, number);
    }
    damage_a_block_of(&rig, 3);
    fill_for_execution(&rig).await;
    assert_stops_for(&rig, 3);
}

#[tokio::test]
async fn execution_stops_for_a_header_anchor_that_still_does_not_read() {
    let (rig, input) = rig_without_an_anchor();
    also_candidate(&rig, 3);
    assert!(matches!((rig.hook)(&input), Ok(false)), "setup: waits");
    assert_eq!(rig.source.awaited_record(), None, "setup: only the ingest");
    damage_a_block_of(&rig, 2);
    fill_for_execution(&rig).await;
    assert_stops_for(&rig, 2);
}

// Any peer can name a record in an application frame that only parks, so one
// this archive cannot repair must not let it stop the node.
#[tokio::test]
async fn a_parked_anchor_that_does_not_read_stops_nothing() {
    let (rig, input, _, _) = rig_behind_a_header();
    also_candidate(&rig, 3);
    rig.park(1, 2);
    assert!(matches!((rig.hook)(&input), Ok(false)), "setup: waits");
    damage_a_block_of(&rig, 2);
    fill_for_execution(&rig).await;
    assert!(
        rig.clock.unrepaired_global_frame(2).is_some(),
        "setup: the fill failed"
    );
    let held = holds(&mut record_wait(&rig, Some(1)), &rig.source);
    assert!(
        matches!(held, Ok(false)),
        "parked_anchor_stops_the_node: {held:?}"
    );
}

/// A pool of peers serving `shapes`, asked in that order, and what each served.
async fn shaped_pool(
    shapes: &[fn(u64) -> GlobalFrame],
) -> (Arc<quil_rpc::ArchiveEndpointPool>, Vec<Arc<AtomicUsize>>) {
    let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
        std::time::Duration::from_secs(60),
    ));
    let mut served = Vec::new();
    for shape in shapes {
        let count = Arc::new(AtomicUsize::new(0));
        pool.add(serve(Shaped(*shape, count.clone())).await).await;
        served.push(count);
    }
    (pool, served)
}

// A frame that arrives without the requests its header commits to is no
// record: the hole stays, and the next peer is asked for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_without_its_requests_is_asked_of_another_peer() {
    let mut archive = Archive::new(40, (1..10).chain(20..=60));
    let (pool, served) = shaped_pool(&[bare, committed]).await;
    archive.pool = pool;
    archive.awaited_pass(12, &mut None).await;
    assert!(served[0].load(Ordering::SeqCst) > 0, "setup: not asked");
    for number in 12..20 {
        assert_eq!(
            archive.clock.get_global_frame(number).ok(),
            Some(committed(number)),
            "header_only_record_counted_as_filled at {number}"
        );
    }
}

// Every peer serves the frame without its requests: the pass ends after its
// rounds, one line says why, and the hole waits for a later pass.
#[test]
fn a_record_every_peer_serves_without_its_requests_ends_the_pass() {
    let logs = crate::util::log_capture::Capture::default();
    let captured = logs.clone();
    // The fill logs on a blocking thread: each thread keeps its capture.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(move || std::mem::forget(captured.install()))
        .build()
        .unwrap();
    runtime.block_on(every_peer_serves_it_bare(&logs));
}

async fn every_peer_serves_it_bare(logs: &crate::util::log_capture::Capture) {
    let mut archive = Archive::new(40, (1..10).chain(20..=60));
    let (pool, served) = shaped_pool(&[bare, bare]).await;
    archive.pool = pool;
    let mut unserved = None;
    archive.awaited_pass(12, &mut unserved).await;
    let asked: usize = served.iter().map(|n| n.load(Ordering::SeqCst)).sum();
    assert_eq!(asked, 4, "bare_record_rounds: one ask of the top hole each");
    assert!((10..20).all(|n| !archive.holds(n)));
    let left = unserved.as_ref().expect("the record is unserved");
    assert_eq!((left.frame, left.wait), (19, 2 * RUNTIME_GAP_CHECK));
    let lines = logs.lines_with("record-only backfill: store failed; retrying");
    assert_eq!(lines.len(), 1, "bare_record_lines: {lines:?}");
    assert!(lines[0].contains("without the requests"), "{lines:?}");

    // Asked for again only once its wait is over.
    archive.awaited_pass(12, &mut unserved).await;
    let again: usize = served.iter().map(|n| n.load(Ordering::SeqCst)).sum();
    assert_eq!(again, asked, "asked_early");
}

/// A regular node's state jump on an empty store from `pool`: the store and
/// the frame it jumped to.
async fn state_jump(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    retry: bool,
    cancel: tokio_util::sync::CancellationToken,
) -> (Arc<quil_store::RocksClockStore>, Option<u64>) {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    state_jump_on(db, pool, Default::default(), retry, cancel).await
}

/// The same on the store `db`.
async fn state_jump_on(
    db: Arc<quil_store::RocksDb>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    inline_frames: crate::master_node::inline_frames::SharedInlineFrames,
    retry: bool,
    cancel: tokio_util::sync::CancellationToken,
) -> (Arc<quil_store::RocksClockStore>, Option<u64>) {
    state_jump_over(db, None, pool, inline_frames, retry, cancel).await
}

/// The same of a node that also takes every application of `shards`, if any.
async fn state_jump_over(
    db: Arc<quil_store::RocksDb>,
    shards: Option<Arc<dyn quil_types::store::ShardsStore>>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    inline_frames: crate::master_node::inline_frames::SharedInlineFrames,
    retry: bool,
    cancel: tokio_util::sync::CancellationToken,
) -> (Arc<quil_store::RocksClockStore>, Option<u64>) {
    let valid = Arc::new(|_: &GlobalFrame| true);
    state_jump_checked(db, shards, pool, valid, inline_frames, retry, cancel).await
}

/// The same with `validate` as the check of a peer's head.
async fn state_jump_checked(
    db: Arc<quil_store::RocksDb>,
    shards: Option<Arc<dyn quil_types::store::ShardsStore>>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    validate: quil_rpc::frame_sync::FrameValidator,
    inline_frames: crate::master_node::inline_frames::SharedInlineFrames,
    retry: bool,
    cancel: tokio_util::sync::CancellationToken,
) -> (Arc<quil_store::RocksClockStore>, Option<u64>) {
    let claim = Default::default();
    state_jump_claiming(
        db,
        shards,
        pool,
        validate,
        inline_frames,
        retry,
        claim,
        cancel,
    )
    .await
}

/// The same claiming the state through `claim`.
#[allow(clippy::too_many_arguments)] // `run_state_jump`'s own, less what is fixed here.
async fn state_jump_claiming(
    db: Arc<quil_store::RocksDb>,
    shards: Option<Arc<dyn quil_types::store::ShardsStore>>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    validate: quil_rpc::frame_sync::FrameValidator,
    inline_frames: crate::master_node::inline_frames::SharedInlineFrames,
    retry: bool,
    claim: StateClaim,
    cancel: tokio_util::sync::CancellationToken,
) -> (Arc<quil_store::RocksClockStore>, Option<u64>) {
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let all = shards.is_some();
    let jumped = run_state_jump(
        pool,
        quil_p2p::generate_falcon_signing_key(),
        clock.clone(),
        Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
        shards.unwrap_or_else(|| Arc::new(quil_store::RocksShardsStore::new(db.inner()))),
        validate,
        Arc::new(quil_execution::SharedProverRegistry::new()),
        open_crdt(&db),
        inline_frames,
        all,
        false,
        retry,
        claim,
        cancel,
    )
    .await;
    (clock, jumped)
}

/// An archive's boot jump on an empty store, claiming the state through
/// `claim`, from a peer whose head `validate` checks.
async fn archive_jump(
    claim: &StateClaim,
    validate: quil_rpc::frame_sync::FrameValidator,
) -> (Arc<quil_store::RocksClockStore>, Option<u64>) {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let shards: Arc<dyn quil_types::store::ShardsStore> =
        Arc::new(quil_store::RocksShardsStore::new(db.inner()));
    let (pool, _) = shaped_pool(&[committed]).await;
    let (frames, cancel) = Default::default();
    let claim = claim.clone();
    state_jump_claiming(
        db,
        Some(shards),
        pool,
        validate,
        frames,
        true,
        claim,
        cancel,
    )
    .await
}

// An archive executes GLOBAL frames on the state the boot jump replaces: once
// it began, a jump that finds its peer late takes none of that peer's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_takes_nothing_once_execution_began() {
    let claim = StateClaim::default();
    let (_, jumped) = archive_jump(&claim, Arc::new(|_: &GlobalFrame| true)).await;
    assert_eq!(jumped, Some(SHAPED_HEAD), "SETUP: an archive jumps");

    let claim = StateClaim::default();
    let cancel = Default::default();
    assert!(claim.execution(std::time::Duration::ZERO, &cancel).await);
    let (clock, jumped) = archive_jump(&claim, Arc::new(|_: &GlobalFrame| true)).await;
    assert_eq!(
        (jumped, clock.get_global_materialized_cursor()),
        (None, None),
        "JUMPED UNDER EXECUTION: the jump replaced the state frames execute on"
    );
    assert!(
        clock.get_global_frame(SHAPED_HEAD).is_err(),
        "JUMPED UNDER EXECUTION: the jump stored its peer's head"
    );
}

// While a jump replaces the state no GLOBAL frame executes; once it ended,
// whatever came of it, execution begins. Without any jump it begins after its
// wait, as a network whose archives all start afresh has no peer to jump to.
#[tokio::test(start_paused = true)]
async fn execution_waits_for_a_state_jump() {
    let wait = std::time::Duration::from_secs(30);
    let cancel = tokio_util::sync::CancellationToken::new();
    let claim = StateClaim::default();
    let ends = claim.end_jump_on_drop();
    assert!(claim.jump(), "SETUP: the jump claims the state");
    let begins = claim.execution(wait, &cancel);
    tokio::pin!(begins);
    let early = tokio::time::timeout(wait * 20, &mut begins).await;
    assert!(
        early.is_err(),
        "EXECUTED UNDER A JUMP: frame execution began while a jump replaced its state"
    );
    drop(ends);
    assert!(begins.await, "EXECUTION HELD: the jump ended");
    assert!(!claim.jump(), "EXECUTION BEGAN: no jump may start");

    let started = tokio::time::Instant::now();
    assert!(StateClaim::default().execution(wait, &cancel).await);
    let waited = started.elapsed();
    assert!(
        waited >= wait && waited < wait * 2,
        "NO JUMP: its wait alone, not {waited:?}"
    );
    let claim = StateClaim::default();
    let _ends = claim.end_jump_on_drop();
    assert!(claim.jump());
    cancel.cancel();
    assert!(
        !claim.execution(wait, &cancel).await,
        "a stop ends the wait"
    );
}

/// A frame whose prover tree its [`Shaped`] peer does not hold.
fn unserved(number: u64) -> GlobalFrame {
    let mut frame = committed(number);
    frame.header.as_mut().unwrap().prover_tree_commitment = vec![7; 32];
    frame
}

// A jump whose peers cannot serve the state they commit to takes none of it:
// it gives the state back after each pass, so frames execute and the jump
// ends. One that took part of a state keeps it, until a pass completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_that_took_nothing_lets_execution_begin() {
    let limit = std::time::Duration::from_secs(60);
    for (shape, took) in [(unserved as fn(u64) -> GlobalFrame, false), (bare, true)] {
        let claim = StateClaim::default();
        // Who had the state as each pass began, before it may claim it.
        let (seen, mut passes) = tokio::sync::mpsc::unbounded_channel();
        let at_pass = claim.clone();
        let validate = Arc::new(move |_: &GlobalFrame| {
            let _ = seen.send(*at_pass.0.borrow());
            true
        });
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let shards: Arc<dyn quil_types::store::ShardsStore> =
            Arc::new(quil_store::RocksShardsStore::new(db.inner()));
        let (pool, _) = shaped_pool(&[shape]).await;
        let cancel = tokio_util::sync::CancellationToken::new();
        let (jumps, stop) = (claim.clone(), cancel.clone());
        let jump = tokio::spawn(async move {
            let frames = Default::default();
            state_jump_claiming(db, Some(shards), pool, validate, frames, true, jumps, stop).await
        });
        let first = tokio::time::timeout(limit, passes.recv()).await.unwrap();
        assert_eq!(first, Some(StateWriter::Undecided), "SETUP: first pass");
        let second = tokio::time::timeout(limit, passes.recv()).await.unwrap();
        if took {
            assert_eq!(
                second,
                Some(StateWriter::Jump),
                "PART OF A STATE EXECUTED: the jump gave back a state it replaced in part"
            );
            cancel.cancel();
        } else {
            assert_eq!(
                second,
                Some(StateWriter::Undecided),
                "EXECUTION HELD BY NOTHING: the jump keeps a state it took nothing of"
            );
            let begins = claim.execution(std::time::Duration::ZERO, &cancel);
            let begun = tokio::time::timeout(limit, begins).await;
            assert_eq!(begun, Ok(true), "EXECUTION HELD BY NOTHING");
        }
        let (_, jumped) = tokio::time::timeout(limit, jump)
            .await
            .expect("JUMP UNENDED: it goes on under execution")
            .unwrap();
        assert_eq!(jumped, None);
    }
}

/// A peer archive whose prover tree is `0`'s and ends after its first phase:
/// of the next one pulled, it names a root it holds nothing of.
struct CutOff(crate::master_node::grpc::CrdtForestServer);

impl quil_rpc::global_service::ForestServer for CutOff {
    fn serve_node(&self, shard: &[u8], phase: u32, key: &[u8]) -> Option<Vec<u8>> {
        self.0.serve_node(shard, phase, key)
    }
    fn serve_value(&self, s: &[u8], phase: u32, version: u64, key: [u8; 32]) -> Option<Vec<u8>> {
        self.0.serve_value(s, phase, version, key)
    }
    fn serve_head(&self, shard: &[u8], phase: u32) -> Option<(u64, [u8; 32])> {
        match phase {
            0 => self.0.serve_head(shard, phase),
            _ => Some((1, [9; 32])),
        }
    }
    fn serve_preimage(&self, shard: &[u8], phase: u32, key: [u8; 32]) -> Option<Vec<u8>> {
        self.0.serve_preimage(shard, phase, key)
    }
    fn serve_vertex_blob(
        &self,
        s: &[u8],
        phase: u32,
        id: &[u8],
        v: Option<u64>,
    ) -> Option<Vec<u8>> {
        self.0.serve_vertex_blob(s, phase, id, v)
    }
    fn serve_leaves(
        &self,
        shard: &[u8],
        phase: u32,
        version: u64,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
    ) -> Option<(Vec<([u8; 32], Vec<u8>)>, bool)> {
        self.0
            .serve_leaves(shard, phase, version, first, last, after)
    }
    fn resolve_root(&self, shard: &[u8], phase: u32, root: [u8; 32]) -> Option<(u64, u64)> {
        self.0.resolve_root(shard, phase, root)
    }
    fn serve_app_manifest(
        &self,
        app: &[u8],
        phase: u32,
        root: [u8; 32],
    ) -> Option<Vec<(Vec<u8>, [u8; 32], u64)>> {
        self.0.serve_app_manifest(app, phase, root)
    }
}

/// A peer archive at [`SHAPED_HEAD`] whose state is `0`'s.
struct AtHead(Vec<u8>);

impl quil_rpc::FrameLookup for AtHead {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        self.get_frame(SHAPED_HEAD)
    }
    fn get_frame(&self, number: u64) -> Result<GlobalFrame, String> {
        let mut frame = committed(number);
        frame.header.as_mut().unwrap().prover_tree_commitment = self.0.clone();
        Ok(frame)
    }
}

/// An archive's boot jump on `db` from `pool`, until it ends or `passes`
/// passes began: who had the state as each of them did, and what came of it.
async fn boot_jump(
    db: &Arc<quil_store::RocksDb>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    passes: usize,
) -> (Vec<StateWriter>, Option<u64>) {
    let claim = StateClaim::default();
    let (seen, mut began) = tokio::sync::mpsc::unbounded_channel();
    let at_pass = claim.clone();
    let validate = Arc::new(move |_: &GlobalFrame| {
        let _ = seen.send(*at_pass.0.borrow());
        true
    });
    let shards: Arc<dyn quil_types::store::ShardsStore> =
        Arc::new(quil_store::RocksShardsStore::new(db.inner()));
    let cancel = tokio_util::sync::CancellationToken::new();
    let (db, stop) = (db.clone(), cancel.clone());
    let jump = tokio::spawn(async move {
        let frames = Default::default();
        state_jump_claiming(db, Some(shards), pool, validate, frames, true, claim, stop).await
    });
    let mut writers = Vec::new();
    while writers.len() < passes {
        match tokio::time::timeout(std::time::Duration::from_secs(120), began.recv()).await {
            Ok(Some(writer)) => writers.push(writer),
            Ok(None) => return (writers, jump.await.unwrap().1),
            // No pass began: the caller's check of `writers` says what of it.
            Err(_) => break,
        }
    }
    cancel.cancel();
    (writers, jump.await.unwrap().1)
}

// A pull that fails after its first phase leaves the prover tree part of two
// states. The archive that restarts on it waits as the run before did: no
// frame executes until a jump completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archive_restarted_on_part_of_a_state_executes_no_frame() {
    let peer = Rig::new();
    peer.publish_through(&peer.pipeline(), 2);
    let root = |crdt: &quil_hypergraph::HypergraphCrdt| {
        crdt.current_forest_phase_root(&[0xff; 32], 0).unwrap()
    };
    let anchor = root(&peer.crdt);
    let trees = CutOff(crate::master_node::grpc::CrdtForestServer(
        peer.crdt.clone(),
    ));
    let service = quil_rpc::GlobalRpcServer::new(Arc::new(AtHead(anchor.to_vec())))
        .with_forest_server(Arc::new(trees));
    let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
        std::time::Duration::from_secs(60),
    ));
    pool.add(serve_service(service).await).await;

    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let (writers, jumped) = boot_jump(&db, pool, 2).await;
    assert_eq!(jumped, None, "SETUP: the pull fails");
    assert_eq!(
        root(&open_crdt(&db)),
        anchor,
        "SETUP: after its first phase"
    );
    assert_eq!(writers, [StateWriter::Undecided, StateWriter::Jump]);

    let (pool, _) = shaped_pool(&[unserved]).await;
    let (writers, jumped) = boot_jump(&db, pool, 2).await;
    assert_eq!(jumped, None, "SETUP: nothing to jump to");
    assert_eq!(
        writers,
        [StateWriter::Jump, StateWriter::Jump],
        "PART OF A STATE EXECUTED: the restart lost that the jump before it took part"
    );
}

// The mark of an unfinished jump goes once its state is whole, and where the
// jump took nothing; a peer hardly ahead completes one that took some.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_state_jump_is_marked_until_one_completes() {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let clock = quil_store::RocksClockStore::new(db.inner());
    let roots = super::prover_tree_roots(&open_crdt(&db)).unwrap().concat();
    clock.set_state_jump_mark(Some(&roots)).unwrap();
    let (pool, _) = shaped_pool(&[unserved]).await;
    let (writers, _) = boot_jump(&db, pool, 2).await;
    assert_eq!(
        writers,
        [StateWriter::Undecided, StateWriter::Undecided],
        "HELD BY NOTHING: the jump before took no state"
    );

    clock.set_state_jump_mark(Some(&[])).unwrap();
    clock
        .put_global_frame(&committed(SHAPED_HEAD - 1), None)
        .unwrap();
    let (pool, _) = shaped_pool(&[committed]).await;
    let (writers, jumped) = boot_jump(&db, pool, 2).await;
    assert_eq!(
        (&writers[..], jumped),
        (&[StateWriter::Jump][..], Some(SHAPED_HEAD)),
        "LEFT IN PART: a peer one frame ahead completes the state"
    );
    assert_eq!(clock.state_jump_mark().unwrap(), None, "HELD FOR EVER");
}

// The cursor may only pass a head whose record is held: a head without its
// requests is no record, so the jump takes the next peer's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_takes_a_whole_head_from_another_peer() {
    let (pool, served) = shaped_pool(&[bare, committed]).await;
    let (clock, jumped) = state_jump(pool, false, Default::default()).await;
    assert!(served[0].load(Ordering::SeqCst) > 0, "setup: not asked");
    assert_eq!(jumped, Some(SHAPED_HEAD));
    assert_eq!(
        clock.get_global_frame(SHAPED_HEAD).ok(),
        Some(committed(SHAPED_HEAD)),
        "jumped_to_a_head_without_its_requests"
    );
}

// An execution the process before left unfinished is of the state the jump
// replaces. Its marker, left standing, would name a frame the jumped cursor no
// longer matches, and refuse every GLOBAL execution after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_clears_the_marker_of_an_unfinished_execution() {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let pending = quil_store::encoding::global_execution_pending_key();
    db.inner().put(&pending, b"execution of frame 1").unwrap();
    let (pool, _) = shaped_pool(&[committed]).await;
    let (clock, jumped) = state_jump_on(
        db.clone(),
        pool,
        Default::default(),
        false,
        Default::default(),
    )
    .await;
    assert_eq!(jumped, Some(SHAPED_HEAD), "SETUP: jumped");
    assert!(
        clock.get_global_materialized_cursor().is_some(),
        "SETUP: the jump recorded its cursor"
    );
    assert_eq!(
        db.inner().get(&pending).unwrap(),
        None,
        "STALE_MARKER: the jump replaced the state of an unfinished execution and left its marker"
    );
}

// The frames that wait for their shard layouts up to the head are part of the
// state the jump installs, also when it then fails to store that head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_leaves_no_covered_frame_to_execute() {
    use crate::master_node::inline_frames::{InlineSteps, SharedInlineFrames};
    use quil_types::error::QuilError;
    for (shape, landed) in [(committed as fn(u64) -> GlobalFrame, true), (bare, false)] {
        let frames = SharedInlineFrames::default();
        let executed = std::cell::RefCell::new(Vec::new());
        let run = |number: u64, ready: bool| {
            frames.run(
                number,
                &committed(number),
                &InlineSteps {
                    reset: &|_| {},
                    prepare: &|_| match ready {
                        true => Ok(()),
                        false => Err(QuilError::Store("injected size fault".into())),
                    },
                    execute: &|number, _| {
                        executed.borrow_mut().push(number);
                        false
                    },
                    refresh_layouts: &|_| Ok(()),
                    stored: &|number| Ok(committed(number)),
                },
            )
        };
        for number in SHAPED_HEAD - 1..=SHAPED_HEAD + 1 {
            assert!(!run(number, false), "SETUP: the frame waits");
        }
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let (pool, _) = shaped_pool(&[shape]).await;
        let (_, jumped) = state_jump_on(db, pool, frames.clone(), false, Default::default()).await;
        assert_eq!(jumped.is_some(), landed, "SETUP: jumped");
        assert!(run(SHAPED_HEAD + 2, true));
        assert_eq!(
            *executed.borrow(),
            [SHAPED_HEAD + 1, SHAPED_HEAD + 2],
            "a frame executed on a state newer than it"
        );
    }
}

// A state jump reads its list of applications before it takes any state: with
// a list that does not read it took the whole prover tree from every peer at
// every pass, and threw it away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_without_its_shard_list_takes_no_state() {
    use crate::master_node::engine_start_tests::UnreadableShards;
    use crate::master_node::inline_frames::{InlineSteps, SharedInlineFrames};
    use quil_types::{error::QuilError, store::ShardsStore};
    for readable in [false, true] {
        let frames = SharedInlineFrames::default();
        let executed = std::cell::RefCell::new(Vec::new());
        let run = |number: u64, ready: bool| {
            frames.run(
                number,
                &committed(number),
                &InlineSteps {
                    reset: &|_| {},
                    prepare: &|_| match ready {
                        true => Ok(()),
                        false => Err(QuilError::Store("injected size fault".into())),
                    },
                    execute: &|number, _| {
                        executed.borrow_mut().push(number);
                        false
                    },
                    refresh_layouts: &|_| Ok(()),
                    stored: &|number| Ok(committed(number)),
                },
            )
        };
        assert!(!run(SHAPED_HEAD, false), "SETUP: the frame waits");
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let shards: Arc<dyn ShardsStore> = match readable {
            true => Arc::new(quil_store::RocksShardsStore::new(db.inner())),
            false => Arc::new(UnreadableShards),
        };
        let (pool, _) = shaped_pool(&[committed]).await;
        let cancel = tokio_util::sync::CancellationToken::new();
        let (_, jumped) =
            state_jump_over(db, Some(shards), pool, frames.clone(), false, cancel).await;
        assert_eq!(jumped, readable.then_some(SHAPED_HEAD));
        assert!(run(SHAPED_HEAD + 1, true));
        let first = executed.borrow()[0];
        assert_eq!(
            first == SHAPED_HEAD + 1,
            readable,
            "STATE-TAKEN-WITHOUT-LIST: readable {readable}, first executed {first}"
        );
    }
}

// With no other peer the jump does not complete: the cursor stays, one line
// says why however many passes follow, and each waits out the backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_keeps_the_cursor_while_no_peer_serves_a_whole_head() {
    const PASSES: usize = 3;
    let logs = crate::util::log_capture::Capture::default();
    let _logs = logs.install();
    let (pool, served) = shaped_pool(&[bare]).await;
    let cancel = tokio_util::sync::CancellationToken::new();
    let (asked, stop) = (served[0].clone(), cancel.clone());
    let started = std::time::Instant::now();
    tokio::spawn(async move {
        while asked.load(Ordering::SeqCst) < PASSES {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        stop.cancel();
    });
    let (clock, jumped) = state_jump(pool, true, cancel).await;
    assert_eq!(
        (jumped, clock.get_global_materialized_cursor()),
        (None, None),
        "cursor_advanced_past_a_head_without_its_requests"
    );
    assert!(
        started.elapsed() >= STATE_JUMP_RETRY_BACKOFF * (PASSES as u32 - 1),
        "state_jump_spins: {PASSES} passes in {:?}",
        started.elapsed()
    );
    let lines = logs.lines_with("state-jump: peer head arrived without the requests");
    assert_eq!(lines.len(), 1, "state_jump_says_why_once: {lines:?}");
}

// A node held at its start by a jump that reaches no archive says so: the
// poller, which would, waits for the jump.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_jump_reaching_no_archive_warns_of_it() {
    let logs = crate::util::log_capture::Capture::default();
    let _logs = logs.install();
    let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
        std::time::Duration::from_secs(60),
    ));
    // Loopback ports nothing listens on: both held at once, then closed.
    let closed = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    for listener in &closed {
        pool.add(listener.local_addr().unwrap().to_string()).await;
    }
    drop(closed);
    let (_, jumped) = state_jump(pool, false, Default::default()).await;
    assert_eq!(jumped, None);
    let lines = logs.lines_with("no known archive answers this node");
    assert_eq!(lines.len(), 1, "state_jump_unreachable_lines: {lines:?}");
    assert!(lines[0].contains("endpoints=2"), "{lines:?}");
}

/// The last frame of a GLOBAL epoch in the tests below.
const LAST: u64 = 12;

/// A store whose record of [`LAST`] is damaged, with the one above it or not.
fn with_a_damaged_last_frame(above: bool) -> Arc<quil_store::RocksClockStore> {
    let db = db_with_a_damaged_last_frame(above);
    // A store of its own: the one that wrote may still hold the header in
    // memory.
    Arc::new(quil_store::RocksClockStore::new(db))
}

/// The database of [`with_a_damaged_last_frame`].
fn db_with_a_damaged_last_frame(above: bool) -> quil_forest::CoordinatedDb {
    let db = quil_store::RocksDb::open_in_memory().unwrap().inner();
    let clock = quil_store::RocksClockStore::new(db.clone());
    for number in LAST - 1..=LAST + u64::from(above) {
        clock.put_global_frame(&committed(number), None).unwrap();
    }
    // No header decodes from it.
    let key = quil_store::encoding::clock_global_frame_key(LAST);
    db.put(key, [0xff]).unwrap();
    db
}

/// That frame, of which the committee finalized [`committed`]'s copy;
/// `certificates` says whether that copy carries its certificate.
fn last_frame(
    clock: &Arc<quil_store::RocksClockStore>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    certificates: bool,
) -> LastFrameOfEpoch {
    LastFrameOfEpoch {
        clock: clock.clone(),
        pool,
        seed: quil_p2p::generate_falcon_signing_key(),
        frame_validate: Arc::new(|frame: &GlobalFrame| !quil_store::lacks_its_requests(frame)),
        header_validate: Arc::new(|frame: &GlobalFrame| {
            frame.header.as_ref().unwrap().prover_tree_commitment == [0; 32]
        }),
        certified: Arc::new(move |header: &GlobalFrameHeader| {
            certificates && header.output == output(header.frame_number)
        }),
        number: LAST,
        refetch_at: None,
        refetch_failed: None,
        unstored: None,
    }
}

/// Another frame of that height, whole and valid, that was not finalized.
fn nullified(number: u64) -> GlobalFrame {
    let mut frame = committed(number);
    frame.header.as_mut().unwrap().output[9] ^= 1;
    frame
}

// Only the committee succession reads it, and with no record above it no
// backfill looks for it: GLOBAL consensus of the node waited forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_last_frame_of_an_epoch_is_fetched_from_another_archive() {
    let clock = with_a_damaged_last_frame(false);
    let (pool, served) = shaped_pool(&[bare, nullified, committed]).await;
    let mut last = last_frame(&clock, pool, true);
    assert!(last.header().is_err(), "setup: damaged");
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        last.until_read(&tokio_util::sync::CancellationToken::new()),
    )
    .await;
    assert_eq!(
        read,
        Ok(Some(committed(LAST).header)),
        "LAST-FRAME-NOT-REPAIRED"
    );
    assert_eq!(clock.get_global_frame(LAST).unwrap(), committed(LAST));
    for served in served {
        assert_eq!(served.load(Ordering::SeqCst), 1, "each archive once");
    }
}

// A copy counts by its certificate or by the record above that names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_that_was_not_finalized_repairs_nothing() {
    for above in [false, true] {
        let clock = with_a_damaged_last_frame(above);
        let (pool, served) = shaped_pool(&[nullified]).await;
        let mut last = last_frame(&clock, pool, true);
        assert!(!last.refetch().await, "NULLIFIED-TAKEN: above {above}");
        assert!(last.header().is_err());
        assert!(!last.refetch().await);
        let asked = served[0].load(Ordering::SeqCst);
        assert_eq!(asked, 1, "the next round is not due yet");

        // The finalized one, served without a certificate.
        let (pool, _) = shaped_pool(&[committed]).await;
        let mut last = last_frame(&clock, pool, false);
        assert_eq!(last.refetch().await, above, "UNLINKED-TAKEN");
        assert_eq!(last.header().is_ok(), above);
    }
}

/// An archive that pruned the requests of `0`'s frames: it refuses those whole
/// and serves their headers.
struct Pruned(fn(u64) -> GlobalFrame);

impl quil_rpc::FrameLookup for Pruned {
    fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
        Err(quil_rpc::REQUESTS_NOT_RETAINED.into())
    }
    fn get_frame(&self, _: u64) -> Result<GlobalFrame, String> {
        Err(quil_rpc::REQUESTS_NOT_RETAINED.into())
    }
    fn get_frame_header(&self, number: u64) -> Result<GlobalFrameHeader, String> {
        Ok((self.0)(number).header.unwrap())
    }
}

/// [`read_last_frame`] of `last` in a node that runs until the token.
async fn read_in_a_node(
    last: LastFrameOfEpoch,
) -> (
    Option<GlobalFrameHeader>,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let mut node = quil_lifecycle::Supervisor::<anyhow::Error>::new();
    let (spawner, token) = (node.detached_spawner(), node.token());
    node.spawn("the node", |shutdown| async move {
        shutdown.cancelled().await;
        Ok(())
    });
    let node = tokio::spawn(async move {
        node.run().await;
    });
    let limit = std::time::Duration::from_secs(30);
    let header = tokio::time::timeout(limit, read_last_frame(last, &spawner)).await;
    (header.unwrap().unwrap(), token, node)
}

/// Wait until the store holds [`LAST`] whole, or panic with `told`.
async fn until_held(clock: &quil_store::RocksClockStore, told: &str) {
    let held = async {
        while clock.get_global_frame(LAST).ok() != Some(committed(LAST)) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    let limit = std::time::Duration::from_secs(30);
    assert!(tokio::time::timeout(limit, held).await.is_ok(), "{told}");
}

// With no record above, no backfill looks for it, and a header ended the only
// wait that did: the record stayed unreadable until the next start.
#[tokio::test]
async fn a_last_frame_read_from_a_header_is_still_stored_once_served_whole() {
    let pruned = serve(Pruned(committed)).await;
    let bad_body = serve(Shaped(another_body, Default::default())).await;
    for served in [pruned, bad_body] {
        let clock = with_a_damaged_last_frame(false);
        let (pool, _) = shaped_pool(&[]).await;
        pool.add(served).await;
        let (header, token, node) = read_in_a_node(last_frame(&clock, pool.clone(), true)).await;
        assert_eq!(header, committed(LAST).header);
        assert!(clock.get_global_frame(LAST).is_err(), "SETUP: unreadable");

        pool.add(serve(Shaped(committed, Default::default())).await)
            .await;
        // The next round of asking is due.
        tokio::time::pause();
        tokio::time::advance(LAST_FRAME_REFETCH).await;
        tokio::time::resume();
        until_held(&clock, "RECORD-LEFT-UNREADABLE").await;
        token.cancel();
        node.await.unwrap();
    }
}

// GLOBAL consensus goes on with the header, and the copy was dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_the_store_refuses_once_is_stored_after_all() {
    let db = db_with_a_damaged_last_frame(false);
    let clock = Arc::new(quil_store::RocksClockStore::new(db.clone()));
    let (pool, served) = shaped_pool(&[committed]).await;
    db.refuse_next_write();
    let (header, token, node) = read_in_a_node(last_frame(&clock, pool, true)).await;
    assert_eq!(header, committed(LAST).header);
    until_held(&clock, "REFUSED-COPY-DROPPED").await;
    assert_eq!(served[0].load(Ordering::SeqCst), 1, "FETCHED-AGAIN");
    token.cancel();
    node.await.unwrap();
}

/// A store whose record of [`LAST`] has a good header and damaged requests,
/// with none above it.
fn with_damaged_requests() -> Arc<quil_store::RocksClockStore> {
    let db = quil_store::RocksDb::open_in_memory().unwrap().inner();
    let clock = quil_store::RocksClockStore::new(db.clone());
    for number in LAST - 1..=LAST {
        clock.put_global_frame(&committed(number), None).unwrap();
    }
    let key = quil_store::encoding::clock_global_frame_request_key(LAST, 0);
    db.put(key, [0xff]).unwrap();
    let clock = Arc::new(quil_store::RocksClockStore::new(db));
    assert!(
        clock.get_global_frame_header(LAST).is_ok() && clock.get_global_frame(LAST).is_err(),
        "SETUP: the requests alone are damaged"
    );
    clock
}

/// The lines with `text` once there is one, or panic with `told`.
async fn until_said(
    logs: &crate::util::log_capture::Capture,
    text: &str,
    told: &str,
) -> Vec<String> {
    for _ in 0..1500 {
        let lines = logs.lines_with(text);
        if !lines.is_empty() {
            return lines;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("{told}");
}

// Its header is good, so nothing waits for it, and with no record above no
// backfill looks for it: the record stayed unreadable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_with_damaged_requests_is_fetched_from_another_archive() {
    let clock = with_damaged_requests();
    let (pool, _) = shaped_pool(&[committed]).await;
    let (header, token, node) = read_in_a_node(last_frame(&clock, pool, true)).await;
    assert_eq!(header, committed(LAST).header);
    until_held(&clock, "DAMAGED-REQUESTS-LEFT").await;
    token.cancel();
    node.await.unwrap();
}

/// Three bundles, so that one of them can be missing.
fn of_three(number: u64) -> GlobalFrame {
    let mut frame = committed(number);
    frame.requests = (1..=3)
        .map(|timestamp| quil_types::proto::global::MessageBundle {
            timestamp,
            ..Default::default()
        })
        .collect();
    let root = requests_root(&frame.requests);
    frame.header.as_mut().unwrap().requests_root = root;
    frame
}

/// A store whose record of [`LAST`] is [`of_three`] after `damage` of the
/// database: it reads, with other requests than its header commits to.
fn with_other_rows(
    damage: impl Fn(&quil_forest::CoordinatedDb),
) -> Arc<quil_store::RocksClockStore> {
    let db = quil_store::RocksDb::open_in_memory().unwrap().inner();
    let clock = quil_store::RocksClockStore::new(db.clone());
    clock.put_global_frame(&of_three(LAST), None).unwrap();
    damage(&db);
    let clock = Arc::new(quil_store::RocksClockStore::new(db));
    let read = clock.get_global_frame(LAST).expect("SETUP: it reads");
    assert_ne!(read, of_three(LAST), "SETUP: it is whole");
    clock
}

fn request_key(row: u16) -> Vec<u8> {
    quil_store::encoding::clock_global_frame_request_key(LAST, row)
}

fn without_a_row(db: &quil_forest::CoordinatedDb) {
    db.delete(request_key(1)).unwrap();
}

fn another_row(db: &quil_forest::CoordinatedDb) {
    put_row(db, 1);
}

fn a_row_too_many(db: &quil_forest::CoordinatedDb) {
    put_row(db, 3);
}

/// A row that reads and is none of [`of_three`]'s.
fn put_row(db: &quil_forest::CoordinatedDb, row: u16) {
    use prost::Message as _;
    let bundle = quil_types::proto::global::MessageBundle {
        timestamp: 9,
        ..Default::default()
    };
    db.put(request_key(row), bundle.encode_to_vec()).unwrap();
}

// It decodes, so it was taken as good: the record stayed short of a request,
// or with another, and was served so.
async fn is_repaired(damage: fn(&quil_forest::CoordinatedDb), told: &str) {
    let clock = with_other_rows(damage);
    let (pool, served) = shaped_pool(&[of_three]).await;
    let (header, token, node) = read_in_a_node(last_frame(&clock, pool, true)).await;
    assert_eq!(header, of_three(LAST).header);
    let held = async {
        while clock.get_global_frame(LAST).ok() != Some(of_three(LAST)) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    let limit = std::time::Duration::from_secs(20);
    assert!(tokio::time::timeout(limit, held).await.is_ok(), "{told}");
    assert_eq!(served[0].load(Ordering::SeqCst), 1, "FETCHED-AGAIN");
    token.cancel();
    node.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_with_a_missing_request_row_is_fetched_again() {
    is_repaired(without_a_row, "MISSING-ROW-LEFT").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_with_a_wrong_request_row_is_fetched_again() {
    is_repaired(another_row, "WRONG-ROW-LEFT").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_with_a_surplus_request_row_loses_it() {
    is_repaired(a_row_too_many, "SURPLUS-ROW-LEFT").await;
}

// Its header is all such a store means to hold there: asked for again, the
// frame would be stripped again, for ever.
#[test]
fn a_last_frame_kept_by_its_header_alone_needs_no_repair() {
    let pool = || {
        Arc::new(quil_rpc::ArchiveEndpointPool::new(
            std::time::Duration::ZERO,
        ))
    };
    let all_gone = |db: &quil_forest::CoordinatedDb| {
        for row in 0..3 {
            db.delete(request_key(row)).unwrap();
        }
    };
    let whole = with_other_rows(all_gone);
    let error = last_frame(&whole, pool(), true).record_reads();
    assert!(error.is_err(), "HEADER-ALONE-TAKEN-AS-WHOLE");

    let pruned = with_other_rows(|db| {
        all_gone(db);
        let from = quil_store::encoding::clock_global_requests_retained_index();
        db.put(from, (LAST + 1).to_be_bytes()).unwrap();
    });
    let read = last_frame(&pruned, pool(), true).record_reads();
    assert!(read.is_ok(), "PRUNED-RECORD-REFETCHED: {read:?}");

    quil_types::consensus::set_committee_handoff_policy(Some(
        quil_types::consensus::CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history: quil_types::consensus::LegacyHistory::Discard,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        },
    ));
    whole.strip_global_requests();
    let read = last_frame(&whole, pool(), true).record_reads();
    assert!(read.is_ok(), "STRIPPED-RECORD-REFETCHED: {read:?}");
}

/// The lines of `duty` so far: warnings, and ends of one.
fn said(logs: &crate::util::log_capture::Capture, duty: &str) -> (usize, usize) {
    let lines = logs.lines_with(duty);
    let warned = lines.iter().filter(|line| line.contains("WARN")).count();
    let ended = lines
        .iter()
        .filter(|line| line.contains("succeeded after failures"));
    (warned, ended.count())
}

// A regular node that found no archive waited without a line, for ever.
#[tokio::test(start_paused = true)]
async fn a_long_wait_for_the_first_archive_is_said_and_its_end() {
    let logs = crate::util::log_capture::Capture::default();
    let _logs = logs.install();
    let cancel = tokio_util::sync::CancellationToken::new();
    let pool = quil_rpc::ArchiveEndpointPool::new(std::time::Duration::ZERO);

    // As at every start.
    let (found, ()) = tokio::join!(first_archive(&pool, &cancel), async {
        tokio::time::sleep(START_WAIT / 2).await;
        assert_eq!(said(&logs, FIRST_ARCHIVE), (0, 0), "SHORT-WAIT-SAID");
        pool.add("archive-a:1".into()).await;
    });
    assert!(found);
    assert_eq!(said(&logs, FIRST_ARCHIVE), (0, 0), "SHORT-WAIT-SAID");

    let pool = quil_rpc::ArchiveEndpointPool::new(std::time::Duration::ZERO);
    let (found, ()) = tokio::join!(first_archive(&pool, &cancel), async {
        tokio::time::sleep(3 * START_WAIT).await;
        assert_eq!(
            said(&logs, FIRST_ARCHIVE),
            (1, 0),
            "FIRST-ARCHIVE-WAIT-UNSAID"
        );
        pool.add("archive-a:1".into()).await;
    });
    assert!(found);
    assert_eq!(
        said(&logs, FIRST_ARCHIVE),
        (1, 1),
        "FIRST-ARCHIVE-END-UNSAID"
    );

    // A shutdown ends it at once.
    let pool = quil_rpc::ArchiveEndpointPool::new(std::time::Duration::ZERO);
    let started = tokio::time::Instant::now();
    let (found, ()) = tokio::join!(first_archive(&pool, &cancel), async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        cancel.cancel();
    });
    assert!(!found);
    assert_eq!(started.elapsed().as_secs(), 1, "WAIT-OUTLIVES-SHUTDOWN");
}

// Both were told at debug alone; any other failure is warned of at once.
#[tokio::test(start_paused = true)]
async fn a_shard_info_refresh_without_archives_or_shards_is_said_and_its_end() {
    use quil_rpc::ShardInfoRefreshError as Failed;
    let logs = crate::util::log_capture::Capture::default();
    let _logs = logs.install();
    let (mut warned, mut ended) = (0, 0);
    for (error, check) in [
        (Failed::PoolEmpty, "outbound connections"),
        (Failed::NoLocalShards, "the network its store is of"),
    ] {
        let mut wait = LongWait::default();
        for step in 0..30 {
            note_shard_info_failure(&mut wait, &error);
            let long = step * 5 >= START_WAIT.as_secs();
            let now = (warned + usize::from(long), ended);
            assert_eq!(
                said(&logs, SHARD_INFO),
                now,
                "SHARD-INFO-WAIT: {error}: {step}"
            );
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        assert_eq!(logs.lines_with(check).len(), 1, "{error}");
        wait.over(SHARD_INFO);
        (warned, ended) = (warned + 1, ended + 1);
        assert_eq!(
            said(&logs, SHARD_INFO),
            (warned, ended),
            "SHARD-INFO-END-UNSAID"
        );

        // The next wait starts anew.
        note_shard_info_failure(&mut wait, &error);
        assert_eq!(said(&logs, SHARD_INFO), (warned, ended), "SHORT-WAIT-SAID");
    }
    let refused = Failed::AllEndpointsFailed("refused".into());
    note_shard_info_failure(&mut LongWait::default(), &refused);
    assert_eq!(
        said(&logs, SHARD_INFO),
        (warned + 1, ended),
        "REFRESH-FAILURE-UNSAID"
    );
}

// Consensus goes on with the good header, so nothing else tells the operator
// that the record stays unreadable.
#[tokio::test]
async fn a_last_frame_repair_that_reaches_no_archive_is_said_until_it_ends() {
    const REPAIR: &str = "repairing the record of the last GLOBAL frame";
    let logs = crate::util::log_capture::Capture::default();
    let _logs = logs.install();
    let clock = with_damaged_requests();
    let (pool, _) = shaped_pool(&[]).await;
    let (header, token, node) = read_in_a_node(last_frame(&clock, pool.clone(), true)).await;
    assert_eq!(header, committed(LAST).header);
    until_said(&logs, REPAIR, "REPAIR-WAIT-UNSAID").await;
    // Several more rounds.
    tokio::time::pause();
    tokio::time::sleep(2 * LAST_FRAME_REFETCH).await;
    tokio::time::resume();
    let lines = logs.lines_with(REPAIR);
    assert!(
        matches!(&lines[..], [line] if line.contains("WARN")
            && line.contains(&format!("frame={LAST} "))
            && line.contains("no archive known yet")
            && line.contains("check this node's disk and its connections")),
        "REPAIR-WAIT-LINES: {lines:?}"
    );

    pool.add(serve(Shaped(committed, Default::default())).await)
        .await;
    // The next round of asking is due.
    tokio::time::pause();
    tokio::time::advance(LAST_FRAME_REFETCH).await;
    tokio::time::resume();
    until_held(&clock, "DAMAGED-REQUESTS-LEFT").await;
    let ended = until_said(&logs, "succeeded after failures", "REPAIR-END-UNSAID").await;
    assert!(
        matches!(&ended[..], [line] if line.contains(REPAIR) && !line.contains("attempts=1 ")),
        "REPAIR-END-LINES: {ended:?}"
    );
    token.cancel();
    node.await.unwrap();
}

// It is the requests that no archive served: the header was read here, unless
// the whole record is damaged.
#[tokio::test]
async fn a_last_frame_repair_says_whether_its_header_came_from_an_archive() {
    for header_reads in [true, false] {
        let logs = crate::util::log_capture::Capture::default();
        let _logs = logs.install();
        let clock = match header_reads {
            true => with_damaged_requests(),
            false => with_a_damaged_last_frame(false),
        };
        let (pool, _) = shaped_pool(&[]).await;
        pool.add(serve(Pruned(committed)).await).await;
        let (header, token, node) = read_in_a_node(last_frame(&clock, pool, true)).await;
        assert_eq!(header, committed(LAST).header);
        let fetched = || logs.lines_with("from another archive's header").len();
        if header_reads {
            let any = "last GLOBAL frame before the committee succession";
            until_said(&logs, any, "MISSING-REQUESTS-UNSAID").await;
            assert_eq!(fetched(), 0, "LOCAL-HEADER-SAID-FETCHED");
        } else {
            assert_eq!(fetched(), 1, "FETCHED-HEADER-UNSAID");
        }
        let unserved = "asked 1 archives, none served it with its requests";
        let lines = until_said(&logs, unserved, "MISSING-REQUESTS-UNSAID").await;
        assert_eq!(lines[0].contains("WARN"), header_reads, "{lines:?}");
        token.cancel();
        node.await.unwrap();
    }
}

// Both what it waits for, a store that takes the copy and an archive that
// serves one, may never come.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_ends_the_repair_of_a_last_frame() {
    for refused in [true, false] {
        let db = db_with_a_damaged_last_frame(false);
        let clock = Arc::new(quil_store::RocksClockStore::new(db.clone()));
        let (pool, _) = shaped_pool(&[]).await;
        if refused {
            db.refuse_writes("IO error: No space left on device");
            pool.add(serve(Shaped(committed, Default::default())).await)
                .await;
        } else {
            pool.add(serve(Pruned(committed)).await).await;
        }
        let mut last = last_frame(&clock, pool, true);
        let cancel = tokio_util::sync::CancellationToken::new();
        let read = last.until_read(&cancel).await;
        assert_eq!(read, Some(committed(LAST).header));
        let mut repair = Box::pin(last.until_stored(&cancel));
        let short = std::time::Duration::from_millis(200);
        let ended = tokio::time::timeout(short, &mut repair).await;
        assert!(ended.is_err(), "REPAIR-GIVEN-UP: refused {refused}");
        cancel.cancel();
        let limit = std::time::Duration::from_secs(30);
        let ended = tokio::time::timeout(limit, repair).await;
        assert!(ended.is_ok(), "REPAIR-OUTLIVES-SHUTDOWN: refused {refused}");
    }
}

/// The finalized frame's output under another commitment: its certificate
/// verifies, its VDF does not.
fn altered(number: u64) -> GlobalFrame {
    let mut frame = committed(number);
    frame.header.as_mut().unwrap().prover_tree_commitment = vec![1; 32];
    frame
}

// Only its header is read. Once every archive had pruned that frame's
// requests, nothing but a restored store ended the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_last_frame_every_archive_pruned_is_read_from_its_header() {
    for above in [false, true] {
        let clock = with_a_damaged_last_frame(above);
        let (pool, _) = shaped_pool(&[]).await;
        pool.add(serve(Pruned(committed)).await).await;
        let mut last = last_frame(&clock, pool.clone(), true);
        assert!(last.refetch().await, "PRUNED-REFUSED: above {above}");
        assert_eq!(last.header().unwrap(), committed(LAST).header);
        assert!(
            clock.get_global_frame(LAST).is_err(),
            "HEADER-AS-RECORD: above {above}"
        );

        // A whole copy goes before a header, and is stored.
        pool.add(serve(Shaped(committed, Default::default())).await)
            .await;
        let mut last = last_frame(&clock, pool, true);
        assert!(last.refetch().await);
        assert_eq!(clock.get_global_frame(LAST).unwrap(), committed(LAST));
    }
}

// A header alone counts by the same proofs as a whole copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_that_is_not_the_finalized_last_frames_ends_no_wait() {
    for above in [false, true] {
        for (served, told) in [
            (nullified as fn(u64) -> GlobalFrame, "NULLIFIED-HEADER"),
            (altered, "ALTERED-HEADER"),
        ] {
            let clock = with_a_damaged_last_frame(above);
            let (pool, _) = shaped_pool(&[]).await;
            pool.add(serve(Pruned(served)).await).await;
            let mut last = last_frame(&clock, pool, true);
            assert!(!last.refetch().await, "{told}: above {above}");
            assert!(last.header().is_err());
        }
    }
}

#[tokio::test]
async fn a_damaged_last_frame_no_archive_serves_is_waited_for_and_said() {
    let logs = crate::util::log_capture::Capture::default();
    let _logs = logs.install();
    let clock = with_a_damaged_last_frame(false);
    let (pool, _) = shaped_pool(&[]).await;
    let mut last = last_frame(&clock, pool.clone(), true);
    let cancel = tokio_util::sync::CancellationToken::new();
    let short = std::time::Duration::from_millis(50);
    let read = tokio::time::timeout(short, last.until_read(&cancel)).await;
    assert!(read.is_err(), "LAST-FRAME-GUESSED: {read:?}");
    let lines = logs.lines_with("the last GLOBAL frame before the committee succession");
    assert!(
        matches!(&lines[..], [line] if line.contains("WARN")
            && line.contains(quil_forest::restore_keeps!())),
        "LAST-FRAME-WAIT-UNSAID: {lines:?}"
    );

    // An archive that has it, known later, ends the wait.
    pool.add(serve(Shaped(committed, Default::default())).await)
        .await;
    let read = last.until_read(&cancel).await;
    assert_eq!(read, Some(committed(LAST).header));

    // A shutdown ends one too.
    let mut last = last_frame(
        &with_a_damaged_last_frame(false),
        shaped_pool(&[]).await.0,
        true,
    );
    cancel.cancel();
    assert_eq!(last.until_read(&cancel).await, None);
}

/// The finalized frame with requests its header does not commit to.
fn another_body(number: u64) -> GlobalFrame {
    let mut frame = committed(number);
    frame.requests[0].timestamp += 1;
    frame
}

/// [`another_body`] under a header that was not finalized.
fn another_body_nullified(number: u64) -> GlobalFrame {
    let mut frame = nullified(number);
    frame.requests[0].timestamp += 1;
    frame
}

// Only its header is read, and that one is good: where no archive served a
// better body, the wait outlasted what would have ended it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_with_a_bad_body_is_read_from_its_header() {
    for above in [false, true] {
        let clock = with_a_damaged_last_frame(above);
        let (pool, _) = shaped_pool(&[another_body]).await;
        let mut last = last_frame(&clock, pool, true);
        assert!(last.refetch().await, "GOOD-HEADER-REFUSED: above {above}");
        assert_eq!(last.header().unwrap(), committed(LAST).header);
        assert!(
            clock.get_global_frame(LAST).is_err(),
            "BAD-BODY-STORED: above {above}"
        );

        // A whole copy, asked for after it, is still stored.
        let (pool, _) = shaped_pool(&[another_body, committed]).await;
        let mut last = last_frame(&clock, pool, true);
        assert!(last.refetch().await);
        assert_eq!(clock.get_global_frame(LAST).unwrap(), committed(LAST));

        let clock = with_a_damaged_last_frame(above);
        let (pool, _) = shaped_pool(&[another_body_nullified]).await;
        let mut last = last_frame(&clock, pool, true);
        assert!(!last.refetch().await, "NULLIFIED-TAKEN: above {above}");
        assert!(last.header().is_err());
    }
}

// A check takes a VDF or certificate verification: made on a runtime thread,
// it held up every other task of that thread.
#[tokio::test(flavor = "current_thread")]
async fn a_last_frame_is_checked_off_the_runtime() {
    use quil_types::store::ClockStore as _;
    let runtime = std::thread::current().id();
    let checks = Arc::new([const { AtomicUsize::new(0) }; 4]);
    let note = |check: usize| {
        let checks = checks.clone();
        move || {
            let inline = std::thread::current().id() == runtime;
            checks[check + 2 * usize::from(inline)].fetch_add(1, Ordering::SeqCst);
        }
    };
    let clock = with_a_damaged_last_frame(false);
    // Whose certificate only the read of the stored candidates verifies.
    let txn = clock.new_transaction(false).unwrap();
    clock
        .put_global_clock_frame_candidate(&nullified(LAST), txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    let (pool, _) = shaped_pool(&[committed]).await;
    let mut last = last_frame(&clock, pool, true);
    let (certified, validated) = (note(0), note(1));
    last.certified = Arc::new(move |header: &GlobalFrameHeader| {
        certified();
        header.output == output(header.frame_number)
    });
    last.frame_validate = Arc::new(move |_: &GlobalFrame| {
        validated();
        true
    });
    let read = last
        .until_read(&tokio_util::sync::CancellationToken::new())
        .await;
    assert_eq!(read, Some(committed(LAST).header));
    let [certified, validated, inline_certified, inline_validated] =
        [0, 1, 2, 3].map(|check| checks[check].load(Ordering::SeqCst));
    assert_eq!(
        (inline_certified, inline_validated),
        (0, 0),
        "CHECKED-ON-THE-RUNTIME"
    );
    assert_eq!((certified, validated), (2, 1), "candidate, then the copy");
}

// Its header is proven by the copy, whatever this store does with it: GLOBAL
// consensus waited on while every archive served the frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_frame_this_store_refuses_is_read_from_its_header() {
    for above in [false, true] {
        let db = db_with_a_damaged_last_frame(above);
        let clock = Arc::new(quil_store::RocksClockStore::new(db.clone()));
        db.refuse_writes("IO error: No space left on device");
        let (pool, _) = shaped_pool(&[committed]).await;
        let mut last = last_frame(&clock, pool, true);
        assert!(last.refetch().await, "PROVEN-HEADER-DROPPED: above {above}");
        assert_eq!(last.header().unwrap(), committed(LAST).header);
        assert!(clock.get_global_frame(LAST).is_err(), "SETUP: refused");

        let (pool, _) = shaped_pool(&[nullified]).await;
        let mut last = last_frame(&clock, pool, true);
        assert!(!last.refetch().await, "NULLIFIED-TAKEN: above {above}");
        assert!(last.header().is_err());
    }
}

/// The threads a check ran on.
type CheckedOn = Arc<std::sync::Mutex<Vec<std::thread::ThreadId>>>;

/// A check that answers `valid` and tells the thread it ran on.
fn noting(valid: bool) -> (quil_rpc::frame_sync::FrameValidator, CheckedOn) {
    let threads = CheckedOn::default();
    let noted = threads.clone();
    let check = move |_: &GlobalFrame| {
        noted.lock().unwrap().push(std::thread::current().id());
        valid
    };
    (Arc::new(check), threads)
}

/// Fails unless `checks` checks ran, none on this `current_thread` runtime.
fn assert_off_the_runtime(threads: &CheckedOn, checks: usize) {
    let threads = threads.lock().unwrap();
    assert!(
        !threads.contains(&std::thread::current().id()),
        "CHECKED-ON-THE-RUNTIME"
    );
    assert_eq!(threads.len(), checks);
}

// Up to a chunk of candidates, one VDF each and no await between them, held a
// runtime thread throughout.
#[tokio::test(flavor = "current_thread")]
async fn held_candidates_are_checked_off_the_runtime() {
    use quil_types::store::ClockStore as _;
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let txn = clock.new_transaction(false).unwrap();
    for number in [11, 12] {
        clock
            .put_global_clock_frame_candidate(&frame(number), txn.as_ref())
            .unwrap();
    }
    txn.commit().unwrap();
    let (validate, threads) = noting(true);
    let outcome = run_record_only_backfill(
        shaped_pool(&[]).await.0,
        clock.clone(),
        validate,
        Some(frame(13)),
        vec![0; 32],
        11,
        12,
        Default::default(),
    )
    .await;
    assert_eq!((outcome.filled, outcome.unresolved), (2, 0));
    assert_eq!(clock.get_global_frame(11).unwrap(), frame(11));
    assert_off_the_runtime(&threads, 2);
}

// A shutdown ends the walk between two candidates, on whatever thread it is.
#[tokio::test(flavor = "current_thread")]
async fn a_shutdown_ends_the_check_of_held_candidates() {
    use quil_types::store::ClockStore as _;
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    let txn = clock.new_transaction(false).unwrap();
    for number in [11, 12] {
        clock
            .put_global_clock_frame_candidate(&frame(number), txn.as_ref())
            .unwrap();
    }
    txn.commit().unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let stop = cancel.clone();
    let outcome = run_record_only_backfill(
        shaped_pool(&[]).await.0,
        clock.clone(),
        Arc::new(move |_: &GlobalFrame| {
            stop.cancel();
            true
        }),
        Some(frame(13)),
        vec![0; 32],
        11,
        12,
        cancel,
    )
    .await;
    assert_eq!(
        (outcome.filled, outcome.unresolved),
        (1, 1),
        "WALK-OUTLIVES-SHUTDOWN"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_peers_missing_records_are_checked_off_the_runtime() {
    let db = quil_store::RocksDb::open_in_memory().unwrap();
    let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
    clock.put_global_frame(&committed(13), None).unwrap();
    let (validate, threads) = noting(true);
    let outcome = run_record_only_backfill(
        shaped_pool(&[committed]).await.0,
        clock.clone(),
        validate,
        None,
        quil_p2p::generate_falcon_signing_key(),
        11,
        12,
        Default::default(),
    )
    .await;
    assert_eq!((outcome.filled, outcome.unresolved), (2, 0));
    assert_eq!(clock.get_global_frame(11).unwrap(), committed(11));
    assert_off_the_runtime(&threads, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_state_jumps_head_is_checked_off_the_runtime() {
    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
    let (pool, _) = shaped_pool(&[committed]).await;
    let (validate, threads) = noting(false);
    let (_, jumped) = state_jump_checked(
        db,
        None,
        pool,
        validate,
        Default::default(),
        false,
        Default::default(),
    )
    .await;
    assert_eq!(jumped, None, "a refused head is not jumped to");
    assert_off_the_runtime(&threads, 1);
}
