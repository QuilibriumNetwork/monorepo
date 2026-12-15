//! An archive refills the frame records its own execution needs, however far
//! below the head they are, and leaves the history below its cursor alone.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use quil_types::proto::global::{
    global_service_server::GlobalServiceServer, GlobalFrame, GlobalFrameHeader,
};

use super::{
    archive_gap_window, execution_record_gaps, fh_r1_tests::Rig, gap_backfill_pass,
    resume_execution, run_all_gap_backfill, UnservedRecord, EXECUTION_GAP_PASS, RUNTIME_GAP_CHECK,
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

/// Serves `peer` on the authenticated listener archives dial: its address.
async fn serve(peer: Peer) -> String {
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
    let service = quil_rpc::GlobalRpcServer::new(Arc::new(peer));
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
