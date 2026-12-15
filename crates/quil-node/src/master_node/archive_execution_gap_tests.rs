//! An archive refills the frame records its own execution needs, however far
//! below the head they are, and leaves the history below its cursor alone.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use quil_types::proto::global::{
    global_service_server::GlobalServiceServer, GlobalFrame, GlobalFrameHeader,
};

use super::{archive_gap_window, run_all_gap_backfill};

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
