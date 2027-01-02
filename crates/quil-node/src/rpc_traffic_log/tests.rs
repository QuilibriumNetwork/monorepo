use super::*;

fn method(method: &'static str, request_bytes: u64, response_bytes: u64) -> MethodTraffic {
    MethodTraffic {
        method,
        calls: 4,
        request_bytes,
        response_bytes,
        callers: 2,
        more_callers: false,
        busiest_response_bytes: response_bytes / 4 * 3,
    }
}

/// The method lines and the line of the rest add up to the summary, in each
/// direction, with more methods than get a line.
#[test]
fn method_lines_add_up_to_the_summary() {
    let served: Vec<_> = (1..=10)
        .map(|n| method("Peer/Served", n * 400_000, n * 2_000_000))
        .collect();
    let local = [method("Node/Served", 10, 30_000_000)];
    let own = [method("Archive/Called", 50_000_000, 900)];
    let report = Report::new(&served, &local, &own);

    let mut lines = report.left_out_bytes;
    for line in &report.lines {
        match line.direction {
            "sent" => lines.sent += line.bytes,
            _ => lines.received += line.bytes,
        }
    }
    let mut summary = Moved::default();
    for part in [report.peer_listener, report.node_service, report.own_calls] {
        summary.add(part.received, part.sent);
    }
    assert_eq!(lines, summary, "the lines add up to the summary");
    assert_eq!(
        summary,
        Moved {
            received: 55 * 400_000 + 10 + 900,
            sent: 55 * 2_000_000 + 30_000_000 + 50_000_000,
        }
    );
    assert_eq!(report.lines.len(), MAX_METHOD_LINES);
    assert!(report.lines.is_sorted_by(|a, b| a.bytes >= b.bytes));
    assert!(report.lines.iter().all(|line| line.bytes >= OWN_LINE_BYTES));
    // Every method moved bytes both ways: 24 in all.
    assert_eq!(report.left_out, 24 - MAX_METHOD_LINES);

    // This node's own request is what it sends, with no callers to count.
    let largest = &report.lines[0];
    assert_eq!(
        (largest.method, largest.direction, largest.callers),
        ("Archive/Called", "sent", None)
    );
    let second = &report.lines[1];
    assert_eq!(
        (second.method, second.callers, second.busiest_caller_percent),
        ("Node/Served", Some(2), Some(75))
    );
}

#[test]
fn an_interval_with_little_or_no_traffic_has_a_summary_alone() {
    let report = Report::new(&[], &[], &[]);
    assert_eq!((report.lines.len(), report.left_out), (0, 0));
    let report = Report::new(&[method("Peer/Served", 5, OWN_LINE_BYTES - 1)], &[], &[]);
    assert_eq!(
        (report.lines.len(), report.left_out),
        (0, 2),
        "small methods have no line"
    );
}

const ROUTE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
backup0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
uplink0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
bridge0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
const ROUTE_V6: &str = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003  uplink6
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";
const DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:     111       1    0    0    0     0          0         0      111       1    0    0    0     0       0          0
uplink0: 5000000    4000    0    0    0     0          0         0  9000000    7000    0    0    0     0       0          0
bridge0:     222       2    0    0    0     0          0         0      333       3    0    0    0     0       0          0
";

#[test]
fn the_default_route_interfaces_bytes_are_read() {
    assert_eq!(default_route(ROUTE, "").as_deref(), Some("uplink0"));
    assert_eq!(default_route("", ROUTE_V6).as_deref(), Some("uplink6"));
    let counted = Moved {
        received: 5_000_000,
        sent: 9_000_000,
    };
    assert_eq!(
        interface_bytes(DEV, "uplink0"),
        Some(counted),
        "the interface's bytes"
    );

    let interface = |name: &str, received, sent| Interface {
        name: name.into(),
        counted: Moved { received, sent },
    };
    let before = interface("uplink0", 100, 200);
    let moved = Moved {
        received: 5,
        sent: 7,
    };
    assert_eq!(interface("uplink0", 105, 207).since(&before), Some(moved));
    assert_eq!(interface("uplink0", 105, 7).since(&before), None);
    assert_eq!(interface("uplink6", 105, 207).since(&before), None);
}

#[test]
fn without_a_default_route_there_is_no_interface() {
    let local: String = ROUTE
        .lines()
        .filter(|line| !line.contains("\t010200C0\t"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(default_route(&local, ""), None, "only a local route");
    let unreachable = ROUTE_V6.lines().last().unwrap();
    assert_eq!(default_route("", unreachable), None, "a reject route");
}

#[test]
fn malformed_tables_give_no_interface_bytes() {
    for route in ["", "\n\n", "uplink0 00000000", "\u{0}\u{1}"] {
        assert_eq!(default_route(route, route), None, "{route:?}");
    }
    for dev in [
        "",
        "uplink0",
        "uplink0:",
        "uplink0: 1 2 3",
        "uplink0: x 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0",
        "uplink0: -1 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0",
        "uplink0: 1 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0 0",
    ] {
        assert_eq!(interface_bytes(dev, "uplink0"), None, "malformed: {dev:?}");
    }
    assert_eq!(interface_bytes(DEV, "uplink9"), None);
}

#[derive(Clone, Default)]
struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

struct NoFrames;

#[tonic::async_trait]
impl quil_rpc::stub_services::AppShardFrameProvider for NoFrames {
    async fn get_app_shard_frame(
        &self,
        _: Vec<u8>,
        _: u64,
    ) -> Result<Option<quil_types::proto::global::AppShardFrame>, tonic::Status> {
        Err(tonic::Status::unimplemented("no frames"))
    }
}

/// A snapshot without coins.
struct NoCoins;

impl quil_types::store::CoinWitnessProvider for NoCoins {
    fn coin_page(
        &self,
        _: &[u8; 32],
        _: Option<&[u8; 32]>,
        _: Option<&[u8; 32]>,
    ) -> quil_types::error::Result<Option<quil_types::store::CoinPageData>> {
        Ok(Some(quil_types::store::CoinPageData {
            network: [0; 32],
            snapshot_id: [8; 32],
            root_record: Vec::new(),
            coins: Vec::new(),
            cursor: None,
            has_more: false,
            change_cursor: Vec::new(),
        }))
    }
}

/// The scan line counts the callers and the evictions and names no caller:
/// neither its peer ID nor its address.
#[tokio::test]
async fn the_scan_line_counts_callers_and_names_none() {
    use quil_types::proto::global::app_shard_service_server::AppShardService as _;

    let pacer = ScanPacer::new(quil_config::ScanPacing::Count, 0, 0).unwrap();
    let archive = quil_rpc::stub_services::AppShardRpcServer::with_provider(Arc::new(NoFrames))
        .with_coin_scan(Arc::new(NoCoins), Arc::new(|_| true))
        .with_scan_pacer(Some(pacer.clone()));
    let peer_id = quil_p2p::PeerId::random();
    let mut request = tonic::Request::new(quil_types::proto::global::ListShardCoinsRequest {
        domain: vec![7; 32],
        ..Default::default()
    });
    request
        .extensions_mut()
        .insert(quil_rpc::pqnoise_channel::PqConnectInfo {
            peer_id,
            source: Some([203, 0, 113, 7].into()),
            budget: None,
            standing: Arc::default(),
            own: false,
            closer: Arc::default(),
        });
    archive.list_shard_coins(request).await.unwrap();

    let report = pacer.take(&rpc_traffic::Traffic::new()).unwrap();
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, || log_scans(&report, None, 3, EVERY));
    let line = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    for counted in [" callers=1 ", " scans_finished=1 ", " snapshots_evicted=3 "] {
        assert!(line.contains(counted), "no{counted}in {line}");
    }
    for name in [
        peer_id.to_string(),
        hex::encode(peer_id.to_bytes()),
        "203.0.113.7".into(),
    ] {
        assert!(!line.contains(&name), "a caller is named in {line}");
    }
}

/// Each per-caller figure is logged under its own name.
#[test]
fn the_scan_line_has_the_per_caller_figures() {
    let report = ScanReport {
        callers: 10,
        bytes_per_caller_p50: 5_000,
        bytes_per_caller_p90: 9_000,
        bytes_per_caller_max: 50_000,
        delayed_pages: 5,
        delayed_bytes: 60_000,
        delay: Duration::from_secs(12),
        delay_max: Duration::from_millis(4_500),
        callers_delayed: 2,
        unfinished_pages: 21,
        one_page_scans: 3,
        body_pages: 17,
        omitted_bytes: 900_000,
        ..Default::default()
    };
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        log_scans(&report, Some("2.1.0.26".into()), 0, EVERY)
    });
    let line = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    println!("{line}");
    assert_eq!(line.lines().count(), 1, "more than one line: {line}");
    for figure in [
        " callers=10 ",
        " bytes_per_caller_p50=5000 ",
        " bytes_per_caller_p90=9000 ",
        " bytes_per_caller_max=50000 ",
        " delay_s=12 ",
        " delay_max_s=4.5 ",
        " callers_delayed=2 ",
        " unfinished_pages=21 ",
        " one_page_scans=3 ",
        " body_pages=17 ",
        " omitted_bytes=900000 ",
        " busiest_starter_build=\"2.1.0.26\"",
    ] {
        assert!(line.contains(figure), "no{figure}in {line}");
    }
}

/// The line of the busiest forest reader, as an operator sees it: every
/// count, and nothing that names the reader.
#[test]
fn the_busiest_forest_reader_has_one_line() {
    #[derive(Clone, Default)]
    struct Written(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Written {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let busiest = BusiestReader {
        readers: 41,
        more_readers: false,
        percent_of_bytes: 38,
        same_as_before: Some(true),
        blob_keys: 90_000,
        blob_bytes: 31_000_000,
        repeated_blob_keys: Some(60_000),
        node_keys: 1_200,
        leaves: 88_000,
        listings_from_start: 3,
        shards: 2,
        global_percent: 97,
        versions: 4,
    };
    let written = Written::default();
    let writer = written.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || log_forest_reader(EVERY, &busiest));
    let line = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
    println!("{line}");
    assert_eq!(line.lines().count(), 1, "one line");
    for field in [
        "interval_s=600",
        "callers=41",
        "percent_of_bytes=38",
        "same_as_last_interval=true",
        "blob_keys=90000",
        "blob_bytes=31000000",
        "blob_keys_asked_again=60000",
        "node_keys=1200",
        "leaves_listed=88000",
        "listings_from_start=3",
        "shards=2",
        "global_percent=97",
        "tree_versions=4",
    ] {
        assert!(
            line.contains(&format!(" {field} ")) || line.contains(&format!(" {field}\n")),
            "{field} is missing from: {line}"
        );
    }
}

/// Peers' calls for whole GLOBAL frames are counted in a line of their own
/// however few bytes they were sent: a refusal sends none.
#[test]
fn whole_frame_calls_of_peers_always_have_a_line() {
    let frames = method("GlobalService/GetGlobalFrame", 900, 0);
    let idle = MethodTraffic {
        calls: 0,
        ..method("GlobalService/GetGlobalProposal", 0, 0)
    };
    let report = Report::new(&[frames, idle], &[method("Peer/Served", 5, 5)], &[]);
    let lines: Vec<_> = report
        .lines
        .iter()
        .map(|line| (line.method, line.direction, line.calls, line.callers))
        .collect();
    assert_eq!(
        lines,
        [("GlobalService/GetGlobalFrame", "sent", 4, Some(2))],
        "FRAME-CALLS-UNCOUNTED"
    );
}
