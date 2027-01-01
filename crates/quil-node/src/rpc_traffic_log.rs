//! Every ten minutes, the bytes this node's gRPC listeners served and its
//! own calls moved, by method, beside what its network interface carried,
//! the wallet coin scans peers paged here, and what the busiest reader of its
//! forest asked for.
//!
//! A line names methods the services define, and counts callers: it never
//! names a peer, an address, a shard or a path a caller sent.

use std::sync::Arc;
use std::time::{Duration, Instant};

use quil_rpc::forest_readers::{BusiestReader, ForestReaders};
use quil_rpc::rpc_traffic::{self, MethodTraffic};
use quil_rpc::scan_pacer::{ScanPacer, ScanReport};
use tracing::{info, warn};

const EVERY: Duration = Duration::from_secs(600);

/// Method lines per interval, at most.
const MAX_METHOD_LINES: usize = 12;

/// The listener other nodes call.
const PEER_LISTENER: &str = "peer listener";

/// A method that moved less in one direction gets no line of its own.
const OWN_LINE_BYTES: u64 = 1_000_000;

/// The peer listener's methods that send GLOBAL frames whole. What they sent
/// has a line in every interval a peer called them, however little it is:
/// a node that stores headers alone refuses most of these calls, and the
/// count of them shows who still asks.
const ALWAYS_OWN_LINE: [&str; 2] = [
    "GlobalService/GetGlobalFrame",
    "GlobalService/GetGlobalProposal",
];

/// Bytes into and out of this node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Moved {
    received: u64,
    sent: u64,
}

impl Moved {
    fn add(&mut self, received: u64, sent: u64) {
        self.received += received;
        self.sent += sent;
    }
}

/// One method in one direction.
#[derive(Debug)]
struct MethodLine {
    calls_on: &'static str,
    method: &'static str,
    direction: &'static str,
    bytes: u64,
    calls: u64,
    /// Of a listener's method; this node's own calls have none.
    callers: Option<u64>,
    /// Present when more callers came than are told apart.
    more_callers: Option<bool>,
    /// Of the bytes sent to a listener's callers.
    busiest_caller_percent: Option<u64>,
}

impl MethodLine {
    /// Whether this line is logged however few bytes it counts.
    fn always_kept(&self) -> bool {
        self.calls_on == PEER_LISTENER
            && self.direction == "sent"
            && self.calls > 0
            && ALWAYS_OWN_LINE.contains(&self.method)
    }
}

/// One interval's lines.
#[derive(Debug, Default)]
struct Report {
    peer_listener: Moved,
    node_service: Moved,
    own_calls: Moved,
    lines: Vec<MethodLine>,
    /// Methods without a line, once per direction, and their bytes.
    left_out: usize,
    left_out_bytes: Moved,
}

impl Report {
    fn new(
        peer_listener: &[MethodTraffic],
        node_service: &[MethodTraffic],
        own_calls: &[MethodTraffic],
    ) -> Self {
        let mut report = Self::default();
        for method in peer_listener {
            report
                .peer_listener
                .add(method.request_bytes, method.response_bytes);
            report.serve(PEER_LISTENER, method);
        }
        for method in node_service {
            report
                .node_service
                .add(method.request_bytes, method.response_bytes);
            report.serve("NodeService listener", method);
        }
        for method in own_calls {
            report
                .own_calls
                .add(method.response_bytes, method.request_bytes);
            for (direction, bytes) in [
                ("received", method.response_bytes),
                ("sent", method.request_bytes),
            ] {
                report.lines.push(MethodLine {
                    calls_on: "this node's own calls",
                    method: method.method,
                    direction,
                    bytes,
                    calls: method.calls,
                    callers: None,
                    more_callers: None,
                    busiest_caller_percent: None,
                });
            }
        }
        report
            .lines
            .retain(|line| line.bytes > 0 || line.always_kept());
        report
            .lines
            .sort_by_key(|line| std::cmp::Reverse(line.bytes));
        let own_lines = report
            .lines
            .iter()
            .take(MAX_METHOD_LINES)
            .take_while(|line| line.bytes >= OWN_LINE_BYTES)
            .count();
        for line in report.lines.split_off(own_lines) {
            if line.always_kept() {
                report.lines.push(line);
                continue;
            }
            report.left_out += 1;
            match line.direction {
                "sent" => report.left_out_bytes.sent += line.bytes,
                _ => report.left_out_bytes.received += line.bytes,
            }
        }
        report
    }

    /// The lines of a listener's method.
    fn serve(&mut self, calls_on: &'static str, method: &MethodTraffic) {
        let line = |direction, bytes, busiest_caller_percent| MethodLine {
            calls_on,
            method: method.method,
            direction,
            bytes,
            calls: method.calls,
            callers: Some(method.callers),
            more_callers: method.more_callers.then_some(true),
            busiest_caller_percent,
        };
        let busiest = (method.busiest_response_bytes * 100).checked_div(method.response_bytes);
        self.lines
            .push(line("received", method.request_bytes, None));
        self.lines
            .push(line("sent", method.response_bytes, busiest));
    }

    fn log(&self, interval: Duration, interface: Option<Moved>) {
        info!(
            interval_s = interval.as_secs(),
            peer_listener_received_bytes = self.peer_listener.received,
            peer_listener_sent_bytes = self.peer_listener.sent,
            node_service_received_bytes = self.node_service.received,
            node_service_sent_bytes = self.node_service.sent,
            own_calls_received_bytes = self.own_calls.received,
            own_calls_sent_bytes = self.own_calls.sent,
            interface_received_bytes = interface.map(|moved| moved.received),
            interface_sent_bytes = interface.map(|moved| moved.sent),
            methods_left_out = self.left_out,
            "gRPC traffic: message bytes before TLS, so they come to less than the interface \
             bytes, which are all this host's default-route interface carried; \
             methods_left_out have no line of their own, counted once per direction"
        );
        for line in &self.lines {
            info!(
                calls_on = line.calls_on,
                method = line.method,
                direction = line.direction,
                bytes = line.bytes,
                calls_begun = line.calls,
                callers = line.callers,
                more_callers = line.more_callers,
                busiest_caller_percent = line.busiest_caller_percent,
                "gRPC traffic of one method; with more_callers, callers past the number shown \
                 were counted together and the busiest is of those told apart"
            );
        }
        if self.left_out > 0 && !self.lines.is_empty() {
            info!(
                methods = self.left_out,
                received_bytes = self.left_out_bytes.received,
                sent_bytes = self.left_out_bytes.sent,
                "gRPC traffic of the methods left out, together"
            );
        }
    }
}

fn log_forest_reader(interval: Duration, busiest: &BusiestReader) {
    info!(
        interval_s = interval.as_secs(),
        callers = busiest.readers,
        more_callers = busiest.more_readers.then_some(true),
        percent_of_bytes = busiest.percent_of_bytes,
        same_as_last_interval = busiest.same_as_before,
        blob_keys = busiest.blob_keys,
        blob_bytes = busiest.blob_bytes,
        blob_keys_asked_again = busiest.repeated_blob_keys,
        node_keys = busiest.node_keys,
        leaves_listed = busiest.leaves,
        listings_from_start = busiest.listings_from_start,
        shards = busiest.shards,
        global_percent = busiest.global_percent,
        tree_versions = busiest.versions,
        "busiest reader of this node's shard trees, of the callers of GetForestLeaves, \
         GetForestNodes and GetVertexBlobs; blob_keys_asked_again estimates the keys it had \
         asked for in this interval or the last, at the same version, and is absent when \
         they were not followed; shards and tree_versions are counted up to about 256"
    );
}

/// The default-route interface's byte counters since it came up.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Interface {
    name: String,
    counted: Moved,
}

impl Interface {
    /// `None` off Linux, without a default route, or when a table is
    /// unreadable.
    fn read() -> Option<Self> {
        let table = |name: &str| std::fs::read_to_string(format!("/proc/net/{name}"));
        let name = default_route(
            &table("route").unwrap_or_default(),
            &table("ipv6_route").unwrap_or_default(),
        )?;
        let counted = interface_bytes(&table("dev").ok()?, &name)?;
        Some(Self { name, counted })
    }

    /// What it carried since `before`; `None` when the default route moved
    /// to another interface or the counters restarted.
    fn since(&self, before: &Self) -> Option<Moved> {
        if self.name != before.name {
            return None;
        }
        Some(Moved {
            received: self.counted.received.checked_sub(before.counted.received)?,
            sent: self.counted.sent.checked_sub(before.counted.sent)?,
        })
    }
}

/// The interface of the default route with the lowest metric in
/// `/proc/net/route`, else in `/proc/net/ipv6_route`.
fn default_route(ipv4: &str, ipv6: &str) -> Option<String> {
    const UP: u32 = 0x1;
    const REJECT: u32 = 0x200;
    let usable =
        |flags: &str| u32::from_str_radix(flags, 16).is_ok_and(|flags| flags & (UP | REJECT) == UP);
    let ipv4 = ipv4.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [name, "00000000", _, flags, _, _, metric, "00000000", ..] = fields[..] else {
            return None;
        };
        usable(flags).then_some((metric.parse::<u32>().ok()?, name))
    });
    let ipv6 = ipv6.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [to, "00", _, "00", _, metric, _, _, flags, name] = fields[..] else {
            return None;
        };
        let everywhere = to.len() == 32 && to.bytes().all(|digit| digit == b'0');
        (everywhere && usable(flags)).then_some((u32::from_str_radix(metric, 16).ok()?, name))
    });
    ipv4.min()
        .or_else(|| ipv6.min())
        .map(|(_, name)| name.to_string())
}

/// `name`'s received and sent bytes in `/proc/net/dev`: the first of its
/// eight receive columns and the first of its eight transmit columns.
fn interface_bytes(dev: &str, name: &str) -> Option<Moved> {
    let columns = dev.lines().find_map(|line| {
        let (interface, columns) = line.split_once(':')?;
        (interface.trim() == name).then_some(columns)
    })?;
    let columns: Vec<u64> = columns
        .split_whitespace()
        .map(|column| column.parse().ok())
        .collect::<Option<_>>()?;
    (columns.len() == 16).then(|| Moved {
        received: columns[0],
        sent: columns[8],
    })
}

/// The line of the wallet coin scans peers paged here in one interval.
fn log_scans(
    scans: &ScanReport,
    busiest_starter_build: Option<String>,
    snapshots_evicted: u64,
    interval: Duration,
) {
    info!(
        interval_s = interval.as_secs(),
        pages_wait = scans.pages_wait,
        callers = scans.callers,
        scans_started = scans.scans_started,
        scans_finished = scans.scans_finished,
        scans_expired = scans.scans_expired,
        scans_per_caller_p50 = scans.scans_per_caller_p50,
        scans_per_caller_max = scans.scans_per_caller_max,
        scans_at_once_max = scans.scans_at_once_max,
        bytes_per_caller_p50 = scans.bytes_per_caller_p50,
        bytes_per_caller_p90 = scans.bytes_per_caller_p90,
        bytes_per_caller_max = scans.bytes_per_caller_max,
        scan_p50_s = scans.scan_p50.as_secs_f32(),
        scan_p95_s = scans.scan_p95.as_secs_f32(),
        scan_max_s = scans.scan_max.as_secs_f32(),
        page_entries_max = scans.page_entries_max,
        callers_listing_legacy_coins = scans.callers_listing_legacy_coins,
        callers_of_other_methods = scans.callers_of_other_methods,
        callers_sharing_an_address = scans.callers_sharing_an_address,
        snapshots_evicted,
        delayed_pages = scans.delayed_pages,
        delayed_bytes = scans.delayed_bytes,
        delay_s = scans.delay.as_secs(),
        delay_max_s = scans.delay_max.as_secs_f32(),
        callers_delayed = scans.callers_delayed,
        unpaced_pages = scans.unpaced_pages,
        unfinished_pages = scans.unfinished_pages,
        one_page_scans = scans.one_page_scans,
        body_pages = scans.body_pages,
        omitted_bytes = scans.omitted_bytes,
        busiest_starter_build,
        "wallet coin scans peers paged here; with pages_wait false (p2p.streamScanPacing: \
         count) the delays estimate what pages past a peer's budget would have waited, and \
         nothing waited; delay_s adds them up and delay_max_s is the longest of one page; \
         scans_expired outlived their snapshot and must restart, as must those \
         of snapshots_evicted, released for newer scans; unpaced_pages never wait, for want of \
         room or of a scan's size or age; unfinished_pages were paged by scans that never ended, \
         one_page_scans of which stopped after one page; body_pages fetched coins that a list \
         named, and lists left omitted_bytes out; busiest_starter_build is the release of the \
         peer that started the most scans, where it states one"
    );
}

/// Logs each interval's traffic, and what `scans` counted, until dropped.
/// `build_of` gives the release a peer states.
pub async fn run(
    scans: Option<Arc<ScanPacer>>,
    build_of: impl Fn(&[u8]) -> Option<String>,
) -> anyhow::Result<()> {
    let mut before = read_interface().await;
    let mut since = Instant::now();
    loop {
        tokio::time::sleep(EVERY).await;
        // Before the traffic, whose read starts the callers' counts anew.
        let paged = (scans.as_ref()).and_then(|scans| scans.take(rpc_traffic::peer_listener()));
        let evicted = quil_hypergraph::snapshot::take_scan_evictions();
        let report = Report::new(
            &rpc_traffic::peer_listener().take(),
            &rpc_traffic::node_service().take(),
            &rpc_traffic::own_calls().take(),
        );
        let now = read_interface().await;
        let carried = now
            .as_ref()
            .zip(before.as_ref())
            .and_then(|(now, before)| now.since(before));
        report.log(since.elapsed(), carried);
        if let Some(paged) = paged {
            let build = (paged.busiest_starter).and_then(|peer| build_of(&peer.to_bytes()));
            log_scans(&paged, build, evicted, since.elapsed());
        } else if evicted > 0 {
            info!(
                snapshots_evicted = evicted,
                "wallet coin scan snapshots released for newer scans; a wallet still paging one \
                 must restart its scan"
            );
        }
        if let Some(busiest) = ForestReaders::process().take() {
            log_forest_reader(since.elapsed(), &busiest);
        }
        since = Instant::now();
        before = now;
    }
}

async fn read_interface() -> Option<Interface> {
    tokio::task::spawn_blocking(Interface::read)
        .await
        .unwrap_or_else(|error| {
            warn!(%error, "reading the network interface's byte counters failed; \
                           this interval's traffic line has none");
            None
        })
}

#[cfg(test)]
mod tests;
