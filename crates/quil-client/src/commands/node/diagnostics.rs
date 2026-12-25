//! `qclient node diagnostics …` — opt-in diagnostics from other nodes.
//!
//! `health` fetches a node's health report: one line per data worker with
//! its phase, frames, committee session and archive recovery counts. A node
//! serves it to itself and to the peers its operator lists in
//! `diagnostics.healthReport`; the report holds no logs, addresses or keys.
//!
//! `resolve` prints the stream address a peer publishes, from this node's
//! peer info alone, for `--addr`.
//!
//! The log request commands (`request`, `status`, `fetch`, `pending`,
//! `approve`, `deny`) are in [`super::diagnostics_logs`].

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use clap::{Args, Subcommand};

use quil_forest::store_io::{health_cause, SlowCause};
use quil_p2p::PeerId;
use quil_rpc::diagnostics_service as diag;
use quil_rpc::health_conditions::{
    store_io_figures, store_io_recovering, MASTER_STORE_WRITE_FAILED,
};
use quil_rpc::reachability::{ip_class, IpClass};
use quil_types::proto::diagnostics::{
    Blocker, ConditionKind, ConditionSeverity, CpuVendor, GetHealthReportRequest, HealthConditions,
    HealthReport, MacFamily, Machine, Phase, RecoveryFailure, RecoveryPhase, StoreIoHealth,
    StoreIoVerdict, StoreSpace, WorkerBuild, WorkerHealth,
};
use quil_types::proto::node::PeerInfo;

use crate::commands::node::prover::local_execution::execution_label;
use crate::context::GlobalArgs;
use crate::rpc;

#[derive(Debug, Subcommand)]
pub enum DiagnosticsCommand {
    /// Fetch a node's health report: one line per data worker.
    ///
    /// Dials the target's peer listener, at the stream address it publishes
    /// (from this node's peer info) or `--addr`, with this node's network
    /// key, and refuses an endpoint that answers with another identity. The
    /// target serves the report only when its operator set
    /// `diagnostics.healthReport.enabled: true` and listed this node's peer
    /// ID in `diagnostics.healthReport.allowedPeers`, at most once per
    /// `minIntervalSecs` (60 by default) for each peer. `--self` asks this
    /// node, which always serves itself.
    ///
    /// The target sees the IP address you connect from; use a network you
    /// are willing to reveal. With --identity <file> (from `qclient
    /// diagnostics keygen`) qclient asks as that identity instead of this
    /// node and contacts no local node; then pass --addr, which `resolve`
    /// prints.
    ///
    /// Columns: PHASE is the worker's lifecycle phase (stale when its last
    /// observation is over 30s old; joining while its allocation awaits its
    /// join confirmation or activation), REASON why that phase holds (with
    /// the frame by which committed GLOBAL state ends a wait), LOCAL the
    /// worker's materialized app frame, COMMITTEE and GEN the head frame and
    /// generation of the shard's session in committed GLOBAL state as the
    /// target sees it, ADVANCE the age of LOCAL's last advance (unobserved:
    /// none since the engine started), SEAL the session's finalized seal and
    /// whether GLOBAL recorded it, BUILD the release and source commit the
    /// worker's process runs (unknown while it runs no engine and from
    /// workers or nodes that predate it), RECOVERY the archive recovery
    /// phase and its attempts since the engine started, with failed attempts
    /// by class and the longest wait for a recovery turn. Ages are <60s
    /// or >60s before the report, on the target's clock. The Store I/O line gives
    /// the latest minute's master store canary reads and disk await, and
    /// whether they are too slow; the Store space line the free space of
    /// the master store's disk, the size of the stores and of the storage
    /// labels kept, and how often labels were refused disk space at a
    /// snapshot since the target started; the Machine line its model, CPU,
    /// cores and how often its CPU throttled for heat.
    Health(HealthArgs),
    /// Print the stream address (host:port) a peer publishes, for --addr.
    ///
    /// Asks only this node, over its local RPC, for its peer info, and
    /// contacts no other node: the peer learns nothing of the query. It
    /// prints the master stream address the peer last announced to this
    /// node, the one `health` and the log commands dial. Those commands
    /// with --identity ask no local node, so resolve the address first and
    /// pass it on, e.g. `qclient node diagnostics health <peer> --identity
    /// <file> --addr "$(qclient node diagnostics resolve <peer>)"`. A peer
    /// this node has not heard from has no peer info here. A private,
    /// loopback, link-local or shared (CGNAT) address is unreachable from
    /// outside the peer's network: resolve skips it, and says so when the
    /// peer publishes nothing else.
    ///
    /// With --all it lists every address the peer publishes instead:
    /// KIND stream or pubsub, ADDRESS its host:port, REACH public, private
    /// (unreachable from outside the peer's network) or - (a DNS name or no
    /// IP address), MULTIADDR as published, FILTER master or the worker's
    /// shard filter.
    Resolve(ResolveArgs),
    /// Ask a peer for its redacted logs of a window of at most 24 h.
    ///
    /// Signs the request with this node's network key and adds a fresh
    /// encryption key of this request alone, whose secret stays in
    /// .diagnostics/requests until the fetch. The target queues the request
    /// only when its operator set `diagnostics.logRequests.enabled: true` and
    /// listed this node's peer ID in `diagnostics.logRequests.allowedPeers`.
    /// That listing is consent: the target's node then exports the window
    /// with the redaction of `node log export` and seals it to this request
    /// on its own, usually within minutes, or denies it when the export
    /// exceeds its maxBundleBytes. A target that writes no log files, or
    /// runs an older release, leaves it to its operator, who reviews a
    /// redacted preview first. With --filter only lines mentioning those
    /// shard filters are exported, plus every warn and error line. The
    /// answer states how many of the target's requestsPerDay are left to
    /// this requester in the last 24 h and, once none are, when the next
    /// request is possible; a target of an earlier release states neither.
    ///
    /// The target sees the IP address you connect from; use a network you
    /// are willing to reveal. With --identity <file> (from `qclient
    /// diagnostics keygen`) the request is signed by and sent as that
    /// identity instead of this node, and qclient contacts no local node;
    /// then pass --addr (`resolve` prints it), and keep the identity file
    /// for `status` and `fetch`, which need --identity too.
    Request(super::diagnostics_logs::RequestArgs),
    /// Show the state of a log request at the peer it was made to: pending,
    /// approved (fetch it), denied and by whom, or expired.
    Status(super::diagnostics_logs::PeerRequestArgs),
    /// Download an approved log request and decrypt it into a
    /// node-log-export folder (node.log.gz, manifest.json, SHA256SUMS).
    Fetch(super::diagnostics_logs::FetchArgs),
    /// List peers' log requests to this node (its operator only).
    ///
    /// A node that writes log files approves its allowlisted peers' requests
    /// itself, writing each token map to .diagnostics/token-maps; this lists
    /// them with their state until they expire. Like approve and deny, it
    /// dials this node's peer listener with this node's network key, the
    /// only key these operator commands admit: whoever holds it acts as this
    /// node's operator.
    Pending,
    /// Approve a peer's log request by hand.
    ///
    /// A node that writes log files approves its allowlisted peers'
    /// requests itself; approve is for a node that logs to the journal only,
    /// or a release that predates automatic approval. It exports the
    /// request's window and filters from this node's logs with the
    /// redaction of `node log export` and shows its preview; after you type
    /// yes (or with the global --yes) it seals the bundle to the requester's
    /// key and hands it to this node, which serves it to that peer alone
    /// until the request expires. The token map goes to
    /// .diagnostics/token-maps, owner-readable only: keep it private;
    /// approve deletes maps older than 7 days there.
    Approve(super::diagnostics_logs::DecideArgs),
    /// Deny a peer's pending log request, or withdraw an approved bundle,
    /// fetched or not, whoever approved it: this node deletes it and the
    /// peer sees it denied.
    Deny(super::diagnostics_logs::DecideArgs),
    /// Dial a node's libp2p address and print what the node reports.
    ///
    /// Tests whether a node's libp2p listener can be reached from where
    /// qclient runs, e.g. to check port forwarding. It contacts only the
    /// given address, as a throwaway Ed25519 identity made for this dial
    /// alone: it reads no key and asks no local node. It completes the
    /// handshake the network uses (PQNoise sntrup761 and yamux over TCP, or
    /// QUIC v1 with sntrup761 TLS), checks the peer ID when --peer or a
    /// trailing /p2p/<peer-id> names one, asks the peer to identify itself
    /// and pings it once.
    ///
    /// Output: peer is the peer ID the handshake proved, and whether it
    /// matches the one named; connected the time to the finished handshake
    /// (and to the TCP connection); ping one round trip; agent and protocol
    /// the software and network version the peer announces; observed the
    /// address the peer sees this dial come from; listen the addresses the
    /// peer says it listens on, each public, private (unreachable from
    /// outside the peer's network) or - (a DNS name); protocols the
    /// protocols the peer supports, sorted.
    ///
    /// Failures name their cause: a refused connection (nothing listens on
    /// the port, or it is not forwarded), no answer (filtered by a
    /// firewall, or the host is down), a failed or stalled handshake (not a
    /// Quilibrium libp2p listener) and a peer ID mismatch.
    ///
    /// The peer sees the IP address you connect from. Run under torsocks
    /// (`torsocks qclient node diagnostics dial ...`) to dial through Tor:
    /// the peer then sees a Tor exit, which observed shows. Tor carries TCP
    /// only; a QUIC dial under torsocks fails.
    Dial(super::diagnostics_dial::DialArgs),
    /// Let a peer fetch this node's health report for a time.
    ///
    /// Sets diagnostics.healthReport.enabled and adds the peer to its
    /// allowedPeers, with the end of the grant in allowedUntil, in the
    /// default node config; every other line stays as written. It prints
    /// what the peer gets. The node reads this at start: restart it to apply
    /// the change. This command restarts nothing.
    Allow(super::diagnostics_grants::AllowArgs),
    /// Take a peer off the health report list (restart the node to apply).
    Revoke(super::diagnostics_grants::RevokeArgs),
    /// List the peers this node's config lets ask for its diagnostics.
    List,
}

#[derive(Debug, Args)]
pub struct ResolveArgs {
    /// The peer's peer ID (base58).
    pub peer: String,
    /// List every address the peer publishes, with its kind, reach and filter.
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Args)]
pub struct HealthArgs {
    /// The target node's peer ID (base58).
    #[arg(required_unless_present = "own", conflicts_with = "own")]
    pub peer: Option<String>,
    /// Ask this node itself.
    #[arg(long = "self")]
    pub own: bool,
    /// Dial this host:port instead of the stream address the target
    /// publishes (or, with --self, this node's stream listener).
    #[arg(long)]
    pub addr: Option<String>,
    /// Ask as the diagnostics identity in this file (`qclient diagnostics
    /// keygen`) instead of this node, contacting no local node; needs --addr.
    #[arg(long, value_name = "FILE", conflicts_with = "own")]
    pub identity: Option<std::path::PathBuf>,
}

pub async fn run(global: GlobalArgs, cmd: &DiagnosticsCommand) -> anyhow::Result<()> {
    match cmd {
        DiagnosticsCommand::Dial(args) => super::diagnostics_dial::run(args).await,
        DiagnosticsCommand::Health(args) => health(global, args).await,
        DiagnosticsCommand::Request(args) => super::diagnostics_logs::request(global, args).await,
        DiagnosticsCommand::Status(args) => super::diagnostics_logs::status(global, args).await,
        DiagnosticsCommand::Fetch(args) => super::diagnostics_logs::fetch(global, args).await,
        DiagnosticsCommand::Pending => super::diagnostics_logs::pending(global).await,
        DiagnosticsCommand::Approve(args) => super::diagnostics_logs::approve(global, args).await,
        DiagnosticsCommand::Deny(args) => super::diagnostics_logs::deny(global, args).await,
        DiagnosticsCommand::Resolve(args) => resolve(global, args).await,
        DiagnosticsCommand::Allow(args) => super::diagnostics_grants::allow(&global, args),
        DiagnosticsCommand::Revoke(args) => super::diagnostics_grants::revoke(&global, args),
        DiagnosticsCommand::List => super::diagnostics_grants::list(&global),
    }
}

async fn health(global: GlobalArgs, args: &HealthArgs) -> anyhow::Result<()> {
    let (requester, node) = super::diagnostics_logs::requester(global, args.identity.as_deref())?;
    let own = requester.peer;
    let (target, label) = match &args.peer {
        Some(peer) => {
            let target = parse_peer(peer)?;
            (target, diag::peer_tail(&target))
        }
        None => (own, "this node".to_string()),
    };
    let addr =
        super::diagnostics_logs::target_addr(node.as_ref(), &target, &own, args.addr.as_deref())
            .await?;
    let mut client = diag::connect_peer(&addr, &requester.key, target)
        .await
        .map_err(|e| anyhow::anyhow!("connect to {label} at {addr}: {}", error_chain(&*e)))?;
    match client.get_health_report(GetHealthReportRequest {}).await {
        Ok(report) => {
            print!("{}", render_report(&label, &report.into_inner()));
            Ok(())
        }
        Err(status) => {
            eprint!(
                "{}",
                render_refusal(&label, &status, &own.to_base58(), requester.whose)
            );
            anyhow::bail!("no health report from {label}")
        }
    }
}

/// How long one connect or read of this node's health report may take.
const HEALTH_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

type HealthClient =
    quil_types::proto::diagnostics::diagnostics_service_client::DiagnosticsServiceClient<
        tonic::transport::Channel,
    >;

/// How this node's own health conditions are read (the node manager each
/// refresh, a prover op before it signs, a shield before it proves and a
/// paced shield before each step): on the node's peer listener, as the node
/// itself, as `node diagnostics health --self` asks; the channel is kept
/// between reads.
#[derive(Clone)]
pub(crate) struct HealthSource {
    addr: String,
    key: std::sync::Arc<Vec<u8>>,
    peer: PeerId,
    client: std::sync::Arc<tokio::sync::Mutex<Option<HealthClient>>>,
}

impl HealthSource {
    /// This node's source, or why there is none.
    pub(crate) fn for_node(
        config: &quil_config::Config,
        km: &quil_keys::FileKeyManager,
    ) -> Result<Self, String> {
        let key = km
            .get_secret_key_bytes_by_id("q-prover-key")
            .map_err(|e| format!("no network key to ask this node with: {e}"))?;
        let peer = super::diagnostics_logs::falcon_peer(&key).map_err(|e| format!("{e:#}"))?;
        let addr = rpc::local_stream_addr(config).map_err(|e| format!("{e:#}"))?;
        Ok(Self {
            addr,
            key: std::sync::Arc::new(key),
            peer,
            client: std::sync::Arc::default(),
        })
    }

    /// The node's health conditions; `None` from a node that predates them
    /// (no conditions in its report, or no diagnostics service); an error
    /// naming why none could be read.
    pub(crate) async fn read(&self) -> Result<Option<HealthConditions>, String> {
        let mut slot = self.client.lock().await;
        if slot.is_none() {
            let connect = diag::connect_peer(&self.addr, &self.key, self.peer);
            match tokio::time::timeout(HEALTH_READ_TIMEOUT, connect).await {
                Ok(Ok(client)) => *slot = Some(client),
                Ok(Err(e)) => {
                    return Err(format!(
                        "connect to this node's peer listener: {}",
                        error_chain(&*e)
                    ))
                }
                Err(_) => return Err("connect to this node's peer listener: timed out".into()),
            }
        }
        let Some(client) = slot.as_mut() else {
            return Err("not connected".into());
        };
        let read = client.get_health_report(GetHealthReportRequest {});
        match tokio::time::timeout(HEALTH_READ_TIMEOUT, read).await {
            Ok(Ok(report)) => Ok(report.into_inner().health),
            Ok(Err(status)) if status.code() == tonic::Code::Unimplemented => Ok(None),
            Ok(Err(status)) => {
                *slot = None;
                Err(format!(
                    "health report: {}",
                    crate::util::status_text(&status)
                ))
            }
            Err(_) => {
                *slot = None;
                Err("health report: timed out".into())
            }
        }
    }
}

async fn resolve(global: GlobalArgs, args: &ResolveArgs) -> anyhow::Result<()> {
    let target = parse_peer(&args.peer)?;
    let node = super::diagnostics_logs::NodeSide::load(global).map_err(|e| {
        e.context(
            "resolve reads this node's peer info: run qclient where it finds this node's config",
        )
    })?;
    let label = diag::peer_tail(&target);
    let peers = super::diagnostics_logs::local_peer_info(&node, &label).await?;
    if args.all {
        print!("{}", render_addresses(&peers, &target, &label)?);
    } else {
        println!("{}", printable(&resolve_stream_addr(&peers, &target)?));
    }
    Ok(())
}

pub(super) fn parse_peer(peer: &str) -> anyhow::Result<PeerId> {
    PeerId::from_str(peer.trim()).map_err(|e| anyhow::anyhow!("{peer} is not a peer ID: {e}"))
}

pub(crate) fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text += &format!(" -> {cause}");
        source = cause.source();
    }
    text
}

/// The filter of a node's master reachability; a worker's is its shard's.
const MASTER_FILTER: [u8; 32] = [0xff; 32];

/// `target`'s entry in this node's peer info.
fn known_peer<'a>(peers: &'a [PeerInfo], target: &PeerId) -> anyhow::Result<&'a PeerInfo> {
    let id = target.to_bytes();
    peers.iter().find(|info| info.peer_id == id).ok_or_else(|| {
        anyhow::anyhow!(
            "this node has no peer info for {target} (it learns peers from their announcements)"
        )
    })
}

/// The `host:port` of the first stream address `target` publishes for its
/// master (the [`MASTER_FILTER`] reachability) in this node's peer info
/// that is not [`Reach::Private`]: a private one cannot be dialed from
/// outside the peer's network.
pub(crate) fn resolve_stream_addr(peers: &[PeerInfo], target: &PeerId) -> anyhow::Result<String> {
    let addrs: Vec<&String> = known_peer(peers, target)?
        .reachability
        .iter()
        .filter(|reachability| reachability.filter == MASTER_FILTER)
        .flat_map(|reachability| reachability.stream_multiaddrs.iter())
        .filter(|addr| !addr.is_empty())
        .collect();
    let Some(first) = addrs.first() else {
        anyhow::bail!("{target} publishes no stream address");
    };
    match addrs
        .iter()
        .find(|addr| address_reach(addr) != Reach::Private)
    {
        Some(addr) => rpc::grpc_multiaddr_to_host_port(addr),
        None => {
            let shown = rpc::grpc_multiaddr_to_host_port(first)
                .map_or_else(|_| printable(first), |a| printable(&a));
            anyhow::bail!(
                "{target} publishes only a private stream address ({shown}), unreachable from outside its \
                 network; ask its operator for a reachable host:port"
            )
        }
    }
}

/// Whether an address a peer publishes can be dialed from outside its
/// network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// A globally routable IP address (documentation ranges included).
    Public,
    /// A private, loopback, link-local, shared (CGNAT) or unspecified IP
    /// address.
    Private,
    /// A DNS name, or no IP address at all: it may be either.
    Unknown,
}

impl Reach {
    fn label(self) -> &'static str {
        match self {
            Reach::Public => "public",
            Reach::Private => "private",
            Reach::Unknown => "-",
        }
    }
}

/// The [`Reach`] of a multiaddr, from its first host component.
pub(crate) fn address_reach(multiaddr: &str) -> Reach {
    let parts: Vec<&str> = multiaddr.trim_matches('/').split('/').collect();
    for pair in parts.chunks(2) {
        match pair {
            ["ip4", host] => {
                return host
                    .parse::<Ipv4Addr>()
                    .map_or(Reach::Unknown, |ip| ip_reach(ip.into()))
            }
            ["ip6", host] => {
                return host
                    .parse::<Ipv6Addr>()
                    .map_or(Reach::Unknown, |ip| ip_reach(ip.into()))
            }
            ["dns" | "dns4" | "dns6" | "dnsaddr", _] => return Reach::Unknown,
            _ => {}
        }
    }
    Reach::Unknown
}

fn ip_reach(ip: IpAddr) -> Reach {
    match ip_class(ip) {
        IpClass::Public => Reach::Public,
        IpClass::Private | IpClass::Shared | IpClass::Local => Reach::Private,
    }
}

/// [`resolve_stream_addr`] for a command that also takes `--addr`.
pub(crate) fn published_stream_addr(peers: &[PeerInfo], target: &PeerId) -> anyhow::Result<String> {
    resolve_stream_addr(peers, target).map_err(|e| anyhow::anyhow!("{e}; pass --addr host:port"))
}

/// Every address `target` publishes in this node's peer info, in its
/// announced order: a summary line with the count of private ones, then one
/// line per address with its kind, `host:port` (`-` when it has none),
/// [`Reach`], multiaddr and filter. The addresses are the peer's text,
/// printed without control characters.
pub(crate) fn render_addresses(
    peers: &[PeerInfo],
    target: &PeerId,
    label: &str,
) -> anyhow::Result<String> {
    let mut rows = Vec::new();
    for reachability in &known_peer(peers, target)?.reachability {
        let filter = match reachability.filter.as_slice() {
            filter if filter == MASTER_FILTER => "master".to_string(),
            [] => "-".to_string(),
            filter => hex::encode(filter),
        };
        for (kind, addrs) in [
            ("stream", &reachability.stream_multiaddrs),
            ("pubsub", &reachability.pubsub_multiaddrs),
        ] {
            for addr in addrs.iter().filter(|addr| !addr.is_empty()) {
                let host_port = rpc::grpc_multiaddr_to_host_port(addr)
                    .map_or_else(|_| "-".to_string(), |a| printable(&a));
                let reach = address_reach(addr).label().to_string();
                rows.push([
                    kind.to_string(),
                    host_port,
                    reach,
                    printable(addr),
                    filter.clone(),
                ]);
            }
        }
    }
    anyhow::ensure!(!rows.is_empty(), "{target} publishes no addresses");
    let private = rows
        .iter()
        .filter(|row| row[2] == Reach::Private.label())
        .count();
    let header = ["KIND", "ADDRESS", "REACH", "MULTIADDR", "FILTER"].map(String::from);
    let mut widths = header.clone().map(|title| title.len());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut out = format!(
        "Addresses {label} publishes in this node's peer info: {} ({private} private).\n",
        rows.len()
    );
    for cells in std::iter::once(&header).chain(&rows) {
        let [kind, host_port, reach, multiaddr, filter] = cells;
        let [kind_width, host_port_width, reach_width, multiaddr_width, _] = widths;
        let _ = writeln!(
            out,
            "{kind:<kind_width$}  {host_port:<host_port_width$}  {reach:<reach_width$}  {multiaddr:<multiaddr_width$}  {filter}"
        );
    }
    Ok(out)
}

fn release(report: &HealthReport) -> String {
    release_text(&report.version, report.patch, report.subpatch)
}

/// `version.patch[.subpatch]`, or `unknown` without 3 version bytes.
fn release_text(version: &[u8], patch: u32, subpatch: u32) -> String {
    if version.len() != 3 {
        return "unknown".into();
    }
    let mut release = format!("{}.{patch}", quil_config::format_version(version));
    if subpatch > 0 {
        release += &format!(".{subpatch}");
    }
    release
}

/// A build as the BUILD column gives it: its release and the first 4 bytes
/// of its source commit, `+dirty` appended when tracked files differed
/// from it, the commit left out when the build read none.
fn worker_build(build: &WorkerBuild) -> String {
    let release = release_text(&build.version, build.patch, build.subpatch);
    match build.commit.as_slice() {
        [] => release,
        id => {
            let dirty = if build.dirty { "+dirty" } else { "" };
            format!("{release} {}{dirty}", hex::encode(&id[..id.len().min(4)]))
        }
    }
}

/// The report's own build as the BUILD column gives it.
fn node_build(report: &HealthReport) -> String {
    worker_build(&WorkerBuild {
        version: report.version.clone(),
        patch: report.patch,
        subpatch: report.subpatch,
        commit: report.build_commit.clone().unwrap_or_default(),
        dirty: report.build_dirty,
    })
}

/// A worker's BUILD cell: the build it reports, the node's (`node`) when
/// it reports that one, `withheld` when the grant does not share it
/// (`withheld`), `unknown` when the report names none.
fn build_cell(worker: &WorkerHealth, node: &str, withheld: bool) -> String {
    match (&worker.build, worker.build_is_node) {
        (Some(build), _) => worker_build(build),
        (None, true) => node.into(),
        (None, false) if withheld => "withheld".into(),
        (None, false) => "unknown".into(),
    }
}

/// The age of `at` at the time of the report.
fn age(at: u64, now: u64) -> &'static str {
    match at {
        0 => "unobserved",
        at if now.saturating_sub(at) >= 60_000 => ">60s",
        _ => "<60s",
    }
}

fn optional(value: Option<u64>) -> String {
    value.map_or_else(|| "-".into(), |value| value.to_string())
}

fn phase(worker: &WorkerHealth, now: u64) -> String {
    let Ok(phase) = Phase::try_from(worker.phase) else {
        return "unrecognized".into();
    };
    if phase == Phase::Unspecified {
        return "unobserved".into();
    }
    // The registry's view: a joining worker may run no engine to observe.
    if phase == Phase::Joining {
        return "joining".into();
    }
    if now.saturating_sub(worker.observed_unix_ms) > diag::STALE_AFTER_MS {
        return "stale".into();
    }
    execution_label(diag::phase_name(phase)).into()
}

fn recovery(worker: &WorkerHealth, now: u64) -> String {
    let phase = RecoveryPhase::try_from(worker.recovery_phase)
        .map_or("unrecognized", diag::recovery_phase_name);
    if worker.recovery_phase == RecoveryPhase::None as i32 && worker.recovery_attempts == 0 {
        return "-".into();
    }
    let mut text = format!(
        "{phase} {}, attempts {}",
        age(worker.recovery_phase_since_unix_ms, now),
        worker.recovery_attempts
    );
    if worker.recovery_consecutive_failures > 0 {
        text += &format!(
            " ({} failing in a row)",
            worker.recovery_consecutive_failures
        );
    }
    let name = |class: i32| {
        RecoveryFailure::try_from(class).map_or("unrecognized", diag::recovery_failure_name)
    };
    if !worker.recovery_failures.is_empty() {
        let failures: Vec<String> = worker
            .recovery_failures
            .iter()
            .map(|f| format!("{}:{}", name(f.class), f.count))
            .collect();
        text += &format!(", failed {}", failures.join(" "));
    }
    if worker.last_failure != RecoveryFailure::None as i32 {
        text += &format!(
            ", last failure {} {}",
            name(worker.last_failure),
            age(worker.last_failure_unix_ms, now)
        );
    }
    if worker.longest_permit_wait_ms > 0 {
        text += &format!(
            ", longest turn wait {}s",
            worker.longest_permit_wait_ms / 1000
        );
    }
    text
}

const COLUMNS: [(&str, bool); 12] = [
    ("CORE", true),
    ("ALLOC", false),
    ("PHASE", false),
    ("REASON", false),
    ("LOCAL", true),
    ("COMMITTEE", true),
    ("GEN", false),
    ("ADVANCE", false),
    ("SEAL", false),
    ("BUILD", false),
    ("FILTER", false),
    ("RECOVERY", false),
];

/// What a joining worker awaits: its confirm epoch, or once confirmed the
/// frame it activates at.
fn join_reason(worker: &WorkerHealth) -> Option<String> {
    match (worker.join_confirm_epoch, worker.activation_frame) {
        (Some(epoch), _) => Some(format!("awaiting join confirmation (epoch {epoch})")),
        (None, Some(frame)) => Some(format!("awaiting activation at frame {frame}")),
        (None, None) => None,
    }
}

fn row(worker: &WorkerHealth, now: u64, node: &str, build_withheld: bool) -> [String; 12] {
    let blocker = Blocker::try_from(worker.blocker).map_or("unrecognized", diag::blocker_text);
    let waiting = worker.phase == Phase::Waiting as i32;
    let mut reason = match (join_reason(worker), worker.awaited_frame) {
        (Some(join), _) if worker.phase == Phase::Joining as i32 => join,
        _ if blocker.is_empty() => "-".into(),
        // Refused only its committee seat, which committed GLOBAL state grants.
        (_, Some(frame))
            if waiting && worker.blocker == Blocker::CommitteeAdmissionUnavailable as i32 =>
        {
            format!("awaiting a committee seat (by frame {frame})")
        }
        (_, Some(frame)) if waiting => format!("{blocker} (by frame {frame})"),
        _ => blocker.into(),
    };
    // Above the configured count: the phase stays the engine's.
    if worker.draining {
        reason = if reason == "-" {
            "draining".into()
        } else {
            format!("draining; {reason}")
        };
    }
    let seal = worker.seal_generation.map_or_else(
        || "-".into(),
        |generation| {
            if worker.seal_recorded_unix_ms > 0 {
                format!("g{generation} recorded")
            } else {
                format!("g{generation} awaiting GLOBAL")
            }
        },
    );
    [
        worker.core_id.to_string(),
        if worker.allocated { "yes" } else { "no" }.into(),
        phase(worker, now),
        reason,
        optional(worker.materialized_frame),
        optional(worker.committee_head_frame),
        worker
            .committed_generation
            .map_or_else(|| "-".into(), |generation| format!("g{generation}")),
        age(worker.last_advance_unix_ms, now).into(),
        seal,
        build_cell(worker, node, build_withheld),
        if worker.filter.is_empty() {
            "-".into()
        } else {
            hex::encode(&worker.filter)
        },
        recovery(worker, now),
    ]
}

/// The health report's store I/O line; `None` from nodes that predate it.
fn store_io_line(io: Option<&StoreIoHealth>) -> Option<String> {
    let io = io?;
    let figures = store_io_figures(io);
    Some(match io.verdict() {
        StoreIoVerdict::Slow => {
            let slow = match io.slow_secs {
                secs @ 0..=119 => format!("{secs}s"),
                secs @ 120..=7199 => format!("{}m", secs / 60),
                secs => format!("{}h", secs / 3600),
            };
            let what = match health_cause(io) {
                SlowCause::Disk => {
                    "this node's disk is the cause: check TRIM, the disk's health \
                     and other I/O load."
                }
                SlowCause::Load => {
                    "the disk responds normally: check this node's load (CPU, \
                     memory pressure, compaction)."
                }
                SlowCause::Unknown => {
                    "the disk is not ruled out: check TRIM, the disk's health, then \
                     this node's load (CPU, memory pressure, compaction)."
                }
            };
            match store_io_recovering(io) {
                Some(recovering) => {
                    format!(
                        "Store I/O: slow for {slow}, {recovering} (last slow: {figures}); {what}"
                    )
                }
                None => format!("Store I/O: slow for {slow} ({figures}); {what}"),
            }
        }
        StoreIoVerdict::Ok => format!("Store I/O: ok ({figures})."),
        _ => "Store I/O: not measured.".to_string(),
    })
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
}

/// A span of `ms` milliseconds, coarsely: `45s`, `12m`, `5h`, `3d`.
fn span(ms: u64) -> String {
    match ms / 1000 {
        secs @ 0..=119 => format!("{secs}s"),
        secs @ 120..=7_199 => format!("{}m", secs / 60),
        secs @ 7_200..=172_799 => format!("{}h", secs / 3600),
        secs => format!("{}d", secs / 86_400),
    }
}

/// The health report's store space line at the report's time `now`;
/// `None` from nodes that predate it. It says so when the labels' disk has
/// less free space than the last refusal of room for labels needed.
fn store_space_line(space: Option<&StoreSpace>, now: u64) -> Option<String> {
    let space = space?;
    let disk = |total: u64, free: u64| match total {
        0 => "unread".to_string(),
        _ => format!("{} free of {}", gib(free), gib(total)),
    };
    let master = disk(space.total_bytes, space.free_bytes);
    let mut parts = vec![format!("disk {master}")];
    if let Some(bytes) = space.store_bytes {
        parts.push(format!("stores {}", gib(bytes)));
    }
    let labels_disk = space.label_total_bytes.zip(space.label_free_bytes);
    match (space.label_bytes, labels_disk) {
        (Some(kept), Some((total, free))) => parts.push(format!(
            "storage labels {} on another disk, {}",
            gib(kept),
            disk(total, free)
        )),
        (Some(kept), None) => parts.push(format!("storage labels {}", gib(kept))),
        (None, _) => {}
    }
    let mut line = format!("Store space: {}.", parts.join("; "));
    if space.snapshot_refusals > 0 {
        let last = match space.last_refusal_unix_ms {
            0 => String::new(),
            at => format!(", the last {} ago", span(now.saturating_sub(at))),
        };
        let _ = write!(
            line,
            " Storage labels refused disk space at a snapshot {} times since this node \
             started{last}.",
            space.snapshot_refusals
        );
    }
    let (total, free) = labels_disk.unwrap_or((space.total_bytes, space.free_bytes));
    let needed = space.last_refusal_needed_bytes;
    if total > 0 && needed > free {
        let _ = write!(
            line,
            " Free space is under the {} the last refusal needed: free disk space on \
             this node or give its storage labels a larger disk.",
            gib(needed)
        );
    }
    Some(line)
}

/// A Mac's model as its hw.model reads (`MacBookPro18,3`); `None` from
/// other machines.
fn mac_model_text(machine: &Machine) -> Option<String> {
    let (major, minor) = (machine.mac_major, machine.mac_minor);
    let name = match MacFamily::try_from(machine.mac_family) {
        Ok(MacFamily::Unspecified) => return None,
        Ok(MacFamily::MacbookPro) => "MacBookPro",
        Ok(MacFamily::MacbookAir) => "MacBookAir",
        Ok(MacFamily::MacMini) => "Macmini",
        Ok(MacFamily::MacStudio) => "MacStudio",
        Ok(MacFamily::MacPro) => "MacPro",
        Ok(MacFamily::Imac) => "iMac",
        Ok(MacFamily::Mac) => "Mac",
        Ok(MacFamily::Unknown) | Err(_) => return Some(format!("a Mac model {major},{minor}")),
    };
    Some(format!("{name}{major},{minor}"))
}

/// The CPU's vendor and numbers; `None` where the node read none.
fn cpu_text(machine: &Machine) -> Option<String> {
    let (family, model, stepping) = (machine.cpu_family, machine.cpu_model, machine.cpu_stepping);
    let x86 =
        |vendor: &str| format!("{vendor} CPU family {family} model {model} stepping {stepping}");
    Some(match CpuVendor::try_from(machine.cpu_vendor) {
        Ok(CpuVendor::Unspecified) => return None,
        Ok(CpuVendor::Intel) => x86("Intel"),
        Ok(CpuVendor::Amd) => x86("AMD"),
        Ok(CpuVendor::Apple) if family == 0x61 => {
            format!("Apple CPU part {model:#x} variant and revision {stepping:#x}")
        }
        Ok(CpuVendor::Apple) => format!("Apple CPU family {family:#010x} subfamily {model}"),
        Ok(CpuVendor::ArmOther) => format!(
            "ARM CPU implementer {family:#x} part {model:#x} variant and revision {stepping:#x}"
        ),
        Ok(CpuVendor::Unknown) | Err(_) => x86("an unknown vendor's"),
    })
}

/// The health report's machine line; `None` from nodes that predate it or
/// know nothing of their machine.
fn machine_line(machine: Option<&Machine>) -> Option<String> {
    let machine = machine?;
    let mut parts = Vec::new();
    parts.extend(mac_model_text(machine));
    parts.extend(cpu_text(machine));
    if let (Some(performance), Some(efficiency)) =
        (machine.performance_cores, machine.efficiency_cores)
    {
        parts.push(format!(
            "{performance} performance and {efficiency} efficiency cores"
        ));
    }
    if machine.cpus > 0 {
        parts.push(format!("{} CPUs for the node", machine.cpus));
    }
    if let Some(events) = machine.throttle_events {
        parts.push(format!("CPU throttled for heat {events} times since boot"));
    }
    (!parts.is_empty()).then(|| format!("Machine: {}.", parts.join("; ")))
}

/// The report of `target` as plain text: a summary line, then one line per
/// worker.
/// The node's health conditions, one `[HH:MM:SS UTC] <LEVEL> <text>` line
/// each with its scope and next check under it, and the kinds it judged
/// without fresh observations; it says when the grant does not share them
/// (`withheld`) or the node predates them.
fn health_lines(health: Option<&HealthConditions>, withheld: bool) -> String {
    use quil_rpc::health_conditions as hc;
    let Some(health) = health else {
        return match withheld {
            true => "Health conditions: withheld from this grant.\n",
            false => "Health conditions: not reported by this node version.\n",
        }
        .into();
    };
    let mut out = String::new();
    for c in &health.conditions {
        let level = match ConditionSeverity::try_from(c.severity) {
            Ok(ConditionSeverity::Error) => "ERROR",
            Ok(ConditionSeverity::Info) => "INFO",
            _ => "WARN",
        };
        let seconds = c.since_unix_ms / 1000;
        let _ = writeln!(
            out,
            "[{:02}:{:02}:{:02} UTC] {level} {}",
            seconds / 3600 % 24,
            seconds / 60 % 60,
            seconds % 60,
            hc::notice_text(c)
        );
        let _ = writeln!(
            out,
            "  Scope: {}; next: {}.",
            hc::scope_label(c.scope),
            hc::action_text(c.action)
        );
        if let Some(memory) = &c.host_memory {
            let _ = writeln!(out, "  Memory: {}.", hc::host_memory_figures(memory));
        }
    }
    let unobserved: Vec<&str> = health
        .sources
        .iter()
        .filter(|s| s.observed_unix_ms == 0)
        .map(|s| hc::kind_label(s.kind))
        .collect();
    if !unobserved.is_empty() {
        let _ = writeln!(
            out,
            "Not judged, no fresh observations: {}.",
            unobserved.join(", ")
        );
    }
    out
}

/// The report's source commit, its first 4 bytes: `commit 0123abcd`,
/// `+dirty` appended when tracked files differed from it; `commit unknown`
/// when the node's build could not read one, `commit withheld` when the
/// grant does not share it (`withheld`), `commit not reported` from nodes
/// that predate the field.
fn commit_label(report: &HealthReport, withheld: bool) -> String {
    match report.build_commit.as_deref() {
        None if withheld => "commit withheld".to_string(),
        None => "commit not reported".to_string(),
        Some([]) => "commit unknown".to_string(),
        Some(id) => {
            let dirty = if report.build_dirty { "+dirty" } else { "" };
            format!("commit {}{dirty}", hex::encode(&id[..id.len().min(4)]))
        }
    }
}

/// The field groups the node withheld from this report by its grant's
/// consent level; none from the node's own request, or from nodes that
/// do not say the level.
fn withheld_groups(report: &HealthReport) -> Vec<&'static str> {
    report.consent_level.map_or_else(Vec::new, |level| {
        super::diagnostics_grants::groups_withheld(level, report.consent_levels)
    })
}

pub(crate) fn render_report(target: &str, report: &HealthReport) -> String {
    let withheld = withheld_groups(report);
    let withholds = |group: &str| withheld.contains(&group);
    let mut out = String::new();
    let build = report
        .build_fingerprint
        .get(..4)
        .map_or_else(|| "unknown".into(), hex::encode);
    let omitted = match report.omitted_workers {
        0 => String::new(),
        n => format!(", {n} more not sent (report size bound)"),
    };
    // Against the configured count, from nodes that report it.
    let configured = match (
        report.worker_capacity,
        report.workers.iter().filter(|w| w.draining).count(),
    ) {
        (0, _) => String::new(),
        (count, 0) => format!(" of {count} configured"),
        (count, draining) => format!(" of {count} configured, {draining} draining"),
    };
    // A node that executes GLOBAL frames itself (an archive) says how far
    // its execution trails the head.
    let executed = match report.last_executed_global_frame {
        Some(frame) => format!(
            ", executed {frame} ({} behind)",
            report.global_head_frame.saturating_sub(frame)
        ),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "Health report of {target}: release {}, build {build}, {}, GLOBAL head frame {}{executed}; {} workers{configured}{omitted}.",
        release(report),
        commit_label(report, withholds("source commit")),
        report.global_head_frame,
        report.workers.len()
    );
    // What the grant does not share, and who can change that.
    if let Some(groups) = super::diagnostics_grants::groups_text(&withheld) {
        let _ = writeln!(
            out,
            "{target} shares no {groups} with this grant until its operator allows this peer again."
        );
    }
    // A verdict the node also reports as a condition prints once, there.
    let has_condition = |kind: ConditionKind| {
        report
            .health
            .as_ref()
            .is_some_and(|h| h.conditions.iter().any(|c| c.kind == kind as i32))
    };
    if report.master_store_write_failed && !has_condition(ConditionKind::MasterStoreWriteFailed) {
        let _ = writeln!(out, "{MASTER_STORE_WRITE_FAILED}");
    }
    if !has_condition(ConditionKind::StoreIoSlow) {
        if let Some(line) = store_io_line(report.store_io.as_ref()) {
            let _ = writeln!(out, "{line}");
        }
    }
    if let Some(line) = store_space_line(report.store_space.as_ref(), report.generated_unix_ms) {
        let _ = writeln!(out, "{line}");
    }
    if let Some(line) = machine_line(report.machine.as_ref()) {
        let _ = writeln!(out, "{line}");
    }
    out += &health_lines(report.health.as_ref(), withholds("health conditions"));
    if report.workers.is_empty() {
        let _ = writeln!(out, "No data workers reported.");
        return out;
    }
    let node = node_build(report);
    let build_withheld = withholds("worker build");
    let rows: Vec<[String; 12]> = report
        .workers
        .iter()
        .map(|w| row(w, report.generated_unix_ms, &node, build_withheld))
        .collect();
    let mut widths = COLUMNS.map(|(title, _)| title.len());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.len());
        }
    }
    let header = COLUMNS.map(|(title, _)| title.to_string());
    for cells in std::iter::once(&header).chain(&rows) {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            let (width, right) = (widths[index], COLUMNS[index].1);
            match (index + 1 == COLUMNS.len(), right) {
                (true, _) => line += cell,
                (false, true) => line += &format!("{cell:>width$}  "),
                (false, false) => line += &format!("{cell:<width$}  "),
            }
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }
    out
}

/// Longest status message shown from a target.
const MAX_MESSAGE_CHARS: usize = 200;

/// A target's status message without control characters (it is remote
/// text printed to a terminal), at most [`MAX_MESSAGE_CHARS`] long.
pub(crate) fn printable(message: &str) -> String {
    let mut text: String = message
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MESSAGE_CHARS + 1)
        .collect();
    if text.chars().count() > MAX_MESSAGE_CHARS {
        text = text.chars().take(MAX_MESSAGE_CHARS).collect::<String>() + "…";
    }
    text
}

/// Why `target` did not send a report, and what would change that.
pub(crate) fn render_refusal(
    target: &str,
    status: &tonic::Status,
    own: &str,
    whose: &str,
) -> String {
    let message = printable(status.message());
    match status.code() {
        tonic::Code::PermissionDenied => format!(
            "{target} refused the health report ({message}).\n\
             Its operator serves it only to peers listed in that node's config:\n  \
             diagnostics:\n    healthReport:\n      enabled: true\n      allowedPeers:\n        - {own}\n\
             and a restart of that node. {own} is {whose} peer ID.\n"
        ),
        tonic::Code::ResourceExhausted => format!(
            "{target} refused the health report: {message}.\n\
             It serves each peer once per diagnostics.healthReport.minIntervalSecs (60 by default); retry after that.\n"
        ),
        tonic::Code::Unimplemented => format!("{target} does not serve health reports: its release predates them.\n"),
        code => format!("{target} did not answer the health report request: {code:?}: {message}\n"),
    }
}

/// For tests: a node's peer listener serving its health report only to
/// the node itself, as the node does, on its own runtime and thread so
/// stopping it closes every connection as a node restart does.
#[cfg(test)]
pub(crate) mod fake_listener {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use quil_rpc::peer_auth_middleware::AuthenticatedPeer;
    use quil_types::proto::diagnostics::diagnostics_service_server::{
        DiagnosticsService, DiagnosticsServiceServer,
    };
    use quil_types::proto::diagnostics::{GetHealthReportRequest, HealthConditions, HealthReport};
    use tonic::{Request, Response, Status};

    struct Node {
        own: quil_p2p::PeerId,
        health: HealthConditions,
        reads: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl DiagnosticsService for Node {
        async fn get_health_report(
            &self,
            request: Request<GetHealthReportRequest>,
        ) -> Result<Response<HealthReport>, Status> {
            let caller = request.extensions().get::<AuthenticatedPeer>();
            if caller.map(|auth| auth.peer_id) != Some(self.own) {
                return Err(Status::permission_denied("not this node"));
            }
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(Response::new(HealthReport {
                health: Some(self.health.clone()),
                ..Default::default()
            }))
        }
    }

    pub(crate) struct FakeListener {
        pub addr: String,
        /// Reports served to the node itself.
        pub reads: Arc<AtomicUsize>,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl FakeListener {
        /// Listen on `addr` (port 0 for any) as the holder of `key`.
        pub(crate) fn start(addr: &str, key: Vec<u8>, health: HealthConditions) -> Self {
            let listener = std::net::TcpListener::bind(addr).unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let reads = Arc::new(AtomicUsize::new(0));
            let node = Node {
                own: super::super::diagnostics_logs::falcon_peer(&key).unwrap(),
                health,
                reads: reads.clone(),
            };
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let thread = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                    tokio::spawn(async move {
                        while let Ok((tcp, _)) = listener.accept().await {
                            let (tx, key) = (tx.clone(), key.clone());
                            tokio::spawn(async move {
                                if let Ok(stream) =
                                    quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &key).await
                                {
                                    let _ = tx.send(Ok::<_, std::io::Error>(stream));
                                }
                            });
                        }
                    });
                    tokio::spawn(
                        tonic::transport::Server::builder()
                            .add_service(tonic::service::interceptor::InterceptedService::new(
                                DiagnosticsServiceServer::new(node),
                                quil_rpc::peer_auth_middleware::peer_auth_interceptor,
                            ))
                            .serve_with_incoming(futures::stream::unfold(
                                rx,
                                |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
                            )),
                    );
                    let _ = stopped.await;
                });
                // Dropping the runtime drops every task: the listener and
                // each connection close.
                drop(runtime);
            });
            Self {
                addr,
                reads,
                stop: Some(stop),
                thread: Some(thread),
            }
        }
    }

    impl Drop for FakeListener {
        fn drop(&mut self) {
            drop(self.stop.take());
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_rpc::health_conditions::store_io_scope;
    use quil_types::proto::diagnostics::{FailureCount, StoreIoReason};
    use quil_types::proto::node::Reachability;

    const NOW: u64 = 1_000_000_000;

    fn report(workers: Vec<WorkerHealth>, omitted_workers: u32) -> HealthReport {
        HealthReport {
            schema: 1,
            version: vec![2, 1, 0],
            patch: 25,
            subpatch: 88,
            build_fingerprint: vec![0xab; 32],
            global_head_frame: 90_001,
            generated_unix_ms: NOW,
            workers,
            omitted_workers,
            master_store_write_failed: false,
            health: Some(HealthConditions::default()),
            worker_capacity: 0,
            store_io: None,
            store_space: None,
            machine: None,
            build_commit: None,
            build_dirty: false,
            consent_level: None,
            consent_levels: 0,
            last_executed_global_frame: None,
        }
    }

    /// A node that executes GLOBAL frames says its executed frame and how
    /// far it trails the head; one that executes none says neither.
    #[test]
    fn a_report_shows_the_executed_global_frame_and_its_gap() {
        let archive = HealthReport {
            last_executed_global_frame: Some(89_960),
            ..report(Vec::new(), 0)
        };
        let text = render_report("…Ab12cd", &archive);
        assert!(
            text.contains(", GLOBAL head frame 90001, executed 89960 (41 behind); 0 workers."),
            "EXECUTED-SHOWN: the head, the executed frame and their gap: {text}"
        );
        let regular = render_report("…Ab12cd", &report(Vec::new(), 0));
        assert!(
            regular.contains(", GLOBAL head frame 90001; 0 workers.")
                && !regular.contains("executed"),
            "EXECUTED-ABSENT: {regular}"
        );
    }

    fn two_workers() -> Vec<WorkerHealth> {
        let mut serving = WorkerHealth {
            core_id: 1,
            filter: vec![0xa1; 32],
            allocated: true,
            observed_unix_ms: NOW - 1_000,
            materialized_frame: Some(1_204),
            last_advance_unix_ms: NOW - 5_000,
            committee_head_frame: Some(1_204),
            committed_generation: Some(7),
            recovery_phase_since_unix_ms: NOW - 600_000,
            recovery_attempts: 1,
            last_success_unix_ms: NOW - 600_000,
            build_is_node: true,
            ..Default::default()
        };
        serving.set_phase(Phase::Serving);
        serving.set_recovery_phase(RecoveryPhase::Idle);
        let mut blocked = WorkerHealth {
            core_id: 12,
            filter: vec![0xb2; 32],
            allocated: true,
            observed_unix_ms: NOW - 2_000,
            materialized_frame: Some(1_180),
            last_advance_unix_ms: NOW - 900_000,
            committee_head_frame: Some(1_204),
            committed_generation: Some(7),
            recovery_phase_since_unix_ms: NOW - 120_000,
            recovery_attempts: 5,
            recovery_consecutive_failures: 2,
            recovery_failures: vec![
                FailureCount {
                    class: RecoveryFailure::Connect as i32,
                    count: 2,
                },
                FailureCount {
                    class: RecoveryFailure::ArchiveState as i32,
                    count: 1,
                },
            ],
            last_failure_unix_ms: NOW - 30_000,
            longest_permit_wait_ms: 95_000,
            seal_generation: Some(6),
            ..Default::default()
        };
        blocked.set_phase(Phase::Blocked);
        blocked.set_blocker(Blocker::StateUnavailable);
        blocked.set_recovery_phase(RecoveryPhase::InstallingLeaves);
        blocked.set_last_failure(RecoveryFailure::Connect);
        vec![serving, blocked]
    }

    #[test]
    fn a_report_renders_one_line_per_worker() {
        let text = render_report("…Ab12cd", &report(two_workers(), 0));
        let a1 = "a1".repeat(32);
        let b2 = "b2".repeat(32);
        assert_eq!(text, format!("\
Health report of …Ab12cd: release 2.1.0.25.88, build abababab, commit not reported, GLOBAL head frame 90001; 2 workers.
CORE  ALLOC  PHASE    REASON             LOCAL  COMMITTEE  GEN  ADVANCE  SEAL                BUILD        FILTER                                                            RECOVERY
   1  yes    serve    -                   1204       1204  g7   <60s     -                   2.1.0.25.88  {a1}  idle >60s, attempts 1
  12  yes    blocked  state unavailable   1180       1204  g7   >60s     g6 awaiting GLOBAL  unknown      {b2}  installing_leaves >60s, attempts 5 (2 failing in a row), failed connect:2 archive_state:1, last failure connect <60s, longest turn wait 95s
"));
    }

    #[test]
    fn stale_unobserved_and_unallocated_workers_say_so() {
        let mut stale = two_workers().remove(0);
        stale.observed_unix_ms = NOW - 31_000;
        let unallocated = WorkerHealth {
            core_id: 3,
            ..Default::default()
        };
        let text = render_report("this node", &report(vec![stale, unallocated], 4));
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].ends_with("; 2 workers, 4 more not sent (report size bound)."),
            "{}",
            lines[0]
        );
        assert!(lines[2].contains(" stale "), "{}", lines[2]);
        assert_eq!(lines[3], "   3  no     unobserved  -           -          -  -    unobserved  -     unknown      -                                                                 -");
    }

    /// A joining worker says what it awaits instead of reading as
    /// unobserved or blocked; its recovery stays in its column.
    #[test]
    fn a_joining_worker_names_its_confirm_epoch_or_activation_frame() {
        let mut unconfirmed = WorkerHealth {
            core_id: 4,
            filter: vec![0xc3; 32],
            allocated: true,
            join_confirm_epoch: Some(1_276),
            activation_frame: Some(919_440),
            ..Default::default()
        };
        unconfirmed.set_phase(Phase::Joining);
        let mut activating = two_workers().remove(1);
        activating.set_phase(Phase::Joining);
        activating.set_blocker(Blocker::ConsensusStartupUnavailable);
        activating.activation_frame = Some(918_720);
        let text = render_report("this node", &report(vec![unconfirmed, activating], 0));
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[2].starts_with("   4  yes    joining  awaiting join confirmation (epoch 1276)  "),
            "{}",
            lines[2]
        );
        assert!(
            lines[3].starts_with("  12  yes    joining  awaiting activation at frame 918720      "),
            "{}",
            lines[3]
        );
        assert!(
            lines[3].ends_with(
                "installing_leaves >60s, attempts 5 (2 failing in a row), failed connect:2 \
            archive_state:1, last failure connect <60s, longest turn wait 95s"
            ),
            "{}",
            lines[3]
        );

        let mut seat = two_workers().remove(1);
        seat.set_phase(Phase::Waiting);
        seat.set_blocker(Blocker::CommitteeAdmissionUnavailable);
        seat.awaited_frame = Some(919_440);
        let text = render_report("this node", &report(vec![seat], 0));
        assert!(
            text.lines()
                .nth(2)
                .unwrap()
                .starts_with("  12  yes    wait   awaiting a committee seat (by frame 919440)  "),
            "{text}"
        );
    }

    /// A node running more workers than configured names the count and its
    /// draining workers; their phase stays the engine's.
    #[test]
    fn draining_workers_are_counted_against_the_configured_count() {
        let mut workers = two_workers();
        workers[1].draining = true;
        let mut with_count = report(workers, 0);
        with_count.worker_capacity = 1;
        let text = render_report("…Ab12cd", &with_count);
        assert!(
            text.starts_with(
                "Health report of …Ab12cd: release 2.1.0.25.88, build abababab, commit not reported, GLOBAL head frame \
            90001; 2 workers of 1 configured, 1 draining.\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("  blocked  draining; state unavailable"),
            "{text}"
        );
        let older = render_report("…Ab12cd", &report(two_workers(), 0));
        assert!(
            older.contains("; 2 workers.\n") && !older.contains("draining"),
            "{older}"
        );
    }

    /// The node's conditions print as notice lines with their scope and
    /// next check, kinds without fresh observations are named, and a node
    /// that predates conditions says so.
    #[test]
    fn the_node_conditions_print_as_notice_lines() {
        use quil_types::proto::diagnostics::{
            ConditionAction, ConditionKind, ConditionScope, ConditionSource, HealthCondition,
        };
        let mut with = report(Vec::new(), 0);
        with.health = Some(HealthConditions {
            conditions: vec![HealthCondition {
                kind: ConditionKind::GlobalAppFramesUnchanged as i32,
                severity: ConditionSeverity::Warning as i32,
                scope: ConditionScope::Network as i32,
                action: ConditionAction::CheckGlobalInclusion as i32,
                since_unix_ms: 3_723_000,
                affected: 2,
                tracked: 9,
                threshold: 60,
                ..Default::default()
            }],
            sources: vec![
                ConditionSource {
                    kind: ConditionKind::GlobalAppFramesUnchanged as i32,
                    observed_unix_ms: 3_723_000,
                    tracked: 9,
                },
                ConditionSource {
                    kind: ConditionKind::PeerAppFramesUnchanged as i32,
                    observed_unix_ms: 0,
                    tracked: 0,
                },
            ],
        });
        let text = render_report("this node", &with);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[1], "[01:02:03 UTC] WARN Global app frames unchanged >60s: 2/9 tracked shards.",
            "{text}"
        );
        assert!(
            lines[2].starts_with("  Scope: the network; next: check GLOBAL's inclusion"),
            "{text}"
        );
        assert_eq!(
            lines[3], "Not judged, no fresh observations: peer_app_frames_unchanged.",
            "{text}"
        );
        with.health = None;
        assert_eq!(
            render_report("this node", &with).lines().nth(1),
            Some("Health conditions: not reported by this node version.")
        );
    }

    /// Low host memory prints its notice, whose memory it is, and the
    /// figures it was judged on.
    #[test]
    fn low_host_memory_prints_its_figures() {
        use quil_types::proto::diagnostics::{
            ConditionAction, ConditionKind, ConditionScope, HealthCondition, HostMemoryHealth,
        };
        let mut with = report(Vec::new(), 0);
        with.health = Some(HealthConditions {
            conditions: vec![HealthCondition {
                kind: ConditionKind::HostMemoryLow as i32,
                severity: ConditionSeverity::Warning as i32,
                scope: ConditionScope::ThisNode as i32,
                action: ConditionAction::FreeOtherMemory as i32,
                since_unix_ms: 3_723_000,
                affected: 1,
                tracked: 1,
                threshold: 60,
                host_memory: Some(HostMemoryHealth {
                    available_bytes: 1 << 30,
                    total_bytes: 16 << 30,
                    low_secs: 90,
                    node_bytes: Some(2 << 30),
                    workers: 4,
                    workers_computed: Some(6),
                }),
                ..Default::default()
            }],
            sources: Vec::new(),
        });
        let text = render_report("this node", &with);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[1],
            "[01:02:03 UTC] WARN Host memory low >60s, used mostly by other programs: free \
             theirs or add memory.",
            "{text}"
        );
        assert!(
            lines[2].starts_with("  Scope: this node; next: find the other programs"),
            "{text}"
        );
        assert_eq!(
            lines[3],
            "  Memory: 1024 of 16384 MB available, low for 90s, this node uses 2048 MB, 4 \
             workers (6 computed at start).",
            "HOST-MEM report_figures_missing: {text}"
        );
    }

    #[test]
    fn a_master_store_refusing_writes_is_named() {
        let mut latched = report(Vec::new(), 0);
        latched.master_store_write_failed = true;
        let text = render_report("this node", &latched);
        assert_eq!(
            text.lines().nth(1),
            Some(MASTER_STORE_WRITE_FAILED),
            "{text}"
        );
        assert!(
            MASTER_STORE_WRITE_FAILED.contains("free space below the floor"),
            "{MASTER_STORE_WRITE_FAILED}"
        );
        assert!(!render_report("this node", &report(Vec::new(), 0)).contains("Master store"));
    }

    /// A verdict the node reports as a condition prints once, as its notice
    /// with its scope and next check, not again as the report's own line.
    #[test]
    fn a_verdict_reported_as_a_condition_prints_once() {
        use quil_types::proto::diagnostics::{ConditionAction, ConditionScope, HealthCondition};
        let condition = |kind: ConditionKind, action: ConditionAction| HealthCondition {
            kind: kind as i32,
            severity: ConditionSeverity::Error as i32,
            scope: ConditionScope::ThisNode as i32,
            action: action as i32,
            affected: 1,
            tracked: 1,
            ..Default::default()
        };
        let mut slow = StoreIoHealth {
            interval_secs: 60,
            canary_reads: 58,
            canary_p99_us: 412_000,
            slow_secs: 300,
            ..Default::default()
        };
        slow.set_verdict(StoreIoVerdict::Slow);
        let mut with = report(Vec::new(), 0);
        with.master_store_write_failed = true;
        with.store_io = Some(slow);
        let mut store = condition(
            ConditionKind::StoreIoSlow,
            ConditionAction::CheckDiskAndLoad,
        );
        store.store_io = Some(slow);
        with.health = Some(HealthConditions {
            conditions: vec![
                condition(
                    ConditionKind::MasterStoreWriteFailed,
                    ConditionAction::ReopenMasterStore,
                ),
                store,
            ],
            sources: Vec::new(),
        });
        let text = render_report("this node", &with);
        assert_eq!(
            text.matches("Master store stopped writing").count(),
            1,
            "{text}"
        );
        assert!(
            text.contains("ERROR Master store stopped writing"),
            "{text}"
        );
        assert!(
            text.contains("restart the node to reopen the store"),
            "{text}"
        );
        assert!(!text.contains("Store I/O: slow"), "{text}");
        assert!(text.contains("Store reads slow"), "{text}");
    }

    /// The store I/O line: the verdict, its duration while slow, the
    /// figures the node measured and what to check; none from older nodes.
    #[test]
    fn the_store_io_line_names_the_verdict_and_figures() {
        let mut slow = StoreIoHealth {
            slow_secs: 750,
            interval_secs: 60,
            canary_reads: 58,
            canary_p99_us: 412_000,
            disk_reads: Some(40),
            disk_writes: Some(10),
            disk_read_await_us: Some(25_400),
            disk_write_await_us: Some(3_100),
            ..Default::default()
        };
        slow.set_verdict(StoreIoVerdict::Slow);
        let mut with = report(Vec::new(), 0);
        with.store_io = Some(slow.clone());
        let text = render_report("this node", &with);
        assert_eq!(
            text.lines().nth(1),
            Some(
                "Store I/O: slow for 12m (canary p99 412ms of 58 reads in 60s, disk read \
                 25ms/op, write 3.1ms/op); this node's disk is the cause: check TRIM, \
                 the disk's health and other I/O load."
            ),
            "{text}"
        );
        let stalled = StoreIoHealth {
            canary_reads: 0,
            canary_pending_us: 95_000_000,
            disk_reads: None,
            disk_writes: None,
            disk_read_await_us: None,
            disk_write_await_us: None,
            slow_secs: 30,
            ..slow
        };
        assert_eq!(
            store_io_line(Some(&stalled)).unwrap(),
            "Store I/O: slow for 30s (a read pending 95s); the disk is not ruled out: \
             check TRIM, the disk's health, then this node's load (CPU, memory pressure, \
             compaction)."
        );
        // Canary threshold with the disk's awaits known and under theirs.
        let load = StoreIoHealth {
            disk_read_await_us: Some(1_500),
            ..slow
        };
        assert_eq!(
            store_io_line(Some(&load)).unwrap(),
            "Store I/O: slow for 12m (canary p99 412ms of 58 reads in 60s, disk read \
             1.5ms/op, write 3.1ms/op); the disk responds normally: check this node's \
             load (CPU, memory pressure, compaction)."
        );
        assert_eq!(store_io_scope(&load), "disk normal, this node's load");
        assert_eq!(store_io_scope(&slow), "this node's disk");
        assert_eq!(store_io_scope(&stalled), "disk not ruled out");
        // A disk threshold names the disk whatever the other figures say.
        let mut by_disk = StoreIoHealth {
            disk_read_await_us: Some(1_500),
            ..slow
        };
        by_disk.set_slow_reason(StoreIoReason::DiskWriteAwait);
        assert_eq!(store_io_scope(&by_disk), "this node's disk");
        let mut ok = StoreIoHealth {
            interval_secs: 60,
            canary_reads: 60,
            canary_p99_us: 820,
            disk_write_await_us: Some(1_200),
            ..Default::default()
        };
        ok.set_verdict(StoreIoVerdict::Ok);
        assert_eq!(
            store_io_line(Some(&ok)).unwrap(),
            "Store I/O: ok (canary p99 0.8ms of 60 reads in 60s, disk write 1.2ms/op)."
        );
        assert_eq!(
            store_io_line(Some(&StoreIoHealth::default())).unwrap(),
            "Store I/O: not measured."
        );
        assert!(!render_report("this node", &report(Vec::new(), 0)).contains("Store I/O"));
    }

    /// A slow verdict whose latest minutes are clear: the line says it is
    /// recovering and gives the last slow minute's figures.
    #[test]
    fn a_recovering_store_io_line_gives_the_last_slow_figures() {
        let mut io = StoreIoHealth {
            slow_secs: 750,
            interval_secs: 60,
            canary_reads: 58,
            canary_p99_us: 412_000,
            disk_reads: Some(40),
            disk_writes: Some(10),
            disk_read_await_us: Some(25_400),
            disk_write_await_us: Some(3_100),
            recovering_intervals: 1,
            ..Default::default()
        };
        io.set_verdict(StoreIoVerdict::Slow);
        assert_eq!(
            store_io_line(Some(&io)).unwrap(),
            "Store I/O: slow for 12m, recovering: 1 of 3 clear minutes (last slow: canary \
             p99 412ms of 58 reads in 60s, disk read 25ms/op, write 3.1ms/op); this \
             node's disk is the cause: check TRIM, the disk's health and other I/O load.",
            "STORE-LINE recovering"
        );
    }

    fn full_disk() -> StoreSpace {
        StoreSpace {
            total_bytes: 100 << 30,
            free_bytes: 5 << 30,
            store_bytes: Some(40 << 30),
            label_bytes: Some(50 << 30),
            snapshot_refusals: 6_500,
            last_refusal_unix_ms: NOW - 300_000,
            last_refusal_needed_bytes: 6 << 30,
            ..Default::default()
        }
    }

    #[test]
    fn the_store_space_line_flags_free_space_under_the_last_refused_need() {
        let full = full_disk();
        assert_eq!(
            store_space_line(Some(&full), NOW).unwrap(),
            "Store space: disk 5.0 GiB free of 100.0 GiB; stores 40.0 GiB; storage labels \
             50.0 GiB. Storage labels refused disk space at a snapshot 6500 times since this \
             node started, the last 5m ago. Free space is under the 6.0 GiB the last refusal \
             needed: free disk space on this node or give its storage labels a larger disk.",
            "SPACE-LINE full"
        );
        // The labels' own disk decides, when they have one.
        let apart = StoreSpace {
            label_total_bytes: Some(2 << 40),
            label_free_bytes: Some(1 << 40),
            ..full
        };
        assert_eq!(
            store_space_line(Some(&apart), NOW).unwrap(),
            "Store space: disk 5.0 GiB free of 100.0 GiB; stores 40.0 GiB; storage labels \
             50.0 GiB on another disk, 1024.0 GiB free of 2048.0 GiB. Storage labels refused \
             disk space at a snapshot 6500 times since this node started, the last 5m ago.",
            "SPACE-LINE apart"
        );
        let roomy = StoreSpace {
            free_bytes: 60 << 30,
            snapshot_refusals: 0,
            last_refusal_unix_ms: 0,
            last_refusal_needed_bytes: 0,
            label_bytes: None,
            ..full
        };
        assert_eq!(
            store_space_line(Some(&roomy), NOW).unwrap(),
            "Store space: disk 60.0 GiB free of 100.0 GiB; stores 40.0 GiB."
        );
        assert_eq!(
            store_space_line(Some(&StoreSpace::default()), NOW).unwrap(),
            "Store space: disk unread."
        );
    }

    #[test]
    fn the_report_shows_the_store_space_line_only_when_the_node_sends_it() {
        let old = report(Vec::new(), 0);
        assert_eq!(store_space_line(old.store_space.as_ref(), NOW), None);
        assert!(!render_report("…Ab12cd", &old).contains("Store space"));
        let new = HealthReport {
            store_space: Some(full_disk()),
            ..old
        };
        let rendered = render_report("…Ab12cd", &new);
        let second = rendered.lines().nth(1).unwrap();
        assert!(
            second.starts_with("Store space: disk 5.0 GiB free"),
            "SPACE-RENDER: {rendered}"
        );
        assert!(
            second.contains("Free space is under the 6.0 GiB"),
            "{rendered}"
        );
    }

    #[test]
    fn the_machine_line_names_model_cpu_cores_and_throttling() {
        let mut mac = Machine {
            mac_major: 14,
            mac_minor: 2,
            cpu_family: 0xda33_d83d,
            cpu_model: 2,
            cpus: 8,
            performance_cores: Some(4),
            efficiency_cores: Some(4),
            ..Default::default()
        };
        mac.set_mac_family(MacFamily::Mac);
        mac.set_cpu_vendor(CpuVendor::Apple);
        assert_eq!(
            machine_line(Some(&mac)).unwrap(),
            "Machine: Mac14,2; Apple CPU family 0xda33d83d subfamily 2; 4 performance and 4 \
             efficiency cores; 8 CPUs for the node."
        );
        let mut linux = Machine {
            cpu_family: 6,
            cpu_model: 151,
            cpu_stepping: 2,
            cpus: 20,
            throttle_events: Some(12),
            ..Default::default()
        };
        linux.set_cpu_vendor(CpuVendor::Intel);
        assert_eq!(
            machine_line(Some(&linux)).unwrap(),
            "Machine: Intel CPU family 6 model 151 stepping 2; 20 CPUs for the node; CPU \
             throttled for heat 12 times since boot.",
            "MACHINE-LINE linux"
        );
        let mut pi = Machine {
            mac_family: 99,
            mac_major: 2,
            mac_minor: 1,
            cpu_family: 0x41,
            cpu_model: 0xd0b,
            cpu_stepping: 0x41,
            cpu_vendor: 99,
            ..Default::default()
        };
        assert_eq!(
            machine_line(Some(&pi)).unwrap(),
            "Machine: a Mac model 2,1; an unknown vendor's CPU family 65 model 3339 stepping 65.",
            "MACHINE-UNKNOWN: values this client does not know"
        );
        pi.mac_family = 0;
        pi.set_cpu_vendor(CpuVendor::ArmOther);
        assert_eq!(
            machine_line(Some(&pi)).unwrap(),
            "Machine: ARM CPU implementer 0x41 part 0xd0b variant and revision 0x41."
        );
        assert_eq!(machine_line(Some(&Machine::default())), None);
        assert_eq!(machine_line(None), None);
    }

    #[test]
    fn the_report_shows_the_machine_line_only_when_the_node_sends_it() {
        let old = report(Vec::new(), 0);
        assert!(!render_report("…Ab12cd", &old).contains("Machine:"));
        let new = HealthReport {
            machine: Some(Machine {
                mac_family: MacFamily::Mac.into(),
                mac_major: 14,
                mac_minor: 2,
                ..Default::default()
            }),
            ..old
        };
        let rendered = render_report("…Ab12cd", &new);
        assert_eq!(
            rendered.lines().nth(1),
            Some("Machine: Mac14,2."),
            "MACHINE-RENDER: {rendered}"
        );
    }

    #[test]
    fn an_empty_report_says_no_workers() {
        assert_eq!(render_report("…Ab12cd", &report(Vec::new(), 0)),
            "Health report of …Ab12cd: release 2.1.0.25.88, build abababab, commit not reported, GLOBAL head frame 90001; 0 workers.\n\
             No data workers reported.\n");
    }

    #[test]
    fn the_header_names_the_source_commit() {
        let header = |report: &HealthReport| {
            let text = render_report("…Ab12cd", report);
            text.lines().next().unwrap().to_string()
        };
        let mut new = report(Vec::new(), 0);
        let cases = [
            (None, false, "commit not reported"),
            (Some(Vec::new()), false, "commit unknown"),
            (
                Some([0x01, 0x23, 0xab, 0xcd].repeat(5)),
                false,
                "commit 0123abcd",
            ),
            (
                Some([0x01, 0x23, 0xab, 0xcd].repeat(5)),
                true,
                "commit 0123abcd+dirty",
            ),
        ];
        for (commit, dirty, label) in cases {
            (new.build_commit, new.build_dirty) = (commit, dirty);
            let line = header(&new);
            assert!(
                line.contains(&format!(", build abababab, {label}, GLOBAL head frame")),
                "COMMIT-RENDER {label}: {line}"
            );
        }
    }

    /// A report as nodes that predate the source commit encode it.
    #[derive(Clone, PartialEq, prost::Message)]
    struct OldHealthReport {
        #[prost(bytes = "vec", tag = "5")]
        build_fingerprint: Vec<u8>,
        #[prost(uint64, tag = "6")]
        global_head_frame: u64,
    }

    #[test]
    fn an_old_peer_report_decodes_without_a_commit() {
        use prost::Message as _;
        let old = OldHealthReport {
            build_fingerprint: vec![0xab; 32],
            global_head_frame: 7,
        };
        let decoded = HealthReport::decode(old.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            (decoded.build_commit.as_deref(), decoded.build_dirty),
            (None, false)
        );
        let text = render_report("…Ab12cd", &decoded);
        assert!(
            text.contains(", build abababab, commit not reported, "),
            "COMMIT-RENDER-OLD: {text}"
        );
        // An unread commit stays distinct from none on the wire; old readers
        // skip both fields.
        let new = HealthReport {
            build_commit: Some(Vec::new()),
            build_dirty: true,
            ..decoded
        };
        let bytes = new.encode_to_vec();
        assert_eq!(HealthReport::decode(bytes.as_slice()).unwrap(), new);
        assert_eq!(OldHealthReport::decode(bytes.as_slice()).unwrap(), old);
    }

    /// A report from a node that names its source commit, by wire tag
    /// only, so the test builds on releases without the field too.
    #[derive(Clone, PartialEq, prost::Message)]
    struct CommitWire {
        #[prost(bytes = "vec", tag = "5")]
        build_fingerprint: Vec<u8>,
        #[prost(bytes = "vec", optional, tag = "16")]
        build_commit: Option<Vec<u8>>,
        #[prost(bool, tag = "17")]
        build_dirty: bool,
    }

    #[test]
    fn a_reported_source_commit_is_rendered() {
        use prost::Message as _;
        let wire = CommitWire {
            build_fingerprint: vec![0xab; 32],
            build_commit: Some([0x01, 0x23, 0xab, 0xcd].repeat(5)),
            build_dirty: true,
        };
        let report = HealthReport::decode(wire.encode_to_vec().as_slice()).unwrap();
        let text = render_report("…Ab12cd", &report);
        assert!(
            text.contains(", build abababab, commit 0123abcd+dirty, GLOBAL head frame"),
            "COMMIT-RENDER-WIRE: {text}"
        );
    }

    /// A worker's build names its release and the first 4 bytes of its
    /// commit, marked when dirty; a build that read no commit gives only
    /// its release, and the node's own build reads as the report's.
    #[test]
    fn a_worker_build_names_its_release_and_commit() {
        let mut build = WorkerBuild {
            version: vec![2, 1, 0],
            patch: 26,
            subpatch: 3,
            commit: [0x01, 0x23, 0xab, 0xcd].repeat(5),
            dirty: true,
        };
        let mut worker = WorkerHealth {
            build: Some(build.clone()),
            ..Default::default()
        };
        assert_eq!(
            build_cell(&worker, "node", false),
            "2.1.0.26.3 0123abcd+dirty",
            "worker_build_text"
        );
        build.dirty = false;
        assert_eq!(
            worker_build(&build),
            "2.1.0.26.3 0123abcd",
            "worker_build_text"
        );
        build.commit.clear();
        assert_eq!(worker_build(&build), "2.1.0.26.3", "worker_build_text");
        // The node's own build, sent as a flag, reads as the report's.
        worker.build = None;
        worker.build_is_node = true;
        let mut node = report(vec![worker], 0);
        node.build_commit = Some([0x45, 0x67, 0x89, 0xab].repeat(5));
        let text = render_report("…Ab12cd", &node);
        assert!(
            text.lines()
                .any(|line| line.starts_with("   0  no ")
                    && line.contains("  2.1.0.25.88 456789ab  ")),
            "node_build_text: {text}"
        );
    }

    /// A worker as a node that predates its build sends it, by wire tag
    /// only.
    #[derive(Clone, PartialEq, prost::Message)]
    struct OldWorker {
        #[prost(uint32, tag = "1")]
        core_id: u32,
        #[prost(bool, tag = "3")]
        allocated: bool,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct OldWorkerReport {
        #[prost(bytes = "vec", tag = "2")]
        version: Vec<u8>,
        #[prost(message, repeated, tag = "8")]
        workers: Vec<OldWorker>,
    }

    /// A worker from a node that predates the field renders its build as
    /// unknown, and a node that predates it reads a report with one.
    #[test]
    fn an_old_peer_worker_renders_build_unknown() {
        use prost::Message as _;
        let old = OldWorkerReport {
            version: vec![2, 1, 0],
            workers: vec![OldWorker {
                core_id: 5,
                allocated: true,
            }],
        };
        let decoded = HealthReport::decode(old.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.workers[0].build, None);
        let text = render_report("…Ab12cd", &decoded);
        let mut lines = text.lines().skip_while(|line| !line.starts_with("CORE"));
        let (header, worker) = (lines.next().unwrap_or(""), lines.next().unwrap_or(""));
        let column = header.find("BUILD").expect("no BUILD column");
        assert_eq!(
            worker
                .get(column..)
                .and_then(|cells| cells.split_whitespace().next()),
            Some("unknown"),
            "build_not_unknown: {text}"
        );
        let mut new = decoded;
        new.workers[0].build = Some(WorkerBuild {
            version: vec![2, 1, 0],
            patch: 26,
            ..Default::default()
        });
        assert_eq!(
            OldWorkerReport::decode(new.encode_to_vec().as_slice()).unwrap(),
            old
        );
    }

    /// A report as a node serves it to a peer, by wire tag: the grant's
    /// consent level and the levels the node knows, when it says them.
    #[derive(Clone, PartialEq, prost::Message)]
    struct GrantedReport {
        #[prost(bytes = "vec", tag = "2")]
        version: Vec<u8>,
        #[prost(message, repeated, tag = "8")]
        workers: Vec<OldWorker>,
        #[prost(uint32, optional, tag = "18")]
        consent_level: Option<u32>,
        #[prost(uint32, tag = "19")]
        consent_levels: u32,
    }

    /// The BUILD cell of the first worker of `text`.
    fn first_build_cell(text: &str) -> String {
        let mut lines = text.lines().skip_while(|line| !line.starts_with("CORE"));
        let (header, worker) = (lines.next().unwrap_or(""), lines.next().unwrap_or(""));
        let column = header.find("BUILD").unwrap_or(usize::MAX);
        worker
            .get(column..)
            .and_then(|cells| cells.split_whitespace().next())
            .unwrap_or("")
            .to_string()
    }

    /// A field the node withheld by its grant's consent level says so; one
    /// a node does not send unsaid, or first shared at a level it predates,
    /// is not reported.
    #[test]
    fn a_peer_report_says_what_its_grant_withholds() {
        use prost::Message as _;
        let served = |consent_level, consent_levels| {
            let wire = GrantedReport {
                version: vec![2, 1, 0],
                workers: vec![OldWorker {
                    core_id: 5,
                    allocated: true,
                }],
                consent_level,
                consent_levels,
            };
            let report = HealthReport::decode(wire.encode_to_vec().as_slice()).unwrap();
            render_report("…Ab12cd", &report)
        };
        // A grant of the first level, from a node that knows two more.
        let text = served(Some(0), 2);
        assert!(
            text.contains(", commit withheld, "),
            "WITHHELD-COMMIT: {text}"
        );
        assert!(
            text.contains("\nHealth conditions: withheld from this grant.\n"),
            "WITHHELD-HEALTH: {text}"
        );
        assert_eq!(
            first_build_cell(&text),
            "withheld",
            "WITHHELD-BUILD: {text}"
        );
        assert!(
            text.contains(
                "\n…Ab12cd shares no health conditions, disk space, machine, source commit or \
                 worker build with this grant until its operator allows this peer again.\n"
            ),
            "WITHHELD-LINE: {text}"
        );
        // A node that does not say its grant's level, as nodes before it.
        let text = served(None, 0);
        assert!(
            text.contains(", commit not reported, ")
                && text.contains("\nHealth conditions: not reported by this node version.\n")
                && first_build_cell(&text) == "unknown"
                && !text.contains("withheld")
                && !text.contains("shares no"),
            "WITHHELD-OLD: {text}"
        );
        // A node that knows only the first two levels predates the worker
        // build: it withholds nothing a grant of the second gets.
        let text = served(Some(1), 1);
        assert!(
            first_build_cell(&text) == "unknown" && !text.contains("withheld"),
            "WITHHELD-PREDATES: {text}"
        );
    }

    #[test]
    fn a_refusal_names_what_the_target_operator_must_configure() {
        let denied = tonic::Status::permission_denied(diag::DENIED);
        assert_eq!(
            render_refusal("…Ab12cd", &denied, "QmOwnPeerId", "this node's"),
            "\
…Ab12cd refused the health report (diagnostics unavailable).
Its operator serves it only to peers listed in that node's config:
  diagnostics:
    healthReport:
      enabled: true
      allowedPeers:
        - QmOwnPeerId
and a restart of that node. QmOwnPeerId is this node's peer ID.
"
        );
        let limited = tonic::Status::resource_exhausted(
            "a health report was served to this peer less than 60s ago",
        );
        assert!(
            render_refusal("…Ab12cd", &limited, "QmOwnPeerId", "this node's")
                .contains("minIntervalSecs")
        );
        let old = tonic::Status::unimplemented("");
        assert!(render_refusal("…Ab12cd", &old, "QmOwnPeerId", "this node's").contains("predates"));
    }

    /// A target's message reaches the terminal without escape sequences
    /// and within a bounded length.
    #[test]
    fn a_refusal_message_is_printable_and_bounded() {
        let hostile = tonic::Status::unavailable(format!(
            "\x1b]0;owned\x07\x1b[2Jbusy\r\nretry{}",
            "x".repeat(500)
        ));
        let text = render_refusal("…Ab12cd", &hostile, "QmOwnPeerId", "this node's");
        assert!(text.starts_with("…Ab12cd did not answer the health report request: Unavailable: ]0;owned[2Jbusyretryxxx"), "{text}");
        assert!(
            !text.trim_end_matches('\n').chars().any(char::is_control),
            "{text:?}"
        );
        assert_eq!(
            printable(hostile.message()).chars().count(),
            MAX_MESSAGE_CHARS + 1
        );
        assert_eq!(printable("short"), "short");
    }

    #[test]
    fn the_published_master_stream_address_is_dialed() {
        let key = |n: u8| {
            quil_p2p::Keypair::falcon_from_bytes(&quil_p2p::generate_falcon_signing_key())
                .map(|k| (k.public().to_peer_id(), n))
                .unwrap()
        };
        let ((target, _), (other, _), (silent, _)) = (key(1), key(2), key(3));
        let reach = |filter: Vec<u8>, stream: &str| Reachability {
            filter,
            pubsub_multiaddrs: vec!["/ip4/192.0.2.1/udp/8336/quic-v1".into()],
            stream_multiaddrs: vec![stream.into()],
        };
        let peers = vec![
            PeerInfo {
                peer_id: other.to_bytes(),
                reachability: vec![reach(vec![0xff; 32], "/ip4/192.0.2.9/tcp/8340")],
                ..Default::default()
            },
            PeerInfo {
                peer_id: target.to_bytes(),
                reachability: vec![
                    reach(vec![0x01; 32], "/ip4/192.0.2.5/tcp/50001"),
                    reach(vec![0xff; 32], "/ip4/192.0.2.4/tcp/8340"),
                ],
                ..Default::default()
            },
            PeerInfo {
                peer_id: silent.to_bytes(),
                reachability: vec![reach(vec![0xff; 32], "")],
                ..Default::default()
            },
        ];
        assert_eq!(
            published_stream_addr(&peers, &target).unwrap(),
            "192.0.2.4:8340"
        );
        assert!(published_stream_addr(&peers, &silent)
            .unwrap_err()
            .to_string()
            .contains("publishes no stream address"));
        let unknown = key(4).0;
        assert!(published_stream_addr(&peers, &unknown)
            .unwrap_err()
            .to_string()
            .contains("no peer info"));
    }

    fn peer() -> PeerId {
        quil_p2p::Keypair::falcon_from_bytes(&quil_p2p::generate_falcon_signing_key())
            .unwrap()
            .public()
            .to_peer_id()
    }

    fn reach(filter: Vec<u8>, stream: &[&str], pubsub: &[&str]) -> Reachability {
        Reachability {
            filter,
            pubsub_multiaddrs: pubsub.iter().map(|addr| addr.to_string()).collect(),
            stream_multiaddrs: stream.iter().map(|addr| addr.to_string()).collect(),
        }
    }

    fn info(peer: &PeerId, reachability: Vec<Reachability>) -> PeerInfo {
        PeerInfo {
            peer_id: peer.to_bytes(),
            reachability,
            ..Default::default()
        }
    }

    #[test]
    fn resolve_prints_the_master_stream_address_or_says_what_is_missing() {
        let (target, workers_only, silent, unknown) = (peer(), peer(), peer(), peer());
        let peers = vec![
            info(
                &workers_only,
                vec![reach(vec![0x01; 32], &["/ip4/192.0.2.5/tcp/50001"], &[])],
            ),
            info(
                &target,
                vec![
                    reach(
                        vec![0x01; 32],
                        &["/ip4/192.0.2.5/tcp/50001"],
                        &["/ip4/192.0.2.4/udp/8336/quic-v1"],
                    ),
                    reach(
                        vec![0xff; 32],
                        &["", "/ip4/192.0.2.4/tcp/8340", "/ip4/192.0.2.6/tcp/8340"],
                        &[],
                    ),
                ],
            ),
            info(&silent, Vec::new()),
        ];
        assert_eq!(
            resolve_stream_addr(&peers, &target).unwrap(),
            "192.0.2.4:8340"
        );
        for (who, why) in [
            (&workers_only, "publishes no stream address"),
            (&silent, "publishes no stream address"),
            (&unknown, "no peer info"),
        ] {
            let error = resolve_stream_addr(&peers, who).unwrap_err().to_string();
            assert!(
                error.contains(why)
                    && error.contains(&who.to_base58())
                    && !error.contains("--addr"),
                "{error}"
            );
            let error = published_stream_addr(&peers, who).unwrap_err().to_string();
            assert!(
                error.contains(why) && error.ends_with("; pass --addr host:port"),
                "{error}"
            );
        }
    }

    #[test]
    fn all_lists_every_published_address_with_its_kind_and_filter() {
        let (target, other) = (peer(), peer());
        let peers = vec![
            info(
                &other,
                vec![reach(vec![0xff; 32], &["/ip4/192.0.2.9/tcp/8340"], &[])],
            ),
            info(
                &target,
                vec![
                    reach(
                        vec![0xff; 32],
                        &["/ip4/192.0.2.4/tcp/8340"],
                        &["/ip4/192.0.2.4/udp/8336/quic-v1"],
                    ),
                    reach(vec![0x01; 32], &["/ip4/192.0.2.5/tcp/50001", ""], &[]),
                    reach(
                        Vec::new(),
                        &[],
                        &["/ip6/2001:db8::1/udp/8336/quic-v1", "/p2p-circuit"],
                    ),
                ],
            ),
        ];
        let w = "01".repeat(32);
        assert_eq!(
            render_addresses(&peers, &target, "…Ab12cd").unwrap(),
            format!(
                "\
Addresses …Ab12cd publishes in this node's peer info: 5 (0 private).
KIND    ADDRESS             REACH   MULTIADDR                          FILTER
stream  192.0.2.4:8340      public  /ip4/192.0.2.4/tcp/8340            master
pubsub  192.0.2.4:8336      public  /ip4/192.0.2.4/udp/8336/quic-v1    master
stream  192.0.2.5:50001     public  /ip4/192.0.2.5/tcp/50001           {w}
pubsub  [2001:db8::1]:8336  public  /ip6/2001:db8::1/udp/8336/quic-v1  -
pubsub  -                   -       /p2p-circuit                       -
"
            )
        );
    }

    #[test]
    fn all_says_when_a_peer_is_unknown_or_publishes_nothing() {
        let (target, silent, unknown) = (peer(), peer(), peer());
        let hostile = "/ip4/192.0.2.7/tcp/8340\u{1b}[2J\r";
        let peers = vec![
            info(&target, vec![reach(vec![0xff; 32], &[hostile], &[])]),
            info(&silent, vec![reach(vec![0xff; 32], &[""], &[""])]),
        ];
        let text = render_addresses(&peers, &target, "…Ab12cd").unwrap();
        assert!(
            text.contains("/ip4/192.0.2.7/tcp/8340[2J")
                && !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        let error = render_addresses(&peers, &silent, "…Ab12cd")
            .unwrap_err()
            .to_string();
        assert!(error.contains("publishes no addresses"), "{error}");
        let error = render_addresses(&peers, &unknown, "…Ab12cd")
            .unwrap_err()
            .to_string();
        assert!(error.contains("no peer info"), "{error}");
    }

    #[test]
    fn addresses_are_classified_by_whether_they_reach_outside_their_network() {
        let cases = [
            ("/ip4/192.0.2.4/tcp/8340", Reach::Public),
            ("/ip4/198.51.100.7/tcp/8340", Reach::Public),
            ("/ip4/8.8.8.8/tcp/8340", Reach::Public),
            ("/ip4/9.255.255.255/tcp/8340", Reach::Public),
            ("/ip4/10.0.0.1/tcp/8340", Reach::Private),
            ("/ip4/10.255.255.255/tcp/8340", Reach::Private),
            ("/ip4/11.0.0.0/tcp/8340", Reach::Public),
            ("/ip4/172.15.255.255/tcp/8340", Reach::Public),
            ("/ip4/172.16.0.1/tcp/8340", Reach::Private),
            ("/ip4/172.31.255.255/tcp/8340", Reach::Private),
            ("/ip4/172.32.0.0/tcp/8340", Reach::Public),
            ("/ip4/192.167.255.255/tcp/8340", Reach::Public),
            ("/ip4/192.168.1.5/tcp/8336", Reach::Private),
            ("/ip4/192.169.0.0/tcp/8340", Reach::Public),
            ("/ip4/100.63.255.255/tcp/8340", Reach::Public),
            ("/ip4/100.64.0.1/tcp/8340", Reach::Private),
            ("/ip4/100.127.255.255/tcp/8340", Reach::Private),
            ("/ip4/100.128.0.0/tcp/8340", Reach::Public),
            ("/ip4/127.0.0.1/tcp/8340", Reach::Private),
            ("/ip4/169.254.1.1/tcp/8340", Reach::Private),
            ("/ip4/0.0.0.0/tcp/8340", Reach::Private),
            ("/ip6/2001:db8::1/udp/8336/quic-v1", Reach::Public),
            ("/ip6/2606:4700::1/tcp/8340", Reach::Public),
            ("/ip6/::1/tcp/8340", Reach::Private),
            ("/ip6/::/tcp/8340", Reach::Private),
            ("/ip6/fc00::1/tcp/8340", Reach::Private),
            ("/ip6/fd00::1/tcp/8340", Reach::Private),
            ("/ip6/fbff:ffff::1/tcp/8340", Reach::Public),
            ("/ip6/fe80::1/tcp/8340", Reach::Private),
            ("/ip6/febf::1/tcp/8340", Reach::Private),
            ("/ip6/fec0::1/tcp/8340", Reach::Public),
            ("/ip6/::ffff:192.168.1.5/tcp/8340", Reach::Private),
            ("/ip6/::ffff:192.0.2.4/tcp/8340", Reach::Public),
            ("/dns4/node.example.invalid/tcp/8340", Reach::Unknown),
            ("/dns/localhost/tcp/8340", Reach::Unknown),
            ("/p2p-circuit", Reach::Unknown),
            ("/ip4/not-an-ip/tcp/8340", Reach::Unknown),
            ("", Reach::Unknown),
        ];
        for (addr, reach) in cases {
            assert_eq!(address_reach(addr), reach, "{addr}");
        }
    }

    #[test]
    fn resolve_skips_a_private_stream_address_and_says_when_only_private_ones_remain() {
        let (mixed, private_only, named) = (peer(), peer(), peer());
        let peers = vec![
            info(
                &mixed,
                vec![
                    reach(
                        vec![0xff; 32],
                        &["/ip4/192.168.1.5/tcp/8340", "/ip6/fd00::5/tcp/8340"],
                        &["/ip4/192.168.1.5/tcp/8336"],
                    ),
                    reach(vec![0xff; 32], &["/ip4/192.0.2.4/tcp/8340"], &[]),
                ],
            ),
            info(
                &private_only,
                vec![reach(
                    vec![0xff; 32],
                    &["", "/ip4/10.1.2.3/tcp/8340", "/ip4/100.64.0.1/tcp/8340"],
                    &["/ip4/192.0.2.8/tcp/8336"],
                )],
            ),
            info(
                &named,
                vec![reach(
                    vec![0xff; 32],
                    &[
                        "/ip4/127.0.0.1/tcp/8340",
                        "/dns4/node.example.invalid/tcp/8340",
                    ],
                    &[],
                )],
            ),
        ];
        assert_eq!(
            resolve_stream_addr(&peers, &mixed).unwrap(),
            "192.0.2.4:8340"
        );
        assert_eq!(
            published_stream_addr(&peers, &mixed).unwrap(),
            "192.0.2.4:8340"
        );
        assert_eq!(
            resolve_stream_addr(&peers, &named).unwrap(),
            "node.example.invalid:8340"
        );
        let error = resolve_stream_addr(&peers, &private_only)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "{private_only} publishes only a private stream address (10.1.2.3:8340), unreachable from outside its \
                 network; ask its operator for a reachable host:port"
            )
        );
        let error = published_stream_addr(&peers, &private_only)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("publishes only a private stream address")
                && error.ends_with("; pass --addr host:port"),
            "{error}"
        );
    }

    #[test]
    fn all_marks_the_private_addresses_a_peer_publishes() {
        let target = peer();
        let peers = vec![info(
            &target,
            vec![
                reach(
                    vec![0xff; 32],
                    &["/ip4/192.0.2.4/tcp/8340", "/ip4/192.168.1.5/tcp/8340"],
                    &["/ip4/172.16.0.1/tcp/8336"],
                ),
                reach(
                    Vec::new(),
                    &[],
                    &[
                        "/ip6/fe80::1/udp/8336/quic-v1",
                        "/dns4/node.example.invalid/tcp/8336",
                    ],
                ),
            ],
        )];
        assert_eq!(
            render_addresses(&peers, &target, "…Ab12cd").unwrap(),
            "\
Addresses …Ab12cd publishes in this node's peer info: 5 (3 private).
KIND    ADDRESS                    REACH    MULTIADDR                            FILTER
stream  192.0.2.4:8340             public   /ip4/192.0.2.4/tcp/8340              master
stream  192.168.1.5:8340           private  /ip4/192.168.1.5/tcp/8340            master
pubsub  172.16.0.1:8336            private  /ip4/172.16.0.1/tcp/8336             master
pubsub  [fe80::1]:8336             private  /ip6/fe80::1/udp/8336/quic-v1        -
pubsub  node.example.invalid:8336  -        /dns4/node.example.invalid/tcp/8336  -
"
        );
    }

    /// A node restart does not strand the judgement read: a read while the
    /// node is down fails, and the first read after its peer listener is
    /// back succeeds, so a paused shield run sees the node again.
    #[tokio::test]
    async fn the_judgement_read_reconnects_after_the_node_restarts() {
        use super::fake_listener::FakeListener;
        let key = quil_p2p::generate_falcon_signing_key();
        // A bound socket that never listens keeps the port while the node is
        // down; the node's listener binds beside it, as both reuse the
        // address and only one listens.
        let reserve = tokio::net::TcpSocket::new_v4().unwrap();
        reserve.set_reuseaddr(true).unwrap();
        reserve.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = reserve.local_addr().unwrap().to_string();
        let node = FakeListener::start(&addr, key.clone(), HealthConditions::default());
        let source = HealthSource {
            addr: addr.clone(),
            key: std::sync::Arc::new(key.clone()),
            peer: super::super::diagnostics_logs::falcon_peer(&key).unwrap(),
            client: std::sync::Arc::default(),
        };
        assert_eq!(source.read().await, Ok(Some(HealthConditions::default())));

        drop(node);
        let down = source.read().await;
        assert!(down.is_err(), "{down:?}");

        let node = FakeListener::start(&addr, key, HealthConditions::default());
        assert_eq!(source.read().await, Ok(Some(HealthConditions::default())));
        assert_eq!(node.reads.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
