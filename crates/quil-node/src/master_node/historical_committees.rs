//! Rebuilds, from authenticated GLOBAL state, the committees that certified
//! legacy app frames (see `quil_engine::historical_committee`).
//!
//! A legacy frame's committee is `get_active_provers(filter, anchor)` as the
//! proposer's registry gave it, and that registry ran a few GLOBAL frames
//! ahead of the anchor (the proposer anchors `K` frames below its head). So
//! for each GLOBAL frame in a short window around the anchor, this reads the
//! prover tree as it stood after that frame and computes the committee there:
//!
//! 1. Header `n` commits the prover tree after frame `n - 1`
//!    (`prover_tree_commitment` for vertex-adds, `prover_tree_aux_roots` for
//!    the other phases). A header is taken from this node's clock store (held
//!    only after validation and canonical linkage) or fetched from an
//!    archive: a run of frames is accepted only up to a frame carrying its own
//!    GLOBAL finalization certificate, every frame validated (which binds the
//!    header's commitments into its output) and linked to the next by its
//!    parent selector.
//! 2. The tree at that root is synced into a scratch store, pinned to the
//!    committed root (an archive cannot substitute nodes); only phases the
//!    header pins are synced, so no phase reflects an archive's own choice.
//! 3. The registry is built from the scratch store and asked for the committee.
//!
//! Nothing here relaxes certificate verification: the validator still needs
//! a quorum of valid signatures over the frame, under one of these
//! committees, each of which existed at a frame near the anchor.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use quil_types::error::{QuilError, Result};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use tracing::{info, warn};

use crate::archive_failures::{ArchiveFailures, Failure};

/// GLOBAL frames before the anchor whose post-state is tried (a proposer's
/// registry can lag its anchor).
const BEFORE: u64 = 2;
/// GLOBAL frames after the anchor whose post-state is tried (the proposer's
/// registry ran up to `K` = 4 frames ahead, plus margin).
const AFTER: u64 = 8;
/// Frames fetched above the newest needed header while looking for one that
/// carries its own certificate.
const MAX_RUN: u64 = 64;
/// Registries kept by prover root.
const KEPT_REGISTRIES: usize = 32;
/// Archives asked for one worker's GLOBAL anchor.
const ANCHOR_ARCHIVES: usize = 3;
/// One archive's answer to a GLOBAL anchor fetch, connection and the frames
/// above it included. Three of them fit the 10 s the gRPC server gives the
/// whole fetch.
const ANCHOR_FETCH: std::time::Duration = std::time::Duration::from_secs(3);
/// How far above an anchor without a certificate of its own a certified frame
/// linking down to it is sought (mainnet 883450's was the next frame, Oct 18).
const ANCHOR_DESCENT: u64 = 8;
/// How often a GLOBAL anchor no archive serves is warned about again. Each
/// blocked worker asks for it on every shard sync attempt, every few seconds.
const ANCHOR_WARN_REPEAT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// GLOBAL frames whose last warning is remembered; the oldest is forgotten.
const ANCHOR_WARNED_KEPT: usize = 64;
/// Headers read in one run from an anchor this node lacks: the anchor and
/// those above it, which its workers ask for next as they replay.
const ANCHOR_RUN: u64 = 32;
/// Encoded bytes of one run's headers; the run ends before the header that
/// would cross it (the anchor itself is always read).
const ANCHOR_RUN_BYTES: usize = 1 << 20;
/// Header reads of a run in flight at once on one archive connection.
const ANCHOR_RUN_PARALLEL: usize = 4;
// An archive serves a run and a committee read (`authenticated_headers`)
// together from one node.
const _: () = assert!(ANCHOR_RUN_PARALLEL < quil_rpc::global_service::HEADER_READ_SLOTS_PER_PEER);
// A busy archive says so before this node gives up on it.
const _: () =
    assert!(quil_rpc::global_service::HEADER_READ_WAIT.as_millis() < ANCHOR_FETCH.as_millis());
/// How often a running anchor backfill is summarized; one with no request
/// over a whole interval has ended.
const BACKFILL_SUMMARY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// Failed anchors remembered to count their retries.
const BACKFILL_FAILED_KEPT: usize = 64;
/// Archives named in a backfill summary.
const BACKFILL_ARCHIVES_NAMED: usize = 3;

/// Connects to an archive (`:8340` mTLS under the node's identity).
pub(crate) type ArchiveConnector = Arc<
    dyn Fn(
            String,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<quil_rpc::ArchiveClient>> + Send>,
        > + Send
        + Sync,
>;

pub(crate) struct HistoricalCommittees {
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    connect: ArchiveConnector,
    clock_store: Arc<quil_store::RocksClockStore>,
    frame_validate: quil_rpc::frame_sync::FrameValidator,
    verifier: Arc<quil_engine::frame_validator::GlobalFrameVerifier>,
    inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
    scratch_dir: PathBuf,
    state: tokio::sync::Mutex<Scratch>,
    /// One GLOBAL anchor fetch at a time: workers blocked on the same frame
    /// find it stored once the first fetch lands.
    anchor_fetch: tokio::sync::Mutex<()>,
    anchor_warnings: std::sync::Mutex<AnchorWarnings>,
    backfill: Arc<std::sync::Mutex<Backfill>>,
}

/// What this node's anchor backfill did in one summary interval.
#[derive(Default)]
struct BackfillCounts {
    /// Anchors asked for that the clock store did not hold.
    requests: u64,
    /// Of those, served from headers an earlier run accepted.
    from_runs: u64,
    /// Runs read from archives, and the headers they had accepted.
    runs: u64,
    headers: u64,
    /// Requests no archive served.
    failures: u64,
    /// Requests for a frame whose previous request failed, and those of
    /// them for the frame at the request-retention boundary.
    retries: u64,
    boundary_retries: u64,
    /// Headers accepted per archive.
    by_archive: std::collections::BTreeMap<String, u64>,
}

impl BackfillCounts {
    fn add(&mut self, other: &BackfillCounts) {
        self.requests += other.requests;
        self.from_runs += other.from_runs;
        self.runs += other.runs;
        self.headers += other.headers;
        self.failures += other.failures;
        self.retries += other.retries;
        self.boundary_retries += other.boundary_retries;
        for (addr, n) in &other.by_archive {
            *self.by_archive.entry(addr.clone()).or_default() += n;
        }
    }

    /// The archives that served most, then how many others did.
    fn archives(&self) -> String {
        let mut ranked: Vec<(&String, &u64)> = self.by_archive.iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let mut text: Vec<String> = ranked
            .iter()
            .take(BACKFILL_ARCHIVES_NAMED)
            .map(|(addr, n)| format!("{addr}={n}"))
            .collect();
        if ranked.len() > BACKFILL_ARCHIVES_NAMED {
            text.push(format!("{} others", ranked.len() - BACKFILL_ARCHIVES_NAMED));
        }
        if text.is_empty() {
            "none".into()
        } else {
            text.join(", ")
        }
    }
}

/// A backfill: from the first anchor this node lacked until a whole
/// [`BACKFILL_SUMMARY`] passes with none asked for.
#[derive(Default)]
struct Backfill {
    /// When the running backfill started; `None` while none runs.
    since: Option<std::time::Instant>,
    interval: BackfillCounts,
    total: BackfillCounts,
    /// Highest anchor asked for and this node's head, now and at the last
    /// summary (or the start).
    highest: u64,
    head: u64,
    last_highest: u64,
    last_head: u64,
    /// Anchors whose last request failed, the oldest forgotten first.
    failed: VecDeque<u64>,
}

/// One summary interval's close.
#[derive(Debug, PartialEq)]
enum BackfillClose {
    /// Requests came in: how far the highest anchor is behind the head, and
    /// at this interval's pace the seconds until it reaches it (`None` when
    /// it is not closing on the head).
    Running { behind: u64, tip_secs: Option<u64> },
    /// None came in: the backfill ended, after this long.
    Ended { secs: u64 },
}

impl Backfill {
    /// An anchor this node lacks was asked for at `now`, with `head` this
    /// node's GLOBAL head and `boundary` its request-retention boundary.
    /// True when this starts a backfill.
    fn request(
        &mut self,
        number: u64,
        head: u64,
        boundary: Option<u64>,
        now: std::time::Instant,
    ) -> bool {
        let started = self.since.is_none();
        if started {
            self.since = Some(now);
            self.last_highest = number;
            self.last_head = head;
        }
        self.interval.requests += 1;
        if self.failed.contains(&number) {
            self.interval.retries += 1;
            if boundary == Some(number) {
                self.interval.boundary_retries += 1;
            }
        }
        self.highest = self.highest.max(number);
        self.head = self.head.max(head);
        started
    }

    /// Anchor `number` was served, from an earlier run's headers or not.
    fn served(&mut self, number: u64, from_run: bool) {
        self.failed.retain(|&n| n != number);
        if from_run {
            self.interval.from_runs += 1;
        }
    }

    /// `archive` served a run of which `headers` were accepted.
    fn fetched(&mut self, archive: &str, headers: u64) {
        self.interval.runs += 1;
        self.interval.headers += headers;
        *self
            .interval
            .by_archive
            .entry(archive.to_string())
            .or_default() += headers;
    }

    /// No archive served anchor `number`.
    fn failed(&mut self, number: u64) {
        self.interval.failures += 1;
        if !self.failed.contains(&number) {
            self.failed.push_back(number);
            while self.failed.len() > BACKFILL_FAILED_KEPT {
                self.failed.pop_front();
            }
        }
    }

    /// Closes the interval of `secs` seconds ending at `now`: its counts
    /// join the total, and the backfill ends when it had no request. Gives
    /// the counts to report: the interval's, or once ended the total.
    fn close(&mut self, secs: u64, now: std::time::Instant) -> (BackfillCounts, BackfillClose) {
        let interval = std::mem::take(&mut self.interval);
        self.total.add(&interval);
        if interval.requests == 0 {
            let since = self.since.unwrap_or(now);
            let total = std::mem::take(&mut self.total);
            *self = Backfill {
                failed: std::mem::take(&mut self.failed),
                ..Backfill::default()
            };
            let secs = now.saturating_duration_since(since).as_secs();
            return (total, BackfillClose::Ended { secs });
        }
        let behind = self.head.saturating_sub(self.highest);
        let gained = self.highest.saturating_sub(self.last_highest);
        let moved = self.head.saturating_sub(self.last_head);
        let closing = gained.saturating_sub(moved);
        self.last_highest = self.highest;
        self.last_head = self.head;
        let tip_secs = (closing > 0).then(|| behind.saturating_mul(secs) / closing);
        (interval, BackfillClose::Running { behind, tip_secs })
    }
}

/// When each GLOBAL anchor no archive served was last warned about, so a
/// frame is warned about once per [`ANCHOR_WARN_REPEAT`], not per request.
#[derive(Default)]
struct AnchorWarnings {
    warned: std::collections::BTreeMap<u64, std::time::Instant>,
}

impl AnchorWarnings {
    /// Whether a failed fetch of `frame` at `now` is warned about: the first
    /// time and then once per [`ANCHOR_WARN_REPEAT`].
    fn due(&mut self, frame: u64, now: std::time::Instant) -> bool {
        if self
            .warned
            .get(&frame)
            .is_some_and(|at| now.saturating_duration_since(*at) < ANCHOR_WARN_REPEAT)
        {
            return false;
        }
        self.warned.insert(frame, now);
        while self.warned.len() > ANCHOR_WARNED_KEPT {
            let Some(oldest) = self
                .warned
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(frame, _)| *frame)
            else {
                break;
            };
            self.warned.remove(&oldest);
        }
        true
    }

    /// `frame` was recovered: a later failure is new.
    fn recovered(&mut self, frame: u64) {
        self.warned.remove(&frame);
    }
}

#[derive(Default)]
struct Scratch {
    tree: Option<ScratchTree>,
    registries: VecDeque<([u8; 32], Arc<quil_execution::InMemoryProverRegistry>)>,
}

struct ScratchTree {
    db: Arc<quil_store::RocksDb>,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    /// The vertex-removes phase holds a pinned historical tree.
    removes_synced: bool,
}

impl HistoricalCommittees {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        pool: Arc<quil_rpc::ArchiveEndpointPool>,
        key: Vec<u8>,
        clock_store: Arc<quil_store::RocksClockStore>,
        frame_validate: quil_rpc::frame_sync::FrameValidator,
        verifier: Arc<quil_engine::frame_validator::GlobalFrameVerifier>,
        inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
        scratch_dir: PathBuf,
    ) -> Self {
        let connect: ArchiveConnector = Arc::new(move |addr: String| {
            let key = key.clone();
            Box::pin(async move {
                quil_rpc::ArchiveClient::connect_mtls(&addr, &key)
                    .await
                    .map_err(|e| QuilError::ExecutionUnavailable(format!("archive connect: {e}")))
            })
        });
        Self {
            pool,
            connect,
            clock_store,
            frame_validate,
            verifier,
            inclusion_prover,
            scratch_dir,
            state: tokio::sync::Mutex::new(Scratch::default()),
            anchor_fetch: tokio::sync::Mutex::new(()),
            anchor_warnings: std::sync::Mutex::new(AnchorWarnings::default()),
            backfill: Arc::new(std::sync::Mutex::new(Backfill::default())),
        }
    }

    #[cfg(test)]
    fn with_connector(mut self, connect: ArchiveConnector) -> Self {
        self.connect = connect;
        self
    }

    /// The distinct committees `filter` had at `anchor` under the prover tree
    /// after each GLOBAL frame in `[anchor - BEFORE, anchor + AFTER]`.
    pub(crate) async fn committees(&self, filter: &[u8], anchor: u64) -> Result<Vec<Vec<Vec<u8>>>> {
        let mut scratch = self.state.lock().await;
        // Header n commits the tree after frame n - 1.
        let lo = anchor.saturating_sub(BEFORE).max(1) + 1;
        let hi = anchor + AFTER + 1;
        let headers = self.authenticated_headers(lo, hi).await?;
        let mut seen = HashSet::new();
        let mut committees: Vec<Vec<Vec<u8>>> = Vec::new();
        for header in headers {
            let Ok(root) = <[u8; 32]>::try_from(header.prover_tree_commitment.as_slice()) else {
                continue;
            };
            if !seen.insert(root) {
                continue;
            }
            let registry = match self.registry_at(&mut scratch, &header, root).await {
                Ok(registry) => registry,
                Err(error) => {
                    warn!(frame = header.frame_number, root = %hex::encode(root), %error,
                        "historical committee: prover tree unavailable at this root");
                    continue;
                }
            };
            let members: Vec<Vec<u8>> = registry
                .get_active_provers(filter, anchor)
                .into_iter()
                .map(|prover| prover.public_key.clone())
                .collect();
            if !members.is_empty() && !committees.contains(&members) {
                committees.push(members);
            }
        }
        info!(filter = %hex::encode(filter), anchor, roots = seen.len(), committees = committees.len(),
            "historical committees rebuilt from the GLOBAL prover tree");
        Ok(committees)
    }

    /// Headers `lo..=hi`, each held locally (with its frame, or kept apart as
    /// an accepted anchor) or authenticated from an archive.
    async fn authenticated_headers(&self, lo: u64, hi: u64) -> Result<Vec<GlobalFrameHeader>> {
        let local: Vec<Option<GlobalFrameHeader>> = (lo..=hi)
            .map(|n| self.clock_store.get_global_frame_header(n).ok())
            .collect();
        if local.iter().all(Option::is_some) {
            return Ok(local.into_iter().flatten().collect());
        }
        let mut failures = ArchiveFailures::default();
        let mut last_error = None;
        for addr in self.pool.archives().await {
            match self.fetch_certified_run(&addr, lo, hi).await {
                Ok(headers) => return Ok(headers),
                Err((failure, error)) => {
                    failures.note(failure);
                    warn!(peer = %addr, lo, hi, %error, "historical committee: GLOBAL headers unavailable from this archive");
                    last_error = Some(error);
                }
            }
        }
        Err(match last_error {
            Some(error) => failures.explain(error, "the GLOBAL headers"),
            None => {
                QuilError::ExecutionUnavailable("no archive to fetch GLOBAL headers from".into())
            }
        })
    }

    /// Fetch frames from `lo` upward until one at or above `hi` carries its own
    /// certificate, then accept `lo..=hi` as its linked ancestors.
    async fn fetch_certified_run(
        &self,
        addr: &str,
        lo: u64,
        hi: u64,
    ) -> std::result::Result<Vec<GlobalFrameHeader>, (Failure, QuilError)> {
        let mut client = (self.connect)(addr.to_string())
            .await
            .map_err(|e| (Failure::NoConnection, e))?;
        let mut run: Vec<GlobalFrame> = Vec::new();
        for n in lo..=hi + MAX_RUN {
            let frame = match self.clock_store.get_global_frame_header(n) {
                Ok(header) => GlobalFrame {
                    header: Some(header),
                    requests: Vec::new(),
                },
                Err(_) => tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    client.get_global_frame_header_only(n),
                )
                .await
                .map_err(|_| {
                    let error = format!("GLOBAL frame {n} fetch timed out");
                    (Failure::NoAnswer, QuilError::ExecutionUnavailable(error))
                })?
                .map_err(|e| {
                    let error = format!("GLOBAL frame {n}: {e}");
                    (Failure::from(&e), QuilError::ExecutionUnavailable(error))
                })?,
            };
            let (validate, verifier) = (self.frame_validate.clone(), self.verifier.clone());
            let (frame, valid, certified) =
                quil_engine::off_runtime::on_blocking_thread(move || {
                    let valid = frame.header.as_ref().map(|h| h.frame_number) == Some(n)
                        && validate(&frame);
                    let certified = valid && n >= hi && Self::self_certified(&verifier, &frame);
                    (frame, valid, certified)
                })
                .await;
            if !valid {
                let error = format!("GLOBAL frame {n} failed validation");
                return Err((Failure::Invalid, QuilError::InvalidArgument(error)));
            }
            run.push(frame);
            if certified {
                return linked_headers(run, hi - lo + 1).map_err(|e| (Failure::Invalid, e));
            }
        }
        let error = "no certified GLOBAL frame above the needed headers";
        Err((
            Failure::Invalid,
            QuilError::ExecutionUnavailable(error.into()),
        ))
    }

    /// GLOBAL frame `number` for this node's worker, which validates an app
    /// frame anchored to it and needs only its header: from this node's
    /// store, else from the header an earlier run accepted, else read from
    /// an archive as a run of headers from `number` up (`accepted_run`).
    /// Never the latest frame alias or a frame at or above this node's head;
    /// at most [`ANCHOR_ARCHIVES`] archives, each read within
    /// [`ANCHOR_FETCH`]. Accepted headers are stored; the store keeps those
    /// whose frames it would hold whole apart from its frames
    /// (`RocksClockStore::put_global_frame`).
    pub(crate) async fn global_anchor(&self, number: u64) -> Result<GlobalFrame> {
        let _one = self.anchor_fetch.lock().await;
        match self.clock_store.get_global_frame(number) {
            Ok(frame) => return Ok(frame),
            Err(QuilError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let head = self.clock_store.get_latest_frame_number().unwrap_or(0);
        if number == 0 || number >= head {
            return Err(QuilError::InvalidArgument(format!(
                "GLOBAL anchor {number} is not behind this node's head {head}"
            )));
        }
        let boundary = self.clock_store.global_requests_retained_from();
        self.note_request(number, head, boundary);
        match self.clock_store.get_global_frame_header(number) {
            Ok(header) => {
                self.backfill.lock().unwrap().served(number, true);
                return Ok(GlobalFrame {
                    header: Some(header),
                    requests: Vec::new(),
                });
            }
            Err(QuilError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let mut refusals = Vec::new();
        for addr in self.pool.archives().await.into_iter().take(ANCHOR_ARCHIVES) {
            let deadline = tokio::time::Instant::now() + ANCHOR_FETCH;
            let run = match self.fetch_anchor_run(&addr, number, deadline).await {
                Ok(run) => run,
                Err(error) => {
                    refusals.push(format!("{addr}: {error}"));
                    continue;
                }
            };
            let validate = self.frame_validate.clone();
            let verifier = self.verifier.clone();
            let served = run.len();
            let checking = std::time::Instant::now();
            let check_deadline = deadline.into_std();
            let accepted = tokio::task::spawn_blocking(move || {
                accepted_run(
                    number,
                    run,
                    |frame| validate(frame),
                    |frame| super::archive_sync::frame_self_certified(frame, &verifier),
                    || std::time::Instant::now() >= check_deadline,
                )
            })
            .await
            .map_err(|e| QuilError::Internal(format!("GLOBAL anchor check task: {e}")))?;
            let check_ms = checking.elapsed().as_millis() as u64;
            let accepted = match accepted {
                Ok(accepted) => accepted,
                Err(reason) => {
                    refusals.push(format!("{addr}: {reason}"));
                    continue;
                }
            };
            let anchor = accepted[0].clone();
            let mut kept = 0u64;
            for frame in accepted {
                let n = frame.header.as_ref().map_or(head, |h| h.frame_number);
                if n >= head {
                    break;
                }
                quil_store::header_is_enough(self.clock_store.put_global_frame(&frame, None))?;
                kept += 1;
            }
            self.anchor_warnings.lock().unwrap().recovered(number);
            {
                let mut backfill = self.backfill.lock().unwrap();
                backfill.fetched(&addr, kept);
                backfill.served(number, false);
            }
            info!(frame = number, headers = kept, served, check_ms, archive = %addr,
                "recovered a worker's historical GLOBAL anchor, with the headers above it, from an archive");
            return Ok(anchor);
        }
        self.backfill.lock().unwrap().failed(number);
        let reason = if refusals.is_empty() {
            "no archive is known to ask".to_string()
        } else {
            refusals.join("; ")
        };
        if self
            .anchor_warnings
            .lock()
            .unwrap()
            .due(number, std::time::Instant::now())
        {
            warn!(frame = number, head, %reason, archives = refusals.len(),
                repeat_secs = ANCHOR_WARN_REPEAT.as_secs(), scope = "this node",
                action = "this node's workers cannot validate app frames anchored to it; retried on their next attempt; \
                    report it with this line if it persists",
                "historical GLOBAL anchor unavailable from archives");
        }
        Err(QuilError::ExecutionUnavailable(format!(
            "no archive served GLOBAL frame {number} ({reason})"
        )))
    }

    /// Counts a request for anchor `number` this node's store lacks. The
    /// first of a backfill logs its start and starts its summaries, one per
    /// [`BACKFILL_SUMMARY`] until one has no request, which logs its end.
    fn note_request(&self, number: u64, head: u64, boundary: Option<u64>) {
        let now = std::time::Instant::now();
        let started = self
            .backfill
            .lock()
            .unwrap()
            .request(number, head, boundary, now);
        if !started {
            return;
        }
        info!(frame = number, head, behind = head - number, retained_from = ?boundary,
            summary_secs = BACKFILL_SUMMARY.as_secs(),
            "GLOBAL anchor backfill started: this node's workers need GLOBAL headers it lacks; reading them from archives");
        let backfill = self.backfill.clone();
        tokio::spawn(async move {
            let start = tokio::time::Instant::now() + BACKFILL_SUMMARY;
            let mut ticks = tokio::time::interval_at(start, BACKFILL_SUMMARY);
            loop {
                ticks.tick().await;
                let secs = BACKFILL_SUMMARY.as_secs();
                let mut backfill = backfill.lock().unwrap();
                match backfill.close(secs, std::time::Instant::now()) {
                    (counts, BackfillClose::Running { behind, tip_secs }) => {
                        info!(requests = counts.requests, from_runs = counts.from_runs,
                            runs = counts.runs, headers = counts.headers,
                            archives = %counts.archives(), failures = counts.failures,
                            retries = counts.retries, boundary_retries = counts.boundary_retries,
                            highest = backfill.highest, head = backfill.head, behind,
                            tip_secs = ?tip_secs, interval_secs = secs,
                            "GLOBAL anchor backfill running (tip_secs: at this interval's pace, None while not closing on the head)");
                    }
                    (total, BackfillClose::Ended { secs }) => {
                        info!(secs, requests = total.requests, from_runs = total.from_runs,
                            runs = total.runs, headers = total.headers,
                            archives = %total.archives(), failures = total.failures,
                            retries = total.retries, boundary_retries = total.boundary_retries,
                            "GLOBAL anchor backfill ended: no anchor was missing for a whole interval");
                        return;
                    }
                }
            }
        });
    }

    /// Headers from `number` up as `addr` serves them by `deadline`: at most
    /// [`ANCHOR_RUN`] of them within [`ANCHOR_RUN_BYTES`], read
    /// [`ANCHOR_RUN_PARALLEL`] at a time on one connection, ending at the
    /// first the archive does not serve. Unchecked: see `accepted_run`.
    async fn fetch_anchor_run(
        &self,
        addr: &str,
        number: u64,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<GlobalFrame>> {
        use futures::StreamExt as _;
        use prost::Message as _;
        let timed_out = || QuilError::ExecutionUnavailable("timed out".into());
        let client = tokio::time::timeout_at(deadline, (self.connect)(addr.to_string()))
            .await
            .map_err(|_| timed_out())??;
        let mut reads = futures::stream::iter(number..number + ANCHOR_RUN)
            .map(|n| {
                let mut client = client.clone();
                async move { client.get_global_frame_header_only(n).await }
            })
            .buffered(ANCHOR_RUN_PARALLEL);
        let mut run: Vec<GlobalFrame> = Vec::new();
        let mut bytes = 0usize;
        loop {
            let read = match tokio::time::timeout_at(deadline, reads.next()).await {
                Ok(Some(read)) => read,
                Ok(None) => break,
                Err(_) if run.is_empty() => return Err(timed_out()),
                Err(_) => break,
            };
            match read {
                Ok(frame) => {
                    let size = frame.encoded_len();
                    if !run_takes(run.len(), bytes, size) {
                        break;
                    }
                    bytes += size;
                    run.push(frame);
                }
                Err(e) if run.is_empty() => {
                    return Err(QuilError::ExecutionUnavailable(format!(
                        "archive read: {e}"
                    )));
                }
                Err(_) => break,
            }
        }
        Ok(run)
    }

    /// A frame carrying a GLOBAL finalization certificate that verifies
    /// against the GLOBAL committee.
    fn self_certified(
        verifier: &quil_engine::frame_validator::GlobalFrameVerifier,
        frame: &GlobalFrame,
    ) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        let has_cert = header
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature))
            .is_some();
        has_cert
            && verifier.knows_global_committee()
            && verifier.verify_global_finalization_cert(header)
    }

    /// The registry built from the prover tree committed by `header`.
    async fn registry_at(
        &self,
        scratch: &mut Scratch,
        header: &GlobalFrameHeader,
        root: [u8; 32],
    ) -> Result<Arc<quil_execution::InMemoryProverRegistry>> {
        if let Some((_, registry)) = scratch.registries.iter().find(|(r, _)| *r == root) {
            return Ok(registry.clone());
        }
        let removes: Option<[u8; 32]> = header
            .prover_tree_aux_roots
            .first()
            .and_then(|r| <[u8; 32]>::try_from(r.as_slice()).ok());
        // Without a committed removes root the phase must stay empty; a tree
        // left from an earlier pinned sync would mix states.
        if removes.is_none()
            && scratch
                .tree
                .as_ref()
                .is_some_and(|tree| tree.removes_synced)
        {
            scratch.tree = None;
        }
        if scratch.tree.is_none() {
            scratch.tree = Some(self.fresh_tree()?);
        }
        let tree = scratch.tree.as_mut().expect("created above");
        let removes_bytes = removes.map(|r| r.to_vec()).unwrap_or_default();
        let expected: [&[u8]; 4] = [&root, &removes_bytes, &[], &[]];
        let mut synced = false;
        let mut failures = ArchiveFailures::default();
        for addr in self.pool.archives().await {
            let attempt = async {
                let mut client = (self.connect)(addr.clone())
                    .await
                    .map_err(|e| (Failure::NoConnection, e))?;
                crate::forest_sync::sync_shard_phases_on(
                    &mut client,
                    tree.crdt.clone(),
                    &[0xff; 32],
                    expected,
                    true,
                    false,
                    None,
                    None,
                )
                .await
                .map_err(|e| (Failure::SyncFailed, e))
            };
            match attempt.await {
                Ok(Ok(_)) => {
                    synced = true;
                    break;
                }
                Ok(Err(failure)) => failures.note(failure),
                Err((failure, error)) => {
                    failures.note(failure);
                    warn!(peer = %addr, %error, "historical committee: prover tree sync failed; trying the next archive")
                }
            }
        }
        if !synced {
            return Err(QuilError::ExecutionUnavailable(
                failures.text("the prover tree at this root"),
            ));
        }
        tree.removes_synced |= removes.is_some();
        let store = quil_store::RocksHypergraphStore::new(tree.db.inner());
        let registry = tokio::task::spawn_blocking(move || {
            let mut registry = quil_execution::InMemoryProverRegistry::new();
            registry.refresh(&store)?;
            Ok::<_, QuilError>(registry)
        })
        .await
        .map_err(|e| QuilError::Internal(format!("historical registry task: {e}")))??;
        let registry = Arc::new(registry);
        scratch.registries.push_back((root, registry.clone()));
        while scratch.registries.len() > KEPT_REGISTRIES {
            scratch.registries.pop_front();
        }
        Ok(registry)
    }

    fn fresh_tree(&self) -> Result<ScratchTree> {
        if self.scratch_dir.exists() {
            std::fs::remove_dir_all(&self.scratch_dir).map_err(|e| {
                QuilError::Internal(format!("clear historical prover tree store: {e}"))
            })?;
        }
        let db =
            Arc::new(quil_store::RocksDb::open(&self.scratch_dir).map_err(|e| {
                QuilError::Internal(format!("open historical prover tree store: {e}"))
            })?);
        let crdt = super::worker_manager::build_thread_worker_hypergraph(
            &db,
            self.inclusion_prover.clone(),
            false,
        );
        Ok(ScratchTree {
            db,
            crdt,
            removes_synced: false,
        })
    }
}

/// A GLOBAL anchor source for this node's workers that resolves the service
/// when it is called: workers start before the archive sync has built it.
pub(crate) fn global_anchor_source(
    cell: Arc<std::sync::OnceLock<Arc<HistoricalCommittees>>>,
) -> quil_engine::global_anchor::GlobalAnchorSource {
    Arc::new(move |number: u64| {
        let service = cell.get().cloned();
        Box::pin(async move {
            match service {
                Some(service) => service.global_anchor(number).await,
                None => Err(QuilError::ExecutionUnavailable(
                    "GLOBAL anchor archive fallback not ready".into(),
                )),
            }
        })
            as std::pin::Pin<Box<dyn std::future::Future<Output = Result<GlobalFrame>> + Send>>
    })
}

/// The headers of the first `needed` frames of `run` (consecutive frames
/// ending in a certified one), each linked to the next by its parent
/// selector, so all are ancestors of the certified frame.
fn linked_headers(run: Vec<GlobalFrame>, needed: u64) -> Result<Vec<GlobalFrameHeader>> {
    let headers: Vec<GlobalFrameHeader> =
        run.into_iter().filter_map(|frame| frame.header).collect();
    for pair in headers.windows(2) {
        let identity = quil_crypto::poseidon::hash_bytes_to_32(&pair[0].output)?;
        if pair[1].frame_number != pair[0].frame_number + 1
            || pair[1].parent_selector.as_slice() != identity.as_slice()
        {
            return Err(QuilError::InvalidArgument(format!(
                "GLOBAL frame {} does not link to frame {}",
                pair[1].frame_number, pair[0].frame_number,
            )));
        }
    }
    Ok(headers.into_iter().take(needed as usize).collect())
}

/// Whether a run of `count` headers of `bytes` encoded bytes takes one more
/// of `size`: the anchor always, then up to [`ANCHOR_RUN`] headers within
/// [`ANCHOR_RUN_BYTES`].
fn run_takes(count: usize, bytes: usize, size: usize) -> bool {
    count == 0 || (count < ANCHOR_RUN as usize && bytes + size <= ANCHOR_RUN_BYTES)
}

/// The frames of `run`, headers one archive served from `number` up,
/// accepted as GLOBAL anchors, `number` first; else why `number` is not.
/// The run is cut at the first frame not at its height, not naming the
/// frame below as its parent, or failing `validate` (the genesis-prover,
/// VDF and signature check). A valid frame without a certificate of its own
/// is on the finalized chain only if a certified frame links down to it (a
/// valid frame from a nullified view is not), so of the cut run a frame is
/// accepted when one at most [`ANCHOR_DESCENT`] above it is `certified`.
/// Once `past_deadline` and the anchor's fate is settled (a certified frame
/// close enough above it found, or none can still be), the run is cut
/// there too: the headers above wait for a later run rather than hold the
/// worker past the fetch's deadline.
fn accepted_run(
    number: u64,
    run: Vec<GlobalFrame>,
    validate: impl Fn(&GlobalFrame) -> bool,
    certified: impl Fn(&GlobalFrame) -> bool,
    past_deadline: impl Fn() -> bool,
) -> std::result::Result<Vec<GlobalFrame>, String> {
    let mut linked: Vec<GlobalFrame> = Vec::with_capacity(run.len());
    let mut is_certified: Vec<bool> = Vec::with_capacity(run.len());
    for (i, frame) in run.into_iter().enumerate() {
        let n = number + i as u64;
        let header = frame.header.as_ref().filter(|h| h.frame_number == n);
        let reason = match (
            header,
            linked.last().and_then(|below| below.header.as_ref()),
        ) {
            (None, _) => Some("served another height"),
            (Some(header), Some(below)) if !links_down(below, header) => {
                Some("does not link down to the frame below it")
            }
            _ if !validate(&frame) => Some("failed the genesis-prover, VDF and signature check"),
            _ => None,
        };
        if let Some(reason) = reason {
            if i == 0 {
                return Err(reason.into());
            }
            break;
        }
        is_certified.push(certified(&frame));
        linked.push(frame);
        let settled = i as u64 >= ANCHOR_DESCENT || is_certified.contains(&true);
        if settled && past_deadline() {
            break;
        }
    }
    if linked.is_empty() {
        return Err("served no frame".into());
    }
    let mut nearest_certified: Option<usize> = None;
    let mut accepted = vec![false; linked.len()];
    for i in (0..linked.len()).rev() {
        if is_certified[i] {
            nearest_certified = Some(i);
        }
        accepted[i] = nearest_certified.is_some_and(|j| (j - i) as u64 <= ANCHOR_DESCENT);
    }
    if !accepted[0] {
        return Err(format!(
            "carries no certificate of its own, nor does a frame up to {} linking down to it \
             (the linked run read reaches {})",
            number + ANCHOR_DESCENT,
            number + linked.len() as u64 - 1,
        ));
    }
    Ok(linked
        .into_iter()
        .zip(accepted)
        .filter_map(|(frame, accepted)| accepted.then_some(frame))
        .collect())
}

/// Whether `above` names `below` as its parent, one height up.
fn links_down(below: &GlobalFrameHeader, above: &GlobalFrameHeader) -> bool {
    above.frame_number == below.frame_number + 1
        && quil_crypto::poseidon::hash_bytes_to_32(&below.output)
            .is_ok_and(|id| above.parent_selector.as_slice() == id.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(number: u64, output: u8, parent: Option<u8>) -> GlobalFrameHeader {
        GlobalFrameHeader {
            frame_number: number,
            output: vec![output; 32],
            parent_selector: parent
                .map(|p| {
                    quil_crypto::poseidon::hash_bytes_to_32(&[p; 32])
                        .unwrap()
                        .to_vec()
                })
                .unwrap_or_default(),
            ..Default::default()
        }
    }

    fn frame(header: GlobalFrameHeader) -> GlobalFrame {
        GlobalFrame {
            header: Some(header),
            requests: vec![],
        }
    }

    struct NoFrames;
    impl quil_rpc::global_service::FrameLookup for NoFrames {
        fn get_latest_frame(&self) -> std::result::Result<GlobalFrame, String> {
            Err("no frames".into())
        }
        fn get_frame(&self, _: u64) -> std::result::Result<GlobalFrame, String> {
            Err("no frames".into())
        }
    }

    /// The committee a shard had around an anchor is rebuilt from the prover
    /// tree each GLOBAL header committed, synced from an archive at exactly
    /// that root: before a second prover joined, and after.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn committees_are_rebuilt_from_the_prover_trees_the_headers_commit() {
        use quil_types::crypto::Signer as _;
        let filter = vec![5u8; 33];
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_db = Arc::new(quil_store::RocksDb::open(archive_dir.path()).unwrap());
        let archive = super::super::worker_manager::build_thread_worker_hypergraph(
            &archive_db,
            Arc::new(quil_tries::ShaInclusionProver),
            false,
        );
        let first = quil_crypto::FalconSigner::generate();
        let second = quil_crypto::FalconSigner::generate();
        quil_engine::genesis::seed_active_prover_on_filter(
            &archive,
            first.public_key(),
            100,
            10,
            &filter,
        )
        .unwrap();
        let (_, before) = archive.serve_forest_head(&[0xff; 32], 0).unwrap();
        quil_engine::genesis::seed_active_prover_on_filter(
            &archive,
            second.public_key(),
            100,
            14,
            &filter,
        )
        .unwrap();
        let (_, after) = archive.serve_forest_head(&[0xff; 32], 0).unwrap();
        assert_ne!(before, after);

        let server = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(
            Arc::new(super::super::grpc::CrdtForestServer(archive.clone())),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    quil_types::proto::global::global_service_server::GlobalServiceServer::new(
                        server,
                    ),
                )
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        // Headers 14..=25 (anchors 15, 16): header 14 commits the tree after
        // frame 13 (only the first prover), the rest the tree after 14.
        let clock_dir = tempfile::tempdir().unwrap();
        let clock_db = quil_store::RocksDb::open(clock_dir.path()).unwrap();
        let clock = Arc::new(quil_store::RocksClockStore::new(clock_db.inner()));
        for n in 14..=25u64 {
            let root = if n <= 14 { before } else { after };
            let frame = GlobalFrame {
                header: Some(GlobalFrameHeader {
                    frame_number: n,
                    prover_tree_commitment: root.to_vec(),
                    ..Default::default()
                }),
                requests: vec![],
            };
            clock.put_global_frame(&frame, None).unwrap();
        }
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
            std::time::Duration::from_secs(60),
        ));
        pool.add(addr).await;
        let scratch = tempfile::tempdir().unwrap();
        let verifier = Arc::new(quil_engine::frame_validator::GlobalFrameVerifier::with_bls(
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            Arc::new(quil_crypto::FalconKeyConstructor),
        ));
        let service = HistoricalCommittees::new(
            pool,
            Vec::new(),
            clock,
            Arc::new(|_| false),
            verifier,
            Arc::new(quil_tries::ShaInclusionProver),
            scratch.path().join("tree"),
        )
        .with_connector(Arc::new(|addr: String| {
            Box::pin(async move {
                quil_rpc::ArchiveClient::connect_plaintext(&addr)
                    .await
                    .map_err(|e| QuilError::ExecutionUnavailable(e.to_string()))
            })
        }));
        let committees = service.committees(&filter, 15).await.unwrap();
        let only_first = vec![first.public_key().to_vec()];
        assert!(
            committees.contains(&only_first),
            "the tree before the second join"
        );
        assert!(
            committees
                .iter()
                .any(|c| c.len() == 2 && c.contains(&second.public_key().to_vec())),
            "the tree after it: {} committees",
            committees.len(),
        );
        assert_eq!(committees.len(), 2);
        // Header 15 onward commit one tree, already kept from the first call.
        assert_eq!(service.committees(&filter, 16).await.unwrap().len(), 1);
        // A header the node does not hold must come from an archive, as a
        // validated, certified run; this one validates nothing.
        assert!(service.committees(&filter, 40).await.is_err());
    }

    /// Archives failing a committee read in different ways are each counted
    /// in its error: the headers', whose kind stays the last one's, and the
    /// prover tree's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_committee_error_counts_every_archives_answer() {
        // It serves no frame 70 this node accepts, and no tree.
        let (service, _clock, _stores) = anchor_service(AnchorArchive).await;
        // Bound and never listening: a dial is refused.
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead = closed.local_addr().unwrap().to_string();
        service.pool.add(dead.clone()).await;

        let error = service.authenticated_headers(70, 71).await.unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("of 2 tried, 1 no connection, 1 failed this node's checks"),
            "header_answers: {text}"
        );
        assert!(
            !text.contains("network-wide") && !text.contains(&dead),
            "header_answers: {text}"
        );

        let header = GlobalFrameHeader::default();
        let mut scratch = service.state.lock().await;
        let tree = service.registry_at(&mut scratch, &header, [9; 32]).await;
        let Err(QuilError::ExecutionUnavailable(text)) = tree.map(|_| ()) else {
            panic!("tree_answers: not unavailable");
        };
        assert!(
            text.contains("of 2 tried, 1 no connection, 1 not held"),
            "tree_answers: {text}"
        );
    }

    /// The headers under a committee are checked on a blocking thread: one
    /// VDF each, they held up every other task of a runtime thread.
    #[tokio::test(flavor = "current_thread")]
    async fn a_committees_headers_are_checked_off_the_runtime() {
        let (mut service, _clock, _stores) = anchor_service(AnchorArchive).await;
        let threads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let noted = threads.clone();
        service.frame_validate = Arc::new(move |frame: &GlobalFrame| {
            noted.lock().unwrap().push(std::thread::current().id());
            frame.header.as_ref().unwrap().frame_number < 52
        });
        assert!(service.authenticated_headers(50, 53).await.is_err());
        let threads = threads.lock().unwrap();
        assert!(
            !threads.contains(&std::thread::current().id()),
            "CHECKED-ON-THE-RUNTIME"
        );
        assert_eq!(threads.len(), 3, "none past the first refused");
    }

    /// A committed root this node's own tree cannot take is not laid to the
    /// archives, nor called network-wide.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tree_this_nodes_own_state_refuses_is_not_said_not_held() {
        use quil_types::crypto::Signer as _;
        let (service, _clock, _stores) = anchor_service(AnchorArchive).await;
        let (second, _second_clock, _second_stores) = anchor_service(AnchorArchive).await;
        for addr in second.pool.archives().await {
            service.pool.add(addr).await;
        }
        let tree = service.fresh_tree().unwrap();
        quil_engine::genesis::seed_active_prover_on_filter(
            &tree.crdt,
            quil_crypto::FalconSigner::generate().public_key(),
            100,
            10,
            &[5; 33],
        )
        .unwrap();
        let mut scratch = service.state.lock().await;
        scratch.tree = Some(tree);
        // The committed tree is empty; this node's is not.
        let header = GlobalFrameHeader::default();
        let read = service.registry_at(&mut scratch, &header, [0; 32]).await;
        let Err(QuilError::ExecutionUnavailable(text)) = read.map(|_| ()) else {
            panic!("own_tree: not unavailable");
        };
        assert!(
            text.contains("at all 2 tried")
                && !text.contains("not held")
                && !text.contains("network-wide"),
            "own_tree: laid to the archives: {text}"
        );
    }

    /// Only a chain of consecutive frames, each naming the one below as its
    /// parent, is accepted up to the certified frame at its top.
    #[test]
    fn a_run_is_accepted_only_as_a_linked_chain() {
        let run = vec![
            frame(header(10, 1, None)),
            frame(header(11, 2, Some(1))),
            frame(header(12, 3, Some(2))),
        ];
        let headers = linked_headers(run, 2).unwrap();
        assert_eq!(
            headers.iter().map(|h| h.frame_number).collect::<Vec<_>>(),
            vec![10, 11]
        );

        let forged = vec![
            frame(header(10, 1, None)),
            frame(header(11, 2, Some(9))),
            frame(header(12, 3, Some(2))),
        ];
        assert!(
            linked_headers(forged, 2).is_err(),
            "a frame not linked to its parent"
        );
        let gap = vec![frame(header(10, 1, None)), frame(header(12, 3, Some(1)))];
        assert!(linked_headers(gap, 1).is_err(), "a skipped height");
    }

    const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);

    /// A GLOBAL anchor no archive serves is warned about the first time and
    /// then once per repeat interval, each frame on its own; a recovered
    /// frame's next failure is new, and only a bounded set is remembered.
    #[test]
    fn anchor_failures_are_warned_once_per_interval_and_frame() {
        let start = std::time::Instant::now();
        let mut warnings = AnchorWarnings::default();
        assert!(warnings.due(5, start));
        assert!(!warnings.due(5, start + MINUTE * 29));
        assert!(warnings.due(6, start + MINUTE));
        assert!(warnings.due(5, start + MINUTE * 30));
        assert!(!warnings.due(5, start + MINUTE * 31));
        warnings.recovered(5);
        assert!(warnings.due(5, start + MINUTE * 32));
        for frame in 100..200 {
            warnings.due(frame, start + MINUTE * 33);
        }
        assert_eq!(warnings.warned.len(), ANCHOR_WARNED_KEPT);
        assert!(
            !warnings.due(199, start + MINUTE * 34),
            "the newest are kept"
        );
    }

    /// A GLOBAL frame from prover `[1; 32]` (the test's allowlist) or not,
    /// carrying a legacy aggregate signature or none. Its header commits to
    /// requests (a `requests_root` not all zero), so without them it is the
    /// header alone.
    fn anchor(number: u64, allowed: bool, signed: bool) -> GlobalFrame {
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                requests_root: vec![7; 64],
                prover: vec![if allowed { 1 } else { 2 }; 32],
                public_key_signature_bls48581: signed.then(|| Bls48581AggregateSignature {
                    public_key: Some(Bls48581g2PublicKey {
                        key_value: vec![1; 8],
                    }),
                    signature: vec![2; 8],
                    bitmask: Vec::new(),
                }),
                ..Default::default()
            }),
            requests: vec![],
        }
    }

    /// Serves `anchor(n, true, true)` for every frame but 60 (unsigned, and 61
    /// does not link down to it), 70 (not from an allowed prover) and 80
    /// (another height).
    struct AnchorArchive;
    impl quil_rpc::global_service::FrameLookup for AnchorArchive {
        fn get_latest_frame(&self) -> std::result::Result<GlobalFrame, String> {
            Ok(anchor(200, true, true))
        }
        fn get_frame(&self, n: u64) -> std::result::Result<GlobalFrame, String> {
            Ok(match n {
                60 => anchor(60, true, false),
                70 => anchor(70, false, true),
                80 => anchor(81, true, true),
                n => anchor(n, true, true),
            })
        }
    }

    /// GLOBAL frame 100, whole: this node's head in [`anchor_service`].
    fn head() -> GlobalFrame {
        let mut frame = anchor(100, true, true);
        frame
            .requests
            .push(quil_types::proto::global::MessageBundle {
                timestamp: 100,
                ..Default::default()
            });
        frame
    }

    /// This node's anchor fetch from one plaintext archive serving `archive`,
    /// with GLOBAL frame 100 as this node's head; the guards keep the stores.
    async fn anchor_service<L: quil_rpc::global_service::FrameLookup + Send + Sync + 'static>(
        archive: L,
    ) -> (
        HistoricalCommittees,
        Arc<quil_store::RocksClockStore>,
        impl Sized,
    ) {
        let server = quil_rpc::GlobalRpcServer::new(Arc::new(archive));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    quil_types::proto::global::global_service_server::GlobalServiceServer::new(
                        server,
                    ),
                )
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });
        let clock_dir = tempfile::tempdir().unwrap();
        let clock_db = quil_store::RocksDb::open(clock_dir.path()).unwrap();
        let clock = Arc::new(quil_store::RocksClockStore::new(clock_db.inner()));
        clock.put_global_frame(&head(), None).unwrap();
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
            std::time::Duration::from_secs(60),
        ));
        pool.add(addr).await;
        let scratch = tempfile::tempdir().unwrap();
        let verifier = Arc::new(quil_engine::frame_validator::GlobalFrameVerifier::with_bls(
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            Arc::new(quil_crypto::FalconKeyConstructor),
        ));
        let service = HistoricalCommittees::new(
            pool,
            Vec::new(),
            clock.clone(),
            Arc::new(|frame: &GlobalFrame| {
                frame.header.as_ref().is_some_and(|h| h.prover == [1u8; 32])
            }),
            verifier,
            Arc::new(quil_tries::ShaInclusionProver),
            scratch.path().join("tree"),
        )
        .with_connector(Arc::new(|addr: String| {
            Box::pin(async move {
                quil_rpc::ArchiveClient::connect_plaintext(&addr)
                    .await
                    .map_err(|e| QuilError::ExecutionUnavailable(e.to_string()))
            })
        }));
        (service, clock, (clock_db, clock_dir, scratch))
    }

    /// A worker's GLOBAL anchor this node never held is fetched from an
    /// archive and kept only when it passes validation and is certified.
    /// Nothing at or above this node's head, nor the latest-frame alias, is
    /// fetched, and the head does not move.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn global_anchors_are_stored_only_validated_and_self_certified() {
        let (service, clock, _stores) = anchor_service(AnchorArchive).await;
        assert_eq!(
            service.global_anchor(50).await.unwrap(),
            anchor(50, true, true)
        );
        assert!(
            clock.get_global_frame(50).is_err(),
            "kept apart: nothing is pruned, so a stored frame counts as whole"
        );
        assert_eq!(
            service.global_anchor(50).await.unwrap(),
            anchor(50, true, true)
        );
        for n in [60, 70, 80, 150, 0] {
            assert!(service.global_anchor(n).await.is_err(), "frame {n}");
            assert!(
                clock.get_global_frame(n).is_err(),
                "frame {n} is not stored"
            );
        }
        assert_eq!(
            service.global_anchor(100).await.unwrap(),
            head(),
            "held frames are served"
        );
        assert_eq!(clock.get_latest_frame_number(), Some(100));
    }

    /// GLOBAL frame `n` from an allowed prover, the child of frame `n - 1`,
    /// with a legacy aggregate signature or none.
    fn linked(n: u64, signed: bool) -> GlobalFrame {
        let output = |n: u64| n.to_be_bytes().repeat(4);
        let mut frame = anchor(n, true, signed);
        let header = frame.header.as_mut().unwrap();
        header.output = output(n);
        header.parent_selector = quil_crypto::poseidon::hash_bytes_to_32(&output(n - 1))
            .unwrap()
            .to_vec();
        frame
    }

    /// Serves a chain of `linked` frames, signed except 20..=28, 30, 31 and
    /// 40; 31 is from a prover outside the allowlist.
    struct UncertifiedArchive;
    impl quil_rpc::global_service::FrameLookup for UncertifiedArchive {
        fn get_latest_frame(&self) -> std::result::Result<GlobalFrame, String> {
            Ok(linked(200, true))
        }
        fn get_frame(&self, n: u64) -> std::result::Result<GlobalFrame, String> {
            let mut frame = linked(n, !matches!(n, 20..=28 | 30 | 31 | 40));
            if n == 31 {
                frame.header.as_mut().unwrap().prover = vec![2; 32];
            }
            Ok(frame)
        }
    }

    /// An archive anchor without a certificate of its own is stored only when
    /// valid frames from the same archive, each the child of the one below,
    /// reach a certified frame at most `ANCHOR_DESCENT` above it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn uncertified_anchors_are_stored_only_below_a_linked_certified_frame() {
        let (service, clock, _stores) = anchor_service(UncertifiedArchive).await;
        assert_eq!(
            service.global_anchor(40).await.unwrap(),
            linked(40, false),
            "certified child"
        );
        assert_eq!(
            service.global_anchor(21).await.unwrap(),
            linked(21, false),
            "certified 8 frames above"
        );
        for n in [20, 30] {
            assert!(service.global_anchor(n).await.is_err(), "frame {n}");
            assert!(
                clock.get_global_frame(n).is_err(),
                "frame {n} is not stored"
            );
        }
        assert!(clock.get_global_frame(40).is_err(), "kept apart");
        assert_eq!(service.global_anchor(40).await.unwrap(), linked(40, false));
        assert_eq!(clock.get_latest_frame_number(), Some(100));
    }

    /// Serves [`UncertifiedArchive`]'s chain with a request bundle in every
    /// frame, counting the frames read whole; a header is read alone.
    struct BundledArchive(Arc<std::sync::atomic::AtomicUsize>);
    impl quil_rpc::global_service::FrameLookup for BundledArchive {
        fn get_latest_frame(&self) -> std::result::Result<GlobalFrame, String> {
            UncertifiedArchive.get_latest_frame()
        }
        fn get_frame(&self, n: u64) -> std::result::Result<GlobalFrame, String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut frame = UncertifiedArchive.get_frame(n)?;
            frame
                .requests
                .push(quil_types::proto::global::MessageBundle {
                    timestamp: n as i64,
                    ..Default::default()
                });
            Ok(frame)
        }
        fn get_frame_header(&self, n: u64) -> std::result::Result<GlobalFrameHeader, String> {
            UncertifiedArchive
                .get_frame(n)?
                .header
                .ok_or_else(|| "no header".to_string())
        }
    }

    /// An anchor is read as its header alone, as are the frames above it read
    /// to find its certificate, so the archive reads no request bundle.
    /// Below this node's request-retention boundary, where the store keeps
    /// headers only, it is stored; at or above it, where a stored frame
    /// counts as whole, the store keeps it apart.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anchors_are_fetched_as_headers() {
        let whole = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let read_whole = || whole.load(std::sync::atomic::Ordering::SeqCst);
        let (service, clock, _stores) = anchor_service(BundledArchive(whole.clone())).await;
        assert_eq!(
            clock.prune_global_frame_requests(70).unwrap().retained_from,
            Some(30)
        );

        assert_eq!(
            service.global_anchor(21).await.unwrap(),
            linked(21, false),
            "certified 8 frames above"
        );
        assert_eq!(
            read_whole(),
            0,
            "the anchor and the frames above it, as headers"
        );
        assert_eq!(clock.get_global_frame(21).unwrap(), linked(21, false));

        assert_eq!(service.global_anchor(40).await.unwrap(), linked(40, false));
        assert_eq!(read_whole(), 0, "above the boundary too");
        assert!(clock.get_global_frame(40).is_err(), "kept apart");
    }

    /// Serves [`UncertifiedArchive`]'s chain as headers, counting them; a
    /// whole frame it never serves in time, as an archive answering a
    /// regular node within its anchor deadline.
    struct HeaderArchive(Arc<std::sync::atomic::AtomicUsize>);
    impl quil_rpc::global_service::FrameLookup for HeaderArchive {
        fn get_latest_frame(&self) -> std::result::Result<GlobalFrame, String> {
            UncertifiedArchive.get_latest_frame()
        }
        fn get_frame(&self, n: u64) -> std::result::Result<GlobalFrame, String> {
            Err(format!("frame {n} whole: timed out"))
        }
        fn get_frame_header(&self, n: u64) -> std::result::Result<GlobalFrameHeader, String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            UncertifiedArchive
                .get_frame(n)?
                .header
                .ok_or_else(|| "no header".to_string())
        }
    }

    /// The anchor at this node's request-retention boundary is read as its
    /// header, as those below it are, and kept apart in the clock store,
    /// where a frame at the boundary counts as whole; asked for again, it is
    /// served without a read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_anchor_at_the_retention_boundary_is_read_as_a_header() {
        let headers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let read = || headers.load(std::sync::atomic::Ordering::SeqCst);
        let (service, clock, _stores) = anchor_service(HeaderArchive(headers.clone())).await;
        assert_eq!(
            clock.prune_global_frame_requests(60).unwrap().retained_from,
            Some(40)
        );
        let anchor = service.global_anchor(40).await.unwrap_or_else(|error| {
            panic!("BOUNDARY: the anchor at the retention boundary needed a whole frame: {error}")
        });
        assert_eq!(anchor, linked(40, false));
        assert!(
            clock.get_global_frame(40).is_err(),
            "BOUNDARY-STORED: a header at the boundary was stored as a whole frame"
        );
        let reads = read();
        assert_eq!(service.global_anchor(40).await.unwrap(), linked(40, false));
        assert_eq!(read(), reads, "served again without a read");
    }

    /// A worker's anchor fetched through this node's source and stored in
    /// this node's clock store, as a thread worker does, is its header: at
    /// the request-retention boundary, and with no boundary at all, it is
    /// never read as a whole frame there, so neither a peer nor the gap
    /// backfill takes it for one. Its header still reads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_worker_anchor_is_never_stored_as_a_whole_frame() {
        for keep in [Some(60), None] {
            let headers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (service, clock, _stores) = anchor_service(HeaderArchive(headers)).await;
            if let Some(keep) = keep {
                assert_eq!(
                    clock
                        .prune_global_frame_requests(keep)
                        .unwrap()
                        .retained_from,
                    Some(40)
                );
            }
            let cell = Arc::new(std::sync::OnceLock::new());
            assert!(cell.set(Arc::new(service)).is_ok());
            let store: &dyn quil_types::store::ClockStore = &*clock;
            quil_engine::global_anchor::ensure_global_anchor(
                store,
                &global_anchor_source(cell),
                40,
            )
            .await
            .unwrap();
            assert!(
                clock.get_global_frame(40).is_err(),
                "STORED-WHOLE: the anchor's header was stored as a whole frame \
                 (boundary {keep:?})"
            );
            assert_eq!(
                clock.get_global_frame_header(40).unwrap(),
                linked(40, false).header.unwrap(),
                "the header reads"
            );
            assert_eq!(clock.get_latest_frame_number(), Some(100));
        }
    }

    /// One run read for an anchor serves the anchors above it that a
    /// certified frame at most `ANCHOR_DESCENT` above reaches, with no
    /// further read; an anchor it did not accept is read again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_headers_above_an_anchor_are_read_in_one_run() {
        let headers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let read = || headers.load(std::sync::atomic::Ordering::SeqCst);
        let (service, clock, _stores) = anchor_service(HeaderArchive(headers.clone())).await;
        assert_eq!(service.global_anchor(21).await.unwrap(), linked(21, false));
        let reads = read();
        assert!(reads <= ANCHOR_RUN as usize, "{reads} headers read");
        for n in 22..=29 {
            assert_eq!(service.global_anchor(n).await.unwrap(), linked(n, n == 29));
        }
        assert_eq!(
            read(),
            reads,
            "RUN-ONCE: an anchor the run accepted was read again"
        );
        assert!(clock.get_global_frame(25).is_err(), "kept apart");
        assert!(service.global_anchor(30).await.is_err());
        assert!(read() > reads, "an anchor the run did not accept is read");
    }

    /// Serves a chain of certified [`linked`] frames as headers, the
    /// certificate of each padded by the given number of bytes.
    struct PaddedArchive(usize);
    impl quil_rpc::global_service::FrameLookup for PaddedArchive {
        fn get_latest_frame(&self) -> std::result::Result<GlobalFrame, String> {
            Ok(linked(200, true))
        }
        fn get_frame(&self, n: u64) -> std::result::Result<GlobalFrame, String> {
            Err(format!("frame {n} whole: timed out"))
        }
        fn get_frame_header(&self, n: u64) -> std::result::Result<GlobalFrameHeader, String> {
            let mut header = linked(n, true).header.unwrap();
            let certificate = header.public_key_signature_bls48581.as_mut().unwrap();
            certificate.signature.resize(8 + self.0, 0);
            Ok(header)
        }
    }

    /// A run ends at `ANCHOR_RUN` headers, or before the header that would
    /// take it past `ANCHOR_RUN_BYTES`; the anchor above it is read anew.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_is_bounded_in_headers_and_bytes() {
        // Reads past the bound may be in flight when the run ends, so what
        // the run accepted is told by the anchors served from it.
        let from_runs =
            |service: &HistoricalCommittees| service.backfill.lock().unwrap().interval.from_runs;
        for (pad, kept) in [(0, ANCHOR_RUN), (ANCHOR_RUN_BYTES / 4, 3)] {
            let archive = PaddedArchive(pad);
            let (service, _clock, _stores) = anchor_service(archive).await;
            service.global_anchor(10).await.unwrap();
            service.global_anchor(10 + kept - 1).await.unwrap();
            assert_eq!(from_runs(&service), 1, "the run's last header, pad {pad}");
            service.global_anchor(10 + kept).await.unwrap();
            assert_eq!(
                from_runs(&service),
                1,
                "RUN-BOUND: a run took a header past its bound (pad {pad})"
            );
        }
    }

    /// A run's anchor is accepted only through unbroken links to a certified
    /// frame above it: a header naming another parent, or at another height,
    /// cuts the run there.
    #[test]
    fn a_run_is_cut_at_its_first_unlinked_header() {
        let never = || false;
        let validate = |_: &GlobalFrame| true;
        let certified = |frame: &GlobalFrame| {
            frame
                .header
                .as_ref()
                .is_some_and(|h| h.public_key_signature_bls48581.is_some())
        };
        let run: Vec<GlobalFrame> = (10..=15).map(|n| linked(n, n == 15)).collect();
        assert_eq!(
            accepted_run(10, run.clone(), validate, certified, never).unwrap(),
            run
        );

        let mut forged = run.clone();
        forged[3].header.as_mut().unwrap().parent_selector = vec![9; 32];
        let Err(error) = accepted_run(10, forged, validate, certified, never) else {
            panic!("LINK: a header naming another parent was trusted");
        };
        assert!(error.contains("no certificate"), "{error}");

        let mut skipped = run.clone();
        skipped.remove(3);
        assert!(
            accepted_run(10, skipped, validate, certified, never).is_err(),
            "a skipped height"
        );
        assert_eq!(
            accepted_run(11, run.clone(), validate, certified, never).unwrap_err(),
            "served another height"
        );
        assert_eq!(
            accepted_run(10, run, |_: &GlobalFrame| false, certified, never).unwrap_err(),
            "failed the genesis-prover, VDF and signature check"
        );
    }

    /// Past the fetch's deadline a run's headers are checked only until the
    /// anchor's fate is settled: a certified frame close enough above it,
    /// or `ANCHOR_DESCENT` headers above it without one. Before it, all are.
    #[test]
    fn a_run_past_its_deadline_is_checked_only_until_its_anchor_settles() {
        let certified = |frame: &GlobalFrame| {
            frame
                .header
                .as_ref()
                .is_some_and(|h| h.public_key_signature_bls48581.is_some())
        };
        let checks = std::cell::Cell::new(0u64);
        let validate = |_: &GlobalFrame| {
            checks.set(checks.get() + 1);
            true
        };
        let last = 10 + ANCHOR_RUN - 1;
        for (signed, past, expect_checks, expect_kept) in [
            (10, false, ANCHOR_RUN, 1),
            (10, true, 1, 1),
            (13, true, 4, 4),
            (last, true, ANCHOR_DESCENT + 1, 0),
        ] {
            checks.set(0);
            let run: Vec<GlobalFrame> = (10..=last).map(|n| linked(n, n == signed)).collect();
            let kept = accepted_run(10, run, validate, certified, || past)
                .map_or(0, |accepted| accepted.len() as u64);
            assert_eq!(
                checks.get(),
                expect_checks,
                "CHECK-DEADLINE: headers checked past the anchor's settling \
                 (certified {signed}, past deadline {past})"
            );
            assert_eq!(
                kept, expect_kept,
                "certified {signed}, past deadline {past}"
            );
        }
    }

    /// A backfill starts at the first missing anchor, is summarized each
    /// interval (retries at the boundary counted, the time to the tip at
    /// the interval's pace) and ends after an interval without a request.
    #[test]
    fn a_backfill_is_summarized_until_an_interval_without_requests() {
        let t = std::time::Instant::now();
        let at = |secs: u64| t + std::time::Duration::from_secs(secs);
        let mut backfill = Backfill::default();
        assert!(backfill.request(100, 1000, Some(500), t), "started");
        assert!(!backfill.request(500, 1000, Some(500), t));
        backfill.failed(500);
        assert!(!backfill.request(500, 1010, Some(500), at(10)));
        backfill.fetched("a", 32);
        backfill.served(500, false);
        let (counts, close) = backfill.close(300, at(300));
        assert_eq!(
            (counts.requests, counts.failures, counts.retries),
            (3, 1, 1)
        );
        assert_eq!((counts.boundary_retries, counts.headers), (1, 32));
        assert_eq!(counts.archives(), "a=32");
        // 400 gained on a head that moved 10: 510 behind, closing by 390 per interval.
        assert_eq!(
            close,
            BackfillClose::Running {
                behind: 510,
                tip_secs: Some(392)
            }
        );
        backfill.request(500, 1020, Some(510), at(400));
        backfill.served(500, true);
        assert_eq!(
            backfill.close(300, at(600)).1,
            BackfillClose::Running {
                behind: 520,
                tip_secs: None
            },
            "not closing on the head"
        );
        let (total, close) = backfill.close(300, at(900));
        assert_eq!(
            close,
            BackfillClose::Ended { secs: 900 },
            "END: a backfill without a request for a whole interval did not end"
        );
        assert_eq!((total.requests, total.from_runs, total.runs), (4, 1, 1));
        assert!(backfill.request(600, 1100, None, at(1000)), "a new one");
    }
}
