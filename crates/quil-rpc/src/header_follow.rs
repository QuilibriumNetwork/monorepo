//! Follows GLOBAL by header instead of by gossiped whole frame.
//!
//! A regular node keeps a GLOBAL frame as its header alone and does not
//! execute it, yet receives every frame whole. With
//! `QUIL_GLOBAL_HEADER_FOLLOW=1` (off by default) it leaves the GLOBAL frame
//! topic and asks its archives for each next header instead.
//!
//! The switch takes no effect on a node that needs the request bundles: an
//! archive, a store that keeps them (`QUIL_STORE_GLOBAL_REQUESTS=1`), network
//! 99, or one whose GLOBAL head is below the committee handoff.
//!
//! The node leaves the topic only after a steady run of headers, during which
//! it stores nothing from them, and joins it again once no newer header came
//! for [`REJOIN_AFTER`]. A network that stopped gives no such run, so the node
//! stays on the topic until it moves again.
//!
//! The poll asks for the next number every [`POLL_EVERY`]. An archive that
//! does not hold it yet answers from one key lookup with an error of a few
//! hundred bytes, where the latest header is about 20 KB, so the short
//! interval costs little and a header arrives one second late on average. A
//! number the chain skipped never answers: after [`LATEST_AFTER`] without a
//! new header the latest is asked for and taken past the hole, which the
//! archive poller then fills.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::future::BoxFuture;
use prost::Message as _;
use quil_engine::frame_validator::{global_frame_body_matches_requests_root, GlobalFrameVerifier};
use quil_engine::own_prover_ops::OwnProverOps;
use quil_store::{header_is_enough, lacks_its_requests, RocksClockStore};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader, MessageBundle};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::archive_client::{error_chain, ArchiveClient, ArchiveClientError};
use crate::frame_sync::{
    stored_head, verifier_block_held, ArchiveEndpointPool, BlockHeld, FrameValidator,
    GossipFreshness,
};

/// The switch: `1` follows GLOBAL by header.
pub const HEADER_FOLLOW_ENV: &str = "QUIL_GLOBAL_HEADER_FOLLOW";

/// Between two questions for the next header.
const POLL_EVERY: Duration = Duration::from_secs(2);
/// Without a new header for this long, the latest is asked for.
const LATEST_AFTER: Duration = Duration::from_secs(30);
/// Without a new header for this long, the node is on the GLOBAL topic.
const REJOIN_AFTER: Duration = Duration::from_secs(120);
/// The same two waits while GLOBAL has stood for [`REJOIN_AFTER`].
const STALLED_POLL_EVERY: Duration = Duration::from_secs(10);
const STALLED_LATEST_AFTER: Duration = Duration::from_secs(60);
/// The run of headers, none [`REJOIN_AFTER`] after the one before, that takes
/// the node off the topic.
const STEADY_FOR: Duration = Duration::from_secs(240);
const STEADY_HEADERS: u32 = 20;
/// Headers this node's record may differ by from the ones asked for while it
/// is on the topic: past it the record is followed.
const NEAR: u64 = 8;
/// Longest wait for a dial or an answer.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// An archive is asked for this long, then the next in rotation.
const ROTATE_AFTER: Duration = Duration::from_secs(300);
/// Between two attempts at a request body.
const BODY_RETRY: Duration = Duration::from_secs(5);
/// Bodies owed at most, about 15 minutes of frames; the lowest go first.
const MAX_OWED: usize = 64;
const REPORT_EVERY: Duration = Duration::from_secs(600);
/// A check of a request body that takes longer is warned of.
const SLOW_BODY_CHECK: Duration = Duration::from_secs(1);

/// Leaves the GLOBAL frame topic (`false`) or joins it (`true`).
pub type TopicSwitch = Arc<dyn Fn(bool) -> BoxFuture<'static, ()> + Send + Sync>;

/// Dials an archive.
pub type ArchiveConnector = Arc<
    dyn Fn(String) -> BoxFuture<'static, Result<ArchiveClient, ArchiveClientError>> + Send + Sync,
>;

/// What [`HeaderFollow::run`] works with.
pub struct HeaderFollowConfig {
    pub pool: Arc<ArchiveEndpointPool>,
    pub clock: Arc<RocksClockStore>,
    /// Stamped with each header taken off the topic, as with a gossiped frame:
    /// the archive poller hands stored frames on by it.
    pub freshness: Arc<GossipFreshness>,
    pub verifier: Arc<GlobalFrameVerifier>,
    /// Whether a header is authentic and final. The certificate signs the
    /// VDF's output alone and only the VDF binds `requests_root`, so it checks
    /// both.
    pub check: FrameValidator,
    /// Told the number of each header stored off the topic.
    pub accepted: Arc<dyn Fn(u64) + Send + Sync>,
    pub topic: TopicSwitch,
    pub ops: &'static OwnProverOps,
}

/// Why a served header was not taken.
#[derive(Debug)]
pub enum HeaderRefused {
    /// It has no number, or failed [`HeaderFollowConfig::check`].
    NotFinal,
    /// This node executes the frame at its height from the request bundles.
    BeforeHandoff,
    /// This node's store failed.
    Store(quil_types::error::QuilError),
}

/// Takes `frame`, a header an archive served: it is checked unless the record
/// already holds its block, and stored if `store`. `Ok` says whether the
/// record held it.
pub fn take_header(
    clock: &RocksClockStore,
    check: &FrameValidator,
    held: impl FnOnce(&GlobalFrame) -> bool,
    frame: &GlobalFrame,
    store: bool,
) -> Result<bool, HeaderRefused> {
    let header = frame.header.as_ref().ok_or(HeaderRefused::NotFinal)?;
    let held = held(frame);
    if !held && !check(frame) {
        return Err(HeaderRefused::NotFinal);
    }
    if !clock.strips_at(header.frame_number) {
        return Err(HeaderRefused::BeforeHandoff);
    }
    if store && !held {
        header_is_enough(clock.put_final_global_header(header)).map_err(HeaderRefused::Store)?;
    }
    Ok(held)
}

/// The two reads of an archive the follower makes.
#[tonic::async_trait]
pub(crate) trait HeaderSource: Send {
    /// GLOBAL frame `number` (0: the latest) as its header alone.
    async fn header(&mut self, number: u64) -> Result<GlobalFrame, ArchiveClientError>;
    async fn whole(&mut self, number: u64) -> Result<GlobalFrame, ArchiveClientError>;
}

#[tonic::async_trait]
impl HeaderSource for ArchiveClient {
    async fn header(&mut self, number: u64) -> Result<GlobalFrame, ArchiveClientError> {
        self.get_global_frame_header_only(number).await
    }
    async fn whole(&mut self, number: u64) -> Result<GlobalFrame, ArchiveClientError> {
        self.get_global_frame(number).await
    }
}

/// Counts since the last report.
#[derive(Default)]
struct Counts {
    /// How long after its header's timestamp each frame came, in ms.
    polled: Vec<u64>,
    whole: Vec<u64>,
    header_bytes: u64,
    whole_bytes: u64,
    own_bodies: u64,
    own_body_bytes: u64,
    missed_bodies: u64,
    filled: u64,
    filled_bytes: u64,
    polls: u64,
    failures: u64,
    leaves: u64,
    rejoins: u64,
}

/// The nearest-rank percentile of `late`, sorted; none of none.
fn percentile(late: &[u64], percent: usize) -> Option<u64> {
    let rank = (late.len() * percent).div_ceil(100);
    late.get(rank.checked_sub(1)?).copied()
}

fn lateness_ms(header: &GlobalFrameHeader) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64);
    now.saturating_sub(header.timestamp).max(0) as u64
}

fn number(frame: &GlobalFrame) -> u64 {
    frame.header.as_ref().map_or(0, |h| h.frame_number)
}

/// This node's following of GLOBAL by header, shared by the task that runs it
/// ([`Self::run`]), the archive poller and the gossip receiver. Built only
/// with the switch on.
#[derive(Default)]
pub struct HeaderFollow {
    /// The archive poller read its start: the record is not about to jump.
    started: Notify,
    off_topic: AtomicBool,
    /// Headers taken while one of this node's operations was awaited, whose
    /// request bundles are still to be read for it.
    owed: Mutex<BTreeMap<u64, GlobalFrameHeader>>,
    owes: Notify,
    counts: Mutex<Counts>,
}

/// An archive being asked.
struct Asked<S> {
    endpoint: String,
    source: S,
    since: Instant,
}

impl HeaderFollow {
    /// The follower, if the switch is on and this node does not need the
    /// request bundles; a warning says why it has no effect otherwise.
    pub fn new(archive: bool, network: u8, strips_requests: bool) -> Option<Arc<Self>> {
        let switch = std::env::var(HEADER_FOLLOW_ENV).is_ok_and(|value| value == "1");
        if !switch {
            return None;
        }
        let reason = if archive {
            "an archive executes and serves whole GLOBAL frames"
        } else if network == 99 {
            "network 99 executes GLOBAL frames from their requests"
        } else if !strips_requests {
            "this node's store keeps the requests of GLOBAL frames"
        } else {
            return Some(Arc::default());
        };
        refuse(reason);
        None
    }

    pub(crate) fn start(&self) {
        self.started.notify_one();
    }

    /// Whether GLOBAL comes to this node as headers now.
    pub fn off_topic(&self) -> bool {
        self.off_topic.load(Ordering::Acquire)
    }

    fn counts(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn owed(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, GlobalFrameHeader>> {
        self.owed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Gossip delivered `frame`, checked and read for this node's operations.
    pub fn note_whole(&self, frame: &GlobalFrame) {
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        self.owed().remove(&header.frame_number);
        let mut counts = self.counts();
        counts.whole.push(lateness_ms(header));
        counts.whole_bytes += frame.encoded_len() as u64;
    }

    /// The archive poller fetched `frame` while this node is off the topic.
    pub(crate) fn note_filled(&self, frame: &GlobalFrame) {
        if self.off_topic() && !frame.requests.is_empty() {
            let mut counts = self.counts();
            counts.filled += 1;
            counts.filled_bytes += frame.encoded_len() as u64;
        }
    }

    /// Follows GLOBAL until `cancel`, or until the switch turns out to have no
    /// effect on this node.
    pub async fn run(
        self: Arc<Self>,
        config: HeaderFollowConfig,
        connect: ArchiveConnector,
        cancel: CancellationToken,
    ) {
        self.follow(&config, &move |endpoint| connect(endpoint), cancel)
            .await;
    }

    pub(crate) async fn follow<S, F, C>(
        &self,
        config: &HeaderFollowConfig,
        connect: &C,
        cancel: CancellationToken,
    ) where
        S: HeaderSource,
        C: Fn(String) -> F + Sync,
        F: std::future::Future<Output = Result<S, ArchiveClientError>> + Send,
    {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = self.started.notified() => {}
        }
        let Some(head) = stored_head(&config.clock, &cancel).await else {
            return;
        };
        info!(
            head,
            poll_every_s = POLL_EVERY.as_secs(),
            "GLOBAL headers are read from the archives; this node leaves the GLOBAL frame topic \
             after a steady run of them"
        );
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = self.follow_headers(config, connect, head) => {}
            _ = self.fetch_owed(config, connect) => {}
            _ = self.report() => {}
        }
    }

    /// The next archive in rotation, dialed.
    async fn dial<S, F, C>(
        &self,
        pool: &ArchiveEndpointPool,
        connect: &C,
    ) -> Result<Asked<S>, &'static str>
    where
        C: Fn(String) -> F,
        F: std::future::Future<Output = Result<S, ArchiveClientError>>,
    {
        let Some(endpoint) = pool.next().await else {
            return Err("no archive to ask: none is known, or each failed lately");
        };
        let error = match tokio::time::timeout(CALL_TIMEOUT, connect(endpoint.clone())).await {
            Ok(Ok(source)) => {
                return Ok(Asked {
                    endpoint,
                    source,
                    since: Instant::now(),
                })
            }
            Ok(Err(error)) if error.is_own_endpoint() => {
                pool.mark_own(&endpoint).await;
                return Err("only this node's own endpoint was tried");
            }
            Ok(Err(error)) => Some(error),
            Err(_) => None,
        };
        self.failed(pool, &endpoint, error.as_ref()).await;
        Err("no archive could be reached")
    }

    /// `endpoint` failed: it is left out of the rotation for a while.
    async fn failed(
        &self,
        pool: &ArchiveEndpointPool,
        endpoint: &str,
        error: Option<&ArchiveClientError>,
    ) {
        self.counts().failures += 1;
        debug!(
            endpoint,
            error = %error.map_or_else(|| "no answer in time".to_string(), |e| error_chain(e)),
            "GLOBAL header read failed"
        );
        pool.blacklist(endpoint).await;
        pool.note_unanswered(endpoint, error);
    }

    async fn follow_headers<S, F, C>(&self, config: &HeaderFollowConfig, connect: &C, head: u64)
    where
        S: HeaderSource,
        C: Fn(String) -> F,
        F: std::future::Future<Output = Result<S, ArchiveClientError>>,
    {
        let pool = &config.pool;
        let held = verifier_block_held(config.verifier.clone());
        let mut cursor = head;
        // When a header last moved `cursor`, and when the latest was asked for.
        let mut advanced = Instant::now();
        let mut looked = advanced;
        // The start of the present run and the headers in it.
        let mut run: Option<(Instant, u32)> = None;
        let mut asked: Option<Asked<S>> = None;
        let mut trouble = "no archive was asked yet";
        loop {
            let off_topic = self.off_topic();
            let stalled = advanced.elapsed() >= REJOIN_AFTER;
            if off_topic && stalled {
                self.rejoin(config, cursor, advanced.elapsed(), trouble)
                    .await;
                run = None;
                continue;
            }
            let (every, latest_after) = if stalled {
                (STALLED_POLL_EVERY, STALLED_LATEST_AFTER)
            } else {
                (POLL_EVERY, LATEST_AFTER)
            };
            // Off the topic nothing outlasts the time to join it again.
            let limit = off_topic.then(|| advanced + REJOIN_AFTER);
            let pause = Instant::now() + every;
            let pause = tokio::time::sleep_until(limit.map_or(pause, |limit| pause.min(limit)));
            if !off_topic {
                // What the topic and the poller stored since is followed.
                if let Ok(Some(stored)) = config.clock.latest_frame_number() {
                    if stored > cursor + NEAR {
                        cursor = stored;
                    }
                }
            }
            if asked
                .as_ref()
                .is_some_and(|a| a.since.elapsed() >= ROTATE_AFTER)
            {
                asked = None;
            }
            if asked.is_none() {
                match within(limit, self.dial(pool, connect)).await {
                    Some(Ok(dialed)) => asked = Some(dialed),
                    Some(Err(why)) => {
                        trouble = why;
                        pause.await;
                        continue;
                    }
                    None => continue,
                }
            }
            let Some(archive) = asked.as_mut() else {
                continue;
            };
            let look = advanced.max(looked).elapsed() >= latest_after;
            let ask = if look { 0 } else { cursor + 1 };
            self.counts().polls += 1;
            let answer = tokio::time::timeout(CALL_TIMEOUT, archive.source.header(ask));
            let Some(answer) = within(limit, answer).await else {
                trouble = "an archive does not answer";
                asked = None;
                continue;
            };
            if look {
                looked = Instant::now();
            }
            let frame = match answer {
                Ok(Ok(frame)) => frame,
                Ok(Err(ArchiveClientError::Rpc(status)))
                    if status.code() == tonic::Code::NotFound =>
                {
                    pool.note_answered(&archive.endpoint);
                    trouble = "the archives hold no newer GLOBAL frame";
                    pause.await;
                    continue;
                }
                Ok(Err(ArchiveClientError::Rpc(status)))
                    if status.message().contains("not currently syncable") =>
                {
                    pool.note_answered(&archive.endpoint);
                    trouble = "an archive does not serve at present";
                    asked = None;
                    pause.await;
                    continue;
                }
                failed => {
                    let error = failed.ok().and_then(Result::err);
                    self.failed(pool, &archive.endpoint, error.as_ref()).await;
                    trouble = "an archive does not serve headers";
                    asked = None;
                    pause.await;
                    continue;
                }
            };
            pool.note_answered(&archive.endpoint);
            self.counts().header_bytes += frame.encoded_len() as u64;
            let served = number(&frame);
            if look && served <= cursor {
                // Another archive may hold a newer one.
                trouble = "the archives hold no newer GLOBAL frame";
                asked = None;
                pause.await;
                continue;
            }
            let taken = if look || served == ask {
                self.take(config, &held, frame, off_topic).await
            } else {
                Err(HeaderRefused::NotFinal)
            };
            match taken {
                Ok(()) => {}
                Err(HeaderRefused::BeforeHandoff) if !off_topic => {
                    refuse("GLOBAL is below the committee handoff, where this node executes it");
                    return;
                }
                Err(HeaderRefused::Store(error)) => {
                    self.counts().failures += 1;
                    trouble = "this node's store failed";
                    quil_engine::bounded_warn::note_retry(HEADER_STORE, served, Some(&error));
                    pause.await;
                    continue;
                }
                Err(refused) => {
                    self.failed(pool, &archive.endpoint, None).await;
                    trouble = "an archive served a header that is not final";
                    if let Some(attempts) =
                        quil_engine::bounded_warn::due("GLOBAL header refused", &[], &[])
                    {
                        warn!(
                            attempts,
                            scope = "peer",
                            endpoint = %archive.endpoint,
                            asked = ask,
                            served,
                            ?refused,
                            until = "another archive serves it",
                            "an archive's GLOBAL header was refused: its certificate or VDF does \
                             not hold, or it is not the frame asked for"
                        );
                    }
                    asked = None;
                    pause.await;
                    continue;
                }
            }
            let now = Instant::now();
            run = match run.filter(|_| now - advanced < REJOIN_AFTER) {
                Some((since, headers)) => Some((since, headers.saturating_add(1))),
                None => Some((now, 1)),
            };
            cursor = served;
            advanced = now;
            let steady = run.is_some_and(|(since, headers)| {
                headers >= STEADY_HEADERS && now - since >= STEADY_FOR
            });
            if steady && !off_topic {
                // The headers from this node's own record on are stored.
                let stored = config.clock.latest_frame_number().ok().flatten();
                if let Some(stored) = stored.filter(|stored| stored + NEAR >= cursor) {
                    cursor = cursor.min(stored);
                    self.leave(config, cursor).await;
                }
            }
        }
    }

    async fn leave(&self, config: &HeaderFollowConfig, head: u64) {
        self.off_topic.store(true, Ordering::Release);
        self.counts().leaves += 1;
        (config.topic)(false).await;
        info!(
            head,
            rejoin_after_s = REJOIN_AFTER.as_secs(),
            "left the GLOBAL frame topic: GLOBAL is followed by header"
        );
    }

    async fn rejoin(
        &self,
        config: &HeaderFollowConfig,
        head: u64,
        since: Duration,
        reason: &'static str,
    ) {
        self.off_topic.store(false, Ordering::Release);
        self.counts().rejoins += 1;
        (config.topic)(true).await;
        warn!(
            scope = "network",
            head,
            secs_without_header = since.as_secs(),
            reason,
            action = "none if GLOBAL stopped for every node; else check this node's outbound TCP \
                      connections to the archives",
            until = "headers come steadily again for four minutes",
            "joined the GLOBAL frame topic again: no newer GLOBAL header came"
        );
    }

    /// Checks `frame` and, off the topic, stores it and moves the head.
    async fn take(
        &self,
        config: &HeaderFollowConfig,
        held: &BlockHeld,
        frame: GlobalFrame,
        off_topic: bool,
    ) -> Result<(), HeaderRefused> {
        let (clock, check, held) = (config.clock.clone(), config.check.clone(), held.clone());
        // The VDF check and the write hold a thread.
        let checked = tokio::task::spawn_blocking(move || {
            let taken = take_header(&clock, &check, |f| held(&clock, f), &frame, off_topic);
            (taken, frame)
        })
        .await;
        let (held, frame) = match checked {
            Ok((taken, frame)) => (taken?, frame),
            Err(_) => return Err(HeaderRefused::NotFinal),
        };
        let bodiless = lacks_its_requests(&frame);
        let Some(header) = frame.header else {
            return Err(HeaderRefused::NotFinal);
        };
        self.counts().polled.push(lateness_ms(&header));
        if !off_topic {
            return Ok(());
        }
        let number = header.frame_number;
        if !held {
            quil_engine::bounded_warn::note_retry::<quil_types::error::QuilError>(
                HEADER_STORE,
                number,
                None,
            );
            if bodiless && config.ops.pending() {
                self.owe(header);
            }
        }
        (config.accepted)(number);
        config.freshness.stamp(number);
        Ok(())
    }

    fn owe(&self, header: GlobalFrameHeader) {
        let mut owed = self.owed();
        owed.insert(header.frame_number, header);
        if owed.len() > MAX_OWED {
            owed.pop_first();
            self.counts().missed_bodies += 1;
        }
        drop(owed);
        self.owes.notify_one();
    }

    /// The lowest owed body; none are owed once no operation is awaited.
    fn next_owed(&self, ops: &OwnProverOps) -> Option<GlobalFrameHeader> {
        let mut owed = self.owed();
        if !ops.pending() {
            owed.clear();
        }
        owed.first_key_value().map(|(_, header)| header.clone())
    }

    /// Reads the owed request bundles, lowest first, on a connection of its
    /// own: a body can take as long as several polls.
    async fn fetch_owed<S, F, C>(&self, config: &HeaderFollowConfig, connect: &C)
    where
        S: HeaderSource,
        C: Fn(String) -> F,
        F: std::future::Future<Output = Result<S, ArchiveClientError>>,
    {
        let mut asked: Option<Asked<S>> = None;
        loop {
            let Some(header) = self.next_owed(config.ops) else {
                asked = None;
                self.owes.notified().await;
                continue;
            };
            let archive = match asked.as_mut() {
                Some(archive) => archive,
                None => match self.dial(&config.pool, connect).await {
                    Ok(dialed) => asked.insert(dialed),
                    Err(_) => {
                        tokio::time::sleep(BODY_RETRY).await;
                        continue;
                    }
                },
            };
            let number = header.frame_number;
            let answer = tokio::time::timeout(CALL_TIMEOUT * 3, archive.source.whole(number)).await;
            let error = match answer {
                Ok(Ok(frame)) => {
                    let bytes = frame.encoded_len() as u64;
                    {
                        let mut counts = self.counts();
                        counts.own_bodies += 1;
                        counts.own_body_bytes += bytes;
                    }
                    let (requests, good) = checked_body(header, frame.requests, bytes).await;
                    if good {
                        // Gossip may have read it meanwhile.
                        if self.owed().remove(&number).is_some() {
                            config.ops.observe_frame(number, &requests);
                        }
                        continue;
                    }
                    None
                }
                Ok(Err(error)) => Some(error),
                Err(_) => None,
            };
            self.counts().failures += 1;
            debug!(
                endpoint = %archive.endpoint,
                frame = number,
                error = %error.map_or_else(
                    || "no answer in time, or requests its header does not commit to".to_string(),
                    |e| error_chain(&e),
                ),
                "GLOBAL requests for this node's operation not read; the next archive is asked"
            );
            asked = None;
            tokio::time::sleep(BODY_RETRY).await;
        }
    }

    async fn report(&self) {
        loop {
            tokio::time::sleep(REPORT_EVERY).await;
            let mut counts = std::mem::take(&mut *self.counts());
            counts.polled.sort_unstable();
            counts.whole.sort_unstable();
            info!(
                off_topic = self.off_topic(),
                headers_polled = counts.polled.len(),
                polled_late_p50_ms = percentile(&counts.polled, 50),
                polled_late_p90_ms = percentile(&counts.polled, 90),
                header_bytes = counts.header_bytes,
                whole_frames = counts.whole.len(),
                whole_late_p50_ms = percentile(&counts.whole, 50),
                whole_late_p90_ms = percentile(&counts.whole, 90),
                whole_bytes = counts.whole_bytes,
                own_operation_bodies = counts.own_bodies,
                own_operation_body_bytes = counts.own_body_bytes,
                own_operation_bodies_missed = counts.missed_bodies,
                gap_fill_bodies = counts.filled,
                gap_fill_body_bytes = counts.filled_bytes,
                polls = counts.polls,
                failures = counts.failures,
                topic_leaves = counts.leaves,
                topic_rejoins = counts.rejoins,
                interval_s = REPORT_EVERY.as_secs(),
                "GLOBAL header follow"
            );
        }
    }
}

/// `requests`, of `bytes`, with whether they are those `header` commits to.
/// Checked off the runtime: a body can hold tens of megabytes.
async fn checked_body(
    header: GlobalFrameHeader,
    requests: Vec<MessageBundle>,
    bytes: u64,
) -> (Vec<MessageBundle>, bool) {
    let frame = header.frame_number;
    let (requests, (good, took)) = quil_engine::off_runtime::checked(requests, move |requests| {
        let started = std::time::Instant::now();
        #[cfg(test)]
        tests::body_check_begins();
        let good = global_frame_body_matches_requests_root(&header, requests);
        (good, started.elapsed())
    })
    .await;
    if took > SLOW_BODY_CHECK {
        let reason = "slow check of a GLOBAL body for this node's operation";
        if let Some(attempts) = quil_engine::bounded_warn::due(reason, &[], &[]) {
            warn!(
                attempts,
                frame,
                bundles = requests.len(),
                bytes,
                ms = took.as_millis() as u64,
                scope = "this node",
                action = "check this node's CPU load: it learns later that its operation was \
                          included",
                "checking the requests of a GLOBAL frame for this node's operation took over 1 s"
            );
        }
    }
    (requests, good)
}

/// The duty of storing a header read off the topic.
const HEADER_STORE: &str = "store followed GLOBAL header";

/// `work`, unless `limit` comes first.
async fn within<T>(
    limit: Option<Instant>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    match limit {
        Some(limit) => tokio::time::timeout_at(limit, work).await.ok(),
        None => Some(work.await),
    }
}

/// The switch has no effect on this node.
fn refuse(reason: &'static str) {
    warn!(
        scope = "this node",
        reason,
        action = "unset QUIL_GLOBAL_HEADER_FOLLOW on this node",
        "QUIL_GLOBAL_HEADER_FOLLOW has no effect: whole GLOBAL frames are received as before"
    );
}

#[cfg(test)]
#[path = "header_follow_tests.rs"]
mod tests;
