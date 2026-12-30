//! Production [`ProverMessageTransport`] impl.
//!
//! Fans bundle bytes out to every known archive over gRPC (mTLS via
//! the local Ed448 seed) and concurrently publishes the same bytes on
//! `GLOBAL_PROVER` via BlossomSub. Mirrors the previous inline logic
//! that lived in `ProverPipeline::publish_prover_message` before the
//! transport abstraction was introduced.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use tracing::{debug, error, info, warn};

use quil_engine::message_collector::SEAL_WAIT_STALE;
use quil_engine::prover_message_transport::ProverMessageTransport;
use quil_engine::storage_epoch_batch::ArchiveAnswer;
use quil_rpc::archive_client::{ArchiveClientError, SharedSubmitError};
use quil_rpc::{ArchiveClient, ArchiveEndpointPool};
use quil_types::error::{QuilError, Result};
use quil_types::proto::global::GlobalFrameHeader;
use quil_types::store::ClockStore;

use crate::master_node::reward_proofs::{
    flush_reward_proof_summary, report_reward_proof_summary, reward_proof_delivery, DeliveryCounts,
    RewardProofDelivery,
};

const GLOBAL_PROVER_BITMASK: &[u8] = &[0x00, 0x00, 0x00];

/// Production transport: gRPC fan-out to archives, optionally also
/// BlossomSub publish.
pub struct ProdProverMessageTransport {
    pub archive_pool: Arc<ArchiveEndpointPool>,
    pub clock_store: Arc<dyn ClockStore>,
    pub p2p_handle: quil_p2p::node::P2PHandle,
    /// Ed448 seed for mTLS to archives. `None` when this node lacks an
    /// Ed448 identity (e.g. read-only client mode); in that case the
    /// gRPC fan-out is skipped and only BlossomSub carries the bundle.
    pub falcon_signing_key: Option<Vec<u8>>,
    /// When false, the BlossomSub publish on GLOBAL_PROVER is skipped
    /// and messages are sent exclusively via direct gRPC to archives.
    /// Non-archive nodes have no need to gossip prover messages — they
    /// don't subscribe to GLOBAL_PROVER either (matching Go).
    pub publish_to_blossomsub: bool,
    /// Submissions every archive refused only for now, resent later.
    pub(crate) retry_queue: Arc<SubmitRetryQueue>,
    /// The check an archive's head header must pass to set a join's frame:
    /// the archive-sync header check and a committee finalization
    /// certificate (`archive_sync::join_header_check`).
    pub(crate) join_header_check: quil_rpc::frame_sync::FrameValidator,
}

/// The header a join is stamped with, and its source: the freshest archive
/// head header that is not below the local head and passes `check`, else
/// the local head. No archive answer lowers the join frame below what this
/// node already holds (a replayed old certified head, frame 0, a legacy
/// header signed by a key it carries), and none raises it unverified.
fn join_frame_header(
    local: Option<GlobalFrameHeader>,
    answers: Vec<(String, GlobalFrameHeader)>,
    check: &quil_rpc::frame_sync::FrameValidator,
) -> Option<(String, GlobalFrameHeader)> {
    let floor = local.as_ref().map_or(0, |header| header.frame_number);
    let (current, stale): (Vec<_>, Vec<_>) = answers
        .into_iter()
        .partition(|(_, header)| header.frame_number >= floor);
    if let Some((addr, header)) = stale.first() {
        info!(
            %addr,
            frame_number = header.frame_number,
            local_head = floor,
            below = stale.len(),
            scope = "peer",
            "archive head header below the local head: not used for the join frame"
        );
    }
    let verified = |header: &GlobalFrameHeader| {
        check(&quil_types::proto::global::GlobalFrame {
            header: Some(header.clone()),
            requests: Vec::new(),
        })
    };
    freshest_verified_header(current, verified)
        .or_else(|| local.map(|header| ("local head".to_string(), header)))
}

/// Log that a join takes the local head, `frame`, of `asked` archives none
/// having given a header to use: `heads` the frames they answered with,
/// `timed_out` those too slow. Archives that all answered below it leave it
/// the freshest head known; otherwise it may be behind the network's.
fn log_local_head(frame: u64, asked: usize, timed_out: usize, heads: &[u64]) {
    let answered = heads.len();
    if answered > 0 && heads.iter().all(|head| *head < frame) {
        info!(
            asked,
            answered,
            timed_out,
            frame_number = frame,
            "every archive that answered is below the local head: using the local head for the join frame"
        );
    } else {
        warn!(
            asked,
            answered,
            timed_out,
            frame_number = frame,
            scope = UNREACHED_SCOPE,
            action = "check",
            "no archive head header at or above the local head came in time and verified — using the local \
             head, which may be behind the network's: check this node's connection to the archives"
        );
    }
}

/// The freshest of `answers` (archive, head header) that `verified` accepts:
/// an unverified header, however fresh, never sets a join's frame. `None`
/// when no answer verifies.
fn freshest_verified_header(
    mut answers: Vec<(String, GlobalFrameHeader)>,
    verified: impl Fn(&GlobalFrameHeader) -> bool,
) -> Option<(String, GlobalFrameHeader)> {
    // Freshest first; among equals, the first to answer.
    answers.sort_by_key(|(_, header)| std::cmp::Reverse(header.frame_number));
    for (addr, header) in answers {
        if verified(&header) {
            return Some((addr, header));
        }
        warn!(
            %addr,
            frame_number = header.frame_number,
            scope = "peer",
            "archive head header failed verification: not used for the join frame"
        );
    }
    None
}

/// Submissions every archive refused only for now (a full mempool, or, from
/// archives of 2026-10-15, shard frames it could not verify yet), and storage
/// epoch proofs no archive took for any reason but a refusal for good (a
/// timeout, a failed connection), resent by one task per node. Each round
/// sends the queue oldest first and ends at the first message other than a
/// storage epoch proof that is still refused everywhere, so a stalled network
/// gets one submission per node per round rather than a resend of
/// everything, and an undelivered proof holds back no other message, nor
/// does an archive slow to answer one ([`Turns`]). A proof
/// goes to the archives one after another when sent again. Rounds
/// back off from 5 s to a minute; between them a proof goes again to each
/// archive as that archive's own wait for it ends ([`run_resends`]). A message is given up after ten minutes, a
/// storage epoch proof once this node's GLOBAL frame reaches its window's
/// end, and either oldest first once the queue is full. An archive that
/// refused a proof for room rests ([`ArchiveRests`]). Until 2026-10-15 a
/// refused submission was simply dropped: during the 880,560 halt every
/// regular's reward proofs and seals were lost. Until 2026-10-30 a storage
/// epoch proof that timed out on every archive was dropped too, and GLOBAL
/// kicked its prover at its window's end although it had proved in time.
#[derive(Default)]
pub(crate) struct SubmitRetryQueue {
    pending: std::sync::Mutex<VecDeque<Queued>>,
    running: AtomicBool,
    ids: AtomicU64,
    /// What became of the storage epoch proofs of each window, summarized
    /// once it ends ([`SubmitRetryQueue::report_windows`]): per window end
    /// and kind ([`StorageProofSubmission::tally_key`]). Locked after
    /// `pending` when both are.
    tally: std::sync::Mutex<std::collections::BTreeMap<(u64, SubmissionKind), WindowTally>>,
    /// Messages dropped from the full queue, logged at most once per
    /// [`RETRY_DROP_LOG_EVERY`]. Never locked with `pending` or `tally`
    /// held.
    drops: std::sync::Mutex<QueueDrops>,
    /// This node's view of GLOBAL's seat slots ([`SettledSeat`]); none in
    /// tests that need none.
    settled: Option<SettledSeat>,
    /// Lines on proofs holding a settled seat, per proof digest
    /// ([`SubmitRetryQueue::warn_settled`]). Locked after `pending` when
    /// both are.
    settled_lines: std::sync::Mutex<ArchiveRefusals>,
    /// The archives resting after a refusal for room, first sends and
    /// resends alike. Never locked with another lock held.
    rests: ArchiveRests,
    /// The resends open to each archive.
    turns: Arc<Turns>,
    /// How often each storage epoch proof was handed over and sent, per
    /// digest ([`SubmitRetryQueue::handed_over`],
    /// [`SubmitRetryQueue::count_send`]). A leaf lock: nothing else is
    /// locked while it is held.
    handovers: std::sync::Mutex<std::collections::HashMap<String, Handed>>,
    /// When this node's GLOBAL frame last changed, as the queue's worker
    /// read it: an anchored reward proof's give-up time counts from then.
    advance: FrameAdvance,
    /// The messages handed to the transport in the open interval
    /// ([`Sends`]). A leaf lock: nothing else is locked while it is held.
    sends: std::sync::Mutex<Sends>,
}

/// When this node's GLOBAL frame last changed, as the retry queue's worker
/// read it ([`run_resends`]): an anchored reward proof's give-up time counts
/// from then ([`expire`]), so frames that advance, however slowly, keep it
/// to its window's end. A leaf lock: nothing else is locked while it is
/// held.
#[derive(Default)]
struct FrameAdvance(std::sync::Mutex<Option<(u64, Instant)>>);

impl FrameAdvance {
    /// Record `frame`, read now, and return it.
    fn read(&self, frame: Option<u64>) -> Option<u64> {
        if let Some(frame) = frame {
            let mut last = self.0.lock().unwrap();
            if last.is_none_or(|(seen, _)| seen != frame) {
                *last = Some((frame, Instant::now()));
            }
        }
        frame
    }

    /// When the give-up time of a message queued at `queued` counts from:
    /// then, or the frame's last change if later.
    fn since(&self, queued: Instant) -> Instant {
        self.0
            .lock()
            .unwrap()
            .map_or(queued, |(_, changed)| changed.max(queued))
    }
}

/// The most digests [`SubmitRetryQueue::handed_over`] counts: about the
/// proofs and capacity messages of a node's seats and sectors over a window.
const HANDOVERS_HELD: usize = 4096;

/// What became of one storage epoch proof's bytes, a worker's copies of
/// them included ([`SubmitRetryQueue::handovers`]).
#[derive(Default)]
struct Handed {
    window_end: u64,
    /// Times handed to this transport.
    handovers: u64,
    /// Sends to the archives, first sends and resends.
    sends: u64,
    /// Whether an archive took a send.
    taken: bool,
}

/// The archives that refused this node's storage epoch proof for room (a
/// full rank or share of held proofs), each resting until a time: sent no
/// proof whose window ends no sooner than the one it refused, as it would
/// refuse that too. A proof due sooner still goes: an archive makes room
/// for it by dropping proofs due later. The share of held proofs is full
/// for most of an epoch at about 8 MiB carried a GLOBAL frame, one frame
/// about 18.5 s, and one sender's share holds about one proof: rounds 5 s
/// apart sent every queued proof to every archive, and four archives
/// refused about 130,000 sends an epoch each, against about 1,100 seats
/// (2026-11-21). The rests are read as each send starts: an archive is
/// sent past its refusal only the proofs already on their way to it. An
/// archive holds capacity messages in shares of their own and refuses
/// room in each alike, so it rests per [`Share`]: a precommit refused for
/// room rests no seat proof, and a seat proof refused rests no
/// certificate (106 room refusals an hour on one node, 2026-11-22). A
/// rest ends within one GLOBAL frame: an archive frees room each frame,
/// and a sender resting longer leaves it to those sending sooner. Nodes
/// resting 40-60 s had 113 of 218 seats withheld, others 115 of 3,520
/// (three epochs, 2026-11-23). An archive that tells when its share frees
/// room next rests the proof until then instead ([`hinted_rest`]).
///
/// Beside the rests, the back-offs of queued proofs an archive failed to
/// take for any other reason ([`BackOff`]).
#[derive(Default)]
struct ArchiveRests {
    rests: std::sync::Mutex<std::collections::HashMap<(String, Share), Vec<Rest>>>,
    /// By archive and proof ([`proof_digest`]). Never locked with `rests`.
    back_offs: std::sync::Mutex<std::collections::HashMap<(String, String), BackOff>>,
}

/// One archive's back-off for one queued proof it failed to take when sent
/// again, for any reason but room (a timeout, a failed connection, a
/// refusal). Each archive has its own, so one that is down or slow sets no
/// other archive's next send; each proof has its own, as a deadline one
/// proof outran says nothing of a smaller one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BackOff {
    until: Instant,
    /// Its length before jitter ([`jittered`]).
    delay: Duration,
}

/// The share of an archive's held proofs a storage epoch proof envelope
/// takes room in ([`ArchiveRests`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Share {
    Seats,
    Capacity,
}

/// An archive resting ([`ArchiveRests`]) after refusing for room a proof
/// whose window ends at `window_end`: until when. Each window end keeps its
/// own rest, as a rest is bound to its proof's window ([`hinted_rest`]): a
/// proof due sooner, refused beside one due later, rests no longer than its
/// own refusal asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rest {
    until: Instant,
    window_end: u64,
}

impl ArchiveRests {
    /// How long `archive` still rests at `now` for a proof of `share` whose
    /// window ends at `window_end`: the longest rest of a refused proof due
    /// no later. `None` when it is sent.
    fn rests(
        &self,
        archive: &str,
        share: Share,
        window_end: u64,
        now: Instant,
    ) -> Option<Duration> {
        let rests = self.rests.lock().unwrap();
        rests
            .get(&(archive.to_string(), share))?
            .iter()
            .filter(|rest| rest.until > now && window_end >= rest.window_end)
            .map(|rest| rest.until - now)
            .max()
    }

    /// `archive` refused a proof of `share` whose window ends at
    /// `window_end` for room at `now`: it rests `rest` from now for that
    /// share's proofs due no sooner, the longer rest of two refusals of one
    /// window end. Returns when that rest ends.
    fn refused_room(
        &self,
        archive: &str,
        share: Share,
        window_end: u64,
        now: Instant,
        rest: Duration,
    ) -> Instant {
        let mut rests = self.rests.lock().unwrap();
        rests.retain(|_, kept| {
            kept.retain(|rest| rest.until > now);
            !kept.is_empty()
        });
        let until = now + rest;
        let kept = rests.entry((archive.to_string(), share)).or_default();
        match kept.iter_mut().find(|rest| rest.window_end == window_end) {
            Some(rest) => {
                rest.until = rest.until.max(until);
                rest.until
            }
            None => {
                kept.push(Rest { until, window_end });
                until
            }
        }
    }

    /// `archive` failed at `now` to take queued proof `digest`, not for
    /// room: it is not sent that proof again before the back-off returned
    /// ends, twice `timing.first` long at first, doubling with each failure
    /// up to `timing.longest`, each a random part of up to half shorter.
    fn failed(&self, archive: &str, digest: &str, now: Instant, timing: RetryTiming) -> Instant {
        let mut back_offs = self.back_offs.lock().unwrap();
        // A proof that left the queue leaves its back-offs behind.
        back_offs.retain(|_, kept| now < kept.until + timing.give_up);
        let key = (archive.to_string(), digest.to_string());
        let last = back_offs.get(&key).map_or(timing.first, |kept| kept.delay);
        let delay = (last * 2).min(timing.longest);
        let until = now + jittered(delay);
        back_offs.insert(key, BackOff { until, delay });
        until
    }

    /// When `archive` is next sent queued proof `digest`, if it backs off at
    /// `now`.
    fn backs_off(&self, archive: &str, digest: &str, now: Instant) -> Option<Instant> {
        let back_offs = self.back_offs.lock().unwrap();
        back_offs
            .get(&(archive.to_string(), digest.to_string()))
            .map(|kept| kept.until)
            .filter(|until| *until > now)
    }

    /// `archive` took a proof, so it is back: its back-offs end.
    fn took(&self, archive: &str) {
        self.back_offs
            .lock()
            .unwrap()
            .retain(|(of, _), _| of != archive);
    }
}

/// How long an archive may leave a resend unanswered before the others stop
/// waiting for their turn at it ([`Turns`]): past the slowest answer
/// measured of an archive in service (1.5 s, 2026-12-26), so that only one
/// that stalls is passed over.
const TURN_PATIENCE: Duration = Duration::from_secs(2);

/// The most messages open while another waits for its turn at an archive
/// ([`Turns`]): with as many open, a message goes only to the archives free
/// at once, so no more than these and one per archive are open.
const OPEN_MESSAGES: usize = 16;

/// The most storage epoch proofs uploaded at once to archives that answered
/// their last resend ([`Turns`]).
const PROOF_UPLOADS: usize = 2;

/// The resends open to each archive. The retry queue goes on to its next
/// message once an archive takes one, the rest of that one's sends finishing
/// beside it ([`run_resends`]), so an archive slow to answer would gather a
/// send per queued message: each is sent one resend at a time, the others
/// waiting in line until one stays unanswered for [`TURN_PATIENCE`], and an
/// archive that gives no answer gets no more requests than when each message
/// waited for every archive.
///
/// The uploads of storage epoch proofs share this node's uplink, which may
/// carry one large proof within its deadline and not several:
/// [`PROOF_UPLOADS`] go at once, and one more to the archives that gave their
/// last resend no answer. On an uplink too slow for them every archive is
/// soon among those, and the proofs go one at a time. A proof waiting for its
/// upload leaves the archive's turn to the others.
struct Turns {
    /// Never locked with another lock held but an archive's own state.
    archives: std::sync::Mutex<std::collections::HashMap<String, Arc<Turn>>>,
    uploads: Arc<tokio::sync::Semaphore>,
    silent_uploads: Arc<tokio::sync::Semaphore>,
}

impl Default for Turns {
    fn default() -> Self {
        Self {
            archives: Default::default(),
            uploads: Arc::new(tokio::sync::Semaphore::new(PROOF_UPLOADS)),
            silent_uploads: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}

/// One archive's turn ([`Turns`]).
#[derive(Default)]
struct Turn {
    held: Arc<tokio::sync::Mutex<()>>,
    state: std::sync::Mutex<TurnState>,
}

impl Turn {
    /// The turn is taken now: whether its archive is silent.
    fn taken(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        state.since = Some(tokio::time::Instant::now());
        state.silent
    }
}

#[derive(Clone, Copy, Default)]
struct TurnState {
    /// When the turn was last taken.
    since: Option<tokio::time::Instant>,
    /// The archive gave its last resend no answer ([`NotTaken::no_answer`]).
    silent: bool,
}

/// How soon an archive is likely to answer a resend, soonest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Standing {
    Free,
    /// Another resend is open to it.
    Busy,
    /// It gave its last resend no answer.
    Silent,
}

/// An archive's turn, and a proof's upload, until dropped.
struct TurnTaken {
    _turn: tokio::sync::OwnedMutexGuard<()>,
    _upload: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Turns {
    fn of(&self, archive: &str) -> Arc<Turn> {
        let mut archives = self.archives.lock().unwrap();
        archives.entry(archive.to_string()).or_default().clone()
    }

    fn standing(&self, archive: &str) -> Standing {
        let turn = self.of(archive);
        let silent = turn.state.lock().unwrap().silent;
        if silent {
            Standing::Silent
        } else if turn.held.try_lock().is_err() {
            Standing::Busy
        } else {
            Standing::Free
        }
    }

    /// Wait for the turn to send `archive` a message, a storage epoch proof
    /// if `proof`: `None` when the resend open to it is still unanswered
    /// `patience` after it began, or at once when the archive is silent.
    async fn take(
        self: Arc<Self>,
        archive: String,
        patience: Duration,
        proof: bool,
    ) -> Option<TurnTaken> {
        let turn = self.of(&archive);
        let until = || {
            let state = turn.state.lock().unwrap();
            let since = state.since.filter(|_| !state.silent);
            since.map(|since| since + patience)
        };
        loop {
            // In line all along: the resends before this one each have their
            // own `patience`.
            let mut held = std::pin::pin!(turn.held.clone().lock_owned());
            let held = loop {
                let now = tokio::time::Instant::now();
                let until = until().unwrap_or(now);
                match tokio::time::timeout_at(until, held.as_mut()).await {
                    Ok(held) => break held,
                    Err(_) if until <= now => return None,
                    Err(_) => {}
                }
            };
            let silent = turn.taken();
            if !proof {
                return Some(TurnTaken {
                    _turn: held,
                    _upload: None,
                });
            }
            let uploads = if silent {
                &self.silent_uploads
            } else {
                &self.uploads
            };
            if let Ok(upload) = uploads.clone().try_acquire_owned() {
                return Some(TurnTaken {
                    _turn: held,
                    _upload: Some(upload),
                });
            }
            drop(held);
            let upload = uploads.clone().acquire_owned().await.ok();
            if let Ok(held) = turn.held.clone().try_lock_owned() {
                if turn.taken() == silent {
                    return Some(TurnTaken {
                        _turn: held,
                        _upload: upload,
                    });
                }
            }
            // The turn went to another meanwhile, or the archive's silence
            // changed: in line again, the upload left to the others.
        }
    }

    /// `archive` answered a resend, or gave it no answer (`silent`).
    fn answered(&self, archive: &str, silent: bool) {
        self.of(archive).state.lock().unwrap().silent = silent;
    }
}

/// One resend's place beside the others open ([`run_resends`]).
struct Onward {
    turns: Arc<Turns>,
    /// How long it waits for its turn at each archive ([`Turns::take`]).
    patience: Duration,
    /// Tells the queue, once, to go on to the next message, with the
    /// archives' answers so far: when an archive took this one, or when only
    /// archives that were not free as it began ([`Standing`]) have yet to
    /// answer it.
    go_on: Option<tokio::sync::oneshot::Sender<Delivery>>,
    /// Tells the queue, once, that an archive took this message, by its id
    /// there, after the queue went on with none having taken it.
    took_late: Option<(u64, TookLate)>,
}

/// The messages an archive took after the queue went on, each with the
/// archives' answers so far ([`Onward`]).
type TookLate = tokio::sync::mpsc::UnboundedSender<(u64, Delivery)>;

/// A storage epoch proof's send, skipping the archives resting for it
/// ([`ArchiveRests`]).
#[derive(Clone, Copy)]
struct Resting<'a> {
    rests: &'a ArchiveRests,
    /// The share the proof takes room in ([`SubmissionKind::share`]).
    share: Share,
    /// The proof's window end ([`StorageProofSubmission::window_end`]).
    window_end: u64,
    /// How long an archive refusing it for room rests at least, before
    /// jitter ([`room_rest`]).
    rest: Duration,
    /// How long until the proof's window ends, less
    /// [`ROOM_HINT_MARGIN_FRAMES`]: no hint rests it past that
    /// ([`hinted_rest`]). `None` with no frame known.
    time_left: Option<Duration>,
}

impl<'a> Resting<'a> {
    /// The send of a storage epoch proof of `share` whose window ends at
    /// `window_end`, this node at GLOBAL frame `frame`.
    fn new(rests: &'a ArchiveRests, share: Share, window_end: u64, frame: Option<u64>) -> Self {
        let time_left = frame.map(|frame| {
            let frames = window_end
                .saturating_sub(frame)
                .saturating_sub(ROOM_HINT_MARGIN_FRAMES);
            Duration::from_millis(
                frames.saturating_mul(quil_types::consensus::ideal_frame_time_ms()),
            )
        });
        Self {
            rests,
            share,
            window_end,
            rest: RETRY_TIMING.room_rest,
            time_left,
        }
    }
}

/// The GLOBAL frames before a proof's window ends that an archive's hint
/// leaves for sending it ([`hinted_rest`]): rests ending then leave the
/// proof time for a refusal or two more and the frame carrying it. Counted
/// at the ideal frame time, shorter than mainnet's (18.5-23 s,
/// 2026-11-23), so the margin is longer in time than it reads.
const ROOM_HINT_MARGIN_FRAMES: u64 = 10;

/// The longest rest an archive's hint makes ([`hinted_rest`]), whatever it
/// asks: how long an archive keeps room for a proof it refused since its
/// last refusal ([`SEAL_WAIT_STALE`]), less the floor
/// ([`RetryTiming::room_rest`]). Jitter adds up to a quarter of the floor
/// ([`room_rest`]) and the rest of it leaves the resend time to reach the
/// archive, so a proof resting this long is sent again before the room
/// kept for it frees. An archive asks at most
/// [`SEAL_ROOM_HINT_MOST`](quil_engine::message_collector::SEAL_ROOM_HINT_MOST).
const ROOM_HINT_MOST: Duration = SEAL_WAIT_STALE.saturating_sub(RETRY_TIMING.room_rest);

/// How long an archive that refused a proof for room rests it, before
/// jitter: until the archive's share is due to free room (`hint`, from
/// [`quil_rpc::retry_after`]), at most [`ROOM_HINT_MOST`] and `time_left`
/// of the proof's window ([`Resting::time_left`]), and never under
/// `floor`, the rest of an archive that tells nothing. An archive frees
/// its share only as frames carry the proofs it holds, so a proof sent
/// again before then is refused again: about 12,400 of 14,100 resends were
/// (one node, 2026-12-01 to 2026-12-05). Without a hint or a known window
/// it rests `floor`, as before archives told.
fn hinted_rest(floor: Duration, hint: Option<Duration>, time_left: Option<Duration>) -> Duration {
    match (hint, time_left) {
        (Some(hint), Some(left)) => hint.min(left).min(ROOM_HINT_MOST).max(floor),
        _ => floor,
    }
}

/// The rest an archive refusing a proof for room sets ([`ArchiveRests`]):
/// [`hinted_rest`] plus `draw` of up to a quarter of `floor`, so nodes
/// refused together do not all send again together. `draw` is
/// [`random_part`] but in tests.
fn room_rest(
    floor: Duration,
    hint: Option<Duration>,
    time_left: Option<Duration>,
    draw: impl FnOnce(Duration) -> Duration,
) -> Duration {
    hinted_rest(floor, hint, time_left) + draw(floor / 4)
}

/// What this node's view of GLOBAL shows of `member`'s seat slot on a
/// shard for an epoch (`StorageSeatSlot`). GLOBAL refuses a proof whole
/// when one of its seats settles an epoch already settled, or too late, or
/// seals a registration already sealed.
pub(crate) type SettledSeat = Arc<dyn Fn(&[u8; 32], &[u8], u64) -> SlotState + Send + Sync>;

/// One seat slot in this node's view of GLOBAL ([`SettledSeat`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SlotState {
    /// No settlement goes any more: an epoch proof settled the epoch or its
    /// window ended (`StorageSeatSlot::open` false).
    pub(crate) closed: bool,
    /// An epoch proof sealed the registration (`StorageSeatSlot::sealed_at`).
    pub(crate) sealed: bool,
}

/// This node's view of GLOBAL's seat slots: the slots `registry` holds,
/// committed by GLOBAL; a slot it lacks or cannot read shows open and
/// unsealed, so the proof goes.
pub(crate) fn registry_slots(
    registry: Arc<dyn quil_types::consensus::ProverRegistry>,
) -> SettledSeat {
    Arc::new(move |member: &[u8; 32], shard: &[u8], epoch: u64| {
        match registry.get_storage_seat_slot(member, shard, epoch) {
            Ok(Some(slot)) => SlotState {
                closed: !slot.open,
                sealed: slot.sealed_at.is_some(),
            },
            _ => SlotState::default(),
        }
    })
}

impl SubmitRetryQueue {
    /// An empty queue reading seat slots through `settled`.
    pub(crate) fn reading_slots(settled: SettledSeat) -> Self {
        Self {
            settled: Some(settled),
            ..Default::default()
        }
    }

    /// The seats `proof` settles that this node's view shows closed
    /// already, `<shard>@<epoch>` each, and the registrations it seals that
    /// the view shows sealed, `<shard>@<epoch> sealed`: with any, GLOBAL
    /// refuses the whole proof (`storage_epoch_proof::check`), so it seals
    /// and settles none of its seats.
    fn settled_seats(&self, proof: &StorageProofSubmission) -> Vec<String> {
        let Some(slots) = &self.settled else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for (shard, epoch, seals, settles) in &proof.seats {
            if *settles && slots(&proof.member, shard.as_slice(), *epoch).closed {
                found.push(format!("{}@{epoch}", hex::encode(shard)));
            }
            // A seal part seals the registration two epochs on.
            let seal_epoch = epoch.saturating_add(2);
            if *seals && slots(&proof.member, shard.as_slice(), seal_epoch).sealed {
                found.push(format!("{}@{seal_epoch} sealed", hex::encode(shard)));
            }
        }
        found
    }

    /// Count a handover of the storage epoch proof with `digest`, whose
    /// window ends at `window_end`: the times these bytes were handed to
    /// this transport, this one included. Once [`HANDOVERS_HELD`] digests
    /// are counted, those whose window ended by `frame` are forgotten, and
    /// all of them if that frees none.
    fn handed_over(&self, digest: &str, window_end: u64, frame: Option<u64>) -> u64 {
        let mut held = self.handovers.lock().unwrap();
        let seen = Self::handed_entry(&mut held, digest, window_end, frame);
        seen.handovers += 1;
        seen.handovers
    }

    /// Count a send to the archives of the storage epoch proof with
    /// `digest`, whose window ends at `window_end`, `taken` if an archive
    /// took it: the sends of these bytes so far, this one included, and
    /// whether this is the first of them an archive took, so a copy taken
    /// again is not counted delivered twice. Bounded as
    /// [`Self::handed_over`].
    fn count_send(
        &self,
        digest: &str,
        window_end: u64,
        frame: Option<u64>,
        taken: bool,
    ) -> (u64, bool) {
        let mut held = self.handovers.lock().unwrap();
        let seen = Self::handed_entry(&mut held, digest, window_end, frame);
        seen.sends += 1;
        let first_taken = taken && !seen.taken;
        seen.taken |= taken;
        (seen.sends, first_taken)
    }

    /// The entry of `digest` in `held`, made room for: once
    /// [`HANDOVERS_HELD`] digests are held, those whose window ended by
    /// `frame` are forgotten, and all of them if that frees none.
    fn handed_entry<'a>(
        held: &'a mut std::collections::HashMap<String, Handed>,
        digest: &str,
        window_end: u64,
        frame: Option<u64>,
    ) -> &'a mut Handed {
        if held.len() >= HANDOVERS_HELD && !held.contains_key(digest) {
            held.retain(|_, seen| frame.is_none_or(|frame| seen.window_end > frame));
            if held.len() >= HANDOVERS_HELD {
                held.clear();
            }
        }
        held.entry(digest.to_owned()).or_insert_with(|| Handed {
            window_end,
            ..Default::default()
        })
    }

    /// Count `proof`, not sent or dropped from the retry queue for a
    /// settled seat ([`Self::settled_seats`]), in its window's tally.
    fn count_settled(&self, proof: &StorageProofSubmission) {
        self.tally_of(proof, |t| t.settled += 1);
    }

    /// Warn that `proof`, of `bytes` bytes digesting to `digest`
    /// ([`proof_digest`]), holds `settled` seats ([`Self::settled_seats`])
    /// and what this node did with it (`action`), at this node's GLOBAL
    /// frame `frame`: once per proof, then every [`ARCHIVE_REFUSAL_EVERY`]
    /// it comes again, with the times since.
    fn warn_settled(
        &self,
        proof: &StorageProofSubmission,
        (digest, bytes): (&str, usize),
        settled: &[String],
        frame: Option<u64>,
        action: &'static str,
    ) {
        let now = Instant::now();
        let due = {
            let mut lines = self.settled_lines.lock().unwrap();
            lines
                .archives
                .retain(|_, (logged, _)| now.duration_since(*logged) < SETTLED_LINES_KEPT);
            lines.note(now, digest)
        };
        let Some((times, secs)) = due else {
            return;
        };
        let (member, _, epochs) = proof.fields();
        let (window_end, frames_left, _) = proof.time_left(frame);
        let owed = proof.owed_beside(settled);
        warn!(member, digest, seats = proof.seats.len(), ?settled, ?owed, ?epochs, bytes,
            frame = %or_unknown(frame), window_end, %frames_left, action, times, secs,
            "storage epoch proof holds a seat this node's view shows settled or closed, or seals a registration it \
             shows sealed: GLOBAL refuses the whole proof (a duplicate or late), so it is not sent (again) and its \
             acceptance drops no other queued proof; the workers of its other seats (owed) send them again while \
             their slots show them owed, and one not taken by window_end is lost");
    }

    /// Drop the queued storage epoch proofs holding a seat this node's view
    /// shows settled ([`Self::settled_seats`]), each counted in its
    /// window's tally. A proof whose window is over at this node's GLOBAL
    /// frame (`frame`, read after the view) stays for [`expire`]: GLOBAL
    /// closes a slot no proof settled at that frame, and such a proof is
    /// undelivered, not settled. Each view read clones a registry slot, so
    /// it reads with `pending` unlocked, a publish never waiting on it; a
    /// proof replaced or delivered meanwhile is gone already.
    fn drop_settled(&self, timing: RetryTiming, frame: &dyn Fn() -> Option<u64>) {
        if self.settled.is_none() {
            return;
        }
        let queued: Vec<(u64, Instant, StorageProofSubmission)> = {
            let pending = self.pending.lock().unwrap();
            pending
                .iter()
                .filter_map(|queued| Some((queued.id, queued.queued, queued.proof.clone()?)))
                .collect()
        };
        let held: Vec<(u64, Instant, &StorageProofSubmission, Vec<String>)> = queued
            .iter()
            .filter_map(|(id, at, proof)| {
                let settled = self.settled_seats(proof);
                (!settled.is_empty()).then_some((*id, *at, proof, settled))
            })
            .collect();
        if held.is_empty() {
            return;
        }
        let frame = frame();
        let held: Vec<(u64, Vec<String>)> = held
            .into_iter()
            .filter(|(_, at, proof, _)| !window_over(proof, *at, timing, frame))
            .map(|(id, _, _, settled)| (id, settled))
            .collect();
        if held.is_empty() {
            return;
        }
        let dropped: Vec<(Queued, Vec<String>)> = {
            let mut pending = self.pending.lock().unwrap();
            held.into_iter()
                .filter_map(|(id, settled)| {
                    let index = pending.iter().position(|queued| queued.id == id)?;
                    Some((pending.remove(index)?, settled))
                })
                .collect()
        };
        for (queued, settled) in dropped {
            let Some(proof) = &queued.proof else {
                continue;
            };
            abandoned(proof, "settled");
            let digest = proof_digest(&queued.bytes);
            let sent = (digest.as_str(), queued.bytes.len());
            self.warn_settled(proof, sent, &settled, frame, "dropped from the retry queue");
            self.count_settled(proof);
        }
    }
}

/// Tell the node's storage epoch proof batching that this transport gave
/// `proof` up undelivered (`storage_epoch_batch::note_proof_abandoned`), so
/// the stamps it set are taken back by its id and its seats' retries go at
/// once; `why` names the path. Every path that removes a proof without an
/// archive taking it calls this: GLOBAL refuses it whole (`settled`), every
/// archive refused it for good (`refused`), a full queue dropped it
/// (`evicted`), a later proof supersedes it (`superseded`, unless the same
/// bytes: [`StorageProofSubmission::gives_up`]). Not a window's end, after
/// which no retry lands.
fn abandoned(proof: &StorageProofSubmission, why: &'static str) {
    #[cfg(test)]
    abandoned_proofs()
        .lock()
        .unwrap()
        .push((why, proof.member, proof.id));
    let (member, shards, epochs) = proof.fields();
    debug!(
        member,
        ?shards,
        ?epochs,
        why,
        "storage epoch proof given up undelivered: its seats' retries are proved at once"
    );
    quil_engine::storage_epoch_batch::note_proof_abandoned(&proof.member, &proof.id);
}

/// Remove from `pending` each storage epoch proof `by` supersedes
/// ([`StorageProofSubmission::supersedes`]); returns those it gives up
/// ([`StorageProofSubmission::gives_up`]), for the caller to pass to
/// [`abandoned`] once it releases `pending`. The one supersede path for a
/// proof queued, delivered or delivered when sent again.
fn take_superseded(
    pending: &mut VecDeque<Queued>,
    by: &StorageProofSubmission,
) -> Vec<StorageProofSubmission> {
    let mut given_up = Vec::new();
    pending.retain(|queued| {
        let Some(old) = queued.proof.as_ref().filter(|old| by.supersedes(old)) else {
            return true;
        };
        if by.gives_up(old) {
            given_up.push(old.clone());
        }
        false
    });
    given_up
}

/// A proof given up ([`abandoned`]): why, its member and its id.
#[cfg(test)]
type AbandonedProof = (
    &'static str,
    [u8; 32],
    quil_engine::storage_epoch_batch::ProofId,
);

/// Each proof given up ([`abandoned`]), so tests see each path call it.
#[cfg(test)]
fn abandoned_proofs() -> &'static std::sync::Mutex<Vec<AbandonedProof>> {
    static ABANDONED: std::sync::OnceLock<std::sync::Mutex<Vec<AbandonedProof>>> =
        std::sync::OnceLock::new();
    ABANDONED.get_or_init(Default::default)
}

/// How long a proof's last line on a settled seat is kept to bound the next
/// ([`SubmitRetryQueue::warn_settled`]).
const SETTLED_LINES_KEPT: Duration = Duration::from_secs(3600);

/// A submission's digest for log lines: the first 8 bytes of its SHA3-256,
/// in hex.
fn proof_digest(bytes: &[u8]) -> String {
    use sha3::Digest;
    hex::encode(&sha3::Sha3_256::digest(bytes)[..8])
}

/// What the archives answered the sends no archive took, by class, each
/// archive counted once a send. Its text names no archive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RefusalClasses {
    /// Refusals for room, and archives resting after one.
    full: u64,
    /// Other refusals asking for a retry.
    for_now: u64,
    /// Refusals as GLOBAL applied a part already ([`applied_part`]).
    applied: u64,
    for_good: u64,
    no_answer: u64,
    /// Archives not sent to, as they back off after an earlier failure.
    unsent: u64,
}

impl RefusalClasses {
    fn add(&mut self, delivery: &Delivery) {
        let answers = delivery.answers();
        let applied = delivery
            .refusals
            .iter()
            .filter(|refusal| applied_part(refusal))
            .count()
            .min(answers.for_good);
        for (class, count) in [
            (&mut self.full, delivery.room),
            (
                &mut self.for_now,
                answers.for_now.saturating_sub(delivery.room),
            ),
            (&mut self.applied, applied),
            (&mut self.for_good, answers.for_good - applied),
            (&mut self.no_answer, answers.no_answer),
            (&mut self.unsent, answers.backing_off),
        ] {
            *class += count as u64;
        }
    }

    /// Every archive asked refused every send none took for room.
    fn only_full(&self) -> bool {
        let full = self.full;
        full > 0
            && *self
                == Self {
                    full,
                    ..Self::default()
                }
    }

    /// Every archive asked refused every send none took for now, for another
    /// reason.
    fn only_for_now(&self) -> bool {
        let for_now = self.for_now;
        for_now > 0
            && *self
                == Self {
                    for_now,
                    ..Self::default()
                }
    }
}

impl std::fmt::Display for RefusalClasses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut separator = "";
        for (count, class) in [
            (self.full, "held proofs full"),
            (self.for_now, "refused for now"),
            (self.applied, "already applied"),
            (self.for_good, "refused for good"),
            (self.no_answer, "no answer"),
            (self.unsent, "not sent, backing off"),
        ] {
            if count > 0 {
                write!(f, "{separator}{count} {class}")?;
                separator = "; ";
            }
        }
        if separator.is_empty() {
            f.write_str("none")?;
        }
        Ok(())
    }
}

/// What became of the storage epoch proofs whose window ends at one frame
/// (an epoch's settlements and the seals due with them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WindowTally {
    /// Proofs handed to this transport.
    published: u64,
    /// Of those, proofs whose seats all waited in the retry queue: they
    /// took the queued copy's place instead of being sent at once.
    folded: u64,
    /// Sends to the archives, first sends and resends.
    sent: u64,
    /// Proofs sent at least once, told apart by their bytes: a worker's
    /// copy of the same bytes is the same proof.
    proofs: u64,
    /// Of those, proofs an archive took at their first send.
    delivered_first: u64,
    /// Proofs an archive took only after more than one send.
    delivered_later: u64,
    /// The most sends one proof took ([`SubmitRetryQueue::count_send`]).
    max_sends: u64,
    /// Sends an archive took of a proof one took before, and their bytes:
    /// GLOBAL refuses each copy after the one it records, and a frame that
    /// carries one spends those bytes.
    duplicates: u64,
    duplicate_bytes: u64,
    /// The archives' answers to every send none took, by class.
    refusals: RefusalClasses,
    /// Of those sends, the ones only one archive answered for.
    refused_by_one: u64,
    /// The last such send's refusals (`[<archive>: <reason>; ..]`).
    last_refusal: Option<String>,
    /// Sends an archive took.
    accepted: u64,
    /// Sends no archive took, to be sent again: refused for now, or a proof
    /// given no answer.
    refused: u64,
    /// Sends no archive took, not to be sent again.
    refused_for_good: u64,
    /// Proofs still queued when the window ended, or handed over after it.
    undelivered: u64,
    /// Of those, proofs handed over after the window ended: never sent.
    late: u64,
    /// Proofs a full retry queue dropped: a worker's later send of their
    /// seats may still deliver them, so they are not counted undelivered.
    dropped: u64,
    /// Proofs not sent, or dropped from the retry queue, as they held a
    /// seat this node's view showed settled, closed or sealed: GLOBAL
    /// refuses them whole.
    settled: u64,
}

impl WindowTally {
    /// Count a send of a proof of `bytes` bytes, which have now gone `sends`
    /// times, `first_taken` if this is the first of them an archive took
    /// ([`SubmitRetryQueue::count_send`]), answered by `delivery`.
    fn count_send(&mut self, sends: u64, first_taken: bool, bytes: usize, delivery: &Delivery) {
        self.sent += 1;
        if sends == 1 {
            self.proofs += 1;
        }
        self.max_sends = self.max_sends.max(sends);
        if delivery.accepted > 0 && !first_taken {
            self.duplicates += 1;
            self.duplicate_bytes += bytes as u64;
        }
        if first_taken {
            if sends == 1 {
                self.delivered_first += 1;
            } else {
                self.delivered_later += 1;
            }
        }
        if delivery.accepted == 0 && !delivery.refusals.is_empty() {
            self.refusals.add(delivery);
            self.refused_by_one += u64::from(delivery.refusals.len() == 1);
            self.last_refusal = Some(refusals(delivery));
        }
    }

    /// Whose problem its undelivered or dropped proofs are, and what to
    /// check.
    fn whose(&self) -> &'static str {
        if self.undelivered > self.late {
            let (full, for_now) = (self.refusals.only_full(), self.refusals.only_for_now());
            if (full || for_now) && self.refused_by_one > 0 {
                "the archives', not this node's: every send none took was refused for now, but at least one \
                 went to one archive only; last_refusal gives the reason; check that this node knows more archives"
            } else if full {
                "the archives': every archive's held proofs were full at every send none took (network-wide), \
                 not this node's; nothing to do here"
            } else if for_now {
                "the archives': every archive refused every send none took for now (network-wide), not this \
                 node's; last_refusal gives the reason"
            } else if self.refusals != RefusalClasses::default() {
                "the archives' or this node's link: see refusals_by_class for every send's answers, and \
                 last_refusal for each archive's reason at the last one"
            } else {
                "not told by this line: no send of the window was refused (its proofs went unsent \
                 while every archive rested, or no GLOBAL frame was known); see the 'undelivered when \
                 its window ended' lines"
            }
        } else if self.late > 0 {
            "this node's: handed over after its window ended; check what held up its proving"
        } else if self.dropped > 0 {
            "this node's retry queue: full, it dropped proofs; see its 'dropped from the full retry \
             queue' line"
        } else if self.refused_for_good > 0 {
            "see the 'storage epoch proof' lines saying not sent again: no proof was undelivered or \
             dropped, but every archive refused a send for good, as already applied or as invalid"
        } else {
            "none: no proof was lost"
        }
    }
}

/// Messages dropped from a full retry queue since the last line about them
/// ([`SubmitRetryQueue::log_drops`]).
#[derive(Default)]
struct QueueDrops {
    messages: u64,
    /// Of those, storage epoch proofs.
    proofs: u64,
    bytes: u64,
    /// When the last line was logged.
    logged: Option<Instant>,
}

/// One queued submission.
struct Queued {
    /// Its place in the queue: a later submission has a higher id.
    id: u64,
    bytes: Vec<u8>,
    queued: Instant,
    /// The storage epoch proof it carries.
    proof: Option<StorageProofSubmission>,
    /// The reward proof it carries.
    reward: Option<RewardProof>,
    /// Resends every archive failed: a line's `attempts` counts the resends
    /// from the queue so far, the one it reports included, never the first
    /// send.
    attempts: u32,
    /// The archives' answers to its last send, for its give-up line; none
    /// when it was queued unsent.
    answers: Answers,
    /// When a failure to send it was last logged.
    logged: Instant,
    /// Sent again, no archive having taken it yet and some still to answer:
    /// it is not sent once more, nor given up, before they do.
    open: bool,
}

impl Queued {
    /// Whether it is sent again until its window ends ([`windowed`]).
    fn windowed(&self) -> bool {
        windowed(self.proof.as_ref(), self.reward.as_ref())
    }
}

/// Whether a submission carrying `proof` and `reward` is sent again until
/// its window ends: it carries a storage epoch proof, or a reward proof
/// naming its anchor ([`RewardProof::anchored`]). Still refused when sent
/// again, it stays queued while its retry round goes on to the next
/// message ([`resent`]).
fn windowed(proof: Option<&StorageProofSubmission>, reward: Option<&RewardProof>) -> bool {
    proof.is_some() || reward.is_some_and(RewardProof::anchored)
}

#[derive(Clone, Copy)]
struct RetryTiming {
    first: Duration,
    longest: Duration,
    give_up: Duration,
    /// When a storage epoch proof is given up while this node knows no
    /// GLOBAL frame: its window ends at most two epochs after it began.
    proof_give_up: Duration,
    /// How often a storage epoch proof's failed resends are logged.
    proof_log_every: Duration,
    /// How long an archive refusing a storage epoch proof for room rests
    /// at least ([`ArchiveRests`]), before jitter adds up to a quarter
    /// ([`room_rest`]).
    room_rest: Duration,
}

const RETRY_TIMING: RetryTiming = RetryTiming {
    first: Duration::from_secs(5),
    longest: Duration::from_secs(60),
    give_up: Duration::from_secs(600),
    proof_give_up: Duration::from_secs(4 * 3600),
    proof_log_every: Duration::from_secs(300),
    // Under one GLOBAL frame at mainnet's pace (18.5-23 s each,
    // 2026-11-23), so a refused proof goes again in the frame that frees
    // the room, and over half of one, so an archive gets about one a
    // frame; jitter makes it 12-15 s.
    room_rest: Duration::from_secs(12),
};
const RETRY_MAX_MESSAGES: usize = 256;
const RETRY_MAX_BYTES: usize = 32 << 20;

/// Whether the retry queue sends `proof`'s submission again: all but a
/// capacity message, which the engine sends again itself until GLOBAL takes
/// or refuses it (`precommit_due`, `certificate_due`). Queued, a sector's
/// certificates took most of the queue's bytes (36 in an hour, 29 MB,
/// 2026-11-22), and a full queue drops the oldest messages, seat proofs
/// among them.
fn retried(proof: Option<&StorageProofSubmission>) -> bool {
    proof.is_none_or(|proof| proof.kind == SubmissionKind::SeatProof)
}
/// How often messages dropped from a full retry queue are logged: the first
/// at once, then those of each interval in one line.
const RETRY_DROP_LOG_EVERY: Duration = Duration::from_secs(60);

impl SubmitRetryQueue {
    /// Queue `bytes` (once), in place of the queued storage epoch proofs it
    /// supersedes ([`StorageProofSubmission::supersedes`]); true if no
    /// worker is running and the caller must start one. A capacity message
    /// is not queued ([`retried`]).
    fn push(&self, bytes: Vec<u8>) -> bool {
        self.push_answered(bytes, Answers::default())
    }

    /// [`Self::push`] for a message the archives gave `answers`.
    fn push_answered(&self, bytes: Vec<u8>, answers: Answers) -> bool {
        let proof = StorageProofSubmission::of(&bytes);
        if !retried(proof.as_ref()) {
            return false;
        }
        let mut pending = self.pending.lock().unwrap();
        if !pending.iter().any(|queued| queued.bytes == bytes) {
            let queued_bytes = |pending: &VecDeque<Queued>| -> usize {
                pending.iter().map(|queued| queued.bytes.len()).sum()
            };
            let given_up = proof.as_ref().map_or_else(Vec::new, |proof| {
                let (before, before_bytes) = (pending.len(), queued_bytes(&pending));
                let given_up = take_superseded(&mut pending, proof);
                let replaced = before - pending.len();
                if replaced > 0 {
                    let replaced_bytes = before_bytes - queued_bytes(&pending);
                    let (member, shards, epochs) = proof.fields();
                    info!(member, ?shards, ?epochs, bytes = bytes.len(), replaced, replaced_bytes,
                        "storage epoch proof queued in place of earlier proofs of the same settlements or seals: GLOBAL \
                         applies only the first of them to ride a frame, so the archives hold one copy");
                }
                given_up
            });
            let reward = RewardProof::of(&bytes);
            let reward_queued = reward.is_some();
            pending.push_back(Queued {
                id: self.ids.fetch_add(1, Ordering::Relaxed),
                bytes,
                queued: Instant::now(),
                proof,
                reward,
                attempts: 0,
                answers,
                // Its first failure was logged as it was queued.
                logged: Instant::now(),
                open: false,
            });
            let for_proof = pending.back().is_some_and(|queued| queued.proof.is_some());
            let dropped = self.make_room(&mut pending, for_proof);
            let queued = (
                pending.len(),
                pending.iter().map(|queued| queued.bytes.len()).sum(),
            );
            drop(pending);
            // A copy of a queued reward proof has the queued copy's fate.
            if reward_queued {
                reward_proof_delivery(RewardProofDelivery::Queued);
            }
            if !dropped.is_empty() {
                self.dropped(&dropped, queued);
            }
            for old in &given_up {
                abandoned(old, "superseded");
            }
        } else {
            for copy in pending.iter_mut().filter(|queued| queued.bytes == bytes) {
                copy.answers = answers;
            }
            drop(pending);
        }
        !self.running.swap(true, Ordering::AcqRel)
    }

    /// Whether the queue holds a copy of `bytes`, a reward proof whose send
    /// just ended; `taken` (it landed), the copy leaves the queue.
    fn take_copy(&self, bytes: &[u8], taken: bool) -> bool {
        let mut pending = self.pending.lock().unwrap();
        let Some(at) = pending.iter().position(|queued| queued.bytes == bytes) else {
            return false;
        };
        if taken {
            pending.remove(at);
        }
        true
    }

    /// Bring a queue over its caps back within them, dropping in order:
    /// what can no longer land ([`expire`]; a storage epoch proof only once
    /// its longest window is over, as no frame is read here), the oldest
    /// reward proof (a shard frame header), the oldest message other than a
    /// storage epoch proof, and, only to make room for a proof just queued
    /// (`for_proof`), the oldest proof. A reward proof carries one shard
    /// frame's credit; a lifecycle message is built again only once its
    /// retry fence lapses, and a proof's window lasts an epoch and carries
    /// its seats' rewards, so a burst of refused headers pushes out neither.
    /// Returns what it dropped beyond [`expire`].
    fn make_room(&self, pending: &mut VecDeque<Queued>, for_proof: bool) -> Vec<Queued> {
        let size = |pending: &VecDeque<Queued>| -> usize {
            pending.iter().map(|queued| queued.bytes.len()).sum()
        };
        let over = |pending: &VecDeque<Queued>, total: usize| {
            pending.len() > RETRY_MAX_MESSAGES || total > RETRY_MAX_BYTES
        };
        let mut dropped = Vec::new();
        if !over(pending, size(pending)) {
            return dropped;
        }
        for window_end in expire(pending, RETRY_TIMING, None, &self.advance) {
            self.tally(window_end, |t| t.undelivered += 1);
        }
        let mut total = size(pending);
        while over(pending, total) {
            let at = pending
                .iter()
                .position(|queued| queued.reward.is_some())
                .or_else(|| pending.iter().position(|queued| queued.proof.is_none()))
                .or_else(|| for_proof.then_some(0));
            let Some(gone) = at.and_then(|at| pending.remove(at)) else {
                break;
            };
            total -= gone.bytes.len();
            dropped.push(gone);
        }
        dropped
    }

    /// Count the messages a full queue `dropped` (the storage epoch proofs
    /// among them in their window's tally, each named in a line) and log
    /// them ([`Self::log_drops`]); `queued` is what the queue still holds,
    /// in messages and bytes.
    fn dropped(&self, dropped: &[Queued], queued: (usize, usize)) {
        for _ in dropped.iter().filter(|queued| queued.reward.is_some()) {
            reward_proof_delivery(RewardProofDelivery::QueueFull);
        }
        let mut proofs = 0u64;
        for gone in dropped {
            let Some(proof) = &gone.proof else {
                continue;
            };
            proofs += 1;
            self.tally(proof.window_end, |t| t.dropped += 1);
            let (member, shards, epochs) = proof.fields();
            warn!(member, ?shards, ?epochs, digest = %proof_digest(&gone.bytes), bytes = gone.bytes.len(),
                window_end = proof.window_end, attempts = gone.attempts, secs = gone.queued.elapsed().as_secs(),
                queued = queued.0, "storage epoch proof dropped from the full retry queue to make room for a later \
                 proof: the queue held nothing else to drop. The archives refused or did not answer this node's \
                 proofs for longer than the queue holds; a worker's later send of these seats may still deliver them");
        }
        let mut drops = self.drops.lock().unwrap();
        drops.messages += dropped.len() as u64;
        drops.proofs += proofs;
        drops.bytes += dropped
            .iter()
            .map(|queued| queued.bytes.len() as u64)
            .sum::<u64>();
        Self::log_drops(&mut drops, queued, false);
        drop(drops);
        for proof in dropped.iter().filter_map(|queued| queued.proof.as_ref()) {
            abandoned(proof, "evicted");
        }
    }

    /// One line for the messages dropped from the full queue since the last
    /// one: at the first drop, then at most once per
    /// [`RETRY_DROP_LOG_EVERY`] while drops continue, once more for any left
    /// unlogged when a round finds the interval over, and, with `flush`, at
    /// once for any left unlogged.
    fn log_drops(drops: &mut QueueDrops, (queued, queued_bytes): (usize, usize), flush: bool) {
        let early = drops
            .logged
            .is_some_and(|at| at.elapsed() < RETRY_DROP_LOG_EVERY);
        if drops.messages == 0 || (early && !flush) {
            return;
        }
        let secs = drops.logged.map(|at| at.elapsed().as_secs());
        warn!(dropped = drops.messages, proofs = drops.proofs, bytes = drops.bytes,
            since_secs = %or_unknown(secs), queued, queued_bytes,
            max_messages = RETRY_MAX_MESSAGES, max_bytes = RETRY_MAX_BYTES,
            "prover submission retry queue full: messages were dropped since the last such line (since_secs \
             unknown: the first), the oldest reward proofs first, then the oldest other than storage epoch proofs, a proof only for a later proof. The archives refused or did not answer this node's submissions \
             for longer than the queue holds: see the 'storage epoch proof still not delivered' lines for their \
             reasons. A dropped storage epoch proof counts as dropped, not undelivered, in its window's summary: \
             a worker's later send of its seats may still deliver them");
        *drops = QueueDrops {
            logged: Some(Instant::now()),
            ..Default::default()
        };
    }

    /// As this node shuts down, log what the queue still holds, by kind,
    /// which no send will deliver, the drops left unlogged
    /// ([`Self::log_drops`]), each unreported window's partial tally
    /// ([`Self::report_open_windows`]), the open interval's sends
    /// ([`Sends`]) and its reward proof summary, its queued reward proofs counted as dropped by
    /// the shutdown. Returns
    /// the kinds counted and the summary's deliveries.
    pub(crate) fn at_shutdown(
        &self,
    ) -> (
        std::collections::BTreeMap<&'static str, usize>,
        Option<DeliveryCounts>,
    ) {
        let mut kinds = std::collections::BTreeMap::new();
        let (mut rewards, mut bytes) = (0, 0);
        for queued in self.pending.lock().unwrap().iter() {
            let kind = match (&queued.proof, &queued.reward) {
                (Some(proof), _) => proof.kind.label(),
                (None, Some(_)) => "reward proof",
                (None, None) => quil_engine::message_collector::message_kind(&queued.bytes),
            };
            *kinds.entry(kind).or_insert(0) += 1;
            rewards += usize::from(queued.reward.is_some());
            bytes += queued.bytes.len();
        }
        let queued: usize = kinds.values().sum();
        if queued > 0 {
            warn!(queued, bytes, ?kinds,
                "prover submission retry queue at shutdown: what it still holds is dropped undelivered, as the queue \
                 is kept in memory only (each reward proof counted in the reward proof summary)");
        } else {
            info!("prover submission retry queue empty at shutdown");
        }
        self.report_drops(true);
        self.report_open_windows();
        let sends = self.sends.lock().unwrap().flush(Instant::now());
        if let Some(sends) = sends {
            log_sends(&sends, true);
        }
        for _ in 0..rewards {
            reward_proof_delivery(RewardProofDelivery::Shutdown);
        }
        (kinds, flush_reward_proof_summary())
    }

    /// Count a send of a `kind` message handed to the transport ([`Sends`]).
    fn note_send(&self, kind: &'static str, sent: Sent) {
        self.sends.lock().unwrap().note(Instant::now(), kind, sent);
    }

    /// Log the sends' summary once its interval has passed at `now`
    /// ([`Sends::due`]).
    fn report_sends(&self, now: Instant) {
        let due = self.sends.lock().unwrap().due(now);
        if let Some(summary) = due {
            log_sends(&summary, false);
        }
    }

    /// Log the drops left unlogged once their interval is over, or with
    /// `flush` at once ([`Self::log_drops`]).
    fn report_drops(&self, flush: bool) {
        let queued = {
            let pending = self.pending.lock().unwrap();
            (
                pending.len(),
                pending.iter().map(|queued| queued.bytes.len()).sum(),
            )
        };
        Self::log_drops(&mut self.drops.lock().unwrap(), queued, flush);
    }

    /// Drop the queued storage epoch proofs `delivered` supersedes
    /// ([`StorageProofSubmission::supersedes`]), now that an archive took
    /// it; returns how many. None when it holds a seat this node's view
    /// shows settled ([`Self::settled_seats`]): GLOBAL refuses it whole.
    fn delivered(&self, delivered: &StorageProofSubmission) -> usize {
        if !self.settled_seats(delivered).is_empty() {
            return 0;
        }
        let mut pending = self.pending.lock().unwrap();
        let before = pending.len();
        let given_up = take_superseded(&mut pending, delivered);
        let superseded = before - pending.len();
        drop(pending);
        for old in &given_up {
            abandoned(old, "superseded");
        }
        superseded
    }

    fn len(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    /// Proofs of the window ending at `window_end` held back for a settled
    /// seat ([`WindowTally::settled`]).
    #[cfg(test)]
    fn settled_in(&self, window_end: u64) -> u64 {
        let tally = self.tally.lock().unwrap();
        tally
            .iter()
            .filter(|((end, _), _)| *end == window_end)
            .map(|(_, t)| t.settled)
            .sum()
    }

    /// Proofs of the window ending at `window_end` undelivered
    /// ([`WindowTally::undelivered`]).
    #[cfg(test)]
    fn undelivered_in(&self, window_end: u64) -> u64 {
        let tally = self.tally.lock().unwrap();
        tally
            .iter()
            .filter(|((end, _), _)| *end == window_end)
            .map(|(_, t)| t.undelivered)
            .sum()
    }

    /// Whether queued storage epoch proofs of `proof`'s member cover each of
    /// its seats: sent at once, it would go to the archives beside them.
    fn holds(&self, proof: &StorageProofSubmission) -> bool {
        let pending = self.pending.lock().unwrap();
        proof.seats.iter().all(|seat| {
            pending
                .iter()
                .filter_map(|queued| queued.proof.as_ref())
                .any(|queued| queued.member == proof.member && queued.covers_seat(seat))
        })
    }

    /// Count in the tally of the seat proofs' window ending at `window_end`.
    fn tally(&self, window_end: u64, count: impl FnOnce(&mut WindowTally)) {
        let key = (window_end, SubmissionKind::SeatProof);
        count(self.tally.lock().unwrap().entry(key).or_default());
    }

    /// Count `proof` in its tally ([`StorageProofSubmission::tally_key`]).
    fn tally_of(&self, proof: &StorageProofSubmission, count: impl FnOnce(&mut WindowTally)) {
        count(
            self.tally
                .lock()
                .unwrap()
                .entry(proof.tally_key())
                .or_default(),
        );
    }

    /// Log, once, what became of the storage epoch proofs of each window
    /// that ended by `frame`, this node's latest GLOBAL frame.
    fn report_windows(&self, frame: Option<u64>) {
        let Some(frame) = frame else {
            return;
        };
        let ended: Vec<((u64, SubmissionKind), WindowTally)> = {
            let mut tally = self.tally.lock().unwrap();
            let open = tally.split_off(&(frame.saturating_add(1), SubmissionKind::SeatProof));
            std::mem::replace(&mut *tally, open).into_iter().collect()
        };
        for ((window_end, kind), t) in ended {
            log_window(window_end, kind, &t, false);
        }
    }

    /// As this node shuts down, log, once, the partial tally of each window
    /// not yet reported ([`Self::report_windows`]): the restart loses it.
    /// The proofs the queue still holds for a window count as undelivered,
    /// as the queue is kept in memory only.
    fn report_open_windows(&self) {
        let mut held = std::collections::BTreeMap::<(u64, SubmissionKind), u64>::new();
        for proof in self
            .pending
            .lock()
            .unwrap()
            .iter()
            .filter_map(|queued| queued.proof.as_ref())
        {
            *held.entry(proof.tally_key()).or_default() += 1;
        }
        let open = std::mem::take(&mut *self.tally.lock().unwrap());
        for ((window_end, kind), mut t) in open {
            t.undelivered += held.get(&(window_end, kind)).copied().unwrap_or(0);
            log_window(window_end, kind, &t, true);
        }
    }
}

/// Log what became of the storage epoch proofs (or capacity messages) of
/// the window ending at `window_end`: ended, or, `open_at_shutdown`, the
/// partial counts of one not yet reported as this node shuts down.
fn log_window(window_end: u64, kind: SubmissionKind, t: &WindowTally, open_at_shutdown: bool) {
    // The line's head, and what an open window's partial counts mean.
    let (seat_head, capacity_head, note) = if open_at_shutdown {
        (
            "storage epoch proofs of a window still open at shutdown",
            "capacity messages of an epoch whose window was still open at shutdown",
            " (partial counts, lost with the restart: its window had not ended, or ended since the \
             last report; undelivered counts what the in-memory retry queue held, dropped by the shutdown)",
        )
    } else {
        (
            "storage epoch proofs of a window that ended",
            "capacity messages of an epoch whose window ended",
            "",
        )
    };
    let whose = if open_at_shutdown && t.undelivered > 0 {
        "the shutdown's: the retry queue is kept in memory only, so the proofs it held were dropped \
         undelivered; see the 'retry queue at shutdown' line"
    } else {
        t.whose()
    };
    let last_refusal = t.last_refusal.as_deref().unwrap_or("none");
    let refusals_by_class = t.refusals;
    if let SubmissionKind::CapacityCertificate { epoch }
    | SubmissionKind::CapacityPrecommit { epoch } = kind
    {
        macro_rules! capacity_line {
            ($level:ident) => {
                $level!(kind = kind.label(), epoch, global_until = window_end,
                    published = t.published, sent = t.sent, messages = t.proofs,
                    delivered_first = t.delivered_first, delivered_later = t.delivered_later,
                    max_sends = t.max_sends, accepted = t.accepted,
                    refused = t.refused, refused_for_good = t.refused_for_good,
                    undelivered = t.undelivered, %refusals_by_class, last_refusal, open_at_shutdown,
                    "{capacity_head}{note}: handed over by the engine, sends to \
                     the archives, distinct messages sent, of them taken at their first send or only after \
                     more (the engine sends one again unchanged until GLOBAL takes it), the most sends one \
                     message took, sends an archive took, sends no archive took (refused: one \
                     asked for a retry; refused_for_good: none did; the engine sends both again; \
                     refusals_by_class counts every answer to them), \
                     messages not sent as GLOBAL refused them already, and the last refusal. A \
                     certificate's commit shows in its 'sector certificate committed' line; undelivered \
                     above 0 means the engine handed one over too late (check what held up its proving); \
                     accepted 0 with sent above 0, once the window ended, that no archive took any send, so \
                     GLOBAL got none from this node (refusals_by_class tells the archives' refusals from no answer)")
            };
        }
        // Every send refused or unanswered until the window ended: the
        // engine's sends again did not land either. An open window's sends
        // go on after the restart.
        let untaken = !open_at_shutdown && t.accepted == 0 && t.sent > 0;
        if t.undelivered > 0 || untaken {
            capacity_line!(warn);
        } else {
            capacity_line!(info);
        }
        return;
    }
    // A window ending at the start of epoch E + 2 settles epoch E.
    let epoch =
        (window_end / quil_types::consensus::epoch_length_frames().max(1)).saturating_sub(2);
    macro_rules! window_line {
        ($level:ident) => {
            $level!(epoch, window_end, published = t.published, folded = t.folded,
                sent = t.sent, proofs = t.proofs, delivered_first = t.delivered_first,
                delivered_later = t.delivered_later, max_sends = t.max_sends,
                duplicates = t.duplicates, duplicate_bytes = t.duplicate_bytes,
                accepted = t.accepted, refused = t.refused,
                refused_for_good = t.refused_for_good, undelivered = t.undelivered,
                dropped = t.dropped, settled = t.settled, late = t.late, %refusals_by_class, last_refusal, whose, open_at_shutdown,
                "{seat_head}{note}: published by this node's workers (folded: sent again while \
                 the retry queue held their seats, so they went at its next round instead of at once), sends to the \
                 archives, distinct proofs sent, of them taken at their first send or only after more, the most sends \
                 one proof took, copies an archive took of a proof one took before and their bytes (a GLOBAL frame \
                 that carries one spends them for nothing), sends an archive took, sends no archive took (refused: \
                 to be sent again; refused_for_good: not; refusals_by_class counts every answer to them), proofs \
                 undelivered when the window ended (late: handed over after it), proofs a full retry queue dropped, \
                 proofs not sent or dropped as they held a seat this node's view showed settled, closed or sealed \
                 (GLOBAL refuses them whole), the last refusal, and whose problem a loss is. Settlement shows in each \
                 worker's 'storage settlement recorded' line; undelivered above 0 means GLOBAL withholds those seats' \
                 storage share; dropped above 0 that those seats settle only if a worker's later send of them landed \
                 (check that line); delivered_later or refused well above accepted that the archives' held proofs \
                 were full or that they gave no answer (refusals_by_class tells which)")
        };
    }
    if t.undelivered > 0 || t.dropped > 0 {
        window_line!(warn);
    } else {
        window_line!(info);
    }
}

/// `delay` less a random part of up to half of it, so nodes refused
/// together do not all send again together.
fn jittered(delay: Duration) -> Duration {
    delay - random_part(delay / 2)
}

/// A random duration of up to `most`.
fn random_part(most: Duration) -> Duration {
    use std::hash::BuildHasher;
    let spread = u64::try_from(most.as_nanos()).unwrap_or(u64::MAX);
    let draw = std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    Duration::from_nanos(draw % spread.saturating_add(1))
}

/// How many archives gave each answer to a message none took, each archive
/// counted once: what its line says of them, and whose problem that is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Answers {
    for_good: usize,
    /// Refusals asking for a retry.
    for_now: usize,
    /// No answer to the message: a timeout, a failed connection, no free
    /// slot ([`NotTaken::no_answer`]).
    no_answer: usize,
    /// Not sent to, as it failed to take this proof before ([`BackOff`]):
    /// refusing it, or giving no answer.
    backing_off: usize,
}

/// The scope of a message no archive answered.
const UNREACHED_SCOPE: &str = "this node's link or the archives";

impl Answers {
    /// No archive sent to answered, so this send tells nothing of the
    /// message itself.
    fn unreached(&self) -> bool {
        self.no_answer > 0 && self.for_good == 0 && self.for_now == 0
    }

    /// Whose problem the line names.
    fn scope(&self) -> &'static str {
        if self.for_now > 0 {
            "archives"
        } else if self.unreached() {
            UNREACHED_SCOPE
        } else {
            "this node"
        }
    }

    /// The action for a message sent again: wait, unless no archive
    /// answered.
    fn retry_action(&self) -> &'static str {
        if self.unreached() {
            "check"
        } else {
            "wait"
        }
    }

    /// What to make of the reasons, for each kind of answer given.
    fn check(&self) -> String {
        let mut checks = Vec::new();
        if self.for_good > 0 {
            checks.push(
                "one shared by all archives refusing it for good points at the message this node built",
            );
        }
        if self.for_now > 0 {
            checks.push("a refusal for now is the archive's (full or not ready)");
        }
        if self.no_answer > 0 {
            checks.push(
                "no answer says nothing of the message: check this node's connection to those archives, \
                 or they are down or overloaded",
            );
        }
        if self.backing_off > 0 {
            checks
                .push("one backing off failed to take this proof before, for the reason told then");
        }
        checks.join("; ")
    }

    /// How a storage epoch proof not sent again fared.
    fn proof_fate(&self) -> &'static str {
        if self.no_answer == 0 {
            "refused by every archive"
        } else {
            "taken by no archive"
        }
    }
}

/// The archives' answers to one submission.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Delivery {
    accepted: usize,
    /// Refusals that ask for a retry ([`asks_for_retry`]), refused
    /// connections among them.
    retry: usize,
    /// Failures that are no answer to the message ([`NotTaken::no_answer`]).
    no_answer: usize,
    /// Of `no_answer`, those `retry` counts too.
    no_answer_retry: usize,
    /// Of `retry`, refusals for room: a full rank or share of held proofs.
    room: usize,
    /// Every refusing archive's refusal, `<archive>: <reason>`, in the
    /// pool's order: at most one per archive ([`archive_name`]).
    refusals: Vec<String>,
    /// Of the refusals for room, archives not sent to as they rest
    /// ([`ArchiveRests`]).
    rested: usize,
    /// Of the refusals asking for a retry, archives not sent to as they back
    /// off ([`BackOff`]).
    held: usize,
    /// Archives sent to that did not take it, for any reason but room.
    failed: Vec<String>,
    /// When the first of the archives resting or backing off for it is due
    /// again ([`ArchiveRests`]).
    due: Option<Instant>,
}

impl Delivery {
    /// The archives that did not take it, by their answer.
    fn answers(&self) -> Answers {
        let for_now = self.retry.saturating_sub(self.no_answer_retry + self.held);
        let others = for_now + self.no_answer + self.held;
        Answers {
            for_good: self.refusals.len().saturating_sub(others),
            for_now,
            no_answer: self.no_answer,
            backing_off: self.held,
        }
    }

    /// No archive was sent to: each was resting or backing off
    /// ([`ArchiveRests`]).
    fn unsent(&self) -> bool {
        let waiting = self.rested + self.held;
        waiting > 0 && waiting == self.refusals.len() && self.accepted == 0
    }

    /// An archive that did not take it is due again at `at`.
    fn due_at(&mut self, at: Instant) {
        self.due = Some(self.due.map_or(at, |due| due.min(at)));
    }

    /// No archive took it, and one refused it as a finalized GLOBAL frame
    /// already applied a seal or settlement it carries ([`applied_part`]):
    /// GLOBAL refuses it whole on every branch, as an earlier send or
    /// another proof of its member landed that part. A settled outcome,
    /// not a failed duty.
    fn refused_as_applied(&self) -> bool {
        self.accepted == 0 && self.refusals.iter().any(|refusal| applied_part(refusal))
    }
}

/// An archive's refusal for a seat part a finalized GLOBAL frame applied
/// ([`Refusal::AppliedSeatPart`](quil_engine::message_collector::Refusal::AppliedSeatPart)),
/// whose reason its reply keeps.
fn applied_part(reason: &str) -> bool {
    reason.contains(quil_engine::message_collector::Refusal::AppliedSeatPart.reason())
}

/// What `delivery` tells the node's storage epoch proof batching
/// (`storage_epoch_batch::note_archive_answer`): taken by an archive;
/// refused for room by every archive, with no send that may have landed (a
/// timeout) and no gossip publish that went out (`gossiped`); otherwise
/// unknown, which the batching counts as a send that may have landed.
fn proof_answer(delivery: &Delivery, gossiped: bool) -> ArchiveAnswer {
    if delivery.accepted > 0 {
        ArchiveAnswer::Taken
    } else if delivery.room > 0 && delivery.room == delivery.retry && !gossiped {
        ArchiveAnswer::RefusedForRoom
    } else {
        ArchiveAnswer::Unknown
    }
}

/// Tell the node's storage epoch proof batching what the archives answered
/// `proof` ([`proof_answer`]).
fn note_answer(proof: &StorageProofSubmission, delivery: &Delivery, gossiped: bool) {
    quil_engine::storage_epoch_batch::note_archive_answer(
        &proof.member,
        &proof.seats,
        proof_answer(delivery, gossiped),
    );
}

/// An archive refusal that asks for a retry: `RESOURCE_EXHAUSTED`, or an
/// archive from before 2026-10-15 refusing a full mempool as an invalid
/// argument.
fn retryable(error: &quil_rpc::archive_client::ArchiveClientError) -> bool {
    match error {
        quil_rpc::archive_client::ArchiveClientError::Rpc(status) => {
            status.code() == tonic::Code::ResourceExhausted
                || (status.code() == tonic::Code::InvalidArgument
                    && status.message().contains("rank buffer full"))
        }
        _ => false,
    }
}

/// A failure that tells nothing about the message: the request outran its
/// deadline, the connection failed or went away, or the archive was
/// unavailable.
pub(crate) fn transient(error: &ArchiveClientError) -> bool {
    match error {
        ArchiveClientError::Rpc(status) => {
            matches!(
                status.code(),
                tonic::Code::Cancelled | tonic::Code::DeadlineExceeded | tonic::Code::Unavailable
            ) || error.is_transport_failure()
        }
        ArchiveClientError::Transport(_) | ArchiveClientError::TlsInit(_) => true,
        ArchiveClientError::InvalidEndpoint(_)
        | ArchiveClientError::MissingField(_)
        | ArchiveClientError::Tls(_)
        | ArchiveClientError::FrameRefused(_) => false,
    }
}

/// The archive refused the connection: nothing listened at its address (a
/// restarting archive), so the message never reached it.
fn refused_connection(error: &ArchiveClientError) -> bool {
    let refused_io =
        std::iter::successors(Some(error as &(dyn std::error::Error + 'static)), |cause| {
            cause.source()
        })
        .any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused)
        });
    refused_io
        || matches!(error, ArchiveClientError::Rpc(status)
            if status.code() == tonic::Code::Unavailable
                && status.message().to_ascii_lowercase().contains("connection refused"))
}

/// Whether a submission `error` failed is sent again: a refusal asking for a
/// retry, a refused connection, and for a storage epoch proof or a reward
/// proof naming its anchor (`proof`), each sent again while its window
/// lasts, any transient failure too: a slot on the shared connection still
/// taken at its deadline, a timeout, a failed connection. A message the
/// archive refused the connection for never reached it, so sending it again
/// cannot apply it twice; dropped, a shard header submitted while every
/// archive restarted reached none of them, and the archives' sequenced
/// ingest waited for it.
fn asks_for_retry(error: &ArchiveClientError, proof: bool) -> bool {
    retryable(error) || refused_connection(error) || (proof && transient(error))
}

/// Resend the queue until it empties. A round sends the storage epoch proofs
/// whose window ends soonest first, then the reward proofs with a window,
/// then the other messages, each oldest first, and sends no more messages
/// without a window ([`Queued::windowed`]) after the first still refused for
/// now everywhere. Rounds start a jittered back-off apart: from
/// `timing.first`, doubling after a round that left a message still refused,
/// up to `timing.longest`, each wait a random part of up to half shorter
/// ([`jittered`]).
///
/// The round goes on to its next message as `submit` says ([`Onward`]), once
/// an archive took this one or only archives still answering another have yet
/// to: waiting for them all, one archive that stalls held each queued
/// message back by its request deadline (15 s and up), and a reward proof's
/// window is a few minutes. The rest of the message's sends finish beside
/// the round. A message an archive took leaves the queue then; one none took
/// yet stays, not sent once more, until one does or they all answered.
///
/// A message taken while the queue waits for its next round starts that round
/// within `timing.first`: the round before may have found every archive still
/// answering this message and sent none of the others, and the back-off has
/// grown to `timing.longest` when the archives come back from an outage.
///
/// A storage epoch proof also goes between those rounds, to each archive as
/// its own wait for that proof ends: a rest after a refusal for room, a
/// back-off after any other failure ([`ArchiveRests`]). The rounds reach 30-60
/// s apart, past the GLOBAL frame that frees an archive's room, so another
/// archive's timeout, or another message's refusal, must not set when a
/// proof goes there again. Such an early round sends the proofs alone and
/// starts at least half of `timing.first` after the last. `frame` reads this
/// node's latest GLOBAL frame, at which a proof's window ends.
async fn run_resends<F, Fut, G>(
    queue: Arc<SubmitRetryQueue>,
    timing: RetryTiming,
    submit: F,
    frame: G,
) where
    F: Fn(Vec<u8>, Onward) -> Fut,
    Fut: std::future::Future<Output = Delivery>,
    G: Fn() -> Option<u64>,
{
    // Each read records when the frame last changed ([`FrameAdvance`]).
    let frame = {
        let queue = &queue;
        move || queue.advance.read(frame())
    };
    let mut delay = timing.first;
    let mut wait = jittered(delay);
    // When the next round of every message starts.
    let mut round_at = Instant::now() + wait;
    // The sends not all answered yet, and those of messages an archive took.
    let mut open = FuturesUnordered::new();
    let mut taken = std::collections::HashSet::new();
    let (took_late, mut taken_late) = tokio::sync::mpsc::unbounded_channel();
    loop {
        let mut beside = Round::default();
        let mut woken = std::pin::pin!(tokio::time::sleep(wait));
        loop {
            tokio::select! {
                biased;
                () = &mut woken => break,
                Some((id, so_far)) = taken_late.recv() => {
                    beside.took(&queue, id, &so_far, &mut taken, timing, &frame);
                }
                Some(ended) = open.next() => {
                    beside.ended(&queue, ended, &mut taken, timing, &frame);
                }
            }
            if std::mem::take(&mut beside.accepted) {
                round_at = round_at.min(Instant::now() + jittered(timing.first));
                beside.due = beside.due.into_iter().chain([round_at]).min();
            }
            if let Some(due) = beside.due.take() {
                let left = due.saturating_duration_since(Instant::now());
                let at = tokio::time::Instant::now() + left.max(timing.first / 2);
                if at < woken.deadline() {
                    woken.as_mut().reset(at);
                }
            }
        }
        if beside.delivered {
            delay = timing.first;
        }
        let early = Instant::now() < round_at;
        // Once a round: a proof settled while it ran goes at most once more,
        // and its acceptance drops no queued proof ([`resent`]).
        queue.drop_settled(timing, &frame);
        let mut sent = std::collections::HashSet::new();
        let mut round = Round::default();
        loop {
            let next = {
                let frame = frame();
                let mut pending = queue.pending.lock().unwrap();
                for window_end in expire(&mut pending, timing, frame, &queue.advance) {
                    queue.tally(window_end, |t| t.undelivered += 1);
                }
                drop(pending);
                queue.report_windows(frame);
                queue.report_drops(false);
                let mut pending = queue.pending.lock().unwrap();
                let others_held = round.other_refused
                    || pending
                        .iter()
                        .any(|queued| queued.open && !queued.windowed());
                pending
                    .iter_mut()
                    .filter(|queued| !queued.open && !sent.contains(&queued.id))
                    .filter(|queued| !early || queued.proof.is_some())
                    .filter(|queued| !others_held || queued.windowed())
                    .min_by_key(|queued| {
                        let window_end = queued.proof.as_ref().map(|proof| proof.window_end);
                        (
                            window_end.unwrap_or(u64::MAX),
                            !queued.windowed(),
                            queued.id,
                        )
                    })
                    .map(|queued| {
                        queued.open = true;
                        let digest = queued.proof.as_ref().map(|_| proof_digest(&queued.bytes));
                        (queued.id, queued.bytes.clone(), digest)
                    })
            };
            let Some((id, bytes, digest)) = next else {
                // An early round leaves the other messages queued, and the
                // sends still open finish first.
                if round.failed
                    || !open.is_empty()
                    || (early && !queue.pending.lock().unwrap().is_empty())
                {
                    break;
                }
                // Stop, unless a message was queued while this one ended.
                queue.running.store(false, Ordering::Release);
                if queue.pending.lock().unwrap().is_empty()
                    || queue.running.swap(true, Ordering::AcqRel)
                {
                    // Drops left unlogged would wait for the next full queue.
                    queue.report_drops(true);
                    return;
                }
                continue;
            };
            sent.insert(id);
            let (go_on, gone_on) = tokio::sync::oneshot::channel();
            let sending = submit(
                bytes,
                Onward {
                    turns: queue.turns.clone(),
                    patience: if open.len() < OPEN_MESSAGES {
                        TURN_PATIENCE
                    } else {
                        Duration::ZERO
                    },
                    go_on: Some(go_on),
                    took_late: Some((id, took_late.clone())),
                },
            );
            open.push(async move { (id, digest, sending.await) });
            let mut gone_on = std::pin::pin!(async {
                match gone_on.await {
                    Ok(so_far) => so_far,
                    // Told nothing: the message waits for all its sends.
                    Err(_) => std::future::pending().await,
                }
            });
            loop {
                tokio::select! {
                    biased;
                    Some((id, so_far)) = taken_late.recv() => {
                        round.took(&queue, id, &so_far, &mut taken, timing, &frame);
                    }
                    Some(ended) = open.next() => {
                        let of = ended.0;
                        round.ended(&queue, ended, &mut taken, timing, &frame);
                        if of == id {
                            break;
                        }
                    }
                    so_far = &mut gone_on => {
                        if so_far.accepted > 0 {
                            round.took(&queue, id, &so_far, &mut taken, timing, &frame);
                        } else {
                            round.failed = true;
                        }
                        break;
                    }
                }
            }
            if round.delivered {
                delay = timing.first;
            }
        }
        // The round ended with a message still undelivered or a send open.
        let now = Instant::now();
        if !early || round.delivered {
            delay = if queue.pending.lock().unwrap().is_empty() {
                // Only sends of delivered messages: the next message queued
                // is sent again as soon as by a worker just started.
                timing.first
            } else {
                (delay * 2).min(timing.longest)
            };
            let next = now + jittered(delay);
            round_at = if early { round_at.min(next) } else { next };
        }
        wait = round_at.saturating_duration_since(now);
        if let Some(due) = round.due {
            // Due already when the round outlasted the archive's wait.
            let left = due.saturating_duration_since(now);
            wait = wait.min(left.max(timing.first / 2));
        }
    }
}

/// What a round of resends, or the wait after it, came to ([`run_resends`]).
#[derive(Default)]
struct Round {
    /// A message sent stays queued.
    failed: bool,
    delivered: bool,
    /// An archive took a message.
    accepted: bool,
    /// A message without a window was refused: no other without one is sent,
    /// as while one has archives still to answer.
    other_refused: bool,
    /// When the first archive is due a proof still undelivered.
    due: Option<Instant>,
}

impl Round {
    /// Record that an archive took message `id`, by the answers `so_far`, the
    /// rest of its sends still open: it leaves the queue. Nothing to record
    /// if it left before, or its sends all ended meanwhile.
    fn took(
        &mut self,
        queue: &SubmitRetryQueue,
        id: u64,
        so_far: &Delivery,
        taken: &mut std::collections::HashSet<u64>,
        timing: RetryTiming,
        frame: &dyn Fn() -> Option<u64>,
    ) {
        let open = {
            let pending = queue.pending.lock().unwrap();
            pending.iter().any(|queued| queued.id == id && queued.open)
        };
        if open {
            taken.insert(id);
            resent(queue, id, so_far, timing, frame);
            self.delivered = true;
            self.accepted = true;
        }
    }

    /// Record the sends of message `id` all answered, by `delivery`, unless
    /// an archive took it before and it was recorded then (`taken`). A
    /// storage epoch proof has its `digest`.
    fn ended(
        &mut self,
        queue: &SubmitRetryQueue,
        (id, digest, mut delivery): (u64, Option<String>, Delivery),
        taken: &mut std::collections::HashSet<u64>,
        timing: RetryTiming,
        frame: &dyn Fn() -> Option<u64>,
    ) {
        if taken.remove(&id) {
            debug!(accepted = delivery.accepted, refusals = %refusals(&delivery),
                "queued prover submission an archive took when sent again: every archive's answer");
            return;
        }
        match resent(queue, id, &delivery, timing, frame) {
            Resent::Done => {
                self.delivered = true;
                self.accepted |= delivery.accepted > 0;
            }
            Resent::ProofFailed => {
                self.failed = true;
                if let Some(digest) = digest {
                    let now = Instant::now();
                    for archive in std::mem::take(&mut delivery.failed) {
                        delivery.due_at(queue.rests.failed(&archive, &digest, now, timing));
                    }
                    self.due = self.due.into_iter().chain(delivery.due).min();
                }
            }
            Resent::Failed => {
                self.failed = true;
                self.other_refused = true;
            }
        }
    }
}

/// [`run_resends`] with a `submit` that never says to go on: each message
/// waits for the answers to the one before.
#[cfg(test)]
async fn run_retries<F, Fut, G>(
    queue: Arc<SubmitRetryQueue>,
    timing: RetryTiming,
    submit: F,
    frame: G,
) where
    F: Fn(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Delivery>,
    G: Fn() -> Option<u64>,
{
    run_resends(queue, timing, |bytes, _| submit(bytes), frame).await
}

/// How a resend went.
enum Resent {
    /// Delivered, refused for good or no longer queued.
    Done,
    /// A message sent until its window ends ([`Queued::windowed`]) stays
    /// queued: the round goes on.
    ProofFailed,
    /// Another message stays queued: the round sends no more messages
    /// without a window.
    Failed,
}

/// Record the outcome of resending queued submission `id`.
fn resent(
    queue: &SubmitRetryQueue,
    id: u64,
    delivery: &Delivery,
    timing: RetryTiming,
    frame: &dyn Fn() -> Option<u64>,
) -> Resent {
    let mut pending = queue.pending.lock().unwrap();
    // Gone: a later proof covering it replaced it, or was delivered.
    let Some(index) = pending.iter().position(|queued| queued.id == id) else {
        return Resent::Done;
    };
    pending[index].open = false;
    // Not sent: every archive rests or backs off ([`ArchiveRests`]), or is
    // still answering another message ([`Turns`]).
    if pending[index].proof.is_some() && delivery.unsent() {
        return Resent::ProofFailed;
    }
    if let Some(proof) = &pending[index].proof {
        note_answer(proof, delivery, false);
        let bytes = pending[index].bytes.len();
        let (sends, first_taken) = queue.count_send(
            &proof_digest(&pending[index].bytes),
            proof.window_end,
            frame(),
            delivery.accepted > 0,
        );
        queue.tally(proof.window_end, |t| {
            t.count_send(sends, first_taken, bytes, delivery);
            if delivery.accepted > 0 {
                t.accepted += 1;
            } else if delivery.retry > 0 {
                t.refused += 1;
            } else {
                t.refused_for_good += 1;
            }
        });
    }
    if delivery.accepted == 0 && delivery.retry > 0 {
        let queued = &mut pending[index];
        queued.attempts += 1;
        queued.answers = delivery.answers();
        if !queued.windowed() {
            return Resent::Failed;
        }
        let Some(proof) = &queued.proof else {
            // A reward proof: its fate reaches the interval's summary.
            return Resent::ProofFailed;
        };
        if queued.logged.elapsed() >= timing.proof_log_every {
            queued.logged = Instant::now();
            let (member, shards, epochs) = proof.fields();
            let (window_end, frames_left, mins_left) = proof.time_left(frame());
            let answers = delivery.answers();
            warn!(member, ?shards, ?epochs, bytes = queued.bytes.len(), attempts = queued.attempts,
                secs = queued.queued.elapsed().as_secs(), refusals = %refusals(delivery),
                window_end, %frames_left, %mins_left, consequence = proof.consequence(),
                refused_for_good = answers.for_good, refused_for_now = answers.for_now, no_answer = answers.no_answer,
                backing_off = answers.backing_off, scope = answers.scope(), action = "check", log_every_secs = timing.proof_log_every.as_secs(),
                "storage epoch proof still not delivered: no archive took it in time; sending it again until its window \
                 ends (repeated at most every log_every_secs while it is queued); refusals name each archive's reason: {}",
                answers.check());
        }
        return Resent::ProofFailed;
    }
    let queued = pending.remove(index).expect("present");
    let Some(proof) = &queued.proof else {
        drop(pending);
        if queued.reward.is_some() {
            reward_proof_delivery(if delivery.accepted > 0 {
                RewardProofDelivery::DeliveredResent
            } else {
                RewardProofDelivery::Refused
            });
        }
        let kind = quil_engine::message_collector::message_kind(&queued.bytes);
        let (attempts, secs) = (queued.attempts + 1, queued.queued.elapsed().as_secs());
        if queued.reward.is_some() {
            // The interval's reward proof summary counts its fate.
            debug!(attempts, secs, accepted = delivery.accepted, refusals = %refusals(delivery),
                "queued reward proof {} when sent again",
                if delivery.accepted == 0 { "dropped" } else { "delivered" });
        } else if delivery.accepted == 0 {
            let answers = delivery.answers();
            warn!(kind, request = %describe_bundle(&queued.bytes), attempts, secs,
                refused_for_good = answers.for_good, no_answer = answers.no_answer, refusals = %refusals(delivery),
                scope = answers.scope(), action = "check",
                "queued prover submission dropped when sent again: {}; refusals name each archive's reason: {}",
                archives_refused(delivery), answers.check());
        } else {
            info!(kind, attempts, secs, accepted = delivery.accepted, refusals = %refusals(delivery),
                "queued prover submission delivered when sent again");
        }
        return Resent::Done;
    };
    let (member, shards, epochs) = proof.fields();
    if delivery.refused_as_applied() {
        info!(member, ?shards, ?epochs, bytes = queued.bytes.len(), attempts = queued.attempts + 1,
            refusals = %refusals(delivery),
            "storage epoch proof already applied: a finalized GLOBAL frame applied a seal or settlement it carries \
             (an earlier send or another proof of its member landed it), so GLOBAL refuses it whole; nothing to \
             fix, not sent again");
        abandoned(proof, "settled");
        return Resent::Done;
    }
    if delivery.accepted == 0 {
        // A send that timed out may have landed after all.
        let answers = delivery.answers();
        warn!(member, ?shards, ?epochs, bytes = queued.bytes.len(), attempts = queued.attempts + 1,
            refused_for_good = answers.for_good, no_answer = answers.no_answer, refusals = %refusals(delivery),
            "storage epoch proof {} when sent again; an earlier send may have landed — not sent again",
            answers.proof_fate());
        abandoned(proof, "refused");
        return Resent::Done;
    }
    // Holding a seat settled meanwhile, it seals and settles none.
    let settled = queue.settled_seats(proof);
    let before = pending.len();
    let given_up = if settled.is_empty() {
        take_superseded(&mut pending, proof)
    } else {
        abandoned(proof, "settled");
        let digest = proof_digest(&queued.bytes);
        let sent = (digest.as_str(), queued.bytes.len());
        queue.warn_settled(proof, sent, &settled, frame(), "taken by an archive");
        Vec::new()
    };
    let superseded = before - pending.len();
    drop(pending);
    for old in &given_up {
        abandoned(old, "superseded");
    }
    let (window_end, frames_left, _) = proof.time_left(frame());
    info!(member, ?shards, ?epochs, bytes = queued.bytes.len(), accepted = delivery.accepted,
        attempts = queued.attempts + 1,
        secs = queued.queued.elapsed().as_secs(), window_end, %frames_left, superseded,
        "storage epoch proof delivered when sent again");
    Resent::Done
}

/// Whether the window of `proof`, queued at `queued`, is over: `frame`,
/// this node's latest GLOBAL frame, is at its end, or `timing.proof_give_up`
/// passed while none is known.
fn window_over(
    proof: &StorageProofSubmission,
    queued: Instant,
    timing: RetryTiming,
    frame: Option<u64>,
) -> bool {
    match frame {
        Some(frame) => frame >= proof.window_end,
        None => queued.elapsed() >= timing.proof_give_up,
    }
}

/// Drop what can no longer land: a message refused for `timing.give_up`, a
/// storage epoch proof once its window is over ([`window_over`]), a reward
/// proof once its window is over or `timing.give_up` passed
/// ([`RewardProof::over`]): for a proof naming its anchor, since it was
/// queued or `advance` saw the frame last change, whichever is later; for
/// one naming none, which has no window end to wait for, since it was
/// queued. Returns the window ends of the storage epoch proofs dropped.
fn expire(
    pending: &mut VecDeque<Queued>,
    timing: RetryTiming,
    frame: Option<u64>,
    advance: &FrameAdvance,
) -> Vec<u64> {
    let mut given_up = 0;
    let mut unanswered = 0;
    let mut kinds = std::collections::BTreeSet::new();
    let mut undelivered = Vec::new();
    pending.retain(|queued| {
        if queued.open {
            return true;
        }
        if let Some(reward) = &queued.reward {
            // With no window end, the frames advancing would keep it for
            // good, ending each retry round at itself.
            let since = if reward.anchored() {
                advance.since(queued.queued)
            } else {
                queued.queued
            };
            let Some(over) = reward.over(since, timing, frame) else {
                return true;
            };
            debug!(window_end = ?reward.window_end, frame = %or_unknown(frame), attempts = queued.attempts,
                secs = queued.queued.elapsed().as_secs(), ?over, "reward proof undelivered: no archive took it");
            reward_proof_delivery(over);
            return false;
        }
        let Some(proof) = &queued.proof else {
            let keep = queued.queued.elapsed() < timing.give_up;
            if !keep {
                given_up += 1;
                unanswered += usize::from(queued.answers.unreached());
                kinds.insert(quil_engine::message_collector::message_kind(&queued.bytes));
            }
            return keep;
        };
        let closed = window_over(proof, queued.queued, timing, frame);
        if closed {
            let (member, shards, epochs) = proof.fields();
            error!(kind = proof.kind.label(), member, ?shards, ?epochs, bytes = queued.bytes.len(), window_end = proof.window_end,
                frame = %or_unknown(frame), attempts = queued.attempts, secs = queued.queued.elapsed().as_secs(),
                consequence = proof.consequence(),
                "storage epoch proof undelivered when its window ended: no archive took it");
            undelivered.push(proof.window_end);
        }
        !closed
    });
    if given_up > 0 {
        let scope = if unanswered == given_up {
            UNREACHED_SCOPE
        } else {
            "archives"
        };
        warn!(
            given_up,
            unanswered,
            ?kinds,
            give_up_secs = timing.give_up.as_secs(),
            frame = %or_unknown(frame),
            scope,
            action = "check",
            "prover submissions no archive took — giving up after give_up_secs; the queued lines name each \
             archive's reason. unanswered: those no archive answered at their last send: check this node's \
             connection to the archives, or they are down or overloaded. The others were refused: archives that \
             stay full drop every node's messages alike"
        );
    }
    undelivered
}

/// `value`, or "unknown".
fn or_unknown(value: Option<u64>) -> String {
    value.map_or_else(|| "unknown".to_string(), |value| value.to_string())
}

/// A delivery's refusals, for log lines: every refusing archive with its
/// reason, `[<archive>: <reason>; ..]`, so a refusal all archives share
/// reads apart from one archive's.
fn refusals(delivery: &Delivery) -> String {
    if delivery.refusals.is_empty() {
        return "none".to_string();
    }
    format!("[{}]", delivery.refusals.join("; "))
}

/// How the archives answered a message none took, for its line: refused for
/// good, refused for now or no answer, each said only of those that did.
fn archives_refused(delivery: &Delivery) -> String {
    let Answers {
        for_good,
        for_now,
        no_answer,
        backing_off,
    } = delivery.answers();
    match (for_good, for_now, no_answer, backing_off) {
        (0, 0, 0, 0) => "no archive's answer is known".to_string(),
        (_, 0, 0, 0) => "every archive refused it for good (none asked for a retry)".to_string(),
        (0, _, 0, 0) => "every archive refused it for now (asking for a retry)".to_string(),
        (0, 0, _, 0) => {
            "no archive answered (a timeout, a failed connection or no free slot)".to_string()
        }
        _ => {
            let said: Vec<String> = [
                (for_good, "refused it for good"),
                (for_now, "refused it for now (asking for a retry)"),
                (
                    no_answer,
                    "gave no answer (a timeout, a failed connection or no free slot)",
                ),
                (
                    backing_off,
                    "not sent to (backing off after failing to take it before)",
                ),
            ]
            .iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, what)| format!("{count} {what}"))
            .collect();
            let total = for_good + for_now + no_answer + backing_off;
            format!("of {total} archives, {}", said.join(", "))
        }
    }
}

/// The archive at `addr` as log lines name it, without its address: the
/// tail of the peer ID it is pinned to, else `unpinned#<place>`, `place`
/// counting from 1 in this node's archive list.
fn archive_name(addr: &str, place: usize) -> String {
    match quil_rpc::archive_client::pinned_archive_peer(addr) {
        Some(peer) => quil_rpc::diagnostics_service::peer_tail(&peer),
        None => format!("unpinned#{place}"),
    }
}

/// This node's latest GLOBAL frame.
fn latest_frame(clock_store: &dyn ClockStore) -> Option<u64> {
    clock_store
        .get_latest_global_clock_frame()
        .ok()?
        .header
        .map(|header| header.frame_number)
}

/// How the send of a submission to `archive` failed with `error` once
/// connected; `proof` as in [`asks_for_retry`].
fn submit_failed(archive: String, error: &ArchiveClientError, proof: bool) -> NotTaken {
    NotTaken {
        archive,
        reason: format!("submit rejected: {}", refusal_reason(error)),
        retry: asks_for_retry(error, proof),
        hint: match error {
            ArchiveClientError::Rpc(status) => quil_rpc::retry_after(status),
            _ => None,
        },
        no_answer: transient(error),
    }
}

/// Submit `bytes` to every archive in `pool` over mTLS, each request allowed
/// a deadline for its size (`quil_rpc::archive_client::submit_deadline`).
#[cfg(test)]
async fn submit_to_archives(
    pool: &ArchiveEndpointPool,
    seed: Option<Vec<u8>>,
    bytes: Vec<u8>,
) -> (usize, Delivery) {
    submit_to_archives_with(pool, seed, bytes, false, None).await
}

/// [`submit_to_archives`]; `resending_proof` sends a storage epoch proof again
/// (see [`fan_out_to_archives`]), and `resting` skips the archives resting
/// for it ([`fan_out_onward`]). A storage epoch proof, and a reward proof
/// naming its anchor ([`RewardProof::anchored`]), is sent again after any
/// transient failure, and when no archive is known yet.
async fn submit_to_archives_with(
    pool: &ArchiveEndpointPool,
    seed: Option<Vec<u8>>,
    bytes: Vec<u8>,
    resending_proof: bool,
    resting: Option<Resting<'_>>,
) -> (usize, Delivery) {
    submit_to_archives_onward(pool, seed, bytes, resending_proof, resting, None).await
}

/// [`submit_to_archives_with`], a message of the retry queue having its place
/// beside the others open (`onward`, [`fan_out_onward`]).
async fn submit_to_archives_onward(
    pool: &ArchiveEndpointPool,
    seed: Option<Vec<u8>>,
    bytes: Vec<u8>,
    resending_proof: bool,
    resting: Option<Resting<'_>>,
    onward: Option<Onward>,
) -> (usize, Delivery) {
    let Some(seed) = seed else {
        return (0, Delivery::default());
    };
    let archive_addrs = pool.archives().await;
    let archives = archive_addrs.len();
    let proof = carries_storage_proof(&bytes)
        || RewardProof::of(&bytes).is_some_and(|reward| reward.anchored());
    let submit = move |stream_addr: String, bytes: Vec<u8>| {
        let seed = seed.clone();
        async move {
            let dialing = Instant::now();
            // Over the connection this process shares with the archive: a
            // connection per submission let a burst from one address hit
            // the archive's per-source connection cap.
            match ArchiveClient::submit_shared(&stream_addr, &seed, bytes).await {
                Ok(()) => Ok(stream_addr),
                Err(SharedSubmitError::Submit(e)) => {
                    debug!(addr = %stream_addr, error = %e, "prover bundle submit rejected by archive");
                    Err(submit_failed(stream_addr, &e, proof))
                }
                Err(SharedSubmitError::Dial(e)) => {
                    debug!(addr = %stream_addr, error = %e, "prover bundle submit: archive connect failed");
                    Err(NotTaken {
                        archive: stream_addr,
                        reason: connect_failure(dialing.elapsed(), &*e),
                        retry: asks_for_retry(&e, proof),
                        hint: None,
                        no_answer: true,
                    })
                }
            }
        }
    };
    let mut delivery = fan_out_onward(
        archive_addrs,
        bytes,
        submit,
        resending_proof,
        resting,
        onward,
    )
    .await;
    if archives == 0 && proof {
        delivery.retry = 1;
        delivery.no_answer = 1;
        delivery.no_answer_retry = 1;
        delivery.refusals = vec!["no archive known yet".to_string()];
    }
    (archives, delivery)
}

#[async_trait]
impl ProverMessageTransport for ProdProverMessageTransport {
    async fn latest_global_frame_header(&self) -> Result<GlobalFrameHeader> {
        // Prefer a live archive read so the join's frame_number tracks
        // the network head (Go rejects joins where
        // `frame_number < head - 10`). Fall back to local store only
        // if no archive is reachable.
        //
        // Hard timeout per archive: a stalled mTLS handshake or
        // unresponsive gRPC server on the first archive would otherwise
        // wedge `submit_join` forever, because nothing else in the
        // lifecycle pipeline imposes a deadline. Symptom observed in
        // the wild: `prover lifecycle action ProposeJoin {...}` logs,
        // then complete silence — the next info! ("building ProverJoin")
        // never fires because the await above never resolves, the
        // join cooldown never re-arms, and ProposeJoin is silently
        // dead for the rest of the session.
        // Query archives in parallel and take the FRESHEST response.
        // Archives drift a few frames apart due to gossip; if we use
        // the first-to-respond, we may stamp the join with a
        // frame_number that's already stale at the leading archive,
        // tripping Go's `frame_number + 10 < current_frame` check at
        // verify time. The freshness budget gets eaten by VDF compute
        // (~2s), gRPC delivery, and Go's collector queue depth, so
        // every frame of staleness at the source matters.
        //
        // VDF challenge is `sha3(header.output)` so we can't mix
        // outputs from different archives — we pick ONE complete
        // header, just the freshest one available.
        const PER_ARCHIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
        const MAX_ARCHIVES_TO_TRY: usize = 5;
        let mut answers = Vec::new();
        let (mut asked, mut timed_out) = (0, 0);
        if let Some(seed) = self.falcon_signing_key.clone() {
            let addrs: Vec<String> = self
                .archive_pool
                .archives()
                .await
                .into_iter()
                .take(MAX_ARCHIVES_TO_TRY)
                .collect();
            asked = addrs.len();
            let mut handles = Vec::with_capacity(addrs.len());
            for addr in addrs {
                let seed_copy = seed.clone();
                let addr_for_log = addr.clone();
                handles.push(tokio::spawn(async move {
                    // The request's own deadline counts towards dropping a
                    // shared connection that answers nothing.
                    let deadline = tokio::time::Instant::now() + PER_ARCHIVE_TIMEOUT;
                    let attempt = async {
                        let Ok(mut c) = tokio::time::timeout_at(
                            deadline,
                            ArchiveClient::shared(&addr, &seed_copy),
                        )
                        .await?
                        else {
                            return Ok(None);
                        };
                        let fetched =
                            tokio::time::timeout_at(deadline, c.get_global_frame(0)).await;
                        match &fetched {
                            Ok(frame) => c.settle(
                                frame.as_ref().map(|_| ()),
                                quil_rpc::archive_client::SHARED_SHORT,
                            ),
                            Err(_) => c.deadline_passed(quil_rpc::archive_client::SHARED_SHORT),
                        }
                        Ok::<_, tokio::time::error::Elapsed>(fetched?.ok().and_then(|f| f.header))
                    };
                    match attempt.await {
                        Ok(Some(h)) => Ok(Some((addr_for_log, h))),
                        Ok(None) => {
                            tracing::debug!(
                                addr = %addr_for_log,
                                "archive returned no header"
                            );
                            Ok(None)
                        }
                        // Another archive's header, or the local head, may
                        // serve: `log_local_head` warns when none did.
                        Err(elapsed) => {
                            tracing::info!(
                                addr = %addr_for_log,
                                timeout_ms = PER_ARCHIVE_TIMEOUT.as_millis() as u64,
                                scope = "peer",
                                "archive frame-header fetch timed out",
                            );
                            Err(elapsed)
                        }
                    }
                }));
            }
            for h in handles {
                match h.await {
                    Ok(Ok(Some(answer))) => answers.push(answer),
                    Ok(Err(_)) => timed_out += 1,
                    Ok(Ok(None)) | Err(_) => {}
                }
            }
        }
        let heads: Vec<u64> = answers.iter().map(|(_, h)| h.frame_number).collect();
        // Read after the archives answered, so the floor is the freshest
        // head this node holds.
        let local = self.clock_store.get_latest_global_clock_frame();
        let local_header = local.as_ref().ok().and_then(|frame| frame.header.clone());
        // A header any one archive (or whoever answers for it) serves
        // stamps the join, so it must verify as GLOBAL frames do, and it
        // never takes the join below the local head.
        match join_frame_header(local_header, answers, &self.join_header_check) {
            Some((source, header)) => {
                if self.falcon_signing_key.is_some() && source == "local head" {
                    log_local_head(header.frame_number, asked, timed_out, &heads);
                }
                tracing::debug!(
                    %source,
                    frame_number = header.frame_number,
                    "selected the join frame header"
                );
                Ok(header)
            }
            None => match local {
                Err(e) => Err(QuilError::Internal(format!("no local frame: {e}"))),
                Ok(_) => Err(QuilError::Internal("local frame missing header".into())),
            },
        }
    }

    async fn publish_prover_bundle(&self, bundle_bytes: Vec<u8>) -> Result<()> {
        let started = Instant::now();
        let proof = StorageProofSubmission::of(&bundle_bytes);
        let bytes = bundle_bytes.len();
        let digest = proof
            .as_ref()
            .map(|_| proof_digest(&bundle_bytes))
            .unwrap_or_default();
        if let Some(proof) = &proof {
            let handovers = self.retry_queue.handed_over(
                &digest,
                proof.window_end,
                latest_frame(self.clock_store.as_ref()),
            );
            self.retry_queue
                .report_windows(latest_frame(self.clock_store.as_ref()));
            self.retry_queue.tally_of(proof, |t| t.published += 1);
            // GLOBAL refuses it whole: it would only take the archives' room.
            let settled = self.retry_queue.settled_seats(proof);
            if !settled.is_empty() {
                self.retry_queue.warn_settled(
                    proof,
                    (&digest, bytes),
                    &settled,
                    latest_frame(self.clock_store.as_ref()),
                    "not sent",
                );
                self.retry_queue.count_settled(proof);
                self.retry_queue
                    .note_send(proof.kind.label(), Sent::Settled);
                abandoned(proof, "settled");
                return Ok(());
            }
            // GLOBAL refuses it whole: its window ended before it came.
            let frame = latest_frame(self.clock_store.as_ref());
            if let Some(frame) =
                frame.filter(|_| window_over(proof, Instant::now(), RETRY_TIMING, frame))
            {
                self.retry_queue.tally_of(proof, |t| {
                    t.undelivered += 1;
                    t.late += 1;
                });
                self.retry_queue.note_send(proof.kind.label(), Sent::Late);
                let (member, shards, epochs) = proof.fields();
                warn!(kind = proof.kind.label(), member, ?shards, ?epochs, bytes, %digest, handovers,
                    global_until = proof.window_end, frame, frames_past = frame.saturating_sub(proof.window_end),
                    consequence = proof.consequence(),
                    "storage epoch proof not sent: its window ended before it was handed over (GLOBAL refuses it whole); \
                     check what held up its proving");
                return Ok(());
            }
            // A worker sends a seat's part again while no archive has taken
            // the last one (about every ten GLOBAL frames): with the queue
            // holding its seats, it takes the queued copy's place and goes
            // at the queue's next round, so each pending seat is sent once a
            // round instead of also at once to every archive.
            if self.retry_queue.holds(proof) {
                self.retry_queue.tally_of(proof, |t| t.folded += 1);
                self.retry_queue.note_send(proof.kind.label(), Sent::Folded);
                if self.retry_queue.push(bundle_bytes) {
                    self.start_retries();
                }
                let (member, shards, epochs) = proof.fields();
                debug!(member, ?shards, ?epochs, bytes, queued = self.retry_queue.len(),
                    "storage epoch proof sent again while the retry queue holds its seats: it replaces the queued copy and goes at the queue's next round");
                return Ok(());
            }
        }
        // Fan out to archives concurrently. Each closure connects + submits
        // independently so a slow / unreachable archive does not block the
        // others.
        // A storage epoch proof skips the archives resting after refusing
        // one for room ([`ArchiveRests`]).
        let resting = proof.as_ref().map(|proof| {
            Resting::new(
                &self.retry_queue.rests,
                proof.kind.share(),
                proof.window_end,
                latest_frame(self.clock_store.as_ref()),
            )
        });
        let grpc_future = submit_to_archives_with(
            &self.archive_pool,
            self.falcon_signing_key.clone(),
            bundle_bytes.clone(),
            false,
            resting,
        );

        // BlossomSub publish runs concurrently with the gRPC fan-out
        // when enabled. Non-archive nodes skip the gossip publish
        // because they don't subscribe to GLOBAL_PROVER — publishing
        // into a topic you haven't joined is wasteful and unreliable.
        // Archive nodes publish on both paths for maximum dissemination.
        let publish_bs = self.publish_to_blossomsub;
        let bs_handle = self.p2p_handle.clone();
        let bs_bytes = bundle_bytes.clone();
        let bs_future = async move {
            if !publish_bs {
                return Ok(());
            }
            bs_handle
                .publish(GLOBAL_PROVER_BITMASK.to_vec(), bs_bytes)
                .await
        };

        let ((archive_count, delivery), bs_result) = tokio::join!(grpc_future, bs_future);
        let grpc_ok_count = delivery.accepted;
        // Only an attempted BlossomSub publish counts as a delivery path;
        // disabled publishing must not turn archive rejection into success.
        let outcome = combine_publish_outcome(
            archive_count,
            grpc_ok_count,
            publish_bs.then_some(&bs_result),
        );
        // Taken though settled meanwhile: GLOBAL refuses it whole.
        let taken_settled = match &proof {
            Some(proof) if grpc_ok_count > 0 => {
                let settled = self.retry_queue.settled_seats(proof);
                (!settled.is_empty()).then(|| (settled, digest.clone()))
            }
            _ => None,
        };
        // No archive took it and one asked for a retry: resend it later, from
        // the retry queue unless the engine sends it again ([`retried`]).
        let resent = outcome.is_err() && delivery.retry > 0;
        let queued = resent && retried(proof.as_ref());
        // Refused for good as settled already: no failed duty.
        let applied =
            outcome.is_err() && !resent && proof.is_some() && delivery.refused_as_applied();
        // The engine sends a capacity message again whatever the archives
        // answered, until GLOBAL takes it ([`retried`]).
        let engine_resends = outcome.is_err() && !applied && !retried(proof.as_ref());
        // Whether a copy of this reward proof, queued before, still goes.
        let mut copy_queued = false;
        let answers = delivery.answers();
        // What a message no archive took carries, for its line.
        let (kind, request) = if archive_count > 0 && grpc_ok_count == 0 && proof.is_none() {
            (
                quil_engine::message_collector::message_kind(&bundle_bytes),
                describe_bundle(&bundle_bytes),
            )
        } else {
            ("", String::new())
        };
        // A reward proof queued is counted as it is queued, and a copy of
        // one queued has the queued copy's fate: taken, the queued copy
        // leaves the queue, counted as taken when sent again
        // (`SubmitRetryQueue::take_copy`).
        let reward = RewardProof::of(&bundle_bytes).is_some();
        // Reward proofs are counted in their own summary.
        let sent_kind = match &proof {
            _ if reward => None,
            Some(proof) => Some(proof.kind.label()),
            None => Some(quil_engine::message_collector::message_kind(&bundle_bytes)),
        };
        if reward && !queued {
            let copy = self.retry_queue.take_copy(&bundle_bytes, outcome.is_ok());
            match (outcome.is_ok(), copy) {
                (true, false) => reward_proof_delivery(RewardProofDelivery::Delivered),
                (true, true) => reward_proof_delivery(RewardProofDelivery::DeliveredResent),
                (false, false) => reward_proof_delivery(RewardProofDelivery::Refused),
                (false, true) => copy_queued = true,
            }
        }
        if queued && self.retry_queue.push_answered(bundle_bytes, answers) {
            self.start_retries();
        }
        if let (true, Err(e)) = (publish_bs, &bs_result) {
            // Lost only if no archive took it and nothing sends it again.
            if outcome.is_ok() || resent || applied || engine_resends || copy_queued {
                if let Some(attempts) = quil_engine::bounded_warn::due(
                    "BlossomSub publish failed for a message not lost",
                    &[],
                    &[],
                ) {
                    info!(attempts, error = %e, scope = "this node",
                        "BlossomSub publish failed for a prover message an archive took, that is sent again or that \
                         GLOBAL applied already (attempts: since the last line)");
                }
            } else if let Some(attempts) = quil_engine::bounded_warn::due(
                "BlossomSub publish failed for prover message",
                &[],
                &[],
            ) {
                warn!(attempts, error = %e, scope = "this node", action = "check",
                    "BlossomSub publish failed for prover message, which no archive took either and nothing sends \
                     again; check this node's peer connections (attempts: since the last line)");
            }
        }
        // No archive was sent to: each rests.
        let unsent = delivery.unsent();
        if let Some(proof) = &proof {
            note_answer(proof, &delivery, publish_bs && bs_result.is_ok());
            let (sends, first_taken) = if unsent {
                (0, false)
            } else {
                self.retry_queue.count_send(
                    &digest,
                    proof.window_end,
                    latest_frame(self.clock_store.as_ref()),
                    grpc_ok_count > 0,
                )
            };
            self.retry_queue.tally_of(proof, |t| {
                if unsent {
                    return;
                }
                t.count_send(sends, first_taken, bytes, &delivery);
                if grpc_ok_count > 0 {
                    t.accepted += 1;
                } else if resent {
                    t.refused += 1;
                } else if outcome.is_err() {
                    t.refused_for_good += 1;
                }
            });
            let (member, shards, epochs) = proof.fields();
            let (window_end, frames_left, mins_left) =
                proof.time_left(latest_frame(self.clock_store.as_ref()));
            if grpc_ok_count > 0 {
                if let Some((settled, digest)) = &taken_settled {
                    abandoned(proof, "settled");
                    let frame = latest_frame(self.clock_store.as_ref());
                    let sent = (digest.as_str(), bytes);
                    self.retry_queue.warn_settled(
                        proof,
                        sent,
                        settled,
                        frame,
                        "taken by an archive",
                    );
                }
                let superseded = self.retry_queue.delivered(proof);
                info!(member, ?shards, ?epochs, bytes, accepted = grpc_ok_count, archives = archive_count,
                    duplicate = !first_taken, secs = started.elapsed().as_secs_f64(), window_end, %frames_left, superseded,
                    "storage epoch proof delivered");
            } else if queued && unsent {
                info!(member, ?shards, ?epochs, bytes, archives = archive_count, refusals = %refusals(&delivery),
                    window_end, %frames_left, %mins_left, queued = self.retry_queue.len(),
                    "storage epoch proof queued unsent: every archive refused an earlier proof for room and rests; \
                     it goes at the retry queue's rounds, soonest window first");
            } else if queued {
                // A retry inside its window: the failed duty is its window
                // ending undelivered (`expire`), and a proof still queued
                // warns every `proof_log_every` until then (`resent`).
                info!(member, ?shards, ?epochs, bytes, attempt = 1, archives = archive_count,
                    deadline_secs = quil_rpc::archive_client::submit_deadline(bytes).as_secs(),
                    refusals = %refusals(&delivery), window_end, %frames_left, %mins_left,
                    refused_for_good = answers.for_good, refused_for_now = answers.for_now,
                    no_answer = answers.no_answer, consequence = proof.consequence(), scope = answers.scope(),
                    action = answers.retry_action(),
                    "storage epoch proof not delivered at its first send: no archive took it in time; the retry queue \
                     sends it again until window_end, and warns if it stays undelivered; refusals name each archive's \
                     reason: {}", answers.check());
            } else if resent {
                info!(kind = proof.kind.label(), member, ?shards, ?epochs, bytes, archives = archive_count,
                    refusals = %refusals(&delivery), global_until = window_end, %frames_left,
                    refused_for_good = answers.for_good, refused_for_now = answers.for_now,
                    no_answer = answers.no_answer,
                    "capacity message not delivered: {}; the engine sends it again (a precommit every few frames, a \
                     certificate at widening intervals) until GLOBAL takes it or global_until passes",
                    archives_refused(&delivery));
            } else if applied {
                info!(member, ?shards, ?epochs, bytes, archives = archive_count, refusals = %refusals(&delivery),
                    "storage epoch proof already applied: a finalized GLOBAL frame applied a seal or settlement it \
                     carries (an earlier send or another proof of its member landed it), so GLOBAL refuses it \
                     whole; nothing to fix, not sent again");
                abandoned(proof, "settled");
            } else if engine_resends {
                warn!(kind = proof.kind.label(), member, ?shards, ?epochs, bytes, archives = archive_count,
                    refused_for_good = answers.for_good, no_answer = answers.no_answer,
                    refusals = %refusals(&delivery), global_until = window_end, consequence = proof.consequence(),
                    scope = answers.scope(), action = "check",
                    "capacity message {} and none asked for a retry; the engine sends it again all the same, until \
                     GLOBAL takes it or global_until passes; refusals name each archive's reason: {}",
                    answers.proof_fate(), answers.check());
                abandoned(proof, "refused");
            } else if outcome.is_err() {
                warn!(member, ?shards, ?epochs, bytes, attempt = 1, archives = archive_count,
                    refused_for_good = answers.for_good, no_answer = answers.no_answer,
                    refusals = %refusals(&delivery), window_end, consequence = proof.consequence(),
                    scope = answers.scope(), action = "check",
                    "storage epoch proof {} — not sent again; refusals name each archive's reason: {}",
                    answers.proof_fate(), answers.check());
                abandoned(proof, "refused");
            }
        }
        if archive_count > 0 && grpc_ok_count == 0 && proof.is_none() {
            if reward {
                // The interval's reward proof summary counts its fate.
                debug!(archive_count, refusals = %refusals(&delivery), queued = self.retry_queue.len(),
                    "reward proof not delivered: no archive took it in time; {}",
                    reward_fate(queued, copy_queued));
            } else if queued {
                // A retry inside its give-up time: the failed duty is its
                // give-up (`expire`) or a refusal for good (`resent`), each
                // a warn.
                info!(
                    kind,
                    %request,
                    frame = %or_unknown(latest_frame(self.clock_store.as_ref())),
                    attempt = 1,
                    archive_count,
                    refused_for_good = answers.for_good,
                    refused_for_now = answers.for_now,
                    no_answer = answers.no_answer,
                    refusals = %refusals(&delivery),
                    give_up_secs = RETRY_TIMING.give_up.as_secs(),
                    queued = self.retry_queue.len(),
                    scope = answers.scope(),
                    action = answers.retry_action(),
                    "no archive accepted submission yet — queued to retry: {}; the retry queue sends it again for up \
                     to give_up_secs and warns only if it gives up; refusals name each archive's reason: {}",
                    archives_refused(&delivery),
                    answers.check()
                );
            } else if outcome.is_ok() {
                // BlossomSub took it, so it is not sent again: refused for
                // now, the archives may still see it there.
                info!(
                    kind,
                    %request,
                    archive_count,
                    refused_for_good = answers.for_good,
                    refused_for_now = answers.for_now,
                    no_answer = answers.no_answer,
                    refusals = %refusals(&delivery),
                    "no archive accepted submission — sent on BlossomSub only, so not sent again: {}; refusals name \
                     each archive's reason",
                    archives_refused(&delivery)
                );
            } else if let Some(attempts) = quil_engine::bounded_warn::due(
                "no archive accepted submission — message likely",
                &[],
                &[],
            ) {
                warn!(
                    attempts,
                    kind,
                    %request,
                    archive_count,
                    refused_for_good = answers.for_good,
                    no_answer = answers.no_answer,
                    refusals = %refusals(&delivery),
                    publish_bs,
                    scope = answers.scope(),
                    action = "check",
                    "no archive accepted submission — message likely dropped: {}, so it is not sent again \
                     (publish_bs: BlossomSub was tried, and failed); refusals name each archive's reason: {} (attempts: \
                     since the last line)",
                    archives_refused(&delivery),
                    answers.check()
                );
            } else {
                // Each message given up has its warn, short between the
                // bounded lines that say what to check.
                warn!(
                    kind,
                    %request,
                    archive_count,
                    refusals = %refusals(&delivery),
                    "gRPC submit failed: no archive took this message and it is not sent again"
                );
            }
        }
        // A message sent again warns elsewhere if it fails: one the retry
        // queue holds when it gives up, a capacity message the engine sends
        // again in its epoch's window line if no send of it was taken.
        if archive_count == 0 && !publish_bs && !resent {
            if let Some(attempts) = quil_engine::bounded_warn::due(
                "no archives discovered AND BlossomSub publish",
                &[],
                &[],
            ) {
                warn!(attempts, scope = "this node", action = "check",
                    "no archives discovered AND BlossomSub publish disabled — prover message has no delivery path; \
                     check this node's archive discovery (its bootstrap peers and connectivity) (attempts: since the \
                     last line)");
            }
        }
        if let Some(kind) = sent_kind {
            let sent = if outcome.is_ok() {
                Sent::Delivered
            } else if queued {
                Sent::Queued
            } else if engine_resends {
                Sent::EngineResends
            } else if applied {
                Sent::Settled
            } else {
                Sent::Dropped
            };
            self.retry_queue.note_send(kind, sent);
        }

        match outcome {
            Err(QuilError::P2p(message)) if queued => {
                Err(QuilError::P2p(format!("{message}; queued to retry")))
            }
            outcome => outcome,
        }
    }
}

impl ProdProverMessageTransport {
    /// Start the worker that resends the retry queue.
    fn start_retries(&self) {
        let (pool, seed) = (self.archive_pool.clone(), self.falcon_signing_key.clone());
        let clock_store = self.clock_store.clone();
        let queue = self.retry_queue.clone();
        let frames = self.clock_store.clone();
        tokio::spawn(run_resends(
            self.retry_queue.clone(),
            RETRY_TIMING,
            move |bytes, onward| {
                let (pool, seed, queue) = (pool.clone(), seed.clone(), queue.clone());
                let resending_proof = carries_storage_proof(&bytes);
                let due = StorageProofSubmission::of(&bytes).map(|proof| {
                    let frame = latest_frame(frames.as_ref());
                    (proof.kind.share(), proof.window_end, frame)
                });
                async move {
                    let resting = due.map(|(share, window_end, frame)| {
                        Resting::new(&queue.rests, share, window_end, frame)
                    });
                    submit_to_archives_onward(
                        &pool,
                        seed,
                        bytes,
                        resending_proof,
                        resting,
                        Some(onward),
                    )
                    .await
                    .1
                }
            },
            move || latest_frame(clock_store.as_ref()),
        ));
    }
}

/// How often the sends of prover messages other than reward proofs are
/// summarized ([`Sends`]).
const SEND_SUMMARY_SECS: u64 = 600;

/// How often [`report_summaries`] checks whether an interval's summary is
/// due: a summary comes at most this late, though no message was sent since.
const SUMMARY_CHECK_EVERY: Duration = Duration::from_secs(30);

/// What becomes of a reward proof no archive took, for its line: itself
/// `queued`, or a copy of it queued before (`copy_queued`).
fn reward_fate(queued: bool, copy_queued: bool) -> &'static str {
    if queued {
        "sending it again until its window ends"
    } else if copy_queued {
        "its copy queued before is still sent again"
    } else {
        "not sent again"
    }
}

/// What became of a prover message as it was handed to the transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    /// An archive, or an attempted BlossomSub publish, took it.
    Delivered,
    /// No archive took it and one asked for a retry: the retry queue sends
    /// it again.
    Queued,
    /// No archive took it: the engine sends it again itself ([`retried`]),
    /// each send counted again.
    EngineResends,
    /// Not delivered and not sent again: refused for good, or no delivery
    /// path.
    Dropped,
    /// Not sent at once: the retry queue held its seats, and it took the
    /// queued copy's place.
    Folded,
    /// A seat part it carries was settled already: not sent, or refused as
    /// applied.
    Settled,
    /// Not sent: handed over after its window ended.
    Late,
}

/// One kind's hand-overs in an interval; the others sum to `attempted`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SendCounts {
    attempted: u64,
    delivered: u64,
    queued: u64,
    engine_resends: u64,
    dropped: u64,
    folded: u64,
    settled: u64,
    late: u64,
}

impl SendCounts {
    fn add(&mut self, other: &SendCounts) {
        self.attempted += other.attempted;
        self.delivered += other.delivered;
        self.queued += other.queued;
        self.engine_resends += other.engine_resends;
        self.dropped += other.dropped;
        self.folded += other.folded;
        self.settled += other.settled;
        self.late += other.late;
    }
}

/// The prover messages other than reward proofs (those have their own
/// summary) handed to the transport since the last summary, by kind: the
/// denominator of their per-message lines. Each hand-over counts, a proof
/// not sent at once included, a capacity message the engine sends again at
/// each send; the retry queue's resends do
/// not: a queued message's later fate has its own lines, a storage epoch
/// proof's in its window's summary, another's when delivered or given up.
/// Intervals are [`SEND_SUMMARY_SECS`] long from the first send counted.
#[derive(Default)]
struct Sends {
    since: Option<Instant>,
    kinds: std::collections::BTreeMap<&'static str, SendCounts>,
}

/// One interval's sends, by kind.
#[derive(Debug, PartialEq, Eq)]
struct SendSummary {
    secs: u64,
    kinds: std::collections::BTreeMap<&'static str, SendCounts>,
}

impl Sends {
    /// Count a send of a `kind` message at `now`.
    fn note(&mut self, now: Instant, kind: &'static str, sent: Sent) {
        self.since.get_or_insert(now);
        let counts = self.kinds.entry(kind).or_default();
        counts.attempted += 1;
        match sent {
            Sent::Delivered => counts.delivered += 1,
            Sent::Queued => counts.queued += 1,
            Sent::EngineResends => counts.engine_resends += 1,
            Sent::Dropped => counts.dropped += 1,
            Sent::Folded => counts.folded += 1,
            Sent::Settled => counts.settled += 1,
            Sent::Late => counts.late += 1,
        }
    }

    /// The interval's summary once it has passed at `now`, the next
    /// interval starting at `now` from zero. An interval that counted
    /// nothing has none.
    fn due(&mut self, now: Instant) -> Option<SendSummary> {
        let secs = now.saturating_duration_since(self.since?).as_secs();
        if secs < SEND_SUMMARY_SECS {
            return None;
        }
        self.since = Some(now);
        self.summary(secs)
    }

    /// The open interval's summary, cut short at `now` as this node shuts
    /// down; none if it counted nothing.
    fn flush(&mut self, now: Instant) -> Option<SendSummary> {
        let secs = now.saturating_duration_since(self.since?).as_secs();
        self.summary(secs)
    }

    fn summary(&mut self, secs: u64) -> Option<SendSummary> {
        (!self.kinds.is_empty()).then(|| SendSummary {
            secs,
            kinds: std::mem::take(&mut self.kinds),
        })
    }
}

impl SendSummary {
    fn total(&self) -> SendCounts {
        let mut total = SendCounts::default();
        for counts in self.kinds.values() {
            total.add(counts);
        }
        total
    }

    /// `kind=attempted/delivered/queued/engine_resends/dropped/folded/settled/late`,
    /// per kind.
    fn by_kind(&self) -> String {
        let parts: Vec<String> = self
            .kinds
            .iter()
            .map(|(kind, c)| {
                format!(
                    "{kind}={}/{}/{}/{}/{}/{}/{}/{}",
                    c.attempted,
                    c.delivered,
                    c.queued,
                    c.engine_resends,
                    c.dropped,
                    c.folded,
                    c.settled,
                    c.late
                )
            })
            .collect();
        parts.join(", ")
    }
}

/// Log one interval's sends; `shutting_down` when cut short as this node
/// shuts down.
fn log_sends(s: &SendSummary, shutting_down: bool) {
    let t = s.total();
    info!(
        secs = s.secs,
        shutting_down,
        attempted = t.attempted,
        delivered = t.delivered,
        queued = t.queued,
        engine_resends = t.engine_resends,
        dropped = t.dropped,
        folded = t.folded,
        settled = t.settled,
        late = t.late,
        by_kind = %s.by_kind(),
        "prover messages handed to the transport (one summary per interval; reward proofs have their own): \
         attempted counts each hand-over, a capacity message the engine sends again at each, the retry queue's \
         resends not. No archive took the queued ones, which go again from the retry queue, nor engine_resends, \
         from the engine, nor dropped, not sent again. folded: not sent at once, in place of a queued proof of \
         the same seats; settled: not sent, or refused, as a seat part it carries was settled already; late: not \
         sent, its window over. by_kind: \
         kind=attempted/delivered/queued/engine_resends/dropped/folded/settled/late"
    );
}

/// Every [`SUMMARY_CHECK_EVERY`], log the interval summaries due: `queue`'s
/// sends ([`Sends`]) and the reward proofs'. Each is otherwise written only
/// as a message is counted, if at all, so an interval's last counts would
/// wait for the next message. Runs until cancelled.
pub(crate) async fn report_summaries(queue: Arc<SubmitRetryQueue>) -> anyhow::Result<()> {
    let mut every = tokio::time::interval(SUMMARY_CHECK_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        every.tick().await;
        queue.report_sends(Instant::now());
        report_reward_proof_summary(Instant::now());
    }
}

/// Report success if any archive accepted or an attempted BlossomSub publish
/// succeeded. A disabled BlossomSub path is not a failed publish.
fn combine_publish_outcome(
    archive_count: usize,
    archive_ok_count: usize,
    blossomsub_result: Option<&Result<()>>,
) -> Result<()> {
    if archive_ok_count > 0 || matches!(blossomsub_result, Some(Ok(()))) {
        return Ok(());
    }
    let archive_status = if archive_count == 0 {
        "no archives discovered"
    } else {
        "no archive accepted submission"
    };
    let blossomsub_status = match blossomsub_result {
        None => "BlossomSub publish disabled".to_string(),
        Some(Err(error)) => format!("BlossomSub publish failed: {error}"),
        Some(Ok(())) => unreachable!("successful publish returned above"),
    };
    Err(QuilError::P2p(format!(
        "publish_prover_bundle: {archive_status}; {blossomsub_status}"
    )))
}

/// Fan out a submission to every archive endpoint concurrently.
///
/// `submit` is a closure that takes a single `(stream_addr, payload)` and
/// returns `Ok(stream_addr)` on success or `Err((stream_addr, reason, retry))`.
/// Returns the successful submissions, the refusals asking for a retry and
/// every refusal.
///
/// `resending_proof` sends to one archive after another, still all of them:
/// concurrent uploads share this node's uplink, so a proof too large for that
/// to carry to every archive within its deadline would time out everywhere at
/// each resend, and an archive holds what it took for its own proposals only.
#[cfg(test)]
async fn fan_out_to_archives<F, Fut>(
    archive_addrs: Vec<String>,
    bundle_bytes: Vec<u8>,
    submit: F,
    resending_proof: bool,
) -> Delivery
where
    F: Fn(String, Vec<u8>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = std::result::Result<String, (String, String, bool)>>
        + Send
        + 'static,
{
    fan_out_resting(archive_addrs, bundle_bytes, submit, resending_proof, None).await
}

/// Why one archive did not take a submission ([`fan_out_onward`]).
struct NotTaken {
    archive: String,
    reason: String,
    /// Whether to send again ([`asks_for_retry`]).
    retry: bool,
    /// How long until the archive expects room ([`quil_rpc::retry_after`]).
    hint: Option<Duration>,
    /// The archive gave no answer to the message: the dial failed, or the
    /// send did in a way that tells nothing of it ([`transient`]).
    no_answer: bool,
}

/// An archive's refusal telling no wait.
#[cfg(test)]
impl From<(String, String, bool)> for NotTaken {
    fn from((archive, reason, retry): (String, String, bool)) -> Self {
        NotTaken {
            archive,
            reason,
            retry,
            hint: None,
            no_answer: false,
        }
    }
}

/// The archives' answers to one submission as they come
/// ([`fan_out_onward`]).
struct Answered<'a> {
    delivery: Delivery,
    /// The refusals and failures: archive, reason, whether to send again.
    refused: Vec<(String, String, bool)>,
    /// Each archive that did not take it, by its place in the pool.
    named: Vec<(usize, String)>,
    resting: Option<Resting<'a>>,
    onward: Option<Onward>,
}

impl Answered<'_> {
    /// Record the answer of the archive at `place`, `None` for one not sent
    /// to as another resend stayed open to it ([`Turns::take`]); the first
    /// to take the message lets the queue go on.
    fn note<E: Into<NotTaken>>(
        &mut self,
        place: usize,
        archive: &str,
        result: std::result::Result<Option<std::result::Result<String, E>>, tokio::task::JoinError>,
    ) {
        let result = match result {
            Ok(result) => result,
            Err(e) => {
                warn!(error = %e, "gRPC submit task join error");
                return;
            }
        };
        let delivery = &mut self.delivery;
        match result {
            Some(Ok(addr)) => {
                debug!(%addr, "prover message submitted via gRPC");
                if let Some(resting) = self.resting {
                    resting.rests.took(&addr);
                }
                if let Some(onward) = &self.onward {
                    onward.turns.answered(archive, false);
                }
                delivery.accepted += 1;
                self.go_on();
            }
            Some(Err(refused_by)) => {
                let NotTaken {
                    archive: addr,
                    reason,
                    retry,
                    hint,
                    no_answer,
                } = refused_by.into();
                if let Some(onward) = &self.onward {
                    onward.turns.answered(archive, no_answer);
                }
                if no_answer {
                    delivery.no_answer += 1;
                    delivery.no_answer_retry += usize::from(retry);
                }
                // The collector's refusals for room (`Refusal::RankFull` and
                // `Refusal::ShareFull`, whose reasons keep its text).
                let for_room = retry && reason.contains("rank buffer full");
                if !for_room {
                    delivery.failed.push(addr.clone());
                }
                if retry {
                    delivery.retry += 1;
                    if for_room {
                        delivery.room += 1;
                        if let Some(resting) = self.resting {
                            let rest =
                                room_rest(resting.rest, hint, resting.time_left, random_part);
                            let now = Instant::now();
                            delivery.due_at(resting.rests.refused_room(
                                &addr,
                                resting.share,
                                resting.window_end,
                                now,
                                rest,
                            ));
                        }
                    }
                }
                self.named.push((
                    place,
                    format!("{}: {reason}", archive_name(&addr, place + 1)),
                ));
                self.refused.push((addr, reason, retry));
            }
            None => {
                delivery.retry += 1;
                delivery.held += 1;
                let archive = archive_name(archive, place + 1);
                self.named.push((
                    place,
                    format!("{archive}: not sent, still answering another message"),
                ));
            }
        }
    }

    /// The refusals so far, in the pool's order.
    fn refusals(&mut self) -> Vec<String> {
        self.named.sort_by_key(|(place, _)| *place);
        let named = self.named.iter();
        named.map(|(_, refusal)| refusal.clone()).collect()
    }

    /// Tell the queue, once, to go on to its next message, and, if no archive
    /// had taken this one by then, once more when one has ([`Onward`]).
    fn go_on(&mut self) {
        let Some(onward) = &mut self.onward else {
            return;
        };
        let go_on = onward.go_on.take();
        let took_late = if self.delivery.accepted > 0 {
            onward.took_late.take()
        } else {
            None
        };
        if go_on.is_none() && took_late.is_none() {
            return;
        }
        let so_far = Delivery {
            refusals: self.refusals(),
            ..self.delivery.clone()
        };
        // Closed only once the queue's worker is gone.
        if let Some(go_on) = go_on {
            let _ = go_on.send(so_far);
        } else if let Some((id, took_late)) = took_late {
            let _ = took_late.send((id, so_far));
        }
    }
}

/// [`fan_out_onward`], no other message waiting for this one.
#[cfg(test)]
async fn fan_out_resting<F, Fut, E>(
    archive_addrs: Vec<String>,
    bundle_bytes: Vec<u8>,
    submit: F,
    resending_proof: bool,
    resting: Option<Resting<'_>>,
) -> Delivery
where
    F: Fn(String, Vec<u8>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = std::result::Result<String, E>> + Send + 'static,
    E: Into<NotTaken> + Send + 'static,
{
    fan_out_onward(
        archive_addrs,
        bundle_bytes,
        submit,
        resending_proof,
        resting,
        None,
    )
    .await
}

/// [`fan_out_to_archives`], a storage epoch proof skipping the archives
/// `resting` names resting for it and resting each that refuses it for room
/// ([`ArchiveRests`]), for as long as its refusal asks ([`hinted_rest`]). A
/// skipped archive counts as a refusal for room. A proof sent again also
/// skips the archives backing off for it ([`BackOff`]), each counted as a
/// refusal asking for a retry.
///
/// A message of the retry queue has its place beside the others open
/// (`onward`): it waits for its turn at each archive ([`Turns`]), one still
/// answering another message counted as backing off, and tells the queue
/// when to go on. A proof goes to the archives free now before the others.
async fn fan_out_onward<F, Fut, E>(
    archive_addrs: Vec<String>,
    bundle_bytes: Vec<u8>,
    submit: F,
    resending_proof: bool,
    resting: Option<Resting<'_>>,
    onward: Option<Onward>,
) -> Delivery
where
    F: Fn(String, Vec<u8>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = std::result::Result<String, E>> + Send + 'static,
    E: Into<NotTaken> + Send + 'static,
{
    let mut archives: Vec<(usize, String, Standing)> = archive_addrs
        .into_iter()
        .enumerate()
        .map(|(place, addr)| {
            // Archive peer-info multiaddrs use the pubsub port (:8336);
            // the gRPC stream service listens on :8340.
            let stream_addr = crate::util::multiaddr::pubsub_to_stream_endpoint(&addr);
            let standing = onward
                .as_ref()
                .map_or(Standing::Free, |onward| onward.turns.standing(&stream_addr));
            (place, stream_addr, standing)
        })
        .collect();
    if resending_proof {
        archives.sort_by_key(|(_, _, standing)| *standing);
    }
    let mut sends = FuturesUnordered::new();
    // The archives free as it began that have yet to answer.
    let mut free_unanswered = 0usize;
    let mut answered = Answered {
        delivery: Delivery::default(),
        refused: Vec::new(),
        named: Vec::new(),
        resting,
        onward,
    };
    let mut skipped = Vec::new();
    let mut held = Vec::new();
    let resent = resting
        .filter(|_| resending_proof)
        .map(|resting| (resting.rests, proof_digest(&bundle_bytes)));
    for (place, stream_addr, standing) in archives {
        if let Some(resting) = resting {
            if let Some(left) = resting.rests.rests(
                &stream_addr,
                resting.share,
                resting.window_end,
                Instant::now(),
            ) {
                skipped.push((place, stream_addr, left));
                continue;
            }
        }
        if let Some((rests, digest)) = &resent {
            let now = Instant::now();
            if let Some(until) = rests.backs_off(&stream_addr, digest, now) {
                held.push((place, stream_addr, until, until - now));
                continue;
            }
        }
        let bytes = bundle_bytes.clone();
        let submit = submit.clone();
        let turn = answered.onward.as_ref().map(|onward| {
            let (turns, archive) = (onward.turns.clone(), stream_addr.clone());
            turns.take(archive, onward.patience, resending_proof)
        });
        let archive = stream_addr.clone();
        // Parallel fan-out: each handle's result is awaited below, so
        // panics surface as JoinError and per-archive failures are
        // logged individually. This is the correct use of bare spawn.
        let handle = tokio::spawn(async move {
            let _turn = match turn {
                Some(turn) => Some(turn.await?),
                None => None,
            };
            Some(submit(stream_addr, bytes).await)
        });
        let free = standing == Standing::Free;
        let send = async move { (place, archive, free, handle.await) };
        if resending_proof {
            if !free {
                answered.go_on();
            }
            let (place, archive, _, result) = send.await;
            answered.note(place, &archive, result);
        } else {
            free_unanswered += usize::from(free);
            sends.push(send);
        }
    }
    if free_unanswered == 0 {
        answered.go_on();
    }
    while let Some((place, archive, free, result)) = sends.next().await {
        answered.note(place, &archive, result);
        free_unanswered -= usize::from(free);
        if free_unanswered == 0 {
            answered.go_on();
        }
    }
    let Answered {
        mut delivery,
        refused,
        mut named,
        ..
    } = answered;
    for (place, addr, left) in skipped {
        delivery.retry += 1;
        delivery.room += 1;
        delivery.rested += 1;
        delivery.due_at(Instant::now() + left);
        let archive = archive_name(&addr, place + 1);
        let secs = left.as_secs();
        named.push((
            place,
            format!("{archive}: not sent, resting {secs} s more after refusing an earlier proof for room"),
        ));
    }
    for (place, addr, until, left) in held {
        delivery.retry += 1;
        delivery.held += 1;
        delivery.due_at(until);
        let archive = archive_name(&addr, place + 1);
        let secs = left.as_secs();
        named.push((
            place,
            format!(
                "{archive}: not sent, backing off {secs} s more after failing to take this proof"
            ),
        ));
    }
    named.sort_by_key(|(place, _)| *place);
    delivery.refusals = named.into_iter().map(|(_, refusal)| refusal).collect();
    // A refusal another archive made up for loses nothing: summarize each
    // such archive at most every ARCHIVE_REFUSAL_EVERY, its reason naming
    // its state (a stale archive reports its executed frame against its
    // head). Without any acceptance, each refusal is a debug line: whether
    // the message is sent again or given up is known only to the caller,
    // whose line names every refusal, a warning once it is given up.
    if !refused.is_empty() {
        let request = describe_bundle(&bundle_bytes);
        for (addr, reason, retry) in refused {
            if delivery.accepted == 0 {
                debug!(%addr, %reason, retry, %request, "gRPC submit failed");
                continue;
            }
            let now = Instant::now();
            let summary = archive_refusals()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .note(now, &addr);
            if let Some((refusals, secs)) = summary {
                info!(
                    scope = "peer",
                    archive = %addr,
                    refusals,
                    secs,
                    %reason,
                    %request,
                    "an archive did not take prover submissions another archive accepted: it refused them or gave \
                     no answer, as reason says of the last"
                );
            }
        }
    }
    delivery
}

/// How often an archive's refusals of submissions another archive accepted
/// are summarized again.
const ARCHIVE_REFUSAL_EVERY: Duration = Duration::from_secs(600);

/// Refusals per archive since its last summary line.
#[derive(Debug, Default)]
struct ArchiveRefusals {
    archives: std::collections::HashMap<String, (Instant, u64)>,
}

impl ArchiveRefusals {
    /// Count one refusal by `archive`; returns the refusals and seconds
    /// since its last line when one is due (its first refusal at once).
    fn note(&mut self, now: Instant, archive: &str) -> Option<(u64, u64)> {
        let Some((logged, count)) = self.archives.get_mut(archive) else {
            self.archives.insert(archive.to_string(), (now, 0));
            return Some((1, 0));
        };
        *count += 1;
        let secs = now.duration_since(*logged);
        if secs < ARCHIVE_REFUSAL_EVERY {
            return None;
        }
        let refusals = std::mem::take(count);
        *logged = now;
        Some((refusals, secs.as_secs()))
    }
}

fn archive_refusals() -> &'static std::sync::Mutex<ArchiveRefusals> {
    static REFUSALS: std::sync::OnceLock<std::sync::Mutex<ArchiveRefusals>> =
        std::sync::OnceLock::new();
    REFUSALS.get_or_init(Default::default)
}

/// An archive's refusal without the transport's metadata: the gRPC code and
/// the archive's message.
/// Why a dial to an archive failed, for the line that names it: the time it
/// took and the causes beneath the error. A refusal at once (the archive's
/// connection cap or a closed port) reads apart from a handshake that ran to
/// its 10 s bound (this node starved of CPU, or the path), and a reset or a
/// rejected handshake names itself.
fn connect_failure(took: Duration, error: &(dyn std::error::Error + 'static)) -> String {
    let causes = quil_rpc::archive_client::error_chain(error);
    let took_ms = took.as_millis();
    if causes.is_empty() {
        format!("connect failed after {took_ms} ms: {error}")
    } else {
        format!("connect failed after {took_ms} ms: {error} ({causes})")
    }
}

fn refusal_reason(error: &quil_rpc::archive_client::ArchiveClientError) -> String {
    match error {
        quil_rpc::archive_client::ArchiveClientError::Rpc(status) => {
            format!("{:?}: {}", status.code(), status.message())
        }
        other => other.to_string(),
    }
}

/// What a bundle carries, for its failure lines: each request's type, and a
/// shard frame header's shard and frame (`frame header <filter>@<frame>`).
fn describe_bundle(bundle: &[u8]) -> String {
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::CanonicalMessageBundle;
    let Ok(bundle) = CanonicalMessageBundle::from_canonical_bytes(bundle) else {
        return "undecodable bundle".to_string();
    };
    bundle
        .requests
        .iter()
        .flatten()
        .map(|request| match request.inner_type_prefix {
            TYPE_FRAME_HEADER => match FrameHeader::from_canonical_bytes(&request.inner_bytes) {
                Ok(header) => format!(
                    "frame header {}@{}",
                    hex::encode(&header.address),
                    header.frame_number
                ),
                Err(_) => "frame header".to_string(),
            },
            prefix => format!("request type {prefix:#06x}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `bundle` carries a storage epoch proof.
fn carries_storage_proof(bundle: &[u8]) -> bool {
    use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
    use quil_execution::message_envelope::CanonicalMessageBundle;
    CanonicalMessageBundle::from_canonical_bytes(bundle).is_ok_and(|bundle| {
        bundle
            .requests
            .iter()
            .flatten()
            .any(|request| request.inner_type_prefix == TYPE_STORAGE_EPOCH_PROOF)
    })
}

/// The reward proof a submission carries: a certified shard frame header,
/// from which GLOBAL credits its shard's provers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RewardProof {
    /// The last GLOBAL frame that can pack it: its anchor's lockstep
    /// window ends there (`frame_header::anchor_in_window`). None for a
    /// header naming no anchor, which GLOBAL refuses from the
    /// required-anchor epoch: not sent again after a transient failure.
    window_end: Option<u64>,
}

impl RewardProof {
    fn of(bundle: &[u8]) -> Option<Self> {
        use quil_execution::global_intrinsic::frame_header::{
            FrameHeader, STORAGE_ANCHOR_LOCKSTEP_WINDOW, TYPE_FRAME_HEADER,
        };
        use quil_execution::message_envelope::CanonicalMessageBundle;
        let bundle = CanonicalMessageBundle::from_canonical_bytes(bundle).ok()?;
        let request = bundle
            .requests
            .iter()
            .flatten()
            .find(|request| request.inner_type_prefix == TYPE_FRAME_HEADER)?;
        let anchor = FrameHeader::from_canonical_bytes(&request.inner_bytes)
            .map_or(0, |header| header.global_frame_number);
        Some(Self {
            window_end: (anchor != 0).then(|| {
                anchor
                    .saturating_add(1)
                    .saturating_add(STORAGE_ANCHOR_LOCKSTEP_WINDOW)
            }),
        })
    }

    /// Whether it names its anchor, and so has a window to be sent again
    /// in.
    fn anchored(&self) -> bool {
        self.window_end.is_some()
    }

    /// Why it is dropped from the retry queue, or None while it can still
    /// land: `frame`, this node's latest GLOBAL frame, reached its window's
    /// end, or `timing.give_up` passed `since` ([`expire`]): no frame is
    /// known, or the frames stalled.
    fn over(
        &self,
        since: Instant,
        timing: RetryTiming,
        frame: Option<u64>,
    ) -> Option<RewardProofDelivery> {
        if frame
            .zip(self.window_end)
            .is_some_and(|(frame, end)| frame >= end)
        {
            return Some(RewardProofDelivery::WindowEnded);
        }
        (since.elapsed() >= timing.give_up).then_some(RewardProofDelivery::GaveUp)
    }
}

/// What a storage epoch proof envelope carries: GLOBAL checks a capacity
/// message (`persistent_storage::check_capacity`) instead of a seat proof
/// (`storage_epoch_proof::check`), under its own deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SubmissionKind {
    SeatProof,
    /// A certificate for its sector's precommit of `epoch`.
    CapacityCertificate {
        epoch: u64,
    },
    /// A precommit for `epoch`.
    CapacityPrecommit {
        epoch: u64,
    },
}

impl SubmissionKind {
    /// The share of an archive's held proofs it takes room in.
    fn share(self) -> Share {
        match self {
            Self::SeatProof => Share::Seats,
            Self::CapacityCertificate { .. } | Self::CapacityPrecommit { .. } => Share::Capacity,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::SeatProof => "storage epoch proof",
            Self::CapacityCertificate { .. } => "capacity certificate",
            Self::CapacityPrecommit { .. } => "capacity precommit",
        }
    }
}

/// The storage epoch proof a submission carries: its member, its seats and
/// the GLOBAL frame from which GLOBAL refuses it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StorageProofSubmission {
    kind: SubmissionKind,
    member: [u8; 32],
    /// Each seat's shard filter, the epoch it settles, and whether it seals
    /// (the registration two epochs on) and settles.
    seats: Vec<(Vec<u8>, u64, bool, bool)>,
    /// Its id, as the node's batching keys its stamps
    /// (`storage_epoch_batch::proof_id` of the request's bytes).
    id: quil_engine::storage_epoch_batch::ProofId,
    /// The end of its earliest seat's window: a settlement's window ends as
    /// the epoch after the next begins, and a seal's as the epoch it seals
    /// begins, the same frame (`storage_epoch_proof::check`). A capacity
    /// message's seat is only its envelope: its window ends where
    /// `check_capacity` refuses it as late
    /// (`CapacityMessage::refused_from`), for a certificate three epochs
    /// after its envelope's seal epoch begins.
    window_end: u64,
}

impl StorageProofSubmission {
    fn of(bundle: &[u8]) -> Option<Self> {
        use quil_execution::global_intrinsic::persistent_storage::{
            capacity_message, CapacityMessage,
        };
        use quil_execution::global_intrinsic::storage_epoch_proof::{
            StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
        };
        use quil_execution::global_intrinsic::storage_seat::settlement_window;
        use quil_execution::message_envelope::CanonicalMessageBundle;
        let bundle = CanonicalMessageBundle::from_canonical_bytes(bundle).ok()?;
        let request = bundle
            .requests
            .iter()
            .flatten()
            .find(|request| request.inner_type_prefix == TYPE_STORAGE_EPOCH_PROOF)?;
        let proof = StorageEpochProof::from_canonical_bytes(&request.inner_bytes).ok()?;
        let seat_window_end = proof
            .seats
            .iter()
            .flat_map(|seat| {
                let settles = seat.settles.then(|| settlement_window(seat.epoch).1);
                let seals = seat
                    .seals
                    .then(|| quil_types::consensus::epoch_start_frame(seat.seal_epoch()));
                settles.into_iter().chain(seals)
            })
            .min()?;
        // GLOBAL refuses a capacity message it cannot read at every frame:
        // the seat rule bounds such a one as before.
        let capacity = capacity_message(&proof)
            .then(|| CapacityMessage::decode(&proof).ok())
            .flatten();
        let (kind, window_end) = match capacity {
            Some(message) if message.proof.is_empty() => {
                let epoch = message.epoch;
                (
                    SubmissionKind::CapacityPrecommit { epoch },
                    message.refused_from(),
                )
            }
            Some(message) => {
                let epoch = message.epoch;
                (
                    SubmissionKind::CapacityCertificate { epoch },
                    message.refused_from(),
                )
            }
            None => (SubmissionKind::SeatProof, seat_window_end),
        };
        Some(Self {
            id: quil_engine::storage_epoch_batch::proof_id(&request.inner_bytes),
            member: proof.member,
            seats: proof
                .seats
                .iter()
                .map(|seat| {
                    (
                        seat.shard_filter.clone(),
                        seat.epoch,
                        seat.seals,
                        seat.settles,
                    )
                })
                .collect(),
            window_end,
            kind,
        })
    }

    /// Whether `old`, which this supersedes, is given up ([`abandoned`]):
    /// unless it is the same bytes, the same proof going on as this, whose
    /// stamps giving it up would take back.
    fn gives_up(&self, old: &Self) -> bool {
        self.id != old.id
    }

    /// Whether `other` is needless once this is delivered: the same member,
    /// and each of its seats sealed or settled here for the same epoch.
    fn covers(&self, other: &Self) -> bool {
        self.member == other.member && other.seats.iter().all(|seat| self.covers_seat(seat))
    }

    /// Whether `other`, queued earlier, goes no more once this is queued or
    /// delivered: this covers it ([`Self::covers`]), or the same member
    /// settles a seat's epoch in both. GLOBAL refuses a proof whole when one
    /// of its seats settles an epoch already settled, so of two such proofs
    /// only the first to ride a frame applies, while both take the
    /// archives' held room: at the end of epoch 1493's window a node held
    /// three proofs settling one seat, resent alike, and none landed. The
    /// node's workers send again what else the earlier one carried, a seal
    /// on their retry timer and a settlement while its slot shows it owed.
    fn supersedes(&self, other: &Self) -> bool {
        let settles_too = |(shard, epoch, _, settles): &(Vec<u8>, u64, bool, bool)| {
            *settles
                && self
                    .seats
                    .iter()
                    .any(|(s, e, _, st)| *st && s == shard && e == epoch)
        };
        self.covers(other) || (self.member == other.member && other.seats.iter().any(settles_too))
    }

    /// Whether delivering this makes `seat` (shard, epoch, seals, settles)
    /// of the same member needless.
    fn covers_seat(&self, seat: &(Vec<u8>, u64, bool, bool)) -> bool {
        let (shard, epoch, seals, settles) = seat;
        self.seats
            .iter()
            .any(|(s, e, se, st)| s == shard && e == epoch && (*se || !seals) && (*st || !settles))
    }

    /// Its seats `settled` ([`SubmitRetryQueue::settled_seats`]) does not
    /// name, `<shard>@<epoch>` each: GLOBAL refusing the proof whole leaves
    /// them owed.
    fn owed_beside(&self, settled: &[String]) -> Vec<String> {
        self.seats
            .iter()
            .filter(|(shard, epoch, seals, settles)| {
                let shard = hex::encode(shard);
                let closed = *settles && settled.contains(&format!("{shard}@{epoch}"));
                let sealed = *seals
                    && settled.contains(&format!("{shard}@{} sealed", epoch.saturating_add(2)));
                !closed && !sealed
            })
            .map(|(shard, epoch, _, _)| format!("{}@{epoch}", hex::encode(shard)))
            .collect()
    }

    /// Its member, shards and epochs, for log lines.
    fn fields(&self) -> (String, Vec<String>, Vec<u64>) {
        let mut epochs: Vec<u64> = self.seats.iter().map(|seat| seat.1).collect();
        epochs.sort_unstable();
        epochs.dedup();
        (
            hex::encode(self.member),
            self.seats.iter().map(|seat| hex::encode(&seat.0)).collect(),
            epochs,
        )
    }

    /// Its window's end, and the frames and estimated minutes left at
    /// `frame`.
    fn time_left(&self, frame: Option<u64>) -> (u64, String, String) {
        let frames = frame.map(|frame| self.window_end.saturating_sub(frame));
        let mins = frames.map(|frames| {
            frames.saturating_mul(quil_types::consensus::ideal_frame_time_ms()) / 60_000
        });
        (self.window_end, or_unknown(frames), or_unknown(mins))
    }

    /// The tally it counts in ([`SubmitRetryQueue::report_windows`]): a
    /// seat proof's that of its window, a capacity message's that of its
    /// kind and epoch, which ends with GLOBAL's deadline for the epoch's
    /// messages of that kind. Precommits are signed again every few frames
    /// for a short freshness, so one line sums an epoch's.
    fn tally_key(&self) -> (u64, SubmissionKind) {
        match self.kind {
            SubmissionKind::CapacityPrecommit { epoch } => (
                quil_types::consensus::capacity_precommit_end(epoch),
                self.kind,
            ),
            kind => (self.window_end, kind),
        }
    }

    /// What follows if no archive takes it before its window ends.
    fn consequence(&self) -> &'static str {
        if let SubmissionKind::CapacityCertificate { .. } = self.kind {
            "unless an archive takes it before the window ends, GLOBAL does not certify this sector and its precommit expires"
        } else if let SubmissionKind::CapacityPrecommit { .. } = self.kind {
            "GLOBAL refuses it as stale once the window ends: the sector waits for its next precommit"
        } else if self.seats.iter().any(|seat| seat.3) {
            "unless an archive takes it before the window ends, GLOBAL withholds this prover's storage share on these shards (before epoch 1342: kicks it)"
        } else {
            "unless an archive takes it before the window ends, the registrations it seals stay unsealed"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{archives_refused, SendCounts, Sends, Sent, SEND_SUMMARY_SECS};
    use super::{
        asks_for_retry, combine_publish_outcome, describe_bundle, fan_out_resting,
        fan_out_to_archives, refusal_reason, refusals, retryable, run_retries, submit_to_archives,
        submit_to_archives_with, ArchiveRefusals, ArchiveRests, Delivery, Resting, RetryTiming,
        Share, StorageProofSubmission, SubmitRetryQueue, ARCHIVE_REFUSAL_EVERY, RETRY_TIMING,
    };
    use super::{
        hinted_rest, proof_digest, room_rest, ROOM_HINT_MARGIN_FRAMES, ROOM_HINT_MOST,
        SEAL_WAIT_STALE,
    };
    use super::{submit_failed, Answers, NotTaken, UNREACHED_SCOPE};
    use quil_types::error::QuilError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn publish_errors_distinguish_skipped_and_failed_paths() {
        let disabled = combine_publish_outcome(7, 0, None).unwrap_err().to_string();
        assert!(disabled.contains("no archive accepted submission; BlossomSub publish disabled"));
        assert!(!disabled.contains("BlossomSub publish failed"));
        let absent = combine_publish_outcome(0, 0, None).unwrap_err().to_string();
        assert!(absent.contains("no archives discovered; BlossomSub publish disabled"));
        let failed = Err(QuilError::P2p("topic mesh unavailable".into()));
        let attempted = combine_publish_outcome(7, 0, Some(&failed))
            .unwrap_err()
            .to_string();
        assert!(attempted.contains("no archive accepted submission; BlossomSub publish failed:"));
        assert!(attempted.contains("topic mesh unavailable"));
        assert!(!attempted.contains("publish disabled"));
    }

    #[test]
    fn publish_success_still_requires_an_accepted_path() {
        let failed = Err(QuilError::P2p("topic mesh unavailable".into()));
        let succeeded = Ok(());
        assert!(combine_publish_outcome(7, 1, None).is_ok());
        assert!(combine_publish_outcome(7, 1, Some(&failed)).is_ok());
        assert!(combine_publish_outcome(0, 0, Some(&succeeded)).is_ok());
        assert!(combine_publish_outcome(7, 0, Some(&succeeded)).is_ok());
        assert!(combine_publish_outcome(7, 0, None).is_err());
        assert!(combine_publish_outcome(7, 0, Some(&failed)).is_err());
    }

    /// Verify that fan-out attempts every archive and counts every success.
    #[tokio::test]
    async fn publish_prover_message_fans_out_to_all_archives() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let submit = move |addr: String, _bytes: Vec<u8>| {
            let calls = calls_clone.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<String, (String, String, bool)>(addr)
            }
        };
        let addrs = vec![
            "1.2.3.4:8336".to_string(),
            "5.6.7.8:8336".to_string(),
            "9.10.11.12:8336".to_string(),
        ];
        let ok = fan_out_to_archives(addrs, vec![0xAA; 16], submit, false)
            .await
            .accepted;
        assert_eq!(ok, 3, "expected 3 successful submissions");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "expected 3 closure invocations (one per archive)"
        );
    }

    #[tokio::test]
    async fn publish_prover_message_falls_back_when_one_archive_fails() {
        let submit = move |addr: String, _bytes: Vec<u8>| async move {
            if addr.starts_with("5.") {
                Err::<String, (String, String, bool)>((addr, "simulated reject".to_string(), false))
            } else {
                Ok::<String, (String, String, bool)>(addr)
            }
        };
        let addrs = vec![
            "1.2.3.4:8336".to_string(),
            "5.6.7.8:8336".to_string(),
            "9.10.11.12:8336".to_string(),
        ];
        let ok = fan_out_to_archives(addrs, vec![], submit, false)
            .await
            .accepted;
        assert_eq!(ok, 2, "expected 2 successful, 1 failure");
    }

    #[tokio::test]
    async fn publish_prover_message_all_archives_fail() {
        let submit = move |addr: String, _bytes: Vec<u8>| async move {
            Err::<String, (String, String, bool)>((addr, "simulated reject".to_string(), false))
        };
        let addrs = vec!["1.2.3.4:8336".to_string()];
        let ok = fan_out_to_archives(addrs, vec![], submit, false)
            .await
            .accepted;
        assert_eq!(ok, 0, "expected 0 successful submissions");
    }

    #[tokio::test]
    async fn publish_prover_message_empty_archive_list() {
        let submit = move |addr: String, _bytes: Vec<u8>| async move {
            Ok::<String, (String, String, bool)>(addr)
        };
        let ok = fan_out_to_archives(vec![], vec![], submit, false).await;
        assert_eq!(
            ok,
            Delivery::default(),
            "expected 0 successful submissions with empty list"
        );
    }

    #[tokio::test]
    async fn fan_out_counts_refusals_that_ask_for_a_retry() {
        let submit = move |addr: String, _bytes: Vec<u8>| async move {
            match addr.as_str() {
                "a" => Ok::<String, (String, String, bool)>(addr),
                "b" => Err((addr, "rank buffer full".to_string(), true)),
                _ => Err((addr, "invalid".to_string(), false)),
            }
        };
        let delivery = fan_out_to_archives(
            vec!["a".into(), "b".into(), "c".into()],
            vec![],
            submit,
            false,
        )
        .await;
        assert_eq!(
            delivery,
            Delivery {
                accepted: 1,
                retry: 1,
                room: 1,
                refusals: vec![
                    "unpinned#2: rank buffer full".to_string(),
                    "unpinned#3: invalid".to_string(),
                ],
                failed: vec!["c".to_string()],
                ..Delivery::default()
            }
        );
    }

    /// The node's batching hears of a proof as refused for room only when
    /// nothing else may have landed it: counted as refused, a timed-out
    /// send an archive took would keep a seat that fails GLOBAL in its
    /// peers' proofs. Anything else but a take is unknown, which the
    /// batching counts as a send that may have landed: a timeout, a refusal
    /// for good, no archive at all, or a gossip publish that went out.
    #[tokio::test]
    async fn only_a_refusal_for_room_everywhere_is_answered_as_one() {
        use quil_engine::storage_epoch_batch::ArchiveAnswer;
        let answered = |outcomes: &'static [&'static str]| async move {
            let submit = move |addr: String, _bytes: Vec<u8>| async move {
                let outcome = outcomes[addr.parse::<usize>().unwrap()];
                match outcome {
                    "ok" => Ok::<String, (String, String, bool)>(addr),
                    "full" => Err((addr, "submit rejected: rank buffer full".to_string(), true)),
                    "timeout" => Err((addr, "submit rejected: Timeout expired".to_string(), true)),
                    _ => Err((addr, "submit rejected: invalid".to_string(), false)),
                }
            };
            let addrs = (0..outcomes.len()).map(|i| i.to_string()).collect();
            fan_out_to_archives(addrs, vec![], submit, false).await
        };
        let full = answered(&["full", "full"]).await;
        println!("REACH i854 archive answers classed");
        assert_eq!(
            super::proof_answer(&full, false),
            ArchiveAnswer::RefusedForRoom,
            "room_unanswered: a proof every archive refused for room was not answered as one"
        );
        assert_eq!(
            super::proof_answer(&answered(&["full", "invalid"]).await, false),
            ArchiveAnswer::RefusedForRoom,
            "room_unanswered: a refusal for good beside one for room hid it"
        );
        assert_eq!(
            super::proof_answer(&answered(&["full", "timeout"]).await, false),
            ArchiveAnswer::Unknown,
            "timeout_as_room: a send that may have landed was answered as refused for room"
        );
        for outcomes in [&["invalid"][..], &[]] {
            assert_eq!(
                super::proof_answer(&answered(outcomes).await, false),
                ArchiveAnswer::Unknown,
                "unknown_as_room: {outcomes:?} was not answered as unknown"
            );
        }
        assert_eq!(
            super::proof_answer(&full, true),
            ArchiveAnswer::Unknown,
            "gossip_as_room: a proof gossiped beside refusals for room was answered as refused for room"
        );
        assert_eq!(
            super::proof_answer(&answered(&["full", "ok"]).await, false),
            ArchiveAnswer::Taken,
            "taken_unanswered: a proof an archive took was not answered as taken"
        );
    }

    /// When every archive refuses, the line names each with its reason, by
    /// its pinned peer and never its address, not only the first archive.
    #[tokio::test]
    async fn every_refusing_archive_is_named_by_its_pinned_peer() {
        let peer = || {
            quil_p2p::Keypair::falcon_from_bytes(&quil_p2p::generate_falcon_signing_key())
                .unwrap()
                .public()
                .to_peer_id()
        };
        let addrs: Vec<String> = (201..=204).map(|n| format!("192.0.2.{n}:8340")).collect();
        let mut tails = Vec::new();
        for addr in &addrs[..3] {
            let pinned = peer();
            quil_rpc::archive_client::pin_archive_peer(addr, pinned).unwrap();
            tails.push(quil_rpc::diagnostics_service::peer_tail(&pinned));
        }
        let submit = move |addr: String, _bytes: Vec<u8>| async move {
            let reason = if addr.ends_with("203:8340") {
                "connect failed after 10000 ms: timed out"
            } else {
                "rank buffer full"
            };
            Err::<String, (String, String, bool)>((addr, reason.to_string(), true))
        };
        let delivery = fan_out_to_archives(addrs, vec![], submit, true).await;
        assert_eq!((delivery.accepted, delivery.retry), (0, 4), "{delivery:?}");
        let line = refusals(&delivery);
        assert!(
            !line.contains("192.0.2."),
            "address_in_line: archives are named by peer, not address: {line}"
        );
        assert_eq!(
            delivery.refusals,
            vec![
                format!("{}: rank buffer full", tails[0]),
                format!("{}: rank buffer full", tails[1]),
                format!("{}: connect failed after 10000 ms: timed out", tails[2]),
                "unpinned#4: rank buffer full".to_string(),
            ],
            "each_archive_named: every refusing archive with its reason, in order"
        );
        assert_eq!(line, format!("[{}]", delivery.refusals.join("; ")));
        assert_eq!(refusals(&Delivery::default()), "none");
    }

    #[test]
    fn a_full_or_unverifiable_mempool_asks_for_a_retry() {
        use quil_rpc::archive_client::ArchiveClientError;
        let rpc = |status: tonic::Status| ArchiveClientError::Rpc(status);
        assert!(retryable(&rpc(tonic::Status::resource_exhausted(
            "submit rejected: shard frame verification unavailable"
        ))));
        // Archives from before the change refused a full mempool this way.
        assert!(retryable(&rpc(tonic::Status::invalid_argument(
            "submit rejected: message collector rejected: rank buffer full (rank 0, executed 0, head 880560)"
        ))));
        assert!(!retryable(&rpc(tonic::Status::invalid_argument(
            "submit rejected: shard frame failed verification"
        ))));
        assert!(!retryable(&ArchiveClientError::MissingField("data")));
    }

    const FAST: RetryTiming = RetryTiming {
        first: Duration::from_millis(5),
        longest: Duration::from_millis(20),
        give_up: Duration::from_secs(60),
        proof_give_up: Duration::from_secs(60),
        proof_log_every: Duration::from_secs(60),
        room_rest: Duration::from_secs(60),
    };

    /// A GLOBAL frame at mainnet's fastest measured pace (2026-11-21).
    const MAINNET_FRAME: Duration = Duration::from_millis(18_500);

    /// A GLOBAL frame at mainnet's slowest measured pace (2026-11-23).
    const SLOWEST_FRAME: Duration = Duration::from_secs(23);

    /// The shortest room rest keeping an archive's refused sends from one
    /// node to twice a frame at most, at the slowest frame's pace.
    const LEAST_ROOM_REST: Duration = SLOWEST_FRAME.checked_div(2).unwrap();

    /// `timing` with each wait divided by `by`: mainnet's pace, faster.
    fn scaled(timing: RetryTiming, by: u32) -> RetryTiming {
        RetryTiming {
            first: timing.first / by,
            longest: timing.longest / by,
            give_up: timing.give_up / by,
            proof_give_up: timing.proof_give_up / by,
            proof_log_every: timing.proof_log_every / by,
            room_rest: timing.room_rest / by,
        }
    }

    #[tokio::test]
    async fn queued_submissions_are_resent_oldest_first_until_accepted() {
        let queue = Arc::new(SubmitRetryQueue::default());
        assert!(
            queue.push(b"one".to_vec()),
            "the first push starts the worker"
        );
        assert!(!queue.push(b"two".to_vec()));
        assert!(!queue.push(b"one".to_vec()), "queued once");
        assert_eq!(queue.len(), 2);
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let log = sent.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                let log = log.clone();
                async move {
                    let mut log = log.lock().unwrap();
                    log.push(bytes);
                    // Archives are full for the first two rounds.
                    if log.len() <= 2 {
                        Delivery {
                            accepted: 0,
                            retry: 5,
                            ..Default::default()
                        }
                    } else {
                        Delivery {
                            accepted: 1,
                            ..Default::default()
                        }
                    }
                }
            },
            || None,
        )
        .await;
        let sent = sent.lock().unwrap().clone();
        assert_eq!(
            sent,
            vec![
                b"one".to_vec(),
                b"one".to_vec(),
                b"one".to_vec(),
                b"two".to_vec()
            ],
            "a round ends at the first message still refused"
        );
        assert_eq!(queue.len(), 0);
        assert!(
            queue.push(b"three".to_vec()),
            "an emptied queue's worker has stopped"
        );
    }

    #[tokio::test]
    async fn a_refusal_for_good_or_an_old_message_is_dropped() {
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(b"invalid".to_vec());
        run_retries(
            queue.clone(),
            FAST,
            |_| async { Delivery::default() },
            || None,
        )
        .await;
        assert_eq!(queue.len(), 0);
        queue.push(b"stale".to_vec());
        let expired = RetryTiming {
            give_up: Duration::ZERO,
            ..FAST
        };
        run_retries(
            queue.clone(),
            expired,
            |_| async { unreachable!("an expired message is not sent") },
            || None,
        )
        .await;
        assert_eq!(queue.len(), 0);
    }

    /// Sends are counted per kind and outcome, and summarized once an
    /// interval has passed, though no message was sent since, the next
    /// interval starting from zero; an interval that counted nothing has no
    /// summary, and no idle time stretches the next one's.
    #[test]
    fn sends_are_summarized_once_per_interval_by_outcome() {
        let mut sends = Sends::default();
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        assert_eq!(sends.due(at(0)), None, "sends: none counted, no summary");
        sends.note(at(0), "shard", Sent::Delivered);
        sends.note(at(1), "shard", Sent::Queued);
        sends.note(at(2), "shard", Sent::Queued);
        sends.note(at(3), "capacity certificate", Sent::EngineResends);
        sends.note(at(4), "shard", Sent::Dropped);
        sends.note(at(5), "shard", Sent::Folded);
        sends.note(at(6), "shard", Sent::Settled);
        sends.note(at(7), "shard", Sent::Late);
        assert_eq!(
            sends.due(at(SEND_SUMMARY_SECS - 1)),
            None,
            "sends: a summary before the interval passed"
        );
        // No send since the last one: the check alone writes the summary.
        let summary = sends
            .due(at(SEND_SUMMARY_SECS))
            .expect("sends: no summary once the interval passed without a send");
        let shard = SendCounts {
            attempted: 7,
            delivered: 1,
            queued: 2,
            engine_resends: 0,
            dropped: 1,
            folded: 1,
            settled: 1,
            late: 1,
        };
        assert_eq!(
            summary.kinds.get("shard"),
            Some(&shard),
            "sends: a kind's counts by outcome"
        );
        assert_eq!(summary.secs, SEND_SUMMARY_SECS);
        assert_eq!(
            summary.total(),
            SendCounts {
                attempted: 8,
                engine_resends: 1,
                ..shard
            },
            "sends: the totals over kinds"
        );
        assert_eq!(
            summary.by_kind(),
            "capacity certificate=1/0/0/1/0/0/0/0, shard=7/1/2/0/1/1/1/1"
        );
        // An idle interval: no summary, and the next starts at its end.
        assert_eq!(
            sends.due(at(2 * SEND_SUMMARY_SECS)),
            None,
            "sends: an interval that counted nothing has a summary"
        );
        sends.note(at(2 * SEND_SUMMARY_SECS + 5), "shard", Sent::Queued);
        assert_eq!(
            sends.due(at(3 * SEND_SUMMARY_SECS - 1)),
            None,
            "sends: the idle interval stretched the next one"
        );
        let next = sends
            .due(at(3 * SEND_SUMMARY_SECS))
            .expect("sends: no summary of the next interval");
        assert_eq!(
            (next.secs, next.total()),
            (
                SEND_SUMMARY_SECS,
                SendCounts {
                    attempted: 1,
                    queued: 1,
                    ..SendCounts::default()
                }
            ),
            "sends: the next interval counted the last one's sends or its idle time"
        );
        sends.note(at(3 * SEND_SUMMARY_SECS + 1), "shard", Sent::Delivered);
        let flushed = sends
            .flush(at(3 * SEND_SUMMARY_SECS + 7))
            .expect("sends: no summary at shutdown");
        assert_eq!((flushed.secs, flushed.total().delivered), (7, 1));
        assert_eq!(sends.flush(at(3 * SEND_SUMMARY_SECS + 8)), None);
    }

    /// The periodic check logs the sends' summary once its interval has
    /// passed, though no message was handed over since.
    #[tokio::test]
    async fn the_periodic_check_logs_the_sends_summary_without_a_later_send() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let queue = SubmitRetryQueue::default();
        let start = Instant::now();
        queue
            .sends
            .lock()
            .unwrap()
            .note(start, "shard", Sent::Queued);
        queue.report_sends(start + Duration::from_secs(SEND_SUMMARY_SECS - 1));
        let line = "prover messages handed to the transport";
        assert!(
            capture.lines_with(line).is_empty(),
            "periodic_sends: a summary before the interval passed"
        );
        queue.report_sends(start + Duration::from_secs(SEND_SUMMARY_SECS));
        let lines = capture.lines_with(line);
        assert!(
            lines.len() == 1
                && lines[0].contains("attempted=1")
                && lines[0].contains("queued=1")
                && lines[0].contains(&format!("secs={SEND_SUMMARY_SECS}")),
            "periodic_sends: no summary at the check once the interval passed: {lines:?}"
        );
    }

    /// The summary task logs each interval's sends at its checks, one
    /// interval after another, with no message handed over to prompt it,
    /// and ends when cancelled. The task's clock is paused: each check
    /// comes as the test waits, its interval's start set back by hand.
    #[tokio::test(start_paused = true)]
    async fn the_summary_task_logs_each_due_interval_until_cancelled() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let queue = Arc::new(SubmitRetryQueue::default());
        let aged = || {
            Instant::now()
                .checked_sub(Duration::from_secs(SEND_SUMMARY_SECS))
                .expect("premise: the clock reaches back one interval")
        };
        let line = "prover messages handed to the transport";
        // Waits up to `checks` of the task's checks, on its paused clock,
        // for the `n`th summary.
        let summaries = |n: usize, checks: u32| {
            let capture = &capture;
            async move {
                for _ in 0..=checks {
                    if capture.lines_with(line).len() >= n {
                        break;
                    }
                    tokio::time::sleep(super::SUMMARY_CHECK_EVERY).await;
                }
                capture.lines_with(line)
            }
        };
        queue
            .sends
            .lock()
            .unwrap()
            .note(aged(), "shard", Sent::Queued);
        let task = tokio::spawn(super::report_summaries(queue.clone()));
        let first = summaries(1, 2).await;
        assert!(
            first.len() == 1 && first[0].contains("queued=1"),
            "summary_loop: no summary at the task's first check: {first:?}"
        );
        {
            let mut sends = queue.sends.lock().unwrap();
            sends.note(Instant::now(), "shard", Sent::EngineResends);
            sends.since = Some(aged());
        }
        let second = summaries(2, 2).await;
        eprintln!("REACH summary-loop summaries={}", second.len());
        assert!(
            second.len() == 2 && second[1].contains("engine_resends=1"),
            "SUMMARY-LOOP: no summary at a later check of the task: {second:?}"
        );
        task.abort();
        let ended = task
            .await
            .expect_err("summary_loop: the task ended by itself");
        assert!(
            ended.is_cancelled(),
            "summary_loop: the task did not end on cancellation"
        );
    }

    /// The message lines name the archives' refusals as they were: for good
    /// only when none asked for a retry.
    #[test]
    fn a_line_says_refused_for_good_only_when_no_archive_asked_for_a_retry() {
        let delivery = |retry: usize, refusals: usize| Delivery {
            retry,
            refusals: vec!["a: no".to_string(); refusals],
            ..Default::default()
        };
        assert!(archives_refused(&delivery(0, 2)).contains("for good"));
        assert!(
            !archives_refused(&delivery(2, 2)).contains("for good"),
            "refused_for_good: said of archives that all refused for now"
        );
        assert!(archives_refused(&delivery(2, 2)).starts_with("every archive refused it for now"));
        assert_eq!(
            archives_refused(&delivery(1, 2)),
            "of 2 archives, 1 refused it for good, 1 refused it for now (asking for a retry)"
        );
    }

    /// What became of a message other than a storage or reward proof that
    /// archives failed with each of `errors`.
    async fn failed_with(errors: &'static [fn() -> tonic::Status]) -> Delivery {
        use quil_rpc::archive_client::ArchiveClientError;
        let submit = move |addr: String, _bytes: Vec<u8>| async move {
            let status = errors[addr.parse::<usize>().unwrap()]();
            Err::<String, NotTaken>(submit_failed(addr, &ArchiveClientError::Rpc(status), false))
        };
        let addrs = (0..errors.len()).map(|i| i.to_string()).collect();
        fan_out_resting(addrs, vec![], submit, false, None).await
    }

    fn timed_out() -> tonic::Status {
        tonic::Status::cancelled("Timeout expired")
    }

    fn no_slot() -> tonic::Status {
        tonic::Status::deadline_exceeded("every submission slot stayed taken past the deadline")
    }

    fn invalid() -> tonic::Status {
        tonic::Status::invalid_argument("submit rejected: invalid")
    }

    /// The address of a listener closing each connection at once: a dial
    /// there fails without being refused, which asks for no retry.
    async fn closing_archive() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                drop(tcp);
            }
        });
        address
    }

    /// Publish a join to `archives` alone; whether it was queued.
    async fn publish_join(archives: Vec<String>) -> bool {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        for archive in archives {
            pool.add(archive).await;
        }
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let result = transport.publish_prover_bundle(join_bundle()).await;
        result.is_err_and(|e| e.to_string().ends_with("; queued to retry"))
    }

    fn join_bundle() -> Vec<u8> {
        let mut join = quil_execution::global_intrinsic::TYPE_PROVER_JOIN
            .to_be_bytes()
            .to_vec();
        join.extend_from_slice(b"join");
        crate::master_node::reward_proofs::prover_bundle(join).unwrap()
    }

    /// What `transport` counted of the `kind` messages handed to it.
    fn sent_counts(transport: &super::ProdProverMessageTransport, kind: &str) -> SendCounts {
        let sends = transport.retry_queue.sends.lock().unwrap();
        sends.kinds.get(kind).copied().unwrap_or_default()
    }

    /// The transport's own WARN lines.
    fn warns(capture: &crate::util::log_capture::Capture) -> Vec<String> {
        let mut lines = capture.lines_with(" WARN ");
        lines.retain(|line| line.contains("prover_message_transport_prod"));
        lines
    }

    /// A message given up at its first send warns once, not once per
    /// archive, and each one given up warns though the line saying what to
    /// check is bounded.
    #[tokio::test]
    async fn each_message_given_up_at_its_first_send_warns_once() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        for _ in 0..2 {
            let archives = vec![closing_archive().await, closing_archive().await];
            assert!(!publish_join(archives).await, "premise: not queued");
        }
        let warned = warns(&capture);
        assert_eq!(
            warned.len(),
            2,
            "given_up_warn: one per message: {warned:?}"
        );
        assert!(
            warned[0].contains("message likely dropped")
                && warned[1].contains("gRPC submit failed")
                && warned[1].contains("archive_count=2")
                && warned[1].contains("request=request type"),
            "given_up_warn: {warned:?}"
        );
    }

    /// The engine sends a capacity message again whatever the archives
    /// answered: one every archive refuses for good warns, says so, and is
    /// not counted dropped.
    #[tokio::test]
    async fn a_capacity_message_refused_for_good_is_said_sent_again_by_the_engine() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let handler: quil_rpc::SubmitHandler = Arc::new(|_request| {
            Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid("invalid certificate")) })
        });
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive_answering(handler).await), view).await;
        let certificate = capacity_bundle(1, 3, 1500, 0, true);
        assert!(transport.publish_prover_bundle(certificate).await.is_err());
        assert_eq!(
            sent_counts(&transport, "capacity certificate"),
            SendCounts {
                attempted: 1,
                engine_resends: 1,
                ..SendCounts::default()
            },
            "capacity_refused: counted as not sent again"
        );
        let warned = warns(&capture);
        assert!(
            warned.len() == 1
                && warned[0].contains("the engine sends it again all the same")
                && warned[0].contains("invalid certificate"),
            "capacity_refused: {warned:?}"
        );
    }

    /// Hand `messages` of member `[1; 32]`, counted as `kind`, to the
    /// node's submitter as a standalone worker does. Each must reach an
    /// archive as the one-request bundle a thread worker's message goes out
    /// in, and be counted in the transport's delivery summary.
    async fn standalone_worker_sends(messages: Vec<Vec<u8>>, kind: &str) {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let (taken, mut archive) = tokio::sync::mpsc::unbounded_channel();
        let handler: quil_rpc::SubmitHandler = Arc::new(
            move |request: tonic::Request<
                quil_types::proto::global::SubmitGlobalMessageRequest,
            >| {
                let _ = taken.send(request.into_inner().data);
                Box::pin(async { Ok(()) })
            },
        );
        let (_, view) = settled_view();
        let transport = Arc::new(transport_to(Some(archive_answering(handler).await), view).await);
        let submit = crate::master_node::reward_proofs::worker_prover_submitter(
            transport.clone(),
            Arc::new(quil_engine::halt_state::HaltState::new()),
            quil_engine::current_frame::CurrentFrame::new(),
            [1; 32],
        );
        for message in &messages {
            assert_eq!(
                submit(4, message.clone()).await,
                Ok(true),
                "standalone_sector: the node refused its own worker's {kind}"
            );
            let bundle = tokio::time::timeout(Duration::from_secs(60), archive.recv())
                .await
                .expect("standalone_sector: no archive got the message")
                .unwrap();
            assert_eq!(
                CanonicalMessageBundle::from_canonical_bytes(&bundle)
                    .unwrap()
                    .requests,
                vec![Some(
                    CanonicalMessageRequest::wrap(message.clone()).unwrap()
                )],
                "standalone_sector: not the bundle a thread worker sends"
            );
        }
        let wanted = SendCounts {
            attempted: messages.len() as u64,
            delivered: messages.len() as u64,
            ..SendCounts::default()
        };
        for _ in 0..6000 {
            if sent_counts(&transport, kind) == wanted {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            sent_counts(&transport, kind),
            wanted,
            "standalone_sector: not counted as a thread worker's {kind}"
        );
    }

    /// A standalone worker's sector precommit, in both its envelope forms,
    /// goes out as a thread worker's does.
    #[tokio::test]
    async fn a_standalone_workers_sector_precommit_goes_out_as_a_thread_workers() {
        use quil_types::consensus::StorageSealProfile::{Eleven, Three};
        let messages = [(Eleven, b"PSC1"), (Three, b"PSC3")]
            .map(|(profile, form)| capacity_request([1; 32], profile, false, form));
        standalone_worker_sends(messages.to_vec(), "capacity precommit").await;
    }

    /// A standalone worker's sector certificate, in both its envelope
    /// forms, goes out as a thread worker's does.
    #[tokio::test]
    async fn a_standalone_workers_sector_certificate_goes_out_as_a_thread_workers() {
        use quil_types::consensus::StorageSealProfile::{Eleven, Three};
        let messages = [(Eleven, b"PSC2"), (Three, b"PSC4")]
            .map(|(profile, form)| capacity_request([1; 32], profile, true, form));
        standalone_worker_sends(messages.to_vec(), "capacity certificate").await;
    }

    /// The canonical capacity message of `member`, in envelope form `form`:
    /// a certificate if `proof`, else a precommit.
    fn capacity_request(
        member: [u8; 32],
        profile: quil_types::consensus::StorageSealProfile,
        proof: bool,
        form: &[u8; 4],
    ) -> Vec<u8> {
        let message = quil_execution::global_intrinsic::persistent_storage::CapacityMessage {
            member,
            epoch: 1500,
            certificate: quil_crypto::persistent_storage::Certificate {
                profile,
                sector: [3; 32],
                n: 32,
                columns: [0; 32],
                labels: [0; 32],
            },
            signed_at: 0,
            signature: if proof { Vec::new() } else { vec![1; 666] },
            proof: if proof { vec![0x5a; 64] } else { Vec::new() },
        };
        let envelope = message.envelope();
        assert!(envelope.proof.starts_with(form), "premise: its form");
        envelope.to_canonical_bytes()
    }

    /// A proof queued while no archive is known is no failed duty; a
    /// message nothing sends again has no delivery path, and warns.
    #[tokio::test]
    async fn only_a_message_not_sent_again_warns_of_no_delivery_path() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let (_, view) = settled_view();
        let transport = transport_to(None, view).await;
        let proof = storage_proof_bundle(1, &[(8, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(proof).await;
        assert_eq!(transport.retry_queue.len(), 1, "premise: queued");
        let warned = warns(&capture);
        assert!(
            warned.is_empty(),
            "no_path: a queued proof warned: {warned:?}"
        );
        let _ = transport.publish_prover_bundle(join_bundle()).await;
        let warned = warns(&capture);
        assert!(
            warned.len() == 1 && warned[0].contains("no delivery path"),
            "no_path: the dropped join: {warned:?}"
        );
    }

    /// A failed BlossomSub publish warns only when the message is lost: not
    /// when an archive took it.
    #[tokio::test]
    async fn a_failed_gossip_publish_warns_only_for_a_message_lost() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let accepts: quil_rpc::SubmitHandler = Arc::new(|_request| Box::pin(async { Ok(()) }));
        let failed = "BlossomSub publish failed for";
        for (archive, lost) in [
            (archive_answering(accepts).await, false),
            (closing_archive().await, true),
        ] {
            let (_, view) = settled_view();
            let mut transport = transport_to(Some(archive), view).await;
            transport.publish_to_blossomsub = true;
            transport.p2p_handle = quil_p2p::node::P2PHandle::for_test(true);
            let sent = transport.publish_prover_bundle(join_bundle()).await;
            assert_eq!(sent.is_err(), lost, "premise: {sent:?}");
            let warned = warns(&capture)
                .iter()
                .filter(|line| line.contains(failed))
                .count();
            assert_eq!(
                (capture.lines_with(failed).len(), warned),
                if lost { (2, 1) } else { (1, 0) },
                "gossip_failed: lost={lost}"
            );
        }
    }

    /// An archive too slow to answer with its head is a peer's line; the
    /// join taking the local head for want of any answer is the warn.
    #[tokio::test]
    async fn a_slow_archive_head_warns_only_as_the_join_takes_the_local_head() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        use quil_types::store::ClockStore;
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        // Connects, as the kernel takes the connection, and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = silent.local_addr().unwrap().to_string();
        let (_, view) = settled_view();
        let mut transport = transport_to(Some(address), view).await;
        let clock_store = quil_store::testing::InMemoryClockStore::new();
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: 7,
                ..Default::default()
            }),
            ..Default::default()
        };
        let txn = clock_store.new_transaction(false).unwrap();
        clock_store
            .put_global_clock_frame(&frame, txn.as_ref())
            .unwrap();
        transport.clock_store = Arc::new(clock_store);
        let header = transport.latest_global_frame_header().await.unwrap();
        assert_eq!(header.frame_number, 7, "premise: the local head");
        let slow = capture.lines_with("archive frame-header fetch timed out");
        assert!(
            slow.len() == 1 && slow[0].contains(" INFO "),
            "slow_head: one archive's timeout: {slow:?}"
        );
        let warned = warns(&capture);
        assert!(
            warned.len() == 1
                && warned[0].contains("using the local head")
                && warned[0].contains("asked=1 answered=0 timed_out=1"),
            "slow_head: {warned:?}"
        );
    }

    /// A line's `attempts` counts the resends from the queue, on the lines
    /// of a proof given up as on those of one delivered.
    #[test]
    fn a_given_up_proofs_lines_count_its_resends() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let queue = SubmitRetryQueue::default();
        let proof = storage_proof_bundle(1, &[(8, 1495, false, true)], 64);
        let window_end = StorageProofSubmission::of(&proof).unwrap().window_end;
        for _ in 0..2 {
            queue.push(proof.clone());
            queue.pending.lock().unwrap()[0].attempts = 2;
            if capture.lines_with("undelivered when its window").is_empty() {
                let mut pending = queue.pending.lock().unwrap();
                super::expire(&mut pending, FAST, Some(window_end), &queue.advance);
            } else {
                let gone = queue.pending.lock().unwrap().pop_front().unwrap();
                queue.dropped(&[gone], (0, 0));
            }
        }
        for line in [
            "undelivered when its window ended",
            "dropped from the full retry queue to make room",
        ] {
            let lines = capture.lines_with(line);
            assert!(
                lines.len() == 1 && lines[0].contains(" attempts=2 "),
                "resend_count: {line}: {lines:?}"
            );
        }
    }

    /// A window whose sends were refused for good is not said to have lost
    /// nothing.
    #[test]
    fn a_window_with_a_send_refused_for_good_points_at_its_lines() {
        let quiet = super::WindowTally::default();
        assert_eq!(quiet.whose(), "none: no proof was lost");
        let refused = super::WindowTally {
            refused_for_good: 1,
            ..Default::default()
        };
        assert!(
            refused.whose().contains("not sent again"),
            "window_refused: {}",
            refused.whose()
        );
    }

    /// A reward proof whose copy is still queued is not said given up.
    #[test]
    fn a_reward_proofs_line_tells_a_queued_copy_from_a_drop() {
        assert_eq!(super::reward_fate(false, false), "not sent again");
        assert!(super::reward_fate(true, false).contains("sending it again"));
        assert!(
            super::reward_fate(false, true).contains("still sent again"),
            "reward_copy: {}",
            super::reward_fate(false, true)
        );
    }

    /// A message every archive failed without an answer (timeouts, no free
    /// slot, a failed connection) is dropped by a line that points at
    /// reaching the archives, never at the message.
    #[tokio::test]
    async fn a_message_no_archive_answered_points_at_reaching_the_archives() {
        let delivery = failed_with(&[timed_out, no_slot, timed_out]).await;
        assert_eq!(delivery.retry, 0, "premise: no timeout is sent again");
        assert_eq!(
            delivery.answers(),
            Answers {
                no_answer: 3,
                ..Default::default()
            },
            "all_timeout: timeouts counted as refusals"
        );
        assert!(archives_refused(&delivery).starts_with("no archive answered"));
        assert_eq!(delivery.answers().scope(), UNREACHED_SCOPE);
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        assert!(
            !publish_join(vec![closing_archive().await]).await,
            "premise: not queued"
        );
        let lines = capture.lines_with("message likely dropped");
        assert_eq!(lines.len(), 1, "all_timeout: one line: {lines:?}");
        for said in [
            " WARN ",
            "refused_for_good=0",
            "no_answer=1",
            "no archive answered",
            "check this node's connection to those archives",
            UNREACHED_SCOPE,
        ] {
            assert!(
                lines[0].contains(said),
                "all_timeout: {said} missing: {lines:?}"
            );
        }
        assert!(
            !lines[0].contains("message this node built"),
            "all_timeout: the line blames the message: {lines:?}"
        );
    }

    /// Refused for good by one archive and unanswered by the others, a
    /// message is said refused by the one alone.
    #[tokio::test]
    async fn a_refusal_beside_timeouts_is_said_of_the_refusing_archive_alone() {
        let delivery = failed_with(&[invalid, timed_out, timed_out]).await;
        let answers = delivery.answers();
        assert_eq!(
            answers,
            Answers {
                for_good: 1,
                no_answer: 2,
                ..Default::default()
            }
        );
        assert_eq!(
            archives_refused(&delivery),
            "of 3 archives, 1 refused it for good, 2 gave no answer (a timeout, a failed connection or no \
             free slot)",
            "mixed_drop: the refusal said of archives that gave no answer"
        );
        assert_eq!(answers.scope(), "this node");
        let check = answers.check();
        assert!(
            check.contains("refusing it for good points at the message this node built")
                && check.contains("check this node's connection to those archives"),
            "mixed_drop: {check}"
        );
    }

    /// An archive backing off may have refused the proof for good before: it
    /// is not said to have given no answer, nor to have refused this send.
    #[tokio::test]
    async fn an_archive_backing_off_is_counted_apart() {
        let rests = ArchiveRests::default();
        rests.failed("refused", &proof_digest(&[1]), Instant::now(), RETRY_TIMING);
        let resting = Resting::new(&rests, Share::Seats, 1_000, None);
        let submit = |addr: String, _bytes: Vec<u8>| async move {
            let error = quil_rpc::archive_client::ArchiveClientError::Rpc(timed_out());
            Err::<String, NotTaken>(submit_failed(addr, &error, true))
        };
        let addrs = vec!["refused".to_string(), "slow".to_string()];
        let delivery = fan_out_resting(addrs, vec![1], submit, true, Some(resting)).await;
        assert_eq!(
            delivery.answers(),
            Answers {
                no_answer: 1,
                backing_off: 1,
                ..Default::default()
            },
            "backing_off: {delivery:?}"
        );
        assert_eq!(
            archives_refused(&delivery),
            "of 2 archives, 1 gave no answer (a timeout, a failed connection or no free slot), 1 not sent to \
             (backing off after failing to take it before)"
        );
    }

    /// One archive's refusal for now queues a message another gave no
    /// answer to: the queued line counts each apart.
    #[tokio::test]
    async fn a_queued_line_counts_a_refusal_for_now_apart_from_no_answer() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let (full, _) = full_archive().await;
        assert!(
            publish_join(vec![full, closing_archive().await]).await,
            "premise: the full archive's refusal queues it"
        );
        let lines = capture.lines_with("no archive accepted submission yet");
        assert_eq!(lines.len(), 1, "mixed_queue: one line: {lines:?}");
        for said in [
            "of 2 archives, 1 refused it for now (asking for a retry), 1 gave no answer",
            "refused_for_good=0",
            "refused_for_now=1",
            "no_answer=1",
            "scope=\"archives\"",
        ] {
            assert!(
                lines[0].contains(said),
                "mixed_queue: {said} missing: {lines:?}"
            );
        }
    }

    /// A queued message no archive answered is given up by a line that
    /// points at reaching the archives, as is one dropped when sent again.
    #[tokio::test]
    async fn a_queued_message_never_answered_is_given_up_as_unreached() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let queue = Arc::new(SubmitRetryQueue::default());
        let unanswered = Answers {
            no_answer: 2,
            ..Default::default()
        };
        queue.push_answered(b"unreached".to_vec(), unanswered);
        let expired = RetryTiming {
            give_up: Duration::ZERO,
            ..FAST
        };
        run_retries(
            queue.clone(),
            expired,
            |_| async { unreachable!("an expired message is not sent") },
            || None,
        )
        .await;
        let given_up = capture.lines_with("giving up after give_up_secs");
        assert!(
            given_up.len() == 1
                && given_up[0].contains("unanswered=1")
                && given_up[0].contains(UNREACHED_SCOPE),
            "give_up_unreached: the archives blamed for a message none answered: {given_up:?}"
        );
        queue.push(b"timed out".to_vec());
        run_retries(
            queue,
            FAST,
            |_| failed_with(&[timed_out, timed_out]),
            || None,
        )
        .await;
        let dropped = capture.lines_with("dropped when sent again");
        assert!(
            dropped.len() == 1
                && dropped[0].contains("no archive answered")
                && dropped[0].contains(UNREACHED_SCOPE)
                && !dropped[0].contains("message this node built"),
            "resend_unreached: the line blames the message: {dropped:?}"
        );
    }

    /// A message every archive refuses for now is queued at its first send:
    /// an info line naming its request, attempt, refusals and give-up time,
    /// counted queued in this transport's sends, and no warn. Giving it up,
    /// the duty failed, warns.
    #[tokio::test]
    async fn a_message_refused_for_now_is_queued_at_info_and_warns_once_given_up() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        let (address, seen) = full_archive().await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let mut join = quil_execution::global_intrinsic::TYPE_PROVER_JOIN
            .to_be_bytes()
            .to_vec();
        join.extend_from_slice(b"join");
        let bundle = crate::master_node::reward_proofs::prover_bundle(join).unwrap();
        let kind = quil_engine::message_collector::message_kind(&bundle);
        let result = transport.publish_prover_bundle(bundle).await;
        assert!(
            result.is_err_and(|e| e.to_string().ends_with("; queued to retry")),
            "premise: the full archive refused it for now"
        );
        assert!(seen.load(Ordering::SeqCst) >= 1, "premise: it was sent");
        let warned = capture.lines_with("WARN");
        assert!(
            warned.is_empty(),
            "queued_warn: a warn before the message was given up: {warned:?}"
        );
        let queued = capture.lines_with("no archive accepted submission yet");
        assert_eq!(queued.len(), 1, "queued_line: one line for the first send");
        let line = &queued[0];
        assert!(
            line.contains(" INFO ") && !line.contains("WARN"),
            "queued_line: a retry inside its give-up time is not a warn: {line}"
        );
        for field in [
            "attempt=1",
            "give_up_secs=600",
            "refused_for_now=1",
            "rank buffer full",
            "request=request type",
            "scope=\"archives\"",
        ] {
            assert!(line.contains(field), "queued_line: {field} missing: {line}");
        }
        // This transport's own count: no other test's sends reach it.
        let counted = transport
            .retry_queue
            .sends
            .lock()
            .unwrap()
            .kinds
            .get(kind)
            .copied();
        assert_eq!(
            counted,
            Some(SendCounts {
                attempted: 1,
                queued: 1,
                ..SendCounts::default()
            }),
            "queued_line: the first send not counted queued"
        );
        let stale = Arc::new(SubmitRetryQueue::default());
        stale.push(b"stale".to_vec());
        let expired = RetryTiming {
            give_up: Duration::ZERO,
            ..FAST
        };
        run_retries(
            stale,
            expired,
            |_| async { unreachable!("an expired message is not sent") },
            || None,
        )
        .await;
        let given_up = capture.lines_with("giving up after give_up_secs");
        assert!(
            given_up.len() == 1 && given_up[0].contains(" WARN "),
            "queued_line: giving a message up is a warn: {given_up:?}"
        );
    }

    #[test]
    fn failure_lines_name_the_request() {
        use quil_execution::global_intrinsic::frame_header::FrameHeader;
        let header = FrameHeader {
            address: vec![7; 4],
            frame_number: 9,
            ..Default::default()
        }
        .to_canonical_bytes()
        .unwrap();
        let bundle = crate::master_node::reward_proofs::prover_bundle(header).unwrap();
        assert_eq!(describe_bundle(&bundle), "frame header 07070707@9");
        let mut join = quil_execution::global_intrinsic::TYPE_PROVER_JOIN
            .to_be_bytes()
            .to_vec();
        join.extend_from_slice(b"join");
        let bundle = crate::master_node::reward_proofs::prover_bundle(join).unwrap();
        assert_eq!(
            describe_bundle(&bundle),
            format!(
                "request type {:#06x}",
                quil_execution::global_intrinsic::TYPE_PROVER_JOIN
            )
        );
        assert_eq!(describe_bundle(b"junk"), "undecodable bundle");
        let refused = quil_rpc::archive_client::ArchiveClientError::Rpc(
            tonic::Status::invalid_argument("rank buffer full"),
        );
        assert_eq!(
            refusal_reason(&refused),
            "InvalidArgument: rank buffer full"
        );
    }

    #[test]
    fn an_archive_refusing_what_another_accepted_is_summarized_every_interval() {
        let mut refusals = ArchiveRefusals::default();
        let t = std::time::Instant::now();
        assert_eq!(
            refusals.note(t, "a:8340"),
            Some((1, 0)),
            "its first refusal logs at once"
        );
        for n in 1..=5 {
            assert_eq!(refusals.note(t + Duration::from_secs(n), "a:8340"), None);
        }
        assert_eq!(
            refusals.note(t + Duration::from_secs(2), "b:8340"),
            Some((1, 0)),
            "archives are counted apart"
        );
        assert_eq!(
            refusals.note(t + ARCHIVE_REFUSAL_EVERY, "a:8340"),
            Some((6, 600))
        );
        assert_eq!(
            refusals.note(t + ARCHIVE_REFUSAL_EVERY + Duration::from_secs(1), "a:8340"),
            None
        );
    }

    /// A bundle of one storage epoch proof by `member` for `shard`: settling
    /// `epoch` and/or sealing its registration two epochs on, with a proof
    /// of `proof_bytes` bytes.
    fn storage_proof_bundle(
        member: u8,
        seats: &[(u8, u64, bool, bool)],
        proof_bytes: usize,
    ) -> Vec<u8> {
        use quil_execution::global_intrinsic::storage_epoch_proof::{SeatProof, StorageEpochProof};
        let proof = StorageEpochProof {
            member: [member; 32],
            seats: seats
                .iter()
                .map(|&(shard, epoch, seals, settles)| SeatProof {
                    shard_filter: vec![shard; 35],
                    epoch,
                    seals,
                    settles,
                    ..Default::default()
                })
                .collect(),
            proof: vec![0x5a; proof_bytes],
        };
        crate::master_node::reward_proofs::prover_bundle(proof.to_canonical_bytes()).unwrap()
    }

    /// An archive's peer listener (a PQNoise handshake, then `GlobalService`)
    /// taking every submission, behind a link that carries at most `rate`
    /// bytes a second toward it. Returns the link's address and the count of
    /// submissions the archive took.
    async fn archive_behind_slow_link(rate: usize) -> (String, Arc<AtomicUsize>) {
        archive_behind_link(Default::default(), rate).await
    }

    /// When a link is free next, for archives sharing it.
    type Link = Arc<std::sync::Mutex<Option<tokio::time::Instant>>>;

    /// [`archive_behind_slow_link`], over `link`, which other archives share.
    async fn archive_behind_link(link: Link, rate: usize) -> (String, Arc<AtomicUsize>) {
        use quil_types::proto::global::global_service_server::GlobalServiceServer;
        use quil_types::proto::global::GlobalFrame;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        struct NoFrames;
        impl quil_rpc::FrameLookup for NoFrames {
            fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
                Err("no frames".into())
            }
            fn get_frame(&self, _frame_number: u64) -> Result<GlobalFrame, String> {
                Err("no frames".into())
            }
        }
        let taken = Arc::new(AtomicUsize::new(0));
        let handler: quil_rpc::SubmitHandler = {
            let taken = taken.clone();
            Arc::new(move |_request| {
                taken.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            })
        };
        let server_key = quil_p2p::generate_falcon_signing_key();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let archive = listener.local_addr().unwrap();
        let (streams_tx, streams) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (key, streams_tx) = (server_key.clone(), streams_tx.clone());
                tokio::spawn(async move {
                    if let Ok(stream) =
                        quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &key).await
                    {
                        let _ = streams_tx.send(Ok::<_, std::io::Error>(stream));
                    }
                });
            }
        });
        let incoming = futures::stream::unfold(streams, |mut streams| async move {
            streams.recv().await.map(|stream| (stream, streams))
        });
        let service = GlobalServiceServer::new(
            quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_submit_handler(handler),
        )
        .max_decoding_message_size(64 << 20);
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(incoming),
        );
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = front.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (client, _) = front.accept().await.unwrap();
                let link = link.clone();
                tokio::spawn(async move {
                    let Ok(upstream) = TcpStream::connect(archive).await else {
                        return;
                    };
                    let (mut client_read, mut client_write) = client.into_split();
                    let (mut upstream_read, mut upstream_write) = upstream.into_split();
                    tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut upstream_read, &mut client_write).await;
                    });
                    let mut buffer = vec![0u8; 1024];
                    loop {
                        let n = match client_read.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        if upstream_write.write_all(&buffer[..n]).await.is_err() {
                            break;
                        }
                        let free = {
                            let mut free = link.lock().unwrap();
                            let now = tokio::time::Instant::now();
                            let next = free.map_or(now, |free| free.max(now))
                                + Duration::from_secs_f64(n as f64 / rate as f64);
                            *free = Some(next);
                            next
                        };
                        tokio::time::sleep_until(free).await;
                    }
                    let _ = upstream_write.shutdown().await;
                });
            }
        });
        (address, taken)
    }

    /// An archive's counts: connections its listener accepted, submissions it
    /// took, and the most it held at once.
    #[derive(Clone, Default)]
    struct Counts {
        accepted: Arc<AtomicUsize>,
        taken: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    /// An archive's peer listener (a PQNoise handshake, then `GlobalService`)
    /// that holds each submission for `delay` before taking it. Returns its
    /// address and [`Counts`].
    async fn counting_archive(delay: Duration) -> (String, Counts) {
        let counts = Counts::default();
        let holding = Arc::new(AtomicUsize::new(0));
        let handler: quil_rpc::SubmitHandler = {
            let counts = counts.clone();
            Arc::new(move |_request| {
                let (counts, holding) = (counts.clone(), holding.clone());
                Box::pin(async move {
                    let held = holding.fetch_add(1, Ordering::SeqCst) + 1;
                    counts.peak.fetch_max(held, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    holding.fetch_sub(1, Ordering::SeqCst);
                    counts.taken.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            })
        };
        let address = serve_archive(handler, counts.accepted.clone()).await;
        (address, counts)
    }

    /// An archive's peer listener (a PQNoise handshake, then `GlobalService`)
    /// whose submissions `handler` answers, counting the connections it
    /// accepted in `accepted`. Returns its address.
    async fn serve_archive(handler: quil_rpc::SubmitHandler, accepted: Arc<AtomicUsize>) -> String {
        use quil_types::proto::global::global_service_server::GlobalServiceServer;
        use quil_types::proto::global::GlobalFrame;
        use tokio::net::TcpListener;
        struct NoFrames;
        impl quil_rpc::FrameLookup for NoFrames {
            fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
                Err("no frames".into())
            }
            fn get_frame(&self, _frame_number: u64) -> Result<GlobalFrame, String> {
                Err("no frames".into())
            }
        }
        let server_key = quil_p2p::generate_falcon_signing_key();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (streams_tx, streams) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                let (key, streams_tx) = (server_key.clone(), streams_tx.clone());
                tokio::spawn(async move {
                    if let Ok(stream) =
                        quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &key).await
                    {
                        let _ = streams_tx.send(Ok::<_, std::io::Error>(stream));
                    }
                });
            }
        });
        let incoming = futures::stream::unfold(streams, |mut streams| async move {
            streams.recv().await.map(|stream| (stream, streams))
        });
        let service = GlobalServiceServer::new(
            quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_submit_handler(handler),
        )
        .max_decoding_message_size(64 << 20);
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(incoming),
        );
        address
    }

    /// Two hundred submissions at once to an archive that holds each for
    /// two seconds all reach it over one connection, at most 64 (the bound
    /// per shared connection) at a time. Each used to dial a connection of
    /// its own, so bursts from nodes behind one address held hundreds of
    /// connections to every archive and its listener refused that address
    /// at its per-source cap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn submissions_at_once_share_one_connection_to_an_archive() {
        let (address, counts) = counting_archive(Duration::from_secs(2)).await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let key = quil_p2p::generate_falcon_signing_key();
        let submissions = (0..200u32).map(|n| {
            let (pool, key) = (pool.clone(), key.clone());
            tokio::spawn(async move {
                submit_to_archives(&pool, Some(key), n.to_be_bytes().repeat(16))
                    .await
                    .1
            })
        });
        let deliveries: Vec<Delivery> = futures::future::join_all(submissions)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        let accepted = counts.accepted.load(Ordering::SeqCst);
        assert!(
            accepted <= 2,
            "connections accepted for 200 submissions at once: {accepted}"
        );
        let undelivered: Vec<&Delivery> = deliveries.iter().filter(|d| d.accepted != 1).collect();
        assert!(
            undelivered.is_empty(),
            "{} of 200 submissions not delivered, first {:?}",
            undelivered.len(),
            undelivered.first()
        );
        assert_eq!(counts.taken.load(Ordering::SeqCst), 200);
        let peak = counts.peak.load(Ordering::SeqCst);
        assert!(
            peak <= 64,
            "submissions in flight at once on one connection: {peak}"
        );
    }

    /// A submission over 32 KiB takes a connection of its own beside the one
    /// smaller submissions share, so a storage epoch proof never holds a
    /// frame header back in one connection's flow-control window; later
    /// submissions of either size ride those two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_submission_takes_its_own_connection_beside_small_ones() {
        let (address, counts) = counting_archive(Duration::ZERO).await;
        let pool = quil_rpc::ArchiveEndpointPool::new(Duration::ZERO);
        pool.add(address).await;
        let key = quil_p2p::generate_falcon_signing_key();
        let (small, large) = (vec![1u8; 64], vec![2u8; 64 << 10]);
        for bytes in [small.clone(), large.clone(), small, large] {
            let (_, delivery) = submit_to_archives(&pool, Some(key.clone()), bytes).await;
            assert_eq!(delivery.accepted, 1, "{delivery:?}");
        }
        assert_eq!(
            counts.accepted.load(Ordering::SeqCst),
            2,
            "connections for small and large submissions"
        );
    }

    /// A 600 KB storage epoch proof sent over a link of 32 KiB/s takes about
    /// 19 s. A fixed 15 s request deadline cut it off on every archive
    /// (`Cancelled: Timeout expired`), and the proof was dropped; the
    /// deadline for its size lets it through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_storage_proof_reaches_an_archive_over_a_slow_uplink() {
        let (address, taken) = archive_behind_slow_link(32 << 10).await;
        let pool = quil_rpc::ArchiveEndpointPool::new(Duration::ZERO);
        pool.add(address).await;
        let bundle = storage_proof_bundle(1, &[(7, 1335, false, true)], 600_000);
        let started = std::time::Instant::now();
        let (archives, delivery) =
            submit_to_archives(&pool, Some(quil_p2p::generate_falcon_signing_key()), bundle).await;
        let secs = started.elapsed().as_secs_f64();
        assert_eq!(archives, 1);
        assert_eq!(
            delivery.accepted, 1,
            "a 600 KB storage epoch proof over a 32 KiB/s link reached no archive \
             after {secs:.1} s: {delivery:?}"
        );
        assert_eq!(taken.load(Ordering::SeqCst), 1);
        assert!(secs > 15.0, "the link was not slow: {secs:.1} s");
    }

    /// Four archives share an uplink too slow to carry a 200 KB storage epoch
    /// proof to all of them within its deadline at once (25 s against 21 s):
    /// every upload times out, and would at each identical resend. Sent to
    /// one after another, each upload has the link to itself, and all four
    /// take it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_resent_storage_proof_reaches_every_archive_over_a_link_too_slow_for_all_at_once() {
        let link = Link::default();
        let pool = quil_rpc::ArchiveEndpointPool::new(Duration::ZERO);
        let mut taken = Vec::new();
        for _ in 0..4 {
            let (address, archive_took) = archive_behind_link(link.clone(), 32 << 10).await;
            pool.add(address).await;
            taken.push(archive_took);
        }
        let key = quil_p2p::generate_falcon_signing_key();
        let bundle = storage_proof_bundle(1, &[(7, 1335, false, true)], 200 * 1024);
        let (_, first) = submit_to_archives(&pool, Some(key.clone()), bundle.clone()).await;
        assert_eq!(
            (first.accepted, first.retry),
            (0, 4),
            "the first send, to all at once, times out everywhere: {first:?}"
        );
        let (_, resent) = submit_to_archives_with(&pool, Some(key), bundle, true, None).await;
        assert_eq!(
            resent.accepted, 4,
            "the resend, to one after another, reaches every archive: {resent:?}"
        );
        // An upload that timed out may still land from the socket buffers, so
        // an archive may see it twice; its collector answers a duplicate as
        // delivered.
        for archive_took in taken {
            assert!(archive_took.load(Ordering::SeqCst) >= 1);
        }
    }

    /// A storage epoch proof that every archive failed to take for a reason
    /// unrelated to it (a timeout, a failed connection) is sent again; other
    /// messages, and a refusal of the proof for good, are not.
    #[test]
    fn a_storage_proof_is_sent_again_after_a_timeout_or_a_failed_connection() {
        use quil_rpc::archive_client::ArchiveClientError;
        let timeout = ArchiveClientError::Rpc(tonic::Status::cancelled("Timeout expired"));
        let unavailable = ArchiveClientError::Rpc(tonic::Status::unavailable("connection reset"));
        let invalid = ArchiveClientError::Rpc(tonic::Status::invalid_argument(
            "submit rejected: epoch 1335 has nothing to settle",
        ));
        assert!(asks_for_retry(&timeout, true));
        assert!(asks_for_retry(&unavailable, true));
        assert!(!asks_for_retry(&invalid, true));
        assert!(!asks_for_retry(&timeout, false), "other messages as before");
        assert!(!asks_for_retry(&unavailable, false));
        let full = ArchiveClientError::Rpc(tonic::Status::resource_exhausted("full"));
        assert!(asks_for_retry(&full, false) && asks_for_retry(&full, true));
    }

    /// A message any archive refused the connection for is sent again: it
    /// never reached the archive. A timeout or a reset may have landed, so
    /// a message other than a storage epoch proof is not.
    #[test]
    fn a_message_an_archive_refused_the_connection_for_is_sent_again() {
        use quil_rpc::archive_client::ArchiveClientError;
        let refused = ArchiveClientError::Rpc(tonic::Status::unavailable(
            "Connection refused (os error 111)",
        ));
        let retry = asks_for_retry(&refused, false);
        println!("REACH restart-gap refused connection retry {retry}");
        assert!(
            retry,
            "refused_retry: a header refused at connect is dropped"
        );
        let mut beneath = tonic::Status::unavailable("transport error");
        beneath.set_source(std::sync::Arc::new(Outer(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "tcp connect error",
        ))));
        assert!(asks_for_retry(&ArchiveClientError::Rpc(beneath), false));
        let reset = ArchiveClientError::Rpc(tonic::Status::unavailable("connection reset"));
        let timeout = ArchiveClientError::Rpc(tonic::Status::cancelled("Timeout expired"));
        assert!(!asks_for_retry(&reset, false) && !asks_for_retry(&timeout, false));
    }

    #[derive(Debug)]
    struct Outer(std::io::Error);
    impl std::fmt::Display for Outer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "transport error")
        }
    }
    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    /// The reason of a failed dial carries the time to the failure and the
    /// causes beneath the error, which "transport error" alone hides.
    #[test]
    fn a_failed_dial_names_its_time_and_its_cause() {
        let error = Outer(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset by peer",
        ));
        let reason = super::connect_failure(Duration::from_millis(10_004), &error);
        assert_eq!(
            reason,
            "connect failed after 10004 ms: transport error (connection reset by peer)"
        );
        let bare =
            super::connect_failure(Duration::from_millis(3), &std::io::Error::other("no route"));
        assert_eq!(bare, "connect failed after 3 ms: no route");
    }

    /// Over the real transport: an archive refusing connections leaves a
    /// storage epoch proof queued to retry, and any other message too: it
    /// never reached the archive.
    #[tokio::test]
    async fn an_unreachable_archive_queues_a_storage_proof_to_retry() {
        // A bound socket that never listens: a dial is refused, and no other
        // socket can take the port while the test dials it.
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = closed.local_addr().unwrap().to_string();
        let pool = quil_rpc::ArchiveEndpointPool::new(Duration::ZERO);
        pool.add(address).await;
        let key = quil_p2p::generate_falcon_signing_key();
        let proof = storage_proof_bundle(1, &[(7, 1335, false, true)], 64);
        let (_, delivery) = submit_to_archives(&pool, Some(key.clone()), proof).await;
        assert_eq!((delivery.accepted, delivery.retry), (0, 1), "{delivery:?}");
        let [refusal] = &delivery.refusals[..] else {
            panic!("one refusal per archive: {delivery:?}");
        };
        assert!(refusal.contains("connect failed after "), "{refusal}");
        assert!(refusal.contains(" ms: "), "{refusal}");
        assert!(
            refusal.to_lowercase().contains("refused"),
            "the cause beneath the transport error is named: {refusal}"
        );
        let header = crate::master_node::reward_proofs::prover_bundle(
            quil_execution::global_intrinsic::frame_header::FrameHeader::default()
                .to_canonical_bytes()
                .unwrap(),
        )
        .unwrap();
        let (_, delivery) = submit_to_archives(&pool, Some(key), header).await;
        println!("REACH restart-gap refused dial {delivery:?}");
        assert_eq!(
            (delivery.accepted, delivery.retry),
            (0, 1),
            "refused_retry: a header refused at connect is dropped: {delivery:?}"
        );
    }

    /// A storage epoch proof no archive took is sent again until one takes
    /// it, and holds no other queued message back meanwhile.
    #[tokio::test]
    async fn a_storage_proof_that_timed_out_is_sent_again_until_an_archive_takes_it() {
        let queue = Arc::new(SubmitRetryQueue::default());
        let proof = storage_proof_bundle(1, &[(7, 1335, false, true)], 64);
        queue.push(proof.clone());
        queue.push(b"other".to_vec());
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let log = sent.clone();
        let proof_sends = Arc::new(AtomicUsize::new(0));
        let submit = {
            let (proof, proof_sends) = (proof.clone(), proof_sends.clone());
            move |bytes: Vec<u8>| {
                log.lock().unwrap().push(bytes.clone());
                let timed_out = bytes == proof && proof_sends.fetch_add(1, Ordering::SeqCst) < 2;
                async move {
                    if timed_out {
                        Delivery {
                            retry: 1,
                            refusals: vec![
                                "…aB3cD9: submit rejected: Cancelled: Timeout expired".into()
                            ],
                            ..Default::default()
                        }
                    } else {
                        Delivery {
                            accepted: 1,
                            ..Default::default()
                        }
                    }
                }
            }
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            run_retries(queue.clone(), FAST, submit, || Some(0)),
        )
        .await
        .expect("the queue empties");
        assert_eq!(
            *sent.lock().unwrap(),
            vec![proof.clone(), b"other".to_vec(), proof.clone(), proof],
            "the proof is sent until taken, the other message in its first round"
        );
        assert_eq!(queue.len(), 0);
    }

    /// A storage epoch proof is sent again for as long as its window lasts,
    /// beyond the ten minutes other messages get, and given up as this
    /// node's GLOBAL frame reaches its window's end.
    #[tokio::test]
    async fn a_storage_proof_is_given_up_when_its_window_ends() {
        let queue = Arc::new(SubmitRetryQueue::default());
        let bundle = storage_proof_bundle(1, &[(7, 1335, false, true)], 64);
        let window_end = StorageProofSubmission::of(&bundle).unwrap().window_end;
        queue.push(bundle);
        let frame = Arc::new(std::sync::atomic::AtomicU64::new(window_end - 3));
        let sends = Arc::new(AtomicUsize::new(0));
        let submit = {
            let (frame, sends) = (frame.clone(), sends.clone());
            move |_bytes: Vec<u8>| {
                sends.fetch_add(1, Ordering::SeqCst);
                frame.fetch_add(1, Ordering::SeqCst);
                async {
                    Delivery {
                        retry: 1,
                        ..Default::default()
                    }
                }
            }
        };
        let no_time = RetryTiming {
            give_up: Duration::ZERO,
            proof_give_up: Duration::ZERO,
            ..FAST
        };
        let reader = frame.clone();
        tokio::time::timeout(
            Duration::from_secs(10),
            run_retries(queue.clone(), no_time, submit, move || {
                Some(reader.load(Ordering::SeqCst))
            }),
        )
        .await
        .expect("given up at the window's end");
        assert_eq!(
            sends.load(Ordering::SeqCst),
            3,
            "sent at each of the window's last three frames"
        );
        assert_eq!(queue.len(), 0);
    }

    /// A storage epoch proof's window ends where GLOBAL refuses it: a
    /// settlement's with its settlement window, a seal's as the epoch it
    /// seals begins (the same frame). Other bundles carry none.
    #[test]
    fn a_storage_proofs_window_ends_where_global_refuses_it() {
        use quil_execution::global_intrinsic::storage_seat::settlement_window;
        let settles = storage_proof_bundle(1, &[(7, 1335, false, true)], 8);
        let seals = storage_proof_bundle(1, &[(7, 1335, true, false)], 8);
        let end = settlement_window(1335).1;
        assert_eq!(
            StorageProofSubmission::of(&settles).unwrap().window_end,
            end
        );
        assert_eq!(
            StorageProofSubmission::of(&seals).unwrap().window_end,
            quil_types::consensus::epoch_start_frame(1337)
        );
        assert_eq!(end, quil_types::consensus::epoch_start_frame(1337));
        let both = storage_proof_bundle(1, &[(7, 1336, false, true), (8, 1335, true, true)], 8);
        assert_eq!(StorageProofSubmission::of(&both).unwrap().window_end, end);
        let header = crate::master_node::reward_proofs::prover_bundle(
            quil_execution::global_intrinsic::frame_header::FrameHeader::default()
                .to_canonical_bytes()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(StorageProofSubmission::of(&header), None);
        assert!(!super::carries_storage_proof(&header));
        assert!(super::carries_storage_proof(&settles));
    }

    /// A capacity message of `member` for `sector` and `epoch`, in its
    /// storage epoch proof envelope: a certificate if `proof`, else a
    /// precommit signed at `signed_at`.
    fn capacity_bundle(member: u8, sector: u8, epoch: u64, signed_at: u64, proof: bool) -> Vec<u8> {
        sized_capacity_bundle(member, sector, epoch, signed_at, if proof { 64 } else { 0 })
    }

    /// [`capacity_bundle`] with a proof of `proof_bytes` bytes: a precommit
    /// if none.
    fn sized_capacity_bundle(
        member: u8,
        sector: u8,
        epoch: u64,
        signed_at: u64,
        proof_bytes: usize,
    ) -> Vec<u8> {
        use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
        let proof = proof_bytes > 0;
        let message = CapacityMessage {
            member: [member; 32],
            epoch,
            certificate: quil_crypto::persistent_storage::Certificate {
                profile: quil_types::consensus::StorageSealProfile::Eleven,
                sector: [sector; 32],
                n: 32,
                columns: [0; 32],
                labels: [0; 32],
            },
            signed_at: if proof { 0 } else { signed_at },
            signature: if proof { Vec::new() } else { vec![1; 666] },
            proof: vec![0x5a; proof_bytes],
        };
        crate::master_node::reward_proofs::prover_bundle(message.envelope().to_canonical_bytes())
            .unwrap()
    }

    /// A capacity message's window ends where `check_capacity` refuses it
    /// as late, not where its envelope's seat would: a certificate for
    /// epoch E as epoch E + 3 begins (current > E + 2 refused), a precommit
    /// once it is more than 10 frames old or its epoch has ended, whichever
    /// comes first. The envelope's seat (epoch E - 2, sealing) ends at the
    /// start of epoch E.
    #[test]
    fn a_capacity_messages_window_ends_where_global_refuses_it() {
        use quil_types::consensus::epoch_start_frame;
        let window_end = |bundle: &[u8]| StorageProofSubmission::of(bundle).unwrap().window_end;
        let certificate = capacity_bundle(1, 3, 1500, 0, true);
        eprintln!(
            "REACH capacity-window certificate={}",
            window_end(&certificate)
        );
        assert_eq!(
            window_end(&certificate),
            epoch_start_frame(1503),
            "capacity_window: a certificate's window is not GLOBAL's"
        );
        let early = epoch_start_frame(1499) + 20;
        assert_eq!(
            window_end(&capacity_bundle(1, 3, 1500, early, false)),
            early + 11,
            "capacity_window: a precommit's window is not its freshness"
        );
        let late = epoch_start_frame(1501) - 3;
        assert_eq!(
            window_end(&capacity_bundle(1, 3, 1500, late, false)),
            epoch_start_frame(1501),
            "capacity_window: a precommit's window outlasts its epoch"
        );
    }

    /// A capacity certificate handed over after its envelope's seal epoch
    /// began goes to the archives while GLOBAL still takes it; one handed
    /// over once GLOBAL refuses it does not, and counts undelivered.
    #[tokio::test]
    async fn a_capacity_certificate_goes_until_global_refuses_it() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        use quil_types::store::ClockStore;
        let (address, seen) = full_archive().await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let deadline = quil_types::consensus::epoch_start_frame(1503);
        eprintln!("REACH capacity-window publish at={deadline}");
        let clock_store = quil_store::testing::InMemoryClockStore::new();
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: deadline,
                ..Default::default()
            }),
            ..Default::default()
        };
        let txn = clock_store.new_transaction(false).unwrap();
        clock_store
            .put_global_clock_frame(&frame, txn.as_ref())
            .unwrap();
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(clock_store),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let refused = capacity_bundle(1, 3, 1500, 0, true);
        let _ = transport.publish_prover_bundle(refused).await;
        assert_eq!(
            seen.load(Ordering::SeqCst),
            0,
            "a certificate GLOBAL refuses went"
        );
        assert_eq!(
            transport.retry_queue.undelivered_in(deadline),
            1,
            "capacity_window: a refused certificate not counted at GLOBAL's deadline"
        );
        let taken = capacity_bundle(1, 4, 1501, 0, true);
        let _ = transport.publish_prover_bundle(taken).await;
        let sends = seen.load(Ordering::SeqCst);
        eprintln!("REACH capacity-window publish sends={sends}");
        assert_eq!(
            sends, 1,
            "capacity_window: a certificate GLOBAL still takes was not sent"
        );
    }

    /// Capacity messages stay out of the retry queue: the engine sends them
    /// again itself. Queued, every sector's message for one epoch shared
    /// its envelope's seat, so one replaced or held back another.
    #[test]
    fn capacity_messages_stay_out_of_the_retry_queue() {
        let queue = SubmitRetryQueue::default();
        let first = capacity_bundle(1, 3, 1500, 0, true);
        let second = capacity_bundle(1, 4, 1500, 0, true);
        let precommit = capacity_bundle(1, 5, 1500, 7, false);
        queue.push(first);
        eprintln!("REACH capacity-window queue holds {}", queue.len());
        let second_proof = StorageProofSubmission::of(&second).unwrap();
        assert!(
            !queue.holds(&second_proof),
            "capacity_queued: another sector's queued certificate holds this one back"
        );
        queue.push(second);
        queue.push(precommit);
        assert_eq!(
            queue.len(),
            0,
            "capacity_queued: the retry queue holds capacity messages"
        );
    }

    /// A full burst of certificates every archive refuses (36 in an hour,
    /// 29 MB, 2026-11-22) leaves every seat proof a retry queue near its
    /// byte cap holds: the certificates are not queued.
    #[tokio::test]
    async fn seat_proofs_in_a_full_retry_queue_outlast_a_burst_of_certificates() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let (address, _seen) = full_archive().await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let held = |queue: &SubmitRetryQueue| {
            let pending = queue.pending.lock().unwrap();
            let bytes: usize = pending.iter().map(|queued| queued.bytes.len()).sum();
            (pending.len(), bytes)
        };
        for shard in 0..24u8 {
            let proof = storage_proof_bundle(1, &[(shard, 1500, false, true)], 1 << 20);
            transport.retry_queue.push(proof);
        }
        let before = held(transport.retry_queue.as_ref());
        assert_eq!(before.0, 24, "premise: every seat proof queued");
        let mut burst = 0;
        for sector in 0..36u8 {
            let certificate = sized_capacity_bundle(sector, sector, 1500, 0, 800 << 10);
            burst += certificate.len();
            let _ = transport.publish_prover_bundle(certificate).await;
        }
        assert!(
            before.1 + burst > super::RETRY_MAX_BYTES,
            "premise: queued, the burst overflows the queue's bytes"
        );
        let after = held(transport.retry_queue.as_ref());
        eprintln!("REACH capacity-burst burst={burst} before={before:?} after={after:?}");
        assert_eq!(
            after, before,
            "capacity_queued: a burst of certificates changed the queued seat proofs"
        );
    }

    /// An archive refusing a proof for room rests only that proof's share:
    /// a precommit refused rests no seat proof, though its window ends
    /// first, and a seat proof refused rests no certificate, whose window
    /// ends after every seat proof's. Archives hold capacity messages in
    /// shares of their own.
    #[test]
    fn a_room_refusal_rests_only_its_share() {
        use quil_types::consensus::epoch_start_frame;
        let of = |bundle: Vec<u8>| StorageProofSubmission::of(&bundle).unwrap();
        let precommit = of(capacity_bundle(
            1,
            3,
            1500,
            epoch_start_frame(1499) + 20,
            false,
        ));
        let seat = of(storage_proof_bundle(1, &[(7, 1500, false, true)], 64));
        let certificate = of(capacity_bundle(1, 4, 1500, 0, true));
        assert!(
            precommit.window_end < seat.window_end && seat.window_end < certificate.window_end,
            "premise: the precommit is due first, the certificate last"
        );
        let now = Instant::now();
        let rested = |rests: &ArchiveRests, proof: &StorageProofSubmission| {
            rests
                .rests("a", proof.kind.share(), proof.window_end, now)
                .is_some()
        };
        let refused = |proof: &StorageProofSubmission| {
            let rests = ArchiveRests::default();
            let share = proof.kind.share();
            rests.refused_room("a", share, proof.window_end, now, Duration::from_secs(60));
            rests
        };
        let after_precommit = refused(&precommit);
        let after_seat = refused(&seat);
        eprintln!(
            "REACH capacity-rest seat_after_precommit={} certificate_after_seat={}",
            rested(&after_precommit, &seat),
            rested(&after_seat, &certificate)
        );
        assert!(
            !rested(&after_precommit, &seat),
            "capacity_rest: a precommit refused for room rests seat proofs"
        );
        assert!(
            !rested(&after_seat, &certificate),
            "capacity_rest: a seat proof refused for room rests certificates"
        );
        assert!(
            rested(&after_precommit, &certificate) && rested(&after_seat, &seat),
            "a refusal for room rests its own share's proofs due no sooner"
        );
    }

    /// Capacity messages are summarized apart from seat proofs, per kind and
    /// epoch: a certificate for epoch E, whose window ends with that of a
    /// seat proof settling E + 1, stays out of that proof's line, and an
    /// epoch's precommits, each fresh only briefly, share one line.
    #[test]
    fn capacity_messages_are_summarized_apart_from_seat_proofs() {
        use quil_types::consensus::epoch_start_frame;
        #[derive(Clone)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured: Arc<std::sync::Mutex<Vec<u8>>> = Default::default();
        let writer = Lines(captured.clone());
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let of = |bundle: Vec<u8>| StorageProofSubmission::of(&bundle).unwrap();
        let seat = of(storage_proof_bundle(1, &[(7, 1501, false, true)], 64));
        let certificate = of(capacity_bundle(1, 4, 1500, 0, true));
        assert_eq!(
            seat.window_end, certificate.window_end,
            "premise: one window end"
        );
        let precommits = [20, 40].map(|at| {
            of(capacity_bundle(
                1,
                5,
                1500,
                epoch_start_frame(1500) + at,
                false,
            ))
        });
        let queue = SubmitRetryQueue::default();
        for proof in [&seat, &certificate, &precommits[0], &precommits[1]] {
            queue.tally_of(proof, |t| t.published += 1);
        }
        queue.report_windows(Some(certificate.window_end));
        let text = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        let lines =
            |what: &str| -> Vec<&str> { text.lines().filter(|line| line.contains(what)).collect() };
        let seats = lines("storage epoch proofs of a window that ended");
        let capacity = lines("capacity messages of an epoch whose window ended");
        eprintln!(
            "REACH capacity-tally seat_lines={} capacity_lines={}",
            seats.len(),
            capacity.len()
        );
        assert!(
            seats.len() == 1 && seats[0].contains("epoch=1501") && seats[0].contains("published=1"),
            "capacity_tally: seat proof lines {seats:?}"
        );
        let named = |kind: &str, published: &str| {
            capacity.iter().any(|line| {
                line.contains(kind) && line.contains("epoch=1500") && line.contains(published)
            })
        };
        assert!(
            capacity.len() == 2
                && named("capacity certificate", "published=1")
                && named("capacity precommit", "published=2"),
            "capacity_tally: capacity lines {capacity:?}"
        );
    }

    /// A capacity message no archive took at any send of its window warns
    /// in its epoch's line, though none was handed over late; one an
    /// archive took logs info. Until 2026-12-22 both logged info.
    #[test]
    fn a_capacity_message_no_archive_took_warns_in_its_window_line() {
        use quil_types::consensus::epoch_start_frame;
        let logs = Logs::capture();
        let of = |bundle: Vec<u8>| StorageProofSubmission::of(&bundle).unwrap();
        let certificate = of(capacity_bundle(1, 4, 1500, 0, true));
        let precommit = of(capacity_bundle(
            1,
            5,
            1500,
            epoch_start_frame(1500) + 20,
            false,
        ));
        let refused = Delivery {
            retry: 1,
            refusals: vec!["archive-a: rank buffer full".to_string()],
            ..Default::default()
        };
        let taken = Delivery {
            accepted: 1,
            ..Default::default()
        };
        let queue = SubmitRetryQueue::default();
        queue.tally_of(&certificate, |t| {
            for sends in 1..=2 {
                t.published += 1;
                t.count_send(sends, false, 64, &refused);
                t.refused += 1;
            }
        });
        queue.tally_of(&precommit, |t| {
            t.published += 1;
            t.count_send(1, true, 64, &taken);
            t.accepted += 1;
        });
        queue.report_windows(Some(certificate.window_end.max(precommit.window_end)));
        let untaken = logs.lines("capacity certificate");
        let taken = logs.lines("capacity precommit");
        eprintln!(
            "REACH capacity-untaken untaken_lines={} taken_lines={}",
            untaken.len(),
            taken.len()
        );
        assert!(
            untaken.len() == 1
                && untaken[0].contains(" WARN ")
                && ["sent=2", "accepted=0", "refused=2", "undelivered=0"]
                    .iter()
                    .all(|field| untaken[0].contains(field))
                && untaken[0].contains("rank buffer full"),
            "CAPACITY-UNTAKEN: a capacity message no send of which an archive took is not warned: \
             {untaken:?}"
        );
        assert!(
            taken.len() == 1 && taken[0].contains(" INFO ") && taken[0].contains("accepted=1"),
            "capacity_untaken: a capacity message an archive took warns: {taken:?}"
        );
    }

    /// Handovers count per digest, repeats included, and the count holds
    /// at most `HANDOVERS_HELD` digests, forgetting ended windows first.
    #[test]
    fn handovers_count_repeats_and_stay_bounded() {
        let queue = SubmitRetryQueue::default();
        assert_eq!(queue.handed_over("a", 100, Some(10)), 1);
        assert_eq!(queue.handed_over("a", 100, Some(11)), 2);
        for i in 1..super::HANDOVERS_HELD {
            queue.handed_over(&format!("ended{i}"), 50, Some(10));
        }
        assert_eq!(
            queue.handed_over("a", 100, Some(60)),
            3,
            "a repeat is counted"
        );
        assert_eq!(queue.handed_over("b", 100, Some(60)), 1);
        let held = queue.handovers.lock().unwrap().len();
        eprintln!("REACH handovers held={held}");
        assert_eq!(held, 2, "handover_bound: ended windows were not forgotten");
        for i in 0..2 * super::HANDOVERS_HELD {
            queue.handed_over(&format!("live{i}"), 1000, Some(60));
        }
        let held = queue.handovers.lock().unwrap().len();
        assert!(
            held <= super::HANDOVERS_HELD,
            "handover_bound: {held} digests held"
        );
    }

    /// An archive's peer listener whose collector is full: it refuses every
    /// submission for now. Returns its address and the submissions it saw.
    async fn full_archive() -> (String, Arc<AtomicUsize>) {
        let seen = Arc::new(AtomicUsize::new(0));
        let handler: quil_rpc::SubmitHandler = {
            let seen = seen.clone();
            Arc::new(move |_request| {
                seen.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Err(quil_rpc::SubmitRefusal::retry_later(
                        "message collector rejected: rank buffer full",
                    ))
                })
            })
        };
        (archive_answering(handler).await, seen)
    }

    /// An archive's peer listener answering each submission with `handler`.
    /// Returns its address.
    async fn archive_answering(handler: quil_rpc::SubmitHandler) -> String {
        use quil_types::proto::global::global_service_server::GlobalServiceServer;
        use quil_types::proto::global::GlobalFrame;
        use tokio::net::TcpListener;
        struct NoFrames;
        impl quil_rpc::FrameLookup for NoFrames {
            fn get_latest_frame(&self) -> Result<GlobalFrame, String> {
                Err("no frames".into())
            }
            fn get_frame(&self, _frame_number: u64) -> Result<GlobalFrame, String> {
                Err("no frames".into())
            }
        }
        let server_key = quil_p2p::generate_falcon_signing_key();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (streams_tx, streams) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (key, streams_tx) = (server_key.clone(), streams_tx.clone());
                tokio::spawn(async move {
                    if let Ok(stream) =
                        quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &key).await
                    {
                        let _ = streams_tx.send(Ok::<_, std::io::Error>(stream));
                    }
                });
            }
        });
        let incoming = futures::stream::unfold(streams, |mut streams| async move {
            streams.recv().await.map(|stream| (stream, streams))
        });
        let service = GlobalServiceServer::new(
            quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames)).with_submit_handler(handler),
        )
        .max_decoding_message_size(64 << 20);
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(incoming),
        );
        address
    }

    /// A worker's next part for a seat the retry queue holds, sent while
    /// every archive is full, takes the queued copy's place and goes at the
    /// queue's next round: the archives see one send of the seat, not that
    /// and another at once. Another seat's proof due no sooner is queued
    /// unsent while the archive rests; one due sooner goes at once.
    #[tokio::test]
    async fn a_seat_sent_again_while_queued_goes_at_the_queues_round() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let (address, seen) = full_archive().await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let first = transport
            .publish_prover_bundle(storage_proof_bundle(1, &[(7, 1335, false, true)], 64))
            .await;
        assert!(first.is_err(), "every archive refused it: {first:?}");
        assert_eq!(seen.load(Ordering::SeqCst), 1);
        assert_eq!(transport.retry_queue.len(), 1, "queued");
        let _ = transport
            .publish_prover_bundle(storage_proof_bundle(1, &[(7, 1335, false, true)], 65))
            .await;
        let sends = seen.load(Ordering::SeqCst);
        eprintln!("REACH seal-resend fold sends={sends}");
        assert_eq!(
            sends, 1,
            "seal-resend fold: the seat's next part went to the archives at once beside its queued copy"
        );
        assert_eq!(transport.retry_queue.len(), 1, "one copy queued");
        assert_eq!(
            sent_counts(&transport, "storage epoch proof"),
            SendCounts {
                attempted: 2,
                queued: 1,
                folded: 1,
                ..SendCounts::default()
            },
            "folded_count: a proof taking its queued copy's place"
        );
        let _ = transport
            .publish_prover_bundle(storage_proof_bundle(1, &[(8, 1335, false, true)], 64))
            .await;
        let sends = seen.load(Ordering::SeqCst);
        eprintln!("REACH room-rest publish sends={sends}");
        assert_eq!(
            sends, 1,
            "room_rest: a proof due no sooner went to the archive resting after a refusal for room"
        );
        assert_eq!(transport.retry_queue.len(), 2, "queued unsent");
        let _ = transport
            .publish_prover_bundle(storage_proof_bundle(1, &[(9, 1334, false, true)], 64))
            .await;
        assert_eq!(
            seen.load(Ordering::SeqCst),
            2,
            "a proof due sooner goes at once"
        );
    }

    /// A hinted rest lasts until the archive's share frees room, never past
    /// the proof's window less the margin nor [`ROOM_HINT_MOST`], and never
    /// under the floor; with no hint or no window known it is the floor.
    #[test]
    fn a_room_hint_rests_within_the_window_and_floor() {
        let floor = RETRY_TIMING.room_rest;
        let secs = Duration::from_secs;
        let cases = [
            ("ROOM-HINT-HINT", Some(secs(60)), Some(secs(600)), secs(60)),
            ("ROOM-HINT-CLAMP", Some(secs(60)), Some(secs(30)), secs(30)),
            (
                "ROOM-HINT-CLAMP-UNDER-FLOOR",
                Some(secs(60)),
                Some(secs(5)),
                floor,
            ),
            (
                "ROOM-HINT-HINT-UNDER-FLOOR",
                Some(secs(3)),
                Some(secs(600)),
                floor,
            ),
            (
                "ROOM-HINT-CAP",
                Some(secs(3600)),
                Some(secs(7200)),
                ROOM_HINT_MOST,
            ),
            ("ROOM-HINT-ABSENT", None, Some(secs(600)), floor),
            ("ROOM-HINT-NO-WINDOW", Some(secs(60)), None, floor),
        ];
        let rests: Vec<(&str, Duration)> = cases
            .iter()
            .map(|(name, hint, left, _)| (*name, hinted_rest(floor, *hint, *left)))
            .collect();
        eprintln!("REACH room-hint pure rests={rests:?}");
        for ((name, hint, left, want), (_, rest)) in cases.iter().zip(&rests) {
            assert_eq!(
                rest, want,
                "{name}: hint {hint:?}, {left:?} of the window left"
            );
        }
    }

    /// The rest an archive refusing a storage epoch proof for room over the
    /// wire sets, the refusal telling `retry_after` and this node at
    /// `frame`, the proof's window ending at frame 1,000. Returns the rest
    /// as read before the send and the time the send took.
    async fn wire_rest(
        retry_after: Option<Duration>,
        frame: Option<u64>,
    ) -> (Option<Duration>, Duration) {
        const WINDOW_END: u64 = 1_000;
        let handler: quil_rpc::SubmitHandler = Arc::new(move |_request| {
            Box::pin(async move {
                let mut refusal = quil_rpc::SubmitRefusal::retry_later(
                    "rank buffer full: active provers' storage epoch proof share",
                );
                refusal.retry_after = retry_after;
                Err(refusal)
            })
        });
        let address = archive_answering(handler).await;
        let pool = quil_rpc::ArchiveEndpointPool::new(Duration::ZERO);
        pool.add(address.clone()).await;
        let rests = ArchiveRests::default();
        let resting = Resting::new(&rests, Share::Seats, WINDOW_END, frame);
        let before = Instant::now();
        let (_, delivery) = submit_to_archives_with(
            &pool,
            Some(quil_p2p::generate_falcon_signing_key()),
            storage_proof_bundle(1, &[(8, 1335, false, true)], 64),
            true,
            Some(resting),
        )
        .await;
        let took = before.elapsed();
        assert_eq!(
            delivery.room, 1,
            "premise: the archive refused for room: {delivery:?}"
        );
        (
            rests.rests(&address, Share::Seats, WINDOW_END, before),
            took,
        )
    }

    /// An archive's hint, sent beside its refusal, rests the proof until
    /// then, within the proof's window; an archive of a release sending no
    /// hint rests it the 12-15 s it did before, as does a hint with no
    /// frame known.
    #[tokio::test]
    async fn a_hint_over_the_wire_rests_the_proof_until_room() {
        let floor = RETRY_TIMING.room_rest;
        let hint = Duration::from_secs(60);
        let frame_ms = quil_types::consensus::ideal_frame_time_ms();
        // Three frames left past the margin: under the hint.
        let near = 1_000 - ROOM_HINT_MARGIN_FRAMES - 3;
        let clamp = Duration::from_millis(3 * frame_ms).max(floor);
        assert!(clamp < hint, "premise: the window ends before the hint");
        let cases = [
            ("WIRE-HINT", Some(hint), Some(500), hint),
            ("WIRE-CLAMP", Some(hint), Some(near), clamp),
            ("WIRE-ABSENT", None, Some(500), floor),
            ("WIRE-NO-WINDOW", Some(hint), None, floor),
        ];
        for (tag, retry_after, frame, want) in cases {
            let (rest, took) = wire_rest(retry_after, frame).await;
            eprintln!("REACH room-hint wire {tag} rest={rest:?} took={took:?}");
            let rest = rest.unwrap_or_default();
            // Jitter adds up to a quarter of the floor; the send's own time
            // passes between the read's start and the rest's.
            let most = want + floor / 4 + took;
            assert!(
                rest >= want && rest <= most,
                "{tag}: rested {rest:?}, want {want:?} to {most:?}"
            );
        }
    }

    /// Two proofs one archive refused for room, each told the archive's
    /// hint: the one whose window ends sooner rests until its window less
    /// the margin and is sent again then, while the one due later still
    /// rests the hint, in either order of their refusals. One rest an
    /// archive, the longer of the two for the sooner window, rested the
    /// sooner proof past its window's margin.
    #[tokio::test]
    async fn a_proof_due_sooner_keeps_its_own_rest_beside_one_due_later() {
        const FRAME: u64 = 1_000;
        let floor = RETRY_TIMING.room_rest;
        let hint = Duration::from_secs(120);
        let frame_ms = quil_types::consensus::ideal_frame_time_ms();
        // Three frames left past the margin for the sooner, many for the later.
        let (sooner, later) = (FRAME + ROOM_HINT_MARGIN_FRAMES + 3, FRAME + 1_000);
        let clamp = Duration::from_millis(3 * frame_ms).max(floor);
        assert!(
            clamp + floor / 4 < hint,
            "premise: the sooner window ends before the hint"
        );
        let handler: quil_rpc::SubmitHandler = Arc::new(move |_request| {
            Box::pin(async move {
                let mut refusal = quil_rpc::SubmitRefusal::retry_later(
                    "rank buffer full: active provers' storage epoch proof share",
                );
                refusal.retry_after = Some(hint);
                Err(refusal)
            })
        });
        let address = archive_answering(handler).await;
        let pool = quil_rpc::ArchiveEndpointPool::new(Duration::ZERO);
        pool.add(address.clone()).await;
        let rests = ArchiveRests::default();
        let before = Instant::now();
        // The later proof first: resting it rests no proof due sooner.
        for (seat, window_end) in [(8, later), (9, sooner)] {
            let resting = Resting::new(&rests, Share::Seats, window_end, Some(FRAME));
            let (_, delivery) = submit_to_archives_with(
                &pool,
                Some(quil_p2p::generate_falcon_signing_key()),
                storage_proof_bundle(1, &[(seat, 1335, false, true)], 64),
                true,
                Some(resting),
            )
            .await;
            assert_eq!(
                delivery.room, 1,
                "premise: the archive refused the proof due at {window_end} for room: {delivery:?}"
            );
        }
        let took = before.elapsed();
        // The sooner proof's rest has ended, its jitter and the sends' time
        // included.
        let ended = before + clamp + floor / 4 + took;
        let rested = (
            rests.rests(&address, Share::Seats, sooner, ended),
            rests.rests(&address, Share::Seats, later, ended),
        );
        // Refused in the other order, as sends started together are.
        let swapped = ArchiveRests::default();
        let now = Instant::now();
        swapped.refused_room("a", Share::Seats, sooner, now, clamp);
        swapped.refused_room("a", Share::Seats, later, now, hint);
        let swapped = swapped.rests("a", Share::Seats, sooner, now + clamp);
        eprintln!(
            "REACH room-hint two-windows clamp={clamp:?} took={took:?} rested={rested:?} swapped={swapped:?}"
        );
        assert!(
            rested.1.is_some(),
            "TWO-WINDOWS-LATER: the proof due later rests the archive's hint: {rested:?}"
        );
        assert_eq!(
            (rested.0, swapped),
            (None, None),
            "TWO-WINDOWS-SOONER: the proof due sooner rested past its window less the margin"
        );
    }

    /// The longest rest a hint makes, its jitter at its most, ends before
    /// an archive stops keeping room for the proof it refused
    /// ([`SEAL_WAIT_STALE`]), and an archive's longest hint is rested in
    /// full. A rest as long as the wait, plus jitter, lost the room kept for
    /// it.
    #[test]
    fn the_longest_hinted_rest_ends_before_kept_room_frees() {
        let floor = RETRY_TIMING.room_rest;
        let hour = Duration::from_secs(3600);
        let longest = room_rest(floor, Some(hour), Some(2 * hour), |most| most);
        let archive_most = quil_engine::message_collector::SEAL_ROOM_HINT_MOST;
        let asked = room_rest(floor, Some(archive_most), Some(2 * hour), |most| most);
        eprintln!(
            "REACH room-hint stale longest={longest:?} asked={asked:?} stale={SEAL_WAIT_STALE:?}"
        );
        assert!(
            longest < SEAL_WAIT_STALE,
            "ROOM-REST-STALE: the longest rest {longest:?} outlives kept room ({SEAL_WAIT_STALE:?})"
        );
        assert!(
            asked >= archive_most && ROOM_HINT_MOST >= archive_most,
            "ROOM-REST-ARCHIVE-CAP: an archive's longest hint {archive_most:?} rested {asked:?}"
        );
    }

    /// An archive refusing a proof for room rests: proofs whose window ends
    /// no sooner skip it until the rest ends, a proof due sooner does not,
    /// and the skipped send counts as a refusal for room, not a send.
    #[tokio::test]
    async fn an_archive_refusing_for_room_rests() {
        let rests = ArchiveRests::default();
        let calls = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = calls.clone();
        let submit = move |addr: String, _bytes: Vec<u8>| {
            log.lock().unwrap().push(addr.clone());
            async move {
                if addr.contains("full") {
                    Err((
                        addr,
                        "message collector rejected: rank buffer full".to_string(),
                        true,
                    ))
                } else {
                    Ok(addr)
                }
            }
        };
        let archives = vec!["full".to_string(), "taking".to_string()];
        let resting = |window_end| {
            Some(Resting {
                rests: &rests,
                share: Share::Seats,
                window_end,
                rest: Duration::from_secs(60),
                time_left: None,
            })
        };
        let first = fan_out_resting(
            archives.clone(),
            vec![1],
            submit.clone(),
            true,
            resting(100),
        )
        .await;
        assert_eq!((first.accepted, first.room, first.rested), (1, 1, 0));
        let later = fan_out_resting(
            archives.clone(),
            vec![1],
            submit.clone(),
            true,
            resting(100),
        )
        .await;
        let full_sends = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|addr| addr.contains("full"))
            .count();
        eprintln!("REACH room-rest fan-out full_sends={full_sends}");
        assert_eq!(
            full_sends, 1,
            "room_rest: the archive refusing for room was sent the next proof due no sooner"
        );
        assert_eq!(
            (later.accepted, later.retry, later.room, later.rested),
            (1, 1, 1, 1)
        );
        assert!(!later.unsent(), "the taking archive was sent to");
        assert!(
            later.refusals[0].contains("resting"),
            "{:?}",
            later.refusals
        );
        let sooner = fan_out_resting(archives, vec![1], submit, true, resting(99)).await;
        assert_eq!(
            sooner.rested, 0,
            "a proof due sooner goes to the resting archive"
        );
        assert_eq!(calls.lock().unwrap().len(), 5);
        // The rest ends at its time; each refused window rests its own, and
        // a proof due later the longest of those due no later.
        let now = Instant::now();
        rests.refused_room("a", Share::Seats, 200, now, Duration::from_secs(10));
        rests.refused_room("a", Share::Seats, 150, now, Duration::from_secs(5));
        assert_eq!(
            rests.rests("a", Share::Seats, 150, now),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            rests.rests("a", Share::Seats, 200, now),
            Some(Duration::from_secs(10))
        );
        assert_eq!(rests.rests("a", Share::Seats, 149, now), None);
        assert_eq!(
            rests.rests("a", Share::Seats, 200, now + Duration::from_secs(10)),
            None
        );
        assert_eq!(rests.rests("b", Share::Seats, 200, now), None);
    }

    /// Queued proofs sent again while the only archive refuses each for
    /// room: rounds every few milliseconds, against an archive rest far
    /// longer, reach the archive once, not once a round.
    #[tokio::test]
    async fn queued_proofs_reach_a_full_archive_once_a_rest() {
        let queue = Arc::new(SubmitRetryQueue::default());
        for seat in 1..=3 {
            queue.push(storage_proof_bundle(1, &[(seat, 1335, false, true)], 64));
        }
        let sends = Arc::new(AtomicUsize::new(0));
        let rounds = Arc::new(AtomicUsize::new(0));
        let (counted, queue_in) = (sends.clone(), queue.clone());
        let rounds_in = rounds.clone();
        let task = tokio::spawn(run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                let (counted, queue_in) = (counted.clone(), queue_in.clone());
                rounds_in.fetch_add(1, Ordering::SeqCst);
                let window_end = StorageProofSubmission::of(&bytes).unwrap().window_end;
                async move {
                    let submit = move |addr: String, _bytes: Vec<u8>| {
                        counted.fetch_add(1, Ordering::SeqCst);
                        async move {
                            Err((
                                addr,
                                "message collector rejected: rank buffer full".to_string(),
                                true,
                            ))
                        }
                    };
                    let resting = Resting {
                        rests: &queue_in.rests,
                        share: Share::Seats,
                        window_end,
                        rest: FAST.room_rest,
                        time_left: None,
                    };
                    fan_out_resting(vec!["full".into()], bytes, submit, true, Some(resting)).await
                }
            },
            || None,
        ));
        while rounds.load(Ordering::SeqCst) < 30 {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        task.abort();
        let sends = sends.load(Ordering::SeqCst);
        eprintln!("REACH room-rest rounds sends={sends}");
        assert_eq!(
            sends, 1,
            "room_rest: queued proofs went to the resting archive at each round"
        );
        assert_eq!(queue.len(), 3, "all still queued");
    }

    /// An archive refusing a proof for room rests over half the slowest
    /// GLOBAL frame (11.5 s) at mainnet's pace (`RETRY_TIMING.room_rest`,
    /// 12 s), and jitter adds up to a quarter: it ends within the fastest
    /// frame (18.5 s).
    #[tokio::test]
    async fn a_room_rest_ends_within_a_frame() {
        let rests = ArchiveRests::default();
        let submit = |addr: String, _bytes: Vec<u8>| async move {
            Err((
                addr,
                "message collector rejected: rank buffer full".to_string(),
                true,
            ))
        };
        let archives: Vec<String> = (0..8).map(|n| format!("full-{n}")).collect();
        let resting = Resting {
            rests: &rests,
            share: Share::Seats,
            window_end: 100,
            rest: RETRY_TIMING.room_rest,
            time_left: None,
        };
        let before = Instant::now();
        let delivery =
            fan_out_resting(archives.clone(), vec![1], submit, true, Some(resting)).await;
        let sent = before.elapsed();
        assert_eq!(delivery.room, 8, "each archive refused for room");
        let lefts: Vec<Duration> = archives
            .iter()
            .map(|addr| {
                rests
                    .rests(addr, Share::Seats, 100, before)
                    .expect("each archive rests")
            })
            .collect();
        eprintln!("REACH room rest lengths={lefts:?}");
        let most = Duration::from_secs(15) + sent;
        assert!(
            lefts.iter().all(|left| *left >= LEAST_ROOM_REST),
            "room_rest_short: a rest shorter than half the slowest GLOBAL frame: {lefts:?}"
        );
        assert!(
            lefts
                .iter()
                .all(|left| *left <= most && *left < MAINNET_FRAME),
            "room_rest_long: a rest past the GLOBAL frame that frees the room: {lefts:?}"
        );
    }

    /// A queued proof refused for room by the only archive goes to it
    /// again once the archive's rest ends, and is delivered then, not
    /// before.
    #[tokio::test]
    async fn a_queued_proof_goes_again_once_its_rest_ends() {
        let timing = RetryTiming {
            room_rest: Duration::from_millis(50),
            ..FAST
        };
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(storage_proof_bundle(1, &[(1, 1335, false, true)], 64));
        let sends = Arc::new(std::sync::Mutex::new(Vec::<Instant>::new()));
        let rounds = Arc::new(std::sync::Mutex::new(Vec::<Instant>::new()));
        let (sends_in, rounds_in, queue_in) = (sends.clone(), rounds.clone(), queue.clone());
        let task = tokio::spawn(run_retries(
            queue.clone(),
            timing,
            move |bytes| {
                let (sends_in, queue_in) = (sends_in.clone(), queue_in.clone());
                rounds_in.lock().unwrap().push(Instant::now());
                let window_end = StorageProofSubmission::of(&bytes).unwrap().window_end;
                async move {
                    let submit = move |addr: String, _bytes: Vec<u8>| {
                        let first = {
                            let mut sends = sends_in.lock().unwrap();
                            sends.push(Instant::now());
                            sends.len() == 1
                        };
                        async move {
                            if first {
                                Err((
                                    addr,
                                    "message collector rejected: rank buffer full".to_string(),
                                    true,
                                ))
                            } else {
                                Ok(addr)
                            }
                        }
                    };
                    let resting = Resting {
                        rests: &queue_in.rests,
                        share: Share::Seats,
                        window_end,
                        rest: timing.room_rest,
                        time_left: None,
                    };
                    fan_out_resting(vec!["full".into()], bytes, submit, true, Some(resting)).await
                }
            },
            || None,
        ));
        // Progress: the proof delivered, or 20 rounds after the longest
        // rest (with jitter) ended.
        let longest = timing.room_rest + timing.room_rest / 2;
        let rounds_past_rest = || {
            let first = sends.lock().unwrap().first().copied();
            first.map_or(0, |first| {
                let rounds = rounds.lock().unwrap();
                rounds.iter().filter(|at| **at > first + longest).count()
            })
        };
        let guard = Instant::now();
        while queue.len() > 0
            && rounds_past_rest() < 20
            && guard.elapsed() < Duration::from_secs(30)
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        task.abort();
        let sends = sends.lock().unwrap().clone();
        let rounds = rounds.lock().unwrap().len();
        eprintln!("REACH rest end sends={} rounds={rounds}", sends.len());
        assert_eq!(
            sends.len(),
            2,
            "rest_ends: the queued proof did not go again once its rest ended ({rounds} rounds)"
        );
        assert!(
            sends[1] - sends[0] >= timing.room_rest,
            "sent again before its rest ended"
        );
        assert_eq!(queue.len(), 0, "delivered once sent again");
    }

    /// A proof the only archive refused for room, its share full until the
    /// next GLOBAL frame frees room, goes to it again in that frame and is
    /// taken before its window ends a frame later (mainnet's timing, ten
    /// times faster). An archive resting two frames or more was sent it
    /// again only once its window had ended.
    #[tokio::test]
    async fn a_room_refused_proof_is_taken_in_the_frame_freeing_room() {
        const BY: u32 = 10;
        let timing = scaled(RETRY_TIMING, BY);
        let frame_len = MAINNET_FRAME / BY;
        let queue = Arc::new(SubmitRetryQueue::default());
        let bundle = storage_proof_bundle(1, &[(1, 1335, false, true)], 64);
        let window_end = StorageProofSubmission::of(&bundle).unwrap().window_end;
        // Frame window_end - 2 begins now: the archive frees room as the
        // next begins, and the window ends as the one after begins.
        let start = Instant::now();
        let frame_at = move |at: Instant| {
            let frames = (at - start).as_nanos() / frame_len.as_nanos();
            window_end - 2 + u64::try_from(frames).unwrap()
        };
        let sends = Arc::new(std::sync::Mutex::new(Vec::<(u64, bool)>::new()));
        let archive = {
            let sends = sends.clone();
            move |addr: String, _bytes: Vec<u8>| {
                let frame = frame_at(Instant::now());
                let taken = frame >= window_end - 1;
                sends.lock().unwrap().push((frame, taken));
                async move {
                    if taken {
                        Ok(addr)
                    } else {
                        Err((
                            addr,
                            "message collector rejected: rank buffer full".to_string(),
                            true,
                        ))
                    }
                }
            }
        };
        // Handed over: refused for room, so queued.
        let resting = Resting {
            rests: &queue.rests,
            share: Share::Seats,
            window_end,
            rest: timing.room_rest,
            time_left: None,
        };
        let first = fan_out_resting(
            vec!["full".into()],
            bundle.clone(),
            archive.clone(),
            false,
            Some(resting),
        )
        .await;
        assert_eq!(first.room, 1, "premise: the archive refused for room");
        assert!(
            queue
                .rests
                .rests("full", Share::Seats, window_end, Instant::now())
                .is_some(),
            "premise: the archive rests"
        );
        assert!(queue.push(bundle), "premise: the worker starts");
        let queue_in = queue.clone();
        let task = tokio::spawn(run_retries(
            queue.clone(),
            timing,
            move |bytes| {
                let (archive, queue_in) = (archive.clone(), queue_in.clone());
                async move {
                    let resting = Resting {
                        rests: &queue_in.rests,
                        share: Share::Seats,
                        window_end,
                        rest: timing.room_rest,
                        time_left: None,
                    };
                    fan_out_resting(vec!["full".into()], bytes, archive, true, Some(resting)).await
                }
            },
            move || Some(frame_at(Instant::now())),
        ));
        // Progress: the proof taken, or given up as its window ended.
        let guard = Instant::now();
        while queue.len() > 0 && guard.elapsed() < Duration::from_secs(30) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        task.abort();
        let sends = sends.lock().unwrap().clone();
        eprintln!("REACH room frame window_end={window_end} sends(frame, taken)={sends:?}");
        assert!(
            sends.iter().any(|&(frame, taken)| taken && frame < window_end),
            "rest_past_frame: room freed a frame before the window ended, and the proof was not sent again in it: {sends:?}"
        );
        assert_eq!(queue.len(), 0, "taken, so no longer queued");
    }

    /// Queued proofs that two archives keep refusing for room, frame after
    /// frame, go to each again within every frame, and at most twice a
    /// frame: sends to one archive come no closer than half the slowest
    /// GLOBAL frame and no further apart than the fastest one (mainnet's
    /// timing, ten times faster).
    #[tokio::test]
    async fn room_refusals_reach_each_archive_once_or_twice_a_frame() {
        const BY: u32 = 10;
        const SENDS: usize = 6;
        let timing = scaled(RETRY_TIMING, BY);
        let frame_len = MAINNET_FRAME / BY;
        let queue = Arc::new(SubmitRetryQueue::default());
        for seat in 1..=3 {
            queue.push(storage_proof_bundle(1, &[(seat, 1335, false, true)], 64));
        }
        let archives = ["full-a", "full-b"];
        type Sends = std::collections::HashMap<String, Vec<Instant>>;
        let sends = Arc::new(std::sync::Mutex::new(Sends::new()));
        let (sends_in, queue_in) = (sends.clone(), queue.clone());
        let task = tokio::spawn(run_retries(
            queue.clone(),
            timing,
            move |bytes| {
                let (sends_in, queue_in) = (sends_in.clone(), queue_in.clone());
                let window_end = StorageProofSubmission::of(&bytes).unwrap().window_end;
                async move {
                    let submit = move |addr: String, _bytes: Vec<u8>| {
                        let mut sends = sends_in.lock().unwrap();
                        sends.entry(addr.clone()).or_default().push(Instant::now());
                        async move {
                            Err((
                                addr,
                                "message collector rejected: rank buffer full".to_string(),
                                true,
                            ))
                        }
                    };
                    let resting = Resting {
                        rests: &queue_in.rests,
                        share: Share::Seats,
                        window_end,
                        rest: timing.room_rest,
                        time_left: None,
                    };
                    let archives = archives.iter().map(|addr| addr.to_string()).collect();
                    fan_out_resting(archives, bytes, submit, true, Some(resting)).await
                }
            },
            || None,
        ));
        // Progress: SENDS to each archive, or one gone without a send for
        // two frames.
        let enough = |sends: &Sends| {
            archives
                .iter()
                .all(|addr| sends.get(*addr).is_some_and(|at| at.len() >= SENDS))
        };
        let stalled = |sends: &Sends| {
            sends.values().any(|at| {
                at.last()
                    .is_some_and(|last| last.elapsed() >= frame_len * 2)
            })
        };
        let guard = Instant::now();
        loop {
            {
                let sends = sends.lock().unwrap();
                if enough(&sends) || stalled(&sends) || guard.elapsed() >= Duration::from_secs(60) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        task.abort();
        let ended = Instant::now();
        let sends = sends.lock().unwrap().clone();
        assert_eq!(queue.len(), 3, "premise: all still queued");
        for addr in archives {
            let at = sends.get(addr).cloned().unwrap_or_default();
            let gaps: Vec<Duration> = at.windows(2).map(|pair| pair[1] - pair[0]).collect();
            // Since the last send, when the wait ended short of SENDS.
            let waiting = (at.len() < SENDS).then(|| ended - at.last().copied().unwrap_or(guard));
            eprintln!(
                "REACH room frames {addr} sends={} gaps={gaps:?} waiting={waiting:?}",
                at.len()
            );
            assert!(
                gaps.iter().all(|gap| *gap >= LEAST_ROOM_REST / BY),
                "room_unbounded: {addr} sent again within half the slowest GLOBAL frame: {gaps:?}"
            );
            assert!(
                gaps.iter().chain(&waiting).all(|gap| *gap < frame_len),
                "rest_past_frame: {addr} not sent again within a GLOBAL frame: {gaps:?}, waiting {waiting:?}"
            );
        }
    }

    /// When each archive, by name, was sent a queued proof, and `beside`
    /// the queued message that is no proof.
    type SentAt = std::collections::HashMap<String, Vec<Instant>>;

    /// Queue a storage epoch proof, and `beside` another message, and run
    /// the retry worker at `timing` until `enough` of what was sent or
    /// nothing went to archive `full` for `stall`. Of `archives`, `full`
    /// refuses each proof for room and `slow` outruns its deadline, taking
    /// `slow_takes`; every archive refuses a message that is no proof for
    /// now.
    async fn sent_until(
        timing: RetryTiming,
        archives: &'static [&'static str],
        slow_takes: Duration,
        beside: Option<&[u8]>,
        stall: Duration,
        enough: impl Fn(&SentAt) -> bool,
    ) -> SentAt {
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(storage_proof_bundle(1, &[(1, 1335, false, true)], 64));
        if let Some(beside) = beside {
            queue.push(beside.to_vec());
        }
        let sent = Arc::new(std::sync::Mutex::new(SentAt::new()));
        let note = |sent: &Arc<std::sync::Mutex<SentAt>>, to: &str| {
            let mut sent = sent.lock().unwrap();
            sent.entry(to.to_string()).or_default().push(Instant::now());
        };
        let (sent_in, queue_in) = (sent.clone(), queue.clone());
        let task = tokio::spawn(run_retries(
            queue.clone(),
            timing,
            move |bytes| {
                let (sent_in, queue_in) = (sent_in.clone(), queue_in.clone());
                async move {
                    let Some(proof) = StorageProofSubmission::of(&bytes) else {
                        note(&sent_in, "beside");
                        return Delivery {
                            retry: 1,
                            ..Default::default()
                        };
                    };
                    let submit = move |addr: String, _bytes: Vec<u8>| {
                        note(&sent_in, &addr);
                        async move {
                            let reason = if addr == "slow" {
                                tokio::time::sleep(slow_takes).await;
                                "submit rejected: DeadlineExceeded: Timeout expired"
                            } else {
                                "message collector rejected: rank buffer full"
                            };
                            Err((addr, reason.to_string(), true))
                        }
                    };
                    let resting = Resting {
                        rests: &queue_in.rests,
                        share: Share::Seats,
                        window_end: proof.window_end,
                        rest: timing.room_rest,
                        time_left: None,
                    };
                    let archives = archives.iter().map(|addr| addr.to_string()).collect();
                    fan_out_resting(archives, bytes, submit, true, Some(resting)).await
                }
            },
            || None,
        ));
        let guard = Instant::now();
        loop {
            {
                let sent = sent.lock().unwrap();
                let last = sent.get("full").and_then(|at| at.last()).copied();
                let stalled = last.is_some_and(|last| last.elapsed() >= stall);
                if enough(&sent) || stalled || guard.elapsed() >= Duration::from_secs(60) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        task.abort();
        let sent = sent.lock().unwrap().clone();
        sent
    }

    /// How far apart the sends to `to` went, the time since the last of them
    /// included for archive `full`.
    fn gaps(sent: &SentAt, to: &str) -> Vec<Duration> {
        let mut at = sent.get(to).cloned().unwrap_or_default();
        if to == "full" {
            at.push(Instant::now());
        }
        at.windows(2).map(|pair| pair[1] - pair[0]).collect()
    }

    /// Whether `gaps` follow the back-off of a message still failing: the
    /// first at least `first` long, each at least twice the one before it up
    /// to half of `longest`.
    fn backed_off(gaps: &[Duration], timing: RetryTiming) -> bool {
        let mut least = timing.first;
        gaps.iter().all(|gap| {
            let kept = *gap >= least;
            least = (least * 2).min(timing.longest / 2);
            kept
        })
    }

    /// One archive timing out at each send of a queued proof backs off
    /// alone: the archive refusing the proof for room is sent it again as
    /// its rest ends, not at the 30-60 s the retry rounds reach (mainnet's
    /// timing, ten times faster).
    #[tokio::test]
    async fn an_archive_timing_out_backs_off_alone() {
        let timing = scaled(RETRY_TIMING, 10);
        let stall = timing.longest / 2;
        let sent = sent_until(
            timing,
            &["full", "slow"],
            Duration::ZERO,
            None,
            stall,
            |sent| {
                let sends = |to: &str| sent.get(to).map_or(0, Vec::len);
                sends("full") >= 6 && sends("slow") >= 4
            },
        )
        .await;
        let (full, slow) = (gaps(&sent, "full"), gaps(&sent, "slow"));
        eprintln!("REACH own back-off full={full:?} slow={slow:?}");
        assert!(
            full.iter().all(|gap| *gap < stall),
            "SHARED-BACK-OFF: one archive's timeout held the proof back from the other: {full:?}"
        );
        assert!(
            slow.len() >= 3 && backed_off(&slow, timing),
            "EARLY-RETRY: the archive timing out was sent the proof before its back-off ended: {slow:?}"
        );
    }

    /// Another message every archive refuses holds no queued proof back from
    /// the archive due it, and itself waits for the retry rounds (mainnet's
    /// timing, ten times faster).
    #[tokio::test]
    async fn another_refused_message_holds_no_proof_back() {
        let timing = scaled(RETRY_TIMING, 10);
        let stall = timing.longest / 2;
        let sent = sent_until(
            timing,
            &["full"],
            Duration::ZERO,
            Some(b"one"),
            stall,
            |sent| {
                let sends = |to: &str| sent.get(to).map_or(0, Vec::len);
                sends("full") >= 6 && sends("beside") >= 4
            },
        )
        .await;
        let (full, beside) = (gaps(&sent, "full"), gaps(&sent, "beside"));
        eprintln!("REACH beside full={full:?} beside={beside:?}");
        assert!(
            full.iter().all(|gap| *gap < stall),
            "HELD-BY-OTHER: another message's refusal held the proof back: {full:?}"
        );
        assert!(
            beside.len() >= 3 && backed_off(&beside, timing),
            "OTHERS-EARLY: the other message went before its retry round: {beside:?}"
        );
    }

    /// An archive whose rest ended while the round still waited on another
    /// archive's deadline is sent the proof again soon after that round, not
    /// at the next full one.
    #[tokio::test]
    async fn a_rest_ended_during_a_round_is_not_missed() {
        // The first proof's sends end after 1.5 s, and the rest begins; the
        // second's end 1.5 s later, past the rest (1-1.25 s). The next round
        // starts 2 s after that, 5 s after the first send; a full one 4-8 s
        // after, 7 s or more after the first send.
        let timing = RetryTiming {
            first: Duration::from_secs(4),
            longest: Duration::from_secs(60),
            room_rest: Duration::from_secs(1),
            ..RETRY_TIMING
        };
        let most = Duration::from_millis(6_200);
        let sent = sent_until(
            timing,
            &["full", "slow"],
            Duration::from_millis(1_500),
            Some(&storage_proof_bundle(1, &[(2, 1335, false, true)], 64)),
            most,
            |sent| sent.get("full").is_some_and(|at| at.len() >= 2),
        )
        .await;
        let full = gaps(&sent, "full");
        eprintln!("REACH rest ended in round full={full:?}");
        assert!(
            full[0] < most,
            "PAST-DUE: a rest that ended during the round waited for the next full one: {full:?}"
        );
    }

    /// An archive's back-off for a proof it failed to take doubles with each
    /// failure to the longest, and ends as it takes any proof; no other
    /// archive and no other proof waits for it.
    #[test]
    fn a_back_off_is_one_archives_for_one_proof() {
        let rests = ArchiveRests::default();
        let mut now = Instant::now();
        for secs in [10, 20, 40, 60, 60] {
            let until = rests.failed("a", "p", now, RETRY_TIMING);
            let (least, most) = (Duration::from_secs(secs / 2), Duration::from_secs(secs));
            assert!(
                (least..=most).contains(&(until - now)),
                "back-off of {:?}, not {least:?} to {most:?}",
                until - now
            );
            assert_eq!(rests.backs_off("a", "p", now), Some(until));
            assert_eq!(
                rests.backs_off("a", "other", now),
                None,
                "PER-PROOF: another proof waits for the back-off"
            );
            assert_eq!(rests.backs_off("b", "p", now), None);
            assert_eq!(rests.backs_off("a", "p", until), None);
            now = until;
        }
        rests.failed("a", "p", now, RETRY_TIMING);
        rests.failed("b", "p", now, RETRY_TIMING);
        rests.took("a");
        assert_eq!(
            rests.backs_off("a", "p", now),
            None,
            "TOOK: an archive back again still waits"
        );
        assert!(rests.backs_off("b", "p", now).is_some());
    }

    /// A proof sent again skips an archive backing off for it, which counts
    /// as neither a refusal for room nor a send; a first send goes to every
    /// archive.
    #[tokio::test]
    async fn only_a_resend_skips_an_archive_backing_off() {
        let rests = ArchiveRests::default();
        let until = rests.failed("slow", &proof_digest(&[1]), Instant::now(), RETRY_TIMING);
        let submit = |addr: String, _bytes: Vec<u8>| async move {
            Err((addr, "submit rejected: Timeout expired".to_string(), true))
        };
        let resting = Resting::new(&rests, Share::Seats, 100, None);
        let resend =
            fan_out_resting(vec!["slow".into()], vec![1], submit, true, Some(resting)).await;
        assert_eq!(
            (resend.retry, resend.room, resend.held, resend.due),
            (1, 0, 1, Some(until))
        );
        assert!(resend.unsent() && resend.failed.is_empty(), "{resend:?}");
        assert!(
            resend.refusals[0].contains("backing off"),
            "{:?}",
            resend.refusals
        );
        let first =
            fan_out_resting(vec!["slow".into()], vec![1], submit, false, Some(resting)).await;
        assert!(
            !first.unsent() && first.failed == ["slow"],
            "FIRST-SEND: a first send skipped an archive backing off: {first:?}"
        );
    }

    /// A proof handed over once its window ended is not sent: GLOBAL
    /// refuses it whole. Its window counts it undelivered.
    #[tokio::test]
    async fn a_proof_whose_window_ended_is_not_sent() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        use quil_types::store::ClockStore;
        let (address, seen) = full_archive().await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let late = storage_proof_bundle(1, &[(7, 1335, false, true)], 64);
        let window_end = StorageProofSubmission::of(&late).unwrap().window_end;
        let clock_store = quil_store::testing::InMemoryClockStore::new();
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: window_end,
                ..Default::default()
            }),
            ..Default::default()
        };
        let txn = clock_store.new_transaction(false).unwrap();
        clock_store
            .put_global_clock_frame(&frame, txn.as_ref())
            .unwrap();
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(clock_store),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let _ = transport.publish_prover_bundle(late).await;
        let sends = seen.load(Ordering::SeqCst);
        eprintln!("REACH late-proof publish sends={sends}");
        assert_eq!(
            sends, 0,
            "late_skip: a proof whose window ended went to the archives"
        );
        assert_eq!(transport.retry_queue.len(), 0, "nor queued");
        assert_eq!(transport.retry_queue.undelivered_in(window_end), 1);
        assert_eq!(
            sent_counts(&transport, "storage epoch proof"),
            SendCounts {
                attempted: 1,
                late: 1,
                ..SendCounts::default()
            },
            "late_count: a proof handed over after its window"
        );
        let due = storage_proof_bundle(1, &[(7, 1336, false, true)], 64);
        let _ = transport.publish_prover_bundle(due).await;
        assert_eq!(seen.load(Ordering::SeqCst), 1, "a proof still due went");
    }

    /// A round sends the storage epoch proof whose window ends soonest first,
    /// whichever was queued first.
    #[tokio::test]
    async fn queued_proofs_are_sent_again_soonest_window_first() {
        let queue = Arc::new(SubmitRetryQueue::default());
        let later = storage_proof_bundle(1, &[(7, 1336, false, true)], 64);
        let sooner = storage_proof_bundle(2, &[(7, 1335, false, true)], 64);
        queue.push(later.clone());
        queue.push(sooner.clone());
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let log = sent.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                log.lock().unwrap().push(bytes);
                async {
                    Delivery {
                        accepted: 1,
                        ..Default::default()
                    }
                }
            },
            || None,
        )
        .await;
        let sent = sent.lock().unwrap().clone();
        let first = sent.first().map(|bytes| bytes == &sooner);
        eprintln!(
            "REACH seal-resend order sends={} sooner_first={first:?}",
            sent.len()
        );
        assert_eq!(
            sent,
            vec![sooner, later],
            "seal-resend order: the proof due sooner was not sent first"
        );
    }

    /// Once a window ends, one line tells what became of its storage epoch
    /// proofs; a proof undelivered makes it a warning.
    #[tokio::test]
    async fn a_windows_storage_epoch_proofs_are_summarized_once_it_ends() {
        #[derive(Clone)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured: Arc<std::sync::Mutex<Vec<u8>>> = Default::default();
        let writer = Lines(captured.clone());
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let queue = Arc::new(SubmitRetryQueue::default());
        let bundle = storage_proof_bundle(1, &[(7, 1335, false, true)], 64);
        let window_end = StorageProofSubmission::of(&bundle).unwrap().window_end;
        queue.push(bundle);
        let frame = Arc::new(std::sync::atomic::AtomicU64::new(window_end - 1));
        let submit = {
            let frame = frame.clone();
            move |_bytes: Vec<u8>| {
                frame.fetch_add(1, Ordering::SeqCst);
                async {
                    Delivery {
                        retry: 1,
                        ..Default::default()
                    }
                }
            }
        };
        let reader = frame.clone();
        tokio::time::timeout(
            Duration::from_secs(10),
            run_retries(queue.clone(), FAST, submit, move || {
                Some(reader.load(Ordering::SeqCst))
            }),
        )
        .await
        .expect("given up at the window's end");
        let text = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("storage epoch proofs of a window that ended"))
            .collect();
        eprintln!("REACH seal-resend summary lines={}", lines.len());
        assert_eq!(
            lines.len(),
            1,
            "seal-resend summary: {} window lines in {text}",
            lines.len()
        );
        assert!(
            lines[0].contains("WARN")
                && lines[0].contains("epoch=1335")
                && lines[0].contains("sent=1")
                && lines[0].contains("refused=1")
                && lines[0].contains("undelivered=1"),
            "seal-resend summary-fields: {}",
            lines[0]
        );
    }

    /// Whether `line` has the field `field` (`name=value`) as a word of
    /// its own.
    fn has_field(line: &str, field: &str) -> bool {
        line.split(' ').any(|word| word == field)
    }

    /// The window lines of storage epoch proofs logged so far.
    fn window_lines(logs: &Logs) -> Vec<String> {
        logs.lines("storage epoch proofs of a window that ended")
    }

    /// Proofs an archive took at their first send count so in their
    /// window's line: one send each, none lost.
    #[tokio::test]
    async fn a_window_whose_proofs_landed_at_their_first_send_says_so() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let logs = Logs::capture();
        let (archive, counts) = counting_archive(Duration::ZERO).await;
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive), view).await;
        let proofs =
            [21, 22].map(|shard| storage_proof_bundle(1, &[(shard, 1601, false, true)], 64));
        for proof in &proofs {
            let _ = transport.publish_prover_bundle(proof.clone()).await;
        }
        assert_eq!(
            (
                transport.retry_queue.len(),
                counts.taken.load(Ordering::SeqCst)
            ),
            (0, 2),
            "premise: each taken at once"
        );
        let window_end = StorageProofSubmission::of(&proofs[0]).unwrap().window_end;
        transport.retry_queue.report_windows(Some(window_end));
        let lines = window_lines(&logs);
        eprintln!("REACH tally-first lines={}", lines.len());
        assert!(
            lines.len() == 1
                && lines[0].contains(" INFO ")
                && [
                    "epoch=1601",
                    "sent=2",
                    "proofs=2",
                    "delivered_first=2",
                    "delivered_later=0",
                    "max_sends=1",
                    "undelivered=0",
                ]
                .iter()
                .all(|field| has_field(&lines[0], field)),
            "TALLY-FIRST: proofs taken at their first send are not counted so: {lines:?}"
        );
    }

    /// A copy an archive took of a proof one took before counts in its
    /// window's line, with its bytes.
    #[tokio::test]
    async fn a_window_counts_the_copies_taken_of_a_proof_already_taken_and_their_bytes() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let logs = Logs::capture();
        let (archive, counts) = counting_archive(Duration::ZERO).await;
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive), view).await;
        let proof = storage_proof_bundle(1, &[(24, 1604, false, true)], 64);
        for _ in 0..3 {
            let _ = transport.publish_prover_bundle(proof.clone()).await;
        }
        assert_eq!(
            counts.taken.load(Ordering::SeqCst),
            3,
            "premise: every copy taken"
        );
        let window_end = StorageProofSubmission::of(&proof).unwrap().window_end;
        transport.retry_queue.report_windows(Some(window_end));
        let lines = window_lines(&logs);
        let bytes = format!("duplicate_bytes={}", 2 * proof.len());
        assert!(
            lines.len() == 1
                && ["proofs=1", "accepted=3", "duplicates=2", bytes.as_str()]
                    .iter()
                    .all(|field| has_field(&lines[0], field)),
            "TALLY-DUPLICATES: copies of a proof already taken are not counted with their bytes: {lines:?}"
        );
    }

    /// A proof taken only after sends every archive refused counts as
    /// delivered later, with the sends it took.
    #[tokio::test]
    async fn a_window_whose_proof_landed_after_refusals_counts_its_sends() {
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        let bundle = storage_proof_bundle(1, &[(23, 1602, false, true)], 64);
        let window_end = StorageProofSubmission::of(&bundle).unwrap().window_end;
        queue.push(bundle);
        let sends = Arc::new(AtomicUsize::new(0));
        let sent = sends.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |_| {
                // The first two sends are refused for now; the third lands.
                let refused = sent.fetch_add(1, Ordering::SeqCst) < 2;
                async move {
                    if refused {
                        Delivery {
                            retry: 1,
                            refusals: vec!["a: rank buffer full".into()],
                            ..Default::default()
                        }
                    } else {
                        Delivery {
                            accepted: 1,
                            ..Default::default()
                        }
                    }
                }
            },
            move || Some(window_end - 10),
        )
        .await;
        assert_eq!(
            (queue.len(), sends.load(Ordering::SeqCst)),
            (0, 3),
            "premise: delivered at the third send"
        );
        queue.report_windows(Some(window_end));
        let lines = window_lines(&logs);
        eprintln!("REACH tally-later lines={}", lines.len());
        assert!(
            lines.len() == 1
                && lines[0].contains(" INFO ")
                && [
                    "epoch=1602",
                    "sent=3",
                    "proofs=1",
                    "delivered_first=0",
                    "delivered_later=1",
                    "max_sends=3",
                    "undelivered=0",
                ]
                .iter()
                .all(|field| has_field(&lines[0], field)),
            "TALLY-LATER: a proof taken after refusals is not counted with its sends: {lines:?}"
        );
    }

    /// A proof every archive refused for room until its window ended makes
    /// its window's line a warning naming the loss, the last refusal and
    /// whose problem it is: the archives', not this node's.
    #[tokio::test]
    async fn a_window_whose_proof_was_lost_names_the_refusal_and_whose_it_is() {
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        let bundle = storage_proof_bundle(1, &[(24, 1603, false, true)], 64);
        let window_end = StorageProofSubmission::of(&bundle).unwrap().window_end;
        queue.push(bundle);
        // Each send moves the frame on: the second reaches the window's end.
        let frame = Arc::new(std::sync::atomic::AtomicU64::new(window_end - 2));
        let submit = {
            let frame = frame.clone();
            move |_bytes: Vec<u8>| {
                frame.fetch_add(1, Ordering::SeqCst);
                async {
                    Delivery {
                        retry: 2,
                        room: 2,
                        refusals: vec![
                            "a: message collector rejected: rank buffer full".into(),
                            "b: message collector rejected: rank buffer full".into(),
                        ],
                        ..Default::default()
                    }
                }
            }
        };
        let reader = frame.clone();
        tokio::time::timeout(
            Duration::from_secs(10),
            run_retries(queue.clone(), FAST, submit, move || {
                Some(reader.load(Ordering::SeqCst))
            }),
        )
        .await
        .expect("given up at the window's end");
        let lines = window_lines(&logs);
        eprintln!("REACH tally-lost lines={}", lines.len());
        assert!(
            lines.len() == 1
                && lines[0].contains(" WARN ")
                && [
                    "epoch=1603",
                    "sent=2",
                    "proofs=1",
                    "delivered_first=0",
                    "delivered_later=0",
                    "max_sends=2",
                    "undelivered=1",
                    "late=0",
                ]
                .iter()
                .all(|field| has_field(&lines[0], field))
                && lines[0].contains("rank buffer full")
                && lines[0].contains("every archive's held proofs were full"),
            "TALLY-LOST: a proof lost at its window's end is not named with its refusal and \
             whose problem it is: {lines:?}"
        );
    }

    /// The line of a window whose one proof no archive took, its sends
    /// answered by `deliveries` in turn, the last as the window ends.
    async fn lost_window_line(deliveries: Vec<Delivery>) -> String {
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        let bundle = storage_proof_bundle(1, &[(24, 1603, false, true)], 64);
        let window_end = StorageProofSubmission::of(&bundle).unwrap().window_end;
        queue.push(bundle);
        let sends = deliveries.len() as u64;
        let frame = Arc::new(std::sync::atomic::AtomicU64::new(window_end - sends));
        let deliveries = Arc::new(std::sync::Mutex::new(deliveries.into_iter()));
        let submit = {
            let frame = frame.clone();
            move |_bytes: Vec<u8>| {
                frame.fetch_add(1, Ordering::SeqCst);
                let delivery = deliveries.lock().unwrap().next();
                async { delivery.expect("no send after the window's end") }
            }
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            run_retries(queue, FAST, submit, move || {
                Some(frame.load(Ordering::SeqCst))
            }),
        )
        .await
        .expect("given up at the window's end");
        let mut lines = window_lines(&logs);
        assert_eq!(lines.len(), 1, "one window: {lines:?}");
        let line = lines.remove(0);
        assert!(
            has_field(&line, &format!("sent={sends}")) && has_field(&line, "undelivered=1"),
            "premise: {line}"
        );
        line
    }

    /// Each of `archives` refusing a proof for room.
    fn all_full(archives: &[&str]) -> Delivery {
        Delivery {
            retry: archives.len(),
            room: archives.len(),
            refusals: archives
                .iter()
                .map(|archive| format!("{archive}: rank buffer full"))
                .collect(),
            ..Default::default()
        }
    }

    /// A window lost to no answer and then to full archives is not laid to
    /// its last send alone.
    #[tokio::test]
    async fn a_window_lost_to_two_classes_names_both_and_is_not_network_wide() {
        let unanswered = Delivery {
            retry: 2,
            no_answer: 2,
            no_answer_retry: 2,
            refusals: vec!["a: timed out".into(), "b: timed out".into()],
            ..Default::default()
        };
        let line = lost_window_line(vec![unanswered, all_full(&["a", "b"])]).await;
        assert!(
            line.contains("refusals_by_class=2 held proofs full; 2 no answer last_refusal="),
            "two_classes: both named with their counts: {line}"
        );
        assert!(
            !line.contains("network-wide"),
            "two_classes: not every archive was full: {line}"
        );
    }

    #[tokio::test]
    async fn a_window_lost_to_one_class_names_it_once_and_is_network_wide() {
        let full = || all_full(&["a", "b", "c"]);
        let line = lost_window_line(vec![full(), full()]).await;
        assert!(
            line.contains("refusals_by_class=6 held proofs full last_refusal="),
            "one_class: named once with its count: {line}"
        );
        assert!(
            line.contains("(network-wide)"),
            "one_class: every archive refused every send for it: {line}"
        );
    }

    /// Each of `archives` refusing a proof for now, for another reason than
    /// room.
    fn all_not_ready(archives: &[&str]) -> Delivery {
        Delivery {
            room: 0,
            refusals: archives
                .iter()
                .map(|archive| format!("{archive}: not ready"))
                .collect(),
            ..all_full(archives)
        }
    }

    /// One archive does not speak for the network, however often it refused,
    /// nor does a window some send of which only one was asked for.
    #[tokio::test]
    async fn a_window_one_archive_refused_is_not_network_wide() {
        for sends in [
            vec![all_full(&["a"]), all_full(&["a"])],
            vec![all_not_ready(&["a"]), all_not_ready(&["a"])],
            vec![all_full(&["a"]), all_full(&["a", "b"])],
        ] {
            let line = lost_window_line(sends).await;
            assert!(
                !line.contains("network-wide") && line.contains("refused for now"),
                "one_archive: called network-wide: {line}"
            );
        }
        let line = lost_window_line(vec![all_not_ready(&["a", "b"])]).await;
        assert!(line.contains("(network-wide)"), "two_archives: {line}");
    }

    /// Beside a send an archive took, the refusals are said of the sends none
    /// took, not of every send.
    #[test]
    fn a_window_with_a_send_taken_tells_the_refusals_of_the_others() {
        for refused in [all_full(&["a", "b"]), all_not_ready(&["a", "b"])] {
            let mut tally = super::WindowTally::default();
            let taken = Delivery {
                accepted: 1,
                ..Default::default()
            };
            tally.count_send(1, true, 64, &taken);
            tally.count_send(1, false, 64, &refused);
            tally.undelivered = 1;
            let whose = tally.whose();
            assert!(
                whose.contains("every send none took") && whose.contains("(network-wide)"),
                "taken_beside: {whose}"
            );
        }
    }

    /// Every class is counted, a refusal for room apart from the others
    /// asking for a retry, and the text names no archive.
    #[test]
    fn refusals_are_counted_by_class_without_their_archives() {
        let applied = quil_engine::message_collector::Refusal::AppliedSeatPart.reason();
        let mixed = Delivery {
            retry: 4,
            no_answer: 1,
            no_answer_retry: 1,
            room: 1,
            held: 1,
            refusals: vec![
                "peer-a: rank buffer full".into(),
                "peer-b: not ready".into(),
                format!("peer-c: {applied}"),
                "peer-d: invalid".into(),
                "peer-e: timed out".into(),
                "peer-f: not sent, backing off".into(),
            ],
            ..Default::default()
        };
        let mut classes = super::RefusalClasses::default();
        assert_eq!(classes.to_string(), "none");
        classes.add(&mixed);
        assert_eq!(
            classes.to_string(),
            "1 held proofs full; 1 refused for now; 1 already applied; 1 refused for good; \
             1 no answer; 1 not sent, backing off"
        );
    }

    /// This thread's log lines, as the formatter writes them, while it
    /// lives.
    struct Logs {
        text: Arc<std::sync::Mutex<Vec<u8>>>,
        _guard: tracing::subscriber::DefaultGuard,
    }

    impl Logs {
        fn capture() -> Self {
            Self::capture_to(tracing::Level::INFO)
        }

        /// Lines down to `level`.
        fn capture_to(level: tracing::Level) -> Self {
            #[derive(Clone)]
            struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
            impl std::io::Write for Lines {
                fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                    self.0.lock().unwrap().write(bytes)
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            let text: Arc<std::sync::Mutex<Vec<u8>>> = Default::default();
            let writer = Lines(text.clone());
            let _guard = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(level)
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .finish(),
            );
            Self { text, _guard }
        }

        /// The lines so far that contain `text`.
        fn lines(&self, text: &str) -> Vec<String> {
            String::from_utf8_lossy(&self.text.lock().unwrap())
                .lines()
                .filter(|line| line.contains(text))
                .map(str::to_owned)
                .collect()
        }
    }

    /// Storage epoch proofs that overfill the retry queue by `extra`, each
    /// of its own seat.
    fn overfull_queue(extra: usize) -> Vec<Vec<u8>> {
        (0..super::RETRY_MAX_MESSAGES + extra)
            .map(|i| storage_proof_bundle(1 + (i / 256) as u8, &[(i as u8, 1335, false, true)], 8))
            .collect()
    }

    /// Storage epoch proofs a full retry queue drops count as dropped, not
    /// undelivered (a worker's later send of their seats may still deliver
    /// them), in their window's summary, which warns; the drops of one
    /// interval make one warning, not one each. Until 2026-11-15 the summary
    /// missed them and every drop logged its own unstructured line.
    #[test]
    fn a_full_retry_queue_counts_its_dropped_proofs_and_warns_once() {
        let logs = Logs::capture();
        let queue = SubmitRetryQueue::default();
        let bundles = overfull_queue(3);
        let window_end = StorageProofSubmission::of(&bundles[0]).unwrap().window_end;
        for bundle in bundles {
            queue.push(bundle);
        }
        assert_eq!(queue.len(), super::RETRY_MAX_MESSAGES, "the queue is full");
        queue.report_windows(Some(window_end));
        let windows = logs.lines("storage epoch proofs of a window that ended");
        let drops = logs.lines("retry queue full");
        eprintln!(
            "REACH retry-drop windows={} drop_lines={}",
            windows.len(),
            drops.len()
        );
        assert!(
            windows.len() == 1
                && windows[0].contains("WARN")
                && windows[0].contains(" undelivered=0 dropped=3"),
            "retry-drop tally: the window's summary did not warn of 3 dropped proofs, none undelivered: {windows:?}"
        );
        assert!(
            drops.len() == 1 && drops[0].contains(" dropped=1 proofs=1 "),
            "retry-drop warn-once: not one line for the first of 3 drops within one interval: {drops:?}"
        );
    }

    /// A shard header refused by every archive, with the frame number
    /// `frame`.
    fn refused_header(frame: u64) -> Vec<u8> {
        let header = quil_execution::global_intrinsic::frame_header::FrameHeader {
            frame_number: frame,
            ..Default::default()
        };
        crate::master_node::reward_proofs::prover_bundle(header.to_canonical_bytes().unwrap())
            .unwrap()
    }

    /// A burst of refused shard headers never pushes a storage epoch proof
    /// out of the full retry queue: the oldest headers go, and a header
    /// meeting a queue of proofs goes itself. A proof is dropped only for
    /// a later proof, in a line naming it. Until 2026-11-23 the oldest
    /// message went whatever it was, so once refused headers were queued
    /// too, 256 of them during an outage of every archive pushed out a
    /// proof whose window and rewards lasted an epoch.
    #[test]
    fn refused_headers_never_push_a_storage_epoch_proof_out_of_the_retry_queue() {
        let logs = Logs::capture();
        let queue = SubmitRetryQueue::default();
        let proof = storage_proof_bundle(1, &[(7, 1335, false, true)], 8);
        queue.push(proof.clone());
        // A bundle carries its time: each header is made once.
        let headers: Vec<Vec<u8>> = (0..=super::RETRY_MAX_MESSAGES as u64)
            .map(refused_header)
            .collect();
        for header in &headers {
            queue.push(header.clone());
        }
        let held = |queue: &SubmitRetryQueue, bytes: &[u8]| {
            queue
                .pending
                .lock()
                .unwrap()
                .iter()
                .any(|queued| queued.bytes == bytes)
        };
        let kept = held(&queue, &proof);
        eprintln!(
            "REACH restart-gap eviction proof kept {kept} queued {}",
            queue.len()
        );
        assert!(
            kept,
            "proof_eviction: refused headers pushed the proof out of the full queue"
        );
        assert_eq!(queue.len(), super::RETRY_MAX_MESSAGES);
        assert!(
            !held(&queue, &headers[0]) && !held(&queue, &headers[1]),
            "proof_eviction: the two oldest headers made the room"
        );
        assert!(headers[2..].iter().all(|header| held(&queue, header)));
        let drops = logs.lines("retry queue full");
        assert!(
            drops.len() == 1 && drops[0].contains(" dropped=1 proofs=0 "),
            "proof_eviction: one line for the first dropped header: {drops:?}"
        );

        // A queue of proofs drops a header pushed into it, and a proof only
        // for a later proof, naming it.
        let logs = Logs::capture();
        let queue = SubmitRetryQueue::default();
        let proofs = overfull_queue(0);
        for bundle in &proofs {
            queue.push(bundle.clone());
        }
        let header = refused_header(7);
        queue.push(header.clone());
        assert!(
            !held(&queue, &header) && proofs.iter().all(|proof| held(&queue, proof)),
            "proof_eviction: a header pushed a proof out of a queue of proofs"
        );
        queue.push(storage_proof_bundle(3, &[(7, 1335, false, true)], 8));
        assert!(!held(&queue, &proofs[0]) && held(&queue, &proofs[1]));
        let named = logs.lines("storage epoch proof dropped from the full retry queue");
        assert!(
            named.len() == 1 && named[0].contains("WARN") && named[0].contains("window_end="),
            "proof_eviction: the dropped proof is named: {named:?}"
        );
    }

    /// A full retry queue first drops what can no longer land: a header
    /// refused for longer than a message is retried goes before the oldest
    /// header still live, and is not counted as a drop of the full queue.
    #[test]
    fn a_full_retry_queue_drops_expired_messages_before_live_ones() {
        let logs = Logs::capture();
        let queue = SubmitRetryQueue::default();
        let headers: Vec<Vec<u8>> = (0..=super::RETRY_MAX_MESSAGES as u64)
            .map(refused_header)
            .collect();
        let (last, filling) = headers.split_last().unwrap();
        for header in filling {
            queue.push(header.clone());
        }
        assert_eq!(queue.len(), super::RETRY_MAX_MESSAGES, "premise: full");
        // The second oldest has been refused for as long as one is retried.
        queue.pending.lock().unwrap()[1].queued =
            Instant::now().checked_sub(RETRY_TIMING.give_up).unwrap();
        queue.push(last.clone());
        let held = |bytes: &[u8]| {
            queue
                .pending
                .lock()
                .unwrap()
                .iter()
                .any(|queued| queued.bytes == bytes)
        };
        let (oldest, expired) = (held(&headers[0]), held(&headers[1]));
        eprintln!("REACH restart-gap expire-first oldest kept {oldest} expired kept {expired}");
        assert!(
            oldest && !expired && held(last),
            "expire_first: the full queue dropped a live header before an expired one \
             (oldest kept {oldest}, expired kept {expired})"
        );
        assert_eq!(queue.len(), super::RETRY_MAX_MESSAGES);
        let drops = logs.lines("retry queue full");
        assert!(
            drops.is_empty(),
            "expire_first: an expiry counted as a drop: {drops:?}"
        );
    }

    /// Drops still unlogged when the retry queue drains are logged then,
    /// not with the next full queue, maybe hours later and with the wrong
    /// interval and queue size. Until 2026-11-15 they waited for it.
    #[tokio::test]
    async fn drops_left_unlogged_are_logged_once_the_retry_queue_drains() {
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        for bundle in overfull_queue(3) {
            queue.push(bundle);
        }
        let submit = |_bytes: Vec<u8>| async {
            Delivery {
                accepted: 1,
                ..Default::default()
            }
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            run_retries(queue.clone(), FAST, submit, || Some(0)),
        )
        .await
        .expect("the queue empties");
        assert_eq!(queue.len(), 0);
        let drops = logs.lines("retry queue full");
        eprintln!("REACH retry-drop-flush drop_lines={}", drops.len());
        assert!(
            drops.len() == 2
                && drops[0].contains(" dropped=1 proofs=1 ")
                && drops[1].contains(" dropped=2 proofs=2 ")
                && drops[1].contains(" queued=0 "),
            "retry-drop flush: the 2 drops left unlogged were not logged as the queue drained: {drops:?}"
        );
    }

    /// Drops after a line wait out its interval, then make one line at the
    /// next retry round, and no more while none are new.
    #[test]
    fn drops_left_unlogged_are_logged_once_their_interval_is_over() {
        let logs = Logs::capture();
        let queue = SubmitRetryQueue::default();
        for bundle in overfull_queue(3) {
            queue.push(bundle);
        }
        queue.report_drops(false);
        assert_eq!(
            logs.lines("retry queue full").len(),
            1,
            "retry-drop interval: a line for the drops within the interval"
        );
        {
            let mut drops = queue.drops.lock().unwrap();
            let interval = super::RETRY_DROP_LOG_EVERY;
            drops.logged = drops.logged.and_then(|at| at.checked_sub(interval));
        }
        queue.report_drops(false);
        queue.report_drops(false);
        let drops = logs.lines("retry queue full");
        eprintln!("REACH retry-drop-interval drop_lines={}", drops.len());
        assert!(
            drops.len() == 2
                && drops[1].contains(" dropped=2 proofs=2 ")
                && !drops[1].contains("since_secs=unknown"),
            "retry-drop interval: the 2 drops left unlogged were not logged once at the interval's end: {drops:?}"
        );
    }

    /// A later proof of the same seats replaces the queued one, and a
    /// delivered proof drops the queued proofs it covers, but no proof of
    /// another seat, epoch, part or member.
    #[test]
    fn a_proof_of_the_same_seats_replaces_or_settles_a_queued_one() {
        let queue = SubmitRetryQueue::default();
        queue.push(storage_proof_bundle(1, &[(7, 1335, false, true)], 8));
        queue.push(storage_proof_bundle(1, &[(7, 1335, false, true)], 9));
        assert_eq!(queue.len(), 1, "the later proof replaced the earlier");
        queue.push(storage_proof_bundle(1, &[(8, 1335, false, true)], 8));
        queue.push(storage_proof_bundle(1, &[(7, 1334, false, true)], 8));
        queue.push(storage_proof_bundle(1, &[(7, 1335, true, false)], 8));
        queue.push(storage_proof_bundle(2, &[(7, 1335, false, true)], 8));
        assert_eq!(queue.len(), 5);
        let delivered = StorageProofSubmission::of(&storage_proof_bundle(
            1,
            &[(7, 1335, false, true), (8, 1335, false, true)],
            8,
        ))
        .unwrap();
        assert_eq!(queue.delivered(&delivered), 2);
        assert_eq!(queue.len(), 3);
        let sealing_too =
            StorageProofSubmission::of(&storage_proof_bundle(1, &[(7, 1335, true, true)], 8))
                .unwrap();
        assert_eq!(queue.delivered(&sealing_too), 1, "the seal of 1335");
        assert_eq!(queue.len(), 2);
    }

    /// GLOBAL applies only the first of two proofs settling one seat's
    /// epoch: a later proof settling a queued proof's seat takes its place,
    /// and a delivered one drops it, though the queued one also seals that
    /// seat or settles another; a proof only sealing that seat, or settling
    /// it for another epoch or member, stays.
    #[test]
    fn a_later_proof_settling_a_queued_seat_replaces_the_queued_one() {
        let queue = SubmitRetryQueue::default();
        let seats = |queue: &SubmitRetryQueue| -> Vec<Vec<(u8, u64, bool, bool)>> {
            queue
                .pending
                .lock()
                .unwrap()
                .iter()
                .map(|queued| {
                    let proof = queued.proof.as_ref().unwrap();
                    proof
                        .seats
                        .iter()
                        .map(|(shard, epoch, seals, settles)| (shard[0], *epoch, *seals, *settles))
                        .collect()
                })
                .collect()
        };
        // Sealing and settling seat 7, as a first attempt does.
        queue.push(storage_proof_bundle(1, &[(7, 1335, true, true)], 8));
        // Settling seats 8 and 9 together.
        queue.push(storage_proof_bundle(
            1,
            &[(8, 1335, false, true), (9, 1335, false, true)],
            8,
        ));
        // Only sealing seat 7; another member; another epoch.
        queue.push(storage_proof_bundle(1, &[(7, 1335, true, false)], 9));
        queue.push(storage_proof_bundle(2, &[(7, 1335, false, true)], 8));
        queue.push(storage_proof_bundle(
            1,
            &[(7, 1334, false, true), (6, 1334, false, true)],
            8,
        ));
        assert_eq!(queue.len(), 5);
        let later = [(7, 1335, false, true), (8, 1335, false, true)];
        queue.push(storage_proof_bundle(1, &later, 8));
        eprintln!("REACH settled-seat queue holds {}", queue.len());
        assert_eq!(
            seats(&queue),
            vec![
                vec![(7, 1335, true, false)],
                vec![(7, 1335, false, true)],
                vec![(7, 1334, false, true), (6, 1334, false, true)],
                later.to_vec(),
            ],
            "the later proof replaced the two settling seat 7 or 8 of 1335"
        );
        let delivered =
            StorageProofSubmission::of(&storage_proof_bundle(1, &[(7, 1334, false, true)], 8))
                .unwrap();
        assert_eq!(queue.delivered(&delivered), 1, "the settlement of 1334");
        assert_eq!(queue.len(), 3);
    }

    /// This node's view of member 1's seat slots, shared with the queue's.
    type SettledSet = Arc<std::sync::Mutex<Slots>>;

    /// Seat slots (shard byte, epoch) of member 1 this node's view shows
    /// closed, and those whose registration it shows sealed.
    #[derive(Default)]
    struct Slots {
        closed: std::collections::HashSet<(u8, u64)>,
        sealed: std::collections::HashSet<(u8, u64)>,
    }

    /// A [`SettledSet`], shared with the queue's view of seat slots.
    fn settled_view() -> (SettledSet, super::SettledSeat) {
        let settled: SettledSet = Default::default();
        let view = settled.clone();
        let seat: super::SettledSeat =
            Arc::new(move |member: &[u8; 32], shard: &[u8], epoch: u64| {
                let slots = view.lock().unwrap();
                let at = (shard[0], epoch);
                super::SlotState {
                    closed: *member == [1; 32] && slots.closed.contains(&at),
                    sealed: *member == [1; 32] && slots.sealed.contains(&at),
                }
            });
        (settled, seat)
    }

    /// GLOBAL refuses a proof whole when one of its seats settles an epoch
    /// already settled: a queued proof holding a seat this node's view
    /// shows settled is not sent again, and the proof of its other seats
    /// queued beside it is.
    #[tokio::test]
    async fn a_queued_proof_holding_a_settled_seat_is_not_sent_again() {
        let (settled, view) = settled_view();
        let queue = Arc::new(SubmitRetryQueue::reading_slots(view));
        let group = storage_proof_bundle(1, &[(7, 1495, false, true), (9, 1495, false, true)], 8);
        let alone = storage_proof_bundle(1, &[(8, 1495, false, true)], 8);
        queue.push(group.clone());
        queue.push(alone.clone());
        assert_eq!(queue.len(), 2, "both proofs queued");
        // Seat 9 settled by another proof while the group waited.
        settled.lock().unwrap().closed.insert((9, 1495));
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let log = sent.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                log.lock().unwrap().push(bytes);
                async {
                    Delivery {
                        accepted: 1,
                        ..Default::default()
                    }
                }
            },
            || Some(1),
        )
        .await;
        let sent = sent.lock().unwrap().clone();
        eprintln!("REACH settled-seat resend sends={}", sent.len());
        assert!(
            !sent.contains(&group),
            "settled_resend: the proof holding settled seat 9 was sent again"
        );
        assert_eq!(sent, vec![alone], "the proof of seat 8 was sent");
        assert_eq!(queue.len(), 0);
    }

    /// GLOBAL closes a slot no proof settled once its frame reaches the
    /// settlement window's end, the frame a queued proof's window ends at:
    /// that proof is given up as undelivered, its window's line a warning,
    /// never dropped as one holding a settled seat.
    #[tokio::test]
    async fn a_queued_proof_whose_window_ended_is_undelivered_not_settled() {
        #[derive(Clone)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured: Arc<std::sync::Mutex<Vec<u8>>> = Default::default();
        let writer = Lines(captured.clone());
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let (settled, view) = settled_view();
        let queue = Arc::new(SubmitRetryQueue::reading_slots(view));
        let bundle = storage_proof_bundle(1, &[(17, 1495, false, true)], 8);
        let window_end = StorageProofSubmission::of(&bundle).unwrap().window_end;
        queue.push(bundle);
        assert_eq!(queue.len(), 1, "the proof of seat 17 queued");
        // GLOBAL's frame reached the window's end: the slot shows closed.
        settled.lock().unwrap().closed.insert((17, 1495));
        let sends = Arc::new(AtomicUsize::new(0));
        let count = sends.clone();
        tokio::time::timeout(
            Duration::from_secs(10),
            run_retries(
                queue.clone(),
                FAST,
                move |_bytes: Vec<u8>| {
                    count.fetch_add(1, Ordering::SeqCst);
                    async {
                        Delivery {
                            accepted: 1,
                            ..Default::default()
                        }
                    }
                },
                move || Some(window_end),
            ),
        )
        .await
        .expect("given up at the window's end");
        let text = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("storage epoch proofs of a window that ended"))
            .collect();
        eprintln!("REACH settled-seat expired window lines={}", lines.len());
        assert_eq!(lines.len(), 1, "one window line in {text}");
        assert!(
            lines[0].contains("WARN")
                && lines[0].contains("undelivered=1")
                && !lines[0].contains("settled=1"),
            "expired_settled: the proof of seat 17, its window ended, was not counted undelivered: {}",
            lines[0]
        );
        assert!(
            text.contains("storage epoch proof undelivered when its window ended"),
            "the proof's own undelivered line: {text}"
        );
        assert_eq!(sends.load(Ordering::SeqCst), 0, "not sent after its window");
        assert_eq!(queue.len(), 0);
    }

    /// An archive taking a proof that holds a seat already settled drops no
    /// queued proof: GLOBAL refuses it whole, so it seals and settles none
    /// of the seats it shares with them.
    #[test]
    fn an_accepted_proof_holding_a_settled_seat_drops_no_queued_proof() {
        let (settled, view) = settled_view();
        let queue = SubmitRetryQueue::reading_slots(view);
        settled.lock().unwrap().closed.insert((9, 1495));
        let alone = storage_proof_bundle(1, &[(8, 1495, false, true)], 8);
        queue.push(alone.clone());
        let taken = StorageProofSubmission::of(&storage_proof_bundle(
            1,
            &[(8, 1495, false, true), (9, 1495, false, true)],
            8,
        ))
        .unwrap();
        let superseded = queue.delivered(&taken);
        eprintln!("REACH settled-seat acceptance superseded={superseded}");
        assert_eq!(
            superseded, 0,
            "settled_supersedes: a proof holding settled seat 9 dropped the queued proof of seat 8"
        );
        assert_eq!(queue.len(), 1);
    }

    /// A proof sent again from the retry queue, taken by an archive as
    /// another proof settled one of its seats, drops no queued proof: GLOBAL
    /// refuses it whole, so the seal queued beside it still goes.
    #[tokio::test]
    async fn a_resent_proof_taken_as_its_seat_settled_drops_no_queued_proof() {
        let (settled, view) = settled_view();
        let queue = Arc::new(SubmitRetryQueue::reading_slots(view));
        let group = storage_proof_bundle(1, &[(10, 1495, true, true), (11, 1495, false, true)], 8);
        let seal = storage_proof_bundle(1, &[(10, 1495, true, false)], 8);
        queue.push(group.clone());
        queue.push(seal.clone());
        assert_eq!(queue.len(), 2, "the seal queued beside the group");
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let log = sent.clone();
        let race = (group.clone(), settled.clone());
        run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                if bytes == race.0 {
                    race.1.lock().unwrap().closed.insert((11, 1495));
                }
                log.lock().unwrap().push(bytes);
                async {
                    Delivery {
                        accepted: 1,
                        ..Default::default()
                    }
                }
            },
            || Some(1),
        )
        .await;
        let sent = sent.lock().unwrap().clone();
        eprintln!("REACH settled-seat resent acceptance sends={}", sent.len());
        assert_eq!(
            sent,
            vec![group, seal],
            "settled_resent_supersedes: the seal of seat 10 was dropped by a resent proof holding settled seat 11"
        );
    }

    /// A proof holding a seat this node's view shows settled is not sent:
    /// GLOBAL refuses it whole, and it would take the archives' room.
    #[tokio::test]
    async fn a_proof_holding_a_settled_seat_is_not_sent() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let (settled, view) = settled_view();
        settled.lock().unwrap().closed.insert((9, 1495));
        assert!(
            view(&[1; 32], &[9; 35], 1495).closed,
            "seat 9 shows settled"
        );
        let (address, seen) = full_archive().await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Arc::new(SubmitRetryQueue::reading_slots(view)),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let group = storage_proof_bundle(1, &[(8, 1495, false, true), (9, 1495, false, true)], 64);
        let window_end = StorageProofSubmission::of(&group).unwrap().window_end;
        let _ = transport.publish_prover_bundle(group).await;
        let sends = seen.load(Ordering::SeqCst);
        eprintln!("REACH settled-seat publish sends={sends}");
        assert_eq!(
            sends, 0,
            "settled_publish: the proof holding settled seat 9 went to the archives"
        );
        assert_eq!(transport.retry_queue.len(), 0, "nor queued");
        assert_eq!(
            transport.retry_queue.settled_in(window_end),
            1,
            "settled_tally: a proof held back for a settled seat was not counted in its window"
        );
        assert_eq!(
            sent_counts(&transport, "storage epoch proof"),
            SendCounts {
                attempted: 1,
                settled: 1,
                ..SendCounts::default()
            },
            "settled_count: a proof held back for a settled seat"
        );
        let _ = transport
            .publish_prover_bundle(storage_proof_bundle(1, &[(8, 1495, false, true)], 64))
            .await;
        assert_eq!(seen.load(Ordering::SeqCst), 1, "the proof of seat 8 went");
    }

    /// GLOBAL refuses a proof whole when one of its seats seals a
    /// registration already sealed: a queued proof sealing a registration
    /// this node's view shows sealed is not sent again, and the seal queued
    /// beside it is. Its window's line counts it.
    #[tokio::test]
    async fn a_queued_proof_sealing_a_sealed_registration_is_not_sent_again() {
        let (settled, view) = settled_view();
        let queue = Arc::new(SubmitRetryQueue::reading_slots(view));
        // Seals of seats 10 and 12 together, and of seat 13 alone.
        let group = storage_proof_bundle(1, &[(10, 1495, true, false), (12, 1495, true, false)], 8);
        let alone = storage_proof_bundle(1, &[(13, 1495, true, false)], 8);
        let window_end = StorageProofSubmission::of(&group).unwrap().window_end;
        queue.push(group.clone());
        queue.push(alone.clone());
        assert_eq!(queue.len(), 2, "both proofs queued");
        // Seat 12's registration for epoch 1497 sealed by another proof
        // while the group waited; its slot is open.
        settled.lock().unwrap().sealed.insert((12, 1497));
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let log = sent.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                log.lock().unwrap().push(bytes);
                async {
                    Delivery {
                        accepted: 1,
                        ..Default::default()
                    }
                }
            },
            || Some(1),
        )
        .await;
        let sent = sent.lock().unwrap().clone();
        eprintln!("REACH settled-seat sealed sends={}", sent.len());
        assert!(
            !sent.contains(&group),
            "sealed_resend: the proof sealing seat 12's sealed registration was sent again"
        );
        assert_eq!(sent, vec![alone], "the seal of seat 13 was sent");
        assert_eq!(queue.len(), 0);
        assert_eq!(
            queue.settled_in(window_end),
            1,
            "settled_tally: a proof held back for a settled seat was not counted in its window"
        );
    }

    /// Each check reads only the part a seat carries: a seal goes though
    /// its seat's slot shows settled, and a settlement though the
    /// registration two epochs on shows sealed; a settlement of a slot
    /// shown settled does not go.
    #[tokio::test]
    async fn a_seal_of_a_settled_slot_and_a_settlement_under_a_sealed_registration_are_sent() {
        let (settled, view) = settled_view();
        let queue = Arc::new(SubmitRetryQueue::reading_slots(view.clone()));
        // Seat 14 seals its registration for 1497, seat 15 settles 1495,
        // seat 16 settles 1495.
        let seal = storage_proof_bundle(1, &[(14, 1495, true, false)], 8);
        let settle = storage_proof_bundle(1, &[(15, 1495, false, true)], 8);
        let again = storage_proof_bundle(1, &[(16, 1495, false, true)], 8);
        for bundle in [&seal, &settle, &again] {
            queue.push(bundle.clone());
        }
        assert_eq!(queue.len(), 3, "the three proofs queued");
        // Seat 14's slot of 1495 settled, seat 15's registration for 1497
        // sealed and seat 16's slot of 1495 settled, by other proofs.
        {
            let mut slots = settled.lock().unwrap();
            slots.closed.extend([(14, 1495), (16, 1495)]);
            slots.sealed.insert((15, 1497));
        }
        let shown = |shard: u8, epoch| view(&[1; 32], &[shard; 35], epoch);
        assert!(
            shown(14, 1495).closed && !shown(14, 1497).sealed,
            "seat 14's slot shows settled, its registration unsealed"
        );
        assert!(
            !shown(15, 1495).closed && shown(15, 1497).sealed,
            "seat 15's slot shows open, its registration sealed"
        );
        assert!(shown(16, 1495).closed, "seat 16's slot shows settled");
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let log = sent.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                log.lock().unwrap().push(bytes);
                async {
                    Delivery {
                        accepted: 1,
                        ..Default::default()
                    }
                }
            },
            || Some(1),
        )
        .await;
        let sent = sent.lock().unwrap().clone();
        eprintln!("REACH settled-seat parts sends={}", sent.len());
        assert!(
            !sent.contains(&again),
            "settled_parts: the proof settling seat 16's settled slot was sent again"
        );
        assert!(
            sent.contains(&seal),
            "settles_part: the seal of seat 14 was held back as its slot settled"
        );
        assert!(
            sent.contains(&settle),
            "seals_part: the settlement of seat 15 was held back as its registration sealed"
        );
        assert_eq!(queue.len(), 0);
    }

    /// The production view of seat slots reads the slots the registry holds:
    /// an open slot shows open, a settled or expired one closed, a sealed
    /// registration sealed; a slot it lacks shows open and unsealed.
    #[test]
    fn the_registry_view_shows_open_settled_expired_and_sealed_slots() {
        use quil_execution::global_intrinsic::storage_seat::{Outcome, SeatSlot};
        let registry = Arc::new(quil_execution::prover_registry::SharedProverRegistry::new());
        let slots = [
            (1495, Outcome::Open, Some(100)),
            (1496, Outcome::Settled(200), Some(150)),
            (1497, Outcome::Expired(300), None),
            (1498, Outcome::Open, None),
        ];
        registry.write_for_tests(|cache| {
            for (epoch, outcome, sealed_at) in slots {
                let slot = SeatSlot {
                    epoch,
                    leaves: vec![vec![0]],
                    registered_at: 50,
                    sealed_at,
                    outcome,
                    ..Default::default()
                };
                cache.insert_storage_seat_slot_for_tests(&[1; 32], &[7; 35], slot.view());
            }
        });
        let view = super::registry_slots(registry);
        let shown: Vec<(u64, super::SlotState)> = (1495..=1499)
            .map(|epoch| (epoch, view(&[1; 32], &[7; 35], epoch)))
            .collect();
        eprintln!("REACH settled-seat view {shown:?}");
        let state = |closed, sealed| super::SlotState { closed, sealed };
        assert_eq!(
            shown,
            vec![
                (1495, state(false, true)),
                (1496, state(true, true)),
                (1497, state(true, false)),
                (1498, state(false, false)),
                (1499, state(false, false)),
            ],
            "slot_view: the registry view misread open, settled, expired or sealed slots"
        );
        assert_eq!(
            view(&[2; 32], &[7; 35], 1496),
            super::SlotState::default(),
            "another member's seat shows open"
        );
    }

    /// A queued proof dropped for one seat this node's view shows sealed
    /// names the seats it leaves owed and its window's end: the other seat
    /// of such a proof was sent again a frame after its window, and no line
    /// named it (devnet, 2026-11-22).
    #[test]
    fn a_proof_dropped_for_a_sealed_seat_names_the_seats_it_leaves_owed() {
        let (settled, view) = settled_view();
        let queue = SubmitRetryQueue::reading_slots(view);
        let group = storage_proof_bundle(1, &[(7, 1495, true, false), (9, 1495, true, false)], 8);
        let window_end = super::StorageProofSubmission::of(&group)
            .expect("premise: a storage epoch proof")
            .window_end;
        queue.push(group);
        settled.lock().unwrap().sealed.insert((9, 1497));
        let logs = Logs::capture();
        queue.drop_settled(FAST, &|| Some(5));
        assert_eq!(queue.len(), 0, "premise: the proof was dropped");
        let lines = logs.lines("holds a seat this node's view");
        eprintln!("REACH seat-hold-owed-named lines={}", lines.len());
        assert_eq!(lines.len(), 1, "premise: one line: {lines:?}");
        let owed = lines[0]
            .split("owed=[")
            .nth(1)
            .and_then(|rest| rest.split(']').next())
            .unwrap_or_default();
        assert!(
            owed.contains(&format!("{}@1495", hex::encode([7u8; 35])))
                && !owed.contains(&hex::encode([9u8; 35]))
                && lines[0].contains(&format!("window_end={window_end}")),
            "OWED-UNNAMED: the line does not name the seat left owed and the window's end: {}",
            lines[0]
        );
    }

    /// Whether the transport gave up the proof `bundle` carries, `why`
    /// ([`super::abandoned`]).
    fn given_up(why: &str, bundle: &[u8]) -> bool {
        let proof = StorageProofSubmission::of(bundle).expect("premise: a storage epoch proof");
        super::abandoned_proofs()
            .lock()
            .unwrap()
            .iter()
            .any(|(said, member, id)| *said == why && *member == proof.member && *id == proof.id)
    }

    /// A transport to `archive` (none: no archive), reading `view`.
    async fn transport_to(
        archive: Option<String>,
        view: super::SettledSeat,
    ) -> super::ProdProverMessageTransport {
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        if let Some(address) = archive {
            pool.add(address).await;
        }
        super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Arc::new(SubmitRetryQueue::reading_slots(view)),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        }
    }

    /// The transport names a proof as the node's batching does: its seats
    /// (`storage_epoch_batch::named_proof_seats`) and its id
    /// (`storage_epoch_batch::proof_id`), by which giving it up takes back
    /// the stamps it set and no other proof's.
    #[test]
    fn a_proof_is_named_as_its_batching_names_it() {
        use quil_execution::global_intrinsic::storage_epoch_proof::{SeatProof, StorageEpochProof};
        let part = |shard: u8, epoch: u64, seals: bool, settles: bool| SeatProof {
            shard_filter: vec![shard; 35],
            epoch,
            seals,
            settles,
            ..Default::default()
        };
        let parts = vec![
            part(9, 1495, true, false),
            part(3, 1496, false, true),
            part(5, 1495, true, true),
        ];
        let proof = StorageEpochProof {
            member: [1; 32],
            seats: parts.clone(),
            proof: vec![0x5a; 8],
        };
        let published = proof.to_canonical_bytes();
        let bundle = crate::master_node::reward_proofs::prover_bundle(published.clone()).unwrap();
        let submission =
            StorageProofSubmission::of(&bundle).expect("premise: a storage epoch proof");
        let mut named = submission.seats.clone();
        named.sort_unstable();
        let stamped = quil_engine::storage_epoch_batch::named_proof_seats(&parts);
        eprintln!("REACH seat-hold-seats-named equal={}", named == stamped);
        assert_eq!(
            named, stamped,
            "SEATS-MISNAMED: the transport names a proof's seats unlike its batching"
        );
        assert_eq!(
            submission.id,
            quil_engine::storage_epoch_batch::proof_id(&published),
            "ID-MISNAMED: the transport names a proof's id unlike its batching's stamps"
        );
    }

    /// A bundle of `proof`, the bytes a node's batching published, sent at
    /// `timestamp`: copies of one proof differ only in it.
    fn bundle_of(proof: &[u8], timestamp: i64) -> Vec<u8> {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest::wrap(proof.to_vec()).unwrap())],
            timestamp,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// The proof bytes `bundle` carries.
    fn proof_in(bundle: &[u8]) -> Vec<u8> {
        use quil_execution::message_envelope::CanonicalMessageBundle;
        let bundle = CanonicalMessageBundle::from_canonical_bytes(bundle).unwrap();
        bundle.requests[0].as_ref().unwrap().inner_bytes.clone()
    }

    /// A queued proof a later one supersedes as it is queued is given up:
    /// its seats' retries go at once, as the later proof does not carry
    /// them all (read, 2026-11-23).
    #[test]
    fn a_queued_proof_a_later_one_supersedes_is_given_up() {
        let (_, view) = settled_view();
        let queue = SubmitRetryQueue::reading_slots(view);
        let earlier = storage_proof_bundle(1, &[(8, 1495, true, true)], 64);
        let later = storage_proof_bundle(1, &[(8, 1495, false, true), (9, 1495, false, true)], 64);
        queue.push(earlier.clone());
        queue.push(later);
        assert_eq!(
            queue.len(),
            1,
            "premise: the later proof took the earlier one's place"
        );
        let given = given_up("superseded", &earlier);
        eprintln!("REACH seat-hold-given-up-superseded given={given}");
        assert!(
            given,
            "KEPT-SUPERSEDED: a queued proof a later one superseded was not given up"
        );
    }

    /// A queued proof a delivered one supersedes is given up.
    #[test]
    fn a_queued_proof_a_delivered_one_supersedes_is_given_up() {
        let (_, view) = settled_view();
        let queue = SubmitRetryQueue::reading_slots(view);
        let earlier = storage_proof_bundle(1, &[(8, 1495, true, true)], 64);
        let delivered = storage_proof_bundle(1, &[(8, 1495, false, true)], 64);
        queue.push(earlier.clone());
        let delivered =
            StorageProofSubmission::of(&delivered).expect("premise: a storage epoch proof");
        assert_eq!(
            queue.delivered(&delivered),
            1,
            "premise: the queued proof was dropped"
        );
        let given = given_up("superseded", &earlier);
        eprintln!("REACH seat-hold-given-up-delivered-superseded given={given}");
        assert!(
            given,
            "KEPT-DELIVERED-SUPERSEDED: a queued proof a delivered one superseded was not given up"
        );
    }

    /// A queued proof one sent again from the queue supersedes once an
    /// archive takes it is given up (read, 2026-11-23: the resend path had
    /// its own copy of the supersede give-up).
    #[tokio::test]
    async fn a_queued_proof_a_resent_one_supersedes_is_given_up() {
        let queue = Arc::new(SubmitRetryQueue::default());
        let earlier = storage_proof_bundle(1, &[(13, 1495, true, true)], 8);
        let seal_only = storage_proof_bundle(1, &[(13, 1495, true, false)], 8);
        queue.push(earlier);
        queue.push(seal_only.clone());
        assert_eq!(
            queue.len(),
            2,
            "premise: a seal alone does not supersede the earlier seal and settlement"
        );
        let sends = Arc::new(AtomicUsize::new(0));
        let counted = sends.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |_| {
                counted.fetch_add(1, Ordering::Relaxed);
                async {
                    Delivery {
                        accepted: 1,
                        ..Default::default()
                    }
                }
            },
            || Some(1),
        )
        .await;
        assert_eq!(queue.len(), 0, "premise: the queue emptied");
        assert_eq!(
            sends.load(Ordering::Relaxed),
            1,
            "premise: the earlier proof went first and its delivery took the seal alone off the queue"
        );
        let given = given_up("superseded", &seal_only);
        eprintln!("REACH seat-hold-given-up-resent-superseded given={given}");
        assert!(
            given,
            "KEPT-RESENT-SUPERSEDED: a queued proof a resent one superseded was not given up"
        );
    }

    /// A copy of the same proof bytes queued later takes the earlier copy's
    /// place without giving it up: the proof goes on, and giving it up
    /// would take back its stamps (read, 2026-11-23).
    #[test]
    fn a_copy_of_the_same_proof_queued_later_is_not_given_up() {
        let (_, view) = settled_view();
        let queue = SubmitRetryQueue::reading_slots(view);
        let proof = proof_in(&storage_proof_bundle(1, &[(8, 1495, false, true)], 64));
        let (first, copy) = (bundle_of(&proof, 1), bundle_of(&proof, 2));
        queue.push(first.clone());
        queue.push(copy);
        assert_eq!(
            queue.len(),
            1,
            "premise: the copy took the first one's place"
        );
        let given = given_up("superseded", &first);
        eprintln!("REACH seat-hold-same-copy given={given}");
        assert!(
            !given,
            "COPY-GIVEN-UP: a proof's earlier copy was given up as its later copy took its place"
        );
    }

    /// A queued proof dropped for a seat this node's view shows sealed is
    /// given up: its other seats' retries go at once.
    #[test]
    fn a_queued_proof_dropped_as_settled_is_given_up() {
        let (settled, view) = settled_view();
        let queue = SubmitRetryQueue::reading_slots(view);
        let group = storage_proof_bundle(1, &[(7, 1495, true, false), (9, 1495, true, false)], 8);
        queue.push(group.clone());
        settled.lock().unwrap().sealed.insert((9, 1497));
        queue.drop_settled(FAST, &|| Some(5));
        assert_eq!(queue.len(), 0, "premise: the proof was dropped");
        let given = given_up("settled", &group);
        eprintln!("REACH seat-hold-given-up-dropped given={given}");
        assert!(
            given,
            "KEPT-DROPPED: a queued proof dropped as settled was not given up"
        );
    }

    /// A proof sent again from the queue, taken as one of its seats
    /// settled, is given up: GLOBAL refuses it whole.
    #[tokio::test]
    async fn a_resent_proof_taken_as_its_seat_settled_is_given_up() {
        let (settled, view) = settled_view();
        let queue = Arc::new(SubmitRetryQueue::reading_slots(view));
        let group = storage_proof_bundle(1, &[(10, 1495, true, true), (11, 1495, false, true)], 8);
        queue.push(group.clone());
        let flip = settled.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |_| {
                flip.lock().unwrap().closed.insert((11, 1495));
                async {
                    Delivery {
                        accepted: 1,
                        ..Default::default()
                    }
                }
            },
            || Some(1),
        )
        .await;
        assert_eq!(queue.len(), 0, "premise: an archive took it");
        let given = given_up("settled", &group);
        eprintln!("REACH seat-hold-given-up-resent-settled given={given}");
        assert!(
            given,
            "KEPT-RESENT-SETTLED: a resent proof taken as its seat settled was not given up"
        );
    }

    /// A proof sent again from the queue and refused for good by every
    /// archive is given up.
    #[tokio::test]
    async fn a_resent_proof_every_archive_refuses_for_good_is_given_up() {
        let queue = Arc::new(SubmitRetryQueue::default());
        let proof = storage_proof_bundle(1, &[(12, 1495, false, true)], 8);
        queue.push(proof.clone());
        run_retries(
            queue.clone(),
            FAST,
            |_| async { Delivery::default() },
            || Some(1),
        )
        .await;
        assert_eq!(queue.len(), 0, "premise: it was dropped");
        let given = given_up("refused", &proof);
        eprintln!("REACH seat-hold-given-up-resent-refused given={given}");
        assert!(
            given,
            "KEPT-RESENT-REFUSED: a resent proof refused for good was not given up"
        );
    }

    /// A queued submission delivered when sent again logs one line per
    /// delivery, naming its kind and how many sends it took; a resend
    /// still refused logs none of it. Until 2026-11-29 a delivery on a
    /// resend logged nothing, so a refused committee handoff's fate was
    /// not in the log.
    #[tokio::test]
    async fn a_queued_submission_delivered_when_sent_again_logs_once() {
        use quil_execution::global_intrinsic::handoff::TYPE_COMMITTEE_HANDOFF;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let handoff = CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_COMMITTEE_HANDOFF,
                inner_bytes: TYPE_COMMITTEE_HANDOFF.to_be_bytes().repeat(8),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap();
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(handoff.clone());
        queue.push(b"two".to_vec());
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent = sends.clone();
        run_retries(
            queue.clone(),
            FAST,
            move |_| {
                // The first resend is refused for now; each later one lands.
                let first = sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                async move {
                    if first {
                        Delivery {
                            retry: 1,
                            refusals: vec!["a: rank buffer full".into()],
                            ..Default::default()
                        }
                    } else {
                        Delivery {
                            accepted: 1,
                            ..Default::default()
                        }
                    }
                }
            },
            || None,
        )
        .await;
        assert_eq!(queue.len(), 0, "premise: both were delivered");
        let lines = logs.lines("queued prover submission delivered when sent again");
        eprintln!("REACH resend-delivered lines={}", lines.len());
        assert_eq!(
            lines.len(),
            2,
            "RESEND-DELIVERED: one line per delivery on a resend: {lines:?}"
        );
        assert!(
            lines[0].contains("kind=\"committee_handoff\"")
                || lines[0].contains("kind=committee_handoff"),
            "RESEND-DELIVERED: the line names no kind: {}",
            lines[0]
        );
        assert!(
            lines[0].contains(" attempts=2 ") && lines[1].contains(" attempts=1 "),
            "RESEND-DELIVERED: the lines name no send count: {lines:?}"
        );
    }

    /// A proof a full retry queue drops is given up.
    #[test]
    fn a_proof_a_full_queue_drops_is_given_up() {
        let queue = SubmitRetryQueue::default();
        let bundles = overfull_queue(1);
        let oldest = bundles[0].clone();
        for bundle in bundles {
            queue.push(bundle);
        }
        assert_eq!(queue.len(), super::RETRY_MAX_MESSAGES, "premise: full");
        let given = given_up("evicted", &oldest);
        eprintln!("REACH seat-hold-given-up-evicted given={given}");
        assert!(
            given,
            "KEPT-EVICTED: a proof a full queue dropped was not given up"
        );
    }

    /// A proof holding a seat this node's view shows settled, not sent, is
    /// given up.
    #[tokio::test]
    async fn a_proof_not_sent_for_a_settled_seat_is_given_up() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let (settled, view) = settled_view();
        settled.lock().unwrap().closed.insert((9, 1495));
        let transport = transport_to(None, view).await;
        let group = storage_proof_bundle(1, &[(8, 1495, false, true), (9, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(group.clone()).await;
        assert_eq!(transport.retry_queue.len(), 0, "premise: not queued");
        let given = given_up("settled", &group);
        eprintln!("REACH seat-hold-given-up-not-sent given={given}");
        assert!(
            given,
            "KEPT-NOT-SENT: a proof not sent for a settled seat was not given up"
        );
    }

    /// A proof an archive takes as one of its seats settles is given up:
    /// GLOBAL refuses it whole.
    #[tokio::test]
    async fn a_proof_taken_as_its_seat_settled_is_given_up() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let (settled, view) = settled_view();
        let flip = settled.clone();
        let handler: quil_rpc::SubmitHandler = Arc::new(move |_request| {
            flip.lock().unwrap().closed.insert((9, 1495));
            Box::pin(async { Ok(()) })
        });
        let transport = transport_to(Some(archive_answering(handler).await), view).await;
        let group = storage_proof_bundle(1, &[(8, 1495, false, true), (9, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(group.clone()).await;
        assert!(
            settled.lock().unwrap().closed.contains(&(9, 1495)),
            "premise: the archive took it"
        );
        let given = given_up("settled", &group);
        eprintln!("REACH seat-hold-given-up-taken-settled given={given}");
        assert!(
            given,
            "KEPT-TAKEN-SETTLED: a proof taken as its seat settled was not given up"
        );
    }

    /// A proof every archive refuses for good is given up.
    #[tokio::test]
    async fn a_proof_every_archive_refuses_for_good_is_given_up() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let handler: quil_rpc::SubmitHandler = Arc::new(|_request| {
            Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid("invalid proof")) })
        });
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive_answering(handler).await), view).await;
        let proof = storage_proof_bundle(1, &[(13, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(proof.clone()).await;
        assert_eq!(transport.retry_queue.len(), 0, "premise: not queued");
        let given = given_up("refused", &proof);
        eprintln!("REACH seat-hold-given-up-refused given={given}");
        assert!(
            given,
            "KEPT-REFUSED: a proof every archive refused for good was not given up"
        );
    }

    /// An archive's reply refusing a storage epoch proof as a finalized
    /// GLOBAL frame applied a seat part it carries, worded as an archive
    /// words it (`master_node::grpc`).
    fn applied_reply() -> String {
        format!(
            "message collector rejected: {} (rank 0, executed 1495, head 1495)",
            quil_engine::message_collector::Refusal::AppliedSeatPart.reason()
        )
    }

    /// A proof every archive refuses as a finalized GLOBAL frame applied a
    /// seat part it carries is settled, not a failed duty: given up as
    /// settled in one info line, no archive's refusal of it warning. Until
    /// 2026-12 the proof and each archive's refusal of it warned.
    #[tokio::test]
    async fn a_proof_refused_as_already_applied_is_given_up_at_info() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let logs = Logs::capture();
        let handler: quil_rpc::SubmitHandler = Arc::new(|_request| {
            Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid(applied_reply())) })
        });
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive_answering(handler).await), view).await;
        let proof = storage_proof_bundle(1, &[(15, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(proof.clone()).await;
        assert_eq!(transport.retry_queue.len(), 0, "premise: not queued");
        let settled = logs.lines("storage epoch proof already applied");
        let refused = logs.lines("refused by every archive");
        let archive_warned: Vec<String> = logs
            .lines("gRPC submit failed")
            .into_iter()
            .filter(|line| line.contains("WARN"))
            .collect();
        let given = given_up("settled", &proof);
        eprintln!(
            "REACH applied-first settled={} refused={} archive_warned={} given={given}",
            settled.len(),
            refused.len(),
            archive_warned.len()
        );
        assert!(
            settled.len() == 1 && settled[0].contains("INFO") && refused.is_empty(),
            "APPLIED-NOT-INFO: a proof refused as already applied did not log one info line: \
             {settled:?} {refused:?}"
        );
        assert!(
            archive_warned.is_empty(),
            "APPLIED-ARCHIVE-WARNED: an archive's refusal of an applied proof warned: {archive_warned:?}"
        );
        assert!(
            given,
            "APPLIED-NOT-GIVEN-UP: a proof refused as already applied was not given up as settled"
        );
        assert_eq!(
            sent_counts(&transport, "storage epoch proof"),
            SendCounts {
                attempted: 1,
                settled: 1,
                ..SendCounts::default()
            },
            "applied_count: a proof refused as already applied"
        );
    }

    /// A proof sent again from the queue and refused as already applied is
    /// given up as settled in one info line, as on its first send.
    #[tokio::test]
    async fn a_resent_proof_refused_as_already_applied_is_given_up_at_info() {
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        let proof = storage_proof_bundle(1, &[(16, 1495, false, true)], 8);
        queue.push(proof.clone());
        run_retries(
            queue.clone(),
            FAST,
            |_| async {
                Delivery {
                    refusals: vec![format!("unpinned#1: InvalidArgument: {}", applied_reply())],
                    ..Delivery::default()
                }
            },
            || Some(1),
        )
        .await;
        assert_eq!(queue.len(), 0, "premise: it was dropped");
        let settled = logs.lines("storage epoch proof already applied");
        let refused = logs.lines("refused by every archive");
        let given = given_up("settled", &proof);
        eprintln!(
            "REACH applied-resent settled={} refused={} given={given}",
            settled.len(),
            refused.len()
        );
        assert!(
            settled.len() == 1 && settled[0].contains("INFO") && refused.is_empty(),
            "APPLIED-NOT-INFO: a resent proof refused as already applied did not log one info line: \
             {settled:?} {refused:?}"
        );
        assert!(
            given,
            "APPLIED-NOT-GIVEN-UP: a resent proof refused as already applied was not given up as settled"
        );
    }

    /// A proof every archive refuses for good for another reason still
    /// warns, given up as refused.
    #[tokio::test]
    async fn a_proof_refused_for_good_otherwise_still_warns() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let logs = Logs::capture();
        let handler: quil_rpc::SubmitHandler = Arc::new(|_request| {
            Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid("invalid proof")) })
        });
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive_answering(handler).await), view).await;
        let proof = storage_proof_bundle(1, &[(17, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(proof.clone()).await;
        assert_eq!(transport.retry_queue.len(), 0, "premise: not queued");
        let refused = logs.lines("refused by every archive");
        let settled = logs.lines("storage epoch proof already applied");
        let given = given_up("refused", &proof);
        eprintln!(
            "REACH applied-other refused={} settled={} given={given}",
            refused.len(),
            settled.len()
        );
        assert!(
            refused.len() == 1 && refused[0].contains("WARN") && settled.is_empty() && given,
            "REFUSED-NOT-WARNED: a proof refused for good as invalid did not warn and give up as refused: \
             {refused:?} {settled:?} given={given}"
        );
    }

    /// One archive refusing a proof as already applied settles it, though
    /// another refuses it for good for another reason: GLOBAL refuses it
    /// whole, so it is given up as settled in one info line.
    #[tokio::test]
    async fn a_proof_one_archive_refuses_as_applied_and_another_as_invalid_is_settled() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let logs = Logs::capture();
        let applied: quil_rpc::SubmitHandler = Arc::new(|_request| {
            Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid(applied_reply())) })
        });
        let invalid: quil_rpc::SubmitHandler = Arc::new(|_request| {
            Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid("invalid proof")) })
        });
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive_answering(applied).await), view).await;
        transport
            .archive_pool
            .add(archive_answering(invalid).await)
            .await;
        let proof = storage_proof_bundle(1, &[(18, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(proof.clone()).await;
        assert_eq!(transport.retry_queue.len(), 0, "premise: not queued");
        let settled = logs.lines("storage epoch proof already applied");
        let refused = logs.lines("refused by every archive");
        let given = given_up("settled", &proof);
        eprintln!(
            "REACH applied-mixed-first settled={} refused={} given={given}",
            settled.len(),
            refused.len()
        );
        assert!(
            settled.len() == 1 && settled[0].contains("INFO") && refused.is_empty() && given,
            "MIXED-NOT-SETTLED: a proof one archive refused as applied and another as invalid was not \
             given up as settled at info: {settled:?} {refused:?} given={given}"
        );
    }

    /// A proof sent again from the queue, one archive refusing it as
    /// already applied and another for good otherwise, is given up as
    /// settled in one info line, as on its first send.
    #[tokio::test]
    async fn a_resent_proof_one_archive_refuses_as_applied_and_another_as_invalid_is_settled() {
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        let proof = storage_proof_bundle(1, &[(19, 1495, false, true)], 8);
        queue.push(proof.clone());
        run_retries(
            queue.clone(),
            FAST,
            |_| async {
                Delivery {
                    refusals: vec![
                        format!("unpinned#1: InvalidArgument: {}", applied_reply()),
                        "unpinned#2: InvalidArgument: invalid proof".into(),
                    ],
                    ..Delivery::default()
                }
            },
            || Some(1),
        )
        .await;
        assert_eq!(queue.len(), 0, "premise: it was dropped");
        let settled = logs.lines("storage epoch proof already applied");
        let refused = logs.lines("refused by every archive");
        let given = given_up("settled", &proof);
        eprintln!(
            "REACH applied-mixed-resent settled={} refused={} given={given}",
            settled.len(),
            refused.len()
        );
        assert!(
            settled.len() == 1 && settled[0].contains("INFO") && refused.is_empty() && given,
            "MIXED-NOT-SETTLED: a resent proof one archive refused as applied and another as invalid \
             was not given up as settled at info: {settled:?} {refused:?} given={given}"
        );
    }

    /// One archive refusing a proof as already applied while another
    /// refuses it for room leaves it queued: an archive asking for a retry
    /// outranks the refusal as applied, as before.
    #[tokio::test]
    async fn a_proof_one_archive_refuses_as_applied_and_another_for_room_stays_queued() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let logs = Logs::capture();
        let applied: quil_rpc::SubmitHandler = Arc::new(|_request| {
            Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid(applied_reply())) })
        });
        let (_, view) = settled_view();
        let transport = transport_to(Some(archive_answering(applied).await), view).await;
        let (full, seen) = full_archive().await;
        transport.archive_pool.add(full).await;
        let proof = storage_proof_bundle(1, &[(20, 1495, false, true)], 64);
        let _ = transport.publish_prover_bundle(proof.clone()).await;
        assert_eq!(
            seen.load(Ordering::SeqCst),
            1,
            "premise: the full archive was sent to"
        );
        let queued = transport.retry_queue.len();
        let settled = logs.lines("storage epoch proof already applied");
        let given = given_up("settled", &proof);
        eprintln!(
            "REACH applied-room-first queued={queued} settled={} given={given}",
            settled.len()
        );
        assert!(
            queued == 1 && settled.is_empty() && !given,
            "MIXED-ROOM-NOT-QUEUED: a proof one archive refused as applied and another for room was \
             not kept queued: queued={queued} {settled:?} given={given}"
        );
    }

    /// A proof sent again from the queue, one archive refusing it as
    /// already applied while another refuses it for room, stays queued and
    /// goes at the next round.
    #[tokio::test]
    async fn a_resent_proof_one_archive_refuses_as_applied_and_another_for_room_stays_queued() {
        let logs = Logs::capture();
        let queue = Arc::new(SubmitRetryQueue::default());
        let proof = storage_proof_bundle(1, &[(21, 1495, false, true)], 8);
        queue.push(proof.clone());
        let sends = Arc::new(AtomicUsize::new(0));
        // The first round's answer is mixed; the next round's takes it.
        let submit = {
            let sends = sends.clone();
            move |_bytes: Vec<u8>| {
                let first = sends.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if first {
                        Delivery {
                            retry: 1,
                            room: 1,
                            refusals: vec![
                                format!("unpinned#1: InvalidArgument: {}", applied_reply()),
                                "unpinned#2: ResourceExhausted: message collector rejected: rank buffer full"
                                    .into(),
                            ],
                            ..Delivery::default()
                        }
                    } else {
                        Delivery {
                            accepted: 1,
                            ..Delivery::default()
                        }
                    }
                }
            }
        };
        tokio::time::timeout(
            Duration::from_secs(30),
            run_retries(queue.clone(), FAST, submit, || Some(1)),
        )
        .await
        .expect("premise: the worker stops once the queue empties");
        let sends = sends.load(Ordering::SeqCst);
        let settled = logs.lines("storage epoch proof already applied");
        let given = given_up("settled", &proof);
        eprintln!(
            "REACH applied-room-resent sends={sends} settled={} given={given}",
            settled.len()
        );
        assert!(
            sends == 2 && settled.is_empty() && !given,
            "MIXED-ROOM-NOT-QUEUED: a resent proof one archive refused as applied and another for room \
             was not kept queued for the next round: sends={sends} {settled:?} given={given}"
        );
    }

    /// A reward proof: a shard frame header for shard frame `frame`,
    /// anchored to GLOBAL frame `anchor`, in a one-request bundle.
    fn reward_proof_bundle(frame: u64, anchor: u64) -> Vec<u8> {
        crate::master_node::reward_proofs::prover_bundle(
            quil_execution::global_intrinsic::frame_header::FrameHeader {
                address: vec![0x0a; 32],
                frame_number: frame,
                global_frame_number: anchor,
                ..Default::default()
            }
            .to_canonical_bytes()
            .unwrap(),
        )
        .unwrap()
    }

    /// A burst of reward proofs larger than twice the slots of the shared
    /// connection, to an archive that answers none of them until the burst
    /// has failed: the first 64 time out sending, the rest time out
    /// waiting for a slot (as a slow uplink holds them). Each is sent again
    /// until the archive takes it; they used to be dropped, and GLOBAL
    /// credited none of them.
    #[tokio::test]
    async fn a_burst_of_reward_proofs_past_the_slot_deadline_is_sent_again_until_taken() {
        use quil_engine::prover_message_transport::ProverMessageTransport;
        use std::sync::atomic::AtomicBool;
        const BURST: u64 = 2 * quil_rpc::archive_client::SUBMISSIONS_IN_FLIGHT as u64 + 2;
        let logs = Logs::capture_to(tracing::Level::DEBUG);
        let open = Arc::new(AtomicBool::new(false));
        let taken = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let handler: quil_rpc::SubmitHandler = {
            let (open, taken) = (open.clone(), taken.clone());
            Arc::new(move |request| {
                let (open, taken) = (open.clone(), taken.clone());
                Box::pin(async move {
                    if !open.load(Ordering::SeqCst) {
                        // Held past the sender's deadline.
                        std::future::pending::<()>().await;
                    }
                    taken.lock().unwrap().insert(request.into_inner().data);
                    Ok(())
                })
            })
        };
        let address = serve_archive(handler, Default::default()).await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(address).await;
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let proofs: Vec<Vec<u8>> = (1..=BURST)
            .map(|frame| reward_proof_bundle(frame, 100))
            .collect();
        let sent = futures::future::join_all(
            proofs
                .iter()
                .map(|proof| transport.publish_prover_bundle(proof.clone())),
        )
        .await;
        // The premise: every send failed, some waiting for a slot.
        let failed = sent.iter().filter(|sent| sent.is_err()).count();
        assert_eq!(failed as u64, BURST, "no archive took any: {sent:?}");
        let slot_wait =
            "every submission slot on the shared connection stayed taken past the deadline";
        let slot_waits = logs
            .lines("gRPC submit failed")
            .iter()
            .filter(|line| line.contains(slot_wait))
            .count();
        assert!(slot_waits > 0, "some waited for a slot past the deadline");
        eprintln!("REACH reward-proof burst failed={failed} slot_waits={slot_waits}");
        assert_eq!(
            transport.retry_queue.len() as u64,
            BURST,
            "every reward proof that failed is queued to be sent again; failed={failed} slot_waits={slot_waits}"
        );
        open.store(true, Ordering::SeqCst);
        // Wait on progress: each round of resends takes more of them.
        let mut last = (0, tokio::time::Instant::now());
        loop {
            let count = taken.lock().unwrap().len();
            if count as u64 == BURST {
                break;
            }
            if count > last.0 {
                last = (count, tokio::time::Instant::now());
            }
            assert!(
                last.1.elapsed() < Duration::from_secs(90),
                "resends stalled at {count} of {BURST} taken"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let taken = taken.lock().unwrap();
        assert!(
            proofs.iter().all(|proof| taken.contains(proof)),
            "each proof taken"
        );
        assert_eq!(transport.retry_queue.len(), 0, "the queue drained");
    }

    /// A reward proof is sent again until this node's GLOBAL frame reaches
    /// the last that can pack it (its anchor, plus one, plus the lockstep
    /// window), or the give-up time passes first (no frame known, or the
    /// frames stalled); a header naming no anchor is not sent again after a
    /// failure that tells nothing about it.
    #[test]
    fn a_reward_proofs_window_ends_at_the_last_frame_that_packs_it() {
        use crate::master_node::reward_proofs::RewardProofDelivery;
        use quil_execution::global_intrinsic::frame_header::{
            anchor_in_window, STORAGE_ANCHOR_LOCKSTEP_WINDOW,
        };
        let last = 100 + 1 + STORAGE_ANCHOR_LOCKSTEP_WINDOW;
        let reward = super::RewardProof::of(&reward_proof_bundle(7, 100)).expect("a reward proof");
        assert_eq!(reward.window_end, Some(last));
        assert!(anchor_in_window(100, last) && !anchor_in_window(100, last + 1));
        eprintln!("REACH reward-proof window");
        assert!(super::windowed(None, Some(&reward)), "anchored_resent");
        assert!(!super::windowed(
            None,
            super::RewardProof::of(&reward_proof_bundle(7, 0)).as_ref()
        ));
        assert_eq!(super::RewardProof::of(b"other"), None);
        let now = std::time::Instant::now();
        assert_eq!(reward.over(now, FAST, Some(last - 1)), None);
        assert_eq!(
            reward.over(now, FAST, Some(last)),
            Some(RewardProofDelivery::WindowEnded),
            "window_end_drops"
        );
        assert_eq!(reward.over(now, FAST, None), None);
        let long_ago = now - FAST.give_up;
        assert_eq!(
            reward.over(long_ago, FAST, None),
            Some(RewardProofDelivery::GaveUp)
        );
        assert_eq!(
            reward.over(long_ago, FAST, Some(last - 1)),
            Some(RewardProofDelivery::GaveUp),
            "stalled_frame_gives_up"
        );
    }

    /// A queued reward proof no archive takes is sent again each round
    /// until the window ends, then dropped and the queue's worker stops.
    #[tokio::test]
    async fn a_queued_reward_proof_is_sent_until_its_window_ends() {
        use std::sync::atomic::AtomicU64;
        let last = 100
            + 1
            + quil_execution::global_intrinsic::frame_header::STORAGE_ANCHOR_LOCKSTEP_WINDOW;
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(reward_proof_bundle(7, 100));
        let sends = Arc::new(AtomicUsize::new(0));
        let frame = Arc::new(AtomicU64::new(last - 1));
        let submit = {
            let sends = sends.clone();
            move |_bytes: Vec<u8>| {
                sends.fetch_add(1, Ordering::SeqCst);
                async {
                    Delivery {
                        retry: 1,
                        refusals: vec![
                            "…aB3cD9: submit rejected: Cancelled: Timeout expired".into()
                        ],
                        ..Default::default()
                    }
                }
            }
        };
        let worker = tokio::spawn(run_retries(queue.clone(), FAST, submit, {
            let frame = frame.clone();
            move || Some(frame.load(Ordering::SeqCst))
        }));
        while sends.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(queue.len(), 1, "kept while its window lasts");
        eprintln!("REACH reward-proof window-run");
        frame.store(last, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .expect("window_run_dropped: the worker stops once the queue empties")
            .unwrap();
        assert_eq!(queue.len(), 0, "dropped as its window ended");
    }

    /// A reward proof naming no anchor, refused for now by every archive
    /// each round (a full mempool), is given up its give-up time after it
    /// was queued, however the frames advance: it has no window end to
    /// wait for. It ends each round at itself, so while kept it would hold
    /// back every message queued behind it.
    #[tokio::test]
    async fn an_unanchored_reward_proof_refused_for_now_is_given_up_while_the_frames_advance() {
        use crate::master_node::reward_proofs::delivery_counts;
        use std::sync::atomic::AtomicU64;
        let before = delivery_counts();
        let queue = Arc::new(SubmitRetryQueue::default());
        let queued = std::time::Instant::now();
        queue.push(reward_proof_bundle(7, 0));
        assert!(!queue.pending.lock().unwrap()[0].windowed(), "not windowed");
        let sends = Arc::new(AtomicUsize::new(0));
        let frame = Arc::new(AtomicU64::new(100));
        // A frame per round, each round a back-off of at most 20 ms.
        let submit = {
            let (frame, sends) = (frame.clone(), sends.clone());
            move |_bytes: Vec<u8>| {
                sends.fetch_add(1, Ordering::SeqCst);
                frame.fetch_add(1, Ordering::SeqCst);
                async {
                    Delivery {
                        retry: 1,
                        room: 1,
                        refusals: vec![
                            "…aB3cD9: submit rejected: ResourceExhausted: rank buffer full".into(),
                        ],
                        ..Default::default()
                    }
                }
            }
        };
        let timing = RetryTiming {
            give_up: Duration::from_millis(300),
            ..FAST
        };
        let worker = tokio::spawn(run_retries(queue.clone(), timing, submit, {
            let frame = frame.clone();
            move || Some(frame.load(Ordering::SeqCst))
        }));
        tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "unanchored_gave_up: given up and the worker stopped; still queued after {} sends, frame {}",
                    sends.load(Ordering::SeqCst),
                    frame.load(Ordering::SeqCst)
                )
            })
            .unwrap();
        eprintln!("REACH reward-proof unanchored give-up");
        let sends = sends.load(Ordering::SeqCst);
        assert!(
            sends >= 2,
            "the frames advanced while it was kept: {sends} sends"
        );
        assert!(
            queued.elapsed() >= timing.give_up,
            "kept until its give-up time"
        );
        assert_eq!(queue.len(), 0);
        assert_eq!(
            delivery_counts().gave_up - before.gave_up,
            1,
            "dropped as given up"
        );
    }

    /// A queued reward proof is given up once the give-up time passes
    /// though this node's GLOBAL frame stalled short of its window's end:
    /// it gets a fate, and the queue's worker stops.
    #[tokio::test]
    async fn a_reward_proof_is_given_up_while_the_global_frame_stalls() {
        let timing = RetryTiming {
            give_up: Duration::from_millis(300),
            ..FAST
        };
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(reward_proof_bundle(7, 100));
        let sends = Arc::new(AtomicUsize::new(0));
        let submit = {
            let sends = sends.clone();
            move |_bytes: Vec<u8>| {
                sends.fetch_add(1, Ordering::SeqCst);
                async {
                    Delivery {
                        retry: 1,
                        refusals: vec![
                            "…aB3cD9: submit rejected: Cancelled: Timeout expired".into()
                        ],
                        ..Default::default()
                    }
                }
            }
        };
        // Stalled one frame past its anchor: its window never ends.
        let worker = tokio::spawn(run_retries(queue.clone(), timing, submit, || Some(101)));
        while sends.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        eprintln!("REACH reward-proof stalled");
        tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .expect("stalled_frame_gave_up: the worker stops once the queue empties")
            .unwrap();
        assert_eq!(queue.len(), 0, "given up");
    }

    /// What became of each reward proof sent reaches the interval's
    /// summary: taken, queued to be sent again, or refused.
    #[tokio::test]
    async fn a_sent_reward_proofs_fate_is_counted_for_the_summary() {
        use crate::master_node::reward_proofs::delivery_counts;
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let (taking, _) = counting_archive(Duration::ZERO).await;
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unreachable = closed.local_addr().unwrap().to_string();
        drop(closed);
        let refusing = serve_archive(
            Arc::new(|_| {
                Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid("invalid header")) })
            }),
            Default::default(),
        )
        .await;
        let transport = |address: String| async move {
            let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
            pool.add(address).await;
            super::ProdProverMessageTransport {
                archive_pool: pool,
                clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
                p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
                falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
                publish_to_blossomsub: false,
                retry_queue: Default::default(),
                join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
            }
        };
        let before = delivery_counts();
        let taking = transport(taking).await;
        taking
            .publish_prover_bundle(reward_proof_bundle(1, 100))
            .await
            .unwrap();
        let unreachable = transport(unreachable).await;
        let queued = unreachable
            .publish_prover_bundle(reward_proof_bundle(2, 100))
            .await;
        assert!(
            queued.is_err() && unreachable.retry_queue.len() == 1,
            "{queued:?}"
        );
        let refusing = transport(refusing).await;
        let dropped = refusing
            .publish_prover_bundle(reward_proof_bundle(3, 100))
            .await;
        assert!(
            dropped.is_err() && refusing.retry_queue.len() == 0,
            "{dropped:?}"
        );
        let after = delivery_counts();
        eprintln!("REACH reward-proof counted");
        assert_eq!(
            (
                after.delivered - before.delivered,
                after.queued - before.queued,
                after.refused - before.refused,
            ),
            (1, 1, 1),
            "fates_counted"
        );
    }

    /// One queued reward proof refused every round holds back no other,
    /// nor does an older message without a window refused every round:
    /// each queued proof goes once before any goes twice, and every other
    /// is taken.
    #[tokio::test]
    async fn a_reward_proof_refused_every_round_holds_back_no_other() {
        const PROOFS: u64 = 5;
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(b"other".to_vec());
        let proofs: Vec<Vec<u8>> = (1..=PROOFS)
            .map(|frame| reward_proof_bundle(frame, 100))
            .collect();
        for proof in &proofs {
            queue.push(proof.clone());
        }
        assert_eq!(queue.len() as u64, PROOFS + 1, "every proof queued");
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let submit = {
            let (log, refused) = (log.clone(), proofs[0].clone());
            move |bytes: Vec<u8>| {
                let taken = bytes != refused && bytes != b"other";
                log.lock().unwrap().push(bytes);
                async move {
                    if taken {
                        Delivery {
                            accepted: 1,
                            ..Default::default()
                        }
                    } else {
                        Delivery {
                            retry: 1,
                            refusals: vec![
                                "…aB3cD9: submit rejected: Cancelled: Timeout expired".into()
                            ],
                            ..Default::default()
                        }
                    }
                }
            }
        };
        // Its window lasts throughout.
        let worker = tokio::spawn(run_retries(queue.clone(), FAST, submit, || Some(100)));
        let first_round = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let first = log
                    .lock()
                    .unwrap()
                    .get(..PROOFS as usize)
                    .map(<[_]>::to_vec);
                if let Some(first) = first {
                    break first;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("sends");
        eprintln!("REACH reward-proof round");
        assert!(
            proofs.iter().all(|proof| first_round.contains(proof)),
            "refused_holds_none: each queued proof goes once before any goes twice: {} of {PROOFS} \
             in the first sends",
            proofs.iter().filter(|proof| first_round.contains(proof)).count()
        );
        while queue.len() > 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let pending = queue.pending.lock().unwrap();
        let held: Vec<&[u8]> = pending.iter().map(|queued| &queued.bytes[..]).collect();
        assert!(
            held.contains(&&proofs[0][..]) && held.contains(&&b"other"[..]),
            "only the refused ones stay"
        );
        drop(pending);
        worker.abort();
    }

    /// A reward proof a full retry queue drops is counted as dropped for
    /// the interval's summary.
    #[test]
    fn a_reward_proof_dropped_from_the_full_queue_is_counted() {
        use crate::master_node::reward_proofs::delivery_counts;
        let queue = SubmitRetryQueue::default();
        // Bundles carry their time of making: each is made once.
        let rewards: Vec<Vec<u8>> = (1..=super::RETRY_MAX_MESSAGES as u64 + 1)
            .map(|frame| reward_proof_bundle(frame, 100))
            .collect();
        let before = delivery_counts();
        for reward in &rewards {
            queue.push(reward.clone());
        }
        assert_eq!(queue.len(), super::RETRY_MAX_MESSAGES);
        eprintln!("REACH reward-proof queue-full");
        let after = delivery_counts();
        assert_eq!(
            (
                after.queued - before.queued,
                after.queue_full - before.queue_full
            ),
            (super::RETRY_MAX_MESSAGES as u64 + 1, 1),
            "queue_full_counted"
        );
    }

    /// A full retry queue drops its oldest reward proof first, keeping an
    /// older storage epoch proof and lifecycle message: a lifecycle message
    /// is built again only once its retry fence lapses.
    #[test]
    fn a_full_retry_queue_drops_its_oldest_reward_proof_first() {
        let queue = SubmitRetryQueue::default();
        let proof = storage_proof_bundle(1, &[(7, 1335, false, true)], 64);
        queue.push(proof.clone());
        queue.push(b"other".to_vec());
        // Bundles carry their time of making: each is made once.
        let rewards: Vec<Vec<u8>> = (1..=super::RETRY_MAX_MESSAGES as u64 - 1)
            .map(|frame| reward_proof_bundle(frame, 100))
            .collect();
        let (newest, older) = rewards.split_last().unwrap();
        for reward in older {
            queue.push(reward.clone());
        }
        assert_eq!(queue.len(), super::RETRY_MAX_MESSAGES, "the queue is full");
        queue.push(newest.clone());
        eprintln!("REACH reward-proof eviction");
        let pending = queue.pending.lock().unwrap();
        let held: Vec<&[u8]> = pending.iter().map(|queued| &queued.bytes[..]).collect();
        assert_eq!(held.len(), super::RETRY_MAX_MESSAGES);
        assert!(
            held.contains(&&proof[..]) && held.contains(&&b"other"[..]),
            "storage_proof_and_other_kept"
        );
        assert!(
            !held.contains(&&rewards[0][..]),
            "the oldest reward proof went"
        );
        assert!(held.contains(&&rewards[1][..]) && held.contains(&&newest[..]));
    }

    /// A reward proof published again while its copy is queued is folded
    /// into the queued copy, which has its fate: it is not counted as
    /// queued a second time.
    #[tokio::test]
    async fn a_copy_of_a_queued_reward_proof_is_not_counted_as_queued_again() {
        use crate::master_node::reward_proofs::delivery_counts;
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unreachable = closed.local_addr().unwrap().to_string();
        drop(closed);
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(unreachable).await;
        let transport = super::ProdProverMessageTransport {
            archive_pool: pool,
            clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
            p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
            falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
            publish_to_blossomsub: false,
            retry_queue: Default::default(),
            join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
        };
        let proof = reward_proof_bundle(2, 100);
        let before = delivery_counts();
        for _ in 0..2 {
            let sent = transport.publish_prover_bundle(proof.clone()).await;
            assert!(sent.is_err(), "{sent:?}");
        }
        assert_eq!(transport.retry_queue.len(), 1, "one copy queued");
        eprintln!("REACH reward-proof copy");
        assert_eq!(
            delivery_counts().queued - before.queued,
            1,
            "copy_not_counted"
        );
    }

    /// A reward proof queued while a slow chain's GLOBAL frames advance is
    /// kept past its give-up time, counted from the frame's last change: a
    /// frame each 100 ms, its window's 13 frames outlast the 500 ms give-up
    /// time, as mainnet frames over 46 s each outlast its 600 s. Dropped
    /// once its window ends, it is counted so.
    #[tokio::test]
    async fn a_reward_proof_is_kept_past_its_give_up_time_while_the_frames_advance() {
        use crate::master_node::reward_proofs::delivery_counts;
        use std::sync::atomic::AtomicU64;
        let last = 100
            + 1
            + quil_execution::global_intrinsic::frame_header::STORAGE_ANCHOR_LOCKSTEP_WINDOW;
        let tick = Duration::from_millis(100);
        let timing = RetryTiming {
            give_up: Duration::from_millis(500),
            ..FAST
        };
        let before = delivery_counts();
        let queue = Arc::new(SubmitRetryQueue::default());
        let queued = Instant::now();
        queue.push(reward_proof_bundle(7, 100));
        let frame = Arc::new(AtomicU64::new(101));
        let submit = |_bytes: Vec<u8>| async {
            Delivery {
                retry: 1,
                refusals: vec!["…aB3cD9: submit rejected: Cancelled: Timeout expired".into()],
                ..Default::default()
            }
        };
        let worker = tokio::spawn(run_retries(queue.clone(), timing, submit, {
            let frame = frame.clone();
            move || Some(frame.load(Ordering::SeqCst))
        }));
        // A frame a tick, short of its window's end, until its give-up time
        // and a margin passed since it was queued.
        while queued.elapsed() < timing.give_up + 2 * tick {
            tokio::time::sleep(tick).await;
            if frame.load(Ordering::SeqCst) + 1 < last {
                frame.fetch_add(1, Ordering::SeqCst);
            }
        }
        eprintln!("REACH reward-proof frames-advance");
        assert_eq!(
            queue.len(),
            1,
            "kept_while_frames_advance: kept {:?} after queueing, at frame {} of {last}",
            queued.elapsed(),
            frame.load(Ordering::SeqCst)
        );
        frame.store(last, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .expect("the worker stops once its window ends")
            .unwrap();
        let after = delivery_counts();
        assert_eq!(
            (
                after.window_ended - before.window_ended,
                after.gave_up - before.gave_up
            ),
            (1, 0),
            "dropped as its window ended"
        );
    }

    /// A reward proof sent again while its copy is queued, and taken at
    /// that send, takes the queued copy off the queue: counted delivered
    /// once, as taken when sent again. Sent again and refused for good, it
    /// leaves the queued copy its fate.
    #[tokio::test]
    async fn a_copy_of_a_queued_reward_proof_taken_at_its_send_is_counted_delivered_once() {
        use crate::master_node::reward_proofs::delivery_counts;
        use quil_engine::prover_message_transport::ProverMessageTransport;
        let (taking, _) = counting_archive(Duration::ZERO).await;
        let refusing = serve_archive(
            Arc::new(|_| {
                Box::pin(async { Err(quil_rpc::SubmitRefusal::invalid("invalid header")) })
            }),
            Default::default(),
        )
        .await;
        let queue = Arc::new(SubmitRetryQueue::default());
        let transport = |address: String| {
            let queue = queue.clone();
            async move {
                let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
                pool.add(address).await;
                super::ProdProverMessageTransport {
                    archive_pool: pool,
                    clock_store: Arc::new(quil_store::testing::InMemoryClockStore::new()),
                    p2p_handle: quil_p2p::node::P2PHandle::for_test(false),
                    falcon_signing_key: Some(quil_p2p::generate_falcon_signing_key()),
                    publish_to_blossomsub: false,
                    retry_queue: queue,
                    join_header_check: Arc::new(|_: &quil_types::proto::global::GlobalFrame| true),
                }
            }
        };
        let proof = reward_proof_bundle(2, 100);
        let before = delivery_counts();
        queue.push(proof.clone());
        let refused = transport(refusing)
            .await
            .publish_prover_bundle(proof.clone())
            .await;
        assert!(refused.is_err() && queue.len() == 1, "{refused:?}");
        transport(taking)
            .await
            .publish_prover_bundle(proof.clone())
            .await
            .unwrap();
        // The queue's worker sends again what it still holds, and stops
        // once the queue is empty.
        let submit = |_bytes: Vec<u8>| async {
            Delivery {
                accepted: 1,
                ..Default::default()
            }
        };
        let worker = tokio::spawn(run_retries(queue.clone(), FAST, submit, || Some(100)));
        tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .expect("the worker stops once the queue empties")
            .unwrap();
        let after = delivery_counts();
        eprintln!("REACH reward-proof copy-taken");
        assert_eq!(
            (
                after.delivered - before.delivered,
                after.resent - before.resent,
                after.queued - before.queued,
                after.refused - before.refused,
            ),
            (1, 1, 1, 0),
            "copy_delivered_once"
        );
    }

    /// What the retry queue holds as this node shuts down is counted by
    /// kind, its reward proofs as dropped by the shutdown, and the open
    /// interval's reward proof summary is logged then; the next starts
    /// from zero.
    #[test]
    fn the_retry_queue_counts_what_it_holds_at_shutdown() {
        use crate::master_node::reward_proofs::{delivery_counts, DeliveryCounts};
        let queue = SubmitRetryQueue::default();
        queue.push(reward_proof_bundle(1, 100));
        queue.push(reward_proof_bundle(2, 100));
        queue.push(b"other".to_vec());
        let (kinds, flushed) = queue.at_shutdown();
        eprintln!("REACH reward-proof shutdown");
        assert_eq!(
            (kinds.get("reward proof"), kinds.values().sum::<usize>()),
            (Some(&2), 3),
            "{kinds:?}"
        );
        let flushed = flushed.expect("summary_flushed: the open interval's summary");
        assert_eq!(
            (flushed.queued, flushed.shutdown),
            (2, 2),
            "summary_flushed: {flushed:?}"
        );
        assert_eq!(delivery_counts(), DeliveryCounts::default());
    }

    /// A window still open as this node shuts down logs its partial tally
    /// once, marked open at shutdown, with the proofs the queue still
    /// holds for it counted undelivered: a restart inside a proof window
    /// no longer loses its counts unseen.
    #[test]
    fn an_open_window_logs_its_partial_tally_at_shutdown() {
        let logs = Logs::capture();
        let bundle = storage_proof_bundle(1, &[(7, 1501, false, true)], 64);
        let proof = StorageProofSubmission::of(&bundle).unwrap();
        queue_open_window(&proof, &bundle, |queue| {
            queue.at_shutdown();
        });
        let open = logs.lines("storage epoch proofs of a window still open at shutdown");
        eprintln!("REACH open-window lines={}", open.len());
        assert!(
            open.len() == 1
                && [
                    "epoch=1501",
                    "published=2",
                    "sent=3",
                    "proofs=2",
                    "delivered_first=1",
                    "accepted=1",
                    "refused=2",
                    "undelivered=1",
                    "open_at_shutdown=true",
                ]
                .iter()
                .all(|field| has_field(&open[0], field))
                && open[0].contains("WARN")
                && open[0].contains("the shutdown's"),
            "OPEN-TALLY: the open window's partial tally was not logged at shutdown: {open:?}"
        );
        assert!(
            logs.lines("of a window that ended").is_empty(),
            "OPEN-TALLY: an open window was reported as ended"
        );
    }

    /// The open windows' tally is taken at shutdown: a second call logs
    /// nothing more.
    #[test]
    fn an_open_window_is_reported_once() {
        let logs = Logs::capture();
        let bundle = storage_proof_bundle(1, &[(7, 1501, false, true)], 64);
        let proof = StorageProofSubmission::of(&bundle).unwrap();
        queue_open_window(&proof, &bundle, |queue| {
            queue.at_shutdown();
            queue.at_shutdown();
        });
        let open = logs.lines("of a window still open at shutdown");
        eprintln!("REACH open-window-once lines={}", open.len());
        assert_eq!(
            open.len(),
            1,
            "OPEN-ONCE: an open window was reported {} times",
            open.len()
        );
    }

    /// A queue holding `bundle` (of `proof`), its window's tally counting
    /// two proofs published, three sends, one taken at once and two
    /// refused; then `shut`.
    fn queue_open_window(
        proof: &StorageProofSubmission,
        bundle: &[u8],
        shut: impl FnOnce(&SubmitRetryQueue),
    ) {
        let queue = SubmitRetryQueue::default();
        queue.tally_of(proof, |t| {
            *t = super::WindowTally {
                published: 2,
                sent: 3,
                proofs: 2,
                delivered_first: 1,
                max_sends: 2,
                accepted: 1,
                refused: 2,
                ..Default::default()
            }
        });
        queue.push(bundle.to_vec());
        shut(&queue);
    }

    /// Queued storage epoch proofs and reward proofs, sent again to two
    /// archives over their real connections, of which one never answers: the
    /// other takes them all within seconds of the first. Each used to wait
    /// out the silent archive's request deadline (15 s) behind the message
    /// before it, so a queue of them outlasted a reward proof's window.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_silent_archive_holds_back_no_other_queued_message() {
        let silent = serve_archive(
            Arc::new(|_request| Box::pin(std::future::pending())),
            Default::default(),
        )
        .await;
        type Taken = Vec<(Vec<u8>, Instant)>;
        let taken = Arc::new(std::sync::Mutex::new(Taken::new()));
        let takes: quil_rpc::SubmitHandler = {
            let taken = taken.clone();
            Arc::new(move |request| {
                let taken = taken.clone();
                Box::pin(async move {
                    let data = request.into_inner().data;
                    taken.lock().unwrap().push((data, Instant::now()));
                    Ok(())
                })
            })
        };
        let takes = serve_archive(takes, Default::default()).await;
        let view: super::SettledSeat = Arc::new(|_, _, _| super::SlotState::default());
        let transport = transport_to(Some(silent), view).await;
        transport.archive_pool.add(takes).await;
        assert_eq!(transport.archive_pool.archives().await.len(), 2);
        let proofs = (1..=3).map(|n| storage_proof_bundle(n, &[(n, 1335, false, true)], 64));
        let rewards = (1..=3).map(|frame| reward_proof_bundle(frame, 100));
        let queued: Vec<Vec<u8>> = proofs.chain(rewards).collect();
        for bytes in &queued {
            transport.retry_queue.push(bytes.clone());
        }
        let started = Instant::now();
        transport.start_retries();
        while taken.lock().unwrap().len() < queued.len() {
            assert!(
                started.elapsed() < Duration::from_secs(300),
                "{} of {} taken in 300 s",
                taken.lock().unwrap().len(),
                queued.len()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let at: Vec<(usize, Duration)> = taken
            .lock()
            .unwrap()
            .iter()
            .map(|(data, at)| {
                let place = queued.iter().position(|bytes| bytes == data);
                (place.expect("a queued message"), *at - started)
            })
            .collect();
        eprintln!("REACH silent-archive taken (place, after): {at:?}");
        let spread = at[at.len() - 1].1 - at[0].1;
        assert!(
            spread < Duration::from_secs(10),
            "SILENT-HOLDS: the last of {} queued messages was taken {spread:?} after the first, \
             each waiting for the silent archive's answer to those before it: {at:?}",
            queued.len()
        );
    }

    /// What a simulated archive does with a resend, and after how long.
    #[derive(Clone, Copy)]
    enum Does {
        Takes(Duration),
        Refuses,
        /// Gives no answer until the request's deadline.
        Stalls(Duration),
    }

    /// The resends simulated archives were sent: archive, message, when; and
    /// the most open at once, per archive and in all (`ALL`), and the most
    /// messages not all answered yet (`MESSAGES`).
    #[derive(Default)]
    struct Resends {
        sent: Vec<(String, Vec<u8>, Instant)>,
        open: std::collections::HashMap<String, usize>,
        peak: std::collections::HashMap<String, usize>,
    }

    const ALL: &str = "all";
    const MESSAGES: &str = "messages";

    impl Resends {
        fn begin(&mut self, of: &str) {
            let open = self.open.entry(of.to_string()).or_default();
            *open += 1;
            let peak = self.peak.entry(of.to_string()).or_default();
            *peak = (*peak).max(*open);
        }

        fn end(&mut self, of: &str) {
            *self.open.get_mut(of).expect("begun") -= 1;
        }

        /// When `archive` was sent each message it got.
        fn at(&self, archive: &str) -> Vec<Instant> {
            let to = self.sent.iter().filter(|(to, _, _)| to == archive);
            to.map(|(_, _, at)| *at).collect()
        }
    }

    type SharedResends = Arc<std::sync::Mutex<Resends>>;

    /// The retry queue's worker over `queue`, sending as production does to
    /// `archives`, each doing with a message what `does` says.
    fn resend_to(
        queue: &Arc<SubmitRetryQueue>,
        timing: RetryTiming,
        archives: &'static [&'static str],
        does: fn(&str, &[u8]) -> Does,
    ) -> (SharedResends, tokio::task::JoinHandle<()>) {
        let resends = SharedResends::default();
        let (log, queue_in) = (resends.clone(), queue.clone());
        let submit = move |bytes: Vec<u8>, onward: super::Onward| {
            let (log, queue) = (log.clone(), queue_in.clone());
            let proof = StorageProofSubmission::of(&bytes);
            async move {
                let resting = proof.as_ref().map(|proof| {
                    Resting::new(&queue.rests, proof.kind.share(), proof.window_end, Some(1))
                });
                let messages = log.clone();
                messages.lock().unwrap().begin(MESSAGES);
                let send = move |archive: String, bytes: Vec<u8>| {
                    let log = log.clone();
                    async move {
                        let does = does(&archive, &bytes);
                        {
                            let mut log = log.lock().unwrap();
                            log.begin(&archive);
                            log.begin(ALL);
                            log.sent.push((archive.clone(), bytes, Instant::now()));
                        }
                        if let Does::Takes(after) | Does::Stalls(after) = does {
                            tokio::time::sleep(after).await;
                        }
                        {
                            let mut log = log.lock().unwrap();
                            log.end(&archive);
                            log.end(ALL);
                        }
                        let no_answer = matches!(does, Does::Stalls(_));
                        match does {
                            Does::Takes(_) => Ok(archive),
                            Does::Refuses | Does::Stalls(_) => Err(NotTaken {
                                archive,
                                reason: "not now".into(),
                                retry: true,
                                hint: None,
                                no_answer,
                            }),
                        }
                    }
                };
                let archives = archives.iter().map(|to| to.to_string()).collect();
                let proof = proof.is_some();
                let onward = Some(onward);
                let delivery =
                    super::fan_out_onward(archives, bytes, send, proof, resting, onward).await;
                messages.lock().unwrap().end(MESSAGES);
                delivery
            }
        };
        let worker = super::run_resends(queue.clone(), timing, submit, || Some(1));
        (resends, tokio::spawn(worker))
    }

    /// Wait until `done`, at most 30 s.
    async fn until(what: &str, done: impl Fn() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(30), "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The storage epoch proof of `member`, its window's end past frame 1.
    fn proof_of(member: u8) -> Vec<u8> {
        storage_proof_bundle(member, &[(member, 1335, false, true)], 64)
    }

    /// Whether `bytes` are a storage epoch proof of `member`: two bundles of
    /// one proof differ by their timestamps.
    fn is_of(bytes: &[u8], member: u8) -> bool {
        StorageProofSubmission::of(bytes).is_some_and(|proof| proof.member == [member; 32])
    }

    /// The tallies of `queue`'s windows, summed: sends, sends taken, sends
    /// refused.
    fn tallied(queue: &SubmitRetryQueue) -> (u64, u64, u64) {
        let tally = queue.tally.lock().unwrap();
        tally.values().fold((0, 0, 0), |sum, t| {
            (sum.0 + t.sent, sum.1 + t.accepted, sum.2 + t.refused)
        })
    }

    /// Forty reward proofs, one archive taking each at once and one giving no
    /// answer for 60 s: all are taken while the silent archive has yet to
    /// answer the first, and it is sent that one alone, as when each message
    /// waited for every archive. Only so many messages stay open, waiting for
    /// it.
    #[tokio::test]
    async fn an_archive_that_stalls_gets_one_resend_at_a_time() {
        let queue = Arc::new(SubmitRetryQueue::default());
        for frame in 1..=40 {
            queue.push(reward_proof_bundle(frame, 100));
        }
        let archives = &["stalls", "takes"];
        let (resends, worker) = resend_to(&queue, FAST, archives, |archive, _| {
            if archive == "stalls" {
                Does::Stalls(Duration::from_secs(60))
            } else {
                Does::Takes(Duration::ZERO)
            }
        });
        until("STALL-HELD: an archive takes forty messages", || {
            resends.lock().unwrap().at("takes").len() == 40
        })
        .await;
        worker.abort();
        let resends = resends.lock().unwrap();
        let (stalled, peak) = (resends.at("stalls").len(), resends.peak["stalls"]);
        let messages = resends.peak[MESSAGES];
        eprintln!("REACH stalled-archive sent={stalled} peak={peak} messages={messages}");
        assert_eq!(
            peak, 1,
            "STALL-PEAK: resends open at once to a silent archive"
        );
        assert_eq!(
            stalled, 1,
            "STALL-RATE: resends to an archive that never answered the first"
        );
        assert!(
            messages <= super::OPEN_MESSAGES + archives.len(),
            "STALL-OPEN: {messages} messages open at once"
        );
    }

    /// Five reward proofs that one archive refuses for now and another gives
    /// no answer for 2 s: only the first waits for that; the others go on
    /// once the archive that answers has. The silent one still gets at most
    /// one resend a deadline, round after round.
    #[tokio::test]
    async fn a_message_no_archive_took_waits_for_no_silent_archive() {
        let queue = Arc::new(SubmitRetryQueue::default());
        for frame in 1..=5 {
            queue.push(reward_proof_bundle(frame, 100));
        }
        let (resends, worker) = resend_to(&queue, FAST, &["stalls", "refuses"], |archive, _| {
            if archive == "stalls" {
                Does::Stalls(Duration::from_secs(2))
            } else {
                Does::Refuses
            }
        });
        let reached = || {
            let resends = resends.lock().unwrap();
            let to = resends.sent.iter().filter(|(to, _, _)| to == "refuses");
            let messages: std::collections::HashSet<_> = to.map(|(_, bytes, _)| bytes).collect();
            messages.len()
        };
        until("each message reaches the archive that answers", || {
            reached() == 5
        })
        .await;
        let at = resends.lock().unwrap().at("refuses");
        let spread = at[at.len() - 1] - at[0];
        until("the silent archive is sent four resends", || {
            resends.lock().unwrap().at("stalls").len() >= 4
        })
        .await;
        worker.abort();
        let stalled = resends.lock().unwrap().at("stalls");
        let apart = stalled.windows(2).map(|two| two[1] - two[0]).min();
        eprintln!("REACH refused-beside-silent spread={spread:?} apart={apart:?}");
        assert!(
            apart >= Some(Duration::from_secs(2)),
            "REFUSED-RATE: resends to a silent archive {apart:?} apart, sooner than one a deadline"
        );
        assert!(
            spread < Duration::from_secs(4),
            "REFUSED-WAITS: the fifth message was sent {spread:?} after the first, each waiting \
             for a silent archive"
        );
    }

    /// A reward proof queued while a message without a window is refused
    /// goes in the same round, not after the back-off that message earned.
    /// Refused too, it goes first in the next round: only had it missed the
    /// first round would the other message go between its two sends.
    #[tokio::test]
    async fn a_windowed_message_goes_behind_a_refused_one_without_a_window() {
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.push(b"plain".to_vec());
        let reward = reward_proof_bundle(7, 100);
        let sent = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let (log, queue_in, late) = (sent.clone(), queue.clone(), reward.clone());
        let worker = tokio::spawn(run_retries(
            queue.clone(),
            FAST,
            move |bytes| {
                if log.lock().unwrap().is_empty() {
                    queue_in.push(late.clone());
                }
                log.lock().unwrap().push(bytes);
                async move {
                    Delivery {
                        retry: 1,
                        ..Default::default()
                    }
                }
            },
            || Some(1),
        ));
        let started = Instant::now();
        while sent.lock().unwrap().len() < 3 {
            assert!(started.elapsed() < Duration::from_secs(30), "three sends");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        worker.abort();
        let sent = sent.lock().unwrap();
        let rewards: Vec<bool> = sent[..3].iter().map(|bytes| *bytes == reward).collect();
        eprintln!("REACH windowed-behind-refused rewards={rewards:?}");
        assert_eq!(
            rewards,
            [false, true, true],
            "WINDOWED-HELD: sent in the round after the refused message's"
        );
    }

    /// Two archives give six reward proofs no answer for two rounds, then
    /// take each within 100 ms: all six are taken soon after the first, not
    /// after the back-off the outage earned (20 s or more by then).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_queue_goes_out_soon_after_an_outage_ends() {
        let queued: Vec<Vec<u8>> = (1..=6)
            .map(|frame| reward_proof_bundle(frame, 100))
            .collect();
        let taken = Arc::new(std::sync::Mutex::new(Vec::<(Vec<u8>, Instant)>::new()));
        let view: super::SettledSeat = Arc::new(|_, _, _| super::SlotState::default());
        let transport = transport_to(None, view).await;
        for _ in 0..2 {
            let (taken, oldest) = (taken.clone(), queued[0].clone());
            // The oldest goes first in each round.
            let rounds = Arc::new(AtomicUsize::new(0));
            let archive: quil_rpc::SubmitHandler = Arc::new(move |request| {
                let (taken, data) = (taken.clone(), request.into_inner().data);
                if data == oldest {
                    rounds.fetch_add(1, Ordering::SeqCst);
                }
                let down = rounds.load(Ordering::SeqCst) < 3;
                Box::pin(async move {
                    if down {
                        // The request ends without an answer.
                        std::panic::resume_unwind(Box::new("down"));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    taken.lock().unwrap().push((data, Instant::now()));
                    Ok(())
                })
            });
            let archive = serve_archive(archive, Default::default()).await;
            transport.archive_pool.add(archive).await;
        }
        assert_eq!(transport.archive_pool.archives().await.len(), 2);
        for bytes in &queued {
            transport.retry_queue.push(bytes.clone());
        }
        let started = Instant::now();
        transport.start_retries();
        // When each message was first taken.
        let first_taken = || -> Vec<Instant> {
            let taken = taken.lock().unwrap();
            let firsts = queued.iter().filter_map(|bytes| {
                let first = taken.iter().find(|(data, _)| data == bytes);
                first.map(|(_, at)| *at)
            });
            firsts.collect()
        };
        while first_taken().len() < queued.len() {
            assert!(
                started.elapsed() < Duration::from_secs(300),
                "{} of {} taken in 300 s",
                first_taken().len(),
                queued.len()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let at = first_taken();
        let first = *at.iter().min().expect("six");
        let after: Vec<Duration> = at.iter().map(|at| *at - first).collect();
        eprintln!("REACH outage-ended taken after the first: {after:?}");
        assert!(
            after.iter().max() < Some(&Duration::from_secs(12)),
            "OUTAGE-WAITS: archives back from an outage took one message, the others only after \
             the back-off: {after:?}"
        );
    }

    /// Two messages without a window, sent again to two archives that gave
    /// their last resend no answer, of which one is back: the first leaves
    /// the queue once that one takes it, and the second follows, while the
    /// other archive has yet to answer.
    #[tokio::test]
    async fn a_message_taken_late_leaves_the_queue_before_a_silent_archive_answers() {
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.turns.answered("stalls", true);
        queue.turns.answered("takes", true);
        queue.push(b"plain".to_vec());
        queue.push(b"other".to_vec());
        let (resends, worker) = resend_to(&queue, FAST, &["stalls", "takes"], |archive, _| {
            if archive == "stalls" {
                Does::Stalls(Duration::from_secs(120))
            } else {
                Does::Takes(Duration::from_millis(100))
            }
        });
        until(
            "TAKEN-LATE: a message an archive took stays queued until a silent archive answers",
            || queue.len() == 0,
        )
        .await;
        let (kinds, _) = queue.at_shutdown();
        worker.abort();
        let resends = resends.lock().unwrap();
        let open = resends.open["stalls"];
        eprintln!("REACH taken-late open={open} dropped={kinds:?}");
        assert_eq!((resends.at("takes").len(), open), (2, 1));
        assert_eq!(kinds.values().sum::<usize>(), 0, "dropped: {kinds:?}");
    }

    /// A storage epoch proof waiting for its upload leaves the archive's turn
    /// to another message, and has it once both are free.
    #[tokio::test]
    async fn a_proof_waiting_for_its_upload_leaves_the_archive_to_others() {
        let turns = Arc::new(super::Turns::default());
        let take = |archive: &str, proof: bool| {
            let turns = turns.clone();
            turns.take(archive.to_string(), super::TURN_PATIENCE, proof)
        };
        let uploading = take("a", true).await.expect("free");
        let _uploading_too = take("b", true).await.expect("free");
        let mut proof = std::pin::pin!(take("idle", true));
        assert!(
            futures::poll!(proof.as_mut()).is_pending(),
            "premise: two proofs upload at most"
        );
        let standing = turns.standing("idle");
        eprintln!("REACH upload-waits standing={standing:?}");
        assert_eq!(
            standing,
            super::Standing::Free,
            "UPLOAD-HOLDS: an archive with no resend open is held for a proof still to upload"
        );
        let reward = take("idle", false).await.expect("free");
        drop(uploading);
        assert!(
            futures::poll!(proof.as_mut()).is_pending(),
            "the archive has yet to answer the other message"
        );
        drop(reward);
        assert!(proof.await.is_some(), "the proof has its turn");
    }

    /// A proof one archive refused and a silent one takes 2 s later is
    /// sent to each once meanwhile, stays queued until then, and counts as
    /// one send, taken. So does a proof taken at once by the first.
    #[tokio::test]
    async fn an_answer_after_the_round_went_on_is_counted_once() {
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.turns.answered("late", true);
        queue.push(proof_of(1));
        queue.push(proof_of(2));
        let (resends, worker) = resend_to(&queue, FAST, &["late", "first"], |archive, bytes| {
            if archive == "late" {
                Does::Takes(Duration::from_secs(2))
            } else if is_of(bytes, 1) {
                Does::Refuses
            } else {
                Does::Takes(Duration::ZERO)
            }
        });
        until("the second proof is taken", || queue.len() == 1).await;
        assert_eq!(tallied(&queue).1, 1, "LATE-EARLY: one proof was taken");
        until("the late answer is counted", || queue.len() == 0).await;
        worker.await.unwrap();
        let resends = resends.lock().unwrap();
        let sends = |to: &str| {
            let sent = resends.sent.iter();
            sent.filter(|(of, message, _)| of == to && is_of(message, 1))
                .count()
        };
        let (late, first) = (sends("late"), sends("first"));
        let counts = tallied(&queue);
        eprintln!("REACH late-answer late={late} first={first} counts={counts:?}");
        assert_eq!(
            (late, first),
            (1, 1),
            "LATE-RESENT: sent again while an archive had yet to answer"
        );
        assert_eq!(counts, (2, 2, 0), "LATE-COUNT: (sent, taken, refused)");
    }

    /// At shutdown with sends open, a proof an archive took is not counted
    /// as dropped, and one that none took yet is, once.
    #[tokio::test]
    async fn shutdown_with_sends_open_counts_only_what_no_archive_took() {
        let queue = Arc::new(SubmitRetryQueue::default());
        queue.turns.answered("stalls", true);
        queue.turns.answered("stalls too", true);
        queue.push(proof_of(1));
        queue.push(proof_of(2));
        let archives = &["stalls", "stalls too", "answers"];
        let (resends, worker) = resend_to(&queue, FAST, archives, |archive, bytes| {
            if archive != "answers" {
                Does::Stalls(Duration::from_secs(60))
            } else if is_of(bytes, 1) {
                Does::Refuses
            } else {
                Does::Takes(Duration::ZERO)
            }
        });
        until("both proofs reach the archive that answers", || {
            let resends = resends.lock().unwrap();
            resends.at("answers").len() == 2 && resends.open["answers"] == 0
        })
        .await;
        until("SHUTDOWN-OPEN: the proof taken leaves the queue", || {
            queue.len() == 1
        })
        .await;
        assert_eq!(resends.lock().unwrap().open["stalls"], 1);
        assert!(!worker.is_finished(), "the worker outlives its open sends");
        let (kinds, _) = queue.at_shutdown();
        worker.abort();
        let held: usize = kinds.values().sum();
        eprintln!("REACH shutdown-open held={held}");
        assert_eq!(held, 1, "SHUTDOWN-COUNT: dropped undelivered: {kinds:?}");
    }

    /// Six proofs sent again to four archives, each taking 50 ms: every
    /// archive takes every proof, as when each proof waited for them all,
    /// and at most two uploads share this node's uplink.
    #[tokio::test]
    async fn resent_proofs_reach_every_archive_two_uploads_at_once() {
        let queue = Arc::new(SubmitRetryQueue::default());
        for member in 1..=6 {
            queue.push(proof_of(member));
        }
        let archives = &["a", "b", "c", "d"];
        let (resends, worker) = resend_to(&queue, FAST, archives, |_, _| {
            Does::Takes(Duration::from_millis(50))
        });
        worker.await.unwrap();
        let resends = resends.lock().unwrap();
        let (sent, peak) = (resends.sent.len(), resends.peak[ALL]);
        eprintln!("REACH proof-uploads sent={sent} peak={peak}");
        assert_eq!(sent, 24, "UPLOADS-SENT: six proofs to four archives");
        assert_eq!(
            peak,
            super::PROOF_UPLOADS,
            "UPLOADS-PEAK: proofs uploaded at once"
        );
    }
}

#[cfg(test)]
mod join_header_tests {
    use super::{freshest_verified_header, join_frame_header};
    use quil_types::proto::global::GlobalFrameHeader;

    fn check(accept: bool) -> quil_rpc::frame_sync::FrameValidator {
        std::sync::Arc::new(move |_: &quil_types::proto::global::GlobalFrame| accept)
    }

    fn chosen(
        local: Option<u64>,
        answers: &[(&str, u64)],
        check: &quil_rpc::frame_sync::FrameValidator,
    ) -> Option<(String, u64)> {
        let answers = answers
            .iter()
            .map(|(addr, number)| (addr.to_string(), header(*number)))
            .collect();
        join_frame_header(local.map(header), answers, check).map(|(src, h)| (src, h.frame_number))
    }

    /// R112-D-2: no archive answer lowers the join frame below the local
    /// head, verified or not: a replayed old certified head, frame 0, or a
    /// legacy header signed by a key it carries would make the chain refuse
    /// the join as stale.
    #[test]
    fn r112_d2_an_archive_head_below_the_local_head_does_not_lower_the_join_frame() {
        let accept = check(true);
        assert_eq!(
            chosen(Some(100), &[("replay", 90), ("zero", 0)], &accept),
            Some(("local head".to_string(), 100)),
            "R112-D-2: an archive head below the local head set the join frame"
        );
        assert_eq!(
            chosen(Some(100), &[("replay", 90), ("b", 105)], &accept),
            Some(("b".to_string(), 105))
        );
        assert_eq!(
            chosen(None, &[("b", 7)], &accept),
            Some(("b".to_string(), 7))
        );
        assert_eq!(chosen(None, &[], &accept), None);
    }

    /// R112-D-2: an archive head above the local head sets the join frame
    /// only through the header check; a refused one leaves the local head.
    #[test]
    fn r112_d2_the_join_frame_takes_an_archive_head_only_through_the_check() {
        assert_eq!(
            chosen(Some(100), &[("x", 105)], &check(false)),
            Some(("local head".to_string(), 100)),
            "R112-D-2: an archive head the check refused set the join frame"
        );
        assert_eq!(
            chosen(Some(100), &[("x", 105)], &check(true)),
            Some(("x".to_string(), 105))
        );
    }

    /// Archives behind the local head cost the join nothing; one without a
    /// usable header to go by warns.
    #[test]
    fn the_local_head_warns_only_when_it_may_be_behind() {
        let capture = crate::util::log_capture::Capture::default();
        let _guard = capture.install();
        chosen(Some(100), &[("a", 90)], &check(true));
        let below = capture.lines_with("below the local head: not used");
        assert!(
            below.len() == 1 && below[0].contains(" INFO "),
            "stale_head: {below:?}"
        );
        super::log_local_head(100, 2, 1, &[90]);
        let warned = capture.lines_with(" WARN ");
        assert!(
            warned.is_empty(),
            "local_head: freshest, yet warned: {warned:?}"
        );
        // None answered; one answered above it, unverified.
        super::log_local_head(100, 2, 2, &[]);
        super::log_local_head(100, 2, 0, &[90, 105]);
        assert_eq!(
            capture.lines_with(" WARN ").len(),
            2,
            "local_head: it may be behind, unsaid"
        );
    }

    fn header(frame_number: u64) -> GlobalFrameHeader {
        GlobalFrameHeader {
            frame_number,
            ..Default::default()
        }
    }

    /// R112-D-2: a join's frame comes from the freshest archive head header
    /// that verifies. One archive (or whoever answers at its address)
    /// serving an unverifiable header with a far-future frame number would
    /// otherwise stamp every join with it, and the chain refuses each one.
    #[test]
    fn r112_d2_an_unverified_archive_head_does_not_set_the_join_frame() {
        let forged = 4_000_000_000;
        let answers = vec![
            ("a".to_string(), header(100)),
            ("forger".to_string(), header(forged)),
            ("b".to_string(), header(101)),
            ("c".to_string(), header(101)),
        ];
        let chosen = freshest_verified_header(answers.clone(), |h| h.frame_number != forged)
            .map(|(addr, h)| (addr, h.frame_number));
        assert_eq!(
            chosen,
            Some(("b".to_string(), 101)),
            "R112-D-2: the join frame came from an unverified archive head header"
        );
        assert_eq!(
            freshest_verified_header(answers, |_| false).map(|(_, h)| h.frame_number),
            None,
            "R112-D-2: with no verified answer the join takes the local head"
        );
    }
}
