//! Bind Simplex's selected GLOBAL ancestry to private execution providers.
//! This path never publishes tentative state or substitutes a clock height for
//! an execution receipt. Canonical crash recovery/finalization is separate.
use super::*;
use crate::frame_validator::GlobalFrameVerifier;
use crate::global_finalization::IngestMarks;
use crate::global_frame_size::GlobalFrameForm;
use crate::leader_provider::GlobalLeaderProvider;
use crate::message_collector::rides_last;
use quil_consensus::leader_provider::LeaderProvider;
use quil_cw_consensus::adapters::{digest_from_identity, BlockStore, Digest, ProposalContext};
use quil_hypergraph::trial_limit::{TrialBudget, TrialClock, TrialLimit, TrialMessage, TrialStop};
use quil_hypergraph::ApplicationState;
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Largest encoded GLOBAL frame a member proposes, accepts or executes (the
/// default `max_frame_bytes` of [`GlobalParentLimits`]), by the one measure of
/// [`GlobalFrameForm`].
pub const MAX_GLOBAL_FRAME_BYTES: usize = 16 << 20;

/// Proofs of one proposal: as collected, with the messages whose writes
/// fit, then without messages. Each but the last is executed on trial.
const MAX_PROPOSAL_PROOFS: usize = 3;

/// The part of one frame's write budget a trimmed proposal aims for, as
/// each message's part of the writes is an estimate.
const TRIM_MARGIN: f64 = 0.9;

/// The part of a frame's writes its trimmed proposal keeps when a cap
/// refused the trial, which then measured no total.
const REFUSED_TRIAL_SHARE: f64 = 0.5;

/// Delta bytes one staged write costs besides its id and value: its leaf,
/// the tree nodes above it and its sizes.
const STAGED_WRITE_BYTES: u64 = 1024;

/// Most times a trimmed proposal's aim is halved ([`GlobalParentExecutor`]'s
/// `trim_halvings`).
const MAX_TRIM_HALVINGS: u32 = 16;

/// The parts of the leader timeout that executing one message, and all of
/// them, may take of a proposal's trials. One message's holds one that fills
/// a frame's write budget, about 0.6 as measured: members vote on the frame
/// before they execute it, so it has only to reach them in the turn. The
/// rest is for pacing, the proofs, the trial's commit and sending; a view
/// lost leaves the next leader no pacing. A message that costs every leader
/// its view never ages out, as only finalized frames age the pending. The
/// trials' part counts from the start of the turn, the parent's execution in
/// it; what it has past one message's is for the messages behind heavy ones
/// ([`TrialBudget::late`]). A parent that leaves nothing of it gets an empty
/// child, in time, and the messages wait.
pub(super) const TRIAL_MESSAGE_SHARE: f64 = 0.65;
pub(super) const TRIAL_SHARE: f64 = 0.7;

/// How long an executed proposal or vote waits for a finalized frame's
/// running ingest, to tell whether it changes what the execution read
/// ([`GlobalParentExecutor::application_changed`]). Past it the execution is
/// discarded: the view's 30 s cannot hold a longer wait and a second proof.
const INGEST_SETTLE: Duration = Duration::from_secs(2);

/// Unpublished ancestors a selected parent executes with, at most.
const MAX_ANCESTORS: usize = 32;

#[derive(Clone, Copy, Debug)]
pub struct GlobalParentLimits {
    /// One frame's execution budget. A leader proves only a frame whose
    /// writes fit it ([`PreparedGlobalParent::prove`]); an unpublished
    /// ancestry executes under [`Self::ancestry_branch`].
    pub branch: MaterializerBranchLimits,
    /// Unpublished frames a parent is executed over at most. With the frame
    /// limit it bounds their bytes ([`Self::ancestry_bytes`]).
    pub max_ancestors: usize,
    pub max_proposal_message_bytes: usize,
    /// Messages a proposal copies. Their bundles and requests are bounded
    /// apart, by what a block carries
    /// ([`crate::frame_bound::GlobalBlockBudget`]).
    pub max_proposal_message_items: usize,
    /// Cooperative deadline, checked between reads, execution and proving.
    /// Blocking crypto is not preempted; hard lifetime/disk policy is separate.
    pub max_elapsed: Duration,
    /// How long a view waits for its leader's proposal; what a leader's
    /// trial of its proposal may take derives from it
    /// ([`Self::trial_budget`]). No member's execution reads it.
    pub leader_timeout: Duration,
    /// How long an executed unfinalized ancestry is reused after a frame was
    /// last added to it, before it is executed again from a fresh capture; at
    /// most five minutes.
    pub max_kept_age: Duration,
}

/// Every child of a kept execution reads through the database view its first
/// frame was captured on, which the process admission releases
/// `quil_forest::DEFAULT_EXECUTION_VIEW_MAX_AGE` after its last renewal.
/// Reading does not renew it here; an attempt that added a frame renews the
/// view and this age together ([`GlobalParentExecutor::keep_executed`]). At
/// half of the view's age, a preparation that starts just inside this one
/// still finishes (`max_elapsed`) long before the view goes.
///
/// The view keeps old database versions from compaction. Each renewal adds a
/// frame, so there are at most [`MAX_ANCESTORS`], each within this age and one
/// attempt of the last: a view lives 3.4 hours at most, against ten minutes
/// for one never renewed. A new published base ends it sooner.
const MAX_KEPT_EXECUTION_AGE: Duration = Duration::from_secs(300);
const _: () = assert!(
    MAX_KEPT_EXECUTION_AGE.as_secs() * 2 <= quil_forest::DEFAULT_EXECUTION_VIEW_MAX_AGE.as_secs()
);

/// The part of an attempt's time ([`GlobalParentLimits::max_elapsed`]) after
/// which it stops capturing its state between two ancestors: 2 s of 60 s. A
/// capture copies the prover registry once a frame wrote to it: with the
/// copy it replaces freed, 0.28 s at 600,000 rows, so 32 of them would take
/// half an attempt at two million.
const CAPTURE_SHARE: u32 = 30;

impl Default for GlobalParentLimits {
    fn default() -> Self {
        Self {
            branch: MaterializerBranchLimits {
                execution: quil_execution::ExecutionBranchLimits {
                    state: quil_hypergraph::ExecutionForkLimits {
                        overlay: quil_forest::OverlayLimits {
                            max_delta_bytes: 64 << 20,
                            max_delta_entries: 500_000,
                            // A frame is stored as one record a bundle, in
                            // protobuf, where text that is not UTF-8 takes
                            // three times its bytes on the wire: no frame
                            // members voted for may pass this.
                            max_record_bytes: 4 * MAX_GLOBAL_FRAME_BYTES,
                            // Work caps, not memory: the 60 s deadline bounds
                            // a hostile proposal, and a legitimate frame must
                            // fit, since one nobody can execute cannot be built
                            // on until it finalizes. The split at 837360 read
                            // past 512 MB.
                            max_read_bytes: 8 << 30,
                            max_read_operations: 200_000_000,
                            max_cursors: 128,
                        },
                        max_metadata_entries: 100_000,
                        max_metadata_bytes: 64 << 20,
                    },
                    registry: quil_execution::RegistryLimits {
                        max_vertices: 100_000,
                        max_record_bytes: 4 << 20,
                        max_input_bytes: 128 << 20,
                        max_cache_entries: 1_000_000,
                        max_cache_bytes: 128 << 20,
                    },
                    max_summary_rebuilds: 10_000,
                },
                max_metadata_entries: 100_000,
                max_metadata_bytes: 32 << 20,
                max_frame_bytes: MAX_GLOBAL_FRAME_BYTES,
                max_frame_items: crate::frame_bound::MAX_GLOBAL_FRAME_ITEMS,
            },
            max_ancestors: MAX_ANCESTORS,
            // The seal share (8 MiB, `SEAL_BYTES_PER_PROPOSAL`) beside a
            // third for shard proofs; under the 15 MiB finalized-frame gossip
            // ceiling and `MAX_GLOBAL_FRAME_BYTES` with room for the rest.
            max_proposal_message_bytes: 12 << 20,
            max_proposal_message_items: 100_000,
            max_elapsed: Duration::from_secs(60),
            leader_timeout: Duration::from_secs(30),
            max_kept_age: MAX_KEPT_EXECUTION_AGE,
        }
    }
}

impl GlobalParentLimits {
    /// What a selected parent's unpublished ancestry executes under. One
    /// overlay executes every ancestor above the published cursor, and the
    /// children of a kept execution inherit its delta, so the per-frame
    /// caps of `branch` scale by `max_ancestors`: at the defaults 2 GiB and
    /// 16M delta entries, 2 GiB and 3.2M metadata entries. No ancestor is
    /// held to one frame's budget: a certified frame this refuses halts
    /// GLOBAL, since nobody can vote on a child of it and it finalizes only
    /// through one.
    pub fn ancestry_branch(&self) -> MaterializerBranchLimits {
        self.branch.for_frames(self.max_ancestors)
    }

    /// The bytes a selected parent's executed base and unpublished ancestry
    /// may weigh together, by the measure each is voted with: all that
    /// `max_ancestors` frames at the frame limit and the base may. A lower
    /// total would refuse a chain of certified frames, and nobody could then
    /// vote on a child of it, the only way it finalizes.
    ///
    /// At the defaults 33 frames of 16 MiB, 528 MiB; decoded, the text in a
    /// frame may take three times its share of that. Each preparation holds
    /// these bodies until its proposal or vote is done, and each of the two
    /// kept executions holds a copy ([`KeptAncestries`]). They are linked
    /// from the newest down and executed from the oldest up, so only their
    /// identities are needed together: a body could be read again when its
    /// turn comes, at the cost of a second read and check of each.
    pub fn ancestry_bytes(&self) -> usize {
        self.max_ancestors
            .saturating_add(1)
            .saturating_mul(self.branch.max_frame_bytes)
    }

    /// What publishing a final frame executes under: the delta caps its
    /// voters executed it as a parent under ([`Self::ancestry_branch`]), and
    /// no caps on reads, one record or metadata. Its record and its state
    /// writes share one total, and only its leader held that to one frame's
    /// budget, so a lower cap here could refuse a frame that is final.
    pub fn finalized_branch(&self) -> MaterializerBranchLimits {
        self.ancestry_branch().for_finalized_frame()
    }

    /// `0` leaves the default, as the consensus engine reads it.
    pub fn with_leader_timeout_secs(mut self, secs: u64) -> Self {
        if secs > 0 {
            self.leader_timeout = Duration::from_secs(secs);
        }
        self
    }

    /// What the messages of this leader's trial of its own proposal may
    /// cost, in the turn that started at `turn`. What they write together is
    /// halved `halvings` times.
    fn trial_budget(&self, turn: Duration, halvings: u32) -> TrialBudget {
        let overlay = self.branch.execution.state.overlay;
        let (bytes, writes) = (
            overlay.max_delta_bytes as u64,
            overlay.max_delta_entries as u64,
        );
        let halvings = halvings.min(MAX_TRIM_HALVINGS);
        let time = self.leader_timeout.mul_f64(TRIAL_MESSAGE_SHARE);
        TrialBudget {
            bytes,
            writes,
            summed_bytes: bytes >> halvings,
            summed_writes: writes >> halvings,
            write_bytes: STAGED_WRITE_BYTES,
            time,
            late: turn + time,
            end: turn + self.leader_timeout.mul_f64(TRIAL_SHARE),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Whether a trial on this thread fails to read the metadata it added.
    pub(super) static UNREAD_TRIAL_METADATA: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// What each ancestor executed on this thread takes, beside the time it
    /// does take.
    pub(super) static ANCESTOR_TIME: std::cell::Cell<Duration> =
        const { std::cell::Cell::new(Duration::ZERO) };
    /// What each capture between two ancestors takes, likewise.
    pub(super) static CAPTURE_TIME: std::cell::Cell<Duration> =
        const { std::cell::Cell::new(Duration::ZERO) };
    /// The captures made to keep executed ancestors on this thread.
    pub(super) static CAPTURES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a leader's trial of its own proved frame found.
#[derive(Clone, Debug)]
enum WriteTrial {
    /// Within one frame's budget, or its execution failed for another reason.
    Fits,
    Excess(WriteExcess),
    /// The message at `at` carries a confidential proof with no verdict
    /// here: the trial ended there and verified nothing. Its limit stopped
    /// `stopped` messages before that.
    Unverified {
        at: usize,
        stopped: usize,
    },
}

/// How many messages of a trial that cost `costs` its limit stopped.
fn stopped_of(costs: &[TrialMessage]) -> usize {
    costs.iter().filter(|cost| cost.stop.is_some()).count()
}

/// Why a proved frame is past one frame's budget: what it added, or the cap
/// that refused its trial.
#[derive(Clone, Debug)]
struct WriteExcess {
    delta_bytes: usize,
    delta_entries: usize,
    /// The share of its writes that fit; `None` when a cap refused the trial
    /// or its metadata was not read.
    fits: Option<f64>,
    /// The refusing cap's error, or why the added metadata was not read.
    refused_by: String,
    /// Each message's part of the writes the passed budget counts, in the
    /// frame's order; `None` for one the trial refused. What that one writes
    /// is unknown: it can have been refused for a message before it that the
    /// next proof leaves out.
    weights: Vec<Option<u64>>,
    /// The message whose execution met the refusing cap, when one did: its
    /// part of the writes was not measured.
    stopped_at: Option<usize>,
    /// What each message cost the trial, in the frame's order.
    costs: Vec<TrialMessage>,
}

impl WriteExcess {
    /// Whether the trial stopped a message or did not reach it in time.
    fn stopped_any(&self) -> bool {
        self.costs.iter().any(|cost| cost.stop.is_some())
    }

    /// Whether the trial let the message at `at` end by itself, executed or
    /// refused for its own reason, or did not reach it.
    fn not_stopped(&self, at: usize) -> bool {
        self.costs.get(at).is_none_or(|cost| cost.stop.is_none())
    }

    /// The trial ran the messages it did not stop, in their order and rolled
    /// back the rest, and that fits: a frame of exactly those needs no trial
    /// of its own. Not when it stopped them all.
    fn fits_as_executed(&self) -> bool {
        self.fits.is_some_and(|fits| fits >= 1.0)
            && self.costs.iter().any(|cost| cost.stop.is_none())
            && self
                .costs
                .iter()
                .zip(&self.weights)
                .all(|(cost, weight)| cost.stop.is_none() || weight.is_none())
    }

    /// The messages that alone cost more than one may.
    fn overran_alone(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.costs.len()).filter(|&at| {
            matches!(
                self.costs[at].stop,
                Some(TrialStop::Writes | TrialStop::Time)
            )
        })
    }

    /// The messages that found no room in the turn, once executed for some of
    /// it: what each cost is the least it costs.
    fn ran_out_of_room(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.costs.len()).filter(|&at| {
            let cost = &self.costs[at];
            cost.stop == Some(TrialStop::Turn) && (cost.writes > 0 || !cost.time.is_zero())
        })
    }

    /// The messages to prove the frame again with, in its order, aiming for
    /// what fits halved `halvings` times. After a refused trial the message
    /// that met the cap is left out, or else the one that wrote most: one
    /// record alone can pass a cap. A message refused for its own reason is
    /// kept where all that executed before it is: members then refuse it as
    /// the trial did, and the frame consumes it.
    fn fitting(&self, halvings: u32) -> Vec<usize> {
        if self.fits_as_executed() {
            return (0..self.weights.len())
                .filter(|&at| self.not_stopped(at))
                .collect();
        }
        let share = self
            .fits
            .map_or(REFUSED_TRIAL_SHARE, |fits| fits * TRIM_MARGIN)
            / f64::from(1u32 << halvings.min(MAX_TRIM_HALVINGS));
        let left_out = self.heaviest().filter(|_| self.fits.is_none());
        let mut kept = fitting(&self.weights, share, left_out);
        // One the trial did not execute could cost the next what it has left.
        if self.stopped_any() {
            kept.retain(|&at| self.weights[at].is_some() && self.not_stopped(at));
        }
        let first_left_out =
            (0..self.weights.len()).find(|at| self.weights[*at].is_some() && !kept.contains(at));
        if let Some(end) = first_left_out {
            kept.extend((0..end).filter(|&at| self.weights[at].is_none() && self.not_stopped(at)));
            kept.sort_unstable();
        }
        kept
    }

    /// The messages the trial ran to their end that `kept` leaves out, each
    /// with the least to remember of its cost, or `None` for one that no
    /// frame holds: measured, it passes the budget alone. One that passes it
    /// with those executed before it is known not to fit beside as many
    /// bytes, of the `budget` for all, whatever the estimates add up to; so
    /// is any where the trial measured nothing, or this one's writes. It did
    /// not lack time.
    fn left_out(&self, kept: &[usize], budget: u64) -> Vec<(usize, Option<TrialMessage>)> {
        let past = self.fits.is_none_or(|fits| fits < 1.0);
        let executed = |at: usize| self.weights[at].is_some() && self.not_stopped(at);
        let single = (0..self.costs.len()).filter(|&at| executed(at)).count() == 1;
        let passes_beside = |at: usize| {
            let through = self.weights[..=at].iter().flatten().sum::<u64>() as f64;
            let total = self.weights.iter().flatten().sum::<u64>() as f64;
            !executed(at) || self.fits.is_none_or(|fits| through > total * fits)
        };
        let mut before = 0u64;
        let mut left_out = Vec::new();
        for (at, cost) in self.costs.iter().enumerate() {
            if self.not_stopped(at) && !kept.contains(&at) {
                let alone = past && executed(at) && (single || self.is_past_budget_alone(at));
                let mut least = TrialMessage {
                    time: Duration::ZERO,
                    ..*cost
                };
                if past && before > 0 && passes_beside(at) {
                    least.bytes = least.bytes.max((budget + 1).saturating_sub(before));
                }
                left_out.push((at, (!alone).then_some(least)));
            }
            if executed(at) {
                before = before.saturating_add(cost.bytes);
            }
        }
        left_out
    }

    /// The message that met the refusing cap, or else wrote most.
    fn heaviest(&self) -> Option<usize> {
        self.stopped_at
            .or_else(|| (0..self.weights.len()).max_by_key(|&at| self.weights[at]))
    }

    /// Whether the part of the writes measured for the message at `at` is
    /// past the budget.
    fn is_past_budget_alone(&self, at: usize) -> bool {
        let total = self.weights.iter().flatten().sum::<u64>() as f64;
        self.fits
            .zip(self.weights[at])
            .is_some_and(|(fits, weight)| weight as f64 > total * fits)
    }

    /// Messages whose own part of the writes is past the budget.
    fn past_budget_alone(&self) -> usize {
        (0..self.weights.len())
            .filter(|&at| self.is_past_budget_alone(at))
            .count()
    }
}

/// What one write trial's line reports besides its proof.
#[derive(Default)]
struct TrialLog {
    capture: Duration,
    store: Duration,
    execution: Duration,
    usage: Duration,
    release: Duration,
    /// What the trial added; `None` when it ended before that was read.
    delta_bytes: Option<usize>,
    delta_entries: Option<usize>,
    /// Its execution failed for no limit; a warning of its own says why.
    unmeasured: bool,
}

impl TrialLog {
    /// How the trial that ended in `trial` judged its frame, and what the
    /// leader does with it.
    fn verdict(&self, trial: &WriteTrial) -> &'static str {
        match trial {
            WriteTrial::Fits if self.unmeasured => "not measured: proposed as proved",
            WriteTrial::Fits => "fits: proposed as proved",
            WriteTrial::Unverified { .. } => {
                "a proof in it is not verified here: proved again without it"
            }
            WriteTrial::Excess(excess) if excess.fits.is_none() => {
                "refused by a limit or not readable: proved again with fewer messages"
            }
            WriteTrial::Excess(excess) if excess.stopped_any() => {
                "some messages stopped: proved again with those that fit"
            }
            WriteTrial::Excess(_) => "over one frame's limits: proved again with fewer messages",
        }
    }
}

/// What an operator does about a trial that held a proposal back for
/// `trial_ms`, where a frame is due every `target_ms`.
pub(super) fn trial_check(trial_ms: u64, target_ms: u64) -> &'static str {
    if trial_ms.saturating_mul(5) > target_ms {
        "this trial took over a fifth of the frame target: if most do, check this node's CPU load and its store's drive; if both are idle, report this line"
    } else {
        "no action: this trial took at most a fifth of the frame target"
    }
}

/// The positions in `weights`, ascending, whose sum stays within `share` of
/// the total, each taken in order when it still fits: one that does not
/// keeps no later one out. Never `left_out`, nor one of unknown weight. When
/// none fits, the lightest of several, one of unknown weight last.
fn fitting(weights: &[Option<u64>], share: f64, left_out: Option<usize>) -> Vec<usize> {
    if weights.len() < 2 {
        return Vec::new();
    }
    let mut room = (weights.iter().flatten().sum::<u64>() as f64 * share) as u64;
    let mut kept = Vec::new();
    for (at, &weight) in weights.iter().enumerate() {
        let Some(weight) = weight else { continue };
        if Some(at) != left_out && weight <= room {
            room -= weight;
            kept.push(at);
        }
    }
    if kept.is_empty() {
        kept.extend(
            (0..weights.len())
                .filter(|&at| Some(at) != left_out)
                .min_by_key(|&at| weights[at].unwrap_or(u64::MAX)),
        );
    }
    kept
}

/// Whether `error`, from executing a frame in an overlay, is one of the
/// per-frame caps members execute it under too, rather than something this
/// node lacks.
fn refused_by_a_cap(error: &str) -> bool {
    error.contains(" limit") || error.contains("budget exceeded")
}

fn unavailable(message: &str) -> QuilError {
    QuilError::ExecutionUnavailable(message.into())
}

fn identity(header: &GlobalFrameHeader) -> Result<Digest> {
    quil_crypto::poseidon::hash_bytes_to_32(&header.output)
        .map(digest_from_identity)
        .map_err(|_| unavailable("selected GLOBAL input has no identity"))
}

/// This node's single GLOBAL execution lease. While it is held, votes defer
/// and a leader waits, so a long hold is logged with its holder, and lines
/// that wait for it name it ([`quil_types::global_execution`]).
struct Admission {
    active: Arc<AtomicBool>,
    holder: &'static str,
    frame: u64,
    since: Instant,
    _named: quil_types::global_execution::Holding,
}
impl Admission {
    fn new(active: Arc<AtomicBool>, holder: &'static str, frame: u64) -> Self {
        Self {
            active,
            holder,
            frame,
            since: Instant::now(),
            _named: quil_types::global_execution::hold(
                quil_types::global_execution::Hold::Lease,
                holder,
                frame,
            ),
        }
    }
}
/// A lease hold long enough to cost a view (35 s on mainnet) is logged on its
/// own; shorter ones are counted into the inclusion summary
/// ([`crate::inclusion_summary`]). Logged from one second up, they ran to
/// about 126 lines an hour on every archive (2026-10-27).
const LONG_LEASE_HOLD: std::time::Duration = std::time::Duration::from_secs(20);

/// Proposals whose cached-only ancestry execution met a confidential proof
/// not verified here yet, since this process started.
pub(crate) static ANCESTRY_MISSES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

impl Drop for Admission {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        let held = self.since.elapsed();
        crate::inclusion_summary::note_lease(held);
        if held >= LONG_LEASE_HOLD {
            tracing::warn!(
                holder = self.holder,
                frame = self.frame,
                held_ms = held.as_millis() as u64,
                "GLOBAL execution lease held long: votes defer and a leader waits while it is held"
            );
        } else if held >= crate::stage_clock::SLOW_EXECUTION {
            tracing::debug!(
                holder = self.holder,
                frame = self.frame,
                held_ms = held.as_millis() as u64,
                "GLOBAL execution lease held long"
            );
        }
    }
}

/// Outcome of one finalization attempt by the runtime worker.
#[derive(Debug)]
pub enum GlobalFinalizationAttempt {
    /// Clock record, execution state, receipt and cursor published together.
    Published(TentativeFrameResult),
    /// The exact completed input at the current cursor; nothing changed.
    Replayed,
    /// Another proposal/vote lease is active. Nothing was attempted.
    Busy,
    /// Certificate, VDF/header or body authentication failed. Never publish it.
    Rejected(QuilError),
    /// Authentic, but nothing was published: a stale or foreign base, missing
    /// provenance, an execution error or a storage conflict. A non-retryable
    /// input exceeds the private execution budget.
    Unavailable { error: QuilError, retryable: bool },
    /// Authentic, but it waits for a proof verdict
    /// ([`FrameMaterializer::finalized_proof_wait`]): not a failed attempt,
    /// and executing it in place would not get past that either.
    Unverified,
}

/// A GLOBAL frame's bundles as its execution routes them, each with its
/// application.
pub(crate) type RoutedBundles = Vec<(Vec<u8>, Vec<u8>)>;

/// The confidential operation of an unfinalized ancestor that stopped a
/// private execution, as this node had no verdict on it.
pub(crate) struct MissedOperation {
    /// The ancestor's number and bundles.
    pub(crate) frame: u64,
    pub(crate) routed: RoutedBundles,
    /// The operation's identity.
    pub(crate) operation: [u8; 32],
}

/// What a private execution on a parent waits for
/// ([`GlobalParentExecutor::sequenced_publication_wait`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PublicationWait {
    /// The highest frame published here.
    pub published: u64,
    /// The highest frame known final here, at least `published`.
    pub finalized: u64,
    /// The published frame's own headers have yet to move their shards.
    /// Otherwise the frames above it through `finalized` wait to publish.
    pub settling: bool,
}

/// One active preparation/proposal per GLOBAL host. The lease owns the private
/// branch; rejecting, returning, or unwinding releases it and its pinned view.
pub struct GlobalParentExecutor {
    source: Arc<FrameMaterializer>,
    leader: Arc<GlobalLeaderProvider>,
    epoch: u64,
    genesis_number: u64,
    genesis: Digest,
    limits: GlobalParentLimits,
    active: Arc<AtomicBool>,
    authenticated: std::sync::Mutex<AuthenticatedAncestors>,
    /// Used and replaced only under the execution lease.
    executed: std::sync::Mutex<KeptAncestries>,
    /// How often the aim of a trimmed proposal, and what a trial's messages
    /// may write together, is halved: once more after each proposal that did
    /// not fit when trimmed; none once a proposal fits as collected, but for
    /// large bundles that wait.
    trim_halvings: Arc<std::sync::atomic::AtomicU32>,
    /// What a trial of a proposal reads its time from.
    trial_clock: TrialClock,
    /// Highest frame whose certified finalization waits to be published here
    /// ([`Self::note_finalized`]).
    finalized: std::sync::atomic::AtomicU64,
    /// The marks of the ingest that materializes the application frames each
    /// GLOBAL frame sequences before executing it
    /// ([`Self::sequence_with_ingest`]).
    ingest: std::sync::OnceLock<Arc<IngestMarks>>,
    /// The archive frame poller's poke, once there is one
    /// ([`Self::with_poller_poke`]).
    poke: Option<Arc<crate::poller_poke::PollerPoke>>,
    /// The ancestor's operation the last execution stopped at for want of a
    /// verdict here ([`Self::take_missed`]).
    missed: std::sync::Mutex<Option<MissedOperation>>,
    /// Seat parts a test has the execution of the ancestor of each one's
    /// frame report besides its own ([`Self::plant_seat_parts`]).
    #[cfg(test)]
    planted: std::sync::Mutex<Vec<quil_types::execution::SeatPartChange>>,
    /// What a test runs in each round [`Self::settle_ingest`] waits
    /// ([`Self::while_settling`]).
    #[cfg(test)]
    settling: std::sync::Mutex<Option<Box<dyn FnMut() + Send>>>,
    /// How often a proposal or a vote took the execution slot.
    #[cfg(test)]
    taken: std::sync::atomic::AtomicU64,
}

/// Ancestors an earlier preparation executed above the published base,
/// kept unchanged. Until a notarized chain finalizes, every proposal and
/// every vote needs it executed. Executing it again each time took a slower
/// archive 30 s of a 35 s view for two such frames, so it never voted or
/// proposed in time; with another member far behind, no view reached 4 of 5
/// and GLOBAL halted at 874,880 (2026-10-11). A preparation over the same
/// base whose ancestry starts with exactly these frames works in a child of
/// this branch and executes only the frames above them. A preparation that
/// ran out of time, or stopped at a frame this node cannot execute yet,
/// leaves the frames below it here, so the next one goes on from them.
struct ExecutedAncestry {
    /// Executed through the highest of `frames`; never proved or voted in.
    branch: MaterializerBranch,
    base: ExecutedBaseKey,
    /// The executed frames, lowest first. Reuse compares whole frames, not
    /// identities: an identity does not cover every header field.
    frames: Vec<GlobalFrame>,
    /// Bundles those frames consumed.
    consumed: Vec<Vec<u8>>,
    /// The storage seat parts those frames applied.
    seat_parts: Vec<quil_types::execution::SeatPartChange>,
    /// When the last of `frames` was added, on the clock its database view ages
    /// by.
    extended: Instant,
}

impl ExecutedAncestry {
    /// Whether it executed exactly the lowest frames of `ancestry` (highest
    /// first).
    fn starts(&self, ancestry: &[GlobalFrame]) -> bool {
        self.frames.len() <= ancestry.len()
            && self
                .frames
                .iter()
                .zip(ancestry.iter().rev())
                .all(|(a, b)| a == b)
    }
}

/// The executions kept between preparations. One that stopped never takes
/// the place of one that finished: it may be over fewer ancestors, or over
/// another chain. Each may hold the delta of a whole ancestry
/// ([`GlobalParentLimits::ancestry_branch`]), a copy of the prover registry
/// once its frames wrote to it, and a database view. With the running
/// preparation's own that is three views, of the 64 or more the process
/// admits.
#[derive(Default)]
struct KeptAncestries {
    /// The last one that executed every ancestor of its parent.
    finished: Option<ExecutedAncestry>,
    /// The last one that stopped before that.
    stopped: Option<ExecutedAncestry>,
}

impl KeptAncestries {
    fn keep(&mut self, executed: ExecutedAncestry, finished: bool) {
        if finished {
            self.stopped
                .take_if(|stopped| executed.frames.starts_with(&stopped.frames));
            self.finished = Some(executed);
        } else {
            self.stopped = Some(executed);
        }
    }

    fn release(&mut self, spent: impl Fn(&ExecutedAncestry) -> bool) {
        for slot in [&mut self.finished, &mut self.stopped] {
            slot.take_if(|executed| spent(executed));
        }
    }

    /// The one that executed the most of `ancestry`, if either did.
    fn longest(&mut self, ancestry: &[GlobalFrame]) -> Option<&mut Option<ExecutedAncestry>> {
        [&mut self.finished, &mut self.stopped]
            .into_iter()
            .filter(|slot| slot.as_ref().is_some_and(|kept| kept.starts(ancestry)))
            .max_by_key(|slot| slot.as_ref().map_or(0, |kept| kept.frames.len()))
    }
}

/// The published base an execution was captured over.
#[derive(PartialEq)]
struct ExecutedBaseKey {
    frame: GlobalFrame,
    checkpoint: Option<GlobalExecutionCheckpoint>,
    state: ParentState,
    /// `None` where publication does not ingest application frames first.
    application: Option<Arc<ApplicationState>>,
}

/// A child of the kept execution, ready to execute the rest of an ancestry.
struct KeptExecution {
    branch: MaterializerBranch,
    executed: usize,
    consumed: Vec<Vec<u8>>,
    seat_parts: Vec<quil_types::execution::SeatPartChange>,
}

/// Ancestors of an earlier preparation, by identity: each linked by parent
/// selector down to the executed base and executed with a matching
/// pre-state. A member just inside the execution window resolves ~30
/// ancestors for every proposal it checks; reading and authenticating them
/// again took 5-6 s of each 6-7 s verification on a lagging archive
/// (2026-10-03). Only the read and the VDF/signature/request-root checks are
/// skipped: the height, view and budget checks, the linkage and the
/// pre-state checks still run on every use. A frame is kept only once all of
/// those passed, since the VDF check alone does not cover every header field
/// (a substituted parent selector passes it), and a kept substitute would
/// refuse the real chain until evicted.
#[derive(Default)]
struct AuthenticatedAncestors {
    frames: std::collections::VecDeque<(Digest, GlobalFrame, usize)>,
    bytes: usize,
}

/// Twice the ancestor window, so a full window of frames up to 1 MiB survives
/// its successor.
const AUTHENTICATED_ANCESTORS_KEPT: usize = 64;
/// Past these bytes the oldest go, and a frame larger than all of them is not
/// kept: either is read and authenticated again when next needed, never
/// refused.
const AUTHENTICATED_ANCESTOR_BYTES: usize = 64 << 20;

impl AuthenticatedAncestors {
    fn get(&self, digest: &Digest) -> Option<GlobalFrame> {
        self.frames
            .iter()
            .find(|(kept, _, _)| kept == digest)
            .map(|(_, frame, _)| frame.clone())
    }

    fn remember(&mut self, digest: Digest, frame: &GlobalFrame) {
        let bytes = prost::Message::encoded_len(frame);
        if bytes > AUTHENTICATED_ANCESTOR_BYTES
            || self.frames.iter().any(|(kept, _, _)| *kept == digest)
        {
            return;
        }
        self.frames.push_back((digest, frame.clone(), bytes));
        self.bytes += bytes;
        while self.frames.len() > AUTHENTICATED_ANCESTORS_KEPT
            || self.bytes > AUTHENTICATED_ANCESTOR_BYTES
        {
            match self.frames.pop_front() {
                Some((_, _, evicted)) => self.bytes -= evicted,
                None => break,
            }
        }
    }
}

struct ExecutedGlobalBase {
    frame: GlobalFrame,
    digest: Digest,
    view: u64,
    checkpoint: Option<GlobalExecutionCheckpoint>,
}

/// The GLOBAL-owned parent state a child header declares: the prover tree
/// commitment and its auxiliary roots. Bucket roots and world size also cover
/// application data that archives ingest between GLOBAL frames, so members do
/// not agree on them at a given height; they stay leader-declared header data.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ParentState {
    prover: Vec<u8>,
    auxiliary: Vec<Vec<u8>>,
}
impl ParentState {
    fn read(branch: &MaterializerBranch) -> Result<Self> {
        let crdt = branch.execution().manager().crdt();
        Ok(Self {
            prover: branch.prover_root()?.to_vec(),
            // Phase 2 is the denormalized allocation index and is deliberately
            // omitted by the current GLOBAL wire protocol. Never invent its root.
            auxiliary: vec![
                crdt.current_forest_phase_root(&[0xff; 32], 1)?.to_vec(),
                Vec::new(),
                crdt.current_forest_phase_root(&[0xff; 32], 3)?.to_vec(),
            ],
        })
    }
    fn matches(&self, header: &GlobalFrameHeader) -> bool {
        header.prover_tree_commitment == self.prover
            && header.prover_tree_aux_roots == self.auxiliary
    }
}

/// How a proposal's declared parent state differs from this node's own
/// execution of the parent ([`PreparedGlobalParent::own_parent_state_differs`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParentStateDifference {
    pub(crate) own_prover_root: Vec<u8>,
    pub(crate) proposed_prover_root: Vec<u8>,
    pub(crate) auxiliary_roots_differ: bool,
}

pub(crate) struct PreparedGlobalParent {
    branch: MaterializerBranch,
    leader: Option<GlobalLeaderProvider>,
    parent: GlobalFrame,
    ancestry: Vec<GlobalFrame>,
    ancestry_bytes: usize,
    state: ParentState,
    context: ProposalContext,
    started: Instant,
    /// A leader's `started`, by `trial_clock`.
    turn: Duration,
    max_elapsed: Duration,
    limits: GlobalParentLimits,
    /// The executor's ([`GlobalParentExecutor`]).
    trim_halvings: Arc<std::sync::atomic::AtomicU32>,
    trial_clock: TrialClock,
    /// The parent is a certified canonical head without a receipt (an older
    /// store); a child's certificate authenticates its state before publication.
    receipt_less_base: bool,
    /// The base state is this node's own receipted execution, not a re-synced
    /// or unreceipted tree.
    receipted_base: bool,
    /// Ancestors taken from a kept execution rather than executed here.
    #[cfg(test)]
    kept: usize,
    // Last: storage and provider handles are released before another lease.
    _admission: Admission,
}

impl PreparedGlobalParent {
    pub(crate) fn ancestors(&self) -> &[GlobalFrame] {
        &self.ancestry
    }
    /// The bytes of [`Self::ancestors`], as their voters measured them.
    pub(crate) fn ancestor_bytes(&self) -> usize {
        self.ancestry_bytes
    }
    /// How many readers the last proof left pending because this archive does
    /// not own the parent ([`crate::reader_rule`]).
    pub(crate) fn held_readers(&self) -> usize {
        self.leader
            .as_ref()
            .map_or(0, |leader| leader.held_readers())
    }
    #[cfg(test)]
    pub(crate) fn kept_ancestors(&self) -> usize {
        self.kept
    }
    /// A proposal's leader over its branch.
    #[cfg(test)]
    pub(crate) fn proposal_leader(&self) -> Option<&GlobalLeaderProvider> {
        self.leader.as_ref()
    }
    pub(crate) fn check(&self) -> Result<()> {
        if self.started.elapsed() > self.max_elapsed {
            return Err(unavailable("selected GLOBAL execution deadline exceeded"));
        }
        if ParentState::read(&self.branch)? != self.state {
            return Err(unavailable("selected GLOBAL state changed during proposal"));
        }
        if let Some(checkpoint) = self.branch.completed_checkpoint()? {
            if !checkpoint.matches_frame(&self.parent)? {
                return Err(unavailable("selected GLOBAL execution input changed"));
            }
        } else if self.branch.cursor()? != 0 && !self.receipt_less_base {
            return Err(unavailable(
                "selected GLOBAL parent has no execution receipt",
            ));
        }
        Ok(())
    }

    /// A child that extends this parent's height, view and identity but declares
    /// another parent prover state. `Some(root)` names the proposers' root when
    /// this node's state is not its own receipted execution (it was re-synced
    /// or never receipted), so a reconcile may target it. A node that executed
    /// its base itself keeps it; a reconcile must not move it toward any single
    /// proposer's declaration.
    pub(crate) fn divergent_parent_root(&self, header: &GlobalFrameHeader) -> Option<Vec<u8>> {
        (self.extends(header) && !self.state.matches(header) && !self.receipted_base)
            .then(|| header.prover_tree_commitment.clone())
    }

    /// A child that extends this parent's height, view and identity but
    /// declares another parent state than this node's own receipted
    /// execution of it, which this node keeps
    /// ([`Self::divergent_parent_root`]): one side executed the parent under
    /// other rules. Nothing reconciles it.
    pub(crate) fn own_parent_state_differs(
        &self,
        header: &GlobalFrameHeader,
    ) -> Option<ParentStateDifference> {
        (self.extends(header) && !self.state.matches(header) && self.receipted_base).then(|| {
            ParentStateDifference {
                own_prover_root: self.state.prover.clone(),
                proposed_prover_root: header.prover_tree_commitment.clone(),
                auxiliary_roots_differ: header.prover_tree_aux_roots != self.state.auxiliary,
            }
        })
    }

    pub(crate) fn matches_child(&self, header: &GlobalFrameHeader) -> bool {
        self.extends(header) && self.state.matches(header)
    }

    /// `(recorded, declared)` when the child `header` declares another world
    /// size than this node recorded at the end of its parent. The size is in
    /// no root, and it prices the child's fees.
    pub(crate) fn world_size_differs(&self, header: &GlobalFrameHeader) -> Option<(u64, u64)> {
        let recorded = self
            .branch
            .execution()
            .manager()
            .crdt()
            .world_size_at(header.frame_number.checked_sub(1)?)?;
        (self.extends(header) && recorded != header.world_state_size)
            .then_some((recorded, header.world_state_size))
    }

    /// The child's height, view and parent identity follow this parent.
    fn extends(&self, header: &GlobalFrameHeader) -> bool {
        self.parent
            .header
            .as_ref()
            .and_then(|h| h.frame_number.checked_add(1))
            == Some(header.frame_number)
            && header.rank == self.context.view
            && header.parent_selector == self.context.parent.as_ref()
    }

    pub(crate) fn prove(
        &self,
        filter: &[u8],
    ) -> Result<quil_consensus::models::State<crate::consensus_types::GlobalState>> {
        self.check()?;
        let leader = self
            .leader
            .as_ref()
            .ok_or_else(|| unavailable("GLOBAL lease is verification-only"))?;
        let header = self
            .parent
            .header
            .as_ref()
            .ok_or_else(|| unavailable("selected GLOBAL parent missing header"))?;
        let parent = self.context.parent.as_ref().to_vec();
        let prove = || {
            let started = Instant::now();
            leader
                .prove_next_state(self.context.view, filter, header.frame_number, &parent)
                .map(|state| (state, started.elapsed()))
        };
        let (mut state, mut proved) = prove()?;
        // Members execute this frame only as the parent of the next one, so
        // a frame past one frame's write budget is caught here or nowhere.
        for proof in 1..MAX_PROPOSAL_PROOFS {
            let frame = crate::cw_global_seams::global_frame_from_state(&state);
            let carried = frame.requests.len();
            if carried == 0 {
                break;
            }
            let messages: Vec<Vec<u8>> = frame
                .requests
                .iter()
                .map(|bundle| canonical_request(bundle, header.frame_number + 1))
                .collect();
            let excess = match self.write_trial(&frame, proof, proved) {
                WriteTrial::Fits => {
                    if proof == 1 {
                        self.trim_halvings.store(0, Ordering::Relaxed);
                    }
                    break;
                }
                WriteTrial::Excess(excess) => excess,
                WriteTrial::Unverified { at, stopped } => {
                    let kept = without_unverified(&messages, at);
                    if let Some(since_last) =
                        crate::bounded_warn::due("GLOBAL proposal trial unverified", &[], &[])
                    {
                        tracing::warn!(
                            frame = header.frame_number + 1,
                            rank = self.context.view,
                            carried,
                            kept = kept.len(),
                            at,
                            stopped,
                            since_last,
                            check = "no action if rare: a verdict left the cache after selection; report repeats",
                            "GLOBAL proposal carried a confidential proof not verified here; proving it again without it",
                        );
                    }
                    leader.carry_only(kept.iter().map(|&at| messages[at].as_slice()));
                    self.check()?;
                    (state, proved) = prove()?;
                    continue;
                }
            };
            let halvings = self.trim_halvings.load(Ordering::Relaxed);
            let fits_as_executed = excess.fits_as_executed();
            let kept = if fits_as_executed || proof + 1 < MAX_PROPOSAL_PROOFS {
                excess.fitting(halvings)
            } else {
                Vec::new()
            };
            // What was chosen to fit did not, or had no time left to show it.
            if proof > 1 {
                self.trim_halvings
                    .store((halvings + 1).min(MAX_TRIM_HALVINGS), Ordering::Relaxed);
            }
            let large = |at: usize| rides_last(frame.requests[at].requests.len());
            // All else fits as collected: a large one that waits must not
            // keep the budget it waits for halved.
            if proof == 1
                && fits_as_executed
                && (0..carried).all(|at| excess.not_stopped(at) || large(at))
            {
                self.trim_halvings.store(0, Ordering::Relaxed);
            }
            for at in excess.overran_alone() {
                self.set_aside(leader, &messages[at], excess.costs[at]);
            }
            for at in excess.ran_out_of_room().filter(|&at| large(at)) {
                leader.note_least_cost(&messages[at], excess.costs[at]);
            }
            // Executed for nothing: with nothing remembered, the next turn
            // would execute them again.
            let for_all = self.limits.branch.execution.state.overlay.max_delta_bytes as u64;
            for (at, least) in excess.left_out(&kept, for_all) {
                match least {
                    _ if !large(at) => {}
                    Some(least) => leader.note_least_cost(&messages[at], least),
                    None => self.set_aside(leader, &messages[at], excess.costs[at]),
                }
            }
            let heaviest = excess.heaviest().map(|at| &messages[at]);
            let budget = self.limits.branch.execution.state.overlay;
            tracing::warn!(
                frame = header.frame_number + 1,
                rank = self.context.view,
                carried,
                kept = kept.len(),
                delta_bytes = excess.delta_bytes,
                max_delta_bytes = budget.max_delta_bytes,
                delta_entries = excess.delta_entries,
                max_delta_entries = budget.max_delta_entries,
                refused_by = %excess.refused_by,
                stopped = stopped_of(&excess.costs),
                past_budget_alone = excess.past_budget_alone(),
                heaviest = %heaviest.map_or(String::new(), |raw| crate::execution_summary::bundle_kind(raw)),
                heaviest_hash = %heaviest.map_or(String::new(), |raw| {
                    hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(raw)[..8])
                }),
                check = "no action: the messages left out stay pending for a later frame; report repeats, with the heaviest message",
                "GLOBAL proposal exceeds one frame's write budget or its leader's time; proving it again with the messages that fit",
            );
            leader.carry_only(kept.iter().map(|&at| messages[at].as_slice()));
            self.check()?;
            (state, proved) = prove()?;
            if fits_as_executed {
                break;
            }
        }
        self.check()?;
        leader.log_left_out(header.frame_number + 1, self.context.view);
        Ok(state)
    }

    /// Leave `raw`, which cost a trial `cost`, out of this node's proposals.
    fn set_aside(&self, leader: &GlobalLeaderProvider, raw: &[u8], cost: TrialMessage) {
        leader.set_aside(raw);
        let Some(since_last) = crate::bounded_warn::due("GLOBAL message set aside", &[], &[])
        else {
            return;
        };
        tracing::warn!(
            frame = self.parent.header.as_ref().map_or(0, |h| h.frame_number + 1),
            rank = self.context.view,
            message_bytes = raw.len(),
            used_ms = cost.time.as_millis() as u64,
            estimated_delta_bytes = cost.bytes,
            stopped_for = ?cost.stop,
            kind = %crate::execution_summary::bundle_kind(raw),
            hash = %hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(raw)[..8]),
            since_last,
            check = match cost.stop {
                Some(TrialStop::Writes) | None => "no action: this node's proposals leave this message out until it ages out; no frame can hold it or its writes, so its sender must split it",
                _ => "this node's proposals leave this message out until it ages out, others may carry it; if it is small, this host stalled: check its load",
            },
            "GLOBAL message set aside: alone it costs more than one proposal may",
        );
    }

    /// Set aside the messages of `frame` that pass the frame byte limit with
    /// its header alone. The trial executes nothing of such a frame, so it
    /// learns no cost of them, and each later proposal would be proved with
    /// them first.
    fn set_aside_oversized(&self, frame: &GlobalFrame) {
        let (Some(leader), Some(header)) = (&self.leader, &frame.header) else {
            return;
        };
        // A field of a frame: its tag, its length and its bytes.
        let field = |bytes: usize| 1 + prost::encoding::encoded_len_varint(bytes as u64) + bytes;
        let header_bytes = field(prost::Message::encoded_len(header));
        for bundle in &frame.requests {
            let alone = header_bytes + field(prost::Message::encoded_len(bundle));
            if alone > self.limits.branch.max_frame_bytes {
                let raw = canonical_request(bundle, header.frame_number);
                self.set_aside(leader, &raw, TrialMessage::default());
            }
        }
    }

    /// The messages of `frame` that ride last, by position, and the least
    /// this node's earlier trials know each to cost.
    fn riding_last(&self, frame: &GlobalFrame) -> HashMap<usize, TrialMessage> {
        let (Some(leader), Some(header)) = (&self.leader, &frame.header) else {
            return HashMap::new();
        };
        frame
            .requests
            .iter()
            .enumerate()
            .filter(|(_, bundle)| rides_last(bundle.requests.len()))
            .map(|(at, bundle)| {
                let raw = canonical_request(bundle, header.frame_number);
                (at, leader.least_cost(&raw))
            })
            .collect()
    }

    /// How far `frame`, proved on this parent, exceeds one frame's write
    /// budget, executed in a child of this branch with cached verdicts only:
    /// this runs under the lease. It counts as fitting when the execution
    /// failed for another reason (the frame is then proposed as proved), but
    /// not when the metadata it added could not be read.
    /// Measured above the executed ancestry, the delta leaves out rewrites
    /// of keys it holds, which [`TRIM_MARGIN`] covers. Any cap that refuses
    /// the trial refuses the frame to members executing it as a parent.
    /// Its messages may cost it [`GlobalParentLimits::trial_budget`]. Each
    /// trial logs its stage times beside `proved`, the time its `proof` took.
    fn write_trial(&self, frame: &GlobalFrame, proof: usize, proved: Duration) -> WriteTrial {
        let started = Instant::now();
        let mut log = TrialLog::default();
        let before = self.branch.storage_usage();
        log.usage = started.elapsed();
        let mark = Instant::now();
        let mut trial = self.branch.capture_child(self.limits.ancestry_branch());
        log.capture = mark.elapsed();
        let verdict = self.run_trial(frame, &mut trial, before, &mut log);
        let mark = Instant::now();
        drop(trial);
        log.release = mark.elapsed();
        let budget = self.limits.branch.execution.state.overlay;
        let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        let target_ms = quil_types::consensus::ideal_frame_time_ms_at(number);
        let ms = |time: Duration| time.as_millis() as u64;
        let trial_ms = ms(started.elapsed());
        tracing::info!(
            frame = number,
            rank = self.context.view,
            proof,
            carried = frame.requests.len(),
            prove_ms = ms(proved),
            trial_ms,
            frame_target_ms = target_ms,
            capture_ms = ms(log.capture),
            store_ms = ms(log.store),
            execution_ms = ms(log.execution),
            usage_ms = ms(log.usage),
            release_ms = ms(log.release),
            delta_bytes = log.delta_bytes,
            max_delta_bytes = budget.max_delta_bytes,
            delta_entries = log.delta_entries,
            max_delta_entries = budget.max_delta_entries,
            verdict = log.verdict(&verdict),
            check = trial_check(trial_ms, target_ms),
            "GLOBAL proposal write trial timed: this leader's proposal waited for it",
        );
        verdict
    }

    /// [`Self::write_trial`] by `trial`, a child that adds to `before`; its
    /// stage times and what it added go to `log`.
    fn run_trial(
        &self,
        frame: &GlobalFrame,
        trial: &mut Result<MaterializerBranch>,
        before: quil_forest::OverlayStats,
        log: &mut TrialLog,
    ) -> WriteTrial {
        let budget = self.limits.branch.execution.state.overlay;
        let limit = Arc::new(
            TrialLimit::new(
                self.limits
                    .trial_budget(self.turn, self.trim_halvings.load(Ordering::Relaxed)),
                self.trial_clock.clone(),
            )
            .riding_last(self.riding_last(frame)),
        );
        if let Ok(trial) = &*trial {
            trial
                .execution()
                .manager()
                .crdt()
                .limit_trial(limit.clone());
        }
        // Known without executing the frame, unlike what passes another cap.
        let (size, most) = (
            prost::Message::encoded_len(frame),
            self.limits.branch.max_frame_bytes,
        );
        let mut unverified = false;
        let outcome = trial.as_mut().map_err(|e| e.to_string()).and_then(|trial| {
            // Its bytes on the wire are about these: past the limit they are
            // not proposed at all, and members of older builds execute no
            // parent whose protobuf passes it.
            if size > most {
                self.set_aside_oversized(frame);
                return Err("GLOBAL proposal is over the frame byte limit".into());
            }
            let mark = Instant::now();
            let clock = trial.execution().clock_store().clone();
            let txn = clock.new_transaction(false).map_err(|e| e.to_string())?;
            clock
                .put_global_clock_frame(frame, txn.as_ref())
                .map_err(|e| e.to_string())?;
            txn.commit().map_err(|e| e.to_string())?;
            log.store = mark.elapsed();
            let mark = Instant::now();
            let _scope = quil_execution::manager::cached_only_scope();
            let executed = trial.materialize(frame).map_err(|e| {
                unverified = quil_execution::manager::is_not_verified_here_yet(&e);
                e.to_string()
            });
            log.execution = mark.elapsed();
            #[cfg(test)]
            trial_fault::raise()?;
            executed
        });
        let stopped_at = trial
            .as_ref()
            .ok()
            .and_then(|trial| trial.stopped_at(frame.requests.len()));
        let costs = limit.messages();
        let stopped = stopped_of(&costs);
        if unverified {
            return WriteTrial::Unverified {
                at: stopped_at.unwrap_or(0),
                stopped,
            };
        }
        let mark = Instant::now();
        let after = trial.as_ref().map_or(before, |trial| trial.storage_usage());
        let delta_bytes = after.delta_bytes.saturating_sub(before.delta_bytes);
        let delta_entries = after.delta_entries.saturating_sub(before.delta_entries);
        (log.delta_bytes, log.delta_entries) = (Some(delta_bytes), Some(delta_entries));
        // One frame's metadata cap holds only here: members execute an
        // ancestor under `max_ancestors` times that, which this keeps enough.
        let state = self.limits.branch.execution.state;
        let metadata = trial.as_ref().map_or(Ok(Default::default()), |trial| {
            #[cfg(test)]
            if UNREAD_TRIAL_METADATA.get() {
                return Err(unavailable("planted unread metadata"));
            }
            trial
                .execution()
                .manager()
                .crdt()
                .execution_metadata_usage()
        });
        log.usage += mark.elapsed();
        let unread = metadata.as_ref().err().map(ToString::to_string);
        let metadata = metadata.unwrap_or_default();
        let metadata_fit = (state.max_metadata_entries as f64 / metadata.entries.max(1) as f64)
            .min(state.max_metadata_bytes as f64 / metadata.bytes.max(1) as f64);
        let (bytes_fit, entries_fit) = (
            budget.max_delta_bytes as f64 / delta_bytes.max(1) as f64,
            (budget.max_delta_entries as f64 / delta_entries.max(1) as f64).min(metadata_fit),
        );
        let (fits, refused_by, by_entries) = match outcome {
            Ok(_) if unread.is_some() => (None, unread.unwrap_or_default(), false),
            Ok(_) if bytes_fit >= 1.0 && entries_fit >= 1.0 && stopped == 0 => {
                return WriteTrial::Fits
            }
            Ok(_) => (
                Some(bytes_fit.min(entries_fit)),
                String::new(),
                entries_fit < bytes_fit,
            ),
            // A store error can hide the cap behind it, which leaves the
            // overlay failed.
            Err(error)
                if refused_by_a_cap(&error)
                    || trial
                        .as_ref()
                        .is_ok_and(|trial| !trial.execution().overlay().execution_healthy()) =>
            {
                let by_entries = error.contains("entry limit");
                (None, error, by_entries)
            }
            Err(error) => {
                log.unmeasured = true;
                if let Some(since_last) =
                    crate::bounded_warn::due("GLOBAL proposal write trial failed", &[], &[])
                {
                    tracing::warn!(
                        frame = frame.header.as_ref().map_or(0, |h| h.frame_number),
                        rank = self.context.view,
                        carried = frame.requests.len(),
                        stopped,
                        %error,
                        since_last,
                        check = "no action if rare: this node could not measure its own proposal; if it repeats, check this node's store and proof worker, and report the error",
                        "GLOBAL proposal write trial failed; proposing it as proved, its writes unmeasured",
                    );
                }
                return WriteTrial::Fits;
            }
        };
        let writes = trial
            .as_ref()
            .map_or(Vec::new(), |trial| trial.bundle_writes());
        let weights = frame
            .requests
            .iter()
            .enumerate()
            .map(|(at, bundle)| {
                // One the trial did not reach is weighed by its size alone.
                let staged = writes
                    .get(at)
                    .copied()
                    .unwrap_or(Some(Default::default()))?;
                Some(if by_entries {
                    staged.count.saturating_add(1)
                } else {
                    // The frame's own record holds the message.
                    (prost::Message::encoded_len(bundle) as u64)
                        .saturating_add(staged.bytes)
                        .saturating_add(staged.count.saturating_mul(STAGED_WRITE_BYTES))
                })
            })
            .collect();
        WriteTrial::Excess(WriteExcess {
            delta_bytes,
            delta_entries,
            fits: fits.or((size > most).then(|| most as f64 / size as f64)),
            refused_by,
            weights,
            stopped_at,
            costs,
        })
    }
}

/// An error a test has the trials on its thread end with, once executed.
#[cfg(test)]
pub(super) mod trial_fault {
    thread_local! {
        static FAULT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    }

    pub(crate) fn set(error: Option<&'static str>) {
        FAULT.set(error);
    }

    pub(super) fn raise() -> std::result::Result<(), String> {
        FAULT.get().map_or(Ok(()), |error| Err(error.into()))
    }
}

/// The `messages` (canonical bytes) to prove a frame again with once its
/// trial stopped at one, `at`, whose confidential proof has no verdict here:
/// those the trial executed before it, and those after it that carry no
/// confidential operation.
fn without_unverified(messages: &[Vec<u8>], at: usize) -> Vec<usize> {
    (0..messages.len())
        .filter(|&other| {
            other < at
                || (other > at
                    && quil_execution::ExecutionEngineManager::confidential_operation_count(
                        &[],
                        &messages[other],
                    ) == 0)
        })
        .collect()
}

/// `bundle` as the mempool holds it; empty when it does not encode, which
/// matches no message.
fn canonical_request(bundle: &quil_types::proto::global::MessageBundle, frame: u64) -> Vec<u8> {
    crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(bundle, Some(frame))
        .unwrap_or_default()
}

impl GlobalParentExecutor {
    fn executed_base(
        &self,
        branch: &MaterializerBranch,
        verifier: &GlobalFrameVerifier,
    ) -> Result<ExecutedGlobalBase> {
        let cursor = branch.cursor()?;
        let frame = branch
            .execution()
            .clock_store()
            .get_latest_global_clock_frame()?;
        self.check_input_budget(&frame)?;
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| unavailable("GLOBAL base has no header"))?;
        if header.frame_number != cursor {
            return Err(unavailable("GLOBAL canonical clock is ahead of execution"));
        }
        let digest = identity(header)?;
        // The frame this consensus instance starts from is its view 0. For
        // epoch 1 that is the last frame epoch 0 finalized, which keeps its
        // epoch-0 certificate (checked below) but no view in this epoch.
        let epoch_genesis = cursor == self.genesis_number && digest == self.genesis;
        let implicit_genesis = epoch_genesis && cursor == 0;
        let checkpoint = branch.completed_checkpoint()?;
        // A store executed before receipts existed has none. Its certified
        // canonical head (checked below) is accepted as the base without
        // inventing a receipt: every vote compares a child's declared parent
        // state with this state, and publication requires the certified
        // child's parent roots to equal it. No child is therefore certified or
        // published on an unauthenticated state; the first publication writes
        // the receipt. An unfinished attempt or a receipt for other input
        // still refuses the base.
        match &checkpoint {
            Some(checkpoint) if checkpoint.matches_frame(&frame)? => {}
            None => {}
            Some(_) => {
                return Err(unavailable(
                    "GLOBAL canonical base differs from its execution receipt",
                ))
            }
        }
        if !implicit_genesis
            && (!verifier.verify_global_execution_base(header)
                || !verifier.validate(&frame)?
                || !verifier.verify_global_requests_root(header, &frame.requests))
        {
            return Err(unavailable(
                "GLOBAL execution base is not finalized by its committee",
            ));
        }
        let view = if epoch_genesis { 0 } else { header.rank };
        Ok(ExecutedGlobalBase {
            frame,
            digest,
            view,
            checkpoint,
        })
    }

    /// Publish exactly the next finalized GLOBAL frame using a fresh execution
    /// capture. `None` is an authenticated replay of the current completed
    /// checkpoint; it must not reapply rewards or frame effects. The caller
    /// retains failed deliveries and publishes head/gossip only after success.
    pub fn finalize_frame(
        &self,
        frame: &GlobalFrame,
        verifier: &GlobalFrameVerifier,
    ) -> Result<Option<TentativeFrameResult>> {
        self.check_input_budget(frame)?;
        let parent_view = self.authenticate_finalization(frame, verifier)?;
        let _admission = self.admit(frame)?;
        self.publish_finalization(frame, verifier, Some(parent_view))
    }

    /// One runtime attempt, classified for the serial finalization worker.
    /// Only `Published` and `Replayed` change or confirm canonical state.
    pub fn attempt_finalization(
        &self,
        frame: &GlobalFrame,
        verifier: &GlobalFrameVerifier,
    ) -> GlobalFinalizationAttempt {
        let parent_view = match self.authenticate_finalization(frame, verifier) {
            Ok(view) => view,
            Err(error) => return GlobalFinalizationAttempt::Rejected(error),
        };
        if let Err(error) = self.check_input_budget(frame) {
            return GlobalFinalizationAttempt::Unavailable {
                error,
                retryable: false,
            };
        }
        self.attempt_authentic(frame, verifier, Some(parent_view))
    }

    /// Attempt to publish authenticated `frame`. A proof check it waits for
    /// runs before it takes the execution lease, which votes and proposals
    /// need.
    fn attempt_authentic(
        &self,
        frame: &GlobalFrame,
        verifier: &GlobalFrameVerifier,
        parent_view: Option<u64>,
    ) -> GlobalFinalizationAttempt {
        if self.source.awaits_finalized_proofs(frame) {
            return GlobalFinalizationAttempt::Unverified;
        }
        let published = {
            let Ok(_admission) = self.admit(frame) else {
                return GlobalFinalizationAttempt::Busy;
            };
            self.publish_finalization(frame, verifier, parent_view)
        };
        let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        match published {
            Ok(Some(result)) => GlobalFinalizationAttempt::Published(result),
            Ok(None) => GlobalFinalizationAttempt::Replayed,
            Err(error) if self.source.stopped_unverified(number, &error) => {
                GlobalFinalizationAttempt::Unverified
            }
            Err(error) => GlobalFinalizationAttempt::Unavailable {
                error,
                retryable: true,
            },
        }
    }

    /// Authenticate a finalization handed to the legacy materializer without
    /// an atomic attempt, as [`Self::attempt_finalization`] (or, with its
    /// chain and certified descendant, [`Self::attempt_implied_finalization`])
    /// does before capturing. An error is a rejection.
    pub fn authenticate_for_legacy(
        &self,
        frame: &GlobalFrame,
        implied: Option<(&[GlobalFrame], &GlobalFrame)>,
        verifier: &GlobalFrameVerifier,
    ) -> Result<()> {
        match implied {
            None => self.authenticate_finalization(frame, verifier).map(|_| ()),
            Some((chain, descendant)) => {
                self.authenticate_implied(frame, chain, descendant, verifier)
            }
        }
    }

    /// Publish a notarized ancestor that a certified descendant finalized.
    /// Simplex finalizes every ancestor of a finalized block, but only that
    /// block carries a certificate. After a restart, views can be notarized
    /// without being finalized until a later one is; the ancestors then never
    /// received certificates of their own, the worker waited forever at the
    /// first of them, and GLOBAL stopped publishing.
    ///
    /// `chain` holds the frames strictly between `frame` and `descendant`,
    /// lowest first. The descendant's certificate is authenticated; each frame
    /// must validate, match its request body and link to its parent by
    /// selector with the next height and a later view.
    pub fn attempt_implied_finalization(
        &self,
        frame: &GlobalFrame,
        chain: &[GlobalFrame],
        descendant: &GlobalFrame,
        verifier: &GlobalFrameVerifier,
    ) -> GlobalFinalizationAttempt {
        if let Err(error) = self.authenticate_implied(frame, chain, descendant, verifier) {
            return GlobalFinalizationAttempt::Rejected(error);
        }
        if let Err(error) = self.check_input_budget(frame) {
            return GlobalFinalizationAttempt::Unavailable {
                error,
                retryable: false,
            };
        }
        self.attempt_authentic(frame, verifier, None)
    }

    fn authenticate_implied(
        &self,
        frame: &GlobalFrame,
        chain: &[GlobalFrame],
        descendant: &GlobalFrame,
        verifier: &GlobalFrameVerifier,
    ) -> Result<()> {
        self.authenticate_finalization(descendant, verifier)?;
        let mut parent = frame;
        for child in chain.iter().chain(std::iter::once(descendant)) {
            let (Some(p), Some(c)) = (parent.header.as_ref(), child.header.as_ref()) else {
                return Err(unavailable(
                    "implied GLOBAL finalization has a frame without a header",
                ));
            };
            if p.frame_number.checked_add(1) != Some(c.frame_number)
                || c.parent_selector != identity(p)?.as_ref()
                || c.rank <= p.rank
            {
                return Err(unavailable(
                    "implied GLOBAL finalization is not one ancestry",
                ));
            }
            parent = child;
        }
        for input in std::iter::once(frame).chain(chain.iter()) {
            let header = input
                .header
                .as_ref()
                .ok_or_else(|| unavailable("implied GLOBAL ancestor has no header"))?;
            if !verifier.validate(input)?
                || !verifier.verify_global_requests_root(header, &input.requests)
            {
                return Err(unavailable(
                    "implied GLOBAL ancestor header/body authentication failed",
                ));
            }
        }
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn admit(&self, frame: &GlobalFrame) -> Result<Admission> {
        self.active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| unavailable("GLOBAL execution is busy"))?;
        let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        Ok(Admission::new(self.active.clone(), "publication", number))
    }

    /// Certificate epoch/view, VDF/header and ordered request body. Returns
    /// the certified parent view.
    fn authenticate_finalization(
        &self,
        frame: &GlobalFrame,
        verifier: &GlobalFrameVerifier,
    ) -> Result<u64> {
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| unavailable("finalized GLOBAL frame has no header"))?;
        let parent_view = verifier
            .global_finalization_parent(header)
            .ok_or_else(|| unavailable("GLOBAL finalization certificate epoch/view mismatch"))?;
        if !verifier.validate(frame)?
            || !verifier.verify_global_requests_root(header, &frame.requests)
        {
            return Err(unavailable(
                "GLOBAL finalization header/body authentication failed",
            ));
        }
        Ok(parent_view)
    }

    /// Requires the admission lease. Binds the input to the fresh capture's
    /// executed parent before publishing it.
    /// `parent_view`: the certified parent view, or `None` for an implied
    /// ancestor, whose parent view no certificate carries; it must then only
    /// follow the executed base's view.
    fn publish_finalization(
        &self,
        frame: &GlobalFrame,
        verifier: &GlobalFrameVerifier,
        parent_view: Option<u64>,
    ) -> Result<Option<TentativeFrameResult>> {
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| unavailable("finalized GLOBAL frame has no header"))?;
        let published = self.source.materialize_atomically(
            frame,
            self.limits.finalized_branch(),
            |branch| {
                let cursor = branch.cursor()?;
                let base = self.executed_base(branch, verifier)?;
                if header.frame_number == cursor {
                    if let Some(receipt) = base.checkpoint.as_ref() {
                        if receipt.matches_frame(frame)? {
                            return Ok(false);
                        }
                    }
                    return Err(unavailable(
                        "GLOBAL completed input differs from finalization",
                    ));
                }
                let view_follows = match parent_view {
                    Some(view) => view == base.view,
                    None => header.rank > base.view,
                };
                if cursor.checked_add(1) != Some(header.frame_number)
                    || header.parent_selector != base.digest.as_ref()
                    || !view_follows
                    || !ParentState::read(branch)?.matches(header)
                {
                    return Err(unavailable(
                        "GLOBAL finalization does not extend the executed parent",
                    ));
                }
                Ok(true)
            },
        )?;
        if published.is_some() {
            // The base moved: an execution kept over the old one is spent.
            self.release_executed(|_| true);
        }
        Ok(published)
    }

    #[cfg(test)]
    pub(crate) fn forget_authenticated_ancestors(&self) {
        *self.authenticated.lock().unwrap() = AuthenticatedAncestors::default();
    }

    /// This node's own GLOBAL execution is in use: a proposal, verification or
    /// publication holds the lease, or the canonical materializer holds the
    /// frame lock. Either clears without anything from the network. A sample:
    /// a capture can still find a source in use after it reads false
    /// ([`quil_execution::source_busy`]).
    pub(crate) fn busy(&self) -> bool {
        self.active.load(Ordering::Acquire) || self.source.frame_execution_busy()
    }

    pub(crate) fn binds_clock(&self, clock: &dyn ClockStore) -> bool {
        let identity = self.source.hypergraph.backing_store_identity();
        identity.is_some() && clock.backing_store_identity() == identity
    }

    pub(crate) fn accepts_context(&self, context: ProposalContext) -> bool {
        context.epoch == self.epoch && context.parent_view < context.view
    }

    pub(crate) fn max_frame_bytes(&self) -> usize {
        self.limits.branch.max_frame_bytes
    }

    pub fn new(
        source: Arc<FrameMaterializer>,
        leader: Arc<GlobalLeaderProvider>,
        epoch: u64,
        genesis_number: u64,
        genesis: Digest,
        limits: GlobalParentLimits,
    ) -> Self {
        Self {
            source,
            leader,
            epoch,
            genesis_number,
            genesis,
            limits,
            active: Arc::new(AtomicBool::new(false)),
            authenticated: Default::default(),
            executed: Default::default(),
            trim_halvings: Default::default(),
            trial_clock: {
                let origin = Instant::now();
                Arc::new(move || origin.elapsed())
            },
            finalized: std::sync::atomic::AtomicU64::new(0),
            ingest: Default::default(),
            poke: None,
            missed: Default::default(),
            #[cfg(test)]
            planted: Default::default(),
            #[cfg(test)]
            settling: Default::default(),
            #[cfg(test)]
            taken: Default::default(),
        }
    }

    /// How often a proposal or a vote took the execution slot.
    #[cfg(test)]
    pub(crate) fn times_taken(&self) -> u64 {
        self.taken.load(Ordering::SeqCst)
    }

    /// `frame`'s bundles as its execution routes them, each with its
    /// application, for [`Self::vote_operations`].
    pub(crate) fn routed_bundles(&self, frame: &GlobalFrame) -> Result<RoutedBundles> {
        self.source.routed_global_bundles(frame)
    }

    /// Where each confidential operation of frame `number`'s `routed` bundles
    /// stands against this node's published state.
    pub(crate) fn vote_operations(
        &self,
        number: u64,
        routed: &[(Vec<u8>, Vec<u8>)],
    ) -> Vec<quil_execution::manager::VoteOperation> {
        self.source.execution_manager.vote_operations(
            quil_execution::manager::ExecutingFrame::Global(number),
            routed,
        )
    }

    /// What keeps the check of an operation of frame `number` queued: this
    /// node's pool while it holds the operation's `bundle`, else the frame
    /// until this node publishes its height.
    fn held_by(&self, number: u64, bundle: Option<&[u8]>) -> crate::admission_verify::HeldBy {
        use crate::admission_verify::Hold;
        let source = Arc::downgrade(&self.source);
        let pool = Arc::downgrade(self.leader.pool());
        let key = bundle.map(crate::message_collector::message_key);
        Arc::new(move || {
            let pooled = key.is_some_and(|key| {
                pool.upgrade().is_some_and(
                    |pool: Arc<crate::message_collector::MessageCollector>| pool.holds_key(&key),
                )
            });
            if pooled {
                return Hold::Pool;
            }
            match source.upgrade() {
                Some(source) if source.last_materialized_frame() < number => Hold::Frame,
                _ => Hold::Nothing,
            }
        })
    }

    /// Queue the checks a vote on frame `number`, whose bundles are `routed`,
    /// waits for, off the execution slot. How many are queued or running.
    pub(crate) fn check_for_vote(
        &self,
        number: u64,
        routed: &[(Vec<u8>, Vec<u8>)],
        asked: Vec<quil_execution::manager::VoteOperation>,
    ) -> usize {
        let missed = asked
            .into_iter()
            .filter_map(|operation| {
                let bundle = routed.get(operation.bundle).map(|(_, raw)| raw.as_slice());
                Some((
                    quil_execution::manager::MissedProof {
                        digest: operation.digest,
                        bytes: operation.bytes,
                        proofs: operation.proofs?,
                    },
                    self.held_by(number, bundle),
                ))
            })
            .collect();
        crate::admission_verify::offer_missed_proofs(self.checks(), missed, false)
    }

    /// What the execution that just failed missed, once.
    pub(crate) fn take_missed(&self) -> Option<MissedOperation> {
        self.missed.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    /// Note `view`'s proposed `frame`, whose bundles are `routed`: the
    /// confidential operations it carries that this node's pool holds pause
    /// ([`crate::global_proposal_pause`]). `own`: this node proposed it.
    pub(crate) fn note_proposal(
        &self,
        view: u64,
        frame: (u64, Digest),
        routed: &[(Vec<u8>, Vec<u8>)],
        own: bool,
    ) {
        let pool = self.leader.pool();
        let carried: Vec<_> = self
            .vote_operations(frame.0, routed)
            .into_iter()
            .filter_map(|operation| {
                let (_, raw) = routed.get(operation.bundle)?;
                let message = crate::message_collector::message_key(raw);
                pool.holds_key(&message)
                    .then_some(crate::global_proposal_pause::Carried {
                        operation: operation.digest,
                        message,
                    })
            })
            .collect();
        self.leader.pauses().note(view, frame, &carried, own);
    }

    /// At this node's turn over `prepared`: whether its last proposal is in
    /// the chain, and one line per operation its pool gave up on.
    pub(crate) fn settle_proposals(&self, prepared: &PreparedGlobalParent) {
        if self.leader.pauses().is_empty() {
            return;
        }
        let names = |header: &GlobalFrameHeader, digest: &Digest| {
            identity(header).is_ok_and(|own| own == *digest)
        };
        let in_chain = |(number, digest): &(u64, Digest)| {
            prepared
                .ancestors()
                .iter()
                .filter_map(|frame| frame.header.as_ref())
                .any(|header| names(header, digest))
                || self
                    .source
                    .clock_store
                    .get_global_clock_frame_header(*number)
                    .is_ok_and(|header| names(&header, digest))
        };
        let pool = self.leader.pool();
        let released = self
            .leader
            .pauses()
            .settle(in_chain, |message| pool.holds_key(message));
        for released in released {
            tracing::warn!(
                operation = %hex::encode(&released.operation[..8]),
                tries = released.tries,
                views_lost = released.lost,
                scope = "network",
                action = "check",
                check = "peers have no verdict on this operation's proof: archives log what their votes declined; its sender may submit it again once they verify it",
                "GLOBAL leader released a confidential operation that never finalized",
            );
        }
    }

    /// The queue that runs this executor's confidential checks.
    pub(crate) fn checks(&self) -> &Arc<crate::admission_verify::AdmissionQueue> {
        crate::admission_verify::global()
    }

    /// Each of the proofs ancestor `number`, whose bundles are `routed`,
    /// `missed`, with what holds it.
    fn held_misses(
        &self,
        number: u64,
        routed: &[(Vec<u8>, Vec<u8>)],
        missed: Vec<quil_execution::manager::MissedProof>,
    ) -> Vec<(
        quil_execution::manager::MissedProof,
        crate::admission_verify::HeldBy,
    )> {
        let bundles: std::collections::HashMap<[u8; 32], usize> = self
            .vote_operations(number, routed)
            .into_iter()
            .map(|operation| (operation.digest, operation.bundle))
            .collect();
        missed
            .into_iter()
            .map(|proof| {
                let bundle = bundles
                    .get(&proof.digest)
                    .and_then(|bundle| routed.get(*bundle))
                    .map(|(_, raw)| raw.as_slice());
                let held = self.held_by(number, bundle);
                (proof, held)
            })
            .collect()
    }

    /// Run `round` in each round the wait for an unfinished ingest
    /// ([`Self::settle_ingest`]) goes on for.
    #[cfg(test)]
    pub(crate) fn while_settling(&self, round: impl FnMut() + Send + 'static) {
        *self.settling.lock().unwrap() = Some(Box::new(round));
    }

    /// Time the trials of this executor's proposals with `clock`.
    #[cfg(test)]
    pub(crate) fn with_trial_clock(mut self, clock: TrialClock) -> Self {
        self.trial_clock = clock;
        self
    }

    /// Halve the aim of this executor's next proposals `halvings` times.
    #[cfg(test)]
    pub(crate) fn halve_trims(&self, halvings: u32) {
        self.trim_halvings.store(halvings, Ordering::Relaxed);
    }

    /// Have executing an ancestor report `parts` of its frame as applied,
    /// besides what its execution applied.
    #[cfg(test)]
    pub(crate) fn plant_seat_parts(&self, parts: Vec<quil_types::execution::SeatPartChange>) {
        *self.planted.lock().unwrap() = parts;
    }

    /// `result`, the execution of ancestor `frame`, with the parts planted
    /// for it ([`Self::plant_seat_parts`]).
    #[cfg(test)]
    fn with_planted(&self, mut result: TentativeFrameResult, frame: u64) -> TentativeFrameResult {
        let planted = self.planted.lock().unwrap();
        result
            .seat_parts
            .extend(planted.iter().filter(|part| part.frame == frame).cloned());
        result
    }

    /// Finalization brings this archive's application state to each GLOBAL
    /// frame's sequenced point before executing it
    /// ([`crate::global_finalization::GlobalFinalizationPipeline::with_sequenced_ingest`]);
    /// see [`Self::sequenced_publication_wait`]. `marks` are that ingest's.
    pub(crate) fn sequence_with_ingest(&self, marks: Arc<IngestMarks>) {
        let kept = self.ingest.get_or_init(|| marks.clone());
        debug_assert!(Arc::ptr_eq(kept, &marks), "one ingest per executor");
    }

    /// Set `poke` while proposals and votes wait for finalized frames to
    /// publish here, so that the frame poller fetches what is missing.
    pub fn with_poller_poke(mut self, poke: Arc<crate::poller_poke::PollerPoke>) -> Self {
        self.poke = Some(poke);
        self
    }

    /// Ask the frame poller, if there is one, to poll at once.
    pub(crate) fn poke_poller(&self) {
        if let Some(poke) = &self.poke {
            poke.set();
        }
    }

    /// The highest canonical frame in this node's clock, or 0 while it holds
    /// none. Sync, gossip and polls write a frame canonically without noting
    /// it as finalized ([`Self::note_finalized`]); it is final all the same,
    /// and its ingest may not have started. Reading it here covers every such
    /// writer. A failed read is an error, never 0: the head it hides may be
    /// such a frame.
    fn canonical_head(&self) -> Result<u64> {
        match self
            .source
            .clock_store
            .get_latest_global_clock_frame_header()
        {
            Ok(header) => Ok(header.frame_number),
            Err(QuilError::NotFound(_)) => Ok(0),
            Err(error) => Err(error),
        }
    }

    /// `Some` while executing the parent `number`
    /// privately would miss application frames: it is above the published
    /// frame, and finalized frames wait to publish here: noted ones, one whose
    /// last ingest did not complete ([`Self::application_changed`] would
    /// discard the execution), or canonical ones
    /// ([`Self::canonical_head`]; [`Self::executed_base`] would refuse the
    /// execution).
    ///
    /// An archive materializes the application frames a GLOBAL frame sequences only when
    /// finalization publishes that frame, and shard-header rewards read the
    /// shard and world sizes they change. A private execution before then
    /// declared a prover root the finalized execution did not reproduce:
    /// every archive logged a prover root mismatch and GLOBAL stalled for
    /// 70-160 s until a leader proposed on the published state (devnet,
    /// 2026-10-30). Publication needs nothing from consensus, so the wait ends
    /// once those frames publish. A parent nothing above the published frame
    /// is finalized for executes as before: it may finalize only through the
    /// child, which waiting would never build.
    ///
    /// An error when only the canonical head could tell and its read failed.
    /// It holds nothing back: the execution it lets start reads the clock too
    /// ([`Self::executed_base`]), and its result stands only once the head was
    /// read ([`Self::settle_ingest`]). Nor does it show that the frames waited
    /// for published.
    ///
    /// Also while the published frame's own headers have yet to move their
    /// shards ([`IngestMarks::settled`]): its canonical child executes after
    /// that, so a private execution before it can part from it. Later frames
    /// may wait to publish too; settling is what holds them all.
    pub(crate) fn sequenced_publication_wait(
        &self,
        number: u64,
    ) -> Result<Option<PublicationWait>> {
        if !self.sequences_with_ingest() {
            return Ok(None);
        }
        let published = self.source.last_materialized_frame();
        if number <= published {
            return Ok(None);
        }
        if let Some(settling) = self.unsettled(published) {
            let finalized = self.finalized.load(Ordering::Acquire);
            return Ok(Some(PublicationWait {
                published: settling,
                finalized: finalized.max(settling),
                settling: true,
            }));
        }
        let mut finalized = self.finalized.load(Ordering::Acquire);
        if let Some(marks) = self.ingest.get() {
            // In the order `settle_ingest` reads them.
            let started = marks.started();
            if marks.running() == 0 && started > marks.done() {
                finalized = finalized.max(started);
            }
        }
        if finalized <= published {
            finalized = self.canonical_head()?;
        }
        Ok((finalized > published).then_some(PublicationWait {
            published,
            finalized,
            settling: false,
        }))
    }

    /// `published` while its own headers have yet to move their shards here
    /// ([`crate::global_finalization::SequencedIngest::settle`]).
    fn unsettled(&self, published: u64) -> Option<u64> {
        let marks = self.ingest.get()?;
        marks.unsettled(published).then_some(published)
    }

    /// `Some` while a proposal on published frame `number`
    /// waits for that frame to settle: proving it executes its messages on
    /// that state. A vote on such a proposal executes nothing and does not
    /// wait.
    pub(crate) fn proposal_settle_wait(&self, number: u64) -> Option<PublicationWait> {
        let published = self.source.last_materialized_frame();
        (number == published)
            .then(|| self.unsettled(published))
            .flatten()
            .map(|settling| PublicationWait {
                published: settling,
                finalized: settling,
                settling: true,
            })
    }

    /// Whether the leader of `context`, on the parent `number` that this
    /// archive has not published, would leave out a message that reads
    /// application state ([`GlobalLeaderProvider::would_hold_a_reader`]).
    /// Takes no execution lease and executes nothing. False when an
    /// unpublished ancestor cannot be read: preparing on it says why.
    pub(crate) fn would_hold_a_reader(
        &self,
        context: ProposalContext,
        number: u64,
        blocks: &BlockStore,
        verifier: &GlobalFrameVerifier,
    ) -> bool {
        let published = self.source.last_materialized_frame();
        if !self.within_window(published, number) {
            return false;
        }
        // What those ancestors carry stays in the mempool until they
        // finalize. No proposal on them carries it again, so it is not held.
        let mut carried = Vec::new();
        let (mut wanted, mut child_view) = (context.parent, context.view);
        for height in (published + 1..=number).rev() {
            let Ok(frame) = self.resolve(
                self.source.clock_store.as_ref(),
                blocks,
                height,
                wanted,
                (height == number).then_some(context.parent_view),
                child_view,
                verifier,
            ) else {
                return false;
            };
            carried.extend(frame.requests.iter().filter_map(|bundle| {
                crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
                    bundle,
                    Some(height),
                )
                .ok()
            }));
            let Some((parent, view)) = frame
                .header
                .as_ref()
                .and_then(|h| Some((h.parent_selector.as_slice().try_into().ok()?, h.rank)))
            else {
                return false;
            };
            (wanted, child_view) = (digest_from_identity(parent), view);
        }
        self.leader
            .would_hold_a_reader(context.view, number + 1, &carried)
    }

    /// The finalized frame this node's execution waits at for a proof check.
    pub(crate) fn proof_awaited_frame(&self) -> Option<u64> {
        self.source.proof_awaited_frame()
    }

    /// Wait up to [`INGEST_SETTLE`] for the ingest of a finalized frame that
    /// is running, whoever runs it, or about to run: `Some((frame, why))` when
    /// application frames may still be missing afterwards. A frame whose
    /// ingest started counts until it completes or the frame publishes, also
    /// when that call failed: a frame written canonically is not always noted
    /// as finalized. A canonical frame counts before its ingest starts too
    /// ([`Self::canonical_head`]), and a head that cannot be read counts as
    /// one until a read succeeds. The ingest needs no execution lease, so it
    /// ends while the caller holds one; the ingest after it does not start
    /// before the frame in between publishes, which needs the lease.
    ///
    /// The last ingest that started ended without completing when `started`
    /// is above what settled and nothing runs: an ingest marks itself running
    /// before started, and done before it stops running, and the marks are
    /// read in that order. Its frame publishes only after another call of it
    /// completes, and no higher frame's ingest starts before that. So while a
    /// higher frame is pending there is nothing to wait for, and none about
    /// to start is cut off. With no higher frame, the wait goes on for one
    /// noted as finalized, whose ingest finalization soon runs again.
    fn settle_ingest(&self) -> Option<(u64, String)> {
        let marks = self.ingest.get()?;
        // Read again only while it fails: a frame written after the read that
        // succeeds is a finalization after the decision, as in
        // `application_changed`.
        let mut canonical = self.canonical_head();
        let since = Instant::now();
        loop {
            // `started`, then `running`, then `done`: see above. Finalization
            // runs a frame's ingest again on every attempt to publish it;
            // once complete, that changes nothing.
            let started = marks.started();
            let running = marks.running();
            let ingested = marks.done();
            let published = self.source.last_materialized_frame();
            let finalized = self.finalized.load(Ordering::SeqCst);
            let head = canonical.as_ref().map_or(0, |head| *head);
            let pending = finalized.max(running).max(started).max(head);
            let settled = ingested.max(published);
            let unread = match &canonical {
                Err(error) if pending <= settled => Some(error),
                Ok(_) if pending <= settled => return None,
                _ => None,
            };
            let blocked = ingested > published && running <= ingested;
            let stopped =
                running == 0 && started > settled && (pending > started || finalized <= settled);
            if (unread.is_none() && (blocked || stopped)) || since.elapsed() >= INGEST_SETTLE {
                return Some(match unread {
                    Some(error) => (
                        settled,
                        format!("the canonical GLOBAL head could not be read: {error}"),
                    ),
                    None => (
                        pending,
                        format!(
                            "the application frames of finalized frame {pending} are not all ingested"
                        ),
                    ),
                });
            }
            #[cfg(test)]
            if let Some(round) = self.settling.lock().unwrap().as_mut() {
                round();
            }
            std::thread::sleep(Duration::from_millis(10));
            if canonical.is_err() {
                canonical = self.canonical_head();
            }
        }
    }

    /// What makes a private execution over the application state `captured`
    /// differ from the published one: `Some((finalized, why))` once ingest
    /// changed that state, or while a finalized frame's ingest that may change
    /// it has not finished, nor the frame published, or while the canonical
    /// head cannot be read ([`Self::settle_ingest`]). A finalization whose
    /// ingest changes nothing leaves the execution correct.
    ///
    /// No change is missed: `captured` was taken from the fork itself, under
    /// the locks every application commit takes, and the live values are read
    /// after the execution. An ingest that committed in between is in the
    /// second read and not in the first. It cannot cancel out either: both
    /// reads take the applications' current roots, and equal roots are equal
    /// content. One that starts after the second read is a finalization after
    /// this decision, as any later one is.
    pub(crate) fn application_changed(&self, captured: &ApplicationState) -> Option<(u64, String)> {
        let pending = self.settle_ingest();
        let why = match self.source.hypergraph.application_state() {
            Err(error) => error.to_string(),
            Ok(live) => match (captured.change(&live), &pending) {
                (Some(change), _) => format!(
                    "ingest changed the size of {} shards and the content of {} applications, first {}; world size {} -> {}",
                    change.resized,
                    change.rewritten,
                    hex::encode(&change.first),
                    change.world_size.0,
                    change.world_size.1,
                ),
                (None, Some((_, why))) => why.clone(),
                (None, None) => return None,
            },
        };
        let finalized = self
            .finalized_frame()
            .max(self.ingest.get().map_or(0, |marks| marks.done()))
            .max(self.source.last_materialized_frame())
            .max(pending.map_or(0, |(frame, _)| frame));
        Some((finalized, why))
    }

    /// Whether the proposal `frame` seals a value this archive holds as other
    /// bytes
    /// ([`crate::leader_provider::GlobalLeaderProvider::seals_a_value_unlike_its_copy`]).
    pub(crate) fn seals_a_value_unlike_its_copy(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> bool {
        self.leader.seals_a_value_unlike_its_copy(frame)
    }

    /// The first shard header the proposal `frame` carries whose bodies this
    /// archive does not hold, with what asking for them did
    /// ([`GlobalLeaderProvider::unheld_shard_body`]).
    pub(crate) fn unheld_shard_body(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Option<crate::leader_provider::UnheldShardBody> {
        self.leader.unheld_shard_body(frame)
    }

    /// Whether finalization ingests application frames before executing a
    /// GLOBAL frame here ([`Self::sequence_with_ingest`]): a private execution
    /// of a finalized frame before its publication then differs from it.
    pub(crate) fn sequences_with_ingest(&self) -> bool {
        self.ingest.get().is_some()
    }

    /// The highest GLOBAL frame published here.
    pub(crate) fn published_frame(&self) -> u64 {
        self.source.last_materialized_frame()
    }

    /// Whether this archive's prover tree is partly pulled
    /// ([`FrameMaterializer::prover_tree_unfinished`]), so that it executes
    /// no parent. An unreadable listing is not taken for one.
    pub(crate) fn prover_tree_unfinished(&self) -> bool {
        self.source.prover_tree_unfinished().unwrap_or(false)
    }

    /// The identity of the GLOBAL frame `number` in `clock`; the one this
    /// consensus instance starts from needs no record.
    pub(crate) fn identity_at(&self, clock: &dyn ClockStore, number: u64) -> Option<Digest> {
        if number == self.genesis_number {
            return Some(self.genesis);
        }
        let frame = clock.get_global_clock_frame(number).ok()?;
        identity(frame.header.as_ref()?).ok()
    }

    /// The frame over `published` on the chain that `context`'s parent ends,
    /// each frame authenticated ([`Self::resolve`]) and none executed. The
    /// parent is found by its identity: its height need not be known. `None`
    /// while a body is not held here, for a parent outside the execution
    /// window and for a chain that does not descend from `published`.
    pub(crate) fn notarized_over(
        &self,
        published: u64,
        context: ProposalContext,
        clock: &dyn ClockStore,
        blocks: &BlockStore,
        verifier: &GlobalFrameVerifier,
    ) -> Option<GlobalFrame> {
        let first = published.checked_add(1)?;
        let last = published.saturating_add(self.limits.max_ancestors as u64);
        let held = |number, digest, view, child_view| {
            self.resolve(clock, blocks, number, digest, view, child_view, verifier)
                .ok()
        };
        let mut frame = (first..=last).find_map(|number| {
            held(
                number,
                context.parent,
                Some(context.parent_view),
                context.view,
            )
        })?;
        loop {
            let header = frame.header.as_ref()?;
            let parent = digest_from_identity(header.parent_selector.as_slice().try_into().ok()?);
            if header.frame_number == first {
                return (self.identity_at(clock, published) == Some(parent)).then_some(frame);
            }
            frame = held(header.frame_number - 1, parent, None, header.rank)?;
        }
    }

    /// The finalization pipeline holds `number`'s certified finalization.
    pub(crate) fn note_finalized(&self, number: u64) {
        self.finalized.fetch_max(number, Ordering::AcqRel);
        self.source.note_finalized(number);
    }

    /// The highest frame noted as finalized ([`Self::note_finalized`]).
    pub(crate) fn finalized_frame(&self) -> u64 {
        self.finalized.load(Ordering::SeqCst)
    }

    /// `number` is finalized but not yet published here. Executing it
    /// privately now, to check or build on a proposal, executes it twice: for
    /// the proposal and again to publish it, one after the other on this
    /// node's single execution lease. On mainnet each execution of a frame of
    /// some 25 shard headers took about 5 s.
    pub(crate) fn publication_pending(&self, number: u64) -> bool {
        self.finalized.load(Ordering::Acquire) >= number
            && self.source.last_materialized_frame() < number
    }

    /// Whether a parent at `number` can be executed from `cursor`: at most
    /// `max_ancestors` frames above it.
    fn within_window(&self, cursor: u64, number: u64) -> bool {
        number >= cursor && number - cursor <= self.limits.max_ancestors as u64
    }

    #[cfg(test)]
    pub(crate) fn prepare(
        &self,
        context: ProposalContext,
        number: u64,
        blocks: &BlockStore,
        verifier: &GlobalFrameVerifier,
        for_proposal: bool,
    ) -> Result<PreparedGlobalParent> {
        self.prepare_over(
            context,
            number,
            blocks,
            verifier,
            for_proposal,
            &mut Default::default(),
        )
    }

    /// Execute the parent `number` privately. `application` receives the
    /// application state it is executed over, also when that then fails, for
    /// [`Self::application_changed`]; it stays `None` while the parent is
    /// published and where publication does not ingest application frames.
    pub(crate) fn prepare_over(
        &self,
        context: ProposalContext,
        number: u64,
        blocks: &BlockStore,
        verifier: &GlobalFrameVerifier,
        for_proposal: bool,
        application: &mut Option<Arc<ApplicationState>>,
    ) -> Result<PreparedGlobalParent> {
        if !self.accepts_context(context) {
            return Err(unavailable("selected GLOBAL consensus coordinates differ"));
        }
        // Each committee finalizes only its own frames: epoch 0 stops below the
        // succession frame, and epoch 1 starts at it. `number` is the parent.
        if quil_types::consensus::global_committee_epoch(number.saturating_add(1)) != self.epoch {
            return Err(unavailable(
                "selected GLOBAL frame belongs to another committee",
            ));
        }
        if self.limits.max_ancestors == 0 || self.limits.max_elapsed.is_zero() {
            return Err(unavailable("selected GLOBAL execution limits are empty"));
        }
        if !self
            .leader
            .matches_execution_source(&self.source.execution_manager)
        {
            return Err(unavailable(
                "GLOBAL leader does not use the captured execution source",
            ));
        }
        // Checked again on the capture. A node catching up far below the
        // parent spent ~5 s capturing for every proposal it was asked about,
        // holding the frame lock its own catch-up needed (2026-10-12).
        if !self.within_window(self.source.last_materialized_frame(), number) {
            return Err(unavailable(
                "selected GLOBAL parent is outside the execution window",
            ));
        }
        self.active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| quil_execution::busy_unavailable("selected GLOBAL execution"))?;
        #[cfg(test)]
        self.taken.fetch_add(1, Ordering::SeqCst);
        let admission = Admission::new(
            self.active.clone(),
            if for_proposal {
                "proposal"
            } else {
                "verification"
            },
            number,
        );
        let mut timing = crate::stage_clock::StageClock::start_after(
            "selected GLOBAL parent execution",
            number,
            crate::stage_clock::SLOW_EXECUTION,
        );
        let started = std::cell::Cell::new(Instant::now());
        let turn = if for_proposal {
            (self.trial_clock)()
        } else {
            Duration::ZERO
        };
        let deadline = || {
            if started.get().elapsed() > self.limits.max_elapsed {
                Err(unavailable("selected GLOBAL execution deadline exceeded"))
            } else {
                Ok(())
            }
        };
        // Read before the capture: a frame that published since the caller's
        // wait, or settles during the capture, counts as unsettled.
        let settled = self.ingest.get().map(|marks| marks.settled());
        let mut branch = self.source.capture_execution_branch_as(
            self.limits.ancestry_branch(),
            crate::execution_summary::ExecutionRole::Proposal,
        )?;
        timing.mark("capture branch");
        let cursor = branch.cursor()?;
        if (number > cursor || for_proposal) && !crate::reader_rule::settled_here(cursor, settled) {
            return Err(quil_execution::busy_unavailable(
                "application state of the published GLOBAL frame, whose headers are settling",
            ));
        }
        if !self.within_window(cursor, number) {
            return Err(unavailable(
                "selected GLOBAL parent is outside the execution window",
            ));
        }
        if number > cursor && self.sequences_with_ingest() {
            *application = Some(Arc::new(branch.application_state()?));
        }
        // A later instance starts from the frame the one before it finalized
        // last; its views do not reach below it.
        if cursor < self.genesis_number {
            return Err(unavailable(
                "GLOBAL execution is below this consensus instance's first frame",
            ));
        }
        let clock = branch.execution().clock_store().clone();
        let ExecutedGlobalBase {
            frame: base,
            digest: base_digest,
            view: base_view,
            checkpoint: base_checkpoint,
        } = self.executed_base(&branch, verifier)?;
        timing.mark("executed base");

        let mut ancestry = Vec::new();
        let mut bytes = GlobalFrameForm::Decoded(&base).bytes();
        let base_bytes = bytes;
        let max_ancestry_bytes = self.limits.ancestry_bytes();
        if bytes > max_ancestry_bytes {
            return Err(unavailable("GLOBAL ancestry byte limit"));
        }
        let mut wanted = context.parent;
        let mut height = number;
        let mut child_view = context.view;
        while height > cursor {
            deadline()?;
            let frame = self.resolve(
                clock.as_ref(),
                blocks,
                height,
                wanted,
                (height == number).then_some(context.parent_view),
                child_view,
                verifier,
            )?;
            self.check_input_budget(&frame)?;
            bytes = bytes
                .checked_add(GlobalFrameForm::Decoded(&frame).bytes())
                .filter(|n| *n <= max_ancestry_bytes)
                .ok_or_else(|| unavailable("GLOBAL ancestry byte limit"))?;
            let h = frame
                .header
                .as_ref()
                .ok_or_else(|| unavailable("selected GLOBAL ancestor has no header"))?;
            if h.frame_number != height
                || identity(h)? != wanted
                || h.rank == 0
                || h.rank >= child_view
                || (height == number && h.rank != context.parent_view)
            {
                return Err(unavailable(
                    "selected GLOBAL ancestor authentication failed",
                ));
            }
            wanted = digest_from_identity(
                h.parent_selector
                    .as_slice()
                    .try_into()
                    .map_err(|_| unavailable("selected GLOBAL ancestor has malformed parent"))?,
            );
            child_view = h.rank;
            height -= 1;
            ancestry.push(frame);
        }
        timing.mark("resolve ancestry");
        if wanted != base_digest
            || (number == cursor && context.parent_view != base_view)
            || (number > cursor && child_view <= base_view)
        {
            return Err(unavailable(
                "selected GLOBAL ancestry does not reach the executed base",
            ));
        }
        let parent = ancestry.first().cloned().unwrap_or_else(|| base.clone());
        let mut consumed = Vec::new();
        let mut seat_parts = Vec::new();
        let mut kept = 0;
        let mut keep = None;
        if ancestry.is_empty() {
            // The parent is published: an execution kept over an older base is spent.
            self.release_executed(|executed| executed.base.frame != base);
        } else {
            let key = ExecutedBaseKey {
                frame: base,
                checkpoint: base_checkpoint.clone(),
                state: ParentState::read(&branch)?,
                application: application.clone(),
            };
            if let Some(child) = self.kept_execution(&key, &ancestry) {
                branch = child.branch;
                kept = child.executed;
                consumed = child.consumed;
                seat_parts = child.seat_parts;
                timing.mark("kept ancestors");
            }
            keep = Some(key);
        }
        // The execution to keep: through the first `done` frames, and how many
        // of `consumed` and `seat_parts` are theirs.
        let mut unchanged = None;
        let mut done = kept;
        let mut captured = kept;
        let mut capturing = Duration::ZERO;
        let mut stopped = None;
        for frame in ancestry.iter().rev().skip(kept) {
            if let Err(error) = deadline() {
                stopped = Some(error);
                break;
            }
            let header = frame.header.as_ref().unwrap();
            if !ParentState::read(&branch)?.matches(header) {
                return Err(unavailable(
                    "selected GLOBAL ancestor pre-state differs from execution",
                ));
            }
            // Only this lease sees the chosen ancestry as its clock history.
            // The public clock, consensus head and materializer remain untouched.
            let clock = branch.execution().clock_store().clone();
            let txn = clock.new_transaction(false)?;
            clock.put_global_clock_frame(frame, txn.as_ref())?;
            txn.commit()?;
            // A proposal and a vote execute their ancestors with cached
            // verdicts only, this one call: a proof any sender chooses never
            // verifies under the lease.
            let recorded = quil_execution::manager::recorded_misses_scope();
            let result = branch.materialize(frame);
            let missed = recorded.missed();
            let result = match result {
                Err(error) if quil_execution::manager::is_not_verified_here_yet(&error) => {
                    let count = missed.len();
                    // Without its bundles the frame alone holds its proofs.
                    let routed = self.routed_bundles(frame).unwrap_or_default();
                    let first = missed.first().map(|proof| proof.digest);
                    let offered = crate::admission_verify::offer_missed_proofs(
                        self.checks(),
                        self.held_misses(header.frame_number, &routed, missed),
                        for_proposal,
                    );
                    *self.missed.lock().unwrap_or_else(|p| p.into_inner()) =
                        first.map(|operation| MissedOperation {
                            frame: header.frame_number,
                            routed,
                            operation,
                        });
                    ANCESTRY_MISSES.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(
                        frame = header.frame_number,
                        parent = number,
                        missed = count,
                        offered,
                        misses = ANCESTRY_MISSES.load(Ordering::Relaxed),
                        purpose = if for_proposal { "proposal" } else { "vote" },
                        check = "no action while offered is above 0: the queue verifies the missing proofs, a proposal's first one before the rest, and a later attempt gets past them, the lease free meanwhile; at 0 this node has no proof worker, or its verification keeps failing and is tried again at most every 10 min",
                        "GLOBAL ancestor carries a confidential proof not verified here yet; lease released, proofs queued",
                    );
                    stopped = Some(error);
                    break;
                }
                Err(error) if error.is_execution_unavailable() => {
                    stopped = Some(error);
                    break;
                }
                result => result?,
            };
            #[cfg(test)]
            let result = self.with_planted(result, header.frame_number);
            #[cfg(test)]
            started.set(started.get() - ANCESTOR_TIME.get());
            consumed.extend(result.consumed_bundles);
            seat_parts.extend(result.seat_parts);
            done += 1;
            branch.log_reads("selected GLOBAL parent execution", header.frame_number);
            // Keep this execution unchanged; what follows works in a child of
            // it. A frame that fails has written its branch and closed it, and
            // a child is charged for its own changes only, so each frame gets
            // one while the captures are quick.
            if capturing < self.limits.max_elapsed / CAPTURE_SHARE {
                let clock = Instant::now();
                if let Some(executed) = self.split_executed(&mut branch) {
                    unchanged = Some((executed, done, consumed.len(), seat_parts.len()));
                }
                captured = done;
                capturing += clock.elapsed();
                #[cfg(test)]
                {
                    capturing += CAPTURE_TIME.get();
                }
            }
        }
        // The frames since the last capture, unless one that failed closed
        // their branch: the last kept execution stays then.
        if captured < done {
            if let Some(executed) = self.split_executed(&mut branch) {
                unchanged = Some((executed, done, consumed.len(), seat_parts.len()));
            }
        }
        timing.mark("execute ancestors");
        if let Ok(mut authenticated) = self.authenticated.lock() {
            for frame in ancestry.iter().skip(ancestry.len() - done) {
                if let Some(digest) = frame.header.as_ref().and_then(|h| identity(h).ok()) {
                    authenticated.remember(digest, frame);
                }
            }
        }
        if let (Some(base), Some((branch, frames, bundles, parts))) = (keep, unchanged) {
            let executed = ExecutedAncestry {
                branch,
                base,
                frames: ancestry.iter().rev().take(frames).cloned().collect(),
                consumed: consumed[..bundles].to_vec(),
                seat_parts: seat_parts[..parts].to_vec(),
                extended: quil_forest::execution_clock(),
            };
            self.keep_executed(executed, frames == ancestry.len());
            timing.mark("keep execution");
        }
        if let Some(error) = stopped {
            return Err(error);
        }
        deadline()?;
        let state = ParentState::read(&branch)?;
        // The ancestry above was checked to reach the frame at the cursor.
        let parent_owned = crate::reader_rule::owns(number, cursor, settled);
        let leader = if for_proposal {
            Some(self.leader.for_execution_branch(
                branch.execution(),
                context.view,
                number + 1,
                self.limits.max_proposal_message_bytes,
                self.limits.max_proposal_message_items,
                crate::leader_provider::ExecutedAncestors {
                    base: cursor,
                    parent_owned,
                    consumed: &consumed,
                    seat_parts: &seat_parts,
                },
            )?)
        } else {
            None
        };
        timing.mark("proposal lease");
        // Executed ancestors leave their own receipts in the branch.
        let receipt_less_base = base_checkpoint.is_none() && ancestry.is_empty();
        let receipted_base = base_checkpoint.is_some();
        let prepared = PreparedGlobalParent {
            branch,
            leader,
            parent,
            ancestry,
            ancestry_bytes: bytes - base_bytes,
            state,
            context,
            started: started.get(),
            turn,
            max_elapsed: self.limits.max_elapsed,
            limits: self.limits,
            trim_halvings: self.trim_halvings.clone(),
            trial_clock: self.trial_clock.clone(),
            receipt_less_base,
            receipted_base,
            #[cfg(test)]
            kept,
            _admission: admission,
        };
        prepared.check()?;
        Ok(prepared)
    }

    /// `branch` as it is, which goes on as a child of it; `None`, and it goes
    /// on itself, when no child can be captured.
    fn split_executed(&self, branch: &mut MaterializerBranch) -> Option<MaterializerBranch> {
        #[cfg(test)]
        CAPTURES.set(CAPTURES.get() + 1);
        match branch.capture_child(self.limits.ancestry_branch()) {
            Ok(working) => Some(std::mem::replace(branch, working)),
            Err(error) => {
                tracing::debug!(%error, "selected GLOBAL execution not kept");
                None
            }
        }
    }

    /// Keep an execution an attempt added at least one frame to, and renew its
    /// database view, which it goes on reading through.
    fn keep_executed(&self, executed: ExecutedAncestry, finished: bool) {
        if let Some(view) = executed.branch.execution().overlay().view() {
            drop(view.progress());
        }
        if let Ok(mut kept) = self.executed.lock() {
            kept.keep(executed, finished);
        }
    }

    /// A child of the kept execution that executed the most of `ancestry`
    /// (highest first), exactly its lowest frames, over `base` and within the
    /// reuse age. Each one over another base, too old, or whose view is gone
    /// is released; one for another chain over this base stays.
    fn kept_execution(
        &self,
        base: &ExecutedBaseKey,
        ancestry: &[GlobalFrame],
    ) -> Option<KeptExecution> {
        let mut slots = self.executed.lock().ok()?;
        let max_age = self.limits.max_kept_age.min(MAX_KEPT_EXECUTION_AGE);
        let now = quil_forest::execution_clock();
        slots.release(|kept| {
            kept.base != *base || now.saturating_duration_since(kept.extended) >= max_age
        });
        while let Some(slot) = slots.longest(ancestry) {
            let kept = slot.as_ref()?;
            match kept.branch.capture_child(self.limits.ancestry_branch()) {
                Ok(branch) => {
                    return Some(KeptExecution {
                        branch,
                        executed: kept.frames.len(),
                        consumed: kept.consumed.clone(),
                        seat_parts: kept.seat_parts.clone(),
                    })
                }
                Err(error) => {
                    tracing::debug!(%error, "kept GLOBAL execution is unusable; released");
                    *slot = None;
                }
            }
        }
        None
    }

    fn release_executed(&self, spent: impl Fn(&ExecutedAncestry) -> bool) {
        if let Ok(mut kept) = self.executed.lock() {
            kept.release(spent);
        }
    }

    fn check_input_budget(&self, frame: &GlobalFrame) -> Result<()> {
        let items = frame
            .requests
            .iter()
            .try_fold(frame.requests.len(), |n, b| n.checked_add(b.requests.len()));
        if !GlobalFrameForm::Decoded(frame).fits(self.limits.branch.max_frame_bytes)
            || items.is_none_or(|n| n > self.limits.branch.max_frame_items)
        {
            return Err(unavailable("selected GLOBAL frame input limit"));
        }
        Ok(())
    }

    fn resolve(
        &self,
        clock: &dyn ClockStore,
        blocks: &BlockStore,
        number: u64,
        digest: Digest,
        parent_view: Option<u64>,
        child_view: u64,
        verifier: &GlobalFrameVerifier,
    ) -> Result<GlobalFrame> {
        // Where this ancestor sits: checked on every use.
        let fits = |frame: &GlobalFrame| {
            self.check_input_budget(frame).is_ok()
                && frame.header.as_ref().is_some_and(|h| {
                    h.frame_number == number
                        && identity(h).ok() == Some(digest)
                        && h.rank > 0
                        && h.rank < child_view
                        && parent_view.is_none_or(|view| h.rank == view)
                })
        };
        if let Some(frame) = self
            .authenticated
            .lock()
            .ok()
            .and_then(|kept| kept.get(&digest))
        {
            if fits(&frame) {
                return Ok(frame);
            }
        }
        let valid = |frame: &GlobalFrame| -> Result<bool> {
            Ok(fits(frame)
                && verifier.validate(frame)?
                && frame
                    .header
                    .as_ref()
                    .is_some_and(|h| verifier.verify_global_requests_root(h, &frame.requests)))
        };
        match clock.get_global_clock_frame_candidate(number, digest.as_ref()) {
            Ok(frame) if valid(&frame)? => return Ok(frame),
            Ok(_) | Err(QuilError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        match clock.get_global_clock_frame(number) {
            Ok(frame) if valid(&frame)? => return Ok(frame),
            Ok(_) | Err(QuilError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        // Peer ingress keeps a different later body beside the first one
        // instead of replacing it (`BlockStore::put`): take the first that
        // authenticates.
        let bodies = blocks.candidates_bounded(&digest, self.limits.branch.max_frame_bytes);
        if bodies.is_empty() {
            return Err(unavailable(
                "selected GLOBAL ancestor body unavailable or too large",
            ));
        }
        let mut undecodable = None;
        let mut decoded = false;
        for bytes in bodies {
            match crate::consensus_wire::decode_global_frame(&bytes) {
                Ok(frame) if valid(&frame)? => return Ok(frame),
                Ok(_) => decoded = true,
                Err(error) => {
                    if undecodable.is_none() {
                        undecodable = Some(error);
                    }
                }
            }
        }
        match undecodable {
            Some(error) if !decoded => Err(error),
            _ => Err(unavailable(
                "selected GLOBAL ancestor authentication failed",
            )),
        }
    }
}

#[cfg(test)]
mod authenticated_ancestor_tests {
    use super::*;

    fn frame(number: u64, padding: usize) -> GlobalFrame {
        GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![0; padding],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn authenticated_ancestors_are_kept_by_identity_within_their_bounds() {
        let mut kept = AuthenticatedAncestors::default();
        let digest = |n: u8| digest_from_identity([n; 32]);
        kept.remember(digest(1), &frame(1, 8));
        kept.remember(digest(1), &frame(99, 8));
        assert_eq!(
            kept.get(&digest(1))
                .and_then(|f| f.header)
                .map(|h| h.frame_number),
            Some(1),
            "first kept"
        );
        assert!(kept.get(&digest(2)).is_none());
        for n in 2..=(AUTHENTICATED_ANCESTORS_KEPT as u8 + 1) {
            kept.remember(digest(n), &frame(n as u64, 8));
        }
        assert_eq!(kept.frames.len(), AUTHENTICATED_ANCESTORS_KEPT);
        assert!(kept.get(&digest(1)).is_none(), "the oldest goes first");
        kept.remember(digest(200), &frame(200, AUTHENTICATED_ANCESTOR_BYTES + 1));
        assert!(
            kept.get(&digest(200)).is_none(),
            "an oversized frame is not kept"
        );
        let bytes: usize = kept.frames.iter().map(|(_, _, bytes)| bytes).sum();
        assert_eq!(kept.bytes, bytes);
    }
}

#[cfg(test)]
mod trim_tests {
    use super::{fitting, GlobalParentLimits, TrialMessage, TrialStop, WriteExcess};
    use std::time::Duration;

    fn measured(weights: &[u64]) -> Vec<Option<u64>> {
        weights.iter().copied().map(Some).collect()
    }

    #[test]
    fn a_message_of_unknown_weight_rides_only_when_no_other_can() {
        assert_eq!(fitting(&[Some(100), None, Some(1)], 0.5, None), [2]);
        assert_eq!(fitting(&[None, Some(100)], 0.5, None), [1]);
        assert_eq!(fitting(&[Some(100), None], 0.5, Some(0)), [1]);
    }

    #[test]
    fn a_message_that_does_not_fit_keeps_no_later_one_out() {
        assert_eq!(
            fitting(&measured(&[100, 1, 1, 100, 1]), 0.1, None),
            [1, 2, 4]
        );
        assert_eq!(fitting(&measured(&[10, 10, 10, 10]), 0.5, None), [0, 1]);
    }

    #[test]
    fn when_none_fits_the_lightest_of_several_is_tried() {
        assert_eq!(
            fitting(&measured(&[9, 5, 7]), 0.01, None),
            [1],
            "LIGHTEST: none was tried"
        );
        assert_eq!(fitting(&measured(&[9, 5, 7]), 0.01, Some(1)), [2]);
        assert!(fitting(&measured(&[5]), 0.9, None).is_empty());
        assert!(fitting(&[], 0.9, None).is_empty());
    }

    fn refused(weights: &[u64], stopped_at: Option<usize>) -> WriteExcess {
        WriteExcess {
            delta_bytes: 0,
            delta_entries: 0,
            fits: None,
            refused_by: "overlay record byte limit".into(),
            weights: measured(weights),
            stopped_at,
            costs: Vec::new(),
        }
    }

    #[test]
    fn a_refused_trial_leaves_the_heaviest_out_even_where_it_fits() {
        assert_eq!(fitting(&measured(&[4, 3, 3, 3]), 0.5, None), [0]);
        assert_eq!(
            refused(&[4, 3, 3, 3], None).fitting(0),
            [1, 2],
            "REFUSED-HEAVIEST: it was kept"
        );
    }

    /// A trial that executed messages of `weights` within the budget and
    /// refused or stopped the others.
    fn stopped(weights: &[Option<u64>], stops: &[Option<TrialStop>], fits: f64) -> WriteExcess {
        WriteExcess {
            fits: Some(fits),
            weights: weights.to_vec(),
            costs: stops
                .iter()
                .map(|&stop| TrialMessage {
                    stop,
                    ..Default::default()
                })
                .collect(),
            ..refused(&[], None)
        }
    }

    #[test]
    fn a_trial_that_stopped_a_message_keeps_all_it_executed() {
        let stops = [Some(TrialStop::Time), None, Some(TrialStop::Turn)];
        let excess = stopped(&[None, Some(1), None], &stops, 1.5);
        assert!(excess.fits_as_executed());
        assert_eq!(excess.fitting(3), [1], "AS-EXECUTED: it was halved");
        assert_eq!(excess.overran_alone().collect::<Vec<_>>(), [0]);
    }

    /// Members meet it after the same messages as the trial did.
    #[test]
    fn a_refused_message_rides_where_all_executed_before_it_does() {
        let turn = Some(TrialStop::Turn);
        let excess = stopped(&[Some(1), None, None], &[None, None, turn], 1.5);
        assert_eq!(excess.fitting(0), [0, 1], "REFUSED-AS-EXECUTED: left out");
        let excess = stopped(&[None, None], &[None, turn], 1.5);
        assert_eq!(excess.fitting(0), [0], "refused alone beside a stopped one");
        let weights = [Some(1), None, Some(8), None, Some(1)];
        let excess = stopped(&weights, &[None; 5], 0.5);
        assert_eq!(
            excess.fitting(0),
            [0, 1, 4],
            "REFUSED-BEFORE: the third can be why the fourth was refused"
        );
    }

    #[test]
    fn what_was_executed_and_left_out_is_remembered_by_what_it_needs() {
        let costing = |mut excess: WriteExcess, bytes: &[u64]| {
            for (cost, bytes) in excess.costs.iter_mut().zip(bytes) {
                (cost.bytes, cost.time) = (*bytes, Duration::from_secs(1));
            }
            excess
        };
        let least = |excess: &WriteExcess, kept: &[usize]| {
            let left_out = excess.left_out(kept, 100);
            assert!(left_out.iter().flat_map(|l| l.1).all(|l| l.time.is_zero()));
            let bytes = |l: &(usize, Option<TrialMessage>)| (l.0, l.1.map(|l| l.bytes));
            left_out.iter().map(bytes).collect::<Vec<_>>()
        };
        let alone = costing(stopped(&[Some(9)], &[None], 0.9), &[50]);
        assert_eq!(least(&alone, &[]), [(0, None)], "LEFT-ALONE: not past it");
        let beside = costing(stopped(&[Some(5), Some(5)], &[None; 2], 0.9), &[40, 50]);
        assert_eq!(
            least(&beside, &[0]),
            [(1, Some(61))],
            "LEFT-BESIDE: it did not fit beside 40 of 100"
        );
        let both = costing(
            stopped(&[Some(2), Some(4), Some(4)], &[None; 3], 0.8),
            &[20, 40, 40],
        );
        assert_eq!(
            least(&both, &[0]),
            [(1, Some(40)), (2, Some(41))],
            "LEFT-FIRST: only the later one passed it"
        );
        let heavy = costing(stopped(&[Some(1), Some(9)], &[None; 2], 0.5), &[10, 50]);
        assert_eq!(least(&heavy, &[0]), [(1, None)], "past it by its part");
        let refused = costing(stopped(&[Some(9), None], &[None; 2], 0.5), &[40, 7]);
        assert_eq!(least(&refused, &[]), [(0, None), (1, Some(61))]);
        let fits = costing(
            stopped(&[Some(9), Some(1)], &[Some(TrialStop::Time), None], 1.5),
            &[40, 7],
        );
        assert_eq!(
            least(&fits, &[]),
            [(1, Some(7))],
            "LEFT-FITS: the trial did not measure it past the budget"
        );
    }

    #[test]
    fn a_stopped_message_is_never_tried_again_in_the_same_turn() {
        // It ended past its time, so its writes are in what was measured.
        let late = stopped(&[Some(9), None], &[Some(TrialStop::Time), None], 1.5);
        assert!(!late.fits_as_executed());
        assert!(late.fitting(0).is_empty(), "STOPPED-KEPT: it was kept");
        let heavy = stopped(&[Some(9), None], &[None, Some(TrialStop::Turn)], 0.1);
        assert_eq!(heavy.fitting(0), [0]);
    }

    #[test]
    fn what_a_trial_may_take_derives_from_the_leader_timeout() {
        let budget = |secs| {
            GlobalParentLimits::default()
                .with_leader_timeout_secs(secs)
                .trial_budget(Duration::ZERO, 0)
        };
        assert_eq!(budget(0).time, budget(30).time);
        assert_eq!(
            budget(60).time,
            budget(30).time * 2,
            "TIMEOUT-SHARE: not derived from the configured timeout"
        );
        assert!(budget(30).time == budget(30).late && budget(30).late < budget(30).end);
        let turn = Duration::from_secs(30);
        let later = GlobalParentLimits::default().trial_budget(turn, 1);
        assert_eq!(later.end, turn + budget(30).end, "from the turn's start");
        assert_eq!(later.bytes, budget(30).bytes);
        assert_eq!(later.summed_bytes, later.bytes / 2);
    }

    #[test]
    fn a_trial_that_executed_nothing_does_not_fit() {
        let turn = Some(TrialStop::Turn);
        let excess = stopped(&[None, None], &[turn, turn], 9.0);
        assert!(!excess.fits_as_executed(), "EMPTY-FITS: nothing executed");
        assert!(excess.fitting(0).is_empty(), "none of them was measured");
    }

    #[test]
    fn a_refused_trial_leaves_out_the_message_that_met_the_cap() {
        assert_eq!(
            refused(&[9, 1, 1], Some(1)).fitting(0),
            [2],
            "MET-CAP: the message that met the cap was kept"
        );
    }
}
