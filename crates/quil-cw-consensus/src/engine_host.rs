//! `build_global_engine` — one call that assembles a simplex `Engine` for
//! Quilibrium global consensus from the three seams + runtime context, hiding
//! the (large) simplex `Config` and generic surface. The node wires it by:
//!
//! 1. implementing the three seam traits against real state;
//! 2. obtaining a runtime context + the 3 p2p channels + a `Blocker`;
//! 3. `build_global_engine(...).start(vote, cert, resolver)`.
//!
//! Equal votes: the elector is `RoundRobin` and the quorum is count-based via
//! the Falcon scheme — no seniority weighting anywhere.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use commonware_consensus::simplex::{
    elector::RoundRobin, CertificateFanout, ColdStart, Config, Engine, Floor, ForwardingPolicy,
    OnColdRelease, OnColdSettle,
};
use commonware_consensus::types::{Epoch, View, ViewDelta};
use commonware_cryptography::Sha256;
use commonware_p2p::Blocker;
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{BufferPooler, Clock, Metrics, Spawner, Storage, Supervisor as _};
use commonware_utils::{NZUsize, NZU16};

use crate::adapters::{
    BlockStore, CountingBlocker, Digest, FalconAutomaton, FalconRelay, FalconReporter,
    FrameFinalizer, FrameSink, GlobalProposer,
};
use crate::falcon_base::FalconPublicKey;
use crate::falcon_simplex::SimplexFalconScheme;
pub use crate::journal_context::ThreadTag;
use crate::p2p_bridge::{build_channel, build_vote_channel, InputsWatch, Outbound};
use commonware_p2p::Message;
use commonware_runtime::{tokio as cw_tokio, Runner as _};

/// Tunables for the global engine. Defaults mirror the current quil-consensus
/// global config intent (see `ConsensusConfig`): a few-second leader timeout,
/// certification ≥ leader, generous fetch/retry.
pub struct GlobalEngineParams {
    /// Unique on-disk journal partition (per engine instance).
    pub partition: String,
    /// Consensus epoch (committee generation).
    pub epoch: u64,
    /// Genesis payload digest = the genesis global-frame identity.
    pub genesis_digest: Digest,
    /// Optional certified restart point, retaining its actual Simplex view.
    finalized_floor: Option<crate::app_cert::AppFinalization>,
    pub leader_timeout: Duration,
    /// Must be `>= leader_timeout`.
    pub certification_timeout: Duration,
    pub timeout_retry: Duration,
    pub fetch_timeout: Duration,
    /// Must be `>= skip_timeout`.
    pub activity_timeout: u64,
    pub skip_timeout: u64,
    /// Records votes and certificates for operators ([`crate::adapters::Liveness`]).
    pub liveness: Option<Arc<crate::adapters::Liveness>>,
    /// Lets this node, as leader, skip notarized parents it cannot extend.
    pub parent_fallback: Option<Arc<dyn ParentFallback>>,
    /// Tags the host's threads and every task's, for the owner's log lines.
    pub thread_tag: Option<ThreadTag>,
    /// Keeps finalize votes that come after a view's certificate, for the
    /// copy an application shard publishes to GLOBAL.
    pub late_finalizes: Option<Arc<crate::late_finalize::LateFinalizes>>,
    /// The transport relays every copy a member sends to every member (an
    /// application shard's gossip), set by [`Self::with_relaying_transport`];
    /// see [`Self::certificate_fanout`].
    relaying_transport: bool,
    /// The seat's journal may lack votes it signed ([`Self::with_cold_start`]).
    cold_start: Option<Option<OnColdRelease>>,
    /// [`Self::cold_window`] if set ([`Self::with_cold_window`]).
    cold_window: Option<Duration>,
    /// The seat's vote ledger file: unset, beside a given journal
    /// directory; `Some(None)`, none ([`Self::without_vote_ledger`]).
    vote_ledger: Option<Option<std::path::PathBuf>>,
    /// Clears the ledger's cold mark once the gate settles (set as the
    /// ledger opens Cold).
    cold_settle: Option<OnColdSettle>,
    /// The release bound of a cold start this generation settled (set as
    /// the ledger opens Fresh with one kept).
    kept_cold: Option<u64>,
}

/// Which certified parents a leader can build on, in view numbers: the
/// engine's [`commonware_consensus::simplex::ParentFallback`]. The engine asks
/// only about views that are also nullified, so they can never finalize, and
/// skips those this says it cannot extend for an older certified parent above
/// the last finalized view. Voters are unchanged and accept that parent, as
/// every view between it and the proposal is nullified.
pub trait ParentFallback: Send + Sync {
    /// Whether this node can build on `payload`, certified at `view`. It runs
    /// in the consensus loop, so it must be cheap; when unsure, answer true.
    fn extendable(&self, view: u64, payload: Digest) -> bool;

    /// The leader of `view` skipped `skipped` (newest first) for `parent`.
    fn fell_back(&self, view: u64, parent: u64, skipped: &[u64]);
}

/// [`ParentFallback`] in the engine's terms.
struct EngineParentFallback(Arc<dyn ParentFallback>);

impl commonware_consensus::simplex::ParentFallback<Digest> for EngineParentFallback {
    fn extendable(&self, view: View, payload: &Digest) -> bool {
        self.0.extendable(view.get(), *payload)
    }

    fn fell_back(&self, view: View, parent: View, skipped: &[View]) {
        let skipped: Vec<u64> = skipped.iter().map(|view| view.get()).collect();
        self.0.fell_back(view.get(), parent.get(), &skipped);
    }
}

impl GlobalEngineParams {
    /// Construct with the standard timeouts, supplying only the per-instance
    /// partition/epoch/genesis.
    pub fn new(partition: impl Into<String>, epoch: u64, genesis_digest: Digest) -> Self {
        Self {
            partition: partition.into(),
            epoch,
            genesis_digest,
            finalized_floor: None,
            // The leader must VDF-prove the next frame INSIDE `propose` before it
            // can return a digest, so `leader_timeout` has to exceed the VDF prove
            // time or every view nullifies before the proposal lands. Localnet
            // difficulty proves in a few seconds (debug ~4s); mainnet is slower.
            // These values mirror the legacy pacemaker's 30–120s replica-timeout
            // window (`min_replica_timeout` 30s). TODO(perf): make difficulty-aware
            // / configurable.
            leader_timeout: Duration::from_secs(30),
            certification_timeout: Duration::from_secs(35),
            timeout_retry: Duration::from_secs(15),
            fetch_timeout: Duration::from_secs(5),
            activity_timeout: 10,
            skip_timeout: 5,
            liveness: None,
            parent_fallback: None,
            thread_tag: None,
            late_finalizes: None,
            relaying_transport: false,
            cold_start: None,
            cold_window: None,
            vote_ledger: None,
            cold_settle: None,
            kept_cold: None,
        }
    }

    /// The engine's transport relays every copy to every member (an
    /// application shard's gossip), so certificates may go out from `f+1`
    /// members ([`Self::certificate_fanout`]).
    pub fn with_relaying_transport(mut self) -> Self {
        self.relaying_transport = true;
        self
    }

    /// The engine's `certificate_fanout`: a view's certificate goes out from
    /// `max(f+1, 2)` members at once, with deferred copies after half of
    /// `fetch_timeout`, only over a relaying transport. A deferred member
    /// stops once `f+1` copies reached it, which proves nothing about the
    /// members it would have reached over direct delivery (GLOBAL's `:8340`),
    /// so there every member sends, as upstream.
    pub fn certificate_fanout(&self) -> Option<CertificateFanout> {
        self.relaying_transport
            .then(|| CertificateFanout::from_fetch_timeout(self.fetch_timeout))
    }

    /// The seat's journal may lack votes it signed (it moved hosts, or its
    /// journal was lost or rolled back; [`crate::vote_ledger`] reads Cold):
    /// it signs no vote for [`Self::cold_window`], then only above the views
    /// other members' votes show. `on_release` observes where it released.
    pub fn with_cold_start(mut self, on_release: Option<OnColdRelease>) -> Self {
        self.cold_start = Some(on_release);
        self
    }

    /// Keep the seat's vote ledger at `path`, beside its journals on the
    /// same store, and start it through the cold-start gate unless the
    /// ledger reads Fresh for [`Self::epoch`] (the session generation;
    /// [`crate::vote_ledger::LedgerFile`]). Unset, a host given a journal
    /// directory keeps it at [`vote_ledger_beside`] that directory.
    pub fn with_vote_ledger(mut self, path: std::path::PathBuf) -> Self {
        self.vote_ledger = Some(Some(path));
        self
    }

    /// Keep no vote ledger: the seat starts without the cold-start gate
    /// unless [`Self::with_cold_start`] sets it. For tests of other parts.
    pub fn without_vote_ledger(mut self) -> Self {
        self.vote_ledger = Some(None);
        self
    }

    /// How long a cold seat signs nothing: every running member sends its
    /// current vote within it (a view's certification wait, its retry, and
    /// a fetch of the certificate that moves the member on).
    pub fn cold_window(&self) -> Duration {
        self.cold_window
            .unwrap_or(self.certification_timeout + self.timeout_retry + self.fetch_timeout)
    }

    /// Override [`Self::cold_window`], as with production timeouts.
    pub fn with_cold_window(mut self, window: Duration) -> Self {
        self.cold_window = Some(window);
        self
    }

    /// Override the leader timeout (seconds). Certification timeout is kept at
    /// `leader + 5s` (it must be `>= leader_timeout`), and `timeout_retry` at
    /// half the leader timeout (min 5s). `0` leaves the defaults untouched.
    pub fn with_leader_timeout_secs(mut self, secs: u64) -> Self {
        if secs > 0 {
            self.leader_timeout = Duration::from_secs(secs);
            self.certification_timeout = Duration::from_secs(secs + 5);
            self.timeout_retry = Duration::from_secs((secs / 2).max(5));
        }
        self
    }

    /// Resume an already finalized proposal without relabeling it as view 0.
    /// The caller authenticates the certificate against its selected committee;
    /// Simplex independently verifies it again when constructing the engine.
    pub fn with_finalized_floor(
        mut self,
        finalization: crate::app_cert::AppFinalization,
    ) -> Result<Self, &'static str> {
        if finalization.proposal.round.epoch() != Epoch::new(self.epoch) {
            return Err("restart certificate belongs to another consensus epoch");
        }
        if finalization.proposal.round.view().is_zero() {
            return Err("restart certificate cannot use the implicit genesis view");
        }
        self.finalized_floor = Some(finalization);
        Ok(self)
    }
}

/// The member [`build_global_engine`]'s elector picks to lead `view` of
/// committee generation `epoch`, by its index in the sorted committee of
/// `members`.
pub fn round_robin_leader(epoch: u64, view: u64, members: usize) -> Option<u32> {
    let members = u64::try_from(members).ok().filter(|members| *members > 0)?;
    u32::try_from(epoch.wrapping_add(view) % members).ok()
}

/// The concrete simplex `Engine` type for Quilibrium global consensus.
pub type GlobalEngine<E, B, Pr, Sk, Fin> = Engine<
    E,
    SimplexFalconScheme,
    RoundRobin<Sha256>,
    B,
    Digest,
    FalconAutomaton<E, Pr>,
    FalconRelay<Sk>,
    FalconReporter<Fin>,
    Sequential,
>;

/// Assemble a global-consensus `Engine` from the seams. Call `.start(vote,
/// certificate, resolver)` on the result (three distinct p2p channels) to run it.
#[allow(clippy::too_many_arguments)]
pub fn build_global_engine<E, B, Pr, Sk, Fin>(
    context: E,
    scheme: SimplexFalconScheme,
    blocker: B,
    proposer: Arc<Pr>,
    sink: Arc<Sk>,
    finalizer: Arc<Fin>,
    store: BlockStore,
    params: GlobalEngineParams,
) -> GlobalEngine<E, B, Pr, Sk, Fin>
where
    E: BufferPooler + Clock + rand_core::CryptoRng + Spawner + Storage + Metrics + Send + 'static,
    B: Blocker<PublicKey = FalconPublicKey>,
    Pr: GlobalProposer,
    Sk: FrameSink,
    Fin: FrameFinalizer,
{
    let automaton = FalconAutomaton::new(context.child("automaton"), proposer, store.clone())
        .with_liveness(params.liveness.clone());
    let relay = FalconRelay::new(sink, store.clone());
    let reporter = FalconReporter::new(finalizer, store)
        .with_liveness(params.liveness.clone())
        .with_late_finalizes(params.late_finalizes.clone());
    let parent_fallback = params.parent_fallback.clone();
    let certificate_fanout = params.certificate_fanout();
    let cold_start = params.cold_start.clone().map(|on_release| ColdStart {
        window: params.cold_window(),
        on_release,
        on_settle: params.cold_settle.clone(),
    });

    let cfg = Config {
        scheme,
        elector: RoundRobin::<Sha256>::default(),
        blocker,
        automaton,
        relay,
        reporter,
        strategy: Sequential,
        partition: params.partition,
        mailbox_size: NZUsize!(1024),
        epoch: Epoch::new(params.epoch),
        floor: match params.finalized_floor {
            Some(finalization) => Floor::Finalized(finalization),
            None => Floor::Genesis(params.genesis_digest),
        },
        leader_timeout: params.leader_timeout,
        certification_timeout: params.certification_timeout,
        timeout_retry: params.timeout_retry,
        fetch_timeout: params.fetch_timeout,
        certificate_fanout,
        activity_timeout: ViewDelta::new(params.activity_timeout),
        skip_timeout: ViewDelta::new(params.skip_timeout),
        fetch_concurrent: NZUsize!(4),
        replay_buffer: NZUsize!(1024 * 1024),
        // One writer buffer exists per unpruned view, and a session that does
        // not finalize keeps every view since its last finalization. Two
        // 1 KiB pages is the writer's floor; a vote fits, and a certificate
        // (up to ~23 KB at 34 members) bypasses the buffer in whole pages.
        // The on-disk format does not depend on it.
        write_buffer: NZUsize!(2 * 1024),
        page_cache: CacheRef::from_pooler(&context, NZU16!(1024), NZUsize!(10)),
        forwarding: ForwardingPolicy::Disabled,
    };
    let engine = Engine::new(context.child("engine"), cfg);
    let engine = match (cold_start, params.kept_cold) {
        (Some(cold), _) => engine.with_cold_start(cold),
        (None, Some(bound)) => engine.with_kept_cold_start(View::new(bound)),
        (None, None) => engine,
    };
    match parent_fallback {
        Some(fallback) => engine.with_parent_fallback(Arc::new(EngineParentFallback(fallback))),
        None => engine,
    }
}

// ---------------------------------------------------------------------------
// Node hosting: run the engine on a dedicated commonware tokio runtime thread.
// ---------------------------------------------------------------------------

/// The consensus hosts of this process ([`spawn_global_host`]), so that it
/// can stop them before it exits ([`stop_hosts`], [`wait_for_hosts`]). A
/// host drops its engine when it stops, and with it the last handles of the
/// stores its actors use; nothing else stops a host when the node's own
/// runtime ends. A host still doing so while the process exits runs
/// RocksDB's close under its C++ static teardown, which aborts the process
/// ("pthread lock: Invalid argument").
pub(crate) struct Hosts {
    state: Mutex<HostsState>,
    ended: Condvar,
}

struct HostsState {
    stopping: bool,
    next: u64,
    /// Each running host's id and shutdown flag.
    running: Vec<(u64, Arc<AtomicBool>)>,
    /// Threads asleep in [`Hosts::wait`]: a test ends a host only once its
    /// waiter sleeps, so that only the host's wake-up can end the wait.
    #[cfg(test)]
    waiting: usize,
}

static HOSTS: Hosts = Hosts::new();

/// Lists a host in [`Hosts`] until its thread drops it, after its runtime
/// and every actor of its engine are gone.
pub(crate) struct Registration {
    hosts: &'static Hosts,
    id: u64,
}

impl Hosts {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(HostsState {
                stopping: false,
                next: 0,
                running: Vec::new(),
                #[cfg(test)]
                waiting: 0,
            }),
            ended: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, HostsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// List a host about to start, or refuse it (setting its flag) once
    /// the process is stopping.
    pub(crate) fn register(&'static self, shutdown: &Arc<AtomicBool>) -> Option<Registration> {
        let mut state = self.state();
        if state.stopping {
            shutdown.store(true, Ordering::Release);
            return None;
        }
        let id = state.next;
        state.next += 1;
        state.running.push((id, shutdown.clone()));
        Some(Registration { hosts: self, id })
    }

    /// Ask every host to stop and refuse new ones; returns how many were
    /// running. Does not wait.
    pub(crate) fn stop(&self) -> usize {
        let mut state = self.state();
        state.stopping = true;
        for (_, shutdown) in &state.running {
            shutdown.store(true, Ordering::Release);
        }
        state.running.len()
    }

    /// Wait up to `grace` for the hosts to end; returns how many still run.
    pub(crate) fn wait(&self, grace: Duration) -> usize {
        let deadline = Instant::now() + grace;
        let mut state = self.state();
        while !state.running.is_empty() {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if left.is_zero() {
                break;
            }
            #[cfg(test)]
            {
                state.waiting += 1;
            }
            state = self
                .ended
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            #[cfg(test)]
            {
                state.waiting -= 1;
            }
        }
        state.running.len()
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.hosts.state().running.retain(|(id, _)| *id != self.id);
        self.hosts.ended.notify_all();
    }
}

/// How often a host reads its stop flag ([`stop_hosts`]) while its engine
/// runs. A stop then drops the engine and waits for its actors to end, so a
/// stopping node's grace has to cover at least this poll.
pub const STOP_POLL: Duration = Duration::from_millis(250);

/// How long a test waits for a consensus host's progress (a view, a report,
/// its end) before calling it hung: the waits end on that progress, and a
/// host that dies ends them at once. For tests only.
#[doc(hidden)]
pub const TEST_HANG: Duration = Duration::from_secs(120);

/// Run until the engine ends (its outcome) or `shutdown` is set (`None`),
/// reading the flag every [`STOP_POLL`] and calling `beat` as often.
async fn until_stopped<H: std::future::Future + Unpin>(
    handle: &mut H,
    shutdown: &AtomicBool,
    beat: &mut (dyn FnMut() + Send),
) -> Option<H::Output> {
    loop {
        if shutdown.load(Ordering::Acquire) {
            return None;
        }
        beat();
        tokio::select! {
            outcome = &mut *handle => return Some(outcome),
            _ = tokio::time::sleep(STOP_POLL) => {}
        }
    }
}

/// Ask every consensus host of this process to stop, and refuse hosts
/// started later (they return at once, with their flag set). Does not
/// wait: see [`wait_for_hosts`]. Call it once the process is stopping.
/// Returns how many hosts were running.
pub fn stop_hosts() -> usize {
    HOSTS.stop()
}

/// Wait up to `grace` for the consensus hosts to end after [`stop_hosts`]:
/// a host ends once its runtime and every actor of its engine, with the
/// store handles they hold, are dropped. Returns how many still run.
pub fn wait_for_hosts(grace: Duration) -> usize {
    HOSTS.wait(grace)
}

/// The node's handle to a hosted global-consensus engine. The engine runs on a
/// dedicated OS thread (a commonware tokio runtime cannot nest inside the node's
/// tokio runtime), and the node communicates with it purely over channels:
///
/// - feed each demuxed `:8340` message into `inbound[channel_id]`;
/// - drain `outbound` and fan each message out over `:8340`.
pub struct GlobalHostHandle {
    /// Per-channel inbound senders (0=vote, 1=certificate, 2=resolver).
    pub inbound: [tokio::sync::mpsc::UnboundedSender<Message<FalconPublicKey>>; 3],
    /// Outbound messages the node must deliver over `:8340`.
    pub outbound: tokio::sync::mpsc::UnboundedReceiver<Outbound<FalconPublicKey>>,
    /// Join before opening the same journal with a replacement engine.
    pub thread: std::thread::JoinHandle<()>,
}

/// Spawn the global-consensus engine on its own commonware tokio runtime thread
/// and return the node's channel handle. Non-blocking: the engine runs on the
/// spawned thread; the node drives I/O over the returned channels. The host
/// is listed for [`stop_hosts`] until its thread returns.
#[allow(clippy::too_many_arguments)]
pub fn spawn_global_host<Pr, Sk, Fin>(
    scheme: SimplexFalconScheme,
    peers: std::sync::Arc<[FalconPublicKey]>,
    proposer: Arc<Pr>,
    sink: Arc<Sk>,
    finalizer: Arc<Fin>,
    store: BlockStore,
    params: GlobalEngineParams,
    // Persistent on-disk directory for the simplex journal (view state,
    // notarizations, finalizations). `Some(dir)` MUST be a stable path under
    // the node's data dir so consensus resumes across restarts. `None` uses the
    // runtime default (a RANDOM TEMP dir) — ephemeral, so the engine restarts
    // from `Floor::Genesis` every launch; acceptable only for tests or callers
    // that intentionally don't persist.
    storage_directory: Option<std::path::PathBuf>,
    // Optional cooperative shutdown flag. The host thread polls it and, once
    // set, stops the engine and drains its work before returning. `None` →
    // a flag of its own, which only [`stop_hosts`] sets: the engine runs
    // until an actor stops or the process stops it.
    // GLOBAL supervision uses this on shutdown; app-shard consensus also uses
    // it to rebuild a dynamic committee after joining the old instance.
    shutdown: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> GlobalHostHandle
// NOTE: `store` is supplied by the caller (not created here) so the node can
// hold a clone and insert peer-delivered frame bytes into it — followers must
// populate their BlockStore from inbound blocks or `verify` can never succeed.
where
    Pr: GlobalProposer,
    Sk: FrameSink,
    Fin: FrameFinalizer,
{
    spawn_host_in(
        &HOSTS,
        scheme,
        peers,
        proposer,
        sink,
        finalizer,
        store,
        params,
        storage_directory,
        shutdown,
    )
}

/// [`spawn_global_host`], listing the host in `hosts`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_host_in<Pr, Sk, Fin>(
    hosts: &'static Hosts,
    scheme: SimplexFalconScheme,
    peers: Arc<[FalconPublicKey]>,
    proposer: Arc<Pr>,
    sink: Arc<Sk>,
    finalizer: Arc<Fin>,
    store: BlockStore,
    params: GlobalEngineParams,
    storage_directory: Option<std::path::PathBuf>,
    shutdown: Option<Arc<AtomicBool>>,
) -> GlobalHostHandle
where
    Pr: GlobalProposer,
    Sk: FrameSink,
    Fin: FrameFinalizer,
{
    let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel::<Outbound<FalconPublicKey>>();
    let me = {
        use commonware_cryptography::certificate::Scheme as _;
        use commonware_utils::ordered::Quorum as _;
        scheme
            .me()
            .and_then(|index| scheme.participants().key(index).cloned())
    };
    let shutdown = shutdown.unwrap_or_default();
    let watch = InputsWatch::new(shutdown.clone(), params.partition.clone());
    let ch0 = build_vote_channel(0, peers.clone(), out_tx.clone(), me);
    let ch1 = build_channel(1, peers.clone(), out_tx.clone());
    let ch2 = build_channel(2, peers, out_tx);

    let inbound = [
        ch0.inbound_tx.clone(),
        ch1.inbound_tx.clone(),
        ch2.inbound_tx.clone(),
    ];
    let (s0, r0) = (
        ch0.sender,
        crate::nullify_receiver::NullifyReceiver::new(
            ch0.receiver.watched(watch.clone()),
            scheme.clone(),
            params.epoch,
        ),
    );
    let (s1, r1) = (ch1.sender, ch1.receiver.watched(watch.clone()));
    let (s2, r2) = (ch2.sender, ch2.receiver.watched(watch));

    let mut params = params;
    let mut ledger = open_vote_ledger(&mut params, storage_directory.as_deref());
    let registration = hosts.register(&shutdown);
    let thread_tag = params.thread_tag.clone();
    // Named for its journal partition (`global`, `app-<filter>`), so a crash
    // on it, a stack overflow say, names the shard whose engine it ran.
    let host = std::thread::Builder::new().name(format!("cw-{}", params.partition));
    let spawned = host.spawn(move || {
        // Released last, once the runtime and the engine's actors are gone.
        let Some(_registration) = registration else {
            return;
        };
        if let Some(tag) = thread_tag.as_ref() {
            tag();
        }
        let cfg = match storage_directory {
            Some(dir) => {
                let removed = remove_torn_blobs(&dir);
                if removed > 0 {
                    tracing::warn!(removed, storage_directory = %dir.display(),
                        "removed journal blobs whose header was never written (unclean shutdown)");
                }
                cw_tokio::Config::new().with_storage_directory(dir)
            }
            None => cw_tokio::Config::new(),
        };
        // Let the engine observe a failed actor and drain its descendants.
        // Propagating the panic directly to Runner::start would bypass the
        // cleanup below and let detached I/O drop the runtime from within it.
        let runner = cw_tokio::Runner::new(cfg.with_catch_panics(true));
        runner.start(move |context| async move {
            let context =
                crate::journal_context::JournalContext::new(context).with_thread_tag(thread_tag);
            let engine = build_global_engine(
                context.child("consensus"),
                scheme,
                CountingBlocker::new(params.liveness.clone()),
                proposer,
                sink,
                finalizer,
                store,
                params,
            );
            // Hold the engine handle alive; keep the runtime resident. The
            // engine stops itself when any of its actors stops (a panicked
            // voter, say): then this thread returns, so the owner can see the
            // host is dead (`thread.is_finished()`) and rebuild it.
            let mut handle = engine.start((s0, r0), (s1, r1), (s2, r2));
            // Poll the flag (cw_tokio is tokio-backed, so tokio::time works
            // in this runtime); on set, fall through and drop the engine
            // handle to stop this instance. The owner sets it, or
            // `stop_hosts` when the process stops.
            let mut beat = || {
                if let Some(ledger) = ledger.as_mut() {
                    ledger.beat();
                }
            };
            let stopped = until_stopped(&mut handle, &shutdown, &mut beat).await;
            if let Some(ledger) = ledger.as_mut() {
                ledger.stopped();
            }
            if let Some(outcome) = stopped {
                // The owner may ask for a stop while the engine is already
                // returning: closing its inputs also ends the engine.
                if shutdown.load(Ordering::Acquire) {
                    tracing::info!(
                        ?outcome,
                        "consensus engine stopped on request; host exiting"
                    );
                } else {
                    tracing::error!(
                        ?outcome,
                        "consensus engine stopped on its own; host exiting"
                    );
                }
            }
            // An actor may still be returning from a blocking proposer or
            // filesystem operation after its parent stopped. Dropping the
            // runtime first makes the last actor destroy it from inside Tokio.
            handle.abort();
            context.wait_idle().await;
        });
    });
    let thread = spawned.expect("spawn a consensus host thread");

    GlobalHostHandle {
        inbound,
        outbound: out_rx,
        thread,
    }
}

/// A running seat's vote ledger: synced every half window, and as it stops;
/// its cold mark cleared once the gate settles.
struct RunningLedger {
    file: crate::vote_ledger::LedgerFile,
    partition: String,
    /// The last sync failed (logged once, until one succeeds).
    failing: bool,
    /// The cold gate settled at this release bound and the ledger still
    /// marks the seat cold.
    settled: Arc<Mutex<Option<u64>>>,
}

impl RunningLedger {
    fn beat(&mut self) {
        self.write(false);
    }

    fn stopped(&mut self) {
        self.write(true);
    }

    /// Clears the cold mark if the gate settled since, else syncs (`always`,
    /// or once due).
    fn write(&mut self, always: bool) {
        let now = crate::vote_ledger::BootTime::now();
        let bound = self
            .settled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let synced = if let Some(bound) = bound {
            let settled = self.file.settle(now, bound);
            if settled.is_ok() {
                tracing::info!(partition = %self.partition, ledger = %self.file.path().display(),
                    bound, "vote ledger: the cold start settled, so a restart from this journal \
                     votes at once, except at or below the bound");
            } else {
                // Retried at the next beat; until then a restart starts cold.
                self.settled
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_or_insert(bound);
            }
            settled
        } else if always {
            self.file.sync(now)
        } else {
            self.file.beat(now)
        };
        self.logged(synced);
    }

    fn logged(&mut self, synced: std::io::Result<()>) {
        match (synced, self.failing) {
            (Err(error), false) => {
                self.failing = true;
                tracing::warn!(partition = %self.partition, ledger = %self.file.path().display(),
                    %error, "vote ledger sync failed: a restart of this seat will start cold \
                    (no vote for the cold window); check the store's disk");
            }
            (Ok(()), true) => {
                self.failing = false;
                tracing::info!(partition = %self.partition, ledger = %self.file.path().display(),
                    "vote ledger sync recovered");
            }
            _ => {}
        }
    }
}

/// Where a host keeps the vote ledger of the journal in `directory`: beside
/// it on the same store, so the ledger moves with its journal.
pub fn vote_ledger_beside(directory: &std::path::Path) -> std::path::PathBuf {
    directory.with_extension("vote-ledger")
}

/// Reads the seat's vote ledger (beside its journal unless `params` names
/// one or none: [`GlobalEngineParams::with_vote_ledger`]), starts the seat
/// through the cold-start gate unless it reads Fresh, and logs the start.
fn open_vote_ledger(
    params: &mut GlobalEngineParams,
    journal: Option<&std::path::Path>,
) -> Option<RunningLedger> {
    use crate::vote_ledger::{BootTime, LedgerFile, Reason, Start};
    let path = match &params.vote_ledger {
        Some(path) => path.clone()?,
        None => match journal {
            Some(journal) => vote_ledger_beside(journal),
            None => {
                tracing::info!(partition = %params.partition, generation = params.epoch,
                    "seat has no journal store: its votes do not survive a restart, so it \
                     keeps no vote ledger and signs at once");
                return None;
            }
        },
    };
    let window = params.cold_window();
    let (start, reason, file) = match journal {
        Some(journal) => LedgerFile::open(&path, journal, params.epoch, BootTime::now(), window),
        None => (Start::Cold, Reason::NoJournal, None),
    };
    match start {
        Start::Fresh => {
            let kept = file.as_ref().and_then(|file| file.kept());
            tracing::info!(partition = %params.partition, generation = params.epoch,
                reason = reason.text(), ledger = %path.display(), kept_bound = kept,
                "seat starts voting at once: its journal holds every vote it signed (above a \
                 kept bound, if any: a cold start of it settled there)");
            params.kept_cold = kept;
        }
        Start::Cold => {
            tracing::info!(partition = %params.partition, generation = params.epoch,
                reason = reason.text(), ledger = %path.display(),
                window_ms = window.as_millis() as u64,
                "seat starts cold: its journal may lack votes it signed, so it signs no vote \
                 for the window, then only above the views other members' votes show; \
                 expected wait: the window");
            if params.cold_start.is_none() {
                params.cold_start = Some(None);
            }
        }
    }
    let settled = Arc::new(Mutex::new(None));
    if start == Start::Cold && file.is_some() {
        let flag = settled.clone();
        params.cold_settle = Some(Arc::new(move |_: View, bound: View| {
            *flag.lock().unwrap_or_else(PoisonError::into_inner) = Some(bound.get());
        }));
    }
    file.map(|file| RunningLedger {
        file,
        partition: params.partition.clone(),
        failing: false,
        settled,
    })
}

/// Runtime blob header: magic, runtime version, blob version.
const BLOB_HEADER_BYTES: u64 = 8;
const BLOB_MAGIC: &[u8; 4] = b"CWIC";

/// Remove blobs that hold no more than a header and whose header was never
/// written. A process killed while the journal opens its next section leaves
/// such a file; the runtime reports it as corrupt, the voter panics on open and
/// the member silently stops taking part. Nothing is lost: records follow the
/// header. A larger blob with a bad header is real corruption and is left.
fn remove_torn_blobs(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            removed += remove_torn_blobs(&path);
        } else if meta.len() <= BLOB_HEADER_BYTES
            && std::fs::read(&path).is_ok_and(|bytes| !bytes.starts_with(BLOB_MAGIC))
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod certificate_fanout_tests {
    use super::*;

    #[test]
    fn certificates_fan_out_from_f_plus_one_only_over_a_relaying_transport() {
        let digest = crate::adapters::digest_from_identity([0; 32]);
        let direct = GlobalEngineParams::new("fanout", 1, digest);
        let none = direct.certificate_fanout();
        assert_eq!(none, None, "direct delivery: every member sends");
        let fetch = Duration::from_secs(4);
        let mut relayed = direct.with_relaying_transport();
        relayed.fetch_timeout = fetch;
        let waits = Some(CertificateFanout::from_fetch_timeout(fetch));
        assert_eq!(
            relayed.certificate_fanout(),
            waits,
            "a relaying transport fans out from f+1, waiting from fetch_timeout"
        );
    }
}

#[cfg(test)]
mod torn_blob_tests {
    use super::*;

    #[test]
    fn only_record_less_blobs_without_a_header_are_removed() {
        let dir = std::env::temp_dir().join(format!("quil-torn-blobs-{}", std::process::id()));
        let partition = dir.join("app-00");
        std::fs::create_dir_all(&partition).unwrap();
        std::fs::write(partition.join("torn"), [0u8; 8]).unwrap();
        std::fs::write(partition.join("empty"), []).unwrap();
        std::fs::write(partition.join("fresh"), b"CWIC\0\0\0\0").unwrap();
        std::fs::write(partition.join("damaged"), [0u8; 64]).unwrap();

        assert_eq!(remove_torn_blobs(&dir), 2);
        assert!(!partition.join("torn").exists() && !partition.join("empty").exists());
        assert!(partition.join("fresh").exists() && partition.join("damaged").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod host_registry_tests {
    use super::*;
    use crate::adapters::Recipients;
    use crate::falcon_base::FalconPrivateKey;
    use commonware_cryptography::{Hasher as _, Signer as _};
    use commonware_math::algebra::Random as _;
    use std::sync::mpsc;

    use super::TEST_HANG as HANG;

    /// Whether a thread slept in `hosts.wait` within `HANG`: a host that
    /// ends after this can end that wait only by waking it. False when no
    /// wait slept, as when the host ended before the wait began.
    fn until_waiting(hosts: &Hosts) -> bool {
        let deadline = Instant::now() + HANG;
        while hosts.state().waiting == 0 {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    struct Directory(std::path::PathBuf);
    impl Directory {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "quil-host-registry-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Proposer;
    impl GlobalProposer for Proposer {
        fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
            let mut hash = Sha256::default();
            hash.update(&view.to_be_bytes());
            hash.update(parent.as_ref());
            let digest = hash.finalize();
            Some((digest, digest.as_ref().to_vec()))
        }

        fn verify(
            &self,
            view: u64,
            parent: Digest,
            digest: Digest,
            bytes: Option<Vec<u8>>,
        ) -> bool {
            let (expected, body) = self.propose(view, parent).unwrap();
            digest == expected && bytes.as_deref() == Some(body.as_slice())
        }
    }

    struct Sink;
    impl FrameSink for Sink {
        fn broadcast(&self, _: Digest, _: Vec<u8>, _: Recipients<FalconPublicKey>) {}
    }

    /// Stands in for the store handle a host's reporter holds: records
    /// when the engine's last reference to it is dropped.
    struct Finalizer {
        finalized: Mutex<mpsc::Sender<u64>>,
        released: Arc<AtomicBool>,
    }
    impl FrameFinalizer for Finalizer {
        fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {}
        fn on_finalized(
            &self,
            view: u64,
            _: Digest,
            _: Option<Vec<u8>>,
            _: Option<Vec<u8>>,
            _: bool,
        ) {
            let _ = self.finalized.lock().unwrap().send(view);
        }
    }
    impl Drop for Finalizer {
        fn drop(&mut self) {
            self.released.store(true, Ordering::SeqCst);
        }
    }

    std::thread_local! {
        static TAGGED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Sends, for each call from the engine's actors, whether its thread is
    /// tagged, on behalf of every line a member's seams log there.
    struct TagProbe(Mutex<mpsc::Sender<bool>>);
    impl TagProbe {
        fn report(&self) {
            let _ = self
                .0
                .lock()
                .unwrap()
                .send(TAGGED.with(std::cell::Cell::get));
        }
    }
    impl FrameFinalizer for TagProbe {
        fn on_notarized(&self, _: u64, _: Digest, _: Option<Vec<u8>>) {
            self.report();
        }
        fn on_finalized(&self, _: u64, _: Digest, _: Option<Vec<u8>>, _: Option<Vec<u8>>, _: bool) {
            self.report();
        }
    }
    impl GlobalProposer for TagProbe {
        fn propose(&self, view: u64, parent: Digest) -> Option<(Digest, Vec<u8>)> {
            self.report();
            Proposer.propose(view, parent)
        }
        fn verify(
            &self,
            view: u64,
            parent: Digest,
            digest: Digest,
            bytes: Option<Vec<u8>>,
        ) -> bool {
            self.report();
            Proposer.verify(view, parent, digest, bytes)
        }
    }

    /// The reporter and the automaton run on the runtime's own threads, not
    /// on the host thread: their lines carry the owner's tag all the same.
    #[test]
    fn a_hosts_reporter_and_automaton_run_on_tagged_threads() {
        let hosts: &'static Hosts = Box::leak(Box::new(Hosts::new()));
        let directory = Directory::new();
        let key = FalconPrivateKey::random(commonware_utils::test_rng());
        let peers: Arc<[FalconPublicKey]> = vec![key.public_key()].into();
        let set = peers.to_vec().try_into().unwrap();
        let scheme = SimplexFalconScheme::signer(b"host-tag", set, key).unwrap();
        let (tx, reports) = mpsc::channel();
        let probe = Arc::new(TagProbe(Mutex::new(tx)));
        let mut params =
            GlobalEngineParams::new("tag", 1, crate::adapters::digest_from_identity([0; 32]))
                .without_vote_ledger();
        params.thread_tag = Some(Arc::new(|| TAGGED.with(|tagged| tagged.set(true))));
        let handle = spawn_host_in(
            hosts,
            scheme,
            peers,
            probe.clone(),
            Arc::new(Sink),
            probe.clone(),
            BlockStore::new(),
            params,
            Some(directory.0.clone()),
            None,
        );
        drop(probe);
        for _ in 0..12 {
            let tagged = reports.recv_timeout(HANG).expect("the host reported");
            assert!(tagged, "a consensus actor ran on an untagged thread");
        }
        assert_eq!(hosts.stop(), 1);
        assert_eq!(hosts.wait(HANG), 0);
        handle.thread.join().unwrap();
    }

    /// The elector consensus runs: an unseeded round robin.
    #[test]
    fn round_robin_leader_is_the_one_the_engine_elects() {
        use commonware_consensus::simplex::elector::{Config as ElectorConfig, Elector as _};
        use commonware_consensus::types::Round;
        let mut rng = commonware_utils::test_rng();
        let keys: Vec<FalconPublicKey> = (0..5)
            .map(|_| FalconPrivateKey::random(&mut rng).public_key())
            .collect();
        let set: commonware_utils::ordered::Set<FalconPublicKey> = keys.try_into().unwrap();
        let elector = <RoundRobin<Sha256> as ElectorConfig<SimplexFalconScheme>>::build(
            RoundRobin::default(),
            &set,
        );
        for epoch in [0, 3, 41] {
            for view in [1, 2, 3, 4, 5, 6, 97, 1_000_003] {
                let round = Round::new(Epoch::new(epoch), View::new(view));
                assert_eq!(
                    round_robin_leader(epoch, view, 5),
                    Some(elector.elect(round, None).get()),
                    "epoch {epoch} view {view}"
                );
            }
        }
        assert_eq!(round_robin_leader(1, 1, 0), None, "no committee");
    }

    /// A one-member host listed in `hosts`; returns its handle, the views
    /// it finalizes and whether its finalizer was dropped.
    fn spawn(
        hosts: &'static Hosts,
        directory: &Directory,
    ) -> (GlobalHostHandle, mpsc::Receiver<u64>, Arc<AtomicBool>) {
        let key = FalconPrivateKey::random(commonware_utils::test_rng());
        let peers: Arc<[FalconPublicKey]> = vec![key.public_key()].into();
        let set = peers.to_vec().try_into().unwrap();
        let scheme = SimplexFalconScheme::signer(b"host-registry", set, key).unwrap();
        let (tx, finalized) = mpsc::channel();
        let released = Arc::new(AtomicBool::new(false));
        let handle = spawn_host_in(
            hosts,
            scheme,
            peers,
            Arc::new(Proposer),
            Arc::new(Sink),
            Arc::new(Finalizer {
                finalized: Mutex::new(tx),
                released: released.clone(),
            }),
            BlockStore::new(),
            GlobalEngineParams::new(
                "registry",
                1,
                crate::adapters::digest_from_identity([0; 32]),
            )
            .without_vote_ledger(),
            Some(directory.0.clone()),
            None,
        );
        (handle, finalized, released)
    }

    #[test]
    fn a_stop_waits_until_the_host_dropped_its_engine() {
        let hosts: &'static Hosts = Box::leak(Box::new(Hosts::new()));
        let directory = Directory::new();
        let (handle, finalized, released) = spawn(hosts, &directory);
        // Running: it finalizes views.
        while finalized.recv_timeout(HANG).expect("the host finalized") < 2 {}
        // Stop it once the wait sleeps, so that only the host's end wakes it.
        let stopper = std::thread::spawn(move || until_waiting(hosts).then(|| hosts.stop()));
        let started = Instant::now();
        assert_eq!(hosts.wait(HANG), 0);
        // The node exits once the wait returns: by then the engine's actors,
        // and every store handle they held, must be gone.
        assert!(
            released.load(Ordering::SeqCst),
            "the host's finalizer outlived the wait"
        );
        // The host's end woke the wait: one that missed it sleeps to HANG.
        assert!(started.elapsed() < HANG, "the wait missed the host's end");
        assert_eq!(
            stopper.join().unwrap(),
            Some(1),
            "the host ended before the wait slept: the stop was never tested"
        );
        handle.thread.join().unwrap();
    }

    /// A stopping node waits for its hosts within its stop grace (quil-node
    /// checks at compile time that [`STOP_POLL`] fits in it): a host reads
    /// its flag within one poll of the stop. The poll runs on paused time
    /// here, which advances only while every task waits, so a loaded
    /// machine cannot stretch it and a slower poll always fails.
    #[tokio::test(start_paused = true)]
    async fn a_host_reads_its_stop_flag_within_one_poll() {
        let shutdown = Arc::new(AtomicBool::new(false));
        // Mid-poll, after a few of them.
        let stop_at = STOP_POLL * 3 + STOP_POLL / 2;
        let flag = shutdown.clone();
        let stop = tokio::spawn(async move {
            tokio::time::sleep(stop_at).await;
            flag.store(true, Ordering::Release);
        });
        let started = tokio::time::Instant::now();
        let mut engine = std::future::pending::<()>();
        let stopped =
            tokio::time::timeout(HANG, until_stopped(&mut engine, &shutdown, &mut || {})).await;
        assert_eq!(stopped, Ok(None), "the host never read its stop flag");
        let read = started.elapsed().saturating_sub(stop_at);
        assert!(
            read <= STOP_POLL,
            "the host read its stop flag {read:?} after the stop"
        );
        stop.await.unwrap();
    }

    #[test]
    fn a_host_started_once_stopping_does_not_run() {
        let hosts: &'static Hosts = Box::leak(Box::new(Hosts::new()));
        let directory = Directory::new();
        assert_eq!(hosts.stop(), 0);
        let (handle, finalized, released) = spawn(hosts, &directory);
        handle.thread.join().unwrap();
        assert!(released.load(Ordering::SeqCst));
        assert!(finalized.try_recv().is_err());
        assert_eq!(hosts.wait(Duration::ZERO), 0);
    }

    #[test]
    fn a_wait_returns_the_hosts_still_running() {
        let hosts: &'static Hosts = Box::leak(Box::new(Hosts::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let registration = hosts.register(&shutdown).unwrap();
        assert_eq!(hosts.stop(), 1);
        assert!(shutdown.load(Ordering::Acquire));
        let started = Instant::now();
        assert_eq!(hosts.wait(Duration::from_millis(100)), 1);
        assert!(started.elapsed() >= Duration::from_millis(100));
        // Release it once the wait sleeps, so that only the release wakes it.
        let release = std::thread::spawn(move || {
            let slept = until_waiting(hosts);
            drop(registration);
            slept
        });
        let started = Instant::now();
        assert_eq!(hosts.wait(HANG), 0);
        assert!(started.elapsed() < HANG, "the wait missed the release");
        assert!(
            release.join().unwrap(),
            "the release came before the wait slept"
        );
        let refused = Arc::new(AtomicBool::new(false));
        assert!(hosts.register(&refused).is_none());
        assert!(refused.load(Ordering::Acquire));
    }
}
