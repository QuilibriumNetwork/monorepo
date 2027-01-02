use std::sync::Arc;

use quil_engine::frame_materializer::{DeclaredState, DueForkTarget, ForkTarget};
use quil_types::thread_probe::{self as probe, Section as ProbeSection};
use tracing::{debug, info, warn};

// Import KeyManager trait for get_signer
use quil_keys::KeyManager as _;

use quil_lifecycle::Supervisor;

/// The retried duties of this file, as `bounded_warn` reports them. The
/// reconciles' positions are their sync numbers, the others' GLOBAL frames.
const VERIFIED_REFRESH: &str =
    "prover registry refresh after a verified sync (the worker pass waits for it)";
const WORKER_PASS: &str = "worker reconciliation after a verified sync";
const STORE_CAPTURE: &str = "store capture for the prover registry refresh";
const INLINE_SHARD_CHANGES: &str = "shard splits and merges due at a GLOBAL frame";
const ADMISSION_REFRESH: &str = "shard admission refresh";
const INLINE_COMMIT: &str = "hypergraph commit of a GLOBAL frame";
const INLINE_REFRESH: &str = "prover registry refresh after a GLOBAL frame";
const INLINE_LAYOUTS: &str =
    "refresh of the application shard layouts after a GLOBAL frame (state roots keep the earlier ones)";
const INLINE_PROCESSING: &str = "execution of a GLOBAL frame by the poller";
const WORKER_ALLOCATION: &str = "worker allocation at a GLOBAL frame";
const TREE_LISTING: &str = "read whether the prover tree is partly pulled";
const FRAME_INGEST: &str = "ingest of the application frames a GLOBAL frame waits for";
const FRAME_SETTLE: &str = "move of the shards a published GLOBAL frame's headers name \
     (proposals and votes on it wait)";
const VIEW_KEPT: &str = "hold on the GLOBAL view from before a sync \
     (committee-session reads may be refused while the sync installs)";
const CURSOR_RECORD: &str = "record of a verified sync's GLOBAL cursor \
     (committee-session reads keep the view from before the sync)";
const SHARD_INFO: &str = "shard info refresh";
/// The wait of a regular node for the archive its first sync pulls from.
const FIRST_ARCHIVE: &str = "finding a first archive for the initial prover tree sync (until then \
     this node plans no shard joins or leaves; if this persists, check its outbound connections \
     and DNS, and that it has peers)";

/// How long a start may wait for something that it normally waits for a little,
/// such as the first archive from its peers, before that is warned of.
const START_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// A wait retried in short steps: said from [`START_WAIT`] on, bounded, and
/// its end if it was said.
#[derive(Default)]
struct LongWait {
    since: Option<tokio::time::Instant>,
}

impl LongWait {
    fn goes_on(&mut self, duty: &'static str, why: &str) {
        let since = self.since.get_or_insert_with(tokio::time::Instant::now);
        if since.elapsed() >= START_WAIT {
            quil_engine::bounded_warn::note_retry(duty, 0, Some(why));
        }
    }

    fn over(&mut self, duty: &'static str) {
        self.since = None;
        quil_engine::bounded_warn::note_retry(duty, 0, None::<&str>);
    }
}

/// Wait until `pool` knows an archive; `false` once cancelled.
async fn first_archive(
    pool: &quil_rpc::ArchiveEndpointPool,
    cancel: &tokio_util::sync::CancellationToken,
) -> bool {
    let mut wait = LongWait::default();
    while !cancel.is_cancelled() {
        if pool.len().await > 0 {
            wait.over(FIRST_ARCHIVE);
            return true;
        }
        wait.goes_on(FIRST_ARCHIVE, "no archive known yet");
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
        }
    }
    false
}

/// Note that a shard info refresh failed. A start normally has no archive, or
/// no shards of its own, for a while: those are a `wait`.
fn note_shard_info_failure(wait: &mut LongWait, error: &quil_rpc::ShardInfoRefreshError) {
    use quil_rpc::ShardInfoRefreshError as Failed;
    let check = match error {
        Failed::PoolEmpty => {
            "check this node's outbound connections and DNS, and that it has peers"
        }
        Failed::NoLocalShards => "check that this node runs on the network its store is of",
        _ => return quil_engine::bounded_warn::note_retry(SHARD_INFO, 0, Some(error)),
    };
    wait.goes_on(
        SHARD_INFO,
        &format!("{error}; until it ends this node keeps the shard sizes it has; {check}"),
    );
}

/// Keep the authenticated frame paired with its root while an asynchronous
/// registry sync runs. A later received header can belong to another root.
#[derive(Clone)]
struct RegistrySyncAnchor {
    root: Vec<u8>,
    /// The frame whose state `root` is, as the latest stored header commits it.
    cursor: Option<u64>,
    /// The frame whose state `root` is, on that header's word or, for a fork
    /// target, the proposal's.
    synced: Option<u64>,
    /// The auxiliary prover-tree roots that header commits with `root`; none
    /// for a fork target. A proposal's own are never taken.
    aux: Vec<Vec<u8>>,
}

impl RegistrySyncAnchor {
    fn capture(clock: &dyn quil_types::store::ClockStore, fork_target: Option<ForkTarget>) -> Self {
        let header = clock
            .get_latest_global_clock_frame()
            .ok()
            .and_then(|frame| frame.header);
        // While no frame finalizes, only the proposals declare the state after
        // the latest one. A header above the target's frame commits a state at
        // least as new, so it is the authority and the target is stale.
        let target = fork_target
            .filter(|target| !target.root.is_empty())
            .filter(|target| {
                !header.as_ref().is_some_and(|header| {
                    header.frame_number > target.frame && !header.prover_tree_commitment.is_empty()
                })
            });
        let root = target
            .as_ref()
            .map(|target| target.root.clone())
            .or_else(|| {
                header
                    .as_ref()
                    .map(|header| header.prover_tree_commitment.clone())
            })
            .unwrap_or_default();
        // A fork target without a matching authenticated header provides no
        // frame citation. Empty-root bootstrap likewise authenticates none.
        let citing =
            header.filter(|header| !root.is_empty() && header.prover_tree_commitment == root);
        let cursor = citing
            .as_ref()
            .map(|header| header.frame_number.saturating_sub(1));
        // A target left here is of a later frame than the header's state, also
        // where that frame changed nothing and both name one root. The header's
        // auxiliary roots are not of that frame then.
        let synced = target.as_ref().map(|target| target.frame).or(cursor);
        Self {
            root,
            cursor,
            synced,
            aux: citing
                .filter(|_| target.is_none())
                .map(|header| header.prover_tree_aux_roots)
                .unwrap_or_default(),
        }
    }

    /// The root each phase of the pull is pinned to.
    fn pins(&self) -> [&[u8]; 4] {
        crate::forest_sync::prover_tree_pins(&self.root, &self.aux)
    }
}

impl RegistrySyncAnchor {
    /// The state after frame `frame`, as the stored header above it commits
    /// it.
    fn of_state(clock: &quil_store::RocksClockStore, frame: u64) -> Option<Self> {
        let header = clock.get_global_frame_header(frame + 1).ok()?;
        (!header.prover_tree_commitment.is_empty()).then_some(Self {
            root: header.prover_tree_commitment,
            cursor: Some(frame),
            synced: Some(frame),
            aux: header.prover_tree_aux_roots,
        })
    }
}

/// The frame a verified registry sync reconciles workers at: its captured,
/// authenticated state height. Archives run no workers; bootstrap pulls and
/// uncited fork targets must not change worker bindings.
fn registry_sync_reconcile_frame(anchor: &RegistrySyncAnchor, archive_mode: bool) -> Option<u64> {
    if archive_mode || anchor.root.is_empty() {
        return None;
    }
    anchor.cursor
}

/// A registry sync can retire a worker's old filter without another GLOBAL
/// frame arriving.
fn reconcile_workers_after_registry_sync(
    allocator: &quil_engine::worker_allocator::WorkerAllocator,
    anchor: &RegistrySyncAnchor,
    archive_mode: bool,
) -> quil_types::error::Result<Option<u64>> {
    let Some(frame) = registry_sync_reconcile_frame(anchor, archive_mode) else {
        return Ok(None);
    };
    allocator.on_new_frame_by("registry sync", frame)?;
    Ok(Some(frame))
}

/// The worker reconcile a verified registry sync owes.
struct SyncPass {
    anchor: RegistrySyncAnchor,
    registry_sync: u64,
    refresh_ms: u64,
    /// What the refresh read and how long it stopped the registry's readers.
    refresh: quil_execution::RegistryRefresh,
    /// The store as the sync's cursor checkpoint left it. The pass refreshes
    /// the registry from it first; `None` when the sync task refreshed it.
    capture: Option<Arc<dyn quil_types::store::SnapshotReadable>>,
}

#[derive(Default)]
struct SyncReconcileState {
    /// When the running pass began; at most one runs.
    running_since: Option<std::time::Instant>,
    /// Whether the running pass is still refreshing the registry.
    refreshing: bool,
    /// The newest pass owed meanwhile, run when the one running ends.
    next: Option<SyncPass>,
    driver: Option<tokio::task::JoinHandle<()>>,
}

type SyncReconcilePass =
    Arc<dyn Fn(&RegistrySyncAnchor) -> quil_types::error::Result<Option<u64>> + Send + Sync>;

type SyncRegistryRefresh = Arc<
    dyn Fn(
            &dyn quil_types::store::SnapshotReadable,
        ) -> quil_types::error::Result<quil_execution::RegistryRefresh>
        + Send
        + Sync,
>;

/// The prover registry verified syncs refresh.
struct SyncRegistry {
    /// Refresh the registry from a capture of the store.
    refresh: SyncRegistryRefresh,
    /// The registry now reflects the sync numbered by the first argument,
    /// which verified the GLOBAL view through the frame the second names.
    noted: Arc<dyn Fn(u64, Option<u64>) + Send + Sync>,
}

/// Notes a refreshed prover registry everywhere this node reads it: the
/// lifecycle, whose joins, leaves and expiries wait for the syncs it reflects,
/// and the early-pull state (`refresh`), whose registry view this node's
/// storage settlements wait for. One place for both, so neither misses a
/// refresh the other sees.
#[derive(Clone)]
pub(crate) struct RegistryViewNotes {
    refresh: Arc<quil_engine::global_view_refresh::ViewRefresh>,
}

impl RegistryViewNotes {
    /// A node's notes on `refresh`. A regular node (not `archive_mode`) pulls
    /// its registry from archives: that is noted now, before its workers
    /// start, so their settlements wait for a pulled view from the start, not
    /// only once the first pull ends.
    pub(crate) fn new(
        refresh: Arc<quil_engine::global_view_refresh::ViewRefresh>,
        archive_mode: bool,
    ) -> Self {
        if !archive_mode {
            refresh.note_registry_pulled();
        }
        Self { refresh }
    }

    /// The registry now reflects the sync `lifecycle` numbered `sync`, which
    /// verified the GLOBAL view through the frame `view` names.
    fn refreshed(
        &self,
        lifecycle: &quil_engine::provers::lifecycle::ProverLifecycle,
        sync: u64,
        view: Option<u64>,
    ) {
        lifecycle.note_registry_synced(sync);
        if let Some(view) = view {
            lifecycle.note_registry_view(view);
            self.refresh.note_registry_view(view);
        }
    }

    /// [`Self::refreshed`] on `lifecycle`, as [`SyncRegistry::noted`].
    fn noted(
        &self,
        lifecycle: Arc<quil_engine::provers::lifecycle::ProverLifecycle>,
    ) -> Arc<dyn Fn(u64, Option<u64>) + Send + Sync> {
        let notes = self.clone();
        Arc::new(move |sync, view| notes.refreshed(&lifecycle, sync, view))
    }
}

/// Refreshes the prover registry (`refresh`) after the initial prover-tree
/// sync `lifecycle` numbered `sync`, and notes it
/// ([`RegistryViewNotes::refreshed`]) where that sync's data verified
/// (`data_ok`), with the committed view (`committed_view`, read after the
/// refresh): the registry's state is at least at that cursor. Whether the
/// registry now holds verified data.
async fn refresh_after_initial_sync(
    refresh: impl FnOnce() -> quil_types::error::Result<()> + Send + 'static,
    data_ok: bool,
    committed_view: impl FnOnce() -> Option<u64>,
    notes: &RegistryViewNotes,
    lifecycle: &quil_engine::provers::lifecycle::ProverLifecycle,
    sync: u64,
) -> bool {
    match tokio::task::spawn_blocking(refresh).await {
        Ok(Ok(())) => {
            if data_ok {
                notes.refreshed(lifecycle, sync, committed_view());
            }
            data_ok
        }
        Ok(Err(error)) => {
            warn!(%error, "prover registry refresh failed; lifecycle gate stays held");
            false
        }
        Err(error) => {
            warn!(%error, "prover registry refresh task failed; lifecycle gate stays held");
            false
        }
    }
}

/// Runs the passes verified registry syncs owe, off the sync task: a pass can
/// take minutes on a node with many seats, and awaited there it held the next
/// pull, and with it the view every session and storage duty reads. A pass
/// carrying a capture refreshes the registry from it first, for the same
/// reason: a full refresh took 10 min at an epoch boundary on a node with
/// many workers (2026-11-07).
///
/// One pass at a time. A sync finishing during a pass replaces any pass still
/// waiting, since the newest anchor covers it, so what waits is bounded by one.
/// Nothing is lost: the waiting pass runs when the running one ends, whatever
/// its outcome, and each frame's own reconcile still runs on its own path.
struct SyncReconciles {
    archive_mode: bool,
    pass: SyncReconcilePass,
    /// After each pass, whatever its outcome.
    after_pass: Arc<dyn Fn() + Send + Sync>,
    registry: SyncRegistry,
    cancel: tokio_util::sync::CancellationToken,
    state: std::sync::Mutex<SyncReconcileState>,
}

impl SyncReconciles {
    /// Reconciles whose syncs never leave the registry refresh to them.
    #[cfg(test)]
    fn new(
        archive_mode: bool,
        pass: SyncReconcilePass,
        after_pass: Arc<dyn Fn() + Send + Sync>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Arc<Self> {
        let registry = SyncRegistry {
            refresh: Arc::new(|_: &dyn quil_types::store::SnapshotReadable| {
                Err(quil_types::error::QuilError::Internal(
                    "these reconciles refresh no registry".into(),
                ))
            }),
            noted: Arc::new(|_, _| {}),
        };
        Self::with_registry(archive_mode, pass, after_pass, registry, cancel)
    }

    fn with_registry(
        archive_mode: bool,
        pass: SyncReconcilePass,
        after_pass: Arc<dyn Fn() + Send + Sync>,
        registry: SyncRegistry,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            archive_mode,
            pass,
            after_pass,
            registry,
            cancel,
            state: Default::default(),
        })
    }

    /// Whether a sync at `anchor` owes a pass ([`Self::owe`] runs one).
    fn owes(&self, anchor: &RegistrySyncAnchor) -> bool {
        registry_sync_reconcile_frame(anchor, self.archive_mode).is_some()
    }

    /// Refresh the registry from `capture` and note `pass`'s sync as
    /// reflected, recording the refresh in `pass`. False when it
    /// failed: nothing is noted.
    async fn refresh_registry(
        &self,
        pass: &mut SyncPass,
        capture: Arc<dyn quil_types::store::SnapshotReadable>,
    ) -> bool {
        let started = std::time::Instant::now();
        let refresh = self.registry.refresh.clone();
        let refreshed = tokio::task::spawn_blocking(move || refresh(capture.as_ref())).await;
        pass.refresh_ms = started.elapsed().as_millis() as u64;
        let registry_sync = pass.registry_sync;
        match refreshed {
            Ok(Ok(refresh)) => {
                pass.refresh = refresh;
                (self.registry.noted)(registry_sync, pass.anchor.cursor);
                quil_engine::bounded_warn::note_retry(
                    VERIFIED_REFRESH,
                    registry_sync,
                    None::<&quil_types::error::QuilError>,
                );
                true
            }
            Ok(Err(error)) => {
                quil_engine::bounded_warn::note_retry(
                    VERIFIED_REFRESH,
                    registry_sync,
                    Some(&error),
                );
                false
            }
            Err(error) => {
                quil_engine::bounded_warn::note_retry(
                    VERIFIED_REFRESH,
                    registry_sync,
                    Some(&error),
                );
                false
            }
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, SyncReconcileState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `pass`, now or after the one running. False when the sync owes
    /// none: nothing runs, and nothing calls `after_pass`.
    fn owe(self: &Arc<Self>, pass: SyncPass) -> bool {
        if registry_sync_reconcile_frame(&pass.anchor, self.archive_mode).is_none() {
            return false;
        }
        let mut state = self.state();
        if let Some(since) = state.running_since {
            let step = if state.refreshing {
                "registry refresh"
            } else {
                "worker reconcile"
            };
            warn!(registry_sync = pass.registry_sync, frame = ?pass.anchor.cursor,
                running_ms = since.elapsed().as_millis() as u64, step, scope = "this node",
                action = "a registry refresh over 30 s or the `worker reconcile slow` line, when it \
                          ends, names where the time went",
                "registry refresh or worker reconcile still running when the next prover tree sync \
                 finished: the view keeps moving, and this sync's pass runs after it");
            state.next = Some(pass);
            return true;
        }
        state.running_since = Some(std::time::Instant::now());
        let this = self.clone();
        state.driver = Some(tokio::spawn(this.drive(pass)));
        true
    }

    async fn drive(self: Arc<Self>, mut pass: SyncPass) {
        loop {
            if let Some(capture) = pass.capture.take() {
                self.state().refreshing = true;
                let refreshed = self.refresh_registry(&mut pass, capture).await;
                self.state().refreshing = false;
                // The pass reads the registry: a failed refresh leaves both,
                // and the lifecycle gate, to the next verified sync.
                if !refreshed {
                    match self.next_pass() {
                        Some(next) => {
                            pass = next;
                            continue;
                        }
                        None => return,
                    }
                }
            }
            let started = std::time::Instant::now();
            let (run, anchor) = (self.pass.clone(), pass.anchor.clone());
            let outcome = tokio::task::spawn_blocking(move || run(&anchor)).await;
            let registry_sync = pass.registry_sync;
            match outcome {
                Ok(Ok(Some(frame))) => {
                    quil_engine::bounded_warn::note_retry(
                        WORKER_PASS,
                        registry_sync,
                        None::<&quil_types::error::QuilError>,
                    );
                    info!(
                        frame,
                        registry_sync,
                        refresh_ms = pass.refresh_ms,
                        refresh_mode = pass.refresh.mode(),
                        rows_read = pass.refresh.rows_read,
                        lock_held_ms = pass.refresh.lock_held.as_millis() as u64,
                        duration_ms = started.elapsed().as_millis() as u64,
                        "worker reconciliation completed after verified registry refresh"
                    );
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    quil_engine::bounded_warn::note_retry(WORKER_PASS, registry_sync, Some(&error))
                }
                Err(error) => {
                    quil_engine::bounded_warn::note_retry(WORKER_PASS, registry_sync, Some(&error))
                }
            }
            (self.after_pass)();
            let Some(next) = self.next_pass() else {
                return;
            };
            pass = next;
        }
    }

    /// The pass waiting to run next, or none, ending the driver.
    fn next_pass(&self) -> Option<SyncPass> {
        let mut state = self.state();
        let next = state.next.take().filter(|_| !self.cancel.is_cancelled());
        state.running_since = next.as_ref().map(|_| std::time::Instant::now());
        next
    }

    /// Wait for the running pass: shutdown holds the stores and workers it uses
    /// as the awaiting task did, within the supervisor's drain timeout.
    async fn wait_idle(&self) {
        let driver = self.state().driver.take();
        if let Some(driver) = driver {
            let _ = driver.await;
        }
    }
}

/// What a verified prover-tree sync owes once its GLOBAL cursor is recorded:
/// a registry refresh from `capture`, the store as the sync left it, the
/// note that the registry reflects the sync, then the worker pass. `defer`,
/// for a sync that records the committed GLOBAL view, leaves the refresh to
/// the pass, off the sync task: awaited there, it held the next sync and
/// with it the view committee sessions and seal drains read, 10 min at an
/// epoch boundary on a node with many workers (2026-11-07). Otherwise the
/// task waits for it. `None` when the store could not be captured or the
/// refresh failed (the caller tries the next peer); else whether a worker
/// pass is owed.
async fn settle_verified_sync(
    reconciles: &Arc<SyncReconciles>,
    capture: quil_types::error::Result<Arc<dyn quil_types::store::SnapshotReadable>>,
    mut pass: SyncPass,
    defer: bool,
) -> Option<bool> {
    quil_engine::bounded_warn::note_retry(
        STORE_CAPTURE,
        pass.registry_sync,
        capture.as_ref().err(),
    );
    let capture = capture.ok()?;
    if defer && reconciles.owes(&pass.anchor) {
        pass.capture = Some(capture);
        return Some(reconciles.owe(pass));
    }
    if !reconciles.refresh_registry(&mut pass, capture).await {
        return None;
    }
    Some(reconciles.owe(pass))
}

/// The next prover-tree pull: `None` for the periodic one, else the early pull
/// `refresh` decided on, after which the period restarts. Only a node whose
/// `refresh` is enabled checks for early pulls; its periodic pull waits for a
/// session pass it would end just short of (`ViewRefresh::holds`). `clock`
/// holds the received GLOBAL headers and, on a regular node, the cursor of the
/// committed view the last verified pull recorded. The periodic pull also runs,
/// once a declared root, as soon as `materializer` may pull a refused
/// proposal's state, and once a minute while a frame waits for the prover tree
/// its header commits; neither waits for a session pass.
async fn next_prover_tree_pull(
    periodic: &mut tokio::time::Interval,
    check: &mut tokio::time::Interval,
    refresh: &quil_engine::global_view_refresh::ViewRefresh,
    clock: &quil_store::RocksClockStore,
    materializer: Option<&quil_engine::frame_materializer::FrameMaterializer>,
) -> Option<quil_engine::global_view_refresh::EarlyPull> {
    use quil_engine::global_view_refresh::Decision;
    let enabled = refresh.enabled();
    let latest = || {
        let frame = clock.get_latest_global_frame().ok()?;
        frame.header.map(|header| header.frame_number)
    };
    let holds = |head: Option<u64>| {
        enabled && head.is_some_and(|head| refresh.holds(head, std::time::Instant::now()))
    };
    // The period ended, and its pull waits for a session pass.
    let mut held = false;
    loop {
        tokio::select! {
            _ = periodic.tick(), if !held => {
                if !holds(latest()) {
                    return None;
                }
                held = true;
            }
            _ = check.tick(), if enabled || materializer.is_some() => {
                let now = std::time::Instant::now();
                // Both are taken: one pull serves them.
                if materializer
                    .is_some_and(|m| m.take_fork_target_wake(now) | m.take_reconcile_wake(now))
                {
                    periodic.reset();
                    return None;
                }
                if !enabled {
                    continue;
                }
                let head = latest();
                let view = clock.get_global_materialized_cursor();
                match refresh.decide(view, head, std::time::Instant::now()) {
                    Decision::Idle => {}
                    Decision::Pull(pull) => {
                        info!(reason = pull.reason.as_str(), through = pull.through,
                            waiting = ?refresh.waiting(pull.reason), committed_view = ?view,
                            head = ?head, "early prover tree sync started");
                        periodic.reset();
                        return Some(pull);
                    }
                    Decision::Exhausted { epoch, wanted, max } => info!(epoch, reason = wanted.reason.as_str(),
                        through = wanted.through, max,
                        "early prover tree syncs used up for this epoch; the periodic sync continues"),
                }
                if held && !holds(head) {
                    return None;
                }
            }
        }
    }
}

/// Reuse an authenticated startup jump before considering the fallback pull.
/// A dropped sender means the jump task failed; it must not enable lifecycle.
async fn bootstrap_prover_sync<F, Fut>(
    jump: tokio::sync::oneshot::Receiver<Option<u64>>,
    cancel: &tokio_util::sync::CancellationToken,
    fallback: F,
) -> Option<bool>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let completed = tokio::select! {
        biased;
        _ = cancel.cancelled() => return None,
        result = jump => result.ok().flatten(),
    };
    if let Some(frame) = completed {
        info!(
            frame,
            "initial prover sync: reusing authenticated startup state jump"
        );
        Some(true)
    } else {
        Some(fallback().await)
    }
}

/// Whether `registry` shows `prover` with an allocation on the GLOBAL (empty)
/// confirmation filter, which makes it a GLOBAL prover.
fn holds_global_allocation(
    registry: &dyn quil_types::consensus::ProverRegistry,
    prover: &[u8],
) -> bool {
    match registry.get_prover_info(prover) {
        Ok(Some(info)) => info
            .allocations
            .iter()
            .any(|a| a.confirmation_filter.is_empty()),
        _ => false,
    }
}

/// How long startup work waits before it repeats a store access that failed.
const STORE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// The result of `access`, repeated until the store answers it; `None` once
/// cancelled. `duty` names the access and what waits for it in the log.
async fn store_until_ok<T>(
    duty: &'static str,
    cancel: &tokio_util::sync::CancellationToken,
    mut access: impl FnMut() -> quil_types::error::Result<T>,
) -> Option<T> {
    loop {
        let result = access();
        quil_engine::bounded_warn::note_retry(duty, 0, result.as_ref().err());
        if let Ok(value) = result {
            return Some(value);
        }
        tokio::select! {
            _ = cancel.cancelled() => return None,
            _ = tokio::time::sleep(STORE_RETRY_INTERVAL) => {}
        }
    }
}

/// The highest stored GLOBAL frame number, `Some(None)` for a fresh store;
/// `None` once cancelled. A failed read is read again: taken for a fresh
/// store, this node would start from the genesis.
async fn committed_global_head(
    clock_store: &quil_store::RocksClockStore,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<Option<u64>> {
    store_until_ok(
        "reading the latest GLOBAL frame number (startup waits for it)",
        cancel,
        || clock_store.latest_frame_number(),
    )
    .await
}

/// The GLOBAL head consensus is recovered from, `Some(None)` for a fresh
/// store; `None` once cancelled. Activation reads it once: a failed read kept
/// this member out of GLOBAL consensus until a restart.
async fn global_recovery_head(
    clock_store: &quil_store::RocksClockStore,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<Option<quil_types::proto::global::GlobalFrame>> {
    use quil_types::store::ClockStore as _;
    store_until_ok(
        concat!(
            "reading the GLOBAL head (this member joins no GLOBAL consensus until it reads; if it \
             is damaged, restore this node's store from a healthy archive: ",
            quil_forest::restore_keeps!(),
            ")"
        ),
        cancel,
        || match clock_store.get_latest_global_clock_frame() {
            // Of a store whose index names a frame without a record this is
            // also what it reads as.
            Err(quil_types::error::QuilError::NotFound(missing)) => {
                match clock_store.latest_frame_number()? {
                    None => Ok(None),
                    Some(_) => Err(quil_types::error::QuilError::Store(missing)),
                }
            }
            read => read.map(Some),
        },
    )
    .await
}

/// The stored GLOBAL consensus genesis marker, `Some(None)` where there is
/// none; `None` once cancelled. A marker that does not read is read again:
/// taken for none, the journal with this member's own votes was wiped.
async fn stored_consensus_marker(
    path: &std::path::Path,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<Option<Vec<u8>>> {
    store_until_ok(
        "reading the GLOBAL consensus genesis marker (GLOBAL consensus waits for it; check the \
         disk and the permissions of the store directory)",
        cancel,
        || match std::fs::read(path) {
            Ok(marker) => Ok(Some(marker)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(quil_types::error::QuilError::Store(error.to_string())),
        },
    )
    .await
}

/// Run the boot state jump, whose waits end with the node: held by a token
/// nothing cancels, one on a store that does not read outlived the shutdown.
/// Its result goes to `done` once all of it is stored; then, whatever it is,
/// `barrier` lets the poller start.
///
/// Detached, not supervised: it returns when done, which of a supervised task
/// stops the node.
fn detach_boot_state_jump<Fut>(
    spawner: &quil_lifecycle::DetachedSpawner<anyhow::Error>,
    done: tokio::sync::oneshot::Sender<Option<u64>>,
    barrier: tokio::sync::oneshot::Sender<()>,
    jump: impl FnOnce(tokio_util::sync::CancellationToken) -> Fut,
) where
    Fut: std::future::Future<Output = Option<u64>> + Send + 'static,
{
    let jump = jump(spawner.token());
    spawner.detach("state-jump", async move {
        let jumped = jump.await;
        if let Some(n) = jumped {
            info!(target = n, "state-jump: fast-forwarded to peer head");
            quil_execution::global_intrinsic::intrinsic::request_pending_repair();
        }
        let _ = done.send(jumped);
        let _ = barrier.send(());
        Ok(())
    });
}

/// The GLOBAL frame this archive's state is at, 0 for a fresh store; `None`
/// once cancelled. Nothing else in the store tells it, so while it does not
/// read this archive executes no GLOBAL frame and joins no GLOBAL consensus,
/// rather than replay or skip frames. That ends when the read passes, or for
/// a damaged cursor with a store synced anew.
async fn durable_global_cursor(
    clock_store: &quil_store::RocksClockStore,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<u64> {
    store_until_ok(
        concat!(
            "reading the GLOBAL materialization cursor (this archive executes no GLOBAL frame \
             until it reads; if it is damaged, restore this node's store from a healthy archive: ",
            quil_forest::restore_keeps!(),
            ")"
        ),
        cancel,
        || clock_store.global_materialized_cursor(),
    )
    .await
    .map(|cursor| cursor.unwrap_or(0))
}

/// Where this archive resumes GLOBAL execution: the frame its state is at and
/// the highest stored frame; `None` once cancelled. `migrated_mainnet`: its
/// state is a mainnet one, in the forest.
async fn startup_execution_range(
    clock_store: &quil_store::RocksClockStore,
    migrated_mainnet: bool,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<(u64, u64)> {
    let durable_cursor = durable_global_cursor(clock_store, cancel).await?;
    let canonical_head = committed_global_head(clock_store, cancel)
        .await?
        .unwrap_or(0);
    // ── 2.1.0.25 frozen-era recovery: un-wedge migrated
    // archives whose cursor was never seeded (a fresh
    // --migrate-db leaves it at 0). If the cursor sits
    // below the fork, the node has fork-era records, AND
    // the cursor's successor record is missing (migrated
    // archives drop pre-fork history), the in-order
    // materializer would ask for frame 1 (absent) and
    // stall forever. Seed to the fork frame — the state
    // the migration forest is actually at — so
    // re-materialize resumes at the first frame the node
    // holds. Gated below the fork + on a missing successor
    // so localnet/testnet and full-history nodes are
    // untouched. Persisted so a re-restart is a no-op.
    const RECOVERY_FORK_FRAME: u64 = 669_975;
    // A MIGRATED node's forest is at the fork (669975), so
    // re-materializing anything below 669976 is wrong
    // regardless of which records are present. Key on
    // "migrated forest present + cursor below the fork" —
    // robust whether or not the successor record exists.
    if migrated_mainnet
        && durable_cursor < RECOVERY_FORK_FRAME
        && canonical_head >= RECOVERY_FORK_FRAME
    {
        info!(
            old_cursor = durable_cursor,
            seeded = RECOVERY_FORK_FRAME,
            canonical_head,
            "startup: migrated forest present but materialized cursor \
             below the 2.1 fork — seeding to the fork frame \
             (frozen-era recovery)"
        );
        let _ = clock_store.put_global_materialized_cursor(RECOVERY_FORK_FRAME);
        return Some((RECOVERY_FORK_FRAME, canonical_head));
    }
    Some((durable_cursor, canonical_head))
}

/// The committed frame GLOBAL consensus is anchored on: the stored frame at
/// `head`, or the embedded mainnet genesis for a store without frames. A
/// frame that does not read is an error, never the genesis.
fn committed_consensus_anchor(
    clock_store: &quil_store::RocksClockStore,
    head: Option<u64>,
) -> quil_types::error::Result<quil_types::proto::global::GlobalFrame> {
    match head {
        Some(head) => clock_store.get_global_frame(head),
        None => {
            info!("no global frame in store, loading embedded mainnet genesis");
            quil_engine::genesis::load_mainnet_genesis()
        }
    }
}

/// This node's own head for a state jump to compare peers with; `None` where
/// the jump ends instead: cancelled, or for the one pass of a jump without
/// `retry`, a failed read. Taken for 0, the head would have a peer's state put
/// over a store that is not behind.
async fn state_jump_local_head(
    clock_store: &quil_store::RocksClockStore,
    retry: bool,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<u64> {
    if retry {
        let head = committed_global_head(clock_store, cancel).await?;
        return Some(head.unwrap_or(0));
    }
    match clock_store.latest_frame_number() {
        Ok(head) => Some(head.unwrap_or(0)),
        Err(error) => {
            if let Some(attempts) = quil_engine::bounded_warn::due(
                "state-jump: latest GLOBAL frame number not read",
                &[],
                &[],
            ) {
                warn!(attempts, %error, scope = "this node", action = "none: frames are fetched one by one, and a later jump reads it again; if it repeats, check this node's disk", "state-jump: this node's latest GLOBAL frame number could not be read — no jump");
            }
            None
        }
    }
}

/// Record `frame` as the one the state just synced by a jump is at, repeated
/// until it is stored: left at the old cursor, the frames up to `frame` would
/// be executed over a state that has them. `false` once cancelled.
async fn record_state_jump_cursor(
    clock_store: &quil_store::RocksClockStore,
    frame: u64,
    cancel: &tokio_util::sync::CancellationToken,
) -> bool {
    store_until_ok(
        "recording the GLOBAL materialization cursor of a synced state (the state jump waits for it)",
        cancel,
        || clock_store.put_state_jump_cursor(frame),
    )
    .await
    .is_some()
}

/// How long startup work waits for the prover registry's first load before
/// warning, and how often it warns again while it waits.
const REGISTRY_LOAD_WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Wait for the prover registry's first full load from the store; `false`
/// when cancelled first. A node loads the registry in the background at
/// startup and reads it empty until then, so startup work that acts once on
/// what it reads waits here. `waiter` names that work in the log.
pub(crate) async fn await_registry_load(
    registry: &quil_execution::SharedProverRegistry,
    cancel: &tokio_util::sync::CancellationToken,
    waiter: &'static str,
) -> bool {
    if registry.initial_load_complete() {
        return true;
    }
    let started = std::time::Instant::now();
    info!(
        waiter,
        "waiting for the prover registry's first load from the store"
    );
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return false,
            _ = registry.initial_load() => break,
            _ = tokio::time::sleep(REGISTRY_LOAD_WARN_INTERVAL) => warn!(
                waiter,
                waited_secs = started.elapsed().as_secs(),
                "prover registry is still loading from the store, and startup work that reads it \
                 keeps waiting (the load normally takes under a minute: check this node's disk and \
                 the \"prover registry loaded (background)\" line)",
            ),
        }
    }
    info!(
        waiter,
        waited_ms = started.elapsed().as_millis() as u64,
        provers = registry.distinct_provers(),
        "prover registry loaded; startup work resumes",
    );
    true
}

/// Whether this node is a GLOBAL prover, read once the prover registry has
/// finished its first load from the store; `None` when cancelled first.
///
/// An archive decides once, here, whether to run GLOBAL consensus. Reading
/// the registry before its load ends finds it empty, and the archive never
/// runs GLOBAL consensus (two mainnet archives on 2026-10-24, after which
/// GLOBAL halted).
async fn global_prover_once_loaded(
    registry: &quil_execution::SharedProverRegistry,
    prover: &[u8],
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<bool> {
    if !await_registry_load(registry, cancel, "GLOBAL consensus activation").await {
        return None;
    }
    Some(holds_global_allocation(registry, prover))
}

/// How often an archive that did not activate GLOBAL consensus at startup
/// checks whether the prover registry has since given it a GLOBAL allocation.
const GLOBAL_ALLOCATION_RECHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// How often that archive repeats its warning once it holds one.
const GLOBAL_ALLOCATION_WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// Completes with `true` once `registry` shows `prover` as a GLOBAL prover,
/// checking every `recheck`; `false` when cancelled first.
async fn await_global_allocation(
    registry: &quil_execution::SharedProverRegistry,
    prover: &[u8],
    cancel: &tokio_util::sync::CancellationToken,
    recheck: std::time::Duration,
) -> bool {
    loop {
        if holds_global_allocation(registry, prover) {
            return true;
        }
        tokio::select! {
            _ = cancel.cancelled() => return false,
            _ = tokio::time::sleep(recheck) => {}
        }
    }
}

/// Whether the archive shard-info refresh is due: first load, every
/// `REFRESH_CADENCE_FRAMES` (60, ~10 min on mainnet), and a couple of frames
/// after each epoch boundary. Splits and merges flip at epoch boundaries;
/// waiting out the cadence left new child shards unknown to the lifecycle,
/// and on a live width run a split-away root still looked like an unstaffed
/// shard. A flip can also land a few frames past the boundary, after that
/// refresh: `registry_ahead` (the synced registry shows a live shard the
/// sizes lack) brings the refresh forward.
fn shard_info_refresh_due(
    now_frame: u64,
    last_refresh_frame: u64,
    loaded: bool,
    registry_ahead: bool,
) -> bool {
    const REFRESH_CADENCE_FRAMES: u64 = 60;
    // The archives commit the flip frame before a regular asks.
    const AFTER_BOUNDARY_FRAMES: u64 = 2;
    use quil_types::consensus::{epoch_for_frame, epoch_length_frames};
    if !loaded {
        return true;
    }
    if last_refresh_frame == 0 {
        return false;
    }
    if registry_ahead && now_frame >= last_refresh_frame + AFTER_BOUNDARY_FRAMES {
        return true;
    }
    let epoch = epoch_for_frame(now_frame);
    now_frame >= last_refresh_frame + REFRESH_CADENCE_FRAMES
        || (epoch > epoch_for_frame(last_refresh_frame)
            && now_frame >= epoch * epoch_length_frames() + AFTER_BOUNDARY_FRAMES)
}

/// How often an archive checks that GLOBAL execution is still advancing, and
/// a regular scans its recent frame records for holes.
const RUNTIME_GAP_CHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// Frames below a regular's head whose records it keeps whole. A lagging
/// shard member validates frames citing GLOBAL frames this far back (1,374
/// below the head has been observed); older records are left to retention.
const REGULAR_GAP_WINDOW: u64 = 2 * 1440;

/// Keep routine archive gap scans to the last two epochs. A full history
/// scan used to retry unrelated old holes while a lagging archive fell behind.
fn archive_gap_window() -> u64 {
    2 * quil_types::consensus::epoch_length_frames()
}

/// Recent frame-record holes, independent of the execution cursor.
fn recent_record_gaps(clock: &quil_store::RocksClockStore) -> Vec<(u64, u64)> {
    let head = clock.get_latest_frame_number().unwrap_or(0);
    clock.find_global_frame_record_gaps_from(head.saturating_sub(archive_gap_window()))
}

/// The holes between the execution cursor and the background window, lowest
/// first: execution runs in order and needs each, however far back. Records
/// at or below the cursor are executed history, and missing frozen-era
/// records are skipped by the materializer, so neither is reported, nor is
/// anything below `floor_frame`. The scan ends at the window, or once the
/// holes found fill one pass.
fn execution_record_gaps(clock: &quil_store::RocksClockStore, floor_frame: u64) -> Vec<(u64, u64)> {
    use quil_engine::frame_materializer::{FROZEN_ERA_RECOVERY_CUTOFF, FROZEN_ERA_RECOVERY_START};
    let head = clock.get_latest_frame_number().unwrap_or(0);
    let window = head.saturating_sub(archive_gap_window());
    let Some(mut next) = clock
        .get_global_materialized_cursor()
        .unwrap_or(0)
        .checked_add(1)
    else {
        return Vec::new();
    };
    if (FROZEN_ERA_RECOVERY_START..FROZEN_ERA_RECOVERY_CUTOFF).contains(&next) {
        next = FROZEN_ERA_RECOVERY_CUTOFF;
    }
    clock.find_global_frame_record_gaps_within(next.max(floor_frame), window, EXECUTION_GAP_PASS)
}

/// The frame whose proof check GLOBAL execution waits for, if the clock has
/// every record a gap window above the cursor: no backfill would help it.
fn proof_wait_alone(
    clock: &quil_store::RocksClockStore,
    materializer: Option<&quil_engine::frame_materializer::FrameMaterializer>,
) -> Option<u64> {
    let materializer = materializer?;
    let frame = materializer.proof_awaited_frame()?;
    let head = clock.get_latest_frame_number()?;
    let next = materializer.last_materialized_frame() + 1;
    let last = head.min(next.saturating_add(archive_gap_window()));
    clock
        .find_global_frame_record_gaps_within(next, last, 1)
        .is_empty()
        .then_some(frame)
}

/// The holes at or below the execution cursor that a message may still anchor
/// to, lowest first: none is fetched until execution fails on it.
fn executed_record_gaps(
    clock: &quil_store::RocksClockStore,
    oldest_anchor: u64,
) -> Vec<(u64, u64)> {
    let executed = clock.get_global_materialized_cursor().unwrap_or(0);
    clock.find_global_frame_record_gaps_within(oldest_anchor, executed + 1, u64::MAX)
}

/// Log [`executed_record_gaps`] once, before one stops execution. The scan
/// reads every record since `oldest_anchor`: about 1.2 s for 380,000 of 4 KiB.
fn report_executed_record_gaps(clock: &quil_store::RocksClockStore, oldest_anchor: u64) {
    let started = std::time::Instant::now();
    let gaps = executed_record_gaps(clock, oldest_anchor);
    info!(
        oldest_anchor,
        holes = gaps.len(),
        missing = gaps.iter().map(|(lo, hi)| hi - lo + 1).sum::<u64>(),
        first_missing = gaps.first().map(|(lo, _)| *lo),
        last_missing = gaps.last().map(|(_, hi)| *hi),
        scan_ms = started.elapsed().as_millis() as u64,
        "executed GLOBAL frame records checked for holes; a missing one is fetched once \
         execution needs it"
    );
}

/// Records below the window one pass asks for; the next pass continues.
const EXECUTION_GAP_PASS: u64 = 4 * MAX_BACKFILL_CHUNK;

/// Longest wait between two requests for a record no archive served.
const EXECUTION_GAP_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// A record execution needs that the last pass could not obtain, and when to
/// ask for it again: the wait doubles while the same record stays missing.
struct UnservedRecord {
    frame: u64,
    wait: std::time::Duration,
    retry_at: tokio::time::Instant,
}

/// How often held GLOBAL execution checks for the record it waits for.
const RECORD_WAIT_POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// The lowest GLOBAL frame above `record` whose stored record reads: the fill
/// links `record` to the chain from it. A record that does not decode links
/// nothing. `None`: no record above reads, so nothing says which is canonical.
fn readable_record_above(clock: &quil_store::RocksClockStore, record: u64) -> Option<u64> {
    let mut above = record;
    loop {
        above = clock
            .global_frame_record_at_or_after(above.checked_add(1)?)
            .ok()??;
        if clock.get_global_frame(above).is_ok() {
            return Some(above);
        }
    }
}

/// Whether the stored `frame` comes without the requests its header commits
/// to: with none, as a regular node stores it, or, from the GLOBAL sync
/// authentication frame on, with others. Execution refuses it and the gap
/// backfill fetches it whole. Hashes the requests.
fn lacks_committed_requests(frame: &quil_types::proto::global::GlobalFrame) -> bool {
    quil_store::lacks_its_requests(frame)
        || !quil_engine::frame_validator::archive_global_body_authenticated(frame)
}

/// Whether `clock` holds `number`'s record, but not with the requests its
/// header commits to ([`lacks_committed_requests`]).
fn held_without_requests(clock: &quil_store::RocksClockStore, number: u64) -> bool {
    clock
        .get_global_frame(number)
        .is_ok_and(|frame| lacks_committed_requests(&frame))
}

/// Whether execution must not run the stored `frame`; says so, bounded. Its
/// body has to be the one its header commits to, which only the check from
/// the GLOBAL sync authentication frame on compares. A header held alone is
/// refused at every height: its empty list would execute as a frame without
/// requests and leave another state than every other archive's. The gap
/// backfill fetches either frame whole ([`records_to_fill`]).
fn execution_refuses(frame: &quil_types::proto::global::GlobalFrame) -> bool {
    if !lacks_committed_requests(frame) {
        return false;
    }
    let reason = if quil_store::lacks_its_requests(frame) {
        "GLOBAL execution waits: this store holds the next frame by its header alone"
    } else {
        "GLOBAL execution waits: this store holds the next frame with other requests than its \
         header commits to"
    };
    if let Some(attempts) = quil_engine::bounded_warn::due(reason, &[], &[]) {
        warn!(
            attempts,
            frame = frame.header.as_ref().map_or(0, |h| h.frame_number),
            awaited = "the frame's requests, from another archive",
            scope = "this node",
            action = "none yet: the whole frame is asked for within a minute, then ever less \
                      often, at least every 15 minutes; 'no known archive served' warns if \
                      none has it and says what to do",
            "{reason}"
        );
    }
    true
}

/// Whether the backfill has nothing to bring for `number`: its record reads,
/// and with its requests unless this store keeps headers alone.
fn record_filled(clock: &quil_store::RocksClockStore, number: u64) -> bool {
    clock
        .get_global_frame(number)
        .is_ok_and(|frame| clock.strips_global_requests() || !lacks_committed_requests(&frame))
}

/// The last of the records from `record` up to fetch whole in one pass, where
/// `record` and those next to it are held without their requests. The header
/// each is held by says which frame to fetch ([`canonical_hole_frame`]).
fn last_without_requests(clock: &quil_store::RocksClockStore, record: u64) -> u64 {
    let bound = record.saturating_add(EXECUTION_GAP_PASS - 1);
    let mut last = record;
    while last < bound && held_without_requests(clock, last + 1) {
        last += 1;
    }
    last
}

/// The records the pending GLOBAL frame waits for before it executes, as
/// [`sequenced_ingest_hook`] last found them.
#[derive(Default)]
struct IngestWait {
    /// Those its own headers and their application frames need.
    needed: Vec<u64>,
    /// Those only parked, unverified application frames name.
    parked: Vec<u64>,
}

type IngestRecords = Arc<std::sync::Mutex<IngestWait>>;

/// The records up to the canonical head that GLOBAL execution waits for and no
/// gap scan looks for, in the order to fetch them: the one a frame failed for,
/// the next frame's if it is stored but does not decode or lacks its requests,
/// the last executed one's if it lacks them, and `ingest`'s. The last executed
/// frame's requests say which shards move before the next, and a vote on it as
/// the head's needs them; a state taken from a peer comes without them. Blocks:
/// it hashes the requests of both.
fn records_to_fill(
    clock: &quil_store::RocksClockStore,
    materializer: &quil_engine::frame_materializer::FrameMaterializer,
    ingest: &IngestRecords,
) -> Vec<u64> {
    let executed = materializer.last_materialized_frame();
    let next = executed + 1;
    let bare = held_without_requests(clock, executed).then_some(executed);
    let unusable = match clock.get_global_frame(next) {
        Ok(frame) => lacks_committed_requests(&frame),
        Err(quil_types::error::QuilError::NotFound(_)) => false,
        Err(_) => true,
    }
    .then_some(next);
    let ingest = ingest.lock().unwrap_or_else(|p| p.into_inner());
    let mut records = Vec::new();
    for record in materializer
        .awaited_record()
        .map(|(_, record)| record)
        .into_iter()
        .chain(bare)
        .chain(unusable)
        .chain(ingest.needed.iter().chain(&ingest.parked).copied())
    {
        if !records.contains(&record)
            && (Some(record) == unusable
                || Some(record) == bare
                || clock.get_global_frame(record).is_err())
        {
            records.push(record);
        }
    }
    records
}

/// Holds an archive's GLOBAL execution while the frame it executes next needs
/// an older GLOBAL frame's record that the gap backfill can bring. Every
/// attempt fails until it is stored. The frame is never skipped.
struct RecordWait {
    /// The lowest frame the backfill fetches; `None` where none runs.
    floor_frame: Option<u64>,
    clock: Arc<quil_store::RocksClockStore>,
    /// What the ingest before the frame waits for.
    ingest: IngestRecords,
    /// The waiting frame, the record it needs, and since when.
    waiting: Option<((u64, u64), std::time::Instant)>,
}

impl RecordWait {
    fn new(
        floor_frame: Option<u64>,
        clock: Arc<quil_store::RocksClockStore>,
        ingest: IngestRecords,
    ) -> Self {
        Self {
            floor_frame,
            clock,
            ingest,
            waiting: None,
        }
    }

    /// Whether execution waits; logs when a wait starts and ends. An error
    /// where waiting cannot end, or would keep a failed in-place execution's
    /// mutations staged: the node must stop.
    fn holds(
        &mut self,
        m: &quil_engine::frame_materializer::FrameMaterializer,
    ) -> quil_types::error::Result<bool> {
        let Some(floor) = self.floor_frame else {
            return Ok(false);
        };
        let awaited = m.awaited_record();
        if let Some((frame, record)) = awaited {
            let stop = |why: &str| {
                Err(quil_types::error::QuilError::ExecutionUnavailable(format!(
                    "GLOBAL frame {frame} needs the record of GLOBAL frame {record}, which this \
                     archive cannot read; {why}"
                )))
            };
            if m.execution_unfinished() {
                return stop(
                    "its in-place execution failed for that, which only a restart undoes: \
                     restart the node, and it fetches the record before it executes the frame",
                );
            }
            if record < floor {
                return stop(concat!(
                    "no archive serves a record that old: restore this store from an archive \
                     that executed past the frame: ",
                    quil_forest::restore_keeps!()
                ));
            }
            if readable_record_above(&self.clock, record).is_none() {
                return stop(concat!(
                    "no record above it reads either, so none can be fetched and checked: \
                     restore this store from an archive that executed past the frame: ",
                    quil_forest::restore_keeps!()
                ));
            }
        }
        self.stop_for_an_unrepaired_record(m, awaited)?;
        if awaited == self.waiting.map(|(awaited, _)| awaited) {
            return Ok(awaited.is_some());
        }
        if let Some(((frame, record), since)) = self.waiting.take() {
            info!(
                frame,
                record,
                waited_secs = since.elapsed().as_secs(),
                "GLOBAL execution continues: the record it waited for is stored"
            );
        }
        if let Some((frame, record)) = awaited {
            warn!(
                frame,
                record,
                scope = "this node",
                action = "none yet: the record is fetched from other archives within minutes; \
                          'no known archive served' warns if none has it",
                "GLOBAL execution waits: a message of this frame needs the record of an older \
                 GLOBAL frame, which this archive lacks or cannot decode"
            );
            self.waiting = Some(((frame, record), std::time::Instant::now()));
        }
        Ok(awaited.is_some())
    }

    /// An error where the next frame needs a record that was fetched and
    /// stored and still does not read: no fetch ends that wait. A record only
    /// a parked application frame names stops nothing, as any peer can name
    /// one; its failed store is warned about.
    fn stop_for_an_unrepaired_record(
        &self,
        m: &quil_engine::frame_materializer::FrameMaterializer,
        awaited: Option<(u64, u64)>,
    ) -> quil_types::error::Result<()> {
        let next = m.last_materialized_frame() + 1;
        let ingest = self.ingest.lock().unwrap_or_else(|p| p.into_inner());
        for (frame, record) in awaited
            .into_iter()
            .chain((!m.skips_frozen_era(next)).then_some((next, next)))
            .chain(ingest.needed.iter().map(|&record| (next, record)))
        {
            let Some((unread, error)) = self.clock.unrepaired_global_frame(record) else {
                continue;
            };
            // The fill goes down to `record` from the first one above that reads.
            if unread == record
                || readable_record_above(&self.clock, record).is_none_or(|above| unread < above)
            {
                return Err(quil_types::error::QuilError::ExecutionUnavailable(format!(
                    "GLOBAL frame {frame} waits for the record of GLOBAL frame {unread}, which was \
                     fetched and stored and still does not read ({error}): {}; if it stops here \
                     again, restore this store from an archive that executed past the frame: {}",
                    quil_forest::storage_health::corruption_next_step(Some(
                        quil_forest::StoreRole::Master
                    )),
                    quil_forest::restore_keeps!()
                )));
            }
        }
        Ok(())
    }
}

/// Passes a regular spends on one hole before leaving it to retention.
const REGULAR_GAP_ATTEMPTS: u32 = 5;

/// The GLOBAL committee from the succession frame on, as parallel lists of
/// hex Falcon keys and peer ids: on mainnet the genesis committee less the
/// decommissioned archives, elsewhere none (empty lists).
pub(crate) fn global_committee_successor(
    network: u8,
    committee: &[String],
    peer_ids: &[String],
) -> (Vec<String>, Vec<String>) {
    if network != 0 {
        return (Vec::new(), Vec::new());
    }
    committee
        .iter()
        .zip(peer_ids)
        .filter(|(_, peer_id)| {
            !quil_config::DECOMMISSIONED_GENESIS_ARCHIVES.contains(&peer_id.as_str())
        })
        .map(|(key, peer_id)| (key.clone(), peer_id.clone()))
        .unzip()
}

/// A finalized GLOBAL frame's header: the canonical record, else a candidate
/// whose own finalization certificate verifies against its frame's committee
/// (`certified`). `None` when neither is stored; an error when that cannot be
/// told, because the record or the candidates do not read.
fn finalized_global_header(
    clock: &quil_store::RocksClockStore,
    certified: impl Fn(&quil_types::proto::global::GlobalFrameHeader) -> bool,
    frame_number: u64,
) -> quil_types::error::Result<Option<quil_types::proto::global::GlobalFrameHeader>> {
    use quil_types::store::ClockStore as _;
    let unread = match clock.get_global_frame_header(frame_number) {
        Ok(header) => return Ok(Some(header)),
        Err(quil_types::error::QuilError::NotFound(_)) => None,
        Err(error) => Some(error),
    };
    let candidate = clock
        .range_global_clock_frame_candidates(frame_number, frame_number, 8)?
        .into_iter()
        .filter_map(|frame| frame.header)
        .find(|header| header.frame_number == frame_number && certified(header));
    match (candidate, unread) {
        (None, Some(error)) => Err(error),
        (candidate, _) => Ok(candidate),
    }
}

/// How long the last frame of a GLOBAL committee's epoch, whose record does not
/// read, waits between two rounds of asking the other archives for it.
const LAST_FRAME_REFETCH: std::time::Duration = std::time::Duration::from_secs(60);

/// The duty of repairing that frame's record once its header is known.
const LAST_FRAME_REPAIR: &str =
    "repairing the record of the last GLOBAL frame before the committee succession (GLOBAL \
     consensus has its header and goes on; other archives are asked for the whole frame; if this \
     persists, check this node's disk and its connections to archives that keep that frame's \
     requests)";

/// The finalized last frame of a GLOBAL committee's epoch as this archive holds
/// it, its record fetched again from another archive where it does not read, or
/// not with the requests its header commits to:
/// no backfill looks for that one, since it links down only from a record
/// above, and there may be none. Its header is all that is waited for, so where
/// no archive serves its requests, pruned or damaged, or this store refuses the
/// copy, the header alone is taken, and [`Self::until_stored`] goes on with the
/// record.
#[derive(Clone)]
struct LastFrameOfEpoch {
    clock: Arc<quil_store::RocksClockStore>,
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    seed: Vec<u8>,
    frame_validate: quil_rpc::frame_sync::FrameValidator,
    /// The same check of a frame without its requests. The certificate signs
    /// the VDF's output alone; the VDF binds the rest of the header to it.
    header_validate: quil_rpc::frame_sync::FrameValidator,
    /// Whether a header's own finalization certificate verifies.
    certified: Arc<dyn Fn(&quil_types::proto::global::GlobalFrameHeader) -> bool + Send + Sync>,
    number: u64,
    /// When the other archives are asked next, and why the last round stored
    /// no copy.
    refetch_at: Option<tokio::time::Instant>,
    refetch_failed: Option<String>,
    /// The finalized frame while this store holds no record of it: whole where
    /// the store refused it, without its requests where no archive served them.
    unstored: Option<Arc<quil_types::proto::global::GlobalFrame>>,
}

/// [`LastFrameOfEpoch::until_read`], and a task of `spawner` for what is left
/// to repair of the record: GLOBAL consensus waits for the header alone.
async fn read_last_frame(
    mut last: LastFrameOfEpoch,
    spawner: &quil_lifecycle::DetachedSpawner<anyhow::Error>,
) -> Option<Option<quil_types::proto::global::GlobalFrameHeader>> {
    let cancel = spawner.token();
    let header = last.until_read(&cancel).await?;
    if header.is_some() {
        spawner.detach("last-global-frame-repair", async move {
            last.until_stored(&cancel).await;
            Ok(())
        });
    }
    Some(header)
}

impl LastFrameOfEpoch {
    /// Its header, `None` while it is not finalized here. Blocks: it reads the
    /// store and may verify certificates.
    fn header(
        &self,
    ) -> quil_types::error::Result<Option<quil_types::proto::global::GlobalFrameHeader>> {
        finalized_global_header(&self.clock, |header| (self.certified)(header), self.number)
            .or_else(|error| {
                let unstored = self.unstored.as_ref();
                unstored.map(|frame| frame.header.clone()).ok_or(error)
            })
            .map_err(|error| {
                let refetch = self.refetch_failed.as_deref().unwrap_or("under way");
                quil_types::error::QuilError::Store(format!(
                    "{error}; frame {} from another archive: {refetch}",
                    self.number
                ))
            })
    }

    /// [`Self::header`] once it reads, repaired if need be; `None` once
    /// cancelled.
    async fn until_read(
        &mut self,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Option<Option<quil_types::proto::global::GlobalFrameHeader>> {
        loop {
            let last = self.clone();
            let header = tokio::task::spawn_blocking(move || last.header())
                .await
                .unwrap_or_else(|error| {
                    Err(quil_types::error::QuilError::Store(format!(
                        "its read stopped: {error}"
                    )))
                });
            quil_engine::bounded_warn::note_retry(
                concat!(
                    "reading the last GLOBAL frame before the committee succession (GLOBAL \
                     consensus waits for it; it is fetched from another archive; if this \
                     persists, check this node's disk and its connections to other archives, or \
                     restore its store from a healthy archive: ",
                    quil_forest::restore_keeps!(),
                    ")"
                ),
                self.number,
                header.as_ref().err(),
            );
            if let Ok(header) = header {
                return Some(header);
            }
            let repaired = tokio::select! {
                _ = cancel.cancelled() => return None,
                repaired = self.refetch() => repaired,
            };
            if let (true, Some(reason)) = (repaired, &self.refetch_failed) {
                info!(
                    frame = self.number,
                    reason,
                    "read the last GLOBAL frame before the committee succession from another \
                     archive's header: no whole copy was served and stored, so this node's \
                     record of it stays unreadable until one is; retried in the background"
                );
            }
            if !repaired {
                tokio::select! {
                    _ = cancel.cancelled() => return None,
                    _ = tokio::time::sleep(STORE_RETRY_INTERVAL) => {}
                }
            }
        }
    }

    /// Repair the record until it reads or `cancel`: write the copy this store
    /// refused again, and where there is none ask the archives for one. Rounds
    /// that find none are logged here, refused writes by [`put_backfill_frame`].
    async fn until_stored(mut self, cancel: &tokio_util::sync::CancellationToken) {
        let mut wait = STORE_RETRY_INTERVAL;
        loop {
            let last = self.clone();
            let repair = move || {
                let unread = last.record_reads().err()?;
                (!last.store()).then(|| unread.to_string())
            };
            let unread = tokio::task::spawn_blocking(repair)
                .await
                .unwrap_or_else(|error| Some(format!("its read stopped: {error}")));
            let Some(unread) = unread else {
                quil_engine::bounded_warn::note_retry(LAST_FRAME_REPAIR, self.number, None::<&str>);
                return;
            };
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            wait = (wait * 2).min(LAST_FRAME_REFETCH);
            if self.refused_copy().is_none() {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = self.refetch() => {}
                }
                if let (None, Some(refetch)) = (self.refused_copy(), &self.refetch_failed) {
                    quil_engine::bounded_warn::note_retry(
                        LAST_FRAME_REPAIR,
                        self.number,
                        Some(&format!("{unread}; from another archive: {refetch}")),
                    );
                }
            }
        }
    }

    /// Why the record, with its requests, needs a repair: it does not read, or
    /// not with the requests its header commits to. One that is missing needs
    /// none: the backfill looks for it.
    fn record_reads(&self) -> quil_types::error::Result<()> {
        use quil_types::error::QuilError;
        let frame = match self.clock.get_global_frame(self.number) {
            Ok(frame) => frame,
            Err(QuilError::NotFound(_)) => return Ok(()),
            Err(error) => return Err(error),
        };
        let whole = self.keeps_header_alone()
            || frame.header.as_ref().is_some_and(|header| {
                quil_engine::frame_validator::global_frame_body_matches_requests_root(
                    header,
                    &frame.requests,
                )
            });
        whole.then_some(()).ok_or_else(|| {
            QuilError::Store("its stored requests are not those its header commits to".into())
        })
    }

    /// Whether this store keeps the header alone at that height: it strips
    /// requests there, or pruned them.
    fn keeps_header_alone(&self) -> bool {
        let kept_from = self.clock.global_requests_boundary();
        self.clock.strips_at(self.number)
            || matches!(kept_from, Ok(Some(from)) if self.number < from)
    }

    /// Store `frame`, the finalized one and whole, and say whether the record
    /// then holds it.
    fn put(&self, frame: &quil_types::proto::global::GlobalFrame) -> bool {
        store_whole_frame(&self.clock, BACKFILL_STORE, self.number, frame, || {
            self.record_reads().is_ok()
        })
    }

    /// The whole copy that this store refused.
    fn refused_copy(&self) -> Option<&quil_types::proto::global::GlobalFrame> {
        let unstored = self.unstored.as_deref();
        unstored.filter(|frame| !quil_store::lacks_its_requests(frame))
    }

    /// Write [`Self::refused_copy`] again, and say whether the store took it.
    fn store(&self) -> bool {
        let stored = self.refused_copy().is_some_and(|frame| self.put(frame));
        if stored {
            info!(
                frame = self.number,
                "stored the last GLOBAL frame before the committee succession, which this store \
                 had refused"
            );
        }
        stored
    }

    /// Ask the known archives for the frame, each once, if that is due, and
    /// store the first whole copy that is it. Where none is stored, a header
    /// that is it will do. Whether either was found.
    async fn refetch(&mut self) -> bool {
        let now = tokio::time::Instant::now();
        if self.refetch_at.is_some_and(|at| now < at) {
            return false;
        }
        let archives = self.pool.archives().await;
        if archives.is_empty() {
            self.refetch_failed = Some("no archive known yet".into());
            return false;
        }
        let asked = archives.len();
        let mut last = String::new();
        for addr in archives {
            match self.refetch_from(&addr).await {
                // A whole copy can be written again, a header cannot.
                Ok(Some(frame)) => {
                    if self.refused_copy().is_none() {
                        self.unstored = Some(Arc::new(frame));
                    }
                }
                Ok(None) => {
                    info!(
                        frame = self.number,
                        "replaced the damaged last GLOBAL frame before the committee \
                         succession with another archive's copy"
                    );
                    self.refetch_failed = None;
                    self.refetch_at = Some(tokio::time::Instant::now() + LAST_FRAME_REFETCH);
                    return true;
                }
                Err(error) => {
                    debug!(%addr, frame = self.number, error, "last frame of a GLOBAL epoch not refetched");
                    last = error;
                }
            }
        }
        self.refetch_at = Some(tokio::time::Instant::now() + LAST_FRAME_REFETCH);
        if self.unstored.is_some() {
            self.refetch_failed = Some(match self.refused_copy() {
                Some(_) => format!("asked {asked} archives, this store refused the copy of one"),
                None => format!("asked {asked} archives, none served it with its requests"),
            });
            return true;
        }
        self.refetch_failed = Some(format!("asked {asked} archives, the last: {last}"));
        false
    }

    /// Store the copy at `addr`, or return what of it is good but not stored:
    /// all of it where the store refuses it, else its header.
    async fn refetch_from(
        &self,
        addr: &str,
    ) -> std::result::Result<Option<quil_types::proto::global::GlobalFrame>, String> {
        let fetch = async {
            let mut client = quil_rpc::ArchiveClient::connect_mtls(addr, &self.seed)
                .await
                .map_err(|_| "it could not be reached")?;
            if let Ok(frame) = client.get_global_frame(self.number).await {
                return Ok(frame);
            }
            // One that pruned the requests refuses the frame, not its header.
            let header = client.get_global_frame_header_only(self.number).await;
            header.map_err(|_| "it does not serve the frame")
        };
        let frame = tokio::time::timeout(std::time::Duration::from_secs(30), fetch)
            .await
            .map_err(|_| "it did not answer in time")??;
        let last = self.clone();
        tokio::task::spawn_blocking(move || last.take_copy(frame))
            .await
            .unwrap_or_else(|error| Err(format!("the check of its frame stopped: {error}")))
    }

    /// [`Self::refetch_from`] once `frame` is fetched. A frame that fails its
    /// checks may still have the finalized one's header, which is told without
    /// the requests. Blocks: it verifies the frame's VDF and certificate.
    fn take_copy(
        &self,
        mut frame: quil_types::proto::global::GlobalFrame,
    ) -> std::result::Result<Option<quil_types::proto::global::GlobalFrame>, String> {
        if let Err(whole) = self.is_the_frame(&frame) {
            if frame.requests.is_empty() {
                return Err(whole.into());
            }
            frame.requests.clear();
            self.is_the_frame(&frame).map_err(|_| whole)?;
        }
        // A store that refuses it says so there. The frame is no less proven.
        let stored = !quil_store::lacks_its_requests(&frame) && self.put(&frame);
        Ok((!stored).then_some(frame))
    }

    /// Whether `frame` is the finalized one here, as [`canonical_hole_frame`]
    /// tells it, by its own certificate where no record above links to it. One
    /// without its requests is told by its header.
    fn is_the_frame(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> std::result::Result<(), &'static str> {
        let header = frame.header.as_ref().ok_or("its frame has no header")?;
        if header.frame_number != self.number {
            return Err("its frame is for another height");
        }
        let header_alone = quil_store::lacks_its_requests(frame);
        if !header_alone
            && !quil_engine::frame_validator::global_frame_body_matches_requests_root(
                header,
                &frame.requests,
            )
        {
            return Err("its requests are not those its header commits to");
        }
        let validate = match header_alone {
            true => &self.header_validate,
            false => &self.frame_validate,
        };
        if self.clock.get_global_frame(self.number + 1).is_ok() {
            return canonical_hole_frame(&self.clock, self.number, frame, validate);
        }
        if !(self.certified)(header) {
            return Err("its frame carries no valid finalization certificate");
        }
        if !validate(frame) {
            return Err("its frame failed validation");
        }
        Ok(())
    }
}

/// What, in the GLOBAL frames after `cursor` through `head`, changes this
/// archive's shard grid, or why that cannot be told: a frame that stages a
/// split or merge, a pending change that first becomes due there, or a frame
/// not stored. `None` when nothing does.
///
/// The grid and its pending changes are node-local, outside the GLOBAL
/// commitment, so frames skipped rather than executed leave them where they
/// were. QmQr15 served a grid one split behind the other archives for days
/// (issue #814).
fn grid_change_between(
    clock: &quil_store::RocksClockStore,
    shards: &dyn quil_types::store::ShardsStore,
    cursor: u64,
    head: u64,
) -> Option<GridChange> {
    use quil_types::proto::global::message_request::Request;
    if head <= cursor {
        return None;
    }
    let epoch_length = quil_types::consensus::epoch_length_frames();
    let pending = match shards.all_pending_shard_changes() {
        Ok(pending) => pending,
        Err(error) => {
            return Some(GridChange::unchecked(format!(
                "pending shard changes unreadable: {error}"
            )))
        }
    };
    if let Some(change) = pending.iter().find(|change| {
        let due = change.effective_epoch.saturating_mul(epoch_length);
        due > cursor && due <= head
    }) {
        let due = change.effective_epoch.saturating_mul(epoch_length);
        return Some(GridChange {
            at: Some(due),
            reason: format!(
                "the pending change of {} becomes due at frame {due}",
                hex::encode(&change.parent),
            ),
        });
    }
    for number in cursor + 1..=head {
        let Ok(frame) = clock.get_global_frame(number) else {
            return Some(GridChange::unchecked(format!(
                "frame {number} is not stored"
            )));
        };
        if quil_store::lacks_its_requests(&frame) {
            return Some(GridChange::unchecked(format!(
                "frame {number} is stored without its requests"
            )));
        }
        if frame
            .requests
            .iter()
            .flat_map(|bundle| bundle.requests.iter())
            .any(|request| {
                matches!(
                    request.request,
                    Some(Request::ShardSplit(_) | Request::ShardMerge(_))
                )
            })
        {
            return Some(GridChange {
                at: Some(number),
                reason: format!("frame {number} stages a shard split or merge"),
            });
        }
    }
    None
}

/// Holds an archive's GLOBAL execution while its prover tree is partly
/// pulled ([`quil_engine::frame_materializer::FrameMaterializer::prover_tree_unfinished`]):
/// a frame executed on it would leave a state no other archive has. A pull
/// that ends whole ends the hold, and every reconcile cycle pulls until one
/// does ([`prover_tree_pull`]).
struct TreeHold {
    clock: Arc<quil_store::RocksClockStore>,
    /// The frame that waits, and since when.
    waiting: Option<(u64, std::time::Instant)>,
    /// Every record above the cursor through this frame is stored.
    recorded: u64,
}

impl TreeHold {
    fn new(clock: Arc<quil_store::RocksClockStore>) -> Self {
        Self {
            clock,
            waiting: None,
            recorded: 0,
        }
    }

    /// Whether execution waits; logs when a wait starts, repeats and ends.
    fn holds(
        &mut self,
        m: &quil_engine::frame_materializer::FrameMaterializer,
    ) -> quil_types::error::Result<bool> {
        let cursor = m.last_materialized_frame();
        if !m.prover_tree_unfinished()? {
            if let Some((frame, since)) = self.waiting.take() {
                info!(
                    frame,
                    cursor,
                    waited_secs = since.elapsed().as_secs(),
                    "GLOBAL execution continues: the prover tree is whole again, and the next \
                     finalized header is checked against it"
                );
            }
            return Ok(false);
        }
        let first = self.waiting.is_none();
        let (frame, since) = *self
            .waiting
            .get_or_insert_with(|| (cursor + 1, std::time::Instant::now()));
        let due =
            quil_engine::bounded_warn::due("execution waits for a whole prover tree", &[], &[]);
        if first || due.is_some() {
            warn!(
                frame,
                attempts = due.unwrap_or(1),
                waited_secs = since.elapsed().as_secs(),
                phases_done = ?crate::forest_sync::prover_phases_done(),
                phases = 4,
                source = "archive peers",
                scope = "this node",
                action = "none while a pull completes within minutes; if this repeats, check that \
                          this node reaches other archives and receives GLOBAL frames; the state \
                          it pulls may be one leader's word that no archive serves whole: a \
                          finalized header, or more leaders declaring one state, replaces it; \
                          if neither comes, stop it and adopt the prover root of an archive that \
                          is whole at the same head with --adopt-prover-root",
                "GLOBAL execution waits: a prover tree pull runs or stopped partway, and no \
                 frame executes until a pull leaves the tree whole"
            );
        }
        Ok(true)
    }

    /// Store the finalized frames above the cursor while execution waits.
    /// With atomic finalization a frame is otherwise stored only with its own
    /// execution, and the pull that ends the hold is pinned by the header
    /// after the cursor's.
    fn store_records(
        &mut self,
        m: &quil_engine::frame_materializer::FrameMaterializer,
        store: impl Fn(u64) -> bool,
    ) {
        self.recorded = self.recorded.max(m.last_materialized_frame());
        for _ in 0..HELD_RECORDS_PER_PASS {
            let next = self.recorded + 1;
            if self.clock.get_global_frame_header(next).is_err() && !store(next) {
                return;
            }
            self.recorded = next;
        }
    }
}

/// Records [`TreeHold::store_records`] stores or finds in one pass.
const HELD_RECORDS_PER_PASS: usize = 256;

/// Why frames may not be skipped: a shard-grid change among them, or one that
/// cannot be checked for one.
#[derive(Debug, PartialEq, Eq)]
struct GridChange {
    /// The frame that changes the grid. No pull is adopted until it has
    /// executed. `None` where the check itself failed, which may pass.
    at: Option<u64>,
    reason: String,
}

impl GridChange {
    fn unchecked(reason: String) -> Self {
        Self { at: None, reason }
    }
}

/// Why a diverged archive's reconcile does not run this cycle.
#[derive(Debug, PartialEq, Eq)]
enum ReconcileRefusal {
    /// The state to adopt is of a frame above the stored head: `from..=to`
    /// are still to arrive, and the grid check needs them.
    Awaits { cursor: u64, from: u64, to: u64 },
    /// The state to pull is of `to`, below the cursor, and would not be
    /// adopted. The next GLOBAL frame commits the cursor's state and waits for
    /// its pull; while none finalizes, a refused proposal names that state.
    Behind { cursor: u64, to: u64 },
    /// Adopting `to` would skip a shard-grid change, or a frame that cannot
    /// be checked for one.
    GridChange {
        cursor: u64,
        to: u64,
        change: GridChange,
    },
}

impl ReconcileRefusal {
    fn log(&self) {
        match self {
            Self::Awaits { cursor, from, to } => {
                if let Some(attempts) = quil_engine::bounded_warn::due(
                    "reconcile: waits for frames not stored yet",
                    &[],
                    &[],
                ) {
                    warn!(
                        attempts,
                        cursor,
                        awaited_from = from,
                        awaited_to = to,
                        scope = "this node",
                        action = "none once these GLOBAL frames arrive; if this repeats, \
                                  check that this archive receives GLOBAL frames; if none \
                                  come, stop it and adopt the prover root of an archive \
                                  that is whole at the same head with --adopt-prover-root",
                        "reconcile: the state to adopt is of a GLOBAL frame not stored \
                         yet; the prover tree is not pulled until the awaited frames are \
                         stored and checked for shard-grid changes",
                    );
                }
            }
            Self::Behind { cursor, to } => {
                if let Some(attempts) = quil_engine::bounded_warn::due(
                    "reconcile: the committed state is below the cursor",
                    &[],
                    &[],
                ) {
                    warn!(
                        attempts,
                        cursor,
                        to,
                        scope = "this node",
                        action = "none once the next GLOBAL frame arrives; if this repeats, \
                                  check that this archive receives GLOBAL frames",
                        "reconcile: the latest GLOBAL header commits a state below the \
                         frames executed here; the prover tree is pulled when a later one, \
                         or a refused proposal held long enough, names the state to adopt",
                    );
                }
            }
            Self::GridChange { cursor, to, change } => tracing::error!(
                cursor,
                head = to,
                change = %change.reason,
                "archive prover root diverged, but reconciling would move execution past \
                 a shard-grid change it never executed; not reconciling — restore this \
                 archive's store from a healthy archive: {}",
                quil_forest::restore_keeps!()
            ),
        }
    }

    /// End the wait of `materializer`'s next frame for a pull that is refused
    /// for good. One refused for frames still to arrive, or to be checked, may
    /// yet run.
    fn end_futile_wait(
        &self,
        materializer: Option<&quil_engine::frame_materializer::FrameMaterializer>,
    ) {
        if let (Some(m), Self::GridChange { change, .. }) = (materializer, self) {
            if let Some(at) = change.at {
                m.end_refused_reconcile_wait(at, &change.reason);
            }
        }
    }
}

/// The state this cycle's pull is pinned to, captured once. With `reconciling`,
/// the materializer of a diverged archive, the frames its adoption would skip
/// are checked first ([`grid_change_between`]), through the frame that same
/// anchor adopts: the target and the stored head can both move during the
/// check, and what they move to is for the next cycle to check.
///
/// A partly pulled tree is of no frame, so its repair must reach the state of
/// the cursor or a later frame: the stored head's, else the cursor's own, which
/// skips no frame and so no shard-grid change, else a proposal's. A whole
/// tree's pull is noted: the state it is pinned to may be pulled again on the
/// same word if it stops partway.
async fn checked_pull_anchor(
    clock: &Arc<quil_store::RocksClockStore>,
    shards: Arc<dyn quil_types::store::ShardsStore>,
    fork_target: Option<ForkTarget>,
    reconciling: Option<&quil_engine::frame_materializer::FrameMaterializer>,
) -> Result<RegistrySyncAnchor, ReconcileRefusal> {
    let Some(m) = reconciling else {
        return Ok(RegistrySyncAnchor::capture(clock.as_ref(), fork_target));
    };
    let cursor = m.last_materialized_frame();
    if !m.prover_tree_unfinished().unwrap_or(true) {
        let anchor = RegistrySyncAnchor::capture(clock.as_ref(), fork_target);
        let anchor = grid_checked(clock, shards, cursor, anchor).await?;
        m.note_whole_tree_pull(anchor.synced.map(|frame| ForkTarget {
            root: anchor.root.clone(),
            frame,
        }));
        return Ok(anchor);
    }
    let mut refusal = ReconcileRefusal::Awaits {
        cursor,
        from: cursor + 1,
        to: cursor + 1,
    };
    let repairs = [
        Some(RegistrySyncAnchor::capture(clock.as_ref(), None)),
        RegistrySyncAnchor::of_state(clock, cursor),
        Some(RegistrySyncAnchor::capture(clock.as_ref(), fork_target)),
    ];
    for anchor in repairs.into_iter().flatten() {
        if anchor.synced.is_none_or(|synced| synced < cursor) {
            continue;
        }
        match grid_checked(clock, shards.clone(), cursor, anchor).await {
            Ok(anchor) => return Ok(anchor),
            Err(refused) => refusal = refused,
        }
    }
    Err(refusal)
}

/// `anchor`, unless adopting its frame from `cursor` would skip a shard-grid
/// change or a frame not stored yet.
async fn grid_checked(
    clock: &Arc<quil_store::RocksClockStore>,
    shards: Arc<dyn quil_types::store::ShardsStore>,
    cursor: u64,
    anchor: RegistrySyncAnchor,
) -> Result<RegistrySyncAnchor, ReconcileRefusal> {
    // With no frame to adopt, the cursor does not move and nothing is skipped.
    let Some(to) = anchor.synced else {
        return Ok(anchor);
    };
    if to < cursor {
        return Err(ReconcileRefusal::Behind { cursor, to });
    }
    let clock = clock.clone();
    tokio::task::spawn_blocking(move || {
        let stored = clock.get_latest_frame_number().unwrap_or(0);
        if let Some(change) = grid_change_between(&clock, shards.as_ref(), cursor, to.min(stored)) {
            return Err(ReconcileRefusal::GridChange { cursor, to, change });
        }
        let reached = stored.max(cursor);
        if to > reached {
            return Err(ReconcileRefusal::Awaits {
                cursor,
                from: reached + 1,
                to,
            });
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|error| {
        Err(ReconcileRefusal::GridChange {
            cursor,
            to,
            change: GridChange::unchecked(format!("grid check failed: {error}")),
        })
    })?;
    Ok(anchor)
}

/// What a cycle of the prover-tree pull does, before any grid check.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ProverTreePull {
    /// An archive whose prover root matches the network: nothing to pull.
    Healthy,
    /// GLOBAL execution holds this frame, at its epoch boundary pass, by its
    /// unfinished-execution marker or for a proof check: it executes, or its
    /// recovery runs, on the state here, which a pull would replace, so nothing
    /// is pulled. A recovery ends the hold at once if a pull wrote part of the
    /// tree since. The pull resumes at the first cycle after the hold ends.
    Held(u64),
    /// Pull, reconciling a mismatched prover root on an archive, or a tree
    /// that an earlier pull left partly written, toward `fork` where a
    /// declared state is due and no header is newer.
    Pull {
        mismatch_recovery: bool,
        fork: Option<DueForkTarget>,
    },
}

/// The pull of this cycle on a node whose materializer is `materializer`. A
/// refused proposal's state it chooses has had its turn, also where the pull is
/// refused later or no peer serves it.
fn prover_tree_pull(
    materializer: Option<&quil_engine::frame_materializer::FrameMaterializer>,
    archive_mode: bool,
) -> ProverTreePull {
    let now = std::time::Instant::now();
    let pull = prover_tree_pull_at(materializer, archive_mode, now);
    if let (
        Some(m),
        ProverTreePull::Pull {
            fork: Some(due), ..
        },
    ) = (materializer, &pull)
    {
        m.note_fork_pull(due, now);
    }
    pull
}

/// [`prover_tree_pull`] at `now`. A refused proposal's state still held back
/// is no mismatch: only a finalized header or a due state is one.
fn prover_tree_pull_at(
    materializer: Option<&quil_engine::frame_materializer::FrameMaterializer>,
    archive_mode: bool,
    now: std::time::Instant,
) -> ProverTreePull {
    let fork = materializer.and_then(|m| m.due_fork_target(now));
    // An unreadable listing counts as one: a pull of a whole tree changes
    // nothing, and a hold without a pull would never end.
    let mismatch_recovery = fork.is_some()
        || materializer.is_some_and(|m| {
            m.prover_root_mismatch_detected() || m.prover_tree_unfinished().unwrap_or(true)
        });
    if archive_mode && !mismatch_recovery {
        return ProverTreePull::Healthy;
    }
    match materializer.and_then(|m| m.execution_held_frame()) {
        Some(held) => ProverTreePull::Held(held),
        None => ProverTreePull::Pull {
            mismatch_recovery,
            fork,
        },
    }
}

/// Whether a frame finalized since `fork` was found due, so that `anchor` is
/// a header's state, and no header proves a mismatch to reconcile. Not on a
/// partly pulled tree, whose repair a header pins while `fork` is still due.
fn fork_settled(
    m: &quil_engine::frame_materializer::FrameMaterializer,
    fork: &DueForkTarget,
    anchor: &RegistrySyncAnchor,
) -> bool {
    anchor.root != fork.target.root
        && !m.prover_root_mismatch_detected()
        && !m.prover_tree_unfinished().unwrap_or(true)
}

/// Log the start of a pull toward `due`, a refused proposal's state, unless
/// `anchor` follows a header finalized since.
fn log_fork_pull(registry_sync: u64, due: &DueForkTarget, anchor: &RegistrySyncAnchor) {
    if anchor.root != due.target.root {
        return;
    }
    info!(
        registry_sync,
        frame = due.target.frame.saturating_add(1),
        age_secs = due.age.as_secs(),
        highest_finalized = due.finalized,
        declarers = due.declarers,
        root = hex::encode(&anchor.root),
        "pulling the prover root of a refused GLOBAL proposal: no GLOBAL frame \
         finalized at its number since it was first refused"
    );
}

/// One pull of the prover tree from `addr`, pinned to every root `anchor`
/// commits.
async fn pull_anchored(
    addr: &str,
    key: &[u8],
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    anchor: &RegistrySyncAnchor,
    record_view: bool,
    pace: Arc<quil_rpc::sync_pace::PeerPace>,
) -> quil_types::error::Result<Option<u64>> {
    crate::forest_sync::sync_prover_tree_paced(addr, key, crdt, anchor.pins(), record_view, pace)
        .await
}

/// Adopt the frame whose state a verified reconcile pinned to `anchor`
/// synced. A header commits the state before its own frame, and a proposal
/// declares its parent's, so every later frame, stored before the sync or
/// during it, is still to execute. With no such frame known nothing is
/// adopted, and the mismatch stays for a later cycle.
fn adopt_synced_state(
    m: &quil_engine::frame_materializer::FrameMaterializer,
    anchor: &RegistrySyncAnchor,
) {
    if let Some(head) = anchor.synced {
        return adopt_synced_head(m, head, anchor.pins());
    }
    if let Some(attempts) =
        quil_engine::bounded_warn::due("reconcile: the synced state names no frame", &[], &[])
    {
        warn!(
            attempts,
            cursor = m.last_materialized_frame(),
            scope = "this node",
            action = "none once a GLOBAL frame arrives; if this repeats, check \
                      that this archive receives GLOBAL frames",
            "reconcile: no stored GLOBAL header or proposal says which frame's \
             state was synced; no frame is adopted, and the next cycle \
             reconciles again",
        );
    }
}

/// Adopt `head`, the frame a verified prover-tree reconcile pinned to `pins`
/// synced to
/// ([`quil_engine::frame_materializer::FrameMaterializer::adopt_reconciled_head`]).
/// Refused, nothing is adopted and the mismatch stays, so a later cycle
/// reconciles again.
fn adopt_synced_head(
    m: &quil_engine::frame_materializer::FrameMaterializer,
    head: u64,
    pins: [&[u8]; 4],
) {
    use quil_engine::frame_materializer::ReconciledHead;
    let not_adopted = |cursor, reason| {
        if let Some(attempts) =
            quil_engine::bounded_warn::due("reconcile: the synced head is not adopted", &[], &[])
        {
            warn!(
                attempts,
                head,
                cursor,
                reason,
                scope = "this node",
                action = "none; a later cycle reconciles again",
                "reconcile: GLOBAL execution moved on during the pull; the synced head \
                 is not adopted",
            );
        }
    };
    match m.adopt_reconciled_head(head, pins) {
        Ok(ReconciledHead::Behind { cursor }) => {
            not_adopted(cursor, "a later frame executed before the adoption")
        }
        Ok(ReconciledHead::Replaced { cursor }) => {
            not_adopted(cursor, "the prover tree is no longer the synced one")
        }
        Ok(ReconciledHead::Held(held)) => {
            if let Some(attempts) = quil_engine::bounded_warn::due(
                "reconcile: GLOBAL execution holds a frame",
                &[],
                &[],
            ) {
                warn!(
                    attempts,
                    held,
                    head,
                    scope = "this node",
                    action = "none while the held frame's retries or its proof \
                              check's wait are logged; else see its recovery error",
                    "reconcile: GLOBAL execution holds a frame; the synced \
                     head is not adopted until the hold ends, and the \
                     next cycle reconciles again",
                );
            }
        }
        Ok(ReconciledHead::Adopted { from: cursor, to }) => {
            m.set_prover_root_synced(true, head);
            // The synced prover shard may hold split or merge requests whose
            // pending records this node never wrote: scan at the next frame.
            quil_execution::global_intrinsic::intrinsic::request_pending_repair();
            if to > cursor {
                // The skipped frames' local records (shard grid, pending
                // splits and merges) are never written here.
                warn!(
                    from = cursor,
                    to,
                    skipped_from = cursor + 1,
                    skipped_to = to,
                    skipped_frames = to - cursor,
                    "reconcile: advanced materialized \
                     cursor to the synced prover head \
                     (breaks the shard-ahead-of-cursor \
                     epoch-skew replay loop); frames \
                     skipped_from..=skipped_to are not \
                     executed here, so splits and merges \
                     proposed in them are never recorded \
                     in this node's local shard grid, and \
                     flips due in them apply here late or \
                     not at all. The grid repair scans at \
                     the next frame and may restore some \
                     committee-governed ones; compare \
                     digest and quil_digest in the `local \
                     shard grid` line with other archives",
                );
                // Its own headers have yet to move their shards, which the
                // worker does; with no later frame nothing else wakes it.
                m.enqueue_catchup(Default::default(), to);
            }
        }
        Err(e) => {
            if let Some(attempts) =
                quil_engine::bounded_warn::due("reconcile: cursor advance failed", &[], &[])
            {
                warn!(
                    attempts,
                    error = %e,
                    cursor = head,
                    "reconcile: cursor advance failed",
                );
            }
        }
    }
}

/// Execution has not moved since the last check while the canonical head is
/// ahead of it: something below the head is missing. A chain that is simply
/// idle, or execution that is keeping up, is not a stall.
fn execution_stalled_behind(previous: u64, executed: u64, canonical: u64) -> bool {
    executed == previous && canonical > executed
}

/// [`archive_header_is_valid`], the requests the header commits to present
/// and, from the GLOBAL sync authentication frame on
/// ([`quil_types::consensus::global_sync_authenticated_at`]), a request body
/// that hashes to the header's `requests_root`: the check for every
/// archive-sourced frame this node stores whole or executes (the poller,
/// record and hole backfill, the state jump). Archives serve only whole
/// frames, so a frame of the finalized chain passes.
fn archive_frame_is_valid(
    frame: &quil_types::proto::global::GlobalFrame,
    genesis_prover_addrs: &std::collections::HashSet<Vec<u8>>,
    frame_validator: &quil_engine::frame_validator::GlobalFrameVerifier,
) -> bool {
    if !archive_header_is_valid(frame, genesis_prover_addrs, frame_validator) {
        return false;
    }
    if quil_store::lacks_its_requests(frame) {
        let reason = "archive frame: came without the requests its header commits to";
        if let Some(attempts) = quil_engine::bounded_warn::due(reason, &[], &[]) {
            warn!(
                attempts,
                frame = frame.header.as_ref().map_or(0, |h| h.frame_number),
                scope = "the archive that served it",
                until = "an archive serves the whole frame",
                "{reason}; refused"
            );
        }
        return false;
    }
    if quil_engine::frame_validator::archive_global_body_authenticated(frame) {
        return true;
    }
    debug!(
        frame = frame.header.as_ref().map_or(0, |h| h.frame_number),
        "archive frame: request body does not match its requests_root — dropping"
    );
    false
}

/// Genesis-prover allowlist + VDF/BLS gate for an archive-sourced global
/// frame header. This is the SAME check the gossip `GLOBAL_FRAME` handler
/// runs (`message_loop.rs`): the frame's `prover` must be a known genesis
/// prover AND the VDF proof + signature must verify (from the sync
/// authentication frame on, a signature only as a committee certificate).
/// It does not look at the body, so it also serves header-only reads.
/// Returns `true` to accept, `false` to drop. VDF verification is
/// panic-contained because the classgroup code can panic on malformed output.
fn archive_header_is_valid(
    frame: &quil_types::proto::global::GlobalFrame,
    genesis_prover_addrs: &std::collections::HashSet<Vec<u8>>,
    frame_validator: &quil_engine::frame_validator::GlobalFrameVerifier,
) -> bool {
    let Some(h) = frame.header.as_ref() else {
        debug!("archive frame validation: frame has no header — dropping");
        return false;
    };
    let frame_num = h.frame_number;
    // 1. Genesis-prover allowlist (frame header `prover` is the 32-byte address).
    // Common + benign on startup: the frame poller backfills over LEGACY
    // pre-migration frames whose producer isn't a genesis archive. Log at debug
    // so it isn't noisy; the gossip path (`message_loop.rs`) keeps `warn` since
    // an unsolicited non-genesis frame there is a possible attacker.
    if !genesis_prover_addrs.contains(&h.prover) {
        debug!(
            frame = frame_num,
            prover = %hex::encode(&h.prover),
            "archive frame: non-genesis prover, dropping (expected for legacy pre-migration frames)"
        );
        return false;
    }
    // 2. VDF proof + BLS signature (panic-contained like the gossip path).
    let validate_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        frame_validator.validate(frame)
    }));
    match validate_result {
        Ok(Ok(true)) => true,
        Ok(Ok(false)) => {
            debug!(
                frame = frame_num,
                "archive frame rejected by validator — dropping"
            );
            false
        }
        Ok(Err(e)) => {
            debug!(frame = frame_num, error = %e, "archive frame VDF validation error — dropping");
            false
        }
        Err(_) => {
            debug!(
                frame = frame_num,
                "archive frame VDF validation PANIC — dropping"
            );
            false
        }
    }
}

/// The GLOBAL frame verifier (VDF, signatures, and the finalization
/// certificate against the fixed global committee and its successor) every
/// archive-sourced GLOBAL frame is checked with. Without a committee the
/// certificate check is skipped (legacy configs).
pub(crate) fn global_frame_verifier(
    frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
    network: u8,
    committee: &[String],
    peer_ids: &[String],
) -> Arc<quil_engine::frame_validator::GlobalFrameVerifier> {
    let decode = |keys: &[String]| -> Vec<Vec<u8>> {
        keys.iter().filter_map(|s| hex::decode(s).ok()).collect()
    };
    let (successor, _) = global_committee_successor(network, committee, peer_ids);
    Arc::new(
        quil_engine::frame_validator::GlobalFrameVerifier::with_bls(
            frame_prover,
            Arc::new(quil_crypto::FalconKeyConstructor)
                as Arc<dyn quil_types::crypto::BlsConstructor>,
        )
        .with_global_committee(decode(committee))
        .with_global_committee_successor(decode(&successor)),
    )
}

/// The check an archive's head header must pass before it sets a join's
/// frame: the header check every archive header passes (the genesis-prover
/// allowlist, VDF and signature, [`archive_header_is_valid`]) and a
/// certificate of its own ([`frame_self_certified`]). The VDF alone proves
/// nothing: its difficulty is the header's own, so anyone can build a valid
/// one for any frame number.
pub(crate) fn join_header_check(
    genesis_prover_addrs: std::collections::HashSet<Vec<u8>>,
    frame_verifier: Arc<quil_engine::frame_validator::GlobalFrameVerifier>,
) -> quil_rpc::frame_sync::FrameValidator {
    Arc::new(move |frame: &quil_types::proto::global::GlobalFrame| {
        archive_header_is_valid(frame, &genesis_prover_addrs, &frame_verifier)
            && frame_self_certified(frame, &frame_verifier)
    })
}

/// Leaves and joins the GLOBAL frame topic. The seats' certificate shares are
/// measured from whole frames, so only while this node is on it.
fn global_frame_topic(p2p: quil_p2p::node::P2PHandle) -> quil_rpc::header_follow::TopicSwitch {
    const GLOBAL_FRAME: &[u8] = &[0x00, 0x00];
    Arc::new(move |join| {
        let p2p = p2p.clone();
        Box::pin(async move {
            if join {
                p2p.subscribe(GLOBAL_FRAME.to_vec()).await;
            } else {
                p2p.unsubscribe(GLOBAL_FRAME.to_vec()).await;
            }
            super::seat_certificates::measure(join);
        })
    })
}

/// Whether a VALIDATED global frame carries a certificate of its own: a
/// commonware finalization certificate that verifies against the committee, or,
/// below the GLOBAL sync authentication frame only, a legacy aggregate
/// signature (which `archive_frame_is_valid` verified against the key the
/// frame carries, so from that frame on it certifies nothing).
/// Genesis carries none. Anything else passed validation on its publicly
/// computable VDF and allowlisted prover alone, which a proposal from a view
/// that was then nullified also does; it is on the finalized chain only if a
/// certified frame links down to it.
pub(crate) fn frame_self_certified(
    frame: &quil_types::proto::global::GlobalFrame,
    frame_validator: &quil_engine::frame_validator::GlobalFrameVerifier,
) -> bool {
    let Some(header) = frame.header.as_ref() else {
        return false;
    };
    if header.frame_number == 0 {
        return true;
    }
    if quil_types::consensus::global_sync_authenticated_at(header.frame_number) {
        return frame_validator.verify_global_finalization_cert(header);
    }
    let Some(signature) = header.public_key_signature_bls48581.as_ref() else {
        return false;
    };
    if quil_cw_consensus::app_cert::unwrap_cert_from_header(&signature.signature).is_some() {
        // Without the committee no certificate can be checked; such a node
        // keeps its earlier behavior rather than holding every frame.
        return !frame_validator.knows_global_committee()
            || frame_validator.verify_global_finalization_cert(header);
    }
    !signature.signature.is_empty()
        && signature
            .public_key
            .as_ref()
            .is_some_and(|key| !key.key_value.is_empty())
}

/// Reconstruct a `GlobalProposal` for frame `n` from the LOCAL clock store,
/// mirroring `ClockStoreFrameLookup::get_global_proposal` (grpc.rs): state +
/// parent QC (from the parent frame's cert) + prior-rank TC + proposer vote,
/// all best-effort from what's persisted. `Err` when the frame isn't present.
/// Load the frame at `n`, falling back to an uncommitted candidate — the TIP or
/// ANY intermediate frame between the committed head and the newest QC — when
/// there is no committed frame at `n`.
///
/// This is the crux of surviving a coordinated halt AND a restart during one.
/// When the committee stalls, the frames above the committed head are
/// *uncommitted candidates*: produced (into `clock_global_frame_candidate_key(n,
/// selector)`) and CERTIFIED (a QC formed) but never finalized. Jolteon holds
/// those certified states only in the in-memory forks tree — a restart loses
/// them, re-seeding the forks tree at the committed head. To rebuild the chain,
/// every uncommitted frame `[committed_head+1 .. newest_qc]` must be loadable,
/// not just the tip. Both the serve path (`get_global_proposal`) and the local
/// replay path read only the committed index, so without this a restart-during-
/// halt permanently wedges: the leader's newest-QC parent state is gone, it
/// skips forever, and no manual-free recovery exists.
///
/// `on_qc_observed` persists EVERY observed QC per-rank, so each uncommitted
/// frame's `(frame_number, selector)` is recoverable from the stored QC chain.
/// We scan ranks `[committed_head_rank+1 .. newest_qc.rank]` for the QC naming
/// frame `n` and load that candidate. The gap is tiny (a handful of ranks), so
/// the scan is cheap. The candidate is finalized normally later by the real
/// 2-chain built on top of it — never blessed as final on its own QC.
pub(crate) fn load_committed_or_tip_candidate(
    clock_store: &dyn quil_types::store::ClockStore,
    n: u64,
) -> Result<quil_types::proto::global::GlobalFrame, String> {
    if let Ok(f) = clock_store.get_global_clock_frame(n) {
        return Ok(f);
    }
    // Not committed — resolve the uncommitted candidate via the stored QC chain.
    let newest = clock_store
        .get_latest_quorum_certificate(&[])
        .map_err(|e| format!("no committed frame at {n} and no latest QC: {e}"))?;
    if n > newest.frame_number {
        return Err(format!(
            "frame {n} is above the newest QC frame {} — nothing to load",
            newest.frame_number
        ));
    }
    // Fast path: the tip candidate is named directly by the latest QC.
    if newest.frame_number == n {
        return clock_store
            .get_global_clock_frame_candidate(n, &newest.selector)
            .map_err(|e| e.to_string());
    }
    // Intermediate candidate: scan the per-rank QC chain from the committed
    // head up to the newest QC for the one certifying frame `n`.
    let committed_rank = clock_store
        .get_latest_global_clock_frame()
        .ok()
        .and_then(|f| f.header.as_ref().map(|h| h.rank))
        .unwrap_or(0);
    for rank in (committed_rank.saturating_add(1))..=newest.rank {
        if let Ok(qc) = clock_store.get_quorum_certificate(&[], rank) {
            if qc.frame_number == n {
                return clock_store
                    .get_global_clock_frame_candidate(n, &qc.selector)
                    .map_err(|e| e.to_string());
            }
        }
    }
    Err(format!(
        "no committed frame at {n} and no certified candidate found in the QC chain \
         (committed_rank={committed_rank}, newest_qc_rank={}, newest_qc_frame={})",
        newest.rank, newest.frame_number
    ))
}

pub(crate) fn reconstruct_local_proposal(
    clock_store: &dyn quil_types::store::ClockStore,
    n: u64,
) -> Result<quil_types::proto::global::GlobalProposal, String> {
    let frame = load_committed_or_tip_candidate(clock_store, n)?;
    if n == 0 {
        return Ok(quil_types::proto::global::GlobalProposal {
            state: Some(frame),
            parent_quorum_certificate: None,
            prior_rank_timeout_certificate: None,
            vote: None,
        });
    }
    let header = frame.header.as_ref().ok_or("frame missing header")?;
    let rank = header.rank;
    let selector = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
        .map(|h| h.to_vec())
        .map_err(|e| format!("frame identity: {e}"))?;
    let vote = clock_store.get_proposal_vote(&[], rank, &selector).ok();
    let prior_rank_timeout_certificate = clock_store
        .get_timeout_certificate(&[], rank.saturating_sub(1))
        .ok();
    let parent = clock_store
        .get_global_clock_frame(n - 1)
        .map_err(|e| e.to_string())?;
    let parent_rank = parent.header.as_ref().map(|h| h.rank).unwrap_or(0);
    let parent_quorum_certificate = clock_store.get_quorum_certificate(&[], parent_rank).ok();
    Ok(quil_types::proto::global::GlobalProposal {
        state: Some(frame),
        parent_quorum_certificate,
        prior_rank_timeout_certificate,
        vote,
    })
}

/// Records newly stored and heights still missing after a backfill call.
/// An already-complete range has zero in both fields.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct BackfillOutcome {
    filled: u64,
    unresolved: u64,
}

/// Record-only frame backfill for the restart "hole" `[lo, hi]`.
///
/// On restart the forks tree re-seeds at the latest-QC frame N and
/// finalizes *forward* from there — it never re-finalizes ranks below N.
/// If finalization had lagged the persisted canonical head H before the
/// restart, frame RECORDS `[H+1, N-1]` are absent from the clock store,
/// and the archive poller can't recover them: it forward-fills from the
/// MAX stored frame (which consensus pushes up to ~N), so the sub-max gap
/// is never scanned. This task fills exactly that gap.
///
/// "Record-only" is load-bearing: we fetch each missing frame from a peer
/// archive and write ONLY the clock-store record (`put_global_frame`). We
/// deliberately do NOT run the frame through `on_frame` /
/// `process_global_frame` — that path re-applies the frame's message
/// bundles to the execution engines, double-spending/-crediting state that
/// was already materialized before the restart. This restores the archive's
/// ability to SERVE those heights; CRDT state convergence is a separate
/// concern (handled by materialization on the consensus path / hypersync),
/// not this task.
///
/// Best-effort: stop after trying the known endpoints and report unresolved
/// records without inferring whether peers retain them or validation failed.
#[allow(clippy::too_many_arguments)]
async fn run_record_only_backfill(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    clock_store: Arc<quil_store::RocksClockStore>,
    frame_validate: quil_rpc::frame_sync::FrameValidator,
    anchor: Option<quil_types::proto::global::GlobalFrame>,
    seed: Vec<u8>,
    lo: u64,
    hi: u64,
    cancel: tokio_util::sync::CancellationToken,
) -> BackfillOutcome {
    if lo > hi {
        return BackfillOutcome::default();
    }
    info!(lo, hi, "record-only frame-record backfill started");

    // FIRST resort — promote LOCAL candidate frames along the ancestor chain.
    // The hole [lo, hi] is exactly the ancestor chain of the re-seed frame
    // (`anchor`, frame hi+1). Every frame on that chain is an ancestor of a
    // frame the node re-seeds from and finalizes forward, so it is committed
    // and safe to write as a canonical record. Consensus persisted these as
    // candidates via `on_incorporated` (keyed by (frame_number,
    // Poseidon(output))), and each frame's `parent_selector` IS its parent's
    // candidate identity — so we can walk the chain locally with no peer.
    //
    // This is the case that peer-fetch cannot handle: when archives restart
    // together they share the same record hole, so NO peer can serve it — but
    // each one holds the missing frames locally as candidates. Walk first, then
    // fall back to peers only for whatever isn't present locally.
    let mut promoted_local = 0u64;
    if let Some(anchor) = anchor {
        let (clock, validate) = (clock_store.clone(), frame_validate.clone());
        let cancel = cancel.clone();
        promoted_local = quil_engine::off_runtime::on_blocking_thread(move || {
            promote_local_candidates(&clock, &validate, anchor, lo, hi, &cancel)
        })
        .await;
        if promoted_local > 0 {
            info!(
                promoted_local,
                lo, hi, "record-only backfill: promoted local candidate frames (ancestor chain)",
            );
        }
    }
    // Which heights are actually missing? (Consensus may have already
    // persisted some of the range forward.) Uses the inherent
    // `get_global_frame` point lookup on the concrete clock store.
    // Highest first: a peer frame is accepted only as the parent of the
    // canonical record above it (`canonical_hole_frame`), so each accepted
    // frame is the link for the one below.
    let clock = clock_store.clone();
    let mut remaining: Vec<u64> = quil_engine::off_runtime::on_blocking_thread(move || {
        (lo..=hi)
            .rev()
            .filter(|&n| !record_filled(&clock, n))
            .collect()
    })
    .await;
    if remaining.is_empty() {
        info!(lo, hi, "record-only backfill: no holes, nothing to do");
        return BackfillOutcome {
            filled: promoted_local,
            unresolved: 0,
        };
    }
    let initial = remaining.len();
    info!(
        holes = initial,
        lo, hi, "record-only backfill: filling missing frame records"
    );

    let endpoints = pool.archives().await;
    if endpoints.is_empty() {
        info!(
            holes = initial,
            lo,
            hi,
            "record-only backfill: no archive known yet; the next backfill pass retries \
             (no action needed: a node that still knows none when its shard info is due for a \
             refresh, 60 frames after the last at most, warns 'shard info refresh failed' a \
             minute later)"
        );
        return BackfillOutcome {
            filled: promoted_local,
            unresolved: initial as u64,
        };
    }
    // One pass per known endpoint, plus a little slack; we rotate through
    // `endpoints` so each round prefers a different archive.
    let max_rounds = endpoints.len() + 2;
    let mut filled = 0u64;
    let (mut invalid, mut unavailable, mut timed_out) = (0usize, 0usize, 0usize);
    let (mut store_failed, mut connect_failed) = (0usize, 0usize);
    for round in 0..max_rounds {
        if remaining.is_empty() || cancel.is_cancelled() {
            break;
        }
        let addr = endpoints[round % endpoints.len()].clone();
        let mut client = match quil_rpc::ArchiveClient::connect_mtls(&addr, &seed).await {
            Ok(c) => c,
            Err(e) => {
                debug!(%addr, error = %e, "record-only backfill: connect failed, rotating");
                connect_failed += 1;
                continue;
            }
        };
        let mut still: Vec<u64> = Vec::new();
        for n in std::mem::take(&mut remaining) {
            // Without the record above it or its own header, nothing yet says
            // which frame is canonical here; a later round retries once that
            // record is in.
            let clock = clock_store.clone();
            if cancel.is_cancelled()
                || !quil_engine::off_runtime::on_blocking_thread(move || {
                    clock.get_global_frame(n + 1).is_ok() || held_without_requests(&clock, n)
                })
                .await
            {
                still.push(n);
                continue;
            }
            match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                client.get_global_frame(n),
            )
            .await
            {
                Ok(Ok(frame)) => {
                    // Gate BEFORE persist. Execution side effects are already
                    // skipped by design (record-only). Re-queue so another
                    // endpoint may still serve the canonical record for `n`.
                    let (clock, validate) = (clock_store.clone(), frame_validate.clone());
                    let stored = quil_engine::off_runtime::on_blocking_thread(move || {
                        canonical_hole_frame(&clock, n, &frame, &validate)?;
                        // RECORD-ONLY: store the clock-store record, never the
                        // execution side effects.
                        Ok::<_, &'static str>(store_whole_frame(
                            &clock,
                            BACKFILL_STORE,
                            n,
                            &frame,
                            || record_filled(&clock, n),
                        ))
                    })
                    .await;
                    match stored {
                        Ok(true) => filled += 1,
                        Ok(false) => {
                            store_failed += 1;
                            still.push(n);
                        }
                        Err(reason) => {
                            debug!(%addr, frame = n, reason, "record-only backfill: frame rejected — skipping");
                            invalid += 1;
                            still.push(n);
                        }
                    }
                }
                Ok(Err(e)) => {
                    // This endpoint lacks it; retry on another next round.
                    debug!(%addr, frame = n, error = %e, "record-only backfill: frame unavailable");
                    unavailable += 1;
                    still.push(n);
                }
                Err(_) => {
                    debug!(%addr, frame = n, "record-only backfill: fetch timeout");
                    timed_out += 1;
                    still.push(n);
                }
            }
        }
        remaining = still;
    }
    if remaining.is_empty() {
        info!(
            filled,
            attempted = initial,
            "record-only frame-record backfill complete"
        );
    } else {
        warn!(
            filled,
            attempted = initial,
            unresolved = remaining.len(),
            invalid,
            unavailable,
            timed_out,
            store_failed,
            connect_failed,
            lo,
            hi,
            "record-only backfill could not fill every height this pass"
        );
    }
    BackfillOutcome {
        filled: promoted_local + filled,
        unresolved: remaining.len() as u64,
    }
}

/// Stores as records the candidates this node holds of the chain below
/// `cur`, down to `lo`, and returns how many: up to a chunk of them, each
/// with its VDF to verify. Blocks.
fn promote_local_candidates(
    clock_store: &quil_store::RocksClockStore,
    frame_validate: &quil_rpc::frame_sync::FrameValidator,
    mut cur: quil_types::proto::global::GlobalFrame,
    lo: u64,
    hi: u64,
    cancel: &tokio_util::sync::CancellationToken,
) -> u64 {
    let mut promoted = 0u64;
    while !cancel.is_cancelled() {
        let Some(h) = cur.header.as_ref() else { break };
        let fnum = h.frame_number;
        // Stop once we reach the bottom of the hole; `lo-1` (== canonical
        // head) is already present, so there is nothing below to promote.
        if fnum == 0 || fnum <= lo {
            break;
        }
        let parent_num = fnum - 1;
        let parent_sel = h.parent_selector.clone();
        if parent_sel.is_empty() {
            break;
        }
        // Candidate keyed by (frame_number, identity == Poseidon(output));
        // `parent_selector` is exactly that identity for the parent. Falls
        // back to the canonical record if the candidate key is absent.
        let parent = match quil_types::store::ClockStore::get_global_clock_frame_candidate(
            clock_store,
            parent_num,
            &parent_sel,
        ) {
            Ok(f) => f,
            // Chain broken locally (neither candidate nor record present);
            // we can't derive deeper parents without it — let the peer loop
            // below recover the remaining heights.
            Err(_) => break,
        };
        // The candidate lookup can fall back to a canonical record.
        // Check the returned link and never descend through an invalid
        // or unpersisted parent. Peers can still repair the suffix.
        let Some(header) = parent.header.as_ref() else {
            break;
        };
        if header.frame_number != parent_num || !matches_parent_selector(header, &parent_sel) {
            warn!(
                frame = parent_num,
                "record-only backfill: local parent link mismatch"
            );
            break;
        }
        // The record it can fall back to may lack its requests or hold
        // others: a peer has those.
        if parent_num <= hi
            && !record_filled(clock_store, parent_num)
            && !lacks_committed_requests(&parent)
        {
            if !frame_validate(&parent) {
                warn!(
                    frame = parent_num,
                    "record-only backfill: local candidate failed validation"
                );
                break;
            }
            if !store_whole_frame(clock_store, BACKFILL_PROMOTE, parent_num, &parent, || {
                record_filled(clock_store, parent_num)
            }) {
                break;
            }
            promoted += 1;
        }
        cur = parent;
    }
    promoted
}

/// Whether `frame`, served by a peer for height `n` of a record hole, is the
/// canonical frame there. Validity alone (the genesis-prover allowlist and
/// signatures, the check the gossip handler runs) does not decide it: a frame
/// proposed in a view that was then nullified is valid too. Its identity must
/// also be the parent selector of the canonical record at `n + 1`, the link
/// the finalized chain carries down from above the hole. At the head, which
/// has no record above it, the header held at `n` without its requests names
/// it instead. The body that completes a header held alone must be the one it
/// commits to, at every height.
fn canonical_hole_frame(
    clock_store: &quil_store::RocksClockStore,
    n: u64,
    frame: &quil_types::proto::global::GlobalFrame,
    frame_validate: &quil_rpc::frame_sync::FrameValidator,
) -> std::result::Result<(), &'static str> {
    let header = frame.header.as_ref().ok_or("frame has no header")?;
    if header.frame_number != n {
        return Err("frame is for another height");
    }
    let held = clock_store
        .get_global_frame(n)
        .ok()
        .filter(lacks_committed_requests);
    if let Ok(above) = clock_store.get_global_frame(n + 1) {
        let expected = above.header.map(|h| h.parent_selector).unwrap_or_default();
        if !matches_parent_selector(header, &expected) {
            return Err("not the parent of the canonical record above it");
        }
    } else {
        let named = held.as_ref().and_then(|frame| frame.header.as_ref());
        let held = named.ok_or("no canonical record above it")?;
        if held.output != header.output || held.requests_root != header.requests_root {
            return Err("not the frame whose header is held");
        }
    }
    if held.as_ref().is_some_and(quil_store::lacks_its_requests)
        && !quil_engine::frame_validator::global_frame_body_matches_requests_root(
            header,
            &frame.requests,
        )
    {
        return Err("its requests are not those its header commits to");
    }
    if !frame_validate(frame) {
        return Err("frame failed validation");
    }
    Ok(())
}

fn matches_parent_selector(
    header: &quil_types::proto::global::GlobalFrameHeader,
    expected: &[u8],
) -> bool {
    quil_crypto::poseidon::hash_bytes_to_32(&header.output)
        .is_ok_and(|identity| identity.as_slice() == expected)
}

/// Lowest frame a gap-scan descent may attempt on `network`.
///
/// Genesis is the obvious floor: nothing below it ever existed. On MAINNET the
/// real floor is higher. Frames at or below the 2.1.0 flag day
/// (`GLOBAL_FLAG_DAY_LAST_LEGACY_FRAME`, the pre-migration head the chain
/// rewound to) were produced by pre-migration provers, so step 1 of
/// [`archive_frame_is_valid`] — the genesis-prover allowlist — rejects every one
/// of them. Its own comment says so: "expected for legacy pre-migration frames".
/// An archive serves those records perfectly well; this node fetches them and
/// then drops them. Descending there is therefore guaranteed-unfillable work,
/// not a transient peer failure, and it is what a non-archive's depth cap aims
/// at once the descent reaches the boundary.
///
/// The flag day is a MAINNET history artefact — other networks never rewound and
/// must not inherit the constant, or their backfill would be floored above every
/// frame they have.
fn gap_backfill_floor(network: u32) -> u64 {
    let genesis = quil_engine::genesis::expected_genesis_frame_number(network);
    if network == 0 {
        genesis.max(quil_crypto::GLOBAL_FLAG_DAY_LAST_LEGACY_FRAME + 1)
    } else {
        genesis
    }
}

/// The sub-range of `[gap_lo, hi]` a pass will actually attempt: clamped UP to
/// `floor_frame`, then bounded by the depth cap measured DOWN from the gap top.
/// `None` when the whole gap lies below the floor.
///
/// The order is load-bearing. Clamping first and capping second keeps the cap
/// from re-admitting heights the floor just excluded; capping first would put
/// `lo` below the floor whenever the cap is deeper than the distance from the
/// gap top down to it.
fn clamped_backfill_range(
    gap_lo: u64,
    hi: u64,
    floor_frame: u64,
    max_backfill_depth: Option<u64>,
) -> Option<(u64, u64)> {
    if gap_lo > hi || hi < floor_frame || max_backfill_depth == Some(0) {
        return None;
    }
    let mut lo = gap_lo.max(floor_frame);
    if let Some(depth) = max_backfill_depth {
        lo = lo.max(hi.saturating_sub(depth.saturating_sub(1)));
    }
    Some((lo, hi))
}

/// Heights this pass intends to fetch, once every gap is clamped.
///
/// The raw hole size is NOT the objective and must not be reported as if it
/// were. On a bootstrapped mainnet node it counts the 244,199 fictional
/// sub-genesis heights, and on a non-archive it counts the legacy range beneath
/// the flag day — so the headline number can sit in the hundreds of thousands
/// while the descent intends a few thousand, or none at all. Logged alone it
/// reads as a stall that never moves, which is exactly how it was read in the
/// field.
fn intended_backfill_count(
    gaps: &[(u64, u64)],
    floor_frame: u64,
    max_backfill_depth: Option<u64>,
) -> u64 {
    gaps.iter()
        .filter_map(|&(lo, hi)| clamped_backfill_range(lo, hi, floor_frame, max_backfill_depth))
        .map(|(lo, hi)| hi - lo + 1)
        .sum()
}

/// Widest inclusive range handed to a single [`run_record_only_backfill`]
/// call. That function materializes `(lo..=hi)` into a `Vec<u64>` (one store
/// lookup per height) and then fetches whatever is left one serial RPC at a
/// time, so an unsplit range is unbounded work with an unbounded allocation in
/// front of it. Small holes — the restart-leftover case — fit in one chunk and
/// are unaffected; the bound exists for the floor gap, which on a node that
/// state-jumped near head spans the entire chain beneath the jump target.
const MAX_BACKFILL_CHUNK: u64 = 512;

/// Split an inclusive gap into chunks of at most [`MAX_BACKFILL_CHUNK`]
/// frames, ordered HIGH to LOW.
///
/// The order is not cosmetic. [`run_record_only_backfill`] resolves frames by
/// walking `parent_selector` down from the record immediately above its range,
/// so each chunk needs the chunk above it already filled to have an anchor at
/// all. Descending also means the frames a node needs soonest — the ones just
/// below its floor, which is where a storage attestation's ρ_N anchor lands —
/// arrive first, and an interrupted descent leaves the store contiguous
/// downward from its head rather than perforated.
fn backfill_chunks(lo: u64, hi: u64) -> Vec<(u64, u64)> {
    if lo > hi {
        return Vec::new();
    }
    let mut chunks = Vec::new();
    let mut top = hi;
    loop {
        let bottom = top.saturating_sub(MAX_BACKFILL_CHUNK - 1).max(lo);
        chunks.push((bottom, top));
        if bottom == lo {
            break;
        }
        top = bottom - 1;
    }
    chunks
}

/// Wake the GLOBAL materializer once the record it executes next is stored.
/// Its worker waits for a signal after a missing record, and otherwise only a
/// new GLOBAL frame sends one, which may itself wait for this archive.
fn resume_execution(
    clock: &quil_store::RocksClockStore,
    materializer: &quil_engine::frame_materializer::FrameMaterializer,
) {
    let Some(next) = materializer.last_materialized_frame().checked_add(1) else {
        return;
    };
    // The worker reads and authenticates the records itself. Check only
    // the next key and send the target height, without loading two bodies.
    match clock.global_frame_record_at_or_after(next) {
        Ok(Some(n)) if n == next => {
            let target = clock.get_latest_frame_number().unwrap_or(next);
            if materializer.enqueue_catchup(Default::default(), target) {
                info!(frame = next, target, "signaled serial GLOBAL replay");
            }
        }
        Err(error) => warn!(frame = next, %error, "archive GLOBAL execution gap lookup failed"),
        _ => {}
    }
}

/// Backfill the records execution needs, at most [`EXECUTION_GAP_PASS`] a
/// pass: with `awaited`, that record and what does not read above it, which
/// links it to the chain, however old they are; else those below the window that execution
/// has yet to reach, lowest hole first. A hole is filled from its top down, so
/// one unserved record holds up the rest: the pass stops there and `unserved`
/// says when to ask again.
#[allow(clippy::too_many_arguments)] // As the passes it is called from.
async fn backfill_execution_gaps(
    pool: &Arc<quil_rpc::ArchiveEndpointPool>,
    clock_store: &Arc<quil_store::RocksClockStore>,
    frame_validate: &quil_rpc::frame_sync::FrameValidator,
    seed: &[u8],
    floor_frame: u64,
    cancel: &tokio_util::sync::CancellationToken,
    awaited: Option<u64>,
    unserved: &mut Option<UnservedRecord>,
) {
    if let Some(frame) = unserved
        .as_ref()
        .filter(|record| tokio::time::Instant::now() < record.retry_at)
        .map(|record| record.frame)
    {
        let clock = clock_store.clone();
        if !quil_engine::off_runtime::on_blocking_thread(move || record_filled(&clock, frame)).await
        {
            return;
        }
    }
    let scan = clock_store.clone();
    let gaps = match tokio::task::spawn_blocking(move || match awaited {
        Some(record) if record < floor_frame || record_filled(&scan, record) => Vec::new(),
        Some(record) if held_without_requests(&scan, record) => {
            vec![(record, last_without_requests(&scan, record))]
        }
        // With no record above to link it, the pass only reports it.
        Some(record) => {
            let above = readable_record_above(&scan, record);
            vec![(record, above.map_or(record, |above| above - 1))]
        }
        None => execution_record_gaps(&scan, floor_frame),
    })
    .await
    {
        Ok(gaps) => gaps,
        Err(e) => {
            warn!(error = %e, "execution gap scan: scan task failed");
            return;
        }
    };
    let mut budget = EXECUTION_GAP_PASS;
    for (lo, hi) in gaps {
        if budget == 0 {
            return;
        }
        let from = lo.max(hi.saturating_sub(budget - 1));
        budget -= hi - from + 1;
        info!(
            first_missing = lo,
            last_missing = hi,
            from,
            "GLOBAL execution needs frame records the background fill does not look for; \
             backfilling them from the top down"
        );
        backfill_record_gaps(
            pool.clone(),
            clock_store.clone(),
            frame_validate.clone(),
            seed.to_vec(),
            cancel.clone(),
            vec![(from, hi)],
            floor_frame,
        )
        .await;
        if cancel.is_cancelled() {
            return;
        }
        // Key-only, on a blocking thread: the range holds up to a pass of
        // full frames. The record above `hi` bounds the highest hole left. An
        // awaited range may hold records that do not decode, or lack their
        // requests: those are read.
        let scan = clock_store.clone();
        let left = tokio::task::spawn_blocking(move || {
            if awaited.is_some() {
                return (from..=hi).rev().find(|&n| !record_filled(&scan, n));
            }
            scan.find_global_frame_record_gaps_within(from, hi + 1, u64::MAX)
                .last()
                .map(|(_, top)| *top)
        })
        .await;
        let frame = match left {
            Ok(left) => left,
            Err(e) => {
                warn!(error = %e, "execution gap scan: check of the filled range failed");
                return;
            }
        };
        let Some(frame) = frame else {
            *unserved = None;
            continue;
        };
        let wait = unserved
            .as_ref()
            .filter(|record| record.frame == frame)
            .map_or(2 * RUNTIME_GAP_CHECK, |record| {
                (2 * record.wait).min(EXECUTION_GAP_RETRY_MAX)
            });
        warn!(
            executing = clock_store.get_global_materialized_cursor().unwrap_or(0) + 1,
            first_missing = lo,
            unserved = frame,
            retry_secs = wait.as_secs(),
            scope = "this node",
            action = concat!(
                "check that this archive reaches an archive holding the unserved frame; if none \
                 holds it, restore this store from an archive that executed past it: ",
                quil_forest::restore_keeps!()
            ),
            "GLOBAL execution waits for a frame record no known archive served"
        );
        *unserved = Some(UnservedRecord {
            frame,
            wait,
            retry_at: tokio::time::Instant::now() + wait,
        });
        return;
    }
}

/// [`backfill_execution_gaps`] for each of `records`, every one on its own
/// retry schedule (`unserved`): one that no archive serves, or that a forged
/// application frame names, holds up no other.
#[allow(clippy::too_many_arguments)] // As the pass it makes.
async fn backfill_awaited_records(
    pool: &Arc<quil_rpc::ArchiveEndpointPool>,
    clock_store: &Arc<quil_store::RocksClockStore>,
    frame_validate: &quil_rpc::frame_sync::FrameValidator,
    seed: &[u8],
    floor_frame: u64,
    cancel: &tokio_util::sync::CancellationToken,
    records: Vec<u64>,
    unserved: &mut std::collections::BTreeMap<u64, UnservedRecord>,
) {
    let now = tokio::time::Instant::now();
    unserved.retain(|record, state| records.contains(record) || state.retry_at > now);
    for record in records {
        let mut state = unserved.remove(&record);
        backfill_execution_gaps(
            pool,
            clock_store,
            frame_validate,
            seed,
            floor_frame,
            cancel,
            Some(record),
            &mut state,
        )
        .await;
        if let Some(state) = state {
            unserved.insert(record, state);
        }
    }
    serve_refetched_frames(clock_store, cancel).await;
}

/// Frames one step of [`serve_refetched_frames`] looks at.
const REFETCHED_FRAMES_STEP: u64 = 10_000;

/// Let peers have the frames this archive holds whole again below its
/// request-retention boundary: it held them by their headers while it was a
/// regular node, and refuses every frame below the boundary.
async fn serve_refetched_frames(
    clock_store: &Arc<quil_store::RocksClockStore>,
    cancel: &tokio_util::sync::CancellationToken,
) {
    let was = clock_store.global_requests_retained_from();
    let mut serves_from = None;
    let failed = loop {
        if cancel.is_cancelled() {
            break None;
        }
        let clock = clock_store.clone();
        let step = tokio::task::spawn_blocking(move || {
            clock.lower_requests_boundary(REFETCHED_FRAMES_STEP)
        });
        match step.await {
            Ok(Ok(Some(from))) => serves_from = Some(from),
            Ok(Ok(None)) => break None,
            Ok(Err(e)) => break Some(e.to_string()),
            Err(e) => break Some(e.to_string()),
        }
    };
    if let Some(from) = serves_from {
        info!(
            serves_from = from,
            before = was,
            "GLOBAL frames fetched whole again are served to peers from here on"
        );
    }
    let reason = "GLOBAL frames fetched whole again stay refused to peers";
    if let Some(error) = failed {
        if let Some(attempts) = quil_engine::bounded_warn::due(reason, &[], &[]) {
            warn!(
                attempts,
                error,
                refused_below = clock_store.global_requests_retained_from(),
                scope = "this node",
                action = "none yet: tried again with the next backfill; if it repeats, check \
                          the store's disk",
                "{reason}"
            );
        }
    }
}

/// Run one startup pass in tests without a background task.
#[cfg(test)]
async fn run_all_gap_backfill(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    clock_store: Arc<quil_store::RocksClockStore>,
    frame_validate: quil_rpc::frame_sync::FrameValidator,
    seed: Vec<u8>,
    floor_frame: u64,
    cancel: tokio_util::sync::CancellationToken,
) {
    gap_backfill_pass(
        pool,
        clock_store,
        frame_validate,
        seed,
        floor_frame,
        cancel,
        &mut None,
    )
    .await;
}

/// Backfill the records execution needs below the window, then
/// scan the last two epochs of frame records for internal gaps left
/// by prior restarts and backfill each one. The reseed-anchored backfill
/// (`run_record_only_backfill` called from bootstrap) only covers the single
/// open range ABOVE the head (`[canonical_head+1, reseed-1]`); it does not see
/// the many small 2-3 frame holes scattered BELOW the head that accumulate
/// across repeated restart rounds. This driver finds every such hole (a cheap
/// key-only keyspace scan) and reuses `run_record_only_backfill` per hole —
/// which promotes the locally-stashed candidate frames FIRST (the common case:
/// the frames are present as candidates on this very node) and only falls back
/// to peers for anything genuinely absent locally.
async fn gap_backfill_pass(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    clock_store: Arc<quil_store::RocksClockStore>,
    frame_validate: quil_rpc::frame_sync::FrameValidator,
    seed: Vec<u8>,
    floor_frame: u64,
    cancel: tokio_util::sync::CancellationToken,
    unserved: &mut Option<UnservedRecord>,
) {
    // A node stopped between a fetch and this has it left to do.
    serve_refetched_frames(&clock_store, &cancel).await;
    backfill_execution_gaps(
        &pool,
        &clock_store,
        &frame_validate,
        &seed,
        floor_frame,
        &cancel,
        None,
        unserved,
    )
    .await;
    // Key-only and windowed, but still a keyspace walk: run it on a blocking
    // thread so it never stalls the async runtime.
    let scan_cs = clock_store.clone();
    let mut gaps = match tokio::task::spawn_blocking(move || recent_record_gaps(&scan_cs)).await {
        Ok(g) => g,
        Err(e) => {
            warn!(error = %e, "archive gap scan: scan task failed");
            return;
        }
    };
    // A hole starting below the window can extend into it. The execution
    // pass already tried its upper link. Do not retry it through the recent
    // scan while it is backed off, or suppress any other recent hole.
    if let Some(record) = unserved.as_ref() {
        gaps.retain(|&(lo, hi)| !(lo..=hi).contains(&record.frame));
    }
    if gaps.is_empty() {
        debug!("archive gap scan: no further recent frame-record gaps");
        return;
    }
    let total: u64 = gaps.iter().map(|(lo, hi)| hi - lo + 1).sum();
    let intended = intended_backfill_count(&gaps, floor_frame, None);
    info!(
        gap_count = gaps.len(),
        missing_frames = total,
        intended_frames = intended,
        "archive gap scan: found internal frame-record holes — backfilling \
         (local candidates first, peers as fallback)",
    );
    backfill_record_gaps(
        pool,
        clock_store,
        frame_validate,
        seed,
        cancel,
        gaps,
        floor_frame,
    )
    .await;
    info!("archive gap scan: backfill pass complete");
}

/// The holes a regular's pass backfills: those found in its window that have
/// not had [`REGULAR_GAP_ATTEMPTS`] passes. Holes below the window are
/// forgotten.
fn regular_gaps_to_fill(
    found: Vec<(u64, u64)>,
    attempts: &mut std::collections::BTreeMap<(u64, u64), u32>,
    from: u64,
) -> Vec<(u64, u64)> {
    attempts.retain(|(_, hi), _| *hi >= from);
    let chosen: Vec<(u64, u64)> = found
        .into_iter()
        .filter(|gap| {
            attempts
                .get(gap)
                .is_none_or(|tried| *tried < REGULAR_GAP_ATTEMPTS)
        })
        .collect();
    for gap in &chosen {
        *attempts.entry(*gap).or_default() += 1;
    }
    chosen
}

/// Descend through bounded chunks, each anchored on the canonical record above.
/// Leave unresolved ranges for a later pass; do not blacklist transient failures.
#[allow(clippy::too_many_arguments)]
async fn backfill_record_gaps(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    clock_store: Arc<quil_store::RocksClockStore>,
    frame_validate: quil_rpc::frame_sync::FrameValidator,
    seed: Vec<u8>,
    cancel: tokio_util::sync::CancellationToken,
    gaps: Vec<(u64, u64)>,
    floor_frame: u64,
) {
    for (gap_lo, hi) in gaps {
        let Some((lo, hi)) = clamped_backfill_range(gap_lo, hi, floor_frame, None) else {
            continue;
        };
        for (chunk_lo, chunk_hi) in backfill_chunks(lo, hi) {
            if cancel.is_cancelled() {
                return;
            }
            let anchor = clock_store.get_global_frame(chunk_hi + 1).ok();
            let outcome = run_record_only_backfill(
                pool.clone(),
                clock_store.clone(),
                frame_validate.clone(),
                anchor,
                seed.clone(),
                chunk_lo,
                chunk_hi,
                cancel.clone(),
            )
            .await;
            // A lower chunk cannot be authenticated across an unresolved link.
            // A range closed concurrently by the poller can still be descended.
            if outcome.unresolved > 0 {
                break;
            }
        }
    }
}

/// Switch for the reseed-anchored record-only backfill (the "record-only-backfill"
/// task that fills `[canonical_head+1, reseed_frame-1]`). DISABLED: on restart the
/// consensus re-seed point routinely sits above the canonical frame records, so
/// this fires and attempts a large contiguous range whose heights are legitimately
/// uncommitted/orphaned — no peer can ever serve them (the observed
/// `attempted=4970, unrecoverable=4970`). It completed its useful work once;
/// re-running it every restart just spews `*_ts_too_old`-style noise and churn.
/// Flip to `true` to restore it. (The bounded `gap_backfill_pass` gap
/// scan is a SEPARATE mechanism and stays enabled.)
const RESEED_GAP_BACKFILL_ENABLED: bool = false;

/// ARCHIVES ONLY: an archive must not blind-trust another archive's current-era
/// state — archives are the authoritative state servers for each other, so a
/// far-behind archive catches up strictly via the verified poller/consensus once
/// it reaches this frame, never by wholesale-snapshotting a peer's live tree.
/// (Archives migrate from the same legacy head, so they start current-era anyway
/// and never need to cross the legacy range.)
///
/// This ceiling is NOT applied to non-archives: a non-archive is a state
/// CONSUMER, not a server, and jumping it to a `frame_validate`'d checkpoint
/// (produced by a GENESIS ARCHIVE per the allowlist, VDF/BLS-valid, with every
/// pulled tree Merkle-authenticated against that frame's committed root) trusts a
/// genesis-archive checkpoint — the same root as genesis bootstrap, not an
/// arbitrary peer's unverified state. Without this exemption a fresh non-archive
/// is stranded grinding the poller one frame at a time across the ~425k
/// pre-migration LEGACY frames the new chain can never validate.
const STATE_JUMP_MAX_FRAME: u64 = 672_000;
/// Only state-jump when the gap to the network head is large enough that
/// replaying it via the verified poller is impractical; within this many frames
/// of head the poller catches up fine and a full-state snapshot isn't warranted.
/// For non-archives this is the SOLE gate on when a jump fires. DEV/localnet may
/// lower it via `QUIL_STATE_JUMP_MIN_GAP` so a jump is reachable within a short
/// run (mainnet leaves the default).
fn state_jump_min_gap() -> u64 {
    std::env::var("QUIL_STATE_JUMP_MIN_GAP")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1_000)
}
/// Backoff between state-jump retry passes when the node IS far behind but no peer
/// completed a jump this pass (empty/failing pool at boot, transient peer errors).
/// Short enough to catch up quickly once a usable archive appears; long enough not
/// to reconnect-storm the `:8340` path consensus shares.
const STATE_JUMP_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_secs(3);

/// The addresses of the applications whose unified trees a state jump of an
/// archive syncs, one tree each. A list that does not read is an error: taken
/// for an empty one, the jump would move the cursor past state it never read.
pub(super) fn apps_to_sync(
    shards: &dyn quil_types::store::ShardsStore,
) -> quil_types::error::Result<std::collections::BTreeSet<[u8; 32]>> {
    let rows = shards.range_app_shards()?;
    Ok(rows
        .iter()
        .filter_map(|row| row.shard_key.get(3..35)?.try_into().ok())
        .collect())
}

/// How long an archive's execution start waits for the boot state jump to
/// claim the state or end: a network whose archives all start afresh has no
/// peer to jump to until they run. Also how long a jump no peer can serve
/// holds it up, as each pass that took no state gives its claim back. An
/// archive that finds its first peer later does not jump in this run: it
/// executes the frames one by one, and may jump at its next start.
const JUMP_CLAIM_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Who writes this node's GLOBAL state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum StateWriter {
    /// Nobody yet: the boot state jump may still claim it, or try again after
    /// a pass that took no state.
    #[default]
    Undecided,
    /// A state jump, which replaces the state tree by tree. Kept from its
    /// first write until it ends, over passes that fail: the state is then
    /// part of two until one completes.
    Jump,
    /// The last jump ended.
    JumpEnded,
    /// Frame execution, for good.
    Execution,
}

/// Keeps a state jump and an archive's GLOBAL frame execution apart: a frame
/// executed while a jump replaces the state reads part of two states, and
/// its writes land on the state of another frame. A regular node never begins
/// execution here, so its jumps always go on.
#[derive(Clone, Default)]
pub(super) struct StateClaim(Arc<tokio::sync::watch::Sender<StateWriter>>);

impl StateClaim {
    /// Claim the state for a jump, before its first write; false once
    /// execution began.
    fn jump(&self) -> bool {
        self.0.send_if_modified(|writer| {
            let free = *writer != StateWriter::Execution;
            if free {
                *writer = StateWriter::Jump;
            }
            free
        })
    }

    /// Give back a jump's claim under which it wrote nothing.
    fn release(&self) {
        self.0.send_if_modified(|writer| {
            let jump = *writer == StateWriter::Jump;
            if jump {
                *writer = StateWriter::Undecided;
            }
            jump
        });
    }

    /// Let execution begin once the jump that calls this returns.
    fn end_jump_on_drop(&self) -> JumpEnds {
        JumpEnds(self.clone())
    }

    /// Claim the state for frame execution: once the boot jump ended, or has
    /// no claim after `wait`. False if `cancel` came first.
    async fn execution(
        &self,
        wait: std::time::Duration,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> bool {
        let started = tokio::time::Instant::now();
        let mut writer = self.0.subscribe();
        loop {
            let overdue = started.elapsed() >= wait;
            let begun = self.0.send_if_modified(|writer| {
                let free = match *writer {
                    StateWriter::Jump => false,
                    StateWriter::Undecided => overdue,
                    StateWriter::JumpEnded | StateWriter::Execution => true,
                };
                if free {
                    *writer = StateWriter::Execution;
                }
                free
            });
            if begun {
                return true;
            }
            let jumping = *writer.borrow_and_update() == StateWriter::Jump;
            if jumping {
                if let Some(attempts) =
                    quil_engine::bounded_warn::due("execution waits for the state jump", &[], &[])
                {
                    info!(
                        attempts,
                        waited_secs = started.elapsed().as_secs(),
                        check = "the state-jump lines: expected until the jump completes",
                        "GLOBAL frame execution waits for the boot state jump"
                    );
                }
            }
            let pause = match jumping {
                true => std::time::Duration::from_secs(60),
                false => wait.saturating_sub(started.elapsed()),
            };
            tokio::select! {
                _ = cancel.cancelled() => return false,
                _ = writer.changed() => {}
                _ = tokio::time::sleep(pause) => {}
            }
        }
    }
}

/// Ends its jump when dropped ([`StateClaim::end_jump_on_drop`]).
struct JumpEnds(StateClaim);

impl Drop for JumpEnds {
    fn drop(&mut self) {
        self.0 .0.send_if_modified(|writer| {
            let jump = *writer != StateWriter::Execution;
            if jump {
                *writer = StateWriter::JumpEnded;
            }
            jump
        });
    }
}

/// The roots of this node's GLOBAL prover tree, which every write of it
/// moves; `None` where one does not read.
fn prover_tree_roots(crdt: &quil_hypergraph::HypergraphCrdt) -> Option<[[u8; 32]; 4]> {
    let mut roots = [[0; 32]; 4];
    for (phase, root) in roots.iter_mut().enumerate() {
        *root = crdt.current_forest_phase_root(&[0xff; 32], phase).ok()?;
    }
    Some(roots)
}

/// Put or delete the mark of an archive's unfinished state jump
/// ([`quil_store::encoding::CONSENSUS_STATE_JUMP_UNFINISHED`]), repeated until
/// it is stored; `false` once cancelled.
async fn mark_state_jump(
    clock_store: &quil_store::RocksClockStore,
    mark: Option<&[u8]>,
    cancel: &tokio_util::sync::CancellationToken,
) -> bool {
    store_until_ok(
        "recording the mark of an unfinished state jump (the jump waits for it)",
        cancel,
        || clock_store.set_state_jump_mark(mark),
    )
    .await
    .is_some()
}

/// Whether a state jump of an earlier run ended with part of a peer's state
/// taken, maybe inside a pull; `None` once cancelled. Installs the persistent
/// forest to compare with the roots that jump began at.
async fn state_jump_left_part(
    clock_store: &quil_store::RocksClockStore,
    hg_store: &quil_store::RocksHypergraphStore,
    crdt: &quil_hypergraph::HypergraphCrdt,
    mainnet_quil_grid: bool,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<bool> {
    let mark = store_until_ok(
        "reading the mark of an unfinished state jump (startup waits for it)",
        cancel,
        || clock_store.state_jump_mark(),
    )
    .await?;
    let Some(before) = mark else {
        return Some(false);
    };
    quil_forest_migrate::install_forest_for_sync(crdt, hg_store, mainnet_quil_grid);
    let untouched = prover_tree_roots(crdt).is_some_and(|roots| roots.concat() == before);
    if untouched && !mark_state_jump(clock_store, None, cancel).await {
        return None;
    }
    Some(!untouched)
}

/// Full-state "state jump" for a far-behind node (gap to head ≥
/// [`STATE_JUMP_MIN_GAP`]): hypersync the prover tree + EVERY app-shard tree
/// (all four phases) to a peer's snapshot at frame N — every pull pinned to N's
/// snapshot generation so the captured state is cross-tree CONSISTENT — then
/// store the frame-N record (advancing the clock head) and advance the durable
/// materialized cursor to N, so the poller/materializer resume near head
/// instead of replaying (and re-materializing) tens of thousands of frames.
///
/// Consistency is why all pulls pin to ONE generation (prover tree →
/// `prover_tree_commitment`, shards → `state_roots[0]`, both from frame N): the
/// serving archive retains ≥128 generations ([`SNAPSHOT_MAX_GENERATIONS`]) so N
/// survives the sequential multi-minute jump; a mid-jump eviction (`failed to
/// acquire snapshot`) aborts this peer and retries a fresh N on the next.
///
/// Returns the synced frame on success. Best-effort: on any failure it returns
/// `None` and the node falls back to the normal poller.
#[allow(clippy::too_many_arguments)] // Each is a handle its callers hold apart.
async fn run_state_jump(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    seed: Vec<u8>,
    clock_store: Arc<quil_store::RocksClockStore>,
    hg_store: Arc<quil_store::RocksHypergraphStore>,
    shards_store: Arc<dyn quil_types::store::ShardsStore>,
    frame_validate: quil_rpc::frame_sync::FrameValidator,
    prover_registry: Arc<quil_execution::SharedProverRegistry>,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    inline_frames: super::inline_frames::SharedInlineFrames,
    // Archives pull EVERY app-shard so they can serve full state. A regular
    // (non-archive) passes `false`: it pulls only the global prover tree +
    // advances the cursor — enough to STOP replaying ancient pre-migration
    // history — and syncs its own assigned shards via the worker path.
    sync_all_shards: bool,
    // Mainnet (network 0) declares the fixed 64-way QUIL grid before onboarding
    // sync so produced roots match the network; testnet/devnet leaves QUIL
    // single-shard (see `install_forest_for_sync`).
    mainnet_quil_grid: bool,
    // `true` (boot): a far-behind node MUST complete the jump before the poller
    // starts — retry indefinitely (holding the startup barrier) rather than fall
    // through to the poller and grind ancient history. `false` (runtime re-fire):
    // one best-effort pass; on failure the caller forward-fills instead.
    retry: bool,
    // Claimed before the jump's first write, until it returns or a pass ends
    // with nothing written.
    claim: StateClaim,
    cancel: tokio_util::sync::CancellationToken,
) -> Option<u64> {
    let _ends = claim.end_jump_on_drop();
    // An archive past the ceiling needs no peer to know that it does not
    // jump: its frame execution waits for this.
    if sync_all_shards
        && state_jump_local_head(&clock_store, retry, &cancel).await? >= STATE_JUMP_MAX_FRAME
    {
        return None;
    }
    // Retry loop. Each pass re-reads the local head + pool (PeerInfo may have
    // added archives since) and tries every endpoint. The loop resolves to:
    //   * Some(N)  — a jump completed (or, at boot, keeps retrying until one does);
    //   * None     — we are NOT far behind any reachable peer (caught up / archive
    //                ceiling), OR `retry == false` and this single pass found no
    //                usable peer.
    // Crucially it never returns None merely because the pool was momentarily
    // empty/failing at boot — that was the bug that dropped far-behind nodes into
    // the forward-fill grind.
    let mut took_state = false;
    // An archive that restarts holding part of a peer's state executes no
    // frame on it, as in the run that took it: another jump has to complete.
    if sync_all_shards && claim.jump() {
        took_state =
            state_jump_left_part(&clock_store, &hg_store, &crdt, mainnet_quil_grid, &cancel)
                .await?;
        if took_state {
            warn!(
                scope = "this node",
                action = "none: the jump is tried again; if this repeats, check that archive peers are reachable",
                "state-jump: an earlier run ended with part of a peer's state taken; GLOBAL frame \
                 execution waits for a jump that completes"
            );
        } else {
            claim.release();
        }
    }
    loop {
        // Wait for at least one endpoint (mirrors the poller) so we never no-op on
        // an empty pool during early-boot PeerInfo discovery.
        pool.wait_nonempty(&cancel).await;
        if cancel.is_cancelled() {
            return None;
        }
        let local_head = state_jump_local_head(&clock_store, retry, &cancel).await?;
        // Archive ceiling (see STATE_JUMP_MAX_FRAME): once an archive is current-era
        // it must verify, not blind-trust a peer. Non-archives have no ceiling —
        // whether they jump is decided per-peer purely by the gap to that peer's
        // (validated) head (`STATE_JUMP_MIN_GAP` below).
        if sync_all_shards && local_head >= STATE_JUMP_MAX_FRAME {
            return None;
        }
        let endpoints = pool.archives().await;
        // Verifying forward from a state that is part of two cannot work, so an
        // archive that holds one jumps however near its peers are.
        let jump_gap = |took_state: bool| match sync_all_shards && took_state {
            true => 0,
            false => state_jump_min_gap(),
        };
        // Did we read a head from any peer this pass, and the max head among peers
        // we would actually jump to (i.e. passing the archive ceiling policy)?
        // These decide far-behind vs caught-up when no jump completes.
        let mut reachable = false;
        let mut best_jumpable = 0u64;
        for addr in endpoints {
            if cancel.is_cancelled() {
                return None;
            }
            let mut client = match quil_rpc::ArchiveClient::connect_mtls(&addr, &seed).await {
                Ok(c) => c,
                Err(e) if e.is_own_endpoint() => {
                    pool.mark_own(&addr).await;
                    continue;
                }
                Err(e) => {
                    pool.note_unanswered(&addr, Some(&e));
                    continue;
                }
            };
            let head = match client.get_global_frame(0).await {
                Ok(f) => {
                    pool.note_answered(&addr);
                    f
                }
                Err(quil_rpc::ArchiveClientError::Rpc(s))
                    if s.message().contains("not currently syncable") =>
                {
                    pool.note_answered(&addr);
                    continue;
                }
                Err(e) => {
                    pool.note_unanswered(&addr, Some(&e));
                    continue;
                }
            };
            let hdr = match head.header.as_ref() {
                Some(h) => h.clone(),
                None => continue,
            };
            let target = hdr.frame_number;
            // A peer with no head (0) tells us nothing — try the next.
            if target == 0 {
                continue;
            }
            // We successfully read a head from a peer this pass.
            reachable = true;
            // Archives won't snapshot a current-era peer (see STATE_JUMP_MAX_FRAME);
            // non-archives have no such ceiling. A ceiling-skipped peer is NOT a jump
            // target, so it doesn't count toward `best_jumpable` (else an archive would
            // retry forever against current-era peers it will never snapshot).
            if sync_all_shards && target >= STATE_JUMP_MAX_FRAME {
                continue;
            }
            // Highest head among peers we WOULD jump to — the far-behind vs caught-up
            // signal for the post-pass decision below.
            best_jumpable = best_jumpable.max(target);
            // Within MIN_GAP of head → the verified poller catches up fine; don't
            // snapshot THIS peer. (Another peer may still be far enough ahead, so try
            // the rest rather than aborting the whole jump.)
            if target <= local_head.saturating_add(jump_gap(took_state)) {
                continue;
            }
            let validate = frame_validate.clone();
            let (head, valid) = quil_engine::off_runtime::on_blocking_thread(move || {
                let valid = validate(&head);
                (head, valid)
            })
            .await;
            if !valid {
                debug!(%addr, target, "state-jump: peer head failed validation — trying another peer");
                continue;
            }
            // Single generation anchor for ALL pulls. `GlobalFrameHeader` commits
            // the whole generation via `prover_tree_commitment`; the hypersync
            // server's snapshot registry retains "(global + active app shards) per
            // generation", so passing this one root as `expected_root` selects
            // generation N and serves every tree (prover + each app-shard) from it
            // → cross-tree consistent. (App-shard `state_roots` live on the
            // app-shard `FrameHeader`, not here — the global header does not carry
            // per-shard roots, so the generation anchor is the pin we use.)
            let anchor = hdr.prover_tree_commitment.clone();
            if anchor.is_empty() {
                if let Some(attempts) = quil_engine::bounded_warn::due(
                    "state-jump: peer head has no",
                    &[],
                    addr.as_bytes(),
                ) {
                    warn!(attempts, %addr, target, "state-jump: peer head has no prover_tree_commitment anchor — skipping");
                }
                continue;
            }
            // Before the pulls, which a list that does not read would throw
            // away, a whole prover tree at every pass. Regulars skip the
            // ALL-shards pull (see `sync_all_shards`): prover tree + cursor
            // advance is enough to stop them replaying ancient history.
            let apps = match sync_all_shards.then(|| apps_to_sync(shards_store.as_ref())) {
                None => Default::default(),
                Some(Ok(apps)) => apps,
                Some(Err(error)) => {
                    if let Some(attempts) =
                        quil_engine::bounded_warn::due("state-jump: shard list unread", &[], b"")
                    {
                        warn!(attempts, %error, target, scope = "this node",
                            action = "none: the jump is tried again; if this repeats, check the store's disk",
                            "state-jump: the shard list does not read, so the jump is not started");
                    }
                    continue;
                }
            };
            if !claim.jump() {
                info!(
                    local_head,
                    target,
                    "state-jump: not started, as GLOBAL frame execution began; the poller \
                     catches up"
                );
                return None;
            }
            info!(%addr, local_head, target, "state-jump: syncing FULL state pinned to frame N");

            // Onboarding: a fresh node boots on the ephemeral in-memory forest, so
            // `sync_shard_phase_from` below would write into memory (never persisted)
            // and the node would produce with the wrong (un-QUIL-split) root. Swap in
            // the persistent RocksDB forest + declare the QUIL partition BEFORE the
            // pulls so synced + produced state lands on disk consistently. No-op once
            // persistent (migrated node / prior jump).
            if quil_forest_migrate::install_forest_for_sync(
                crdt.as_ref(),
                hg_store.as_ref(),
                mainnet_quil_grid,
            ) {
                info!("state-jump: installed persistent forest for onboarding sync");
            }
            let before = prover_tree_roots(&crdt);
            if sync_all_shards && !took_state {
                let mark = before.map(|roots| roots.concat()).unwrap_or_default();
                if !mark_state_jump(&clock_store, Some(&mark), &cancel).await {
                    return None;
                }
            }

            // Prover tree — the global prover shard is a single-shard forest app
            // (L2 = [0xff; 32]). VERIFY the synced vertex-adds root against the
            // AUTHENTICATED `anchor` (`hdr.prover_tree_commitment` from the head N
            // that already passed `frame_validate`), not just trust the peer's tree.
            // A forged prover tree would otherwise be written to local state and the
            // cursor advanced past it (suppressing re-materialization), poisoning
            // seniority / committee membership / reward balances until the periodic
            // verified reconcile. `sync_shard_phases_verified` returns `None` when the
            // peer can't serve the anchored version → try another peer (a
            // partial/forged jump must NOT be committed). On success it returns the
            // frame `G` the anchored (pre-N) tree corresponds to — `anchor` binds
            // `prover_root_at(N-1)`, so `G == target - 1` — and the cursor is pinned
            // there so startup RE-MATERIALIZES frame `target` forward from the
            // authenticated pre-state (rather than skipping it, which would fork).
            let pulled = crate::forest_sync::sync_shard_phases_verified(
                &addr,
                &seed,
                crdt.clone(),
                &[0xffu8; 32],
                crate::forest_sync::prover_tree_pins(&anchor, &hdr.prover_tree_aux_roots),
            )
            .await;
            // A failed pull may have installed part of the tree.
            let takes = matches!(pulled, Ok(Some(_)))
                || before.is_none()
                || prover_tree_roots(&crdt) != before;
            if takes
                && sync_all_shards
                && !took_state
                && !mark_state_jump(&clock_store, Some(&[]), &cancel).await
            {
                return None;
            }
            took_state |= takes;
            let prover_pinned_frame = match pulled {
                Ok(Some(g)) => g,
                Ok(None) => {
                    if let Some(attempts) = quil_engine::bounded_warn::due(
                        "state-jump: peer cannot serve the authenticated",
                        &[],
                        addr.as_bytes(),
                    ) {
                        warn!(attempts, %addr, target, "state-jump: peer cannot serve the authenticated prover-tree anchor version — trying another peer");
                    }
                    continue;
                }
                Err(e) => {
                    if let Some(attempts) = quil_engine::bounded_warn::due(
                        "state-jump: prover tree sync failed — trying",
                        &[],
                        addr.as_bytes(),
                    ) {
                        warn!(attempts, %addr, error = %e, "state-jump: prover tree sync failed — trying another peer");
                    }
                    continue;
                }
            };

            // From here on, even if a later step fails, the state is the target's.
            inline_frames.state_jumped(target);

            // Every app's forest tree. Post-cutover (UNIFIED mode) an app is ONE tree
            // keyed by the BARE app address (`l2`); its sub-shards are subtrees of that
            // tree, NOT separate forest trees. So we sync PER-APP, keyed by `l2` — NOT
            // per-sub-shard `addr_path_shard_id(l2, prefix)`, which addresses the LEGACY
            // per-prefix trees. Those are orphaned residue that `--reclaim-legacy-forest`
            // deletes and that will not carry live state once QUIL splits, so pulling
            // them would sync nothing.
            //
            // AUTHENTICATION: app-shard consensus is per-APP; its frame's `state_roots[0]`
            // is the app's aggregate vertex-adds root — and, like the global
            // `prover_tree_commitment`, it binds the PRE-application root. So we pull
            // ROOT-ADDRESSED (`sync_single_shard_verified` → `resolve_root` maps the
            // anchor to the peer's version), not the peer's post-application head — the
            // same off-by-one fix as the prover tree. A peer that can't serve the
            // anchored version falls back to a trust sync of the SAME unified tree; the
            // per-app CW fail-closed pre-state gate re-checks `state_roots` on the next
            // produced frame, so a drifted app tree self-corrects. `state_roots[1..4]`
            // are pinned only to the peer head (QUIL's other phases are empty; a
            // multi-phase app would need per-phase anchoring here).
            let _ = &anchor;
            let mut shard_count = 0usize;
            if sync_all_shards {
                let mut aborted = false;
                'apps: for l2 in &apps {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    // The app's AUTHENTICATED per-phase pre-state roots (`state_roots`
                    // of its latest per-app CW frame) — the root-address anchors for all
                    // four phases. A zero/absent entry ⇒ that phase is synced to head.
                    let state_roots: Vec<Vec<u8>> = match client
                        .get_app_shard_frame(l2.to_vec(), 0)
                        .await
                    {
                        Ok(Some(f)) => f.header.map(|h| h.state_roots).unwrap_or_default(),
                        Ok(None) => Vec::new(),
                        Err(e) => {
                            debug!(%addr, error = %e, "state-jump: app-shard frame fetch failed — app synced on trust");
                            Vec::new()
                        }
                    };
                    let phase_anchor = |i: usize| -> &[u8] {
                        match state_roots.get(i) {
                            Some(r) if r.iter().any(|b| *b != 0) => r.as_slice(),
                            _ => &[],
                        }
                    };
                    let anchors = [
                        phase_anchor(0),
                        phase_anchor(1),
                        phase_anchor(2),
                        phase_anchor(3),
                    ];
                    // Sync the UNIFIED app tree keyed by the bare L2, ROOT-ADDRESSING
                    // every phase we have an anchor for (empty ⇒ trust that phase to head
                    // — never the legacy sub-shards). All-empty anchors ⇒ `Some(0)`
                    // (trust sync), so `Ok(None)` only occurs with a real anchor.
                    match crate::forest_sync::sync_shard_phases_verified(
                        &addr,
                        &seed,
                        crdt.clone(),
                        &l2[..],
                        anchors,
                    )
                    .await
                    {
                        Ok(Some(_)) => {
                            shard_count += 1;
                        }
                        Ok(None) => {
                            // Anchored pull unavailable (peer pruned that version) or a
                            // verified root disagreed. Fall back to a trust sync of the
                            // unified tree so we still carry the app state; the CW gate
                            // reconciles. Abort (retry peer) only if even that fails.
                            match crate::forest_sync::sync_single_shard_verified(
                                &addr,
                                &seed,
                                crdt.clone(),
                                &l2[..],
                                &[],
                            )
                            .await
                            {
                                Ok(_) => {
                                    debug!(%addr, app = %hex::encode(l2), "state-jump: app anchored pull unavailable — synced unified tree on trust");
                                    shard_count += 1;
                                }
                                Err(e) => {
                                    if let Some(attempts) = quil_engine::bounded_warn::due(
                                        "state-jump: app unified-tree trust sync failed",
                                        l2,
                                        addr.as_bytes(),
                                    ) {
                                        warn!(attempts, %addr, error = %e, app = %hex::encode(l2), "state-jump: app unified-tree trust sync failed — aborting, retrying another peer");
                                    }
                                    aborted = true;
                                    break 'apps;
                                }
                            }
                        }
                        Err(e) => {
                            if let Some(attempts) = quil_engine::bounded_warn::due(
                                "state-jump: app unified-tree sync failed",
                                l2,
                                addr.as_bytes(),
                            ) {
                                warn!(attempts, %addr, error = %e, app = %hex::encode(l2), "state-jump: app unified-tree sync failed — aborting, retrying another peer");
                            }
                            aborted = true;
                            break 'apps;
                        }
                    }
                }
                if aborted {
                    continue;
                }
            }

            // Commit the jump: store the head frame record (clock head → target),
            // then advance the durable materialized cursor. The prover tree was
            // anchored to `prover_pinned_frame` (= target-1, the pre-`target` state
            // frame `target`'s `prover_tree_commitment` binds), so the cursor pins
            // THERE — startup then re-materializes (`prover_pinned_frame`..=target]
            // (just frame `target`) forward from the authenticated pre-state. Pinning
            // at `target` instead would mark `target` applied while the state is one
            // frame behind, forking the next produced `prover_tree_commitment`.
            match clock_store.put_global_frame(&head, None) {
                Ok(()) => {}
                Err(quil_store::StoreFrameError::HeaderOnly) => {
                    if let Some(attempts) = quil_engine::bounded_warn::due(
                        "state-jump: peer head arrived without the requests",
                        &[],
                        addr.as_bytes(),
                    ) {
                        warn!(attempts, %addr, target, "state-jump: peer head arrived without the requests its header commits to — trying another peer");
                    }
                    continue;
                }
                Err(quil_store::StoreFrameError::Store(e)) => {
                    if let Some(attempts) = quil_engine::bounded_warn::due(
                        "state-jump: store head frame failed — aborting",
                        &[],
                        &[],
                    ) {
                        warn!(attempts, error = %e, target, "state-jump: store head frame failed — aborting");
                    }
                    return None;
                }
            }
            let cursor_frame = prover_pinned_frame.min(target);
            if !record_state_jump_cursor(&clock_store, cursor_frame, &cancel).await {
                return None;
            }
            // Refresh the prover registry from the freshly-synced prover tree.
            let pr = prover_registry.clone();
            let hs = hg_store.clone();
            match tokio::task::spawn_blocking(move || pr.refresh_from_store(hs.as_ref())).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if let Some(attempts) = quil_engine::bounded_warn::due(
                        "state-jump: prover registry refresh failed",
                        &[],
                        &[],
                    ) {
                        warn!(attempts, %error, "state-jump: prover registry refresh failed");
                    }
                    return None;
                }
                Err(error) => {
                    if let Some(attempts) = quil_engine::bounded_warn::due(
                        "state-jump: prover registry refresh task failed",
                        &[],
                        &[],
                    ) {
                        warn!(attempts, %error, "state-jump: prover registry refresh task failed");
                    }
                    return None;
                }
            }
            info!(
                target,
                shards = shard_count,
                "state-jump complete — resuming near head (poller/consensus take over)"
            );
            return Some(target);
        }

        // Peers that cannot serve their heads' state must not hold up frame
        // execution, which then goes on from this node's own.
        if !took_state {
            // First the mark: execution moves the roots it would be judged by.
            if sync_all_shards && !mark_state_jump(&clock_store, None, &cancel).await {
                return None;
            }
            claim.release();
        }
        // No jump completed this pass. Decide caught-up vs retry:
        //   * reachable && NOT far behind → we're within `STATE_JUMP_MIN_GAP` of
        //     every reachable peer (caught up), or an archive whose only ahead
        //     peers sit past the ceiling (best_jumpable == 0) → hand off to the
        //     verified poller. Done.
        //   * otherwise we ARE far behind, or we couldn't read a usable peer this
        //     pass (empty/failing pool at early boot) → retry (boot) or give up to
        //     the caller (runtime re-fire).
        //   * an archive that holds part of a peer's state is not caught up, but
        //     for one whose every peer is past the ceiling, which no jump can help.
        let far_behind = best_jumpable > local_head.saturating_add(jump_gap(took_state));
        let part = sync_all_shards && took_state;
        if !far_behind && reachable && (!part || best_jumpable == 0) {
            return None;
        }
        if !retry {
            return None;
        }
        if let Some(attempts) =
            quil_engine::bounded_warn::due("state-jump: no jump completed this pass", &[], &[])
        {
            warn!(
                attempts,
                local_head,
                best_jumpable,
                reachable,
                "state-jump: far behind (or no usable peer reached) but no jump completed this pass — retrying",
            );
        }
        tokio::select! {
            _ = cancel.cancelled() => return None,
            _ = tokio::time::sleep(STATE_JUMP_RETRY_BACKOFF) => {}
        }
    }
}

pub(crate) struct ArchiveSyncArgs {
    /// Set here once the frame verifier exists (see `historical_committees`).
    pub historical_committees:
        Arc<std::sync::OnceLock<Arc<super::historical_committees::HistoricalCommittees>>>,
    pub inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
    /// Kept shard sizes shared with every other reader in the node.
    pub committed_shard_sizes: Arc<quil_engine::shard_info::CommittedShardSizes>,
    pub mtls_seed: Option<[u8; 57]>,
    pub network: u8,
    /// Testnet/localnet genesis seed (concatenated Falcon prover keys) — used by
    /// the at-cutover prover-tree reset on regular nodes to re-seed the genesis
    /// committee locally (deterministic, so no dependence on syncing the wipe).
    pub genesis_seed: String,
    /// Shared with gossip, which leaves frames to the poller here.
    pub(super) inline_frames: super::inline_frames::SharedInlineFrames,
    pub archive_mode: bool,
    pub archive_pool: Arc<quil_rpc::ArchiveEndpointPool>,
    pub clock_store: Arc<quil_store::RocksClockStore>,
    pub hg_store: Arc<quil_store::RocksHypergraphStore>,
    pub crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    pub shards_store: Arc<dyn quil_types::store::ShardsStore>,
    pub exec_manager: Arc<quil_execution::ExecutionEngineManager>,
    pub worker_allocator: Arc<quil_engine::worker_allocator::WorkerAllocator>,
    pub prover_lifecycle: Arc<quil_engine::provers::lifecycle::ProverLifecycle>,
    /// Where a refreshed prover registry is noted.
    pub registry_notes: RegistryViewNotes,
    pub prover_registry: Arc<quil_execution::SharedProverRegistry>,
    pub worker_manager: Arc<dyn quil_engine::worker::WorkerManager>,
    pub coverage_monitor: Arc<quil_engine::coverage::CoverageMonitor>,
    pub current_frame: Arc<quil_engine::current_frame::CurrentFrame>,
    pub last_global_head_frame: Arc<std::sync::atomic::AtomicU64>,
    /// Shared gossip-freshness signal; wired into the poller so it backs off
    /// while the `GLOBAL_FRAME` mesh is carrying the head (non-archive only).
    pub gossip_freshness: Arc<quil_rpc::GossipFreshness>,
    /// Set when this node follows GLOBAL by header.
    pub header_follow: Option<Arc<quil_rpc::header_follow::HeaderFollow>>,
    pub p2p_handle: quil_p2p::node::P2PHandle,
    pub prover_pipeline: Arc<quil_engine::prover_pipeline::ProverPipeline>,
    pub file_key_manager: Arc<quil_keys::FileKeyManager>,
    pub frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
    pub message_collector: Arc<quil_engine::message_collector::MessageCollector>,
    pub bls_pubkey: Vec<u8>,
    pub prover_address: [u8; 32],
    /// Genesis prover addresses (Poseidon(BLS pubkey)) — the allowlist the
    /// gossip GLOBAL_FRAME handler checks. Used to gate every archive-sourced
    /// frame BEFORE it is persisted, mirroring that path.
    pub genesis_prover_addrs: std::collections::HashSet<Vec<u8>>,
    pub frame_materializer: Option<Arc<quil_engine::frame_materializer::FrameMaterializer>>,
    pub consensus_loopback_tx: tokio::sync::mpsc::Sender<quil_p2p::node::ReceivedMessage>,
    /// GOSSIP publisher for finalized global frames (proposer-only), handed to the
    /// CW global finalizer so regular nodes receive frames over gossip.
    pub global_frame_publisher: Option<std::sync::Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    pub peer_id: quil_p2p::PeerId,
    pub spawner: quil_lifecycle::DetachedSpawner<anyhow::Error>,
    /// commonware-simplex committee (`q-consensus-key` pubkeys, hex). Empty ⇒
    /// legacy quil-consensus path; non-empty ⇒ simplex + Falcon global consensus.
    pub consensus_committee: Vec<String>,
    /// Parallel to `consensus_committee`: each member's libp2p peer id (base58),
    /// so inbound `:8340` messages resolve to the sender's committee key.
    pub consensus_committee_peer_ids: Vec<String>,
    /// simplex leader timeout (seconds); 0 = engine default (30s).
    pub consensus_leader_timeout_secs: u64,
    /// Shared cell the simplex inbound router is published into once activated;
    /// the receive loop routes CW-channel `:8340` messages through it.
    pub cw_router: Arc<std::sync::OnceLock<Arc<crate::cw_consensus_bridge::CwInboundRouter>>>,
    /// Atomic GLOBAL finalization pipeline, published at CW activation.
    pub global_finalization:
        Arc<std::sync::OnceLock<Arc<quil_engine::global_finalization::GlobalFinalizationPipeline>>>,
    /// Reports when readers of the two cells above start and stop falling back.
    pub activation_waits: Arc<super::activation_wait::ActivationWaits>,
    /// Archive-only application-frame ingest, published once constructed. GLOBAL
    /// execution materializes it at the points the chain sequences.
    pub app_ingest: AppIngestCell,
    /// Persistent directory for the simplex consensus journal (a stable subdir
    /// of the node's data dir). Without a fixed path the CW runtime defaults to
    /// a random temp dir and every restart replays consensus from the migration
    /// head instead of resuming.
    pub cw_storage_dir: std::path::PathBuf,
    /// Worker fan-out channel (the same one `StreamGlobalMessages` serves). The
    /// archive poller tees every synced GLOBAL_FRAME here so CLUSTER workers
    /// (separate processes with no archive poller of their own) can advance their
    /// global anchor — otherwise they read their committee at epoch 0 forever.
    /// The master's recv loop only forwards GLOBAL_PEER_INFO, so this is the sole
    /// global-frame path to a cluster worker.
    pub global_msg_tx:
        tokio::sync::broadcast::Sender<quil_types::proto::global::StreamGlobalMessagesResponse>,
}

/// Where the archive's application-frame ingest is published once built.
pub(crate) type AppIngestCell = Arc<
    std::sync::OnceLock<Arc<std::sync::Mutex<quil_engine::archive_ingest::ArchiveAppShardIngest>>>,
>;

/// Before a GLOBAL frame executes on an archive, materialize every shard's
/// application frames through the highest one the frame rewards.
///
/// GLOBAL reward execution reads shard and world sizes from that state, so the
/// set of application frames it holds must be a function of the GLOBAL chain,
/// not of when gossip delivered them. Only headers [`vouched_shard_headers`]
/// vouches for require their bodies, so a header execution skips cannot stall
/// the chain or move a shard ahead of it. Every archive decides this from the
/// same state.
///
/// From the follow executed tip frame ([`follows_executed_tip_at`]) a session
/// header moves its shard one GLOBAL frame later, before the frame after the
/// one that carried it, and only if that one executed it
/// ([`executed_shard_headers`]). They move as soon as it is published
/// (`SequencedIngest::settle`), so that proposals and votes on it execute
/// over the state its canonical child does; the pass before that child finds
/// them moved.
///
/// A frame that keeps waiting names the shards and frames it waits for: the
/// wait itself was silent, and an archive sat on one GLOBAL frame for two
/// days with nothing in its log but the stall.
///
/// While a frame waits, the shards the stored GLOBAL frames after it reward
/// are fetched behind it (`ArchiveAppShardIngest::prefetch_through`). Fetched
/// only once a GLOBAL frame waited on them, a shard thousands of frames behind
/// held up one GLOBAL frame after another, each for hours (2026-10-19).
fn sequenced_ingest_hook(
    cell: AppIngestCell,
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
    prover_registry: Arc<quil_execution::SharedProverRegistry>,
    clock: Arc<dyn quil_types::store::ClockStore>,
    records: IngestRecords,
) -> quil_engine::global_finalization::SequencedIngest {
    use quil_types::proto::global::GlobalFrame;
    const QUIET_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
    const WAIT_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
    /// GLOBAL frames read ahead of a waiting one, about half an hour of them.
    const LOOKAHEAD_FRAMES: u64 = 120;
    const LOOKAHEAD_REFRESH: std::time::Duration = std::time::Duration::from_secs(30);
    let wait: std::sync::Mutex<Option<GlobalWait>> = Default::default();
    // The same for the published frame before `GlobalWait`'s, whose own
    // headers have yet to move their shards.
    let settle_wait: std::sync::Mutex<Option<GlobalWait>> = Default::default();
    // (GLOBAL frame, read at, per shard the highest frame the frames after it carry)
    let lookahead: std::sync::Mutex<
        Option<(
            u64,
            std::time::Instant,
            std::collections::BTreeMap<Vec<u8>, u64>,
        )>,
    > = Default::default();
    // The last GLOBAL frame whose passed over headers were logged.
    let passed_over_logged = std::sync::atomic::AtomicU64::new(0);
    // What precedes the execution of `frame_number`: all of it with `frame`,
    // only what the frame before it carried without (it settles).
    let sequence = move |frame_number: u64, frame: Option<&GlobalFrame>| {
        let Some(ingest) = cell.get() else {
            return Ok(false); // not built yet: execute nothing without it
        };
        let settling = frame.is_none();
        let wait = if settling { &settle_wait } else { &wait };
        // The flag day's discard precedes the first GLOBAL frame from
        // activation, so no session frame it sequences is ever discarded.
        quil_engine::archive_ingest::lock_ingest(ingest).discard_legacy_history_at(frame_number)?;
        // Each part's time, logged under `QUIL_MAT_STAGE_TIMING`: this runs
        // between GLOBAL frames, and the next one waits for it.
        let sequencing = std::time::Instant::now();
        let state = quil_execution::hypergraph_state::HypergraphState::new(crdt.clone());
        let VouchedHeaders {
            shards,
            mut unheld_anchors,
        } = match frame {
            Some(frame) => vouched_shard_headers(
                frame,
                frame_number,
                clock.as_ref(),
                &state,
                frame_prover.as_ref(),
                prover_registry.as_ref(),
            )?,
            None => VouchedHeaders {
                shards: Default::default(),
                unheld_anchors: Default::default(),
            },
        };
        // Per shard, every header it may move through: two sessions' or two
        // of one number, of which the ingest takes the one the chain names.
        let mut vouched: std::collections::BTreeMap<Vec<u8>, Vec<_>> = shards
            .into_iter()
            .map(|(address, headers)| (address, headers.into_values().collect()))
            .collect();
        // Execution has judged the previous frame's session headers: the ones
        // it went through move their shards now. Read from the stored frame
        // and committed state, so a restart in between changes nothing.
        let previous = frame_number.saturating_sub(1);
        let mut passed_over = Default::default();
        if follows_executed_tip_at(previous) {
            let cursor = crdt
                .read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
                .ok();
            let height = |address: &[u8]| {
                quil_engine::archive_ingest::lock_ingest(ingest).materialized_height(address)
            };
            match clock.get_global_clock_frame(previous) {
                // Held by its header alone, its list would read as empty and
                // move no shard.
                Ok(executed) if quil_store::lacks_its_requests(&executed) => {
                    unheld_anchors.insert(previous);
                }
                Ok(executed) => {
                    let followed =
                        executed_shard_headers(&executed, clock.as_ref(), &state, height)?;
                    unheld_anchors.extend(followed.unheld_anchors);
                    passed_over = followed.passed_over;
                    for header in followed.taken {
                        vouched
                            .entry(header.address.clone())
                            .or_default()
                            .push(header);
                    }
                }
                // Which headers it carried is unknown without the record:
                // waited for, like a header's anchor.
                Err(_) if settling || (previous > 0 && cursor == Some(previous)) => {
                    unheld_anchors.insert(previous);
                }
                Err(_) => {}
            }
        }
        let vouch = sequencing.elapsed();
        // Verify the frames' confidential proofs before taking the ingest:
        // a batch shield takes about two minutes, and while a backlog of
        // them verified under it, gossip ingest, its retry pass and the gap
        // fetch's admission waited too (2026-10-28, from 945,000). The
        // locked pass below then finds their verdicts cached, and verifies
        // itself whatever this left.
        let _pass = quil_engine::archive_preverify::SequencedPass::begin();
        // Marked for the watchdog: this does not hold the ingest lock.
        let preverify = probe::section(ProbeSection::SequencedPreverify);
        let targets: Vec<(Vec<u8>, u64)> = vouched
            .iter()
            .filter_map(|(address, headers)| {
                headers
                    .iter()
                    .map(|header| header.frame_number)
                    .max()
                    .map(|through| (address.clone(), through))
            })
            .collect();
        quil_engine::archive_preverify::preverify_through(ingest, frame_number, &targets);
        drop(preverify);
        let preverified = sequencing.elapsed();
        let mut ingest = quil_engine::archive_ingest::lock_ingest(ingest);
        let locked = sequencing.elapsed();
        // Marked for the watchdog: gossip ingest waits for the lock this holds.
        let sequenced = probe::section(ProbeSection::SequencedIngest);
        let headers_vouched: usize = vouched.values().map(|headers| headers.len()).sum();
        let _ = quil_engine::archive_ingest::take_materialize_steps();
        let _ = quil_hypergraph::take_commit_timing();
        let mut missing = Vec::new();
        // Anchors of parked frames: unverified, so fetched last.
        let mut parked_anchors = std::collections::BTreeSet::new();
        for (address, headers) in vouched {
            let Some(through) = headers.iter().map(|header| header.frame_number).max() else {
                continue;
            };
            let reached = match ingest.materialize_through_carried(&address, headers, frame_number)
            {
                // A record this archive lacks is waited for, like a header's
                // anchor, not reported as an ingest failure.
                Err(error) => match error.missing_global_record_frame() {
                    Some(record) if clock.get_global_clock_frame(record).is_err() => {
                        unheld_anchors.insert(record);
                        continue;
                    }
                    _ => return Err(error),
                },
                Ok(reached) => reached,
            };
            if !reached {
                parked_anchors.extend(
                    ingest
                        .next_frame_anchor(&address)
                        .filter(|&anchor| anchor < frame_number),
                );
                let held = ingest.materialized_height(&address).unwrap_or(0);
                missing.push(format!(
                    "{}: frame {} of {through}",
                    hex::encode(&address),
                    held + 1
                ));
            }
        }
        drop(sequenced);
        if std::env::var_os("QUIL_MAT_STAGE_TIMING").is_some() {
            log_sequenced_parts(
                frame_number,
                headers_vouched,
                [
                    vouch,
                    preverified - vouch,
                    locked - preverified,
                    sequencing.elapsed() - locked,
                ],
                &quil_engine::archive_ingest::take_materialize_steps(),
                &quil_hypergraph::take_commit_timing(),
            );
        }
        *records.lock().unwrap_or_else(|p| p.into_inner()) = IngestWait {
            needed: unheld_anchors.iter().copied().collect(),
            parked: parked_anchors.into_iter().collect(),
        };
        if missing.is_empty() && unheld_anchors.is_empty() {
            use std::sync::atomic::Ordering::Relaxed;
            let mut wait = wait.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let ended = ended_wait(&mut wait, frame_number);
            if let Some(waited) = ended.filter(|_| settling) {
                info!(
                    frame = previous,
                    waited_secs = waited.as_secs(),
                    "published GLOBAL frame's shard headers moved their shards; proposals and votes may build on it"
                );
            } else if let Some(waited) = ended {
                info!(
                    frame = frame_number,
                    waited_secs = waited.as_secs(),
                    "GLOBAL frame has every frame it waited for; it can execute"
                );
            }
            drop(wait);
            // The hook runs again on every attempt at this frame.
            if !passed_over.is_empty() && passed_over_logged.swap(previous, Relaxed) != previous {
                log_passed_over(previous, &passed_over);
            }
            return Ok(true);
        }
        drop(ingest);
        let mut lookahead = lookahead
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if lookahead.as_ref().is_none_or(|(frame, read, _)| {
            *frame != frame_number || read.elapsed() >= LOOKAHEAD_REFRESH
        }) {
            let targets = upcoming_shard_frames(clock.as_ref(), frame_number, LOOKAHEAD_FRAMES);
            *lookahead = Some((frame_number, std::time::Instant::now(), targets));
        }
        if let Some((_, _, targets)) = lookahead.as_ref() {
            let mut ingest =
                quil_engine::archive_ingest::lock_ingest(cell.get().expect("checked above"));
            for (address, &through) in targets {
                if let Err(error) = ingest.prefetch_through(address, through) {
                    tracing::debug!(%error, address = %hex::encode(address), "application frame prefetch skipped");
                }
            }
        }
        drop(lookahead);
        let mut wait = wait.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = std::time::Instant::now();
        if settling && wait.as_ref().is_none_or(|state| state.0 != frame_number) {
            info!(
                frame = previous,
                ?missing,
                ?unheld_anchors,
                scope = "this archive",
                until = "its application frame ingest and GLOBAL record backfill supply them",
                "published GLOBAL frame's shard headers wait for records this archive lacks; \
                 proposals and votes on it wait too"
            );
            // Logged, so its end is too.
            *wait = Some((frame_number, now, Some(now)));
        }
        let (_, since, logged) = match wait.as_mut() {
            Some(state) if state.0 == frame_number => state,
            _ => wait.insert((frame_number, now, None)),
        };
        if since.elapsed() >= QUIET_WAIT
            && logged.is_none_or(|at| at.elapsed() >= WAIT_LOG_INTERVAL)
        {
            *logged = Some(now);
            if !missing.is_empty() {
                warn!(
                    frame = frame_number,
                    settling_previous = settling,
                    waited_secs = since.elapsed().as_secs(),
                    ?missing,
                    "GLOBAL frame waits for application frames this archive has not ingested"
                );
            }
            if !unheld_anchors.is_empty() {
                warn!(
                    frame = frame_number,
                    settling_previous = settling,
                    waited_secs = since.elapsed().as_secs(),
                    ?unheld_anchors,
                    scope = "this archive",
                    until = "its GLOBAL record backfill supplies them",
                    "GLOBAL frame waits for GLOBAL frames its shard headers or their \
                     application frames name, which this archive's clock lacks"
                );
            }
        }
        Ok(false)
    };
    let sequence = Arc::new(sequence);
    let settle = sequence.clone();
    quil_engine::global_finalization::SequencedIngest::new(move |frame| {
        let frame_number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        sequence(frame_number, Some(frame))
    })
    // As the pass before the next frame does it: the ingest takes a header
    // only from a GLOBAL frame below the one it is given.
    .with_settle(move |published| settle(published.saturating_add(1), None))
}

/// The GLOBAL frame that waits for frames this archive lacks, since when, and
/// when that was last logged.
type GlobalWait = (u64, std::time::Instant, Option<std::time::Instant>);

/// End `wait`, as GLOBAL frame `frame_number` lacks nothing: how long it
/// waited, when its wait was logged.
fn ended_wait(wait: &mut Option<GlobalWait>, frame_number: u64) -> Option<std::time::Duration> {
    let (frame, since, logged) = wait.take()?;
    (frame == frame_number && logged.is_some()).then(|| since.elapsed())
}

/// Whether the session headers GLOBAL frame `frame_number` carries move their
/// shards only once it has executed
/// ([`quil_execution::global_intrinsic::handoff::follow_executed_tip_frame`]).
fn follows_executed_tip_at(frame_number: u64) -> bool {
    frame_number >= quil_execution::global_intrinsic::handoff::follow_executed_tip_frame()
}

/// What a GLOBAL frame's shard headers require before it executes.
struct VouchedHeaders {
    /// Per shard: the headers vouched for, by frame number. The highest is
    /// the frame to materialize through; any of them whose body no endpoint
    /// serves can be rebuilt if it carried no requests.
    shards: std::collections::BTreeMap<
        Vec<u8>,
        std::collections::HashMap<u64, quil_types::proto::global::FrameHeader>,
    >,
    /// Anchors inside the frame's window that this archive lacks. Execution
    /// cannot judge a header anchored to one either, and a frame number is
    /// only a claim until it can, so the frame waits for them.
    unheld_anchors: std::collections::BTreeSet<u64>,
}

/// The parts of one GLOBAL frame's sequenced application-frame ingest
/// (`QUIL_MAT_STAGE_TIMING`), which runs between GLOBAL frames: `parts` are
/// the header checks, the proof preverify, the ingest lock wait and the
/// materializations; `steps` and `commits` sum the materializations' steps
/// and their CRDT commits' parts.
fn log_sequenced_parts(
    frame_number: u64,
    headers: usize,
    parts: [std::time::Duration; 4],
    steps: &quil_engine::archive_ingest::MaterializeStepSum,
    commits: &quil_hypergraph::CommitTiming,
) {
    let ms = |d: std::time::Duration| d.as_millis() as u64;
    let [vouch, preverify, lock_wait, materialize] = parts;
    tracing::info!(
        frame = frame_number,
        headers,
        total_ms = ms(vouch + preverify + lock_wait + materialize),
        vouch_ms = ms(vouch),
        preverify_ms = ms(preverify),
        lock_wait_ms = ms(lock_wait),
        materialize_ms = ms(materialize),
        app_frames = steps.frames,
        empty_app_frames = steps.empty,
        app_frames_ms = ms(steps.total),
        app_preverify_ms = ms(steps.preverify),
        app_pricing_ms = ms(steps.pricing),
        app_process_ms = ms(steps.process),
        app_commit_ms = ms(steps.commit),
        app_fold_ms = ms(steps.fold),
        app_report_ms = ms(steps.report),
        app_report_reads = steps.report_reads,
        app_link_check_ms = ms(steps.link_check),
        app_unnamed_ms = ms(steps.unnamed(commits.total())),
        crdt_commits = commits.commits,
        crdt_commit_ms = ms(commits.total()),
        crdt_lock_wait_ms = ms(commits.lock_wait),
        crdt_setup_ms = ms(commits.setup),
        crdt_shards_ms = ms(commits.prover_shard + commits.other_shards),
        crdt_shards = commits.other_shard_count,
        crdt_buckets_ms = ms(commits.buckets),
        crdt_records_ms = ms(commits.records),
        crdt_write_ms = ms(commits.write),
        crdt_after_ms = ms(commits.after),
        "MAT stage: application frames sequenced before this GLOBAL frame (header checks, proof preverify, ingest lock wait, materializations; app_frames_ms is preverify, pricing, process, fold, report, link check, crdt_commit_ms and app_unnamed_ms)"
    );
}

/// The shard headers GLOBAL frame `frame` carries, in its order.
fn shard_headers(
    frame: &quil_types::proto::global::GlobalFrame,
) -> impl Iterator<Item = &quil_types::proto::global::FrameHeader> {
    use quil_types::proto::global::message_request::Request;
    frame
        .requests
        .iter()
        .flat_map(|bundle| bundle.requests.iter())
        .filter_map(|request| match request.request.as_ref() {
            Some(Request::Shard(header)) => Some(header),
            _ => None,
        })
}

/// Whether a session certified `op`. A certificate of a positive generation
/// names one, authorized or not; generation zero is a legacy certificate
/// unless its shard has a session of that generation.
fn certified_by_session(
    state: &quil_execution::hypergraph_state::HypergraphState,
    op: &quil_execution::global_intrinsic::frame_header::FrameHeader,
) -> bool {
    use quil_cw_consensus::app_cert;
    let generation = app_cert::unwrap_cert_from_header(&op.public_key_signature_bls48581)
        .and_then(app_cert::unverified_finalization_epoch);
    match generation {
        None => false,
        Some(0) => matches!(certifying_session(state, op), Ok(Some(_))),
        Some(_) => true,
    }
}

/// The session whose certificate a header carries, against committed state.
struct Certifying {
    session: quil_cw_consensus::handoff::Session,
    /// Only history accepts the header now
    /// ([`frames::verify_history`]): its session sealed at a higher view than
    /// the header's own, so its execution preceded that seal.
    ///
    /// [`frames::verify_history`]: quil_execution::global_intrinsic::handoff::frames::verify_history
    sealed_since: bool,
}

/// The authorized session whose certificate `op` carries. `None` for a legacy
/// certificate, and for a header that does not verify, whatever is wrong with
/// it: a pass over a frame's headers goes on. An error is this node's, its
/// state unavailable or unreadable, and ends the pass until a retry.
fn certifying_session(
    state: &quil_execution::hypergraph_state::HypergraphState,
    op: &quil_execution::global_intrinsic::frame_header::FrameHeader,
) -> quil_types::error::Result<Option<Certifying>> {
    use quil_execution::global_intrinsic::handoff::frames;
    let Some(certificate) =
        quil_cw_consensus::app_cert::unwrap_cert_from_header(&op.public_key_signature_bls48581)
    else {
        return Ok(None);
    };
    let Ok(digest) = quil_crypto::poseidon::hash_bytes_to_32(&op.output) else {
        return Ok(None);
    };
    let claim = frames::FrameClaim {
        filter: &op.address,
        frame: op.frame_number,
        view: op.rank,
        parent: &op.parent_selector,
        digest,
    };
    let certifying = |verified: Option<frames::VerifiedFrame>, sealed_since| {
        verified.map(|verified| Certifying {
            session: verified.session,
            sealed_since,
        })
    };
    match frames::verify(state, &claim, certificate) {
        Ok(verified) => return Ok(certifying(verified, false)),
        Err(error) if error.is_execution_unavailable() => return Err(error),
        Err(_) => {}
    }
    match frames::verify_history(state, &claim, certificate) {
        Ok(verified) => Ok(certifying(verified, true)),
        Err(error) if error.is_execution_unavailable() => Err(error),
        Err(_) => Ok(None),
    }
}

/// What the seals a GLOBAL frame carries name, whether or not execution
/// accepted them.
#[derive(Default)]
struct CarriedSeals {
    /// The requests sealed for: accepting the last seal of one authorizes the
    /// request's target sessions.
    requests: std::collections::BTreeSet<[u8; 32]>,
    /// The sessions whose seal carries drain headers, which advance the
    /// session's executed tip as a shard header does.
    drained: std::collections::BTreeSet<[u8; 32]>,
    /// Those drain headers.
    drain: Vec<quil_execution::global_intrinsic::frame_header::FrameHeader>,
}

impl CarriedSeals {
    fn of(frame: &quil_types::proto::global::GlobalFrame) -> Self {
        use quil_execution::global_intrinsic::{
            frame_header::FrameHeader, handoff::SealSubmission,
        };
        use quil_types::proto::global::message_request::Request;
        let mut seals = Self::default();
        for request in frame.requests.iter().flat_map(|bundle| &bundle.requests) {
            let Some(Request::CommitteeHandoff(payload)) = request.request.as_ref() else {
                continue;
            };
            // Execution refuses one that does not decode.
            let Ok(carried) = SealSubmission::from_canonical_bytes(payload) else {
                continue;
            };
            let seal = &carried.submission.seal;
            seals.requests.insert(seal.request);
            if !carried.drain.is_empty() {
                seals.drained.insert(seal.session);
            }
            // Execution refuses a drain with one that does not decode.
            seals.drain.extend(
                carried
                    .drain
                    .iter()
                    .filter_map(|bytes| FrameHeader::from_canonical_bytes(bytes).ok()),
            );
        }
        seals
    }
}

/// How the shards follow one executed GLOBAL frame ([`executed_shard_headers`]).
#[derive(Default)]
struct ExecutedHeaders {
    /// The headers that move their shards.
    taken: Vec<quil_types::proto::global::FrameHeader>,
    /// Anchors this archive lacks (it took its state from a peer): without
    /// one a header cannot be told from a rewritten copy.
    unheld_anchors: std::collections::BTreeSet<u64>,
    /// Shard and frame of the headers that do not though execution may have
    /// gone through them ([`Followed::PassedOver`], [`ChainTop::Unnamed`]).
    passed_over: std::collections::BTreeSet<(Vec<u8>, u64)>,
}

/// How a shard follows one header of an executed GLOBAL frame.
enum Followed {
    /// The shard moves through it, if it is on the parent chain of this
    /// executed tip ([`chain_top`]).
    Taken(ExecutedTip),
    /// The clock lacks its anchor: not judged yet.
    UnheldAnchor(u64),
    /// Execution went through it, but whether the frame's voters could check
    /// it before the frame executed is not certain, so its body is not waited
    /// for. The shard's next executed header brings the frame.
    PassedOver,
    /// Execution refused it, or this copy of it is not the one certified.
    No,
}

/// The executed tip of a session, at or above a header of its.
#[derive(Clone, Copy)]
struct ExecutedTip {
    session: [u8; 32],
    frame: u64,
    digest: [u8; 32],
}

/// Which session headers of `executed`, the GLOBAL frame `state` was last
/// committed at, move their shards above the height each has (`height`).
/// Every archive answers alike: from the stored frame and committed state.
/// Each header is judged by [`follow_executed_header`], then a session's by
/// the parent chain of its executed tip ([`chain_top`]). An error is this
/// node's and ends the pass until a retry.
fn executed_shard_headers(
    executed: &quil_types::proto::global::GlobalFrame,
    clock: &dyn quil_types::store::ClockStore,
    state: &quil_execution::hypergraph_state::HypergraphState,
    height: impl Fn(&[u8]) -> quil_types::error::Result<u64>,
) -> quil_types::error::Result<ExecutedHeaders> {
    use rayon::prelude::*;
    let number = executed.header.as_ref().map_or(0, |h| h.frame_number);
    let seals = CarriedSeals::of(executed);
    let mut above = Vec::new();
    for header in shard_headers(executed) {
        if header.frame_number > height(&header.address)? {
            above.push(header);
        }
    }
    // Each check only reads and verifies a certificate, as in
    // `vouched_shard_headers`; the answers are taken in the frame's order.
    let answers: Vec<quil_types::error::Result<Followed>> = above
        .par_iter()
        .map(|header| follow_executed_header(header, number, &seals, clock, state))
        .collect();
    let mut followed = ExecutedHeaders::default();
    let mut taken = Vec::new();
    let mut sessions = std::collections::BTreeMap::<[u8; 32], (ExecutedTip, Vec<_>)>::new();
    for (header, answer) in above.into_iter().zip(answers) {
        match answer? {
            Followed::Taken(tip) => {
                let digest = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?;
                taken.push((header, digest, tip.session));
                let (_, headers) = sessions
                    .entry(tip.session)
                    .or_insert_with(|| (tip, Vec::new()));
                headers.push((header.frame_number, digest));
            }
            Followed::UnheldAnchor(anchor) => {
                followed.unheld_anchors.insert(anchor);
            }
            Followed::PassedOver => {
                followed
                    .passed_over
                    .insert((header.address.clone(), header.frame_number));
            }
            Followed::No => {}
        }
    }
    let mut tops = std::collections::BTreeMap::new();
    for (session, (tip, headers)) in sessions {
        let top = chain_top(executed, &seals, tip, &headers, clock, state)?;
        tops.insert(session, top);
    }
    let mut through = std::collections::BTreeMap::<&[u8], u64>::new();
    for (header, digest, session) in taken {
        match &tops[&session] {
            ChainTop::Named(frame, _) if header.frame_number > *frame => continue,
            ChainTop::Named(frame, named) if header.frame_number == *frame && digest != *named => {
                continue
            }
            ChainTop::Named(..) | ChainTop::Unrecorded => {}
            ChainTop::UnheldAnchors(anchors) => {
                followed.unheld_anchors.extend(anchors);
                continue;
            }
            ChainTop::Unnamed => {
                followed
                    .passed_over
                    .insert((header.address.clone(), header.frame_number));
                continue;
            }
        }
        let highest = through.entry(&header.address).or_default();
        *highest = header.frame_number.max(*highest);
        followed.taken.push(header.clone());
    }
    followed.passed_over.retain(|(address, frame)| {
        through
            .get(address.as_slice())
            .is_none_or(|through| through < frame)
    });
    Ok(followed)
}

/// Where the parent chain of a session's executed tip meets the headers of
/// the session a GLOBAL frame carries at or below it ([`chain_top`]).
enum ChainTop {
    /// At this frame number, in the header of this identity: execution
    /// refused a header above it, or another one at it. Below it the ingest
    /// follows the chain down
    /// ([`quil_engine::archive_ingest::ArchiveAppShardIngest::materialize_through_carried`]).
    Named(u64, [u8; 32]),
    /// A link's anchor is not in the clock: not judged yet.
    UnheldAnchors(Vec<u64>),
    /// Nowhere the frame shows, and no record says which GLOBAL frame reached
    /// the tip, but the session has one header of each number: they are
    /// followed, as the only frames named there.
    Unrecorded,
    /// Nowhere the frame shows: the headers are passed over, not waited for.
    /// Either an earlier GLOBAL frame reached the tip, so this one's execution
    /// refused them all, or which of them it went through is not known.
    Unnamed,
}

/// The header of a session, among `headers` (number and identity) which the
/// GLOBAL frame `executed` carried at or below the session's executed `tip`,
/// that the tip's parent chain names highest. A number at or below the
/// tip does not tell a header execution went through from one it refused: a
/// session may certify two of a number.
///
/// The chain is read down the headers the frame carries and its seals drain,
/// each of which names its parent, bound by its output. A header above the
/// highest one named was refused. Every archive reads the same frame and
/// records, so they answer alike. Only a missing anchor is waited for, and
/// only one execution would read: it refuses a carried header anchored outside
/// the frame's window, and a drained one whose anchor
/// [`handoff::drain_anchor_admitted`] refuses, so such a copy, whose anchor no
/// archive may serve, names nothing.
///
/// [`handoff::drain_anchor_admitted`]: quil_execution::global_intrinsic::handoff::drain_anchor_admitted
fn chain_top(
    executed: &quil_types::proto::global::GlobalFrame,
    seals: &CarriedSeals,
    tip: ExecutedTip,
    headers: &[(u64, [u8; 32])],
    clock: &dyn quil_types::store::ClockStore,
    state: &quil_execution::hypergraph_state::HypergraphState,
) -> quil_types::error::Result<ChainTop> {
    use quil_execution::global_intrinsic::{conversions, frame_header::anchor_in_window, handoff};
    let number = executed.header.as_ref().map_or(0, |h| h.frame_number);
    let mut links = None;
    let (mut frame, mut named) = (tip.frame, tip.digest);
    loop {
        if headers.contains(&(frame, named)) {
            return Ok(ChainTop::Named(frame, named));
        }
        if headers.iter().all(|&(below, _)| below >= frame) {
            break;
        }
        let links = links.get_or_insert_with(|| {
            let carried = shard_headers(executed)
                .map(conversions::frame_header_from_proto)
                .filter(|op| match op.global_frame_number {
                    0 => true,
                    anchor => anchor_in_window(anchor, number),
                });
            let drained = seals.drain.iter().cloned();
            let drained =
                drained.filter(|op| handoff::drain_anchor_admitted(number, op.global_frame_number));
            let mut links = std::collections::HashMap::<_, Vec<_>>::new();
            for op in carried.chain(drained) {
                if let Ok(digest) = quil_crypto::poseidon::hash_bytes_to_32(&op.output) {
                    links.entry((op.frame_number, digest)).or_default().push(op);
                }
            }
            links
        });
        let copies = links.get(&(frame, named)).map_or(&[][..], Vec::as_slice);
        match parent_named(copies, clock) {
            Ok(Some(parent)) => (frame, named) = (frame - 1, parent),
            Ok(None) => break,
            Err(anchors) => return Ok(ChainTop::UnheldAnchors(anchors)),
        }
    }
    let contested = headers
        .iter()
        .any(|&(at, one)| headers.iter().any(|&(n, other)| n == at && other != one));
    let unrecorded = !contested
        && !seals.drained.contains(&tip.session)
        && handoff::session_tip_frame(state, &tip.session)?.is_none();
    Ok(if unrecorded {
        ChainTop::Unrecorded
    } else {
        ChainTop::Unnamed
    })
}

/// The parent the first of `copies`, headers of one output, names whose fields
/// reproduce that output; `None` when none does. `Err` with the anchors the
/// clock lacks while the genuine copy may be one of those: a copy that names
/// an anchor no node holds then does not outlast the genuine one's.
fn parent_named(
    copies: &[quil_execution::global_intrinsic::frame_header::FrameHeader],
    clock: &dyn quil_types::store::ClockStore,
) -> Result<Option<[u8; 32]>, Vec<u64>> {
    use quil_execution::global_intrinsic::prover_shard_update::verify_app_frame_output;
    let mut unheld = Vec::new();
    for op in copies {
        let anchor = match op.global_frame_number {
            0 => Vec::new(),
            anchor => match clock.get_global_clock_frame_header(anchor) {
                Ok(header) => header.output,
                Err(_) => {
                    unheld.push(anchor);
                    continue;
                }
            },
        };
        if verify_app_frame_output(op, &anchor).is_ok() {
            return Ok(<[u8; 32]>::try_from(op.parent_selector.as_slice()).ok());
        }
    }
    if unheld.is_empty() {
        Ok(None)
    } else {
        Err(unheld)
    }
}

/// Whether `header`, which GLOBAL frame `number` carried, moves its shard now
/// that `state` holds what the frame's execution left. It does when
///
/// 1. the session's executed tip is that very frame or a later one, built on
///    it: of the headers below the tip that meet the rest, only those on the
///    tip's parent chain are followed ([`chain_top`]);
/// 2. the certificate check of execution ([`frames::verify`]) still accepts
///    it; and
/// 3. no seal in the frame names the request that authorized its session.
///
/// Together these say that the state before the frame accepted it too: of
/// what that check reads, the frame can only have added the session's end or
/// the session itself, and only a seal adds a session outside a header's own
/// execution. So the frame's voters asked for its bodies before they voted
/// ([`shard_body_fetch`]), and waiting for them here ends.
///
/// A header that meets 1 alone is passed over: its shard's next executed
/// header is built on it and moves the shard through both. A session closing
/// for a split or merge has no next header, so its last frame is also taken
/// where the same is known otherwise:
///
/// - In place of 2, when only history accepts it since the session sealed at
///   a higher view: if it is the executed tip, recorded by this very frame
///   ([`session_tip_frame`]) and not by a seal's drain, execution accepted it
///   by the same check before that seal.
/// - In place of 3, when the split or merge was scheduled before this frame:
///   the session was its source then, so it is not one the frame authorized.
///
/// Of a header that qualifies, this copy's own bytes must pass what execution
/// checks of them: another copy in the frame may be the executed one.
///
/// [`frames::verify`]: quil_execution::global_intrinsic::handoff::frames::verify
/// [`session_tip_frame`]: quil_execution::global_intrinsic::handoff::session_tip_frame
fn follow_executed_header(
    header: &quil_types::proto::global::FrameHeader,
    number: u64,
    seals: &CarriedSeals,
    clock: &dyn quil_types::store::ClockStore,
    state: &quil_execution::hypergraph_state::HypergraphState,
) -> quil_types::error::Result<Followed> {
    use quil_execution::global_intrinsic::{
        conversions, handoff, intrinsic::GlobalIntrinsic, prover_shard_update,
    };
    let op = conversions::frame_header_from_proto(header);
    let Some(Certifying {
        session,
        sealed_since,
    }) = certifying_session(state, &op)?
    else {
        return Ok(Followed::No);
    };
    let id = session.id()?;
    let tip = match handoff::session_tip(state, &id) {
        Ok(Some(tip)) => tip,
        Ok(None) => return Ok(Followed::No),
        Err(error) if error.is_execution_unavailable() => return Err(error),
        // A tip record is written whole, so one that does not decode is this
        // store's corruption. This node's execution refuses every header of
        // the session on it, so none moves its shard here either; failing
        // instead would stop every GLOBAL frame until the store is repaired.
        Err(error) => {
            warn_undecodable_tip(&id, header, number, &error);
            return Ok(Followed::No);
        }
    };
    let is_tip = tip.frame == header.frame_number
        && tip.digest == quil_crypto::poseidon::hash_bytes_to_32(&header.output)?;
    if !is_tip && tip.frame <= header.frame_number {
        return Ok(Followed::No);
    }
    // The certificate names the output; the check binds this copy's other
    // fields to it.
    match GlobalIntrinsic::check_anchor_and_output(Some(clock), number, &op) {
        Ok(()) => {}
        Err(error) if error.is_execution_unavailable() => {
            return Ok(Followed::UnheldAnchor(op.global_frame_number));
        }
        Err(_) => return Ok(Followed::No),
    }
    let own_bytes = prover_shard_update::verify_header_relays(number, &op)
        .and_then(|()| GlobalIntrinsic::decode_storage_attestation(&op).map(drop));
    match own_bytes {
        Ok(()) => {}
        Err(error) if error.is_execution_unavailable() => return Err(error),
        Err(_) => return Ok(Followed::No),
    }
    let split_or_merge = handoff::split_or_merge_of(state, &session)?;
    if let Some(origin) = handoff::origin_request(state, &id)? {
        let source_before = split_or_merge
            .as_ref()
            .is_some_and(|request| request.frame < number);
        if seals.requests.contains(&origin) && !source_before {
            return Ok(Followed::PassedOver);
        }
    }
    if sealed_since {
        let executed_here = split_or_merge.is_some()
            && is_tip
            && !seals.drained.contains(&id)
            && handoff::session_tip_frame(state, &id)? == Some(number);
        if !executed_here {
            return Ok(Followed::PassedOver);
        }
    }
    Ok(Followed::Taken(ExecutedTip {
        session: id,
        frame: tip.frame,
        digest: tip.digest,
    }))
}

/// One line for the headers of GLOBAL frame `frame` that
/// [`executed_shard_headers`] passed over, naming only the first few.
fn log_passed_over(frame: u64, passed_over: &std::collections::BTreeSet<(Vec<u8>, u64)>) {
    const PASSED_OVER_NAMED: usize = 8;
    let shards: Vec<String> = passed_over
        .iter()
        .take(PASSED_OVER_NAMED)
        .map(|(address, shard_frame)| format!("{}: frame {shard_frame}", hex::encode(address)))
        .collect();
    info!(
        frame,
        count = passed_over.len(),
        ?shards,
        scope = "every archive alike",
        until = "the shard's next header GLOBAL executes brings the frame too; none comes for a \
                 shard closing for a split or merge, whose stored state then stays without it",
        "archive ingest: shard frames this GLOBAL frame carried are passed over: their sessions \
         were authorized or sealed in the same frame, or it does not show that the executed tip \
         is built on them"
    );
}

/// The warning of [`executed_shard_headers`] for session `id`'s tip record
/// that does not decode, once per session until restart: the record stays
/// corrupt until the store is repaired, and each GLOBAL frame reads it again.
fn warn_undecodable_tip(
    id: &[u8; 32],
    header: &quil_types::proto::global::FrameHeader,
    global_frame: u64,
    error: &quil_types::error::QuilError,
) {
    static WARNED: std::sync::Mutex<std::collections::BTreeSet<[u8; 32]>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let first = WARNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(*id);
    if first {
        tracing::warn!(
            session = %hex::encode(id),
            shard = %hex::encode(&header.address),
            shard_frame = header.frame_number,
            global_frame,
            error = %error,
            "archive ingest: this node's hypergraph store holds a session tip record that does not decode, so the shard does not move through the session's headers, as this node's GLOBAL execution refuses them; check the store's disk for errors and, if it persists, restore the store from a healthy archive: {} (logged once per session until restart)",
            quil_forest::restore_keeps!()
        );
    }
}

/// The headers `frame` vouches for: each passes [`vouch_shard_header`]. The
/// certificate signs only the view and the digest of the output, so a
/// header's other fields, the frame number the hook waits for among them,
/// count only once they reproduce that output: a rewritten copy of a genuine
/// header, whose certificate still verifies, requires nothing. From the
/// follow executed tip frame ([`follows_executed_tip_at`]) a session's header
/// is not judged here: only its anchor is required, which its execution reads,
/// and its shard moves once the frame has executed
/// ([`executed_shard_headers`]). A legacy header, which leaves no executed tip
/// to follow, still moves its shard here; mainnet accepts none from the
/// committee-handoff flag day.
fn vouched_shard_headers(
    frame: &quil_types::proto::global::GlobalFrame,
    frame_number: u64,
    clock: &dyn quil_types::store::ClockStore,
    state: &quil_execution::hypergraph_state::HypergraphState,
    frame_prover: &dyn quil_types::crypto::FrameProver,
    prover_registry: &quil_execution::SharedProverRegistry,
) -> quil_types::error::Result<VouchedHeaders> {
    use rayon::prelude::*;
    let mut vouched = VouchedHeaders {
        shards: Default::default(),
        unheld_anchors: Default::default(),
    };
    let headers: Vec<&quil_types::proto::global::FrameHeader> = shard_headers(frame).collect();
    let follows = follows_executed_tip_at(frame_number);
    // Each check only reads (the clock, committed state, the registry) and
    // verifies a certificate, so the frame's headers are checked at once;
    // their verdicts are taken in the frame's order, as one by one.
    let verdicts: Vec<Option<HeaderVouch>> = headers
        .par_iter()
        .map(|header| {
            use quil_execution::global_intrinsic::{conversions, intrinsic::GlobalIntrinsic};
            let op = conversions::frame_header_from_proto(header);
            if follows && certified_by_session(state, &op) {
                return GlobalIntrinsic::check_anchor_and_output(Some(clock), frame_number, &op)
                    .err()
                    .filter(|error| error.is_execution_unavailable())
                    .map(|_| HeaderVouch::UnheldAnchor(op.global_frame_number));
            }
            Some(vouch_shard_header(
                header,
                frame_number,
                clock,
                state,
                frame_prover,
                prover_registry,
            ))
        })
        .collect();
    for (header, verdict) in headers.into_iter().zip(verdicts) {
        match verdict {
            Some(HeaderVouch::Vouched) => {
                vouched
                    .shards
                    .entry(header.address.clone())
                    .or_default()
                    .insert(header.frame_number, header.clone());
            }
            Some(HeaderVouch::UnheldAnchor(anchor)) => {
                vouched.unheld_anchors.insert(anchor);
            }
            Some(HeaderVouch::Unavailable(_) | HeaderVouch::Refused(_)) | None => {}
        }
    }
    Ok(vouched)
}

/// What GLOBAL execution of frame `frame_number` makes of one shard header
/// it carries ([`vouch_shard_header`]).
#[derive(Debug)]
enum HeaderVouch {
    /// Its anchor, output and certificate check.
    Vouched,
    /// Its anchor, inside the frame's window, is missing from this node's
    /// clock: not judged yet.
    UnheldAnchor(u64),
    /// Its certificate could not be checked yet (state or registry
    /// unavailable): not judged yet.
    Unavailable(String),
    /// Execution refuses it.
    Refused(String),
}

/// The check [`vouched_shard_headers`] applies to each header: what GLOBAL
/// execution checks first ([`GlobalIntrinsic::check_anchor_and_output`]),
/// then the certificate against the shard's session. A header whose fee
/// vote is out of bounds is refused by the first: execution only fences its
/// session and executes nothing of the frame. A GLOBAL voter applies the same
/// check before it asks for a header's bodies ([`shard_body_fetch`]), so a
/// header execution would vouch for is always fetched.
///
/// [`GlobalIntrinsic::check_anchor_and_output`]: quil_execution::global_intrinsic::intrinsic::GlobalIntrinsic::check_anchor_and_output
fn vouch_shard_header(
    header: &quil_types::proto::global::FrameHeader,
    frame_number: u64,
    clock: &dyn quil_types::store::ClockStore,
    state: &quil_execution::hypergraph_state::HypergraphState,
    frame_prover: &dyn quil_types::crypto::FrameProver,
    prover_registry: &quil_execution::SharedProverRegistry,
) -> HeaderVouch {
    use quil_execution::global_intrinsic::{
        conversions, intrinsic::GlobalIntrinsic, prover_shard_update,
    };
    let op = conversions::frame_header_from_proto(header);
    match GlobalIntrinsic::check_anchor_and_output(Some(clock), frame_number, &op) {
        Ok(()) => {}
        Err(error) if error.is_execution_unavailable() => {
            return HeaderVouch::UnheldAnchor(op.global_frame_number);
        }
        Err(error) => return HeaderVouch::Refused(error.to_string()),
    }
    let committee_frame = if op.global_frame_number > 0 {
        op.global_frame_number
    } else {
        frame_number
    };
    match prover_shard_update::verify_frame_header_session(
        state,
        &op,
        frame_prover,
        &quil_crypto::FalconKeyConstructor,
        prover_registry,
        committee_frame,
        frame_number,
    ) {
        Ok(_) => {}
        Err(error) if error.is_execution_unavailable() => {
            return HeaderVouch::Unavailable(error.to_string());
        }
        Err(error) => return HeaderVouch::Refused(error.to_string()),
    }
    HeaderVouch::Vouched
}

/// Which shard headers a GLOBAL proposal may carry: those whose application
/// frame bodies this archive's ingest holds
/// (`ArchiveAppShardIngest::holds_bodies_through`), the bodies sequenced
/// ingest waits for before the GLOBAL frame executes, with the application
/// frames executing each makes archives materialize. Read from what the
/// ingest publishes (`HeldBodies`), never by waiting for the ingest: a
/// proposal holds the GLOBAL execution lease, and it used to wait up to 2 s
/// for the ingest, which sequenced execution holds while it materializes, and
/// then carry no shard header at all (2026-10-27: most proposals of every
/// archive). Headers the ingest has not published bodies for are left to it,
/// which asks for the frames they lack on its next retry pass.
///
/// On a test network (`network` other than 0), while the file
/// `QUIL_DEVNET_HOLD_SHARD_HEADERS_FILE` names exists, no shard header is
/// reported held for this archive's proposals: a devnet holds shard
/// inclusion back with it, to check that shards whose headers were held back
/// past the frame buffer recover ([`body_availability_holding`]). While the
/// file `QUIL_DEVNET_HOLD_VOTE_BODIES_FILE` names exists, this archive's
/// voter finds no shard body held, to check how GLOBAL fares when voters lack
/// the bodies a proposal's headers need.
fn shard_body_availability(
    cell: AppIngestCell,
    network: u8,
) -> quil_engine::leader_provider::ShardBodyAvailability {
    let devnet_file = |name: &str| {
        (network != 0)
            .then(|| std::env::var_os(name))
            .flatten()
            .map(std::path::PathBuf::from)
    };
    body_availability_holding(
        cell,
        devnet_file("QUIL_DEVNET_HOLD_SHARD_HEADERS_FILE"),
        devnet_file("QUIL_DEVNET_HOLD_VOTE_BODIES_FILE"),
    )
}

/// [`shard_body_availability`], holding shard headers back from this
/// archive's proposals while `hold_file` exists, and answering this archive's
/// voter that it holds no shard body while `vote_hold_file` exists. Each
/// file acts on its side only: a voter's check ignores `hold_file`, since
/// an archive holding headers back from its proposals declined every
/// proposal carrying one, and a devnet holding on some archives stalled
/// GLOBAL.
fn body_availability_holding(
    cell: AppIngestCell,
    hold_file: Option<std::path::PathBuf>,
    vote_hold_file: Option<std::path::PathBuf>,
) -> quil_engine::leader_provider::ShardBodyAvailability {
    use quil_engine::archive_ingest::HeldBodies;
    use quil_engine::leader_provider::ShardBodyNeed;
    use std::sync::TryLockError;
    let held: std::sync::OnceLock<HeldBodies> = std::sync::OnceLock::new();
    Arc::new(move |needs: &[ShardBodyNeed]| {
        if needs.is_empty() {
            return Vec::new();
        }
        let Some(ingest) = cell.get() else {
            return vec![None; needs.len()]; // not built yet: nothing executes
        };
        let hold = hold_file.as_ref().is_some_and(|file| file.exists());
        if hold && !needs.iter().any(|need| need.vote) {
            debug!(
                shard_headers = needs.len(),
                "devnet: shard headers held back while QUIL_DEVNET_HOLD_SHARD_HEADERS_FILE exists"
            );
            return vec![None; needs.len()];
        }
        let vote_hold = vote_hold_file.as_ref().is_some_and(|file| file.exists());
        if vote_hold && needs.iter().all(|need| need.vote) {
            debug!(
                shard_headers = needs.len(),
                "devnet: shard bodies reported unheld to this voter while QUIL_DEVNET_HOLD_VOTE_BODIES_FILE exists"
            );
            return vec![None; needs.len()];
        }
        // The handle, once: never wait for the ingest, which a proposal asks
        // under the GLOBAL execution lease and a voter on its vote check.
        let held = match held.get() {
            Some(held) => held,
            None => match ingest.try_lock() {
                Ok(guard) => held.get_or_init(|| guard.held_bodies()),
                Err(TryLockError::Poisoned(poisoned)) => {
                    held.get_or_init(|| poisoned.into_inner().held_bodies())
                }
                Err(TryLockError::WouldBlock) => {
                    quil_engine::inclusion_summary::note_gate_unavailable(needs.len());
                    return vec![None; needs.len()];
                }
            },
        };
        needs
            .iter()
            .map(|need| {
                if need.vote {
                    (!vote_hold).then(|| held.held_for_vote(need)).flatten()
                } else if hold {
                    None
                } else {
                    held.frames_held_for(need)
                }
            })
            .collect()
    })
}

/// A shard header a GLOBAL proposal carries, by its digest, and the number of
/// the GLOBAL frame proposed ([`VoteVerdicts`]).
type VerdictKey = ([u8; 32], u64);

/// A GLOBAL voter's verdicts on the shard headers proposals carry
/// ([`shard_body_fetch`]), so a recheck of a deferred vote verifies nothing
/// again: the last [`Self::KEPT`] definite ones (vouched or refused), and a
/// header whose certificate could not be checked yet until
/// [`Self::UNJUDGED_RETRY`] has passed. A header whose anchor this archive's
/// clock lacks is not remembered: it is judged again on every check, which
/// ends at the clock lookup.
#[derive(Default)]
struct VoteVerdicts {
    /// Oldest first: `Some(vouched)` once judged, `None` until the instant.
    known: std::sync::Mutex<
        std::collections::VecDeque<(VerdictKey, Option<bool>, std::time::Instant)>,
    >,
}

impl VoteVerdicts {
    /// How many verdicts are kept, well above the headers one check asks
    /// about (`VOTE_BODY_ASKS` in the leader provider).
    const KEPT: usize = 256;
    /// How long a header whose certificate could not be checked is answered
    /// as such before it is judged again.
    const UNJUDGED_RETRY: std::time::Duration = std::time::Duration::from_secs(2);

    /// Whether GLOBAL execution would vouch for `key`'s header: remembered,
    /// or judged at `now` by `judge`, told whether the header was never
    /// judged before; `Err` says why it is not judged yet.
    fn vouched(
        &self,
        key: VerdictKey,
        now: std::time::Instant,
        judge: impl FnOnce(bool) -> HeaderVouch,
    ) -> Result<bool, quil_engine::leader_provider::ShardBodyAsk> {
        use quil_engine::leader_provider::ShardBodyAsk;
        let cached = self
            .known
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|(seen, _, _)| *seen == key)
            .map(|&(_, judged, retry)| (judged, retry));
        match cached {
            Some((Some(vouched), _)) => return Ok(vouched),
            Some((None, retry)) if retry > now => return Err(ShardBodyAsk::Unavailable),
            _ => {}
        }
        let judged = match judge(cached.is_none()) {
            HeaderVouch::Vouched => Some(true),
            HeaderVouch::Refused(_) => Some(false),
            HeaderVouch::UnheldAnchor(anchor) => {
                return Err(ShardBodyAsk::UnheldAnchor { anchor });
            }
            HeaderVouch::Unavailable(_) => None,
        };
        let mut known = self.known.lock().unwrap_or_else(|p| p.into_inner());
        known.retain(|(seen, _, _)| *seen != key);
        if known.len() >= Self::KEPT {
            known.pop_front();
        }
        known.push_back((key, judged, now + Self::UNJUDGED_RETRY));
        judged.ok_or(ShardBodyAsk::Unavailable)
    }
}

/// [`vouch_shard_header`] against this node's live clock, state and prover
/// registry, as a GLOBAL voter judges a proposal's header
/// ([`shard_body_fetch`]); a refusal only as [`judged_at_parent`] keeps it.
fn live_header_judge(
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
    prover_registry: Arc<quil_execution::SharedProverRegistry>,
    clock: Arc<dyn quil_types::store::ClockStore>,
) -> impl Fn(&quil_types::proto::global::FrameHeader, u64) -> HeaderVouch + Send + Sync + 'static {
    move |header, frame_number| {
        let verdict = vouch_shard_header(
            header,
            frame_number,
            clock.as_ref(),
            &quil_execution::hypergraph_state::HypergraphState::new(crdt.clone()),
            frame_prover.as_ref(),
            &prover_registry,
        );
        let executed = crdt
            .read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
            .ok();
        judged_at_parent(verdict, executed, frame_number)
    }
}

/// A voter's verdict on a header of proposed GLOBAL frame `frame_number`,
/// judged against state executed through GLOBAL frame `executed`. Sequenced
/// ingest judges it against the state the proposal's parent left
/// ([`vouched_shard_headers`]), and a refused header does not hold the vote
/// ([`ShardBodyAsk::Refused`]): a refusal found against any other state, the
/// session or registry a later or earlier frame left, could let the vote
/// pass without bodies execution then waits for. It is not judged yet
/// ([`HeaderVouch::Unavailable`]), so it holds the vote and is judged again.
///
/// [`ShardBodyAsk::Refused`]: quil_engine::leader_provider::ShardBodyAsk::Refused
fn judged_at_parent(verdict: HeaderVouch, executed: Option<u64>, frame_number: u64) -> HeaderVouch {
    match verdict {
        HeaderVouch::Refused(error) if executed != frame_number.checked_sub(1) => {
            HeaderVouch::Unavailable(format!(
                "refused ({error}) against the state of GLOBAL frame {}, not the proposed frame's \
                 parent",
                executed.map_or_else(|| "unknown".to_string(), |executed| executed.to_string())
            ))
        }
        verdict => verdict,
    }
}

/// How a GLOBAL voter asks for the bodies of a shard header a proposal
/// carries and this archive lacks
/// ([`quil_engine::leader_provider::ShardBodyFetch`]): once GLOBAL execution
/// of the proposed frame would vouch for the header (`judge`; in production
/// [`live_header_judge`], the check sequenced ingest waits by), the ingest
/// asks for its frames at once on the gap queue, for any shard
/// (`ArchiveAppShardIngest::ask_for_vote`), and says what it did. Never waits
/// for the ingest, which sequenced execution holds while it materializes: the
/// voter asks again on each recheck of its deferred vote while it is held.
/// The voter does not hold the GLOBAL execution lease here (it takes it after
/// this check, to execute the proposal), so the header is judged against the
/// live clock, state and prover registry. A refused header does not hold the
/// vote, so a refusal stands only when this node has executed exactly the
/// proposal's parent, the state execution judges it against
/// ([`judged_at_parent`]); against any other it is judged again later.
///
/// Verdicts are remembered ([`VoteVerdicts`]), so a recheck verifies nothing
/// again: a refusal answered from them is [`ShardBodyAsk::RefusedBefore`],
/// which costs the voter's per-check bound nothing. A header execution
/// refuses is never asked for and warned once; sequenced ingest never waits
/// for its bodies, so it does not hold the vote either. A header not judged
/// yet (its anchor missing from this archive's clock, or its session
/// unreadable) is neither remembered for good nor blamed on the leader: it is
/// judged again on a later check. A header whose frame, or a parent below
/// it, this archive holds as another frame is answered
/// [`ShardBodyAsk::OtherFrame`]: its vote waits for the named frame.
fn shard_body_fetch(
    cell: AppIngestCell,
    judge: impl Fn(&quil_types::proto::global::FrameHeader, u64) -> HeaderVouch + Send + Sync + 'static,
) -> quil_engine::leader_provider::ShardBodyFetch {
    use quil_engine::archive_ingest::HeldMismatch;
    use quil_engine::leader_provider::ShardBodyAsk;
    use sha2::Digest as _;
    use std::sync::TryLockError;
    let verdicts = VoteVerdicts::default();
    Arc::new(
        move |header: &quil_types::proto::global::FrameHeader, frame_number: u64| -> ShardBodyAsk {
            let Some(ingest) = cell.get() else {
                return ShardBodyAsk::IngestUnavailable;
            };
            let key = (
                sha2::Sha256::digest(prost::Message::encode_to_vec(header)).into(),
                frame_number,
            );
            let judged = std::cell::Cell::new(false);
            let vouched = verdicts.vouched(key, std::time::Instant::now(), |first| {
                judged.set(true);
                let verdict = judge(header, frame_number);
                match &verdict {
                    HeaderVouch::Refused(error) => {
                        warn!(scope = "GLOBAL vote", address = %hex::encode(&header.address),
                            frame = header.frame_number, anchor = header.global_frame_number,
                            proposed = frame_number, %error,
                            action = "check the proposing leader's build",
                            "GLOBAL vote: a proposal carries a shard header GLOBAL execution refuses; \
                             this archive does not ask for its bodies and does not wait for them to vote");
                    }
                    HeaderVouch::Unavailable(error) if first => {
                        info!(scope = "GLOBAL vote", address = %hex::encode(&header.address),
                            frame = header.frame_number, proposed = frame_number, %error,
                            check = "this archive's prover registry and state sync",
                            "GLOBAL vote: cannot check a proposal's shard header certificate yet; \
                             asks for its bodies once it can");
                    }
                    _ => {}
                }
                verdict
            });
            match vouched {
                Ok(true) => {}
                Ok(false) if judged.get() => return ShardBodyAsk::Refused,
                Ok(false) => return ShardBodyAsk::RefusedBefore,
                Err(ask) => return ask,
            }
            let mut ingest = match ingest.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => return ShardBodyAsk::IngestUnavailable,
            };
            let empty = quil_engine::archive_ingest::requests_root_is_empty(&header.requests_root);
            match ingest.ask_for_vote(&header.address, header.frame_number, empty) {
                Ok(0) => {}
                Ok(requested) => {
                    info!(scope = "GLOBAL vote", address = %hex::encode(&header.address),
                    frame = header.frame_number, requested,
                    check = "the vote waits for these frames up to the vote patience (20 s); a decline line names \
                             this shard if they did not arrive",
                    "GLOBAL vote: this archive lacks application frame bodies a proposal's shard header needs; \
                     asked for them at once")
                }
                Err(error) => {
                    debug!(%error, address = %hex::encode(&header.address),
                        "GLOBAL vote: shard body ask unavailable");
                    return ShardBodyAsk::IngestUnavailable;
                }
            }
            let need = quil_engine::leader_provider::ShardBodyNeed::for_vote(header);
            match ingest.held_bodies().other_copy(&need) {
                Some(HeldMismatch::Other(frame)) => ShardBodyAsk::OtherFrame { frame },
                Some(HeldMismatch::Unknown(frame)) => ShardBodyAsk::UnknownFrame { frame },
                None => ShardBodyAsk::Asked,
            }
        },
    )
}

/// Whether a GLOBAL proposal holds a shard's header back while this archive's
/// ingest has not verified the expensive confidential operations of the
/// frames it would sequence ([`quil_engine::archive_preverify::ProofSettlement`]).
/// Every archive verifies them before it executes the GLOBAL frame carrying
/// the header, and GLOBAL waits for the third of four: a batch shield took
/// 40-114 s, and GLOBAL lost about 30 s per such operation (2026-10-29) and
/// hours during a flood (2026-10-30). The handle is taken once without
/// waiting for the ingest, as [`shard_body_availability`] takes its own;
/// until it is, nothing is held.
fn shard_proof_settlement(
    cell: AppIngestCell,
) -> quil_engine::leader_provider::ShardProofSettlement {
    use quil_engine::archive_preverify::ProofSettlement;
    use std::sync::TryLockError;
    let handle: std::sync::OnceLock<Option<ProofSettlement>> = std::sync::OnceLock::new();
    Arc::new(move |address: &[u8], cursor: u64, through: u64| {
        let Some(ingest) = cell.get() else {
            return false;
        };
        let settlement = match handle.get() {
            Some(settlement) => settlement,
            None => match ingest.try_lock() {
                Ok(guard) => handle.get_or_init(|| guard.proof_prewarm().map(|p| p.settlement())),
                Err(TryLockError::Poisoned(poisoned)) => handle.get_or_init(|| {
                    poisoned
                        .into_inner()
                        .proof_prewarm()
                        .map(|p| p.settlement())
                }),
                Err(TryLockError::WouldBlock) => return false,
            },
        };
        settlement
            .as_ref()
            .is_some_and(|settlement| settlement.check(address, cursor, through).holds())
    })
}

/// Per shard, the highest frame the stored GLOBAL frames after `frame`, at most
/// `count` of them, carry a header for: certified ones, or a candidate where
/// none is. A hint for prefetching only, not verified: the state their
/// headers verify against has not been executed yet.
fn upcoming_shard_frames(
    clock: &dyn quil_types::store::ClockStore,
    frame: u64,
    count: u64,
) -> std::collections::BTreeMap<Vec<u8>, u64> {
    use quil_types::proto::global::message_request::Request;
    let mut targets = std::collections::BTreeMap::new();
    for number in frame.saturating_add(1)..=frame.saturating_add(count) {
        let stored = clock.get_global_clock_frame(number).ok().or_else(|| {
            clock
                .range_global_clock_frame_candidates(number, number, 1)
                .ok()
                .and_then(|mut frames| frames.pop())
        });
        let Some(stored) = stored else { break };
        for request in stored
            .requests
            .iter()
            .flat_map(|bundle| bundle.requests.iter())
        {
            let Some(Request::Shard(header)) = request.request.as_ref() else {
                continue;
            };
            if header.address.is_empty() {
                continue;
            }
            let target = targets.entry(header.address.clone()).or_insert(0);
            *target = header.frame_number.max(*target);
        }
    }
    targets
}

pub(crate) fn spawn_all(sup: &mut Supervisor<anyhow::Error>, args: ArchiveSyncArgs) {
    let ArchiveSyncArgs {
        historical_committees,
        inclusion_prover,
        committed_shard_sizes,
        mtls_seed,
        network,
        genesis_seed,
        inline_frames,
        archive_mode,
        archive_pool,
        clock_store,
        hg_store,
        crdt,
        shards_store,
        exec_manager,
        worker_allocator,
        prover_lifecycle,
        registry_notes,
        prover_registry,
        worker_manager,
        coverage_monitor,
        current_frame,
        last_global_head_frame,
        gossip_freshness,
        header_follow,
        p2p_handle,
        prover_pipeline,
        file_key_manager,
        frame_prover,
        message_collector,
        bls_pubkey,
        prover_address,
        genesis_prover_addrs,
        frame_materializer,
        consensus_loopback_tx,
        global_frame_publisher,
        peer_id,
        spawner,
        consensus_committee,
        consensus_committee_peer_ids,
        consensus_leader_timeout_secs,
        cw_router,
        global_finalization,
        activation_waits,
        app_ingest,
        cw_storage_dir,
        global_msg_tx,
    } = args;
    // Archives bring application state to each GLOBAL frame's sequenced point
    // before executing it, on every execution path below.
    let ingest_records = IngestRecords::default();
    let sequenced_ingest = archive_mode.then(|| {
        sequenced_ingest_hook(
            app_ingest.clone(),
            crdt.clone(),
            frame_prover.clone(),
            prover_registry.clone(),
            clock_store.clone() as Arc<dyn quil_types::store::ClockStore>,
            ingest_records.clone(),
        )
    });
    // A GLOBAL prover proposes a shard's header only once it holds the bodies
    // that sequenced ingest waits for.
    let body_availability =
        archive_mode.then(|| shard_body_availability(app_ingest.clone(), network));
    // A GLOBAL voter lacking a proposal's bodies asks for them at once.
    let body_fetch = archive_mode.then(|| {
        shard_body_fetch(
            app_ingest.clone(),
            live_header_judge(
                crdt.clone(),
                frame_prover.clone(),
                prover_registry.clone(),
                clock_store.clone() as Arc<dyn quil_types::store::ClockStore>,
            ),
        )
    });
    // ... and holds it back while archives verify the expensive proofs its
    // frames carry, which GLOBAL execution would otherwise wait for.
    let proof_settlement = archive_mode.then(|| shard_proof_settlement(app_ingest.clone()));

    // The archive-sync transport identity is the FALCON network key (all
    // outbound :8340 dials below use it). `mtls_seed` (Ed448) presence still
    // gates whether we have any transport identity at all.
    let mtls_falcon: Option<Vec<u8>> = if mtls_seed.is_some() {
        use quil_keys::KeyManager as _;
        file_key_manager
            .get_private_key(quil_types::crypto::KeyType::Falcon512)
            .ok()
    } else {
        None
    };
    if let Some(seed) = mtls_falcon {
        // `consensus_finalized` tracks the engine's finalized frame (updated by
        // the finalized hook — distinct from the poller-written store head).
        // Seeded from the persisted finalized head; consumed by the incremental
        // hypersync task below. Only canonical (2-chain finalized) frames are
        // persisted via `get_latest_global_frame`, so this is the correct
        // finalized watermark.
        let consensus_finalized = Arc::new(std::sync::atomic::AtomicU64::new(
            clock_store
                .get_latest_global_frame()
                .ok()
                .and_then(|f| f.header.map(|h| h.frame_number))
                .unwrap_or(0),
        ));
        // Set by GLOBAL consensus while it waits for a certified frame to
        // publish here; the frame poller answers it.
        let poller_poke = Arc::new(quil_engine::poller_poke::PollerPoke::default());
        // Shared frame verifier (VDF + BLS) — the SAME check the gossip
        // GLOBAL_FRAME / GLOBAL_CONSENSUS handlers run. Built from the frame
        // prover already in scope + a fresh BLS constructor (mirrors
        // `frame_pipeline::init`). Used to gate every archive-sourced frame
        // and proposal BEFORE it is persisted / submitted into consensus.
        let frame_verifier = global_frame_verifier(
            frame_prover.clone(),
            network,
            &consensus_committee,
            &consensus_committee_peer_ids,
        );
        // Genesis-prover-allowlist + VDF/BLS gate packaged as a closure so the
        // (quil-rpc) poller and the record-only backfill can apply the exact
        // same drop-before-store check the gossip GLOBAL_FRAME handler applies.
        let frame_validate: quil_rpc::frame_sync::FrameValidator = {
            let addrs = genesis_prover_addrs.clone();
            let verifier = frame_verifier.clone();
            Arc::new(move |frame: &quil_types::proto::global::GlobalFrame| {
                archive_frame_is_valid(frame, &addrs, &verifier)
            })
        };
        // Historical committees and GLOBAL anchors read headers only, so
        // their check cannot bind a body; an anchor header at or above the
        // request-retention boundary is kept apart in the clock store.
        let header_validate: quil_rpc::frame_sync::FrameValidator = {
            let addrs = genesis_prover_addrs.clone();
            let verifier = frame_verifier.clone();
            Arc::new(move |frame: &quil_types::proto::global::GlobalFrame| {
                archive_header_is_valid(frame, &addrs, &verifier)
            })
        };
        let _ = historical_committees.set(Arc::new(
            super::historical_committees::HistoricalCommittees::new(
                archive_pool.clone(),
                seed.clone(),
                clock_store.clone(),
                header_validate.clone(),
                frame_verifier.clone(),
                inclusion_prover.clone(),
                cw_storage_dir.join("historical-prover-tree"),
            ),
        ));

        // Far-behind recovery: spawn a one-shot state jump pinned to a single
        // peer frame N. It fires for ANY node whose gap to the network head
        // exceeds `STATE_JUMP_MIN_GAP` — NOT just archives — so a regular that
        // has been offline since the flag day doesn't try to replay ancient
        // (pre-migration, now-invalid) history from the poller. Non-archives can
        // jump to a validated current-era checkpoint; archives keep the
        // conservative `STATE_JUMP_MAX_FRAME` ceiling (must verify, not
        // blind-trust a peer's live state). For a healthy or only-slightly-behind
        // node the jump returns immediately (gap check) and is a no-op.
        //
        // `sync_all_shards = archive_mode`: archives pull the prover tree AND
        // every app-shard (they must serve full state); a regular pulls only
        // the prover tree + advances the cursor, and syncs its own assigned
        // shards via the worker path. The poller waits on
        // `poller_startup_barrier` before reading its cursor, so it always sees
        // the POST-jump head and never replays (re-materializes) below the
        // synced frame. The barrier lifts whether the jump did work or no-op'd.
        let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
        let state_claim = StateClaim::default();
        let poller_startup_barrier: Option<tokio::sync::oneshot::Receiver<()>> = {
            let (sj_tx, sj_rx) = tokio::sync::oneshot::channel::<()>();
            let sj_pool = archive_pool.clone();
            let sj_cs = clock_store.clone();
            let sj_hg = hg_store.clone();
            let sj_ss: Arc<dyn quil_types::store::ShardsStore> =
                shards_store.clone() as Arc<dyn quil_types::store::ShardsStore>;
            // The jump pins its whole state to this frame: it must be finalized,
            // not merely valid.
            let sj_fv: quil_rpc::frame_sync::FrameValidator = {
                let validate = frame_validate.clone();
                let verifier = frame_verifier.clone();
                Arc::new(move |frame: &quil_types::proto::global::GlobalFrame| {
                    validate(frame) && frame_self_certified(frame, &verifier)
                })
            };
            let sj_pr = prover_registry.clone();
            let sj_crdt = crdt.clone();
            let sj_all_shards = archive_mode;
            let sj_mainnet_quil_grid = network == 0;
            let sj_frames = inline_frames.clone();
            let sj_claim = state_claim.clone();
            let seed = seed.clone();
            detach_boot_state_jump(&spawner, bootstrap_tx, sj_tx, |cancel| {
                run_state_jump(
                    sj_pool,
                    seed,
                    sj_cs,
                    sj_hg,
                    sj_ss,
                    sj_fv,
                    sj_pr,
                    sj_crdt,
                    sj_frames,
                    sj_all_shards,
                    sj_mainnet_quil_grid,
                    // Boot: hold the barrier and retry until the jump completes (or
                    // we confirm we're caught up) — never drop a far-behind node
                    // into the forward-fill grind because the pool was momentarily
                    // empty/failing during PeerInfo discovery.
                    true,
                    sj_claim,
                    cancel,
                )
            });
            Some(sj_rx)
        };

        let exec_mgr_for_poller = exec_manager.clone();
        let mc_for_poller = message_collector.clone();
        let wa_for_poller = worker_allocator.clone();
        let pl_for_poller = prover_lifecycle.clone();
        let pr_for_poller = prover_registry.clone();
        let wm_for_poller = worker_manager.clone();
        let cov_for_poller = coverage_monitor.clone();
        let cf_for_poller = current_frame.clone();
        let lhf_for_poller = last_global_head_frame.clone();
        let follows_headers = header_follow.is_some();
        let pp_for_poller = prover_pipeline.clone();
        let hg_for_poller = hg_store.clone();
        let crdt_for_poller = crdt.clone();
        let clock_for_poller = clock_store.clone();
        let gmtx_for_poller = global_msg_tx.clone();
        let fm_for_poller = frame_materializer.clone();
        let shards_store_for_poller: Arc<dyn quil_types::store::ShardsStore> =
            shards_store.clone() as Arc<dyn quil_types::store::ShardsStore>;
        let sizes_for_poller = committed_shard_sizes.clone();
        let archive_mode_poller = archive_mode;
        // The head the poller is catching up to: the lifecycle proposes this
        // node's prover operations only there (`at_head` below).
        let head_target = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let head_for_poller = head_target.clone();
        let lifecycle_deferred = std::sync::atomic::AtomicBool::new(false);
        // Non-archive nodes follow the chain over the `GLOBAL_FRAME` gossip mesh;
        // hand the poller the freshness signal so it sources frames from the
        // gossip-populated store and pauses its RPC head-poll while the mesh is
        // current (archives keep polling — they need contiguous history that
        // unordered gossip can't guarantee).
        let poller_gossip_freshness = if archive_mode {
            None
        } else {
            Some(gossip_freshness.clone())
        };
        // Runtime far-behind rescue (non-archive only): if the poller falls a long
        // way behind mid-run, it invokes this to snapshot-jump near head (one
        // best-effort pass — `retry = false`) instead of forward-filling the whole
        // gap. Archives keep verifying via the poller (no blind runtime jump), so
        // the hook is `None` for them. Mirrors the boot state-jump's args.
        let far_behind_jump: Option<quil_rpc::frame_sync::FarBehindJump> = if archive_mode {
            None
        } else {
            let fb_pool = archive_pool.clone();
            let fb_seed = seed.clone();
            let fb_cs = clock_store.clone();
            let fb_hg = hg_store.clone();
            let fb_ss: Arc<dyn quil_types::store::ShardsStore> =
                shards_store.clone() as Arc<dyn quil_types::store::ShardsStore>;
            let fb_fv: quil_rpc::frame_sync::FrameValidator = {
                let validate = frame_validate.clone();
                let verifier = frame_verifier.clone();
                Arc::new(move |frame: &quil_types::proto::global::GlobalFrame| {
                    validate(frame) && frame_self_certified(frame, &verifier)
                })
            };
            let fb_pr = prover_registry.clone();
            let fb_crdt = crdt.clone();
            let fb_mainnet = network == 0;
            let fb_frames = inline_frames.clone();
            Some(Arc::new(
                move |_head: u64, cancel: tokio_util::sync::CancellationToken| {
                    let pool = fb_pool.clone();
                    let seed = fb_seed.clone();
                    let cs = fb_cs.clone();
                    let hg = fb_hg.clone();
                    let ss = fb_ss.clone();
                    let fv = fb_fv.clone();
                    let pr = fb_pr.clone();
                    let crdt = fb_crdt.clone();
                    let frames = fb_frames.clone();
                    Box::pin(async move {
                        let jumped = run_state_jump(
                            pool,
                            seed,
                            cs,
                            hg,
                            ss,
                            fv,
                            pr,
                            crdt,
                            frames,
                            /*sync_all_shards*/ false,
                            fb_mainnet,
                            /*retry*/ false,
                            StateClaim::default(),
                            // The poller's cancel — so `run_state_jump`'s internal
                            // `wait_nonempty` is interrupted on node shutdown rather
                            // than hanging this supervised task.
                            cancel,
                        )
                        .await;
                        if jumped.is_some() {
                            quil_execution::global_intrinsic::intrinsic::request_pending_repair();
                        }
                        jumped
                    })
                        as std::pin::Pin<Box<dyn std::future::Future<Output = Option<u64>> + Send>>
                },
            ) as quil_rpc::frame_sync::FarBehindJump)
        };
        let poller_config = quil_rpc::ArchivePollerConfig {
            gossip_freshness: poller_gossip_freshness,
            header_follow: header_follow.clone(),
            far_behind_jump,
            head_target: Some(head_target),
            poke: Some(poller_poke.clone()),
            // With atomic finalization, a certified frame fetched from a peer
            // waits as a durable candidate and is published together with its
            // execution state, instead of entering the canonical clock first.
            store_hook: Some({
                let finalization = global_finalization.clone();
                let waits = activation_waits.clone();
                Arc::new(move |chain: &[quil_types::proto::global::GlobalFrame]| {
                    let pipeline = finalization.get();
                    waits.global_finalization.observe(
                        pipeline.is_some(),
                        chain
                            .last()
                            .and_then(|frame| frame.header.as_ref())
                            .map(|header| header.frame_number),
                    );
                    pipeline.is_some_and(|pipeline| pipeline.offer_synced_chain(chain))
                }) as quil_rpc::frame_sync::FrameStoreHook
            }),
            // A frame without a certificate of its own waits for a certified
            // frame that links down to it; a validated frame from a nullified
            // view never enters the canonical clock.
            frame_certified: Some({
                let verifier = frame_verifier.clone();
                Arc::new(move |frame: &quil_types::proto::global::GlobalFrame| {
                    frame_self_certified(frame, &verifier)
                }) as quil_rpc::frame_sync::FrameCertified
            }),
            on_frame: Some(Arc::new(
                move |frame: &quil_types::proto::global::GlobalFrame| {
                    let _callback = probe::section(ProbeSection::PollerFrameCallback);
                    let frame_num = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
                    let frame_difficulty = frame.header.as_ref().map(|h| h.difficulty).unwrap_or(0);
                    // Skip bogus frames (no header or frame_number=0):
                    // `current_frame.observe(0)` is a no-op, and the
                    // lifecycle's evaluate guards against 0 anyway.
                    if frame_num == 0 {
                        tracing::debug!("archive poller: dropping frame with frame_number=0");
                        return;
                    }
                    // Frames the poller fetches never pass the gossip receive
                    // path, so match own operations here too.
                    // A followed header holds none: its requests are read for
                    // a pending operation by `HeaderFollow`.
                    if !(follows_headers && quil_store::lacks_its_requests(frame)) {
                        quil_engine::own_prover_ops::tracker()
                            .observe_frame(frame_num, &frame.requests);
                    }
                    super::seat_certificates::observe_frame(frame);
                    cf_for_poller.observe(frame_num);
                    lhf_for_poller.fetch_max(frame_num, std::sync::atomic::Ordering::Relaxed);

                    // Tee this frame to cluster workers (separate processes). A
                    // cluster worker has no archive poller of its own and the
                    // master's recv loop only forwards GLOBAL_PEER_INFO, so this is
                    // the ONLY way its `handle_global_frame_message` learns the
                    // global head — without it the worker's committee is read at
                    // epoch 0 forever (every prover looks `Joining`) and app-shard CW
                    // can never form a real committee. Bounded (~one per frame);
                    // `send` is a no-op when there are no worker subscribers.
                    // MUST use the consensus-wire encoding (`encode_global_frame`),
                    // NOT raw prost — the worker's `handle_global_frame_message`
                    // decodes via `decode_global_frame`, which requires the 4-byte
                    // GLOBAL_FRAME_TYPE prefix + length-prefixed fields. Raw proto
                    // fails that decode silently and the anchor never advances.
                    if let Ok(buf) = quil_engine::consensus_wire::encode_global_frame(frame) {
                        let _ = gmtx_for_poller.send(
                            quil_types::proto::global::StreamGlobalMessagesResponse {
                                data: buf,
                                bitmask: quil_engine::bitmasks::GLOBAL_FRAME.to_vec(),
                            },
                        );
                    }

                    // SINGLE-WRITER. The frame record is already persisted (the
                    // poller's `put_global_frame` above). Rather than process + commit
                    // + refresh state HERE — a SECOND writer that races the serial
                    // materializer and refreshes the shared prover-registry committee
                    // cache to a different frame (the epoch-boundary prover-root
                    // divergence) — just SIGNAL the materializer's single serial
                    // worker, which applies `[last+1..=frame_num]` in order from the
                    // stored records. Only a node without a materializer (not an
                    // archive) processes frames inline. An archive whose worker is not
                    // up yet leaves them stored: the worker executes from its durable
                    // cursor once it is, so nothing runs out of order with it.
                    let signaled = fm_for_poller
                        .as_ref()
                        .map(|fm| fm.enqueue_catchup(frame.clone(), frame_num))
                        .unwrap_or(false);
                    // Session-enabled regulars follow authenticated GLOBAL state through sync
                    // from activation on. Replaying against incomplete local shard metadata can
                    // turn an archive's rejected join into local-only prover records.
                    let mut caught_up = true;
                    if !signaled
                        && !archive_mode_poller
                        && (network == 99
                            || !quil_types::consensus::committee_handoff_active(frame_num))
                    {
                        let _execute = probe::section(ProbeSection::GlobalFrameExecution);
                        // Each frame executes on the shard layouts the one before it
                        // left; while those do not load, frames wait here.
                        let refresh_layouts = |frame_num: u64| {
                            let layouts = super::engines::refresh_crdt_shard_prefixes(
                                crdt_for_poller.as_ref(),
                                shards_store_for_poller.as_ref(),
                            );
                            quil_engine::bounded_warn::note_retry(
                                INLINE_LAYOUTS,
                                frame_num,
                                layouts.as_ref().err(),
                            );
                            layouts.map(|_| ())
                        };
                        let execute =
                            |frame_num: u64, frame: &quil_types::proto::global::GlobalFrame| {
                                // Process frame messages through execution pipeline
                                match quil_engine::frame_processor::process_global_frame(
                                    &exec_mgr_for_poller,
                                    frame,
                                    &num_bigint::BigInt::from(1),
                                ) {
                                    Ok((applied, skipped)) => {
                                        quil_engine::bounded_warn::note_retry(
                                            INLINE_PROCESSING,
                                            frame_num,
                                            None::<&quil_types::error::QuilError>,
                                        );
                                        if applied > 0 || skipped > 0 {
                                            info!(
                                                frame = frame_num,
                                                applied, skipped, "processed frame messages"
                                            );
                                        }
                                        // After per-bundle materialize calls flushed
                                        // their changesets to the in-memory CRDT (via
                                        // each engine's `state.commit`), persist the
                                        // resulting phase trees to the on-disk
                                        // hypergraph store. Without this commit, the
                                        // store still serves the previous frame's
                                        // trees and the registry refresh below sees
                                        // no new ProverJoin/Confirm/Leave writes.
                                        if applied > 0 {
                                            // Flip to the unified app-tree commitment at exactly
                                            // the cutover frame, BEFORE this frame commits.
                                            crate::unified_consolidation::gate_unified_at_frame(
                                                crdt_for_poller.as_ref(),
                                                &hg_for_poller,
                                                shards_store_for_poller.as_ref(),
                                                frame_num,
                                            );
                                            // (The at-cutover prover-tree reset for regulars runs in
                                            // the gossip apply path — `message_loop.rs` — where they
                                            // apply frames FIRST/in-order; here `applied` is already 0
                                            // so this poller path carries the cutover frame only when
                                            // gossip left it here, and then resets first.)
                                            // Apply any epoch-aligned shard split/merge due at this
                                            // frame BEFORE committing, so the reassignment writes ride
                                            // the same commit and the shards store reflects the new
                                            // topology. On the ARCHIVE this runs in the FrameMaterializer;
                                            // regular nodes have no materializer (it's archive-only) and
                                            // otherwise NEVER apply splits locally — their shards_store
                                            // stays single-shard, so `refresh_crdt_shard_prefixes` never
                                            // sees the leaves, `app_prefixes`/size-buckets/compute_shard_root
                                            // go stale, and provers churn (proposing to leave the
                                            // data-bearing leaf they read as size 0). The global intrinsic
                                            // here has shards_store+shards_db wired (init_engines), so this
                                            // records + applies deterministically, converging the reg to the
                                            // archive's committed topology. (No-op when nothing is due.)
                                            let applied = exec_mgr_for_poller
                                                .apply_global_due_shard_changes(frame_num);
                                            quil_engine::bounded_warn::note_retry(
                                                INLINE_SHARD_CHANGES,
                                                frame_num,
                                                applied.as_ref().err(),
                                            );
                                            // This node executes GLOBAL itself, so its shards
                                            // store is the topology: admit the new shards now,
                                            // not at a remote refresh that may never succeed.
                                            let admitted = mc_for_poller
                                                .refresh_valid_shard_addresses(
                                                    shards_store_for_poller.as_ref(),
                                                    frame_num,
                                                );
                                            quil_engine::bounded_warn::note_retry(
                                                ADMISSION_REFRESH,
                                                frame_num,
                                                admitted.as_ref().err(),
                                            );
                                            let committed =
                                                exec_mgr_for_poller.commit_frame(frame_num);
                                            quil_engine::bounded_warn::note_retry(
                                                INLINE_COMMIT,
                                                frame_num,
                                                committed.as_ref().err(),
                                            );
                                            let refreshed = {
                                                let _refresh = probe::section(
                                                    ProbeSection::ProverRegistryRefresh,
                                                );
                                                pr_for_poller
                                                    .refresh_from_store(hg_for_poller.as_ref())
                                            };
                                            quil_engine::bounded_warn::note_retry(
                                                INLINE_REFRESH,
                                                frame_num,
                                                refreshed.as_ref().err(),
                                            );
                                            // The caller then brings the CRDT's per-app shard sets
                                            // in sync with the shards store, so a split applied this
                                            // frame (at an epoch boundary) is reflected in the NEXT
                                            // frame's app root, deterministically on every node.
                                        }
                                        applied > 0
                                    }
                                    Err(e) => {
                                        quil_engine::bounded_warn::note_retry(
                                            INLINE_PROCESSING,
                                            frame_num,
                                            Some(&e),
                                        );
                                        false
                                    }
                                }
                            };
                        caught_up = inline_frames.run(
                            frame_num,
                            frame,
                            &super::inline_frames::InlineSteps {
                                reset: &|frame_num| {
                                    crate::unified_consolidation::reset_prover_tree_due_at(
                                        &crdt_for_poller,
                                        &hg_for_poller,
                                        network,
                                        &genesis_seed,
                                        frame_num,
                                    )
                                },
                                prepare: &|frame_num| {
                                    exec_mgr_for_poller.prepare_exact_state_sizes(frame_num)
                                },
                                execute: &execute,
                                refresh_layouts: &refresh_layouts,
                                stored: &|frame_num| clock_for_poller.get_global_frame(frame_num),
                            },
                        );
                    } // end inline-processing fallback (no serial materializer wired)

                    // Trigger worker allocation reconciliation. Skip in
                    // archive mode — archives don't run app-shard workers,
                    // so the reconciler has nothing to do and calling it
                    // would resurface the no-workers-spawned-yet pathways
                    // that produced phantom worker allocations on prior
                    // versions.
                    cov_for_poller.check(frame_num);
                    if !archive_mode_poller {
                        let reconciled = {
                            let _reconcile = probe::section(ProbeSection::AllocationReconcile);
                            wa_for_poller.on_new_frame_by("frame poller", frame_num)
                        };
                        quil_engine::bounded_warn::note_retry(
                            WORKER_ALLOCATION,
                            frame_num,
                            reconciled.as_ref().err(),
                        );
                    }

                    // Advance the lifecycle's "verified frame" marker. The
                    // initial prover-tree sync already proved our root
                    // matches the network (`commitments_match==true` —
                    // see the spawn at the bottom of `main.rs`). From
                    // that point on, every successfully-processed frame
                    // either applies new prover messages (and our tree
                    // moves with it) or is a no-op for prover state.
                    // Either way we stay in sync; drift is caught by the
                    // 5-minute periodic incremental sync.
                    //
                    // The earlier strict per-frame commitment check
                    // required `crdt.commit(frame_num)` to have run AND
                    // matched the frame's `prover_tree_commitment`, which
                    // only happened on the rare frames where we applied
                    // prover messages — leaving the lifecycle gate held
                    // perpetually for non-archive nodes.
                    // A frame that waits for its shard layouts is not in our
                    // tree yet.
                    if caught_up {
                        pl_for_poller.set_prover_root_verified_frame(frame_num);
                    }

                    // Refresh the lifecycle's per-filter byte-size map
                    // before evaluating. Without this the proposer falls
                    // back to `summary.total_size` which is a prover-
                    // count proxy (sum of status_counts), not bytes —
                    // joins fire on shards with no actual data, and
                    // halt-risk priority can't tell apart "0 bytes
                    // because empty" from "real bytes." We walk the
                    // local hypergraph the same way the
                    // GetShardInfo RPC does (`local_app_shard_get_sizes`).
                    // Only the lifecycle below reads it, and an archive does not
                    // evaluate it here; the sizes cost an archive 8-26 s a frame
                    // on this task, between fetches (2026-10-04).
                    if !archive_mode_poller {
                        use std::collections::HashMap;
                        let _sizes = probe::section(ProbeSection::ShardSizeRead);
                        let get_sizes = quil_engine::shard_info::local_app_shard_get_sizes(
                            crdt_for_poller.clone(),
                            shards_store_for_poller.clone(),
                            sizes_for_poller.clone(),
                        );
                        let mut sizes_by_filter: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
                        if let Ok(shards) = shards_store_for_poller.range_app_shards() {
                            // Dedupe to one entry per parent shard_key
                            // (range_app_shards returns one row per
                            // sub-shard).
                            let mut seen: std::collections::HashSet<Vec<u8>> =
                                std::collections::HashSet::new();
                            for s in shards {
                                if !seen.insert(s.shard_key.clone()) {
                                    continue;
                                }
                                if let Ok(sub_sizes) = get_sizes(&s.shard_key, &s) {
                                    for entry in sub_sizes {
                                        // `entry.size` is a big-endian
                                        // byte representation of the
                                        // shard's byte count. Saturate
                                        // at u64::MAX for absurdly large
                                        // shards rather than wrap.
                                        let mut bytes: u64 = 0;
                                        for &b in entry.size.iter() {
                                            bytes =
                                                bytes.saturating_mul(256).saturating_add(b as u64);
                                        }
                                        if bytes == 0 {
                                            continue;
                                        }
                                        // Reconstruct the `bp` filter the proposer keys
                                        // on (canonical, sentinel-aware).
                                        let l2 = if s.shard_key.len() >= 35 {
                                            &s.shard_key[3..35]
                                        } else if s.shard_key.len() > 3 {
                                            &s.shard_key[3..]
                                        } else {
                                            &s.shard_key[..]
                                        };
                                        let bp =
                                            quil_forest::shard_prefix_to_filter(l2, &entry.prefix);
                                        sizes_by_filter.insert(bp, (bytes, entry.data_shards));
                                    }
                                }
                            }
                        }
                        pl_for_poller.set_local_shard_metrics(sizes_by_filter);
                    }

                    // Skip lifecycle evaluation on archives — they don't
                    // propose joins/leaves, don't dispatch through the
                    // prover pipeline, and the evaluate() output would
                    // be ignored anyway since there are no workers to
                    // bind allocations to.
                    //
                    // Nor while this node replays a backlog (after a restart, or
                    // when it fell behind): an operation planned at a replayed
                    // frame is signed for a frame GLOBAL may already be past (a
                    // confirm from an earlier epoch is refused), and the
                    // lifecycle's cooldowns, retry fences and inclusion windows,
                    // counted in frames, would run out at replay speed. The state
                    // above still follows every frame; the lifecycle evaluates
                    // again at the head, seconds later.
                    let head = head_for_poller.load(std::sync::atomic::Ordering::Relaxed);
                    let at_head = frame_num.saturating_add(1) >= head;
                    if !archive_mode_poller {
                        if !at_head {
                            if !lifecycle_deferred.swap(true, std::sync::atomic::Ordering::Relaxed)
                            {
                                tracing::info!(frame = frame_num, head,
                                "prover lifecycle waits until this node reaches the GLOBAL head");
                            }
                        } else if lifecycle_deferred
                            .swap(false, std::sync::atomic::Ordering::Relaxed)
                        {
                            tracing::info!(
                                frame = frame_num,
                                "prover lifecycle resumes at the GLOBAL head"
                            );
                        }
                    }
                    if !archive_mode_poller && at_head {
                        let evaluated = {
                            let _evaluate = probe::section(ProbeSection::LifecycleEvaluate);
                            pl_for_poller.evaluate(
                                frame_num,
                                frame_difficulty as u64,
                                pr_for_poller.as_ref()
                                    as &dyn quil_types::consensus::ProverRegistry,
                                wm_for_poller.as_ref(),
                            )
                        };
                        match evaluated {
                            Ok(actions) => {
                                for action in actions {
                                    if pl_for_poller.action_is_new(&action) {
                                        tracing::info!(
                                            frame = frame_num,
                                            ?action,
                                            "prover lifecycle action"
                                        );
                                    }
                                    pp_for_poller.dispatch(action);
                                }
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, "prover lifecycle evaluation skipped");
                            }
                        }
                    }
                },
            )),
            frame_validator: Some(frame_validate.clone()),
            // Forward-fill EVERY global frame (not just the head), on regulars too
            // — NOT only archives. A regular runs app-shard workers whose storage
            // attestation anchors ρ_N to a recent global frame (`latest − K`) and
            // requires that exact frame to be present in the local clock store; a
            // peer validator likewise needs the proposer's anchored frame. With
            // head-jumping (the old `archive_mode`-gated behavior) the regular's
            // store had HOLES, so anchors landed in gaps → "anchored global frame
            // unavailable for ρ_N" → the multi-member app shard never finalized.
            // The state-jump barrier still bounds the initial backfill.
            forward_fill: true,
            startup_barrier: poller_startup_barrier,
            ..Default::default()
        };
        {
            let pool = archive_pool.clone();
            let cs = clock_store.clone();
            let verifier = frame_verifier.clone();
            // A blocked poller fetches and executes no GLOBAL frame; the
            // watchdog names where it is blocked.
            let poller_probe = super::stall_watch::watch(
                ProbeSection::ArchivePoller,
                super::stall_watch::POLLER_IMPACT,
                super::stall_watch::POLLER_STALL_AFTER,
            );
            sup.run_until_cancelled("archive-poller", {
                let seed = seed.clone();
                move |cancel| {
                    probe::task_probed(poller_probe, async move {
                        quil_rpc::run_archive_poller(
                            pool,
                            cs,
                            seed,
                            poller_config,
                            verifier,
                            cancel,
                        )
                        .await;
                        Ok(())
                    })
                }
            });
        }
        info!("archive frame poller spawned (with execution pipeline)");
        if let Some(follow) = header_follow {
            let config = quil_rpc::header_follow::HeaderFollowConfig {
                pool: archive_pool.clone(),
                clock: clock_store.clone(),
                freshness: gossip_freshness.clone(),
                verifier: frame_verifier.clone(),
                check: join_header_check(genesis_prover_addrs.clone(), frame_verifier.clone()),
                accepted: {
                    let (current, head) = (current_frame.clone(), last_global_head_frame.clone());
                    Arc::new(move |number| {
                        current.observe(number);
                        head.fetch_max(number, std::sync::atomic::Ordering::Relaxed);
                    })
                },
                topic: global_frame_topic(p2p_handle),
                ops: quil_engine::own_prover_ops::tracker(),
            };
            let key = Arc::new(seed.clone());
            let connect: quil_rpc::header_follow::ArchiveConnector = Arc::new(move |addr| {
                let key = key.clone();
                Box::pin(async move { quil_rpc::ArchiveClient::connect_archive(&addr, &key).await })
            });
            // It ends by itself below the committee handoff.
            sup.spawn_startup_task("global-header-follow", move |cancel| async move {
                follow.run(config, connect, cancel).await;
                Ok(())
            });
        }

        // Periodic incremental HyperSync — refreshes prover registry every ~5 minutes.
        // After initial full sync, subsequent syncs use commitment comparison
        // and only fetch changed branches (seconds instead of 9 minutes).
        {
            let sync_pool = archive_pool.clone();
            let sync_hg = hg_store.clone();
            let sync_pr = prover_registry.clone();
            let sync_wa = worker_allocator.clone();
            let sync_pl = prover_lifecycle.clone();
            let sync_notes = registry_notes.clone();
            let sync_km = file_key_manager.clone();
            let sync_cs = clock_store.clone();
            let sync_fp = frame_prover.clone();
            let (anchor_frame, anchor_time, anchor_diff) = if network == 0 {
                (244_200u64, 1_762_862_400_000i64, 80_000u32)
            } else {
                (0, 1_762_862_400_000, 80_000)
            };
            let sync_da = Arc::new(quil_engine::AsertDifficultyAdjuster::new(
                anchor_frame,
                anchor_time,
                anchor_diff,
            ));
            let sync_mc = message_collector.clone();
            let sync_em = exec_manager.clone();
            let sync_bls_pub = bls_pubkey.clone();
            let sync_pa = prover_address;
            let sync_gfp = global_frame_publisher.clone();
            let sync_crdt = crdt.clone();
            let sync_shards_store = shards_store.clone();
            let sync_cov = coverage_monitor.clone();
            let sync_cf = current_frame.clone();
            let sync_lhf = last_global_head_frame.clone();
            let sync_consensus_finalized = consensus_finalized.clone();
            let sync_finalization = global_finalization.clone();
            let sync_ingest = sequenced_ingest.clone();
            let sync_app_ingest = app_ingest.clone();
            let sync_ingest_records = ingest_records.clone();
            let sync_bodies = body_availability.clone();
            let sync_fetch = body_fetch.clone();
            let sync_settlement = proof_settlement.clone();
            let sync_archive_mode = archive_mode;
            // Committee endpoints for the direct global-consensus publisher.
            let sync_archive_pool = archive_pool.clone();
            // Frame gate for the record-only backfill spawned inside this task.
            let sync_frame_validate = frame_validate.clone();
            let sync_header_validate = header_validate.clone();
            // commonware-simplex committee + inbound router (moved into the task).
            let sync_consensus_committee = consensus_committee.clone();
            let sync_consensus_committee_peer_ids = consensus_committee_peer_ids.clone();
            let sync_consensus_leader_timeout_secs = consensus_leader_timeout_secs;
            let sync_cw_router = cw_router.clone();
            let sync_cw_storage_dir = cw_storage_dir.clone();
            // Materializer handle so the periodic loop can read the prover-root
            // mismatch flag and reconcile a DIVERGED archive (see the periodic
            // loop below — archives normally skip the sync, but a mismatch must
            // pull from a peer to recover instead of logging forever).
            let sync_mat = frame_materializer.clone();
            let sync_poke = poller_poke.clone();
            let seed = std::sync::Arc::new(seed.clone());
            // The localnet launcher has always saved this override. Honor it
            // here so session authorization and reward reads do not lag five
            // minutes despite requesting a five-second refresh. Production
            // mainnet retains its existing cadence; reject zero/absurd timers.
            let sync_interval_secs = std::env::var("QUIL_PROVER_TREE_SYNC_SECS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|seconds| network != 0 && (1..=86_400).contains(seconds))
                .unwrap_or(300);
            sup.spawn("archive-prover-tree-sync", move |sync_token| async move {
                // Archive nodes ARE the source of truth — they don't wait
                // for some other archive to be discovered before activating
                // consensus. Without this bypass, a fresh testnet bootstrap
                // (every node `--archive` and starting from genesis at
                // frame 0) deadlocks: each node waits for an archive to
                // appear in the pool, but the pool only fills when peers
                // exchange PeerInfo with `archive_mode=true`, and PeerInfo
                // exchange happens after consensus is up. Skip the wait +
                // remote-sync entirely; the local store already holds
                // genesis from `establish_testnet_genesis_provers`.
                if !sync_archive_mode {
                    // Wait for initial archive discovery before starting
                    if !first_archive(&sync_pool, &sync_token).await { return Ok(()); }
                }

                // Initial full sync — skipped when we're an archive
                // since the local genesis path already populated the
                // hypergraph store with the prover tree.
                let mut initial_sync_data_ok = sync_archive_mode;
                if !sync_archive_mode {
                    let registry_sync = sync_pl.begin_registry_sync();
                    let synced = bootstrap_prover_sync(bootstrap_rx, &sync_token, || async {
                        let initial_peers = sync_pool.archives().await;
                        if initial_peers.is_empty() { return false; }
                        info!(archives = initial_peers.len(), "starting initial prover tree sync");
                        // Reuse an authenticated startup jump when available;
                        // otherwise retain upstream's bounded multi-archive retries.
                        const INITIAL_SYNC_ROUNDS: usize = 3;
                        'rounds: for round in 0..INITIAL_SYNC_ROUNDS {
                            if round > 0 {
                                tokio::select! {
                                    _ = sync_token.cancelled() => break 'rounds,
                                    _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
                                }
                            }
                            let order = crate::prover_tree_syncer_prod::archive_pull_order(sync_pool.archives().await);
                            for addr in order.iter() {
                                if sync_token.is_cancelled() { break 'rounds; }
                                match crate::forest_sync::sync_single_shard_verified(
                                    addr, &seed[..], sync_crdt.clone(), &[0xffu8; 32], &[],
                                ).await {
                                    Ok(Some(_)) => {
                                        return true;
                                    }
                                    Ok(None) => info!(peer = %addr, round,
                                        "initial prover tree sync: archive cannot serve the tree; trying the next"),
                                    Err(e) => info!(peer = %addr, round, error = %e,
                                        "initial prover tree sync failed; trying the next archive"),
                                }
                                crate::prover_tree_syncer_prod::source_failed(addr);
                            }
                        }
                        let archives = sync_pool.archives().await.len();
                        warn!(rounds = INITIAL_SYNC_ROUNDS, archives,
                            retry_every_s = sync_interval_secs, scope = "this node",
                            action = "check this node's outbound connections and DNS to the archives \
                                      (the 'initial prover tree sync' lines above give each archive's \
                                      error); the periodic sync retries, and 'incremental prover tree \
                                      sync complete' shows it recovered",
                            "initial prover tree sync failed on every archive: this node does not \
                             plan shard joins or leaves until a later sync succeeds");
                        false
                    }).await;
                    let Some(synced) = synced else { return Ok(()); };
                    // Refresh the prover registry from the synced data.
                    initial_sync_data_ok = refresh_after_initial_sync(
                        {
                            let (pr, hs) = (sync_pr.clone(), sync_hg.clone());
                            move || pr.refresh_from_store(hs.as_ref())
                        },
                        synced,
                        || sync_cs.get_global_materialized_cursor(),
                        &sync_notes,
                        &sync_pl,
                        registry_sync,
                    )
                    .await;
                    // Reconstruct coverage streaks from synced prover
                    // data once at startup, before any frame-driven check.
                    // Without this, the first eviction pass after a
                    // restart would interpret all previously-stale
                    // allocations as freshly inactive and kick them
                    // immediately.
                    {
                        let pr_for_streak = sync_pr.clone();
                        let cov = sync_cov.clone();
                        let cur_frame = sync_lhf.load(std::sync::atomic::Ordering::Relaxed);
                        let _ = tokio::task::spawn_blocking(move || {
                            match (pr_for_streak.as_ref() as &dyn quil_types::consensus::ProverRegistry)
                                .get_all_active_app_shard_provers()
                            {
                                Ok(provers) => {
                                    cov.reconstruct_streaks(&provers, cur_frame);
                                    info!(
                                        provers = provers.len(),
                                        current_frame = cur_frame,
                                        "reconstructed coverage streaks"
                                    );
                                }
                                Err(e) => warn!(
                                    error = %e,
                                    "could not reconstruct coverage streaks"
                                ),
                            }
                        }).await;
                    }
                } // end of `if !sync_archive_mode { ... }`
                // Only flip the lifecycle gate when we actually have
                // prover-tree data to evaluate against. On a fresh
                // wipe with no reachable archive (or sync error), the
                // local registry is empty — toggling sync_complete
                // here would let the lifecycle propose joins for
                // every shard before we know what we already own.
                if initial_sync_data_ok {
                    sync_pl.set_sync_complete();
                    info!("initial prover tree sync complete, lifecycle enabled");
                } else {
                    // The failure that held the gate was warned above.
                    info!(
                        retry_every_s = sync_interval_secs,
                        "no prover-tree data yet: shard join and leave planning waits for the \
                         periodic prover tree sync"
                    );
                }

                // Seed the materializer from the durable GLOBAL
                // cursor and re-materialize the CRDT gap `[cursor+1..=head]`
                // BEFORE the live finalized feed is wired.
                //
                // The clock head (txn-A) commits synchronously on the
                // consensus loop; the CRDT + reward writes (txn-B) commit
                // later on the materializer worker, with the durable cursor
                // riding txn-B's own batch. So after any crash the durable
                // cursor M equals the CRDT frontier EXACTLY, while the
                // canonical clock head H may lead it. On restart the
                // in-memory `last_materialized_frame` is lost (→0); without
                // this seed+replay the live feed (which resumes at the
                // consensus re-seed frame ≥ H) would leave `[M+1..H]`
                // permanently un-materialized → prover-root divergence.
                //
                // Re-materializing `[M+1..=H]` reads the pre-M reward
                // balances and adds each frame's share exactly once (the
                // frames' CRDT mutations are NOT yet committed), so balances
                // land at the single-pass value — never doubled. The gate
                // `frame_number <= last_materialized` guarantees no frame
                // at/below M is re-run.
                //
                // Archive-only: the live materializer worker (and thus the
                // atomic cursor) exists only on archives; non-archive masters
                // pull already-materialized state from archives via the
                // poller (`process_global_frame` + plain `commit_frame`, no
                // cursor) and must NOT re-materialize. Target is the
                // canonical head H, never the forks re-seed frame N (frames
                // `(H,N]` aren't canonical-committed and get re-finalized
                // forward by consensus). Distinct from the record-only
                // backfill, which fills clock-record holes `[H+1,N-1]`
                // WITHOUT re-materializing.
                // GLOBAL frames executed in place route each bundle and check
                // frame headers by the canonical prover registry, and the
                // shard rebalance proposes merges from it: read before its
                // first load ends, it shows no prover on any shard.
                if sync_archive_mode
                    && !await_registry_load(&sync_pr, &sync_token, "GLOBAL frame materialization").await
                {
                    return Ok(());
                }
                // From here on this archive executes GLOBAL frames.
                if sync_archive_mode
                    && !state_claim.execution(JUMP_CLAIM_WAIT, &sync_token).await
                {
                    return Ok(());
                }
                if sync_archive_mode {
                    if let Some(m) = frame_materializer.clone() {
                        let cs = sync_cs.clone();
                        let cov = sync_cov.clone();
                        let hg = sync_hg.clone();
                        let ingest = sync_ingest.clone();
                        let records = sync_ingest_records.clone();
                        // MAINNET-ONLY frozen-era recovery gate (see below).
                        let seed_is_mainnet = network == 0;
                        let cancel = sync_token.clone();
                        let stores = tokio::runtime::Handle::current();
                        // The recovery below reads the cursor once, and refuses
                        // GLOBAL execution for good where that fails.
                        if durable_global_cursor(&cs, &cancel).await.is_none() {
                            return Ok(());
                        }
                        let _ = tokio::task::spawn_blocking(move || {
                            // A process stopped inside the in-place path left a
                            // marker refusing every GLOBAL execution; resolve it
                            // by the durable cursor before anything executes.
                            // Another component's commit may briefly hold staged
                            // mutations at startup, so that refusal is retried.
                            for attempt in 0..25 {
                                match m.recover_unfinished_execution() {
                                    Err(error)
                                        if attempt < 24
                                            && error.to_string().contains("staged mutations") =>
                                    {
                                        std::thread::sleep(std::time::Duration::from_millis(200));
                                    }
                                    Err(error) => {
                                        warn!(%error, "startup: unfinished GLOBAL execution not recovered; \
                                            GLOBAL execution stays refused");
                                        break;
                                    }
                                    Ok(_) => break,
                                }
                            }
                            let Some((durable_cursor, canonical_head)) =
                                stores.block_on(startup_execution_range(
                                    &cs,
                                    seed_is_mainnet && hg.has_forest_data(),
                                    &cancel,
                                ))
                            else {
                                return;
                            };
                            m.seed_cursor(durable_cursor);
                            // An atomic attempt starts from this root; without it
                            // the first frame always executed in place.
                            m.record_current_prover_root();
                            if canonical_head > durable_cursor {
                                info!(
                                    from = durable_cursor + 1,
                                    to = canonical_head,
                                    gap = canonical_head - durable_cursor,
                                    "startup: re-materializing CRDT gap [cursor+1..=head] \
                                     (crash between clock-head and CRDT commit)"
                                );
                                let mut catch_up = quil_engine::global_catch_up::CatchUp::default();
                                use quil_engine::global_catch_up::{ExecutionPath, ExecutionSummary};
                                // Its own summary: the live worker's starts after it.
                                let mut summary = ExecutionSummary::default();
                                let mut record_wait = RecordWait::new(Some(gap_backfill_floor(network as u32)), cs.clone(), records);
                                let mut tree_hold = TreeHold::new(cs.clone());
                                for n in (durable_cursor + 1)..=canonical_head {
                                    // The live worker waits for the pull that
                                    // leaves the prover tree whole.
                                    if tree_hold.holds(&m).unwrap_or(true) {
                                        break;
                                    }
                                    // The live worker waits for the record, or
                                    // stops the node.
                                    match record_wait.holds(&m) {
                                        Ok(false) => {}
                                        Ok(true) => break,
                                        Err(error) => {
                                            tracing::error!(frame = n, %error, "startup re-materialize stopped");
                                            break;
                                        }
                                    }
                                    let frame = match cs.get_global_frame(n) {
                                        Ok(f) => f,
                                        Err(e) => {
                                            // A missing record inside the frozen era
                                            // is harmless (the frame is a no-op that
                                            // changes no state) and may be
                                            // un-backfillable — every archive shares
                                            // this copied DB. Skip it (advance the
                                            // cursor) instead of stalling. Outside
                                            // the range a hole is a real halt.
                                            use quil_engine::frame_materializer::{
                                                FROZEN_ERA_RECOVERY_CUTOFF,
                                                FROZEN_ERA_RECOVERY_START,
                                            };
                                            if (FROZEN_ERA_RECOVERY_START
                                                ..FROZEN_ERA_RECOVERY_CUTOFF)
                                                .contains(&n)
                                                && m.frozen_era_skip(n).is_ok()
                                            {
                                                continue;
                                            }
                                            warn!(
                                                frame = n,
                                                error = %e,
                                                "startup re-materialize: missing clock \
                                                 frame record — stopping; execution resumes here \
                                                 once the gap backfill stores it"
                                            );
                                            break;
                                        }
                                    };
                                    // A stored record whose body is not the one its
                                    // header commits is never executed.
                                    if execution_refuses(&frame) {
                                        break;
                                    }
                                    // As in the live worker, which waits out a layout
                                    // fault from here.
                                    if m.retry_owed_layouts() != quil_engine::frame_materializer::OwedLayouts::Settled {
                                        info!(frame = n, "startup re-materialize: shard layouts not loaded — the live worker continues from here");
                                        break;
                                    }
                                    // Its application frames first, as in the live
                                    // worker, which continues from here if they are
                                    // not yet available.
                                    if let Some(ingest) = ingest.as_ref() {
                                        if !matches!(ingest(&frame), Ok(true)) {
                                            info!(frame = n, "startup re-materialize: application frames not yet ingested — the live worker continues from here");
                                            break;
                                        }
                                    }
                                    // Its proof verdicts next: startup does not
                                    // wait for a check.
                                    if m.awaits_finalized_proofs(&frame) {
                                        info!(frame = n, "startup re-materialize: a proof check is not done — the live worker continues from here");
                                        break;
                                    }
                                    let now = std::time::Instant::now();
                                    catch_up.observe_and_log(now, n - 1, canonical_head, m.execution_counts());
                                    summary.observe_and_log(now, n - 1, canonical_head);
                                    // Mirror the live worker: refresh halt
                                    // durations before each materialize so the
                                    // eviction step is gated identically.
                                    m.set_coverage_halt_durations(cov.check(n));
                                    // Crash-safe first, as in the live worker.
                                    let mut fell_back = false;
                                    if atomic_global_finalization_enabled() {
                                        use quil_engine::frame_materializer::{
                                            CanonicalAttempt,
                                        };
                                        match canonical_atomic_attempts(&m, &frame, catch_up.atomic_attempts()) {
                                            Some(CanonicalAttempt::Published(_)) => {
                                                summary.record(ExecutionPath::Atomic);
                                                continue;
                                            }
                                            Some(CanonicalAttempt::Replayed) => {
                                                summary.record(ExecutionPath::Replayed);
                                                continue;
                                            }
                                            Some(CanonicalAttempt::Unverified) => break,
                                            Some(CanonicalAttempt::Unavailable(error)) => match record_wait.holds(&m) {
                                                Ok(true) => break,
                                                Err(error) => {
                                                    tracing::error!(frame = n, %error, "startup re-materialize stopped");
                                                    break;
                                                }
                                                Ok(false) => {
                                                    info!(
                                                        frame = n,
                                                        %error,
                                                        "startup: canonical GLOBAL frame not executable atomically; executing in place"
                                                    );
                                                    fell_back = true;
                                                }
                                            },
                                            None => {}
                                        }
                                    }
                                    if let Err(e) = m.materialize(&frame) {
                                        tracing::error!(
                                            frame = n,
                                            error = %e,
                                            "startup re-materialize failed — stopping to \
                                             avoid a permanent state hole (restart resumes \
                                             from the durable cursor)"
                                        );
                                        break;
                                    }
                                    catch_up.record_in_place();
                                    summary.record(if fell_back { ExecutionPath::Fallback } else { ExecutionPath::InPlace });
                                }
                                let paths = summary.paths();
                                info!(
                                    cursor = m.last_materialized_frame(),
                                    atomic = paths.atomic,
                                    fallback = paths.fallback,
                                    in_place = paths.in_place,
                                    replayed = paths.replayed,
                                    "startup: CRDT gap re-materialize complete (path counts since the last summary)"
                                );
                            } else {
                                info!(
                                    cursor = durable_cursor,
                                    head = canonical_head,
                                    "startup: durable cursor at/after canonical head — \
                                     no CRDT gap to re-materialize"
                                );
                            }
                            // Re-seed the in-memory prover-root map for the current
                            // cursor. It's lost on restart; without this, a node whose
                            // cursor is already at head records nothing and the strict
                            // produce gate can never build cursor+1 ("parent N-1 not
                            // materialized" wedge at the head). The forest IS at the
                            // cursor, so its live root == that frame's recorded root.
                            m.record_current_prover_root();
                        })
                        .await;
                    }
                }

                    let Some(committed_head) =
                        committed_global_head(&sync_cs, &sync_token).await
                    else {
                        return Ok(());
                    };

                    // Check if we're an active prover and build genesis QC.
                    // Try the latest QC's candidate frame first (an
                    // unfinalized rank-N candidate that the network
                    // never committed but a QC was already formed on
                    // — typical at the head of a chain mid-round).
                    // Falling back to the latest *committed* global
                    // frame would seed the forks tree at rank N-1,
                    // leaving the leader at rank N+1 unable to find
                    // the parent state and consensus stuck timing out.
                    let genesis_frame_result = {
                        use quil_types::store::ClockStore;
                        let cs_trait: &dyn ClockStore = sync_cs.as_ref();
                        // Canonical committed head — the frame all honest nodes
                        // share (their fork-ladders match). The forks forest must
                        // anchor here, not above it.
                        let committed_head_fn = committed_head.unwrap_or(0);
                        let latest_qc = cs_trait.get_latest_quorum_certificate(&[]);
                        match &latest_qc {
                            Ok(qc) => info!(
                                rank = qc.rank,
                                frame_number = qc.frame_number,
                                committed_head = committed_head_fn,
                                selector = %hex::encode(&qc.selector),
                                "bootstrap: latest QC in store",
                            ),
                            Err(quil_types::error::QuilError::NotFound(_)) => info!(
                                committed_head = committed_head_fn,
                                "no saved GLOBAL consensus position yet (a fresh store): consensus \
                                 starts from the synced head; nothing to fix",
                            ),
                            Err(e) => warn!(
                                error = %e,
                                committed_head = committed_head_fn,
                                scope = "this node",
                                action = "check this node's disk and store directory for read \
                                          errors; consensus still starts from the synced head; \
                                          report the error if it repeats at every start",
                                "could not read this node's saved GLOBAL consensus position; \
                                 starting from the synced head",
                            ),
                        }
                        let candidate = latest_qc.ok().and_then(|qc| {
                            // A latest-QC candidate ABOVE the committed head is an
                            // uncommitted but QC-CERTIFIED frame — normal at the head
                            // of a chain mid-round. Anchor the forks forest there when
                            // we actually hold the frame locally (persisted by
                            // `on_incorporated`), because:
                            //
                            //  - A post-grandfather (rank >= 587000) QC is a real
                            //    4-of-5 certificate, so >=4 nodes incorporated + kept
                            //    the frame and will anchor at the SAME candidate ->
                            //    the committee converges. Anchoring at the committed
                            //    head instead strands the leader: its newest-QC parent
                            //    isn't in the forest so it skips forever, and the
                            //    intermediate chain can't be rebuilt from local data
                            //    (frame_number is the chain HEIGHT, with multiple
                            //    competing fork candidates per height, and the
                            //    intermediate per-rank QCs aren't all stored).
                            //
                            //  - The ONLY unsafe case is a PRE-587000 single-signer
                            //    candidate (the degenerate/grandfathered era's
                            //    self-certified "latest QC", e.g. 2e5e08ad): it may
                            //    exist on just ONE node, so anchoring there forks that
                            //    node off alone. For those, fall back to the shared
                            //    committed head.
                            //
                            //  - If the frame isn't on disk at all (genuinely
                            //    dangling), the load below fails and we also fall back.
                            const GRANDFATHER_CUTOFF_RANK: u64 = 587_000;
                            // A latest QC BELOW the committed/record head is STALE:
                            // this node synced canonical frame records (via the
                            // poller) PAST its last CW-finalized frame — a
                            // lagging-consensus node (CW journal head << record
                            // head). Anchoring CW at the stale QC strands the voter
                            // that many frames behind the record head; it can never
                            // build forward onto the live chain and freezes (no
                            // propose/vote/timeout, network-wide halt). Ignore it
                            // and anchor at the record head (the None fallback); the
                            // now-stale CW journal is reset at the activation site
                            // so the voter re-seeds fresh at the record head.
                            // (This is the MIRROR of the "NO journal reset" case:
                            // there the journal was AHEAD of a migration-era record
                            // head, so resetting lost finalized progress — unsafe.
                            // Here the records are AHEAD of a stale consensus head,
                            // so re-flooring at the record head only ADVANCES
                            // consensus — safe. The two are distinguished purely by
                            // sign: qc.frame_number </> committed_head_fn.)
                            if qc.frame_number < committed_head_fn {
                                info!(
                                    qc_frame = qc.frame_number,
                                    qc_rank = qc.rank,
                                    committed_head = committed_head_fn,
                                    behind = committed_head_fn - qc.frame_number,
                                    selector = %hex::encode(&qc.selector),
                                    scope = "this node",
                                    action = "no action needed: repaired here",
                                    "saved GLOBAL consensus position was behind this node's synced \
                                     frame records: consensus restarts from the synced head and \
                                     its stale vote journal is reset",
                                );
                                return None;
                            }
                            if qc.frame_number > committed_head_fn
                                && qc.rank < GRANDFATHER_CUTOFF_RANK
                            {
                                warn!(
                                    qc_frame = qc.frame_number,
                                    qc_rank = qc.rank,
                                    committed_head = committed_head_fn,
                                    selector = %hex::encode(&qc.selector),
                                    "bootstrap: PRE-cutoff uncommitted latest-QC candidate — \
                                     anchoring on the shared committed head (single-signer-era \
                                     safety; such a candidate may be held by only one node)",
                                );
                                return None;
                            }
                            match cs_trait
                                .get_global_clock_frame_candidate(qc.frame_number, &qc.selector)
                            {
                                Ok(frame) => {
                                    if qc.frame_number > committed_head_fn {
                                        info!(
                                            qc_frame = qc.frame_number,
                                            qc_rank = qc.rank,
                                            committed_head = committed_head_fn,
                                            selector = %hex::encode(&qc.selector),
                                            "bootstrap: anchoring forks forest at the PERSISTED \
                                             newest-QC candidate above the committed head \
                                             (post-cutoff 4-of-5 QC — peers hold it too and \
                                             converge here; no chain rebuild needed)",
                                        );
                                    }
                                    Some(frame)
                                }
                                Err(e) => {
                                    warn!(
                                        error = %e,
                                        rank = qc.rank,
                                        frame_number = qc.frame_number,
                                        selector = %hex::encode(&qc.selector),
                                        "bootstrap: candidate frame lookup failed — falling back to committed",
                                    );
                                    None
                                }
                            }
                        });
                        match candidate {
                            Some(frame) => {
                                info!(
                                    rank = frame.header.as_ref().map(|h| h.rank).unwrap_or(0),
                                    frame_number = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0),
                                    "bootstrapping from latest QC candidate frame",
                                );
                                Ok(frame)
                            }
                            None => committed_consensus_anchor(&sync_cs, committed_head),
                        }
                    };

                    // #2 visibility: detect a canonical frame-record hole.
                    // On restart the forks tree re-seeds from the latest QC
                    // candidate (frame N), and finalization resumes from
                    // there — it does NOT re-finalize ranks below N. If
                    // finalization was lagging before the restart (heavy
                    // timeouts → chain advancing on TCs), the canonical
                    // clock store's head H can sit well below N, leaving
                    // frame RECORDS [H+1, N-1] absent even though their CRDT
                    // state was materialized (durably) before the restart.
                    // Those frames can't be served to catching-up peers
                    // until backfilled. We surface the gap here; the
                    // partial-progress-safe archive poller backfills forward
                    // from the canonical head via peers.
                    //
                    // We deliberately do NOT reprocess these frames through
                    // the execution pipeline on restart: that path
                    // re-applies already-materialized messages (double
                    // spend/credit). The safe recovery is a record-only
                    // backfill (fetch frame, store record, skip on_frame),
                    // tracked separately.
                    {
                        let canonical_head = committed_head.unwrap_or(0);
                        if let Ok(gf) = genesis_frame_result.as_ref() {
                            let reseed_frame =
                                gf.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
                            if reseed_frame > canonical_head.saturating_add(1) {
                                warn!(
                                    canonical_head,
                                    reseed_frame,
                                    gap = reseed_frame
                                        .saturating_sub(canonical_head)
                                        .saturating_sub(1),
                                    "restart: canonical frame records lag the consensus \
                                     re-seed point — backfilling the gap (record-only) from peers",
                                );
                                // Archives serve frame ranges to the network;
                                // fill the sub-max hole the poller can't reach.
                                // Record-only — no re-materialization (see
                                // run_record_only_backfill). Non-archive nodes
                                // don't serve ranges, so skip.
                                if sync_archive_mode && RESEED_GAP_BACKFILL_ENABLED {
                                    let bf_pool = sync_archive_pool.clone();
                                    let bf_cs = sync_cs.clone();
                                    let bf_validate = sync_frame_validate.clone();
                                    let bf_cancel = sync_token.clone();
                                    let lo = canonical_head.saturating_add(1);
                                    let hi = reseed_frame.saturating_sub(1);
                                    // The re-seed frame (frame hi+1) anchors the
                                    // local ancestor-chain walk; its parent
                                    // chain IS the [lo, hi] hole.
                                    let bf_anchor = Some(gf.clone());
                                    let seed = seed.clone();
                                    spawner.detach("record-only-backfill", async move {
                                        run_record_only_backfill(
                                            bf_pool, bf_cs, bf_validate, bf_anchor, (*seed).clone(), lo, hi,
                                            bf_cancel,
                                        )
                                        .await;
                                        Ok(())
                                    });
                                }
                            } else {
                                info!(
                                    canonical_head,
                                    reseed_frame,
                                    "restart: canonical frame records contiguous to re-seed point",
                                );
                            }
                        }
                    }

                    // A regular executes GLOBAL through sync rather than every
                    // frame record, and its poller pauses while gossip carries
                    // the head and fills only forward. So a gossiped frame it
                    // missed stays a record hole its execution never notices.
                    // Shard members still read those records (a frame's cited
                    // GLOBAL frame, fee pricing): one that needed a hole could
                    // not validate its next frame and stalled.
                    // Scan the recent window and backfill record-only, as an
                    // archive does.
                    if !sync_archive_mode {
                        let gap_pool = sync_archive_pool.clone();
                        let gap_cs = sync_cs.clone();
                        let gap_validate = sync_frame_validate.clone();
                        let gap_cancel = sync_token.clone();
                        let seed = seed.clone();
                        spawner.detach("regular-gap-backfill", async move {
                            // Holes no archive has served after a few passes
                            // (retention has taken them) are left alone.
                            let mut attempts: std::collections::BTreeMap<(u64, u64), u32> = Default::default();
                            loop {
                                tokio::select! {
                                    _ = gap_cancel.cancelled() => return Ok(()),
                                    _ = tokio::time::sleep(RUNTIME_GAP_CHECK) => {}
                                }
                                let head = gap_cs.get_latest_frame_number().unwrap_or(0);
                                let from = head.saturating_sub(REGULAR_GAP_WINDOW).max(gap_backfill_floor(network as u32));
                                let scan = gap_cs.clone();
                                let found = tokio::task::spawn_blocking(move || scan.find_global_frame_record_gaps_from(from))
                                    .await
                                    .unwrap_or_default();
                                let gaps = regular_gaps_to_fill(found, &mut attempts, from);
                                if gaps.is_empty() {
                                    continue;
                                }
                                let missing: u64 = gaps.iter().map(|(lo, hi)| hi - lo + 1).sum();
                                info!(holes = gaps.len(), missing_frames = missing,
                                    lowest = gaps.iter().map(|gap| gap.0).min().unwrap_or(0),
                                    highest = gaps.iter().map(|gap| gap.1).max().unwrap_or(0), from, head,
                                    "GLOBAL frame records missing below the head (frames this node \
                                     missed on gossip); backfilling them from archives, no action \
                                     needed: 'record-only backfill could not fill every height' \
                                     warns if archives cannot serve them");
                                backfill_record_gaps(gap_pool.clone(), gap_cs.clone(), gap_validate.clone(),
                                    (*seed).clone(), gap_cancel.clone(), gaps, gap_backfill_floor(network as u32)).await;
                            }
                        });
                    }

                    // Dedicated materialization worker (archive nodes only).
                    // Frame materialization — up to ~100 BLS aggregate
                    // signature verifications plus the CRDT/KZG commit per
                    // frame — MUST NOT run on the consensus event loop:
                    // `on_finalized_state` is called synchronously from the
                    // forks finalizer on that loop, so an inline materialize
                    // blocks proposals/votes/timeouts for its whole duration
                    // (the network-wide stall once frames filled with
                    // shard-frame proofs). Offload to an ordered single-
                    // consumer channel; each materialize runs on the blocking
                    // pool and is awaited in turn, preserving finalize order
                    // and the materializer's `last_materialized_frame`
                    // idempotency guard. The consensus loop only does a
                    // non-blocking `send`.
                    // `sync_finalization` is set at GLOBAL consensus
                    // activation when atomic finalization is enabled;
                    // the worker reads it on every pass, so it is ready
                    // before the first finalization arrives.
                    //
                    // Every archive gets this worker, whether or not it runs
                    // GLOBAL consensus, and it is the only thing that executes
                    // GLOBAL frames on an archive: the poller only stores them.
                    // The poller used to execute frames itself until the worker
                    // existed, at its own frame and not in order with the
                    // materializer, changing the shard grid outside it
                    // (decided 2026-10-20, issue #814).
                    let mat_job_tx: Option<
                        tokio::sync::mpsc::UnboundedSender<(quil_types::proto::global::GlobalFrame, u64)>,
                    > = if let Some(m) = frame_materializer.clone() {
                        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<(
                            quil_types::proto::global::GlobalFrame,
                            u64,
                        )>();
                        // Let the archive poller signal this same serial worker
                        // (single-writer): the poller persists records + enqueues
                        // here instead of committing state itself.
                        m.set_catchup_sender(tx.clone());
                        let ingest = sync_ingest.clone();
                        // Each pass runs on the blocking pool and beats per
                        // frame; between passes it waits with no deadline. On
                        // an archive a pass holds the ingest while it
                        // sequences application frames.
                        let materializer_probe = super::stall_watch::watch(
                            ProbeSection::GlobalMaterializer,
                            if ingest.is_some() {
                                super::stall_watch::ARCHIVE_MATERIALIZER_IMPACT
                            } else {
                                super::stall_watch::MATERIALIZER_IMPACT
                            },
                            super::stall_watch::MATERIALIZER_STALL_AFTER,
                        );
                        materializer_probe.idle();
                        let worker = global_materializer::GlobalMaterializer {
                            m,
                            cov: sync_cov.clone(),
                            mc: sync_mc.clone(),
                            cf: sync_cf.clone(),
                            pa: sync_pa.to_vec(),
                            cs: sync_cs.clone(),
                            crdt: sync_crdt.clone(),
                            shards_store: sync_shards_store.clone(),
                            sizes: committed_shard_sizes.clone(),
                            registry: sync_pr.clone(),
                            finalization: sync_finalization.clone(),
                            ingest,
                            app_ingest: sync_app_ingest.clone(),
                            records: sync_ingest_records.clone(),
                            record_floor: sync_archive_mode
                                .then(|| gap_backfill_floor(network as u32)),
                            materializer_probe,
                        };
                        spawner.detach("global-materializer", worker.run(rx));
                        Some(tx)
                    } else {
                        None
                    };

                    // Install the worker's sender before a fast local repair
                    // can wake it. Share one pass and one retry schedule between
                    // startup and runtime, even when a scan takes over a minute.
                    if sync_archive_mode {
                        let gap_pool = sync_archive_pool.clone();
                        let gap_cs = sync_cs.clone();
                        let gap_validate = sync_frame_validate.clone();
                        let gap_cancel = sync_token.clone();
                        let seed = seed.clone();
                        let gap_records = sync_ingest_records.clone();
                        let materializer = frame_materializer.clone();
                        let floor = gap_backfill_floor(network as u32);
                        spawner.detach("runtime-gap-backfill", async move {
                            let mut unserved = None;
                            let mut awaited_unserved = std::collections::BTreeMap::new();
                            let mut previous = None;
                            if let Some(m) = materializer.as_ref() {
                                let (scan, next) = (gap_cs.clone(), m.last_materialized_frame() + 1);
                                drop(tokio::task::spawn_blocking(move || {
                                    report_executed_record_gaps(
                                        &scan,
                                        quil_execution::global_intrinsic::handoff::drain_anchor_floor_at(next),
                                    )
                                }));
                            }
                            loop {
                                if gap_cancel.is_cancelled() {
                                    return Ok(());
                                }
                                // A message may anchor to a frame below the cursor
                                // and the window, where neither scan looks.
                                if let Some(m) = materializer.as_ref() {
                                    let (clock, m2, ingest) = (gap_cs.clone(), m.clone(), gap_records.clone());
                                    let records = quil_engine::off_runtime::on_blocking_thread(move || {
                                        records_to_fill(&clock, &m2, &ingest)
                                    }).await;
                                    if !records.is_empty() {
                                        backfill_awaited_records(
                                            &gap_pool, &gap_cs, &gap_validate, &seed, floor,
                                            &gap_cancel, records, &mut awaited_unserved,
                                        ).await;
                                        resume_execution(&gap_cs, m);
                                    }
                                }
                                let executed = materializer.as_ref().map(|m| m.last_materialized_frame());
                                // Scan once at startup, then only while stalled.
                                // Even at the head, app frames can depend on
                                // missing recent GLOBAL anchors.
                                if previous.is_none() || executed == previous {
                                    if let (Some(last), Some(executed)) = (previous, executed) {
                                        let canonical = gap_cs.get_latest_frame_number().unwrap_or(0);
                                        if let Some(frame) = proof_wait_alone(&gap_cs, materializer.as_deref()) {
                                            warn!(executed, canonical, frame,
                                                "GLOBAL execution waits for a proof check, not for a frame record; its own lines say how long and why");
                                            tokio::select! {
                                                _ = gap_cancel.cancelled() => return Ok(()),
                                                _ = tokio::time::sleep(RUNTIME_GAP_CHECK) => continue,
                                            }
                                        }
                                        if execution_stalled_behind(last, executed, canonical) {
                                            warn!(executed, canonical,
                                                "GLOBAL execution stalled behind the canonical head; backfilling frame-record holes");
                                        }
                                    }
                                    gap_backfill_pass(
                                        gap_pool.clone(), gap_cs.clone(), gap_validate.clone(),
                                        (*seed).clone(), floor, gap_cancel.clone(), &mut unserved,
                                    ).await;
                                    let Some(m) = materializer.as_ref() else { return Ok(()) };
                                    if !gap_cancel.is_cancelled() {
                                        resume_execution(&gap_cs, m);
                                    }
                                }
                                previous = executed;
                                tokio::select! {
                                    _ = gap_cancel.cancelled() => return Ok(()),
                                    _ = tokio::time::sleep(RUNTIME_GAP_CHECK) => {}
                                }
                            }
                        });
                    }

                    // Only nodes registered as global provers (i.e. with
                    // an allocation on the empty filter) should run the
                    // global consensus event loop. A non-global prover
                    // joining mid-stream subscribes to GLOBAL_CONSENSUS
                    // for awareness, but feeding inbound proposals into
                    // a local HotStuff loop crashes on "missing parent
                    // state at rank N" because we never saw ranks 1..N-1.
                    // Mainnet genesis-frame provers and testnet seed
                    // provers both qualify; config6-style joining nodes
                    // do not until ConfirmJoins flips their allocation
                    // to Active (at which point a future activation
                    // path can spin up the loop).
                    //
                    // The decision is taken once, so it waits for the
                    // prover registry's first load (see
                    // `global_prover_once_loaded`).
                    //
                    // Global consensus (HotStuff over the global frame
                    // chain) is archive-only. In Go this is gated on
                    // `isConsensusParticipant() = ArchiveMode || Network == 99`.
                    // Non-archive provers participate in per-shard consensus
                    // (via AppConsensusEngine) but NOT in global consensus —
                    // they receive finalized global frames from the archive
                    // poller. Running the global event loop on a non-archive
                    // produces proposals/votes on GLOBAL_CONSENSUS that
                    // (a) flood the mesh, (b) get looped back to the receive
                    // dispatch and forwarded to workers, (c) cause QC
                    // verification failures with genesis-shaped all-zero
                    // signatures.
                    let is_consensus_participant = super::global_consensus_participant(sync_archive_mode, network);
                    let is_global_prover = if is_consensus_participant {
                        match global_prover_once_loaded(&sync_pr, &sync_pa, &sync_token).await {
                            Some(global) => global,
                            None => return Ok(()),
                        }
                    } else {
                        false
                    };
                    if !is_consensus_participant {
                        info!(
                            "non-archive, non-devnet — skipping global consensus event loop activation \
                             (global frames arrive via the archive poller)",
                        );
                    } else if !is_global_prover {
                        info!(
                            "archive/devnet but not a global prover — skipping global consensus activation",
                        );
                        // GLOBAL consensus starts only here, from the state
                        // read at startup (anchor frame, journal marker,
                        // committee epoch), so an allocation that appears
                        // later takes a restart to act on.
                        let recheck_pr = sync_pr.clone();
                        let recheck_cancel = sync_token.clone();
                        spawner.detach("global-allocation-recheck", async move {
                            if !await_global_allocation(&recheck_pr, &sync_pa, &recheck_cancel, GLOBAL_ALLOCATION_RECHECK).await {
                                return Ok(());
                            }
                            let since = std::time::Instant::now();
                            loop {
                                warn!(
                                    prover = %hex::encode(sync_pa),
                                    since_secs = since.elapsed().as_secs(),
                                    "this node's prover now holds a GLOBAL allocation, but GLOBAL \
                                     consensus was not activated at startup and does not start \
                                     while the node runs: restart the node to activate it",
                                );
                                tokio::select! {
                                    _ = recheck_cancel.cancelled() => return Ok(()),
                                    _ = tokio::time::sleep(GLOBAL_ALLOCATION_WARN_INTERVAL) => {}
                                }
                            }
                        });
                    } else if let Err(error) = &genesis_frame_result {
                        warn!(
                            %error,
                            scope = "this node",
                            action = "restart the node; if it repeats, check its disk",
                            "this node holds a GLOBAL allocation but has no GLOBAL frame to anchor \
                             consensus on — GLOBAL consensus is not activated",
                        );
                    } else if genesis_frame_result.is_ok() {
                        if let Ok(genesis_frame) = genesis_frame_result {
                            if let Ok(bls_signer) = sync_km.get_signer(quil_types::crypto::KeyType::Falcon512) {
                                // Global consensus is delivered point-to-point over
                                // the :8340 mTLS channel to the committee archives
                                // (a full-coverage proposal exceeds the gossip
                                // message-size cap); app consensus stays on gossip.
                                // Falls back to the BlossomSub publisher only if we
                                // lack an mTLS identity (not a global prover archive).
                                // Keep the CONCRETE `DirectGlobalConsensusPublisher`
                                // Arc (when we have an mTLS identity) so the simplex
                                // cutover's `Cw8340Transport` can call its crate-private
                                // `submit_cw_channel`; the old path uses it as the
                                // `dyn ConsensusPublisher` below.
                                let direct_publisher: Option<Arc<crate::direct_global_consensus_publisher::DirectGlobalConsensusPublisher>> = {
                                    use quil_keys::KeyManager as _;
                                    file_key_manager
                                        .get_private_key(quil_types::crypto::KeyType::Falcon512)
                                        .ok()
                                        .map(|falcon_sk| {
                                            Arc::new(
                                                crate::direct_global_consensus_publisher::DirectGlobalConsensusPublisher::new(
                                                    sync_archive_pool.clone(),
                                                    falcon_sk,
                                                    consensus_loopback_tx.clone(),
                                                    peer_id.to_bytes(),
                                                    spawner.clone(),
                                                ),
                                            )
                                        })
                                };
                                // Build an on-finalized hook that prunes per-rank
                                // aggregator state below the finalized watermark.
                                // Captures the OnceLocks so the callback stays valid
                                // even though the aggregators are populated later
                                // in this same activation (finalization can't fire
                                // before the event loop runs).

                                    // ── commonware-simplex + Falcon GLOBAL consensus ──
                                    match (mat_job_tx.clone(), direct_publisher.clone()) {
                                        (Some(mat_tx), Some(direct_pub)) => {
                                            // GLOBAL committee succession (mainnet frame 907,920,
                                            // decided 2026-10-20). An archive holding the finalized
                                            // last frame of epoch 0 runs epoch 1 with the successor
                                            // committee, from that frame, in a journal of its own.
                                            // Until then it runs epoch 0, which builds no frame from
                                            // the succession frame on (`GlobalParentExecutor::prepare`),
                                            // and restarts the node once that last frame is finalized.
                                            let succession = quil_types::consensus::global_committee_succession_frame();
                                            // Taken for no such frame, a failed read of it would run
                                            // epoch 0 past its end.
                                            let last_of_epoch_0 =
                                                succession.checked_sub(1).filter(|_| succession != u64::MAX);
                                            let last_frame = |number| LastFrameOfEpoch {
                                                clock: sync_cs.clone(),
                                                pool: sync_archive_pool.clone(),
                                                seed: (*seed).clone(),
                                                frame_validate: sync_frame_validate.clone(),
                                                header_validate: sync_header_validate.clone(),
                                                certified: {
                                                    let verifier = frame_verifier.clone();
                                                    Arc::new(move |header| {
                                                        verifier.verify_global_finalization_cert(header)
                                                    })
                                                },
                                                number,
                                                refetch_at: None,
                                                refetch_failed: None,
                                                unstored: None,
                                            };
                                            let succession_base = match last_of_epoch_0 {
                                                None => None,
                                                Some(last) => {
                                                    let read = read_last_frame(last_frame(last), &spawner).await;
                                                    let Some(base) = read else {
                                                        return Ok(());
                                                    };
                                                    base
                                                }
                                            };
                                            let consensus_epoch = u64::from(succession_base.is_some());
                                            let (genesis_header, sync_cw_storage_dir) = match succession_base {
                                                Some(base) => {
                                                    let mut dir = sync_cw_storage_dir.clone().into_os_string();
                                                    dir.push("-e1");
                                                    info!(genesis_frame = base.frame_number,
                                                        "GLOBAL consensus epoch 1: the successor committee, from the last frame epoch 0 finalized");
                                                    (base, std::path::PathBuf::from(dir))
                                                }
                                                None => (genesis_frame.header.clone().unwrap_or_default(), sync_cw_storage_dir.clone()),
                                            };
                                            // Each epoch numbers its views from the start: messages
                                            // filed under the previous epoch's ranks are re-filed so
                                            // the new epoch's first views collect them.
                                            if sync_cf.enter_rank_epoch(consensus_epoch) {
                                                sync_mc.rebase_ranks();
                                            }
                                            if consensus_epoch == 0 && succession != u64::MAX {
                                                let last = succession - 1;
                                                let mut watched = last_frame(last);
                                                let watch_cancel = sync_token.clone();
                                                spawner.detach("global-committee-succession", async move {
                                                    loop {
                                                        tokio::select! {
                                                            _ = watch_cancel.cancelled() => return Ok(()),
                                                            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                                                        }
                                                        let Some(finalized) = watched.until_read(&watch_cancel).await else {
                                                            return Ok(());
                                                        };
                                                        if finalized.is_some() {
                                                            warn!(frame = last,
                                                                "GLOBAL epoch 0 finalized its last frame; stopping the node to restart \
                                                                 in epoch 1 with the successor committee");
                                                            return Err(anyhow::anyhow!(
                                                                "GLOBAL committee succession at frame {succession}: restart into epoch 1"
                                                            ));
                                                        }
                                                    }
                                                });
                                            }
                                            // ── Stable, marker-persisted CW genesis ──
                                            // The CW genesis is the simplex `Floor` (view-0
                                            // parent). A resuming journal's view-1 parent
                                            // MUST equal this floor, so the genesis has to be
                                            // IDENTICAL across restarts. The Jolteon-era
                                            // bootstrap re-derived it from the clock store
                                            // every launch; and because CW never writes a
                                            // clock-store QC (`on_finalized` commits the
                                            // frame but no QC), any reset gate keyed on that
                                            // stale QC fires on EVERY restart — wiping the
                                            // journal each launch and stranding late nodes at
                                            // view 1. Instead: persist (frame, id) ONCE when
                                            // the journal is first established and reuse it
                                            // verbatim thereafter, so the journal resumes
                                            // cleanly against the same floor. A fresh genesis
                                            // (wiping any stale journal) is established ONLY
                                            // when no marker exists — a ONE-TIME re-seed that
                                            // re-floors a stranded committee at a common head;
                                            // every later restart just resumes. The marker is
                                            // a SIBLING file so the journal wipe (and
                                            // commonware's own dir scan) never touch it.
                                            // CAVEAT: the one-time re-seed anchors at THIS
                                            // node's committed head, so convergence requires
                                            // the whole committee to seed at a COMMON head —
                                            // deploy the first cutover as a coordinated
                                            // restart once all nodes share a head.
                                            let marker_path = {
                                                let mut p = sync_cw_storage_dir.clone();
                                                p.set_extension("marker");
                                                p
                                            };
                                            let Some(marker) =
                                                stored_consensus_marker(&marker_path, &sync_token).await
                                            else {
                                                return Ok(());
                                            };
                                            let (genesis_frame_number, genesis_id): (u64, [u8; 32]) =
                                                match marker {
                                                    Some(buf) if buf.len() == 40 => {
                                                        let mut fb = [0u8; 8];
                                                        fb.copy_from_slice(&buf[..8]);
                                                        let mut id = [0u8; 32];
                                                        id.copy_from_slice(&buf[8..40]);
                                                        let fnum = u64::from_le_bytes(fb);
                                                        info!(
                                                            genesis_frame = fnum,
                                                            "cw activation: resuming on persisted \
                                                             stable genesis (journal kept)",
                                                        );
                                                        (fnum, id)
                                                    }
                                                    _ => {
                                                        // No marker: first activation OR a stranded
                                                        // node needing a one-time re-seed. Anchor at
                                                        // the record/committed head, WIPE any stale
                                                        // journal so the fresh chain starts cleanly
                                                        // at this floor, then persist the marker so
                                                        // future restarts resume instead of
                                                        // re-seeding.
                                                        let fnum = genesis_header.frame_number;
                                                        let id =
                                                            quil_crypto::poseidon::hash_bytes_to_32(
                                                                &genesis_header.output,
                                                            )
                                                            .unwrap_or([0u8; 32]);
                                                        warn!(
                                                            genesis_frame = fnum,
                                                            dir = %sync_cw_storage_dir.display(),
                                                            "cw activation: no genesis marker — \
                                                             establishing a fresh stable genesis at \
                                                             the record head and wiping any stale \
                                                             journal (one-time re-seed; future \
                                                             restarts resume)",
                                                        );
                                                        match std::fs::remove_dir_all(
                                                            &sync_cw_storage_dir,
                                                        ) {
                                                            Ok(()) => {}
                                                            Err(e)
                                                                if e.kind()
                                                                    == std::io::ErrorKind::NotFound => {}
                                                            Err(e) => warn!(
                                                                error = %e,
                                                                dir = %sync_cw_storage_dir.display(),
                                                                "cw activation: journal wipe failed",
                                                            ),
                                                        }
                                                        if let Err(e) = std::fs::create_dir_all(
                                                            &sync_cw_storage_dir,
                                                        ) {
                                                            warn!(error = %e, "cw activation: recreate journal dir failed");
                                                        }
                                                        let mut buf = Vec::with_capacity(40);
                                                        buf.extend_from_slice(&fnum.to_le_bytes());
                                                        buf.extend_from_slice(&id);
                                                        // Atomic: a torn marker reads as none,
                                                        // which wipes the journal at every start.
                                                        if let Err(e) = quil_config::atomic_write(
                                                            &marker_path,
                                                            &buf,
                                                            0o644,
                                                        ) {
                                                            warn!(error = %e, path = %marker_path.display(),
                                                                scope = "this node",
                                                                action = "check the free space and permissions of the store directory",
                                                                "cw activation: persist genesis marker failed; the next start wipes the consensus journal again");
                                                        }
                                                        (fnum, id)
                                                    }
                                                };
                                            let genesis_digest =
                                                quil_cw_consensus::adapters::digest_from_identity(
                                                    genesis_id,
                                                );

                                            // Leader provider — same inputs the legacy
                                            // activation used. The signer here is the
                                            // PROVER key (signs the frame-header VDF
                                            // proof), distinct from the committee key
                                            // that signs simplex votes below.
                                            let cw_signer: Arc<dyn quil_types::crypto::Signer> =
                                                Arc::from(bls_signer);
                                            let leader_provider =
                                                quil_engine::leader_provider::GlobalLeaderProvider::new(
                                                    sync_pr.clone() as Arc<dyn quil_types::consensus::ProverRegistry>,
                                                    sync_fp.clone(),
                                                    sync_da.clone() as Arc<dyn quil_types::consensus::DifficultyAdjuster>,
                                                    sync_cs.clone() as Arc<dyn quil_types::store::ClockStore>,
                                                    sync_mc.clone(),
                                                    sync_pa.to_vec(),
                                                    sync_bls_pub.clone(),
                                                    cw_signer,
                                                    Arc::new(quil_tries::ShaInclusionProver)
                                                        as Arc<dyn quil_types::crypto::InclusionProver + Send + Sync>,
                                                    Some(sync_em.clone()),
                                                    // CRDT for the prover_tree_commitment the leader
                                                    // binds into each frame header + VDF challenge.
                                                    Some(sync_crdt.clone()),
                                                )
                                                .with_body_availability(sync_bodies.clone())
                                                .with_body_fetch(sync_fetch.clone())
                                                .with_proof_settlement(sync_settlement.clone())
                                                .with_proof_lane(Some(
                                                    quil_engine::global_proof_lane::global().clone(),
                                                ));
                                            sync_mc.set_proof_lane(
                                                quil_engine::global_proof_lane::global().clone(),
                                            );
                                            let leader_provider = Arc::new(leader_provider);

                                            let selected_parent_execution = sync_mat.as_ref().map(|materializer| {
                                                Arc::new(quil_engine::frame_materializer::GlobalParentExecutor::new(
                                                    materializer.clone(), leader_provider.clone(), consensus_epoch,
                                                    genesis_frame_number, genesis_digest,
                                                    quil_engine::frame_materializer::GlobalParentLimits::default()
                                                        .with_leader_timeout_secs(sync_consensus_leader_timeout_secs),
                                                ).with_poller_poke(sync_poke.clone()))
                                            });

                                            // This node's committee identity IS its proving key
                                            // (`q-prover-key`): the prover and consensus committee
                                            // roles share one Falcon-512 key.
                                            let (my_sk, my_pk) = match sync_km
                                                .get_signer_by_id("q-prover-key")
                                            {
                                                Ok(s) => (
                                                    s.private_key().to_vec(),
                                                    s.public_key().to_vec(),
                                                ),
                                                Err(e) => {
                                                    warn!(error = %e, "no q-prover-key — cannot join simplex committee");
                                                    (Vec::new(), Vec::new())
                                                }
                                            };

                                            // The committee of the epoch this archive runs.
                                            let (active_committee, active_committee_peer_ids) = if consensus_epoch == 0 {
                                                (sync_consensus_committee.clone(), sync_consensus_committee_peer_ids.clone())
                                            } else {
                                                global_committee_successor(
                                                    network,
                                                    &sync_consensus_committee,
                                                    &sync_consensus_committee_peer_ids,
                                                )
                                            };

                                            // resolve_peer: inbound mTLS peer-id bytes →
                                            // committee Falcon pubkey (parallel config lists).
                                            let resolve_peer: crate::cw_consensus_bridge::PeerResolver = {
                                                let mut map: std::collections::HashMap<
                                                    Vec<u8>,
                                                    quil_cw_consensus::falcon_base::FalconPublicKey,
                                                > = std::collections::HashMap::new();
                                                for (pid_b58, pk_hex) in active_committee_peer_ids
                                                    .iter()
                                                    .zip(active_committee.iter())
                                                {
                                                    let Ok(pid) =
                                                        bs58::decode(pid_b58).into_vec()
                                                    else {
                                                        continue;
                                                    };
                                                    let Ok(pk_bytes) = hex::decode(pk_hex) else {
                                                        continue;
                                                    };
                                                    if let Some(pk) = quil_cw_consensus::falcon_base::FalconPublicKey::from_bytes(&pk_bytes) {
                                                        map.insert(pid, pk);
                                                    }
                                                }
                                                info!(committee = map.len(), "cw resolve_peer map built");
                                                Arc::new(move |from: &[u8]| map.get(from).cloned())
                                            };

                                            // Bump head atomics / CurrentFrame on finalize.
                                            let head_hook: quil_engine::cw_global_seams::HeadHook = {
                                                let cf = sync_cf.clone();
                                                let lhf = sync_lhf.clone();
                                                let cfin = sync_consensus_finalized.clone();
                                                Arc::new(move |frame_number: u64, rank: u64| {
                                                    cf.observe(frame_number);
                                                    cf.observe_frame_rank(frame_number, rank);
                                                    lhf.fetch_max(
                                                        frame_number,
                                                        std::sync::atomic::Ordering::Relaxed,
                                                    );
                                                    cfin.fetch_max(
                                                        frame_number,
                                                        std::sync::atomic::Ordering::Relaxed,
                                                    );
                                                })
                                            };

                                            // Atomic GLOBAL finalization: finalized frames are
                                            // published with their execution state in one batch.
                                            // `QUIL_GLOBAL_ATOMIC_FINALIZATION=0` restores the
                                            // legacy order (canonical clock write first).
                                            let finalization_pipeline = selected_parent_execution
                                                .as_ref()
                                                .filter(|_| atomic_global_finalization_enabled())
                                                .map(|executor| {
                                                    let pipeline = quil_engine::global_finalization::GlobalFinalizationPipeline::new(
                                                        executor.clone(),
                                                        frame_verifier.clone(),
                                                        sync_cs.clone() as Arc<dyn quil_types::store::ClockStore>,
                                                        quil_engine::global_finalization::FinalizedFrameAnnouncer::new(
                                                            head_hook.clone(),
                                                            sync_gfp.clone(),
                                                            sync_pa.to_vec(),
                                                        ),
                                                        quil_engine::global_finalization::GlobalFinalizationLimits::default(),
                                                    );
                                                    Arc::new(match sync_ingest.clone() {
                                                        Some(ingest) => pipeline.with_sequenced_ingest(ingest),
                                                        None => pipeline,
                                                    })
                                                });
                                            if let Some(pipeline) = finalization_pipeline.as_ref() {
                                                if sync_finalization.set(pipeline.clone()).is_err() {
                                                    warn!("GLOBAL finalization pipeline already set");
                                                } else {
                                                    info!("atomic GLOBAL finalization enabled");
                                                    // Recover certified frames persisted before a
                                                    // restart without waiting for a new finalization.
                                                    let _ = mat_tx.send((
                                                        quil_types::proto::global::GlobalFrame::default(),
                                                        0,
                                                    ));
                                                }
                                            }

                                            let transport: Arc<dyn quil_engine::cw_global_seams::GlobalConsensusTransport> =
                                                Arc::new(crate::cw_consensus_bridge::Cw8340Transport::new(direct_pub));

                                            let Some(recovery_head) =
                                                global_recovery_head(&sync_cs, &sync_token).await
                                            else {
                                                return Ok(());
                                            };
                                            let deps = crate::cw_consensus_bridge::CwGlobalDeps {
                                                selected_parent_execution,
                                                finalization_pipeline,
                                                committee_hex: active_committee.clone(),
                                                committee_peer_ids: active_committee_peer_ids.clone(),
                                                my_signing_key: my_sk,
                                                my_public_key: my_pk,
                                                leader_provider,
                                                verifier: frame_verifier.clone(),
                                                clock_store: sync_cs.clone()
                                                    as Arc<dyn quil_types::store::ClockStore>,
                                                recovery_head,
                                                mat_job_tx: mat_tx,
                                                head_hook,
                                                filter: Vec::new(),
                                                epoch: consensus_epoch,
                                                genesis_digest,
                                                genesis_frame_number,
                                                leader_timeout_secs: sync_consensus_leader_timeout_secs,
                                                transport,
                                                global_frame_publisher: sync_gfp.clone(),
                                                local_prover_address: sync_pa.to_vec(),
                                                resolve_peer,
                                                storage_directory: sync_cw_storage_dir.clone(),
                                                // Route vote-time FORK detection to
                                                // the SAME materializer the reconcile
                                                // loop reads (`sync_mat` is a clone of
                                                // this Arc), so a fork that keeps
                                                // consensus halted still wakes the
                                                // archive prover-tree reconcile.
                                                on_prover_fork: frame_materializer
                                                    .clone()
                                                    .map(|fm| {
                                                        std::sync::Arc::new(move |declared: DeclaredState| {
                                                            fm.note_declared_state(declared)
                                                        })
                                                            as std::sync::Arc<
                                                                dyn Fn(DeclaredState) + Send + Sync,
                                                            >
                                                    }),
                                            };
                                            // NOTE: deliberately NO journal reset here. Resetting
                                            // the global journal on a re-seed/head change discards
                                            // finalized-but-unmaterialized progress and re-floors
                                            // consensus at the materialized clock-store head — which
                                            // reverted every archive to the migration head. The
                                            // global committee is fixed from genesis, so the
                                            // committee-change panic can't happen here; the block
                                            // resolution (block_meta miss → BlockStore/candidate) is
                                            // the correct fix for the restart case, NOT deletion.
                                            match crate::cw_consensus_bridge::start_cw_global_consensus(deps) {
                                                Some(router) => {
                                                    if sync_cw_router.set(Arc::new(router)).is_err() {
                                                        warn!("cw_router already set");
                                                    } else {
                                                        info!(
                                                            frame = genesis_frame_number,
                                                            "commonware-simplex global consensus activated",
                                                        );
                                                        // RESOLVER CATCH-UP FEED. commonware's
                                                        // resolver only advances a behind node
                                                        // when the voter SEES a higher-view
                                                        // CERTIFICATE (`resolver.updated`). A node
                                                        // that resumed/reset below the live view
                                                        // receives only current-view VOTES on the
                                                        // wire and never gets that trigger, so it
                                                        // freezes on the shared genesis. But its
                                                        // clock store holds finalized frames (via
                                                        // the poller) whose headers carry the
                                                        // simplex finalization cert (CWCT). Feed
                                                        // the highest one into the certificate
                                                        // channel: that sets the resolver's fetch
                                                        // target, so it backfills the gap and
                                                        // rejoins WITHOUT a coordinated restart.
                                                        let feed_cs = sync_cs.clone();
                                                        let feed_router = sync_cw_router.clone();
                                                        let feed_cancel = sync_token.clone();
                                                        spawner.detach(
                                                            "cw-resolver-catchup-feed",
                                                            async move {
                                                                let mut last_fed: u64 = 0;
                                                                let mut tick = tokio::time::interval(
                                                                    std::time::Duration::from_secs(8),
                                                                );
                                                                tick.set_missed_tick_behavior(
                                                                    tokio::time::MissedTickBehavior::Skip,
                                                                );
                                                                loop {
                                                                    tokio::select! {
                                                                        _ = feed_cancel.cancelled() => break,
                                                                        _ = tick.tick() => {}
                                                                    }
                                                                    let Some(router) = feed_router.get() else { continue };
                                                                    let Ok(frame) = feed_cs.get_latest_global_frame() else { continue };
                                                                    let Some(header) = frame.header.as_ref() else { continue };
                                                                    // Only certificates of the running epoch:
                                                                    // another committee's do not decode for it.
                                                                    if quil_types::consensus::global_committee_epoch(header.frame_number)
                                                                        != consensus_epoch
                                                                    {
                                                                        continue;
                                                                    }
                                                                    if header.frame_number <= last_fed {
                                                                        continue;
                                                                    }
                                                                    let cert: Option<Vec<u8>> = header
                                                                        .public_key_signature_bls48581
                                                                        .as_ref()
                                                                        .and_then(|s| quil_cw_consensus::app_cert::unwrap_cert_from_header(&s.signature))
                                                                        .map(<[u8]>::to_vec);
                                                                    if let Some(cert) = cert {
                                                                        router.feed_finalization_cert(&cert);
                                                                        last_fed = header.frame_number;
                                                                        tracing::debug!(
                                                                            frame = header.frame_number,
                                                                            "cw resolver catch-up: fed local finalization cert to engine",
                                                                        );
                                                                    }
                                                                }
                                                                Ok(())
                                                            },
                                                        );
                                                    }
                                                }
                                                None => warn!(
                                                    "start_cw_global_consensus returned None (committee empty or key absent)",
                                                ),
                                            }
                                        }
                                        _ => {
                                            warn!(
                                                "simplex consensus configured but no materializer / mTLS publisher — not activating (archive + mTLS required)",
                                            );
                                        }
                                    }
                            } else {
                                warn!(
                                    "this node holds a GLOBAL allocation but has no Falcon512 prover \
                                     key — GLOBAL consensus is not activated",
                                );
                            }
                        }
                    }

                let mut interval = tokio::time::interval(std::time::Duration::from_secs(sync_interval_secs));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // A regular node's app sessions read committee handoff state
                // from this pull: run it early when GLOBAL passes an epoch
                // boundary and when a local session asks for a fresher view.
                // Its in-process workers share `early_refresh`.
                let early_refresh = quil_engine::global_view_refresh::shared();
                if !sync_archive_mode && quil_types::consensus::committee_handoff_policy().is_some() {
                    early_refresh.enable(quil_types::consensus::epoch_length_frames());
                }
                let mut early_check = tokio::time::interval(quil_engine::global_view_refresh::CHECK_INTERVAL);
                early_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let sync_reconciles = SyncReconciles::with_registry(
                    sync_archive_mode,
                    {
                        let allocator = sync_wa.clone();
                        let archive_mode = sync_archive_mode;
                        Arc::new(move |anchor: &RegistrySyncAnchor| {
                            reconcile_workers_after_registry_sync(&allocator, anchor, archive_mode)
                        })
                    },
                    {
                        // Opens the lifecycle gate after the first verified
                        // sync's pass, as when this task awaited it: the
                        // planner must see those workers bound.
                        let lifecycle = sync_pl.clone();
                        Arc::new(move || lifecycle.set_sync_complete())
                    },
                    {
                        let (registry, store) = (sync_pr.clone(), sync_hg.clone());
                        SyncRegistry {
                            refresh: Arc::new(move |capture: &dyn quil_types::store::SnapshotReadable| {
                                registry.refresh_from_capture(
                                    store.as_ref(),
                                    capture,
                                    |database, sequence| store.prover_rows_since(database, sequence),
                                )
                            }),
                            noted: sync_notes.noted(sync_pl.clone()),
                        }
                    },
                    sync_token.clone(),
                );
                loop {
                    tokio::select! {
                        early = next_prover_tree_pull(
                            &mut interval, &mut early_check, &early_refresh, sync_cs.as_ref(),
                            sync_mat.as_deref().filter(|_| sync_archive_mode),
                        ) => {
                            let pull_started = std::time::Instant::now();
                            // Archives have full history locally — a HEALTHY
                            // archive doesn't need to incremental-sync the prover
                            // tree from peers (and on a fresh post-migration
                            // topology that just trades "no tree data available"
                            // errors with other freshly-migrated archives).
                            //
                            // BUT: if this archive's prover root has DIVERGED from
                            // the network (the materializer flagged a mismatch),
                            // it MUST reconcile by pulling the authoritative tree
                            // from a peer — pinned to the QC'd
                            // prover_tree_commitment below. Without this a
                            // diverged archive stayed stuck forever, logging
                            // "prover root MISMATCH" every frame with no recovery
                            // path (the previous unconditional skip). Skip only
                            // while healthy.
                            //
                            // A frame held at its epoch boundary pass, or by its
                            // unfinished-execution marker, is recovered on the state
                            // its batch committed; a pull now would change that state
                            // under it, and its head would not be adopted. Nor
                            // under a frame that waits for a proof check: a pull
                            // would pass over it unexecuted. The reconcile
                            // resumes at the first cycle after the hold ends.
                            let (mismatch_recovery, fork) = match prover_tree_pull(sync_mat.as_deref(), sync_archive_mode) {
                                ProverTreePull::Healthy => continue,
                                ProverTreePull::Held(held) => {
                                    if let Some(attempts) = quil_engine::bounded_warn::due("reconcile: waits for a held boundary frame", &[], &[]) {
                                        warn!(attempts, held, scope = "this node",
                                            action = "none while the held frame's retries or its proof check's wait are \
                                                      logged; else see its recovery error",
                                            "reconcile: GLOBAL execution holds a frame, at its epoch boundary pass, \
                                             by an unfinished execution or for a proof check; the prover tree is not pulled until the hold ends");
                                    }
                                    continue;
                                }
                                ProverTreePull::Pull { mismatch_recovery, fork } => (mismatch_recovery, fork),
                            };
                            if sync_archive_mode && mismatch_recovery {
                                if let Some(attempts) = quil_engine::bounded_warn::due("archive prover root diverged from network", &[], &[]) {
                                    warn!(
                                        attempts,
                                        "archive prover root diverged from network, or its tree is \
                                         partly pulled — reconciling via peer prover-tree sync"
                                    );
                                }
                            }
                            // DETERMINISTIC CONVERGENCE TARGET + TRY EVERY PEER.
                            // Pin to the latest FINALIZED frame's
                            // prover_tree_commitment — a single value every archive
                            // reads identically from its durable clock store (the
                            // frame carried a QC, so it is an agreed anchor) — and try
                            // ALL peers, not just `.first()`. A same-lineage peer (on
                            // this node's own fork) refuses (Ok(false)); we keep going
                            // until a peer on the finalized lineage converges. The old
                            // `.first()` + EMPTY expected-root just re-pulled a
                            // same-lineage peer every cycle (no-op — the local root
                            // never moved, `match_ok=true` but nothing changed), so a
                            // forked archive never crossed to the finalized lineage.
                            // Archive-only branch (regulars never reach here). Still
                            // trusts archives are honest — the durable safeguard is #1
                            // (verify prover root BEFORE signing), which HALTS a future
                            // fork rather than letting it persist silently.
                            // While GLOBAL stays stopped, target the DECLARED root
                            // #1 is nullifying against (the proposers' lineage, via
                            // the FORK callback) — a forked OUTLIER must converge to
                            // the proposers, whose root NO local finalized header
                            // holds (exactly the "no reachable peer holds the
                            // finalized prover root" case we hit). Otherwise the
                            // latest-finalized commitment: one leader's word moves
                            // no state while frames finalize.
                            // Numbered before the target is read: a sync counts
                            // for what the lifecycle saw before it began.
                            let registry_sync = sync_pl.begin_registry_sync();
                            // A converged reconcile moves the cursor to the
                            // anchor's frame without executing the frames
                            // between (below), so the shard grid stays where it
                            // was. Refused when those frames change the grid: the
                            // archive keeps its mismatch, and its store must be
                            // restored instead.
                            let anchor = match checked_pull_anchor(
                                &sync_cs,
                                sync_shards_store.clone(),
                                fork.as_ref().map(|due| due.target.clone()),
                                sync_mat.as_deref().filter(|_| sync_archive_mode && mismatch_recovery),
                            )
                            .await
                            {
                                Ok(anchor) => anchor,
                                Err(refusal) => {
                                    refusal.log();
                                    refusal.end_futile_wait(sync_mat.as_deref());
                                    continue;
                                }
                            };
                            if let (Some(m), Some(due)) = (sync_mat.as_deref(), fork.as_ref()) {
                                if sync_archive_mode && fork_settled(m, due, &anchor) {
                                    continue;
                                }
                                log_fork_pull(registry_sync, due, &anchor);
                            }
                            // Running until this pass ends: sessions asking for a
                            // later frame are told the next pull starts after it.
                            let _pull = early_refresh.pull(anchor.cursor.unwrap_or(0), early.map(|early| early.reason));
                            if let Some(frame) = anchor.cursor {
                                info!(registry_sync, frame = frame.saturating_add(1),
                                    root = hex::encode(&anchor.root),
                                    "prover registry reconcile pinned snapshot");
                            }
                            let expected_root = anchor.root.clone();
                            // From a random archive, recently failed ones
                            // last: regular nodes pull together at an epoch
                            // boundary, and in the pool's order they would all
                            // ask the first archive, then all the next.
                            let reconcile_peers = crate::prover_tree_syncer_prod::archive_pull_order(
                                sync_pool.archives().await,
                            );
                            let mut reconcile_converged = false;
                            // A node that does not materialize global frames (a regular)
                            // has no other writer for the GLOBAL cursor after boot.
                            // Committee-session reads take the cursor and the
                            // authorization records from one snapshot, so it records
                            // each root-verified sync, and the sync holds its records
                            // from the committed view until then: the header binds
                            // the state BEFORE its frame. Meanwhile those reads are
                            // served the view from before the sync.
                            let record_view = !expected_root.is_empty()
                                && sync_mat.is_none()
                                && quil_types::consensus::committee_handoff_policy().is_some()
                                && anchor.cursor.is_some();
                            // Committee-session reads served the view from before
                            // this pass's sync, or refused for want of one; logged
                            // when the pass ends. Watched from here, the view is
                            // kept though no read came before the sync.
                            if record_view {
                                let kept = sync_crdt.watch_whole_view(&[0xffu8; 32]);
                                quil_engine::bounded_warn::note_retry(VIEW_KEPT, registry_sync, kept.as_ref().err());
                            }
                            let view_reads = sync_crdt.whole_view_reads(&[0xffu8; 32]);
                            // Each archive pulled from under a pace watchdog; one
                            // serving below the floor is given up on for the next,
                            // a bounded number of times a pass.
                            let mut archives = crate::archive_pace::PacedArchives::new(
                                reconcile_peers.clone(),
                                crate::archive_pace::MAX_SLOW_FAILOVERS,
                            );
                            while let Some(attempt) = archives.next_archive() {
                                let addr = &attempt.addr;
                                // Snapshot the local reward balance before the
                                // sync pulls fresh leaves. Compared against the
                                // post-sync balance to surface credits that
                                // arrived via peer data (i.e. not driven by
                                // local `apply_reward`).
                                let pre_balance = quil_execution::global_intrinsic::prover_shard_update::
                                    read_reward_balance_for(&sync_crdt, &sync_pa)
                                    .unwrap_or_else(|_| num_bigint::BigInt::from(0));
                                // Forest sync of the global prover shard, pinned to the
                                // finalized prover_tree_commitment. A peer whose tree
                                // does not match it returns Ok(false) → try the next.
                                // One given up on for its pace was warned of; it is
                                // tried again after the rest.
                                let crdt = sync_crdt.clone();
                                let Some(synced) = archives.pull(&attempt, |pace| {
                                    pull_anchored(addr, &seed[..], crdt, &anchor, record_view, pace)
                                }).await else {
                                    continue;
                                };
                                match synced {
                                    Ok(conv) => {
                                        let synced_at = std::time::Instant::now();
                                        if conv.is_none() {
                                            debug!(peer = %addr, "reconcile: peer not on finalized lineage — trying next");
                                            crate::prover_tree_syncer_prod::source_failed(addr);
                                            continue;
                                        }
                                        info!(peer = %addr, match_ok = conv.is_some(), "incremental prover tree sync complete");
                                        // The root verified by this sync belongs to the
                                        // captured header, even if gossip advanced during it.
                                        // Recorded with the end of the sync's hold in one
                                        // commit, before the registry refresh. A failure
                                        // keeps the view from before the sync until a later
                                        // verified sync records its cursor.
                                        if let Some(frame) = anchor.cursor.filter(|_| record_view) {
                                            let crdt = sync_crdt.clone();
                                            let recorded = tokio::task::spawn_blocking(move || {
                                                crdt.checkpoint_synced_view(
                                                    &[0xffu8; 32],
                                                    frame,
                                                    &quil_store::encoding::global_materialized_cursor_key(),
                                                )
                                            })
                                            .await;
                                            match recorded {
                                                Ok(Ok(checkpoint)) => {
                                                    quil_engine::bounded_warn::note_retry(CURSOR_RECORD, registry_sync, None::<&quil_types::error::QuilError>);
                                                    info!(registry_sync,
                                                        from = ?checkpoint.previous, to = frame,
                                                        withheld = checkpoint.held,
                                                        since_sync_ms = synced_at.elapsed().as_millis() as u64,
                                                        "recorded the GLOBAL cursor of the verified prover tree \
                                                         sync; committee-session reads see the synced state");
                                                }
                                                Ok(Err(error)) => {
                                                    quil_engine::bounded_warn::note_retry(CURSOR_RECORD, registry_sync, Some(&error));
                                                    continue;
                                                }
                                                Err(error) => {
                                                    quil_engine::bounded_warn::note_retry(CURSOR_RECORD, registry_sync, Some(&error));
                                                    continue;
                                                }
                                            }
                                        }
                                        // Refresh the registry from the store as this sync
                                        // left it; a sync recording the committed view
                                        // leaves that to its worker pass, so the next sync
                                        // is not held behind it. The pass uses the same
                                        // captured state as committee authorization, after
                                        // its cursor has been recorded. The allocator
                                        // preserves workers still needed by a closing
                                        // committee.
                                        let capture = quil_types::store::HypergraphStore::capture_tree_snapshot(
                                            sync_hg.as_ref(),
                                        )
                                        .and_then(|capture| capture.ok_or_else(|| {
                                            quil_types::error::QuilError::Store(
                                                "prover registry requires a consistent store snapshot".into(),
                                            )
                                        }));
                                        let pass = SyncPass {
                                            anchor: anchor.clone(),
                                            registry_sync,
                                            refresh_ms: 0,
                                            refresh: Default::default(),
                                            capture: None,
                                        };
                                        let Some(owes_pass) =
                                            settle_verified_sync(&sync_reconciles, capture, pass, record_view).await
                                        else {
                                            continue;
                                        };
                                        reconcile_converged = true;

                                        // Archive mismatch recovery: if the sync
                                        // converged the local prover shard to the
                                        // pinned (QC'd) root, clear the mismatch
                                        // flag so the next materialized frame
                                        // doesn't immediately re-trigger recovery
                                        // before `verify_prover_root` re-runs. Only
                                        // when pinned to a real expected root
                                        // (converged is meaningful) — a bootstrap
                                        // trust-sync (empty root) leaves the flag
                                        // for the normal verify path to set.
                                        if conv.is_some()
                                            && (!expected_root.is_empty()
                                                || (sync_archive_mode && mismatch_recovery))
                                        {
                                            if let Some(m) = sync_mat.as_ref() {
                                                // BRIDGE THE FOREST SYNC TO THE VOTE GATE. The
                                                // trust-sync updated the forest TREE, but #1 (the
                                                // vote seam) and the producer read the IN-MEMORY
                                                // `prover_root_by_frame[head]` recorded at
                                                // materialize time — the STALE forked value the
                                                // reconcile does NOT touch. Without re-seeding it
                                                // the sync converges every 5 min (match_ok=true)
                                                // yet #1 keeps nullifying on the old root and the
                                                // halt never clears. The adoption re-records that
                                                // entry from the freshly-synced LIVE forest root,
                                                // so the vote gate now sees the converged root
                                                // and consensus can resume.
                                                //
                                                // SHARD/CURSOR CONSISTENCY. The reconcile just
                                                // pulled the global prover shard to the head's
                                                // (QC'd) prover_tree_commitment. If the durable
                                                // materialize cursor LAGS that head, the prover
                                                // shard now sits at a LATER epoch than the
                                                // cursor — and on the next restart the startup
                                                // gap re-materialize would replay
                                                // [cursor+1..head] against this epoch-ahead
                                                // shard. Every re-confirm in those old frames is
                                                // then rejected by the idempotency guard
                                                // ("epoch N > confirm epoch N-1", verify.rs:777),
                                                // so the prover tree diverges AGAIN and the
                                                // mismatch loop never breaks. Advance the cursor
                                                // to the synced head so no stale replay runs
                                                // against the ahead shard, and no further: the
                                                // pinned header commits the state before its own
                                                // frame, which still executes. The archive still
                                                // serves history from the frame RECORDS (kept by
                                                // the poller); only the re-derivation of
                                                // already-committed state is skipped — exactly
                                                // what `run_state_jump` does after a full sync.
                                                //
                                                // The same batch marks the boundary pass of the
                                                // cursor's epoch done: the synced state holds it.
                                                // Nothing is adopted while GLOBAL execution holds
                                                // a frame by a marker: the cursor would pass the
                                                // frame it names, and nothing then recovers it.
                                                // The mismatch stays, so the next cycle after the
                                                // hold reconciles again. So it is where a frame
                                                // executed during the pull: the synced state is
                                                // then below the cursor, or no longer the live one.
                                                adopt_synced_state(m, &anchor);
                                            }
                                        }

                                        // Compare reward balance for the local
                                        // prover before/after; log when it changed
                                        // so the operator sees synced-in credits.
                                        let post_balance = quil_execution::global_intrinsic::prover_shard_update::
                                            read_reward_balance_for(&sync_crdt, &sync_pa)
                                            .unwrap_or_else(|_| num_bigint::BigInt::from(0));
                                        if post_balance != pre_balance {
                                            let delta = &post_balance - &pre_balance;
                                            info!(
                                                prover = %hex::encode(&sync_pa),
                                                delta = %delta,
                                                new_balance = %post_balance,
                                                "local prover reward balance updated by sync"
                                            );
                                            super::seat_certificates::credited(&delta);
                                        }
                                        // Recovery path: if the initial sync at
                                        // startup failed, the lifecycle gate stayed
                                        // held. Unblock it now that we have data,
                                        // after the worker pass this sync owes.
                                        if !owes_pass {
                                            sync_pl.set_sync_complete();
                                        }
                                        break; // converged onto the finalized lineage — stop trying peers
                                    }
                                    Err(e) => {
                                        if let Some(attempts) = quil_engine::bounded_warn::due("incremental prover tree sync failed — trying next", &[], addr.as_bytes()) {
                                            warn!(attempts, peer = %addr, error = %e, "incremental prover tree sync failed — trying next peer");
                                        }
                                        crate::prover_tree_syncer_prod::source_failed(addr);
                                    }
                                }
                            }
                            if !reconcile_converged {
                                if let Some(attempts) = quil_engine::bounded_warn::due("reconcile: no reachable peer holds the finalized", &[], &[]) {
                                    warn!(
                                        attempts,
                                        peers = reconcile_peers.len(),
                                        "reconcile: no reachable peer holds the finalized prover root this round — will retry next cycle"
                                    );
                                }
                            }
                            if record_view {
                                let reads = sync_crdt.whole_view_reads(&[0xffu8; 32]).since(view_reads);
                                let duration_ms = pull_started.elapsed().as_millis() as u64;
                                // How long the view from before a sync has been
                                // served in place of the latest; none once a sync
                                // recorded its cursor. It holds a store snapshot open.
                                let prior_view_age_secs = match sync_crdt.prior_view_age(&[0xffu8; 32]) {
                                    Ok(age) => age.map(|age| age.as_secs()),
                                    Err(error) => {
                                        if let Some(attempts) = quil_engine::bounded_warn::due("could not read how long the committed GLOBAL view", &[], &[]) {
                                            warn!(attempts, %error, registry_sync,
                                                "could not read how long the committed GLOBAL view from before \
                                                 a sync has been kept; its age is left out of the reconcile's end line");
                                        }
                                        None
                                    }
                                };
                                let epoch_secs = quil_types::consensus::epoch_length_frames()
                                    .saturating_mul(quil_types::consensus::ideal_frame_time_ms())
                                    / 1000;
                                if reads.refused == 0
                                    && prior_view_age_secs.is_some_and(|age| age > epoch_secs)
                                {
                                    if let Some(attempts) = quil_engine::bounded_warn::due("reconcile: committee reads from before a sync", &[], &[]) {
                                        warn!(attempts, registry_sync, converged = reconcile_converged, duration_ms,
                                            prior_view_reads = reads.prior, prior_view_age_secs = ?prior_view_age_secs,
                                            epoch_secs,
                                            "prover registry reconcile ended; committee-session reads have been served \
                                             the committed GLOBAL view from before a sync for over an epoch: syncs keep \
                                             failing to record their cursor, and the kept view holds a store snapshot \
                                             open (disk use; compaction keeps what it supersedes). Check this node's archive sync \
                                             warnings (archives unreachable or too slow, cursor record failures); the \
                                             next recorded sync releases it");
                                    }
                                } else if reads.refused == 0 {
                                    info!(registry_sync, converged = reconcile_converged, duration_ms,
                                        prior_view_reads = reads.prior, prior_view_age_secs = ?prior_view_age_secs,
                                        "prover registry reconcile ended; committee-session reads were served \
                                         a committed GLOBAL view throughout, prior_view_reads of them the one \
                                         from before its sync");
                                } else {
                                    if let Some(attempts) = quil_engine::bounded_warn::due("reconcile: committee reads refused", &[], &[]) {
                                        warn!(attempts, registry_sync, converged = reconcile_converged, duration_ms,
                                            prior_view_reads = reads.prior, refused_reads = reads.refused,
                                            prior_view_age_secs = ?prior_view_age_secs,
                                            "prover registry reconcile ended; committee-session reads were refused \
                                             while its sync installed: no committed GLOBAL view from before it was \
                                             kept, as after a restart during a sync. Members waited for their parent \
                                             and may have refused proposals as 'parent unavailable'; the next \
                                             recorded sync ends it");
                                    }
                                }
                            }
                            let committed_view = sync_cs.get_global_materialized_cursor();
                            if let Some(view) = committed_view {
                                early_refresh.settle(view);
                            }
                            if let Some(early) = early {
                                info!(reason = early.reason.as_str(), through = early.through, committed_view = ?committed_view,
                                    converged = reconcile_converged, duration_ms = pull_started.elapsed().as_millis() as u64,
                                    "early prover tree sync finished");
                            }
                        }
                        _ = sync_token.cancelled() => break,
                    }
                }
                sync_reconciles.wait_idle().await;
                Ok(())
            });
            info!(
                interval_secs = sync_interval_secs,
                "periodic prover tree sync task spawned"
            );
        }

        // Periodic archive-direct shard info refresh. Drives the
        // lifecycle's `ProposeJoin`/`ProposeLeave` gate: until the
        // first successful `GetAppShards` response lands, the
        // lifecycle short-circuits all auto-pick paths. After that,
        // every 60 frames (~10 min on mainnet) we refresh — frame-
        // anchored so a stalled chain doesn't burn endpoints.
        //
        // Distinct from `LocalShardInfoProvider`'s dial-out fallback:
        // that path is "try local first." For auto-allocation we
        // require archive-sourced sizes because the local node may
        // not have visibility into shards it isn't a member of.
        {
            let pool = archive_pool.clone();
            let lifecycle = prover_lifecycle.clone();
            let cf_for_refresh = current_frame.clone();
            let seed_for_refresh = seed.clone();
            let shards_store_for_refresh = shards_store.clone();
            let mc_for_refresh = message_collector.clone();
            sup.spawn("archive-shard-info-refresh", move |cancel| async move {
                let mut last_refresh_frame: u64 = 0;
                let mut wait = LongWait::default();
                // Starts empty, so a start without frozen shards logs nothing.
                let mut last_frozen: Vec<Vec<u8>> = Vec::new();
                // Each pool archive's latest shard list, to warn when archives
                // disagree; the node still takes each refresh's list.
                let mut shard_lists = quil_rpc::ArchiveShardListTracker::new();
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = interval.tick() => {}
                    }
                    let now_frame = cf_for_refresh.effective();
                    let needs_initial = !lifecycle.shard_info_loaded();
                    if !shard_info_refresh_due(
                        now_frame,
                        last_refresh_frame,
                        !needs_initial,
                        lifecycle.wants_shard_info_refresh(),
                    ) {
                        continue;
                    }
                    match quil_rpc::fetch_shard_sizes_from_archive(
                        &pool,
                        &seed_for_refresh,
                        shards_store_for_refresh.as_ref(),
                        None,
                    )
                    .await
                    {
                        Ok(found) => {
                            let count = found.sizes.len();
                            let frozen = found.frozen.len();
                            if let Some(list) = quil_rpc::ShardList::from_complete(&found) {
                                let pool_endpoints = pool.get_all().await;
                                if let Some(event) = shard_lists.observe(
                                    &found.endpoint,
                                    list,
                                    std::time::Instant::now(),
                                    &pool_endpoints,
                                ) {
                                    event.log(now_frame);
                                }
                            }
                            // Each refresh asks one archive and replaces the
                            // set: name the shards when it changes.
                            let mut frozen_filters: Vec<Vec<u8>> =
                                found.frozen.iter().cloned().collect();
                            frozen_filters.sort();
                            if last_frozen != frozen_filters {
                                let list = |filters: &[Vec<u8>]| {
                                    filters
                                        .iter()
                                        .map(hex::encode)
                                        .collect::<Vec<_>>()
                                        .join(",")
                                };
                                info!(frame = now_frame, frozen = %list(&frozen_filters),
                                    previous = %list(&last_frozen),
                                    "shard_info refresh: frozen shards changed");
                                last_frozen = frozen_filters;
                            }
                            lifecycle.set_frozen_shards(found.frozen);
                            lifecycle.set_remote_shard_metrics(
                                found
                                    .sizes
                                    .into_iter()
                                    .map(|(filter, bytes)| {
                                        let shards =
                                            found.data_shards.get(&filter).copied().unwrap_or(0);
                                        (filter, (bytes, shards))
                                    })
                                    .collect(),
                            );
                            last_refresh_frame = now_frame.max(1);
                            wait.over(SHARD_INFO);
                            // Archives publish admission topology from the
                            // serial materializer after each durable commit.
                            // Keeping one writer avoids a slow periodic read
                            // replacing a newly split grid with an older set.
                            if !archive_mode {
                                let admitted = mc_for_refresh.refresh_valid_shard_addresses(
                                    shards_store_for_refresh.as_ref(),
                                    now_frame,
                                );
                                quil_engine::bounded_warn::note_retry(
                                    ADMISSION_REFRESH,
                                    now_frame,
                                    admitted.as_ref().err(),
                                );
                            }
                            info!(
                                shards = count,
                                frozen,
                                frame = now_frame,
                                initial = needs_initial,
                                "shard_info refresh: cache updated"
                            );
                        }
                        Err(e) => note_shard_info_failure(&mut wait, &e),
                    }
                }
                info!("shard_info refresh task stopped");
                Ok(())
            });
            info!("shard_info refresh task spawned (frame-anchored, 60-frame cadence)");
        }
    } else {
        warn!(
            "no Ed448 seed available — archive poller disabled (production archives require mTLS)"
        );
    }
}

#[cfg(test)]
#[path = "archive_execution_gap_tests.rs"]
mod execution_gap_tests;
#[cfg(test)]
#[path = "archive_sync_fenced_body_tests.rs"]
mod fenced_body_tests;
#[cfg(test)]
#[path = "archive_sync_fh_r1_tests.rs"]
mod fh_r1_tests;
#[cfg(test)]
#[path = "archive_sync_fh_r2_tests.rs"]
mod fh_r2_tests;
#[cfg(test)]
#[path = "archive_sync_follow_tip_tests.rs"]
mod follow_tip_tests;
#[path = "archive_sync_global_materializer.rs"]
mod global_materializer;
#[cfg(test)]
#[path = "archive_sync_header_follow_tests.rs"]
mod header_follow_tests;
#[cfg(test)]
#[path = "archive_sync_partial_pull_tests.rs"]
mod partial_pull_tests;
#[cfg(test)]
#[path = "archive_sync_reconcile_adoption_tests.rs"]
mod reconcile_adoption_tests;
#[cfg(test)]
#[path = "archive_sync_reconcile_hold_tests.rs"]
mod reconcile_hold_tests;
#[cfg(test)]
#[path = "archive_sync_store_read_tests.rs"]
mod store_read_tests;

#[cfg(test)]
mod bootstrap_sync_tests {
    use super::bootstrap_prover_sync;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::sync::oneshot;
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn authenticated_jump_skips_fallback_download() {
        let (tx, rx) = oneshot::channel();
        tx.send(Some(42)).unwrap();
        let calls = AtomicUsize::new(0);
        assert_eq!(
            bootstrap_prover_sync(rx, &CancellationToken::new(), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                false
            })
            .await,
            Some(true)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pending_jump_blocks_fallback_until_no_jump_is_known() {
        let (tx, rx) = oneshot::channel();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let task = tokio::spawn(async move {
            bootstrap_prover_sync(rx, &CancellationToken::new(), || async {
                seen.fetch_add(1, Ordering::SeqCst);
                true
            })
            .await
        });
        // A scheduler barrier lets the task reach its pending receive.
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        tx.send(None).unwrap();
        assert_eq!(task.await.unwrap(), Some(true));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_jump_task_uses_fallback_and_preserves_failure() {
        let (tx, rx) = oneshot::channel();
        drop(tx);
        let calls = AtomicUsize::new(0);
        assert_eq!(
            bootstrap_prover_sync(rx, &CancellationToken::new(), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                false
            })
            .await,
            Some(false)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancellation_does_not_download_or_enable_lifecycle() {
        let (_tx, rx) = oneshot::channel();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert_eq!(
            bootstrap_prover_sync(rx, &cancel, || async {
                panic!("cancelled bootstrap must not download")
            })
            .await,
            None
        );
    }
}

/// The duty of promoting a held local candidate to the canonical record.
const BACKFILL_PROMOTE: &str = "record-only backfill: local candidate promote store";
/// The duty of storing a fetched record-only backfill frame.
const BACKFILL_STORE: &str = "record-only backfill: store";

/// Write a backfilled hole's record canonically for `duty`, replacing one that
/// does not read, and say whether it reads now: a frame without the requests
/// its header commits to fills nothing. The outcome is logged bounded: a store
/// that refuses writes fails every hole of every round. Each failed
/// hole stays a hole and is retried, so the condition ends at the write of its
/// highest failed frame.
fn put_backfill_frame(
    clock_store: &quil_store::RocksClockStore,
    duty: &'static str,
    number: u64,
    frame: &quil_types::proto::global::GlobalFrame,
) -> bool {
    let stored = clock_store.fill_global_frame(frame);
    quil_engine::bounded_warn::note_retry(duty, number, stored.as_ref().err());
    stored.is_ok()
}

/// [`put_backfill_frame`] for a checked, whole `frame`, and say whether the
/// record then `holds` it. A fill keeps readable request rows beyond the
/// frame's own, which would have it fetched again for ever: those go.
fn store_whole_frame(
    clock_store: &quil_store::RocksClockStore,
    duty: &'static str,
    number: u64,
    frame: &quil_types::proto::global::GlobalFrame,
    holds: impl Fn() -> bool,
) -> bool {
    if !put_backfill_frame(clock_store, duty, number, frame) {
        return false;
    }
    if holds() {
        return true;
    }
    let replaced = clock_store.replace_global_frame(frame);
    quil_engine::bounded_warn::note_retry(duty, number, replaced.as_ref().err());
    replaced.is_ok()
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    /// A store that refuses writes fails every backfilled hole of every
    /// round: each backfill duty logs one line for 50 refused holes, and the
    /// write of the highest failed hole ends it.
    #[test]
    fn a_store_refusing_writes_warns_once_per_backfill_duty() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        let logs = crate::util::log_capture::Capture::default();
        let _logs = logs.install();
        let frame = |number: u64| GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![number as u8; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        db.inner().refuse_writes(
            "Corruption: block checksum mismatch: stored = 0, computed = 1, type = 4 in 000001.sst",
        );
        let healthy_db = quil_store::RocksDb::open_in_memory().unwrap();
        let healthy = quil_store::RocksClockStore::new(healthy_db.inner());
        for duty in [BACKFILL_PROMOTE, BACKFILL_STORE] {
            for number in (10..60u64).rev() {
                assert!(
                    !put_backfill_frame(&clock, duty, number, &frame(number)),
                    "premise: {duty}: frame {number} refused"
                );
            }
            let started = logs.lines_with(&format!("{duty} failed; retrying"));
            assert_eq!(started.len(), 1, "backfill_store_spew: {duty}: {started:?}");
            assert_eq!(
                quil_engine::bounded_warn::failing_attempts(duty),
                Some(50),
                "backfill_store_unbounded: {duty}"
            );
            assert!(put_backfill_frame(&healthy, duty, 59, &frame(59)));
            let ended = logs.lines_with(&format!("{duty} succeeded after failures"));
            assert_eq!(ended.len(), 1, "backfill_store_end_missing: {duty}");
        }
    }
    use std::collections::HashSet;

    /// Accepts every GLOBAL VDF: the checks after it are under test.
    struct AnyGlobalVdf;
    impl quil_types::crypto::FrameProver for AnyGlobalVdf {
        fn prove_frame_header(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            _: &[Vec<u8>],
            _: &[u8],
            _: i64,
            _: u32,
            _: u64,
            _: u64,
            _: &[u8],
            _: u64,
        ) -> quil_types::error::Result<quil_types::proto::global::FrameHeader> {
            Err(quil_types::error::QuilError::Internal("stub".into()))
        }
        fn prove_global_frame_header(
            &self,
            _: &quil_types::proto::global::GlobalFrameHeader,
            _: &[Vec<u8>],
            _: &[u8],
            _: &[Vec<u8>],
            _: &[u8],
            _: u64,
            _: &dyn quil_types::crypto::Signer,
            _: i64,
            _: u32,
            _: u8,
        ) -> quil_types::error::Result<quil_types::proto::global::GlobalFrameHeader> {
            Err(quil_types::error::QuilError::Internal("stub".into()))
        }
        fn verify_global_frame_header(
            &self,
            _: &quil_types::proto::global::GlobalFrameHeader,
        ) -> quil_types::error::Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn calculate_multi_proof(
            &self,
            _: &[u8; 32],
            _: u32,
            _: &[&[u8]],
            _: u32,
        ) -> quil_types::error::Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn verify_multi_proof(
            &self,
            _: &[u8; 32],
            _: u32,
            _: &[&[u8]],
            _: &[&[u8]],
        ) -> quil_types::error::Result<bool> {
            Ok(true)
        }
    }

    /// Schedule the GLOBAL sync authentication at frame 907,920 for this test
    /// process, as a localnet does: through its setting, read when the
    /// consensus settings initialize. A build without the rule ignores it.
    fn schedule_sync_authentication_at_907920() {
        std::env::set_var("QUIL_GLOBAL_SYNC_AUTHENTICATION_FRAME", "907920");
        crate::consensus_settings::initialize(1);
    }

    /// An unsigned GLOBAL frame from an allowlisted prover whose header
    /// commits an empty request body, carrying `requests`.
    fn allowlisted_frame(
        frame_number: u64,
        requests: Vec<quil_types::proto::global::MessageBundle>,
    ) -> (quil_types::proto::global::GlobalFrame, HashSet<Vec<u8>>) {
        let prover = vec![0xAA; 32];
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number,
                output: vec![7; 516],
                prover: prover.clone(),
                requests_root: quil_engine::leader_provider::compute_global_requests_root(
                    &[],
                    &quil_tries::ShaInclusionProver,
                ),
                ..Default::default()
            }),
            requests,
        };
        (frame, HashSet::from([prover]))
    }

    fn any_vdf_verifier() -> quil_engine::frame_validator::GlobalFrameVerifier {
        quil_engine::frame_validator::GlobalFrameVerifier::with_bls(
            Arc::new(AnyGlobalVdf),
            Arc::new(quil_crypto::FalconKeyConstructor),
        )
        .with_global_committee(vec![vec![4; 897]])
    }

    /// An archive (or whoever answers for one) serves a GLOBAL frame above
    /// the sync authentication frame (907,920) with a request body
    /// other than the one its header commits. Every path that stores or
    /// executes such a frame takes `archive_frame_is_valid`'s word for it.
    #[test]
    fn reproduces_an_archive_frame_body_not_bound_to_requests_root() {
        schedule_sync_authentication_at_907920();
        let (frame, addrs) = allowlisted_frame(
            907_920,
            vec![quil_types::proto::global::MessageBundle::default()],
        );
        assert!(
            !archive_frame_is_valid(&frame, &addrs, &any_vdf_verifier()),
            "GLOBAL frame 907920 from an archive was accepted with a request body that does not hash to its requests_root"
        );
    }

    /// An archive serves whole frames. One below the sync authentication frame
    /// that arrives without requests, though its header commits to some, is
    /// refused; a frame that commits to none passes, and so does the header
    /// alone where only headers are read.
    #[test]
    fn an_archive_frame_without_its_requests_is_refused() {
        schedule_sync_authentication_at_907920();
        let (empty, addrs) = allowlisted_frame(907_919, Vec::new());
        let verifier = any_vdf_verifier();
        assert!(
            archive_frame_is_valid(&empty, &addrs, &verifier),
            "a frame that commits to no requests was refused"
        );
        let mut bare = empty;
        bare.header.as_mut().unwrap().requests_root = vec![7; 64];
        assert!(
            archive_header_is_valid(&bare, &addrs, &verifier),
            "its header alone was refused"
        );
        assert!(
            !archive_frame_is_valid(&bare, &addrs, &verifier),
            "an archive frame without its requests was accepted"
        );
    }

    /// A committee's certificate covers neither the signer key beside it nor
    /// its size, so the header check accepts a finalized header padded with
    /// 1 MiB there: a fetched header's size is bounded by the client instead
    /// ([`quil_engine::frame_bound`]).
    #[test]
    fn a_certified_header_with_a_padded_signer_key_passes_the_header_check() {
        use quil_engine::test_support::{global_committee_verifier, global_frame_finalized_at};
        let member = quil_crypto::FalconSigner::generate();
        let key = quil_types::crypto::Signer::public_key(&member).to_vec();
        let verifier = global_committee_verifier(vec![key]);
        let mut frame = global_frame_finalized_at(&member, 9, 9);
        let header = frame.header.as_mut().unwrap();
        header.prover = vec![0xAA; 32];
        let addrs = HashSet::from([header.prover.clone()]);
        assert!(archive_header_is_valid(&frame, &addrs, &verifier));
        let signature = frame.header.as_mut().unwrap();
        let signature = signature.public_key_signature_bls48581.as_mut().unwrap();
        signature.public_key = Some(quil_types::proto::keys::Bls48581g2PublicKey {
            key_value: vec![1; 1 << 20],
        });
        assert!(archive_header_is_valid(&frame, &addrs, &verifier));
        signature_cut(&mut frame);
        assert!(
            !archive_header_is_valid(&frame, &addrs, &verifier),
            "premise: the certificate is what the check verifies"
        );
    }

    /// Drops the last byte of `frame`'s certificate.
    fn signature_cut(frame: &mut quil_types::proto::global::GlobalFrame) {
        let header = frame.header.as_mut().unwrap();
        let signature = header.public_key_signature_bls48581.as_mut().unwrap();
        signature.signature.pop();
    }

    /// R112-D-2: an archive's head header sets a join's frame only with a
    /// certificate of its own. One that passes the header check on an
    /// allowlisted prover and a VDF alone (whose difficulty the header
    /// chooses) is refused.
    #[test]
    fn r112_d2_a_join_header_needs_a_committee_certificate() {
        let (frame, addrs) = allowlisted_frame(907_920, Vec::new());
        let verifier = Arc::new(any_vdf_verifier());
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(Some(10));
        let header_ok = archive_header_is_valid(&frame, &addrs, &verifier);
        let joins = join_header_check(addrs, verifier)(&frame);
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(None);
        assert!(header_ok, "the header check alone accepts it");
        assert!(
            !joins,
            "R112-D-2: an uncertified head header was accepted for the join frame"
        );
    }

    /// An archive serves a GLOBAL frame above the sync
    /// authentication frame with no committee certificate, but with a
    /// signature and the key to check it against. The state jump pins its
    /// whole state to a frame that certifies itself, and the poller stores
    /// such a frame as finalized.
    #[test]
    fn reproduces_a_frame_carried_key_self_certifying_an_archive_frame() {
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        schedule_sync_authentication_at_907920();
        let (mut frame, _) = allowlisted_frame(907_920, Vec::new());
        frame.header.as_mut().unwrap().public_key_signature_bls48581 =
            Some(Bls48581AggregateSignature {
                public_key: Some(Bls48581g2PublicKey {
                    key_value: vec![1; 8],
                }),
                signature: vec![2; 8],
                bitmask: Vec::new(),
            });
        assert!(
            !frame_self_certified(&frame, &any_vdf_verifier()),
            "GLOBAL frame 907920 counted as finalized on a signature and key it carries itself"
        );
    }

    /// An archive serves a GLOBAL frame above the sync authentication frame
    /// with no committee certificate, signed by its own key and carrying that
    /// key. The VDF is publicly computable, so the signature is the only
    /// authentication, and a key the frame supplies proves nothing.
    #[test]
    fn reproduces_an_archive_frame_accepted_on_a_key_it_carries() {
        use quil_types::crypto::BlsConstructor as _;
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        schedule_sync_authentication_at_907920();
        let (signer, public_key) = quil_crypto::FalconKeyConstructor.new_key().unwrap();
        let (mut frame, addrs) = allowlisted_frame(907_920, Vec::new());
        let header = frame.header.as_mut().unwrap();
        header.rank = 7;
        let mut message = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
            .unwrap()
            .to_vec();
        message.extend_from_slice(&header.rank.to_be_bytes());
        header.public_key_signature_bls48581 = Some(Bls48581AggregateSignature {
            public_key: Some(Bls48581g2PublicKey {
                key_value: public_key,
            }),
            signature: signer.sign_with_domain(&message, b"global").unwrap(),
            bitmask: Vec::new(),
        });
        assert!(
            !archive_frame_is_valid(&frame, &addrs, &any_vdf_verifier()),
            "GLOBAL frame 907920 from an archive was accepted on its VDF and a signature by a key the frame itself carries"
        );
    }

    fn reassigned_worker_fixture(
        public_key: Vec<u8>,
    ) -> (
        Arc<quil_engine::test_support::TestWorkerManager>,
        quil_engine::worker_allocator::WorkerAllocator,
    ) {
        use quil_engine::test_support::{TestProverRegistry, TestWorkerManager};
        use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
        let allocation = |filter, status| ProverAllocationInfo {
            status,
            confirmation_filter: filter,
            rejection_filter: vec![],
            join_frame_number: 1,
            join_confirm_frame_number: 2,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: 2,
            epoch: 2,
            ring: 0,
            vertex_address: vec![],
            last_signed_frame_number: 0,
        };
        let workers = Arc::new(TestWorkerManager::new());
        workers.add_with_filter(6, vec![1; 32]);
        let registry = Arc::new(TestProverRegistry::with_provers(vec![ProverInfo {
            public_key,
            address: vec![7; 32],
            status: ProverStatus::Active,
            kick_frame_number: 0,
            available_storage: 0,
            seniority: 100,
            delegate_address: vec![],
            allocations: vec![
                allocation(vec![1; 32], ProverStatus::Historic),
                allocation(vec![2; 32], ProverStatus::Active),
            ],
        }]));
        let allocator = quil_engine::worker_allocator::WorkerAllocator::new(
            workers.clone(),
            registry,
            vec![7; 32],
        );
        (workers, allocator)
    }

    /// Mainnet's successor committee is the genesis committee less the
    /// decommissioned archives, key and peer id kept paired; other networks
    /// have none.
    #[test]
    fn the_successor_committee_drops_only_the_decommissioned_archives() {
        let peers = quil_engine::genesis::genesis_archive_peers().unwrap();
        let keys: Vec<String> = peers.iter().map(|(_, key)| hex::encode(key)).collect();
        let ids: Vec<String> = peers.iter().map(|(id, _)| id.clone()).collect();
        let (successor_keys, successor_ids) = global_committee_successor(0, &keys, &ids);
        assert_eq!(successor_ids.len(), 4);
        assert!(!successor_ids
            .iter()
            .any(|id| quil_config::DECOMMISSIONED_GENESIS_ARCHIVES.contains(&id.as_str())));
        for (key, id) in successor_keys.iter().zip(&successor_ids) {
            assert!(keys.iter().zip(&ids).any(|pair| pair == (key, id)));
        }
        assert_eq!(
            global_committee_successor(1, &keys, &ids),
            (Vec::new(), Vec::new())
        );
    }

    /// The prefetch hint reads the stored GLOBAL frames after the waiting one,
    /// certified or else candidate, up to the first height it holds neither of,
    /// and keeps each shard's highest frame.
    #[test]
    fn upcoming_shard_frames_reads_ahead_to_the_first_missing_frame() {
        use quil_types::proto::global::{
            message_request::Request, FrameHeader, GlobalFrame, GlobalFrameHeader, MessageBundle,
            MessageRequest,
        };
        use quil_types::store::ClockStore;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let frame = |number: u64, shards: &[(u8, u64)]| GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![number as u8; 32],
                ..Default::default()
            }),
            requests: vec![MessageBundle {
                requests: shards
                    .iter()
                    .map(|&(address, frame_number)| MessageRequest {
                        request: Some(Request::Shard(FrameHeader {
                            address: vec![address; 32],
                            frame_number,
                            ..Default::default()
                        })),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(&frame(11, &[(1, 40), (2, 7)]), txn.as_ref())
            .unwrap();
        clock
            .put_global_clock_frame(&frame(12, &[(1, 38)]), txn.as_ref())
            .unwrap();
        clock
            .put_global_clock_frame_candidate(&frame(13, &[(1, 41), (3, 9)]), txn.as_ref())
            .unwrap();
        clock
            .put_global_clock_frame(&frame(15, &[(4, 99)]), txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        let targets = upcoming_shard_frames(&clock, 10, 120);
        assert_eq!(
            targets,
            std::collections::BTreeMap::from([
                (vec![1; 32], 41),
                (vec![2; 32], 7),
                (vec![3; 32], 9)
            ])
        );
        assert_eq!(
            upcoming_shard_frames(&clock, 10, 1),
            std::collections::BTreeMap::from([(vec![1; 32], 40), (vec![2; 32], 7)])
        );
    }

    /// A reconcile may skip executing GLOBAL frames only when none of them
    /// changes the shard grid: none stages a split or merge, no pending change
    /// first becomes due among them, and every one is stored to tell.
    #[test]
    fn a_skipped_range_with_a_grid_change_is_found() {
        use quil_types::proto::global::{
            message_request::Request, GlobalFrame, GlobalFrameHeader, MessageBundle,
            MessageRequest, ShardSplit,
        };
        use quil_types::store::{
            ClockStore, PendingShardChange, ShardChangeKind, ShardsStore as _,
        };
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let shards = quil_store::RocksShardsStore::new(db.inner());
        let length = quil_types::consensus::epoch_length_frames();
        let frame = |number: u64, split: bool| GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![number as u8; 32],
                ..Default::default()
            }),
            requests: vec![MessageBundle {
                requests: if split {
                    vec![MessageRequest {
                        request: Some(Request::ShardSplit(ShardSplit::default())),
                        ..Default::default()
                    }]
                } else {
                    Vec::new()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        let txn = clock.new_transaction(false).unwrap();
        for number in 11..=13 {
            clock
                .put_global_clock_frame(&frame(number, number == 12), txn.as_ref())
                .unwrap();
        }
        for number in 2 * length - 1..=2 * length + 1 {
            clock
                .put_global_clock_frame(&frame(number, false), txn.as_ref())
                .unwrap();
        }
        txn.commit().unwrap();

        assert_eq!(grid_change_between(&clock, &shards, 10, 11), None);
        assert_eq!(
            grid_change_between(&clock, &shards, 13, 13),
            None,
            "nothing skipped"
        );
        assert!(grid_change_between(&clock, &shards, 10, 13)
            .is_some_and(|why| why.reason.contains("frame 12 stages")));
        assert!(grid_change_between(&clock, &shards, 12, 14)
            .is_some_and(|why| why.reason.contains("frame 14 is not stored")));
        assert_eq!(
            grid_change_between(&clock, &shards, 2 * length - 2, 2 * length),
            None
        );
        let mut bare = frame(14, false);
        bare.requests.clear();
        bare.header.as_mut().unwrap().requests_root = vec![7; 64];
        let txn = clock.new_transaction(false).unwrap();
        txn.set(
            &quil_store::encoding::clock_global_frame_key(14),
            &prost::Message::encode_to_vec(&bare.header.unwrap()),
        )
        .unwrap();
        txn.commit().unwrap();
        assert!(
            grid_change_between(&clock, &shards, 12, 14).is_some_and(|why| why
                .reason
                .contains("frame 14 is stored without its requests")),
            "GRID-CHANGE-UNSEEN"
        );

        let txn = clock.new_transaction(false).unwrap();
        shards
            .put_pending_shard_change(
                txn.as_ref(),
                &PendingShardChange {
                    kind: ShardChangeKind::Split,
                    parent: vec![7; 35],
                    children: Vec::new(),
                    effective_epoch: 2,
                    proposed_frame: 1,
                },
            )
            .unwrap();
        txn.commit().unwrap();
        assert!(
            grid_change_between(&clock, &shards, 2 * length - 2, 2 * length)
                .is_some_and(|why| why.reason.contains("becomes due at frame"))
        );
        assert_eq!(
            grid_change_between(&clock, &shards, 2 * length, 2 * length + 1),
            None,
            "a change already due before the range is applied by later execution"
        );
    }

    #[test]
    fn verified_registry_sync_rebinds_without_a_new_global_frame() {
        use quil_engine::worker::WorkerManager;
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::store::ClockStore;
        let (workers, allocator) = reassigned_worker_fixture(vec![8; 32]);
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &GlobalFrame {
                    header: Some(GlobalFrameHeader {
                        frame_number: 2160,
                        prover_tree_commitment: vec![9; 32],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        let anchor = RegistrySyncAnchor::capture(&clock, None);
        assert_eq!(anchor.cursor, Some(2159));
        assert_eq!(
            reconcile_workers_after_registry_sync(&allocator, &anchor, true).unwrap(),
            None
        );
        for unverified in [
            RegistrySyncAnchor {
                root: vec![],
                cursor: Some(2159),
                synced: Some(2159),
                aux: Vec::new(),
            },
            RegistrySyncAnchor {
                root: vec![9; 32],
                cursor: None,
                synced: None,
                aux: Vec::new(),
            },
        ] {
            assert_eq!(
                reconcile_workers_after_registry_sync(&allocator, &unverified, false).unwrap(),
                None
            );
            assert_eq!(workers.range_workers().unwrap()[0].filter, vec![1; 32]);
        }
        // No additional frame is stored. Using the header's height here would
        // expire the epoch-2 child instead of binding at its authenticated height.
        assert_eq!(
            reconcile_workers_after_registry_sync(&allocator, &anchor, false).unwrap(),
            Some(2159)
        );
        let worker = workers.range_workers().unwrap().remove(0);
        assert_eq!(worker.filter, vec![2; 32]);
        assert!(worker.allocated);
        reconcile_workers_after_registry_sync(&allocator, &anchor, false).unwrap();
        assert_eq!(workers.range_workers().unwrap().len(), 1);
        assert_eq!(workers.range_workers().unwrap()[0].filter, vec![2; 32]);
        assert_eq!(RegistrySyncAnchor::capture(&clock, None).cursor, Some(2159));
    }

    #[test]
    fn verified_registry_sync_preserves_committee_retention_until_sealed() {
        use quil_cw_consensus::handoff::{Checkpoint, Seal, Session};
        use quil_engine::worker::WorkerManager;
        use quil_execution::global_intrinsic::handoff::{
            self, CertificateSubmission, DesiredCommittee,
        };
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_types::crypto::Signer as _;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let state = HypergraphState::new(global.clone());
        let commit = |frame| {
            state.commit().unwrap();
            state.abort();
            global
                .commit_with_global_cursor(
                    frame,
                    &quil_store::encoding::global_materialized_cursor_key(),
                )
                .unwrap();
        };
        let signers: Vec<_> = (0..2)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let (workers, allocator) = reassigned_worker_fixture(signers[0].public_key().to_vec());
        allocator.set_session_authority(global.clone());
        let mut members: Vec<_> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let session = Session {
            chain_id: [7; 32],
            filter: vec![1; 32],
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members,
        };
        commit(1);
        handoff::initialize(&state, 2, &session).unwrap();
        commit(2);
        let request = handoff::schedule(
            &state,
            3,
            vec![session.filter.clone()],
            vec![DesiredCommittee {
                filter: session.filter.clone(),
                members: vec![signers[1].public_key().to_vec()],
            }],
        )
        .unwrap();
        commit(3);
        let anchor = RegistrySyncAnchor {
            root: vec![9; 32],
            cursor: Some(3),
            synced: Some(3),
            aux: Vec::new(),
        };
        reconcile_workers_after_registry_sync(&allocator, &anchor, false).unwrap();
        assert_eq!(workers.range_workers().unwrap()[0].filter, session.filter);
        let seal = Seal {
            request: request.id().unwrap(),
            session: session.id().unwrap(),
            view: 3,
            checkpoint: Checkpoint {
                frame: 0,
                view: 0,
                digest: session.genesis,
                state_roots: [[0; 32]; 4],
                history_root: [9; 32],
            },
        };
        let certificate = quil_engine::test_support::certify_seal(&session, &signers, &seal);
        handoff::record_session_tip(&state, 4, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 4, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(4);
        reconcile_workers_after_registry_sync(
            &allocator,
            &RegistrySyncAnchor {
                root: vec![9; 32],
                cursor: Some(4),
                synced: Some(4),
                aux: Vec::new(),
            },
            false,
        )
        .unwrap();
        assert_eq!(workers.range_workers().unwrap()[0].filter, vec![2; 32]);
    }

    /// A reconcile pass held until the test opens the gate, recording what ran.
    #[derive(Default)]
    struct PassGate {
        state: std::sync::Mutex<PassGateState>,
        changed: std::sync::Condvar,
    }

    #[derive(Default)]
    struct PassGateState {
        open: bool,
        running: usize,
        most_running: usize,
        frames: Vec<Option<u64>>,
    }

    impl PassGate {
        fn pass(&self, frame: Option<u64>) {
            let mut state = self.state.lock().unwrap();
            state.running += 1;
            state.most_running = state.most_running.max(state.running);
            state.frames.push(frame);
            while !state.open {
                state = self.changed.wait(state).unwrap();
            }
            state.running -= 1;
        }

        fn open(&self) {
            self.state.lock().unwrap().open = true;
            self.changed.notify_all();
        }

        fn running(&self) -> usize {
            self.state.lock().unwrap().running
        }

        fn most_running(&self) -> usize {
            self.state.lock().unwrap().most_running
        }

        fn frames(&self) -> Vec<Option<u64>> {
            self.state.lock().unwrap().frames.clone()
        }
    }

    /// Lets a held pass end when a failed assertion unwinds the test, so the
    /// runtime's drop does not wait on it forever.
    struct OpenOnDrop(Arc<PassGate>);

    impl Drop for OpenOnDrop {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    /// Wait until `done`, at most `cap`: whether it came.
    async fn came_within(cap: std::time::Duration, done: impl Fn() -> bool) -> bool {
        let started = std::time::Instant::now();
        while !done() {
            if started.elapsed() >= cap {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        true
    }

    const PASS_STARTS_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

    fn cited_anchor(frame: u64) -> RegistrySyncAnchor {
        RegistrySyncAnchor {
            root: vec![9; 32],
            cursor: Some(frame),
            synced: Some(frame),
            aux: Vec::new(),
        }
    }

    fn sync_pass(frame: u64) -> SyncPass {
        SyncPass {
            anchor: cited_anchor(frame),
            registry_sync: frame,
            refresh_ms: 0,
            refresh: Default::default(),
            capture: None,
        }
    }

    /// Reconciles held by `gate`, counting the passes that ended.
    fn gated_reconciles(
        gate: &Arc<PassGate>,
    ) -> (Arc<SyncReconciles>, Arc<std::sync::atomic::AtomicU64>) {
        let ended = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let reconciles = SyncReconciles::new(
            false,
            {
                let gate = gate.clone();
                Arc::new(move |anchor: &RegistrySyncAnchor| {
                    gate.pass(anchor.cursor);
                    Ok(anchor.cursor)
                })
            },
            {
                let ended = ended.clone();
                Arc::new(move || {
                    ended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })
            },
            tokio_util::sync::CancellationToken::new(),
        );
        (reconciles, ended)
    }

    /// The sync task's turns: each pull runs while the view refresh counts it,
    /// and its worker pass must leave the next pull free. The pass is the real
    /// reconcile behind a gate: until it opens, the seat stays unbound, and the
    /// pulls go on.
    #[tokio::test]
    async fn a_slow_worker_reconcile_does_not_hold_the_next_prover_tree_pull() {
        use quil_engine::worker::WorkerManager;
        use std::sync::atomic::{AtomicU64, Ordering};
        let (workers, allocator) = reassigned_worker_fixture(vec![8; 32]);
        let allocator = Arc::new(allocator);
        let gate = Arc::new(PassGate::default());
        let _open = OpenOnDrop(gate.clone());
        let reconciles = SyncReconciles::new(
            false,
            {
                let gate = gate.clone();
                Arc::new(move |anchor: &RegistrySyncAnchor| {
                    gate.pass(anchor.cursor);
                    reconcile_workers_after_registry_sync(&allocator, anchor, false)
                })
            },
            Arc::new(|| {}),
            tokio_util::sync::CancellationToken::new(),
        );
        let refresh = Arc::new(early_refresh(false));
        let clock = early_pull_clock(2160, 2159);
        let pulls = Arc::new(AtomicU64::new(0));
        let task = {
            let (reconciles, pulls) = (reconciles.clone(), pulls.clone());
            tokio::spawn(async move {
                let mut periodic = tokio::time::interval(std::time::Duration::from_millis(10));
                let mut check = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    next_prover_tree_pull(&mut periodic, &mut check, &refresh, &clock, None).await;
                    let sync = pulls.fetch_add(1, Ordering::SeqCst) + 1;
                    let _pull = refresh.pull(2159, None);
                    reconciles.owe(SyncPass {
                        anchor: cited_anchor(2159),
                        registry_sync: sync,
                        refresh_ms: 0,
                        refresh: Default::default(),
                        capture: None,
                    });
                }
            })
        };
        assert!(came_within(PASS_STARTS_WITHIN, || gate.running() == 1).await);
        let moved = came_within(PASS_STARTS_WITHIN, || pulls.load(Ordering::SeqCst) >= 3).await;
        assert!(
            moved,
            "a slow worker reconcile held the prover tree sync task: {} pull(s), the next waits on the pass",
            pulls.load(Ordering::SeqCst)
        );
        assert_eq!(
            workers.range_workers().unwrap()[0].filter,
            vec![1; 32],
            "the pass is still held"
        );
        task.abort();
        let _ = task.await;
        gate.open();
        reconciles.wait_idle().await;
        assert_eq!(workers.range_workers().unwrap()[0].filter, vec![2; 32]);
    }

    /// Syncs finishing during a pass run one more, at the newest anchor, and
    /// never beside it; afterwards a sync starts a pass at once.
    #[tokio::test]
    async fn syncs_during_a_worker_reconcile_run_one_more_pass_at_the_newest_anchor() {
        use std::sync::atomic::Ordering;
        let gate = Arc::new(PassGate::default());
        let _open = OpenOnDrop(gate.clone());
        let (reconciles, ended) = gated_reconciles(&gate);
        assert!(reconciles.owe(sync_pass(2101)));
        assert!(came_within(PASS_STARTS_WITHIN, || gate.running() >= 1).await);
        for frame in [2102, 2103, 2104] {
            assert!(reconciles.owe(sync_pass(frame)));
        }
        assert_eq!(gate.frames(), vec![Some(2101)]);
        assert_eq!(ended.load(Ordering::SeqCst), 0);
        gate.open();
        assert!(came_within(PASS_STARTS_WITHIN, || ended.load(Ordering::SeqCst) == 2).await);
        reconciles.wait_idle().await;
        assert_eq!(gate.frames(), vec![Some(2101), Some(2104)]);
        assert_eq!(gate.most_running(), 1, "one pass at a time");
        assert!(reconciles.owe(sync_pass(2105)));
        assert!(came_within(PASS_STARTS_WITHIN, || ended.load(Ordering::SeqCst) == 3).await);
        reconciles.wait_idle().await;
        assert_eq!(gate.frames(), vec![Some(2101), Some(2104), Some(2105)]);
    }

    /// A pass that panics or fails leaves the next sync free to run its own.
    #[tokio::test]
    async fn a_failed_or_panicked_worker_reconcile_frees_the_next_pass() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let calls = Arc::new(AtomicU64::new(0));
        let ended = Arc::new(AtomicU64::new(0));
        let reconciles = SyncReconciles::new(
            false,
            {
                let calls = calls.clone();
                Arc::new(move |anchor: &RegistrySyncAnchor| {
                    match calls.fetch_add(1, Ordering::SeqCst) {
                        0 => panic!("a pass panics"),
                        1 => Err(quil_types::error::QuilError::Store("a pass fails".into())),
                        _ => Ok(anchor.cursor),
                    }
                })
            },
            {
                let ended = ended.clone();
                Arc::new(move || {
                    ended.fetch_add(1, Ordering::SeqCst);
                })
            },
            tokio_util::sync::CancellationToken::new(),
        );
        for (frame, ran) in [(2101, 1), (2102, 2), (2103, 3)] {
            assert!(reconciles.owe(sync_pass(frame)));
            assert!(
                came_within(PASS_STARTS_WITHIN, || ended.load(Ordering::SeqCst) == ran).await,
                "pass {ran} did not end"
            );
            reconciles.wait_idle().await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// The first verified sync opens the lifecycle gate only once its pass has
    /// bound the workers; a sync owing no pass runs nothing, so its caller opens
    /// the gate itself.
    #[tokio::test]
    async fn the_lifecycle_gate_opens_after_the_pass_a_sync_owes() {
        use std::sync::atomic::Ordering;
        let gate = Arc::new(PassGate::default());
        let _open = OpenOnDrop(gate.clone());
        let (reconciles, ended) = gated_reconciles(&gate);
        for uncited in [
            RegistrySyncAnchor {
                root: vec![],
                cursor: Some(2101),
                synced: Some(2101),
                aux: Vec::new(),
            },
            RegistrySyncAnchor {
                root: vec![9; 32],
                cursor: None,
                synced: None,
                aux: Vec::new(),
            },
        ] {
            assert!(!reconciles.owe(SyncPass {
                anchor: uncited,
                registry_sync: 1,
                refresh_ms: 0,
                refresh: Default::default(),
                capture: None,
            }));
        }
        let archive = SyncReconciles::new(
            true,
            Arc::new(|_: &RegistrySyncAnchor| panic!("an archive runs no pass")),
            Arc::new(|| panic!("an archive opens its gate in place")),
            tokio_util::sync::CancellationToken::new(),
        );
        assert!(!archive.owe(sync_pass(2101)));
        assert!(gate.frames().is_empty());
        assert!(reconciles.owe(sync_pass(2101)));
        assert!(came_within(PASS_STARTS_WITHIN, || gate.running() == 1).await);
        assert_eq!(
            ended.load(Ordering::SeqCst),
            0,
            "the gate opened before the pass ended"
        );
        gate.open();
        reconciles.wait_idle().await;
        assert_eq!(ended.load(Ordering::SeqCst), 1);
    }

    /// Write a GLOBAL prover vertex into `store` for each public key byte.
    fn add_provers(store: &quil_store::RocksHypergraphStore, keys: &[u8]) {
        use quil_execution::global_intrinsic::materialize::{
            create_prover_vertex_tree, prover_address_from_pubkey,
        };
        use quil_types::store::HypergraphStore;
        let shard = quil_types::store::ShardKey {
            l1: [0; 3],
            l2: [0xFF; 32],
        };
        let txn = HypergraphStore::new_transaction(store, false).unwrap();
        for &byte in keys {
            let public_key = vec![byte; 585];
            let mut key = quil_execution::domains::GLOBAL.to_vec();
            key.extend_from_slice(&prover_address_from_pubkey(&public_key).unwrap());
            let tree = create_prover_vertex_tree(&public_key, 0).unwrap();
            HypergraphStore::save_vertex_underlying(
                store,
                txn.as_ref(),
                "vertex",
                "adds",
                &shard,
                &key,
                &quil_execution::prover_registry::vertex_tree_to_blob(&tree),
            )
            .unwrap();
        }
        txn.commit().unwrap();
    }

    /// A capture of the store whose first page of prover vertices waits for
    /// `gate`: a registry refresh as slow as the gate keeps it, as the 10 min
    /// refreshes at the epoch 1422 and 1423 boundaries were (2026-11-07).
    struct SlowCapture {
        inner: Arc<dyn quil_types::store::SnapshotReadable>,
        gate: Arc<PassGate>,
    }

    impl quil_types::store::SnapshotReadable for SlowCapture {
        fn read_record(&self, key: &[u8]) -> quil_types::error::Result<Option<Vec<u8>>> {
            self.inner.read_record(key)
        }

        fn page_vertex_underlying_fixed(
            &self,
            set_type: &str,
            phase_type: &str,
            shard: &quil_types::store::ShardKey,
            domain: &[u8; 32],
            after: Option<&[u8; 32]>,
            limits: quil_types::store::VertexPageLimits,
        ) -> quil_types::error::Result<quil_types::store::VertexDataPage> {
            if phase_type == "adds" && after.is_none() {
                self.gate.pass(None);
            }
            self.inner
                .page_vertex_underlying_fixed(set_type, phase_type, shard, domain, after, limits)
        }

        fn load_tree_blob(
            &self,
            set_type: &str,
            phase_type: &str,
            shard_key: &quil_types::store::ShardKey,
        ) -> quil_types::error::Result<Option<Vec<u8>>> {
            self.inner.load_tree_blob(set_type, phase_type, shard_key)
        }

        fn scan_point(&self) -> Option<quil_types::store::ScanPoint> {
            self.inner.scan_point()
        }
    }

    /// The sync task's turns on a regular node: each records the committed
    /// GLOBAL view, then settles its sync, while the registry refresh the
    /// first sync owes reads a store held by a gate. The view must keep
    /// moving. The registry is noted as reflecting a sync, and the worker
    /// pass reads it, only once it holds that sync's capture; the syncs
    /// during the refresh run one more, from the newest capture.
    #[tokio::test]
    async fn a_slow_registry_refresh_does_not_hold_the_committed_view() {
        use quil_types::store::HypergraphStore as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        /// Sync, view, provers in the registry when it was noted.
        type Noted = (u64, Option<u64>, usize);
        /// View, provers in the registry when the pass read it.
        type Pass = (Option<u64>, usize);
        let tmp = tempfile::TempDir::new().unwrap();
        let db = quil_store::RocksDb::open(tmp.path()).unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(Arc::new(db).inner()));
        add_provers(&store, &[0xA1]);
        let registry = Arc::new(quil_execution::SharedProverRegistry::new());
        let reads = Arc::new(PassGate::default());
        let _open = OpenOnDrop(reads.clone());
        let provers = {
            let registry = registry.clone();
            move || registry.distinct_provers()
        };
        let noted: Arc<std::sync::Mutex<Vec<Noted>>> = Default::default();
        let passes: Arc<std::sync::Mutex<Vec<Pass>>> = Default::default();
        let reconciles = SyncReconciles::with_registry(
            false,
            {
                let (passes, provers) = (passes.clone(), provers.clone());
                Arc::new(move |anchor: &RegistrySyncAnchor| {
                    passes.lock().unwrap().push((anchor.cursor, provers()));
                    Ok(anchor.cursor)
                })
            },
            Arc::new(|| {}),
            SyncRegistry {
                refresh: {
                    let (registry, store) = (registry.clone(), store.clone());
                    Arc::new(move |capture: &dyn quil_types::store::SnapshotReadable| {
                        registry.refresh_from_capture(
                            store.as_ref(),
                            capture,
                            |database, sequence| store.prover_rows_since(database, sequence),
                        )
                    })
                },
                noted: {
                    let (noted, provers) = (noted.clone(), provers.clone());
                    Arc::new(move |sync, view| noted.lock().unwrap().push((sync, view, provers())))
                },
            },
            tokio_util::sync::CancellationToken::new(),
        );
        let clock = Arc::new(early_pull_clock(2160, 2100));
        let synced = Arc::new(AtomicU64::new(0));
        let task = {
            let (reconciles, store, clock, reads, synced) = (
                reconciles.clone(),
                store.clone(),
                clock.clone(),
                reads.clone(),
                synced.clone(),
            );
            tokio::spawn(async move {
                for sync in 1..=4u64 {
                    let view = 2100 + sync;
                    // The committed view this sync records, before it settles.
                    clock.put_global_materialized_cursor(view).unwrap();
                    if sync == 3 {
                        add_provers(&store, &[0xA2]);
                    }
                    let capture = store.capture_tree_snapshot().map(|capture| {
                        Arc::new(SlowCapture {
                            inner: capture.unwrap(),
                            gate: reads.clone(),
                        }) as Arc<dyn quil_types::store::SnapshotReadable>
                    });
                    let pass = SyncPass {
                        anchor: cited_anchor(view),
                        registry_sync: sync,
                        refresh_ms: 0,
                        refresh: Default::default(),
                        capture: None,
                    };
                    assert_eq!(
                        settle_verified_sync(&reconciles, capture, pass, true).await,
                        Some(true)
                    );
                    synced.store(sync, Ordering::SeqCst);
                }
            })
        };
        assert!(came_within(PASS_STARTS_WITHIN, || reads.running() == 1).await);
        let moved = came_within(PASS_STARTS_WITHIN, || synced.load(Ordering::SeqCst) == 4).await;
        assert!(
            moved,
            "registry refresh held the sync task: {} sync(s) settled, committed view at {:?}",
            synced.load(Ordering::SeqCst),
            clock.get_global_materialized_cursor()
        );
        assert_eq!(clock.get_global_materialized_cursor(), Some(2104));
        task.await.unwrap();
        assert!(
            noted.lock().unwrap().is_empty() && passes.lock().unwrap().is_empty(),
            "the registry was noted as reflecting a sync before its refresh ended"
        );
        assert_eq!(provers(), 0, "readers keep the registry before the refresh");
        reads.open();
        assert!(came_within(PASS_STARTS_WITHIN, || passes.lock().unwrap().len() == 2).await);
        reconciles.wait_idle().await;
        assert_eq!(
            (
                noted.lock().unwrap().clone(),
                passes.lock().unwrap().clone(),
                reads.frames().len()
            ),
            (
                vec![(1, Some(2101), 1), (4, Some(2104), 2)],
                vec![(Some(2101), 1), (Some(2104), 2)],
                2
            ),
            "the syncs during the refresh did not run one more, from the newest capture"
        );
    }

    /// A capture holding nothing.
    struct EmptyCapture;

    impl quil_types::store::SnapshotReadable for EmptyCapture {
        fn load_tree_blob(
            &self,
            _: &str,
            _: &str,
            _: &quil_types::store::ShardKey,
        ) -> quil_types::error::Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }

    /// The worker pass reads the registry: when the refresh before it fails,
    /// neither the pass nor the lifecycle gate runs, nothing is noted, and
    /// the next sync's pass refreshes and runs as usual.
    #[tokio::test]
    async fn a_failed_registry_refresh_leaves_its_pass_to_the_next_sync() {
        use std::sync::atomic::{AtomicU64, Ordering};
        type Noted = (u64, Option<u64>);
        let refreshes = Arc::new(AtomicU64::new(0));
        let ended = Arc::new(AtomicU64::new(0));
        let noted: Arc<std::sync::Mutex<Vec<Noted>>> = Default::default();
        let passes: Arc<std::sync::Mutex<Vec<Option<u64>>>> = Default::default();
        let reconciles = SyncReconciles::with_registry(
            false,
            {
                let passes = passes.clone();
                Arc::new(move |anchor: &RegistrySyncAnchor| {
                    passes.lock().unwrap().push(anchor.cursor);
                    Ok(anchor.cursor)
                })
            },
            {
                let ended = ended.clone();
                Arc::new(move || {
                    ended.fetch_add(1, Ordering::SeqCst);
                })
            },
            SyncRegistry {
                refresh: {
                    let refreshes = refreshes.clone();
                    Arc::new(move |_: &dyn quil_types::store::SnapshotReadable| {
                        match refreshes.fetch_add(1, Ordering::SeqCst) {
                            0 => Err(quil_types::error::QuilError::Store("unreadable".into())),
                            _ => Ok(Default::default()),
                        }
                    })
                },
                noted: {
                    let noted = noted.clone();
                    Arc::new(move |sync, view| noted.lock().unwrap().push((sync, view)))
                },
            },
            tokio_util::sync::CancellationToken::new(),
        );
        let state = || {
            (
                noted.lock().unwrap().clone(),
                passes.lock().unwrap().clone(),
                ended.load(Ordering::SeqCst),
            )
        };
        for sync in [1u64, 2] {
            let mut pass = sync_pass(2100 + sync);
            pass.registry_sync = sync;
            pass.capture = Some(Arc::new(EmptyCapture));
            assert!(reconciles.owe(pass));
            reconciles.wait_idle().await;
            if sync == 1 {
                assert_eq!(
                    state(),
                    (vec![], vec![], 0),
                    "a failed registry refresh still ran its pass"
                );
            }
        }
        assert_eq!(state(), (vec![(2, Some(2102))], vec![Some(2102)], 1));
        assert_eq!(refreshes.load(Ordering::SeqCst), 2);
    }

    /// A prover lifecycle on test workers and registry.
    fn test_lifecycle() -> Arc<quil_engine::provers::lifecycle::ProverLifecycle> {
        let allocator = Arc::new(quil_engine::worker_allocator::WorkerAllocator::new(
            Arc::new(quil_engine::test_support::TestWorkerManager::new()),
            Arc::new(quil_engine::test_support::TestProverRegistry::new()),
            vec![0xAA; 32],
        ));
        Arc::new(quil_engine::provers::lifecycle::ProverLifecycle::new(
            vec![0xAA; 32],
            allocator,
            Arc::new(quil_engine::halt_state::HaltState::new()),
            quil_engine::current_frame::CurrentFrame::new(),
            quil_engine::provers::proposer::Strategy::RewardGreedy,
        ))
    }

    /// A regular node's notes mark its registry pulled when made, before its
    /// workers start; an archive's do not.
    #[test]
    fn a_regular_nodes_registry_notes_mark_it_pulled_when_made() {
        for archive_mode in [false, true] {
            let refresh = Arc::new(quil_engine::global_view_refresh::ViewRefresh::default());
            let _notes = RegistryViewNotes::new(refresh.clone(), archive_mode);
            assert_eq!(
                refresh.registry_pulled(),
                !archive_mode,
                "NOTES-PULLED: archive mode {archive_mode}"
            );
        }
    }

    /// A verified sync's refreshed registry is noted where this node's
    /// storage settlements read its view, through the node's notes: the
    /// view is the pass's cursor once the registry is refreshed, on the sync
    /// task or deferred to the pass, and unchanged after a failed refresh.
    #[tokio::test]
    async fn a_refreshed_registry_notes_its_view_where_settlements_read_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let refresh = Arc::new(quil_engine::global_view_refresh::ViewRefresh::default());
        let notes = RegistryViewNotes::new(refresh.clone(), false);
        let fail = Arc::new(AtomicBool::new(false));
        let reconciles = SyncReconciles::with_registry(
            false,
            Arc::new(|anchor: &RegistrySyncAnchor| Ok(anchor.cursor)),
            Arc::new(|| {}),
            SyncRegistry {
                refresh: {
                    let fail = fail.clone();
                    Arc::new(move |_: &dyn quil_types::store::SnapshotReadable| {
                        if fail.load(Ordering::SeqCst) {
                            Err(quil_types::error::QuilError::Store("unreadable".into()))
                        } else {
                            Ok(Default::default())
                        }
                    })
                },
                noted: notes.noted(test_lifecycle()),
            },
            tokio_util::sync::CancellationToken::new(),
        );
        assert_eq!(refresh.registry_view(), None, "premise: no view noted yet");
        // Sync, whether its refresh fails, whether it is deferred to the
        // pass, and the view noted after it.
        for (sync, fails, defer, want) in [
            (1u64, false, false, Some(2101)),
            (2, true, false, Some(2101)),
            (3, false, true, Some(2103)),
            (4, true, true, Some(2103)),
        ] {
            fail.store(fails, Ordering::SeqCst);
            let mut pass = sync_pass(2100 + sync);
            pass.registry_sync = sync;
            let capture: quil_types::error::Result<Arc<dyn quil_types::store::SnapshotReadable>> =
                Ok(Arc::new(EmptyCapture));
            let settled = settle_verified_sync(&reconciles, capture, pass, defer).await;
            reconciles.wait_idle().await;
            assert_eq!(
                (settled.is_some(), refresh.registry_view()),
                (defer || !fails, want),
                "VIEW-UNNOTED: sync {sync} at view {}, refresh fails {fails}, deferred {defer}",
                2100 + sync
            );
        }
    }

    /// A store that cannot be captured after a sync warns once, not at each
    /// sync.
    #[tokio::test]
    async fn a_store_capture_that_keeps_failing_is_one_line() {
        let reconciles = SyncReconciles::new(
            false,
            Arc::new(|anchor: &RegistrySyncAnchor| Ok(anchor.cursor)),
            Arc::new(|| {}),
            tokio_util::sync::CancellationToken::new(),
        );
        let logs = crate::util::log_capture::Capture::default();
        let _installed = logs.install();
        for sync in 1..=5 {
            let mut pass = sync_pass(2100 + sync);
            pass.registry_sync = sync;
            let capture: quil_types::error::Result<Arc<dyn quil_types::store::SnapshotReadable>> =
                Err(quil_types::error::QuilError::Store("unreadable".into()));
            let settled = settle_verified_sync(&reconciles, capture, pass, false).await;
            assert!(settled.is_none(), "premise: the sync owes its refresh");
        }
        let warned = logs.lines_with("WARN");
        assert_eq!(warned.len(), 1, "UNBOUNDED-WARN store capture: {warned:?}");
    }

    /// The initial sync's refresh notes the committed view where this node's
    /// storage settlements read it, once its data verified and the refresh
    /// succeeded; else it notes nothing and the registry holds no verified
    /// data.
    #[tokio::test]
    async fn the_initial_sync_notes_its_view_where_settlements_read_it() {
        for (data_ok, fails, want) in [
            (true, false, Some(2100)),
            (true, true, None),
            (false, false, None),
        ] {
            let refresh = Arc::new(quil_engine::global_view_refresh::ViewRefresh::default());
            let notes = RegistryViewNotes::new(refresh.clone(), false);
            let lifecycle = test_lifecycle();
            let verified = refresh_after_initial_sync(
                move || {
                    if fails {
                        Err(quil_types::error::QuilError::Store("unreadable".into()))
                    } else {
                        Ok(())
                    }
                },
                data_ok,
                || Some(2100),
                &notes,
                &lifecycle,
                lifecycle.begin_registry_sync(),
            )
            .await;
            assert_eq!(
                (verified, refresh.registry_view()),
                (data_ok && !fails, want),
                "INITIAL-UNNOTED: data verified {data_ok}, refresh fails {fails}"
            );
        }
    }

    /// Shutdown waits for the running pass and starts no waiting one.
    #[tokio::test]
    async fn shutdown_waits_for_the_running_pass_and_starts_no_other() {
        let gate = Arc::new(PassGate::default());
        let _open = OpenOnDrop(gate.clone());
        let cancel = tokio_util::sync::CancellationToken::new();
        let reconciles = SyncReconciles::new(
            false,
            {
                let gate = gate.clone();
                Arc::new(move |anchor: &RegistrySyncAnchor| {
                    gate.pass(anchor.cursor);
                    Ok(anchor.cursor)
                })
            },
            Arc::new(|| {}),
            cancel.clone(),
        );
        assert!(reconciles.owe(sync_pass(2101)));
        assert!(came_within(PASS_STARTS_WITHIN, || gate.running() == 1).await);
        assert!(reconciles.owe(sync_pass(2102)));
        cancel.cancel();
        let idle = {
            let reconciles = reconciles.clone();
            tokio::spawn(async move { reconciles.wait_idle().await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !idle.is_finished(),
            "shutdown went on past the running pass"
        );
        gate.open();
        idle.await.unwrap();
        assert_eq!(gate.frames(), vec![Some(2101)]);
    }

    /// This thread's lines. The driver logs on this thread: the test's runtime
    /// has only it.
    fn capture_lines() -> (
        Arc<std::sync::Mutex<Vec<u8>>>,
        tracing::subscriber::DefaultGuard,
    ) {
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
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        (captured, guard)
    }

    fn lines_with(captured: &std::sync::Mutex<Vec<u8>>, text: &str) -> Vec<String> {
        String::from_utf8_lossy(&captured.lock().unwrap())
            .lines()
            .filter(|line| line.contains(text))
            .map(str::to_owned)
            .collect()
    }

    /// The end of a pass says what the refresh before it took and how long the
    /// pass ran.
    #[tokio::test]
    async fn a_passes_end_line_carries_refresh_and_duration() {
        let (captured, _guard) = capture_lines();
        let gate = Arc::new(PassGate::default());
        gate.open();
        let (reconciles, _ended) = gated_reconciles(&gate);
        assert!(reconciles.owe(SyncPass {
            anchor: cited_anchor(2101),
            registry_sync: 7,
            refresh_ms: 1234,
            refresh: quil_execution::RegistryRefresh {
                written_rows: true,
                rows_read: 56,
                lock_held: std::time::Duration::from_millis(7),
            },
            capture: None,
        }));
        reconciles.wait_idle().await;
        let completed = lines_with(&captured, "worker reconciliation completed");
        assert_eq!(completed.len(), 1, "{completed:?}");
        for field in [
            "INFO",
            "frame=2101",
            "registry_sync=7",
            "refresh_ms=1234",
            "refresh_mode=\"written rows\"",
            "rows_read=56",
            "lock_held_ms=7",
            "duration_ms=",
        ] {
            assert!(completed[0].contains(field), "{field}: {}", completed[0]);
        }
    }

    /// A sync meeting a running pass says so once, with how long it has run: an
    /// overrun shows before the pass ends, however long that takes.
    #[tokio::test]
    async fn a_sync_meeting_a_running_pass_warns_once() {
        let (captured, _guard) = capture_lines();
        let gate = Arc::new(PassGate::default());
        let _open = OpenOnDrop(gate.clone());
        let (reconciles, _ended) = gated_reconciles(&gate);
        assert!(reconciles.owe(sync_pass(2101)));
        assert!(came_within(PASS_STARTS_WITHIN, || gate.running() == 1).await);
        assert!(lines_with(&captured, "worker reconcile still running").is_empty());
        assert!(reconciles.owe(sync_pass(2102)));
        let overruns = lines_with(&captured, "worker reconcile still running");
        assert_eq!(overruns.len(), 1, "{overruns:?}");
        for field in [
            "WARN",
            "registry_sync=2102",
            "running_ms=",
            "scope=\"this node\"",
        ] {
            assert!(overruns[0].contains(field), "{field}: {}", overruns[0]);
        }
        gate.open();
        reconciles.wait_idle().await;
    }

    fn early_pull_clock(head: u64, view: u64) -> quil_store::RocksClockStore {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::store::ClockStore;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &GlobalFrame {
                    header: Some(GlobalFrameHeader {
                        frame_number: head,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        clock.put_global_materialized_cursor(view).unwrap();
        clock
    }

    fn early_refresh(enabled: bool) -> quil_engine::global_view_refresh::ViewRefresh {
        let refresh = quil_engine::global_view_refresh::ViewRefresh::default();
        if enabled {
            refresh.enable(quil_types::consensus::epoch_length_frames());
        }
        refresh
    }

    /// The pull runs early once the GLOBAL head binds an epoch boundary the
    /// committed view lacks; a view holding it, or a node that does not pull
    /// early (an archive), waits for the period.
    #[tokio::test(start_paused = true)]
    async fn the_prover_tree_pull_runs_early_past_an_epoch_boundary() {
        use quil_engine::global_view_refresh::{EarlyPull, Reason, ViewRefresh};
        let boundary = 1281 * quil_types::consensus::epoch_length_frames();
        let pull = |clock: quil_store::RocksClockStore, refresh: ViewRefresh| async move {
            let mut periodic = tokio::time::interval(std::time::Duration::from_secs(300));
            periodic.tick().await;
            let mut check = tokio::time::interval(std::time::Duration::from_millis(20));
            tokio::time::timeout(
                std::time::Duration::from_millis(500),
                next_prover_tree_pull(&mut periodic, &mut check, &refresh, &clock, None),
            )
            .await
        };
        assert_eq!(
            pull(
                early_pull_clock(boundary + 1, boundary - 5),
                early_refresh(true)
            )
            .await,
            Ok(Some(EarlyPull {
                reason: Reason::EpochBoundary,
                through: boundary
            }))
        );
        assert!(
            pull(
                early_pull_clock(boundary + 1, boundary),
                early_refresh(true)
            )
            .await
            .is_err(),
            "nothing newer to pull"
        );
        assert!(
            pull(
                early_pull_clock(boundary, boundary - 5),
                early_refresh(true)
            )
            .await
            .is_err(),
            "the boundary is not bindable yet"
        );
        assert!(
            pull(
                early_pull_clock(boundary + 1, boundary - 5),
                early_refresh(false)
            )
            .await
            .is_err(),
            "an archive pulls only periodically"
        );
    }

    /// The periodic pull, due just short of a session pass a sealed session
    /// waits for, runs once the pass can be pulled; with no such session it
    /// runs at the period's end.
    #[tokio::test(start_paused = true)]
    async fn the_periodic_pull_waits_for_a_session_pass_it_would_end_just_short_of() {
        use quil_engine::global_view_refresh::{EarlyPull, Reason};
        let view = 1281 * quil_types::consensus::epoch_length_frames();
        let pass = quil_engine::global_view_refresh::next_pass(view, 0);
        let refresh = early_refresh(true);
        let clock = early_pull_clock(pass, view);
        let period = std::time::Duration::from_secs(300);
        let mut periodic = tokio::time::interval(period);
        periodic.tick().await;
        let mut check = tokio::time::interval(std::time::Duration::from_secs(5));
        assert!(refresh.request_pass(b"shard", view, 0));
        let short = tokio::time::timeout(
            period + std::time::Duration::from_secs(30),
            next_prover_tree_pull(&mut periodic, &mut check, &refresh, &clock, None),
        )
        .await;
        assert!(short.is_err(), "held for the pass: {short:?}");
        let bound = early_pull_clock(pass + 1, view);
        assert_eq!(
            next_prover_tree_pull(&mut periodic, &mut check, &refresh, &bound, None).await,
            Some(EarlyPull {
                reason: Reason::SealedSessionAwaitsSuccessor,
                through: pass
            })
        );
        refresh.forget_pass(b"shard");
        assert_eq!(
            next_prover_tree_pull(&mut periodic, &mut check, &refresh, &clock, None).await,
            None,
            "no session waits"
        );
    }

    /// An early pull restarts the period, and the periodic pull still follows.
    #[tokio::test(start_paused = true)]
    async fn the_periodic_pull_follows_an_early_one_a_full_period_later() {
        let boundary = 1281 * quil_types::consensus::epoch_length_frames();
        let refresh = early_refresh(true);
        let clock = early_pull_clock(boundary + 1, boundary - 5);
        let period = std::time::Duration::from_millis(300);
        let mut periodic = tokio::time::interval(period);
        periodic.tick().await;
        tokio::time::sleep(period * 2 / 3).await;
        let mut check = tokio::time::interval(std::time::Duration::from_millis(20));
        let early = tokio::time::timeout(
            period,
            next_prover_tree_pull(&mut periodic, &mut check, &refresh, &clock, None),
        )
        .await
        .unwrap();
        assert!(
            early.is_some(),
            "the boundary is pulled before the period ends"
        );
        let restarted = tokio::time::Instant::now();
        // It did not converge: the gap holds the next early pull, the period's comes.
        refresh.end(std::time::Instant::now());
        let periodic_pull = tokio::time::timeout(
            period * 3,
            next_prover_tree_pull(&mut periodic, &mut check, &refresh, &clock, None),
        )
        .await
        .unwrap();
        assert_eq!(periodic_pull, None);
        assert!(
            restarted.elapsed() >= period,
            "the period restarted at the early pull: {:?}",
            restarted.elapsed()
        );
    }

    /// An archive's pull loop does not wait for its period once a refused
    /// proposal's state is due, and is woken for it once.
    #[tokio::test(start_paused = true)]
    async fn a_due_refused_state_wakes_an_archives_pull_once() {
        let rig = fh_r1_tests::Rig::new();
        reconcile_hold_tests::refuse_at(
            &rig.source,
            &fork_target(7, 4).unwrap(),
            std::time::Instant::now()
                .checked_sub(quil_engine::frame_materializer::FORK_TARGET_AGE)
                .unwrap(),
        );
        let refresh = early_refresh(false);
        let clock = early_pull_clock(4, 4);
        let mut periodic = tokio::time::interval(std::time::Duration::from_secs(300));
        periodic.tick().await;
        let mut check = tokio::time::interval(std::time::Duration::from_millis(20));
        for wakes in [true, false] {
            let pull = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                next_prover_tree_pull(
                    &mut periodic,
                    &mut check,
                    &refresh,
                    &clock,
                    Some(&rig.source),
                ),
            )
            .await;
            assert_eq!(pull.is_ok(), wakes, "NOT_WOKEN_ONCE");
        }
    }

    /// Only the header that commits the pulled root pins the other phases.
    #[test]
    fn a_pull_is_pinned_to_the_auxiliary_roots_of_the_header_it_follows() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        let clock = early_pull_clock(4, 4);
        let aux = vec![vec![2; 32], vec![3; 32], vec![4; 32]];
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 50,
                prover_tree_commitment: vec![1; 32],
                prover_tree_aux_roots: aux.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };
        clock.put_global_frame(&frame, None).unwrap();
        let none: &[u8] = &[];
        let header = RegistrySyncAnchor::capture(&clock, None);
        assert_eq!(
            header.pins(),
            [&[1; 32][..], &aux[0][..], none, &aux[2][..]],
            "UNPINNED: the header commits phases 1 and 3"
        );
        // A proposal declares the state after the header's own frame, the same
        // root again where that frame changed nothing.
        for root in [9, 1] {
            let proposal = RegistrySyncAnchor::capture(&clock, fork_target(root, 50));
            assert_eq!(
                proposal.pins(),
                [&[root; 32][..], none, none, none],
                "OLDER PINS: root {root}"
            );
            assert_eq!(proposal.synced, Some(50), "OLDER FRAME: root {root}");
        }
    }

    /// A fork target: the root of `byte`s as the state of `frame`.
    fn fork_target(byte: u8, frame: u64) -> Option<ForkTarget> {
        Some(ForkTarget {
            root: vec![byte; 32],
            frame,
        })
    }

    #[test]
    fn registry_sync_anchor_survives_a_received_head_change() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::store::ClockStore;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let put = |number, root: Vec<u8>| {
            let txn = clock.new_transaction(false).unwrap();
            clock
                .put_global_clock_frame(
                    &GlobalFrame {
                        header: Some(GlobalFrameHeader {
                            frame_number: number,
                            prover_tree_commitment: root,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    txn.as_ref(),
                )
                .unwrap();
            txn.commit().unwrap();
        };
        put(424, vec![1; 32]);
        let anchor = RegistrySyncAnchor::capture(&clock, None);
        put(425, vec![2; 32]);
        assert_eq!(anchor.root, vec![1; 32]);
        assert_eq!(anchor.cursor, Some(423));
        // A fork target of that older state gives way to the newer header.
        let anchor = RegistrySyncAnchor::capture(&clock, fork_target(1, 423));
        assert_eq!(anchor.root, vec![2; 32]);
        assert_eq!(anchor.cursor, Some(424));
        assert_eq!(RegistrySyncAnchor::capture(&clock, None).cursor, Some(424));
    }

    #[test]
    fn registry_sync_fork_and_bootstrap_targets_require_a_matching_header() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::store::ClockStore;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let empty = RegistrySyncAnchor::capture(&clock, None);
        assert!(empty.root.is_empty());
        assert_eq!(empty.cursor, None);
        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &GlobalFrame {
                    header: Some(GlobalFrameHeader {
                        frame_number: 50,
                        prover_tree_commitment: vec![1; 32],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(
            RegistrySyncAnchor::capture(&clock, fork_target(2, 50)).cursor,
            None
        );
        assert_eq!(
            RegistrySyncAnchor::capture(&clock, fork_target(1, 49)).cursor,
            Some(49)
        );
        assert_eq!(
            RegistrySyncAnchor::capture(&clock, Some(Default::default())).cursor,
            Some(49)
        );
    }

    // A lagging archive's fill retried one ancient hole every 3 s, from frame
    // 257,487 up, while it fell further behind. An older hole is filled only
    // where execution needs a record in it (`execution_gap_tests`).
    #[test]
    fn the_background_scan_finds_only_holes_in_the_last_two_epochs() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let head = 10 * quil_types::consensus::epoch_length_frames();
        let window = archive_gap_window();
        for n in [1, 2, 5, head - window - 10, head - 100, head - 98, head] {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: n,
                    ..Default::default()
                }),
                requests: Vec::new(),
            };
            clock.put_global_frame(&frame, None).unwrap();
        }
        assert_eq!(
            recent_record_gaps(&clock),
            vec![
                (head - window, head - 101),
                (head - 99, head - 99),
                (head - 97, head - 1)
            ]
        );
    }

    #[test]
    fn a_stalled_execution_behind_the_canonical_head_is_detected() {
        assert!(
            execution_stalled_behind(0, 0, 390),
            "the live archive: frame 1 missing, head far ahead"
        );
        assert!(!execution_stalled_behind(10, 12, 13), "advancing");
        assert!(!execution_stalled_behind(12, 12, 12), "an idle chain");
    }

    #[test]
    fn shard_info_refreshes_just_after_each_epoch_boundary() {
        let length = quil_types::consensus::epoch_length_frames();
        assert!(shard_info_refresh_due(5, 0, false, false), "first load");
        assert!(!shard_info_refresh_due(5, 0, true, false));
        let last = 4 * length - 5;
        assert!(!shard_info_refresh_due(last + 3, last, true, false));
        // A split flips at the boundary; the refresh follows two frames on.
        assert!(!shard_info_refresh_due(4 * length + 1, last, true, false));
        assert!(shard_info_refresh_due(4 * length + 2, last, true, false));
        assert!(
            !shard_info_refresh_due(4 * length + 3, 4 * length + 2, true, false),
            "once per epoch"
        );
        assert!(
            shard_info_refresh_due(last + 60, last, true, false),
            "the cadence still applies"
        );
    }

    // A live width run: the refresh ran at 302, two frames past the
    // boundary, and the split flipped at 304. The registry showed the
    // moved allocations on the children at once; the sizes waited 28 frames.
    #[test]
    fn a_registry_ahead_of_the_sizes_brings_the_refresh_forward() {
        let length = quil_types::consensus::epoch_length_frames();
        let last = 10 * length + 2;
        assert!(!shard_info_refresh_due(last + 3, last, true, false));
        assert!(shard_info_refresh_due(last + 3, last, true, true));
        assert!(
            !shard_info_refresh_due(last + 1, last, true, true),
            "not on every tick"
        );
    }

    fn verifier() -> quil_engine::frame_validator::GlobalFrameVerifier {
        quil_engine::frame_validator::GlobalFrameVerifier::with_bls(
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            Arc::new(quil_crypto::FalconKeyConstructor),
        )
    }

    /// A frame whose proposer is NOT in the genesis-prover allowlist is
    /// rejected BEFORE any VDF/BLS work — the same first-line drop the
    /// gossip GLOBAL_FRAME handler performs. This is the archive-sourced
    /// forged-frame defense: it never reaches `put_global_frame`.
    #[test]
    fn rejects_frame_from_non_genesis_prover() {
        let mut addrs: HashSet<Vec<u8>> = HashSet::new();
        addrs.insert(vec![0xAA; 32]);
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: 42,
                prover: vec![0xBB; 32], // not in the allowlist
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        assert!(!archive_frame_is_valid(&frame, &addrs, &verifier()));
    }

    /// A headerless frame is malformed and dropped.
    #[test]
    fn rejects_frame_without_header() {
        let addrs: HashSet<Vec<u8>> = HashSet::new();
        let frame = quil_types::proto::global::GlobalFrame {
            header: None,
            requests: Vec::new(),
        };
        assert!(!archive_frame_is_valid(&frame, &addrs, &verifier()));
    }

    /// Only a frame with a certificate of its own is certified by itself:
    /// genesis, a verifying commonware certificate, or a legacy aggregate. An
    /// unsigned frame, or one with an unverifiable certificate, is not.
    #[test]
    fn a_frame_certifies_itself_only_with_its_own_certificate() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        let frame = |number: u64, signature: Option<Bls48581AggregateSignature>| GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![7; 516],
                public_key_signature_bls48581: signature,
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        let aggregate = |key: Vec<u8>, signature: Vec<u8>| Bls48581AggregateSignature {
            public_key: Some(Bls48581g2PublicKey { key_value: key }),
            signature,
            bitmask: Vec::new(),
        };
        let v = verifier();
        assert!(frame_self_certified(&frame(0, None), &v), "genesis");
        assert!(!frame_self_certified(&frame(5, None), &v), "unsigned");
        assert!(
            !frame_self_certified(&frame(5, Some(aggregate(vec![], vec![]))), &v),
            "empty signature"
        );
        assert!(
            frame_self_certified(&frame(5, Some(aggregate(vec![1; 8], vec![2; 8]))), &v),
            "legacy aggregate"
        );
        let forged = quil_cw_consensus::app_cert::wrap_cert_for_header(&[3; 64]);
        assert!(
            frame_self_certified(&frame(5, Some(aggregate(vec![], forged.clone()))), &v),
            "without a committee nothing can be checked: the earlier behavior"
        );
        let committee = verifier().with_global_committee(vec![vec![4; 897]]);
        assert!(
            !frame_self_certified(&frame(5, Some(aggregate(vec![], forged))), &committee),
            "with a committee, a commonware certificate must verify"
        );
    }

    /// From the GLOBAL sync authentication frame on, only a committee
    /// certificate certifies a frame by itself; below it a legacy aggregate
    /// still does, as before.
    #[test]
    fn a_legacy_aggregate_certifies_a_frame_only_below_the_sync_authentication_frame() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        use quil_types::proto::keys::{Bls48581AggregateSignature, Bls48581g2PublicKey};
        let frame = |number: u64| GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![7; 516],
                public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                    public_key: Some(Bls48581g2PublicKey {
                        key_value: vec![1; 8],
                    }),
                    signature: vec![2; 8],
                    bitmask: Vec::new(),
                }),
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        let v = verifier().with_global_committee(vec![vec![4; 897]]);
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(Some(10));
        let below = frame_self_certified(&frame(9), &v);
        let from = frame_self_certified(&frame(10), &v);
        let genesis = frame_self_certified(&frame(0), &v);
        quil_types::consensus::set_global_sync_authentication_frame_for_thread(None);
        assert!(below, "the earlier behaviour below the activation");
        assert!(!from, "a key the frame carries certifies nothing");
        assert!(genesis, "genesis carries no certificate");
    }

    /// A record hole is filled only with the chain the canonical record above
    /// it links down to. A valid frame at the same height from another view
    /// (as a nullified proposal would be) is refused, and nothing is accepted
    /// before the record above it exists.
    /// A regular retries a hole a bounded number of passes, then leaves it to
    /// retention; a hole that falls below its window is forgotten.
    #[test]
    fn a_regular_retries_a_hole_a_few_passes_then_leaves_it() {
        let mut attempts = std::collections::BTreeMap::new();
        for _ in 0..REGULAR_GAP_ATTEMPTS {
            assert_eq!(
                regular_gaps_to_fill(vec![(10, 10), (20, 21)], &mut attempts, 0),
                vec![(10, 10), (20, 21)]
            );
        }
        assert!(regular_gaps_to_fill(vec![(10, 10), (20, 21)], &mut attempts, 0).is_empty());
        assert_eq!(
            regular_gaps_to_fill(vec![(10, 10), (30, 30)], &mut attempts, 0),
            vec![(30, 30)],
            "a new hole is taken at once"
        );
        regular_gaps_to_fill(vec![], &mut attempts, 15);
        assert!(
            !attempts.contains_key(&(10, 10)),
            "a hole below the window is forgotten"
        );
        assert!(attempts.contains_key(&(20, 21)));
    }

    #[test]
    fn a_record_hole_takes_only_the_frames_the_canonical_chain_links_to() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        let frame = |number: u64, output: u8, parent: &GlobalFrame| GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![output; 516],
                parent_selector: quil_crypto::poseidon::hash_bytes_to_32(
                    &parent.header.as_ref().unwrap().output,
                )
                .unwrap()
                .to_vec(),
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        let base = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 1,
                output: vec![1; 516],
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        let two = frame(2, 2, &base);
        let three = frame(3, 3, &two);
        let four = frame(4, 4, &three);
        let sibling = frame(3, 9, &two);
        clock.put_global_frame(&base, None).unwrap();
        clock.put_global_frame(&four, None).unwrap();
        let valid: quil_rpc::frame_sync::FrameValidator = Arc::new(|_| true);

        assert_eq!(
            canonical_hole_frame(&clock, 2, &two, &valid),
            Err("no canonical record above it")
        );
        assert_eq!(
            canonical_hole_frame(&clock, 3, &sibling, &valid),
            Err("not the parent of the canonical record above it")
        );
        assert_eq!(
            canonical_hole_frame(&clock, 2, &three, &valid),
            Err("frame is for another height")
        );
        let invalid: quil_rpc::frame_sync::FrameValidator = Arc::new(|_| false);
        assert_eq!(
            canonical_hole_frame(&clock, 3, &three, &invalid),
            Err("frame failed validation")
        );
        assert_eq!(canonical_hole_frame(&clock, 3, &three, &valid), Ok(()));
        clock.put_global_frame(&three, None).unwrap();
        assert_eq!(canonical_hole_frame(&clock, 2, &two, &valid), Ok(()));
    }
}

/// Execute a canonical GLOBAL record atomically, retrying a failed attempt up
/// to `attempts` times: most failures are commit conflicts with concurrent
/// writers (application ingest, the poller). `attempts` comes from
/// [`quil_engine::global_catch_up::CatchUp::atomic_attempts`]: three near
/// the head, none during a catch-up, where those writers made nearly every
/// attempt fail; three for a frame that failed for a record
/// ([`quil_engine::frame_materializer::FrameMaterializer::attempts_atomically_first`]).
/// `None`: none was made.
fn canonical_atomic_attempts(
    m: &quil_engine::frame_materializer::FrameMaterializer,
    frame: &quil_types::proto::global::GlobalFrame,
    attempts: u32,
) -> Option<quil_engine::frame_materializer::CanonicalAttempt> {
    let limits = quil_engine::frame_materializer::GlobalParentLimits::default().finalized_branch();
    let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
    let attempts = if m.attempts_atomically_first(number) {
        attempts.max(quil_engine::global_catch_up::AT_HEAD_ATOMIC_ATTEMPTS)
    } else {
        attempts
    };
    quil_engine::global_catch_up::attempt_atomically(attempts, || {
        m.materialize_canonical_atomically(frame, limits)
    })
}

/// Atomic GLOBAL finalization is on unless `QUIL_GLOBAL_ATOMIC_FINALIZATION`
/// is `0`, `false` or `off`.
fn atomic_global_finalization_enabled() -> bool {
    !matches!(
        std::env::var("QUIL_GLOBAL_ATOMIC_FINALIZATION")
            .map(|value| value.trim().to_ascii_lowercase())
            .as_deref(),
        Ok("0" | "false" | "off")
    )
}

#[cfg(test)]
mod gap_backfill_tests {
    use super::*;
    use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
    use quil_types::store::ClockStore as _;

    /// Chunks cover the gap exactly, none exceeds the bound, and they descend
    /// — each chunk's anchor is the record the chunk above it just filled.
    #[test]
    fn chunks_descend_and_cover_the_gap_exactly() {
        let chunks = backfill_chunks(1, 3 * MAX_BACKFILL_CHUNK);
        assert_eq!(chunks.len(), 3);
        assert!(
            chunks.windows(2).all(|w| w[0].0 > w[1].1),
            "must descend: {chunks:?}"
        );
        assert!(
            chunks
                .iter()
                .all(|(lo, hi)| hi - lo + 1 <= MAX_BACKFILL_CHUNK),
            "no chunk may exceed the bound: {chunks:?}",
        );
        assert_eq!(
            chunks.first().unwrap().1,
            3 * MAX_BACKFILL_CHUNK,
            "starts at the top"
        );
        assert_eq!(chunks.last().unwrap().0, 1, "bottoms out at the gap floor");
        // Contiguous with no overlap.
        assert!(
            chunks.windows(2).all(|w| w[0].0 == w[1].1 + 1),
            "contiguous: {chunks:?}"
        );
    }

    /// A gap smaller than the bound is one chunk; an empty gap is none.
    #[test]
    fn small_and_empty_gaps() {
        assert_eq!(backfill_chunks(7, 9), vec![(7, 9)]);
        assert_eq!(backfill_chunks(5, 5), vec![(5, 5)]);
        assert_eq!(backfill_chunks(9, 8), Vec::new());
    }

    /// MAINNET's floor is the 2.1.0 flag day, not genesis.
    ///
    /// Frames at or below `GLOBAL_FLAG_DAY_LAST_LEGACY_FRAME` were produced by
    /// pre-migration provers, so step 1 of `archive_frame_is_valid` — the
    /// genesis-prover allowlist — drops every one of them. They are canonical and
    /// archives serve them; this node fetches and then discards them, which is
    /// indistinguishable from "no peer had it" in the unresolved count.
    ///
    /// Reported against #620 from a wiped non-archive: the descent walked down to
    /// 669975 and stalled there permanently, and the range read as an archive-side
    /// gap. The heights below are quoted from that report — all served by
    /// quilscan, none fillable here.
    #[test]
    fn the_mainnet_floor_excludes_the_legacy_range_below_the_flag_day() {
        let floor = gap_backfill_floor(0);
        assert_eq!(floor, quil_crypto::GLOBAL_FLAG_DAY_LAST_LEGACY_FRAME + 1);
        assert!(
            floor > quil_engine::genesis::expected_genesis_frame_number(0),
            "the flag day sits above mainnet genesis, so it is the binding floor",
        );
        for n in [669464u64, 669500, 669700, 669900, 669975] {
            assert!(n < floor, "frame {n} is pre-flag-day and must be excluded");
        }
        assert!(
            669976 >= floor,
            "the first 2.1.0 frame must stay fillable — the floor must not overshoot",
        );
    }

    /// Other networks never rewound, so they must not inherit the mainnet
    /// constant — it sits above every frame they have, and a testnet that
    /// adopted it would floor its backfill out of existence.
    #[test]
    fn only_mainnet_carries_the_flag_day_floor() {
        for network in [1u32, 2, 7] {
            assert_eq!(
                gap_backfill_floor(network),
                quil_engine::genesis::expected_genesis_frame_number(network),
                "network {network} has no flag day",
            );
        }
    }

    /// Clamp before cap. A depth cap deeper than the distance from the gap top
    /// down to the floor must not reach past it.
    #[test]
    fn the_depth_cap_cannot_reach_below_the_floor() {
        assert_eq!(clamped_backfill_range(5, 10, 1, Some(0)), None);
        assert_eq!(clamped_backfill_range(10, 5, 1, None), None);
        // Cap of 1000 from a top of 1010 would reach 11; the floor holds at 1000.
        assert_eq!(
            clamped_backfill_range(5, 1010, 1000, Some(1000)),
            Some((1000, 1010))
        );
        // Cap bites inside the permitted range.
        assert_eq!(
            clamped_backfill_range(5, 1010, 1000, Some(4)),
            Some((1007, 1010))
        );
        // Entirely below the floor.
        assert_eq!(clamped_backfill_range(5, 999, 1000, None), None);
        // Straddling: only the part at/above the floor survives.
        assert_eq!(
            clamped_backfill_range(5, 1000, 1000, None),
            Some((1000, 1000))
        );
    }

    /// The headline number must report what the pass INTENDS, not the raw hole.
    ///
    /// These are the exact gaps a wiped mainnet non-archive reported under #620.
    /// `missing_frames` logged 669,974 and did not move, which read as a stall;
    /// in fact 244,199 of it is the fictional sub-genesis range and the other
    /// 425,775 is the legacy range below the flag day. The true objective is
    /// zero — there is nothing on this node left to fetch.
    #[test]
    fn the_headline_count_reports_intent_not_the_raw_hole() {
        let gaps = vec![(1u64, 244_199u64), (244_201, 669_975)];
        assert_eq!(
            gaps.iter().map(|(lo, hi)| hi - lo + 1).sum::<u64>(),
            669_974,
            "precondition: this is the number that was read as a stall",
        );
        let depth = Some(3 * 720u64); // non-archive cap: 3 epochs
        assert_eq!(
            intended_backfill_count(&gaps, gap_backfill_floor(0), depth),
            0,
            "every reported hole is below the mainnet floor",
        );
        // A hole ABOVE the flag day is still counted, and still depth-bounded.
        let live = vec![(669_976u64, 698_605u64)];
        assert_eq!(
            intended_backfill_count(&live, gap_backfill_floor(0), depth),
            2160
        );
        assert_eq!(
            intended_backfill_count(&live, gap_backfill_floor(0), None),
            28_630
        );
    }

    fn test_store() -> Arc<quil_store::RocksClockStore> {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        Arc::new(quil_store::RocksClockStore::new(db.inner()))
    }

    /// A frame chain in which every frame's `parent_selector` is its parent's
    /// candidate identity, `Poseidon(parent.output)` — the same derivation
    /// `put_global_clock_frame_candidate` keys on, which is what lets the
    /// backfill walk the chain downward with no peer.
    fn chain(len: u64) -> Vec<GlobalFrame> {
        let output = |n: u64| {
            let mut o = vec![0u8; 516];
            o[..8].copy_from_slice(&n.to_be_bytes());
            o
        };
        (1..=len)
            .map(|n| GlobalFrame {
                header: Some(GlobalFrameHeader {
                    frame_number: n,
                    output: output(n),
                    parent_selector: if n == 1 {
                        vec![0u8; 32]
                    } else {
                        quil_crypto::poseidon::hash_bytes_to_32(&output(n - 1))
                            .unwrap()
                            .to_vec()
                    },
                    prover: vec![0u8; 32],
                    ..Default::default()
                }),
                requests: Vec::new(),
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejected_link_blocks_descent_and_is_retried_once_across_the_window() {
        let store = test_store();
        let frames = chain(4);
        let head = 3 + archive_gap_window();
        store.put_global_frame(&frames[0], None).unwrap();
        store.put_global_frame(&frames[3], None).unwrap();
        store.put_global_materialized_cursor(1).unwrap();
        let txn = store.new_transaction(false).unwrap();
        for frame in &frames[1..3] {
            store
                .put_global_clock_frame_candidate(frame, txn.as_ref())
                .unwrap();
        }
        let mut tip = frames[3].clone();
        tip.header.as_mut().unwrap().frame_number = head;
        store.put_global_frame(&tip, Some(txn.as_ref())).unwrap();
        txn.commit().unwrap();

        // 2 is outside the window and 3 inside. A failure at 3 must
        // neither promote 2 nor be retried immediately by the recent scan.
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(RUNTIME_GAP_CHECK));
        let mut unserved = None;
        let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = checks.clone();
        let reject: quil_rpc::frame_sync::FrameValidator = Arc::new(move |f| {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            f.header.as_ref().unwrap().frame_number != 3
        });
        for validate in [reject, Arc::new(|_: &GlobalFrame| true)] {
            gap_backfill_pass(
                pool.clone(),
                store.clone(),
                validate,
                vec![0; 32],
                1,
                tokio_util::sync::CancellationToken::new(),
                &mut unserved,
            )
            .await;
            assert!(store.get_global_frame(2).is_err());
            assert!(store.get_global_frame(3).is_err());
            assert_eq!(unserved.as_ref().unwrap().frame, 3);
        }
        assert_eq!(checks.load(std::sync::atomic::Ordering::Relaxed), 1);

        tokio::time::advance(2 * RUNTIME_GAP_CHECK).await;
        gap_backfill_pass(
            pool,
            store.clone(),
            Arc::new(|_| true),
            vec![0; 32],
            1,
            tokio_util::sync::CancellationToken::new(),
            &mut unserved,
        )
        .await;
        assert_eq!(store.get_global_frame(2).unwrap(), frames[1]);
        assert_eq!(store.get_global_frame(3).unwrap(), frames[2]);
        assert_eq!(store.get_latest_frame_number(), Some(head));
        assert_eq!(store.get_global_materialized_cursor(), Some(1));
        assert!(unserved.is_none());
    }

    #[tokio::test]
    async fn a_canonical_fallback_with_the_wrong_identity_cannot_anchor_a_candidate() {
        let store = test_store();
        let frames = chain(4);
        store.put_global_frame(&frames[3], None).unwrap();
        // A competing copy arrived at 3 after the gap was scanned. The
        // candidate lookup falls back to that canonical record.
        let mut sibling = frames[2].clone();
        sibling.header.as_mut().unwrap().output = vec![9; 516];
        store.put_global_frame(&sibling, None).unwrap();
        let txn = store.new_transaction(false).unwrap();
        store
            .put_global_clock_frame_candidate(&frames[1], txn.as_ref())
            .unwrap();
        txn.commit().unwrap();

        backfill_record_gaps(
            Arc::new(quil_rpc::ArchiveEndpointPool::new(RUNTIME_GAP_CHECK)),
            store.clone(),
            Arc::new(|_| true),
            vec![0; 32],
            tokio_util::sync::CancellationToken::new(),
            vec![(2, 3)],
            1,
        )
        .await;
        assert!(store.get_global_frame(2).is_err());
        assert_eq!(store.get_global_frame(3).unwrap(), sibling);
    }

    /// The post-state-jump shape: a record at the jump target with NOTHING
    /// beneath it, and the missing heights sitting locally as consensus
    /// candidates. The gap scan must see that floor hole and the backfill must
    /// promote the candidates into records.
    ///
    /// Before the scan reported the floor gap this could not work at any layer
    /// above it: the driver was handed an empty gap list, logged "no gaps" and
    /// returned, so frames 1..=7 stayed absent forever. Nothing else revisits
    /// heights below the store's floor — the poller's forward-fill only climbs
    /// from its cursor.
    ///
    /// Runs with an EMPTY endpoint pool on purpose: this asserts the local
    /// ancestor-chain half, which needs no network at all.
    #[tokio::test]
    async fn floor_hole_is_filled_from_local_candidates() {
        let store = test_store();
        let frames = chain(10);
        let txn = store.new_transaction(false).unwrap();
        // Records: only the top three. Candidates: everything below them.
        for f in &frames[7..] {
            store.put_global_frame(f, None).unwrap();
        }
        for f in &frames[..7] {
            store
                .put_global_clock_frame_candidate(f, txn.as_ref())
                .unwrap();
        }
        txn.commit().unwrap();

        assert_eq!(
            store.find_global_frame_record_gaps(),
            vec![(1, 7)],
            "precondition: the store's floor is frame 8, so 1..=7 is a floor gap",
        );

        backfill_record_gaps(
            Arc::new(quil_rpc::ArchiveEndpointPool::new(
                std::time::Duration::from_secs(60),
            )),
            store.clone(),
            Arc::new(|_: &GlobalFrame| true),
            vec![0u8; 32],
            tokio_util::sync::CancellationToken::new(),
            store.find_global_frame_record_gaps(),
            1,
        )
        .await;

        for n in 1..=10u64 {
            assert!(
                store.get_global_frame(n).is_ok(),
                "frame {n} should have been promoted to a record",
            );
        }
        assert_eq!(
            store.find_global_frame_record_gaps(),
            Vec::new(),
            "the store must be contiguous from the lowest backfillable height",
        );
    }

    /// A gap wider than one chunk is descended across several, each anchored
    /// on the record the chunk above it just promoted. Nothing else in the
    /// suite exercises that handoff — a single-chunk fixture would pass even
    /// if the chunks were emitted in ascending order, which leaves every chunk
    /// but the top one with no anchor to walk down from.
    #[tokio::test]
    async fn descent_spans_multiple_chunks() {
        let top = MAX_BACKFILL_CHUNK + 88;
        let store = test_store();
        let frames = chain(top);
        let txn = store.new_transaction(false).unwrap();
        store
            .put_global_frame(frames.last().unwrap(), None)
            .unwrap();
        for f in &frames[..frames.len() - 1] {
            store
                .put_global_clock_frame_candidate(f, txn.as_ref())
                .unwrap();
        }
        txn.commit().unwrap();

        assert_eq!(store.find_global_frame_record_gaps(), vec![(1, top - 1)]);
        assert!(
            backfill_chunks(1, top - 1).len() > 1,
            "fixture must span >1 chunk"
        );

        backfill_record_gaps(
            Arc::new(quil_rpc::ArchiveEndpointPool::new(
                std::time::Duration::from_secs(60),
            )),
            store.clone(),
            Arc::new(|_: &GlobalFrame| true),
            vec![0u8; 32],
            tokio_util::sync::CancellationToken::new(),
            store.find_global_frame_record_gaps(),
            1,
        )
        .await;

        assert_eq!(
            store.find_global_frame_record_gaps(),
            Vec::new(),
            "every chunk must have been filled, not just the first",
        );
    }

    /// `filled == 0` is ambiguous on its own, which is why the descent's stop
    /// rule reads `unresolved` too. A range that is ALREADY complete — the
    /// shape whenever the poller closes a hole between the gap scan and the
    /// backfill reaching it — fills nothing and leaves nothing unresolved.
    #[tokio::test]
    async fn an_already_complete_range_reports_nothing_unresolved() {
        let store = test_store();
        for f in &chain(10) {
            store.put_global_frame(f, None).unwrap();
        }

        let outcome = run_record_only_backfill(
            Arc::new(quil_rpc::ArchiveEndpointPool::new(
                std::time::Duration::from_secs(60),
            )),
            store.clone(),
            Arc::new(|_: &GlobalFrame| true),
            None,
            vec![0u8; 32],
            3,
            5,
            tokio_util::sync::CancellationToken::new(),
        )
        .await;

        assert_eq!(
            outcome,
            BackfillOutcome {
                filled: 0,
                unresolved: 0
            }
        );
    }

    /// Contrast: a range nobody can serve — no local candidates, no endpoints —
    /// fills nothing and reports every height unresolved. This is the pair that
    /// stops the descent.
    #[tokio::test]
    async fn an_unservable_range_reports_its_heights_unresolved() {
        let store = test_store();
        let frames = chain(10);
        store.put_global_frame(&frames[9], None).unwrap();

        let outcome = run_record_only_backfill(
            Arc::new(quil_rpc::ArchiveEndpointPool::new(
                std::time::Duration::from_secs(60),
            )),
            store.clone(),
            Arc::new(|_: &GlobalFrame| true),
            None,
            vec![0u8; 32],
            3,
            5,
            tokio_util::sync::CancellationToken::new(),
        )
        .await;

        assert_eq!(
            outcome,
            BackfillOutcome {
                filled: 0,
                unresolved: 3
            }
        );
    }

    /// A regular scans only its recent window before descending. The gap
    /// shape here is the one a real node actually has — an INTERNAL hole
    /// between the genesis record and a block of recently-gossiped frames —
    /// not a floor gap, which cannot occur once genesis is a record.
    ///
    /// Measured from the gap's TOP: the heights a node needs soonest are the
    /// ones just under the records it already holds. Capping from the bottom
    /// instead would fetch the oldest, least useful end of the range.
    #[tokio::test]
    async fn descent_is_bounded_by_max_depth_measured_from_the_gap_top() {
        let store = test_store();
        let frames = chain(12);
        let txn = store.new_transaction(false).unwrap();
        // Genesis-like record at 1, a block at 10..=12, hole at 2..=9.
        store.put_global_frame(&frames[0], None).unwrap();
        for f in &frames[9..] {
            store.put_global_frame(f, None).unwrap();
        }
        for f in &frames[1..9] {
            store
                .put_global_clock_frame_candidate(f, txn.as_ref())
                .unwrap();
        }
        txn.commit().unwrap();
        assert_eq!(store.find_global_frame_record_gaps(), vec![(2, 9)]);

        backfill_record_gaps(
            Arc::new(quil_rpc::ArchiveEndpointPool::new(
                std::time::Duration::from_secs(60),
            )),
            store.clone(),
            Arc::new(|_: &GlobalFrame| true),
            vec![0u8; 32],
            tokio_util::sync::CancellationToken::new(),
            store.find_global_frame_record_gaps_from(7),
            1,
        )
        .await;

        for n in 7..=9u64 {
            assert!(
                store.get_global_frame(n).is_ok(),
                "frame {n} is inside the window"
            );
        }
        for n in 2..=6u64 {
            assert!(
                store.get_global_frame(n).is_err(),
                "frame {n} is below the window and must be left alone",
            );
        }
    }

    /// The range the scan reports beneath the store's floor is FICTIONAL on a
    /// bootstrapped node: `bootstrap_genesis` writes the genesis record, so
    /// `earliest` IS genesis and everything under it is a height that never
    /// existed — 244,199 of them on mainnet.
    ///
    /// Even if candidates exist below the configured floor, leave them alone.
    #[tokio::test]
    async fn the_fictional_range_below_genesis_is_never_fetched() {
        let genesis = 500u64;
        let store = test_store();
        let frames = chain(genesis + 2);
        for f in &frames[(genesis - 1) as usize..] {
            store.put_global_frame(f, None).unwrap();
        }
        let txn = store.new_transaction(false).unwrap();
        for f in &frames[..(genesis - 1) as usize] {
            store
                .put_global_clock_frame_candidate(f, txn.as_ref())
                .unwrap();
        }
        txn.commit().unwrap();
        assert_eq!(
            store.find_global_frame_record_gaps(),
            vec![(1, genesis - 1)],
            "precondition: the scan reports the fictional sub-genesis range",
        );

        backfill_record_gaps(
            Arc::new(quil_rpc::ArchiveEndpointPool::new(
                std::time::Duration::from_secs(60),
            )),
            store.clone(),
            Arc::new(|_: &GlobalFrame| true),
            vec![0u8; 32],
            tokio_util::sync::CancellationToken::new(),
            store.find_global_frame_record_gaps(),
            genesis,
        )
        .await;

        assert!(store.get_global_frame(genesis - 1).is_err());
        assert_eq!(
            store.find_global_frame_record_gaps(),
            vec![(1, genesis - 1)]
        );
    }

    #[tokio::test]
    async fn a_later_pass_retries_an_unresolved_gap() {
        let store = test_store();
        let frames = chain(6);
        store.put_global_frame(&frames[5], None).unwrap();
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
            std::time::Duration::from_secs(60),
        ));
        let validate: quil_rpc::frame_sync::FrameValidator = Arc::new(|_: &GlobalFrame| true);
        backfill_record_gaps(
            pool.clone(),
            store.clone(),
            validate.clone(),
            vec![0; 32],
            tokio_util::sync::CancellationToken::new(),
            store.find_global_frame_record_gaps(),
            1,
        )
        .await;
        assert!(store.get_global_frame(5).is_err());
        let txn = store.new_transaction(false).unwrap();
        for f in &frames[..5] {
            store
                .put_global_clock_frame_candidate(f, txn.as_ref())
                .unwrap();
        }
        txn.commit().unwrap();
        backfill_record_gaps(
            pool,
            store.clone(),
            validate,
            vec![0; 32],
            tokio_util::sync::CancellationToken::new(),
            store.find_global_frame_record_gaps(),
            1,
        )
        .await;
        assert!(store.find_global_frame_record_gaps().is_empty());
    }
}

#[cfg(test)]
mod global_activation_tests {
    use super::{await_global_allocation, global_prover_once_loaded};
    use quil_execution::global_intrinsic::materialize::{
        allocation_address, create_allocation_vertex_tree, create_prover_vertex_tree,
        prover_address_from_pubkey,
    };
    use quil_execution::prover_registry::vertex_tree_to_blob;
    use quil_execution::SharedProverRegistry;
    use quil_store::RocksHypergraphStore;
    use quil_types::store::{HypergraphStore, ShardKey};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    /// A store holding one prover with one allocation on `filter`, and that
    /// prover's address.
    fn store_with_allocation(
        filter: &[u8],
    ) -> (tempfile::TempDir, Arc<RocksHypergraphStore>, [u8; 32]) {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = quil_store::RocksDb::open(tmp.path()).unwrap();
        let store = Arc::new(RocksHypergraphStore::new(Arc::new(db).inner()));
        let public_key = vec![0xA5u8; 585];
        let prover = prover_address_from_pubkey(&public_key).unwrap();
        let shard = ShardKey {
            l1: [0; 3],
            l2: [0xFF; 32],
        };
        let txn =
            <RocksHypergraphStore as HypergraphStore>::new_transaction(&store, false).unwrap();
        for (address, tree) in [
            (prover, create_prover_vertex_tree(&public_key, 0).unwrap()),
            (
                allocation_address(&public_key, filter).unwrap(),
                create_allocation_vertex_tree(&prover, filter, 1).unwrap(),
            ),
        ] {
            let mut key = quil_execution::domains::GLOBAL.to_vec();
            key.extend_from_slice(&address);
            <RocksHypergraphStore as HypergraphStore>::save_vertex_underlying(
                &store,
                txn.as_ref(),
                "vertex",
                "adds",
                &shard,
                &key,
                &vertex_tree_to_blob(&tree),
            )
            .unwrap();
        }
        txn.commit().unwrap();
        (tmp, store, prover)
    }

    /// Fill `registry` from `store` after `delay`, as the startup load does
    /// in the background.
    fn load_later(
        registry: &Arc<SharedProverRegistry>,
        store: &Arc<RocksHypergraphStore>,
        delay: Duration,
    ) -> tokio::task::JoinHandle<quil_types::error::Result<()>> {
        let (registry, store) = (registry.clone(), store.clone());
        tokio::task::spawn_blocking(move || {
            std::thread::sleep(delay);
            registry.refresh_from_store(store.as_ref())
        })
    }

    /// Two mainnet archives decided before their registry had loaded,
    /// found it empty and never ran GLOBAL consensus (2026-10-24).
    #[tokio::test]
    async fn activation_waits_for_a_registry_load_that_ends_after_the_check() {
        let (_tmp, store, prover) = store_with_allocation(&[]);
        let registry = Arc::new(SharedProverRegistry::new());
        let loader = load_later(&registry, &store, Duration::from_millis(300));
        let decided = tokio::time::timeout(
            Duration::from_secs(30),
            global_prover_once_loaded(&registry, &prover, &CancellationToken::new()),
        )
        .await
        .expect("decides once the registry has loaded");
        loader.await.unwrap().unwrap();
        assert_eq!(
            decided,
            Some(true),
            "a GLOBAL prover activates GLOBAL consensus"
        );
    }

    #[tokio::test]
    async fn an_app_shard_prover_is_not_a_global_prover() {
        let (_tmp, store, prover) = store_with_allocation(&[0xAB; 32]);
        let registry = SharedProverRegistry::new();
        registry.refresh_from_store(store.as_ref()).unwrap();
        assert_eq!(
            global_prover_once_loaded(&registry, &prover, &CancellationToken::new()).await,
            Some(false),
        );
    }

    #[tokio::test]
    async fn a_shutdown_ends_the_wait_without_a_decision() {
        let registry = SharedProverRegistry::new();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert_eq!(
            global_prover_once_loaded(&registry, &[7; 32], &cancel).await,
            None
        );
    }

    #[tokio::test]
    async fn a_later_global_allocation_is_noticed() {
        let (_tmp, store, prover) = store_with_allocation(&[]);
        let registry = Arc::new(SharedProverRegistry::new());
        let cancel = CancellationToken::new();
        let loader = load_later(&registry, &store, Duration::from_millis(100));
        let noticed = tokio::time::timeout(
            Duration::from_secs(30),
            await_global_allocation(&registry, &prover, &cancel, Duration::from_millis(20)),
        )
        .await
        .expect("noticed within the timeout");
        loader.await.unwrap().unwrap();
        assert!(noticed);
        cancel.cancel();
        let other = SharedProverRegistry::new();
        assert!(
            !await_global_allocation(&other, &prover, &cancel, Duration::from_millis(20)).await
        );
    }
}

#[cfg(test)]
mod publish_tests {
    /// The four arms that publish a finalized GLOBAL frame, each with the
    /// parts it must release and what a test says when it drops them: the
    /// recovery of a frame held at its epoch boundary pass, the atomic step,
    /// the canonical attempt and the in-place materialization.
    const ARMS: [(&str, &str, &str); 4] = [
        (
            "HeldBoundary::Recovered(held) => {",
            "seat_parts: &held.seat_parts,",
            "ARCHIVE-PUBLISH-4: the recovered boundary frame published without its seat parts",
        ),
        (
            "FinalizationStep::Published { frame, result } => {",
            "seat_parts: &result.seat_parts,",
            "ARCHIVE-PUBLISH-1: the atomic step published without its seat parts",
        ),
        (
            "Some(CanonicalAttempt::Published(result)) => {",
            "seat_parts: &result.seat_parts,",
            "ARCHIVE-PUBLISH-2: the canonical attempt published without its seat parts",
        ),
        (
            "match m.materialize(&frame) {",
            "seat_parts: &result.seat_parts,",
            "ARCHIVE-PUBLISH-3: the in-place execution published without its seat parts",
        ),
    ];

    /// Each arm that publishes a GLOBAL frame tells the mempool the seat
    /// parts the frame applied, so their proofs leave it on every path;
    /// the arms are driven only by the live sync loop, so this reads them.
    #[test]
    fn every_publishing_arm_releases_the_seat_parts_it_applied() {
        let source = include_str!("archive_sync_global_materializer.rs");
        let code = &source[..source.find("\nmod tests;").unwrap()];
        let beside = include_str!("archive_sync.rs");
        let beside = &beside[..beside.find("\nmod fh_r1_tests;").unwrap()];
        assert_eq!(
            [code, beside].map(|code| code.matches("mc.learn_published(").count()),
            [ARMS.len(), 0],
            "ARCHIVE-PUBLISH: a publishing arm was added or removed"
        );
        for (arm, parts, dropped) in ARMS {
            let start = code.find(arm).unwrap();
            let end = start + code[start..].find("cf.rank_epoch()").unwrap();
            let region = &code[start..end];
            assert!(
                region.contains("mc.learn_published(") && region.contains(parts),
                "{dropped}"
            );
        }
    }

    /// `steps` in the order `code` has them.
    fn in_order(code: &str, steps: &[&str], broken: &str) {
        let mut at = 0;
        for step in steps {
            let found = code[at..].find(step);
            at += found.unwrap_or_else(|| panic!("{broken}: {step} is not in its place"));
        }
    }

    /// The startup replay asks for a frame's verdicts before it executes the
    /// frame, which in a catch-up would check a proof without one inline,
    /// under the frame lock. The live worker's order has a run of its own
    /// (`a_catch_up_checks_a_proof_outside_the_frame_lock`).
    #[test]
    fn a_replayed_frames_verdicts_are_asked_for_before_it_executes() {
        let code = include_str!("archive_sync.rs");
        let code = &code[..code.find("\nmod fh_r1_tests;").unwrap()];
        let steps = [
            "ingest(&frame)",
            "if m.awaits_finalized_proofs(&frame) {",
            "canonical_atomic_attempts(",
            "Some(CanonicalAttempt::Unverified) =>",
            "m.materialize(&frame)",
        ];
        let startup = &code[code.find("if m.retry_owed_layouts()").unwrap()..];
        in_order(startup, &steps, "STARTUP CHECKS IN EXECUTION");
    }
}

#[cfg(test)]
mod sequenced_parts_tests {
    use super::*;

    /// The application-frames line names the parts of the commit step and
    /// the link check, and what no part names.
    #[test]
    fn the_application_frames_line_names_every_step() {
        let ms = std::time::Duration::from_millis;
        let steps = quil_engine::archive_ingest::MaterializeStepSum {
            frames: 150,
            empty: 140,
            total: ms(200),
            preverify: ms(1),
            pricing: ms(2),
            process: ms(3),
            commit: ms(170),
            fold: ms(20),
            report: ms(30),
            report_reads: 450,
            link_check: ms(10),
        };
        let commits = quil_hypergraph::CommitTiming {
            write: ms(110),
            ..Default::default()
        };
        let capture = crate::util::log_capture::Capture::default();
        {
            let _guard = capture.install();
            log_sequenced_parts(5, 150, [ms(1); 4], &steps, &commits);
        }
        let lines = capture.lines_with("application frames sequenced");
        assert_eq!(lines.len(), 1, "one line: {lines:?}");
        for field in [
            "app_fold_ms=20 ",
            "app_report_ms=30 ",
            "app_report_reads=450 ",
            "app_link_check_ms=10 ",
            "app_unnamed_ms=24 ",
        ] {
            assert!(
                lines[0].contains(field),
                "frames_line_field: no {field} in {}",
                lines[0]
            );
        }
    }
}
