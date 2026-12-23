//! Background cleanup of a node store's clock records and pinned snapshots.
//! Each piece is on by default and is switched off by setting it to `0`:
//!
//! - `QUIL_PRUNE_STAGED_SHARD_FRAMES`: once at startup, delete staged
//!   application frames whose canonical copy is identical (stores written
//!   before a commit dropped its staged copy hold each frame twice).
//! - `QUIL_PRUNE_GLOBAL_CANDIDATES`: every `QUIL_PRUNE_INTERVAL_SECS`
//!   (default 600), delete GLOBAL candidates `QUIL_PRUNE_CANDIDATE_MARGIN`
//!   (default two epochs) or more below both the canonical head and the
//!   executed cursor, at heights holding a canonical record.
//! - `QUIL_PRUNE_GLOBAL_REQUESTS`: on a regular (non-archive) node and on
//!   every standalone worker, every `QUIL_PRUNE_INTERVAL_SECS`, delete the
//!   request bodies of global frames more than
//!   `QUIL_PRUNE_GLOBAL_REQUESTS_KEEP` (default and minimum two days of
//!   frames) below the head. Headers are kept. A pass compacts the pruned
//!   range only once table files of pruned bodies reach
//!   `RocksClockStore::REQUEST_RECLAIM_BYTES`. A worker's first pass waits
//!   an extra minute per core (repeating after an hour of cores).
//! - `QUIL_PRUNE_UNSERVED_SHARD_FRAMES`: on a regular master, every
//!   `QUIL_PRUNE_INTERVAL_SECS` (first after an hour), delete the stored
//!   frames of shards no worker or engine of the node serves whose latest
//!   frame is older than `QUIL_PRUNE_UNSERVED_SHARD_FRAMES_IDLE_SECS`
//!   (default two days, at least one), keeping each shard's latest frame.
//! - `QUIL_PRUNE_SERVED_SHARD_FRAMES` (default `delete`): in the same
//!   passes, the master's copy of the frames of shards the node serves.
//!   A frame goes only when it is more than 256 frames below the shard's
//!   latest, below the frame GLOBAL committed for the shard and stamped more
//!   than `QUIL_PRUNE_SERVED_SHARD_FRAMES_KEEP_SECS` (default and minimum two
//!   days) ago. `estimate` (or `dry`) logs what would go in each pass's
//!   summary and deletes nothing; `delete` (`1`, `on`, `true`) deletes; `0`
//!   (`off`, `false`) turns it off; any other value is refused with a
//!   warning and served frames are not pruned. Each worker store's
//!   own frames take the same window. Every store, the master's copy too,
//!   keeps a shard's frames from the lowest frame any running consensus
//!   host of it may still read (a host whose worker store could not be
//!   built reads the master's); a worker store's shard without one keeps
//!   all. A shard a host holds whole for an hour is reported by a warning,
//!   repeated every six hours while it lasts. A local network may set the
//!   keep age down to a minute and the first pass with
//!   `QUIL_PRUNE_FIRST_PASS_SECS`.
//! - `QUIL_SNAPSHOT_PINNED_MAX=<n>`: keep store snapshots only on the newest
//!   `n` (default 64, at least 16; `off` also disables it) published
//!   generations.
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use quil_forest::storage_health::DamageWatch;
use tracing::{info, warn};

/// Staged keys examined per step of the startup cleanup.
const STAGED_STEP: usize = 10_000;
/// The startup cleanup waits this long first, like the periodic pruners, so
/// a store closed soon after opening (a failed start, a test) is not scanned.
const STAGED_START_DELAY: Duration = Duration::from_secs(60);
/// Candidate headers examined per step of a candidate pass.
const CANDIDATE_STEP: usize = 5_000;
/// Never closer to the head than this, whatever is configured.
const MIN_CANDIDATE_MARGIN: u64 = 64;
/// Request bodies a regular node keeps: its gap backfill window
/// (two days of frames), which also covers the frame cache and gossip drain.
const MIN_REQUEST_KEEP: u64 = 2 * 1440;
/// Workers' first request prunes start this far apart, by core id: the first
/// pass of a store that kept every body deletes and compacts gigabytes, and a
/// host runs dozens of workers on the same disks.
const WORKER_FIRST_PRUNE_STEP: Duration = Duration::from_secs(60);
/// Core slots before the first-pass offsets repeat (an hour of steps).
const WORKER_FIRST_PRUNE_SLOTS: u32 = 60;

fn setting(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn enabled(name: &str) -> bool {
    default_on(std::env::var(name).ok().as_deref())
}

/// A default-on switch: anything but `0` leaves it on.
fn default_on(setting: Option<&str>) -> bool {
    setting.map(str::trim) != Some("0")
}

/// Apply the `QUIL_SNAPSHOT_PINNED_MAX` pin cap to `crdt`, unless it is off.
pub(crate) fn apply_snapshot_pin_limit(crdt: &quil_hypergraph::HypergraphCrdt, label: &str) {
    if let Some(limit) = quil_hypergraph::snapshot_pin_limit_from_env() {
        info!(
            store = label,
            limit, "keeping store snapshots only on the newest published generations"
        );
        crdt.set_snapshot_pinned_limit(limit);
    }
}

/// `QUIL_PRUNE_STAGED_SHARD_FRAMES` (default on): one bounded pass over the staged
/// application frames in `db`, in the background, starting after
/// [`STAGED_START_DELAY`]. It holds the store only for one step at a time and
/// stops once the store is dropped, so it never keeps the database open past
/// its owners (an open RocksDB at process exit aborts).
pub(crate) fn spawn_staged_cleanup(db: &quil_forest::CoordinatedDb, label: String) {
    if !enabled("QUIL_PRUNE_STAGED_SHARD_FRAMES") {
        return;
    }
    let db = db.downgrade();
    let spawned = std::thread::Builder::new()
        .name(format!("staged-prune-{label}"))
        .spawn(move || {
            std::thread::sleep(STAGED_START_DELAY);
            prune_staged(&db, &label)
        });
    if let Err(error) = spawned {
        warn!(%error, "staged shard frame cleanup not started");
    }
}

/// `QUIL_PRUNE_GLOBAL_CANDIDATES` (default on): prune `clock`'s GLOBAL candidates every
/// interval until the store is dropped. Only a store that executes GLOBAL
/// frames (a master) holds candidates.
pub(crate) fn spawn_candidate_pruner(clock: &Arc<quil_store::RocksClockStore>, label: String) {
    if !enabled("QUIL_PRUNE_GLOBAL_CANDIDATES") {
        return;
    }
    let clock: Weak<quil_store::RocksClockStore> = Arc::downgrade(clock);
    let margin = setting("QUIL_PRUNE_CANDIDATE_MARGIN")
        .unwrap_or(2 * quil_types::consensus::EPOCH_LENGTH_FRAMES)
        .max(MIN_CANDIDATE_MARGIN);
    let interval = Duration::from_secs(setting("QUIL_PRUNE_INTERVAL_SECS").unwrap_or(600).max(10));
    let spawned = std::thread::Builder::new()
        .name(format!("candidate-prune-{label}"))
        .spawn(move || {
            info!(store = %label, margin, "GLOBAL candidate pruning enabled");
            let mut damage = DamageWatch::new("GLOBAL candidate prune");
            loop {
                std::thread::sleep(interval);
                let Some(store) = clock.upgrade() else {
                    damage.closed(std::time::Instant::now());
                    return;
                };
                prune_candidates(&store, margin, &label, &mut damage);
            }
        });
    if let Err(error) = spawned {
        warn!(%error, "GLOBAL candidate pruning not started");
    }
}

/// When the first request prune of core `core_id`'s store runs: one interval
/// after start for the master (core 0), and a slot of
/// [`WORKER_FIRST_PRUNE_STEP`] later per worker core, so the workers of one
/// host do not all delete and compact their backlog at once.
fn first_request_prune(interval: Duration, core_id: u32) -> Duration {
    interval + WORKER_FIRST_PRUNE_STEP * (core_id % WORKER_FIRST_PRUNE_SLOTS)
}

/// `QUIL_PRUNE_GLOBAL_REQUESTS` (default on): on a node that neither executes
/// GLOBAL frames nor serves their history, prune old request bodies every
/// interval until the store is dropped. The caller decides that role.
pub(crate) fn spawn_request_pruner(clock: &Arc<quil_store::RocksClockStore>, label: String) {
    if !enabled("QUIL_PRUNE_GLOBAL_REQUESTS") {
        return;
    }
    let clock: Weak<quil_store::RocksClockStore> = Arc::downgrade(clock);
    let keep = setting("QUIL_PRUNE_GLOBAL_REQUESTS_KEEP")
        .unwrap_or(MIN_REQUEST_KEEP)
        .max(MIN_REQUEST_KEEP);
    let interval = Duration::from_secs(setting("QUIL_PRUNE_INTERVAL_SECS").unwrap_or(600).max(10));
    let first = first_request_prune(interval, 0);
    let spawned = std::thread::Builder::new()
        .name(format!("request-prune-{label}"))
        .spawn(move || {
            info!(store = %label, keep, first_pass_secs = first.as_secs(),
            "GLOBAL request body pruning enabled");
            let mut wait = first;
            let mut damage = DamageWatch::new("GLOBAL request prune");
            loop {
                std::thread::sleep(wait);
                wait = interval;
                let Some(store) = clock.upgrade() else {
                    damage.closed(std::time::Instant::now());
                    return;
                };
                let started = std::time::Instant::now();
                let outcome = store.prune_global_frame_requests(keep);
                report_request_prune(&store, outcome, started, &label, &mut damage);
            }
        });
    if let Err(error) = spawned {
        warn!(%error, "GLOBAL request pruning not started");
    }
}

/// Log, once per pass, that `pass` deleted records whose `bytes` on disk it
/// would compact away but for the damage or failure it or another cleanup
/// met ([`quil_forest::CoordinatedDb::damage_known`]).
fn report_withheld(label: &str, pass: &str, bytes: u64) {
    info!(store = %label, mib = bytes >> 20,
        "disk space not reclaimed: the {pass} deleted records but does not compact a damaged or failed store, \
         since reading a damaged block there would stop its writes; follow the `store block damaged` line");
}

/// Log what a request prune started at `started` did.
fn report_request_prune(
    store: &quil_store::RocksClockStore,
    outcome: quil_types::error::Result<quil_store::RequestPrune>,
    started: std::time::Instant,
    label: &str,
    damage: &mut DamageWatch,
) {
    let now = std::time::Instant::now();
    let pass = match outcome {
        Ok(pass) => pass,
        Err(error) => {
            if !damage.failed(Some(store.database()), &error.to_string(), now) {
                warn!(store = %label, %error, "GLOBAL request prune failed; retrying next pass");
            }
            return;
        }
    };
    // Without a boundary the pass read no head and wrote nothing; a failed
    // compaction, which logged its cause, may have met the damage again.
    if pass.retained_from.is_some() && pass.compaction_failed.is_none() {
        damage.succeeded(now);
    }
    if pass.withheld {
        report_withheld(label, "GLOBAL request prune", pass.dead_bytes);
    }
    if pass.frames > 0 {
        // `deferred`: RocksDB's own compaction reclaims the space.
        info!(store = %label, frames = pass.frames,
            retained_from = pass.retained_from, dead_mib = pass.dead_bytes >> 20,
            reclaim = if pass.compacted { "compacted" } else if pass.withheld { "withheld" }
                else if pass.compaction_failed.is_some() { "failed" } else { "deferred" },
            reclaim_at_mib = quil_store::RocksClockStore::REQUEST_RECLAIM_BYTES >> 20,
            secs = started.elapsed().as_secs(), "pruned GLOBAL request bodies");
    }
}

/// Frame keys examined per step of an unserved-shard frame pass.
const UNSERVED_STEP: usize = 10_000;
/// Frame keys one unserved-shard pass examines at most; the next pass goes on
/// from there.
const UNSERVED_PASS_MAX: u64 = 1_000_000;
/// A pass still running after this logs one overrun warning.
const UNSERVED_PASS_OVERRUN: Duration = Duration::from_secs(600);
/// The first unserved-shard pass waits this long, so the workers that serve
/// shards again after a restart are listed before any shard counts as left.
const UNSERVED_FIRST_PASS: Duration = Duration::from_secs(3600);
/// How long a shard's frames are kept after its latest frame, by default:
/// two days, the regular node's gap backfill window and four epochs, past a
/// leave's confirmation and the epoch its rewards settle in.
const UNSERVED_IDLE_DEFAULT_SECS: u64 = 2 * 86_400;
/// Never less than two epochs, whatever is configured.
const UNSERVED_IDLE_MIN_SECS: u64 = 86_400;

/// The shard filters a node serves, or `None` when it cannot tell (then no
/// frame is deleted).
pub(crate) type ServedShards = Arc<dyn Fn() -> Option<HashSet<Vec<u8>>> + Send + Sync>;

/// The filters of every worker bound to a shard (confirmed or pending) and
/// of every running application engine. `None` once either has gone (the
/// node is stopping) or the workers cannot be listed.
pub(crate) fn served_shards(
    workers: Weak<dyn quil_engine::worker::WorkerManager>,
    engines: Weak<
        parking_lot::RwLock<
            std::collections::HashMap<Vec<u8>, quil_engine::app_engine::AppEngineHandle>,
        >,
    >,
) -> ServedShards {
    Arc::new(move || {
        let listed = workers.upgrade()?.range_workers().ok()?;
        let engines = engines.upgrade()?;
        let mut served: HashSet<Vec<u8>> = listed
            .into_iter()
            .map(|worker| worker.filter)
            .filter(|filter| !filter.is_empty())
            .collect();
        served.extend(engines.read().keys().cloned());
        Some(served)
    })
}

/// `QUIL_PRUNE_UNSERVED_SHARD_FRAMES` (default on): on a regular master,
/// every `QUIL_PRUNE_INTERVAL_SECS`, delete the stored frames of shards no
/// worker or engine of this node serves and whose latest frame is older
/// than `QUIL_PRUNE_UNSERVED_SHARD_FRAMES_IDLE_SECS` (default two days, at
/// least one), keeping each shard's latest frame.
/// `QUIL_PRUNE_SERVED_SHARD_FRAMES` (default `delete`) does the same passes
/// over the served shards' frames past their window ([`served_mode`]). The
/// master's copy is read by RPC and the explorer, and by an engine whose
/// worker store could not be built (it runs on the master's stores), so no
/// frame from the lowest floor any engine pins for its shard on goes
/// ([`master_plan`]).
pub(crate) fn spawn_unserved_frame_pruner(
    clock: &Arc<quil_store::RocksClockStore>,
    served: ServedShards,
    tips: CommittedTips,
    network: u8,
    label: String,
) {
    let unserved = enabled("QUIL_PRUNE_UNSERVED_SHARD_FRAMES");
    let idle = Duration::from_secs(unserved_idle_secs(setting(
        "QUIL_PRUNE_UNSERVED_SHARD_FRAMES_IDLE_SECS",
    )));
    spawn_frame_pruner(
        clock,
        served,
        tips,
        master_plan(unserved.then_some(idle), network),
        label,
    );
}

/// What the master's frame pruner prunes: unserved shards idle for `idle`
/// when set, each served shard's window, and never a frame any engine of
/// the node holds ([`engine_hold`]).
fn master_plan(idle: Option<Duration>, network: u8) -> FramePruner {
    FramePruner {
        idle,
        first: first_frame_pass(network),
        network,
        copy: "the master's copy of shard frames",
        hold: engine_hold(),
    }
}

/// `QUIL_PRUNE_SERVED_SHARD_FRAMES` over the frames of core `core_id`'s own
/// store: the window of each shard its engine runs a consensus host for,
/// never at or above the lowest frame that host may still read
/// ([`quil_engine::frame_retention`], [`engine_hold`]) or GLOBAL has not
/// committed ([`worker_tips`]). A shard
/// without a running host keeps all its frames: this store serves no
/// history, and its engine reads only its own chain. The first pass waits a
/// slot per core after the master's, as the request prune does.
pub(crate) fn spawn_worker_frame_pruner(
    clock: &Arc<quil_store::RocksClockStore>,
    core_id: u32,
    network: u8,
    label: String,
) {
    let committed: PinTips = Arc::new(|pin| match pin.global.as_ref() {
        // A shard without GLOBAL state has no committed frame: kept.
        None => Some(Vec::new()),
        Some(global) => {
            quil_engine::app_handoff::committed_tips(global, std::slice::from_ref(&pin.filter)).ok()
        }
    });
    let (served, tips) = (worker_served(core_id), worker_tips(core_id, committed));
    spawn_frame_pruner(
        clock,
        served,
        tips,
        FramePruner {
            idle: None,
            first: first_request_prune(first_frame_pass(network), core_id),
            network,
            copy: "the worker's own shard frames",
            hold: engine_hold(),
        },
        label,
    );
}

/// The frames GLOBAL committed for a pinned shard, `None` when its
/// GLOBAL state cannot be read.
type PinTips =
    Arc<dyn Fn(&quil_engine::frame_retention::Pinned) -> Option<Vec<(Vec<u8>, u64)>> + Send + Sync>;

/// The shards core `core_id`'s engines pin; `None` (no pass) while none
/// runs a consensus host.
fn worker_served(core_id: u32) -> ServedShards {
    Arc::new(move || {
        let pinned = quil_engine::frame_retention::pinned(core_id);
        (!pinned.is_empty()).then(|| pinned.into_iter().map(|pin| pin.filter).collect())
    })
}

/// For each pinned shard of core `core_id`, the frame GLOBAL committed, as
/// its engine's GLOBAL state has it; a shard without one keeps all its
/// frames. The pin's floor is the store's own hold ([`engine_hold`]), never
/// GLOBAL's.
fn worker_tips(core_id: u32, committed: PinTips) -> CommittedTips {
    Arc::new(move |filters| {
        let mut keep = HashMap::new();
        for pin in quil_engine::frame_retention::pinned(core_id) {
            if !filters.contains(&pin.filter) {
                continue;
            }
            let tip = committed(&pin)?
                .into_iter()
                .find_map(|(filter, tip)| (filter == pin.filter).then_some(tip));
            if let Some(tip) = tip {
                keep.insert(pin.filter, tip);
            }
        }
        Some(keep)
    })
}

/// The frames the node's running consensus hosts may still read, whichever
/// store each reads: a shard's lowest pinned floor over every engine
/// ([`quil_engine::frame_retention::held_floor`]), behind the pins'
/// deletion barrier. Every frame pruner holds it: a thread worker whose
/// own store could not be built runs its engine on the master's stores.
fn engine_hold() -> LocalHold {
    LocalHold {
        floors: Arc::new(quil_engine::frame_retention::held_floor),
        barrier: Some(quil_engine::frame_retention::deletion_barrier()),
    }
}

/// A shard's lowest frame a store's own engines hold; `None` when nothing
/// holds it.
type HeldFloors = Arc<dyn Fn(&[u8]) -> Option<u64> + Send + Sync>;

/// What a store's own engines hold of their shards' frames, apart from what
/// GLOBAL committed ([`quil_store::ShardView::held_from`]).
#[derive(Clone)]
struct LocalHold {
    floors: HeldFloors,
    /// [`quil_store::ShardView::barrier`].
    barrier: Option<&'static std::sync::RwLock<()>>,
}

#[cfg(test)]
impl LocalHold {
    /// A store no engine reads: nothing held.
    fn none() -> Self {
        Self {
            floors: Arc::new(|_| None),
            barrier: None,
        }
    }
}

/// What a frame pruner thread prunes besides the served window.
struct FramePruner {
    /// [`UnservedPass::idle`].
    idle: Option<Duration>,
    /// The wait before the first pass.
    first: Duration,
    network: u8,
    /// Names the frames in its logs.
    copy: &'static str,
    hold: LocalHold,
}

/// The wait before a store's first frame pass: an hour; on a local network
/// `QUIL_PRUNE_FIRST_PASS_SECS` may set it.
fn first_frame_pass(network: u8) -> Duration {
    match setting("QUIL_PRUNE_FIRST_PASS_SECS") {
        Some(secs) if network != 0 => Duration::from_secs(secs),
        _ => UNSERVED_FIRST_PASS,
    }
}

fn spawn_frame_pruner(
    clock: &Arc<quil_store::RocksClockStore>,
    served: ServedShards,
    tips: CommittedTips,
    plan: FramePruner,
    label: String,
) {
    let mode = match served_mode(
        std::env::var("QUIL_PRUNE_SERVED_SHARD_FRAMES")
            .ok()
            .as_deref(),
    ) {
        Ok(mode) => mode,
        Err(value) => {
            warn!(store = %label, value = %value,
                "QUIL_PRUNE_SERVED_SHARD_FRAMES refused: not one of delete, 1, on, true, \
                 estimate, dry, 0, off, false; frames of served shards are not pruned; \
                 set a listed value or unset it");
            ServedMode::Off
        }
    };
    if plan.idle.is_none() && mode == ServedMode::Off {
        return;
    }
    let clock: Weak<quil_store::RocksClockStore> = Arc::downgrade(clock);
    let keep = Duration::from_secs(served_keep_secs(
        setting("QUIL_PRUNE_SERVED_SHARD_FRAMES_KEEP_SECS"),
        plan.network,
    ));
    let interval = Duration::from_secs(setting("QUIL_PRUNE_INTERVAL_SECS").unwrap_or(600).max(10));
    let spawned = std::thread::Builder::new()
        .name(format!("unserved-prune-{label}"))
        .spawn(move || {
            let copy = plan.copy;
            let first = if plan.network == 0 {
                plan.first.max(interval)
            } else {
                plan.first
            };
            info!(store = %label, unserved = plan.idle.is_some(),
                idle_secs = plan.idle.map_or(0, |idle| idle.as_secs()),
                served_mode = mode.name(), served_keep_secs = keep.as_secs(),
                served_keep_frames = SERVED_KEEP_FRAMES,
                first_pass_secs = first.as_secs(),
                "pruning {copy} enabled");
            let mut run = FramePrunerRun {
                clock,
                served,
                tips,
                pass: UnservedPass {
                    idle: plan.idle,
                    served: (mode != ServedMode::Off).then(|| ServedPass {
                        estimate: mode == ServedMode::Estimate,
                        keep,
                    }),
                    step: UNSERVED_STEP,
                    max: UNSERVED_PASS_MAX,
                    reclaim_at: quil_store::RocksClockStore::SHARD_FRAME_RECLAIM_BYTES,
                    overrun: UNSERVED_PASS_OVERRUN,
                    pause: Duration::from_millis(50),
                    copy,
                    hold: plan.hold,
                },
                keep,
                label,
                resume: None,
                lagging: HashSet::new(),
                held_all: HashMap::new(),
                damage: DamageWatch::new("shard frame prune"),
            };
            let mut wait = first;
            loop {
                std::thread::sleep(wait);
                wait = interval;
                if !run.wake(std::time::Instant::now()) {
                    return;
                }
            }
        });
    if let Err(error) = spawned {
        warn!(%error, "shard frame pruning not started");
    }
}

/// A frame pruner thread's store and what its passes reported.
struct FramePrunerRun {
    clock: Weak<quil_store::RocksClockStore>,
    served: ServedShards,
    tips: CommittedTips,
    pass: UnservedPass,
    keep: Duration,
    label: String,
    resume: Option<Vec<u8>>,
    /// [`report_tip_lag`]'s shards.
    lagging: HashSet<Vec<u8>>,
    /// [`report_held_all`]'s shards.
    held_all: HashMap<Vec<u8>, HeldAll>,
    damage: DamageWatch,
}

impl FramePrunerRun {
    /// One pass over the store, its shards reported when it went over every
    /// one; `false` once the store is gone (its worker stopped), after the
    /// end of each shard still reported is logged.
    fn wake(&mut self, now: std::time::Instant) -> bool {
        let Some(store) = self.clock.upgrade() else {
            self.closed(now);
            return false;
        };
        let round = self.resume.is_none();
        let totals = prune_unserved(
            &store,
            self.served.as_ref(),
            self.tips.as_ref(),
            &self.pass,
            &mut self.resume,
            &self.label,
        );
        for error in totals.error.iter().chain(&totals.damage) {
            if self.damage.failed(Some(store.database()), error, now) {
                break;
            }
            warn!(store = %self.label, %error, "shard frame prune failed; retrying next pass");
        }
        // Only a pass that went over every shard tells which no longer lag.
        if round && self.resume.is_none() && totals.shards > 0 {
            report_tip_lag(&mut self.lagging, &totals, self.keep, &self.label);
            report_held_all(&mut self.held_all, &totals, now, &self.label);
            // Without the committed frames no shard's older frames are read.
            if totals.damage.is_none() && totals.error.is_none() && !totals.tips_unreadable {
                self.damage.succeeded(now);
            }
        }
        true
    }

    /// The store is gone: each warning still open ends with it.
    fn closed(&mut self, now: std::time::Instant) {
        self.damage.closed(now);
        let label = &self.label;
        for filter in self.lagging.drain() {
            info!(store = %label, shard = %hex::encode(&filter), ended = "store_closed",
                "a served shard GLOBAL held back is reported no longer: its store closed");
        }
        for (filter, entry) in self.held_all.drain() {
            if entry.warned.is_some() {
                info!(store = %label, shard = %hex::encode(&filter),
                    held_secs = now.saturating_duration_since(entry.since).as_secs(),
                    ended = "store_closed",
                    "a shard held whole is reported no longer: its store closed");
            }
        }
    }
}

/// The frame GLOBAL committed for each of the given shards that has one;
/// a shard left out keeps all its frames. `None` when GLOBAL's state
/// cannot be read, which keeps every shard's frames.
pub(crate) type TipReader<'a> =
    dyn Fn(&[Vec<u8>]) -> Option<HashMap<Vec<u8>, u64>> + Send + Sync + 'a;

/// A shared [`TipReader`].
pub(crate) type CommittedTips = Arc<TipReader<'static>>;

/// [`CommittedTips`] read from the node's GLOBAL state; none once it has
/// gone or when it cannot be read.
pub(crate) fn committed_tips(global: Weak<quil_hypergraph::HypergraphCrdt>) -> CommittedTips {
    Arc::new(move |filters| {
        let global = global.upgrade()?;
        quil_engine::app_handoff::committed_tips(&global, filters)
            .ok()
            .map(|tips| tips.into_iter().collect())
    })
}

/// The configured idle bound in seconds, defaulted and floored.
fn unserved_idle_secs(configured: Option<u64>) -> u64 {
    configured
        .unwrap_or(UNSERVED_IDLE_DEFAULT_SECS)
        .max(UNSERVED_IDLE_MIN_SECS)
}

/// Frames this many or fewer below a served shard's latest stay: past the
/// 32 the master links new frames to, a gap round's 64 frames of prefetch
/// and the 180 it re-asks.
const SERVED_KEEP_FRAMES: u64 = 256;
/// How long a served shard's frames stay at least, whatever is configured:
/// two days, the regular node's gap backfill window, as for GLOBAL request
/// bodies.
const SERVED_KEEP_MIN_SECS: u64 = 2 * 86_400;

/// The least a local network may set: a devnet measures deletion in
/// minutes.
const LOCAL_SERVED_KEEP_MIN_SECS: u64 = 60;

/// The configured age a served shard's frames are kept for, defaulted to
/// two days and floored to it on mainnet.
fn served_keep_secs(configured: Option<u64>, network: u8) -> u64 {
    let floor = if network == 0 {
        SERVED_KEEP_MIN_SECS
    } else {
        LOCAL_SERVED_KEEP_MIN_SECS
    };
    configured.unwrap_or(SERVED_KEEP_MIN_SECS).max(floor)
}

/// What the pruner does with the frames of shards the node serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServedMode {
    Off,
    /// Log what would go; delete nothing.
    Estimate,
    Delete,
}

impl ServedMode {
    fn name(self) -> &'static str {
        match self {
            ServedMode::Off => "off",
            ServedMode::Estimate => "estimate",
            ServedMode::Delete => "delete",
        }
    }
}

/// What served shards' frames get unless `QUIL_PRUNE_SERVED_SHARD_FRAMES`
/// says otherwise.
const SERVED_MODE_DEFAULT: ServedMode = ServedMode::Delete;

/// `QUIL_PRUNE_SERVED_SHARD_FRAMES`, trimmed and in any case: `0`, `off` or
/// `false` turns it off, `estimate` or `dry` only estimates, `delete`, `1`,
/// `on` or `true` deletes; unset or empty, [`SERVED_MODE_DEFAULT`]. Any other
/// value is refused (`Err` with it), so a mistyped switch never deletes.
fn served_mode(setting: Option<&str>) -> Result<ServedMode, String> {
    let Some(value) = setting.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(SERVED_MODE_DEFAULT);
    };
    match value.to_ascii_lowercase().as_str() {
        "0" | "off" | "false" => Ok(ServedMode::Off),
        "estimate" | "dry" => Ok(ServedMode::Estimate),
        "delete" | "1" | "on" | "true" => Ok(ServedMode::Delete),
        _ => Err(value.to_string()),
    }
}

/// Log a served shard's frames starting and ending to be kept past their
/// age only because GLOBAL has not committed them, with why each ended;
/// `lagging` holds the shards last logged as starting. Judges only a pass
/// that went over every shard.
fn report_tip_lag(
    lagging: &mut HashSet<Vec<u8>>,
    pass: &UnservedTotals,
    keep: Duration,
    label: &str,
) {
    for (filter, lag) in &pass.tip_lagging {
        if lagging.insert(filter.clone()) {
            warn!(store = %label, shard = %hex::encode(filter), committed_frame = lag.committed,
                head_frame = lag.head, aged_frame = lag.aged, keep_secs = keep.as_secs(),
                "frames of a served shard older than the keep age stay: GLOBAL has not \
                 committed them; check the shard's committed frame against its latest");
        }
    }
    lagging.retain(|filter| {
        if pass.tip_lagging.contains_key(filter) {
            return true;
        }
        let shard = hex::encode(filter);
        if !pass.served_listed.contains(filter) {
            info!(store = %label, %shard, ended = "left",
                "a served shard GLOBAL held back is served no longer");
        } else if let Some(tip) = pass.committed.get(filter) {
            info!(store = %label, %shard, ended = "committed", committed_frame = tip,
                "GLOBAL committed a served shard's frames past the keep age again");
        } else {
            warn!(store = %label, %shard, ended = "tip_unreadable",
                "a served shard GLOBAL held back has no readable committed frame; \
                 all its frames stay");
        }
        false
    });
}

/// A shard held whole stays unreported this long: a host start holds every
/// frame only while it reads them.
const HELD_ALL_WARN_AFTER: Duration = Duration::from_secs(3600);
/// A shard still held whole is reported again this often.
const HELD_ALL_REPEAT: Duration = Duration::from_secs(6 * 3600);

/// A shard whose every frame a host holds on this store
/// ([`UnservedTotals::held_all`]): since the first pass that found it so,
/// and when it was last reported.
struct HeldAll {
    since: std::time::Instant,
    warned: Option<std::time::Instant>,
}

/// Report the shards of a pass that went over every shard whose frames a
/// consensus host holds whole, so none past their window goes and the
/// store grows with each frame: once held for [`HELD_ALL_WARN_AFTER`], then
/// every [`HELD_ALL_REPEAT`], and the end of each one reported. A thread
/// worker's shard is held on its own store and on the master's copy, so
/// each store reports it, its line naming the store.
fn report_held_all(
    held: &mut HashMap<Vec<u8>, HeldAll>,
    pass: &UnservedTotals,
    now: std::time::Instant,
    label: &str,
) {
    for filter in &pass.held_all {
        let entry = held.entry(filter.clone()).or_insert(HeldAll {
            since: now,
            warned: None,
        });
        let held_for = now.saturating_duration_since(entry.since);
        if held_for < HELD_ALL_WARN_AFTER
            || entry
                .warned
                .is_some_and(|at| now.saturating_duration_since(at) < HELD_ALL_REPEAT)
        {
            continue;
        }
        entry.warned = Some(now);
        warn!(store = %label, shard = %hex::encode(filter), held_secs = held_for.as_secs(),
            repeat_secs = HELD_ALL_REPEAT.as_secs(),
            "every frame of a shard stays on this store: a consensus host of it holds them all \
             until one of its starts succeeds; check this shard's 'app consensus cannot start' \
             and 'own shard frames all kept' lines in its worker's log");
    }
    held.retain(|filter, entry| {
        if pass.held_all.contains(filter) {
            return true;
        }
        if entry.warned.is_some() {
            info!(store = %label, shard = %hex::encode(filter),
                held_secs = now.saturating_duration_since(entry.since).as_secs(),
                "a shard held whole is no longer: its frames past the window go again");
        }
        false
    });
}

/// How one [`prune_unserved`] pass treats the frames of served shards.
struct ServedPass {
    estimate: bool,
    keep: Duration,
}

/// Bounds of one [`prune_unserved`] pass.
struct UnservedPass {
    /// Unserved shards idle this long lose their old frames; `None` keeps
    /// them.
    idle: Option<Duration>,
    /// `None` keeps every frame of a served shard.
    served: Option<ServedPass>,
    step: usize,
    max: u64,
    /// A shard's deleted frames are compacted once they reach this many
    /// bytes.
    reclaim_at: u64,
    overrun: Duration,
    pause: Duration,
    /// Names the frames in its logs.
    copy: &'static str,
    /// What the store's own engines hold.
    hold: LocalHold,
}

/// What one [`prune_unserved`] pass did, each shard counted once: in
/// `pruned` or `served_pruned` when any of its frames went (or, estimating,
/// would go), else under the reason the last step that reached it kept it
/// for.
#[derive(Debug, Default, PartialEq, Eq)]
struct UnservedTotals {
    /// Shards with a latest-frame index the pass examined.
    shards: u64,
    /// Unserved shards whose old frames were deleted.
    pruned: u64,
    frames: u64,
    bytes: u64,
    compacted: u64,
    /// Served shards whose frames past their window were deleted, or, when
    /// the pass only estimates, would be.
    served_pruned: u64,
    served_frames: u64,
    served_bytes: u64,
    /// Kept whole: a worker or engine of this node serves them and served
    /// shards are not pruned.
    served: u64,
    /// Kept whole: the latest frame is within the idle bound.
    recent: u64,
    /// Kept whole: the index or the latest frame does not decode.
    unreadable: u64,
    /// Unserved and idle with only the latest frame left: pruned before.
    latest_only: u64,
    /// Kept whole: GLOBAL has no committed frame of it this node could read.
    no_tip: u64,
    /// Unserved and idle with no frame below its committed one left.
    above_tip: u64,
    /// Frames of unserved idle shards kept only because GLOBAL has not
    /// committed them, counted as the frame numbers above each shard's
    /// committed frame, up to its latest.
    above_tip_frames: u64,
    /// Shards whose committed frame the pass read.
    tips: u64,
    /// GLOBAL's state, or the shards to read it for, could not be read:
    /// every idle shard kept its frames.
    tips_unreadable: bool,
    /// Kept whole: the served shards could not be listed again before
    /// their deletion.
    unlisted: u64,
    /// Served with nothing past their window: pruned before.
    window: u64,
    /// Served when scanned, left before their deletion.
    left: u64,
    /// Kept whole: their keep-from frame, read again before their deletion,
    /// was below the frames to go or unreadable.
    lowered: u64,
    /// Nothing below the store's own hold left to go ([`LocalHold`]).
    held: u64,
    /// Not pruned further: a read of them met a damaged block.
    damaged: u64,
    /// The first such error.
    damage: Option<String>,
    /// The error that ended the pass early.
    error: Option<String>,
    /// Of those, the shards held from frame 0: a host holds every frame (a
    /// start not done or refused, or its session's origins unreadable).
    held_all: HashSet<Vec<u8>>,
    /// Each shard of the pass an engine pins, with the lowest frame the
    /// pins hold it from, lowest first.
    held_floors: Vec<(Vec<u8>, u64)>,
    /// Served shards whose frames past the keep age stay only because
    /// GLOBAL has not committed them.
    tip_lagging: HashMap<Vec<u8>, quil_store::TipLag>,
    /// The served shards as last listed, and the frames GLOBAL committed as
    /// read for the pass.
    served_listed: HashSet<Vec<u8>>,
    committed: HashMap<Vec<u8>, u64>,
}

/// One pruned shard's sums over a pass's steps.
#[derive(Default)]
struct PassShard {
    below: u64,
    frames: u64,
    bytes: u64,
    served: bool,
    estimated: bool,
}

impl UnservedTotals {
    fn count(
        &mut self,
        pruned: &HashMap<Vec<u8>, PassShard>,
        kept: &HashMap<Vec<u8>, quil_store::KeptShard>,
    ) {
        use quil_store::KeptShard;
        for shard in pruned.values() {
            if shard.served {
                self.served_pruned += 1;
                self.served_frames += shard.frames;
                self.served_bytes += shard.bytes;
            } else {
                self.pruned += 1;
                self.frames += shard.frames;
                self.bytes += shard.bytes;
            }
        }
        for (filter, why) in kept {
            if pruned.contains_key(filter) {
                continue;
            }
            match why {
                KeptShard::Served => self.served += 1,
                KeptShard::Recent => self.recent += 1,
                KeptShard::Unreadable => self.unreadable += 1,
                KeptShard::LatestOnly => self.latest_only += 1,
                KeptShard::NoTip => self.no_tip += 1,
                KeptShard::AboveTip => self.above_tip += 1,
                KeptShard::Window => self.window += 1,
                KeptShard::Left => self.left += 1,
                KeptShard::Unlisted => self.unlisted += 1,
                KeptShard::Lowered => self.lowered += 1,
                KeptShard::Held => self.held += 1,
                KeptShard::Damaged => self.damaged += 1,
            }
        }
        self.shards = self.pruned
            + self.served_pruned
            + self.served
            + self.recent
            + self.unreadable
            + self.latest_only
            + self.no_tip
            + self.above_tip
            + self.window
            + self.left
            + self.unlisted
            + self.lowered
            + self.held
            + self.damaged;
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64)
}

/// Fold one store call into a pass's sums: a later call's word on a shard
/// replaces an earlier one's, except that frames deleted add up.
fn fold_step(
    step: quil_store::ShardFramePrune,
    shards: &mut HashMap<Vec<u8>, PassShard>,
    kept: &mut HashMap<Vec<u8>, quil_store::KeptShard>,
    lagging: &mut HashMap<Vec<u8>, quil_store::TipLag>,
    above_tip: &mut HashMap<Vec<u8>, u64>,
) {
    kept.extend(step.kept);
    lagging.extend(step.tip_lagging);
    above_tip.extend(step.above_tip);
    for shard in step.pruned {
        let entry = shards.entry(shard.filter).or_default();
        entry.below = entry.below.max(shard.below);
        entry.served = shard.served;
        if shard.estimated {
            entry.estimated = true;
            entry.frames = shard.frames;
            entry.bytes = shard.bytes;
        } else {
            entry.frames += shard.frames;
            entry.bytes += shard.bytes;
        }
    }
}

/// One bounded pass from `resume`, which it leaves where the next pass goes
/// on. The served set is read again for every step and before each
/// deletion; when it cannot be read the pass stops, or the shard to be
/// deleted from keeps its frames. The frames GLOBAL committed are read once
/// per pass, for every shard with an index; a shard without one keeps all
/// its frames. Every pass that reads it ends with one summary line: what
/// went (or, for served shards when estimating, would go) and why each other
/// shard from `resume` on stayed. What failed is left to the caller to
/// report (`damage`, `error`).
fn prune_unserved(
    store: &quil_store::RocksClockStore,
    served: &(dyn Fn() -> Option<HashSet<Vec<u8>>> + Send + Sync),
    tips: &TipReader<'_>,
    pass: &UnservedPass,
    resume: &mut Option<Vec<u8>>,
    label: &str,
) -> UnservedTotals {
    let started = std::time::Instant::now();
    let now = now_ms();
    let idle_before_ms = pass
        .idle
        .map_or(i64::MIN, |idle| now.saturating_sub(idle.as_millis() as i64));
    let mut totals = UnservedTotals::default();
    let mut shards: HashMap<Vec<u8>, PassShard> = HashMap::new();
    let mut kept: HashMap<Vec<u8>, quil_store::KeptShard> = HashMap::new();
    let mut lagging: HashMap<Vec<u8>, quil_store::TipLag> = HashMap::new();
    let mut above_tip: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut committed: Option<HashMap<Vec<u8>, u64>> = None;
    // Asked just before each deletion: whether the shard is served now and
    // its keep-from frame as GLOBAL and the engines' pins hold it now,
    // never the pass's earlier read, which a pin replaced meanwhile with a
    // lower floor would leave too high. The hold is read first: under the
    // hold's barrier no pin returns between that read and the write.
    let held = |filter: &[u8]| (pass.hold.floors)(filter);
    let at_deletion = |filter: &[u8]| {
        let hold = held(filter);
        let served = served()?.contains(filter);
        let keep_from = tips(&[filter.to_vec()])
            .and_then(|tips| tips.get(filter).copied())
            .map(|tip| hold.map_or(tip, |held| tip.min(held)));
        Some(quil_store::ShardNow { served, keep_from })
    };
    let mut served_listed = HashSet::new();
    let (mut examined, mut announced, mut overran, mut listed) = (0u64, false, false, false);
    loop {
        let Some(set) = served() else {
            // A pass over served shards only (a worker's own store) has
            // nothing to do until one is listed: no line.
            if pass.idle.is_some() {
                info!(store = %label, "shard frame pass skipped: the served shards cannot be listed");
            }
            break;
        };
        listed = true;
        served_listed.clone_from(&set);
        let is_served = |filter: &[u8]| set.contains(filter);
        // Unlistable shards read no tip: every shard keeps its frames.
        let committed = committed.get_or_insert_with(|| {
            let read = store
                .indexed_shard_filters()
                .ok()
                .and_then(|filters| tips(&filters));
            totals.tips_unreadable = read.is_none();
            read.unwrap_or_default()
        });
        let committed_tip = |filter: &[u8]| committed.get(filter).copied();
        let view = quil_store::ShardView {
            served: &is_served,
            committed_tip: &committed_tip,
            held_from: &held,
            at_deletion: &at_deletion,
            barrier: pass.hold.barrier,
        };
        let window = pass.served.as_ref().map(|served| quil_store::ServedWindow {
            keep_frames: SERVED_KEEP_FRAMES,
            stamped_before_ms: now.saturating_sub(served.keep.as_millis() as i64),
            estimate: served.estimate,
        });
        let step = pass
            .step
            .min(pass.max.saturating_sub(examined) as usize)
            .max(1);
        // A dry first step tells whether there is anything to delete, so an
        // idle store logs nothing but its summary. Nothing left past the
        // resume point: the next pass starts over from the first shard.
        if !announced {
            match store.prune_shard_frames(
                &view,
                idle_before_ms,
                window.as_ref(),
                resume.as_deref(),
                step,
                true,
            ) {
                Ok(mut dry) if dry.pruned.iter().all(|p| p.estimated) && dry.next.is_none() => {
                    totals.damage = dry.damage.take();
                    fold_step(dry, &mut shards, &mut kept, &mut lagging, &mut above_tip);
                    *resume = None;
                    break;
                }
                Ok(dry) => info!(store = %label, served = set.len(), shards = dry.shards,
                    idle_secs = pass.idle.map_or(0, |idle| idle.as_secs()), max_frames = pass.max,
                    "pruning {}", pass.copy),
                Err(error) => {
                    totals.error = Some(error.to_string());
                    break;
                }
            }
            announced = true;
        }
        let mut step = match store.prune_shard_frames(
            &view,
            idle_before_ms,
            window.as_ref(),
            resume.as_deref(),
            step,
            false,
        ) {
            Ok(step) => step,
            Err(error) => {
                totals.error = Some(error.to_string());
                break;
            }
        };
        if let Some(error) = step.damage.take() {
            totals.damage.get_or_insert(error);
        }
        examined += step.examined.max(1);
        *resume = step.next.clone();
        fold_step(step, &mut shards, &mut kept, &mut lagging, &mut above_tip);
        if !overran && started.elapsed() >= pass.overrun {
            overran = true;
            let frames: u64 = shards
                .values()
                .filter(|s| !s.estimated)
                .map(|s| s.frames)
                .sum();
            let bytes: u64 = shards
                .values()
                .filter(|s| !s.estimated)
                .map(|s| s.bytes)
                .sum();
            warn!(store = %label, secs = started.elapsed().as_secs(), frames,
                mib = bytes >> 20, "shard frame pass is running long; it goes on");
        }
        if resume.is_none() || examined >= pass.max {
            break;
        }
        std::thread::sleep(pass.pause);
    }
    totals.count(&shards, &kept);
    totals.held_all = kept
        .iter()
        .filter(|(filter, why)| {
            **why == quil_store::KeptShard::Held
                && !shards.contains_key(*filter)
                && held(filter) == Some(0)
        })
        .map(|(filter, _)| filter.clone())
        .collect();
    let examined: HashSet<&Vec<u8>> = kept.keys().chain(shards.keys()).collect();
    totals.held_floors = examined
        .into_iter()
        .filter_map(|filter| held(filter).map(|floor| (filter.clone(), floor)))
        .collect();
    totals
        .held_floors
        .sort_unstable_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
    totals.tip_lagging = lagging;
    totals.above_tip_frames = above_tip.values().sum();
    totals.tips = committed.as_ref().map_or(0, |tips| tips.len() as u64);
    totals.committed = committed.unwrap_or_default();
    totals.served_listed = served_listed;
    // A table file holds frames of several shards, so compacting a healthy
    // shard's range can read the block that damaged another's, which stops
    // the store's writes.
    let mut damaged =
        totals.damage.is_some() || totals.error.is_some() || store.database().damage_known();
    let mut withheld = 0;
    for (filter, shard) in &shards {
        if shard.estimated || shard.bytes < pass.reclaim_at {
            continue;
        }
        if damaged {
            withheld += shard.bytes;
            continue;
        }
        // A failed compaction logged its cause; the rest wait for its fix.
        if store
            .compact_pruned_shard_frames(filter, shard.below)
            .is_err()
        {
            damaged = true;
            withheld += shard.bytes;
            continue;
        }
        totals.compacted += 1;
    }
    if withheld > 0 {
        report_withheld(label, "shard frame prune", withheld);
    }
    // A pass over served shards only logs a summary when it pruned, or
    // estimated, something, an engine pins one of its shards, or it
    // logged its start or an overrun: each of those gets its end.
    if listed
        && (pass.idle.is_some()
            || totals.served_pruned > 0
            || !totals.held_floors.is_empty()
            || announced
            || overran)
    {
        let served_mode = match &pass.served {
            None => ServedMode::Off,
            Some(served) if served.estimate => ServedMode::Estimate,
            Some(_) => ServedMode::Delete,
        };
        info!(store = %label, shards = totals.shards, pruned = totals.pruned,
            frames = totals.frames, bytes = totals.bytes, compacted = totals.compacted,
            served_mode = served_mode.name(), served_pruned = totals.served_pruned,
            served_frames = totals.served_frames, served_bytes = totals.served_bytes,
            kept_served = totals.served, kept_recent = totals.recent,
            kept_unreadable = totals.unreadable, kept_latest_only = totals.latest_only,
            kept_no_tip = totals.no_tip, kept_above_tip = totals.above_tip,
            above_tip_frames = totals.above_tip_frames, tips = totals.tips,
            tips_unreadable = totals.tips_unreadable, kept_window = totals.window,
            kept_left = totals.left, kept_unlisted = totals.unlisted,
            kept_lowered = totals.lowered, kept_held = totals.held, kept_damaged = totals.damaged,
            kept_held_all = totals.held_all.len(), held_shards = totals.held_floors.len(),
            held_floors = %held_floors_text(&totals.held_floors),
            tip_lagging = totals.tip_lagging.len(),
            idle_secs = pass.idle.map_or(0, |idle| idle.as_secs()), done = resume.is_none(),
            millis = started.elapsed().as_millis() as u64,
            "shard frame pass finished");
    }
    totals
}

/// The pinned shards a pass summary names, lowest floor first: more than
/// a node's workers serve, in at most about 3 KB of line.
const HELD_FLOORS_LOGGED: usize = 32;

/// `<filter>:<floor>` of each pinned shard, lowest floor first, or of the
/// lowest [`HELD_FLOORS_LOGGED`] and how many more.
fn held_floors_text(floors: &[(Vec<u8>, u64)]) -> String {
    let mut text = floors
        .iter()
        .take(HELD_FLOORS_LOGGED)
        .map(|(filter, floor)| format!("{}:{floor}", hex::encode(filter)))
        .collect::<Vec<_>>()
        .join(",");
    if floors.len() > HELD_FLOORS_LOGGED {
        text.push_str(&format!(",+{} more", floors.len() - HELD_FLOORS_LOGGED));
    }
    text
}

fn prune_staged(db: &quil_forest::WeakCoordinatedDb, label: &str) {
    let mut after: Option<Vec<u8>> = None;
    let (mut scanned, mut deleted, mut bytes, mut kept) = (0u64, 0u64, 0u64, 0u64);
    loop {
        let Some(db) = db.upgrade() else {
            info!(store = %label, scanned, deleted, "staged shard frame cleanup stopped: the store closed; a restart resumes it");
            return;
        };
        let store = quil_store::RocksClockStore::new(db);
        match store.prune_committed_staged_shard_frames(after.as_deref(), STAGED_STEP, false) {
            Ok(pass) => {
                scanned += pass.scanned;
                deleted += pass.deleted;
                bytes += pass.deleted_bytes;
                kept += pass.differing + pass.uncommitted + pass.malformed;
                after = pass.next;
            }
            Err(error) => {
                let mut damage = DamageWatch::once("staged shard frame cleanup");
                if !damage.failed(
                    Some(store.database()),
                    &error.to_string(),
                    std::time::Instant::now(),
                ) {
                    warn!(store = %label, %error, "staged shard frame cleanup stopped; a restart resumes it");
                }
                return;
            }
        }
        drop(store);
        if after.is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    info!(store = %label, scanned, deleted, bytes, kept, "staged shard frame cleanup complete");
}

fn prune_candidates(
    store: &quil_store::RocksClockStore,
    margin: u64,
    label: &str,
    damage: &mut DamageWatch,
) {
    let (mut from, mut pruned, mut bytes) = (0u64, 0u64, 0u64);
    loop {
        match store.prune_global_candidates(margin, from, CANDIDATE_STEP, false) {
            Ok(pass) => {
                pruned += pass.pruned;
                bytes += pass.pruned_bytes;
                match pass.next_from {
                    Some(next) => from = next,
                    None => {
                        // Without a limit the pass went over no candidate.
                        if pass.limit.is_some() {
                            damage.succeeded(std::time::Instant::now());
                        }
                        break;
                    }
                }
            }
            Err(error) => {
                if !damage.failed(
                    Some(store.database()),
                    &error.to_string(),
                    std::time::Instant::now(),
                ) {
                    warn!(store = %label, %error, "GLOBAL candidate prune failed; retrying next pass");
                }
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if pruned > 0 {
        info!(store = %label, pruned, bytes, "pruned GLOBAL candidates");
    }
}

#[cfg(test)]
mod tests {
    use super::{default_on, first_request_prune};
    use std::collections::BTreeSet;
    use std::time::Duration;

    /// The master's first request prune keeps its one-interval wait; the
    /// workers of a host start theirs a minute apart, each in its own slot.
    #[test]
    fn worker_first_request_prunes_are_staggered_by_core() {
        let interval = Duration::from_secs(600);
        let first = |core: u32| first_request_prune(interval, core).as_secs();
        assert_eq!(first(0), 600, "the master");
        assert_eq!(first(1), 660);
        assert_eq!(first(32), 600 + 32 * 60);
        assert_eq!(first(60), 600, "slots repeat after an hour");
        let starts: BTreeSet<u64> = (1..=32).map(first).collect();
        assert_eq!(starts.len(), 32, "a minute of its own per worker");
        assert!(starts.iter().all(|&start| start < 600 + 3600));
        assert_eq!(
            first_request_prune(Duration::from_secs(10), 3).as_secs(),
            190,
            "a slot does not shrink with the interval"
        );
    }

    /// Every cleanup is on unless its setting is `0`.
    #[test]
    fn cleanups_are_on_unless_switched_off() {
        assert!(default_on(None));
        assert!(default_on(Some("1")));
        assert!(default_on(Some("yes")));
        assert!(!default_on(Some("0")));
        assert!(!default_on(Some(" 0 ")));
    }
}

#[cfg(test)]
mod unserved_tests {
    use super::*;
    use quil_types::proto::global;
    use quil_types::store::ClockStore;

    fn open(dir: &std::path::Path) -> (quil_store::RocksDb, quil_store::RocksClockStore) {
        let db = quil_store::RocksDb::open(dir).unwrap();
        let clock = quil_store::RocksClockStore::new(db.inner());
        (db, clock)
    }

    /// Frames `1..=head` of `filter`, all `age` old.
    fn serve(s: &quil_store::RocksClockStore, filter: &[u8], head: u64, age: Duration) {
        let stamp = now_ms() - age.as_millis() as i64;
        for n in 1..=head {
            let frame = global::AppShardFrame {
                header: Some(global::FrameHeader {
                    address: filter.to_vec(),
                    frame_number: n,
                    timestamp: stamp,
                    output: vec![n as u8; 64],
                    ..Default::default()
                }),
                ..Default::default()
            };
            s.store_shard_clock_frame_for_serving(&[n as u8; 32], &frame)
                .unwrap();
        }
    }

    fn frames(s: &quil_store::RocksClockStore, filter: &[u8], head: u64) -> u64 {
        (1..=head)
            .filter(|&n| s.get_shard_clock_frame(filter, n, false).is_ok())
            .count() as u64
    }

    fn pass(max: u64) -> UnservedPass {
        UnservedPass {
            idle: Some(Duration::from_secs(UNSERVED_IDLE_DEFAULT_SECS)),
            served: None,
            step: 4,
            max,
            reclaim_at: quil_store::RocksClockStore::SHARD_FRAME_RECLAIM_BYTES,
            overrun: Duration::ZERO,
            pause: Duration::ZERO,
            copy: "test frames",
            hold: LocalHold::none(),
        }
    }

    const DAY: Duration = Duration::from_secs(86_400);

    /// GLOBAL committed every frame of every shard.
    fn all_committed(filters: &[Vec<u8>]) -> Option<HashMap<Vec<u8>, u64>> {
        Some(filters.iter().map(|f| (f.clone(), u64::MAX)).collect())
    }

    /// An unserved shard idle past the bound keeps the frames from the one
    /// GLOBAL committed on, and one without a committed frame keeps all;
    /// the summary counts them.
    #[test]
    fn an_idle_unserved_shard_keeps_the_frames_global_has_not_committed() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (lagging, unknown) = (vec![1u8; 35], vec![2u8; 35]);
        serve(&s, &lagging, 12, 3 * DAY);
        serve(&s, &unknown, 12, 3 * DAY);
        let listed = || Some(HashSet::new());
        let tips = |filters: &[Vec<u8>]| {
            Some(
                filters
                    .iter()
                    .filter(|f| **f == lagging)
                    .map(|f| (f.clone(), 8))
                    .collect(),
            )
        };
        let mut resume = None;

        let totals = prune_unserved(&s, &listed, &tips, &pass(1_000), &mut resume, "test");

        assert_eq!(
            (frames(&s, &lagging, 12), frames(&s, &unknown, 12)),
            (5, 12),
            "the frames from the committed one on stay; a shard without one keeps all"
        );
        assert_eq!(
            (
                totals.shards,
                totals.pruned,
                totals.no_tip,
                totals.above_tip_frames,
                totals.tips
            ),
            (2, 1, 1, 4, 1),
            "tip_counts: (shards, pruned, kept_no_tip, above_tip_frames, tips)"
        );

        let again = prune_unserved(&s, &listed, &tips, &pass(1_000), &mut resume, "test");
        assert_eq!(
            (again.above_tip, again.latest_only),
            (1, 0),
            "with none left below it, a shard is kept above its committed frame"
        );
    }

    /// A pass that cannot read GLOBAL's committed frames keeps every idle
    /// unserved shard whole, and its summary says the read failed rather
    /// than that no shard has a committed frame.
    #[test]
    fn a_pass_that_cannot_read_the_committed_frames_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (a, b) = (vec![1u8; 35], vec![2u8; 35]);
        serve(&s, &a, 12, 3 * DAY);
        serve(&s, &b, 12, 3 * DAY);
        let listed = || Some(HashSet::new());
        let unreadable = |_: &[Vec<u8>]| None;
        let mut resume = None;

        let totals = prune_unserved(&s, &listed, &unreadable, &pass(1_000), &mut resume, "test");

        assert_eq!(
            (frames(&s, &a, 12), frames(&s, &b, 12)),
            (12, 12),
            "an unreadable committed frame keeps every frame"
        );
        assert_eq!(
            (totals.no_tip, totals.tips, totals.tips_unreadable),
            (2, 0, true),
            "tips_unreadable: (kept_no_tip, tips, tips_unreadable)"
        );

        let readable = prune_unserved(
            &s,
            &listed,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );
        assert_eq!(
            (readable.tips, readable.tips_unreadable),
            (2, false),
            "tips_unreadable: a readable pass counts its committed frames"
        );
    }

    /// A shard taken up after its scan, before its deletion is written,
    /// keeps its frames: the pass lists the served shards again for the
    /// deletion, and a shard keeps its frames when they cannot be listed.
    #[test]
    fn a_shard_taken_up_before_its_deletion_keeps_its_frames() {
        for now_served in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (_db, s) = open(dir.path());
            let left = vec![1u8; 35];
            serve(&s, &left, 12, 3 * DAY);
            let calls = std::sync::atomic::AtomicU64::new(0);
            // The first step's listing and its dry run's recheck find the
            // shard unserved; from the deleting run's recheck on, it is
            // served, or the listing fails.
            let listed = || {
                let call = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match call {
                    0 | 1 => Some(HashSet::new()),
                    _ => now_served.then(|| HashSet::from([left.clone()])),
                }
            };
            let mut resume = None;

            let totals = prune_unserved(
                &s,
                &listed,
                &all_committed,
                &pass(1_000),
                &mut resume,
                "test",
            );

            assert_eq!(
                frames(&s, &left, 12),
                12,
                "a shard taken up before its deletion keeps its frames (served now: {now_served})"
            );
            assert_eq!(
                (totals.pruned, totals.served, totals.unlisted),
                if now_served { (0, 1, 0) } else { (0, 0, 1) },
                "recheck_counts: (pruned, kept_served, kept_unlisted)"
            );
        }
    }

    /// A pass deletes the old frames of shards left more than the bound ago
    /// and keeps a served shard and one left within the bound whole.
    #[test]
    fn a_pass_prunes_only_shards_left_longer_than_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (left, served, recent) = (vec![1u8; 35], vec![2u8; 35], vec![3u8; 35]);
        serve(&s, &left, 12, 3 * DAY);
        serve(&s, &served, 12, 3 * DAY);
        serve(&s, &recent, 12, DAY);
        let set: HashSet<Vec<u8>> = [served.clone()].into();
        let listed = move || Some(set.clone());
        let mut resume = None;

        let totals = prune_unserved(
            &s,
            &listed,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );

        assert_eq!(
            frames(&s, &left, 12),
            1,
            "a shard left more than the bound ago keeps only its latest frame"
        );
        assert_eq!(
            frames(&s, &served, 12),
            12,
            "a served shard keeps every frame"
        );
        assert_eq!(
            frames(&s, &recent, 12),
            12,
            "a recently left shard keeps every frame"
        );
        assert_eq!((totals.pruned, totals.frames, totals.compacted), (1, 11, 0));
        assert_eq!(resume, None);
    }

    /// A pass's summary counts each shard once, whatever number of steps
    /// reached it: pruned, or kept as served, recent or already pruned; a
    /// pass with nothing to delete still counts every shard it kept.
    #[test]
    fn a_pass_summary_counts_each_shard_once_by_why_it_stayed() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (left, served, recent, done) =
            (vec![1u8; 35], vec![2u8; 35], vec![3u8; 35], vec![4u8; 35]);
        serve(&s, &left, 12, 3 * DAY);
        serve(&s, &served, 12, 3 * DAY);
        serve(&s, &recent, 12, DAY);
        serve(&s, &done, 1, 3 * DAY);
        let set: HashSet<Vec<u8>> = [served.clone()].into();
        let listed = move || Some(set.clone());
        let mut resume = None;

        // Steps of 4 frame keys: the first shard takes several steps.
        let first = prune_unserved(
            &s,
            &listed,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );
        let counts = |t: &UnservedTotals| {
            (
                t.shards,
                t.pruned,
                t.served,
                t.recent,
                t.unreadable,
                t.latest_only,
            )
        };
        assert_eq!(
            counts(&first),
            (4, 1, 1, 1, 0, 1),
            "first_pass_counts: (shards, pruned, served, recent, unreadable, latest only)"
        );
        assert_eq!((first.frames, first.bytes > 0), (11, true));

        let second = prune_unserved(
            &s,
            &listed,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );
        assert_eq!(
            counts(&second),
            (4, 0, 1, 1, 0, 2),
            "idle_pass_counts: a pass with nothing to delete counts what it kept"
        );
        assert_eq!((second.frames, second.bytes), (0, 0));
        assert_eq!(resume, None);
    }

    /// A shard taken up after a step of the pass deleted some of its frames
    /// counts as pruned, not as served.
    #[test]
    fn a_shard_taken_up_mid_pass_counts_as_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let left = vec![1u8; 35];
        serve(&s, &left, 12, 3 * DAY);
        let calls = std::sync::atomic::AtomicU64::new(0);
        // Listed once per step and once before each deletion: a dry step
        // and two deleting ones list it as unserved, the third step finds it
        // served.
        let listed = || {
            let call = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(if call < 5 {
                HashSet::new()
            } else {
                HashSet::from([left.clone()])
            })
        };
        let mut resume = None;

        let totals = prune_unserved(
            &s,
            &listed,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );
        assert_eq!(frames(&s, &left, 12), 4, "two steps deleted 8 frames");
        assert_eq!(
            (totals.shards, totals.pruned, totals.served, totals.frames),
            (1, 1, 0, 8),
            "taken_up_counts: (shards, pruned, served, frames)"
        );
    }

    /// Without the served shards, a pass deletes nothing.
    #[test]
    fn no_frame_is_deleted_when_the_served_shards_cannot_be_listed() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let left = vec![1u8; 35];
        serve(&s, &left, 12, 3 * DAY);
        let unlisted = || None;
        let mut resume = None;

        let totals = prune_unserved(
            &s,
            &unlisted,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );
        assert_eq!(frames(&s, &left, 12), 12, "nothing is deleted unlisted");
        assert_eq!(totals, UnservedTotals::default());
    }

    /// A pass stops at its frame budget and the next goes on from there.
    #[test]
    fn a_pass_stops_at_its_budget_and_the_next_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (a, b) = (vec![1u8; 35], vec![2u8; 35]);
        serve(&s, &a, 12, 3 * DAY);
        serve(&s, &b, 12, 3 * DAY);
        let none = || Some(HashSet::new());
        let mut resume = None;

        let first = prune_unserved(&s, &none, &all_committed, &pass(8), &mut resume, "test");
        assert_eq!(first.frames, 8, "a pass stops at its budget");
        assert!(resume.is_some(), "and says where the next goes on");
        let second = prune_unserved(&s, &none, &all_committed, &pass(1_000), &mut resume, "test");
        assert_eq!(first.frames + second.frames, 22);
        assert_eq!((frames(&s, &a, 12), frames(&s, &b, 12)), (1, 1));
        assert_eq!(resume, None);
    }

    /// A pass that finds nothing left past where the last one stopped starts
    /// the next from the first shard, so shards before that point are not
    /// skipped for good.
    #[test]
    fn a_pass_with_nothing_past_its_resume_point_starts_over() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (a, b) = (vec![1u8; 35], vec![2u8; 35]);
        serve(&s, &a, 12, 3 * DAY);
        serve(&s, &b, 12, 3 * DAY);
        let only_a = || Some(HashSet::from([a.clone()]));
        let only_b = || Some(HashSet::from([b.clone()]));
        let mut resume = None;

        prune_unserved(&s, &only_a, &all_committed, &pass(4), &mut resume, "test");
        assert!(
            resume.is_some(),
            "the first pass stops inside the second shard"
        );
        // The second shard is taken up and the first left.
        prune_unserved(
            &s,
            &only_b,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );
        prune_unserved(
            &s,
            &only_b,
            &all_committed,
            &pass(1_000),
            &mut resume,
            "test",
        );
        assert_eq!(
            frames(&s, &a, 12),
            1,
            "a pass with nothing past its resume point starts over"
        );
        assert_eq!(resume, None);
    }

    /// Served: every worker bound to a shard, confirmed or still joining;
    /// unknown once the workers are gone.
    #[test]
    fn served_shards_are_every_bound_workers_filter() {
        let workers = Arc::new(quil_engine::test_support::TestWorkerManager::new());
        workers.add_with_filter(1, vec![1; 35]);
        workers.add(quil_engine::worker::WorkerInfo {
            core_id: 2,
            filter: vec![2; 35],
            available_storage: 0,
            total_storage: 0,
            manually_managed: false,
            pending_filter_frame: 7,
            allocated: false,
        });
        workers.add_with_filter(3, Vec::new());
        let engines = Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
        let as_manager: Arc<dyn quil_engine::worker::WorkerManager> = workers.clone();
        let served = served_shards(Arc::downgrade(&as_manager), Arc::downgrade(&engines));

        let expected: HashSet<Vec<u8>> = [vec![1; 35], vec![2; 35]].into();
        assert_eq!(
            served(),
            Some(expected),
            "a joining worker's shard is served"
        );
        drop((as_manager, workers));
        assert_eq!(served(), None, "unknown once the workers are gone");
    }

    /// `(read_bytes, write_bytes)` of this process from `/proc/self/io`.
    fn process_io() -> (u64, u64) {
        let text = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(0)
        };
        (field("read_bytes:"), field("write_bytes:"))
    }

    /// Full-scale cost of the pruner on a writable copy of a node's master
    /// store (`QUIL_PRUNE_MEASURE_STORE`; never a live store): a dry run,
    /// then the node's own passes until every shard is done, with its step,
    /// budget and compaction threshold. `QUIL_PRUNE_MEASURE_SERVED` lists the
    /// served filters in hex, comma-separated; with none, only the idle bound
    /// keeps the shards the copied node still served.
    #[test]
    #[ignore = "measurement on a store copy"]
    fn measure_unserved_frame_prune() {
        let Ok(path) = std::env::var("QUIL_PRUNE_MEASURE_STORE") else {
            return;
        };
        let served: HashSet<Vec<u8>> = std::env::var("QUIL_PRUNE_MEASURE_SERVED")
            .unwrap_or_default()
            .split(',')
            .filter(|hex| !hex.is_empty())
            .map(|filter| hex::decode(filter.trim()).unwrap())
            .collect();
        let (db, s) = open(std::path::Path::new(&path));
        let tables = || -> u64 {
            db.inner()
                .live_files()
                .unwrap()
                .iter()
                .map(|f| f.size as u64)
                .sum()
        };
        let idle = Duration::from_secs(unserved_idle_secs(setting(
            "QUIL_PRUNE_UNSERVED_SHARD_FRAMES_IDLE_SECS",
        )));
        let idle_before_ms = now_ms() - idle.as_millis() as i64;
        let is_served = |filter: &[u8]| served.contains(filter);
        println!(
            "store {path}: {} table bytes, {} served filters, idle {}s",
            tables(),
            served.len(),
            idle.as_secs()
        );

        let (io, started) = (process_io(), std::time::Instant::now());
        let (mut next, mut dry) = (None::<Vec<u8>>, (0u64, 0u64, 0u64, 0u64, 0u64));
        loop {
            let step = s
                .prune_shard_frames(
                    &quil_store::ShardView {
                        served: &is_served,
                        committed_tip: &|_| Some(u64::MAX),
                        held_from: &|_| None,
                        at_deletion: &|f| {
                            Some(quil_store::ShardNow {
                                served: is_served(f),
                                keep_from: Some(u64::MAX),
                            })
                        },
                        barrier: None,
                    },
                    idle_before_ms,
                    None,
                    next.as_deref(),
                    UNSERVED_STEP,
                    true,
                )
                .unwrap();
            if next.is_none() {
                dry.0 = step.shards;
                dry.1 = step.kept(quil_store::KeptShard::Served);
                dry.2 = step.kept(quil_store::KeptShard::Recent);
            }
            dry.3 += step.frames();
            dry.4 += step.bytes();
            next = step.next;
            if next.is_none() {
                break;
            }
        }
        let after = process_io();
        println!(
            "dry run: shards {} (served {}, recent {}), deletable {} frames, {} bytes; {:.1}s, read {} B, written {} B",
            dry.0, dry.1, dry.2, dry.3, dry.4,
            started.elapsed().as_secs_f64(), after.0 - io.0, after.1 - io.1
        );

        let listed = move || Some(served.clone());
        let mut resume = None;
        let (mut passes, mut totals) = (0u64, UnservedTotals::default());
        let (io, started, before) = (process_io(), std::time::Instant::now(), tables());
        loop {
            let pass = UnservedPass {
                idle: Some(idle),
                served: None,
                step: UNSERVED_STEP,
                max: UNSERVED_PASS_MAX,
                reclaim_at: quil_store::RocksClockStore::SHARD_FRAME_RECLAIM_BYTES,
                overrun: UNSERVED_PASS_OVERRUN,
                pause: Duration::from_millis(50),
                copy: "measured frames",
                hold: LocalHold::none(),
            };
            let t = std::time::Instant::now();
            let done = prune_unserved(&s, &listed, &all_committed, &pass, &mut resume, "measure");
            passes += 1;
            println!(
                "pass {passes}: shards {}, frames {}, bytes {}, compacted {}, {:.1}s",
                done.shards,
                done.frames,
                done.bytes,
                done.compacted,
                t.elapsed().as_secs_f64()
            );
            totals.frames += done.frames;
            totals.bytes += done.bytes;
            totals.compacted += done.compacted;
            if resume.is_none() {
                break;
            }
        }
        let after = process_io();
        println!(
            "prune: {passes} passes, {} frames, {} bytes, {} shards compacted; {:.1}s, read {} B, written {} B; table bytes {before} -> {}",
            totals.frames, totals.bytes, totals.compacted, started.elapsed().as_secs_f64(),
            after.0 - io.0, after.1 - io.1, tables()
        );
        assert_eq!(
            totals.frames, dry.3,
            "the passes delete what the dry run counted"
        );
    }

    /// The idle bound defaults to two days and never goes below one.
    #[test]
    fn the_idle_bound_defaults_to_two_days_and_is_at_least_one() {
        assert_eq!(unserved_idle_secs(None), 2 * 86_400);
        assert_eq!(unserved_idle_secs(Some(600)), 86_400, "never below one day");
        assert_eq!(unserved_idle_secs(Some(7 * 86_400)), 7 * 86_400);
    }

    /// Served-shard pruning deletes unless switched to `estimate` or off,
    /// and keeps frames at least two days.
    #[test]
    fn served_frame_pruning_deletes_unless_switched() {
        assert_eq!(
            served_mode(None),
            Ok(ServedMode::Delete),
            "unset, it deletes"
        );
        assert_eq!(served_mode(Some(" ")), Ok(ServedMode::Delete));
        assert_eq!(served_mode(Some("dry")), Ok(ServedMode::Estimate));
        assert_eq!(served_mode(Some(" delete ")), Ok(ServedMode::Delete));
        assert_eq!(served_mode(Some("1")), Ok(ServedMode::Delete));
        assert_eq!(served_mode(Some("0")), Ok(ServedMode::Off));
        assert_eq!(served_mode(Some("False")), Ok(ServedMode::Off));
        assert_eq!(served_keep_secs(None, 0), 2 * 86_400);
        assert_eq!(
            served_keep_secs(Some(600), 0),
            2 * 86_400,
            "never below two days"
        );
        assert_eq!(served_keep_secs(Some(5 * 86_400), 0), 5 * 86_400);
    }

    /// A served-frame switch set to anything but a listed value is refused,
    /// never read as delete: a mistyped or negated value deletes nothing.
    #[test]
    fn an_unlisted_served_switch_value_is_refused() {
        for value in ["false ", "no", "disable", "2", "deleted", "estimat"] {
            assert_ne!(
                served_mode(Some(value)),
                Ok(ServedMode::Delete),
                "an unlisted or negated value never deletes: {value:?}"
            );
        }
        for value in ["no", "disable", "2", "deleted", "estimat"] {
            assert_eq!(
                served_mode(Some(value)),
                Err(value.to_string()),
                "an unlisted value is refused: {value:?}"
            );
        }
    }

    fn served_pass(estimate: bool) -> UnservedPass {
        UnservedPass {
            served: Some(ServedPass {
                estimate,
                keep: Duration::from_secs(SERVED_KEEP_MIN_SECS),
            }),
            ..pass(1_000_000)
        }
    }

    /// An estimating pass counts a served shard's frames past its window
    /// and deletes none; a deleting pass deletes exactly those.
    #[test]
    fn a_served_pass_only_estimates_unless_it_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let served = vec![2u8; 35];
        serve(&s, &served, 400, 3 * DAY);
        let set: HashSet<Vec<u8>> = [served.clone()].into();
        let listed = move || Some(set.clone());
        let mut resume = None;

        let estimate = prune_unserved(
            &s,
            &listed,
            &all_committed,
            &served_pass(true),
            &mut resume,
            "test",
        );
        assert_eq!(
            (
                estimate.served_pruned,
                estimate.served_frames,
                estimate.frames
            ),
            (1, 400 - SERVED_KEEP_FRAMES - 1, 0),
            "an estimate counts the frames past the window: {estimate:?}"
        );
        assert_eq!(frames(&s, &served, 400), 400, "an estimate deletes nothing");

        let deleted = prune_unserved(
            &s,
            &listed,
            &all_committed,
            &served_pass(false),
            &mut resume,
            "test",
        );
        assert_eq!(deleted.served_frames, 400 - SERVED_KEEP_FRAMES - 1);
        assert_eq!(frames(&s, &served, 400), SERVED_KEEP_FRAMES + 1);
        assert_eq!(resume, None);
    }

    /// A node stopped while a pass is part way through a served shard's
    /// frames (its budget ran out, its resume point is lost with it) and
    /// started again on the same store goes on pruning: its passes start
    /// over from the first shard and delete every frame past each window,
    /// keeping the window whole.
    #[test]
    fn a_node_restarted_mid_pass_finishes_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let (one, two) = (vec![2u8; 35], vec![5u8; 35]);
        let pass = || UnservedPass {
            max: 40,
            ..served_pass(false)
        };
        let set: HashSet<Vec<u8>> = [one.clone(), two.clone()].into();
        let listed = move || Some(set.clone());
        {
            let (_db, s) = open(dir.path());
            serve(&s, &one, 400, 3 * DAY);
            serve(&s, &two, 400, 3 * DAY);
            let mut resume = None;
            let stopped = prune_unserved(&s, &listed, &all_committed, &pass(), &mut resume, "test");
            assert!(resume.is_some(), "the pass stopped part way: {stopped:?}");
            let left = frames(&s, &one, 400);
            assert!(
                stopped.served_frames > 0 && left > SERVED_KEEP_FRAMES + 1,
                "it deleted some of the first shard's old frames and left others: \
                 {} deleted, {left} left",
                stopped.served_frames
            );
            assert_eq!(frames(&s, &two, 400), 400, "the second shard not reached");
        }

        let (_db, s) = open(dir.path());
        let mut resume = None;
        let mut passes = 0;
        loop {
            prune_unserved(&s, &listed, &all_committed, &pass(), &mut resume, "test");
            passes += 1;
            if resume.is_none() {
                break;
            }
            assert!(passes < 100, "the passes make progress");
        }
        for filter in [&one, &two] {
            assert_eq!(
                frames(&s, filter, 400),
                SERVED_KEEP_FRAMES + 1,
                "every frame past the window went after the restart; the window stayed"
            );
        }
    }

    /// A served shard held back by GLOBAL is logged once when it starts,
    /// with its latest and aged frames, and once when it ends, saying why:
    /// GLOBAL committed it, the shard left, or its committed frame could
    /// not be read.
    #[test]
    fn a_lagging_served_shard_is_reported_at_its_start_and_end() {
        let shard = vec![2u8; 35];
        let keep = Duration::from_secs(SERVED_KEEP_MIN_SECS);
        let lag = quil_store::TipLag {
            committed: 7,
            head: 400,
            aged: 120,
        };
        let lagging_pass = UnservedTotals {
            tip_lagging: [(shard.clone(), lag)].into(),
            served_listed: [shard.clone()].into(),
            committed: [(shard.clone(), 7)].into(),
            ..UnservedTotals::default()
        };
        let committed = UnservedTotals {
            served_listed: [shard.clone()].into(),
            committed: [(shard.clone(), 200)].into(),
            ..UnservedTotals::default()
        };
        let left = UnservedTotals {
            committed: [(shard.clone(), 7)].into(),
            ..UnservedTotals::default()
        };
        let unreadable = UnservedTotals {
            served_listed: [shard.clone()].into(),
            ..UnservedTotals::default()
        };
        for (end, ended) in [
            (committed, "ended=\"committed\""),
            (left, "ended=\"left\""),
            (unreadable, "ended=\"tip_unreadable\""),
        ] {
            let mut lagging = HashSet::new();
            let started = captured(|| {
                report_tip_lag(&mut lagging, &lagging_pass, keep, "test");
                report_tip_lag(&mut lagging, &lagging_pass, keep, "test");
            });
            assert_eq!(
                started.matches("GLOBAL has not committed them").count(),
                1,
                "one start line: {started}"
            );
            assert!(
                started.contains("WARN")
                    && started.contains("committed_frame=7")
                    && started.contains("head_frame=400")
                    && started.contains("aged_frame=120"),
                "the start line gives the lag's frames: {started}"
            );
            assert!(lagging.contains(&shard));
            let line = captured(|| report_tip_lag(&mut lagging, &end, keep, "test"));
            assert_eq!(
                (line.lines().count(), line.contains(ended)),
                (1, true),
                "one end line saying why the lag ended ({ended}): {line}"
            );
            assert!(lagging.is_empty());
        }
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
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// The text of the lines `emit` logs.
    fn captured(emit: impl FnOnce()) -> String {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = capture.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    /// A local network may keep a served shard's frames for minutes, so a
    /// devnet measures deletion; mainnet keeps two days whatever is set.
    #[test]
    fn only_a_local_network_keeps_frames_less_than_two_days() {
        assert_eq!(
            served_keep_secs(Some(600), 1),
            600,
            "a local network keeps what it is set to"
        );
        assert_eq!(
            served_keep_secs(Some(5), 1),
            LOCAL_SERVED_KEEP_MIN_SECS,
            "a minute at least"
        );
        assert_eq!(served_keep_secs(None, 1), 2 * 86_400, "unset: two days");
        assert_eq!(served_keep_secs(Some(600), 0), 2 * 86_400);
    }

    /// A worker store prunes only the shards its engine pins, and only
    /// below the lower of the frame GLOBAL committed and the pin's floor;
    /// while no engine of the core runs a host, no pass runs.
    #[test]
    fn a_worker_store_keeps_every_frame_its_engine_may_read() {
        use std::sync::atomic::AtomicU64;
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (pinned, other) = (vec![3u8; 35], vec![4u8; 35]);
        serve(&s, &pinned, 400, 3 * DAY);
        serve(&s, &other, 400, 3 * DAY);
        let core = 91_001;
        let committed: PinTips =
            Arc::new(|_| Some(vec![(vec![3u8; 35], 350), (vec![4u8; 35], 350)]));
        let (served, tips) = (worker_served(core), worker_tips(core, committed));
        let pass = UnservedPass {
            idle: None,
            hold: engine_hold(),
            ..served_pass(false)
        };
        let mut resume = None;

        let idle = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        assert_eq!(
            (
                frames(&s, &pinned, 400),
                frames(&s, &other, 400),
                idle.shards
            ),
            (400, 400, 0),
            "no host: no pass"
        );

        let cursor = Arc::new(AtomicU64::new(300));
        let pin = quil_engine::frame_retention::pin(core, &pinned, 100, &cursor, None);
        let done = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        assert_eq!(
            (frames(&s, &pinned, 400), frames(&s, &other, 400)),
            (301, 400),
            "the pinned shard keeps from its floor; the other keeps all"
        );
        assert_eq!(done.served_frames, 99);
        drop(pin);
    }

    /// A pin replaced during a pass with a lower floor (a new host start
    /// of the same core and shard) keeps the frames from its floor on: the
    /// deletion asks for the shard's hold again, never using the one its
    /// scan read.
    #[test]
    fn a_pin_lowered_during_a_pass_keeps_the_frames_from_its_floor() {
        use quil_engine::frame_retention::Pin;
        use std::sync::atomic::{AtomicBool, AtomicU64};
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let pinned = vec![5u8; 35];
        serve(&s, &pinned, 400, 3 * DAY);
        let core = 91_021;
        let cursor = Arc::new(AtomicU64::new(300));
        let first = quil_engine::frame_retention::pin(core, &pinned, 200, &cursor, None);
        let successor: Arc<std::sync::Mutex<Option<Pin>>> = Arc::default();
        let replaced = Arc::new(AtomicBool::new(false));
        // In one step of all its frames, the dry step's scan and check read
        // the hold first; the deletion's scan reads it third, with the first
        // pin in force. Right after, a new host start replaces it with floor
        // 60, before the deletion's check.
        let hold = {
            let (own, successor, replaced, cursor) = (
                engine_hold(),
                successor.clone(),
                replaced.clone(),
                cursor.clone(),
            );
            let reads = std::sync::atomic::AtomicUsize::new(0);
            LocalHold {
                floors: Arc::new(move |filter| {
                    let floor = (own.floors)(filter);
                    if reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 2 {
                        replaced.store(true, std::sync::atomic::Ordering::SeqCst);
                        let lower =
                            quil_engine::frame_retention::pin(core, filter, 60, &cursor, None);
                        *successor.lock().unwrap() = Some(lower);
                    }
                    floor
                }),
                barrier: own.barrier,
            }
        };
        let committed: PinTips = Arc::new(|pin| Some(vec![(pin.filter.clone(), 350)]));
        let (served, tips) = (worker_served(core), worker_tips(core, committed));
        let pass = UnservedPass {
            idle: None,
            hold,
            step: 1_000,
            ..served_pass(false)
        };
        let mut resume = None;

        let lowered = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        assert!(replaced.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            frames(&s, &pinned, 400),
            400,
            "a lowered keep-from frame keeps the frames from the new pin's floor: {lowered:?}"
        );
        assert_eq!(lowered.lowered, 1, "the shard counts as kept for it");

        let next = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        assert_eq!(
            frames(&s, &pinned, 400),
            341,
            "the next pass prunes below the new floor only: {next:?}"
        );
        drop(first);
        drop(successor.lock().unwrap().take());
    }

    /// A worker's own hold below the window is its own, not GLOBAL's: with
    /// GLOBAL committed past the window, the pinned shard keeps from the
    /// pin's floor and no pass reports GLOBAL as lagging.
    #[test]
    fn a_held_worker_shard_with_global_current_reports_no_lag() {
        use std::sync::atomic::AtomicU64;
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let pinned = vec![7u8; 35];
        serve(&s, &pinned, 400, 3 * DAY);
        let core = 91_041;
        let cursor = Arc::new(AtomicU64::new(300));
        let pin = quil_engine::frame_retention::pin(core, &pinned, 100, &cursor, None);
        let committed: PinTips = Arc::new(|pin| Some(vec![(pin.filter.clone(), 390)]));
        let (served, tips) = (worker_served(core), worker_tips(core, committed));
        let pass = UnservedPass {
            idle: None,
            hold: engine_hold(),
            ..served_pass(false)
        };
        let mut resume = None;

        let done = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        assert_eq!(
            frames(&s, &pinned, 400),
            301,
            "kept from the pin's floor: {done:?}"
        );
        assert!(
            done.tip_lagging.is_empty(),
            "GLOBAL committed past the window: {done:?}"
        );
        let mut lagging = HashSet::new();
        let keep = Duration::from_secs(SERVED_KEEP_MIN_SECS);
        let logged = captured(|| report_tip_lag(&mut lagging, &done, keep, "w"));
        assert!(
            !logged.contains("GLOBAL has not committed"),
            "no lag warn for the worker's own hold: {logged}"
        );
        drop(pin);
    }

    /// A pin taken while a deletion is being checked and written returns
    /// only once that deletion has committed, so nothing it may read goes
    /// after it returns.
    #[test]
    fn a_pin_taken_during_a_deletion_returns_after_it_commits() {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let pinned = vec![6u8; 35];
        serve(&s, &pinned, 400, 3 * DAY);
        let core = 91_031;
        let cursor = Arc::new(AtomicU64::new(300));
        let first = quil_engine::frame_retention::pin(core, &pinned, 100, &cursor, None);
        let (go, start) = std::sync::mpsc::channel::<()>();
        let returned = Arc::new(AtomicBool::new(false));
        // The first read is the pass's, the second its dry step's check;
        // the third is the deletion's check, made after its hold read: a
        // new host start pins floor 0 there.
        let committed: PinTips = {
            let (go, returned) = (std::sync::Mutex::new(Some(go)), returned.clone());
            let calls = AtomicUsize::new(0);
            Arc::new(move |pin| {
                if calls.fetch_add(1, Ordering::SeqCst) == 2 {
                    if let Some(go) = go.lock().unwrap().take() {
                        go.send(()).unwrap();
                    }
                    let filter = pin.filter.clone();
                    let inserted = std::time::Instant::now();
                    while !quil_engine::frame_retention::pinned(core)
                        .iter()
                        .any(|now| now.filter == filter && now.floor == 0)
                    {
                        assert!(
                            inserted.elapsed() < Duration::from_secs(10),
                            "pin not taken"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let waited = std::time::Instant::now();
                    while !returned.load(Ordering::SeqCst)
                        && waited.elapsed() < Duration::from_secs(1)
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                Some(vec![(pin.filter.clone(), 350)])
            })
        };
        let (served, tips) = (worker_served(core), worker_tips(core, committed));
        let pass = UnservedPass {
            idle: None,
            hold: engine_hold(),
            ..served_pass(false)
        };
        let mut resume = None;

        let (late, seen) = std::thread::scope(|scope| {
            let (s, pinned, cursor, returned) = (&s, &pinned, &cursor, &returned);
            let host = scope.spawn(move || {
                start.recv().unwrap();
                let late = quil_engine::frame_retention::pin(core, pinned, 0, cursor, None);
                let seen = frames(s, pinned, 400);
                returned.store(true, Ordering::SeqCst);
                (late, seen)
            });
            let done = prune_unserved(s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
            assert!(
                done.served_frames > 0,
                "a deletion is checked as the pin is taken: {done:?}"
            );
            host.join().unwrap()
        });
        assert_eq!(
            seen,
            frames(&s, &pinned, 400),
            "the late pin returned before the deletion checked without it committed"
        );
        drop(late);
        drop(first);
    }

    /// The master's copy keeps a served shard's frames from the lowest
    /// floor any engine pins for it: a thread worker whose own store could
    /// not be built runs its engine on the master's stores, so the frames it
    /// reads are there. A served shard no engine pins keeps its window.
    #[test]
    fn a_pin_on_a_master_served_shard_keeps_the_masters_frames_from_its_floor() {
        use std::sync::atomic::AtomicU64;
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let (pinned, other) = (vec![11u8; 35], vec![12u8; 35]);
        serve(&s, &pinned, 400, 3 * DAY);
        serve(&s, &other, 400, 3 * DAY);
        let set: HashSet<Vec<u8>> = [pinned.clone(), other.clone()].into();
        let listed = move || Some(set.clone());
        let tips = |filters: &[Vec<u8>]| {
            Some(
                filters
                    .iter()
                    .map(|f| (f.clone(), 390))
                    .collect::<HashMap<_, _>>(),
            )
        };
        // The engine on the master's stores, and another engine of the shard.
        let cursor = Arc::new(AtomicU64::new(300));
        let fallback = quil_engine::frame_retention::pin(91_061, &pinned, 100, &cursor, None);
        let own = quil_engine::frame_retention::pin(91_062, &pinned, 200, &cursor, None);
        let plan = master_plan(Some(Duration::from_secs(UNSERVED_IDLE_DEFAULT_SECS)), 1);
        let pass = UnservedPass {
            idle: plan.idle,
            hold: plan.hold,
            ..served_pass(false)
        };
        let mut resume = None;
        let floors = |core| {
            quil_engine::frame_retention::pinned(core)
                .into_iter()
                .map(|pin| pin.floor)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            (floors(91_061), floors(91_062), frames(&s, &pinned, 400)),
            (vec![100], vec![200], 400),
            "both engines pin the shard, all its frames stored"
        );

        let done = prune_unserved(&s, &listed, &tips, &pass, &mut resume, "master");
        assert_eq!(
            frames(&s, &pinned, 400),
            301,
            "the master keeps the pinned shard from its lowest floor: {done:?}"
        );
        assert_eq!(
            frames(&s, &other, 400),
            SERVED_KEEP_FRAMES + 1,
            "an unpinned served shard keeps its window: {done:?}"
        );
        drop(own);
        drop(fallback);
    }

    /// A shard whose every frame a host holds (its start not done or
    /// refused) is listed by the pass that keeps it; it is reported once
    /// held an hour, again only every six hours, and its end once a start
    /// lowers the hold and its frames past the window go.
    #[test]
    fn a_shard_held_whole_is_reported_after_an_hour_and_every_six_hours() {
        use std::sync::atomic::AtomicU64;
        fn report(
            state: &mut HashMap<Vec<u8>, HeldAll>,
            totals: &UnservedTotals,
            now: std::time::Instant,
        ) -> String {
            captured(|| report_held_all(state, totals, now, "w"))
        }
        const WARN: &str = "every frame of a shard stays on this store";
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let pinned = vec![13u8; 35];
        serve(&s, &pinned, 400, 3 * DAY);
        let core = 91_071;
        let cursor = Arc::new(AtomicU64::new(300));
        let committed: PinTips = Arc::new(|pin| Some(vec![(pin.filter.clone(), 390)]));
        let (served, tips) = (worker_served(core), worker_tips(core, committed));
        let pass = UnservedPass {
            idle: None,
            hold: engine_hold(),
            ..served_pass(false)
        };
        let mut resume = None;
        let whole = quil_engine::frame_retention::pin(core, &pinned, 0, &cursor, None);

        let held = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        assert_eq!(frames(&s, &pinned, 400), 400, "a start's hold keeps all");
        assert_eq!(
            held.held_all,
            HashSet::from([pinned.clone()]),
            "the pass lists the shard held whole: {held:?}"
        );
        let mut state = HashMap::new();
        let t0 = std::time::Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        assert!(!report(&mut state, &held, at(0)).contains(WARN));
        assert!(
            !report(&mut state, &held, at(3_599)).contains(WARN),
            "not before an hour"
        );
        let first = report(&mut state, &held, at(3_600));
        assert!(
            first.contains(WARN) && first.contains("held_secs=3600"),
            "reported once held an hour: {first}"
        );
        assert!(
            !report(&mut state, &held, at(3_600 + 6 * 3_600 - 1)).contains(WARN),
            "not again within six hours"
        );
        assert!(
            report(&mut state, &held, at(3_600 + 6 * 3_600)).contains(WARN),
            "again after six hours"
        );

        let started = quil_engine::frame_retention::pin(core, &pinned, 100, &cursor, None);
        drop(whole);
        let lowered = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        assert_eq!(frames(&s, &pinned, 400), 301, "{lowered:?}");
        assert!(lowered.held_all.is_empty(), "{lowered:?}");
        let end = report(&mut state, &lowered, at(8 * 3_600));
        assert!(
            end.contains("a shard held whole is no longer"),
            "its end is reported: {end}"
        );
        assert!(state.is_empty());

        // Held from frame 100 with nothing left below it to go: held, not
        // held whole, and its floor named in the pass summary.
        let mut again = UnservedTotals::default();
        let summary = captured(|| {
            again = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        });
        assert_eq!(frames(&s, &pinned, 400), 301, "{again:?}");
        assert_eq!(
            (again.held, again.served_pruned),
            (1, 0),
            "held from its floor, nothing pruned: {again:?}"
        );
        assert!(
            again.held_all.is_empty(),
            "a shard held from frame 100 is not held whole: {again:?}"
        );
        assert!(
            summary.contains("held_shards=1")
                && summary.contains(&format!("held_floors={}:100", hex::encode(&pinned))),
            "the pass summary names the pin floor: {summary}"
        );
        drop(started);
    }

    /// A pass that logged its start or an overrun logs its end even when
    /// it pruned nothing and no engine pins a shard: here the shard stops
    /// being listed once the pass has announced itself, as when the
    /// engine that pinned it dropped mid-pass.
    #[test]
    fn a_pass_that_announced_itself_logs_its_end_without_a_pin() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let filter = vec![60u8; 35];
        serve(&s, &filter, 400, 3 * DAY);
        let set: HashSet<Vec<u8>> = [filter.clone()].into();
        // The pass's listing, then the dry step's check at deletion, see
        // the shard; the real step's check does not.
        let calls = AtomicUsize::new(0);
        let listed = move || (calls.fetch_add(1, Ordering::SeqCst) < 2).then(|| set.clone());
        let pass = UnservedPass {
            idle: None,
            ..served_pass(false)
        };
        let mut resume = None;
        let mut done = UnservedTotals::default();
        let text = captured(|| {
            done = prune_unserved(&s, &listed, &all_committed, &pass, &mut resume, "w");
        });
        assert!(
            done.served_pruned == 0 && done.held_floors.is_empty(),
            "nothing was pruned or pinned: {done:?}"
        );
        assert!(
            text.contains("pruning") && text.contains("running long"),
            "the pass announced itself and overran: {text}"
        );
        assert!(
            text.contains("shard frame pass finished"),
            "a pass that announced itself logs its end: {text}"
        );
    }

    /// A pass names every pinned shard with its floor, lowest floor first
    /// and a tie by filter: ten shards, more than the eight it once named.
    #[test]
    fn a_pass_names_each_pinned_shards_floor_lowest_first() {
        use std::sync::atomic::AtomicU64;
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let core = 91_091;
        let cursor = Arc::new(AtomicU64::new(300));
        // Floors out of filter order, two of them equal.
        let floors = [9u64, 4, 4, 10, 7, 2, 8, 1, 6, 3];
        let filters: Vec<Vec<u8>> = (0..floors.len()).map(|k| vec![40 + k as u8; 35]).collect();
        let pins: Vec<_> = filters
            .iter()
            .zip(floors)
            .map(|(filter, floor)| {
                serve(&s, filter, 20, 3 * DAY);
                quil_engine::frame_retention::pin(core, filter, floor, &cursor, None)
            })
            .collect();
        let committed: PinTips = Arc::new(|pin| Some(vec![(pin.filter.clone(), 390)]));
        let (served, tips) = (worker_served(core), worker_tips(core, committed));
        let pass = UnservedPass {
            idle: None,
            hold: engine_hold(),
            ..served_pass(false)
        };
        let mut resume = None;
        let mut done = UnservedTotals::default();
        let summary = captured(|| {
            done = prune_unserved(&s, served.as_ref(), tips.as_ref(), &pass, &mut resume, "w");
        });
        let expected = [7usize, 5, 9, 1, 2, 8, 4, 6, 0, 3]
            .map(|k| format!("{}:{}", hex::encode(&filters[k]), floors[k]))
            .join(",");
        assert!(
            summary.contains("held_shards=10")
                && summary.contains(&format!("held_floors={expected} ")),
            "every pinned shard by its floor, lowest first: {done:?} {summary}"
        );
        drop(pins);
    }

    /// Past [`HELD_FLOORS_LOGGED`] pinned shards a summary names the lowest
    /// floors and how many more, in a bounded line; below it, all of them.
    #[test]
    fn a_pass_summary_names_the_lowest_floors_and_how_many_more() {
        let floors: Vec<(Vec<u8>, u64)> = (0..HELD_FLOORS_LOGGED as u64 + 2)
            .map(|n| (vec![n as u8; 35], 10_000_000 + n))
            .collect();
        let entry = |n: usize| format!("{}:{}", hex::encode(&floors[n].0), floors[n].1);
        let text = held_floors_text(&floors);
        let named: Vec<&str> = text.split(',').collect();
        assert_eq!(
            named.len(),
            HELD_FLOORS_LOGGED + 1,
            "the lowest floors and how many more: {text}"
        );
        assert_eq!(named[0], entry(0));
        assert_eq!(named[HELD_FLOORS_LOGGED - 1], entry(HELD_FLOORS_LOGGED - 1));
        assert_eq!(named[HELD_FLOORS_LOGGED], "+2 more", "{text}");
        assert!(text.len() <= 3 * 1024, "a bounded line: {}", text.len());
        let fit = held_floors_text(&floors[..HELD_FLOORS_LOGGED]);
        assert_eq!(
            fit.split(',').count(),
            HELD_FLOORS_LOGGED,
            "all named when they fit: {fit}"
        );
        assert!(!fit.contains("more"), "{fit}");
    }

    /// A pruner whose store closes (its worker stopped) while it reports a
    /// shard, held whole or held back by GLOBAL, logs the end of each and
    /// stops.
    #[test]
    fn a_pruner_whose_store_closes_logs_the_end_of_each_open_warning() {
        use std::sync::atomic::AtomicU64;
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let s = Arc::new(s);
        let (whole, behind) = (vec![15u8; 35], vec![16u8; 35]);
        serve(&s, &whole, 400, 3 * DAY);
        serve(&s, &behind, 400, 3 * DAY);
        let core = 91_101;
        let cursor = Arc::new(AtomicU64::new(390));
        let held = quil_engine::frame_retention::pin(core, &whole, 0, &cursor, None);
        let lag = quil_engine::frame_retention::pin(core, &behind, 300, &cursor, None);
        let lagging = behind.clone();
        let committed: PinTips = Arc::new(move |pin| {
            let tip = if pin.filter == lagging { 50 } else { 390 };
            Some(vec![(pin.filter.clone(), tip)])
        });
        let mut run = FramePrunerRun {
            clock: Arc::downgrade(&s),
            served: worker_served(core),
            tips: worker_tips(core, committed),
            pass: UnservedPass {
                idle: None,
                hold: engine_hold(),
                ..served_pass(false)
            },
            keep: Duration::from_secs(SERVED_KEEP_MIN_SECS),
            label: "worker-91101".to_string(),
            resume: None,
            lagging: HashSet::new(),
            held_all: HashMap::new(),
            damage: DamageWatch::new("shard frame prune"),
        };
        let t0 = std::time::Instant::now();
        let first = captured(|| assert!(run.wake(t0)));
        assert!(
            first.contains("GLOBAL has not committed") && first.contains(&hex::encode(&behind)),
            "the lag is reported: {first}"
        );
        let hour = captured(|| assert!(run.wake(t0 + HELD_ALL_WARN_AFTER)));
        assert!(
            hour.contains("every frame of a shard stays on this store")
                && hour.contains(&hex::encode(&whole)),
            "the whole hold is reported: {hour}"
        );

        drop(s);
        let mut stopped = false;
        let end = captured(|| stopped = !run.wake(t0 + 2 * HELD_ALL_WARN_AFTER));
        assert!(stopped, "no store: the pruner stops");
        let ended = |message: &str, filter: &[u8]| {
            end.lines().any(|line| {
                line.contains(message)
                    && line.contains(&format!("shard={}", hex::encode(filter)))
                    && line.contains("store=worker-91101")
                    && line.contains("ended=\"store_closed\"")
            })
        };
        assert!(
            ended("a shard held whole is reported no longer", &whole)
                && end.contains("held_secs=7200"),
            "the whole hold's end: {end}"
        );
        assert!(
            ended(
                "a served shard GLOBAL held back is reported no longer",
                &behind
            ),
            "the lag's end: {end}"
        );
        assert!(run.held_all.is_empty() && run.lagging.is_empty());
        drop((held, lag));
    }

    use quil_forest::{storage_health, StoreRole};

    /// Flip a byte of `needle`, stored once in the table files of the store at
    /// `dir`, so reads of its block fail their checksum; again repairs it.
    fn flip_in_table(dir: &std::path::Path, needle: &[u8]) {
        let mut flipped = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "sst") {
                continue;
            }
            let mut bytes = std::fs::read(&path).unwrap();
            // The byte flipped is the last, so the search for the rest still
            // finds it damaged.
            let rest = &needle[..needle.len() - 1];
            let found: Vec<usize> = bytes
                .windows(rest.len())
                .enumerate()
                .filter_map(|(at, window)| (window == rest).then_some(at + rest.len()))
                .collect();
            for at in &found {
                bytes[*at] ^= 0xff;
            }
            if !found.is_empty() {
                flipped += found.len();
                // In place: the store holds the file open.
                let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                std::io::Write::write_all(&mut file, &bytes).unwrap();
            }
        }
        assert_eq!(flipped, 1, "the value is in one table file, once");
    }

    /// `len` bytes that do not compress.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// Every line a damaged block of `role`'s store gets: what it is, the
    /// cause and the next step, not a bare retry.
    fn assert_damage_reported(lines: &str, role: StoreRole) {
        assert!(
            lines.matches("store block damaged").count() == 1
                && lines.contains(storage_health::CORRUPTION_CAUSE)
                && lines.contains(&storage_health::corruption_next_step(Some(role)))
                && !lines.contains("retrying next pass")
                && !lines.contains("a restart resumes it"),
            "the damage is reported with its cause and next step: {lines}"
        );
        assert!(storage_health::store_damaged(role), "the notice is on");
    }

    fn frame_runner(clock: &Arc<quil_store::RocksClockStore>) -> FramePrunerRun {
        FramePrunerRun {
            clock: Arc::downgrade(clock),
            served: Arc::new(|| Some(HashSet::new())),
            tips: Arc::new(all_committed),
            pass: pass(u64::MAX),
            keep: Duration::from_secs(SERVED_KEEP_MIN_SECS),
            label: "test".to_string(),
            resume: None,
            lagging: HashSet::new(),
            held_all: HashMap::new(),
            damage: DamageWatch::new("shard frame prune"),
        }
    }

    /// A frame prune that meets a damaged block reports it once with its
    /// cause and next step, prunes the other shards, and says when a later
    /// pass no longer meets it.
    #[test]
    fn a_frame_prune_reports_a_damaged_block_and_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let s = Arc::new(s);
        let role = StoreRole::Worker(7_201);
        assert!(s.database().register_store(role));
        let (damaged, healthy) = (vec![15u8; 35], vec![16u8; 35]);
        let stamp = now_ms() - 3 * DAY.as_millis() as i64;
        for (filter, seed) in [(&damaged, 100), (&healthy, 200)] {
            for n in 1..=6 {
                let frame = global::AppShardFrame {
                    header: Some(global::FrameHeader {
                        address: filter.clone(),
                        frame_number: n,
                        timestamp: stamp,
                        output: noise(seed + n, 40_000),
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                s.store_shard_clock_frame_for_serving(&[n as u8; 32], &frame)
                    .unwrap();
            }
        }
        s.database().flush().unwrap();
        flip_in_table(dir.path(), &noise(103, 40_000));
        let mut run = frame_runner(&s);
        let t0 = std::time::Instant::now();
        let first = captured(|| assert!(run.wake(t0)));
        assert_damage_reported(&first, role);
        assert!(first.contains("kept_damaged=1"), "{first}");
        assert_eq!(frames(&s, &healthy, 6), 1, "the other shard is pruned");
        let second = captured(|| assert!(run.wake(t0 + Duration::from_secs(600))));
        assert!(
            !second.contains("store block damaged") && !second.contains("retrying next pass"),
            "bounded: {second}"
        );
        flip_in_table(dir.path(), &noise(103, 40_000));
        let end = captured(|| assert!(run.wake(t0 + Duration::from_secs(1_200))));
        assert_eq!(
            end.matches("store block damage no longer met").count(),
            1,
            "the end is told: {end}"
        );
        assert!(!storage_health::store_damaged(role), "the notice ends");
    }

    /// Another error of a frame prune keeps the plain warning.
    #[test]
    fn a_frame_prune_warns_plainly_of_another_error() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let s = Arc::new(s);
        let role = StoreRole::Worker(7_202);
        assert!(s.database().register_store(role));
        serve(&s, &[15u8; 35], 6, 3 * DAY);
        s.database()
            .refuse_writes("IO error: No space left on device");
        let mut run = frame_runner(&s);
        let lines = captured(|| assert!(run.wake(std::time::Instant::now())));
        assert!(
            lines.contains("shard frame prune failed; retrying next pass")
                && !lines.contains("store block damaged"),
            "the plain warning: {lines}"
        );
        assert!(!storage_health::store_damaged(role));
    }

    /// A GLOBAL candidate prune that meets a damaged block reports it, and
    /// the pass after its repair ends the report.
    #[test]
    fn a_candidate_prune_reports_a_damaged_block() {
        use quil_store::encoding;
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let db = s.database();
        let role = StoreRole::Worker(7_203);
        assert!(db.register_store(role));
        for index in [
            encoding::clock_global_latest_index(),
            encoding::global_materialized_cursor_key(),
        ] {
            db.put(index, 1_000u64.to_be_bytes()).unwrap();
        }
        for n in 1..=3 {
            db.put(encoding::clock_global_frame_key(n), b"frame")
                .unwrap();
            db.put(
                encoding::clock_global_frame_candidate_key(n, &[7; 32]),
                noise(300 + n, 40_000),
            )
            .unwrap();
        }
        db.flush().unwrap();
        flip_in_table(dir.path(), &noise(302, 40_000));
        let mut damage = DamageWatch::new("GLOBAL candidate prune");
        let lines = captured(|| prune_candidates(&s, 10, "test", &mut damage));
        assert_damage_reported(&lines, role);
        flip_in_table(dir.path(), &noise(302, 40_000));
        let end = captured(|| prune_candidates(&s, 10, "test", &mut damage));
        assert!(
            end.contains("store block damage no longer met") && end.contains("pruned=3"),
            "{end}"
        );
        db.put(
            encoding::clock_global_frame_candidate_key(1, &[7; 32]),
            b"candidate",
        )
        .unwrap();
        db.refuse_writes("IO error: No space left on device");
        let other = captured(|| prune_candidates(&s, 10, "test", &mut damage));
        assert!(
            other.contains("GLOBAL candidate prune failed; retrying next pass")
                && !other.contains("store block damaged"),
            "the plain warning: {other}"
        );
    }

    /// A GLOBAL request prune reports damage, warns plainly of another
    /// error, and ends the report when it succeeds.
    #[test]
    fn a_request_prune_reports_a_damaged_block() {
        use quil_types::error::QuilError;
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let role = StoreRole::Worker(7_204);
        assert!(s.database().register_store(role));
        let mut damage = DamageWatch::new("GLOBAL request prune");
        let started = std::time::Instant::now();
        let mut report =
            |outcome| captured(|| report_request_prune(&s, outcome, started, "test", &mut damage));
        let other = report(Err(QuilError::Store("IO error: gone".into())));
        assert!(
            other.contains("GLOBAL request prune failed; retrying next pass")
                && !storage_health::store_damaged(role),
            "the plain warning: {other}"
        );
        let lines = report(Err(QuilError::Store("Corruption: bad block".into())));
        assert_damage_reported(&lines, role);
        let withheld = report(Ok(quil_store::RequestPrune {
            frames: 1,
            withheld: true,
            ..Default::default()
        }));
        assert!(
            withheld.matches("disk space not reclaimed").count() == 1
                && withheld.contains("reclaim=\"withheld\""),
            "{withheld}"
        );
        report(Ok(quil_store::RequestPrune::default()));
        assert!(
            storage_health::store_damaged(role),
            "a pass that read no head does not end the report"
        );
        let failed = report(Ok(quil_store::RequestPrune {
            retained_from: Some(4),
            frames: 1,
            compaction_failed: Some("Corruption: bad block".into()),
            ..Default::default()
        }));
        assert!(
            failed.contains("reclaim=\"failed\"") && storage_health::store_damaged(role),
            "nor does one whose compaction failed: {failed}"
        );
        let end = report(Ok(quil_store::RequestPrune {
            retained_from: Some(5),
            ..Default::default()
        }));
        assert!(end.contains("store block damage no longer met"), "{end}");
        assert!(!storage_health::store_damaged(role));
    }

    /// The one staged cleanup of a run that meets a damaged block reports
    /// it, and it stays reported: nothing retries it before a restart.
    #[test]
    fn a_staged_cleanup_reports_a_damaged_block() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let db = s.database();
        let role = StoreRole::Worker(7_205);
        assert!(db.register_store(role));
        for n in 1..=3 {
            let key = quil_store::encoding::clock_shard_staged_key(&[n as u8; 32], n);
            db.put(key, noise(400 + n, 40_000)).unwrap();
        }
        db.flush().unwrap();
        flip_in_table(dir.path(), &noise(402, 40_000));
        let lines = captured(|| prune_staged(&db.downgrade(), "test"));
        assert_damage_reported(&lines, role);
        assert!(
            lines.contains("not tried again before a restart") && !lines.contains("next pass"),
            "the one line promises no other: {lines}"
        );
    }

    /// Frames 1..=6 of `filter`, three days old, with bodies of their own.
    fn serve_bodies(s: &quil_store::RocksClockStore, filter: &[u8], seed: u64) {
        let stamp = now_ms() - 3 * DAY.as_millis() as i64;
        for n in 1..=6 {
            let frame = global::AppShardFrame {
                header: Some(global::FrameHeader {
                    address: filter.to_vec(),
                    frame_number: n,
                    timestamp: stamp,
                    output: noise(seed + n, 40_000),
                    ..Default::default()
                }),
                ..Default::default()
            };
            s.store_shard_clock_frame_for_serving(&[n as u8; 32], &frame)
                .unwrap();
        }
    }

    /// Two shards share a table file and one has a damaged block: the pass
    /// that meets it prunes the other without compacting, so the store still
    /// writes, and says once that the space stays taken.
    #[test]
    fn a_frame_prune_that_meets_damage_does_not_compact() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let s = Arc::new(s);
        assert!(s.database().register_store(StoreRole::Worker(7_206)));
        // The healthy shard sorts first: it is pruned before the damage.
        serve_bodies(&s, &[15u8; 35], 600);
        serve_bodies(&s, &[16u8; 35], 700);
        s.database().flush().unwrap();
        flip_in_table(dir.path(), &noise(703, 40_000));
        let mut run = frame_runner(&s);
        run.pass.reclaim_at = 1;

        let lines = captured(|| assert!(run.wake(std::time::Instant::now())));

        assert_eq!(frames(&s, &[15u8; 35], 6), 1, "the healthy shard is pruned");
        s.database()
            .put(b"probe", b"1")
            .expect("the pass leaves the damaged store writing");
        assert!(
            lines.matches("disk space not reclaimed").count() == 1 && lines.contains("compacted=0"),
            "the space left taken is told once: {lines}"
        );
    }

    /// The same when the pass itself meets no damage, but an earlier cleanup
    /// did; once that report ends, a pass compacts again.
    #[test]
    fn a_frame_prune_does_not_compact_a_store_known_to_be_damaged() {
        let dir = tempfile::tempdir().unwrap();
        let (_db, s) = open(dir.path());
        let s = Arc::new(s);
        let db = s.database();
        assert!(db.register_store(StoreRole::Worker(7_207)));
        serve_bodies(&s, &[15u8; 35], 800);
        let staged = quil_store::encoding::clock_shard_staged_key(&[1; 32], 1);
        db.put(&staged, noise(900, 40_000)).unwrap();
        db.flush().unwrap();
        flip_in_table(dir.path(), &noise(900, 40_000));
        let error = db.get(&staged).unwrap_err().to_string();
        let mut other = DamageWatch::new("test cleanup");
        let now = std::time::Instant::now();
        assert!(other.failed(Some(db), &error, now));
        let mut run = frame_runner(&s);
        run.pass.reclaim_at = 1;

        let lines = captured(|| assert!(run.wake(now)));

        assert_eq!(frames(&s, &[15u8; 35], 6), 1);
        db.put(b"probe", b"1")
            .expect("the pass leaves the damaged store writing");
        assert!(
            lines.matches("disk space not reclaimed").count() == 1 && lines.contains("compacted=0"),
            "the space left taken is told once: {lines}"
        );
        flip_in_table(dir.path(), &noise(900, 40_000));
        other.succeeded(now);
        serve_bodies(&s, &[17u8; 35], 850);
        let lines = captured(|| assert!(run.wake(now)));
        assert!(
            lines.contains("compacted=1") && !lines.contains("disk space not reclaimed"),
            "{lines}"
        );
        db.put(b"probe", b"2").unwrap();
    }
}
