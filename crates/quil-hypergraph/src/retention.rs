//! Background pruning of superseded tree versions, blob versions and index
//! entries, so a node's store stops growing with every commit. On by default
//! on every node (`QUIL_PRUNE_RETAINED_VERSIONS=0` turns it off). Archives
//! prune only GLOBAL state: application subtrees may need an older certified
//! checkpoint to recover an idle shard. GLOBAL frames are retained separately.
//! Which trees are prunable is decided by
//! [`HypergraphCrdt::prune_retaining`], which keeps the retained roots readable
//! and leaves any tree whose history it cannot read alone.
use std::sync::{Arc, Weak};
use std::time::Duration;

use quil_forest::storage_health::DamageWatch;

use crate::HypergraphCrdt;

/// An archive serves application checkpoints that can outlive the usual
/// retention window. Until those checkpoints are pinned, prune GLOBAL only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionScope {
    All,
    Global,
}

impl RetentionScope {
    pub(crate) fn includes(self, tree: &[u8]) -> bool {
        self == Self::All || tree.get(..32) == Some([0xff; 32].as_slice())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub scope: RetentionScope,
    /// Frames of each tree's own history kept resolvable and readable.
    pub retain_frames: u64,
    pub interval: Duration,
    /// Blob versions deleted per pass; the next pass continues.
    pub max_blob_deletes: usize,
    /// Superseded forest nodes deleted per pass; `None` has no pass limit.
    /// A node deletion also removes its size and stale-index records.
    pub max_node_deletes: Option<usize>,
    /// Superseded JMT leaf values deleted per pass, or `None` to keep them.
    /// On whenever retained-version pruning is (`QUIL_PRUNE_JMT_VALUES=0`
    /// keeps them).
    pub max_value_deletes: Option<usize>,
}

/// What one retention pass reclaimed, read and held.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionPass {
    /// Trees whose superseded nodes were all reclaimed.
    pub trees: usize,
    pub nodes: usize,
    pub values: usize,
    /// Superseded blob versions deleted.
    pub blobs: usize,
    /// Trees the pass left once its node budget was spent: the one it cut
    /// short and each it had not reached yet, whether or not it holds
    /// superseded nodes. The next pass resumes them.
    pub trees_left: usize,
    /// Root-version index entries deleted.
    pub roots: usize,
    /// Index entries, blob-version keys and leaf-value records read without
    /// the commit lock.
    pub scanned: usize,
    /// Holds of the store's commit lock.
    pub holds: usize,
    /// The longest hold, and all of them together.
    pub max_hold: Duration,
    pub held: Duration,
    /// What the longest hold spent its time on.
    pub longest: HoldSteps,
    /// Holds of [`LONG_HOLD`] or longer.
    pub long_holds: usize,
    /// Holds that ended with another thread waiting for the lock.
    pub yields: usize,
    /// How long the scans without the lock took.
    pub scan: Duration,
    /// Live replans of a scope's index under the lock, and the longest.
    pub replans: usize,
    pub max_replan: Duration,
    /// Trees refused and warned about because their watermark lay above
    /// their head.
    pub refused_trees: usize,
    /// Forest scans or prune batches that failed. Offline maintenance must
    /// not mistake an empty result after an error for exhausted history.
    pub failures: usize,
    /// The first of those that met a damaged block of the store's files.
    pub damage: Option<String>,
    /// A tree was wiped or its head dropped during the pass, which ended it;
    /// the next pass plans afresh.
    pub abandoned: bool,
}

/// The time of one hold of the commit lock, by step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HoldSteps {
    /// Planning again from the live index.
    pub replan: Duration,
    /// Waiting for the database's write barrier, which other writers hold.
    pub barrier: Duration,
    /// Writing the deletions.
    pub write: Duration,
}

impl HoldSteps {
    /// The rest of a hold that took `hold`: finding and reading the versions
    /// to delete.
    pub fn seek(&self, hold: Duration) -> Duration {
        hold.saturating_sub(self.replan + self.barrier + self.write)
    }
}

impl RetentionPass {
    /// Count one hold of the commit lock.
    pub(crate) fn held(&mut self, hold: Duration, steps: HoldSteps) {
        self.holds += 1;
        self.held += hold;
        if hold >= LONG_HOLD {
            self.long_holds += 1;
        }
        if hold > self.max_hold {
            self.max_hold = hold;
            self.longest = steps;
        }
    }

    /// Whether the pass deleted nothing.
    fn reclaimed_nothing(&self) -> bool {
        self.trees == 0 && self.nodes == 0 && self.values == 0 && self.blobs == 0 && self.roots == 0
    }

    /// Whether the pass is worth its own log lines: it deleted something,
    /// its scans were slow, a hold was long, or it ended early.
    fn notable(&self) -> bool {
        self.nodes + self.values + self.blobs + self.roots > 0
            || self.scan >= SLOW_SCAN
            || self.long_holds > 0
            || self.abandoned
    }

    /// Count the failed `work` of one tree or keyspace, which the pass goes
    /// on past. False when it met a damaged block of `db`, kept in `damage`
    /// for the caller to report; true leaves the line to the failing site.
    pub(crate) fn tree_failed(
        &mut self,
        db: Option<&quil_forest::CoordinatedDb>,
        work: impl FnOnce() -> String,
        error: &str,
    ) -> bool {
        self.failures += 1;
        if !db.is_some_and(|db| db.read_damage(error)) {
            return true;
        }
        self.damage
            .get_or_insert_with(|| format!("{}: {error}", work()));
        false
    }
}

/// Report what `outcome`, a pass under `policy` over `db`, says of damaged
/// blocks, or that the pass failed for another cause.
fn report_damage(
    watch: &mut DamageWatch,
    policy: &RetentionPolicy,
    db: Option<&quil_forest::CoordinatedDb>,
    outcome: &quil_types::error::Result<RetentionPass>,
    label: &str,
    now: std::time::Instant,
) {
    match outcome {
        Ok(pass) => match &pass.damage {
            Some(error) => {
                watch.failed(db, error, now);
            }
            // Only a pass that went over every tree tells the damage is gone.
            None if pass.failures == 0 && !pass.abandoned && !policy.exhausted(pass) => {
                watch.succeeded(now)
            }
            None => {}
        },
        Err(error) => {
            if !watch.failed(db, &error.to_string(), now) {
                tracing::warn!(store = %label, %error, "retained-version prune failed; retrying next pass");
            }
        }
    }
}

/// How a retention pass sizes its holds of the commit lock. The default is
/// the production pacing; tests shrink it to cover work resumed across holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPacing {
    /// A hold ends once it has lasted this long, after at least one chunk.
    pub hold: Duration,
    /// The pause between two holds.
    pub pause: Duration,
    /// Vertices or leaf keys per store call inside a hold.
    pub chunk: usize,
    /// Stale node records per write batch inside a hold.
    pub node_batch: usize,
}

impl Default for RetentionPacing {
    fn default() -> Self {
        Self {
            hold: HOLD_BUDGET,
            pause: HOLD_PAUSE,
            chunk: 64,
            node_batch: 4096,
        }
    }
}

/// A step of a retention pass, as
/// [`HypergraphCrdt::prune_retaining_paced`] reaches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionStep {
    /// The index is read: at most `trees` trees and `keyspaces` blob
    /// keyspaces are pruned. Their scans, without the commit lock, follow.
    Planned {
        trees: usize,
        keyspaces: usize,
        index_entries: usize,
    },
    /// The scans are done: `blob_vertices` vertices and `value_keys` leaf
    /// keys hold superseded versions, `scanned` keys were read in `scan`.
    /// The deletions follow, in short holds of the commit lock.
    Scanned {
        blob_vertices: usize,
        value_keys: usize,
        scanned: usize,
        scan: Duration,
    },
    /// One hold of the commit lock ended after `hold`.
    Held { hold: Duration },
}

/// The longest a retention pass holds a store's commit lock at once, give or
/// take one chunk of work: a commit or a read waits at most about this long
/// for it.
pub const HOLD_BUDGET: Duration = Duration::from_millis(100);
/// The pause between two holds, so commits and reads queued meanwhile get in.
pub const HOLD_PAUSE: Duration = Duration::from_millis(5);
/// A hold this long is a defect: every commit and execution-record read of
/// the store waited for it.
pub const LONG_HOLD: Duration = Duration::from_secs(5);
/// Scans this long get the pass its own log lines even if it deletes
/// nothing: they read the store's whole versioned keyspace.
pub const SLOW_SCAN: Duration = Duration::from_secs(5);

impl RetentionPolicy {
    /// Existing retention on regular masters and workers.
    pub const DEFAULT_RETAIN_FRAMES: u64 =
        crate::SNAPSHOT_MAX_GENERATIONS as u64 + quil_types::consensus::EPOCH_LENGTH_FRAMES;
    /// Two epochs of GLOBAL materialized state on archives.
    pub const ARCHIVE_RETAIN_FRAMES: u64 = 2 * quil_types::consensus::EPOCH_LENGTH_FRAMES;

    pub fn for_archive(archive: bool) -> Self {
        Self {
            scope: if archive {
                RetentionScope::Global
            } else {
                RetentionScope::All
            },
            retain_frames: if archive {
                Self::ARCHIVE_RETAIN_FRAMES
            } else {
                Self::DEFAULT_RETAIN_FRAMES
            },
            interval: Duration::from_secs(600),
            max_blob_deletes: 100_000,
            max_node_deletes: archive.then_some(100_000),
            max_value_deletes: Some(100_000),
        }
    }

    /// The policy for a store, or `None` when pruning is off: see
    /// [`pruning_enabled`]. `QUIL_PRUNE_RETAIN_FRAMES` and
    /// `QUIL_PRUNE_INTERVAL_SECS` override the defaults. A retention below
    /// the sync window is refused.
    pub fn from_env(archive: bool) -> Option<Self> {
        if !pruning_enabled(
            std::env::var("QUIL_PRUNE_RETAINED_VERSIONS")
                .ok()
                .as_deref(),
        ) {
            return None;
        }
        let number = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
        let default = Self::for_archive(archive);
        Some(Self {
            retain_frames: number("QUIL_PRUNE_RETAIN_FRAMES")
                .unwrap_or(default.retain_frames)
                .max(crate::SNAPSHOT_MAX_GENERATIONS as u64),
            interval: Duration::from_secs(
                number("QUIL_PRUNE_INTERVAL_SECS").unwrap_or(600).max(10),
            ),
            max_value_deletes: (std::env::var("QUIL_PRUNE_JMT_VALUES").ok().as_deref()
                != Some("0"))
            .then_some(100_000),
            ..default
        })
    }

    /// Drain an archive's existing backlog in bounded passes instead of
    /// sleeping a full interval after every deletion budget is exhausted.
    /// Failed or abandoned passes keep the normal retry interval.
    fn wait_after(&self, pass: Option<&RetentionPass>) -> Duration {
        let more = self.scope == RetentionScope::Global
            && pass.is_some_and(|pass| !pass.abandoned && self.exhausted(pass));
        if more {
            self.interval.min(Duration::from_secs(10))
        } else {
            self.interval
        }
    }

    /// Whether `pass` spent one of its deletion budgets, so work may be left.
    fn exhausted(&self, pass: &RetentionPass) -> bool {
        !self.spent_budgets(pass).is_empty()
    }

    /// The deletion budgets `pass` spent, by name: `nodes`, `blobs`,
    /// `values`.
    fn spent_budgets(&self, pass: &RetentionPass) -> Vec<&'static str> {
        let spent = |limit: usize, deleted: usize| limit > 0 && deleted >= limit;
        [
            (
                "nodes",
                spent(self.max_node_deletes.unwrap_or(0), pass.nodes),
            ),
            ("blobs", spent(self.max_blob_deletes, pass.blobs)),
            (
                "values",
                spent(self.max_value_deletes.unwrap_or(0), pass.values),
            ),
        ]
        .into_iter()
        .filter_map(|(name, spent)| spent.then_some(name))
        .collect()
    }
}

/// A pruner whose passes spend a deletion budget pass after pass is behind:
/// its store grows by what the budgets leave. Warned once such passes have
/// run in a row for a full policy interval, again at most once per
/// [`BACKLOG_REMIND`], and ended once a pass completes within its budgets.
pub const BACKLOG_REMIND: Duration = Duration::from_secs(3600);

/// The run of consecutive passes that spent a deletion budget.
#[derive(Debug, Default)]
struct BudgetStreak {
    /// Passes in the run, and what they deleted.
    passes: u64,
    nodes: usize,
    values: usize,
    blobs: usize,
    since: Option<std::time::Instant>,
    /// When the run was last warned about.
    warned: Option<std::time::Instant>,
}

/// What a pass did to a [`BudgetStreak`] worth a line.
#[derive(Debug, PartialEq, Eq)]
enum StreakLine {
    /// Still behind: the run so far, the budgets the last pass spent and the
    /// trees its node budget left.
    Behind {
        passes: u64,
        nodes: usize,
        values: usize,
        blobs: usize,
        secs: u64,
        budgets: Vec<&'static str>,
        trees_left: usize,
    },
    /// A warned run ended: the last pass finished within its budgets.
    CaughtUp { passes: u64, secs: u64 },
}

impl BudgetStreak {
    /// Count one pass (`None`: it failed, which neither extends nor ends
    /// the run).
    fn record(
        &mut self,
        policy: &RetentionPolicy,
        pass: Option<&RetentionPass>,
        now: std::time::Instant,
    ) -> Option<StreakLine> {
        let pass = pass.filter(|pass| !pass.abandoned)?;
        let budgets = policy.spent_budgets(pass);
        let secs = |since: Option<std::time::Instant>| {
            since.map_or(0, |since| now.saturating_duration_since(since).as_secs())
        };
        if budgets.is_empty() {
            let run = std::mem::take(self);
            return run.warned.map(|_| StreakLine::CaughtUp {
                passes: run.passes,
                secs: secs(run.since),
            });
        }
        self.passes += 1;
        self.nodes += pass.nodes;
        self.values += pass.values;
        self.blobs += pass.blobs;
        let since = *self.since.get_or_insert(now);
        // An archive reruns a pass that spent a budget after 10 s
        // ([`RetentionPolicy::wait_after`]): a backlog it drains within an
        // interval is not one the pruner is behind on.
        let due = now.saturating_duration_since(since) >= policy.interval
            && self
                .warned
                .is_none_or(|warned| now.saturating_duration_since(warned) >= BACKLOG_REMIND);
        if !due {
            return None;
        }
        self.warned = Some(now);
        Some(StreakLine::Behind {
            passes: self.passes,
            nodes: self.nodes,
            values: self.values,
            blobs: self.blobs,
            secs: secs(Some(since)),
            budgets,
            trees_left: pass.trees_left,
        })
    }
}

/// Log what [`BudgetStreak::record`] returned for the store `label`.
fn log_streak(line: StreakLine, label: &str, policy: &RetentionPolicy) {
    match line {
        StreakLine::Behind {
            passes,
            nodes,
            values,
            blobs,
            secs,
            budgets,
            trees_left,
        } => {
            let budgets = budgets.join(",");
            tracing::warn!(
                store = %label, passes, secs, budgets = %budgets, trees_left, nodes, values, blobs,
                max_node_deletes = policy.max_node_deletes.unwrap_or(0),
                max_blob_deletes = policy.max_blob_deletes,
                max_value_deletes = policy.max_value_deletes.unwrap_or(0),
                scope = "local", action = "watch",
                "retained-version pruning is behind: {passes} passes in a row spent their {budgets} deletion \
                 budget(s), the last leaving {trees_left} trees unfinished or not reached; the store keeps \
                 growing by what each pass leaves; expect this to end as the backlog drains, otherwise \
                 compare the store size line's change with what these passes delete"
            );
        }
        StreakLine::CaughtUp { passes, secs } => {
            tracing::info!(store = %label, passes, secs,
                "retained-version pruning caught up: a pass finished within its deletion budgets");
        }
    }
}

/// Whether retained-version pruning runs for a `QUIL_PRUNE_RETAINED_VERSIONS`
/// setting: `0` turns it off; unset (or anything else) leaves it on, including
/// for archives. Frame history is retained separately from materialized state.
pub fn pruning_enabled(setting: Option<&str>) -> bool {
    setting.map(str::trim) != Some("0")
}

/// `QUIL_SNAPSHOT_PINNED_MAX`: how many of the newest published generations
/// keep a store snapshot (see [`snapshot_pin_limit`]).
pub fn snapshot_pin_limit_from_env() -> Option<usize> {
    snapshot_pin_limit(std::env::var("QUIL_SNAPSHOT_PINNED_MAX").ok().as_deref())
}

/// The pin cap for a `QUIL_SNAPSHOT_PINNED_MAX` setting: unset (or
/// unparseable) is [`DEFAULT_PINNED_GENERATIONS`]; `0` or `off` keeps every
/// retained generation pinned (`None`); any other value is raised to at least
/// [`MIN_PINNED_GENERATIONS`], so a wallet scan has minutes to page through one.
/// Only wallet scans read a generation's snapshot, and each held snapshot keeps
/// every later overwrite and deletion on disk.
pub fn snapshot_pin_limit(setting: Option<&str>) -> Option<usize> {
    match setting.map(str::trim) {
        Some("0") | Some("off") => None,
        Some(value) => Some(
            value
                .parse::<usize>()
                .map_or(DEFAULT_PINNED_GENERATIONS, |limit| {
                    limit.max(MIN_PINNED_GENERATIONS)
                }),
        ),
        None => Some(DEFAULT_PINNED_GENERATIONS),
    }
}

/// About ten minutes of generations at one per 10 s frame.
pub const DEFAULT_PINNED_GENERATIONS: usize = 64;
/// About two and a half minutes of generations at one per 10 s frame.
pub const MIN_PINNED_GENERATIONS: usize = 16;

/// How often a store's pruner summarizes its passes, empty ones included.
const PASS_SUMMARY_INTERVAL: Duration = Duration::from_secs(3600);

/// The passes of one store's pruner since its last summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PassTally {
    passes: u64,
    empty: u64,
    failed: u64,
    trees: usize,
    nodes: usize,
    values: usize,
    blobs: usize,
    roots: usize,
    max_hold: Duration,
}

/// Tallies a pruner's passes and releases them at most once per
/// [`PASS_SUMMARY_INTERVAL`], so a store whose passes find nothing still
/// shows that its pruner runs.
#[derive(Debug)]
struct PassSummary {
    since: std::time::Instant,
    tally: PassTally,
}

impl PassSummary {
    fn new(now: std::time::Instant) -> Self {
        Self {
            since: now,
            tally: PassTally::default(),
        }
    }

    /// Count one pass (`None`: it failed). Returns the tally and its window
    /// once the interval has elapsed, and starts the next window.
    fn record(
        &mut self,
        pass: Option<RetentionPass>,
        now: std::time::Instant,
    ) -> Option<(PassTally, Duration)> {
        let tally = &mut self.tally;
        tally.passes += 1;
        match pass {
            Some(pass) => {
                if pass.reclaimed_nothing() {
                    tally.empty += 1;
                }
                tally.trees += pass.trees;
                tally.nodes += pass.nodes;
                tally.values += pass.values;
                tally.blobs += pass.blobs;
                tally.roots += pass.roots;
                tally.max_hold = tally.max_hold.max(pass.max_hold);
            }
            None => tally.failed += 1,
        }
        let window = now.saturating_duration_since(self.since);
        if window < PASS_SUMMARY_INTERVAL {
            return None;
        }
        self.since = now;
        Some((std::mem::take(&mut self.tally), window))
    }
}

/// The wait before a store's first pass: half an interval plus a random
/// share of one. A node opens all its stores at once, and passes that start
/// together read all their keyspaces at once.
fn first_wait(interval: Duration, label: &str) -> Duration {
    use std::hash::BuildHasher;
    let seed = std::collections::hash_map::RandomState::new().hash_one((
        label,
        std::process::id(),
        std::time::SystemTime::now(),
    ));
    let interval_ms = interval.as_millis().max(1) as u64;
    Duration::from_millis(interval_ms / 2 + seed % interval_ms)
}

/// Prune `crdt` every `policy.interval`, the first time after [`first_wait`],
/// until it is dropped. A pass exhausting a deletion budget resumes after
/// at most ten seconds to drain the backlog without unbounded batches.
pub fn spawn_retention_pruner(crdt: &Arc<HypergraphCrdt>, policy: RetentionPolicy, label: String) {
    let crdt: Weak<HypergraphCrdt> = Arc::downgrade(crdt);
    let mut summary = PassSummary::new(std::time::Instant::now());
    let mut wait = first_wait(policy.interval, &label);
    let mut damage = DamageWatch::new("retained-version prune");
    let mut streak = BudgetStreak::default();
    let spawned = std::thread::Builder::new().name(format!("prune-{label}")).spawn(move || loop {
        std::thread::sleep(wait);
        let started = std::time::Instant::now();
        let Some(crdt) = crdt.upgrade() else {
            damage.closed(started);
            return;
        };
        let mut announced = false;
        let outcome = crdt.prune_retaining_policy(
            &policy,
            &mut |step| {
                // Announced once the scans show deletions to make, or were
                // slow; a pass finding nothing quickly only counts in the
                // summary.
                if let RetentionStep::Scanned { blob_vertices, value_keys, scanned, scan } = step {
                    if blob_vertices > 0 || value_keys > 0 || scan >= SLOW_SCAN {
                        announced = true;
                        tracing::info!(store = %label, blob_vertices, value_keys, scanned,
                            scan_ms = scan.as_millis() as u64,
                            "retained-version prune scanned without the store's commit lock; deleting in short holds of it");
                    }
                }
            },
        );
        report_damage(
            &mut damage,
            &policy,
            crdt.forest_store().as_ref(),
            &outcome,
            &label,
            std::time::Instant::now(),
        );
        let pass = match outcome {
            Ok(pass) => {
                let ms = started.elapsed().as_millis() as u64;
                let max_hold_ms = pass.max_hold.as_millis() as u64;
                if announced || pass.notable() {
                    let RetentionPass { trees, nodes, values, blobs, roots, scanned, holds, long_holds, abandoned,
                        replans, yields, .. } = pass;
                    tracing::info!(store = %label, trees, nodes, values, blobs, roots, scanned, holds, max_hold_ms,
                        long_holds, yields, held_ms = pass.held.as_millis() as u64, replans, max_replan_ms = pass.max_replan.as_millis() as u64,
                        scan_ms = pass.scan.as_millis() as u64, abandoned, ms, "pruned retained versions");
                }
                if pass.long_holds > 0 {
                    // The steps of the longest hold.
                    let ms_of = |step: Duration| step.as_millis() as u64;
                    tracing::warn!(store = %label, max_hold_ms, max_replan_ms = ms_of(pass.longest.replan),
                        max_seek_ms = ms_of(pass.longest.seek(pass.max_hold)), max_write_ms = ms_of(pass.longest.write),
                        max_barrier_ms = ms_of(pass.longest.barrier), long_holds = pass.long_holds, holds = pass.holds, ms,
                        scope = "local", action = "report",
                        "retained-version pruning held this store's commit lock for seconds at once; this store's \
                         commits and execution-record reads waited for it; a slow disk lengthens it, otherwise \
                         report this line");
                }
                Some(pass)
            }
            Err(_) => None,
        };
        wait = policy.wait_after(pass.as_ref());
        if let Some(line) = streak.record(&policy, pass.as_ref(), std::time::Instant::now()) {
            log_streak(line, &label, &policy);
        }
        if let Some((tally, window)) = summary.record(pass, std::time::Instant::now()) {
            let PassTally { passes, empty, failed, trees, nodes, values, blobs, roots, max_hold } = tally;
            tracing::info!(
                store = %label, window_s = window.as_secs(), passes, empty, failed, trees, nodes, values, blobs,
                roots, max_hold_ms = max_hold.as_millis() as u64, "retained-version pruning summary",
            );
        }
    });
    if let Err(error) = spawned {
        tracing::warn!(%error, "retained-version pruner not started");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_steps_kept_are_those_of_the_longest_hold() {
        let steps = |secs| HoldSteps {
            replan: Duration::from_secs(secs),
            barrier: Duration::from_secs(1),
            write: Duration::from_secs(2),
        };
        let mut pass = RetentionPass::default();
        for (hold, replan) in [(4, 1), (9, 2), (8, 5)] {
            pass.held(Duration::from_secs(hold), steps(replan));
        }
        assert_eq!(pass.max_hold, Duration::from_secs(9));
        assert_eq!(pass.longest, steps(2));
        assert_eq!(pass.longest.seek(pass.max_hold), Duration::from_secs(4));
        assert_eq!((pass.holds, pass.long_holds), (3, 2));
        assert_eq!(pass.held, Duration::from_secs(21));
    }

    /// Archiving frames must not implicitly retain every materialized state
    /// version. Only an explicit operator setting disables state pruning.
    #[test]
    fn retained_version_pruning_defaults_on_for_every_store() {
        assert!(pruning_enabled(None));
        assert!(pruning_enabled(Some("not a switch")));
        assert!(!pruning_enabled(Some("0")));
        assert!(!pruning_enabled(Some(" 0 ")));
        assert!(pruning_enabled(Some(" 1 ")));
    }

    #[test]
    fn archives_prune_two_epochs_of_global_only_and_regular_policy_is_unchanged() {
        let archive = RetentionPolicy::for_archive(true);
        let regular = RetentionPolicy::for_archive(false);
        assert_eq!(
            archive.retain_frames,
            2 * quil_types::consensus::EPOCH_LENGTH_FRAMES,
        );
        assert!(archive.retain_frames >= crate::SNAPSHOT_MAX_GENERATIONS as u64);
        assert_eq!(
            regular.retain_frames,
            crate::SNAPSHOT_MAX_GENERATIONS as u64 + quil_types::consensus::EPOCH_LENGTH_FRAMES
        );
        assert_eq!(archive.scope, RetentionScope::Global);
        assert_eq!(regular.scope, RetentionScope::All);
        assert_eq!(archive.max_node_deletes, Some(100_000));
        assert_eq!(regular.max_node_deletes, None);
        assert!(archive.scope.includes(&[0xff; 32]));
        assert!(!archive.scope.includes(&[9; 32]));
        assert!(!archive.scope.includes(&[0xff; 31]));
    }

    #[test]
    fn exhausted_budgets_catch_up_but_failures_and_disabled_budgets_do_not_spin() {
        let policy = RetentionPolicy {
            max_blob_deletes: 2,
            max_node_deletes: Some(4),
            max_value_deletes: Some(3),
            ..RetentionPolicy::for_archive(true)
        };
        for pass in [
            RetentionPass {
                blobs: 2,
                ..Default::default()
            },
            RetentionPass {
                values: 3,
                ..Default::default()
            },
            RetentionPass {
                nodes: 4,
                ..Default::default()
            },
        ] {
            assert_eq!(policy.wait_after(Some(&pass)), Duration::from_secs(10));
        }
        for pass in [
            None,
            Some(RetentionPass::default()),
            Some(RetentionPass {
                blobs: 1,
                values: 2,
                ..Default::default()
            }),
            Some(RetentionPass {
                blobs: 2,
                abandoned: true,
                ..Default::default()
            }),
        ] {
            assert_eq!(policy.wait_after(pass.as_ref()), policy.interval);
        }
        let disabled = RetentionPolicy {
            max_blob_deletes: 0,
            max_node_deletes: Some(0),
            max_value_deletes: None,
            ..policy
        };
        assert_eq!(
            disabled.wait_after(Some(&RetentionPass::default())),
            disabled.interval
        );
        let regular = RetentionPolicy::for_archive(false);
        assert_eq!(
            regular.wait_after(Some(&RetentionPass {
                blobs: 100_000,
                ..Default::default()
            })),
            regular.interval
        );
    }

    /// Passes are summarized once the interval has elapsed, empty and failed
    /// passes included, and each summary starts a new window.
    #[test]
    fn pass_summaries_count_every_pass_at_most_once_an_interval() {
        let start = std::time::Instant::now();
        let at = |minutes: u64| start + Duration::from_secs(minutes * 60);
        let mut summary = PassSummary::new(start);
        let found = RetentionPass {
            trees: 1,
            nodes: 2,
            values: 3,
            blobs: 4,
            roots: 5,
            max_hold: Duration::from_millis(7),
            ..RetentionPass::default()
        };
        assert_eq!(summary.record(Some(RetentionPass::default()), at(10)), None);
        assert_eq!(summary.record(None, at(20)), None);
        assert_eq!(summary.record(Some(found), at(50)), None);
        assert_eq!(
            summary.record(Some(RetentionPass::default()), at(60)),
            Some((
                PassTally {
                    passes: 4,
                    empty: 2,
                    failed: 1,
                    trees: 1,
                    nodes: 2,
                    values: 3,
                    blobs: 4,
                    roots: 5,
                    max_hold: Duration::from_millis(7),
                },
                PASS_SUMMARY_INTERVAL
            )),
        );
        assert_eq!(summary.record(Some(RetentionPass::default()), at(70)), None);
        assert_eq!(
            summary.record(Some(RetentionPass::default()), at(125)),
            Some((
                PassTally {
                    passes: 2,
                    empty: 2,
                    ..PassTally::default()
                },
                Duration::from_secs(65 * 60)
            )),
        );
    }

    /// Stores opened together start their passes spread over an interval,
    /// never before half of one.
    #[test]
    fn first_passes_start_spread_over_an_interval() {
        let interval = Duration::from_secs(600);
        let waits: Vec<Duration> = (0..32)
            .map(|store| first_wait(interval, &format!("store-{store}")))
            .collect();
        assert!(waits
            .iter()
            .all(|wait| *wait >= interval / 2 && *wait < interval * 3 / 2));
        let distinct: std::collections::HashSet<_> = waits.iter().collect();
        assert!(distinct.len() > 16, "waits must differ: {waits:?}");
    }

    /// The pin cap defaults to [`DEFAULT_PINNED_GENERATIONS`], can be switched
    /// off, and is never below [`MIN_PINNED_GENERATIONS`].
    #[test]
    fn the_snapshot_pin_cap_defaults_on_and_respects_its_floor() {
        assert_eq!(snapshot_pin_limit(None), Some(DEFAULT_PINNED_GENERATIONS));
        assert_eq!(
            snapshot_pin_limit(Some("not a number")),
            Some(DEFAULT_PINNED_GENERATIONS)
        );
        assert_eq!(snapshot_pin_limit(Some("0")), None);
        assert_eq!(snapshot_pin_limit(Some("off")), None);
        assert_eq!(snapshot_pin_limit(Some("4")), Some(MIN_PINNED_GENERATIONS));
        assert_eq!(snapshot_pin_limit(Some("200")), Some(200));
    }

    /// A pass that met a damaged block is reported as that, another failure
    /// is the plain warning, and only a whole clean pass ends the report.
    #[test]
    fn a_damaged_pass_is_reported_until_a_whole_pass_is_clean() {
        use quil_forest::{storage_health::store_damaged, StoreRole};
        use quil_types::error::QuilError;
        let dir = tempfile::tempdir().unwrap();
        let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
        let role = StoreRole::Worker(7_101);
        assert!(db.register_store(role));
        let policy = RetentionPolicy {
            max_blob_deletes: 2,
            ..RetentionPolicy::for_archive(false)
        };
        let mut watch = DamageWatch::new("retained-version prune");
        let now = std::time::Instant::now();
        let mut report = |outcome: quil_types::error::Result<RetentionPass>| {
            let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let writer = Lines(lines.clone());
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                report_damage(&mut watch, &policy, Some(&db), &outcome, "test", now)
            });
            let bytes = lines.lock().unwrap().clone();
            String::from_utf8(bytes).unwrap()
        };

        let other = report(Err(QuilError::Store("IO error: gone".into())));
        assert!(
            other.contains("retained-version prune failed; retrying next pass")
                && !store_damaged(role),
            "another error is the plain warning: {other}"
        );
        let mut pass = RetentionPass::default();
        assert!(pass.tree_failed(Some(&db), || "tree".into(), "IO error: gone"));
        assert!(!pass.tree_failed(Some(&db), || "tree a".into(), "Corruption: bad block"));
        assert!(!pass.tree_failed(Some(&db), || "tree b".into(), "Corruption: bad block"));
        assert_eq!(pass.failures, 3);
        let tree = report(Ok(pass));
        assert!(
            tree.contains("store block damaged")
                && !tree.contains("retrying next pass")
                && store_damaged(role),
            "a damaged tree is reported: {tree}"
        );
        for partial in [
            RetentionPass {
                blobs: 2,
                ..Default::default()
            },
            RetentionPass {
                failures: 1,
                ..Default::default()
            },
            RetentionPass {
                abandoned: true,
                ..Default::default()
            },
        ] {
            report(Ok(partial));
            assert!(store_damaged(role), "a partial pass does not end it");
        }
        let whole = report(Ok(RetentionPass::default()));
        assert!(
            whole.contains("store block damage no longer met") && !store_damaged(role),
            "a whole pass ends it: {whole}"
        );
        let failed = report(Err(QuilError::Store("Corruption: bad block".into())));
        assert!(
            failed.contains("store block damaged") && !failed.contains("retrying next pass"),
            "a pass that damage ended is reported: {failed}"
        );
    }

    #[derive(Clone)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Passes that spend a budget are a backlog once they have run in a row
    /// for a full policy interval, warned with the trees the node budget
    /// left, then again only after [`BACKLOG_REMIND`]; a failed pass neither
    /// extends nor ends the run, and a pass within its budgets ends a warned
    /// run with one line.
    #[test]
    fn consecutive_budget_spending_passes_warn_once_per_remind_and_end() {
        let policy = RetentionPolicy {
            max_node_deletes: Some(4),
            ..RetentionPolicy::for_archive(true)
        };
        let behind = RetentionPass {
            nodes: 4,
            trees_left: 3,
            ..Default::default()
        };
        let start = std::time::Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let full = policy.interval.as_secs();
        let mut streak = BudgetStreak::default();
        assert_eq!(streak.record(&policy, Some(&behind), at(0)), None);
        assert_eq!(streak.record(&policy, None, at(5)), None);
        assert_eq!(streak.record(&policy, Some(&behind), at(10)), None);
        assert_eq!(
            streak.record(&policy, Some(&behind), at(full)),
            Some(StreakLine::Behind {
                passes: 3,
                nodes: 12,
                values: 0,
                blobs: 0,
                secs: full,
                budgets: vec!["nodes"],
                trees_left: 3,
            })
        );
        assert_eq!(streak.record(&policy, Some(&behind), at(full + 10)), None);
        assert!(matches!(
            streak.record(&policy, Some(&behind), at(full + BACKLOG_REMIND.as_secs())),
            Some(StreakLine::Behind { passes: 5, .. })
        ));
        assert_eq!(
            streak.record(&policy, Some(&RetentionPass::default()), at(5000)),
            Some(StreakLine::CaughtUp {
                passes: 5,
                secs: 5000
            })
        );
        // A new run starts from nothing; an unwarned run ends silently.
        assert_eq!(streak.record(&policy, Some(&behind), at(5010)), None);
        assert_eq!(
            streak.record(&policy, Some(&RetentionPass::default()), at(5020)),
            None
        );
    }

    /// An archive reruns a pass that spent a budget after 10 s: two such
    /// passes that a clean pass follows within the interval drained their
    /// backlog in seconds, and no line calls the pruner behind.
    #[test]
    fn an_archive_backlog_drained_within_an_interval_is_not_behind() {
        let policy = RetentionPolicy::for_archive(true);
        let spent = RetentionPass {
            blobs: policy.max_blob_deletes,
            ..Default::default()
        };
        assert_eq!(
            policy.wait_after(Some(&spent)),
            Duration::from_secs(10),
            "an archive reruns a budget-spending pass after 10 s"
        );
        let start = std::time::Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut streak = BudgetStreak::default();
        let lines = [
            streak.record(&policy, Some(&spent), at(0)),
            streak.record(&policy, Some(&spent), at(10)),
            streak.record(&policy, Some(&RetentionPass::default()), at(20)),
        ];
        assert_eq!(lines, [None, None, None]);
    }
}
