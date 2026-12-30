//! Where one GLOBAL frame's execution spent its time. Every execution takes
//! the times (a clock read per stage, nothing per message); only one that
//! ran longer than [`WARN_AFTER`] logs them, in one line that names the
//! longest stage, what to check, and whether the execution completed.

use std::time::{Duration, Instant};

use quil_hypergraph::{take_commit_timing, thread_row_reads, CommitTiming, ThreadRowReads};

use crate::execution_summary::ExecutionRole;
use crate::stage_clock::WARN_AFTER;

/// The stages of [`crate::frame_materializer::FrameMaterializer`]'s
/// execution of a frame, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Layouts,
    CheckpointStart,
    ForestLock,
    Maintenance,
    ParentRoot,
    HeaderChecks,
    ProofPreverify,
    Messages,
    Outcomes,
    ShardChanges,
    Commit,
    LayoutRefresh,
    EpochPass,
    AltShards,
    RootCommit,
    SealedRoots,
    CheckpointEnd,
    RootRecord,
    RegistryCatchUp,
    Report,
}

impl Stage {
    pub(crate) const ALL: [Self; 20] = [
        Self::Layouts,
        Self::CheckpointStart,
        Self::ForestLock,
        Self::Maintenance,
        Self::ParentRoot,
        Self::HeaderChecks,
        Self::ProofPreverify,
        Self::Messages,
        Self::Outcomes,
        Self::ShardChanges,
        Self::Commit,
        Self::LayoutRefresh,
        Self::EpochPass,
        Self::AltShards,
        Self::RootCommit,
        Self::SealedRoots,
        Self::CheckpointEnd,
        Self::RootRecord,
        Self::RegistryCatchUp,
        Self::Report,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Layouts => "shard layouts",
            Self::CheckpointStart => "execution checkpoint start",
            Self::ForestLock => "forest lock",
            Self::Maintenance => "maintenance and registry catch-up",
            Self::ParentRoot => "parent prover root check",
            Self::HeaderChecks => "shard header checks",
            Self::ProofPreverify => "proof preverify",
            Self::Messages => "messages",
            Self::Outcomes => "request outcomes record",
            Self::ShardChanges => "fees and due shard changes",
            Self::Commit => "CRDT commit",
            Self::LayoutRefresh => "fee, admission and layout refresh",
            Self::EpochPass => "epoch registry pass",
            Self::AltShards => "alt shard updates",
            Self::RootCommit => "prover root commit",
            Self::SealedRoots => "sealed roots index",
            Self::CheckpointEnd => "execution checkpoint end",
            Self::RootRecord => "prover root record",
            Self::RegistryCatchUp => "registry catch-up",
            Self::Report => "report",
        }
    }
}

const STAGES: usize = Stage::ALL.len();

/// The times of one execution, logged when it drops, on an error too: one
/// dropped before [`Self::completed`] ended early in its running stage. The
/// execution stays on the calling thread; work it hands to other threads
/// counts as the stage's own.
pub(crate) struct FrameStages {
    frame: u64,
    role: &'static str,
    completed: bool,
    started: Instant,
    /// The running stage, and since when.
    stage: Stage,
    entered: Instant,
    times: [Duration; STAGES],
    /// This thread's prover-row reads when the running stage began, and the
    /// rows each stage read from the store and their time.
    rows: ThreadRowReads,
    reads: [(u64, Duration); STAGES],
    /// This thread's blocks read from table files, at the start.
    blocks: u64,
    commit: CommitTiming,
    root_commit: CommitTiming,
}

impl FrameStages {
    /// Starts in [`Stage::Layouts`].
    pub(crate) fn start(frame: u64, role: ExecutionRole) -> Self {
        Self::start_in(Stage::Layouts, frame, role.label())
    }

    /// Starts in [`Stage::EpochPass`], for the recovery of a frame whose state
    /// landed before its execution stopped: it runs the stages from there on.
    pub(crate) fn start_recovery(frame: u64) -> Self {
        Self::start_in(Stage::EpochPass, frame, "recovery")
    }

    fn start_in(stage: Stage, frame: u64, role: &'static str) -> Self {
        let now = Instant::now();
        Self {
            frame,
            role,
            completed: false,
            started: now,
            stage,
            entered: now,
            times: [Duration::ZERO; STAGES],
            rows: thread_row_reads(),
            reads: [(0, Duration::ZERO); STAGES],
            blocks: quil_forest::store_io::thread_block_counts().0,
            commit: CommitTiming::default(),
            root_commit: CommitTiming::default(),
        }
    }

    /// Ends the running stage and begins `next`.
    pub(crate) fn enter(&mut self, next: Stage) {
        self.close();
        if matches!(next, Stage::Commit | Stage::RootCommit) {
            // Only this commit's parts: the sum is this thread's.
            let _ = take_commit_timing();
        }
        self.stage = next;
        #[cfg(test)]
        tracing::info!(stage = next.name(), "GLOBAL frame stage entered");
    }

    /// The execution ends without an error.
    pub(crate) fn completed(&mut self) {
        self.completed = true;
    }

    fn close(&mut self) {
        #[cfg(test)]
        self.slow_down();
        let now = Instant::now();
        let rows = thread_row_reads();
        let read = rows.since(self.rows);
        let stage = self.stage as usize;
        self.times[stage] += now.duration_since(self.entered);
        self.reads[stage].0 += read.stored;
        self.reads[stage].1 += read.store_time;
        match self.stage {
            Stage::Commit => self.commit = take_commit_timing(),
            Stage::RootCommit => self.root_commit = take_commit_timing(),
            _ => {}
        }
        self.entered = now;
        self.rows = rows;
    }

    fn longest(&self) -> Stage {
        Stage::ALL
            .into_iter()
            .max_by_key(|stage| self.times[*stage as usize])
            .unwrap_or(Stage::Layouts)
    }

    /// Whose problem the longest stage is, and what to check.
    fn check(&self, longest: Stage) -> &'static str {
        let took = self.times[longest as usize];
        let most = |part: Duration| part * 2 >= took;
        let commit = match longest {
            Stage::Commit => Some(&self.commit),
            Stage::RootCommit => Some(&self.root_commit),
            _ => None,
        };
        if let Some(parts) = commit {
            let prover = &parts.prover_parts;
            if most(parts.lock_wait) {
                return "this node's: another commit held the store; nothing if it stays rare, if \
                        it repeats the drive the store is on";
            }
            if most(parts.write + prover.root_reads + prover.tree.node_read + prover.tree.size_sums)
            {
                return "this node's: the drive its store is on; the commit mostly wrote and read \
                        the store";
            }
            return "this node's: its load (CPU, then drive); the commit parts name the longest \
                    part";
        }
        if most(self.reads[longest as usize].1) {
            return "this node's: the drive its store is on; the stage mostly read prover rows \
                    from the store";
        }
        match longest {
            Stage::ForestLock => {
                "this node's: another writer (a sync or a maintenance pass) held the forest; \
                 nothing if it stays rare"
            }
            Stage::HeaderChecks | Stage::ProofPreverify | Stage::Messages => {
                "the frame's if other nodes executing GLOBAL frames were as slow on it, else this \
                 node's load (CPU, drive, proof worker); a line on the execution's pacing budget \
                 names the message type"
            }
            Stage::CheckpointStart | Stage::Outcomes | Stage::AltShards => {
                "this node's: the drive its store is on; the stage is a small store write"
            }
            _ => {
                "this node's: its load (CPU, drive reads); the stage's work is this node's own, \
                 not the frame's messages"
            }
        }
    }
}

impl Drop for FrameStages {
    fn drop(&mut self) {
        self.close();
        let total = self.started.elapsed();
        #[cfg(test)]
        tests::LAST_TIMES.set(Some(self.times));
        if total < WARN_AFTER {
            return;
        }
        let ms = |duration: Duration| duration.as_millis() as u64;
        // A stage the frame ended before has no time.
        let stages: Vec<_> = Stage::ALL
            .into_iter()
            .map(|stage| (stage.name(), self.times[stage as usize]))
            .filter(|(_, took)| !took.is_zero())
            .map(|(name, took)| (name, ms(took)))
            .collect();
        let longest = self.longest();
        let outcome = if self.completed {
            "completed".to_owned()
        } else {
            format!("ended early in {}", self.stage.name())
        };
        let (rows, rows_time) = self
            .reads
            .iter()
            .fold((0, Duration::ZERO), |(rows, time), read| {
                (rows + read.0, time + read.1)
            });
        let blocks = quil_forest::store_io::thread_block_counts().0;
        tracing::warn!(
            frame = self.frame,
            role = self.role,
            outcome = outcome.as_str(),
            total_ms = ms(total),
            longest_stage = longest.name(),
            longest_ms = ms(self.times[longest as usize]),
            ?stages,
            commit_parts = %crate::frame_materializer::commit_parts(&self.commit),
            root_commit_parts = %crate::frame_materializer::commit_parts(&self.root_commit),
            prover_rows_read = rows,
            prover_rows_read_ms = ms(rows_time),
            longest_stage_rows_read_ms = ms(self.reads[longest as usize].1),
            blocks_read = blocks.saturating_sub(self.blocks),
            check = self.check(longest),
            scope = "this node",
            "slow GLOBAL frame execution: the next frame's votes and proposal wait for it; \
             longest_stage took the most time (prover rows and blocks are this thread's reads \
             from the store)"
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    thread_local! {
        /// Stages this thread's executions find slower by so much.
        static SLOWED: std::cell::Cell<Option<(Stage, Duration)>> =
            const { std::cell::Cell::new(None) };
        /// How much longer the stage now running on this thread takes.
        static DELAYED: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
        /// The stage times of the last execution on this thread.
        pub(super) static LAST_TIMES: std::cell::Cell<Option<[Duration; STAGES]>> =
            const { std::cell::Cell::new(None) };
    }

    impl FrameStages {
        /// Makes the running stage's planted delays part of the past.
        pub(super) fn slow_down(&mut self) {
            let by = DELAYED.take();
            self.started -= by;
            self.entered -= by;
            if let Some((stage, by)) = SLOWED.get() {
                if stage == self.stage {
                    self.started -= by;
                    self.entered -= by;
                }
            }
        }
    }

    /// Runs `act` with `stage` slower by `by`.
    pub(crate) fn slowed<T>(stage: Stage, by: Duration, act: impl FnOnce() -> T) -> T {
        SLOWED.set(Some((stage, by)));
        let result = act();
        SLOWED.set(None);
        result
    }

    /// Makes whichever stage now runs on this thread slower by `by`.
    pub(crate) fn delay_running(by: Duration) {
        DELAYED.set(by);
    }

    /// What `stage` took in the last execution on this thread.
    pub(crate) fn last_time(stage: Stage) -> Duration {
        LAST_TIMES.get().expect("an execution on this thread")[stage as usize]
    }

    #[test]
    fn the_check_names_the_drive_for_store_time_and_the_frame_for_messages() {
        let ms = Duration::from_millis;
        let check = |stage: Stage, fill: &dyn Fn(&mut FrameStages)| {
            let mut stages = FrameStages::start(7, ExecutionRole::InPlace);
            stages.times[stage as usize] = ms(9000);
            fill(&mut stages);
            stages.check(stage)
        };
        let written = check(Stage::Commit, &|s| s.commit.write = ms(8000));
        assert!(written.contains("the drive"), "STAGE-CHECK: {written}");
        let waited = check(Stage::RootCommit, &|s| s.root_commit.lock_wait = ms(8000));
        assert!(waited.contains("another commit"), "STAGE-CHECK: {waited}");
        let own = check(Stage::Commit, &|_| {});
        assert!(own.contains("CPU"), "STAGE-CHECK: {own}");
        let messages = check(Stage::Messages, &|_| {});
        assert!(
            messages.starts_with("the frame's if"),
            "STAGE-CHECK: {messages}"
        );
        let read = check(Stage::Messages, &|s| {
            s.reads[Stage::Messages as usize].1 = ms(8000)
        });
        assert!(read.contains("the drive"), "STAGE-CHECK: {read}");
        let lock = check(Stage::ForestLock, &|_| {});
        assert!(lock.contains("another writer"), "STAGE-CHECK: {lock}");
    }

    /// What the stage times add to a frame: every stage once, and the drop.
    /// The fastest of the batches, so a loaded host does not count.
    #[test]
    fn the_stage_times_cost_a_frame_under_a_millisecond() {
        const FRAMES: u32 = 200;
        let batch = || {
            let started = Instant::now();
            for frame in 0..FRAMES {
                let mut stages = FrameStages::start(u64::from(frame), ExecutionRole::InPlace);
                for stage in Stage::ALL {
                    stages.enter(stage);
                }
            }
            started.elapsed() / FRAMES
        };
        let cost = (0..20).map(|_| batch()).min().unwrap();
        println!("COST stage times: {} ns per frame", cost.as_nanos());
        assert!(
            cost < Duration::from_millis(1),
            "STAGE-COST: {cost:?} per frame"
        );
    }
}
