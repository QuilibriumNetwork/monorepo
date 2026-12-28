//! The sector certificate poll of a member's seats, asked for outside an
//! app engine.
//!
//! A joining seat runs no engine until its join is confirmed, so the process
//! that holds the member's sector pool polls for it at each GLOBAL frame:
//! the master where workers are its threads, the worker itself where it is a
//! process of its own. The member's engines poll the same pool: whichever
//! comes first at a GLOBAL frame polls it, under the pool's lock, and the
//! others find it polled ([`crate::storage_snapshot::poll_sector_certificates`]).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tracing::{debug, info, warn};

use quil_types::consensus::{self as gates, EffectiveStatus, ProverRegistry};
use quil_types::crypto::Signer;
use quil_types::error::{QuilError, Result};
use quil_types::store::ClockStore;
use quil_types::thread_probe as probe;

use crate::bounded_warn::{self, Report};
use crate::global_anchor::{ensure_global_anchor, GlobalAnchorSource};
use crate::storage_epoch_check::{Ask, Asked, Asking, Checks};

/// The polls of one process, one at a time, named as such in their log lines.
pub(crate) fn polls() -> Arc<Checks> {
    Arc::new(Checks::named("sector certificate poll"))
}

/// The GLOBAL headers a poll reads, and what fetches one the store lacks.
pub(crate) struct Anchors {
    store: Arc<dyn ClockStore>,
    source: Option<GlobalAnchorSource>,
    runtime: Option<tokio::runtime::Handle>,
}

/// Why a fetch did not start, and what to check, where nothing serves this
/// process GLOBAL frames.
const NO_SOURCE: (&str, &str) = ("this process has no source of GLOBAL frames", CHECK_MASTER);
/// The same where a source is there, but nothing to run the fetch on.
const NO_RUNTIME: (&str, &str) = (
    "the poll ran outside this process's async runtime, so the fetch cannot start",
    "report this line: a fault of this build, not of the node's master or an archive",
);
/// What to check when a fetch fails.
const CHECK_MASTER: &str = "check that this node's master runs and reaches an archive";
/// What fetches a header after a fetch that started failed.
const FETCHED_BY: &str =
    "each later poll asks this node's master, which asks an archive for a frame it lacks";

/// The fetches running, by store and frame: one per frame at a time, whoever
/// polls.
static FETCHING: Mutex<BTreeSet<(usize, u64)>> = Mutex::new(BTreeSet::new());

/// The one fetch of a frame, until dropped.
struct Fetch {
    store: usize,
    frame: u64,
}

impl Fetch {
    fn claim(store: &Arc<dyn ClockStore>, frame: u64) -> Option<Self> {
        let store = Arc::as_ptr(store).cast::<()>() as usize;
        let mut fetching = FETCHING.lock().unwrap_or_else(|e| e.into_inner());
        // Made only when claimed: dropped, it takes this lock.
        fetching
            .insert((store, frame))
            .then(|| Self { store, frame })
    }
}

impl Drop for Fetch {
    fn drop(&mut self) {
        let mut fetching = FETCHING.lock().unwrap_or_else(|e| e.into_inner());
        fetching.remove(&(self.store, self.frame));
    }
}

impl Anchors {
    /// The headers of `store`; one it lacks comes from `source`, on the
    /// runtime this is called in.
    pub(crate) fn new(store: Arc<dyn ClockStore>, source: Option<GlobalAnchorSource>) -> Self {
        Self {
            store,
            source,
            runtime: tokio::runtime::Handle::try_current().ok(),
        }
    }

    pub(crate) fn store(&self) -> Arc<dyn ClockStore> {
        self.store.clone()
    }

    /// Fetch the headers of `frames`, which a poll lacked, in the background
    /// and past the poll's lock: a later poll reads them, or asks again.
    pub(crate) fn fetch(&self, frames: Vec<u64>) {
        let fetches: Vec<Fetch> = frames
            .into_iter()
            .filter_map(|frame| Fetch::claim(&self.store, frame))
            .collect();
        if fetches.is_empty() {
            return;
        }
        let unstarted = |(why, action): (&str, &str)| {
            for fetch in &fetches {
                let error = QuilError::ExecutionUnavailable(why.into());
                fetched(fetch.frame, Err(error), action, None);
            }
        };
        let Some(source) = self.source.clone() else {
            return unstarted(NO_SOURCE);
        };
        let Some(runtime) = &self.runtime else {
            return unstarted(NO_RUNTIME);
        };
        let store = self.store.clone();
        runtime.spawn(probe::probed(
            probe::Section::GlobalAnchorRecovery,
            async move {
                for fetch in fetches {
                    let outcome = ensure_global_anchor(store.as_ref(), &source, fetch.frame).await;
                    fetched(fetch.frame, outcome, CHECK_MASTER, Some(FETCHED_BY));
                }
            },
        ));
    }
}

/// Report the outcome of a fetch of GLOBAL frame `frame`'s header: the first
/// failure with the `action` to take, bounded repeats, and the end.
/// `fetched_by` says what fetches the header next, `None` (left out of the
/// line) where no fetch can start.
fn fetched(frame: u64, outcome: Result<()>, action: &str, fetched_by: Option<&str>) {
    let key = ("sector certificate beacon header", Vec::new(), frame, 0);
    match outcome {
        Ok(()) => {
            if let Some(Report::Recovered { attempts, duration }) = bounded_warn::succeeded(&key, 0)
            {
                info!(
                    beacon_frame = frame,
                    attempts,
                    duration_secs = duration.as_secs(),
                    "GLOBAL header for a sector certificate fetched after failures"
                );
            }
        }
        Err(error) => {
            if let Some(Report::Failing { attempts, duration }) = bounded_warn::failed(&key, 0) {
                warn!(beacon_frame = frame, attempts, ongoing_secs = duration.as_secs(), %error,
                    scope = "this node", action, fetched_by,
                    until = "the header arrives; or the precommit expires, and the sector precommits for a new epoch",
                    "a sector certificate waits for a GLOBAL header this process lacks and could not fetch");
            }
        }
    }
}

/// What a poll reads, and where it sends.
pub(crate) struct SeatSectors {
    pub(crate) member: Vec<u8>,
    pub(crate) registry: Arc<dyn ProverRegistry>,
    pub(crate) global: Arc<quil_hypergraph::HypergraphCrdt>,
    /// The GLOBAL headers: a certificate's beacon is one of them.
    pub(crate) anchors: Anchors,
    pub(crate) signer: Arc<dyn Fn() -> Box<dyn Signer> + Send + Sync>,
    pub(crate) publish: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
}

impl SeatSectors {
    /// Poll GLOBAL for the member's sector certificates at `frame`, if it
    /// holds a seat there, joining or active.
    fn poll(&self, frame: u64) {
        let Ok(member) = <[u8; 32]>::try_from(self.member.as_slice()) else {
            return;
        };
        let holds_seat = self
            .registry
            .get_prover_info(&member)
            .ok()
            .flatten()
            .is_some_and(|info| {
                info.allocations.iter().any(|seat| {
                    !seat.confirmation_filter.is_empty()
                        && matches!(
                            seat.effective_status(frame),
                            EffectiveStatus::Active | EffectiveStatus::Joining
                        )
                })
            });
        if !holds_seat {
            return;
        }
        match crate::storage_snapshot::poll_sector_certificates(
            frame,
            &member,
            &self.global,
            self.anchors.store(),
            (self.signer)().as_ref(),
            self.publish.clone(),
        ) {
            Ok(missing) => self.anchors.fetch(missing),
            Err(error) => debug!(%error, "persistent sector certification waits"),
        }
    }
}

/// Whether a sector may exist at `frame`: not before the capacity warmup,
/// nor without a label store.
pub(crate) fn due(frame: u64) -> bool {
    gates::persistent_storage_warmup_at(gates::epoch_for_frame(frame))
        && crate::storage_labels::installed().is_some()
}

/// Ask for a poll at `frame`. A frame asked while a poll runs is polled
/// after it, the newest only.
pub(crate) fn request(polls: &Arc<Checks>, seats: SeatSectors, frame: u64) {
    request_at(polls, seats, frame, Instant::now());
}

fn request_at(polls: &Arc<Checks>, seats: SeatSectors, frame: u64, now: Instant) {
    let running = match polls.ask(Ask::Frame(frame), now) {
        Asking::Start(running) => running,
        Asking::Queued(None) => return,
        Asking::Queued(Some(ran)) => {
            warn!(frame, seconds = ran.as_secs(), scope = "this node",
                action = "the poll reads and syncs this node's sector files: compare the 'store latency' line's fsync_probe_ms and max_write_ms; slow there is this node's disk",
                "sector certificate poll still running: the frames asked meanwhile are polled once after it, and this node's sector precommits and certificates wait for it");
            return;
        }
    };
    let persistent = gates::persistent_storage_epoch_thread_override();
    let stable = gates::stable_replica_key_epoch_thread_override();
    let profile = gates::storage_seal_profile_thread_override();
    let minimum = gates::min_sector_nodes_thread_override();
    let work = move || {
        gates::set_persistent_storage_epoch_for_thread(persistent);
        gates::set_stable_replica_key_epoch_for_thread(stable);
        gates::set_storage_seal_profile_for_thread(profile);
        gates::set_min_sector_nodes_for_thread(minimum);
        running.run(&[], |asked: Asked| {
            if let Some(frame) = asked.frame(|| None) {
                seats.poll(frame);
            }
        });
    };
    // Its own thread: it reads and syncs the sectors' files, and a frame is
    // seconds apart. Not started, it frees the run it held.
    if let Err(error) = std::thread::Builder::new()
        .name("sector-poll".into())
        .spawn(work)
    {
        warn!(frame, %error, scope = "this node",
            action = "check this node's thread and memory limits",
            "sector certificate poll not started: no thread for it; the next GLOBAL frame asks again");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_epoch_check::OVERRUN;
    use crate::storage_snapshot::tests::{capture_logs, test_crdt};
    use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};

    /// A member with one joining seat, whose signer panics.
    fn seats() -> SeatSectors {
        let member = vec![0x51; 32];
        let joining = ProverInfo {
            public_key: vec![7; 897],
            address: member.clone(),
            status: ProverStatus::Active,
            kick_frame_number: 0,
            allocations: vec![ProverAllocationInfo {
                status: ProverStatus::Joining,
                confirmation_filter: vec![0x52; 32],
                rejection_filter: vec![],
                join_frame_number: 1,
                leave_frame_number: 0,
                pause_frame_number: 0,
                resume_frame_number: 0,
                kick_frame_number: 0,
                join_confirm_frame_number: 0,
                join_reject_frame_number: 0,
                leave_confirm_frame_number: 0,
                leave_reject_frame_number: 0,
                last_active_frame_number: 0,
                last_signed_frame_number: 0,
                epoch: 0,
                ring: 0,
                vertex_address: vec![],
            }],
            available_storage: 0,
            seniority: 100,
            delegate_address: vec![],
        };
        SeatSectors {
            member,
            registry: Arc::new(crate::test_support::TestProverRegistry::with_prover(
                joining,
            )),
            global: test_crdt(),
            anchors: Anchors::new(
                Arc::new(quil_store::testing::InMemoryClockStore::new()),
                None,
            ),
            signer: Arc::new(|| panic!("a signer that panics")),
            publish: Arc::new(|_| {}),
        }
    }

    /// The captured lines holding `text`.
    fn lines(logs: &std::sync::Mutex<Vec<u8>>, text: &str) -> Vec<String> {
        String::from_utf8_lossy(&logs.lock().unwrap())
            .lines()
            .filter(|line| line.contains(text))
            .map(str::to_owned)
            .collect()
    }

    /// A fetch that cannot start says why: a process without a source of
    /// GLOBAL frames is told apart from a poll outside the async runtime,
    /// which the node's master has no part in. Neither names what fetches the
    /// header: nothing does.
    #[test]
    fn a_fetch_that_cannot_start_says_why() {
        let logs = capture_logs();
        let source: GlobalAnchorSource =
            Arc::new(|_| panic!("a fetch started without a runtime to run it"));
        let store = || Arc::new(quil_store::testing::InMemoryClockStore::new());
        Anchors::new(store(), Some(source)).fetch(vec![7]);
        Anchors::new(store(), None).fetch(vec![8]);
        let warned = |frame: u64| {
            let warned = lines(&logs, &format!("beacon_frame={frame}"));
            assert_eq!(warned.len(), 1, "one warning of frame {frame}: {warned:?}");
            warned[0].clone()
        };
        let (no_runtime, no_source) = (warned(7), warned(8));
        assert!(
            no_runtime.contains("outside this process's async runtime")
                && !no_runtime.contains("no source of GLOBAL frames"),
            "RUNTIME-MISNAMED: a missing runtime is reported as another cause: {no_runtime}"
        );
        assert!(
            !no_runtime.contains("check that this node's master runs"),
            "MASTER-BLAMED: a missing runtime sends the operator to the master: {no_runtime}"
        );
        assert!(
            no_source.contains("no source of GLOBAL frames")
                && no_source.contains("check that this node's master runs"),
            "SOURCE-MISNAMED: a missing source is not reported as one: {no_source}"
        );
        for line in [&no_runtime, &no_source] {
            assert!(
                !line.contains("fetched_by="),
                "FETCHER-NAMED: no fetch starts, yet the line says what fetches the header: {line}"
            );
        }
    }

    /// A poll past its bound is reported once under its own name, with how
    /// long it ran, whose problem it is and what to check, and so is its end.
    #[test]
    fn a_stuck_poll_warns_under_its_own_name() {
        let logs = capture_logs();
        let polls = polls();
        let Asking::Start(running) = polls.ask(Ask::Frame(1), Instant::now()) else {
            panic!("no poll ran, yet the ask was queued");
        };
        let mut polled = Vec::new();
        running.run(&[], |asked| {
            if polled.is_empty() {
                let late = Instant::now() + OVERRUN;
                request_at(&polls, seats(), 2, late);
                request_at(&polls, seats(), 3, late + OVERRUN);
            }
            polled.push(asked.frame);
        });
        assert_eq!(polled, [Some(1), Some(3)], "the newest is polled after it");
        let warned = lines(&logs, "sector certificate poll still running");
        assert_eq!(
            warned.len(),
            1,
            "STUCK-POLL-SILENT: a poll past its bound was not reported once: {warned:?}"
        );
        for part in ["WARN", "seconds=10", "scope=\"this node\"", "action="] {
            assert!(warned[0].contains(part), "no {part} in {}", warned[0]);
        }
        let ended = lines(&logs, "ended after running long");
        assert!(
            ended.len() == 1 && ended[0].contains("sector certificate poll ended"),
            "STUCK-POLL-UNNAMED: the end of a poll does not name it: {ended:?}"
        );
    }

    /// A poll that panics says which job it was, and the next frame's runs.
    #[test]
    fn a_panicking_poll_names_itself() {
        let logs = capture_logs();
        let polls = polls();
        for frame in [2, 3] {
            request(&polls, seats(), frame);
            let started = Instant::now();
            while !polls.idle() {
                assert!(started.elapsed().as_secs() < 120, "the poll never ended");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        let panicked = lines(&logs, "panicked; the next GLOBAL frame checks again");
        assert!(
            panicked.len() == 2
                && panicked
                    .iter()
                    .all(|line| line.contains("sector certificate poll panicked")),
            "PANIC-UNNAMED: a panicking poll does not name itself: {panicked:?}"
        );
    }
}
