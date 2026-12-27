//! The sector certificate poll of a member's seats, asked for outside an
//! app engine.
//!
//! A joining seat runs no engine until its join is confirmed, so the process
//! that holds the member's sector pool polls for it at each GLOBAL frame:
//! the master where workers are its threads, the worker itself where it is a
//! process of its own. The member's engines poll the same pool: whichever
//! comes first at a GLOBAL frame polls it, under the pool's lock, and the
//! others find it polled ([`crate::storage_snapshot::poll_sector_certificates`]).

use std::sync::Arc;
use std::time::Instant;

use tracing::{debug, warn};

use quil_types::consensus::{self as gates, EffectiveStatus, ProverRegistry};
use quil_types::crypto::Signer;
use quil_types::store::ClockStore;

use crate::storage_epoch_check::{Ask, Asked, Asking, Checks};

/// The polls of one process, one at a time, named as such in their log lines.
pub(crate) fn polls() -> Arc<Checks> {
    Arc::new(Checks::named("sector certificate poll"))
}

/// What a poll reads, and where it sends.
pub(crate) struct SeatSectors {
    pub(crate) member: Vec<u8>,
    pub(crate) registry: Arc<dyn ProverRegistry>,
    pub(crate) global: Arc<quil_hypergraph::HypergraphCrdt>,
    /// The GLOBAL headers held: a certificate's beacon is one of them.
    pub(crate) anchors: Arc<dyn ClockStore>,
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
        if let Err(error) = crate::storage_snapshot::poll_sector_certificates(
            frame,
            &member,
            &self.global,
            self.anchors.clone(),
            (self.signer)().as_ref(),
            self.publish.clone(),
        ) {
            debug!(%error, "persistent sector certification waits");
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
            anchors: Arc::new(quil_store::testing::InMemoryClockStore::new()),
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
