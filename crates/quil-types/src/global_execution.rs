//! Who holds this node's GLOBAL execution now: the selected-parent lease (a
//! proposal, verification or publication) and the canonical materializer's
//! frame lock, each with its GLOBAL frame and since when. While either is
//! held, votes defer and master tasks can wait behind it; a declined vote
//! said only "lease or frame lock", and a blocked master task named neither
//! holder nor age (2026-12-19).
//!
//! Process-wide. A node holds at most one of each at a time; each live
//! [`Holding`] is one entry, removed when it drops, so a process running
//! several (tests in one process) names each and none clears another's.
//! The registry's mutex is held for a few instructions and never across a
//! call out.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::thread_probe::now_ms;

/// What is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// The canonical materializer's frame lock.
    FrameLock = 0,
    /// The selected-parent execution lease.
    Lease = 1,
}

const NAMES: [&str; 2] = ["frame lock", "lease"];

#[derive(Clone, Copy)]
struct Slot {
    token: u64,
    hold: Hold,
    holder: &'static str,
    frame: u64,
    since_ms: u64,
}

static HELD: Mutex<Vec<Slot>> = Mutex::new(Vec::new());
static TOKENS: AtomicU64 = AtomicU64::new(1);

fn held() -> std::sync::MutexGuard<'static, Vec<Slot>> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `holder` holds what it was given until this drops.
#[must_use]
pub struct Holding {
    token: u64,
}

/// Record `holder` (a proposal, an execution in place) as holding `hold`
/// at GLOBAL frame `frame` from now.
pub fn hold(hold: Hold, holder: &'static str, frame: u64) -> Holding {
    let token = TOKENS.fetch_add(1, Ordering::Relaxed);
    held().push(Slot {
        token,
        hold,
        holder,
        frame,
        since_ms: now_ms(),
    });
    Holding { token }
}

impl Drop for Holding {
    fn drop(&mut self) {
        let mut held = held();
        if let Some(at) = held.iter().position(|slot| slot.token == self.token) {
            held.remove(at);
        }
    }
}

/// Who holds the frame lock now, as `execution in place at GLOBAL frame N`,
/// the first to have taken it; `None` when nobody does.
pub fn frame_lock_holder() -> Option<String> {
    held()
        .iter()
        .find(|slot| slot.hold == Hold::FrameLock)
        .map(|slot| format!("{} at GLOBAL frame {}", slot.holder, slot.frame))
}

/// What holds GLOBAL execution now, as `frame lock held by execution in
/// place at GLOBAL frame N for Ss`, frame lock first, each in the order
/// taken, joined with `; `; empty when nothing does.
pub fn describe() -> String {
    describe_at(now_ms())
}

fn describe_at(now: u64) -> String {
    let held = held();
    [Hold::FrameLock, Hold::Lease]
        .into_iter()
        .flat_map(|hold| held.iter().filter(move |slot| slot.hold == hold))
        .map(|slot| {
            format!(
                "{} held by {} at GLOBAL frame {} for {}s",
                NAMES[slot.hold as usize],
                slot.holder,
                slot.frame,
                now.saturating_sub(slot.since_ms) / 1000
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The registry is process-wide; no other test in this crate holds, so
    // the exact descriptions hold under parallel in-process runs too.
    #[test]
    fn the_description_names_each_holder_its_frame_and_age() {
        assert_eq!(describe(), "");
        let start = now_ms();
        let lease = hold(Hold::Lease, "verification", 1_257_121);
        assert_eq!(frame_lock_holder(), None, "a lease is no frame lock");
        let execution = hold(Hold::FrameLock, "execution in place", 1_257_120);
        assert_eq!(
            frame_lock_holder().as_deref(),
            Some("execution in place at GLOBAL frame 1257120")
        );
        let described = describe_at(start + 181_000);
        assert!(
            described.starts_with(
                "frame lock held by execution in place at GLOBAL frame 1257120 for 18"
            ) && described.contains("; lease held by verification at GLOBAL frame 1257121 for 18"),
            "{described}"
        );
        // A second holder is named beside the first, and each one's end
        // removes only itself.
        let later = hold(Hold::Lease, "proposal", 1_257_122);
        let described = describe_at(start + 181_000);
        assert!(
            described.contains("; lease held by verification at GLOBAL frame 1257121 for 18")
                && described.contains("s; lease held by proposal at GLOBAL frame 1257122 for 18"),
            "{described}"
        );
        drop(lease);
        let described = describe_at(start + 181_000);
        assert!(
            described.starts_with("frame lock held by execution in place at GLOBAL frame 1257120")
                && described.contains("s; lease held by proposal at GLOBAL frame 1257122 for 18")
                && !described.contains("verification"),
            "{described}"
        );
        drop(later);
        drop(execution);
        assert_eq!(describe(), "");
    }
}
