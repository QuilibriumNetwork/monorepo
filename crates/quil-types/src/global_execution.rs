//! Who holds this node's GLOBAL execution now: the selected-parent lease (a
//! proposal, verification or publication) and the canonical materializer's
//! frame lock, each with its GLOBAL frame and since when. While either is
//! held, votes defer and master tasks can wait behind it; a declined vote
//! said only "lease or frame lock", and a blocked master task named neither
//! holder nor age (2026-12-19).
//!
//! Process-wide, as a node runs one of each. The registry's mutex is held
//! for a few instructions and never across a call out.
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
    holder: &'static str,
    frame: u64,
    since_ms: u64,
}

static SLOTS: Mutex<[Option<Slot>; 2]> = Mutex::new([None; 2]);
static TOKENS: AtomicU64 = AtomicU64::new(1);

fn slots() -> std::sync::MutexGuard<'static, [Option<Slot>; 2]> {
    SLOTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `holder` holds what it was given until this drops.
#[must_use]
pub struct Holding {
    index: usize,
    token: u64,
}

/// Record `holder` (a proposal, an execution in place) as holding `hold`
/// at GLOBAL frame `frame` from now. A later holder replaces it.
pub fn hold(hold: Hold, holder: &'static str, frame: u64) -> Holding {
    let index = hold as usize;
    let token = TOKENS.fetch_add(1, Ordering::Relaxed);
    slots()[index] = Some(Slot {
        token,
        holder,
        frame,
        since_ms: now_ms(),
    });
    Holding { index, token }
}

impl Drop for Holding {
    fn drop(&mut self) {
        let mut slots = slots();
        if slots[self.index].is_some_and(|slot| slot.token == self.token) {
            slots[self.index] = None;
        }
    }
}

/// What holds GLOBAL execution now, as `frame lock held by execution in
/// place at GLOBAL frame N for Ss`, joined with `; `; empty when nothing
/// does.
pub fn describe() -> String {
    describe_at(now_ms())
}

fn describe_at(now: u64) -> String {
    slots()
        .iter()
        .zip(NAMES)
        .filter_map(|(slot, name)| {
            slot.map(|slot| {
                format!(
                    "{name} held by {} at GLOBAL frame {} for {}s",
                    slot.holder,
                    slot.frame,
                    now.saturating_sub(slot.since_ms) / 1000
                )
            })
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test: the registry is process-wide.
    #[test]
    fn the_description_names_each_holder_its_frame_and_age() {
        assert_eq!(describe(), "");
        let start = now_ms();
        let execution = hold(Hold::FrameLock, "execution in place", 1_257_120);
        let lease = hold(Hold::Lease, "verification", 1_257_121);
        let described = describe_at(start + 181_000);
        assert!(
            described.starts_with(
                "frame lock held by execution in place at GLOBAL frame 1257120 for 18"
            ) && described.contains("; lease held by verification at GLOBAL frame 1257121 for 18"),
            "{described}"
        );
        // A later holder replaces an earlier one, whose end leaves it.
        let later = hold(Hold::Lease, "proposal", 1_257_122);
        drop(lease);
        assert!(
            describe().ends_with("; lease held by proposal at GLOBAL frame 1257122 for 0s"),
            "{}",
            describe()
        );
        drop(later);
        drop(execution);
        assert_eq!(describe(), "");
    }
}
