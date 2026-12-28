//! When this process last saw each member of its app-shard committees vote,
//! for the stall line ([`crate::app_stall`]).
//!
//! Kept for the life of the process and not of one session host: a shard's
//! host is replaced at each handoff and recovery, and a member that stopped
//! voting before that would otherwise read as never seen voting. The lock is
//! taken once per member when a host starts; a vote is one atomic update.
//! Nothing is dropped: the map holds one small entry per member of the
//! committees this process has run.
//!
//! Logging state only: nothing here feeds consensus.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// What [`LastVote`]s count from: the first use of the clock.
static START: LazyLock<Instant> = LazyLock::new(Instant::now);
static MEMBERS: LazyLock<Mutex<HashMap<[u8; 32], LastVote>>> = LazyLock::new(Mutex::default);

/// One member's last vote in one shard; clones share it.
#[derive(Clone, Debug, Default)]
pub(crate) struct LastVote(Arc<AtomicU64>);

impl LastVote {
    /// The member of the shard `filter` with the public key `member`.
    pub(crate) fn of(filter: &[u8], member: &[u8]) -> Self {
        LazyLock::force(&START);
        let mut id = Sha256::new();
        id.update((filter.len() as u64).to_be_bytes());
        id.update(filter);
        id.update(member);
        let id: [u8; 32] = id.finalize().into();
        let mut members = MEMBERS.lock().unwrap_or_else(PoisonError::into_inner);
        members.entry(id).or_default().clone()
    }

    /// The member voted at `now`.
    pub(crate) fn note(&self, now: Instant) {
        let at = now.saturating_duration_since(*START).as_millis() as u64;
        // Zero is no vote yet.
        self.0.fetch_max(at + 1, Ordering::Relaxed);
    }

    /// How long before `now` the member last voted; `None` if this process
    /// never saw it vote.
    pub(crate) fn since(&self, now: Instant) -> Option<Duration> {
        let at = self.0.load(Ordering::Relaxed).checked_sub(1)?;
        Some(now.saturating_duration_since(*START + Duration::from_millis(at)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A member's last vote outlives the host that saw it, and is its own:
    /// another shard's or another member's vote does not count for it.
    #[test]
    fn a_last_vote_outlives_its_host_and_is_kept_per_shard_and_member() {
        let shard = b"vote clock test shard".as_slice();
        let first = LastVote::of(shard, &[1; 897]);
        let now = Instant::now();
        assert_eq!(first.since(now), None, "never seen voting");
        first.note(now);
        drop(first);
        let later = now + Duration::from_secs(412);
        let again = LastVote::of(shard, &[1; 897]);
        assert_eq!(
            again.since(later).map(|since| since.as_secs()),
            Some(412),
            "the last vote was lost with its host"
        );
        assert_eq!(LastVote::of(shard, &[2; 897]).since(later), None);
        assert_eq!(LastVote::of(b"another", &[1; 897]).since(later), None);
    }
}
