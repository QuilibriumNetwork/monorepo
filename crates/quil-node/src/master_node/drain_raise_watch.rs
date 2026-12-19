//! Whether an archive peer may lack the drain anchor raise as its frame nears.
//! A build without the raise says nothing at that frame: it differs only once
//! a drain header it accepts and this one refuses is packed. So an archive
//! warns about each older archive peer, from its verified PeerInfo, in time
//! to upgrade it, and stops at the raise's frame, where that time has passed.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use quil_execution::global_intrinsic::prover_release::Release;

/// How long before the raise's frame an older archive peer warns: a day of
/// 10 s frames, a restart's time many times over.
const LEAD_FRAMES: u64 = 8_640;

/// How often one peer warns again.
const REPEAT: Duration = Duration::from_secs(1800);

/// Peers remembered; more than the network's archives only off mainnet.
const MAX_PEERS: usize = 64;

/// The release a peer's PeerInfo states, a missing subpatch as 0 (a build
/// older than that capability); `None` when its version fields are malformed.
pub(super) fn peer_release(version: &[u8], patch: &[u8], subpatch: Option<u32>) -> Option<Release> {
    let version = <[u8; 3]>::try_from(version).ok()?;
    let [patch] = *patch else {
        return None;
    };
    let subpatch = subpatch.map_or(0, |subpatch| u16::try_from(subpatch).unwrap_or(u16::MAX));
    Some(Release {
        version,
        patch,
        subpatch,
    })
}

/// Whether a peer archive on release `peer` is older than this node's `own`
/// while GLOBAL head `head` is within the lead before the raise at
/// `raise_frame`. A peer stating no readable release is an older build; this
/// node without a subpatch judges nothing.
pub(super) fn behind_raise(
    raise_frame: u64,
    head: u64,
    own: Release,
    peer: Option<Release>,
) -> bool {
    raise_frame != u64::MAX
        && own.subpatch != 0
        && head < raise_frame
        && head.saturating_add(LEAD_FRAMES) >= raise_frame
        && peer.is_none_or(|peer| peer < own)
}

/// When each peer last warned.
#[derive(Default)]
pub(super) struct RaiseWatch {
    warned: HashMap<Vec<u8>, Instant>,
}

impl RaiseWatch {
    /// Whether `peer` warns at `now`, which counts as its warning.
    pub(super) fn due(&mut self, peer: &[u8], now: Instant) -> bool {
        if self
            .warned
            .get(peer)
            .is_some_and(|at| now.saturating_duration_since(*at) < REPEAT)
        {
            return false;
        }
        if self.warned.len() >= MAX_PEERS {
            self.warned.clear();
        }
        self.warned.insert(peer.to_vec(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn release(version: [u8; 3], patch: u8, subpatch: u16) -> Release {
        Release {
            version,
            patch,
            subpatch,
        }
    }

    const OWN: Release = release([2, 1, 0], 26, 5);

    fn at(patch: u8, subpatch: u16) -> Option<Release> {
        Some(release([2, 1, 0], patch, subpatch))
    }

    #[test]
    fn an_older_archive_warns_from_the_lead_until_the_raise() {
        let raise = 100_000;
        let lead = raise - LEAD_FRAMES;
        assert!(!behind_raise(raise, lead - 1, OWN, at(26, 4)));
        assert!(behind_raise(raise, lead, OWN, at(26, 4)));
        assert!(behind_raise(raise, raise - 1, OWN, at(26, 4)));
        assert!(behind_raise(raise, lead, OWN, None), "no release: older");
        let no_subpatch = peer_release(&[2, 1, 0], &[26], None);
        assert!(
            behind_raise(raise, lead, OWN, no_subpatch),
            "no subpatch: older"
        );
    }

    #[test]
    fn past_the_raise_no_archive_warns() {
        let raise = 100_000;
        assert!(
            !behind_raise(raise, raise, OWN, at(26, 4)),
            "an older archive warned at the raise frame"
        );
        assert!(
            !behind_raise(raise, raise + 67_914, OWN, None),
            "an older archive warned long past the raise"
        );
    }

    #[test]
    fn releases_order_by_patch_before_subpatch() {
        let raise = 100_000;
        let own = release([2, 1, 0], 25, 122);
        assert!(
            !behind_raise(raise, raise - 1, own, at(26, 3)),
            "a newer patch with a lower subpatch warned as older"
        );
        assert!(
            behind_raise(raise, raise - 1, OWN, at(25, 122)),
            "an older patch with a higher subpatch stayed quiet"
        );
        let newer = Some(release([2, 2, 0], 1, 1));
        assert!(
            !behind_raise(raise, raise - 1, OWN, newer),
            "a newer version warned as older"
        );
    }

    #[test]
    fn a_current_archive_or_an_unset_raise_stays_quiet() {
        let raise = 100_000;
        assert!(!behind_raise(raise, raise - 1, OWN, at(26, 5)));
        assert!(!behind_raise(raise, raise - 1, OWN, at(26, 6)));
        assert!(!behind_raise(u64::MAX, u64::MAX - 1, OWN, at(26, 4)));
        let unnumbered = release([2, 1, 0], 26, 0);
        assert!(
            !behind_raise(raise, raise - 1, unnumbered, at(26, 4)),
            "no own subpatch"
        );
    }

    #[test]
    fn a_peer_release_reads_whole_or_not_at_all() {
        assert_eq!(peer_release(&[2, 1], &[26], Some(1)), None);
        assert_eq!(peer_release(&[2, 1, 0], &[], Some(1)), None);
        assert_eq!(peer_release(&[2, 1, 0], &[26], Some(1)), at(26, 1));
        assert_eq!(
            peer_release(&[2, 1, 0], &[26], Some(1 << 20)),
            at(26, u16::MAX)
        );
    }

    #[test]
    fn each_peer_warns_once_per_interval() {
        let start = Instant::now();
        let mut watch = RaiseWatch::default();
        assert!(watch.due(b"a", start));
        assert!(!watch.due(b"a", start + REPEAT - Duration::from_secs(1)));
        assert!(watch.due(b"b", start));
        assert!(watch.due(b"a", start + REPEAT));
        for peer in 0..MAX_PEERS as u32 * 2 {
            watch.due(&peer.to_be_bytes(), start);
        }
        assert!(watch.warned.len() <= MAX_PEERS, "bounded");
    }
}
