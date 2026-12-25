//! Returns jemalloc's freed pages to the OS when they pile up.
//!
//! jemalloc returns a freed page by decay (10 s), but it only runs decay
//! when the page's arena next allocates or frees, or from a background
//! thread. The node runs none: macOS builds cannot, Linux builds leave
//! them off. A freed run that coalesces to 8 MiB is purged at once, but
//! pages freed between live allocations wait, so an arena that goes
//! quiet after a burst keeps them resident with no time limit. The status tick compares resident
//! with allocated bytes and purges every arena once the gap passes
//! [`gap_bound`].

use crate::mem_stats::{fmt_mb, mb_field, HostMemory, JemallocStats};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// No purge below this gap: a small heap's slack is not worth a purge.
pub const GAP_FLOOR: u64 = 512 << 20;

/// No purge while fewer freed bytes than this wait: the rest of the gap
/// (partly used pages, metadata) is nothing a purge returns.
pub const MIN_PURGEABLE: u64 = 64 << 20;

/// A purge up to this long is never slow.
pub const SLOW_PURGE: Duration = Duration::from_secs(1);

/// Past [`SLOW_PURGE`], a purge of fewer bytes a second than this is slow
/// for its size. From 185 purges of over 1 s on one archive, by the net
/// fall in resident bytes: the median rate was 2.7 GiB/s (the median
/// fall 4.0 GiB, the median time 1.3 s), 179 made 768 MiB/s or more and
/// the other 6 at most 425 MiB/s. The bound lies in that gap.
pub const SLOW_RATE: u64 = 512 << 20;

/// Whether a purge was slow for the bytes it purged: longer than
/// [`SLOW_PURGE`] and under [`SLOW_RATE`]. `None` (unread) counts as
/// nothing purged.
pub fn slow_for_size(elapsed: Duration, purged: Option<u64>) -> bool {
    const NANOS_PER_SEC: u128 = 1_000_000_000;
    elapsed > SLOW_PURGE
        && u128::from(purged.unwrap_or(0)) * NANOS_PER_SEC
            < u128::from(SLOW_RATE) * elapsed.as_nanos()
}

/// The gap between resident and allocated bytes past which the tick
/// purges: a quarter of the live heap, at least [`GAP_FLOOR`].
pub fn gap_bound(allocated: u64) -> u64 {
    GAP_FLOOR.max(allocated / 4)
}

/// Whether a stats sample calls for a purge.
pub fn should_purge(j: &JemallocStats) -> bool {
    j.resident.saturating_sub(j.allocated) > gap_bound(j.allocated)
        && j.dirty.saturating_add(j.muzzy) >= MIN_PURGEABLE
}

/// One purge: the stats around it and its duration.
#[derive(Debug, Clone, Copy)]
pub struct Purge {
    pub before: JemallocStats,
    /// `None` when the stats could not be read after the purge.
    pub after: Option<JemallocStats>,
    pub elapsed: Duration,
    /// Whether jemalloc accepted the purge.
    pub ok: bool,
}

impl Purge {
    /// The fall in resident bytes, net of what other threads allocated
    /// meanwhile: a busy node can take back all a purge returned.
    fn returned(&self) -> Option<u64> {
        let after = self.after.as_ref()?;
        Some(self.before.resident.saturating_sub(after.resident))
    }

    /// The bytes jemalloc purged meanwhile, by its own count.
    fn purged(&self) -> Option<u64> {
        let after = self.after.as_ref()?;
        Some(after.purged?.saturating_sub(self.before.purged?))
    }

    /// [`slow_for_size`] by the bytes purged, or by the bytes returned
    /// where jemalloc's count could not be read.
    fn is_slow(&self) -> bool {
        slow_for_size(self.elapsed, self.purged().or(self.returned()))
    }
}

/// Purges every arena and samples the stats after it. Blocks the
/// calling thread for the purge.
pub fn purge(before: JemallocStats) -> Purge {
    let started = Instant::now();
    let ok = purge_all_arenas();
    let elapsed = started.elapsed();
    Purge {
        before,
        after: crate::mem_stats::jemalloc_stats(),
        elapsed,
        ok,
    }
}

#[cfg(not(target_env = "msvc"))]
fn purge_all_arenas() -> bool {
    let name = format!("arena.{}.purge\0", crate::mem_stats::ARENAS_ALL);
    // SAFETY: `name` is NUL-terminated; `arena.<i>.purge` reads and
    // writes no value, so every pointer is null and the length zero.
    let rc = unsafe {
        tikv_jemalloc_sys::mallctl(
            name.as_ptr().cast(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    rc == 0
}

#[cfg(target_env = "msvc")]
fn purge_all_arenas() -> bool {
    false
}

fn mb_or_unknown(bytes: Option<u64>) -> String {
    bytes.map(fmt_mb).unwrap_or_else(|| "?".to_string())
}

/// Logs one line for a purge: `info!`, or `warn!` when it failed or was
/// slow for its size ([`slow_for_size`]). `host` is the host's memory as
/// the tick that started the purge read it; its figures are omitted when
/// unread.
pub fn log(p: &Purge, host: Option<HostMemory>) {
    let b = &p.before;
    let a = p.after.as_ref();
    let resident_after_mb = mb_or_unknown(a.map(|a| a.resident));
    let allocated_after_mb = mb_or_unknown(a.map(|a| a.allocated));
    let dirty_after_mb = mb_or_unknown(a.map(|a| a.dirty));
    let returned_mb = mb_or_unknown(p.returned());
    let purged_mb = mb_or_unknown(p.purged());
    let duration_ms = p.elapsed.as_millis() as u64;
    if !p.ok {
        warn!(
            resident_before_mb = %fmt_mb(b.resident),
            allocated_before_mb = %fmt_mb(b.allocated),
            dirty_before_mb = %fmt_mb(b.dirty),
            duration_ms,
            "jemalloc purge failed: the allocator refused to purge its arenas, \
             so freed pages stay resident until each arena's own decay. \
             Report it with this node's OS and build"
        );
    } else if p.is_slow() {
        warn!(
            resident_before_mb = %fmt_mb(b.resident),
            resident_after_mb = %resident_after_mb,
            allocated_before_mb = %fmt_mb(b.allocated),
            allocated_after_mb = %allocated_after_mb,
            dirty_before_mb = %fmt_mb(b.dirty),
            dirty_after_mb = %dirty_after_mb,
            purged_mb = %purged_mb,
            returned_mb = %returned_mb,
            bound_mb = %fmt_mb(gap_bound(b.allocated)),
            duration_ms,
            host_mem_available_mb = mb_field(host.map(|h| h.available_bytes)),
            host_swap_used_mb = mb_field(host.map(|h| h.swap_used_bytes)),
            host_swap_total_mb = mb_field(host.map(|h| h.swap_total_bytes)),
            "jemalloc purge slow for its size: it took over 1 s and returned \
             freed pages to the OS at under 512 MiB/s, so the kernel is likely \
             short of memory or busy. Check the host's memory (the host_ \
             figures, read just before the purge), then its CPU load"
        );
    } else {
        info!(
            resident_before_mb = %fmt_mb(b.resident),
            resident_after_mb = %resident_after_mb,
            allocated_before_mb = %fmt_mb(b.allocated),
            allocated_after_mb = %allocated_after_mb,
            dirty_before_mb = %fmt_mb(b.dirty),
            dirty_after_mb = %dirty_after_mb,
            purged_mb = %purged_mb,
            returned_mb = %returned_mb,
            bound_mb = %fmt_mb(gap_bound(b.allocated)),
            duration_ms,
            "jemalloc purge: returned freed pages the allocator held \
             resident to the OS"
        );
    }
}

/// Set while a purge runs, so a slow one never overlaps the next tick's.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Starts a purge on a blocking thread when `tick` calls for one and
/// none runs, so the caller's task and the locks it holds never wait on
/// it. `host` is the same tick's host memory, for the purge's line.
/// Returns whether it started one.
pub fn spawn_if_due(tick: JemallocStats, host: Option<HostMemory>) -> bool {
    if !should_purge(&tick) || RUNNING.swap(true, Ordering::AcqRel) {
        return false;
    }
    tokio::task::spawn_blocking(move || {
        struct Done;
        impl Drop for Done {
            fn drop(&mut self) {
                RUNNING.store(false, Ordering::Release);
            }
        }
        let _done = Done;
        let before = crate::mem_stats::jemalloc_stats().unwrap_or(tick);
        log(&purge(before), host);
    });
    true
}

#[cfg(all(test, not(target_env = "msvc")))]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    fn sample(allocated: u64, resident: u64, dirty: u64) -> JemallocStats {
        JemallocStats {
            allocated,
            resident,
            dirty,
            ..JemallocStats::default()
        }
    }

    /// The bound decides: a gap past a quarter of the heap (at least
    /// 512 MiB) with freed pages to return purges; anything less does not.
    #[test]
    fn the_gap_bound_decides_whether_the_tick_purges() {
        // The reporting node: 6 GiB live, 9 GiB resident, 2.5 GiB freed.
        assert!(
            should_purge(&sample(6 * GIB, 9 * GIB, 5 * GIB / 2)),
            "over_bound_not_purged"
        );
        // A 1.4 GiB gap stays under a 6 GiB heap's 1.5 GiB bound.
        assert!(
            !should_purge(&sample(6 * GIB, 6 * GIB + 1434 * MIB, GIB)),
            "under_bound_purged"
        );
        // At the bound exactly: no purge.
        assert!(
            !should_purge(&sample(6 * GIB, 6 * GIB + 1536 * MIB, GIB)),
            "at_bound_purged"
        );
        // A small heap: 40% gap, but under the 512 MiB floor.
        assert!(
            !should_purge(&sample(GIB, GIB + 400 * MIB, 300 * MIB)),
            "under_floor_purged"
        );
        assert!(
            should_purge(&sample(GIB, GIB + 600 * MIB, 500 * MIB)),
            "over_floor_not_purged"
        );
        // A gap of pages a purge cannot return.
        assert!(
            !should_purge(&sample(6 * GIB, 9 * GIB, 10 * MIB)),
            "nothing_purgeable_purged"
        );
        // Stats skew where resident reads under allocated.
        assert!(!should_purge(&sample(6 * GIB, 5 * GIB, GIB)), "skew_purged");
    }

    /// A real purge in this process returns pages freed in an idle arena.
    #[test]
    fn a_purge_returns_freed_pages_to_the_os() {
        // 64 KiB buffers: past the 32 KiB thread-cache limit, so no
        // thread cache holds them. Every other one is freed: a free run
        // that coalesced to 8 MiB would be purged at once, but one
        // between live buffers stays dirty, as on a node.
        const N: usize = 4096;
        const SIZE: usize = 64 << 10;
        let freed_bytes = (N / 2 * SIZE) as u64;
        // Non-zero fill writes every page, so each one is resident.
        let mut bufs: Vec<Vec<u8>> = (0..N).map(|i| vec![(i as u8) | 1; SIZE]).collect();
        let kept: Vec<Vec<u8>> = bufs.drain(..).skip(1).step_by(2).collect();
        std::hint::black_box(&kept);
        let freed = crate::mem_stats::jemalloc_stats().expect("jemalloc stats");
        assert!(
            freed.dirty >= freed_bytes / 2,
            "freed_not_dirty: dirty {} of {freed_bytes} freed",
            freed.dirty
        );
        let p = purge(freed);
        assert!(p.ok, "purge_refused");
        assert!(
            p.purged().is_some_and(|bytes| bytes >= freed_bytes / 2),
            "purge_not_counted: {:?} of {freed_bytes} freed",
            p.purged()
        );
        let after = p.after.expect("jemalloc stats after the purge");
        assert!(
            after.dirty <= freed.dirty / 8,
            "dirty_kept: {} before, {} after",
            freed.dirty,
            after.dirty
        );
        assert!(
            freed.resident.saturating_sub(after.resident) >= freed_bytes / 2,
            "resident_kept: {} before, {} after",
            freed.resident,
            after.resident
        );
        drop(kept);
    }

    /// A purge from 9 GiB resident that returned `returned` bytes.
    fn outcome(elapsed: Duration, returned: u64) -> Purge {
        Purge {
            before: sample(6 * GIB, 9 * GIB, 5 * GIB / 2),
            after: Some(sample(6 * GIB, 9 * GIB - returned, 0)),
            elapsed,
            ok: true,
        }
    }

    /// `p` with jemalloc's own count of the bytes it purged.
    fn counted(mut p: Purge, purged: u64) -> Purge {
        const EARLIER: u64 = 700 * GIB;
        p.before.purged = Some(EARLIER);
        if let Some(after) = p.after.as_mut() {
            after.purged = Some(EARLIER + purged);
        }
        p
    }

    const HOST: HostMemory = HostMemory {
        total_bytes: 64 * GIB,
        available_bytes: 3 * GIB,
        swap_total_bytes: 8 * GIB,
        swap_used_bytes: 5 * GIB,
    };

    fn purge_line(p: &Purge, host: Option<HostMemory>) -> String {
        let capture = crate::util::log_capture::Capture::default();
        {
            let _guard = capture.install();
            log(p, host);
        }
        let lines = capture.lines_with("jemalloc purge");
        assert_eq!(lines.len(), 1, "one_line: {lines:?}");
        lines[0].clone()
    }

    /// Up to 1 s no purge is slow, whatever it returned; past it, one
    /// that returned nothing is.
    #[test]
    fn a_purge_within_one_second_is_never_slow() {
        assert!(!slow_for_size(SLOW_PURGE, Some(0)), "at_one_second_slow");
        assert!(
            slow_for_size(SLOW_PURGE + Duration::from_nanos(1), Some(0)),
            "past_one_second_not_slow"
        );
    }

    /// Past 1 s the rate decides: at the bound a purge is not slow, one
    /// byte under it is, and a longer purge must return more.
    #[test]
    fn past_one_second_the_rate_decides() {
        let two = Duration::from_secs(2);
        assert!(!slow_for_size(two, Some(2 * SLOW_RATE)), "at_rate_slow");
        assert!(
            slow_for_size(two, Some(2 * SLOW_RATE - 1)),
            "under_rate_not_slow"
        );
        // The archive's median and longest purges, and the fastest of
        // its 6 slow ones.
        let ms = Duration::from_millis;
        assert!(!slow_for_size(ms(1315), Some(4059 * MIB)), "median_slow");
        assert!(!slow_for_size(ms(3318), Some(5540 * MIB)), "longest_slow");
        assert!(slow_for_size(ms(1196), Some(508 * MIB)), "small_not_slow");
    }

    /// Resident bytes that other threads took back during the purge do
    /// not make it slow; few bytes purged do, however far resident fell.
    #[test]
    fn a_purge_is_judged_by_the_bytes_it_purged() {
        let long = Duration::from_millis(1212);
        // Resident did not fall: as much was allocated meanwhile.
        let line = purge_line(&counted(outcome(long, 0), 2076 * MIB), Some(HOST));
        assert!(line.contains(" INFO "), "concurrent_growth_warned: {line}");
        assert!(line.contains("purged_mb=2076.0"), "purged_missing: {line}");
        assert!(line.contains("returned_mb=0.0"), "net_missing: {line}");

        let line = purge_line(&counted(outcome(long, 2 * GIB), 100 * MIB), Some(HOST));
        assert!(line.contains(" WARN "), "little_purged_not_warned: {line}");
        assert!(line.contains("purged_mb=100.0"), "purged_missing: {line}");
    }

    /// A long purge whose result could not be read counts as slow.
    #[test]
    fn a_long_purge_with_no_reading_after_it_is_slow() {
        assert!(
            slow_for_size(Duration::from_millis(1500), None),
            "unread_not_slow"
        );
    }

    /// The line carries the action, resident and allocated before and
    /// after, the bytes returned and the duration.
    #[test]
    fn a_purge_logs_its_before_after_returned_and_duration() {
        let short = Duration::from_millis(120);
        let line = purge_line(&outcome(short, 2458 * MIB), Some(HOST));
        assert!(line.contains(" INFO "), "not_info: {line}");
        assert!(
            line.contains("returned freed pages"),
            "action_missing: {line}"
        );
        for field in [
            "resident_before_mb=9216.0",
            "resident_after_mb=6758.0",
            "allocated_before_mb=6144.0",
            "allocated_after_mb=6144.0",
            "dirty_before_mb=2560.0",
            "dirty_after_mb=0.0",
            "bound_mb=1536.0",
            "duration_ms=120",
        ] {
            assert!(line.contains(field), "field_missing {field}: {line}");
        }
        assert!(
            line.contains("returned_mb=2458.0"),
            "returned_missing: {line}"
        );
    }

    /// A purge over 1 s that returned gigabytes is no warning; one that
    /// returned little is, with the host's memory beside its figures.
    #[test]
    fn only_a_purge_slow_for_its_size_warns() {
        let long = Duration::from_millis(1500);
        let line = purge_line(&outcome(long, 2458 * MIB), Some(HOST));
        assert!(line.contains(" INFO "), "fast_for_size_warned: {line}");

        let line = purge_line(&outcome(long, 100 * MIB), Some(HOST));
        assert!(line.contains(" WARN "), "slow_not_warned: {line}");
        for field in [
            "duration_ms=1500",
            "returned_mb=100.0",
            "host_mem_available_mb=3072.0",
            "host_swap_used_mb=5120.0",
            "host_swap_total_mb=8192.0",
        ] {
            assert!(line.contains(field), "field_missing {field}: {line}");
        }

        // Host memory that could not be read is omitted, never 0.
        let line = purge_line(&outcome(long, 100 * MIB), None);
        assert!(line.contains(" WARN "), "slow_not_warned: {line}");
        assert!(
            !line.contains("host_mem_available_mb="),
            "unread_host_shown: {line}"
        );
    }
}
