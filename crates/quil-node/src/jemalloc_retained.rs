//! Where jemalloc's retained address space sits, at most every 10 minutes.
//!
//! jemalloc keeps the address space it frees as `retained` (Linux builds
//! never unmap it) and reuses it for later allocations. When `retained`
//! keeps growing, jemalloc is mapping new space instead of reusing it,
//! and its metadata and the kernel's page tables grow with it. The
//! "jemalloc stats" line shows the total; this line shows where it sits
//! and what asks for it: the arenas holding most of it (the oversize
//! arena serves every allocation of 8 MiB and over), its free extents by
//! size, and how many allocations of each size of 8 MiB and over were
//! made since the last line.
//!
//! It also shows what the metadata is made of. jemalloc never gives it
//! back: each arena keeps the extent structs it once needed for its own
//! reuse, so many arenas each at their own peak hold more than the
//! extents there are now.

use crate::mem_stats::fmt_mb;
use std::time::{Duration, Instant};

/// The least time between two lines.
pub const INTERVAL: Duration = Duration::from_secs(600);

/// Allocations from this size on are counted by size class: jemalloc's
/// default `oversize_threshold`, from which they go to the oversize arena.
pub const LARGE_FLOOR: u64 = 8 << 20;

/// Arenas named by retained bytes, largest first.
const TOP_ARENAS: usize = 4;

/// Large size classes named, most allocated first.
const TOP_CLASSES: usize = 8;

/// Lower bounds of the retained-extent size buckets.
pub const BUCKETS: [u64; 7] = [0, 64 << 10, 1 << 20, 8 << 20, 64 << 20, 512 << 20, 4 << 30];

/// One large size class: its size, allocations made over the process's
/// life, and allocations live now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LargeClass {
    pub size: u64,
    pub nmalloc: u64,
    pub live: u64,
}

/// What the allocator's own metadata, resident memory it never gives
/// back, is made of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    /// Bytes of the arenas' base allocators: extent structs, the page map
    /// (all of it in arena 0's) and the arenas themselves.
    pub base: u64,
    /// Bytes of the allocator's internal allocations, as thread caches.
    pub internal: u64,
    /// Extent structs the arenas keep unused.
    pub unused_structs: u64,
    /// `(arena, base bytes)`, the [`TOP_ARENAS`] largest first.
    pub top: Vec<(usize, u64)>,
}

/// One sample of where the retained space sits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetainedBreakdown {
    /// Arenas in use.
    pub arenas: usize,
    /// `(arena, retained bytes)`, the [`TOP_ARENAS`] largest first.
    pub top: Vec<(usize, u64)>,
    /// `(arena, retained bytes)` of the oversize arena, once it exists.
    pub oversize: Option<(usize, u64)>,
    /// Retained extents per [`BUCKETS`] entry: `(count, bytes)`.
    pub extents: [(u64, u64); BUCKETS.len()],
    /// Size classes of [`LARGE_FLOOR`] and over that were ever allocated.
    pub large: Vec<LargeClass>,
    /// The metadata, unless one of its stats does not read.
    pub metadata: Option<Metadata>,
}

/// The [`BUCKETS`] index an extent of `size` bytes counts under.
pub fn bucket(size: u64) -> usize {
    BUCKETS
        .iter()
        .rposition(|&lower| size >= lower)
        .unwrap_or(0)
}

/// The oversize arena's index as jemalloc 5.3 reserves it at start
/// (`arena_init_huge`): the automatic arena count `opt.narenas`, which
/// per-CPU arenas raise to their CPU limit before it is copied, capped
/// at `MALLOCX_ARENA_LIMIT - 1`. With an `opt.oversize_threshold` of 0
/// (jemalloc's value when the threshold is off or out of range) there
/// is none, and a manual arena may hold that index.
pub fn oversize_arena(auto_arenas: usize, oversize_threshold: usize) -> Option<usize> {
    /// `MALLOCX_ARENA_LIMIT - 1`: jemalloc's cap on automatic arenas.
    const AUTO_ARENAS_MAX: usize = (1 << 12) - 2;
    (oversize_threshold != 0).then_some(auto_arenas.min(AUTO_ARENAS_MAX))
}

/// Whether a line is due: the first one, then one per [`INTERVAL`].
pub fn due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| now.saturating_duration_since(last) >= INTERVAL)
}

fn fmt_size(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{}GiB", bytes >> 30)
    } else if bytes >= 1 << 20 {
        format!("{}MiB", bytes >> 20)
    } else {
        format!("{}KiB", bytes >> 10)
    }
}

/// `arena=MB` pairs, largest first.
pub fn fmt_top(top: &[(usize, u64)]) -> String {
    top.iter()
        .map(|(arena, bytes)| format!("{arena}={}", fmt_mb(*bytes)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `>=lower:countxMB` per non-empty bucket.
pub fn fmt_extents(extents: &[(u64, u64); BUCKETS.len()]) -> String {
    BUCKETS
        .iter()
        .zip(extents)
        .filter(|(_, (count, _))| *count > 0)
        .map(|(lower, (count, bytes))| {
            format!(">={}:{count}x{}MB", fmt_size(*lower), fmt_mb(*bytes))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `size=+made/live` for the [`TOP_CLASSES`] classes most allocated since
/// `previous` (each class's `nmalloc` then; a class missing counts from 0).
pub fn fmt_large(large: &[LargeClass], previous: &[LargeClass]) -> String {
    let mut made: Vec<(u64, u64, u64)> = large
        .iter()
        .map(|class| {
            let before = previous
                .iter()
                .find(|p| p.size == class.size)
                .map_or(0, |p| p.nmalloc);
            (class.size, class.nmalloc.saturating_sub(before), class.live)
        })
        .filter(|(_, made, live)| *made > 0 || *live > 0)
        .collect();
    made.sort_by_key(|&(_, made, live)| std::cmp::Reverse((made, live)));
    made.truncate(TOP_CLASSES);
    made.iter()
        .map(|(size, made, live)| format!("{}=+{made}/{live}", fmt_size(*size)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Logs one line for `b`, counting allocations since `previous`.
pub fn log(b: &RetainedBreakdown, previous: &[LargeClass], since: Option<Duration>) {
    let retained: u64 = b.extents.iter().map(|(_, bytes)| bytes).sum();
    let metadata = b.metadata.as_ref();
    tracing::info!(
        retained_mb = %fmt_mb(retained),
        arenas = b.arenas,
        top_arenas_retained_mb = %fmt_top(&b.top),
        oversize_arena = b.oversize.map(|(arena, _)| arena),
        oversize_retained_mb = crate::mem_stats::mb_field(b.oversize.map(|(_, bytes)| bytes)),
        retained_extents = %fmt_extents(&b.extents),
        large_allocs = %fmt_large(&b.large, previous),
        metadata_base_mb = crate::mem_stats::mb_field(metadata.map(|m| m.base)),
        metadata_internal_mb = crate::mem_stats::mb_field(metadata.map(|m| m.internal)),
        top_arenas_base_mb = metadata.map(|m| tracing::field::display(fmt_top(&m.top))),
        unused_extent_structs = metadata.map(|m| m.unused_structs),
        since_secs = since.map(|d| d.as_secs()),
        "jemalloc retained breakdown: where the allocator's retained address \
         space sits and which sizes of 8 MiB and over it allocates \
         (size=+allocations since the last line/live); retained growth in one \
         arena, or in the oversize arena, names the allocating path. The \
         metadata is resident and never given back: unused extent structs \
         (128 bytes each) are what the arenas needed at their peaks, arena \
         0's base also holds the page map"
    );
}

#[cfg(not(target_env = "msvc"))]
fn read<T: Copy>(name: &str) -> Option<T> {
    let name = format!("{name}\0");
    // SAFETY: callers name only mallctls whose C type matches `T`.
    unsafe { tikv_jemalloc_ctl::raw::read::<T>(name.as_bytes()).ok() }
}

/// Samples the metadata of the initialized `arenas`, or `None` when one of
/// its stats does not read.
#[cfg(not(target_env = "msvc"))]
fn sample_metadata(arenas: impl Iterator<Item = usize>) -> Option<Metadata> {
    let mut metadata = Metadata::default();
    for i in arenas {
        let at = |field: &str| read::<usize>(&format!("stats.arenas.{i}.{field}"));
        let base = at("base")? as u64;
        metadata.base += base;
        metadata.internal += at("internal")? as u64;
        metadata.unused_structs += at("extent_avail")? as u64;
        metadata.top.push((i, base));
    }
    metadata
        .top
        .sort_by_key(|&(_, bytes)| std::cmp::Reverse(bytes));
    metadata.top.truncate(TOP_ARENAS);
    Some(metadata)
}

/// Samples the breakdown, or `None` when the allocator's stats are not
/// readable.
#[cfg(not(target_env = "msvc"))]
pub fn sample() -> Option<RetainedBreakdown> {
    use crate::mem_stats::ARENAS_ALL;
    tikv_jemalloc_ctl::epoch::advance().ok()?;
    let narenas = read::<u32>("arenas.narenas")? as usize;
    let oversize = read::<u32>("opt.narenas").zip(read::<usize>("opt.oversize_threshold"));
    let nlextents = read::<u32>("arenas.nlextents")? as usize;
    let lextent = |k: usize| read::<usize>(&format!("arenas.lextent.{k}.size")).map(|s| s as u64);
    let mut b = RetainedBreakdown::default();
    // An arena not yet initialized has no stats.
    let mut retained: Vec<(usize, u64)> = (0..narenas)
        .filter_map(|i| {
            Some((
                i,
                read::<usize>(&format!("stats.arenas.{i}.retained"))? as u64,
            ))
        })
        .collect();
    b.arenas = retained.len();
    b.metadata = sample_metadata(retained.iter().map(|&(i, _)| i));
    b.oversize = oversize
        .and_then(|(auto, threshold)| oversize_arena(auto as usize, threshold))
        .and_then(|arena| retained.iter().copied().find(|(i, _)| *i == arena));
    retained.sort_by_key(|&(_, bytes)| std::cmp::Reverse(bytes));
    retained.truncate(TOP_ARENAS);
    b.top = retained;
    // Free extents are kept by page-size class, each class holding
    // extents from its size up to the next one's, so an extent's class is
    // that of the class's mean size. The classes end where reads fail.
    for j in 0.. {
        let at =
            |field: &str| read::<usize>(&format!("stats.arenas.{ARENAS_ALL}.extents.{j}.{field}"));
        let (Some(count), Some(bytes)) = (at("nretained"), at("retained_bytes")) else {
            break;
        };
        if count == 0 {
            continue;
        }
        let slot = &mut b.extents[bucket(bytes as u64 / count as u64)];
        slot.0 += count as u64;
        slot.1 += bytes as u64;
    }
    // A class whose read fails is left out; the rest of the line stays.
    for k in 0..nlextents {
        let Some(size) = lextent(k) else { continue };
        if size < LARGE_FLOOR {
            continue;
        }
        let at = |field: &str| format!("stats.arenas.{ARENAS_ALL}.lextents.{k}.{field}");
        let (Some(nmalloc), Some(live)) = (
            read::<u64>(&at("nmalloc")),
            read::<usize>(&at("curlextents")),
        ) else {
            continue;
        };
        if nmalloc == 0 {
            continue;
        }
        b.large.push(LargeClass {
            size,
            nmalloc,
            live: live as u64,
        });
    }
    Some(b)
}

#[cfg(target_env = "msvc")]
pub fn sample() -> Option<RetainedBreakdown> {
    None
}

struct Last {
    at: Instant,
    large: Vec<LargeClass>,
}

static LAST: std::sync::Mutex<Option<Last>> = std::sync::Mutex::new(None);

/// Logs the breakdown when one is due ([`due`]); the status tick calls it.
pub fn log_if_due(now: Instant) {
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !due(last.as_ref().map(|l| l.at), now) {
        return;
    }
    let Some(b) = sample() else {
        return;
    };
    let previous = last.take();
    log(
        &b,
        previous.as_ref().map_or(&[][..], |p| p.large.as_slice()),
        previous
            .as_ref()
            .map(|p| now.saturating_duration_since(p.at)),
    );
    *last = Some(Last {
        at: now,
        large: b.large,
    });
}

#[cfg(all(test, not(target_env = "msvc")))]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// One line at first, then none until ten minutes have passed.
    #[test]
    fn the_line_is_due_at_most_every_ten_minutes() {
        let t0 = Instant::now();
        assert!(due(None, t0), "first_not_due");
        assert!(
            !due(Some(t0), t0 + Duration::from_secs(599)),
            "too_soon_due"
        );
        assert!(due(Some(t0), t0 + INTERVAL), "interval_not_due");
    }

    /// The oversize arena follows the automatic ones, within jemalloc's
    /// arena cap, and does not exist with the threshold off.
    #[test]
    fn the_oversize_arena_follows_the_automatic_ones() {
        assert_eq!(oversize_arena(8, 8 << 20), Some(8), "default_index");
        assert_eq!(oversize_arena(5000, 8 << 20), Some(4094), "cap_ignored");
        assert_eq!(oversize_arena(8, 0), None, "disabled_arena_named");
    }

    /// Extents count under the bucket their size reaches.
    #[test]
    fn extents_count_under_the_bucket_their_size_reaches() {
        assert_eq!(bucket(4 << 10), 0, "page");
        assert_eq!(bucket(64 << 10), 1, "64k");
        assert_eq!(bucket(MIB - 1), 1, "under_1m");
        assert_eq!(bucket(8 * MIB), 3, "8m");
        assert_eq!(bucket(40 * MIB), 3, "40m");
        assert_eq!(bucket(64 * MIB), 4, "64m");
        assert_eq!(bucket(8 << 30), 6, "8g");
    }

    /// The line names arenas, extents and the large sizes allocated
    /// since the previous line, most first.
    #[test]
    fn the_line_names_arenas_extents_and_large_sizes() {
        let mut extents = [(0, 0); BUCKETS.len()];
        extents[3] = (2, 20 * MIB);
        extents[5] = (1, 600 * MIB);
        let b = RetainedBreakdown {
            arenas: 57,
            top: vec![(56, 600 * MIB), (3, 20 * MIB)],
            oversize: Some((56, 600 * MIB)),
            extents,
            large: vec![
                LargeClass {
                    size: 32 * MIB,
                    nmalloc: 150,
                    live: 3,
                },
                LargeClass {
                    size: 24 * MIB,
                    nmalloc: 40,
                    live: 1,
                },
                LargeClass {
                    size: 16 * MIB,
                    nmalloc: 7,
                    live: 0,
                },
            ],
            metadata: Some(Metadata {
                base: 300 * MIB,
                internal: 20 * MIB,
                unused_structs: 1500,
                top: vec![(0, 100 * MIB), (56, 60 * MIB)],
            }),
        };
        let previous = [
            LargeClass {
                size: 32 * MIB,
                nmalloc: 140,
                live: 2,
            },
            LargeClass {
                size: 16 * MIB,
                nmalloc: 7,
                live: 0,
            },
        ];
        let capture = crate::util::log_capture::Capture::default();
        {
            let _guard = capture.install();
            log(&b, &previous, Some(INTERVAL));
        }
        let lines = capture.lines_with("jemalloc retained breakdown");
        assert_eq!(lines.len(), 1, "one_line: {lines:?}");
        let line = &lines[0];
        for field in [
            "retained_mb=620.0",
            "arenas=57",
            "top_arenas_retained_mb=56=600.0 3=20.0",
            "oversize_arena=56",
            "retained_extents=>=8MiB:2x20.0MB >=512MiB:1x600.0MB",
            "large_allocs=24MiB=+40/1 32MiB=+10/3",
            "metadata_base_mb=300.0",
            "metadata_internal_mb=20.0",
            "top_arenas_base_mb=0=100.0 56=60.0",
            "unused_extent_structs=1500",
            "since_secs=600",
        ] {
            assert!(line.contains(field), "field_missing {field}: {line}");
        }
        assert!(!line.contains("16MiB"), "idle_class_named: {line}");
    }

    /// In this process: allocations of 12 MiB, freed and purged, show
    /// in the oversize arena's retained bytes and in their size class.
    /// Linux only: jemalloc's `opt.retain` is off by default on macOS,
    /// which unmaps the freed space instead.
    #[cfg(target_os = "linux")]
    #[test]
    fn freed_large_allocations_show_in_the_breakdown() {
        const N: usize = 6;
        let bufs: Vec<Vec<u8>> = (0..N).map(|i| vec![(i as u8) | 1; 12 << 20]).collect();
        std::hint::black_box(&bufs);
        drop(bufs);
        let stats = crate::mem_stats::jemalloc_stats().expect("jemalloc stats");
        assert!(crate::jemalloc_purge::purge(stats).ok, "purge_refused");
        let b = sample().expect("breakdown");
        let class = b.large.iter().find(|c| c.size == 12 * MIB);
        assert!(
            class.is_some_and(|c| c.nmalloc >= N as u64),
            "large_class_unnamed: {:?}",
            b.large
        );
        assert!(
            b.oversize.is_some_and(|(_, bytes)| bytes >= 12 * MIB),
            "oversize_unread: {:?} of {:?}",
            b.oversize,
            b.top
        );
        let extents: u64 = b.extents.iter().map(|(_, bytes)| bytes).sum();
        assert!(extents >= 12 * MIB, "extents_unread: {:?}", b.extents);
        assert!(b.arenas >= 2 && !b.top.is_empty(), "arenas_unread: {b:?}");
    }

    /// In this process: the arenas' metadata sums to jemalloc's own total,
    /// and extents freed and merged leave their structs counted unused:
    /// the metadata stays when what needed it is gone.
    #[cfg(target_os = "linux")]
    #[test]
    fn freed_extents_leave_their_structs_in_the_metadata() {
        const N: usize = 10_000;
        let unused = || {
            let metadata = sample().and_then(|b| b.metadata).expect("metadata");
            let total = read::<usize>("stats.metadata").expect("total") as u64;
            assert_eq!(
                metadata.base + metadata.internal,
                total,
                "metadata_not_the_total: {metadata:?}"
            );
            assert!(!metadata.top.is_empty(), "arenas_unread: {metadata:?}");
            metadata.unused_structs
        };
        let before = unused();
        // Of 20 KiB, a large size: each its own extent, never touched.
        let bufs: Vec<Vec<u8>> = (0..N).map(|_| Vec::with_capacity(20 << 10)).collect();
        std::hint::black_box(&bufs);
        drop(bufs);
        let stats = crate::mem_stats::jemalloc_stats().expect("jemalloc stats");
        assert!(crate::jemalloc_purge::purge(stats).ok, "purge_refused");
        let after = unused();
        assert!(
            after >= before + N as u64 / 2,
            "freed_structs_uncounted: {before} then {after}"
        );
    }

    /// The node's line says what the metadata is made of.
    #[test]
    fn the_nodes_line_names_its_metadata() {
        let capture = crate::util::log_capture::Capture::default();
        {
            let _guard = capture.install();
            log_if_due(Instant::now());
        }
        let lines = capture.lines_with("jemalloc retained breakdown");
        assert_eq!(lines.len(), 1, "one_line: {lines:?}");
        for field in [
            "metadata_base_mb=",
            "metadata_internal_mb=",
            "top_arenas_base_mb=",
            "unused_extent_structs=",
        ] {
            assert!(
                lines[0].contains(field),
                "metadata_unnamed {field}: {}",
                lines[0]
            );
        }
    }
}
