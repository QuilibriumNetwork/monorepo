//! Offline recovery for the default column family of a mainnet archive.
//! Deliberately independent of node startup, migrations, workers and networking.
use std::ffi::{CStr, CString, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use jmt::storage::{NibblePath, Node, NodeKey};
use quil_forest::storage_health::fs_usage;
use rocksdb::{LiveFile, Options, WriteBatch, WriteOptions, DB};

const MIB: u64 = 1 << 20;
const RESERVE: u64 = 4 << 30;
const MAX_STAGED_L0_FILES: u64 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReclaimPhase {
    Blobs,
    Nodes,
    Values,
}

impl ReclaimPhase {
    fn name(self) -> &'static str {
        match self {
            Self::Blobs => "blobs",
            Self::Nodes => "nodes",
            Self::Values => "values",
        }
    }

    fn ranges(self) -> Vec<KeyRange> {
        if self == Self::Blobs {
            return global_ranges()
                .into_iter()
                .filter(|r| r.start[0] == 0x31)
                .collect();
        }
        let tags: &[u8] = if self == Self::Nodes { b"nsz" } else { b"v" };
        // Tree ids encode their length in a byte. Include GLOBAL legacy/split
        // ids as well as the current 33-byte phase+application id.
        let mut ranges = Vec::new();
        for length in 33..=255u8 {
            for phase in 0..4 {
                let mut prefix = vec![0xf7, 3, length, phase];
                prefix.extend_from_slice(&GLOBAL);
                if length == 33 {
                    for tag in tags {
                        let mut start = prefix.clone();
                        start.push(*tag);
                        ranges.push(KeyRange {
                            end: prefix_end(&start),
                            start,
                        });
                    }
                } else {
                    // The suffix is variable-length; all records in these
                    // uncommon GLOBAL layouts may participate in compaction.
                    ranges.push(KeyRange {
                        end: prefix_end(&prefix),
                        start: prefix,
                    });
                }
            }
        }
        ranges
    }
}
const CONSOLIDATED: &[u8] = b"\0__quil_unified_consolidated_v2__";
const RECLAIMED: &[u8] = b"\0__quil_legacy_forest_reclaimed__";
const GLOBAL: [u8; 32] = [0xff; 32];
// The QUIL mainnet domain. Checked against the execution constant in tests.
const QUIL: [u8; 32] = [
    0x11, 0x55, 0x85, 0x84, 0xaf, 0x70, 0x17, 0xa9, 0xbf, 0xd1, 0xff, 0x18, 0x64, 0x30, 0x2d, 0x64,
    0x3f, 0xbe, 0x58, 0xc6, 0x2d, 0xcf, 0x90, 0xcb, 0xcd, 0x8f, 0xde, 0x74, 0xa2, 0x67, 0x94, 0xd9,
];

#[derive(Clone, Debug)]
struct KeyRange {
    start: Vec<u8>,
    end: Vec<u8>,
}

fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while end.last() == Some(&255) {
        end.pop();
    }
    *end.last_mut()
        .expect("all maintenance prefixes start below ff") += 1;
    end
}

fn tree_prefix(app: &[u8], phase: u8) -> Vec<u8> {
    let mut key = vec![0xf7, 3, (app.len() + 1) as u8, phase];
    key.extend_from_slice(app);
    key
}

fn head_key(app: &[u8], phase: u8) -> Vec<u8> {
    let mut key = tree_prefix(app, phase);
    key.insert(1, 0xfe);
    key
}

fn legacy_ranges() -> Vec<KeyRange> {
    (0..4)
        .map(|phase| {
            let mut first = QUIL.to_vec();
            first.extend_from_slice(&0u32.to_be_bytes());
            let mut end = QUIL.to_vec();
            end.extend_from_slice(&64u32.to_be_bytes());
            KeyRange {
                start: tree_prefix(&first, phase),
                end: tree_prefix(&end, phase),
            }
        })
        .collect()
}

fn global_ranges() -> Vec<KeyRange> {
    let mut prefixes = Vec::new();
    for phase in 0..4 {
        prefixes.push(tree_prefix(&GLOBAL, phase));
        prefixes.push(
            quil_store::encoding::hypergraph_vertex_data_v2_shard_prefix(
                if phase < 2 { "vertex" } else { "hyperedge" },
                if phase % 2 == 0 { "adds" } else { "removes" },
                &quil_store::encoding::prover_registry_shard(),
            ),
        );
    }
    prefixes.sort();
    prefixes
        .into_iter()
        .map(|start| KeyRange {
            end: prefix_end(&start),
            start,
        })
        .collect()
}

fn contained(file: &LiveFile, range: &KeyRange) -> bool {
    file.column_family_name == "default"
        && file
            .start_key
            .as_ref()
            .is_some_and(|key| key >= &range.start)
        && file.end_key.as_ref().is_some_and(|key| key < &range.end)
}

fn whole_legacy_files(files: &[LiveFile]) -> Vec<&LiveFile> {
    let ranges = legacy_ranges();
    files
        .iter()
        .filter(|file| file.level > 0 && ranges.iter().any(|r| contained(file, r)))
        .collect()
}

type Guard = Vec<(Vec<u8>, Vec<u8>)>;

/// Read the cutover marker, chain height, and every present current QUIL and
/// GLOBAL phase root node. No root is inferred from a file's key bounds.
fn guard(mut get: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>>) -> Result<Guard> {
    let marker =
        get(CONSOLIDATED)?.context("unified consolidation v2 marker missing; refusing cleanup")?;
    let clock = quil_store::encoding::clock_global_latest_index();
    let height = get(&clock)?.context("GLOBAL height missing")?;
    let frame = u64::from_be_bytes(
        height
            .as_slice()
            .try_into()
            .context("invalid GLOBAL height")?,
    );
    ensure!(
        frame >= quil_types::consensus::MAINNET_COMMITTEE_HANDOFF_FRAME,
        "GLOBAL height {frame} is before mainnet committee cutover"
    );
    let mut saved = vec![(CONSOLIDATED.to_vec(), marker), (clock, height)];
    for app in [QUIL, GLOBAL] {
        for phase in 0..4 {
            let key = head_key(&app, phase);
            let Some(bytes) = get(&key)? else {
                ensure!(
                    phase != 0,
                    "current VertexAdds head missing for {}",
                    hex::encode(app)
                );
                continue;
            };
            let version =
                u64::from_be_bytes(bytes.as_slice().try_into().context("invalid forest head")?);
            let mut root_key = tree_prefix(&app, phase);
            root_key.push(b'n');
            root_key.extend(borsh::to_vec(&NodeKey::new(
                version,
                NibblePath::new(vec![]),
            ))?);
            let node =
                get(&root_key)?.context("current forest root node missing; refusing cleanup")?;
            let decoded: Node =
                borsh::from_slice(&node).context("current forest root node is corrupt")?;
            if phase == 0 {
                ensure!(
                    !matches!(decoded, Node::Null),
                    "current VertexAdds tree is empty"
                );
            }
            saved.push((key, bytes));
            saved.push((root_key, node));
        }
    }
    Ok(saved)
}

fn check_guard(saved: &Guard, mut get: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>>) -> Result<()> {
    for (key, value) in saved {
        ensure!(
            get(key)?.as_ref() == Some(value),
            "protected head/root changed: {}",
            hex::encode(key)
        );
    }
    Ok(())
}

fn options(automatic: bool) -> Options {
    let mut opts = Options::default();
    opts.create_if_missing(false);
    opts.set_paranoid_checks(true);
    opts.set_disable_auto_compactions(!automatic);
    if !automatic {
        // Offline writes are bounded explicitly. With compaction disabled,
        // RocksDB's normal stalls could otherwise wait forever for L0 to drain.
        opts.set_level_zero_slowdown_writes_trigger(i32::MAX);
        opts.set_level_zero_stop_writes_trigger(i32::MAX);
        opts.set_soft_pending_compaction_bytes_limit(0);
        opts.set_hard_pending_compaction_bytes_limit(0);
    }
    opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
    opts.set_max_open_files(256);
    opts.set_skip_stats_update_on_db_open(true);
    opts.set_write_buffer_size(16 * MIB as usize);
    opts.set_max_write_buffer_number(2);
    opts.set_max_background_jobs(2);
    opts.set_max_compaction_bytes(256 * MIB);
    opts.set_max_log_file_size(MIB as usize);
    // Do not make diagnostic-log deletion an implicit side effect of recovery.
    opts.set_keep_log_file_num(usize::MAX);
    opts
}

fn open(path: &Path, apply: bool, automatic: bool) -> Result<DB> {
    ensure!(
        path.join("CURRENT").is_file(),
        "not an existing RocksDB store"
    );
    let opts = options(automatic);
    let families = DB::list_cf(&opts, path)?;
    ensure!(
        families == ["default"],
        "this tool supports archive stores with only the default column family; found {families:?}"
    );
    if apply {
        Ok(DB::open(&opts, path).context("open for maintenance (the node must be stopped)")?)
    } else {
        Ok(DB::open_for_read_only(&opts, path, false)?)
    }
}

fn free(path: &Path) -> Result<u64> {
    Ok(fs_usage(path)
        .context("cannot read filesystem free space")?
        .free_bytes)
}

/// Opening RocksDB may write a fresh manifest before it can remove any SSTs.
/// Allow for one full metadata snapshot plus its headers/options/logs.
fn metadata_reserve(files: &[LiveFile]) -> u64 {
    64 * MIB
        + files
            .iter()
            .map(|f| {
                1024 + f.start_key.as_ref().map_or(0, |k| k.len()) as u64
                    + f.end_key.as_ref().map_or(0, |k| k.len()) as u64
            })
            .sum::<u64>()
}

fn require_free(path: &Path, needed: u64) -> Result<()> {
    let available = free(path)?;
    ensure!(available >= needed,
        "{} MiB available; {} MiB needed before this step. No SSTs have been manually unlinked. Supply temporary working space or move diagnostic logs off the volume, then rerun",
        available / MIB, needed.div_ceil(MIB));
    Ok(())
}

#[repr(C)]
struct NativeGuard {
    key: *const u8,
    key_len: usize,
    value: *const u8,
    value_len: usize,
}

#[derive(Default, Debug)]
#[repr(C)]
struct DrainResult {
    input_bytes: u64,
    input_files: u64,
    l0_before: u64,
    l0_after: u64,
    free_bytes: u64,
}

#[cfg(test)]
#[repr(C)]
struct NativeFile {
    name: *const libc::c_char,
    size: u64,
    level: i32,
}

#[cfg(test)]
#[repr(C)]
#[derive(Default, Debug)]
struct CompactResult {
    input_bytes: u64,
    output_bytes: u64,
    free_bytes: u64,
}

#[repr(C)]
struct NativeRange {
    start: *const u8,
    start_len: usize,
    end: *const u8,
    end_len: usize,
}

#[repr(C)]
#[derive(Default, Debug)]
struct PrunedResult {
    property_files: u64,
    initial_markers: u64,
    jobs: u64,
    input_bytes: u64,
    output_bytes: u64,
    free_bytes: u64,
    selected_bytes: u64,
    selected_markers: u64,
    selected_files: u64,
    minimum_input_bytes: u64,
    bottom_level_jobs: u64,
    pending_output_files: u64,
    deferred_files: u64,
    selected_level: i32,
    stop_reason: i32,
}

extern "C" {
    fn quil_archive_drain_l0(
        path: *const libc::c_char,
        guards: *const NativeGuard,
        guard_count: usize,
        max_input: u64,
        reserve: u64,
        result: *mut DrainResult,
        error: *mut libc::c_char,
        error_len: usize,
    ) -> libc::c_int;
    #[cfg(test)]
    fn quil_archive_compact_files(
        path: *const libc::c_char,
        guards: *const NativeGuard,
        guard_count: usize,
        planned: *const NativeFile,
        count: usize,
        output_level: i32,
        max_input: u64,
        reserve: u64,
        result: *mut CompactResult,
        error: *mut libc::c_char,
        error_len: usize,
    ) -> libc::c_int;
    fn quil_archive_compact_pruned(
        path: *const libc::c_char,
        guards: *const NativeGuard,
        guard_count: usize,
        ranges: *const NativeRange,
        range_count: usize,
        source_sst: *const libc::c_char,
        limit: u64,
        reserve: u64,
        steps: u64,
        apply: i32,
        full_run: i32,
        result: *mut PrunedResult,
        error: *mut libc::c_char,
        error_len: usize,
    ) -> libc::c_int;
}

fn drain_plan(files: &[LiveFile]) -> DrainResult {
    let mut plan = DrainResult::default();
    for file in files
        .iter()
        .filter(|file| file.column_family_name == "default" && file.level <= 1)
    {
        plan.input_files += 1;
        plan.input_bytes = plan.input_bytes.saturating_add(file.size as u64);
        if file.level == 0 {
            plan.l0_before += 1;
        }
    }
    plan
}

fn preview_drain(files: &[LiveFile], limit: u64) -> Result<()> {
    let plan = drain_plan(files);
    if plan.l0_before == 0 {
        println!("L0 is empty; no drain needed");
        return Ok(());
    }
    println!(
        "L0 drain: {} L0 files; {} L0/L1 files totaling {} bytes; output level L1; L2-L6 excluded",
        plan.l0_before, plan.input_files, plan.input_bytes
    );
    println!(
        "L0 drain: required working space {} bytes (includes 4 GiB reserve)",
        RESERVE.saturating_add(plan.input_bytes.saturating_mul(2))
    );
    ensure!(
        plan.input_bytes <= limit,
        "L0/L1 input exceeds the limit; inspect a new plan with --max-input-mib {} or higher",
        plan.input_bytes.div_ceil(MIB)
    );
    Ok(())
}

/// The caller has closed its read-only handle. The bridge acquires the writer
/// lock, rechecks the saved records and sizes, and keeps the DB open until the
/// explicit L0/L1 -> L1 compaction finishes. No automatic jobs are enabled.
fn drain_l0(path: &Path, saved: &Guard, max_input: u64, reserve: u64) -> Result<DrainResult> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())?;
    let guards: Vec<_> = saved
        .iter()
        .map(|(key, value)| NativeGuard {
            key: key.as_ptr(),
            key_len: key.len(),
            value: value.as_ptr(),
            value_len: value.len(),
        })
        .collect();
    let mut result = DrainResult::default();
    let mut error = [0 as libc::c_char; 4096];
    std::io::stdout().flush()?;
    // SAFETY: all strings, guard records and output buffers live through the
    // synchronous call. The C++ bridge owns and closes its DB, catches every
    // exception, and bounds/NUL-terminates writes to the error buffer.
    let status = unsafe {
        quil_archive_drain_l0(
            path.as_ptr(),
            guards.as_ptr(),
            guards.len(),
            max_input,
            reserve,
            &mut result,
            error.as_mut_ptr(),
            error.len(),
        )
    };
    if status != 0 {
        // SAFETY: the buffer starts zeroed and the bridge uses snprintf.
        bail!(
            "L0 drain: {}",
            unsafe { CStr::from_ptr(error.as_ptr()) }.to_string_lossy()
        );
    }
    Ok(result)
}

fn legacy(db: &DB) -> Result<()> {
    let saved = guard(|k| Ok(db.get(k)?))?;
    let before = db.live_files()?;
    let whole = whole_legacy_files(&before);
    println!(
        "legacy: {} wholly contained SSTs, {} bytes eligible for removal",
        whole.len(),
        whole.iter().map(|f| f.size as u64).sum::<u64>()
    );
    // First remove whole obsolete files, through RocksDB's manifest. Then
    // tombstone survivors in mixed/L0 files. Reversing this order can delete
    // a tombstone's own SST and expose old rows in a surviving mixed file.
    for range in legacy_ranges() {
        // The Rust binding includes the end key. It is a naked tree prefix,
        // never a valid forest row; fail closed if the DB contains one anyway.
        ensure!(
            db.get(&range.end)?.is_none(),
            "unexpected record at legacy range boundary"
        );
        db.delete_file_in_range(&range.start, &range.end)?;
    }
    let mut batch = WriteBatch::default();
    for range in legacy_ranges() {
        batch.delete_range(&range.start, &range.end);
    }
    for index in 0..64u32 {
        let mut shard = QUIL.to_vec();
        shard.extend_from_slice(&index.to_be_bytes());
        for phase in 0..4 {
            batch.delete(head_key(&shard, phase));
        }
    }
    batch.put(RECLAIMED, [1]);
    let mut writes = WriteOptions::default();
    writes.set_sync(true);
    db.write_opt(batch, &writes)?;
    check_guard(&saved, |k| Ok(db.get(k)?))?;
    let after = db.live_files()?;
    let before_bytes: u64 = before.iter().map(|f| f.size as u64).sum();
    let after_bytes: u64 = after.iter().map(|f| f.size as u64).sum();
    println!(
        "legacy: live SST bytes removed {}; current QUIL/GLOBAL heads and root nodes unchanged",
        before_bytes.saturating_sub(after_bytes)
    );
    println!("legacy: mixed/L0 remnants are tombstoned; no forest-wide compaction was run");
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct PlannedFile {
    name: String,
    size: u64,
    level: i32,
}

#[cfg(test)]
#[derive(Debug)]
struct CompactJob {
    bytes: u64,
    output_level: i32,
    mixed_files: usize,
    inputs: Vec<PlannedFile>,
}

#[cfg(test)]
#[derive(Default)]
struct CompactPlan {
    job: Option<CompactJob>,
    smallest_blocked: Option<CompactJob>,
    candidates: usize,
}

#[cfg(test)]
fn clean_cut(files: &[&LiveFile], mut first: usize, mut end: usize) -> (usize, usize) {
    while first > 0 && files[first - 1].end_key >= files[first].start_key {
        first -= 1;
    }
    while end < files.len() && files[end].start_key <= files[end - 1].end_key {
        end += 1;
    }
    (first, end)
}

/// CompactFiles only expands downward through its output level. Select a
/// source clean cut and the overlapping clean cut in the next level, without
/// pulling source neighbors back in when target files extend the range.
#[cfg(test)]
fn compaction_plan(files: &[LiveFile], limit: u64) -> Result<CompactPlan> {
    let drain = drain_plan(files);
    ensure!(drain.l0_before == 0,
        "{} L0 files remain; preview drain-l0 first (L0/L1 input {} bytes; --max-input-mib at least {}). GLOBAL compaction has not started",
        drain.l0_before, drain.input_bytes, drain.input_bytes.div_ceil(MIB));
    let mut levels: [Vec<&LiveFile>; 7] = std::array::from_fn(|_| Vec::new());
    for file in files.iter().filter(|f| f.column_family_name == "default") {
        ensure!((1..=6).contains(&file.level), "unexpected SST level");
        ensure!(
            file.start_key.is_some() && file.end_key.is_some() && file.start_key <= file.end_key,
            "SST lacks valid key bounds: {}",
            file.name
        );
        levels[file.level as usize].push(file);
    }
    for level in &mut levels {
        level.sort_by(|a, b| a.start_key.cmp(&b.start_key));
        ensure!(
            level
                .windows(2)
                .all(|pair| pair[0].end_key <= pair[1].start_key),
            "overlapping files within a nonzero level; refusing to infer a compaction plan"
        );
    }
    let mut plan = CompactPlan::default();
    let ranges = global_ranges();
    for source_level in 1..6 {
        let source = &levels[source_level];
        let target = &levels[source_level + 1];
        let mut cursor = 0;
        while cursor < source.len() {
            let (first, end) = clean_cut(source, cursor, cursor + 1);
            cursor = end;
            let low = source[first].start_key.as_ref().unwrap();
            let high = source[end - 1].end_key.as_ref().unwrap();
            if !ranges.iter().any(|r| low < &r.end && high >= &r.start) {
                continue;
            }
            let lo = target.partition_point(|f| f.end_key.as_ref().unwrap() < low);
            let hi = target.partition_point(|f| f.start_key.as_ref().unwrap() <= high);
            let (lo, hi) = if lo < hi {
                clean_cut(target, lo, hi)
            } else {
                (0, 0)
            };
            let selected: Vec<_> = source[first..end]
                .iter()
                .chain(&target[lo..hi])
                .copied()
                .collect();
            let bytes = selected
                .iter()
                .try_fold(0u64, |total, f| total.checked_add(f.size as u64))
                .context("compaction input-size overflow")?;
            let job = CompactJob {
                bytes,
                output_level: source_level as i32 + 1,
                mixed_files: selected
                    .iter()
                    .filter(|f| !ranges.iter().any(|r| contained(f, r)))
                    .count(),
                inputs: selected
                    .iter()
                    .map(|f| PlannedFile {
                        name: f.name.clone(),
                        size: f.size as u64,
                        level: f.level,
                    })
                    .collect(),
            };
            plan.candidates += 1;
            if bytes <= limit {
                plan.job = Some(job);
                return Ok(plan);
            }
            if plan
                .smallest_blocked
                .as_ref()
                .is_none_or(|old| bytes < old.bytes)
            {
                plan.smallest_blocked = Some(job);
            }
        }
    }
    Ok(plan)
}

#[cfg(test)]
fn compact_files(
    path: &Path,
    saved: &Guard,
    job: &CompactJob,
    max_input: u64,
    reserve: u64,
) -> Result<CompactResult> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())?;
    let guards: Vec<_> = saved
        .iter()
        .map(|(key, value)| NativeGuard {
            key: key.as_ptr(),
            key_len: key.len(),
            value: value.as_ptr(),
            value_len: value.len(),
        })
        .collect();
    let names: Vec<_> = job
        .inputs
        .iter()
        .map(|f| CString::new(f.name.as_bytes()))
        .collect::<std::result::Result<_, _>>()?;
    let planned: Vec<_> = job
        .inputs
        .iter()
        .zip(&names)
        .map(|(f, name)| NativeFile {
            name: name.as_ptr(),
            size: f.size,
            level: f.level,
        })
        .collect();
    let mut result = CompactResult::default();
    let mut error = [0 as libc::c_char; 4096];
    std::io::stdout().flush()?;
    // SAFETY: all buffers outlive this synchronous call. The bridge owns the
    // writer lock, validates the complete input set, catches C++ exceptions,
    // and bounds/NUL-terminates its error output.
    let status = unsafe {
        quil_archive_compact_files(
            path.as_ptr(),
            guards.as_ptr(),
            guards.len(),
            planned.as_ptr(),
            planned.len(),
            job.output_level,
            max_input,
            reserve,
            &mut result,
            error.as_mut_ptr(),
            error.len(),
        )
    };
    if status != 0 {
        // SAFETY: the buffer is initialized to zero and written with snprintf.
        bail!(
            "GLOBAL compaction: {}",
            unsafe { CStr::from_ptr(error.as_ptr()) }.to_string_lossy()
        );
    }
    Ok(result)
}

#[cfg(test)]
fn compact_pruned(
    path: &Path,
    saved: &Guard,
    limit: u64,
    reserve: u64,
    steps: usize,
    apply: bool,
) -> Result<PrunedResult> {
    compact_pruned_from(path, saved, limit, reserve, steps, apply, None)
}

fn compact_pruned_from(
    path: &Path,
    saved: &Guard,
    limit: u64,
    reserve: u64,
    steps: usize,
    apply: bool,
    source_sst: Option<&str>,
) -> Result<PrunedResult> {
    compact_pruned_scoped(path, saved, limit, reserve, steps, apply, source_sst, None)
}

fn compact_pruned_scoped(
    path: &Path,
    saved: &Guard,
    limit: u64,
    reserve: u64,
    steps: usize,
    apply: bool,
    source_sst: Option<&str>,
    full_phase: Option<ReclaimPhase>,
) -> Result<PrunedResult> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())?;
    let source_sst = source_sst.map(CString::new).transpose()?;
    let guards: Vec<_> = saved
        .iter()
        .map(|(key, value)| NativeGuard {
            key: key.as_ptr(),
            key_len: key.len(),
            value: value.as_ptr(),
            value_len: value.len(),
        })
        .collect();
    let mut ranges = full_phase.map_or_else(global_ranges, ReclaimPhase::ranges);
    // Include the GLOBAL root-version index tombstones written by retention.
    if full_phase.is_none() || full_phase == Some(ReclaimPhase::Blobs) {
        for set in 0..2 {
            for phase in 0..2 {
                let mut start = vec![quil_store::encoding::HG_ROOT_VERSION, set, phase];
                start.extend_from_slice(&GLOBAL);
                ranges.push(KeyRange {
                    end: prefix_end(&start),
                    start,
                });
            }
        }
    }
    let native: Vec<_> = ranges
        .iter()
        .map(|range| NativeRange {
            start: range.start.as_ptr(),
            start_len: range.start.len(),
            end: range.end.as_ptr(),
            end_len: range.end.len(),
        })
        .collect();
    let mut result = PrunedResult::default();
    let mut error = [0 as libc::c_char; 4096];
    std::io::stdout().flush()?;
    // SAFETY: the synchronous bridge owns one DB for the entire operation,
    // catches C++ exceptions, and bounds its error writes. All borrowed paths,
    // ranges and protected records outlive that call.
    let status = unsafe {
        quil_archive_compact_pruned(
            path.as_ptr(),
            guards.as_ptr(),
            guards.len(),
            native.as_ptr(),
            native.len(),
            source_sst
                .as_ref()
                .map_or(std::ptr::null(), |name| name.as_ptr()),
            limit,
            reserve,
            steps.try_into()?,
            i32::from(apply),
            i32::from(full_phase.is_some()),
            &mut result,
            error.as_mut_ptr(),
            error.len(),
        )
    };
    if status != 0 {
        // SAFETY: zero-initialized buffer, bounded writes via snprintf.
        bail!(
            "deletion compaction: {}",
            unsafe { CStr::from_ptr(error.as_ptr()) }.to_string_lossy()
        );
    }
    Ok(result)
}

/// Account for newly flushed files without enumerating hundreds of thousands
/// of SSTs after every pass. This is valid only with automatic compaction off;
/// the final membership check verifies every original SST and every new level.
struct BlobStage {
    original: Vec<LiveFile>,
    initial_total: u64,
    initial_input: u64,
    pass_allowance: u64,
}

impl BlobStage {
    fn for_phase(
        db: &quil_forest::CoordinatedDb,
        deletes: usize,
        phase: ReclaimPhase,
    ) -> Result<Self> {
        let original = db.live_files()?;
        let initial_total = original.iter().map(|f| f.size as u64).sum();
        let initial_input = original
            .iter()
            .filter(|f| f.level <= 1)
            .map(|f| f.size as u64)
            .sum();
        // Root-index retirement is additional to the blob budget. Bound it by
        // all existing GLOBAL index keys, including legacy GLOBAL tree layouts.
        let mut root_bytes = 0u64;
        for phase in 0..4 {
            let mut prefix = vec![quil_store::encoding::HG_ROOT_VERSION, phase / 2, phase % 2];
            prefix.extend_from_slice(&GLOBAL);
            let mut opts = rocksdb::ReadOptions::default();
            opts.fill_cache(false);
            opts.set_iterate_upper_bound(prefix_end(&prefix));
            let mut iter = db.raw_iterator_opt(opts);
            iter.seek(&prefix);
            while let Some(key) = iter.key() {
                if !key.starts_with(&prefix) {
                    break;
                }
                root_bytes = root_bytes.saturating_add(key.len() as u64 + 128);
                iter.next();
            }
            iter.status()?;
        }
        // Blob tombstones have 110-byte user keys. Valid forest keys fit within
        // 512 bytes: the tree-id length is one byte, paths are at most 64
        // nibbles, and version/hash fields are fixed-size. Nodes delete three
        // rows (node, size, stale index); leaf values delete one. Include
        // record/block/index overhead, recovered WAL and fixed headroom. The
        // root and recovered-WAL allowances remain conservative on later passes.
        let pending = Self::property(db, "rocksdb.cur-size-all-mem-tables")?;
        let bytes_per_delete = match phase {
            ReclaimPhase::Blobs => 110 + 128,
            ReclaimPhase::Nodes => 3 * (512 + 128),
            ReclaimPhase::Values => 512 + 128,
        };
        let pass_allowance = (64 * MIB).saturating_add(
            root_bytes
                .saturating_add((deletes as u64).saturating_mul(bytes_per_delete))
                .saturating_add(pending)
                .saturating_mul(2),
        );
        Ok(Self {
            original,
            initial_total,
            initial_input,
            pass_allowance,
        })
    }

    fn property(db: &quil_forest::CoordinatedDb, name: &str) -> Result<u64> {
        db.property_int_value(name)?
            .with_context(|| format!("missing RocksDB property {name}; refusing unbounded staging"))
    }

    fn usage(&self, db: &quil_forest::CoordinatedDb) -> Result<(u64, u64)> {
        let total = Self::property(db, "rocksdb.live-sst-files-size")?;
        let added = total
            .checked_sub(self.initial_total)
            .context("SST bytes decreased while automatic compaction was disabled")?;
        Ok((
            self.initial_input.saturating_add(added),
            Self::property(db, "rocksdb.num-files-at-level0")?,
        ))
    }

    fn stop_reason(&self, input: u64, l0: u64, available: u64, max_input: u64) -> Option<String> {
        let next_input = input.saturating_add(self.pass_allowance);
        if next_input > max_input {
            return Some(format!(
                "L0/L1 bytes {input} plus next-pass allowance {} exceed staging limit {max_input}",
                self.pass_allowance
            ));
        }
        if l0 >= MAX_STAGED_L0_FILES {
            return Some(format!(
                "L0 file count {l0} reached the staging threshold {MAX_STAGED_L0_FILES}"
            ));
        }
        // Leave the explicit drain's 4 GiB + 2*input requirement AFTER paying
        // for this pass's SSTs/WAL. Never start automatic compaction to make room.
        let needed = RESERVE
            .saturating_add(next_input.saturating_mul(2))
            .saturating_add(self.pass_allowance.saturating_mul(2));
        (available < needed).then(|| format!(
            "free bytes {available} are below {needed} needed for the next pass and a later bounded L0/L1 drain"
        ))
    }

    fn check_files(&self, db: &quil_forest::CoordinatedDb) -> Result<()> {
        let after = db.live_files()?;
        let mut remaining: std::collections::HashMap<_, _> =
            after.iter().map(|f| (f.name.as_str(), f)).collect();
        for file in &self.original {
            let same = remaining.remove(file.name.as_str()).is_some_and(|after| {
                after.level == file.level
                    && after.size == file.size
                    && after.start_key == file.start_key
                    && after.end_key == file.end_key
            });
            ensure!(
                same,
                "original SST changed during blob staging: {}",
                file.name
            );
        }
        ensure!(
            remaining.values().all(|f| f.level == 0),
            "blob staging produced an SST outside L0"
        );
        Ok(())
    }
}

#[derive(Debug, Default)]
struct PruneSummary {
    nodes: u64,
    blobs: u64,
    values: u64,
    roots: u64,
    passes: u64,
    exhausted: bool,
    stopped: Option<String>,
}

impl PruneSummary {
    fn deleted(&self) -> u64 {
        self.nodes + self.blobs + self.values + self.roots
    }
}

fn prune(db: DB, path: &Path, args: &Args) -> Result<PruneSummary> {
    let saved = guard(|k| Ok(db.get(k)?))?;
    let db = quil_forest::CoordinatedDb::new(db);
    let phase = args
        .phase
        .or(args.blobs_only.then_some(ReclaimPhase::Blobs));
    let stage = phase
        .map(|phase| BlobStage::for_phase(&db, args.deletes, phase))
        .transpose()?;
    let label = phase.map_or("GLOBAL", ReclaimPhase::name);
    if let Some(stage) = &stage {
        println!("{label} staging: automatic compaction disabled; L0/L1 input limit={} bytes; next-pass allowance={} bytes; stop at {} L0 files (checked between passes)",
            args.max_input, stage.pass_allowance, MAX_STAGED_L0_FILES);
    }
    let store = Arc::new(quil_store::RocksHypergraphStore::new(db.clone()));
    let crdt =
        quil_hypergraph::HypergraphCrdt::new(store, Arc::new(quil_tries::ShaInclusionProver));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.clone(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt.set_unified_tree(true);
    let policy = quil_hypergraph::RetentionPolicy {
        max_blob_deletes: if phase.is_none() || phase == Some(ReclaimPhase::Blobs) {
            args.deletes
        } else {
            0
        },
        max_node_deletes: Some(if phase.is_none() || phase == Some(ReclaimPhase::Nodes) {
            args.deletes
        } else {
            0
        }),
        max_value_deletes: Some(if phase.is_none() || phase == Some(ReclaimPhase::Values) {
            args.deletes
        } else {
            0
        }),
        ..quil_hypergraph::RetentionPolicy::for_archive(true)
    };
    let mut summary = PruneSummary::default();
    for step in 1..=args.steps {
        if let Some(stage) = &stage {
            let (input, l0) = stage.usage(&db)?;
            if let Some(reason) = stage.stop_reason(input, l0, free(path)?, args.max_input) {
                println!("{label} staging stopped before pass {step}: {reason}");
                summary.stopped = Some(reason);
                break;
            }
        }
        require_free(path, RESERVE)?;
        let pass = crdt.prune_retaining_policy(&policy, &mut |_| {})?;
        ensure!(
            !pass.abandoned && pass.refused_trees == 0 && pass.failures == 0,
            "retention failed, refused or abandoned a tree: {pass:?}"
        );
        db.flush()?;
        check_guard(&saved, |k| Ok(db.get(k)?))?;
        summary.blobs += pass.blobs as u64;
        summary.nodes += pass.nodes as u64;
        summary.values += pass.values as u64;
        summary.roots += pass.roots as u64;
        summary.passes += 1;
        if let Some(stage) = &stage {
            ensure!(
                (phase == Some(ReclaimPhase::Blobs) || pass.blobs == 0)
                    && (phase == Some(ReclaimPhase::Nodes) || pass.nodes == 0)
                    && (phase == Some(ReclaimPhase::Values) || pass.values == 0),
                "pruning changed records outside its selected family"
            );
            let (input, l0) = stage.usage(&db)?;
            ensure!(input <= args.max_input, "staged L0/L1 bytes {input} exceeded the {}-byte allowance; stop and inspect the drain preview", args.max_input);
            println!("staged L0 files={l0} L0/L1 bytes={input}");
        }
        println!(
            "prune pass {step}: nodes={} blobs={} values={} roots={} free_bytes={}",
            pass.nodes,
            pass.blobs,
            pass.values,
            pass.roots,
            free(path)?
        );
        if pass.nodes + pass.blobs + pass.values + pass.roots == 0 {
            summary.exhausted = true;
            break;
        }
    }
    if let Some(stage) = &stage {
        stage.check_files(&db)?;
        let (input, l0) = stage.usage(&db)?;
        println!("{label} staging complete: nodes={} blobs={} values={} roots={} passes={} exhausted={} L0_files={l0} L0_L1_bytes={input} free_bytes={}; current roots and all original SSTs unchanged",
            summary.nodes, summary.blobs, summary.values, summary.roots, summary.passes, summary.exhausted, free(path)?);
        if args.phase.is_none() {
            println!(
                "next: preview drain-l0 with --max-input-mib {}; no compaction was run by this command",
                args.max_input.div_ceil(MIB)
            );
        }
    }
    println!("GLOBAL frames and APP history were outside the pruning scope; physical reclamation follows compaction");
    Ok(summary)
}

/// A running pruner deletes a tree's root-index entries below its watermark
/// on every pass (ten minutes apart at most, one entry per frame at most).
/// More than this many left means no pass has reached the tree for hours.
const OVERDUE_ROOTS: u64 = 720;

/// One GLOBAL tree as its root index and stale-node index show it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TreeStatus {
    set: u8,
    phase: u8,
    shard_id: Vec<u8>,
    index_entries: u64,
    /// Oldest and newest indexed frame, then version.
    frames: (u64, u64),
    versions: (u64, u64),
    head: Option<u64>,
    /// The version retention prunes to, or `None` when it leaves the tree
    /// alone (history within the window, or versions that restart).
    watermark: Option<u64>,
    /// Root-index entries below the watermark.
    overdue_roots: u64,
    /// Stale-node records at or below the watermark, up to the limit.
    eligible_nodes: u64,
    nodes_capped: bool,
    oldest_stale: Option<u64>,
}

/// One GLOBAL blob keyspace: superseded versions below its watermark.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BlobStatus {
    set: u8,
    phase: u8,
    watermark: u64,
    eligible: u64,
    capped: bool,
    vertices: usize,
    read: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct StoreStatus {
    frame: u64,
    trees: Vec<TreeStatus>,
    blobs: Vec<BlobStatus>,
    /// `(set, phase)` with indexed GLOBAL trees but no blob watermark.
    blocked_blobs: Vec<(u8, u8)>,
}

/// What the retention pruner would find in `db` now. Reads only; `db` may be
/// a read-only handle on a store its node is writing.
fn status(db: DB, limit: usize, blobs: bool) -> Result<StoreStatus> {
    use quil_types::store::HypergraphStore;
    let retain = quil_hypergraph::RetentionPolicy::ARCHIVE_RETAIN_FRAMES;
    let number = |bytes: Option<Vec<u8>>| {
        bytes
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes)
    };
    let frame = number(db.get(quil_store::encoding::clock_global_latest_index())?)
        .context("GLOBAL height missing")?;
    let db = quil_forest::CoordinatedDb::new(db);
    let store = quil_store::RocksHypergraphStore::new(db.clone());
    let head = |shard_id: &[u8], phase_idx: usize| {
        number(db.get(head_key(shard_id, phase_idx as u8)).ok().flatten())
    };
    let plan = store.retention_plan(retain, &head)?;
    let watermark = |set: u8, phase: u8, shard_id: &[u8]| {
        plan.trees
            .iter()
            .find(|(id, idx, _)| {
                id == shard_id && *idx == usize::from(set) * 2 + usize::from(phase)
            })
            .map(|(_, _, watermark)| *watermark)
    };
    let bounded = |upper: Vec<u8>| {
        let mut opts = rocksdb::ReadOptions::default();
        opts.fill_cache(false);
        opts.set_iterate_upper_bound(upper);
        opts
    };
    let mut trees: std::collections::BTreeMap<(u8, u8, Vec<u8>), TreeStatus> = Default::default();
    for set in 0..2u8 {
        for phase in 0..2u8 {
            let mut prefix = vec![quil_store::encoding::HG_ROOT_VERSION, set, phase];
            prefix.extend_from_slice(&GLOBAL);
            let mut iter = db.raw_iterator_opt(bounded(prefix_end(&prefix)));
            iter.seek(&prefix);
            while let (Some(key), Some(value)) = (iter.key(), iter.value()) {
                // key = [0x35][set][phase][shard id][root(32)]; value = version ‖ frame
                if key.len() >= 3 + 32 + 32 && value.len() == 16 {
                    let shard_id = &key[3..key.len() - 32];
                    let version = u64::from_be_bytes(value[..8].try_into().unwrap());
                    let at = u64::from_be_bytes(value[8..].try_into().unwrap());
                    let tree = trees
                        .entry((set, phase, shard_id.to_vec()))
                        .or_insert_with(|| TreeStatus {
                            set,
                            phase,
                            shard_id: shard_id.to_vec(),
                            frames: (u64::MAX, 0),
                            versions: (u64::MAX, 0),
                            head: head(shard_id, usize::from(set) * 2 + usize::from(phase)),
                            watermark: watermark(set, phase, shard_id),
                            ..Default::default()
                        });
                    tree.index_entries += 1;
                    tree.frames = (tree.frames.0.min(at), tree.frames.1.max(at));
                    tree.versions = (tree.versions.0.min(version), tree.versions.1.max(version));
                    if tree.watermark.is_some_and(|watermark| version < watermark) {
                        tree.overdue_roots += 1;
                    }
                }
                iter.next();
            }
            iter.status()?;
        }
    }
    let mut trees: Vec<TreeStatus> = trees.into_values().collect();
    for tree in &mut trees {
        // prefix ‖ 's' ‖ stale_since_version_be(8) ‖ node key
        let mut stale = tree_prefix(&tree.shard_id, tree.set * 2 + tree.phase);
        stale.push(b's');
        let mut iter = db.raw_iterator_opt(bounded(prefix_end(&stale)));
        iter.seek(&stale);
        tree.oldest_stale = iter
            .key()
            .and_then(|key| key.get(stale.len()..stale.len() + 8))
            .map(|version| u64::from_be_bytes(version.try_into().unwrap()));
        iter.status()?;
        let Some(watermark) = tree.watermark else {
            continue;
        };
        let upper = watermark.checked_add(1).map_or_else(
            || prefix_end(&stale),
            |next| [stale.as_slice(), &next.to_be_bytes()].concat(),
        );
        let mut iter = db.raw_iterator_opt(bounded(upper));
        iter.seek(&stale);
        while iter.valid() {
            if tree.eligible_nodes as usize >= limit {
                tree.nodes_capped = true;
                break;
            }
            tree.eligible_nodes += 1;
            iter.next();
        }
        iter.status()?;
    }
    let mut found = Vec::new();
    let mut blocked_blobs = Vec::new();
    for (set, phase) in [(0u8, 0u8), (0, 1), (1, 0), (1, 1)] {
        if !trees.iter().any(|t| (t.set, t.phase) == (set, phase)) {
            continue;
        }
        let Some(keyspace) = plan
            .keyspaces
            .iter()
            .find(|k| (k.set, k.phase, k.application) == (set, phase, GLOBAL))
        else {
            blocked_blobs.push((set, phase));
            continue;
        };
        if !blobs {
            continue;
        }
        let mut budget = limit;
        let (vertices, read) = store.retention_blob_candidates(keyspace, &mut budget)?;
        found.push(BlobStatus {
            set,
            phase,
            watermark: keyspace.watermark,
            eligible: (limit - budget) as u64,
            capped: budget == 0,
            vertices: vertices.len(),
            read,
        });
    }
    Ok(StoreStatus {
        frame,
        trees,
        blobs: found,
        blocked_blobs,
    })
}

impl StoreStatus {
    /// What the counts say of the node's pruner, worst first.
    fn verdicts(&self) -> Vec<String> {
        let retain = quil_hypergraph::RetentionPolicy::ARCHIVE_RETAIN_FRAMES;
        let mut lines = Vec::new();
        if self.trees.is_empty() {
            return vec![
                "NO INDEX: no GLOBAL root-index entries; retention has nothing to plan from".into(),
            ];
        }
        let name = |t: &TreeStatus| {
            format!(
                "set={} phase={} id={}",
                t.set,
                t.phase,
                hex::encode(&t.shard_id)
            )
        };
        for tree in &self.trees {
            if tree.watermark.is_none() && tree.frames.1.saturating_sub(tree.frames.0) > retain {
                lines.push(format!(
                    "BLOCKED: tree {} spans {} frames but has no watermark: its versions do not form one history \
                     (or exceed its head), so retention never prunes it or its blob keyspace",
                    name(tree), tree.frames.1 - tree.frames.0));
            }
        }
        for (set, phase) in &self.blocked_blobs {
            lines.push(format!("BLOCKED: GLOBAL blobs set={set} phase={phase} have no watermark; none of their versions are pruned"));
        }
        let overdue: Vec<_> = self
            .trees
            .iter()
            .filter(|t| t.overdue_roots > OVERDUE_ROOTS)
            .collect();
        for tree in &overdue {
            lines.push(format!(
                "NOT PRUNING: tree {} holds {} root-index entries below its watermark; a pass deletes them all, so \
                 none has reached it for about {} frames. Check the node's log for \"retained-version pruning enabled\" \
                 and \"retained-version pruning summary\"",
                name(tree), tree.overdue_roots, tree.overdue_roots));
        }
        let nodes: u64 = self.trees.iter().map(|t| t.eligible_nodes).sum();
        let blobs: u64 = self.blobs.iter().map(|b| b.eligible).sum();
        let capped =
            self.trees.iter().any(|t| t.nodes_capped) || self.blobs.iter().any(|b| b.capped);
        if nodes + blobs > 0 {
            lines.push(format!(
                "BACKLOG: {}{nodes} superseded nodes and {}{blobs} blob versions are eligible now{}; rerun with \
                 --watch to see whether the pruner outpaces new history",
                if self.trees.iter().any(|t| t.nodes_capped) { "at least " } else { "" },
                if self.blobs.iter().any(|b| b.capped) { "at least " } else { "" },
                if capped { " (counts stopped at --limit)" } else { "" }));
        } else if lines.is_empty() {
            lines.push("CURRENT: nothing eligible is left in the scanned families; remaining GLOBAL bytes are \
                        retained history or deleted records awaiting compaction (see compact-pruned)".into());
        }
        lines
    }

    fn print(&self, limit: usize) {
        println!("pruning status at GLOBAL frame {}; {} frames retained; counts stop at {limit}; leaf values are not counted",
            self.frame, quil_hypergraph::RetentionPolicy::ARCHIVE_RETAIN_FRAMES);
        let show = |v: Option<u64>| v.map_or("none".into(), |v| v.to_string());
        for t in &self.trees {
            println!("tree set={} phase={} id={}: index_entries={} frames={}..{} versions={}..{} head={} watermark={} \
                      roots_below_watermark={} eligible_nodes={}{} oldest_stale_version={}",
                t.set, t.phase, hex::encode(&t.shard_id), t.index_entries, t.frames.0, t.frames.1, t.versions.0,
                t.versions.1, show(t.head), show(t.watermark), t.overdue_roots, t.eligible_nodes,
                if t.nodes_capped { "+" } else { "" }, show(t.oldest_stale));
        }
        for b in &self.blobs {
            println!("blobs set={} phase={}: watermark={} eligible_versions={}{} vertices={} keys_read={}",
                b.set, b.phase, b.watermark, b.eligible, if b.capped { "+" } else { "" }, b.vertices, b.read);
        }
        for line in self.verdicts() {
            println!("{line}");
        }
    }

    /// How far each tree's oldest stale record trails its watermark, in
    /// versions, summed. Falls as the pruner outpaces new history.
    fn lag(&self) -> u64 {
        self.trees
            .iter()
            .filter_map(|t| {
                Some(
                    t.watermark?
                        .saturating_add(1)
                        .saturating_sub(t.oldest_stale?),
                )
            })
            .sum()
    }
}

/// Compare two samples `seconds` apart.
fn print_progress(before: &StoreStatus, after: &StoreStatus, seconds: u64) {
    let roots = |s: &StoreStatus| s.trees.iter().map(|t| t.overdue_roots).sum::<u64>();
    let entries = |s: &StoreStatus| s.trees.iter().map(|t| t.index_entries).sum::<u64>();
    let (lag_before, lag_after) = (before.lag(), after.lag());
    println!("over {seconds} s: frames +{}; root-index entries {} -> {}; below watermark {} -> {}; node lag (watermark - oldest stale version, summed) {lag_before} -> {lag_after}",
        after.frame.saturating_sub(before.frame), entries(before), entries(after), roots(before), roots(after));
    if lag_after == 0 {
        println!("PROGRESS: no stale node trails a watermark");
    } else if lag_after < lag_before {
        let rate = (lag_before - lag_after) as f64 / seconds.max(1) as f64;
        println!("PROGRESS: draining {rate:.2} versions/s net of new history; about {:.1} hours of logical pruning left at this rate",
            lag_after as f64 / rate / 3600.0);
    } else {
        println!("NO PROGRESS: the oldest superseded nodes did not move closer to their watermarks; the pruner is \
                  stopped, failing, or slower than new history");
    }
}

#[derive(Clone)]
struct Args {
    command: String,
    path: PathBuf,
    limit: usize,
    watch: Option<u64>,
    no_blobs: bool,
    apply: bool,
    steps: usize,
    deletes: usize,
    max_input: u64,
    source_sst: Option<String>,
    blobs_only: bool,
    phase: Option<ReclaimPhase>,
    stage_input: u64,
    max_cycles: Option<usize>,
}

fn parse(args: Vec<OsString>) -> Result<Args> {
    ensure!(args.len() >= 2, "usage: quil-archive-reclaim <inspect|status|legacy|prune-global|drain-l0|compact-pruned|full> STORE [--limit N] [--watch SECONDS] [--no-blobs] [--apply] [--steps N] [--max-deletes N] [--max-input-mib N] [--source-sst NAME.sst] [--blobs-only] [--stage-input-mib N] [--max-cycles N]");
    let full = args[0] == "full";
    let mut parsed = Args {
        command: args[0].to_str().context("invalid command")?.into(),
        path: args[1].clone().into(),
        limit: 1_000_000,
        watch: None,
        no_blobs: false,
        apply: false,
        steps: if full { 500 } else { 1 },
        deletes: if full { 100_000 } else { 10_000 },
        max_input: if full { 4096 * MIB } else { 256 * MIB },
        source_sst: None,
        blobs_only: false,
        phase: None,
        stage_input: 1024 * MIB,
        max_cycles: None,
    };
    ensure!(
        [
            "inspect",
            "legacy",
            "prune-global",
            "drain-l0",
            "compact-global",
            "compact-pruned",
            "full",
            "status"
        ]
        .contains(&parsed.command.as_str()),
        "unknown command"
    );
    let mut args = args.into_iter().skip(2);
    while let Some(flag) = args.next() {
        if flag == "--apply" {
            parsed.apply = true;
            continue;
        }
        if flag == "--blobs-only" {
            parsed.blobs_only = true;
            continue;
        }
        if flag == "--no-blobs" {
            parsed.no_blobs = true;
            continue;
        }
        let value = args.next().context("option needs a value")?;
        let value = value.to_str().context("invalid option value")?;
        match flag.to_str() {
            Some("--steps") => parsed.steps = value.parse()?,
            Some("--limit") => parsed.limit = value.parse()?,
            Some("--watch") => parsed.watch = Some(value.parse()?),
            Some("--max-deletes") => parsed.deletes = value.parse()?,
            Some("--stage-input-mib") => {
                ensure!(full, "--stage-input-mib is only valid for full");
                parsed.stage_input = value.parse::<u64>()?.checked_mul(MIB).context("size overflow")?;
            }
            Some("--max-cycles") => {
                ensure!(full, "--max-cycles is only valid for full");
                let count = value.parse::<usize>()?;
                ensure!(count > 0, "max-cycles must be positive");
                parsed.max_cycles = Some(count);
            }
            Some("--source-sst") => {
                let number = value.strip_suffix(".sst").context("source SST must be a numbered .sst filename")?;
                ensure!(!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()), "source SST must be a numbered .sst filename without a directory");
                parsed.source_sst = Some(value.to_owned());
            }
            Some("--max-input-mib") => {
                parsed.max_input = value
                    .parse::<u64>()?
                    .checked_mul(MIB)
                    .context("size overflow")?
            }
            Some("--after") => bail!("compaction resumes from live SST levels; omit --after so deletions can progress through later levels"),
            _ => bail!("unknown option: {}", flag.to_string_lossy()),
        }
    }
    ensure!(
        parsed.steps > 0 && (1..=100_000).contains(&parsed.deletes) && parsed.max_input > 0,
        "steps/input must be positive and max-deletes must be 1..100000"
    );
    ensure!(
        !matches!(parsed.command.as_str(), "inspect" | "status") || !parsed.apply,
        "inspect and status never accept --apply"
    );
    ensure!(
        parsed.command == "status"
            || (parsed.watch.is_none() && !parsed.no_blobs && parsed.limit == 1_000_000),
        "--limit, --watch and --no-blobs are only valid for status"
    );
    ensure!(
        parsed.limit > 0 && parsed.watch != Some(0),
        "limit and watch must be positive"
    );
    ensure!(
        parsed.source_sst.is_none()
            || matches!(parsed.command.as_str(), "compact-global" | "compact-pruned"),
        "--source-sst is only valid for compact-pruned"
    );
    ensure!(
        !parsed.blobs_only || parsed.command == "prune-global",
        "--blobs-only is only valid for prune-global"
    );
    ensure!(
        !full || (parsed.stage_input > 0 && parsed.stage_input <= parsed.max_input),
        "full requires positive stage-input-mib no larger than max-input-mib"
    );
    Ok(parsed)
}

#[derive(Debug, Default)]
struct FullSummary {
    cycles: usize,
    phases_exhausted: usize,
    nodes: u64,
    blobs: u64,
    values: u64,
    roots: u64,
    input_bytes: u64,
    output_bytes: u64,
    deferred: [u64; 3],
}

fn full_compaction(args: &Args, saved: &Guard, phase: ReclaimPhase) -> Result<PrunedResult> {
    let view = open(&args.path, false, false)?;
    check_guard(saved, |key| Ok(view.get(key)?))?;
    let files = view.live_files()?;
    require_free(&args.path, metadata_reserve(&files).max(RESERVE))?;
    drop(files);
    drop(view);
    // Recovered WAL is included by the native drain before it sizes the job.
    let drained = drain_l0(&args.path, saved, args.stage_input, RESERVE)?;
    println!(
        "full drain: phase={} input_bytes={} L0_before={} L0_after={} free_bytes={}",
        phase.name(),
        drained.input_bytes,
        drained.l0_before,
        drained.l0_after,
        drained.free_bytes
    );
    compact_pruned_scoped(
        &args.path,
        saved,
        args.max_input,
        RESERVE,
        usize::MAX - 1,
        true,
        None,
        Some(phase),
    )
}

fn full_run(args: &Args, saved: &Guard) -> Result<FullSummary> {
    let started = std::time::Instant::now();
    let mut total = FullSummary::default();
    println!("full run: GLOBAL blobs, then forest nodes/size/stale indexes, then leaf values; retain 1440 frames; GLOBAL frames and APP history preserved; automatic compaction disabled");
    println!("full limits: stage_input_bytes={} compaction_input_bytes={} deletes_per_pass={} passes_per_batch={}",
        args.stage_input, args.max_input, args.deletes, args.steps);
    for (index, phase) in [
        ReclaimPhase::Blobs,
        ReclaimPhase::Nodes,
        ReclaimPhase::Values,
    ]
    .into_iter()
    .enumerate()
    {
        println!("full phase start: {}", phase.name());
        let mut compacted_since_last_write = false;
        // Resume staged blob work from prior manual/interrupted runs first.
        // For forest phases, accumulate new deletions before touching their
        // potentially sparse old backlog.
        if phase == ReclaimPhase::Blobs {
            let compacted = full_compaction(args, saved, phase)?;
            total.input_bytes += compacted.input_bytes;
            total.output_bytes += compacted.output_bytes;
            total.deferred[index] = compacted.deferred_files;
            compacted_since_last_write = true;
        }
        loop {
            if args.max_cycles.is_some_and(|max| total.cycles >= max) {
                println!("full run paused at --max-cycles; rerun the same command to continue from durable database state; summary={total:?}");
                return Ok(total);
            }
            let mut batch = args.clone();
            batch.phase = Some(phase);
            batch.max_input = args.stage_input;
            batch.blobs_only = phase == ReclaimPhase::Blobs;
            require_free(&args.path, RESERVE)?;
            let db = open(&args.path, true, false)?;
            check_guard(saved, |key| Ok(db.get(key)?))?;
            let staged = prune(db, &args.path, &batch)?;
            total.cycles += 1;
            total.nodes += staged.nodes;
            total.blobs += staged.blobs;
            total.values += staged.values;
            total.roots += staged.roots;
            let compacted = if staged.deleted() == 0 && compacted_since_last_write {
                PrunedResult {
                    deferred_files: total.deferred[index],
                    ..PrunedResult::default()
                }
            } else {
                full_compaction(args, saved, phase)?
            };
            compacted_since_last_write = true;
            total.input_bytes += compacted.input_bytes;
            total.output_bytes += compacted.output_bytes;
            total.deferred[index] = compacted.deferred_files;
            println!("full checkpoint: phase={} cycle={} batch_nodes={} batch_blobs={} batch_values={} batch_roots={} pruning_exhausted={} compaction_jobs={} reclaimed_sst_bytes={} deferred_files={} free_bytes={} elapsed_seconds={}",
                phase.name(), total.cycles, staged.nodes, staged.blobs, staged.values, staged.roots,
                staged.exhausted, compacted.jobs, compacted.input_bytes.saturating_sub(compacted.output_bytes),
                compacted.deferred_files, free(&args.path)?, started.elapsed().as_secs());
            if staged.exhausted {
                total.phases_exhausted += 1;
                println!("full phase {}: eligible retention pruning exhausted; deferred_files={} at phase completion", phase.name(), compacted.deferred_files);
                break;
            }
            ensure!(staged.deleted() > 0 || compacted.jobs > 0,
                "full run made no progress in {}; {}. No limits were raised; completed deletions are durable. Rerun after resolving the reported limit", phase.name(),
                staged.stopped.as_deref().unwrap_or("no eligible work could be performed"));
        }
    }
    println!("full run finished: all three eligible GLOBAL retention scans exhausted; nodes={} blobs={} values={} roots={} cycles={} reclaimed_sst_bytes={} free_bytes={} elapsed_seconds={}; deferred files reported per phase were not forced",
        total.nodes, total.blobs, total.values, total.roots, total.cycles,
        total.input_bytes.saturating_sub(total.output_bytes), free(&args.path)?, started.elapsed().as_secs());
    Ok(total)
}

pub fn run(args: Vec<OsString>) -> Result<()> {
    if args.as_slice() == [OsString::from("--version")] {
        println!(
            "quil-archive-reclaim v10 ({}/{})",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return Ok(());
    }
    let args = parse(args)?;
    if args.command == "status" {
        // Read-only and without the cutover guard: this must also describe a
        // store the node is writing, or one whose pruning never started.
        let sample = || status(open(&args.path, false, false)?, args.limit, !args.no_blobs);
        let first = sample()?;
        first.print(args.limit);
        if let Some(seconds) = args.watch {
            println!("sampling again in {seconds} s");
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            let second = sample()?;
            second.print(args.limit);
            print_progress(&first, &second, seconds);
        }
        return Ok(());
    }
    let preview = open(&args.path, false, false)?;
    let saved = guard(|k| Ok(preview.get(k)?))?;
    let files = preview.live_files()?;
    let eligible = whole_legacy_files(&files);
    println!("store: {}", args.path.display());
    println!("confirmed consolidation marker and readable current QUIL/GLOBAL root nodes");
    println!(
        "free bytes: {}; estimated metadata working reserve: {}",
        free(&args.path)?,
        metadata_reserve(&files)
    );
    if args.command == "drain-l0" {
        preview_drain(&files, args.max_input)?;
    }
    println!(
        "legacy whole-file candidates: {} SSTs; {} bytes",
        eligible.len(),
        eligible.iter().map(|f| f.size as u64).sum::<u64>()
    );
    if args.command == "full" {
        if !args.apply {
            println!("full preview: GLOBAL only, retain 1440 frames; repeat blobs, nodes and leaf-value phases until eligible pruning is exhausted; {} deletions/pass, {} passes/batch; stage limit={} bytes; compaction limit={} bytes; automatic compaction disabled", args.deletes, args.steps, args.stage_input, args.max_input);
            println!("oversized/low-yield compactions are deferred and reported; errors or no progress stop the run; --apply requires the node to remain stopped");
            return Ok(());
        }
        let needed = metadata_reserve(&files).max(RESERVE);
        drop(eligible);
        drop(files);
        drop(preview);
        require_free(&args.path, needed)?;
        return full_run(&args, &saved).map(|_| ());
    }
    if matches!(args.command.as_str(), "compact-global" | "compact-pruned") {
        let needed = metadata_reserve(&files).max(RESERVE);
        drop(preview);
        drop(eligible);
        drop(files);
        if args.apply {
            require_free(&args.path, needed)?;
        }
        println!("reading deletion counts from GLOBAL-overlapping SST properties; automatic compaction disabled");
        let result = compact_pruned_from(
            &args.path,
            &saved,
            args.max_input,
            RESERVE,
            args.steps,
            args.apply,
            args.source_sst.as_deref(),
        )?;
        if args.apply {
            println!("deletion compaction summary: jobs={} bottom_level_jobs={} input_bytes={} output_bytes={} free_bytes={} properties_read={} pending_output_files={}",
                result.jobs, result.bottom_level_jobs, result.input_bytes, result.output_bytes, result.free_bytes, result.property_files, result.pending_output_files);
        }
        return Ok(());
    }
    if !args.apply {
        if args.command == "prune-global" {
            if args.blobs_only {
                println!("pruning preview: GLOBAL blobs only, 1440 frames retained; at most {} blob versions per pass; root-index deletions are additional; forest nodes and leaf values retained", args.deletes);
                println!("automatic compaction disabled; L0/L1 staging limit={} bytes, {} L0 files (checked between passes); apply reserves next-pass space and a later bounded drain; recovered WAL is included on apply", args.max_input, MAX_STAGED_L0_FILES);
            } else {
                println!("pruning preview: GLOBAL only, 1440 frames retained; at most {} nodes, blobs and leaf values each per pass; root-index deletions are additional; normal background compaction enabled", args.deletes);
            }
        }
        println!(
            "read-only preview; rerun the chosen action with --apply while the node is stopped"
        );
        return Ok(());
    }
    let needed = metadata_reserve(&files).max(if args.command == "legacy" { 0 } else { RESERVE });
    drop(preview);
    require_free(&args.path, needed)?;
    if args.command == "drain-l0" {
        require_free(
            &args.path,
            RESERVE.saturating_add(drain_plan(&files).input_bytes.saturating_mul(2)),
        )?;
        println!(
            "draining L0/L1 into L1 with automatic compaction disabled; waiting for completion"
        );
        let result = drain_l0(&args.path, &saved, args.max_input, RESERVE)?;
        println!(
            "L0 drain complete: {} -> {} L0 files; {} input files, {} input bytes; free_bytes={}",
            result.l0_before,
            result.l0_after,
            result.input_files,
            result.input_bytes,
            result.free_bytes
        );
        println!("current QUIL/GLOBAL heads and root nodes unchanged; L2-L6 files unchanged; retry compact-global preview");
        return Ok(());
    }
    drop(eligible);
    drop(files);
    let db = open(
        &args.path,
        true,
        args.command == "prune-global" && !args.blobs_only,
    )?;
    match args.command.as_str() {
        "legacy" => legacy(&db),
        "prune-global" => prune(db, &args.path, &args).map(|_| ()),
        _ => unreachable!(),
    }
}

#[cfg(test)]
#[path = "archive_reclaim_tests.rs"]
mod tests;
