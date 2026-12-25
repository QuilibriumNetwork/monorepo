//! Process and structural memory snapshots.
//!
//! Diagnoses OOM growth without a heap profiler: every status tick we
//! sample (a) the OS-reported resident set size for this process, and
//! (b) the live entry counts of every known cache / map / channel that
//! could accumulate state. The deltas between consecutive samples
//! point at which structure is bleeding memory.
//!
//! Linux reads `/proc/self/status`. macOS uses Mach `task_info`. Other
//! platforms return `None` — the structural counts still log.
//!
//! For deeper analysis (per-allocation provenance), build the node
//! with the `jemalloc-prof` feature and trigger a heap dump via
//! `SIGUSR1`. See `crates/quil-node/Cargo.toml` for the toggle.

use std::sync::Arc;

/// OS memory snapshot of this process, in bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessMemory {
    pub rss_bytes: u64,
    /// Virtual-size; only populated on Linux.
    pub vsize_bytes: u64,
    /// Anonymous memory swapped out (`VmSwap`); Linux only. The
    /// resident size excludes it.
    pub swap_bytes: Option<u64>,
    /// macOS `phys_footprint`: the process's memory whether resident,
    /// compressed or swapped (Activity Monitor's Memory column). The
    /// Mach resident size excludes the last two.
    pub footprint_bytes: Option<u64>,
    /// macOS: the part of the footprint the memory compressor holds,
    /// in RAM or swapped (macOS swaps only compressed pages).
    pub compressed_bytes: Option<u64>,
}

/// Collected, structural sizes that could grow without bound. Add
/// fields as new caches are introduced. Each entry is "log this in
/// the status tick"; if a field grows linearly between ticks, that's
/// where to investigate first.
#[derive(Debug, Default)]
pub struct StructuralSizes {
    pub peer_info_cache: usize,
    pub shard_engines: usize,
    pub signer_registry: usize,
    pub archive_peers_seen: usize,
    pub peer_info_digest_cache: usize,
    pub prover_registry_addresses: usize,
    pub prover_registry_filters: usize,
    /// `(nodes, pending_frames, equivocator_buckets)` from the
    /// non-archive `GlobalTimeReel`. Zero on archive nodes.
    pub time_reel_nodes: usize,
    pub time_reel_pending: usize,
    pub time_reel_equivocators: usize,
    /// Sum across all active `AppConsensusEngine` instances of each
    /// internal cache. Per-shard counts × shard count — diagnostic
    /// for the "per-shard caches multiplied by shard count" risk.
    pub app_engine_frame_store: usize,
    /// Messages and bytes held by the shard mempools.
    pub app_engine_mempool_messages: usize,
    pub app_engine_mempool_bytes: usize,
    /// Submission arrival stamps the shard engines hold for the routing
    /// fallback.
    pub app_engine_routing_seen: usize,
    pub app_engine_proposal_cache: usize,
    pub app_engine_pending_certified_parents: usize,
}

/// Read process RSS. Returns `None` on platforms not implemented or
/// when the OS-specific call fails. Best-effort; never panics.
pub fn process_memory() -> Option<ProcessMemory> {
    #[cfg(target_os = "linux")]
    {
        // /proc/self/status has `VmRSS:` and `VmSize:` lines in kB —
        // no page-size lookup needed. Slower than statm but doesn't
        // require pulling in libc just for `sysconf`.
        let raw = std::fs::read_to_string("/proc/self/status").ok()?;
        return parse_proc_status(&raw);
    }
    #[cfg(target_os = "macos")]
    {
        // Mach task_info: RSS from MACH_TASK_BASIC_INFO, footprint and
        // compressed from TASK_VM_INFO. vsize is skipped.
        let (footprint_bytes, compressed_bytes) = mach_vm_info()
            .map(|(info, count)| info.footprint_and_compressed(count))
            .unwrap_or((None, None));
        return mach_rss_bytes().map(|rss| ProcessMemory {
            rss_bytes: rss,
            vsize_bytes: 0,
            swap_bytes: None,
            footprint_bytes,
            compressed_bytes,
        });
    }
    #[allow(unreachable_code)]
    None
}

/// Parse the text of `/proc/self/status`. `None` unless `VmRSS` or
/// `VmSize` is nonzero; a missing or malformed `VmSwap` leaves
/// `swap_bytes` unset, never 0. Never panics.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_status(text: &str) -> Option<ProcessMemory> {
    let mut rss_kb: u64 = 0;
    let mut vsize_kb: u64 = 0;
    let mut swap_kb = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kb = parse_kb(rest).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmSize:") {
            vsize_kb = parse_kb(rest).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmSwap:") {
            swap_kb = parse_kb(rest);
        }
    }
    if rss_kb == 0 && vsize_kb == 0 {
        return None;
    }
    Some(ProcessMemory {
        rss_bytes: rss_kb.saturating_mul(1024),
        vsize_bytes: vsize_kb.saturating_mul(1024),
        swap_bytes: swap_kb.and_then(|kb: u64| kb.checked_mul(1024)),
        footprint_bytes: None,
        compressed_bytes: None,
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_kb(line: &str) -> Option<u64> {
    // " 123456 kB"
    let trimmed = line.trim();
    let num: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

#[cfg(target_os = "macos")]
fn mach_rss_bytes() -> Option<u64> {
    use std::mem::MaybeUninit;
    // SAFETY: mach_task_self() returns the current task port; we
    // pass an aligned MaybeUninit struct of the size the kernel
    // expects (verified via MACH_TASK_BASIC_INFO_COUNT).
    unsafe {
        const MACH_TASK_BASIC_INFO: i32 = 20;
        // mach_task_basic_info layout (libc 0.2 doesn't re-export it):
        //   virtual_size: u64
        //   resident_size: u64
        //   resident_size_max: u64
        //   user_time: timeval64 (16 bytes)
        //   system_time: timeval64 (16 bytes)
        //   policy: i32
        //   suspend_count: i32
        // = 64 bytes total → count = 64 / 4 = 16 u32 words.
        #[repr(C)]
        struct MachTaskBasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: [u64; 2],
            system_time: [u64; 2],
            policy: i32,
            suspend_count: i32,
        }
        const COUNT: u32 = (std::mem::size_of::<MachTaskBasicInfo>() / 4) as u32;

        extern "C" {
            fn mach_task_self() -> u32;
            fn task_info(
                target_task: u32,
                flavor: i32,
                task_info_out: *mut i32,
                task_info_count: *mut u32,
            ) -> i32;
        }

        let mut info = MaybeUninit::<MachTaskBasicInfo>::uninit();
        let mut count = COUNT;
        let kr = task_info(
            mach_task_self(),
            MACH_TASK_BASIC_INFO,
            info.as_mut_ptr() as *mut i32,
            &mut count,
        );
        if kr != 0 {
            return None;
        }
        Some(info.assume_init().resident_size)
    }
}

/// xnu's `struct task_vm_info` (`mach/task_info.h`) through rev1's
/// `phys_footprint`; later revisions are not requested.
#[cfg(any(target_os = "macos", test))]
#[repr(C)]
#[allow(dead_code)] // Mirrors the kernel layout; only two fields are read.
struct TaskVmInfo {
    virtual_size: u64,
    region_count: i32,
    page_size: i32,
    resident_size: u64,
    resident_size_peak: u64,
    device: u64,
    device_peak: u64,
    internal: u64,
    internal_peak: u64,
    external: u64,
    external_peak: u64,
    reusable: u64,
    reusable_peak: u64,
    purgeable_volatile_pmap: u64,
    purgeable_volatile_resident: u64,
    purgeable_volatile_virtual: u64,
    compressed: u64,
    compressed_peak: u64,
    compressed_lifetime: u64,
    phys_footprint: u64,
}

#[cfg(any(target_os = "macos", test))]
impl TaskVmInfo {
    /// `TASK_VM_INFO_REV1_COUNT`, in 32-bit words.
    const REV1_COUNT: u32 = (std::mem::size_of::<TaskVmInfo>() / 4) as u32;
    /// `TASK_VM_INFO_REV0_COUNT`: rev1 less `phys_footprint`.
    const REV0_COUNT: u32 = Self::REV1_COUNT - 2;

    /// `(footprint, compressed)` from a reply of `count` words; a field
    /// the kernel did not fill is `None`.
    fn footprint_and_compressed(&self, count: u32) -> (Option<u64>, Option<u64>) {
        (
            (count >= Self::REV1_COUNT).then_some(self.phys_footprint),
            (count >= Self::REV0_COUNT).then_some(self.compressed),
        )
    }
}

/// Mach `task_info(TASK_VM_INFO)` for this task, with the count of
/// words the kernel filled.
#[cfg(target_os = "macos")]
fn mach_vm_info() -> Option<(TaskVmInfo, u32)> {
    use std::mem::MaybeUninit;
    const TASK_VM_INFO: i32 = 22;
    extern "C" {
        fn mach_task_self() -> u32;
        fn task_info(
            target_task: u32,
            flavor: i32,
            task_info_out: *mut i32,
            task_info_count: *mut u32,
        ) -> i32;
    }
    // Zeroed, so words past the kernel's reply count read as 0.
    let mut info = MaybeUninit::<TaskVmInfo>::zeroed();
    let mut count = TaskVmInfo::REV1_COUNT;
    // SAFETY: the buffer holds `count` 32-bit words, as task_info
    // requires; mach_task_self() is the current task port.
    let kr = unsafe {
        task_info(
            mach_task_self(),
            TASK_VM_INFO,
            info.as_mut_ptr() as *mut i32,
            &mut count,
        )
    };
    if kr != 0 {
        return None;
    }
    // SAFETY: all-integer struct, zero-initialized.
    Some((unsafe { info.assume_init() }, count))
}

/// Host-wide memory from `/proc/meminfo`, in bytes. Covers every process
/// on the machine, unlike [`ProcessMemory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

/// Parse the text of `/proc/meminfo`. Returns `None` unless `MemTotal`
/// and `MemAvailable` are both present. Absent swap lines count as no
/// swap; malformed lines are skipped. Never panics. Off macOS only:
/// macOS has no `/proc/meminfo` (see [`MacVm`]).
#[cfg(any(not(target_os = "macos"), test))]
pub fn parse_meminfo(text: &str) -> Option<HostMemory> {
    let (mut total, mut avail, mut swap_total, mut swap_free) = (None, None, 0u64, 0u64);
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(Ok(value)) = parts.next().map(str::parse::<u64>) else {
            continue;
        };
        let bytes = match parts.next() {
            Some("kB") => value.saturating_mul(1024),
            None => value,
            Some(_) => continue,
        };
        match key {
            "MemTotal" => total = Some(bytes),
            "MemAvailable" => avail = Some(bytes),
            "SwapTotal" => swap_total = bytes,
            "SwapFree" => swap_free = bytes,
            _ => {}
        }
    }
    Some(HostMemory {
        total_bytes: total?,
        available_bytes: avail?,
        swap_total_bytes: swap_total,
        swap_used_bytes: swap_total.saturating_sub(swap_free),
    })
}

/// Host memory for decisions (verifier slots, the low-memory warning):
/// [`HostMemorySample::for_decisions`] of a fresh sample.
#[cfg(any(test, feature = "native-proof"))]
pub fn host_memory() -> Option<HostMemory> {
    host_memory_sample().for_decisions()
}

/// `/proc/meminfo` now, or `None` when it is unreadable or lacks the
/// required fields.
#[cfg(not(target_os = "macos"))]
fn read_meminfo() -> Option<HostMemory> {
    parse_meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

/// One host memory sample for the periodic memory log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemorySample {
    /// What the line logs: `/proc/meminfo` off macOS; on macOS derived
    /// from `vm` and `sysctl`.
    pub logged: Option<HostMemory>,
    /// The macOS page breakdown behind `logged`; `None` off macOS.
    pub vm: Option<MacVm>,
}

impl HostMemorySample {
    /// What decisions read, the one rule for every caller (verifier
    /// slots and the low-memory warning, through [`host_memory`] or
    /// directly): `logged` off macOS; `None` when it came from macOS
    /// page counts, so macOS figures reach only the memory log line.
    pub fn for_decisions(&self) -> Option<HostMemory> {
        if self.vm.is_some() {
            return None;
        }
        self.logged
    }
}

/// Host memory for the log line, with the macOS page breakdown read once
/// so the two agree.
pub fn host_memory_sample() -> HostMemorySample {
    #[cfg(target_os = "macos")]
    {
        return sample_macos(macos_vm, macos_host_memory);
    }
    #[cfg(not(target_os = "macos"))]
    {
        HostMemorySample {
            logged: read_meminfo(),
            vm: None,
        }
    }
}

/// Reads the page breakdown once and derives the logged figures from
/// that read, so the logged available is the breakdown's.
#[cfg(any(target_os = "macos", test))]
fn sample_macos(
    mut read_vm: impl FnMut() -> Option<MacVm>,
    host_of: impl FnOnce(MacVm) -> Option<HostMemory>,
) -> HostMemorySample {
    let vm = read_vm();
    HostMemorySample {
        logged: vm.and_then(host_of),
        vm,
    }
}

/// The macOS `host_statistics64` page counts, in bytes. macOS has no
/// `MemAvailable`; available is `free + inactive`, as psutil computes it
/// (psutil 5.9.8 `_psosx.py`, `virtual_memory`):
/// `avail = inactive + free`.
///
/// The kernel's `free_count` already holds the speculative pages: Apple's
/// `vm_stat` (system_cmds `vm_stat.c`) prints `"Pages free:"` as
/// `vm_stat.free_count - vm_stat.speculative_count`, so adding
/// `speculative` again counts it twice. `purgeable`, `wired` and
/// `compressed` are reported, not counted as available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacVm {
    pub free_bytes: u64,
    pub active_bytes: u64,
    pub inactive_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub purgeable_bytes: u64,
    pub speculative_bytes: u64,
}

impl MacVm {
    #[cfg(any(target_os = "macos", test))]
    /// Page counts `(free, active, inactive, wired, compressed,
    /// purgeable, speculative)` scaled by the page size.
    pub fn from_pages(pages: [u64; 7], page_size: u64) -> Self {
        let b = |i: usize| pages[i].saturating_mul(page_size);
        MacVm {
            free_bytes: b(0),
            active_bytes: b(1),
            inactive_bytes: b(2),
            wired_bytes: b(3),
            compressed_bytes: b(4),
            purgeable_bytes: b(5),
            speculative_bytes: b(6),
        }
    }

    #[cfg(any(target_os = "macos", test))]
    /// Memory the system gives back on demand: free (speculative
    /// included) plus inactive.
    pub fn available_bytes(&self) -> u64 {
        self.free_bytes.saturating_add(self.inactive_bytes)
    }

    /// `free=..,active=..,...` in MB, the field order of the struct;
    /// `free` excludes speculative, as `vm_stat` prints it.
    pub fn render(&self) -> String {
        format!(
            "free={},active={},inactive={},wired={},compressed={},purgeable={},speculative={}",
            fmt_mb(self.free_bytes.saturating_sub(self.speculative_bytes)),
            fmt_mb(self.active_bytes),
            fmt_mb(self.inactive_bytes),
            fmt_mb(self.wired_bytes),
            fmt_mb(self.compressed_bytes),
            fmt_mb(self.purgeable_bytes),
            fmt_mb(self.speculative_bytes),
        )
    }
}

/// macOS page breakdown now; `None` when the call fails.
// libc marks its mach bindings deprecated in favour of `mach2`, which
// the workspace does not carry.
#[allow(deprecated)]
#[cfg(target_os = "macos")]
fn macos_vm() -> Option<MacVm> {
    extern "C" {
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
    }
    // SAFETY: `vm_statistics64` is plain data the kernel fills; the
    // count passed is the struct's size in 32-bit words, as
    // `host_statistics64` expects. `host` is a send right this call
    // took, released once below and not used after.
    let (kr, info) = unsafe {
        let mut info: libc::vm_statistics64 = std::mem::zeroed();
        let mut count = libc::HOST_VM_INFO64_COUNT;
        let host = libc::mach_host_self();
        let kr = libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            &mut info as *mut _ as *mut libc::integer_t,
            &mut count,
        );
        // Each mach_host_self() adds a reference to the host port;
        // release it (psutil does), or every sample leaks one.
        mach_port_deallocate(libc::mach_task_self(), host);
        (kr, info)
    };
    if kr != 0 {
        return None;
    }
    // SAFETY: sysconf reads a constant.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return None;
    }
    Some(MacVm::from_pages(
        [
            info.free_count as u64,
            info.active_count as u64,
            info.inactive_count as u64,
            info.wire_count as u64,
            info.compressor_page_count as u64,
            info.purgeable_count as u64,
            info.speculative_count as u64,
        ],
        page as u64,
    ))
}

#[cfg(target_os = "macos")]
fn sysctl_value<T: Default>(name: &str) -> Option<T> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut out = T::default();
    let mut len = std::mem::size_of::<T>();
    // SAFETY: `out` is a plain value of `len` bytes; `sysctlbyname`
    // writes at most `len` bytes and reports the count it wrote.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut out as *mut T as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<T>()).then_some(out)
}

#[cfg(target_os = "macos")]
fn macos_host_memory(vm: MacVm) -> Option<HostMemory> {
    let total: u64 = sysctl_value("hw.memsize")?;
    // `vm.swapusage` is `struct xsw_usage`; zero swap when it is absent.
    // SAFETY: `xsw_usage` is plain integers; all-zero is a valid value.
    let mut swap: libc::xsw_usage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::xsw_usage>();
    let name = std::ffi::CString::new("vm.swapusage").ok()?;
    // SAFETY: as in `sysctl_value`; the struct is plain data of `len` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            &mut swap as *mut _ as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    // A short write leaves part of the struct zero: count it as absent.
    let full = len == std::mem::size_of::<libc::xsw_usage>();
    let (swap_total, swap_used) = if rc == 0 && full {
        (swap.xsu_total, swap.xsu_used)
    } else {
        (0, 0)
    };
    Some(HostMemory {
        total_bytes: total,
        available_bytes: vm.available_bytes(),
        swap_total_bytes: swap_total,
        swap_used_bytes: swap_used,
    })
}

/// Minimum interval between repeated low-memory warnings.
pub const HOST_LOW_MEMORY_WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// Available host memory below 10% of the total.
pub fn host_memory_is_low(mem: &HostMemory) -> bool {
    mem.total_bytes > 0 && mem.available_bytes.saturating_mul(10) < mem.total_bytes
}

/// What the caller should log after a host memory sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMemoryAction {
    None,
    /// Low and no warning in the last interval: warn; `low_secs` is how
    /// long it has been low (0 on the first warning).
    Warn {
        low_secs: u64,
    },
    /// Was low, no longer is: log one recovery line; `low_secs` is the
    /// episode's total length.
    Cleared {
        low_secs: u64,
    },
}

/// Rate-limit state for the host low-memory warning.
#[derive(Debug, Default)]
pub struct HostMemoryWatch {
    low_since: Option<std::time::Instant>,
    last_warn: Option<std::time::Instant>,
}

impl HostMemoryWatch {
    pub fn observe(&mut self, mem: &HostMemory, now: std::time::Instant) -> HostMemoryAction {
        if host_memory_is_low(mem) {
            let since = *self.low_since.get_or_insert(now);
            let due = self.last_warn.map_or(true, |t| {
                now.duration_since(t) >= HOST_LOW_MEMORY_WARN_INTERVAL
            });
            if due {
                self.last_warn = Some(now);
                return HostMemoryAction::Warn {
                    low_secs: now.duration_since(since).as_secs(),
                };
            }
            HostMemoryAction::None
        } else if let Some(since) = self.low_since.take() {
            self.last_warn = None;
            HostMemoryAction::Cleared {
                low_secs: now.duration_since(since).as_secs(),
            }
        } else {
            HostMemoryAction::None
        }
    }

    /// The host's memory as last observed at `now`, with how long it had
    /// been low and this process's resident memory from the same sample.
    pub fn reading(
        &self,
        host: HostMemory,
        node_bytes: Option<u64>,
        now: std::time::Instant,
        unix_ms: u64,
    ) -> HostMemoryReading {
        HostMemoryReading {
            host,
            low_ms: self
                .low_since
                .map(|since| now.duration_since(since).as_millis() as u64),
            node_bytes,
            unix_ms,
        }
    }
}

/// The host's memory at one sample, for the node's health conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemoryReading {
    pub host: HostMemory,
    /// How long it had been low ([`host_memory_is_low`]); `None` while it
    /// is not.
    pub low_ms: Option<u64>,
    /// This process's resident memory; `None` when it could not be read.
    pub node_bytes: Option<u64>,
    pub unix_ms: u64,
}

/// The latest sample the low-memory watch observed; none on a host whose
/// figures are only logged ([`HostMemorySample::for_decisions`]).
static HOST_MEMORY_READING: std::sync::Mutex<Option<HostMemoryReading>> =
    std::sync::Mutex::new(None);

pub fn publish_host_memory(reading: HostMemoryReading) {
    *HOST_MEMORY_READING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reading);
}

pub fn latest_host_memory() -> Option<HostMemoryReading> {
    *HOST_MEMORY_READING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Pretty-print bytes as MB (rounded to 0.1).
pub fn fmt_mb(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / (1024.0 * 1024.0))
}

/// An optional figure as a log field: in MB and unquoted like `fmt_mb`
/// under `%`, the field omitted when `None`.
pub fn mb_field(bytes: Option<u64>) -> Option<tracing::field::DisplayValue<String>> {
    bytes.map(|b| tracing::field::display(fmt_mb(b)))
}

/// jemalloc allocator stats (process-global — covers the master, every
/// worker thread, AND the C++ RocksDB allocations, since jemalloc overrides
/// `malloc` process-wide). This is the decisive OOM signal:
///
/// - `allocated` rising over time → a TRUE live-heap leak (find it with
///   `MALLOC_CONF=prof:true` + `jeprof`, or the SIGUSR1 dump).
/// - `allocated` flat but `resident`/`retained` high → allocator
///   fragmentation / retained pages, NOT a leak (tune, don't chase).
/// - `resident − allocated` is the overhead jemalloc holds beyond live data.
#[derive(Debug, Clone, Copy, Default)]
pub struct JemallocStats {
    /// Bytes of live application data (the true heap working set).
    pub allocated: u64,
    /// Bytes in active pages (≥ allocated; includes per-size-class slack).
    pub active: u64,
    /// Bytes physically resident (≈ the allocator's contribution to RSS).
    pub resident: u64,
    /// Bytes mapped but not yet returned to the OS (fragmentation pool).
    pub retained: u64,
    /// Bytes in the address space mapping.
    pub mapped: u64,
    /// Bytes in unused dirty pages: freed memory jemalloc still holds
    /// resident until decay or a purge returns it to the OS.
    pub dirty: u64,
    /// Bytes in unused pages already advised lazily free (Linux
    /// `MADV_FREE`); the OS reclaims them under pressure.
    pub muzzy: u64,
    /// Bytes of jemalloc's own bookkeeping (extent headers, radix tree,
    /// per-arena structures): resident beyond `active` and `dirty` that
    /// grows with the address space jemalloc tracks, `retained` included.
    /// `None` when its read failed.
    pub metadata: Option<u64>,
    /// Bytes purged since the process started, by any arena's decay or a
    /// purge call: a count that only rises, so unlike `dirty` or
    /// `resident` its change is not net of concurrent allocation. `None`
    /// when a read failed.
    pub purged: Option<u64>,
}

/// jemalloc's index for "every arena" in `arena.<i>.*` and the merged
/// `stats.arenas.<i>.*` (`MALLCTL_ARENAS_ALL`).
#[cfg(not(target_env = "msvc"))]
pub(crate) const ARENAS_ALL: usize = 4096;

/// Sample jemalloc's live statistics. Advances the stats epoch first (jemalloc
/// caches stats and only refreshes them on epoch advance). Returns `None` if
/// the allocator isn't jemalloc (e.g. an MSVC build) or a core figure's read
/// fails; see [`stats_from`].
#[cfg(not(target_env = "msvc"))]
pub fn jemalloc_stats() -> Option<JemallocStats> {
    // Refresh the cached statistics.
    tikv_jemalloc_ctl::epoch::advance().ok()?;
    stats_from(jemalloc_read_usize)
}

/// The figures as `read` returns them, one word-sized mallctl each. The
/// core figures are required; `metadata` and `purged` are absent when
/// their reads fail, so the stats line and the purge check that needs
/// only the core figures stay.
#[cfg(not(target_env = "msvc"))]
fn stats_from(read: impl Fn(&[u8]) -> Option<usize>) -> Option<JemallocStats> {
    let page = read(b"arenas.page\0")?;
    let pages = |field: &str| {
        read(format!("stats.arenas.{ARENAS_ALL}.{field}\0").as_bytes()).map(|n| (n * page) as u64)
    };
    let bytes = |name: &[u8]| read(name).map(|n| n as u64);
    Some(JemallocStats {
        allocated: bytes(b"stats.allocated\0")?,
        active: bytes(b"stats.active\0")?,
        resident: bytes(b"stats.resident\0")?,
        retained: bytes(b"stats.retained\0")?,
        mapped: bytes(b"stats.mapped\0")?,
        dirty: pages("pdirty")?,
        muzzy: pages("pmuzzy")?,
        metadata: bytes(b"stats.metadata\0"),
        purged: pages("dirty_purged")
            .zip(pages("muzzy_purged"))
            .map(|(dirty, muzzy)| dirty + muzzy),
    })
}

/// One word-sized mallctl value, or `None` when the read fails.
#[cfg(not(target_env = "msvc"))]
fn jemalloc_read_usize(name: &[u8]) -> Option<usize> {
    // SAFETY: callers name only mallctls whose C type is `size_t` or
    // `uint64_t`; jemalloc refuses a read of any other width than its own.
    unsafe { tikv_jemalloc_ctl::raw::read::<usize>(name).ok() }
}

#[cfg(target_env = "msvc")]
pub fn jemalloc_stats() -> Option<JemallocStats> {
    None
}

/// The master store's block cache in use, in bytes, as its health task
/// last read it (every 60 s); `u64::MAX` before the first read or when
/// RocksDB could not report it. On a regular node the store uses the
/// process's shared block cache, so this is that whole cache; on an
/// archive it is the store's own. Either way `allocated` holds it.
static STORE_BLOCK_CACHE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// Records the master store's block cache usage for the
/// `"jemalloc stats"` line; `None` (unreadable) omits the figure.
pub fn set_store_block_cache(bytes: Option<u64>) {
    STORE_BLOCK_CACHE.store(
        bytes.unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// The master store's block cache usage last recorded, if any.
pub fn store_block_cache() -> Option<u64> {
    match STORE_BLOCK_CACHE.load(std::sync::atomic::Ordering::Relaxed) {
        u64::MAX => None,
        bytes => Some(bytes),
    }
}

/// Logs the `"jemalloc stats"` line: the allocator's process-global
/// figures (the master, every worker thread and RocksDB's C++ heap).
/// `allocated` rising is a live-heap leak; `allocated` flat with
/// `resident` rising is allocator overhead: `dirty` (freed pages held),
/// `active - allocated` (size-class slack) or `metadata` (bookkeeping,
/// which grows with `retained` address space). `store_block_cache_mb`
/// is the part of `allocated` the master store's block cache holds: on
/// a regular node, the shared block cache. Figures that could not be
/// read are omitted.
pub fn log_jemalloc_stats(j: &JemallocStats, store_block_cache: Option<u64>) {
    tracing::info!(
        allocated_mb = %fmt_mb(j.allocated),
        active_mb = %fmt_mb(j.active),
        resident_mb = %fmt_mb(j.resident),
        retained_mb = %fmt_mb(j.retained),
        mapped_mb = %fmt_mb(j.mapped),
        dirty_mb = %fmt_mb(j.dirty),
        muzzy_mb = %fmt_mb(j.muzzy),
        metadata_mb = mb_field(j.metadata),
        store_block_cache_mb = mb_field(store_block_cache),
        "jemalloc stats"
    );
}

/// Per-size-class live-byte breakdown from jemalloc — localizes a leak BY
/// ALLOCATION SIZE without a heap profiler. jemalloc buckets every allocation
/// into a size class (small "bins" + "large extents"); `curregs`/`curlextents`
/// is how many are live right now. The class holding the most live bytes is
/// where the memory is going:
/// - dominant SMALL class (e.g. 48B, 4KiB) → many tiny objects leaking
///   (a HashMap/Vec/Box accumulating entries).
/// - dominant LARGE/huge class (e.g. 1MiB, 16MiB) → a few big buffers
///   leaking (trees, replicas, messages, decoded frames).
///   Cross-reference the size against suspect allocations to pin the source.
#[derive(Debug, Clone, Default)]
pub struct JemallocBreakdown {
    /// Live bytes in small (bin) size classes, merged across arenas;
    /// `None` when the read failed.
    pub small_bytes: Option<u64>,
    /// Live bytes in large size classes, merged across arenas; `None`
    /// when the read failed.
    pub large_bytes: Option<u64>,
    /// Top size classes by live bytes: `(size_class_bytes, live_bytes, count)`.
    pub top: Vec<(u64, u64, u64)>,
}

#[cfg(not(target_env = "msvc"))]
pub fn jemalloc_size_classes() -> JemallocBreakdown {
    use tikv_jemalloc_ctl::{epoch, raw};
    const MERGED: usize = ARENAS_ALL;
    // SAFETY: every `raw::read` names a real mallctl with the matching C type
    // (`unsigned`→u32 counts, `size_t`→usize sizes/regions). A failed read
    // is absent, never 0: its total is omitted and its class skipped.
    // Requires the `stats` feature.
    unsafe fn rd_usize(name: String) -> Option<usize> {
        raw::read::<usize>(name.as_bytes()).ok()
    }
    let mut out = JemallocBreakdown::default();
    if epoch::advance().is_err() {
        return out;
    }
    unsafe {
        out.small_bytes =
            rd_usize(format!("stats.arenas.{MERGED}.small.allocated\0")).map(|n| n as u64);
        out.large_bytes =
            rd_usize(format!("stats.arenas.{MERGED}.large.allocated\0")).map(|n| n as u64);

        let mut classes: Vec<(u64, u64, u64)> = Vec::new();
        // Small bins; a class whose read failed is skipped, as is an empty one.
        if let Ok(nbins) = raw::read::<u32>(b"arenas.nbins\0") {
            for i in 0..nbins as usize {
                let size = rd_usize(format!("arenas.bin.{i}.size\0")).unwrap_or(0);
                let regs =
                    rd_usize(format!("stats.arenas.{MERGED}.bins.{i}.curregs\0")).unwrap_or(0);
                if size > 0 && regs > 0 {
                    classes.push((size as u64, (size * regs) as u64, regs as u64));
                }
            }
        }
        // Large extents.
        if let Ok(nlextents) = raw::read::<u32>(b"arenas.nlextents\0") {
            for i in 0..nlextents as usize {
                let size = rd_usize(format!("arenas.lextent.{i}.size\0")).unwrap_or(0);
                let cur = rd_usize(format!("stats.arenas.{MERGED}.lextents.{i}.curlextents\0"))
                    .unwrap_or(0);
                if size > 0 && cur > 0 {
                    classes.push((size as u64, (size * cur) as u64, cur as u64));
                }
            }
        }
        classes.sort_by(|a, b| b.1.cmp(&a.1));
        classes.truncate(8);
        out.top = classes;
    }
    out
}

#[cfg(target_env = "msvc")]
pub fn jemalloc_size_classes() -> JemallocBreakdown {
    JemallocBreakdown::default()
}

/// Trigger a jemalloc heap-profile dump on demand (the SIGUSR1 handler in
/// `main` calls this). Heap profiling is COMPILED IN (tikv-jemallocator's
/// `profiling` feature) but only ACTIVE when the process was started with
/// `MALLOC_CONF=prof:true` (see the `MALLOC_CONF` note atop `main.rs`); if it
/// wasn't, `prof.dump` returns an error and we surface a hint rather than
/// silently no-op.
///
/// We write a NULL filename to `prof.dump`, so jemalloc names the file
/// `<prof_prefix>.<pid>.<seq>.heap` and auto-increments `<seq>` on every dump.
/// That's the point of a signal-driven dump on a remote box: fire it twice as
/// RSS climbs, then diff the two on any machine that has the binary:
///   `jeprof --base=<prefix>.<pid>.0.heap ./quil-node <prefix>.<pid>.1.heap`
/// The base-diff shows exactly which allocation stacks GREW between the two
/// samples — i.e. the leak — instead of the whole live heap.
#[cfg(not(target_env = "msvc"))]
pub fn dump_heap_profile() -> Result<(), String> {
    use tikv_jemalloc_ctl::raw;
    // `prof.dump`'s value is a `const char *` filename; a NULL pointer is the
    // documented sentinel for "use prof_prefix + an auto seq number".
    // SAFETY: "prof.dump\0" is a real mallctl whose C value type is
    // `const char *`; we pass a correctly-typed null pointer of that width.
    unsafe {
        raw::write(b"prof.dump\0", std::ptr::null::<std::os::raw::c_char>()).map_err(|e| {
            format!(
                "prof.dump failed ({e}); start the node with \
                 MALLOC_CONF=prof:true,prof_prefix:/tmp/jeprof to enable heap profiling"
            )
        })
    }
}

#[cfg(target_env = "msvc")]
pub fn dump_heap_profile() -> Result<(), String> {
    Err("heap profiling is not available on MSVC builds".to_string())
}

/// Render the breakdown as a compact one-line string for logging, e.g.
/// `small=120.0MB large=38000.0MB | 2.0MiB=36000.0MB×18000 4.0KiB=80.0MB×20480 …`.
/// A total that could not be read is omitted.
pub fn fmt_breakdown(b: &JemallocBreakdown) -> String {
    let mut s = String::new();
    for (name, bytes) in [("small", b.small_bytes), ("large", b.large_bytes)] {
        if let Some(bytes) = bytes {
            s.push_str(&format!("{name}={}MB ", fmt_mb(bytes)));
        }
    }
    s.push('|');
    for (size, live, count) in &b.top {
        s.push_str(&format!(
            " {}={}MB×{}",
            fmt_size(*size),
            fmt_mb(*live),
            count
        ));
    }
    s
}

/// Human size-class label (e.g. 48, 4.0KiB, 2.0MiB).
fn fmt_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1}KiB", bytes as f64 / 1024.0)
    } else {
        format!("{}B", bytes)
    }
}

#[cfg(all(test, not(target_env = "msvc")))]
mod jemalloc_breakdown_tests {
    use super::*;

    /// The stats line carries jemalloc's metadata, read from this
    /// process, and the master store's block cache.
    #[test]
    fn the_stats_line_carries_metadata_and_the_block_cache() {
        let j = jemalloc_stats().expect("jemalloc stats");
        assert!(j.metadata.is_some_and(|m| m > 0), "metadata_unread: {j:?}");
        let capture = crate::util::log_capture::Capture::default();
        {
            let _guard = capture.install();
            let sample = JemallocStats {
                metadata: Some(300 << 20),
                ..JemallocStats::default()
            };
            log_jemalloc_stats(&sample, Some(4096 << 20));
            log_jemalloc_stats(&sample, None);
        }
        let lines = capture.lines_with("jemalloc stats");
        assert_eq!(lines.len(), 2, "two_lines: {lines:?}");
        assert!(
            lines[0].contains("metadata_mb=300.0"),
            "field_missing metadata_mb: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("store_block_cache_mb=4096.0"),
            "block_cache_missing: {}",
            lines[0]
        );
        assert!(!lines[0].contains("_mb=\""), "quoted_figure: {}", lines[0]);
        assert!(
            !lines[1].contains("store_block_cache_mb"),
            "unread_block_cache_logged: {}",
            lines[1]
        );
    }

    /// A metadata figure that cannot be read is omitted; the core
    /// figures, the line and the purge check built on them stay.
    #[test]
    fn a_missing_metadata_figure_keeps_the_stats_line() {
        const METADATA: &[u8] = b"stats.metadata\0";
        for missing in [false, true] {
            let read = |name: &[u8]| match name {
                METADATA if missing => None,
                b"arenas.page\0" => Some(4096),
                _ => Some(1 << 20),
            };
            let j = stats_from(read).expect("metadata_dropped_line");
            assert_eq!(j.allocated, 1 << 20, "core_figure_lost: {j:?}");
            assert_eq!(j.dirty, 4096 << 20, "dirty_lost: {j:?}");
            assert_eq!(
                j.metadata,
                (!missing).then_some(1 << 20),
                "figure_misread: {j:?}"
            );
            let capture = crate::util::log_capture::Capture::default();
            {
                let _guard = capture.install();
                log_jemalloc_stats(&j, None);
            }
            let lines = capture.lines_with("jemalloc stats");
            assert_eq!(lines.len(), 1, "line_dropped: {lines:?}");
            assert!(
                lines[0].contains("allocated_mb="),
                "core_missing: {}",
                lines[0]
            );
            assert_eq!(
                lines[0].contains("metadata_mb="),
                !missing,
                "absent_logged: {}",
                lines[0]
            );
        }
    }

    /// The purged count adds both kinds of page; without either it is
    /// unread, and the core figures stay.
    #[test]
    fn the_purged_count_needs_both_page_counts() {
        for missing in [None, Some("dirty_purged"), Some("muzzy_purged")] {
            let read = |name: &[u8]| {
                let name = std::str::from_utf8(name).unwrap().trim_end_matches('\0');
                if missing.is_some_and(|m| name.ends_with(m)) {
                    return None;
                }
                Some(match name.rsplit('.').next() {
                    Some("page") => 4096,
                    Some("dirty_purged") => 5,
                    Some("muzzy_purged") => 2,
                    _ => 1,
                })
            };
            let j = stats_from(read).expect("purged_dropped_line");
            assert_eq!(
                j.purged,
                missing.is_none().then_some(7 * 4096),
                "purged_misread without {missing:?}"
            );
        }
    }

    /// A size-class total that cannot be read is omitted, never shown
    /// as 0.
    #[test]
    fn an_unread_size_class_total_is_omitted() {
        let b = JemallocBreakdown {
            small_bytes: None,
            large_bytes: Some(3 << 20),
            top: vec![(4096, 8192, 2)],
        };
        let line = fmt_breakdown(&b);
        assert!(
            !line.contains("small=") && line.starts_with("large=3.0MB |"),
            "unread_total_shown: {line}"
        );
    }

    /// Confirms the mallctl names + merged-arena index actually resolve at
    /// runtime (not just compile): after a deliberate large allocation, the
    /// breakdown must be populated and the ~8 MiB Vec must surface in a large
    /// size class. If the names were wrong, `top` would be empty / all zero.
    #[test]
    fn size_class_breakdown_is_populated_and_reflects_a_big_alloc() {
        // Hold a large allocation live so it shows up in `curlextents`.
        let big: Vec<u8> = vec![7u8; 8 * 1024 * 1024];
        std::hint::black_box(&big);
        let br = jemalloc_size_classes();
        assert!(
            br.small_bytes.is_some_and(|b| b > 0) || br.large_bytes.is_some_and(|b| b > 0),
            "breakdown empty — mallctl names/merged-arena index likely wrong"
        );
        assert!(!br.top.is_empty(), "no size classes returned");
        // Every entry is well-formed: live == size*count (within the class).
        for (size, live, count) in &br.top {
            assert!(*size > 0 && *count > 0 && *live >= *size);
        }
        // The 8 MiB allocation should register in the large pool.
        assert!(
            br.large_bytes.is_some_and(|b| b >= 8 * 1024 * 1024),
            "8MiB alloc not in large pool"
        );
        drop(big);
    }
}

/// Owning accessor bundle for the live components the master node
/// tracks. Cheap to clone (everything is `Arc`).
#[derive(Clone)]
pub struct StructuralSources {
    pub peer_info_cache:
        Arc<parking_lot::RwLock<std::collections::HashMap<Vec<u8>, quil_p2p::CanonicalPeerInfo>>>,
    pub shard_engines: Arc<
        parking_lot::RwLock<
            std::collections::HashMap<Vec<u8>, quil_engine::app_engine::AppEngineHandle>,
        >,
    >,
    pub signer_registry: Arc<quil_p2p::SignerRegistry>,
    pub prover_registry: Arc<quil_execution::SharedProverRegistry>,
    /// `None` on archive nodes (they don't run the time reel).
    pub time_reel: Option<Arc<quil_engine::time_reel::GlobalTimeReel>>,
}

impl StructuralSources {
    /// Snapshot every tracked size in one pass. Each call acquires
    /// short read locks — safe to call from the status-tick path.
    pub fn snapshot(
        &self,
        archive_peers_seen_len: usize,
        peer_info_digest_cache_len: usize,
    ) -> StructuralSizes {
        let prover_addresses = self.prover_registry.distinct_provers();
        let prover_filters = self.prover_registry.distinct_filters();
        let (tr_nodes, tr_pending, tr_eq) = self
            .time_reel
            .as_ref()
            .map(|tr| tr.sizes())
            .unwrap_or((0, 0, 0));
        // Aggregate per-shard engine sizes. Quick read-lock on the
        // shard_engines map, then snapshot each handle's atomic
        // sizes slot.
        let (fs, mm, mb, rs, pc, pcp) = {
            let engines = self.shard_engines.read();
            let mut fs = 0usize;
            let mut mm = 0usize;
            let mut mb = 0usize;
            let mut rs = 0usize;
            let mut pc = 0usize;
            let mut pcp = 0usize;
            for handle in engines.values() {
                let s = handle.sizes();
                fs += s.frame_store;
                mm += s.mempool_messages;
                mb += s.mempool_bytes;
                rs += s.routing_seen;
                pc += s.proposal_cache;
                pcp += s.pending_certified_parents;
            }
            (fs, mm, mb, rs, pc, pcp)
        };
        StructuralSizes {
            peer_info_cache: self.peer_info_cache.read().len(),
            shard_engines: self.shard_engines.read().len(),
            signer_registry: self.signer_registry.len(),
            archive_peers_seen: archive_peers_seen_len,
            peer_info_digest_cache: peer_info_digest_cache_len,
            prover_registry_addresses: prover_addresses,
            prover_registry_filters: prover_filters,
            time_reel_nodes: tr_nodes,
            time_reel_pending: tr_pending,
            time_reel_equivocators: tr_eq,
            app_engine_frame_store: fs,
            app_engine_mempool_messages: mm,
            app_engine_mempool_bytes: mb,
            app_engine_routing_seen: rs,
            app_engine_proposal_cache: pc,
            app_engine_pending_certified_parents: pcp,
        }
    }
}

#[cfg(test)]
mod host_memory_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn macos_available_is_free_plus_inactive_counting_speculative_once() {
        // Kernel counts: free 100 pages, of which 70 speculative.
        let vm = MacVm::from_pages([100, 20, 30, 40, 50, 60, 70], 16384);
        assert_eq!(vm.free_bytes, 100 * 16384);
        assert_eq!(vm.wired_bytes, 40 * 16384);
        assert_eq!(vm.compressed_bytes, 50 * 16384);
        // free (speculative inside it) + inactive; never purgeable,
        // speculative again, active, wired or compressed.
        assert_eq!(
            vm.available_bytes(),
            (100 + 30) * 16384,
            "available counts speculative once and purgeable never"
        );
        assert_eq!(
            MacVm::from_pages([u64::MAX; 7], 16384).available_bytes(),
            u64::MAX
        );
    }

    #[test]
    fn macos_render_names_every_field_in_mb() {
        // free 96 pages, 32 of them speculative: vm_stat shows 64 free.
        let vm = MacVm::from_pages([96, 128, 0, 0, 0, 0, 32], 16384);
        assert_eq!(
            vm.render(),
            "free=1.0,active=2.0,inactive=0.0,wired=0.0,compressed=0.0,\
             purgeable=0.0,speculative=0.5"
        );
        // More speculative than free (a racy sample) renders 0, never wraps.
        let racy = MacVm::from_pages([1, 0, 0, 0, 0, 0, 2], 16384);
        assert!(racy.render().starts_with("free=0.0,"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_memory_reads_this_hosts_total_on_linux() {
        let m = host_memory().expect("/proc/meminfo is readable on Linux");
        assert!(m.total_bytes > 0 && m.available_bytes <= m.total_bytes);
        let sample = host_memory_sample();
        assert_eq!(sample.logged.map(|s| s.total_bytes), Some(m.total_bytes));
        assert_eq!(sample.vm, None);
        assert_eq!(sample.for_decisions(), sample.logged);
    }

    #[test]
    fn macos_sample_reads_the_breakdown_once_and_logs_its_available() {
        // Each read returns a different breakdown, as a live host would.
        let mut reads = 0u64;
        let read_vm = || {
            reads += 1;
            Some(MacVm::from_pages([reads * 10, 0, reads, 0, 0, 0, 0], 16384))
        };
        let host_of = |vm: MacVm| {
            Some(HostMemory {
                total_bytes: 1 << 40,
                available_bytes: vm.available_bytes(),
                swap_total_bytes: 0,
                swap_used_bytes: 0,
            })
        };
        let sample = sample_macos(read_vm, host_of);
        assert_eq!(reads, 1, "one host_statistics64 read per sample");
        let vm = sample.vm.expect("the breakdown is kept");
        assert_eq!(vm, MacVm::from_pages([10, 0, 1, 0, 0, 0, 0], 16384));
        assert_eq!(
            sample.logged.map(|h| h.available_bytes),
            Some(vm.available_bytes()),
            "the logged available is the logged breakdown's"
        );
        let failed = sample_macos(|| None, host_of);
        assert_eq!((failed.logged, failed.vm), (None, None));
    }

    #[test]
    fn macos_figures_never_reach_decisions() {
        let logged = Some(mem(16, 1));
        let vm = Some(MacVm::from_pages([64, 0, 0, 0, 0, 0, 0], 16384));
        // Logged, but no decision reads macOS page counts.
        assert_eq!(
            HostMemorySample { logged, vm }.for_decisions(),
            None,
            "macOS figures reach no decision"
        );
        let linux = HostMemorySample { logged, vm: None };
        assert_eq!(linux.for_decisions(), logged);
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    fn mem(total_gib: u64, avail_gib: u64) -> HostMemory {
        HostMemory {
            total_bytes: total_gib * GIB,
            available_bytes: avail_gib * GIB,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
        }
    }

    #[test]
    fn parses_a_normal_meminfo() {
        let text = "MemTotal:       16384000 kB\nMemFree:          100000 kB\n\
                    MemAvailable:    8192000 kB\nSwapCached: 0 kB\n\
                    SwapTotal:       4194304 kB\nSwapFree:        3145728 kB\n";
        let m = parse_meminfo(text).unwrap();
        assert_eq!(m.total_bytes, 16384000 * 1024);
        assert_eq!(m.available_bytes, 8192000 * 1024);
        assert_eq!(m.swap_total_bytes, 4194304 * 1024);
        assert_eq!(m.swap_used_bytes, (4194304 - 3145728) * 1024);
    }

    #[test]
    fn missing_swap_means_no_swap_and_missing_required_is_none() {
        let m = parse_meminfo("MemTotal: 100 kB\nMemAvailable: 50 kB\n").unwrap();
        assert_eq!((m.swap_total_bytes, m.swap_used_bytes), (0, 0));
        assert_eq!(parse_meminfo("MemTotal: 100 kB\n"), None);
        assert_eq!(parse_meminfo("MemAvailable: 50 kB\n"), None);
    }

    #[test]
    fn garbage_is_skipped_without_panicking() {
        assert_eq!(parse_meminfo(""), None);
        assert_eq!(parse_meminfo("\u{0}\u{1}not meminfo\n:::\n"), None);
        let m = parse_meminfo("MemTotal: abc kB\nMemTotal: 10 kB\nMemAvailable: 5 kB\nSwapFree: 99999999999999999999 kB\nSwapTotal: 1 kB\n").unwrap();
        assert_eq!((m.total_bytes, m.available_bytes), (10 * 1024, 5 * 1024));
        // An unparsable SwapFree counts as 0 free; no underflow either way.
        assert_eq!(m.swap_used_bytes, 1024);
    }

    #[test]
    fn threshold_is_ten_percent_of_total() {
        assert!(host_memory_is_low(&mem(100, 9)));
        assert!(!host_memory_is_low(&mem(100, 10)));
        assert!(!host_memory_is_low(&mem(100, 50)));
        assert!(host_memory_is_low(&mem(100, 0)));
        assert!(!host_memory_is_low(&mem(0, 0)));
    }

    #[test]
    fn warning_is_rate_limited_and_clear_is_reported_once() {
        let t0 = Instant::now();
        let mut w = HostMemoryWatch::default();
        assert_eq!(w.observe(&mem(100, 50), t0), HostMemoryAction::None);
        assert_eq!(
            w.observe(&mem(100, 5), t0),
            HostMemoryAction::Warn { low_secs: 0 }
        );
        let t1 = t0 + Duration::from_secs(599);
        assert_eq!(w.observe(&mem(100, 5), t1), HostMemoryAction::None);
        let t2 = t0 + Duration::from_secs(600);
        assert_eq!(
            w.observe(&mem(100, 4), t2),
            HostMemoryAction::Warn { low_secs: 600 }
        );
        let t3 = t0 + Duration::from_secs(700);
        assert_eq!(
            w.observe(&mem(100, 40), t3),
            HostMemoryAction::Cleared { low_secs: 700 }
        );
        assert_eq!(w.observe(&mem(100, 40), t3), HostMemoryAction::None);
        // A new episode warns at once, with its own start.
        let t4 = t3 + Duration::from_secs(1);
        assert_eq!(
            w.observe(&mem(100, 3), t4),
            HostMemoryAction::Warn { low_secs: 0 }
        );
    }

    /// A reading says how long the watch has seen memory low, and nothing
    /// once it recovered; the latest one is what the health task reads.
    #[test]
    fn a_reading_carries_how_long_memory_has_been_low() {
        let t0 = Instant::now();
        let mut w = HostMemoryWatch::default();
        let mut read = |available, secs| {
            let now = t0 + Duration::from_secs(secs);
            let host = mem(100, available);
            w.observe(&host, now);
            w.reading(host, Some(40), now, secs)
        };
        assert_eq!(read(50, 0).low_ms, None);
        assert_eq!(read(5, 30).low_ms, Some(0));
        let low = read(5, 91);
        assert_eq!(low.low_ms, Some(61_000), "HOST-MEM low_time_lost");
        assert_eq!((low.node_bytes, low.unix_ms), (Some(40), 91));
        publish_host_memory(low);
        assert_eq!(latest_host_memory(), Some(low));
        assert_eq!(read(50, 120).low_ms, None);
        assert_eq!(read(5, 150).low_ms, Some(0), "a new episode starts anew");
    }
}

#[cfg(test)]
mod process_memory_tests {
    use super::*;

    const STATUS: &str = "Name:\tquil-node\nVmPeak:\t 9000000 kB\n\
        VmSize:\t 8000000 kB\nVmRSS:\t 4000000 kB\nRssAnon:\t 3900000 kB\n\
        VmSwap:\t 2270000 kB\nThreads:\t64\n";

    #[test]
    fn proc_status_reads_vmswap_beside_rss() {
        let m = parse_proc_status(STATUS).expect("fixture has VmRSS");
        println!("REACH process_memory parsed");
        assert_eq!(m.rss_bytes, 4_000_000 * 1024);
        assert_eq!(m.vsize_bytes, 8_000_000 * 1024);
        assert_eq!(m.swap_bytes, Some(2_270_000 * 1024), "vmswap_unread");
        assert_eq!((m.footprint_bytes, m.compressed_bytes), (None, None));
        let none_swapped = STATUS.replace("2270000", "0");
        let m = parse_proc_status(&none_swapped).expect("fixture has VmRSS");
        assert_eq!(m.swap_bytes, Some(0), "vmswap_zero_unread");
    }

    #[test]
    fn proc_status_omits_a_missing_or_malformed_vmswap() {
        let without = STATUS.replace("VmSwap:\t 2270000 kB\n", "");
        let bad = [
            without.as_str(),
            "VmRSS:\t 1 kB\nVmSwap:\t abc kB\n",
            "VmRSS:\t 1 kB\nVmSwap:\n",
            "VmRSS:\t 1 kB\nVmSwap:\t -4 kB\n",
            "VmRSS:\t 1 kB\nVmSwap:\t 99999999999999999999 kB\n",
            // Parses, but overflows in bytes.
            "VmRSS:\t 1 kB\nVmSwap:\t 18014398509481984 kB\n",
        ];
        for text in bad {
            let m = parse_proc_status(text).expect("VmRSS still parses");
            println!("REACH process_memory parsed");
            assert!(m.rss_bytes > 0, "{text:?}");
            assert_eq!(m.swap_bytes, None, "vmswap_absent_not_omitted: {text:?}");
        }
        assert!(parse_proc_status("").is_none());
        assert!(parse_proc_status("VmSwap:\t 5 kB\n").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_reports_its_swap_on_linux() {
        let m = process_memory().expect("/proc/self/status is readable on Linux");
        println!("REACH process_memory parsed");
        assert!(m.rss_bytes > 0);
        assert!(m.swap_bytes.is_some(), "vmswap_unread from this process");
    }

    #[test]
    fn task_vm_info_matches_the_xnu_rev1_layout() {
        // Offsets from xnu's mach/task_info.h: a u64, two i32, then u64s.
        assert_eq!(std::mem::size_of::<TaskVmInfo>(), 152);
        assert_eq!(std::mem::offset_of!(TaskVmInfo, resident_size), 16);
        assert_eq!(std::mem::offset_of!(TaskVmInfo, compressed), 120);
        assert_eq!(std::mem::offset_of!(TaskVmInfo, phys_footprint), 144);
        assert_eq!((TaskVmInfo::REV0_COUNT, TaskVmInfo::REV1_COUNT), (36, 38));

        // SAFETY: all-integer struct.
        let mut info: TaskVmInfo = unsafe { std::mem::zeroed() };
        info.compressed = 7;
        info.phys_footprint = 9;
        let full = info.footprint_and_compressed(38);
        println!("REACH process_memory parsed");
        assert_eq!(full, (Some(9), Some(7)), "rev1_reply_unread");
        // A rev0 reply has no footprint; a shorter one has neither.
        assert_eq!(
            info.footprint_and_compressed(36),
            (None, Some(7)),
            "footprint_past_reply"
        );
        assert_eq!(info.footprint_and_compressed(35), (None, None));
    }
}
