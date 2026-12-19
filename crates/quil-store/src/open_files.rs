//! How many of a store's table files RocksDB keeps open (`max_open_files`),
//! and the open file limit they share with the node's sockets.
//!
//! A table file that is not open is opened again on its next read, its
//! footer, index and filter read before the key. A regular node's stores
//! keep [`NODE_MAX_OPEN_FILES`] open. An archive's store spans tens of
//! thousands of tables (about 40,000 over 2.6 TB); with 990 of them open,
//! opening tables took 37 of the 48 µs a seek cost in a bench shaped like
//! it, and keeping every table open halved the reward section of a GLOBAL
//! frame there (2026-11-30).
//!
//! So an archive raises its soft open file limit to the hard one and splits
//! it once, at open. Its tables get a finite budget: those at open and a
//! [`growth_allowance`], within what the limit leaves after
//! [`ARCHIVE_FD_RESERVE`], never fewer than a regular node's. The peer
//! listener derives its connection cap from what the budget leaves
//! ([`archive_table_files`]), so the two never sum past the limit. Beyond
//! the budget RocksDB's table cache closes the least recently read tables:
//! tables added after open slow reads rather than take a socket's
//! descriptor.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tracing::{info, warn};

/// The table files a regular node's store keeps open.
pub const NODE_MAX_OPEN_FILES: i32 = 1000;

/// Descriptors an archive's table budget never takes: the peer listener's
/// headroom and its smallest connection cap (4,096 and 1,024, in
/// `quil_rpc::connection_limits`), the p2p swarm's 512 connections, and the
/// store's logs, manifest and write-ahead log.
pub const ARCHIVE_FD_RESERVE: u64 = 8192;

/// The fewest tables an archive's budget allows beyond those at its open.
pub const MIN_TABLE_GROWTH: u64 = 4096;

/// The tables an archive's budget allows beyond the `table_files` at its
/// open, for those it adds until its next restart and for compaction's
/// outputs: a quarter more, at least [`MIN_TABLE_GROWTH`].
pub fn growth_allowance(table_files: u64) -> u64 {
    (table_files / 4).max(MIN_TABLE_GROWTH)
}

/// A process's open file limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileLimit {
    pub soft: u64,
    pub hard: u64,
}

/// Reads and sets the open file limit: this process's ([`ProcessLimit`]),
/// or a test's.
pub trait FileLimits {
    fn get(&self) -> std::io::Result<FileLimit>;
    fn set(&self, limit: FileLimit) -> std::io::Result<()>;
}

/// This process's `RLIMIT_NOFILE`.
pub struct ProcessLimit;

impl FileLimits for ProcessLimit {
    // `rlim_t` is `u64` on 64-bit targets only; elsewhere this converts.
    #[allow(clippy::useless_conversion)]
    fn get(&self) -> std::io::Result<FileLimit> {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit only writes the limit into `lim`.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(FileLimit {
            soft: u64::from(lim.rlim_cur),
            hard: u64::from(lim.rlim_max),
        })
    }

    fn set(&self, limit: FileLimit) -> std::io::Result<()> {
        let lim = libc::rlimit {
            rlim_cur: limit.soft as libc::rlim_t,
            rlim_max: limit.hard as libc::rlim_t,
        };
        // SAFETY: setrlimit only reads `lim`.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The soft limit's raise toward the hard one ([`raise_soft_limit`]).
#[derive(Debug)]
pub struct LimitRaise {
    /// The soft limit before the raise.
    pub before: u64,
    /// The soft limit after it: the target, the highest halving of it that
    /// was accepted, or the one before.
    pub soft: u64,
    pub hard: u64,
    /// The soft limit asked for first: the hard one.
    pub target: u64,
    /// Why the target was refused, if it was.
    pub refused: Option<std::io::Error>,
}

/// Raises the soft open file limit under `limits` to the hard one, halving
/// the target while it is refused and above the soft limit; an error when
/// the limit cannot be read. macOS reports an unlimited hard limit but
/// refuses more than `OPEN_MAX` (10,240), or less where
/// `kern.maxfilesperproc` is lower.
pub fn raise_soft_limit(limits: &dyn FileLimits) -> std::io::Result<LimitRaise> {
    let current = limits.get()?;
    let target = raise_target(current);
    let mut raise = LimitRaise {
        before: current.soft,
        soft: current.soft,
        hard: current.hard,
        target,
        refused: None,
    };
    let mut next = target;
    while next > current.soft {
        let raised = FileLimit {
            soft: next,
            hard: current.hard,
        };
        match limits.set(raised) {
            Ok(()) => {
                raise.soft = next;
                break;
            }
            Err(error) => {
                raise.refused.get_or_insert(error);
                next /= 2;
            }
        }
    }
    Ok(raise)
}

/// The soft limit to raise to: the hard one, on macOS at most `OPEN_MAX`.
fn raise_target(current: FileLimit) -> u64 {
    if cfg!(target_os = "macos") {
        current.hard.min(10_240)
    } else {
        current.hard
    }
}

/// How an archive's store opens its table files, chosen at its open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenFilesPlan {
    /// The soft open file limit before the raise.
    pub limit_before: u64,
    /// The soft limit after it: the hard limit, or the one kept when the
    /// raise failed.
    pub limit: u64,
    pub hard_limit: u64,
    /// Why the limit could not be read or raised.
    pub limit_error: Option<String>,
    /// Table files in the store's directory at open, blob files included.
    pub table_files: u64,
    /// RocksDB's `max_open_files`, the tables' budget
    /// ([`table_file_budget`]): never -1, every table however many.
    pub max_open_files: i32,
}

impl OpenFilesPlan {
    /// The soft limit whose budget covers the tables at open and their
    /// [`growth_allowance`].
    pub fn limit_needed(&self) -> u64 {
        self.table_files
            .saturating_add(growth_allowance(self.table_files))
            .saturating_add(ARCHIVE_FD_RESERVE)
    }

    /// The descriptors the store's tables may take: the budget.
    pub fn descriptors(&self) -> u64 {
        u64::try_from(self.max_open_files).unwrap_or(self.limit)
    }

    /// The descriptors the budget leaves the node's sockets, logs and
    /// other files, the peer listener's cap among them.
    pub fn left_for_sockets(&self) -> u64 {
        self.limit.saturating_sub(self.descriptors())
    }

    /// One line at open with the split, `open` the time the store took to
    /// open: a warn when the budget is below the tables at open, naming the
    /// limit to raise.
    pub(crate) fn log(&self, open: Duration) {
        let open_ms = open.as_millis();
        let limit_error = self.limit_error.as_deref().unwrap_or("none");
        let growth_allowance = growth_allowance(self.table_files);
        let left_for_sockets = self.left_for_sockets();
        if self.descriptors() >= self.table_files {
            info!(
                limit_before = self.limit_before,
                limit = self.limit,
                hard_limit = self.hard_limit,
                table_files = self.table_files,
                growth_allowance,
                max_open_files = self.max_open_files,
                left_for_sockets,
                reserve = ARCHIVE_FD_RESERVE,
                open_ms,
                limit_error,
                "archive store keeps its table files open within max_open_files; \
                 the peer listener's connection cap comes from left_for_sockets"
            );
        } else {
            warn!(
                limit_before = self.limit_before,
                limit = self.limit,
                hard_limit = self.hard_limit,
                table_files = self.table_files,
                growth_allowance,
                max_open_files = self.max_open_files,
                left_for_sockets,
                reserve = ARCHIVE_FD_RESERVE,
                limit_needed = self.limit_needed(),
                open_ms,
                limit_error,
                "archive store keeps only max_open_files of its table files open, so \
                 reads reopen the others and GLOBAL execution slows: raise the open file \
                 limit to limit_needed or more (systemd: LimitNOFILE=, docker: --ulimit \
                 nofile=, shell: ulimit -n) and restart"
            );
        }
    }
}

/// The `max_open_files` of an archive's store of `table_files` tables under
/// a soft limit of `limit`: the tables and their [`growth_allowance`],
/// within what the limit leaves after [`ARCHIVE_FD_RESERVE`], never under
/// [`NODE_MAX_OPEN_FILES`]. Never -1 (every table, however many): tables
/// added after open would take the descriptors the peer listener counts on.
pub fn table_file_budget(limit: u64, table_files: u64) -> i32 {
    let wanted = table_files.saturating_add(growth_allowance(table_files));
    let room = limit.saturating_sub(ARCHIVE_FD_RESERVE);
    i32::try_from(wanted.min(room))
        .unwrap_or(i32::MAX)
        .max(NODE_MAX_OPEN_FILES)
}

/// The plan of the archive store at `path` under `limits`: the soft limit
/// raised to the hard one, its table files counted, the budget they take.
pub fn archive_plan(path: &Path, limits: &dyn FileLimits) -> OpenFilesPlan {
    let table_files = count_table_files(path);
    let (limit_before, limit, hard_limit, limit_error) = match raise_soft_limit(limits) {
        Err(error) => (0, 0, 0, Some(format!("reading the limit failed: {error}"))),
        Ok(raise) => {
            let limit_error = raise
                .refused
                .as_ref()
                .filter(|_| raise.soft < raise.target)
                .map(|error| {
                    format!(
                        "raising the soft limit to {} failed: {error}; it is {}",
                        raise.target, raise.soft
                    )
                });
            (raise.before, raise.soft, raise.hard, limit_error)
        }
    };
    OpenFilesPlan {
        limit_before,
        limit,
        hard_limit,
        limit_error,
        table_files,
        max_open_files: table_file_budget(limit, table_files),
    }
}

/// Whether `path` names a file RocksDB's table cache holds open, each a
/// descriptor of `max_open_files`: a table file (`*.sst`), or a blob file
/// (`*.blob`), opened at its first read.
fn in_table_cache(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext == "sst" || ext == "blob")
}

/// Table files in the store directory at `path`, blob files included (a
/// store that ran as a regular node's master has some); none when it does
/// not exist yet.
fn count_table_files(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let tables = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| in_table_cache(&entry.path()))
        .count();
    u64::try_from(tables).unwrap_or(u64::MAX)
}

/// The table budgets this process's archive stores took at their opens
/// ([`OpenFilesPlan::descriptors`]), read by the peer listener.
pub(crate) static ARCHIVE_TABLE_FILES: AtomicU64 = AtomicU64::new(0);

/// Adds `plan`'s budget to `claims` ([`ARCHIVE_TABLE_FILES`], or a test's).
pub(crate) fn claim(plan: &OpenFilesPlan, claims: &AtomicU64) {
    claims.fetch_add(plan.descriptors(), Ordering::Relaxed);
}

/// The descriptors this process's archive stores keep for their tables, the
/// sum of their budgets ([`ARCHIVE_TABLE_FILES`]); 0 on a regular node.
pub fn archive_table_files() -> u64 {
    ARCHIVE_TABLE_FILES.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RocksDb;
    use std::cell::Cell;

    /// A limit the test sets; `refuse` makes every raise fail.
    struct Limits {
        now: Cell<FileLimit>,
        refuse: bool,
    }

    impl Limits {
        fn new(soft: u64, hard: u64, refuse: bool) -> Self {
            Self {
                now: Cell::new(FileLimit { soft, hard }),
                refuse,
            }
        }
    }

    impl FileLimits for Limits {
        fn get(&self) -> std::io::Result<FileLimit> {
            Ok(self.now.get())
        }

        fn set(&self, limit: FileLimit) -> std::io::Result<()> {
            if self.refuse {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            self.now.set(limit);
            Ok(())
        }
    }

    /// A store at `path` holding table files; how many.
    fn store_with_tables(path: &Path) -> u64 {
        let db = rocksdb::DB::open_default(path).unwrap();
        for table in 0u8..3 {
            db.put([table], [table; 64]).unwrap();
            db.flush().unwrap();
        }
        drop(db);
        let tables = count_table_files(path);
        assert!(tables >= 1, "the seeded store holds no table files");
        tables
    }

    /// The `max_open_files` the store at `path` last opened with, from its
    /// newest OPTIONS file.
    fn opened_with(path: &Path) -> i64 {
        let newest = std::fs::read_dir(path)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                let number = name.strip_prefix("OPTIONS-")?.parse::<u64>().ok()?;
                Some((number, name))
            })
            .max()
            .expect("the store wrote no OPTIONS file")
            .1;
        std::fs::read_to_string(path.join(newest))
            .unwrap()
            .lines()
            .find_map(|line| line.trim().strip_prefix("max_open_files="))
            .expect("the OPTIONS file names no max_open_files")
            .parse()
            .unwrap()
    }

    /// Table and blob files under `path` this process holds open.
    #[cfg(target_os = "linux")]
    fn open_table_descriptors(path: &Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target.starts_with(path) && in_table_cache(target))
            .count()
    }

    /// Blob files take slots of the same cache, so an archive's budget
    /// counts those its store holds.
    #[test]
    fn an_archive_budgets_the_blob_files_its_store_holds() {
        let directory = tempfile::tempdir().unwrap();
        let class = crate::write_stats::StoreClass::Master;
        {
            let store = RocksDb::open_counted(directory.path(), class).unwrap();
            for body in 0u8..3 {
                store.inner().put([body], vec![body; 16 << 10]).unwrap();
                store.inner().flush().unwrap();
            }
        }
        let files = |extension: &str| {
            std::fs::read_dir(directory.path())
                .unwrap()
                .filter(|entry| {
                    let path = entry.as_ref().unwrap().path();
                    path.extension().is_some_and(|ext| ext == extension)
                })
                .count() as u64
        };
        let (tables, blobs) = (files("sst"), files("blob"));
        assert!(blobs >= 3, "the control: {blobs} blob files");
        let plan = archive_plan(directory.path(), &Limits::new(1024, 1 << 20, false));
        assert_eq!(plan.table_files, tables + blobs, "BLOBS-UNBUDGETED");
    }

    #[test]
    fn an_archive_budgets_its_tables_at_open_and_their_growth_within_its_limit() {
        // Mainnet's archives: about 40,000 tables under a limit of 65,535.
        assert_eq!(growth_allowance(40_000), 10_000, "GROWTH-DROPPED");
        assert_eq!(table_file_budget(65_535, 40_000), 50_000, "GROWTH-DROPPED");
        assert_eq!(table_file_budget(1 << 20, 0), 4096, "GROWTH-DROPPED");
        let directory = tempfile::tempdir().unwrap();
        let tables = store_with_tables(directory.path());
        let limits = Limits::new(1024, 1 << 20, false);
        let claims = AtomicU64::new(0);
        let (_store, plan) =
            RocksDb::open_archive_with(directory.path(), None, &limits, &claims).unwrap();
        assert_eq!(
            (plan.limit_before, plan.limit, plan.hard_limit),
            (1024, 1 << 20, 1 << 20),
            "LIMIT-UNRAISED"
        );
        assert_eq!(limits.now.get().soft, 1 << 20, "LIMIT-UNRAISED");
        assert_eq!(plan.limit_error, None);
        assert_eq!(plan.table_files, tables);
        let budget = tables + MIN_TABLE_GROWTH;
        assert_eq!(plan.descriptors(), budget, "GROWTH-DROPPED");
        assert_eq!(plan.left_for_sockets(), (1 << 20) - budget);
        // RocksDB clips the budget to this process's own soft limit, which
        // the test's limits leave as it is.
        let process = ProcessLimit.get().unwrap().soft;
        assert_eq!(
            opened_with(directory.path()),
            budget.min(process) as i64,
            "GROWTH-DROPPED"
        );
        assert_eq!(claims.load(Ordering::Relaxed), budget, "TABLES-UNCLAIMED");
    }

    #[test]
    fn an_archive_caps_its_open_tables_at_the_limit_less_the_reserve() {
        assert_eq!(table_file_budget(20_000, 40_000), 11_808, "RESERVE-SPENT");
        assert_eq!(table_file_budget(48_191, 40_000), 39_999, "RESERVE-SPENT");
        assert_eq!(table_file_budget(58_191, 40_000), 49_999, "RESERVE-SPENT");
        assert_eq!(table_file_budget(58_192, 40_000), 50_000, "RESERVE-SPENT");
        // A limit within the reserve keeps a regular node's budget.
        assert_eq!(table_file_budget(5_000, 40_000), 1000, "RESERVE-SPENT");
        let directory = tempfile::tempdir().unwrap();
        let tables = store_with_tables(directory.path());
        let limits = Limits::new(8000, 8000, false);
        let claims = AtomicU64::new(0);
        let (_store, plan) =
            RocksDb::open_archive_with(directory.path(), None, &limits, &claims).unwrap();
        assert_eq!(plan.limit, 8000);
        assert_eq!(plan.max_open_files, 1000, "RESERVE-SPENT");
        assert_eq!(
            plan.limit_needed(),
            tables + MIN_TABLE_GROWTH + ARCHIVE_FD_RESERVE
        );
        assert_eq!(opened_with(directory.path()), 1000, "RESERVE-SPENT");
        assert_eq!(claims.load(Ordering::Relaxed), 1000, "TABLES-UNCLAIMED");
    }

    #[test]
    fn an_archive_whose_limit_raise_fails_budgets_from_the_limit_it_kept() {
        let directory = tempfile::tempdir().unwrap();
        store_with_tables(directory.path());
        let limits = Limits::new(4096, 1 << 20, true);
        let claims = AtomicU64::new(0);
        let (_store, plan) =
            RocksDb::open_archive_with(directory.path(), None, &limits, &claims).unwrap();
        assert_eq!(
            (plan.limit_before, plan.limit, plan.hard_limit),
            (4096, 4096, 1 << 20),
            "RAISE-TRUSTED"
        );
        let error = plan
            .limit_error
            .as_deref()
            .expect("RAISE-TRUSTED: no error");
        assert!(error.contains("to 1048576 failed"), "{error}");
        assert!(error.ends_with("it is 4096"), "{error}");
        assert_eq!(plan.max_open_files, 1000, "RAISE-TRUSTED");
        assert_eq!(opened_with(directory.path()), 1000, "RAISE-TRUSTED");
    }

    #[test]
    fn a_refused_limit_raise_walks_down_to_one_the_host_accepts() {
        /// Accepts no soft limit above `most`.
        struct Capped(Cell<FileLimit>, u64);
        impl FileLimits for Capped {
            fn get(&self) -> std::io::Result<FileLimit> {
                Ok(self.0.get())
            }
            fn set(&self, limit: FileLimit) -> std::io::Result<()> {
                if limit.soft > self.1 {
                    return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
                }
                self.0.set(limit);
                Ok(())
            }
        }
        let limits = Capped(
            Cell::new(FileLimit {
                soft: 256,
                hard: 8192,
            }),
            5000,
        );
        let raise = raise_soft_limit(&limits).unwrap();
        assert_eq!(
            (raise.before, raise.soft, raise.target),
            (256, 4096, 8192),
            "RAISE-UNWALKED"
        );
        assert!(raise.refused.is_some());
        assert_eq!(limits.0.get().soft, 4096, "RAISE-UNWALKED");
        // At the highest the host accepts, the limit stays.
        let raise = raise_soft_limit(&limits).unwrap();
        assert_eq!((raise.before, raise.soft), (4096, 4096));
    }

    #[test]
    fn a_regular_node_store_keeps_1000_open_files() {
        let directory = tempfile::tempdir().unwrap();
        store_with_tables(directory.path());
        let _store = RocksDb::open(directory.path()).unwrap();
        assert_eq!(opened_with(directory.path()), 1000, "REGULAR-UNBOUNDED");
        let counted = tempfile::tempdir().unwrap();
        let class = crate::write_stats::StoreClass::Master;
        let _store = RocksDb::open_counted(counted.path(), class).unwrap();
        assert_eq!(opened_with(counted.path()), 1000, "REGULAR-UNBOUNDED");
    }

    /// Tables a store adds after its open, past its budget, take no more
    /// descriptors than the budget: RocksDB closes the least recently read
    /// ones and every read still succeeds.
    #[cfg(target_os = "linux")]
    #[test]
    fn tables_an_archive_adds_after_its_open_stay_within_its_budget() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().canonicalize().unwrap();
        // A limit whose budget is a regular node's 1000 tables; the store is
        // empty at open.
        let plan = archive_plan(&path, &Limits::new(9000, 9000, false));
        let budget = plan.max_open_files;
        let mut opts = RocksDb::store_options(8 << 20);
        opts.set_max_open_files(budget);
        // One table per flush, none merged.
        opts.set_disable_auto_compactions(true);
        opts.set_level_zero_slowdown_writes_trigger(1 << 20);
        opts.set_level_zero_stop_writes_trigger(1 << 20);
        let store = RocksDb::open_with_options(&path, &opts).unwrap();
        let db = store.inner();
        let added = 1100u32;
        let mut write_failed = None;
        for table in 0..added {
            let written = match db.put(table.to_be_bytes(), [7u8; 16]) {
                Ok(()) => db.flush().map_err(|error| format!("{error:?}")),
                Err(error) => Err(format!("{error:?}")),
            };
            if let Err(error) = written {
                write_failed = Some((table, error));
                break;
            }
        }
        assert!(
            write_failed.is_none(),
            "BUDGET-UNBOUNDED: adding table {write_failed:?} under a budget of {budget} failed"
        );
        let on_disk = count_table_files(&path);
        assert!(
            on_disk >= u64::from(added),
            "the store holds {on_disk} tables, not the {added} added"
        );
        let failed: Vec<_> = (0..added)
            .filter_map(|table| match db.get(table.to_be_bytes()) {
                Ok(Some(_)) => None,
                other => Some((table, format!("{other:?}"))),
            })
            .collect();
        let open = open_table_descriptors(&path);
        let within = u64::try_from(budget).is_ok_and(|budget| open as u64 <= budget);
        assert!(
            failed.is_empty() && within,
            "BUDGET-UNBOUNDED: {open} of {on_disk} tables open under a budget of {budget}; \
             {} reads failed, first {:?}",
            failed.len(),
            failed.first()
        );
    }
}
