//! What a tree sync's time goes to: waiting for the archive's tree nodes (the
//! walk that finds the changed leaves), waiting for those leaves' data,
//! waiting for this node's staged writes to commit, or this node's own work.
//! The lines that report an install carry all four, so an operator sees
//! whether a slow start waits on an archive or on this node, and for what.
//!
//! Every wait and every chunk adds its time when it ends, however it ends, so
//! a pull that fails, is given up or is repeated keeps its time.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use quil_rpc::forest_sync_reader::WalkMeter;
use quil_rpc::sync_pace::PeerPace;
use quil_types::error::Result;
use tokio::time::Instant;
use tracing::info;

tokio::task_local! {
    /// The totals of the shard sync that runs on this task.
    static SHARD: Arc<Spent>;
}

/// The time and bytes of one install, or of one shard's sync over its pulls.
#[derive(Default)]
pub(crate) struct Spent {
    walk_us: AtomicU64,
    walk_bytes: AtomicU64,
    fetch_us: AtomicU64,
    /// The part of `fetch_us` with a request of ours out.
    asked_us: AtomicU64,
    staged_us: AtomicU64,
    apply_us: AtomicU64,
    fetched_bytes: AtomicU64,
    leaves: AtomicU64,
    /// The requests out now, and since when there has been one.
    out: Mutex<(usize, Option<Instant>)>,
    /// The shard sync this install belongs to, whose totals it adds to.
    shard: Option<Arc<Spent>>,
    /// Told of each answer of the archive.
    pace: Option<Arc<PeerPace>>,
}

impl Spent {
    /// [`Self::for_install`], of an install that tells `pace`, if any, of
    /// each answer of its archive.
    pub(crate) fn for_archive(pace: Option<Arc<PeerPace>>) -> Arc<Self> {
        Arc::new(Self {
            shard: SHARD.try_with(Arc::clone).ok(),
            pace,
            ..Self::default()
        })
    }

    /// The totals of an install starting now, added also to the shard sync it
    /// runs under, if any ([`shard_sync`]).
    pub(crate) fn for_install() -> Arc<Self> {
        Self::for_archive(None)
    }

    /// Milliseconds spent waiting for the archive's roots and tree nodes.
    pub(crate) fn walk_ms(&self) -> u64 {
        self.walk_us.load(Ordering::Relaxed) / 1000
    }

    /// Bytes of tree nodes the archive served.
    pub(crate) fn walk_bytes(&self) -> u64 {
        self.walk_bytes.load(Ordering::Relaxed)
    }

    /// Milliseconds spent waiting for the archive's leaves.
    pub(crate) fn fetch_ms(&self) -> u64 {
        self.fetch_us.load(Ordering::Relaxed) / 1000
    }

    /// The part of [`Self::fetch_ms`] with no request out: this node held
    /// back before it asked again after a busy or late answer.
    pub(crate) fn fetch_wait_ms(&self) -> u64 {
        let asked = self.asked_us.load(Ordering::Relaxed);
        self.fetch_us.load(Ordering::Relaxed).saturating_sub(asked) / 1000
    }

    /// Milliseconds spent waiting for local writes staged in the same tree to
    /// commit: neither the archive's time nor this node's CPU or disk.
    pub(crate) fn staged_wait_ms(&self) -> u64 {
        self.staged_us.load(Ordering::Relaxed) / 1000
    }

    /// Milliseconds of this node's own work: comparing the trees, and
    /// decoding, checking and storing leaves.
    pub(crate) fn apply_ms(&self) -> u64 {
        self.apply_us.load(Ordering::Relaxed) / 1000
    }

    /// Bytes of leaf data the archive served.
    pub(crate) fn fetched_bytes(&self) -> u64 {
        self.fetched_bytes.load(Ordering::Relaxed)
    }

    fn received(&self, bytes: usize) {
        if let Some(pace) = &self.pace {
            pace.received(bytes);
        }
    }

    /// The archive answered a request with `bytes` of leaf data.
    pub(crate) fn fetched(&self, bytes: usize) {
        self.received(bytes);
        self.add(|spent| &spent.fetched_bytes, bytes as u64);
    }

    /// `leaves` were stored.
    pub(crate) fn installed(&self, leaves: usize) {
        self.add(|spent| &spent.leaves, leaves as u64);
    }

    /// Counts as waiting for the archive until dropped.
    pub(crate) fn fetching(self: &Arc<Self>) -> Waiting {
        self.waiting(|spent| &spent.fetch_us)
    }

    /// Counts as waiting for staged local writes until dropped.
    pub(crate) fn awaiting_staged(self: &Arc<Self>) -> Waiting {
        self.waiting(|spent| &spent.staged_us)
    }

    fn waiting(self: &Arc<Self>, counter: fn(&Self) -> &AtomicU64) -> Waiting {
        Waiting {
            spent: self.clone(),
            since: Instant::now(),
            counter,
        }
    }

    /// Counts a request as out until dropped.
    pub(crate) fn asking(self: &Arc<Self>) -> Asking {
        let mut out = self.out();
        if out.0 == 0 {
            out.1 = Some(Instant::now());
        }
        out.0 += 1;
        Asking(self.clone())
    }

    /// Counts as this node's own work until dropped, except what counts as
    /// waiting, for the archive or for staged writes, meanwhile.
    pub(crate) fn applying(self: &Arc<Self>) -> Applying {
        Applying {
            spent: self.clone(),
            since: Instant::now(),
            waited_us: self.waited_us(),
        }
    }

    /// What was spent waiting, for the archive's nodes or leaves or for
    /// staged local writes.
    fn waited_us(&self) -> u64 {
        [&self.walk_us, &self.fetch_us, &self.staged_us]
            .map(|waited| waited.load(Ordering::Relaxed))
            .iter()
            .sum()
    }

    fn out(&self) -> MutexGuard<'_, (usize, Option<Instant>)> {
        self.out.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn add(&self, counter: fn(&Self) -> &AtomicU64, more: u64) {
        counter(self).fetch_add(more, Ordering::Relaxed);
        if let Some(shard) = &self.shard {
            counter(shard).fetch_add(more, Ordering::Relaxed);
        }
    }
}

impl WalkMeter for Spent {
    fn waited(&self, took: Duration) {
        self.add(|spent| &spent.walk_us, took.as_micros() as u64);
    }

    fn served(&self, bytes: usize) {
        self.received(bytes);
        self.add(|spent| &spent.walk_bytes, bytes as u64);
    }
}

/// Runs `read`, a look-up of a root to sync to, and counts its wait with the
/// walk's in the shard sync this task runs, if any.
pub(crate) async fn root_read<T>(read: impl Future<Output = T>) -> T {
    // Outside a shard sync there is nothing to count it in.
    let _finding = SHARD.try_with(Arc::clone).ok().map(|spent| Finding {
        spent,
        since: Instant::now(),
    });
    read.await
}

/// Counts as waiting for the archive's roots until dropped.
struct Finding {
    spent: Arc<Spent>,
    since: Instant,
}

impl Drop for Finding {
    fn drop(&mut self) {
        self.spent.waited(self.since.elapsed());
    }
}

/// See [`Spent::fetching`] and [`Spent::awaiting_staged`].
pub(crate) struct Waiting {
    spent: Arc<Spent>,
    since: Instant,
    counter: fn(&Spent) -> &AtomicU64,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let waited = self.since.elapsed().as_micros() as u64;
        self.spent.add(self.counter, waited);
    }
}

/// See [`Spent::asking`].
pub(crate) struct Asking(Arc<Spent>);

impl Drop for Asking {
    fn drop(&mut self) {
        let mut out = self.0.out();
        out.0 -= 1;
        if out.0 == 0 {
            if let Some(since) = out.1.take() {
                let asked = since.elapsed().as_micros() as u64;
                self.0.add(|spent| &spent.asked_us, asked);
            }
        }
    }
}

/// See [`Spent::applying`].
pub(crate) struct Applying {
    spent: Arc<Spent>,
    since: Instant,
    waited_us: u64,
}

impl Drop for Applying {
    fn drop(&mut self) {
        let waited = self.spent.waited_us() - self.waited_us;
        let took = self.since.elapsed().as_micros() as u64;
        self.spent
            .add(|spent| &spent.apply_us, took.saturating_sub(waited));
    }
}

/// A shard's sync since the process started.
struct ShardSync {
    first: Instant,
    attempts: u32,
    spent: Arc<Spent>,
}

/// Each shard's sync until it is done; `None` once its line is logged.
static SYNCS: Mutex<BTreeMap<Vec<u8>, Option<ShardSync>>> = Mutex::new(BTreeMap::new());

fn syncs() -> MutexGuard<'static, BTreeMap<Vec<u8>, Option<ShardSync>>> {
    SYNCS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs `sync`, one attempt to bring the shard of `filter` to a committed
/// frame's roots, and logs the first that succeeds, once per start, with what
/// the shard took over every attempt: its worker can host the shard only from
/// then on.
pub(crate) async fn shard_sync(
    filter: &[u8],
    sync: impl Future<Output = Result<bool>>,
) -> Result<bool> {
    let totals = syncs()
        .entry(filter.to_vec())
        .or_insert_with(|| {
            Some(ShardSync {
                first: Instant::now(),
                attempts: 0,
                spent: Arc::default(),
            })
        })
        .as_mut()
        .map(|shard| {
            shard.attempts += 1;
            shard.spent.clone()
        });
    let Some(totals) = totals else {
        return sync.await;
    };
    let synced = SHARD.scope(totals, sync).await;
    if matches!(synced, Ok(true)) {
        log_shard_synced(filter);
    }
    synced
}

fn log_shard_synced(filter: &[u8]) {
    let Some(shard) = syncs().get_mut(filter).and_then(Option::take) else {
        return;
    };
    info!(
        filter = %hex::encode(filter),
        leaves = shard.spent.leaves.load(Ordering::Relaxed),
        fetched_bytes = shard.spent.fetched_bytes(),
        secs = shard.first.elapsed().as_secs(),
        attempts = shard.attempts,
        walk_ms = shard.spent.walk_ms(),
        walk_bytes = shard.spent.walk_bytes(),
        fetch_ms = shard.spent.fetch_ms(),
        fetch_wait_ms = shard.spent.fetch_wait_ms(),
        staged_wait_ms = shard.spent.staged_wait_ms(),
        apply_ms = shard.spent.apply_ms(),
        since_start_secs = quil_types::process_start::secs(),
        "app shard synced for the first time since this process started"
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The lines logged by the futures run under [`Lines::subscriber`].
    #[derive(Clone, Default)]
    pub(crate) struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
            let lines = self.clone();
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(move || lines.clone())
                .finish()
        }

        /// The logged lines containing `text`.
        pub(crate) fn with(&self, text: &str) -> Vec<String> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .filter(|line| line.contains(text))
                .map(str::to_string)
                .collect()
        }
    }

    /// The number in `line`'s field `name`.
    pub(crate) fn field(line: &str, name: &str) -> u64 {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("no {name} in {line}"))
            .parse()
            .unwrap()
    }

    /// Requests out at once count their time once, and a wait dropped before
    /// its answer counts what it waited.
    #[tokio::test(start_paused = true)]
    async fn overlapping_requests_and_a_dropped_wait_count_their_time_once() {
        let secs = Duration::from_secs;
        let spent = Spent::for_install();
        let ask = |after: u64, takes: u64| {
            let spent = spent.clone();
            async move {
                tokio::time::sleep(secs(after)).await;
                let _asking = spent.asking();
                tokio::time::sleep(secs(takes)).await;
            }
        };
        let wait = async {
            let _fetching = spent.fetching();
            // Out from 0 to 6 and from 8 on.
            tokio::join!(ask(0, 4), ask(2, 4), ask(8, 100));
        };
        assert!(tokio::time::timeout(secs(10), wait).await.is_err());
        assert_eq!((spent.fetch_ms(), spent.fetch_wait_ms()), (10_000, 2_000));
        assert_eq!(spent.apply_ms(), 0);
    }

    /// A walk's reads count as waiting for the archive, and the rest of its
    /// time as this node's own work.
    #[tokio::test(start_paused = true)]
    async fn a_walks_reads_count_apart_from_this_nodes_work() {
        let secs = Duration::from_secs;
        let spent = Spent::for_install();
        {
            let _applying = spent.applying();
            for _ in 0..2 {
                tokio::time::sleep(secs(3)).await;
                spent.waited(secs(3));
                spent.served(500);
            }
            tokio::time::sleep(secs(4)).await;
        }
        assert_eq!((spent.walk_ms(), spent.walk_bytes()), (6_000, 1_000));
        assert_eq!(
            (spent.fetch_ms(), spent.apply_ms()),
            (0, 4_000),
            "the walk's reads counted as this node's work"
        );
    }
}
