//! Optional node-local records appended only at the final database write.
//!
//! The projector sees the committed base and the final batch, never an
//! execution candidate. Its output cannot write outside its own namespace.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rocksdb::{WriteBatch, DB};

// These bound optional work per publication, independently of retained history.
// The coin journal records up to 16 MiB of a frame's rows, which commit in one
// write with the frame's other rows.
pub(crate) const MAX_INPUT_BYTES: usize = 32 << 20;
const MAX_OUTPUT_BYTES: usize = 17 << 20;
const MAX_READ_RECORD_BYTES: usize = 128 << 10;

pub trait LocalBatchProjection: Send + Sync {
    fn namespace(&self) -> &'static [u8];

    fn project(
        &self,
        view: &LocalProjectionRead<'_>,
        batch: &[u8],
        output: &mut LocalProjectionBatch,
    ) -> Result<(), String>;
}

/// Reads only. A projector must not reenter any database writer or owner lock.
pub struct LocalProjectionRead<'a>(pub(crate) &'a DB);

impl LocalProjectionRead<'_> {
    pub fn get(&self, key: impl AsRef<[u8]>) -> Result<Option<Vec<u8>>, String> {
        let value = self.0.get_pinned(key).map_err(|error| error.to_string())?;
        if value
            .as_ref()
            .is_some_and(|value| value.len() > MAX_READ_RECORD_BYTES)
        {
            return Err("local projection read record limit".into());
        }
        Ok(value.map(|value| value.to_vec()))
    }

    /// Recover bounded pending local operations after a failed projection.
    /// None means that the prefix cannot be represented within the limits.
    pub fn prefix_entries(
        &self,
        prefix: &[u8],
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<Option<Vec<(Vec<u8>, Vec<u8>)>>, rocksdb::Error> {
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        let mut iterator = self.0.raw_iterator();
        iterator.seek(prefix);
        while iterator.valid() {
            let Some(key) = iterator.key().filter(|key| key.starts_with(prefix)) else {
                break;
            };
            let Some(value) = iterator.value() else {
                break;
            };
            bytes = bytes.saturating_add(key.len()).saturating_add(value.len());
            if entries.len() == max_entries || bytes > max_bytes {
                return Ok(None);
            }
            entries.push((key.to_vec(), value.to_vec()));
            iterator.next();
        }
        iterator.status()?;
        Ok(Some(entries))
    }
}

enum Mutation {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
    DeleteRange(Vec<u8>, Vec<u8>),
}

pub struct LocalProjectionBatch {
    namespace: &'static [u8],
    mutations: Vec<Mutation>,
    bytes: usize,
    rejected: bool,
}

impl LocalProjectionBatch {
    pub(crate) fn new(namespace: &'static [u8]) -> Self {
        Self {
            namespace,
            mutations: Vec::new(),
            bytes: 0,
            rejected: false,
        }
    }

    fn admit(&mut self, key: &[u8], extra: usize) -> Result<(), String> {
        let size = self
            .bytes
            .checked_add(key.len())
            .and_then(|n| n.checked_add(extra));
        if !key.starts_with(self.namespace) || size.is_none_or(|n| n > MAX_OUTPUT_BYTES) {
            self.rejected = true;
            return Err("local projection escaped its namespace or output limit".into());
        }
        self.bytes = size.unwrap();
        Ok(())
    }

    pub fn put(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<(), String> {
        let (key, value) = (key.as_ref(), value.as_ref());
        self.admit(key, value.len())?;
        self.mutations
            .push(Mutation::Put(key.to_vec(), value.to_vec()));
        Ok(())
    }

    /// Stage an already assembled record without copying its buffers again.
    pub fn put_owned(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), String> {
        self.admit(&key, value.len())?;
        self.mutations.push(Mutation::Put(key, value));
        Ok(())
    }

    pub fn delete(&mut self, key: impl AsRef<[u8]>) -> Result<(), String> {
        let key = key.as_ref();
        self.admit(key, 0)?;
        self.mutations.push(Mutation::Delete(key.to_vec()));
        Ok(())
    }

    pub fn delete_range(
        &mut self,
        lower: impl AsRef<[u8]>,
        upper: impl AsRef<[u8]>,
    ) -> Result<(), String> {
        let (lower, upper) = (lower.as_ref(), upper.as_ref());
        if lower > upper || !upper.starts_with(self.namespace) {
            self.rejected = true;
            return Err("local projection range escaped its namespace".into());
        }
        self.admit(lower, upper.len())?;
        self.mutations
            .push(Mutation::DeleteRange(lower.to_vec(), upper.to_vec()));
        Ok(())
    }

    pub(crate) fn append(self, batch: &mut WriteBatch) -> bool {
        if self.rejected {
            return false;
        }
        for mutation in self.mutations {
            match mutation {
                Mutation::Put(key, value) => batch.put(key, value),
                Mutation::Delete(key) => batch.delete(key),
                Mutation::DeleteRange(lower, upper) => batch.delete_range(lower, upper),
            }
        }
        true
    }
}

/// Lets out at most one line a minute of a condition that can recur at every
/// write, counting the lines it held back. Lines still held when their minute
/// closes go out as one summary line within the next minute, or when the
/// bound is dropped, so no repeat goes uncounted.
pub struct LogBound(Arc<Bound>);

struct Bound {
    /// The condition, as the summary line names it.
    what: &'static str,
    /// Milliseconds after [`now`]'s first call, plus one, of the last line;
    /// zero before the first.
    last: AtomicU64,
    held: AtomicU64,
}

const EVERY_MS: u64 = 60_000;

fn now() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed().as_millis();
    u64::try_from(elapsed).unwrap_or(u64::MAX - 1) + 1
}

/// Every live bound, swept once a minute by one thread for held lines.
fn bounds() -> &'static Mutex<Vec<Weak<Bound>>> {
    static BOUNDS: OnceLock<Mutex<Vec<Weak<Bound>>>> = OnceLock::new();
    BOUNDS.get_or_init(|| {
        if let Err(error) = spawn_sweeper(Duration::from_millis(EVERY_MS), now) {
            tracing::warn!(
                %error,
                "Bounded warnings cannot summarize their held repeats each minute; \
                 a repeat is counted at the next line or at shutdown instead"
            );
        }
        Mutex::new(Vec::new())
    })
}

/// Starts the thread that, every `period`, summarizes each bound whose
/// minute has closed by `clock`.
fn spawn_sweeper(
    period: Duration,
    clock: fn() -> u64,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("log-bound-summary".into())
        .spawn(move || loop {
            std::thread::sleep(period);
            close_all(clock());
        })
}

/// Summarizes every bound whose minute closed with lines held; returns the
/// repeats it reported.
fn close_all(now: u64) -> u64 {
    let live: Vec<Arc<Bound>> = {
        let mut bounds = bounds().lock().unwrap_or_else(|e| e.into_inner());
        bounds.retain(|bound| bound.strong_count() > 0);
        bounds.iter().filter_map(Weak::upgrade).collect()
    };
    let mut reported = 0;
    for bound in live {
        if let Some(held) = bound.close_at(now) {
            bound.summarize(held);
            reported += held;
        }
    }
    reported
}

impl LogBound {
    pub fn new(what: &'static str) -> Self {
        let bound = Arc::new(Bound {
            what,
            last: AtomicU64::new(0),
            held: AtomicU64::new(0),
        });
        let mut bounds = bounds().lock().unwrap_or_else(|e| e.into_inner());
        // Pruned here too, so the list stays as long as the live bounds even
        // when the sweeper thread could not start.
        bounds.retain(|bound| bound.strong_count() > 0);
        bounds.push(Arc::downgrade(&bound));
        drop(bounds);
        Self(bound)
    }

    /// The number of lines held back since the last one, when this one may
    /// go out; `None` when it is held back.
    pub fn admit(&self) -> Option<u64> {
        self.0.admit_at(now())
    }
}

impl Bound {
    fn admit_at(&self, now: u64) -> Option<u64> {
        let last = self.last.load(Ordering::Relaxed);
        if (last != 0 && now.saturating_sub(last) < EVERY_MS)
            || self
                .last
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            self.held.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(self.held.swap(0, Ordering::Relaxed))
    }

    /// The lines held since the last one once its minute has closed, taking
    /// the place of that minute's line; `None` while the minute is open or
    /// nothing is held.
    fn close_at(&self, now: u64) -> Option<u64> {
        let last = self.last.load(Ordering::Relaxed);
        if self.held.load(Ordering::Relaxed) == 0
            || (last != 0 && now.saturating_sub(last) < EVERY_MS)
            || self
                .last
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        Some(self.held.swap(0, Ordering::Relaxed)).filter(|held| *held > 0)
    }

    fn summarize(&self, held: u64) {
        tracing::warn!(
            condition = self.what,
            held_back = held,
            "A bounded warning repeated after its last line; its repeats are \
             counted here, one line a minute. See that warning for what to check"
        );
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        let held = *self.held.get_mut();
        if held > 0 {
            self.summarize(held);
        }
    }
}

/// On any projector failure this marker joins the original state write.
pub fn local_projection_invalid_key(namespace: &[u8]) -> Vec<u8> {
    [namespace, b"invalid"].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Repeats held after a minute's line, with none after them, are counted
    /// once that minute closes, and the count stands for its minute's line.
    #[test]
    fn held_repeats_with_no_later_line_are_counted_when_their_minute_closes() {
        let bound = LogBound::new("test condition");
        let at = now();
        assert_eq!(bound.0.admit_at(at), Some(0));
        for _ in 0..5 {
            assert_eq!(bound.0.admit_at(at + 1), None);
        }
        assert_eq!(
            bound.0.close_at(at + EVERY_MS - 1),
            None,
            "minute still open"
        );
        assert_eq!(
            close_all(at + EVERY_MS),
            5,
            "HELD-SUMMARY: five held repeats with no later line went uncounted"
        );
        assert_eq!(bound.0.held.load(Ordering::Relaxed), 0);
        assert_eq!(bound.0.close_at(at + 3 * EVERY_MS), None, "nothing held");
        // The summary was the minute's line: a repeat within it is held.
        assert_eq!(bound.0.admit_at(at + EVERY_MS + 1), None);
        assert_eq!(bound.0.admit_at(at + 2 * EVERY_MS), Some(1));
    }

    /// Without the sweeper the registry holds only the live bounds.
    #[test]
    fn the_registry_keeps_only_live_bounds_without_the_sweeper() {
        let kept = LogBound::new("kept condition");
        for _ in 0..1000 {
            drop(LogBound::new("dropped condition"));
        }
        let held = bounds().lock().unwrap().len();
        // Other tests of this binary may hold a few bounds of their own.
        assert!(
            held <= 16,
            "LOG-BOUND-PRUNE: {held} registry entries after 1000 dropped bounds"
        );
        drop(kept);
    }

    /// Repeats still held when their bound is dropped go out as one summary.
    #[test]
    fn a_dropped_bound_counts_its_held_repeats() {
        let lines = Lines::default();
        tracing::subscriber::with_default(lines.clone(), || {
            let bound = LogBound::new("dropped with repeats");
            let at = now();
            assert_eq!(bound.0.admit_at(at), Some(0));
            for _ in 0..3 {
                assert_eq!(bound.0.admit_at(at + 1), None);
            }
            drop(bound);
        });
        let lines = lines.0.lock().unwrap().clone();
        assert!(
            lines.len() == 1
                && lines[0].contains("condition=\"dropped with repeats\"")
                && lines[0].contains("held_back=3"),
            "LOG-BOUND-DROP: three held repeats went uncounted at drop: {lines:?}"
        );
    }

    /// The sweeper thread summarizes a bound whose minute closed with
    /// repeats held, though no later line comes.
    #[test]
    fn the_sweeper_thread_counts_repeats_held_past_their_minute() {
        let bound = LogBound::new("swept condition");
        assert_eq!(bound.0.admit_at(1), Some(0));
        for _ in 0..4 {
            assert_eq!(bound.0.admit_at(2), None);
        }
        // A clock long past that minute, so the next sweep closes it.
        spawn_sweeper(Duration::from_millis(1), || 1 + 10 * EVERY_MS).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while bound.0.held.load(Ordering::Relaxed) != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            bound.0.held.load(Ordering::Relaxed),
            0,
            "LOG-BOUND-SWEEP: the sweeper left four held repeats uncounted"
        );
        assert_eq!(bound.0.last.load(Ordering::Relaxed), 1 + 10 * EVERY_MS);
    }

    /// Warning lines, each as its fields' `name=value` pairs.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<String>>>);

    #[derive(Default)]
    struct Fields(String);

    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
    }

    impl tracing::Subscriber for Lines {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.is_event() && *metadata.level() <= tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0);
        }
    }
}
