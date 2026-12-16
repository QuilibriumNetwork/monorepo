//! The disk space moving an old worker store's replica chunks into their
//! column family takes ([`super::move_chunks_apart`]).

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Bytes the files under `dir` take on disk, by kind: write-ahead logs,
/// table files, blob files and the rest.
fn disk_bytes(dir: &Path) -> [u64; 4] {
    use std::os::unix::fs::MetadataExt;
    let mut kinds = [0u64; 4];
    let Ok(entries) = std::fs::read_dir(dir) else {
        return kinds;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let kind = if name.ends_with(".log") {
            0
        } else if name.ends_with(".sst") {
            1
        } else if name.ends_with(".blob") {
            2
        } else {
            3
        };
        kinds[kind] += meta.blocks() * 512;
    }
    kinds
}

/// Write `chunks` replica chunks into a store at `dir` as a build before
/// their column family wrote them, in the default family's table files,
/// compacted down to its last level as a store's old chunks are.
fn old_worker_store(dir: &Path, chunks: u64, seed: u64) {
    let opts = RocksDb::store_options(DEFAULT_BLOCK_CACHE_BYTES);
    let db = rocksdb::DB::open(&opts, dir).unwrap();
    let (start, _) = crate::replica_store::CHUNK_KEYS;
    let chunk = crate::replica_store::CHUNK_BYTES as usize;
    let mut x = seed | 1;
    let mut batch = rocksdb::WriteBatch::default();
    for n in 0..chunks {
        let mut key = start.to_vec();
        key.extend_from_slice(&n.to_be_bytes());
        let value: Vec<u8> = (0..chunk / 8)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()
            })
            .collect();
        batch.put(&key, &value);
        if batch.size_in_bytes() >= 64 << 20 {
            db.write(std::mem::take(&mut batch)).unwrap();
        }
    }
    db.write(batch).unwrap();
    db.flush().unwrap();
    let mut options = rocksdb::CompactOptions::default();
    options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::Force);
    db.compact_range_opt(None::<&[u8]>, None::<&[u8]>, &options);
}

/// The most the stores under `dirs` took together past what they took
/// before, while `opens` opened them as worker stores, and its parts.
fn peak_while(dirs: &[std::path::PathBuf], opens: impl FnOnce()) -> (u64, [u64; 4]) {
    let total = |dirs: &[std::path::PathBuf]| {
        dirs.iter().fold([0u64; 4], |mut sum, dir| {
            for (s, b) in sum.iter_mut().zip(disk_bytes(dir)) {
                *s += b;
            }
            sum
        })
    };
    let before: u64 = total(dirs).iter().sum();
    let done = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (dirs, done) = (dirs.to_vec(), done.clone());
        std::thread::spawn(move || {
            let mut peak = (0u64, [0u64; 4]);
            loop {
                let last = done.load(Ordering::Acquire);
                let kinds = total(&dirs);
                let sum = kinds.iter().sum::<u64>();
                if sum > peak.0 {
                    peak = (sum, kinds);
                }
                if last {
                    return peak;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        })
    };
    opens();
    done.store(true, Ordering::Release);
    let (peak, kinds) = sampler.join().unwrap();
    (peak.saturating_sub(before), kinds)
}

/// Open each of `dirs` as a worker's store, all at once, as a node starts
/// its workers.
fn open_at_once(dirs: &[std::path::PathBuf]) {
    let barrier = Arc::new(std::sync::Barrier::new(dirs.len()));
    let threads: Vec<_> = dirs
        .iter()
        .cloned()
        .map(|dir| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                drop(RocksDb::open_counted(&dir, crate::write_stats::StoreClass::Workers).unwrap());
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}

/// The chunks left in the default family of the store at `dir`.
fn chunks_left(dir: &Path) -> usize {
    let families = rocksdb::DB::list_cf(&rocksdb::Options::default(), dir).unwrap();
    let db = rocksdb::DB::open_cf_for_read_only(&rocksdb::Options::default(), dir, families, false)
        .unwrap();
    let (start, end) = crate::replica_store::CHUNK_KEYS;
    let from = rocksdb::IteratorMode::From(start, rocksdb::Direction::Forward);
    db.iterator(from)
        .map(|item| item.unwrap().0)
        .take_while(|key| &key[..] < end)
        .count()
}

/// A node opens all its workers' stores at once. Their old chunks move
/// one store at a time, so the moves take at once the space one store's
/// move takes: moving together, each store took its chunks twice (in blob
/// files, and in table files and its log until compacted), and its log,
/// for every store beside it, which filled disks the stores fit.
#[test]
fn old_stores_opened_at_once_move_one_at_a_time() {
    const STORES: usize = 4;
    let root = tempfile::tempdir().unwrap();
    let chunks = (96 << 20) / crate::replica_store::CHUNK_BYTES;
    let dirs: Vec<_> = (0..=STORES)
        .map(|n| {
            let dir = root.path().join(format!("worker-{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            old_worker_store(&dir, chunks, n as u64 + 3);
            dir
        })
        .collect();
    let (alone, _) = dirs.split_at(1);
    let (one, _) = peak_while(alone, || open_at_once(alone));
    let others = &dirs[1..];
    let (all, kinds) = peak_while(others, || open_at_once(others));
    let left: usize = dirs.iter().map(|dir| chunks_left(dir)).sum();
    eprintln!(
        "REACH moved one_mb={} all_mb={} at_peak_mb[wal,sst,blob,other]={:?} left={left}",
        one >> 20,
        all >> 20,
        kinds.map(|k| k >> 20)
    );
    assert_eq!(left, 0, "MOVE-LEFT: {left} chunks left in default families");
    assert!(
        one >= chunks * crate::replica_store::CHUNK_BYTES / 2,
        "the control: one store's move took {one} bytes more"
    );
    assert!(
        all < 2 * one,
        "MOVED-AT-ONCE: {STORES} stores opened at once took {all} bytes more at their peak, \
         one alone {one}"
    );
}

/// A line a store's open logged, or its end.
struct Line {
    store: usize,
    text: String,
    ms: Option<u64>,
    at: std::time::Instant,
}

/// The lines two stores' opens logged, in order.
#[derive(Default)]
struct Lines {
    lines: std::sync::Mutex<Vec<Line>>,
    added: std::sync::Condvar,
}

impl Lines {
    fn add(&self, store: usize, text: String, ms: Option<u64>) {
        let mut lines = self.lines.lock().unwrap();
        let at = std::time::Instant::now();
        lines.push(Line {
            store,
            text,
            ms,
            at,
        });
        self.added.notify_all();
    }
}

/// Records the lines of `store`'s open. The first store to start its move
/// stays in that line until the other has logged one: until it waits for
/// its turn or, taking none, moves as well.
struct Recorder {
    store: usize,
    lines: Arc<Lines>,
}

/// An event's message and its `ms` field.
#[derive(Default)]
struct Fields {
    text: String,
    ms: Option<u64>,
}

impl tracing::field::Visit for Fields {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "ms" {
            self.ms = Some(value);
        }
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.text = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Recorder {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event() && metadata.target() == "quil_store::rocksdb_store"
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
        if !fields.text.contains("replica chunks of a worker's store") {
            return;
        }
        let starts = fields.text.starts_with("moving ");
        self.lines.add(self.store, fields.text, fields.ms);
        if starts {
            let lines = self.lines.lines.lock().unwrap();
            let alone = |lines: &mut Vec<Line>| lines.iter().all(|line| line.store == self.store);
            drop(self.lines.added.wait_while(lines, alone).unwrap());
        }
    }
}

/// A store that waited for another's move reports the time its own move
/// took, and the wait on a line of its own. The first store's move goes on
/// only once the second waits, so the wait holds that whole move; every
/// bound is between two logged lines, so a slow host moves both its ends.
#[test]
fn a_store_that_waited_reports_its_own_moves_time() {
    let root = tempfile::tempdir().unwrap();
    let chunks = (32 << 20) / crate::replica_store::CHUNK_BYTES;
    let lines = Arc::new(Lines::default());
    let dirs: Vec<_> = (0..2)
        .map(|store| {
            let dir = root.path().join(format!("worker-{store}"));
            std::fs::create_dir_all(&dir).unwrap();
            old_worker_store(&dir, chunks, store as u64 + 11);
            dir
        })
        .collect();
    let threads: Vec<_> = dirs
        .into_iter()
        .enumerate()
        .map(|(store, dir)| {
            let lines = lines.clone();
            std::thread::spawn(move || {
                let recorder = Recorder {
                    store,
                    lines: lines.clone(),
                };
                let opened = tracing::subscriber::with_default(recorder, || {
                    RocksDb::open_counted(&dir, crate::write_stats::StoreClass::Workers).map(drop)
                });
                // Frees a first store still waiting for a line of this one.
                lines.add(store, "ended".into(), None);
                opened.unwrap();
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }

    let lines = lines.lines.lock().unwrap();
    let moved: Vec<&Line> = lines
        .iter()
        .filter(|line| line.text.starts_with("moved "))
        .collect();
    let [first, second] = moved[..] else {
        panic!(
            "MOVES-LOGGED: {} stores logged their move's end",
            moved.len()
        );
    };
    let own = (second.at - first.at).as_millis() as u64;
    let reported = second.ms.unwrap();
    eprintln!("REACH waited own_ms={own} reported_ms={reported}");
    assert!(
        reported <= own,
        "WAIT-COUNTED: the second store reports a move of {reported} ms, but its line came \
         {own} ms after the first store's move ended"
    );

    let of_second = |start: &str| {
        lines
            .iter()
            .find(|line| line.store == second.store && line.text.starts_with(start))
            .unwrap_or_else(|| panic!("WAIT-LOGGED: no line \"{start}\""))
    };
    let waiting = of_second("waiting ");
    let waited = of_second("waited ").ms.unwrap();
    let least = (first.at - waiting.at).as_millis() as u64;
    assert!(
        waited >= least,
        "WAIT-LOGGED: a wait of {waited} ms logged, at least {least} ms long"
    );
}
