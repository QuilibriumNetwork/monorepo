//! Downloads of snapshot sources a seal or a seat's registration waits for,
//! for as long as the seal's window or the renewal's grace lets it. One it
//! stops waiting for goes on, and the next attempt takes it up instead of
//! starting another. It ends, and what it synced is removed, once the seals
//! of its epoch can no longer be recorded. One that receives nothing more is
//! replaced: it is judged by what it receives, never by how long it runs, as
//! a large shard takes long to download.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::{settlement_closed, unavailable, RemoteSnapshot, Source, Synced};
use quil_types::error::{QuilError, Result};

/// How often a waiting caller looks whether it is to stop waiting.
const LOOK_EVERY: Duration = Duration::from_millis(250);

/// A download that received nothing for this long is replaced. An archive
/// that is busy or slow is asked again and in smaller parts for up to about
/// seven minutes before the download moves on to the next one.
const STALLED_AFTER: Duration = Duration::from_secs(600);
/// A download running longer than this is logged, once.
const LONG_AFTER: Duration = Duration::from_secs(1800);

/// A source as of an epoch: the epoch, its filter and its roots.
type Key = (u64, Vec<u8>, [[u8; 32]; 4]);

/// What a download shares with whoever asked for it.
pub struct SourceDownload {
    unwanted: CancellationToken,
    /// Bytes received so far.
    bytes: AtomicU64,
    /// When it began, and when it last received something or turned to
    /// another archive.
    clock: Mutex<(Instant, Instant)>,
    /// The archive it asks now.
    asks: Mutex<Option<String>>,
    /// The archives the downloads it replaces stalled on, the latest last.
    stalled_on: Vec<String>,
    logged_long: AtomicBool,
}

impl Default for SourceDownload {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            unwanted: CancellationToken::new(),
            bytes: AtomicU64::new(0),
            clock: Mutex::new((now, now)),
            asks: Mutex::default(),
            stalled_on: Vec::new(),
            logged_long: AtomicBool::new(false),
        }
    }
}

impl SourceDownload {
    /// The download that replaces this one, which stalled.
    pub fn replacement(&self) -> Self {
        let mut stalled_on = self.stalled_on.clone();
        let asked = self.asks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(archive) = asked.as_ref() {
            stalled_on.retain(|earlier| earlier != archive);
            stalled_on.push(archive.clone());
        }
        Self {
            stalled_on,
            ..Self::default()
        }
    }

    /// The archives to ask, in turn: those a replaced download stalled on
    /// last, the latest at the end.
    pub fn in_turn(&self, mut archives: Vec<String>) -> Vec<String> {
        archives.sort_by_key(|archive| self.stalled_on.iter().position(|at| at == archive));
        archives
    }

    /// The download turns to `archive`.
    pub fn asks(&self, archive: &str) {
        *self.asks.lock().unwrap_or_else(PoisonError::into_inner) = Some(archive.to_owned());
        self.clock().1 = Instant::now();
    }

    /// An archive answered with `bytes` of the source.
    pub fn received(&self, bytes: usize) {
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.clock().1 = Instant::now();
    }

    /// Bytes received so far.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    fn clock(&self) -> MutexGuard<'_, (Instant, Instant)> {
        self.clock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How long it has received nothing, if for [`STALLED_AFTER`].
    fn stalled(&self) -> Option<Duration> {
        let quiet = self.clock().1.elapsed();
        (quiet >= STALLED_AFTER).then_some(quiet)
    }

    /// Log once that it takes long.
    fn note_long(&self, epoch: u64, source: &[u8]) {
        let (began, last) = *self.clock();
        if began.elapsed() < LONG_AFTER || self.logged_long.swap(true, Ordering::Relaxed) {
            return;
        }
        info!(epoch, source = %hex::encode(source), bytes = self.bytes(),
            seconds = began.elapsed().as_secs(), quiet_seconds = last.elapsed().as_secs(),
            "the download of a storage snapshot's source takes long: it goes on while it receives \
             data, and is replaced once it received none for ten minutes");
    }

    /// As if it began `ran` ago and has received nothing for `quiet`.
    #[cfg(test)]
    pub(super) fn set_clock(&self, ran: Duration, quiet: Duration) {
        let now = Instant::now();
        *self.clock() = (now - ran, now - quiet);
    }

    /// Cancelled once nobody takes what the download syncs: it is to end
    /// then, and to remove what it wrote.
    pub fn unwanted(&self) -> &CancellationToken {
        &self.unwanted
    }
}

/// A download started here. Dropped, it ends.
struct Download {
    synced: Receiver<Result<Synced>>,
    shared: Arc<SourceDownload>,
}

impl Drop for Download {
    fn drop(&mut self) {
        self.shared.unwanted.cancel();
    }
}

/// The downloads nothing waits for now.
fn left() -> MutexGuard<'static, HashMap<Key, Download>> {
    static LEFT: OnceLock<Mutex<HashMap<Key, Download>>> = OnceLock::new();
    LEFT.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Whether nothing asks for a source as of `epoch` any more: GLOBAL records
/// no seal of it, or the node is stopping.
fn is_over(epoch: u64) -> bool {
    settlement_closed(epoch.saturating_sub(2), 0) || crate::storage_jobs::stopping()
}

/// End the downloads left of epochs that are over, and remove what they
/// synced.
pub(super) fn end_over() {
    let over: Vec<Download> = {
        let mut left = left();
        let keys: Vec<Key> = left.keys().filter(|key| is_over(key.0)).cloned().collect();
        keys.iter().filter_map(|key| left.remove(key)).collect()
    };
    drop_apart(over);
}

/// Leave `download` for the next attempt, unless its epoch is over or
/// another is left already.
fn leave(key: Key, download: Download) {
    let mut left = left();
    // Read under the lock: an epoch that ends later finds it left.
    if !is_over(key.0) && !left.contains_key(&key) {
        left.insert(key, download);
        return;
    }
    // Its files are removed with the lock free: a GLOBAL frame may wait on it.
    drop(left);
    drop(download);
}

/// Drop `what`, which may hold synced stores, on a thread of its own:
/// removing one's files takes the disk's time, not the caller's.
pub(super) fn drop_apart<T: Send + 'static>(what: Vec<T>) {
    if what.is_empty() {
        return;
    }
    // Dropped here where the thread does not start.
    if let Err(error) = std::thread::Builder::new()
        .name("storage-snapshot-drop".into())
        .spawn(move || drop(what))
    {
        warn!(%error, "the thread removing storage snapshot scratch stores did not start");
    }
}

/// `source`'s subtree (`app`, `bits`) for `epoch` synced by `remote`, on a
/// thread of its own, or the error `gave_up` answers first.
pub(super) fn sync_until(
    remote: &Arc<RemoteSnapshot>,
    epoch: u64,
    source: &Source,
    app: &[u8; 32],
    bits: &[bool],
    gave_up: &dyn Fn() -> Option<QuilError>,
) -> Result<Synced> {
    let key = (epoch, source.filter.clone(), source.snapshot.roots);
    let under_way = left().remove(&key);
    let start = |shared| start(remote.clone(), epoch, source, *app, bits.to_vec(), shared);
    let mut download = match under_way {
        Some(download) => download,
        None => start(SourceDownload::default())?,
    };
    loop {
        match download.synced.recv_timeout(LOOK_EVERY) {
            Ok(synced) => return synced,
            Err(RecvTimeoutError::Disconnected) => {
                return Err(unavailable("the download's thread panicked".into()))
            }
            Err(RecvTimeoutError::Timeout) => {
                if let Some(error) = gave_up() {
                    leave(key, download);
                    return Err(error);
                }
                download.shared.note_long(epoch, &source.filter);
                if let Some(quiet) = download.shared.stalled() {
                    warn!(epoch, source = %hex::encode(&source.filter),
                        bytes = download.shared.bytes(), quiet_seconds = quiet.as_secs(),
                        "the download of a storage snapshot's source stalled: it is ended and \
                         started again, asking the archive it stalled on last; check this node's \
                         connection if it repeats");
                    download = start(download.shared.replacement())?;
                }
            }
        }
    }
}

fn start(
    remote: Arc<RemoteSnapshot>,
    epoch: u64,
    source: &Source,
    app: [u8; 32],
    bits: Vec<bool>,
    shared: SourceDownload,
) -> Result<Download> {
    let (filter, roots) = (source.filter.clone(), source.snapshot.roots);
    info!(epoch, source = %hex::encode(&filter),
        "a storage snapshot's source is not held in full here: its download from a node that \
         retains it starts; a seal waits for it while its window allows, a registration until \
         its renewal's grace frame");
    let (ended, synced) = std::sync::mpsc::channel();
    let shared = Arc::new(shared);
    let download = shared.clone();
    std::thread::Builder::new()
        .name("storage-snapshot-sync".into())
        .spawn(move || {
            let started = Instant::now();
            let result = remote(&filter, &app, &bits, &roots, &download);
            let (outcome, error) = match &result {
                _ if download.unwanted.is_cancelled() => ("no longer needed", None),
                Ok(_) => ("synced", None),
                Err(error) => ("failed", Some(error.to_string())),
            };
            info!(epoch, source = %hex::encode(&filter), outcome, error,
                bytes = download.bytes(), seconds = started.elapsed().as_secs(),
                "the download of a storage snapshot's source ended: `synced` is kept for the seal \
                 or registration that needs it until its epoch begins, `failed` is tried again \
                 when next needed, `no longer needed` is removed");
            // Nobody takes what it synced once it is no longer needed.
            drop(ended.send(result));
        })
        .map_err(|error| unavailable(format!("the download's thread did not start: {error}")))?;
    Ok(Download { synced, shared })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A download is stalled once it received nothing for long, however long
    /// it runs; an answer or the next archive starts the time anew.
    #[test]
    fn a_download_stalls_by_what_it_receives() {
        let download = SourceDownload::default();
        let long = STALLED_AFTER * 20;
        download.set_clock(long, STALLED_AFTER / 2);
        assert!(download.stalled().is_none(), "BY-TOTAL-TIME");
        download.set_clock(long, STALLED_AFTER);
        assert!(download.stalled().is_some());
        download.received(7);
        assert!(download.stalled().is_none(), "RECEIPT-IGNORED");
        assert_eq!(download.bytes(), 7);
        download.set_clock(long, STALLED_AFTER);
        download.asks("next");
        assert!(download.stalled().is_none(), "NEXT-IGNORED");
    }

    /// A replacement asks the archives the ones before it stalled on last,
    /// the latest at the end.
    #[test]
    fn a_replacement_asks_where_it_stalled_last() {
        let archives = || ["a", "b", "c"].map(str::to_owned).to_vec();
        let mut download = SourceDownload::default();
        assert_eq!(download.in_turn(archives()), ["a", "b", "c"]);
        for (stalls_on, then) in [
            ("a", ["b", "c", "a"]),
            ("b", ["c", "a", "b"]),
            ("a", ["c", "b", "a"]),
        ] {
            download.asks(stalls_on);
            download = download.replacement();
            assert_eq!(download.in_turn(archives()), then, "LAST: {stalls_on}");
        }
    }
}
