//! Downloads of snapshot sources a seal or a seat's registration waits for,
//! for as long as the seal's window or the renewal's grace lets it. One it
//! stops waiting for goes on, and the next attempt takes it up instead of
//! starting another. It ends, and what it synced is removed, once the seals
//! of its epoch can no longer be recorded.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::{settlement_closed, unavailable, RemoteSnapshot, Source, Synced};
use quil_types::error::{QuilError, Result};

/// How often a waiting caller looks whether it is to stop waiting.
const LOOK_EVERY: Duration = Duration::from_millis(250);

/// A source as of an epoch: the epoch, its filter and its roots.
type Key = (u64, Vec<u8>, [[u8; 32]; 4]);

/// What a download shares with whoever asked for it.
#[derive(Default)]
pub struct SourceDownload {
    unwanted: CancellationToken,
}

impl SourceDownload {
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
    let download = match under_way {
        Some(download) => download,
        None => start(remote.clone(), epoch, source, *app, bits.to_vec())?,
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
) -> Result<Download> {
    let (filter, roots) = (source.filter.clone(), source.snapshot.roots);
    info!(epoch, source = %hex::encode(&filter),
        "a storage snapshot's source is not held in full here: its download from a node that \
         retains it starts; a seal waits for it while its window allows, a registration until \
         its renewal's grace frame");
    let (ended, synced) = std::sync::mpsc::channel();
    let shared = Arc::new(SourceDownload::default());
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
                seconds = started.elapsed().as_secs(),
                "the download of a storage snapshot's source ended: `synced` is kept for the seal \
                 or registration that needs it until its epoch begins, `failed` is tried again \
                 when next needed, `no longer needed` is removed");
            // Nobody takes what it synced once it is no longer needed.
            drop(ended.send(result));
        })
        .map_err(|error| unavailable(format!("the download's thread did not start: {error}")))?;
    Ok(Download { synced, shared })
}
