//! Downloads of snapshot sources a seal or a seat's registration waits for,
//! for as long as the seal's window or the renewal's grace lets it. One it
//! stops waiting for goes on, and the next attempt takes it up instead of
//! starting another.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tracing::info;

use super::{unavailable, RemoteSnapshot, Source, Synced};
use quil_types::error::{QuilError, Result};

/// How often a waiting caller looks whether it is to stop waiting.
const LOOK_EVERY: Duration = Duration::from_millis(250);

/// A source as of an epoch: the epoch, its filter and its roots.
type Key = (u64, Vec<u8>, [[u8; 32]; 4]);

/// The downloads nothing waits for now.
fn left() -> MutexGuard<'static, HashMap<Key, Receiver<Result<Synced>>>> {
    static LEFT: OnceLock<Mutex<HashMap<Key, Receiver<Result<Synced>>>>> = OnceLock::new();
    LEFT.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Drop the downloads left of epochs before `epoch`, with what they synced.
pub(super) fn drop_before(epoch: u64) {
    left().retain(|(of, _, _), _| *of >= epoch);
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
        match download.recv_timeout(LOOK_EVERY) {
            Ok(synced) => return synced,
            Err(RecvTimeoutError::Disconnected) => {
                return Err(unavailable("the download's thread panicked".into()))
            }
            Err(RecvTimeoutError::Timeout) => {
                if let Some(error) = gave_up() {
                    left().insert(key, download);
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
) -> Result<Receiver<Result<Synced>>> {
    let (filter, roots) = (source.filter.clone(), source.snapshot.roots);
    info!(epoch, source = %hex::encode(&filter),
        "a storage snapshot's source is not held in full here: its download from a node that \
         retains it starts; a seal waits for it while its window allows, a registration until \
         its renewal's grace frame");
    let (ended, download) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("storage-snapshot-sync".into())
        // Nobody takes what it synced once its epoch's downloads are dropped.
        .spawn(move || drop(ended.send(remote(&filter, &app, &bits, &roots))))
        .map_err(|error| unavailable(format!("the download's thread did not start: {error}")))?;
    Ok(download)
}
