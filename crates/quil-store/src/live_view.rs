//! Keeping the blob files of a store another process runs readable to a
//! read-only view of it.
//!
//! A view with `max_open_files` -1 opens every table file as it opens, so
//! the running process may delete one later. RocksDB opens a blob file only
//! at its first read, by path: one deleted before it fails every read of its
//! values. So the view holds a descriptor of each blob file itself and
//! RocksDB finds the files through links to those descriptors, which open a
//! file deleted since.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::path::Path;

/// Attempts at a view whose store changes its files while it opens.
const ATTEMPTS: usize = 5;

/// The blob files of a store held open, and a directory naming its table
/// and blob files for RocksDB (`db_paths`).
struct HeldFiles {
    links: tempfile::TempDir,
    blobs: BTreeSet<OsString>,
    _open: Vec<File>,
}

/// The names of the files in `store` whose extension is `extension`.
fn names(store: &Path, extension: &str) -> std::io::Result<BTreeSet<OsString>> {
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(store)? {
        let name = entry?.file_name();
        if Path::new(&name).extension().is_some_and(|e| e == extension) {
            names.insert(name);
        }
    }
    Ok(names)
}

/// Hold the blob files of `store`; `None` where it has none, or where the
/// system has no links to descriptors (`/proc`).
fn hold(store: &Path) -> std::io::Result<Option<HeldFiles>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::symlink;
    let blobs = names(store, "blob")?;
    if blobs.is_empty() || !Path::new("/proc/self/fd").exists() {
        return Ok(None);
    }
    // A descriptor per blob file, beside RocksDB's own.
    let _ = crate::open_files::raise_soft_limit(&crate::open_files::ProcessLimit);
    let store = store.canonicalize()?;
    let links = tempfile::tempdir()?;
    let mut open = Vec::with_capacity(blobs.len());
    for name in &blobs {
        let file = match File::open(store.join(name)) {
            Ok(file) => file,
            // Deleted since it was listed: no later version reads it.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        symlink(
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            links.path().join(name),
        )?;
        open.push(file);
    }
    for name in names(&store, "sst")? {
        symlink(store.join(&name), links.path().join(&name))?;
    }
    Ok(Some(HeldFiles {
        links,
        blobs,
        _open: open,
    }))
}

/// Open the store at `path` with `open`, given the directory to read its
/// files from where that is not `path`, and hold its blob files as long as
/// the view. A blob file the running process added meanwhile may belong to
/// the view unheld, and a table file added meanwhile has no link, so either
/// starts over.
pub(crate) fn open_holding_blob_files(
    path: &Path,
    open: impl Fn(Option<&Path>) -> Result<rocksdb::DB, String>,
) -> Result<quil_forest::CoordinatedDb, String> {
    let mut last = String::new();
    for _ in 0..ATTEMPTS {
        let held = hold(path).map_err(|e| format!("holding its blob files open: {e}"))?;
        let Some(held) = held else {
            let db = open(None)?;
            let added = names(path, "blob").map_err(|e| e.to_string())?;
            if added.is_empty() || !Path::new("/proc/self/fd").exists() {
                return Ok(quil_forest::CoordinatedDb::new(db));
            }
            last = "its first blob files appeared while it opened".into();
            continue;
        };
        match open(Some(held.links.path())) {
            Ok(db) => {
                let now = names(path, "blob").map_err(|e| e.to_string())?;
                if now.is_subset(&held.blobs) {
                    return Ok(quil_forest::CoordinatedDb::holding(db, Box::new(held)));
                }
                last = "it added blob files while it opened".into();
            }
            Err(error) => last = error,
        }
    }
    Err(format!("{last} ({ATTEMPTS} attempts)"))
}
