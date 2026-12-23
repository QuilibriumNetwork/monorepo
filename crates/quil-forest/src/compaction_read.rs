//! The read before a range compaction: the table files RocksDB would take,
//! level by level, each checked on its own.
//!
//! An iterator reads every level in its bounds, so one wide file at level 0
//! made it read the whole family for a narrow range. RocksDB (8.10) goes
//! down one level at a time, always for the range asked, and takes at each
//! step the files overlapping it, then the next level's files under those
//! (`DBImpl::CompactRangeInternal`, `CompactionPicker::CompactRange`). The
//! files of a step after the first are partly the outputs of the one before,
//! whose bounds nothing tells beforehand: [`Pass::bounded`] gives the
//! widest they can have.

use std::collections::{HashMap, HashSet};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;

use rocksdb::DB;

/// Readahead within a table file.
const READAHEAD: usize = 2 << 20;

/// How often a pass starts again because a background compaction removed a
/// file it was to read; it keeps what it has read.
const RESTARTS: usize = 16;

/// A range of keys, both ends in it, `None` where unbounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) lower: Option<Vec<u8>>,
    pub(crate) upper: Option<Vec<u8>>,
}

impl Span {
    /// Whether `self` lies wholly before `other`.
    fn before(&self, other: &Self) -> bool {
        matches!((&self.upper, &other.lower), (Some(upper), Some(lower)) if upper < lower)
    }

    fn overlaps(&self, other: &Self) -> bool {
        !self.before(other) && !other.before(self)
    }

    /// The span from the lower of the two lower ends to the upper of the
    /// two upper ends.
    fn join(&self, other: &Self) -> Self {
        Self {
            lower: self.lower.clone().min(other.lower.clone()),
            upper: match (&self.upper, &other.upper) {
                (Some(a), Some(b)) => Some(a.max(b).clone()),
                _ => None,
            },
        }
    }

    /// What both hold; they overlap.
    fn meet(&self, other: &Self) -> Self {
        Self {
            lower: self.lower.clone().max(other.lower.clone()),
            upper: match (&self.upper, &other.upper) {
                (Some(a), Some(b)) => Some(a.min(b).clone()),
                (a, b) => a.clone().or(b.clone()),
            },
        }
    }

    fn holds(&self, other: &Self) -> bool {
        self.join(other) == *self
    }
}

/// One table file of the family.
#[derive(Clone, Debug)]
pub(crate) struct TableFile {
    pub(crate) name: String,
    pub(crate) level: usize,
    pub(crate) size: u64,
    pub(crate) span: Span,
}

/// Why a pass over the files ended early.
#[derive(Debug)]
pub(crate) enum Halt {
    /// This table file, or a blob file it names, is not there.
    Missing(String, String),
    /// A read failed.
    Unread(String),
}

/// What a pass asks of the table files.
pub(crate) trait Tables {
    /// Read and check the file; its range tombstones, `[start, end)`.
    fn read(&mut self, file: &TableFile) -> Result<Vec<Tombstone>, Halt>;
    /// Whether the file has an entry or a tombstone in `[start, end]`;
    /// true where that cannot be told.
    fn holds(&mut self, file: &TableFile, start: &[u8], end: &[u8]) -> bool;
    /// Whether the file's last entry is of `key`, not only the end of a
    /// range tombstone; true where that cannot be told.
    fn ends_at(&mut self, file: &TableFile, key: &[u8]) -> bool;
    /// The family's `max_compaction_bytes`.
    fn max_compaction_bytes(&mut self) -> u64;
}

type Tombstone = (Vec<u8>, Vec<u8>);

/// Read, with checksums and past the block cache, the table files of
/// `family` (named `name`; `None`: not known, so every family's) of `db`
/// that a compaction of `[start, end]` would take, and the values they keep
/// in blob files, where the family has any: the compaction moves those in
/// its oldest blob files. The names of the table files read.
pub(crate) fn read_compaction_files(
    db: &DB,
    family: Option<&rocksdb::ColumnFamily>,
    name: Option<&str>,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
) -> Result<HashSet<String>, String> {
    let property = |name: &str| super::family_property(db, family, name);
    let range = Span {
        lower: start.map(<[u8]>::to_vec),
        upper: end.map(<[u8]>::to_vec),
    };
    let mut tables = Files {
        dir: db.path(),
        family: name,
        blobs: name.is_none() || property("rocksdb.num-blob-files") != Some(0),
        read: HashMap::new(),
        max_compaction_bytes: None,
    };
    let mut restarts = 0;
    loop {
        let files = table_files(db, name)?;
        let base = property("rocksdb.base-level").map(|level| level as usize);
        let halted = if name.is_some() {
            Pass::new(&files, &mut tables).run(&range, base)
        } else {
            files.iter().try_for_each(|f| tables.read(f).map(drop))
        };
        match halted {
            Ok(()) => return Ok(tables.read.into_keys().collect()),
            Err(Halt::Unread(cause)) => return Err(cause),
            Err(Halt::Missing(file, cause)) => {
                // Gone from the store too: a background compaction took it.
                let live = table_files(db, name)?.iter().any(|f| f.name == file);
                if live || restarts == RESTARTS {
                    return Err(cause);
                }
                restarts += 1;
            }
        }
    }
}

/// The table files of the family `name` of `db` (`None`: every one's).
fn table_files(db: &DB, name: Option<&str>) -> Result<Vec<TableFile>, String> {
    let files = db
        .live_files()
        .map_err(|error| format!("listing the table files failed: {}", error.into_string()))?;
    Ok(files
        .into_iter()
        .filter(|file| name.is_none_or(|name| file.column_family_name == name))
        .map(|file| TableFile {
            name: file.name,
            level: usize::try_from(file.level).unwrap_or(0),
            size: file.size as u64,
            span: Span {
                lower: file.start_key,
                upper: file.end_key,
            },
        })
        .collect())
}

/// One walk down the levels, as a compaction of a range takes them.
pub(crate) struct Pass<'a, T> {
    files: &'a [TableFile],
    /// The files of each level, by their first key.
    levels: Vec<Vec<usize>>,
    /// The files a step took: its outputs replace them.
    taken: HashSet<usize>,
    /// The range tombstones of the files taken.
    tombstones: Vec<Tombstone>,
    tables: &'a mut T,
}

impl<'a, T: Tables> Pass<'a, T> {
    pub(crate) fn new(files: &'a [TableFile], tables: &'a mut T) -> Self {
        let depth = files.iter().map(|file| file.level + 1).max().unwrap_or(0);
        let mut levels = vec![Vec::new(); depth];
        for (index, file) in files.iter().enumerate() {
            levels[file.level].push(index);
        }
        for level in &mut levels {
            level.sort_by(|a, b| files[*a].span.lower.cmp(&files[*b].span.lower));
        }
        Self {
            files,
            levels,
            taken: HashSet::new(),
            tombstones: Vec::new(),
            tables,
        }
    }

    /// Read the files a compaction of `range` takes; those of level 0 go
    /// to the level `base` (`None`: not known, so the first with files).
    pub(crate) fn run(&mut self, range: &Span, base: Option<usize>) -> Result<(), Halt> {
        let first = (1..self.levels.len()).find(|level| !self.levels[*level].is_empty());
        let base = base.or(first).unwrap_or(1).max(1);
        // What the step before put out over its whole width, and the part
        // of it whose files this step takes.
        let mut above: Option<(Span, Span)> = None;
        let mut level = 0;
        while level < self.levels.len() {
            let inputs = self.overlapping(level, range);
            if above.is_none() && !self.starts(&inputs, range) {
                level += 1;
                continue;
            }
            let carried = above.as_ref().map(|(_, part)| part.clone());
            let Some(taken) = self.hull(carried, &inputs) else {
                level += 1;
                continue;
            };
            self.take(&inputs)?;
            let next = if level == 0 { base } else { level + 1 };
            let under = self.overlapping(next, &taken);
            let mut whole = self.hull(Some(taken), &under).expect("a span given");
            if !under.is_empty() {
                // RocksDB adds this level's files that need no more of the
                // next's, else those within what it already takes.
                let more = self.overlapping(level, &whole);
                let wider = self.hull(Some(whole.clone()), &more).expect("a span given");
                if self.overlapping(next, &wider).len() == under.len() {
                    self.take(&more)?;
                    whole = wider;
                    if let Some((outputs, _)) = &above {
                        // As it may the outputs above that reach none.
                        whole = whole.join(&self.up_to_neighbours(next, &whole).meet(outputs));
                    }
                } else {
                    let within: Vec<_> = more
                        .into_iter()
                        .filter(|file| whole.holds(&self.files[*file].span))
                        .collect();
                    self.take(&within)?;
                }
            }
            self.take(&under)?;
            let part = self.bounded(&whole, next, range);
            above = Some((whole, part));
            level = next;
        }
        Ok(())
    }

    /// Whether the compaction starts at the level of `inputs`, its files
    /// overlapping `range`: RocksDB passes over a level none of whose files
    /// has a key in a range bounded on both sides.
    fn starts(&mut self, inputs: &[usize], range: &Span) -> bool {
        let (Some(start), Some(end)) = (&range.lower, &range.upper) else {
            return !inputs.is_empty();
        };
        inputs
            .iter()
            .any(|file| self.tables.holds(&self.files[*file], start, end))
    }

    fn take(&mut self, files: &[usize]) -> Result<(), Halt> {
        for file in files {
            if self.taken.insert(*file) {
                let tombstones = self.tables.read(&self.files[*file])?;
                self.tombstones.extend(tombstones);
            }
        }
        Ok(())
    }

    fn hull(&self, span: Option<Span>, files: &[usize]) -> Option<Span> {
        files.iter().fold(span, |hull, file| {
            let span = &self.files[*file].span;
            Some(hull.map_or_else(|| span.clone(), |hull| hull.join(span)))
        })
    }

    /// The files of `level` not yet taken that overlap `span`; at level 0
    /// also those overlapping the span these widen it to, at another those
    /// that go on with the last key of one of them.
    fn overlapping(&mut self, level: usize, span: &Span) -> Vec<usize> {
        let files = self.files;
        let left: Vec<usize> = match self.levels.get(level) {
            Some(level) => level
                .iter()
                .copied()
                .filter(|file| !self.taken.contains(file))
                .collect(),
            None => return Vec::new(),
        };
        if level == 0 {
            let mut span = span.clone();
            loop {
                let found: Vec<_> = left
                    .iter()
                    .copied()
                    .filter(|file| files[*file].span.overlaps(&span))
                    .collect();
                let wider = self.hull(Some(span.clone()), &found).expect("a span given");
                if wider == span {
                    return found;
                }
                span = wider;
            }
        }
        let overlaps = |at: &usize| files[left[*at]].span.overlaps(span);
        let Some(mut from) = (0..left.len()).find(overlaps) else {
            return Vec::new();
        };
        let mut to = (from..left.len())
            .take_while(overlaps)
            .last()
            .unwrap_or(from);
        while from > 0 && self.go_on(left[from - 1], left[from]) {
            from -= 1;
        }
        while to + 1 < left.len() && self.go_on(left[to], left[to + 1]) {
            to += 1;
        }
        left[from..=to].to_vec()
    }

    /// Whether the file `next` starts with the key `file` ends with, both
    /// holding entries of it.
    fn go_on(&mut self, file: usize, next: usize) -> bool {
        let (file, next) = (&self.files[file], &self.files[next]);
        match (&file.span.upper, &next.span.lower) {
            (Some(last), Some(first)) => last == first && self.tables.ends_at(file, last),
            _ => true,
        }
    }

    /// `span` up to the files of `level` before and after it.
    fn up_to_neighbours(&self, level: usize, span: &Span) -> Span {
        let spans = || {
            self.levels
                .get(level)
                .into_iter()
                .flatten()
                .map(|file| &self.files[*file].span)
        };
        Span {
            lower: spans()
                .filter(|file| file.before(span))
                .filter_map(|file| file.upper.clone())
                .max(),
            upper: spans()
                .filter(|file| span.before(file))
                .filter_map(|file| file.lower.clone())
                .min(),
        }
    }

    /// The part of `whole`, the span of a step's outputs at `level`, that
    /// those overlapping `range` can reach. RocksDB ends an output file
    /// before it overlaps more than `max_compaction_bytes` of the next
    /// level's files (`CompactionOutputs::ShouldStopBefore`), and moves none
    /// down unread that does (`Compaction::IsTrivialMove`), so it reaches
    /// that many bytes of them on either side of `range`. A range tombstone
    /// that starts within that reach may take the file to its end.
    fn bounded(&mut self, whole: &Span, level: usize, range: &Span) -> Span {
        let files = self.files;
        let below: Vec<&TableFile> = self
            .levels
            .get(level + 1)
            .into_iter()
            .flatten()
            .map(|file| &files[*file])
            .filter(|file| file.span.overlaps(whole))
            .collect();
        let bytes: u64 = below.iter().map(|file| file.size).sum();
        if below.is_empty() {
            return whole.clone();
        }
        let limit = self.tables.max_compaction_bytes();
        if bytes <= limit {
            return whole.clone();
        }
        // The first file past `limit` bytes of those `files` give.
        let past = |files: &mut dyn Iterator<Item = &&TableFile>| {
            let mut bytes = 0u64;
            for file in files {
                bytes = bytes.saturating_add(file.size);
                if bytes > limit {
                    return Some(file.span.clone());
                }
            }
            None
        };
        // An output ends only before a key or the start of a tombstone, so
        // one over `range` may start that many bytes before a tombstone
        // that covers what lies between.
        let mut near = range.clone();
        for (start, end) in &self.tombstones {
            let covers = Span {
                lower: Some(start.clone()),
                upper: Some(end.clone()),
            };
            if covers.overlaps(range) {
                near = near.join(&covers);
            }
        }
        let lower = past(&mut below.iter().rev().filter(|file| file.span.before(&near)))
            .and_then(|file| file.upper);
        let mut upper =
            past(&mut below.iter().filter(|file| range.before(&file.span))).and_then(|f| f.lower);
        if let Some(reach) = upper.clone() {
            let ends = self.tombstones.iter().filter(|(start, _)| *start <= reach);
            upper = upper.max(ends.map(|(_, end)| end.clone()).max());
        }
        Span { lower, upper }.meet(whole)
    }
}

/// The table files on disk ([`Tables`]).
struct Files<'a> {
    dir: &'a Path,
    family: Option<&'a str>,
    /// Whether the family keeps values in blob files.
    blobs: bool,
    /// The tombstones of each file read.
    read: HashMap<String, Vec<Tombstone>>,
    max_compaction_bytes: Option<u64>,
}

impl Files<'_> {
    fn open(&self, file: &TableFile) -> Result<Table, Failure> {
        let path = self.dir.join(file.name.trim_start_matches('/'));
        Table::open(&path)
    }

    fn check(&self, file: &TableFile) -> Result<Vec<Tombstone>, Failure> {
        let table = self.open(file)?;
        // Either reads every data block once.
        if self.blobs {
            table.read_blobs(self.dir)?;
        } else {
            table.verify()?;
        }
        table.tombstones()
    }
}

impl Tables for Files<'_> {
    fn read(&mut self, file: &TableFile) -> Result<Vec<Tombstone>, Halt> {
        if let Some(tombstones) = self.read.get(&file.name) {
            return Ok(tombstones.clone());
        }
        let tombstones = self.check(file).map_err(|failure| {
            if failure.missing {
                Halt::Missing(file.name.clone(), failure.cause)
            } else {
                Halt::Unread(failure.cause)
            }
        })?;
        self.read.insert(file.name.clone(), tombstones.clone());
        Ok(tombstones)
    }

    fn holds(&mut self, file: &TableFile, start: &[u8], end: &[u8]) -> bool {
        let held = || {
            let table = self.open(file)?;
            let deleted = table
                .tombstones()?
                .iter()
                .any(|(from, to)| from.as_slice() <= end && to.as_slice() > start);
            Ok::<_, Failure>(deleted || table.holds(start, end)?)
        };
        held().unwrap_or(true)
    }

    fn ends_at(&mut self, file: &TableFile, key: &[u8]) -> bool {
        self.open(file)
            .and_then(|table| table.ends_at(key))
            .unwrap_or(true)
    }

    fn max_compaction_bytes(&mut self) -> u64 {
        // Not known: no limit, so the whole width of the step before.
        *self.max_compaction_bytes.get_or_insert_with(|| {
            max_compaction_bytes(self.dir, self.family.unwrap_or_default()).unwrap_or(u64::MAX)
        })
    }
}

/// Why a table file could not be read.
struct Failure {
    missing: bool,
    cause: String,
}

/// `src/table_read.cc`.
mod ffi {
    use super::{c_char, c_int, c_void};

    #[repr(C)]
    pub struct QuilTable {
        _private: [u8; 0],
    }

    pub type Range = unsafe extern "C" fn(
        context: *mut c_void,
        start: *const c_char,
        start_len: usize,
        end: *const c_char,
        end_len: usize,
    );

    extern "C" {
        pub fn quil_table_error_free(error: *mut c_char);
        pub fn quil_table_close(table: *mut QuilTable);
        pub fn quil_table_open(
            path: *const c_char,
            path_len: usize,
            table: *mut *mut QuilTable,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_table_verify(
            table: *mut QuilTable,
            readahead: usize,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_table_tombstones(
            table: *mut QuilTable,
            each: Range,
            context: *mut c_void,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_table_holds(
            table: *mut QuilTable,
            start: *const c_char,
            start_len: usize,
            end: *const c_char,
            end_len: usize,
            holds: *mut bool,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_table_ends_at(
            table: *mut QuilTable,
            key: *const c_char,
            key_len: usize,
            ends: *mut bool,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_table_blobs(
            table: *mut QuilTable,
            dir: *const c_char,
            dir_len: usize,
            readahead: usize,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_max_compaction_bytes(
            dir: *const c_char,
            dir_len: usize,
            family: *const c_char,
            family_len: usize,
            bytes: *mut u64,
            error: *mut *mut c_char,
        ) -> c_int;
    }
}

/// Run `call`, giving it where to put its error.
fn checked(call: impl FnOnce(*mut *mut c_char) -> c_int) -> Result<(), Failure> {
    let mut error: *mut c_char = std::ptr::null_mut();
    let code = call(&mut error);
    let cause = if error.is_null() {
        String::new()
    } else {
        // SAFETY: a non-null `error` is a NUL-terminated string the call
        // allocated and left to its caller, freed once here.
        unsafe {
            let cause = std::ffi::CStr::from_ptr(error)
                .to_string_lossy()
                .into_owned();
            ffi::quil_table_error_free(error);
            cause
        }
    };
    match code {
        0 => Ok(()),
        code => Err(Failure {
            missing: code == 2,
            cause,
        }),
    }
}

/// An open table file.
struct Table(*mut ffi::QuilTable);

impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: opened by `Self::open` and closed only here.
        unsafe { ffi::quil_table_close(self.0) }
    }
}

// SAFETY, for every call below: a `Table` holds an open table, and each
// pointer and length passed come from one live slice or local.
impl Table {
    fn open(path: &Path) -> Result<Self, Failure> {
        let path = path.as_os_str().as_encoded_bytes();
        let mut table = std::ptr::null_mut();
        checked(|error| unsafe {
            ffi::quil_table_open(path.as_ptr().cast(), path.len(), &mut table, error)
        })?;
        Ok(Self(table))
    }

    fn verify(&self) -> Result<(), Failure> {
        checked(|error| unsafe { ffi::quil_table_verify(self.0, READAHEAD, error) })
    }

    fn tombstones(&self) -> Result<Vec<Tombstone>, Failure> {
        unsafe extern "C" fn each(
            context: *mut c_void,
            start: *const c_char,
            start_len: usize,
            end: *const c_char,
            end_len: usize,
        ) {
            // SAFETY: `context` is the vector below, and the two keys live
            // for the call.
            unsafe {
                let found = &mut *context.cast::<Vec<Tombstone>>();
                found.push((
                    std::slice::from_raw_parts(start.cast::<u8>(), start_len).to_vec(),
                    std::slice::from_raw_parts(end.cast::<u8>(), end_len).to_vec(),
                ));
            }
        }
        let mut found: Vec<Tombstone> = Vec::new();
        let context = std::ptr::from_mut(&mut found).cast();
        checked(|error| unsafe { ffi::quil_table_tombstones(self.0, each, context, error) })?;
        Ok(found)
    }

    fn holds(&self, start: &[u8], end: &[u8]) -> Result<bool, Failure> {
        let mut holds = false;
        checked(|error| unsafe {
            ffi::quil_table_holds(
                self.0,
                start.as_ptr().cast(),
                start.len(),
                end.as_ptr().cast(),
                end.len(),
                &mut holds,
                error,
            )
        })?;
        Ok(holds)
    }

    fn ends_at(&self, key: &[u8]) -> Result<bool, Failure> {
        let mut ends = false;
        checked(|error| unsafe {
            ffi::quil_table_ends_at(self.0, key.as_ptr().cast(), key.len(), &mut ends, error)
        })?;
        Ok(ends)
    }

    fn read_blobs(&self, dir: &Path) -> Result<(), Failure> {
        let dir = dir.as_os_str().as_encoded_bytes();
        checked(|error| unsafe {
            ffi::quil_table_blobs(self.0, dir.as_ptr().cast(), dir.len(), READAHEAD, error)
        })
    }
}

/// `max_compaction_bytes` of `family` in the store at `dir`, from the
/// options RocksDB keeps beside it.
fn max_compaction_bytes(dir: &Path, family: &str) -> Result<u64, Failure> {
    let dir = dir.as_os_str().as_encoded_bytes();
    let mut bytes = 0;
    // SAFETY: as for the calls of `Table`.
    checked(|error| unsafe {
        ffi::quil_max_compaction_bytes(
            dir.as_ptr().cast(),
            dir.len(),
            family.as_ptr().cast(),
            family.len(),
            &mut bytes,
            error,
        )
    })?;
    Ok(bytes)
}
