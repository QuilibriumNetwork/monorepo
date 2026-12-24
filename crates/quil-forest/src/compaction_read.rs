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

/// [`read_compaction_files_at`] the cutoff in force.
#[cfg(test)]
pub(crate) fn read_compaction_files(
    db: &DB,
    family: Option<&rocksdb::ColumnFamily>,
    name: Option<&str>,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
) -> Result<HashSet<String>, String> {
    read_compaction_files_at(db, family, name, start, end, None)
}

/// Read, with checksums and past the block cache, the table files of
/// `family` (named `name`; `None`: not known, so every family's) of `db`
/// that a compaction of `[start, end]` would take, and of the values they
/// keep in blob files those it would move ([`Values`]). The names of the
/// table files read. The compaction will run at the blob age cutoff
/// `cutoff` (`None`: the one in force).
pub(crate) fn read_compaction_files_at(
    db: &DB,
    family: Option<&rocksdb::ColumnFamily>,
    name: Option<&str>,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
    cutoff: Option<f64>,
) -> Result<HashSet<String>, String> {
    let property = |name: &str| super::family_property(db, family, name);
    let range = Span {
        lower: start.map(<[u8]>::to_vec),
        upper: end.map(<[u8]>::to_vec),
    };
    let mut options = name.and_then(|name| family_options(db.path(), name).ok());
    if let (Some(options), Some(cutoff)) = (&mut options, cutoff) {
        options.age_cutoff = cutoff;
    }
    let mut tables = Files {
        dir: db.path(),
        blobs: name.is_none() || property("rocksdb.num-blob-files") != Some(0),
        read: HashMap::new(),
        options,
    };
    let mut restarts = 0;
    loop {
        let files = table_files(db, name)?;
        let base = property("rocksdb.base-level").map(|level| level as usize);
        let walked = if name.is_some() {
            let mut pass = Pass::new(&files, &mut tables);
            pass.run(&range, base).map(|()| pass.levels_taken())
        } else {
            files
                .iter()
                .try_for_each(|f| tables.read(f).map(drop))
                .map(|()| vec![files.iter().collect()])
        };
        let halted = walked.and_then(|levels| {
            if !tables.blobs {
                return Ok(());
            }
            let values = Values {
                files: &files,
                levels: &levels,
                range: &range,
                // Read after the files were listed: an older snapshot still
                // held is in it, a newer one sees every deletion they hold.
                snapshot: match property("rocksdb.oldest-snapshot-sequence") {
                    Some(0) => u64::MAX,
                    held => held.unwrap_or(0),
                },
                options: name.and(tables.options.as_ref()),
                base,
            };
            values.check(&tables, &|| property("rocksdb.num-blob-files"))
        });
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

/// One walk down the levels, taking at least what a compaction of a range
/// takes: a wider view of a level never takes less.
pub(crate) struct Pass<'a, 't, T> {
    files: &'a [TableFile],
    /// The files of each level, by their first key.
    levels: Vec<Vec<usize>>,
    /// The files read.
    taken: HashSet<usize>,
    /// The range tombstones of the files taken.
    tombstones: Vec<Tombstone>,
    tables: &'t mut T,
}

impl<'a, 't, T: Tables> Pass<'a, 't, T> {
    pub(crate) fn new(files: &'a [TableFile], tables: &'t mut T) -> Self {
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
                // RocksDB adds this level's files over that span where they
                // need no more of the next's, else those within it. Which it
                // does hangs on files this view may count and it does not,
                // so take them all.
                let more = self.overlapping(level, &whole);
                self.take(&more)?;
                whole = self.hull(Some(whole), &more).expect("a span given");
                if let Some((outputs, _)) = &above {
                    // It may add the outputs above that reach none, too.
                    whole = whole.join(&self.up_to_neighbours(next, &whole).meet(outputs));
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

    /// The files read, each of level 0 alone, those of another level
    /// together in their order.
    fn levels_taken(&self) -> Vec<Vec<&'a TableFile>> {
        let all = self.files;
        let mut found: Vec<Vec<&'a TableFile>> = Vec::new();
        for (level, files) in self.levels.iter().enumerate() {
            let taken = files.iter().filter(|file| self.taken.contains(*file));
            let taken = taken.map(|file| &all[*file]);
            if level == 0 {
                found.extend(taken.map(|file| vec![file]));
            } else {
                found.push(taken.collect());
            }
        }
        found.retain(|files| !files.is_empty());
        found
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

    /// The files of `level` that overlap `span`; at level 0 also those
    /// overlapping the span these widen it to, at another those that go on
    /// with the last key of one of them. Those taken before count too: the
    /// step above may have left one in place, wider than any it put out.
    fn overlapping(&mut self, level: usize, span: &Span) -> Vec<usize> {
        let files = self.files;
        let Some(left) = self.levels.get(level).cloned() else {
            return Vec::new();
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

/// The values in blob files a compaction of `range` moves to new ones,
/// checked with the entries of the table files it takes.
///
/// RocksDB reads the value of an entry it keeps, where its blob file is
/// among the oldest ([`oldest_files`]); one it drops, or that stays in a
/// younger file, it does not (`GarbageCollectBlobIfNeeded`). At a cutoff of
/// 0 no file is old in any step, so it reads none. Damage in
/// those must not withhold a compaction which never meets it, and they are
/// most of what an eviction's files name. Where the files do not tell
/// whether RocksDB reads a value, it is read here:
/// - a dropped one whose key is outside `range`: what deletes it may be in
///   a file the compaction leaves out. Its cost is its bytes, where its
///   blob file is among the oldest;
/// - every one kept, whatever its file's age, where the compaction may take
///   more than one step ([`Self::one_step`]): a step that empties old files
///   makes younger ones the oldest for the next. The cost is the blob bytes
///   its table files name;
/// - every one, where a step may also part a value from what deletes it
///   ([`Self::whole_steps`]).
///
/// What is written, or a cutoff raised by another thread, between this read
/// and the compaction is not seen.
struct Values<'a> {
    /// The family's table files.
    files: &'a [TableFile],
    /// Those the compaction takes, each inner list in the order of its
    /// keys without overlap; in any order where `options` is not known.
    levels: &'a [Vec<&'a TableFile>],
    range: &'a Span,
    /// What a deletion is no newer than hides what it deletes from every
    /// reader.
    snapshot: u64,
    /// `None`: not known, so nothing counts as dropped or young.
    options: Option<&'a ffi::FamilyOptions>,
    base: Option<usize>,
}

impl Values<'_> {
    /// `live` gives how many blob files the family has.
    fn check(&self, tables: &Files<'_>, live: &dyn Fn() -> Option<u64>) -> Result<(), Halt> {
        let whole = self.whole_steps();
        let mut from = 0;
        loop {
            let to = match self.options {
                // Of any count of blob files a cutoff of 0 takes none.
                Some(options) if !options.collects || options.age_cutoff <= 0.0 => 0,
                Some(options) if self.one_step(whole) => {
                    self.oldest(tables, options.age_cutoff, live)?
                }
                _ => u64::MAX,
            };
            // Blob files written during a long read make more of the others
            // old: go on with those.
            if from > 0 && to <= from {
                return Ok(());
            }
            self.check_files(tables, from..to, whole)?;
            if to == 0 || to == u64::MAX {
                return Ok(());
            }
            from = to;
        }
    }

    /// Whether every step takes all this view does at its levels: RocksDB
    /// cuts the files of a step from a level under 0 short of
    /// `max_compaction_bytes` with those below, counting them a little
    /// differently.
    fn whole_steps(&self) -> bool {
        self.options.is_some_and(|options| {
            let taken = || self.levels.iter().flatten();
            let bytes: u64 = taken().map(|file| file.size).sum();
            (taken().any(|file| file.level == 0) && self.to_last_level(options))
                || bytes.saturating_add(bytes / 4) < options.max_compaction_bytes
        })
    }

    /// Whether the files are at the last level, or there and at one other
    /// level that goes straight to it.
    fn to_last_level(&self, options: &ffi::FamilyOptions) -> bool {
        let last = options.levels.saturating_sub(1) as usize;
        self.levels.iter().flatten().all(|file| {
            file.level == last
                || file.level + 1 == last
                || (file.level == 0 && self.base == Some(last))
        }) && !(self.takes(0) && last > 1 && self.takes(last - 1))
    }

    fn takes(&self, level: usize) -> bool {
        self.levels.iter().flatten().any(|file| file.level == level)
    }

    /// Whether the compaction is one step into the last level. A file
    /// there over `range` which that step leaves gets a second one.
    fn one_step(&self, whole: bool) -> bool {
        let Some(options) = self.options.filter(|_| whole) else {
            return false;
        };
        let last = options.levels.saturating_sub(1) as usize;
        if !self.to_last_level(options) {
            return false;
        }
        let over = |level: &dyn Fn(usize) -> bool| {
            let found = self.files.iter().filter(|file| level(file.level));
            let found = found.filter(|file| file.span.overlaps(self.range));
            found.map(|file| &file.span).collect::<Vec<_>>()
        };
        let above = self.levels.iter().flatten().any(|file| file.level != last);
        if !above {
            return true;
        }
        let inputs = over(&|level| level != last);
        let Some(first) = inputs.first() else {
            return false;
        };
        let hull = inputs
            .iter()
            .fold((*first).clone(), |hull, span| hull.join(span));
        over(&|level| level == last)
            .iter()
            .all(|span| span.overlaps(&hull))
    }

    /// The number the blob files the compaction moves values out of are
    /// below; `u64::MAX`: all.
    fn oldest(
        &self,
        tables: &Files<'_>,
        cutoff: f64,
        live: &dyn Fn() -> Option<u64>,
    ) -> Result<u64, Halt> {
        let Some(file) = self.levels.iter().flatten().next() else {
            return Ok(0);
        };
        let before = live();
        let numbers = tables
            .open(file)
            .and_then(|table| table.blob_files(tables.dir))
            .map_err(|failure| failure.of(file))?;
        Ok(match (before, live()) {
            (Some(before), Some(after)) => oldest_files(numbers, before, after, cutoff),
            _ => u64::MAX,
        })
    }

    /// Check every block of the files, and the values the compaction may
    /// read in the blob files numbered in `among`.
    fn check_files(
        &self,
        tables: &Files<'_>,
        among: std::ops::Range<u64>,
        whole: bool,
    ) -> Result<(), Halt> {
        let mut deleted = Vec::new();
        if whole {
            for file in self.levels.iter().flatten() {
                deleted.extend(tables.deleted(file).map_err(|failure| failure.of(file))?);
            }
            deleted.sort_unstable();
        }
        let mut deleted = deleted.into_iter().peekable();
        let mut over: Vec<Deleted> = Vec::new();
        let mut runs = Vec::new();
        for files in self.levels {
            let mut run = Run::new(tables, files);
            if run.next()? {
                runs.push(run);
            }
        }
        let mut blobs = Blobs::open(tables.dir);
        // The key met last, and the newest entry of it that hides others.
        let mut last: Vec<u8> = Vec::new();
        let mut hidden: Option<u64> = None;
        while let Some(at) = (0..runs.len()).min_by(|a, b| {
            let (a, b): (&Run<'_>, &Run<'_>) = (&runs[*a], &runs[*b]);
            a.key.cmp(&b.key).then(b.entry.seq.cmp(&a.entry.seq))
        }) {
            let run = &mut runs[at];
            if run.key != last {
                last.clone_from(&run.key);
                hidden = None;
                while let Some(next) = deleted.next_if(|next| next.start <= last) {
                    over.push(next);
                }
                over.retain(|deleted| deleted.end > last);
            }
            if run.entry.blob && among.contains(&run.entry.file) {
                let hides = |seq: u64| seq > run.entry.seq && seq <= self.snapshot;
                let dropped = whole
                    && self.holds(&last)
                    && (hidden.is_some_and(hides)
                        || over
                            .iter()
                            .any(|deleted| hides(deleted.seq) && deleted.covers(&last)));
                if !dropped {
                    blobs
                        .check(&run.entry)
                        .map_err(|failure| failure.of(run.file()))?;
                }
            }
            if run.entry.hides && run.entry.seq <= self.snapshot {
                hidden = hidden.max(Some(run.entry.seq));
            }
            if !run.next()? {
                runs.swap_remove(at);
            }
        }
        Ok(())
    }

    fn holds(&self, key: &[u8]) -> bool {
        let above = |lower: &Vec<u8>| lower.as_slice() <= key;
        let under = |upper: &Vec<u8>| key <= upper.as_slice();
        self.range.lower.as_ref().is_none_or(above) && self.range.upper.as_ref().is_none_or(under)
    }
}

/// The number below which a blob file counts as old, of a family's blob
/// files `numbers` on disk, `u64::MAX` where all do. RocksDB takes the
/// first `cutoff` part of those it keeps (`ComputeBlobGarbageCollectionCutoffFileNumber`),
/// `before` and `after` the listing. Those on disk it no longer keeps, or
/// not yet, may be any, so each moves the end by one; so does one more, for
/// a write before the compaction.
pub(crate) fn oldest_files(mut numbers: Vec<u64>, before: u64, after: u64, cutoff: f64) -> u64 {
    numbers.sort_unstable();
    let old = (cutoff * (before.max(after) + 1) as f64) as usize;
    let others = numbers.len().saturating_sub(before.min(after) as usize);
    numbers
        .get(old.saturating_add(others))
        .copied()
        .unwrap_or(u64::MAX)
}

/// Table files without overlap, read as one run of entries.
struct Run<'a> {
    tables: &'a Files<'a>,
    files: &'a [&'a TableFile],
    /// The entries of the first of `files`, once open.
    open: Option<Entries>,
    /// The entry it is at, and its key.
    entry: ffi::Entry,
    key: Vec<u8>,
}

impl<'a> Run<'a> {
    fn new(tables: &'a Files<'a>, files: &'a [&'a TableFile]) -> Self {
        Self {
            tables,
            files,
            open: None,
            entry: ffi::Entry::default(),
            key: Vec::new(),
        }
    }

    fn file(&self) -> &'a TableFile {
        self.files[0]
    }

    /// Go to the next entry; false past the last.
    fn next(&mut self) -> Result<bool, Halt> {
        while let Some(file) = self.files.first() {
            let failed = |failure: Failure| failure.of(file);
            if self.open.is_none() {
                let table = self.tables.open(file).map_err(failed)?;
                self.open = Some(Entries::open(table));
            }
            let entries = self.open.as_mut().expect("opened above");
            if let Some(entry) = entries.next(&mut self.key).map_err(failed)? {
                self.entry = entry;
                return Ok(true);
            }
            self.open = None;
            self.files = &self.files[1..];
        }
        Ok(false)
    }
}

/// The table files on disk ([`Tables`]).
struct Files<'a> {
    dir: &'a Path,
    /// Whether the family keeps values in blob files: its table files are
    /// then checked with those ([`Values`]), not in the walk.
    blobs: bool,
    /// The tombstones of each file read.
    read: HashMap<String, Vec<Tombstone>>,
    /// `None`: not known.
    options: Option<ffi::FamilyOptions>,
}

impl Files<'_> {
    fn open(&self, file: &TableFile) -> Result<Table, Failure> {
        let path = self.dir.join(file.name.trim_start_matches('/'));
        Table::open(&path)
    }

    fn check(&self, file: &TableFile) -> Result<Vec<Tombstone>, Failure> {
        let table = self.open(file)?;
        if !self.blobs {
            table.verify()?;
        }
        let deleted = table.tombstones()?;
        Ok(deleted.into_iter().map(|of| (of.start, of.end)).collect())
    }

    /// The range tombstones of `file` within its own bounds: beyond them
    /// another file, which the compaction may leave out, holds the rest.
    fn deleted(&self, file: &TableFile) -> Result<Vec<Deleted>, Failure> {
        let mut deleted = self.open(file)?.tombstones()?;
        for of in &mut deleted {
            if let Some(lower) = file.span.lower.as_ref().filter(|lower| of.start < **lower) {
                // An entry of the file's first key may be newer in the file
                // before, with the tombstone there.
                of.start = lower.iter().copied().chain([0]).collect();
            }
            if let Some(upper) = file.span.upper.as_ref().filter(|upper| of.end > **upper) {
                of.end.clone_from(upper);
            }
        }
        Ok(deleted)
    }
}

impl Tables for Files<'_> {
    fn read(&mut self, file: &TableFile) -> Result<Vec<Tombstone>, Halt> {
        if let Some(tombstones) = self.read.get(&file.name) {
            return Ok(tombstones.clone());
        }
        let tombstones = self.check(file).map_err(|failure| failure.of(file))?;
        self.read.insert(file.name.clone(), tombstones.clone());
        Ok(tombstones)
    }

    fn holds(&mut self, file: &TableFile, start: &[u8], end: &[u8]) -> bool {
        let held = || {
            let table = self.open(file)?;
            let deleted = table
                .tombstones()?
                .iter()
                .any(|of| of.start.as_slice() <= end && of.end.as_slice() > start);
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
        self.options
            .as_ref()
            .map_or(u64::MAX, |options| options.max_compaction_bytes)
    }
}

/// A range tombstone, `[start, end)`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Deleted {
    start: Vec<u8>,
    end: Vec<u8>,
    seq: u64,
}

impl Deleted {
    fn covers(&self, key: &[u8]) -> bool {
        self.start.as_slice() <= key && key < self.end.as_slice()
    }
}

/// Why a table file, or a blob file it names, could not be read.
struct Failure {
    missing: bool,
    cause: String,
}

impl Failure {
    /// Reading the table file `file` met it.
    fn of(self, file: &TableFile) -> Halt {
        if self.missing {
            Halt::Missing(file.name.clone(), self.cause)
        } else {
            Halt::Unread(self.cause)
        }
    }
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
        seq: u64,
    );
    pub type Number = unsafe extern "C" fn(context: *mut c_void, number: u64);

    #[repr(C)]
    pub struct QuilEntries {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct QuilBlobs {
        _private: [u8; 0],
    }

    /// `QuilEntry`: `key` lives until the next entry is asked for.
    #[repr(C)]
    pub struct Entry {
        pub key: *const c_char,
        pub key_len: usize,
        pub seq: u64,
        pub hides: bool,
        pub blob: bool,
        pub file: u64,
        pub offset: u64,
        pub size: u64,
    }

    impl Default for Entry {
        fn default() -> Self {
            Self {
                key: std::ptr::null(),
                key_len: 0,
                seq: 0,
                hides: false,
                blob: false,
                file: 0,
                offset: 0,
                size: 0,
            }
        }
    }

    /// `QuilFamilyOptions`.
    #[repr(C)]
    #[derive(Default)]
    pub struct FamilyOptions {
        pub max_compaction_bytes: u64,
        pub levels: c_int,
        pub collects: bool,
        pub age_cutoff: f64,
    }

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
        pub fn quil_table_blob_files(
            table: *mut QuilTable,
            dir: *const c_char,
            dir_len: usize,
            each: Number,
            context: *mut c_void,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_entries_open(table: *mut QuilTable, readahead: usize) -> *mut QuilEntries;
        pub fn quil_entries_close(entries: *mut QuilEntries);
        pub fn quil_entries_next(
            entries: *mut QuilEntries,
            entry: *mut Entry,
            more: *mut bool,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_blobs_open(dir: *const c_char, dir_len: usize) -> *mut QuilBlobs;
        pub fn quil_blobs_close(blobs: *mut QuilBlobs);
        pub fn quil_blobs_check(
            blobs: *mut QuilBlobs,
            entry: *const Entry,
            error: *mut *mut c_char,
        ) -> c_int;
        pub fn quil_family_options(
            dir: *const c_char,
            dir_len: usize,
            family: *const c_char,
            family_len: usize,
            options: *mut FamilyOptions,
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

    fn tombstones(&self) -> Result<Vec<Deleted>, Failure> {
        unsafe extern "C" fn each(
            context: *mut c_void,
            start: *const c_char,
            start_len: usize,
            end: *const c_char,
            end_len: usize,
            seq: u64,
        ) {
            // SAFETY: `context` is the vector below, and the two keys live
            // for the call.
            unsafe {
                let found = &mut *context.cast::<Vec<Deleted>>();
                found.push(Deleted {
                    start: std::slice::from_raw_parts(start.cast::<u8>(), start_len).to_vec(),
                    end: std::slice::from_raw_parts(end.cast::<u8>(), end_len).to_vec(),
                    seq,
                });
            }
        }
        let mut found: Vec<Deleted> = Vec::new();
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

    /// The numbers of the blob files in `dir` that may be of this table's
    /// family.
    fn blob_files(&self, dir: &Path) -> Result<Vec<u64>, Failure> {
        unsafe extern "C" fn each(context: *mut c_void, number: u64) {
            // SAFETY: `context` is the vector below.
            unsafe { (*context.cast::<Vec<u64>>()).push(number) }
        }
        let dir = dir.as_os_str().as_encoded_bytes();
        let mut found: Vec<u64> = Vec::new();
        let context = std::ptr::from_mut(&mut found).cast();
        checked(|error| unsafe {
            let (at, len) = (dir.as_ptr().cast(), dir.len());
            ffi::quil_table_blob_files(self.0, at, len, each, context, error)
        })?;
        Ok(found)
    }
}

/// The entries of an open table file, which they close before.
struct Entries {
    entries: *mut ffi::QuilEntries,
    _table: Table,
}

impl Drop for Entries {
    fn drop(&mut self) {
        // SAFETY: opened by `Self::open` and closed only here, before the
        // table.
        unsafe { ffi::quil_entries_close(self.entries) }
    }
}

impl Entries {
    fn open(table: Table) -> Self {
        // SAFETY: as for the calls of `Table`.
        let entries = unsafe { ffi::quil_entries_open(table.0, READAHEAD) };
        Self {
            entries,
            _table: table,
        }
    }

    /// The next entry, its key copied to `key`; `None` past the last.
    fn next(&mut self, key: &mut Vec<u8>) -> Result<Option<ffi::Entry>, Failure> {
        let mut entry = ffi::Entry::default();
        let mut more = false;
        // SAFETY: as for the calls of `Table`.
        checked(|error| unsafe {
            ffi::quil_entries_next(self.entries, &mut entry, &mut more, error)
        })?;
        if !more {
            return Ok(None);
        }
        key.clear();
        // SAFETY: the entry's key lives until the next call.
        key.extend_from_slice(unsafe {
            std::slice::from_raw_parts(entry.key.cast::<u8>(), entry.key_len)
        });
        Ok(Some(entry))
    }
}

/// The blob files of a store.
struct Blobs(*mut ffi::QuilBlobs);

impl Drop for Blobs {
    fn drop(&mut self) {
        // SAFETY: opened by `Self::open` and closed only here.
        unsafe { ffi::quil_blobs_close(self.0) }
    }
}

impl Blobs {
    fn open(dir: &Path) -> Self {
        let dir = dir.as_os_str().as_encoded_bytes();
        // SAFETY: as for the calls of `Table`.
        Self(unsafe { ffi::quil_blobs_open(dir.as_ptr().cast(), dir.len()) })
    }

    /// Read and check the value of `entry`, the one its table file is at.
    fn check(&mut self, entry: &ffi::Entry) -> Result<(), Failure> {
        // SAFETY: as for the calls of `Table`; the entry's key lives, its
        // file having gone no further.
        checked(|error| unsafe { ffi::quil_blobs_check(self.0, entry, error) })
    }
}

/// The options of `family` in the store at `dir`, which RocksDB keeps
/// beside it.
fn family_options(dir: &Path, family: &str) -> Result<ffi::FamilyOptions, Failure> {
    let dir = dir.as_os_str().as_encoded_bytes();
    let mut options = ffi::FamilyOptions::default();
    // SAFETY: as for the calls of `Table`.
    checked(|error| unsafe {
        ffi::quil_family_options(
            dir.as_ptr().cast(),
            dir.len(),
            family.as_ptr().cast(),
            family.len(),
            &mut options,
            error,
        )
    })?;
    Ok(options)
}
