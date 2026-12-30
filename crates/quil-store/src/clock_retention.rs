//! Bounded cleanup of clock records nothing reads any more. Both passes write
//! only through a [`quil_forest::DisjointBatch`] confined to their own key
//! family, so they never invalidate an in-flight atomic execution plan, and
//! both have a dry run that measures what a pass would delete.
use std::time::{Duration, Instant};

use prost::Message;
use quil_forest::storage_health;
use quil_types::error::{QuilError, Result};
use quil_types::proto::global;

use super::RocksClockStore;
use crate::encoding;

/// One pass of [`RocksClockStore::prune_committed_staged_shard_frames`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagedFrameCleanup {
    /// Staged frames examined.
    pub scanned: u64,
    /// Deleted (or, in a dry run, deletable): the canonical copy is identical.
    pub deleted: u64,
    pub deleted_bytes: u64,
    /// Kept: a different frame is canonical at that height.
    pub differing: u64,
    /// Kept: nothing is canonical at that height yet.
    pub uncommitted: u64,
    /// Kept: the key or value does not decode as a staged frame.
    pub malformed: u64,
    /// Resume after this key; `None` once the keyspace is exhausted.
    pub next: Option<Vec<u8>>,
}

/// One pass of [`RocksClockStore::prune_global_candidates`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CandidatePrune {
    /// Highest prunable height: `min(canonical head, executed cursor) - margin`.
    /// `None` when nothing is old enough.
    pub limit: Option<u64>,
    /// Candidate headers examined.
    pub examined: u64,
    /// Candidates deleted (or deletable), header and request bodies.
    pub pruned: u64,
    pub pruned_request_keys: u64,
    pub pruned_bytes: u64,
    /// Kept: no canonical record at that height (a record hole, which the
    /// restart backfill fills from these candidates).
    pub kept_in_holes: u64,
    /// Continue from this height; `None` once the prunable range is done.
    pub next_from: Option<u64>,
}

/// One pass of [`RocksClockStore::prune_global_frame_requests`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestPrune {
    /// Request bodies are kept from this frame on; `None` when the head is
    /// not yet `keep` frames above genesis.
    pub retained_from: Option<u64>,
    /// Frames whose bodies this pass removed (the previous boundary up to
    /// `retained_from`).
    pub frames: u64,
    /// Bytes of bodies below the new boundary when the pass ran, space no
    /// compaction has reclaimed yet: the table files holding nothing else,
    /// or, in a store with blob files, an estimate of the bodies
    /// themselves. `0` when the pass removed nothing.
    pub dead_bytes: u64,
    /// The pass compacted the pruned range itself, because `dead_bytes`
    /// reached [`RocksClockStore::REQUEST_RECLAIM_BYTES`]; otherwise the
    /// space is left to RocksDB's own compaction.
    pub compacted: bool,
    /// `dead_bytes` reached that, but the store is known to be damaged
    /// ([`damage_known`](quil_forest::CoordinatedDb::damage_known)), so the
    /// pass did not compact.
    pub withheld: bool,
    /// Why that compaction, or the collection of mixed blob files a pass
    /// may run after it or alone, failed: the bodies stay removed, and
    /// RocksDB's own compaction frees their space.
    pub compaction_failed: Option<String>,
    /// In a store that strips request bundles
    /// ([`RocksClockStore::strip_global_requests`]), the bytes of bodies it
    /// still holds after the pass, counted as `dead_bytes`; `None` in any
    /// other.
    pub backlog_left: Option<u64>,
    /// Bytes of table files removed whole, holding only bodies below the
    /// boundary ([`RocksClockStore::prune_archived_frame_requests`]).
    pub dropped_bytes: u64,
}

/// A rewrite of the store ([`RocksClockStore::rewrite_store`]) still running
/// after this logs one overrun warning: a request prune interval, so passes
/// wait for it.
const REWRITE_BUDGET: Duration = Duration::from_secs(600);
/// How often a pass that waits for a collection of blob files looks at it.
const COLLECTION_POLL: Duration = Duration::from_millis(100);
/// Looks in a row that find RocksDB without compaction work before the
/// collection counts as over: one may fall between two of its compactions.
const COLLECTION_IDLE_POLLS: u32 = 10;
/// The wait after a failed rewrite, doubled by each failure after it up to
/// [`REWRITE_RETRY_MAX`]: one that fails late has written most of the store.
const REWRITE_RETRY: Duration = Duration::from_secs(3600);
const REWRITE_RETRY_MAX: Duration = Duration::from_secs(24 * 3600);
/// How often a lack of room for the rewrite is logged while it lasts.
const NO_ROOM_REPEAT: Duration = Duration::from_secs(6 * 3600);

/// What holds back the rewrite of the store, until one succeeds or the dead
/// values it is for are gone.
#[derive(Default)]
pub(super) struct RewriteWait {
    /// The rewrites that failed in a row, and when the next may start.
    failures: u32,
    until: Option<Instant>,
    /// When a lack of room was last logged.
    no_room_logged: Option<Instant>,
}

/// What a test has the rewrite's checks see.
#[cfg(test)]
#[derive(Default)]
pub(super) struct RewriteTest {
    /// The filesystem's free bytes, instead of the real ones.
    free_bytes: Option<u64>,
    /// How far ahead of the real time the waits are.
    ahead: Duration,
}

/// The most a rewrite of a store of `files` writes before RocksDB deletes
/// the files it read: every table file and every live value once more. The
/// dead values are counted too, which leaves room for the values of the
/// upper levels, few beside the last's, that it moves once per level.
fn rewrite_bytes(files: quil_forest::FileBytes) -> u64 {
    files.tables.saturating_add(files.live_blobs)
}

fn store(error: impl std::fmt::Display) -> QuilError {
    QuilError::Store(error.to_string())
}

impl RocksClockStore {
    /// Delete staged application-shard frames whose canonical copy is stored
    /// byte for byte. Stores written before the commit dropped its staged copy
    /// hold every committed frame twice. A staged frame with no canonical copy,
    /// or a different one, is kept. At most `max_scan` staged keys are examined,
    /// starting after `after`; pass the returned `next` to continue.
    pub fn prune_committed_staged_shard_frames(
        &self,
        after: Option<&[u8]>,
        max_scan: usize,
        dry_run: bool,
    ) -> Result<StagedFrameCleanup> {
        let prefix = [encoding::CLOCK_FRAME, encoding::CLOCK_SHARD_STAGED];
        let mut result = StagedFrameCleanup::default();
        let mut batch = quil_forest::DisjointBatch::new(encoding::CLOCK_SHARD_STAGED_PREFIXES);
        let mut it = self.db.raw_iterator();
        match after {
            Some(after) => {
                it.seek(after);
                if it.key() == Some(after) {
                    it.next();
                }
            }
            None => it.seek(prefix),
        }
        let mut exhausted = true;
        let mut last: Option<Vec<u8>> = None;
        while let (Some(key), Some(value)) = (it.key(), it.value()) {
            if !key.starts_with(&prefix) {
                break;
            }
            if result.scanned as usize >= max_scan {
                exhausted = false;
                break;
            }
            result.scanned += 1;
            last = Some(key.to_vec());
            let header = global::AppShardFrame::decode(value)
                .ok()
                .and_then(|frame| frame.header);
            let number = key
                .len()
                .checked_sub(8)
                .map(|at| u64::from_be_bytes(key[at..].try_into().unwrap()));
            match header {
                Some(header)
                    if Some(header.frame_number) == number && !header.address.is_empty() =>
                {
                    let canonical =
                        encoding::clock_shard_frame_key(&header.address, header.frame_number);
                    match self.db.get(&canonical).map_err(store)? {
                        Some(stored) if stored.as_slice() == value => {
                            result.deleted += 1;
                            result.deleted_bytes += (key.len() + value.len()) as u64;
                            batch.delete(key).map_err(store)?;
                        }
                        Some(_) => result.differing += 1,
                        None => result.uncommitted += 1,
                    }
                }
                _ => result.malformed += 1,
            }
            it.next();
        }
        it.status().map_err(store)?;
        result.next = if exhausted {
            None
        } else {
            last.or_else(|| after.map(<[u8]>::to_vec))
        };
        drop(it);
        if !dry_run && !batch.is_empty() {
            self.db
                .write_disjoint(batch, &rocksdb::WriteOptions::default())
                .map_err(store)?;
        }
        Ok(result)
    }

    /// Delete GLOBAL candidates (header and request bodies) at heights that
    /// are `margin` or more below both the canonical head and the executed
    /// cursor and that hold a canonical record. Candidates carry consensus
    /// bodies until finalization; below the executed cursor they are read only
    /// to fill a record hole (restart backfill, a kick's previous-frame
    /// fallback), so a height with no canonical record keeps them. Examines at
    /// most `max_candidates` headers from height `from`; pass the returned
    /// `next_from` to continue.
    pub fn prune_global_candidates(
        &self,
        margin: u64,
        from: u64,
        max_candidates: usize,
        dry_run: bool,
    ) -> Result<CandidatePrune> {
        let mut result = CandidatePrune::default();
        let head = self.get_latest_frame_number();
        let cursor = self.get_global_materialized_cursor();
        let Some(limit) = head
            .zip(cursor)
            .map(|(h, c)| h.min(c))
            .and_then(|top| top.checked_sub(margin))
        else {
            return Ok(result);
        };
        result.limit = Some(limit);
        let prefix = [
            encoding::CLOCK_FRAME,
            encoding::CLOCK_GLOBAL_FRAME_CANDIDATE,
        ];
        let mut batch = quil_forest::DisjointBatch::new(encoding::GLOBAL_CANDIDATE_PREFIXES);
        let mut it = self.db.raw_iterator();
        it.seek(encoding::clock_global_frame_candidate_key(from, &[]));
        while let (Some(key), Some(value)) = (it.key(), it.value()) {
            if !key.starts_with(&prefix) || key.len() != 42 {
                break;
            }
            let number = u64::from_be_bytes(key[2..10].try_into().unwrap());
            if number > limit {
                break;
            }
            if result.examined as usize >= max_candidates {
                result.next_from = Some(number);
                break;
            }
            result.examined += 1;
            if self
                .db
                .get(encoding::clock_global_frame_key(number))
                .map_err(store)?
                .is_none()
            {
                result.kept_in_holes += 1;
                it.next();
                continue;
            }
            let selector = &key[10..];
            let start = encoding::clock_global_frame_request_candidate_key(selector, number, 0);
            let mut end = start[..start.len() - 2].to_vec();
            end.extend_from_slice(&[0xff; 3]);
            let mut requests = self.db.raw_iterator();
            requests.seek(&start);
            while let (Some(request), Some(body)) = (requests.key(), requests.value()) {
                if request >= end.as_slice() {
                    break;
                }
                result.pruned_request_keys += 1;
                result.pruned_bytes += (request.len() + body.len()) as u64;
                requests.next();
            }
            requests.status().map_err(store)?;
            result.pruned += 1;
            result.pruned_bytes += (key.len() + value.len()) as u64;
            batch.delete(key).map_err(store)?;
            batch.delete_range(&start, &end).map_err(store)?;
            it.next();
        }
        it.status().map_err(store)?;
        drop(it);
        if !dry_run && !batch.is_empty() {
            self.db
                .write_disjoint(batch, &rocksdb::WriteOptions::default())
                .map_err(store)?;
        }
        Ok(result)
    }
}

impl RocksClockStore {
    /// Dead bytes below the request boundary at which a prune pass compacts
    /// the range itself. Below it the range deletion is left to RocksDB,
    /// which ranks files by the bytes their range deletions cover: over a
    /// simulated day of a regular node's store, its bodies in table files,
    /// that alone kept them under 540 MB. A compaction every pass rewrote
    /// every table file overlapping the range, L0 included, about 480 MB per
    /// pass there. Twice that peak, so only a store RocksDB leaves alone (a
    /// quiet one, or one holding a backlog of bodies) is compacted.
    pub const REQUEST_RECLAIM_BYTES: u64 = 1 << 30;

    /// Frames whose dead bodies a pass over a store with blob files reads
    /// to estimate them all ([`Self::dead_body_bytes`]).
    const DEAD_BODY_SAMPLES: u64 = 16;

    /// The lowest global frame whose request bodies are kept, or `None` when
    /// every stored frame keeps them. An error where that does not read:
    /// taken for `None`, headers passed for whole frames.
    pub fn global_requests_boundary(&self) -> Result<Option<u64>> {
        self.read_u64_index(&encoding::clock_global_requests_retained_index())
    }

    /// [`Self::global_requests_boundary`] to show, with one that does not
    /// read as `None`; nothing may be decided by it.
    pub fn global_requests_retained_from(&self) -> Option<u64> {
        self.global_requests_boundary().ok().flatten()
    }

    /// [`Self::global_requests_boundary`] for a caller that writes it next: a
    /// damaged one, which no later pass would read, counts as none.
    pub(super) fn requests_boundary_to_write(&self) -> Result<Option<u64>> {
        self.read_u64_index_to_write(&encoding::clock_global_requests_retained_index())
    }

    /// Whether this store holds the frame at `number` whole: a stored request
    /// row, or a header that commits to no requests. Before committee
    /// sessions govern such a header does not tell a frame without requests
    /// from one whose bodies were pruned, so below the boundary only a row
    /// counts, as at every height where the boundary is damaged on disk. The
    /// frame cache is not asked.
    pub fn holds_global_frame_whole(&self, number: u64) -> Result<bool> {
        let kept_from = match self.global_requests_boundary() {
            Ok(from) => from.unwrap_or(0),
            Err(error) if self.db.read_damage(&error.to_string()) => u64::MAX,
            Err(error) => return Err(error),
        };
        self.frame_whole_under(number, kept_from)
    }

    /// [`Self::holds_global_frame_whole`] under the boundary `kept_from`.
    fn frame_whole_under(&self, number: u64, kept_from: u64) -> Result<bool> {
        let record = self.db.get(encoding::clock_global_frame_key(number));
        let Some(record) = record.map_err(store)? else {
            return Ok(false);
        };
        let Ok(header) = global::GlobalFrameHeader::decode(record.as_slice()) else {
            return Ok(false);
        };
        let row = encoding::clock_global_frame_request_key(number, 0);
        if self.db.get(row).map_err(store)?.is_some() {
            return Ok(true);
        }
        Ok(header.requests_root.iter().all(|&byte| byte == 0)
            && (number >= kept_from || quil_types::consensus::committee_handoff_active(number)))
    }

    /// Lower the request-retention boundary past the frames right below it
    /// that this store holds whole again: an archive that was a regular node
    /// fetches the frames it held by their headers, and may then serve them.
    /// The first frame not held whole ends the run, so none below the new
    /// boundary is offered. Looks at up to `max_frames` frames, without the
    /// writer lock. Returns the new boundary; `None` when it stays.
    pub fn lower_requests_boundary(&self, max_frames: u64) -> Result<Option<u64>> {
        let key = encoding::clock_global_requests_retained_index();
        if self.strips_global_requests() {
            return Ok(None);
        }
        let Some(from) = self.read_u64_index(&key)? else {
            return Ok(None);
        };
        let mut lowered = from;
        while lowered > from.saturating_sub(max_frames)
            && self.frame_whole_under(lowered - 1, from)?
        {
            lowered -= 1;
        }
        if lowered == from {
            return Ok(None);
        }
        let _writes = self.global_memory.lock_writes("GLOBAL request boundary");
        // Moved since: what was read under the old one no longer counts.
        if self.read_u64_index(&key)? != Some(from) {
            return Ok(None);
        }
        let mut batch = quil_forest::DisjointBatch::new(encoding::GLOBAL_REQUEST_PREFIXES);
        batch.put(&key, lowered.to_be_bytes()).map_err(store)?;
        self.db
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(store)?;
        Ok(Some(lowered))
    }

    /// Delete the request bodies of global frames more than `keep` frames
    /// below the head, keeping every header. The boundary is recorded in the
    /// same write, and readers that would hand a frame to someone else refuse
    /// frames below it (see [`Self::global_requests_retained_from`]). The
    /// range below the boundary is deleted whole each pass, so bodies an old
    /// backfill wrote back are removed too. Only a node that neither executes
    /// GLOBAL frames nor serves history may call this.
    ///
    /// The pass does not compact: RocksDB's own compaction drops the bodies.
    /// Once the pruned bodies reach [`Self::REQUEST_RECLAIM_BYTES`], the pass
    /// compacts the range, so they stay below that plus one pass's bodies.
    ///
    /// A store that strips request bundles
    /// ([`Self::strip_global_requests`]) moves the boundary itself as it
    /// stores each frame. There the passes only clear the bodies written
    /// before: all below the boundary go, at once and compacted, and with
    /// none left a pass writes nothing.
    pub fn prune_global_frame_requests(&self, keep: u64) -> Result<RequestPrune> {
        self.prune_global_frame_requests_reclaiming_at(keep, Self::REQUEST_RECLAIM_BYTES, false)
    }

    /// [`Self::prune_global_frame_requests`] for an archive whose operator
    /// chose to keep only the last `keep` frames' bodies: the table files
    /// holding nothing but bodies below the boundary are removed whole, so a
    /// store holding years of them frees their space without rewriting
    /// them, and needs no room to. Another archive must keep the history.
    pub fn prune_archived_frame_requests(&self, keep: u64) -> Result<RequestPrune> {
        self.prune_global_frame_requests_reclaiming_at(keep, Self::REQUEST_RECLAIM_BYTES, true)
    }

    /// What [`Self::prune_archived_frame_requests`] would do now, writing
    /// nothing: the boundary it would set, the frames below it that still
    /// keep their bodies, and the bytes of the table files it would remove.
    pub fn estimate_archived_frame_requests(&self, keep: u64) -> Result<RequestPrune> {
        let Some(limit) = self
            .get_latest_frame_number()
            .and_then(|head| head.checked_sub(keep))
        else {
            return Ok(RequestPrune::default());
        };
        let recorded = self.requests_boundary_to_write()?;
        let previous = recorded.unwrap_or(0);
        if limit <= previous {
            return Ok(RequestPrune {
                retained_from: recorded,
                ..RequestPrune::default()
            });
        }
        let start = encoding::clock_global_frame_request_key(0, 0);
        let end = encoding::clock_global_frame_request_key(limit, 0);
        Ok(RequestPrune {
            retained_from: Some(limit),
            frames: limit - previous,
            dead_bytes: self.dead_request_bytes(&start, &end)?,
            ..RequestPrune::default()
        })
    }

    fn prune_global_frame_requests_reclaiming_at(
        &self,
        keep: u64,
        reclaim_at: u64,
        drop_files: bool,
    ) -> Result<RequestPrune> {
        if self.strips_global_requests() {
            return self.clear_stripped_requests(keep, reclaim_at);
        }
        let Some(limit) = self
            .get_latest_frame_number()
            .and_then(|head| head.checked_sub(keep))
        else {
            return Ok(RequestPrune::default());
        };
        // Read under the lock: a frame writer may move the boundary too, and
        // this write must never lower it.
        let writes = self.global_memory.writes.lock().unwrap();
        let recorded = self.requests_boundary_to_write()?;
        let previous = recorded.unwrap_or(0);
        if limit <= previous {
            return Ok(RequestPrune {
                retained_from: recorded,
                ..RequestPrune::default()
            });
        }
        let mut batch = quil_forest::DisjointBatch::new(encoding::GLOBAL_REQUEST_PREFIXES);
        let start = encoding::clock_global_frame_request_key(0, 0);
        let end = encoding::clock_global_frame_request_key(limit, 0);
        batch.delete_range(&start, &end).map_err(store)?;
        batch
            .put(
                encoding::clock_global_requests_retained_index(),
                limit.to_be_bytes(),
            )
            .map_err(store)?;
        self.db
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(store)?;
        let mut cache = self.global_memory.cache.write().unwrap();
        cache.generation = cache.generation.wrapping_add(1);
        cache.frames.retain(|n, _| *n >= limit);
        cache.bytes = cache.frames.values().map(|(_, size)| *size).sum();
        drop(cache);
        // Writers may go on while the range compacts: no key at or above
        // `limit` is in it, and a body written back below it goes next pass.
        drop(writes);
        let mut dropped = 0u64;
        if drop_files && !self.db.damage_known() {
            dropped = self.dead_request_bytes(&start, &end)?;
            // RocksDB's range includes its end: stop at the last key below
            // the boundary's first, so a file reaching a kept body stays.
            let mut last = end.clone();
            for byte in last.iter_mut().rev() {
                let (lower, borrow) = byte.overflowing_sub(1);
                *byte = lower;
                if !borrow {
                    break;
                }
            }
            self.db.delete_file_in_range(&start, &last).map_err(store)?;
            // A removed file may have held the range deletion that hid older
            // bodies in a file reaching past the boundary: delete it again.
            let mut again = quil_forest::DisjointBatch::new(encoding::GLOBAL_REQUEST_PREFIXES);
            again.delete_range(&start, &end).map_err(store)?;
            self.db
                .write_disjoint(again, &rocksdb::WriteOptions::default())
                .map_err(store)?;
        }
        let dead_bytes = self.dead_request_bytes(&start, &end)?;
        let due = dead_bytes >= reclaim_at;
        let withheld = due && self.db.damage_known();
        // The deletion has committed: a failure from here on keeps its counts.
        let compaction_failed = self
            .reclaim_request_bodies(&start, &end, due && !withheld)
            .err()
            .map(|error| error.to_string());
        let compacted = due && !withheld && compaction_failed.is_none();
        Ok(RequestPrune {
            retained_from: Some(limit),
            frames: limit - previous,
            dead_bytes,
            compacted,
            withheld,
            compaction_failed,
            backlog_left: None,
            dropped_bytes: dropped.saturating_sub(dead_bytes),
        })
    }

    /// The prune pass of a store that strips request bundles: delete the
    /// bodies below the boundary, or below `keep` frames under the head
    /// where that is higher (no frame was stored since the store began to
    /// strip), and reclaim their space. What is due is read off the bytes
    /// still held, not off the rows still visible: a pass stopped between
    /// its deletion and the end of its compaction leaves no row and all the
    /// bytes. Frames whole in the cache stay there, the only place that has
    /// their bodies.
    fn clear_stripped_requests(&self, keep: u64, reclaim_at: u64) -> Result<RequestPrune> {
        let old_enough = self
            .get_latest_frame_number()
            .and_then(|head| head.checked_sub(keep));
        let writes = self.global_memory.writes.lock().unwrap();
        let boundary = encoding::clock_global_requests_retained_index();
        let recorded = self.read_u64_index(&boundary)?;
        let Some(limit) = recorded.max(old_enough) else {
            return Ok(RequestPrune {
                backlog_left: Some(self.stripped_request_backlog()?),
                ..RequestPrune::default()
            });
        };
        let start = encoding::clock_global_frame_request_key(0, 0);
        let end = encoding::clock_global_frame_request_key(limit, 0);
        let first_row = {
            let mut options = rocksdb::ReadOptions::default();
            options.fill_cache(false);
            options.set_iterate_upper_bound(end.clone());
            let mut rows = self.db.raw_iterator_opt(options);
            rows.seek(&start);
            rows.status().map_err(store)?;
            let height = rows.key().and_then(|key| key.get(2..10)?.try_into().ok());
            height.map(u64::from_be_bytes)
        };
        let mut batch = quil_forest::DisjointBatch::new(encoding::GLOBAL_REQUEST_PREFIXES);
        if first_row.is_some() {
            batch.delete_range(&start, &end).map_err(store)?;
        }
        if recorded != Some(limit) {
            batch.put(&boundary, limit.to_be_bytes()).map_err(store)?;
        }
        if !batch.is_empty() {
            self.db
                .write_disjoint(batch, &rocksdb::WriteOptions::default())
                .map_err(store)?;
        }
        drop(writes);
        let mut pass = RequestPrune {
            retained_from: Some(limit),
            frames: first_row.map_or(0, |first| limit.saturating_sub(first)),
            dead_bytes: self.dead_request_bytes(&start, &end)?,
            ..RequestPrune::default()
        };
        let reclaimed = &self.global_memory.backlog_reclaimed;
        let first_pass = !reclaimed.load(std::sync::atomic::Ordering::Relaxed);
        let due = first_row.is_some()
            || pass.dead_bytes >= reclaim_at
            || (first_pass && pass.dead_bytes > 0);
        let collecting = self
            .global_memory
            .blob_garbage_collecting
            .lock()
            .unwrap()
            .is_some();
        pass.withheld = due && self.db.damage_known();
        if due || first_pass || collecting {
            // The deletion has committed: a failure from here on keeps its
            // counts, and the bytes still held bring the next pass back.
            pass.compaction_failed = self
                .reclaim_request_bodies(&start, &end, due && !pass.withheld)
                .err()
                .map(|error| error.to_string());
            pass.compacted = due && !pass.withheld && pass.compaction_failed.is_none();
            if !pass.withheld && pass.compaction_failed.is_none() {
                reclaimed.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        pass.backlog_left = Some(if pass.compacted {
            self.dead_request_bytes(&start, &end)?
        } else {
            pass.dead_bytes
        });
        Ok(pass)
    }

    /// About how many bytes of request bodies this store holds, deleted ones
    /// no compaction has dropped included: what a store that strips request
    /// bundles has still to clear.
    pub fn stripped_request_backlog(&self) -> Result<u64> {
        let above = self
            .get_latest_frame_number()
            .map_or(0, |head| head.saturating_add(1));
        self.dead_request_bytes(
            &encoding::clock_global_frame_request_key(0, 0),
            &encoding::clock_global_frame_request_key(above, 0),
        )
    }

    /// Compact the deleted range `[start, end)` of request bodies where
    /// `compact`, then collect the store's mixed blob files, unless it is
    /// known to be damaged.
    fn reclaim_request_bodies(&self, start: &[u8], end: &[u8], compact: bool) -> Result<()> {
        let collecting = *self.global_memory.blob_garbage_collecting.lock().unwrap();
        if collecting.is_some() {
            // Or the compaction below moves the live bodies too.
            self.set_blob_gc_age_cutoff(crate::rocksdb_store::MASTER_BLOB_GC_AGE_CUTOFF)?;
        }
        if compact {
            // Bottommost files too: there the bodies usually sit. Dropping
            // their keys lets RocksDB delete a blob file of dead bodies
            // alone.
            let mut options = rocksdb::CompactOptions::default();
            options.set_bottommost_level_compaction(
                rocksdb::BottommostLevelCompaction::ForceOptimized,
            );
            self.db
                .compact_range_opt(Some(start), Some(end), &options)
                .map_err(store)?;
        }
        if self.db.damage_known() {
            return Ok(());
        }
        let collection = self.collect_mixed_blob_files();
        if !self.strips_global_requests() || matches!(collection, Ok(false)) {
            return collection.map(|_| ());
        }
        // No later pass of a store that strips request bundles has bodies to
        // delete: this one sees the collection through and puts the cutoff
        // back, whatever ends it.
        let seen_through = collection.and_then(|_| self.await_blob_collection());
        let restored = self.set_blob_gc_age_cutoff(crate::rocksdb_store::MASTER_BLOB_GC_AGE_CUTOFF);
        seen_through.and(restored)
    }

    /// Wait for the collection [`Self::collect_mixed_blob_files`] had RocksDB
    /// start: until the dead values take less than a quarter of the blob
    /// bytes, RocksDB has no compaction left to do, or [`REWRITE_BUDGET`] is
    /// over. What is left then is the next pass's to judge.
    fn await_blob_collection(&self) -> Result<()> {
        let property = |name: &str| {
            let value = self.db.property_int_value(name).map_err(store)?;
            Ok::<u64, QuilError>(value.unwrap_or(0))
        };
        let started = Instant::now();
        let mut idle = 0;
        while idle < COLLECTION_IDLE_POLLS && started.elapsed() < REWRITE_BUDGET {
            let total = property("rocksdb.live-blob-file-size")?;
            let garbage = property("rocksdb.live-blob-file-garbage-size")?;
            if garbage.saturating_mul(4) < total || total == 0 {
                let mut collecting = self.global_memory.blob_garbage_collecting.lock().unwrap();
                *collecting = None;
                *self.global_memory.rewrite_wait.lock().unwrap() = RewriteWait::default();
                tracing::info!(
                    blob_mib = total >> 20,
                    garbage_mib = garbage >> 20,
                    secs = started.elapsed().as_secs(),
                    "collected the dead values in the store's blob files"
                );
                return Ok(());
            }
            let busy = property("rocksdb.num-running-compactions")? > 0
                || property("rocksdb.compaction-pending")? > 0;
            idle = if busy { 0 } else { idle + 1 };
            std::thread::sleep(COLLECTION_POLL);
        }
        Ok(())
    }

    /// Free the blob files that hold a live value beside dead ones, once the
    /// dead take a quarter of the store's blob bytes. Below that nothing
    /// moves: a file of dead bodies alone is deleted whole, and the few
    /// mixed ones mostly become such files as the rest of their bodies die.
    ///
    /// At a quarter the pass raises RocksDB's age cutoff, and RocksDB moves
    /// the live values out of the oldest files up to it, on its own threads.
    /// It starts only if the cutoff covers every file from the oldest to the
    /// next that a table file starts from, as one old value keeps all the
    /// dead files behind it. Bodies die in age order, so the dead sit in the
    /// oldest files: a cutoff at their share of the bytes, and a tenth over,
    /// covers them and few of the retained bodies. The next pass lowers it
    /// before its own compaction, and raises it again only while the dead
    /// still take a quarter.
    ///
    /// RocksDB does not start either while the oldest files are mostly live,
    /// whatever the later ones hold. So when a pass finds the dead bytes not
    /// down by a quarter since the last, it rewrites the store itself: every
    /// live value, at most three bytes per byte freed, and every table file.
    /// The dead bytes in blob files thus stay under a quarter of them, a
    /// third of the live ones, but for what dies while a collection runs, or
    /// while the disk has no room for a rewrite or a failed one waits
    /// ([`Self::rewrite_may_start`]).
    ///
    /// Returns whether it raised the cutoff.
    fn collect_mixed_blob_files(&self) -> Result<bool> {
        let property = |name: &str| {
            let value = self.db.property_int_value(name).map_err(store)?;
            Ok::<u64, QuilError>(value.unwrap_or(0))
        };
        let total = property("rocksdb.live-blob-file-size")?;
        let garbage = property("rocksdb.live-blob-file-garbage-size")?;
        let (blob_mib, garbage_mib) = (total >> 20, garbage >> 20);
        let mut collecting = self.global_memory.blob_garbage_collecting.lock().unwrap();
        if total == 0 || garbage.saturating_mul(4) < total {
            *self.global_memory.rewrite_wait.lock().unwrap() = RewriteWait::default();
            if collecting.take().is_some() {
                tracing::info!(
                    blob_mib,
                    garbage_mib,
                    "collected the dead values in the store's blob files"
                );
            }
            return Ok(false);
        }
        // Noted before the cutoff rises: a pass after an error lowers it.
        let last = collecting.replace(garbage);
        if last.is_none_or(|last| garbage <= last - last / 4) {
            let cutoff = (garbage as f64 / total as f64 + 0.1).min(1.0);
            tracing::info!(
                blob_mib,
                garbage_mib,
                cutoff,
                "collecting the dead values in the store's blob files: their live values move"
            );
            return self.set_blob_gc_age_cutoff(cutoff).map(|()| true);
        }
        if !self.rewrite_may_start(garbage_mib) {
            return Ok(false);
        }
        tracing::info!(
            blob_mib,
            garbage_mib,
            budget_s = REWRITE_BUDGET.as_secs(),
            "rewriting the store to free the dead values in its blob files: \
             RocksDB's own collection does not reach them"
        );
        let started = Instant::now();
        if let Err(error) = self.rewrite_store(garbage_mib) {
            // A damaged store is not compacted again before a restart.
            if !self.db.damage_known() {
                self.put_off_rewrite(garbage_mib, started.elapsed(), &error);
            }
            return Err(error);
        }
        *self.global_memory.rewrite_wait.lock().unwrap() = RewriteWait::default();
        *collecting = None;
        tracing::info!(
            blob_mib = property("rocksdb.live-blob-file-size")? >> 20,
            garbage_mib = property("rocksdb.live-blob-file-garbage-size")? >> 20,
            secs = started.elapsed().as_secs(),
            "rewrote the store to free the dead values in its blob files"
        );
        Ok(false)
    }

    /// Whether the rewrite may start: no failed one is waiting, and the
    /// filesystem has room for what it writes ([`rewrite_bytes`]) above the
    /// free space at which the stores stop writing. The room is checked at
    /// each pass and its lack logged every [`NO_ROOM_REPEAT`].
    fn rewrite_may_start(&self, garbage_mib: u64) -> bool {
        let now = self.rewrite_now();
        let mut wait = self.global_memory.rewrite_wait.lock().unwrap();
        if wait.until.is_some_and(|until| now < until) {
            return false;
        }
        let needed = self
            .db
            .file_bytes()
            .map(|files| rewrite_bytes(files).saturating_add(storage_health::FLOOR_FREE_BYTES));
        let free = self.store_free_bytes();
        if needed
            .zip(free)
            .is_some_and(|(needed, free)| free >= needed)
        {
            wait.no_room_logged = None;
            return true;
        }
        let repeats = |at| now.saturating_duration_since(at) >= NO_ROOM_REPEAT;
        if wait.no_room_logged.is_none_or(repeats) {
            wait.no_room_logged = Some(now);
            tracing::warn!(
                needed_mib = needed.map(|bytes| bytes >> 20),
                free_mib = free.map(|bytes| bytes >> 20),
                garbage_mib,
                scope = "this node",
                action = "free disk space up to needed_mib; each request prune checks again and \
                          then starts it",
                "no room to rewrite the store, so the dead values in its blob files keep their \
                 disk space: a rewrite writes the live ones and the table files before the old \
                 files go"
            );
        }
        false
    }

    fn store_free_bytes(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(free) = self.global_memory.rewrite_test.lock().unwrap().free_bytes {
            return Some(free);
        }
        storage_health::fs_usage(self.db.path()).map(|usage| usage.free_bytes)
    }

    /// The time [`RewriteWait`] goes by.
    fn rewrite_now(&self) -> Instant {
        let now = Instant::now();
        #[cfg(test)]
        let now = now + self.global_memory.rewrite_test.lock().unwrap().ahead;
        now
    }

    /// Have the next rewrite wait after one that failed on `error`.
    fn put_off_rewrite(&self, garbage_mib: u64, ran: Duration, error: &QuilError) {
        let mut wait = self.global_memory.rewrite_wait.lock().unwrap();
        let retry = REWRITE_RETRY
            .saturating_mul(1 << wait.failures.min(16))
            .min(REWRITE_RETRY_MAX);
        wait.failures = wait.failures.saturating_add(1);
        wait.until = Some(self.rewrite_now() + retry);
        tracing::warn!(
            error = %storage_health::redact_paths(&error.to_string()),
            failures = wait.failures,
            retry_in_secs = retry.as_secs(),
            garbage_mib,
            secs = ran.as_secs(),
            scope = "this node",
            action = "check this node's disk; request pruning goes on, and the first pass after \
                      retry_in_secs tries again",
            "rewriting the store failed, so the dead values in its blob files keep their disk \
             space"
        );
    }

    /// Compact the whole store, every live value in its blob files moved.
    fn rewrite_store(&self, garbage_mib: u64) -> Result<()> {
        let mut options = rocksdb::CompactOptions::default();
        // RocksDB's own compactions go on beside it, or writes would stall.
        options.set_exclusive_manual_compaction(false);
        options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::ForceOptimized);
        let overrun = || {
            tracing::warn!(
                garbage_mib,
                budget_s = REWRITE_BUDGET.as_secs(),
                scope = "this node",
                action = "check this node's disk load; it keeps running and logs its end",
                "rewriting the store is running past its budget: the next request prune waits \
                 for it"
            );
        };
        let own = crate::rocksdb_store::MASTER_BLOB_GC_AGE_CUTOFF;
        crate::overrun::watched("store-rewrite-watch", REWRITE_BUDGET, overrun, || {
            self.db
                .compact_moving_blob_values(&options, own)
                .map_err(store)
        })
    }

    /// Have compactions move the live values out of this share of the blob
    /// files, the oldest.
    fn set_blob_gc_age_cutoff(&self, cutoff: f64) -> Result<()> {
        self.db
            .set_options(&[("blob_garbage_collection_age_cutoff", &cutoff.to_string())])
            .map_err(|error| {
                store(format!(
                    "setting blob_garbage_collection_age_cutoff to {cutoff} failed: {error}"
                ))
            })
    }

    /// Bytes no compaction has reclaimed yet in `[start, end)`, the deleted
    /// request range: the table files lying wholly in it, with no visible
    /// key left (one ending exactly at `end` may hold the first retained
    /// body, so it is not counted), or, if more, the bodies
    /// ([`Self::dead_body_bytes`]) where the store has blob files, whose
    /// table files hold only their keys.
    fn dead_request_bytes(&self, start: &[u8], end: &[u8]) -> Result<u64> {
        let tables: u64 = self
            .db
            .live_files()
            .map_err(store)?
            .iter()
            .filter(|f| match (f.start_key.as_deref(), f.end_key.as_deref()) {
                (Some(first), Some(last)) => first >= start && last < end,
                _ => false,
            })
            .map(|f| f.size as u64)
            .sum();
        let blobs = self
            .db
            .property_int_value("rocksdb.live-blob-file-size")
            .map_err(store)?
            .unwrap_or(0);
        if blobs == 0 {
            return Ok(tables);
        }
        Ok(tables.max(self.dead_body_bytes(start, end)?))
    }

    /// About how many bytes the deleted bodies in `[start, end)` hold whose
    /// keys no compaction has dropped yet, uncompressed. RocksDB tells
    /// neither a range's blob bytes nor those a range deletion covers, so
    /// this reads under the deletion the bodies of
    /// [`Self::DEAD_BODY_SAMPLES`] frames spread evenly from the first still
    /// stored, each standing for the frames up to the next.
    fn dead_body_bytes(&self, start: &[u8], end: &[u8]) -> Result<u64> {
        let frame_of = |key: &[u8]| {
            let number = key.get(2..10)?.try_into().ok()?;
            Some(u64::from_be_bytes(number))
        };
        let mut options = rocksdb::ReadOptions::default();
        options.set_ignore_range_deletions(true);
        options.fill_cache(false);
        options.set_iterate_upper_bound(end);
        let mut it = self.db.raw_iterator_opt(options);
        it.seek(start);
        let mut dead = 0u64;
        if let (Some(first), Some(limit)) = (it.key().and_then(frame_of), frame_of(end)) {
            let span = limit.saturating_sub(first);
            let samples = span.min(Self::DEAD_BODY_SAMPLES);
            for sample in 0..samples {
                let from = first + span * sample / samples;
                let to = first + span * (sample + 1) / samples;
                it.seek(encoding::clock_global_frame_request_key(from, 0));
                let Some(frame) = it.key().and_then(frame_of) else {
                    break;
                };
                if frame >= to {
                    continue;
                }
                let mut bytes = 0u64;
                while let (Some(key), Some(body)) = (it.key(), it.value()) {
                    if frame_of(key) != Some(frame) {
                        break;
                    }
                    bytes += (key.len() + body.len()) as u64;
                    it.next();
                }
                dead = dead.saturating_add(bytes.saturating_mul(to - frame));
            }
        }
        it.status().map_err(store)?;
        Ok(dead)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_types::store::ClockStore;

    mod headers_only;

    fn open(dir: &std::path::Path) -> RocksClockStore {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        RocksClockStore::new(quil_forest::CoordinatedDb::new(
            rocksdb::DB::open(&opts, dir).unwrap(),
        ))
    }

    fn app_frame(filter: &[u8], number: u64, output: u8) -> global::AppShardFrame {
        global::AppShardFrame {
            header: Some(global::FrameHeader {
                address: filter.to_vec(),
                frame_number: number,
                output: vec![output; 32],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn stage(s: &RocksClockStore, frame: &global::AppShardFrame, selector: &[u8]) {
        let txn = s.new_transaction(false).unwrap();
        s.stage_shard_clock_frame(selector, frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
    }

    fn put_canonical(s: &RocksClockStore, frame: &global::AppShardFrame) {
        let header = frame.header.as_ref().unwrap();
        s.db.put(
            encoding::clock_shard_frame_key(&header.address, header.frame_number),
            frame.encode_to_vec(),
        )
        .unwrap();
    }

    /// Only a staged copy whose canonical copy is identical goes; a staged
    /// frame not (or differently) committed stays. Bounded passes resume where
    /// the last stopped, and a dry run deletes nothing.
    #[test]
    fn staged_frames_are_dropped_only_when_their_canonical_copy_matches() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let filter = vec![3u8; 35];
        let committed: Vec<_> = (1..=5).map(|n| app_frame(&filter, n, n as u8)).collect();
        for (i, frame) in committed.iter().enumerate() {
            stage(&s, frame, &[i as u8 + 1; 32]);
            put_canonical(&s, frame);
        }
        let losing = app_frame(&filter, 3, 0x77);
        stage(&s, &losing, &[0x77; 32]);
        let pending = app_frame(&filter, 9, 9);
        stage(&s, &pending, &[0x99; 32]);
        let staged_count = |s: &RocksClockStore| {
            let prefix = [encoding::CLOCK_FRAME, encoding::CLOCK_SHARD_STAGED];
            s.db.iterator(rocksdb::IteratorMode::From(
                &prefix,
                rocksdb::Direction::Forward,
            ))
            .map(|e| e.unwrap().0)
            .take_while(|k| k.starts_with(&prefix))
            .count()
        };

        let dry = s
            .prune_committed_staged_shard_frames(None, usize::MAX, true)
            .unwrap();
        assert_eq!(
            (dry.scanned, dry.deleted, dry.differing, dry.uncommitted),
            (7, 5, 1, 1)
        );
        assert_eq!(staged_count(&s), 7, "a dry run deletes nothing");

        let first = s
            .prune_committed_staged_shard_frames(None, 3, false)
            .unwrap();
        assert_eq!(first.scanned, 3);
        assert!(first.next.is_some());
        let mut next = first.next.clone();
        let mut deleted = first.deleted;
        while let Some(after) = next {
            let pass = s
                .prune_committed_staged_shard_frames(Some(&after), 3, false)
                .unwrap();
            deleted += pass.deleted;
            next = pass.next;
        }
        assert_eq!(deleted, 5);
        assert_eq!(
            staged_count(&s),
            2,
            "the losing and the uncommitted frame remain"
        );
        for frame in &committed {
            let n = frame.header.as_ref().unwrap().frame_number;
            assert_eq!(s.get_shard_clock_frame(&filter, n, false).unwrap(), *frame);
        }
        // The remaining staged frame still commits normally.
        let txn = s.new_transaction(false).unwrap();
        s.commit_shard_clock_frame(&filter, 9, &[0x99; 32], txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(s.get_shard_clock_frame(&filter, 9, false).unwrap(), pending);
        assert_eq!(
            s.prune_committed_staged_shard_frames(None, usize::MAX, false)
                .unwrap()
                .deleted,
            0
        );
    }

    fn candidate(number: u64, output: u8) -> global::GlobalFrame {
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: number,
                output: vec![output; 516],
                ..Default::default()
            }),
            requests: vec![
                global::MessageBundle::default(),
                global::MessageBundle {
                    timestamp: 7,
                    ..Default::default()
                },
            ],
        }
    }

    fn put_candidate(s: &RocksClockStore, frame: &global::GlobalFrame) {
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame_candidate(frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
    }

    fn identity(frame: &global::GlobalFrame) -> [u8; 32] {
        quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output).unwrap()
    }

    /// Candidates go only `margin` below both the canonical head and the
    /// executed cursor, and only at heights with a canonical record; a record
    /// hole keeps its candidates for the restart backfill. Request bodies go
    /// with their header, a dry run deletes nothing, and passes resume.
    #[test]
    fn global_candidates_are_pruned_only_below_the_margin_and_outside_record_holes() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        for number in 1..=20u64 {
            put_candidate(&s, &candidate(number, number as u8));
            if number != 4 {
                s.put_global_frame(&candidate(number, number as u8), None)
                    .unwrap();
            }
        }
        // A nullified view's candidate at an old height goes too.
        put_candidate(&s, &candidate(6, 0x66));
        assert_eq!(
            s.prune_global_candidates(5, 0, usize::MAX, false).unwrap(),
            CandidatePrune::default(),
            "no executed cursor: nothing is old enough"
        );
        s.put_global_materialized_cursor(15).unwrap();

        let dry = s.prune_global_candidates(5, 0, usize::MAX, true).unwrap();
        assert_eq!(dry.limit, Some(10));
        assert_eq!((dry.examined, dry.pruned, dry.kept_in_holes), (11, 10, 1));
        assert_eq!(dry.pruned_request_keys, 20);
        assert!(
            s.get_global_clock_frame_candidate(1, &identity(&candidate(1, 1)))
                .unwrap()
                .requests
                .len()
                == 2
        );

        let first = s.prune_global_candidates(5, 0, 4, false).unwrap();
        assert_eq!((first.examined, first.next_from), (4, Some(5)));
        let rest = s
            .prune_global_candidates(5, first.next_from.unwrap(), usize::MAX, false)
            .unwrap();
        assert_eq!(first.pruned + rest.pruned, 10);
        assert_eq!(rest.next_from, None);

        let remaining = s
            .range_global_clock_frame_candidates(0, u64::MAX, 64)
            .unwrap();
        let heights: Vec<u64> = remaining
            .iter()
            .map(|f| f.header.as_ref().unwrap().frame_number)
            .collect();
        assert_eq!(heights, vec![4, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);
        assert_eq!(remaining[0].requests.len(), 2, "the hole keeps its body");
        // A pruned candidate reads back as its canonical record (the getter's fallback).
        let pruned = s
            .get_global_clock_frame_candidate(2, &identity(&candidate(2, 2)))
            .unwrap();
        assert_eq!(pruned.header.unwrap().frame_number, 2);
        let request =
            encoding::clock_global_frame_request_candidate_key(&identity(&candidate(2, 2)), 2, 0);
        assert!(
            s.db.get(request).unwrap().is_none(),
            "request bodies go with their header"
        );
    }

    /// Frame `number`, whole, its header committing to its requests.
    fn committed(number: u64) -> global::GlobalFrame {
        let mut frame = candidate(number, number as u8);
        frame.header.as_mut().unwrap().requests_root = vec![7; 64];
        frame
    }

    /// Frame `number`'s header alone.
    fn bare(number: u64) -> global::GlobalFrame {
        let mut frame = committed(number);
        frame.requests.clear();
        frame
    }

    /// A header without the requests it commits to is kept apart where the
    /// store keeps bodies (from the boundary up, or everywhere without one)
    /// by every writer: whole-frame reads and the head do not see it, header
    /// reads do, and the whole frame replaces it. Below the boundary it is
    /// the frame's record. A frame with no requests is whole as it is. The
    /// store calls say when they kept no more than the header.
    #[test]
    fn a_header_without_its_kept_body_is_kept_apart() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        for n in (1..=10).filter(|n| ![3, 8].contains(n)) {
            s.put_global_frame(&committed(n), None).unwrap();
        }
        let apart = |s: &RocksClockStore, n: u64| s.header_apart_key(n).unwrap().is_some();

        let header_only = |stored| matches!(stored, Err(crate::StoreFrameError::HeaderOnly));
        assert!(
            header_only(s.put_global_frame(&bare(12), None)),
            "header_only_put_reported_as_stored"
        );
        assert!(s.get_global_frame(12).is_err(), "no boundary: kept apart");
        assert_eq!(
            s.get_global_frame_header(12).unwrap(),
            bare(12).header.unwrap()
        );
        assert_eq!(s.get_latest_frame_number(), Some(10));
        s.put_global_frame(&committed(12), None).unwrap();
        assert_eq!(s.get_global_frame(12).unwrap(), committed(12));
        assert!(!apart(&s, 12), "the whole frame replaces it");

        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame(&bare(11), txn.as_ref()).unwrap();
        txn.commit().unwrap();
        assert!(
            s.get_global_frame(11).is_err() && apart(&s, 11),
            "a txn writer"
        );
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame(&committed(11), txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(s.get_global_frame(11).unwrap(), committed(11));
        assert!(!apart(&s, 11), "the whole frame replaces it in a txn too");

        let empty = candidate(13, 13);
        let mut empty = global::GlobalFrame {
            requests: Vec::new(),
            ..empty
        };
        empty.header.as_mut().unwrap().requests_root = vec![0; 64];
        s.put_global_frame(&empty, None).unwrap();
        assert_eq!(s.get_global_frame(13).unwrap(), empty, "no requests: whole");

        assert_eq!(
            s.prune_global_frame_requests(6).unwrap().retained_from,
            Some(7)
        );
        assert!(
            header_only(s.fill_global_frame(&bare(8))),
            "header_only_fill_reported_as_stored"
        );
        assert!(s.get_global_frame(8).is_err(), "above the boundary: apart");
        assert_eq!(
            s.get_global_frame_header(8).unwrap(),
            bare(8).header.unwrap()
        );
        assert!(header_only(s.put_global_frame(&bare(9), None)));
        assert_eq!(
            s.get_global_frame(9).unwrap(),
            committed(9),
            "a stored frame stays whole"
        );
        assert!(!apart(&s, 9));
        s.put_global_frame(&bare(3), None).unwrap();
        assert_eq!(s.get_global_frame(3).unwrap(), bare(3), "below: the record");
        s.delete_global_frame_range(8, 8).unwrap();
        assert!(s.get_global_frame_header(8).is_err() && !apart(&s, 8));
    }

    /// A worker store the request pruner pruned before the headers-only mark
    /// existed is marked all the same: its boundary rises above every frame,
    /// the bodies it still held go, and the headers it is given next are its
    /// frames, so its head moves with them.
    #[test]
    fn a_pruned_store_is_marked_headers_only() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        for n in 1..=10 {
            s.put_global_frame(&candidate(n, n as u8), None).unwrap();
        }
        assert_eq!(
            s.prune_global_frame_requests(3).unwrap().retained_from,
            Some(7),
            "premise: a boundary is recorded"
        );
        assert_eq!(s.get_global_frame(9).unwrap().requests.len(), 2);
        s.put_global_clock_frame_header(bare(11).header.as_ref().unwrap())
            .expect("a pruned store refused the headers-only mark");
        assert_eq!(s.global_requests_retained_from(), Some(u64::MAX));
        assert_eq!(s.get_global_frame(11).unwrap(), bare(11));
        assert_eq!(s.get_latest_frame_number(), Some(11));
        for n in 1..=10 {
            let frame = s.get_global_frame(n).unwrap();
            assert_eq!(frame.header, candidate(n, n as u8).header, "headers stay");
            assert!(frame.requests.is_empty(), "frame {n}'s body went");
        }
        s.put_global_clock_frame_header(bare(12).header.as_ref().unwrap())
            .unwrap();
        assert_eq!(s.get_latest_frame_number(), Some(12));
    }

    /// A store keeping no request body, as a standalone worker's, holds the
    /// headers it is given as its frames, and its head moves with them.
    #[test]
    fn a_headers_only_store_holds_headers_as_frames() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        for n in [5, 6] {
            s.put_global_clock_frame_header(bare(n).header.as_ref().unwrap())
                .unwrap();
        }
        assert_eq!(s.global_requests_retained_from(), Some(u64::MAX));
        assert_eq!(s.get_global_frame(6).unwrap(), bare(6));
        assert_eq!(s.get_latest_frame_number(), Some(6));
        assert_eq!(
            s.prune_global_frame_requests(0).unwrap().retained_from,
            Some(u64::MAX),
            "pruning has nothing to do"
        );
    }

    /// A store that executes GLOBAL frames, as a master's, refuses the mark
    /// and a lone header from a caller that does not know its role, and keeps
    /// every body.
    #[test]
    fn a_store_executing_global_frames_refuses_the_mark() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        for n in 1..=5 {
            s.put_global_frame(&committed(n), None).unwrap();
        }
        s.put_global_materialized_cursor(5).unwrap();
        assert!(
            s.keep_global_headers_only().is_err(),
            "a store executing GLOBAL frames took the headers-only mark"
        );
        assert!(s
            .put_global_clock_frame_header(bare(6).header.as_ref().unwrap())
            .is_err());
        drop(s);
        let s = open(dir.path());
        assert_eq!(s.global_requests_retained_from(), None);
        assert_eq!(s.get_latest_frame_number(), Some(5));
        for n in 1..=5 {
            assert_eq!(s.get_global_frame(n).unwrap(), committed(n), "frame {n}");
        }
    }

    /// A marked store takes headers whatever its cursor: a worker records
    /// one later, at each GLOBAL root it verified.
    #[test]
    fn a_marked_store_takes_headers_after_a_cursor_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        s.put_global_clock_frame_header(bare(5).header.as_ref().unwrap())
            .unwrap();
        s.put_global_materialized_cursor(4).unwrap();
        s.put_global_clock_frame_header(bare(6).header.as_ref().unwrap())
            .expect("a marked store refused a header for its cursor");
        assert_eq!(s.get_latest_frame_number(), Some(6));
    }

    /// Request bodies more than `keep` frames below the head go, headers stay,
    /// the boundary is recorded, and each pass also clears bodies written back
    /// below it.
    #[test]
    fn old_request_bodies_are_pruned_and_headers_kept() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        for n in 1..=10 {
            s.put_global_frame(&candidate(n, n as u8), None).unwrap();
        }
        let bodies = |s: &RocksClockStore| {
            let prefix = [encoding::CLOCK_FRAME, encoding::CLOCK_GLOBAL_FRAME_REQUEST];
            s.db.iterator(rocksdb::IteratorMode::From(
                &prefix,
                rocksdb::Direction::Forward,
            ))
            .map(|e| e.unwrap().0)
            .take_while(|k| k.starts_with(&prefix))
            .map(|k| u64::from_be_bytes(k[2..10].try_into().unwrap()))
            .collect::<Vec<_>>()
        };
        assert_eq!(bodies(&s).len(), 20);
        assert_eq!(s.global_requests_retained_from(), None);
        assert_eq!(
            s.prune_global_frame_requests(10).unwrap(),
            RequestPrune::default(),
            "nothing is old enough"
        );

        let pass = s.prune_global_frame_requests(3).unwrap();
        assert_eq!((pass.retained_from, pass.frames), (Some(7), 7));
        assert_eq!(s.global_requests_retained_from(), Some(7));
        assert!(bodies(&s).iter().all(|n| *n >= 7));
        assert_eq!(bodies(&s).len(), 8);
        for n in 1..=10 {
            let frame = s.get_global_frame(n).unwrap();
            assert_eq!(
                frame.header,
                candidate(n, n as u8).header,
                "every header stays"
            );
            assert_eq!(frame.requests.len(), if n < 7 { 0 } else { 2 });
        }
        assert_eq!(
            s.prune_global_frame_requests(3).unwrap().frames,
            0,
            "a repeat at the same head removes nothing"
        );

        s.db.put(
            encoding::clock_global_frame_request_key(2, 0),
            b"written back",
        )
        .unwrap();
        s.put_global_frame(&candidate(11, 11), None).unwrap();
        let pass = s.prune_global_frame_requests(3).unwrap();
        assert_eq!((pass.retained_from, pass.frames), (Some(8), 1));
        assert!(
            bodies(&s).iter().all(|n| *n >= 8),
            "bodies written back below the boundary go too"
        );
        assert_eq!(s.get_global_frame(11).unwrap().requests.len(), 2);
        assert_eq!(s.get_earliest_frame_number(), Some(1));
    }

    /// SplitMix64: a deterministic spread of `x`.
    fn mix(x: u64) -> u64 {
        let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Deterministic incompressible bytes: request bodies are mostly proofs.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            out.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// A canonical global frame with `bundles` request bundles of `bytes`
    /// payload each.
    fn frame_with_bodies(number: u64, bundles: u64, bytes: usize) -> global::GlobalFrame {
        use global::message_request::Request;
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: number,
                output: vec![number as u8; 516],
                ..Default::default()
            }),
            requests: (0..bundles)
                .map(|i| global::MessageBundle {
                    requests: vec![global::MessageRequest {
                        request: Some(Request::CommitteeHandoff(noise(number << 16 | i, bytes))),
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .collect(),
        }
    }

    /// A pass over a store another cleanup found damaged does not compact,
    /// which would read the damaged block and stop the store's writes.
    #[test]
    fn a_request_prune_does_not_compact_a_store_known_to_be_damaged() {
        use crate::test_damage::{flip_in_table, noise};
        use quil_forest::{storage_health::DamageWatch, StoreRole};
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        assert!(s.db.register_store(StoreRole::Worker(7_401)));
        for n in 1..=20 {
            s.put_global_frame(&frame_with_bodies(n, 1, 64), None)
                .unwrap();
        }
        let staged = encoding::clock_shard_staged_key(&[1; 32], 1);
        s.db.put(&staged, noise(500, 8_192)).unwrap();
        s.db.flush().unwrap();
        flip_in_table(dir.path(), &noise(500, 8_192));
        let error = s.db.get(&staged).unwrap_err().to_string();
        let mut watch = DamageWatch::new("test prune");
        assert!(watch.failed(Some(&s.db), &error, std::time::Instant::now()));

        let pass = s
            .prune_global_frame_requests_reclaiming_at(5, 0, false)
            .unwrap();

        s.db.put(b"probe", b"1")
            .expect("the pass leaves the damaged store writing");
        assert!(pass.withheld && !pass.compacted, "{pass:?}");
        // Repaired, the next pass compacts again.
        flip_in_table(dir.path(), &noise(500, 8_192));
        watch.succeeded(std::time::Instant::now());
        s.put_global_frame(&frame_with_bodies(21, 1, 64), None)
            .unwrap();
        let pass = s
            .prune_global_frame_requests_reclaiming_at(5, 0, false)
            .unwrap();
        assert!(pass.compacted && !pass.withheld, "{pass:?}");
        s.db.put(b"probe", b"2").unwrap();
    }

    /// A pass whose compaction meets a damaged block no pass met before has
    /// deleted the bodies: it reports them with the compaction's cause.
    #[test]
    fn a_request_prune_keeps_its_counts_when_its_compaction_fails() {
        use crate::test_damage::{flip_in_table, noise};
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        assert!(s.db.register_store(quil_forest::StoreRole::Worker(7_402)));
        for n in 1..=20 {
            s.put_global_frame(&frame_with_bodies(n, 1, 64), None)
                .unwrap();
        }
        let staged = encoding::clock_shard_staged_key(&[1; 32], 1);
        s.db.put(&staged, noise(501, 8_192)).unwrap();
        s.db.flush().unwrap();
        flip_in_table(dir.path(), &noise(501, 8_192));

        let pass = s
            .prune_global_frame_requests_reclaiming_at(5, 0, false)
            .expect("a pass whose deletion committed reports it");

        s.db.put(b"probe", b"1").expect("the store still writes");
        assert_eq!((pass.retained_from, pass.compacted), (Some(15), false));
        let told = format!("{pass:?}");
        assert!(
            pass.frames > 0
                && told.contains("compaction_failed: Some(")
                && told.contains("Corruption"),
            "{told}"
        );
    }

    const BODY: usize = 16 << 10;

    /// Frames 1..=`frames` with two 16 KiB bodies each, settled into the
    /// bottommost level at about two frames per table file. Background
    /// compaction is off, so what a pass leaves is what the test sees.
    fn settled_store(dir: &std::path::Path, frames: u64) -> RocksClockStore {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        opts.set_target_file_size_base(64 << 10);
        opts.set_disable_auto_compactions(true);
        let s = RocksClockStore::new(quil_forest::CoordinatedDb::new(
            rocksdb::DB::open(&opts, dir).unwrap(),
        ));
        for n in 1..=frames {
            s.put_global_frame(&frame_with_bodies(n, 2, BODY), None)
                .unwrap();
        }
        s.db.flush().unwrap();
        // Rewritten, not moved whole: a flush writes one file.
        let mut options = rocksdb::CompactOptions::default();
        options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::Force);
        s.db.compact_range_opt::<&[u8], &[u8]>(None, None, &options)
            .unwrap();
        let request_files = s
            .db
            .live_files()
            .unwrap()
            .iter()
            .filter(|f| {
                f.start_key.as_deref().is_some_and(|k| {
                    k.starts_with(&[encoding::CLOCK_FRAME, encoding::CLOCK_GLOBAL_FRAME_REQUEST])
                })
            })
            .count() as u64;
        assert!(
            request_files >= frames / 4,
            "{request_files} table files of bodies"
        );
        s
    }

    fn sst_bytes(s: &RocksClockStore) -> u64 {
        s.db.live_files()
            .unwrap()
            .iter()
            .map(|f| f.size as u64)
            .sum()
    }

    fn dead_below(s: &RocksClockStore, limit: u64) -> u64 {
        s.dead_request_bytes(
            &encoding::clock_global_frame_request_key(0, 0),
            &encoding::clock_global_frame_request_key(limit, 0),
        )
        .unwrap()
    }

    /// Frames `retained_from..=stored` read back whole, every other frame
    /// up to `head` without bodies, and a scan of the request keys starts
    /// at the boundary.
    fn assert_bodies(s: &RocksClockStore, retained_from: u64, stored: u64, head: u64) {
        for n in 1..=head {
            let frame = s.get_global_frame(n).unwrap();
            if (retained_from..=stored).contains(&n) {
                assert_eq!(
                    frame,
                    frame_with_bodies(n, 2, BODY),
                    "frame {n} reads whole"
                );
            } else {
                assert!(frame.requests.is_empty(), "frame {n} below {retained_from}");
            }
        }
        let prefix = [encoding::CLOCK_FRAME, encoding::CLOCK_GLOBAL_FRAME_REQUEST];
        let first =
            s.db.iterator(rocksdb::IteratorMode::From(
                &prefix,
                rocksdb::Direction::Forward,
            ))
            .map(|e| e.unwrap().0)
            .next()
            .filter(|k| k.starts_with(&prefix));
        assert_eq!(
            first.as_deref(),
            Some(encoding::clock_global_frame_request_key(retained_from, 0).as_slice()),
            "a scan of the request keys starts at the boundary"
        );
    }

    /// An archive's opted-in prune removes the table files holding only
    /// bodies below the boundary without rewriting them, and its estimate
    /// tells as much beforehand and writes nothing.
    #[test]
    fn an_archives_request_prune_removes_whole_table_files_and_its_estimate_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = settled_store(dir.path(), 64);
        let before = sst_bytes(&s);
        let estimate = s.estimate_archived_frame_requests(8).unwrap();
        assert_eq!((estimate.retained_from, estimate.frames), (Some(56), 56));
        assert!(estimate.dead_bytes > before / 2, "{estimate:?} of {before}");
        assert_eq!(s.global_requests_retained_from(), None);
        assert_eq!(sst_bytes(&s), before);
        assert_bodies(&s, 1, 64, 64);

        // A threshold no pass reaches: the space goes without a compaction.
        let pass = s
            .prune_global_frame_requests_reclaiming_at(8, u64::MAX, true)
            .unwrap();
        assert_eq!((pass.retained_from, pass.frames), (Some(56), 56));
        assert!(!pass.compacted && pass.dead_bytes == 0, "{pass:?}");
        assert!(
            pass.dropped_bytes >= estimate.dead_bytes,
            "{pass:?} {estimate:?}"
        );
        assert!(sst_bytes(&s) <= before - pass.dropped_bytes, "{pass:?}");
        assert_bodies(&s, 56, 64, 64);
        // Nothing more to do, and nothing to estimate.
        assert_eq!(s.prune_archived_frame_requests(8).unwrap().frames, 0);
        assert_eq!(s.estimate_archived_frame_requests(8).unwrap().frames, 0);
        // A subsequent pass advances the boundary by one frame.
        s.put_global_frame(&frame_with_bodies(65, 2, BODY), None)
            .unwrap();
        let pass = s.prune_archived_frame_requests(8).unwrap();
        assert_eq!((pass.retained_from, pass.frames), (Some(57), 1));
        assert_bodies(&s, 57, 65, 65);
    }

    /// A pass below the reclaim threshold writes the range deletion and
    /// leaves the space to RocksDB: the table files holding only pruned
    /// bodies are all still there, and the retained bodies read back whole.
    #[test]
    fn a_request_prune_pass_does_not_compact_below_the_reclaim_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let s = settled_store(dir.path(), 40);
        let before = sst_bytes(&s);
        let pass = s.prune_global_frame_requests(10).unwrap();
        assert_eq!((pass.retained_from, pass.frames), (Some(30), 30));
        assert!(!pass.compacted, "{pass:?}");
        assert!(
            pass.dead_bytes > 20 * 2 * BODY as u64,
            "whole table files of pruned bodies: {pass:?}"
        );
        assert_eq!(
            dead_below(&s, 30),
            pass.dead_bytes,
            "no compaction ran: every file of pruned bodies is still there"
        );
        assert_eq!(sst_bytes(&s), before);
        assert_bodies(&s, 30, 40, 40);
    }

    /// Pruned bodies pile up only to the reclaim threshold: the pass that
    /// finds that many bytes of dead table files compacts them away, so
    /// after every pass less than the threshold is left, and the retained
    /// bodies read back whole under the stacked range deletions.
    #[test]
    fn pruned_request_bodies_are_compacted_once_they_reach_the_reclaim_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let (stored, keep, step) = (80, 70, 8);
        let s = settled_store(dir.path(), stored);
        // About two and a half passes of pruned bodies.
        let threshold = 5 * step * BODY as u64;
        let (mut deferred, mut compacted) = (0, 0);
        let mut head = stored;
        while head + step - keep <= stored {
            let before = sst_bytes(&s);
            let pass = s
                .prune_global_frame_requests_reclaiming_at(keep, threshold, false)
                .unwrap();
            let limit = head - keep;
            assert_eq!(pass.retained_from, Some(limit));
            let left = dead_below(&s, limit);
            if pass.compacted {
                compacted += 1;
                assert!(pass.dead_bytes >= threshold, "{pass:?}");
                assert_eq!(left, 0, "the compaction reclaimed every dead file");
                assert!(
                    sst_bytes(&s) + pass.dead_bytes / 2 < before,
                    "space reclaimed"
                );
            } else {
                deferred += 1;
                assert_eq!(left, pass.dead_bytes, "deferred: nothing compacted");
            }
            assert!(left < threshold, "dead bytes {left} stay below {threshold}");
            assert_bodies(&s, limit, stored, head);
            for n in head + 1..=head + step {
                s.put_global_frame(&frame_with_bodies(n, 0, 0), None)
                    .unwrap();
            }
            head += step;
        }
        assert!(
            deferred >= 2 && compacted >= 1,
            "both outcomes exercised: {deferred} deferred, {compacted} compacted"
        );
    }

    /// A regular node's master store with bodies of frames `1..=frames`, two
    /// each, in blob files of four frames.
    fn master_store(dir: &std::path::Path, frames: u64) -> RocksClockStore {
        let class = crate::write_stats::StoreClass::Master;
        let s = RocksClockStore::new(crate::RocksDb::open_counted(dir, class).unwrap().inner());
        for n in 1..=frames {
            s.put_global_frame(&frame_with_bodies(n, 2, BODY), None)
                .unwrap();
            if n % 4 == 0 {
                s.db.flush().unwrap();
            }
        }
        s
    }

    /// Bytes of the blob files in `dir`.
    fn blob_bytes_on_disk(dir: &std::path::Path) -> u64 {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let blob = entry.path().extension().is_some_and(|e| e == "blob");
                // One deleted since it was listed takes nothing.
                blob.then(|| entry.metadata().map_or(0, |m| m.len()))
            })
            .sum()
    }

    /// The blob bytes in `dir` once at most `most`, or after a minute:
    /// RocksDB deletes a compaction's inputs on its own threads.
    fn blob_bytes_falling_to(dir: &std::path::Path, most: u64) -> u64 {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let bytes = blob_bytes_on_disk(dir);
            if bytes <= most || std::time::Instant::now() > deadline {
                return bytes;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// A master's bodies sit in blob files: a pass counts them as dead,
    /// though its table files hold only their keys, and the compaction it
    /// then runs frees their blob files and leaves none counted.
    #[test]
    fn a_request_prune_counts_and_frees_bodies_in_blob_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = master_store(dir.path(), 40);
        let before = blob_bytes_on_disk(dir.path());
        assert!(
            before > 40 * 2 * BODY as u64,
            "the control: {before} blob bytes"
        );
        // Frames 1..=32 go: eight blob files of the ten.
        let dead = 32 * 2 * BODY as u64;
        let pass = s
            .prune_global_frame_requests_reclaiming_at(7, dead / 2, false)
            .unwrap();
        assert_eq!(pass.retained_from, Some(33));
        assert!(
            (dead..dead + dead / 10).contains(&pass.dead_bytes),
            "BODIES-UNCOUNTED: {dead} bytes of dead bodies, {pass:?}"
        );
        assert!(pass.compacted, "BODIES-UNCOUNTED: {pass:?}");
        let kept = before - dead;
        let after = blob_bytes_falling_to(dir.path(), kept);
        assert!(
            after <= kept,
            "BLOBS-KEPT: {after} blob bytes of {before} left, {dead} of them dead"
        );
        assert_eq!(dead_below(&s, 33), 0, "DEAD-RECOUNTED");
        assert_bodies(&s, 33, 40, 40);
    }

    /// A blob file holding a live value beside the dead bodies is freed too:
    /// RocksDB moves the live values of the mostly dead ones to a new one.
    #[test]
    fn a_request_prune_frees_blob_files_that_also_hold_live_values() {
        let dir = tempfile::tempdir().unwrap();
        let class = crate::write_stats::StoreClass::Master;
        let s = RocksClockStore::new(
            crate::RocksDb::open_counted(dir.path(), class)
                .unwrap()
                .inner(),
        );
        // Table files of 64 KiB, and 448 KiB of small values between the
        // bodies' keys and the kept values', so that no table file holds
        // both, as in a store of a real size.
        s.db.set_options(&[("target_file_size_base", "65536")])
            .unwrap();
        for n in 0..64u8 {
            s.db.put([0x30, n], noise(n as u64, 7 << 10)).unwrap();
        }
        // Outside the request range, one in each blob file.
        let kept = |n: u64| [&[0x50u8][..], &n.to_be_bytes()].concat();
        for n in 1..=40u64 {
            s.put_global_frame(&frame_with_bodies(n, 2, BODY), None)
                .unwrap();
            if n % 4 == 0 {
                s.db.put(kept(n), vec![n as u8; BODY]).unwrap();
                s.db.flush().unwrap();
            }
        }
        let before = blob_bytes_on_disk(dir.path());
        let pass = s
            .prune_global_frame_requests_reclaiming_at(7, 1, false)
            .unwrap();
        assert!(pass.compacted, "{pass:?}");
        let after = blob_bytes_falling_to(dir.path(), before / 2);
        assert!(
            after <= before / 2,
            "MIXED-BLOBS-KEPT: {after} blob bytes of {before} left"
        );
        for n in (4..=40u64).step_by(4) {
            let value = s.db.get(kept(n)).unwrap();
            assert_eq!(value, Some(vec![n as u8; BODY]), "value {n}");
        }
        assert_bodies(&s, 33, 40, 40);
    }

    /// A GLOBAL request body's bytes on a regular node, about.
    const REAL_BODY: usize = 13 << 10;

    /// Bytes of live values that garbage collection moved to new blob files
    /// in this process's master stores.
    fn moved_blob_bytes() -> u64 {
        crate::write_stats::StoreClass::Master
            .options()
            .get_ticker_count(rocksdb::statistics::Ticker::BlobDbGcBytesRelocated)
    }

    fn int(s: &RocksClockStore, name: &str) -> u64 {
        s.db.property_int_value(name).unwrap().unwrap_or(0)
    }

    /// Return once RocksDB has no background work left.
    fn settle(s: &RocksClockStore) {
        while [
            "rocksdb.num-running-compactions",
            "rocksdb.num-running-flushes",
            "rocksdb.compaction-pending",
            "rocksdb.mem-table-flush-pending",
        ]
        .iter()
        .any(|name| int(s, name) > 0)
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Four frames above `head`, two bodies each, in a blob file of their
    /// own; the new head.
    fn write_four(s: &RocksClockStore, head: u64) -> u64 {
        for n in head + 1..=head + 4 {
            s.put_global_frame(&frame_with_bodies(n, 2, REAL_BODY), None)
                .unwrap();
        }
        s.db.flush().unwrap();
        head + 4
    }

    /// Frames of bodies the steady passes keep: twenty blob files, the
    /// boundary in the middle of one.
    const STEADY_KEEP: u64 = 77;

    /// Twenty passes from `head`, each after four new frames and freeing
    /// four: they move at most a tenth of what they free, and leave blob
    /// files of `most` bytes at most, and a fiftieth for records' headers.
    fn assert_steady_passes_move_little(s: &RocksClockStore, mut head: u64, most: u64) {
        const PASSES: u64 = 20;
        let four_frames = 4 * 2 * REAL_BODY as u64;
        settle(s);
        let before = moved_blob_bytes();
        let mut largest = 0;
        // The bytes moved so far and the dead ones left, after each pass.
        let mut trail = Vec::new();
        for _ in 0..PASSES {
            head = write_four(s, head);
            let pass = s
                .prune_global_frame_requests_reclaiming_at(STEADY_KEEP, 1, false)
                .unwrap();
            assert!(pass.compacted && pass.frames == 4, "{pass:?}");
            settle(s);
            largest = largest.max(int(s, "rocksdb.live-blob-file-size"));
            let dead = int(s, "rocksdb.live-blob-file-garbage-size");
            trail.push((moved_blob_bytes() - before, dead));
        }
        let moved = moved_blob_bytes() - before;
        let freed = PASSES * four_frames;
        eprintln!("KIT-REACH steady moved={moved} freed={freed}");
        assert!(
            moved <= freed / 10,
            "LIVE-BODIES-MOVED: {moved} bytes of live values moved to free {freed}: {trail:?}"
        );
        assert!(
            largest <= most + most / 50,
            "DEAD-BLOBS-KEPT: {largest} blob bytes after a pass, {most} expected at most"
        );
        for n in head - STEADY_KEEP..=head {
            assert_eq!(
                s.get_global_frame(n).unwrap(),
                frame_with_bodies(n, 2, REAL_BODY),
                "frame {n} reads whole"
            );
        }
    }

    /// At a steady retention the blob files of dead bodies go whole: the
    /// passes do not move the live bodies whose keys share a table file with
    /// the dead ones'.
    #[test]
    fn steady_request_prunes_do_not_move_the_live_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let s = master_store(dir.path(), 0);
        let mut head = 0;
        while head < STEADY_KEEP + 7 {
            head = write_four(&s, head);
        }
        s.prune_global_frame_requests_reclaiming_at(STEADY_KEEP, 1, false)
            .unwrap();
        // The kept bodies, and the dead ones of the file at the boundary.
        let most = ((STEADY_KEEP + 1).div_ceil(4) + 1) * 4 * 2 * REAL_BODY as u64;
        assert_steady_passes_move_little(&s, head, most);
    }

    /// A collection of mixed blob files ends with the garbage it was for:
    /// the steady passes after it move no live bodies either.
    #[test]
    fn a_collection_of_mixed_blob_files_ends_with_their_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let s = master_store(dir.path(), 0);
        // Table files apart, or one that starts from the oldest blob file
        // holds the keys of them all, and RocksDB does not start.
        let table_bytes = |bytes: &str| {
            s.db.set_options(&[("target_file_size_base", bytes)])
                .unwrap()
        };
        table_bytes("65536");
        for n in 0..64u8 {
            s.db.put([0x30, n], noise(n as u64, 7 << 10)).unwrap();
        }
        let kept = |n: u64| [&[0x50u8][..], &n.to_be_bytes()].concat();
        let mut head = 0;
        while head < 40 {
            s.db.put(kept(head), noise(head, REAL_BODY)).unwrap();
            head = write_four(&s, head);
        }
        let before = moved_blob_bytes();
        let pass = s
            .prune_global_frame_requests_reclaiming_at(7, 1, false)
            .unwrap();
        assert!(pass.compacted, "{pass:?}");
        settle(&s);
        assert!(
            moved_blob_bytes() > before,
            "the control: a collection moved the values beside the dead bodies"
        );
        table_bytes("67108864");
        // The next pass finds them gone; the store then grows without one.
        head = write_four(&s, head);
        let pass = s
            .prune_global_frame_requests_reclaiming_at(10, 1, false)
            .unwrap();
        assert!(pass.compacted && pass.frames == 1, "{pass:?}");
        while head < pass.retained_from.unwrap() + STEADY_KEEP {
            head = write_four(&s, head);
        }
        for _ in 0..4 {
            head = write_four(&s, head);
            s.prune_global_frame_requests_reclaiming_at(STEADY_KEEP, 1, false)
                .unwrap();
            settle(&s);
        }
        // Bodies moved beside the ten values die there: dead values under a
        // quarter of the blob bytes stay.
        let live = ((STEADY_KEEP + 1) * 2 + 10) * REAL_BODY as u64;
        assert_steady_passes_move_little(&s, head, live * 4 / 3);
        for n in (0..40).step_by(4) {
            let value = s.db.get(kept(n)).unwrap();
            assert_eq!(value, Some(noise(n, REAL_BODY)), "value {n}");
        }
    }

    /// The key of value `n`, in a blob file older than any body's.
    fn old_key(n: u64) -> Vec<u8> {
        [&[0x60u8][..], &n.to_be_bytes()].concat()
    }

    /// The key of value `n`, in a blob file it shares with bodies.
    fn kept_key(n: u64) -> Vec<u8> {
        [&[0x50u8][..], &n.to_be_bytes()].concat()
    }

    /// A master store of forty frames of bodies, each blob file with a live
    /// value beside them, behind an older one of live values alone.
    fn store_mixed_behind_a_live_file(dir: &std::path::Path) -> RocksClockStore {
        let s = master_store(dir, 0);
        // Table files of 64 KiB and 448 KiB of small values between the
        // kinds of keys, so that no table file holds two kinds.
        s.db.set_options(&[("target_file_size_base", "65536")])
            .unwrap();
        for n in 0..64u8 {
            s.db.put([0x30, n], noise(n as u64, 7 << 10)).unwrap();
            s.db.put([0x55, n], noise(n as u64, 7 << 10)).unwrap();
        }
        for n in 0..8 {
            s.db.put(old_key(n), noise(n, REAL_BODY)).unwrap();
        }
        s.db.flush().unwrap();
        // The only blob file, so no cutoff below 1.0 moves its values.
        let mut options = rocksdb::CompactOptions::default();
        options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::Force);
        s.db.compact_range_opt::<&[u8], &[u8]>(None, None, &options)
            .unwrap();
        let mut head = 0;
        while head < 40 {
            s.db.put(kept_key(head), noise(head, REAL_BODY)).unwrap();
            head = write_four(&s, head);
        }
        s
    }

    /// Mixed blob files behind an older one that is all live are freed too,
    /// though RocksDB, which judges the oldest first, never starts on them.
    #[test]
    fn a_request_prune_frees_mixed_blob_files_behind_a_live_one() {
        let dir = tempfile::tempdir().unwrap();
        let s = store_mixed_behind_a_live_file(dir.path());
        let mut head = 40;
        let dead_share = |s: &RocksClockStore| {
            let garbage = int(s, "rocksdb.live-blob-file-garbage-size");
            garbage as f64 / int(s, "rocksdb.live-blob-file-size") as f64
        };
        let mut shares = Vec::new();
        for _ in 0..3 {
            s.prune_global_frame_requests_reclaiming_at(3, 1, false)
                .unwrap();
            settle(&s);
            shares.push(dead_share(&s));
            head = write_four(&s, head);
        }
        eprintln!("KIT-REACH behind-live shares={shares:?}");
        assert!(
            shares[0] >= 0.25,
            "the control: RocksDB alone leaves the dead values: {shares:?}"
        );
        assert!(
            shares[2] < 0.25,
            "MIXED-BEHIND-LIVE-KEPT: the dead share of the blob bytes after each pass: {shares:?}"
        );
        let family = rocksdb::DEFAULT_COLUMN_FAMILY_NAME;
        let cutoff = crate::test_damage::blob_age_cutoff(dir.path(), family);
        assert_eq!(cutoff, 0.0, "REWRITE-CUTOFF-KEPT: after the rewrite");
        for n in 0..8 {
            assert_eq!(s.db.get(old_key(n)).unwrap(), Some(noise(n, REAL_BODY)));
        }
        for n in (0..40).step_by(4) {
            assert_eq!(s.db.get(kept_key(n)).unwrap(), Some(noise(n, REAL_BODY)));
        }
    }

    /// A rewrite of the store that meets a damaged value ends the
    /// collection: the cutoff is a master's 0 again, not the 1.0 of the
    /// rewrite, and the pass keeps its counts and tells the cause.
    #[test]
    fn a_failed_rewrite_leaves_no_raised_cutoff() {
        use crate::test_damage::{blob_age_cutoff, flip_in_blob_file};
        let dir = tempfile::tempdir().unwrap();
        let s = store_mixed_behind_a_live_file(dir.path());
        let cutoff = || blob_age_cutoff(dir.path(), rocksdb::DEFAULT_COLUMN_FAMILY_NAME);
        assert_eq!(cutoff(), 0.0, "a master's store opens at 0");
        flip_in_blob_file(dir.path(), &noise(3, REAL_BODY));
        let pass = s
            .prune_global_frame_requests_reclaiming_at(3, 1, false)
            .unwrap();
        assert!(pass.compacted, "the damaged value is not moved: {pass:?}");
        assert!(cutoff() > 0.0, "the control: the pass collects");
        settle(&s);
        write_four(&s, 40);
        let pass = s
            .prune_global_frame_requests_reclaiming_at(3, 1, false)
            .unwrap();
        assert!(!pass.compacted && pass.frames == 4, "{pass:?}");
        let cause = pass.compaction_failed.unwrap_or_default();
        assert!(cause.contains("Corruption"), "the rewrite met it: {cause}");
        assert_eq!(cutoff(), 0.0, "REWRITE-CUTOFF-LEFT");
        s.db.put(b"probe", b"1").expect("the store still writes");
    }

    /// The rewrite raises the cutoff only once it has read what it moves:
    /// one that the read stops never ran at 1.0, where RocksDB's own
    /// compactions beside the read would move the values not yet read.
    /// RocksDB keeps the files of its last two sets of options.
    #[test]
    fn a_rewrite_raises_the_cutoff_only_after_its_read() {
        use crate::test_damage::{blob_age_cutoffs, flip_in_blob_file};
        let dir = tempfile::tempdir().unwrap();
        let s = store_mixed_behind_a_live_file(dir.path());
        flip_in_blob_file(dir.path(), &noise(3, REAL_BODY));
        s.prune_global_frame_requests_reclaiming_at(3, 1, false)
            .unwrap();
        settle(&s);
        write_four(&s, 40);
        let pass = s
            .prune_global_frame_requests_reclaiming_at(3, 1, false)
            .unwrap();
        assert!(
            pass.compaction_failed.is_some(),
            "the control: the read stops the rewrite: {pass:?}"
        );
        let cutoffs = blob_age_cutoffs(dir.path(), rocksdb::DEFAULT_COLUMN_FAMILY_NAME);
        eprintln!("KIT-REACH cutoffs={cutoffs:?}");
        assert!(
            cutoffs.len() >= 2 && cutoffs.last() == Some(&0.0),
            "the control: the pass set the cutoff: {cutoffs:?}"
        );
        assert!(
            !cutoffs.contains(&1.0),
            "RAISED-BEFORE-READ: the cutoffs set: {cutoffs:?}"
        );
    }

    /// The events logged on this thread, a line each: `name=value` for the
    /// message and every field.
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<String>>);

    impl tracing::field::Visit for Lines {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            *self.0.lock().unwrap() += &format!("{field}={value:?} ");
        }
    }

    impl tracing::Subscriber for Lines {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.is_event()
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut self.clone());
            self.0.lock().unwrap().push('\n');
        }
    }

    /// What `run` logs on this thread.
    fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
        let lines = Lines::default();
        let out = tracing::subscriber::with_default(lines.clone(), run);
        let text = lines.0.lock().unwrap().clone();
        (out, text)
    }

    /// Four more frames above `head` and a pass over them, which frees
    /// their share: the new head, the pass, and whether the dead values
    /// still take a quarter of the blob bytes after it.
    fn next_pass(s: &RocksClockStore, head: u64) -> (u64, RequestPrune, bool) {
        let head = write_four(s, head);
        let pass = s
            .prune_global_frame_requests_reclaiming_at(3, 1, false)
            .unwrap();
        settle(s);
        let garbage = int(s, "rocksdb.live-blob-file-garbage-size");
        let kept = garbage * 4 >= int(s, "rocksdb.live-blob-file-size");
        (head, pass, kept)
    }

    /// Without room for the table files and the live values once more above
    /// the floor, the store is not rewritten: the passes prune on and say
    /// so once. With the room back, the next one rewrites it.
    #[test]
    fn the_store_is_rewritten_only_with_room_for_it() {
        const NO_ROOM: &str = "no room to rewrite the store";
        let dir = tempfile::tempdir().unwrap();
        let s = store_mixed_behind_a_live_file(dir.path());
        let free = |bytes: u64| {
            let free = storage_health::FLOOR_FREE_BYTES + bytes;
            s.global_memory.rewrite_test.lock().unwrap().free_bytes = Some(free);
        };
        s.prune_global_frame_requests_reclaiming_at(3, 1, false)
            .unwrap();
        settle(&s);
        let files = s.db.file_bytes().unwrap();
        let mut head = 40;
        // Room for the live values, those of the two passes' frames too,
        // but not for the table files beside them.
        let room = files.live_blobs + files.tables / 2;
        free(room);
        let ((), lines) = logged(|| {
            for _ in 0..2 {
                let (at, pass, kept) = next_pass(&s, head);
                head = at;
                let files = s.db.file_bytes().unwrap();
                eprintln!("KIT-REACH room={room} {files:?}");
                assert!(
                    kept,
                    "REWRITTEN-WITHOUT-ROOM: {room} and the floor, {files:?}, {pass:?}"
                );
                // The pass wrote no more after its check of the room.
                assert!(
                    files.live_blobs <= room && room < files.tables + files.live_blobs,
                    "the control: room for the values alone: {room}, {files:?}"
                );
                assert!(
                    pass.frames == 4 && pass.compacted && pass.compaction_failed.is_none(),
                    "the pass prunes on: {pass:?}"
                );
            }
        });
        eprintln!("KIT-REACH no-room {files:?} {lines}");
        assert_eq!(lines.matches(NO_ROOM).count(), 1, "NO-ROOM-LINES: {lines}");
        assert!(
            lines.contains("needed_mib=") && lines.contains("free_mib="),
            "{lines}"
        );
        free(2 * files.total());
        let (_, pass, kept) = next_pass(&s, head);
        assert!(!kept, "ROOM-BACK-UNUSED: {pass:?}");
        assert!(pass.compaction_failed.is_none(), "{pass:?}");
    }

    /// A rewrite that fails on anything but damage is not tried again on
    /// the next pass, only once its wait is over, though its cause is gone.
    #[test]
    fn a_failed_rewrite_waits_before_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let s = store_mixed_behind_a_live_file(dir.path());
        s.prune_global_frame_requests_reclaiming_at(3, 1, false)
            .unwrap();
        settle(&s);
        // The oldest blob file, of live values alone, out of the read's
        // reach.
        let blob = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|e| e == "blob"))
            .min()
            .unwrap();
        let aside = blob.with_extension("aside");
        std::fs::rename(&blob, &aside).unwrap();
        let (head, pass, _) = next_pass(&s, 40);
        std::fs::rename(&aside, &blob).unwrap();
        eprintln!("KIT-REACH failed-rewrite {pass:?}");
        assert!(
            pass.compaction_failed.is_some() && !s.db.damage_known(),
            "the control: the rewrite fails without damage: {pass:?}"
        );
        let (head, pass, kept) = next_pass(&s, head);
        assert!(kept, "RETRIED-AT-ONCE: {pass:?}");
        assert!(pass.frames == 4 && pass.compacted, "{pass:?}");
        s.global_memory.rewrite_test.lock().unwrap().ahead = REWRITE_RETRY;
        let (_, pass, kept) = next_pass(&s, head);
        assert!(!kept, "NEVER-RETRIED: {pass:?}");
        for n in 0..8 {
            assert_eq!(s.db.get(old_key(n)).unwrap(), Some(noise(n, REAL_BODY)));
        }
    }

    /// Below the threshold a master's pass reports the dead bodies and
    /// leaves them, and the next counts them again beside its own.
    #[test]
    fn a_request_prune_adds_up_dead_bodies_in_blob_files_across_passes() {
        let dir = tempfile::tempdir().unwrap();
        let s = master_store(dir.path(), 40);
        let dead = |frames: u64| frames * 2 * BODY as u64;
        for (keep, frames) in [(30, 9), (10, 29)] {
            let pass = s.prune_global_frame_requests(keep).unwrap();
            assert!(!pass.compacted, "{pass:?}");
            let expected = dead(frames);
            assert!(
                (expected..expected + expected / 10).contains(&pass.dead_bytes),
                "DEAD-MISCOUNTED: {expected} bytes of dead bodies, {pass:?}"
            );
        }
        assert_bodies(&s, 30, 40, 40);
    }

    /// A view of a running node's store reads every body after the node has
    /// pruned and compacted them away, none read through the view before:
    /// RocksDB opens a blob file only at its first read.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_live_view_reads_its_bodies_after_a_prune_deletes_their_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = master_store(dir.path(), 40);
        let view = crate::RocksDb::open_for_read_only_live(dir.path()).unwrap();
        let before = blob_bytes_on_disk(dir.path());
        let dead = 32 * 2 * BODY as u64;
        let pass = s
            .prune_global_frame_requests_reclaiming_at(7, 1, false)
            .unwrap();
        assert!(pass.compacted, "{pass:?}");
        let after = blob_bytes_falling_to(dir.path(), before - dead);
        assert!(after <= before - dead, "the control: {after} of {before}");
        // The handle outlives the store it came from, and holds the files.
        let db = view.inner();
        drop(view);
        for n in 1..=40 {
            for index in 0..2 {
                let key = encoding::clock_global_frame_request_key(n, index);
                let body = db.get(key);
                assert!(
                    matches!(&body, Ok(Some(body)) if body.len() >= BODY),
                    "VIEW-LOST-BODY: body {index} of frame {n}: {:?}",
                    body.map(|body| body.map(|body| body.len()))
                );
            }
        }
    }

    /// A/B of a regular node's store over a simulated day, run by hand on a
    /// real disk: `QUIL_PRUNE_AB_DIR=<dir>` with `--run-ignored only -E
    /// 'test(simulated_day)'`. One seeded store (node options, `keep`
    /// frames of bodies plus other records rewritten each frame) is copied
    /// per arm; each arm then writes `passes` intervals of frames, settles
    /// background work, prunes, settles again and samples. Arms: `base`
    /// (prune, then compact the pruned range as the pass used to), `natural`
    /// (never compact), `fix` (the reclaim threshold), `fix:<MiB>`. Writes
    /// `ab-<arm>.tsv` per pass and `ab-summary.tsv` into the directory.
    #[test]
    #[ignore = "writes tens of GB; needs QUIL_PRUNE_AB_DIR"]
    fn request_prune_writes_over_a_simulated_day() {
        use std::io::Write as _;
        use std::time::{Duration, Instant};
        let Ok(root) = std::env::var("QUIL_PRUNE_AB_DIR") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let env = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(default)
        };
        let body = env("QUIL_PRUNE_AB_BODY_BYTES", 1_900_000);
        let bundles = env("QUIL_PRUNE_AB_BUNDLES", 8);
        let per_pass = env("QUIL_PRUNE_AB_FRAMES_PER_PASS", 45);
        let keep = env("QUIL_PRUNE_AB_KEEP", 2880);
        let passes = env("QUIL_PRUNE_AB_PASSES", 144);
        let other_per_frame = env("QUIL_PRUNE_AB_OTHER_BYTES_PER_FRAME", 400_000);
        let other_keys = env("QUIL_PRUNE_AB_OTHER_KEYS", 16_000_000);
        let reads = env("QUIL_PRUNE_AB_READS_PER_PASS", 32);
        let arms =
            std::env::var("QUIL_PRUNE_AB_ARMS").unwrap_or_else(|_| "base,natural,fix".into());
        const VALUE: usize = 256;
        // Other records sit on both sides of the request keys, as on a node.
        const FAMILIES: [[u8; 2]; 7] = [
            [0x00, 0x01],
            [0x00, 0x04],
            [0x00, 0x0b],
            [0x01, 0x00],
            [0x03, 0x00],
            [0x05, 0x00],
            [0x09, 0x00],
        ];
        let other_key = |id: u64| {
            let mut key = FAMILIES[(id % 7) as usize].to_vec();
            key.extend_from_slice(&noise(id, 32));
            key
        };
        let other_value = |seed: u64| {
            let mut value = noise(seed, VALUE / 2);
            value.resize(VALUE, 0);
            value
        };
        let per_bundle = (body / bundles) as usize;
        let write_frame = |s: &RocksClockStore, n: u64| {
            s.put_global_frame(&frame_with_bodies(n, bundles, per_bundle), None)
                .unwrap();
            let mut batch = rocksdb::WriteBatch::default();
            for i in 0..other_per_frame / (34 + VALUE as u64) {
                let seed = n << 20 | i;
                batch.put(other_key(mix(seed) % other_keys), other_value(seed));
            }
            s.db.write(batch).unwrap();
        };
        let int =
            |s: &RocksClockStore, name: &str| s.db.property_int_value(name).unwrap().unwrap_or(0);
        // Background work done, as in the quiet minutes between passes; a
        // compaction still pending after ten minutes is left running.
        let settle = |s: &RocksClockStore| {
            let started = Instant::now();
            while [
                "rocksdb.num-running-compactions",
                "rocksdb.num-running-flushes",
                "rocksdb.compaction-pending",
                "rocksdb.mem-table-flush-pending",
            ]
            .iter()
            .any(|name| int(s, name) > 0)
            {
                if started.elapsed() > Duration::from_secs(600) {
                    println!("background work still pending after 600 s");
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let process_writes = || {
            std::fs::read_to_string("/proc/self/io")
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("write_bytes: "))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap()
        };
        let open_measured = |dir: &std::path::Path| {
            let mut opts =
                crate::RocksDb::store_options(crate::rocksdb_store::DEFAULT_BLOCK_CACHE_BYTES);
            opts.enable_statistics();
            let db = rocksdb::DB::open(&opts, dir).unwrap();
            (
                opts,
                RocksClockStore::new(quil_forest::CoordinatedDb::new(db)),
            )
        };

        let seed_dir = root.join("seed");
        if !seed_dir.join("SEEDED").exists() {
            let _ = std::fs::remove_dir_all(&seed_dir);
            let started = Instant::now();
            let (_opts, s) = open_measured(&seed_dir);
            let mut batch = rocksdb::WriteBatch::default();
            for id in 0..other_keys {
                batch.put(other_key(id), other_value(id));
                if batch.len() == 10_000 || id + 1 == other_keys {
                    s.db.write(std::mem::take(&mut batch)).unwrap();
                }
            }
            for n in 1..=keep {
                write_frame(&s, n);
            }
            settle(&s);
            drop(s);
            std::fs::write(seed_dir.join("SEEDED"), b"").unwrap();
            println!("seeded in {} s", started.elapsed().as_secs());
        }
        let mut summary = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("ab-summary.tsv"))
            .unwrap();
        writeln!(
            summary,
            "arm\tpasses\tframes_per_pass\tbody_bytes\tcompactions\tcompact_write_bytes\tflush_write_bytes\tuser_bytes\tprocess_write_bytes\tsst_start\tsst_end\tsst_max\tdead_after_max\tdead_at_pass_max\tread_us_mean\tseek_us_mean\tpass_ms_mean\tsecs"
        )
        .unwrap();
        for arm in arms.split(',') {
            let reclaim_at = match arm {
                "base" | "natural" => u64::MAX,
                "fix" => RocksClockStore::REQUEST_RECLAIM_BYTES,
                other => {
                    other
                        .strip_prefix("fix:")
                        .and_then(|mib| mib.parse::<u64>().ok())
                        .expect("arm: base, natural, fix or fix:<MiB>")
                        << 20
                }
            };
            let dir = root.join(format!("arm-{}", arm.replace(':', "-")));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            // A checkpoint by hand: tables are immutable, so link them.
            for entry in std::fs::read_dir(&seed_dir).unwrap() {
                let path = entry.unwrap().path();
                let target = dir.join(path.file_name().unwrap());
                if path.extension().is_some_and(|e| e == "sst") {
                    std::fs::hard_link(&path, &target).unwrap();
                } else {
                    std::fs::copy(&path, &target).unwrap();
                }
            }
            let started = Instant::now();
            let (opts, s) = open_measured(&dir);
            settle(&s);
            use rocksdb::statistics::Ticker;
            let tick = |t: Ticker| opts.get_ticker_count(t);
            let base_counts = (
                tick(Ticker::CompactWriteBytes),
                tick(Ticker::FlushWriteBytes),
                tick(Ticker::BytesWritten),
                process_writes(),
            );
            let sst_start = int(&s, "rocksdb.total-sst-files-size");
            let mut tsv =
                std::fs::File::create(root.join(format!("ab-{}.tsv", arm.replace(':', "-"))))
                    .unwrap();
            writeln!(tsv, "pass\thead\tretained_from\tcompacted\tdead_at_pass\tdead_after\tsst\tcompact_write\tflush_write\tuser\tprocess_write\tpass_ms\tread_us\tseek_us\tl0_files\trange_del_files").unwrap();
            let (mut compactions, mut sst_max, mut dead_after_max, mut dead_at_pass_max) =
                (0u64, sst_start, 0u64, 0u64);
            let (mut read_us, mut seek_us, mut pass_ms) = (0u128, 0u128, 0u128);
            let mut head = keep;
            for number in 1..=passes {
                for _ in 0..per_pass {
                    head += 1;
                    write_frame(&s, head);
                }
                settle(&s);
                let previous = s.global_requests_retained_from().unwrap_or(0);
                let timer = Instant::now();
                let pass = s
                    .prune_global_frame_requests_reclaiming_at(keep, reclaim_at, false)
                    .unwrap();
                let limit = pass.retained_from.unwrap();
                if arm == "base" && pass.frames > 0 {
                    // The step the fix removed, as the pass ran it.
                    let first = encoding::clock_global_frame_request_key(previous, 0);
                    let end = encoding::clock_global_frame_request_key(limit, 0);
                    s.db.compact_range(Some(&first), Some(&end)).unwrap();
                }
                let this_pass_ms = timer.elapsed().as_millis();
                settle(&s);
                if arm == "base" || pass.compacted {
                    compactions += 1;
                }
                // What a read has to merge: L0 files, and files carrying a
                // range deletion (the only deletes this workload writes).
                let l0 = int(&s, "rocksdb.num-files-at-level0");
                let ranged =
                    s.db.live_files()
                        .unwrap()
                        .iter()
                        .filter(|f| f.num_deletions > 0)
                        .count();
                // Retained bodies read back whole: the boundary frame and a
                // spread of others, from the store, not a cache.
                let timer = Instant::now();
                for r in 0..reads {
                    let n = if r == 0 {
                        limit
                    } else {
                        limit + mix(number << 32 | r) % (head - limit + 1)
                    };
                    let frame = s.read_global_frame(n).unwrap();
                    assert_eq!(frame.requests.len() as u64, bundles, "frame {n}");
                }
                let this_read_us = timer.elapsed().as_micros() / reads.max(1) as u128;
                let timer = Instant::now();
                let mut it = s.db.raw_iterator();
                it.seek(encoding::clock_global_frame_request_key(0, 0));
                assert_eq!(
                    it.key(),
                    Some(encoding::clock_global_frame_request_key(limit, 0).as_slice()),
                    "nothing below the boundary is visible"
                );
                drop(it);
                let this_seek_us = timer.elapsed().as_micros();
                let dead_after = dead_below(&s, limit);
                let sst = int(&s, "rocksdb.total-sst-files-size");
                sst_max = sst_max.max(sst);
                dead_after_max = dead_after_max.max(dead_after);
                dead_at_pass_max = dead_at_pass_max.max(pass.dead_bytes);
                read_us += this_read_us;
                seek_us += this_seek_us;
                pass_ms += this_pass_ms;
                writeln!(
                    tsv,
                    "{number}\t{head}\t{limit}\t{}\t{}\t{dead_after}\t{sst}\t{}\t{}\t{}\t{}\t{this_pass_ms}\t{this_read_us}\t{this_seek_us}\t{l0}\t{ranged}",
                    arm == "base" || pass.compacted,
                    pass.dead_bytes,
                    tick(Ticker::CompactWriteBytes) - base_counts.0,
                    tick(Ticker::FlushWriteBytes) - base_counts.1,
                    tick(Ticker::BytesWritten) - base_counts.2,
                    process_writes() - base_counts.3,
                )
                .unwrap();
            }
            let line = format!(
                "{arm}\t{passes}\t{per_pass}\t{body}\t{compactions}\t{}\t{}\t{}\t{}\t{sst_start}\t{}\t{sst_max}\t{dead_after_max}\t{dead_at_pass_max}\t{}\t{}\t{}\t{}",
                tick(Ticker::CompactWriteBytes) - base_counts.0,
                tick(Ticker::FlushWriteBytes) - base_counts.1,
                tick(Ticker::BytesWritten) - base_counts.2,
                process_writes() - base_counts.3,
                int(&s, "rocksdb.total-sst-files-size"),
                read_us / passes as u128,
                seek_us / passes as u128,
                pass_ms / passes as u128,
                started.elapsed().as_secs(),
            );
            writeln!(summary, "{line}").unwrap();
            println!("{line}");
            let log = std::fs::read(dir.join("LOG")).unwrap_or_default();
            drop(s);
            drop(opts);
            std::fs::write(root.join(format!("ab-{}.LOG", arm.replace(':', "-"))), log).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}
