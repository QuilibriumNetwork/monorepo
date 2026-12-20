//! Bounded removal of stored application shard frames, from a regular
//! master's copy and from a worker's own store. A regular master keeps a
//! copy of every frame of every shard its workers ever served, and a
//! worker's store every frame of the shards its engines ran; nothing
//! deleted them outside repair ranges. A shard the caller no longer serves
//! keeps only its latest frame; a shard it serves keeps the frames peers may
//! still fetch from it (see [`ServedWindow`]). Neither loses a frame from
//! its keep-from frame on, asked again just before each deletion is written
//! ([`ShardView::at_deletion`]): the lower of the frame GLOBAL committed
//! ([`ShardView::committed_tip`]) and the lowest one any of the node's
//! consensus hosts of the shard may still read ([`ShardView::held_from`]),
//! on a worker's own store and on the master's copy alike.
//! The pass writes only through a [`quil_forest::DisjointBatch`] confined to
//! the shard-frame keys, so it never invalidates an in-flight atomic execution
//! plan, and it has a dry run that measures what it would delete.
use prost::Message;
use quil_types::error::{QuilError, Result};
use quil_types::proto::global;

use super::{RocksClockStore, StoredShardFrameHeader};
use crate::encoding;

/// One pruned shard of a [`RocksClockStore::prune_shard_frames`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrunedShard {
    pub filter: Vec<u8>,
    /// Frames below this one were deleted: the latest frame of an unserved
    /// shard, the window's cutoff of a served one.
    pub below: u64,
    pub frames: u64,
    pub bytes: u64,
    /// A shard the caller serves, pruned to its [`ServedWindow`].
    pub served: bool,
    /// `frames` and `bytes` are an estimate of what would go; nothing was
    /// scanned or deleted ([`ServedWindow::estimate`]).
    pub estimated: bool,
}

/// Why a call of [`RocksClockStore::prune_shard_frames`] deleted no frame of
/// a shard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptShard {
    /// The caller serves it and gave no [`ServedWindow`].
    Served,
    /// Its latest frame is within the idle bound.
    Recent,
    /// The index or the latest frame does not decode, or the index moved
    /// while the shard was scanned.
    Unreadable,
    /// Unserved and idle, but no frame below its latest is left.
    LatestOnly,
    /// GLOBAL has committed no frame of it the caller could read: no
    /// archive is known to hold its frames.
    NoTip,
    /// Unserved and idle, but no frame below its committed one is left; the
    /// frames from it on stay until GLOBAL commits them.
    AboveTip,
    /// Served, and no frame below its window's cutoff is left.
    Window,
    /// Served when it was scanned, no longer by its deletion.
    Left,
    /// The caller could not tell whether it serves the shard when its
    /// deletion was to be written.
    Unlisted,
    /// Its keep-from frame, asked again when its deletion was to be written,
    /// was below the frames scanned for deletion, or could not be read: a
    /// pin replaced meanwhile with a lower floor.
    Lowered,
    /// No frame below the caller's own hold ([`ShardView::held_from`]) is
    /// left of those GLOBAL and the window would let go.
    Held,
    /// A read of it met a damaged block of the store's files, so the frames
    /// not deleted before it stay ([`ShardFramePrune::damage`]).
    Damaged,
}

/// What the caller knows of each shard.
pub struct ShardView<'a> {
    /// Whether the caller serves the shard, asked before it is scanned.
    pub served: &'a dyn Fn(&[u8]) -> bool,
    /// The frame GLOBAL committed for the shard, as the pass read it before
    /// the scan: an archive holds a shard's frames only up to what GLOBAL
    /// executed, so no frame from it on goes, and `None` keeps all of them.
    /// Only this frame tells whether GLOBAL lags ([`TipLag`]).
    pub committed_tip: &'a dyn Fn(&[u8]) -> Option<u64>,
    /// The lowest frame the caller itself may still read, apart from GLOBAL:
    /// the lowest floor the node's consensus hosts of the shard pin, on any
    /// store an engine may read.
    /// No frame from it on goes either; `None` when nothing of the caller's
    /// holds the shard's frames. Its keep-from frame is the lower of the two.
    pub held_from: &'a dyn Fn(&[u8]) -> Option<u64>,
    /// The shard as the caller knows it now, asked again just before a
    /// deletion of its frames is written; `None` when the caller cannot tell
    /// whether it serves the shard. A deletion is written only when the shard
    /// is still served as it was when scanned and every frame it deletes is
    /// below the keep-from frame read then, so a bound lowered during the
    /// pass keeps the frames above it.
    pub at_deletion: &'a dyn Fn(&[u8]) -> Option<ShardNow>,
    /// Read-held from each deletion's `at_deletion` check until its write
    /// commits, so a hold the caller takes meanwhile (its write side) waits
    /// for the write and no later deletion is checked against the frames
    /// held before it. `None` when the caller's holds need no such order.
    pub barrier: Option<&'a std::sync::RwLock<()>>,
}

impl ShardView<'_> {
    /// The frame from which `filter` keeps all, given the frame GLOBAL
    /// committed for it: the lower of that and the caller's own hold.
    fn keep_from(&self, filter: &[u8], committed: u64) -> u64 {
        (self.held_from)(filter).map_or(committed, |held| committed.min(held))
    }

    /// Hold the barrier for one deletion's check and write.
    fn deletion(&self) -> Option<std::sync::RwLockReadGuard<'_, ()>> {
        self.barrier.map(|barrier| {
            barrier
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        })
    }
}

/// A shard as [`ShardView::at_deletion`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardNow {
    /// Whether the caller serves the shard.
    pub served: bool,
    /// Its keep-from frame: the lower of [`ShardView::committed_tip`] and
    /// [`ShardView::held_from`]; `None` keeps all its frames.
    pub keep_from: Option<u64>,
}

/// Why a deletion of `filter`'s frames below `below`, scanned while the
/// shard was served as `served` says, is not written; `None` writes it.
fn kept_at_deletion(
    view: &ShardView<'_>,
    filter: &[u8],
    served: bool,
    below: u64,
) -> Option<KeptShard> {
    let Some(now) = (view.at_deletion)(filter) else {
        return Some(KeptShard::Unlisted);
    };
    if now.served != served {
        return Some(if served {
            KeptShard::Left
        } else {
            KeptShard::Served
        });
    }
    match now.keep_from {
        Some(keep_from) if below <= keep_from => None,
        _ => Some(KeptShard::Lowered),
    }
}

/// A served shard whose frames past the window's bounds stay, some of them,
/// only because GLOBAL has not committed them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TipLag {
    /// The frame GLOBAL committed for the shard.
    pub committed: u64,
    /// The shard's latest frame.
    pub head: u64,
    /// The frame below which the window's bounds alone would let frames go.
    pub aged: u64,
}

/// Which frames of a shard the caller serves may go. Frame `n` goes only
/// when all three hold, and it is below the caller's own hold
/// ([`ShardView::held_from`]):
/// - `n` is more than `keep_frames` below the shard's latest frame, past the
///   frames the master links new ones to and the ones a gap round re-asks;
/// - `n` is below the frame GLOBAL committed for the shard: an archive
///   materializes frames in order, so one past that frame holds every frame
///   below it, while a halted GLOBAL keeps every frame it has not executed;
/// - frame `n` and every stored frame of the shard below it are stamped
///   before `stamped_before_ms`.
pub struct ServedWindow {
    pub keep_frames: u64,
    pub stamped_before_ms: i64,
    /// Estimate what would go from a few point reads per shard, scanning and
    /// deleting nothing.
    pub estimate: bool,
}

/// One call of [`RocksClockStore::prune_shard_frames`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardFramePrune {
    /// Shards with a latest-frame index examined.
    pub shards: u64,
    /// Shards examined whose frames all stay, and why. A shard the call
    /// stopped in before reaching any of its frames is in neither list.
    pub kept: Vec<(Vec<u8>, KeptShard)>,
    /// Frame keys examined.
    pub examined: u64,
    /// Shards whose old frames were deleted (or, in a dry run, deletable).
    pub pruned: Vec<PrunedShard>,
    /// Served shards whose frames stamped before the window's bound are
    /// kept, some of them, only because GLOBAL has not committed them.
    pub tip_lagging: Vec<(Vec<u8>, TipLag)>,
    /// Idle unserved shards whose committed frame is below their latest,
    /// with how many frame numbers above it, up to the latest, stay.
    pub above_tip: Vec<(Vec<u8>, u64)>,
    /// The first error of a [`KeptShard::Damaged`] shard.
    pub damage: Option<String>,
    /// Resume at this canonical frame key; `None` once every shard is done.
    pub next: Option<Vec<u8>>,
}

impl ShardFramePrune {
    pub fn frames(&self) -> u64 {
        self.pruned.iter().map(|p| p.frames).sum()
    }

    pub fn bytes(&self) -> u64 {
        self.pruned.iter().map(|p| p.bytes).sum()
    }

    /// Shards kept for `why`.
    pub fn kept(&self, why: KeptShard) -> u64 {
        self.kept.iter().filter(|(_, kept)| *kept == why).count() as u64
    }
}

fn store(error: impl std::fmt::Display) -> QuilError {
    QuilError::Store(error.to_string())
}

/// The latest-frame index: one key per shard filter holding a frame.
const LATEST_PREFIX: [u8; 2] = [
    encoding::CLOCK_FRAME,
    encoding::INDEX_LATEST | encoding::CLOCK_SHARD_FRAME,
];
const FRAME_PREFIX: [u8; 2] = [encoding::CLOCK_FRAME, encoding::CLOCK_SHARD_FRAME];
/// Seeks one probe for a shard's first frame at or after a number takes at
/// most; each skips the keys of a longer filter sorting there.
const PROBE_SEEKS: usize = 64;

/// `(filter, frame number)` of a canonical frame key.
fn split_frame_key(key: &[u8]) -> Option<(&[u8], u64)> {
    let at = key.len().checked_sub(8)?;
    if at <= FRAME_PREFIX.len() || !key.starts_with(&FRAME_PREFIX) {
        return None;
    }
    Some((
        &key[FRAME_PREFIX.len()..at],
        u64::from_be_bytes(key[at..].try_into().ok()?),
    ))
}

/// The first frame number of `filter` whose canonical key sorts after
/// `key`, a key of the shard's frame range that is not one of its frames
/// (a longer filter's); `None` when no frame number does.
fn frame_after(filter: &[u8], key: &[u8]) -> Option<u64> {
    let tail = key.get(FRAME_PREFIX.len() + filter.len()..)?;
    let mut number = [0u8; 8];
    let len = tail.len().min(8);
    number[..len].copy_from_slice(&tail[..len]);
    let number = u64::from_be_bytes(number);
    // A tail of 8 bytes or more starts with a frame number whose key is its
    // prefix and sorts first; a shorter one sorts before its zero padding.
    if tail.len() >= 8 {
        number.checked_add(1)
    } else {
        Some(number)
    }
}

/// The timestamp of a stored frame of `filter` numbered `number`; `None`
/// when it does not decode or is not that frame.
fn stamp(filter: &[u8], number: u64, value: &[u8]) -> Option<i64> {
    StoredShardFrameHeader::decode(value)
        .ok()
        .and_then(|frame| frame.header)
        .filter(|header| header.frame_number == number && header.address == filter)
        .map(|header| header.timestamp)
}

/// The arguments of one [`RocksClockStore::prune_shard_frames`] call its
/// served shards are pruned under.
struct Call<'a> {
    view: &'a ShardView<'a>,
    max_frames: usize,
    dry_run: bool,
}

/// A stored frame a probe found.
struct Probed {
    number: u64,
    stamp: Option<i64>,
    bytes: u64,
}

impl RocksClockStore {
    /// A pass compacts a shard's deleted frames once it removed at least this
    /// many bytes of them. An unserved shard's frames sit in bottommost files,
    /// which RocksDB rewrites only when newer data reaches them, so their
    /// space would stay taken. Below it the tombstones are left to RocksDB.
    pub const SHARD_FRAME_RECLAIM_BYTES: u64 = 64 << 20;

    /// Delete the canonical frames of shards the caller does not serve and
    /// whose latest frame's timestamp (milliseconds) is below
    /// `idle_before_ms`, keeping each shard's latest frame and its index;
    /// with a `window`, also the frames of served shards it lets go.
    /// Neither kind loses a frame from its keep-from frame on (the lower of
    /// `view.committed_tip` and `view.held_from`), and a shard without a
    /// committed frame keeps all its frames.
    /// `view.served` is asked for each shard before it is scanned and
    /// `view.at_deletion` before its deletion is written; a shard served then
    /// otherwise than when scanned, or that cannot be told, is kept, and so is
    /// one whose keep-from frame is then below a frame to be deleted, an
    /// unserved shard whose latest index moves meanwhile and a served one
    /// whose index falls back below the window's cutoff. Nothing else is
    /// touched: staged frames, fee, settlement, accumulator and spend
    /// records, certified states and every GLOBAL record stay. Frame keys are
    /// deleted one by one, never by range, so a shard whose filter extends
    /// another's keeps its frames. A shard whose reads meet a damaged block
    /// is kept and the call goes on to the next one; damage in the
    /// latest-frame index hides the shards behind it and fails the call.
    ///
    /// At most `max_frames` frame keys are examined, starting at the
    /// canonical frame key `resume` (or the first shard); pass the returned
    /// `next` to continue. The caller's keep-from frames are the contract
    /// that makes a store safe to prune: the frame GLOBAL committed and the
    /// lowest frame any running consensus host of the node may still read
    /// (the lowest pin floor, `view.held_from`, with `view.barrier` ordering
    /// a new pin after any deletion checked before it), on a worker's own
    /// store and on a regular master's copy alike, since an engine whose
    /// worker store could not be built runs on the master's stores. On a
    /// worker's own store a shard without a running host is not served
    /// there, so it is not pruned to a window.
    pub fn prune_shard_frames(
        &self,
        view: &ShardView<'_>,
        idle_before_ms: i64,
        window: Option<&ServedWindow>,
        resume: Option<&[u8]>,
        max_frames: usize,
        dry_run: bool,
    ) -> Result<ShardFramePrune> {
        let mut result = ShardFramePrune::default();
        let resume = resume.and_then(split_frame_key);
        let mut shards = self.db.raw_iterator();
        match resume {
            Some((filter, _)) => shards.seek(encoding::clock_shard_latest_index(filter)),
            None => shards.seek(LATEST_PREFIX),
        }
        while let (Some(key), Some(value)) = (shards.key(), shards.value()) {
            if !key.starts_with(&LATEST_PREFIX) {
                break;
            }
            let filter = key[LATEST_PREFIX.len()..].to_vec();
            let head = <[u8; 8]>::try_from(value).ok().map(u64::from_be_bytes);
            shards.next();
            let from = match resume {
                Some((at, frame)) if at == filter.as_slice() => frame,
                _ => 0,
            };
            result.shards += 1;
            let call = Call {
                view,
                max_frames,
                dry_run,
            };
            let Some(head) = head else {
                let why = if window.is_none() && (view.served)(&filter) {
                    KeptShard::Served
                } else {
                    KeptShard::Unreadable
                };
                result.kept.push((filter, why));
                continue;
            };
            let spent = if (view.served)(&filter) {
                let Some(window) = window else {
                    result.kept.push((filter, KeptShard::Served));
                    continue;
                };
                self.prune_served(&mut result, &call, window, filter.clone(), head, from)
            } else {
                self.prune_left(&mut result, &call, idle_before_ms, &filter, head, from)
            };
            match spent {
                Ok(true) => break,
                Ok(false) => {}
                // No retry gets past a damaged block, so the shard keeps the
                // frames not deleted yet and the others still get their turn.
                Err(error) if self.db.read_damage(&error.to_string()) => {
                    result.kept.push((filter, KeptShard::Damaged));
                    result.damage.get_or_insert_with(|| error.to_string());
                }
                Err(error) => return Err(error),
            }
        }
        shards.status().map_err(store)?;
        Ok(result)
    }

    /// Prune shard `filter`, which the caller does not serve and whose latest
    /// frame is `head`, from frame `from` when it is idle. True when the
    /// call's budget ran out in it (`result.next` is set).
    fn prune_left(
        &self,
        result: &mut ShardFramePrune,
        call: &Call<'_>,
        idle_before_ms: i64,
        filter: &[u8],
        head: u64,
        from: u64,
    ) -> Result<bool> {
        let mut keep = |why| {
            result.kept.push((filter.to_vec(), why));
            Ok(false)
        };
        match self.latest_frame_timestamp(filter, head)? {
            None => return keep(KeptShard::Unreadable),
            Some(timestamp) if timestamp >= idle_before_ms => return keep(KeptShard::Recent),
            Some(_) => {}
        }
        let Some(tip) = (call.view.committed_tip)(filter) else {
            return keep(KeptShard::NoTip);
        };
        if tip < head {
            result.above_tip.push((filter.to_vec(), head - tip));
        }
        let unheld = head.min(tip);
        let below = call.view.keep_from(filter, unheld);
        let budget = call.max_frames as u64;
        let scan = self.old_frames(filter, from, below, budget, None, &mut result.examined)?;
        if !scan.keys.is_empty() {
            let _deletion = call.view.deletion();
            // The shard may have been taken up while it was scanned.
            let index = encoding::clock_shard_latest_index(filter);
            if self.read_u64_index_checked(&index)? != Some(head) {
                result.kept.push((filter.to_vec(), KeptShard::Unreadable));
            } else if let Some(why) = kept_at_deletion(call.view, filter, false, below) {
                result.kept.push((filter.to_vec(), why));
            } else {
                if !call.dry_run {
                    self.delete_frames(&scan.keys)?;
                }
                result.pruned.push(PrunedShard {
                    filter: filter.to_vec(),
                    below,
                    frames: scan.keys.len() as u64,
                    bytes: scan.bytes,
                    served: false,
                    estimated: false,
                });
            }
        } else if scan.stopped.is_none() {
            let why = if below < unheld {
                KeptShard::Held
            } else if below < head {
                KeptShard::AboveTip
            } else {
                KeptShard::LatestOnly
            };
            result.kept.push((filter.to_vec(), why));
        }
        result.next = scan.stopped;
        Ok(result.next.is_some())
    }

    /// Prune served shard `filter`, whose latest frame is `head`, to
    /// `window`, from frame `from`. True when the call's budget ran out in
    /// it (`result.next` is set).
    fn prune_served(
        &self,
        result: &mut ShardFramePrune,
        call: &Call<'_>,
        window: &ServedWindow,
        filter: Vec<u8>,
        head: u64,
        from: u64,
    ) -> Result<bool> {
        let Some(tip) = (call.view.committed_tip)(&filter) else {
            result.kept.push((filter, KeptShard::NoTip));
            return Ok(false);
        };
        let window_cut = head.saturating_sub(window.keep_frames);
        let aged = self.first_young_frame(&filter, window_cut, window.stamped_before_ms)?;
        if tip < aged {
            let lag = TipLag {
                committed: tip,
                head,
                aged,
            };
            result.tip_lagging.push((filter.clone(), lag));
        }
        let unheld = aged.min(tip);
        let below = call.view.keep_from(&filter, unheld);
        if window.estimate {
            match self.estimate_frames(&filter, below)? {
                Some((frames, bytes)) => result.pruned.push(PrunedShard {
                    filter,
                    below,
                    frames,
                    bytes,
                    served: true,
                    estimated: true,
                }),
                None if below < unheld => result.kept.push((filter, KeptShard::Held)),
                None => result.kept.push((filter, KeptShard::Window)),
            }
            return Ok(false);
        }
        let scan = self.old_frames(
            &filter,
            from,
            below,
            call.max_frames as u64,
            Some(window.stamped_before_ms),
            &mut result.examined,
        )?;
        if !scan.keys.is_empty() {
            let _deletion = call.view.deletion();
            // The head only moves up; a shard left meanwhile is judged as
            // unserved by the next call.
            let index = encoding::clock_shard_latest_index(&filter);
            let now = self.read_u64_index_checked(&index)?;
            if now.is_none_or(|now| below > now.saturating_sub(window.keep_frames)) {
                result.kept.push((filter.clone(), KeptShard::Unreadable));
            } else if let Some(why) = kept_at_deletion(call.view, &filter, true, below) {
                result.kept.push((filter.clone(), why));
            } else {
                if !call.dry_run {
                    self.delete_frames(&scan.keys)?;
                }
                result.pruned.push(PrunedShard {
                    filter: filter.clone(),
                    below,
                    frames: scan.keys.len() as u64,
                    bytes: scan.bytes,
                    served: true,
                    estimated: false,
                });
            }
        } else if scan.stopped.is_none() {
            let why = if below < unheld {
                KeptShard::Held
            } else {
                KeptShard::Window
            };
            result.kept.push((filter.clone(), why));
        }
        if scan.stopped.is_some() {
            result.next = scan.stopped;
            return Ok(true);
        }
        Ok(false)
    }

    fn delete_frames(&self, keys: &[Vec<u8>]) -> Result<()> {
        let mut batch = quil_forest::DisjointBatch::new(encoding::CLOCK_SHARD_SERVING_PREFIXES);
        for key in keys {
            batch.delete(key).map_err(store)?;
        }
        self.db
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(store)
    }

    /// The filters of every shard with a latest-frame index.
    pub fn indexed_shard_filters(&self) -> Result<Vec<Vec<u8>>> {
        let mut filters = Vec::new();
        let mut it = self.db.raw_iterator();
        it.seek(LATEST_PREFIX);
        while let Some(key) = it.key() {
            if !key.starts_with(&LATEST_PREFIX) {
                break;
            }
            filters.push(key[LATEST_PREFIX.len()..].to_vec());
            it.next();
        }
        it.status().map_err(store)?;
        Ok(filters)
    }

    /// Compact the frame keys of `filter` below `below`, which a prune pass
    /// deleted, down to the bottommost level. The caller starts none while the
    /// store is known to be damaged
    /// ([`damage_known`](quil_forest::CoordinatedDb::damage_known)): a
    /// damaged block in any table file it reads, a neighbour's too, fails it
    /// and stops every later write.
    pub fn compact_pruned_shard_frames(&self, filter: &[u8], below: u64) -> Result<()> {
        let start = encoding::clock_shard_frame_key(filter, 0);
        let end = encoding::clock_shard_frame_key(filter, below);
        let mut options = rocksdb::CompactOptions::default();
        options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::ForceOptimized);
        self.db
            .compact_range_opt(Some(&start), Some(&end), &options)
            .map_err(store)
    }

    /// The timestamp of shard `filter`'s frame `head`; `None` when it is
    /// missing or is not that frame.
    fn latest_frame_timestamp(&self, filter: &[u8], head: u64) -> Result<Option<i64>> {
        let Some(bytes) = self
            .db
            .get(encoding::clock_shard_frame_key(filter, head))
            .map_err(store)?
        else {
            return Ok(None);
        };
        Ok(global::AppShardFrame::decode(bytes.as_slice())
            .ok()
            .and_then(|frame| frame.header)
            .filter(|header| header.frame_number == head && header.address == filter)
            .map(|header| header.timestamp))
    }

    /// The first stored frame of exactly `filter` in `[from, below)`, read
    /// for its header; `None` when there is none, or none within
    /// [`PROBE_SEEKS`] seeks past a longer filter's keys.
    fn first_frame_in(&self, filter: &[u8], from: u64, below: u64) -> Result<Option<Probed>> {
        let end = encoding::clock_shard_frame_key(filter, below);
        let mut it = self.db.raw_iterator();
        let mut at = from;
        for _ in 0..PROBE_SEEKS {
            if at >= below {
                break;
            }
            it.seek(encoding::clock_shard_frame_key(filter, at));
            let (Some(key), Some(value)) = (it.key(), it.value()) else {
                break;
            };
            if key >= end.as_slice() {
                break;
            }
            match split_frame_key(key) {
                Some((owner, number)) if owner == filter => {
                    return Ok(Some(Probed {
                        number,
                        stamp: stamp(filter, number, value),
                        bytes: (key.len() + value.len()) as u64,
                    }));
                }
                _ => match frame_after(filter, key) {
                    Some(next) => at = next,
                    None => break,
                },
            }
        }
        it.status().map_err(store)?;
        Ok(None)
    }

    /// The lowest frame number `n` below `below` from which on no stored
    /// frame of `filter` below `below` is stamped before `before_ms`, found
    /// by binary search over frame numbers (stamps rise with them); `below`
    /// when every stored frame under it is. A frame that does not decode, or
    /// that a probe cannot reach, counts as recent.
    fn first_young_frame(&self, filter: &[u8], below: u64, before_ms: i64) -> Result<u64> {
        let young = |n: u64| -> Result<bool> {
            Ok(match self.first_frame_in(filter, n, below)? {
                None => true,
                Some(found) => found.stamp.is_none_or(|stamp| stamp >= before_ms),
            })
        };
        let (mut lo, mut hi) = (0u64, below);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if young(mid)? {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        Ok(lo)
    }

    /// Frames and bytes of `filter` below `below`, estimated from its lowest
    /// stored frame and one halfway to `below`: frame numbers missing in
    /// between count as stored. `None` when no frame is below `below`.
    fn estimate_frames(&self, filter: &[u8], below: u64) -> Result<Option<(u64, u64)>> {
        let Some(lowest) = self.first_frame_in(filter, 0, below)? else {
            return Ok(None);
        };
        let frames = below - lowest.number;
        let middle = lowest.number + frames / 2;
        let size = match self.first_frame_in(filter, middle, below)? {
            Some(other) if other.number != lowest.number => (lowest.bytes + other.bytes) / 2,
            _ => lowest.bytes,
        };
        Ok(Some((frames, frames.saturating_mul(size))))
    }

    /// The canonical frame keys of exactly `filter` in `[from, below)`,
    /// until `examined`, which counts each key read, a failed scan's too,
    /// reaches `budget`. With `before_ms`, the scan ends at the first frame
    /// stamped at or after it, or not decoding.
    fn old_frames(
        &self,
        filter: &[u8],
        from: u64,
        below: u64,
        budget: u64,
        before_ms: Option<i64>,
        examined: &mut u64,
    ) -> Result<FrameScan> {
        let mut scan = FrameScan::default();
        if from >= below {
            return Ok(scan);
        }
        let end = encoding::clock_shard_frame_key(filter, below);
        let mut it = self.db.raw_iterator();
        it.seek(encoding::clock_shard_frame_key(filter, from));
        while let (Some(key), Some(value)) = (it.key(), it.value()) {
            if key >= end.as_slice() {
                break;
            }
            if *examined >= budget {
                // Resume with this shard: at this key's frame, or, at a
                // longer filter's key sorting inside the range, at the first
                // frame of this shard sorting after it, so a call that
                // examined only such keys still moves on.
                let at = match split_frame_key(key) {
                    Some((owner, n)) if owner == filter => Some(n),
                    _ => frame_after(filter, key),
                };
                scan.stopped = at.map(|at| encoding::clock_shard_frame_key(filter, at));
                break;
            }
            *examined += 1;
            if let Some((owner, number)) = split_frame_key(key) {
                if owner == filter {
                    if let Some(before_ms) = before_ms {
                        if stamp(filter, number, value).is_none_or(|stamp| stamp >= before_ms) {
                            break;
                        }
                    }
                    scan.bytes += (key.len() + value.len()) as u64;
                    scan.keys.push(key.to_vec());
                }
            }
            it.next();
        }
        it.status().map_err(store)?;
        Ok(scan)
    }
}

#[derive(Default)]
struct FrameScan {
    keys: Vec<Vec<u8>>,
    bytes: u64,
    /// Where the next call resumes, when the budget ran out.
    stopped: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_damage::{flip_in_table, noise};
    use quil_types::store::ClockStore;
    use std::cell::Cell;

    fn open(dir: &std::path::Path) -> RocksClockStore {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        RocksClockStore::new(quil_forest::CoordinatedDb::new(
            rocksdb::DB::open(&opts, dir).unwrap(),
        ))
    }

    /// Frames `1..=head` of `filter`, frame `n` stamped `stamp + n`.
    fn serve(s: &RocksClockStore, filter: &[u8], head: u64, stamp: i64, body: usize) {
        serve_seeded(s, filter, head, stamp, body, 0);
    }

    /// [`serve`] with bodies of their own per `seed`.
    fn serve_seeded(
        s: &RocksClockStore,
        filter: &[u8],
        head: u64,
        stamp: i64,
        body: usize,
        seed: u64,
    ) {
        for n in 1..=head {
            let frame = global::AppShardFrame {
                header: Some(global::FrameHeader {
                    address: filter.to_vec(),
                    frame_number: n,
                    timestamp: stamp + n as i64,
                    output: noise(seed + n, body),
                    ..Default::default()
                }),
                ..Default::default()
            };
            s.store_shard_clock_frame_for_serving(&[n as u8; 32], &frame)
                .unwrap();
        }
    }

    /// Frame numbers stored under exactly `filter`.
    fn stored(s: &RocksClockStore, filter: &[u8]) -> Vec<u64> {
        let start = encoding::clock_shard_frame_key(filter, 0);
        s.db.iterator(rocksdb::IteratorMode::From(
            &start,
            rocksdb::Direction::Forward,
        ))
        .map(|e| e.unwrap().0)
        .take_while(|k| k.starts_with(&FRAME_PREFIX))
        .filter_map(|k| {
            split_frame_key(&k)
                .filter(|(owner, _)| *owner == filter)
                .map(|(_, n)| n)
        })
        .collect()
    }

    const OLD: i64 = 1_000;
    const BOUND: i64 = 100_000;
    const NEW: i64 = 200_000;

    impl RocksClockStore {
        /// [`Self::prune_shard_frames`] with `served` asked again before each
        /// deletion, as a caller listing its served shards anew does.
        fn prune_with(
            &self,
            served: &dyn Fn(&[u8]) -> bool,
            tip: &dyn Fn(&[u8]) -> Option<u64>,
            idle_before_ms: i64,
            window: Option<&ServedWindow>,
            (resume, max_frames): (Option<&[u8]>, usize),
            dry_run: bool,
        ) -> Result<ShardFramePrune> {
            let again = |filter: &[u8]| {
                Some(ShardNow {
                    served: served(filter),
                    keep_from: tip(filter),
                })
            };
            let view = ShardView {
                served,
                committed_tip: tip,
                at_deletion: &again,
                held_from: &|_| None,
                barrier: None,
            };
            self.prune_shard_frames(&view, idle_before_ms, window, resume, max_frames, dry_run)
        }
    }

    /// GLOBAL committed every frame of every shard.
    fn all_committed(_: &[u8]) -> Option<u64> {
        Some(u64::MAX)
    }

    /// An idle unserved shard keeps every frame from the one GLOBAL
    /// committed on, which no archive may hold yet, and a shard without a
    /// committed frame keeps all of them.
    #[test]
    fn an_unserved_shard_keeps_the_frames_global_has_not_committed() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let lagging = vec![0x11; 35];
        let unknown = vec![0x22; 35];
        serve(&s, &lagging, 40, OLD, 8);
        serve(&s, &unknown, 40, OLD, 8);
        let tip = |f: &[u8]| (f == lagging.as_slice()).then_some(30);

        let pass = s
            .prune_with(&|_| false, &tip, BOUND, None, (None, usize::MAX), false)
            .unwrap();

        assert_eq!(
            stored(&s, &lagging),
            (30..=40).collect::<Vec<_>>(),
            "the frames from the committed one on stay"
        );
        assert_eq!(
            stored(&s, &unknown),
            (1..=40).collect::<Vec<_>>(),
            "a shard without a committed frame keeps them all: the committed one on stay"
        );
        assert_eq!(pass.above_tip, vec![(lagging.clone(), 10)]);
        assert!(pass.kept.contains(&(unknown.clone(), KeptShard::NoTip)));

        let again = s
            .prune_with(&|_| false, &tip, BOUND, None, (None, usize::MAX), false)
            .unwrap();
        assert!(
            again.kept.contains(&(lagging.clone(), KeptShard::AboveTip)),
            "with none left below it, a shard is kept above its committed frame: {:?}",
            again.kept
        );
    }

    /// An idle unserved shard GLOBAL committed up to its latest frame keeps
    /// only that frame, as before committed frames were read: nothing of it
    /// is held above its committed frame.
    #[test]
    fn an_unserved_shard_committed_to_its_latest_keeps_only_that_frame() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let done = vec![0x11; 35];
        serve(&s, &done, 40, OLD, 8);
        let tip = |_: &[u8]| Some(40);

        let pass = s
            .prune_with(&|_| false, &tip, BOUND, None, (None, usize::MAX), false)
            .unwrap();
        let again = s
            .prune_with(&|_| false, &tip, BOUND, None, (None, usize::MAX), false)
            .unwrap();

        assert_eq!(stored(&s, &done), vec![40], "only the latest frame stays");
        assert_eq!(
            (pass.above_tip.len(), again.kept(KeptShard::LatestOnly)),
            (0, 1),
            "a shard committed to its latest is not held above it: {:?}",
            again.kept
        );
    }

    /// A shard the caller cannot tell it serves when its deletion is to be
    /// written keeps its frames, unserved or served.
    #[test]
    fn a_shard_whose_service_cannot_be_told_before_its_deletion_keeps_its_frames() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let (left, served) = (vec![0x11; 35], vec![0x22; 35]);
        serve(&s, &left, 40, OLD, 8);
        serve(&s, &served, 400, OLD, 8);
        let is_served = |f: &[u8]| f == served.as_slice();
        let view = ShardView {
            served: &is_served,
            committed_tip: &all_committed,
            at_deletion: &|_| None,
            held_from: &|_| None,
            barrier: None,
        };

        let pass = s
            .prune_shard_frames(
                &view,
                BOUND,
                Some(&window(AGED, false)),
                None,
                usize::MAX,
                false,
            )
            .unwrap();

        assert_eq!(
            (stored(&s, &left).len(), stored(&s, &served).len()),
            (40, 400),
            "an untold shard keeps its frames"
        );
        assert_eq!(pass.kept(KeptShard::Unlisted), 2);
    }

    /// An unserved shard idle past the bound keeps only its latest frame;
    /// a served shard, a recently left one and a served shard whose filter
    /// extends the pruned one (its keys sort inside the pruned range) keep
    /// every frame, and so do the pruned shard's other records.
    #[test]
    fn only_idle_unserved_shards_lose_their_old_frames() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let left = vec![0x11; 35];
        let mut longer = left.clone();
        longer.push(0x00);
        let served = vec![0x22; 35];
        let recent = vec![0x33; 35];
        serve(&s, &left, 40, OLD, 8);
        serve(&s, &longer, 40, OLD, 8);
        serve(&s, &served, 40, OLD, 8);
        serve(&s, &recent, 40, NEW, 8);
        s.put_shard_frame_fee_total(&left, 3, 77).unwrap();
        let staged = global::AppShardFrame {
            header: Some(global::FrameHeader {
                address: left.clone(),
                frame_number: 41,
                ..Default::default()
            }),
            ..Default::default()
        };
        let txn = s.new_transaction(false).unwrap();
        s.stage_shard_clock_frame(&[0x41; 32], &staged, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        let is_served = |f: &[u8]| f == served.as_slice() || f == longer.as_slice();

        let pass = s
            .prune_with(
                &is_served,
                &all_committed,
                BOUND,
                None,
                (None, usize::MAX),
                false,
            )
            .unwrap();

        assert_eq!(
            stored(&s, &left),
            vec![40],
            "an unserved idle shard keeps only its latest frame"
        );
        assert_eq!(
            s.get_latest_shard_clock_frame(&left)
                .unwrap()
                .header
                .unwrap()
                .frame_number,
            40,
            "the latest frame and its index stay"
        );
        let all: Vec<u64> = (1..=40).collect();
        assert_eq!(stored(&s, &served), all, "a served shard keeps every frame");
        assert_eq!(
            stored(&s, &recent),
            all,
            "a recently left shard keeps every frame"
        );
        assert_eq!(
            stored(&s, &longer),
            all,
            "a shard whose filter extends the pruned one keeps every frame"
        );
        assert_eq!(s.get_shard_frame_fee_total(&left, 3).unwrap(), Some(77));
        assert!(s
            .get_staged_shard_clock_frame(&left, 41, &[0x41; 32], false)
            .is_ok());
        assert_eq!(pass.frames(), 39);
        assert_eq!(
            (
                pass.shards,
                pass.kept(KeptShard::Served),
                pass.kept(KeptShard::Recent)
            ),
            (4, 2, 1)
        );
        assert_eq!(pass.next, None);
        let again = s
            .prune_with(
                &is_served,
                &all_committed,
                BOUND,
                None,
                (None, usize::MAX),
                false,
            )
            .unwrap();
        assert!(again.pruned.is_empty());
        assert_eq!(
            again.kept(KeptShard::LatestOnly),
            1,
            "a pruned shard is kept with only its latest frame"
        );
    }

    /// A call examines at most its budget of frame keys, a longer filter's
    /// keys inside the range included, and the next call goes on from where
    /// it stopped until every old frame is gone.
    #[test]
    fn bounded_calls_resume_until_every_old_frame_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let left = vec![0x11; 35];
        let mut longer = left.clone();
        longer.push(0x00);
        let other = vec![0x44; 35];
        serve(&s, &left, 30, OLD, 8);
        serve(&s, &longer, 30, OLD, 8);
        serve(&s, &other, 30, OLD, 8);
        let is_served = |f: &[u8]| f == longer.as_slice();

        let (mut next, mut calls, mut frames) = (None::<Vec<u8>>, 0, 0);
        loop {
            let pass = s
                .prune_with(
                    &is_served,
                    &all_committed,
                    BOUND,
                    None,
                    (next.as_deref(), 7),
                    false,
                )
                .unwrap();
            assert!(pass.examined <= 7, "a call stays within its budget");
            calls += 1;
            frames += pass.frames();
            next = pass.next;
            if next.is_none() {
                break;
            }
            assert!(calls < 100, "the calls make progress");
        }
        assert_eq!(stored(&s, &left), vec![30], "every old frame is gone");
        assert!(calls > 2, "the work was split over several calls");
        assert_eq!(frames, 58);
        assert_eq!(stored(&s, &other), vec![30]);
        assert_eq!(stored(&s, &longer).len(), 30);
    }

    /// A dry run deletes nothing and measures what the real call deletes.
    #[test]
    fn a_dry_run_measures_the_deletion_and_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let left = vec![0x11; 36];
        serve(&s, &left, 20, OLD, 100);
        let none = |_: &[u8]| false;

        let dry = s
            .prune_with(&none, &all_committed, BOUND, None, (None, usize::MAX), true)
            .unwrap();
        assert_eq!(dry.frames(), 19, "a dry run counts the old frames");
        assert_eq!(stored(&s, &left).len(), 20, "a dry run deletes nothing");
        let real = s
            .prune_with(
                &none,
                &all_committed,
                BOUND,
                None,
                (None, usize::MAX),
                false,
            )
            .unwrap();
        assert_eq!(real, dry);
        assert!(real.bytes() > 19 * 100);
        assert_eq!(stored(&s, &left), vec![20]);
    }

    /// A shard taken up between its scan and its deletion keeps its frames;
    /// the others still go.
    #[test]
    fn a_shard_taken_up_during_its_scan_keeps_its_frames() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let taken = vec![0x11; 35];
        let left = vec![0x55; 35];
        serve(&s, &taken, 10, OLD, 8);
        serve(&s, &left, 10, OLD, 8);
        let asked = Cell::new(0);
        let is_served = |f: &[u8]| {
            if f != taken.as_slice() {
                return false;
            }
            asked.set(asked.get() + 1);
            asked.get() > 1
        };

        let pass = s
            .prune_with(
                &is_served,
                &all_committed,
                BOUND,
                None,
                (None, usize::MAX),
                false,
            )
            .unwrap();
        assert_eq!(
            stored(&s, &left),
            vec![10],
            "an unserved idle shard keeps only its latest frame"
        );
        assert_eq!(
            stored(&s, &taken).len(),
            10,
            "a shard taken up during its scan keeps its frames"
        );
        assert_eq!(pass.kept(KeptShard::Served), 1);
    }

    /// Compacting a pruned shard's range drops its table files.
    #[test]
    fn compacting_pruned_frames_reclaims_their_space() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let left = vec![0x11; 35];
        serve(&s, &left, 200, OLD, 64 << 10);
        s.db.flush().unwrap();
        let sst = |s: &RocksClockStore| -> u64 {
            s.db.live_files()
                .unwrap()
                .iter()
                .map(|f| f.size as u64)
                .sum()
        };
        let before = sst(&s);
        let pass = s
            .prune_with(
                &|_| false,
                &all_committed,
                BOUND,
                None,
                (None, usize::MAX),
                false,
            )
            .unwrap();
        assert_eq!(pass.frames(), 199, "the old frames are deleted");
        s.compact_pruned_shard_frames(&left, pass.pruned[0].below)
            .unwrap();
        assert!(
            sst(&s) < before / 10,
            "compaction reclaims the pruned frames' space: {} of {before} bytes left",
            sst(&s)
        );
        assert_eq!(stored(&s, &left), vec![200]);
    }

    const KEEP: u64 = 256;
    /// Served-shard frames are stamped `OLD + n`; all are older than this.
    const AGED: i64 = OLD + 100_000;

    fn window(stamped_before_ms: i64, estimate: bool) -> ServedWindow {
        ServedWindow {
            keep_frames: KEEP,
            stamped_before_ms,
            estimate,
        }
    }

    fn prune(
        s: &RocksClockStore,
        served: &dyn Fn(&[u8]) -> bool,
        tip: &dyn Fn(&[u8]) -> Option<u64>,
        window: &ServedWindow,
    ) -> ShardFramePrune {
        s.prune_with(served, tip, BOUND, Some(window), (None, usize::MAX), false)
            .unwrap()
    }

    /// A served shard GLOBAL has committed past keeps the frames within the
    /// window below its head and its latest index; an unserved idle shard
    /// beside it still keeps only its latest frame.
    #[test]
    fn a_served_shard_keeps_the_window_below_its_head() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        let left = vec![0x11; 35];
        serve(&s, &served, 400, OLD, 8);
        serve(&s, &left, 40, OLD, 8);
        let tip = |_: &[u8]| Some(1_000);
        let is_served = |f: &[u8]| f == served.as_slice();

        let pass = prune(&s, &is_served, &tip, &window(AGED, false));

        let kept: Vec<u64> = (400 - KEEP..=400).collect();
        assert_eq!(
            stored(&s, &served),
            kept,
            "a served shard keeps the {KEEP} frames below its head"
        );
        assert_eq!(stored(&s, &left), vec![40]);
        let pruned = pass.pruned.iter().find(|p| p.filter == served).unwrap();
        assert_eq!(
            (pruned.below, pruned.frames, pruned.served),
            (144, 143, true)
        );
        assert!(pass.tip_lagging.is_empty());
        assert_eq!(
            s.get_latest_shard_clock_frame_number(&served).unwrap(),
            Some(400),
            "the latest index stays"
        );
        let again = prune(&s, &is_served, &tip, &window(AGED, false));
        assert_eq!(
            again.kept(KeptShard::Window),
            1,
            "nothing is left below the window"
        );
    }

    /// A served shard keeps every frame from the one GLOBAL committed on,
    /// and is reported when that holds back frames past the age bound; a
    /// served shard without a committed frame keeps them all.
    #[test]
    fn a_lagging_committed_tip_keeps_every_frame_above_it() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let lagging = vec![0x22; 35];
        let untipped = vec![0x33; 35];
        serve(&s, &lagging, 400, OLD, 8);
        serve(&s, &untipped, 400, OLD, 8);
        let tip = |f: &[u8]| (f == lagging.as_slice()).then_some(100);

        let pass = prune(&s, &|_| true, &tip, &window(AGED, false));

        let kept: Vec<u64> = (100..=400).collect();
        assert_eq!(
            stored(&s, &lagging),
            kept,
            "frames from the committed one on stay"
        );
        let lag = TipLag {
            committed: 100,
            head: 400,
            aged: 400 - KEEP,
        };
        assert_eq!(pass.tip_lagging, vec![(lagging.clone(), lag)]);
        assert_eq!(
            stored(&s, &untipped).len(),
            400,
            "no committed frame keeps all"
        );
        assert_eq!(pass.kept(KeptShard::NoTip), 1);
    }

    /// A frame stamped exactly at the age bound is not past it.
    #[test]
    fn a_frame_stamped_at_the_age_bound_stays() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        serve(&s, &served, 400, OLD, 8);
        let tip = |_: &[u8]| Some(1_000);

        // Frame n is stamped OLD + n: frame 50 is stamped at the bound.
        prune(&s, &|_| true, &tip, &window(OLD + 50, false));

        assert_eq!(
            stored(&s, &served),
            (50..=400).collect::<Vec<_>>(),
            "a frame stamped at the bound is not past it"
        );
    }

    /// Frames stamped at or after the age bound stay, and so does every
    /// frame above the first such one even when older frames follow it.
    #[test]
    fn frames_stamped_after_the_age_bound_stay() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        serve(&s, &served, 400, OLD, 8);
        let young = global::AppShardFrame {
            header: Some(global::FrameHeader {
                address: served.clone(),
                frame_number: 20,
                timestamp: OLD + 1_000,
                ..Default::default()
            }),
            ..Default::default()
        };
        s.store_shard_clock_frame_for_serving(&[20; 32], &young)
            .unwrap();
        let tip = |_: &[u8]| Some(1_000);

        prune(&s, &|_| true, &tip, &window(OLD + 50, false));

        let kept: Vec<u64> = (20..=400).collect();
        assert_eq!(
            stored(&s, &served),
            kept,
            "frames from the first one stamped after the bound on stay"
        );
    }

    /// A served shard's head moving up after it was read does not stop the
    /// deletion: the cutoff is still that far below the new head.
    #[test]
    fn a_served_head_moving_during_the_scan_still_prunes() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        serve(&s, &served, 400, OLD, 8);
        let asked = Cell::new(0);
        let is_served = |_: &[u8]| {
            // Asked first right after the head was read, before the scan.
            asked.set(asked.get() + 1);
            if asked.get() == 1 {
                serve(&s, &served, 420, OLD, 8);
            }
            true
        };
        let tip = |_: &[u8]| Some(1_000);

        let pass = prune(&s, &is_served, &tip, &window(AGED, false));

        assert_eq!(pass.frames(), 143, "the old frames go: {pass:?}");
        let kept: Vec<u64> = (144..=420).collect();
        assert_eq!(stored(&s, &served), kept);
    }

    /// A served shard left between its scan and its deletion keeps its
    /// frames; the next call judges it as unserved.
    #[test]
    fn a_served_shard_left_during_its_scan_keeps_its_frames() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        serve(&s, &served, 400, NEW, 8);
        let asked = Cell::new(0);
        let is_served = |_: &[u8]| {
            asked.set(asked.get() + 1);
            asked.get() == 1
        };
        let tip = |_: &[u8]| Some(1_000);

        let pass = prune(&s, &is_served, &tip, &window(NEW + 100_000, false));

        assert_eq!(
            stored(&s, &served).len(),
            400,
            "a left shard keeps its frames"
        );
        assert_eq!(pass.kept(KeptShard::Left), 1);
    }

    /// A shard whose keep-from frame, asked again when its deletion is to be
    /// written, is below the frames scanned for deletion keeps them, served
    /// or unserved, and so does one whose keep-from frame is then unknown: a
    /// pin replaced during the pass with a lower floor.
    #[test]
    fn a_keep_from_frame_lowered_before_its_deletion_keeps_the_frames() {
        for lowered in [Some(50), None] {
            let dir = tempfile::tempdir().unwrap();
            let s = open(dir.path());
            let (left, served) = (vec![0x11; 35], vec![0x22; 35]);
            serve(&s, &left, 40, OLD, 8);
            serve(&s, &served, 400, OLD, 8);
            let is_served = |f: &[u8]| f == served.as_slice();
            let now = |f: &[u8]| {
                Some(ShardNow {
                    served: is_served(f),
                    keep_from: if f == left.as_slice() {
                        lowered.map(|_| 10)
                    } else {
                        lowered
                    },
                })
            };
            let view = ShardView {
                served: &is_served,
                committed_tip: &all_committed,
                at_deletion: &now,
                held_from: &|_| None,
                barrier: None,
            };

            let pass = s
                .prune_shard_frames(
                    &view,
                    BOUND,
                    Some(&window(AGED, false)),
                    None,
                    usize::MAX,
                    false,
                )
                .unwrap();

            assert_eq!(
                (stored(&s, &left).len(), stored(&s, &served).len()),
                (40, 400),
                "a lowered keep-from frame keeps the frames above it ({lowered:?})"
            );
            assert_eq!(pass.kept(KeptShard::Lowered), 2);
            assert!(pass.pruned.is_empty());
        }

        // Still at or above the frames scanned: the deletion goes ahead.
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        serve(&s, &served, 400, OLD, 8);
        let now = |_: &[u8]| {
            Some(ShardNow {
                served: true,
                keep_from: Some(400 - KEEP),
            })
        };
        let view = ShardView {
            served: &|_| true,
            committed_tip: &all_committed,
            at_deletion: &now,
            held_from: &|_| None,
            barrier: None,
        };
        s.prune_shard_frames(
            &view,
            BOUND,
            Some(&window(AGED, false)),
            None,
            usize::MAX,
            false,
        )
        .unwrap();
        assert_eq!(stored(&s, &served).len(), KEEP as usize + 1);
    }

    /// A served shard whose filter extends a pruned served shard's (its keys
    /// sort inside the pruned range) keeps its frames.
    #[test]
    fn a_longer_served_filter_keeps_its_frames() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        let mut longer = served.clone();
        longer.push(0x00);
        serve(&s, &served, 400, OLD, 8);
        serve(&s, &longer, 400, OLD, 8);
        let tip = |f: &[u8]| (f == served.as_slice()).then_some(1_000);

        prune(&s, &|_| true, &tip, &window(AGED, false));

        assert_eq!(stored(&s, &served).len(), KEEP as usize + 1);
        assert_eq!(
            stored(&s, &longer).len(),
            400,
            "a longer filter keeps its frames"
        );
    }

    /// Bounded calls over served shards go on from where each stopped until
    /// every frame below each window is gone.
    #[test]
    fn bounded_calls_resume_through_served_windows() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let one = vec![0x22; 35];
        let mut longer = one.clone();
        longer.push(0x00);
        let two = vec![0x44; 35];
        for filter in [&one, &longer, &two] {
            serve(&s, filter, 300, OLD, 8);
        }
        let tip = |f: &[u8]| (f != longer.as_slice()).then_some(1_000);
        let window = window(AGED, false);

        let (mut next, mut calls, mut frames) = (None::<Vec<u8>>, 0, 0);
        loop {
            let pass = s
                .prune_with(
                    &|_| true,
                    &tip,
                    BOUND,
                    Some(&window),
                    (next.as_deref(), 7),
                    false,
                )
                .unwrap();
            assert!(pass.examined <= 7, "a call stays within its budget");
            calls += 1;
            frames += pass.frames();
            next = pass.next;
            if next.is_none() {
                break;
            }
            assert!(calls < 1_000, "the calls make progress");
        }
        assert!(calls > 2, "the work was split over several calls");
        assert_eq!(frames, 2 * 43);
        assert_eq!(stored(&s, &one).len(), KEEP as usize + 1);
        assert_eq!(stored(&s, &two).len(), KEEP as usize + 1);
        assert_eq!(stored(&s, &longer).len(), 300);
    }

    /// An estimating window deletes nothing and estimates what a real call
    /// deletes; a dry run of a real one measures it exactly.
    #[test]
    fn an_estimating_window_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        serve(&s, &served, 400, OLD, 100);
        let tip = |_: &[u8]| Some(1_000);

        let estimate = prune(&s, &|_| true, &tip, &window(AGED, true));
        assert_eq!(
            stored(&s, &served).len(),
            400,
            "an estimate deletes nothing"
        );
        let dry = s
            .prune_with(
                &|_| true,
                &tip,
                BOUND,
                Some(&window(AGED, false)),
                (None, usize::MAX),
                true,
            )
            .unwrap();
        assert_eq!(stored(&s, &served).len(), 400, "a dry run deletes nothing");
        let real = prune(&s, &|_| true, &tip, &window(AGED, false));
        assert_eq!(real, dry);
        let (guess, exact) = (&estimate.pruned[0], &real.pruned[0]);
        assert!(guess.estimated && !exact.estimated);
        assert_eq!((guess.below, guess.frames), (exact.below, exact.frames));
        assert!(
            guess.bytes.abs_diff(exact.bytes) <= exact.bytes / 10,
            "the byte estimate is within a tenth: {} of {}",
            guess.bytes,
            exact.bytes
        );
    }

    /// An old frame stored again below a pruned window (a late mirror) goes
    /// on the next call; the latest index stays.
    #[test]
    fn an_old_frame_mirrored_again_goes_on_the_next_call() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let served = vec![0x22; 35];
        serve(&s, &served, 400, OLD, 8);
        let tip = |_: &[u8]| Some(1_000);
        prune(&s, &|_| true, &tip, &window(AGED, false));
        let late = global::AppShardFrame {
            header: Some(global::FrameHeader {
                address: served.clone(),
                frame_number: 5,
                timestamp: OLD + 5,
                ..Default::default()
            }),
            ..Default::default()
        };
        s.store_shard_clock_frame_for_serving(&[5; 32], &late)
            .unwrap();
        assert_eq!(stored(&s, &served)[0], 5);

        let pass = prune(&s, &|_| true, &tip, &window(AGED, false));

        assert_eq!(pass.frames(), 1, "the late frame goes: {pass:?}");
        assert_eq!(stored(&s, &served).len(), KEEP as usize + 1);
        assert_eq!(
            s.get_latest_shard_clock_frame_number(&served).unwrap(),
            Some(400),
            "the latest index stays"
        );
    }

    /// A damaged block in one shard keeps that shard's frames and does not
    /// stop the pass, unserved or served, from pruning the others. Uses
    /// only what both builds have, so it fails on the one without the fix.
    #[test]
    fn a_damaged_shard_does_not_stop_the_others_from_being_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let (first, damaged, last) = (vec![0x11; 35], vec![0x22; 35], vec![0x33; 35]);
        for (filter, seed) in [(&first, 1_000), (&damaged, 2_000), (&last, 3_000)] {
            serve_seeded(&s, filter, 6, OLD, 8_192, seed);
        }
        s.db.flush().unwrap();
        flip_in_table(dir.path(), &noise(2_003, 8_192));

        let pass = s.prune_with(
            &|_| false,
            &all_committed,
            BOUND,
            None,
            (None, usize::MAX),
            false,
        );

        let old = |filter: &[u8]| {
            let key = encoding::clock_shard_frame_key(filter, 5);
            s.db.get(key).unwrap().is_some()
        };
        assert!(!old(&first), "the shard before it is pruned");
        assert!(
            !old(&last),
            "the damaged shard stopped the pass before the next one"
        );
        pass.expect("the pass goes on");
    }

    /// The pass names the damaged shard and its error, and an error that is
    /// not a damaged block still fails it.
    #[test]
    fn a_damaged_shard_is_kept_whole_and_named() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let (damaged, last) = (vec![0x22; 35], vec![0x33; 35]);
        serve_seeded(&s, &damaged, 6, OLD, 8_192, 2_000);
        serve_seeded(&s, &last, 6, OLD, 8_192, 3_000);
        s.db.flush().unwrap();
        let body = noise(2_003, 8_192);
        flip_in_table(dir.path(), &body);
        let prune = || {
            s.prune_with(
                &|_| false,
                &all_committed,
                BOUND,
                None,
                (None, usize::MAX),
                false,
            )
        };
        let pass = prune().unwrap();
        assert_eq!(pass.kept, vec![(damaged.clone(), KeptShard::Damaged)]);
        assert!(
            pass.damage
                .as_ref()
                .is_some_and(|error| error.contains("Corruption")),
            "{:?}",
            pass.damage
        );
        flip_in_table(dir.path(), &body);
        assert_eq!(stored(&s, &damaged), (1..=6).collect::<Vec<_>>());

        s.db.refuse_writes("IO error: No space left on device");
        assert!(prune().is_err(), "a refused deletion fails the pass");
    }

    /// The same for a served shard, whose frames are read one by one.
    #[test]
    fn a_damaged_served_shard_does_not_stop_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let (damaged, last) = (vec![0x22; 35], vec![0x33; 35]);
        serve_seeded(&s, &damaged, 400, OLD, 1_024, 20_000);
        serve_seeded(&s, &last, 400, OLD, 1_024, 30_000);
        s.db.flush().unwrap();
        flip_in_table(dir.path(), &noise(20_003, 1_024));
        let window = ServedWindow {
            keep_frames: 100,
            stamped_before_ms: NEW,
            estimate: false,
        };
        let pass = s
            .prune_with(
                &|_| true,
                &all_committed,
                BOUND,
                Some(&window),
                (None, usize::MAX),
                false,
            )
            .unwrap();
        assert_eq!(pass.kept, vec![(damaged, KeptShard::Damaged)]);
        assert_eq!(pass.pruned.len(), 1, "{:?}", pass.pruned);
        assert_eq!(pass.pruned[0].filter, last);
    }

    /// A compaction whose files hold a damaged block, here another shard's
    /// in the same table file, would stop every later write of the store:
    /// the read before it meets the block, so it fails naming it without
    /// starting and the store still writes.
    #[test]
    fn a_compaction_beside_a_damaged_block_is_skipped_and_the_store_writes() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(dir.path());
        let (healthy, damaged) = (vec![0x11; 35], vec![0x22; 35]);
        serve_seeded(&s, &healthy, 6, OLD, 8_192, 1_000);
        serve_seeded(&s, &damaged, 6, OLD, 8_192, 2_000);
        s.db.flush().unwrap();
        flip_in_table(dir.path(), &noise(2_003, 8_192));
        let only_healthy = |filter: &[u8]| (filter == healthy.as_slice()).then_some(u64::MAX);
        let pass = s
            .prune_with(
                &|_| false,
                &only_healthy,
                BOUND,
                None,
                (None, usize::MAX),
                false,
            )
            .unwrap();
        assert_eq!(pass.frames(), 5);
        s.db.put(b"probe", b"1")
            .expect("a pruned store with a damaged block still writes");

        let compacted = s
            .compact_pruned_shard_frames(&healthy, pass.pruned[0].below)
            .unwrap_err()
            .to_string();
        assert!(
            compacted.contains("skipped") && compacted.contains("Corruption"),
            "{compacted}"
        );

        s.db.put(b"probe", b"2")
            .expect("the store still writes after the skipped compaction");
        assert!(!s.db.write_failed());
    }

    /// The keys read of damaged shards count against the call's bound, so a
    /// store with many of them is not read past it.
    #[test]
    fn damaged_shards_count_against_the_frames_a_call_examines() {
        for served in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let s = open(dir.path());
            let shards: Vec<Vec<u8>> = (1..=3u8).map(|n| vec![n; 35]).collect();
            for (n, filter) in (1..).zip(&shards) {
                serve_seeded(&s, filter, 40, OLD, 8_192, n * 1_000);
            }
            s.db.flush().unwrap();
            // Frame 9 of the first two: 8 frames are read before it.
            flip_in_table(dir.path(), &noise(1_009, 8_192));
            flip_in_table(dir.path(), &noise(2_009, 8_192));
            let window = ServedWindow {
                keep_frames: 10,
                stamped_before_ms: NEW,
                estimate: false,
            };
            let call = |resume: Option<&[u8]>| {
                s.prune_with(
                    &|_| served,
                    &all_committed,
                    BOUND,
                    served.then_some(&window),
                    (resume, 20),
                    false,
                )
                .unwrap()
            };
            let first = call(None);
            assert_eq!(
                (first.examined, first.frames()),
                (20, 4),
                "the call reads 20 frames in all, served {served}"
            );
            assert_eq!(first.kept(KeptShard::Damaged), 2, "{first:?}");
            let next = first.next.expect("the bound stopped the call");
            assert_eq!(
                call(Some(&next)).frames(),
                20,
                "the next call goes on in the healthy shard"
            );
        }
    }
}
