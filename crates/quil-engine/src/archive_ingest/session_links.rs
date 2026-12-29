//! Links across a committee-session boundary, as sequenced ingest and
//! GLOBAL voters read them ([`ArchiveAppShardIngest::carried_chain`],
//! [`super::other_copy_in`]).
//!
//! A session's first frame names the session's genesis as its parent, not
//! the frame below it: the last frame its predecessor sealed. Walking down
//! a carried chain, a copy held below such a frame is another identity
//! than the one named, which reads as another frame than GLOBAL's at that
//! number. The walk dropped the sealed last frame there, and voters
//! declined headers over it. Here the link is classified from GLOBAL's
//! session records: a session based at that frame whose genesis is the
//! name opens there, and the frame below is the one its predecessor
//! sealed ([`crate::app_handoff::sealed_at`]). Only a final verdict lets
//! a copy be dropped, and every dropped copy is kept in memory
//! ([`Links::dropped`]) until the cursor passes it, so a revised verdict
//! takes it back.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quil_cw_consensus::handoff::Session;
use quil_execution::global_intrinsic::handoff::{self, CommittedView};
use quil_types::proto::global::AppShardFrame;
use tracing::{error, info, warn};

use super::{frame_identity, ArchiveAppShardIngest, CommittedOnce, CursorId};
use crate::app_handoff::Sealed;

/// How long a link GLOBAL's records do not settle because the view read is
/// behind the sequenced frame stops the walk before it acts on a provisional
/// verdict that it is no session's first frame ([`Verdict::Pending`]).
/// Sequenced ingest is GLOBAL execution's gate, so a wait here stops the
/// archive's GLOBAL frame. Past the hook's first wait line (30 s), before its
/// second (60 s). The provisional verdict writes and deletes nothing in the
/// store. A link whose records cannot be read has no bound: it says nothing
/// of the frame, so nothing is dropped or applied until they read.
pub(super) const PENDING_BOUND: Duration = Duration::from_secs(60);

/// Copies dropped on a final verdict kept in memory per shard
/// ([`Links::dropped`]); the lowest numbers are kept, as the ingest
/// materializes them first. Copies dropped on a provisional verdict are
/// kept until the verdict is final, whatever their number.
pub(super) const MAX_DROPPED_PER_SHARD: usize = 8;

/// How often a line sums up links waiting on GLOBAL's records and copies
/// dropped on a provisional verdict.
const LINKS_SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

/// Why GLOBAL's committed view could not be read
/// ([`CommittedOnce::read_checked`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ViewError {
    /// A GLOBAL state sync has installed some of its chunks but not the
    /// last: an expected wait.
    SyncInProgress,
    /// Any other capture failure while a committee-handoff policy is
    /// installed (a coverage gap, no cursor yet).
    Unavailable(String),
}

impl ViewError {
    pub(super) fn of(error: &quil_types::error::QuilError) -> Self {
        if handoff::global_sync_in_progress(error) {
            Self::SyncInProgress
        } else {
            Self::Unavailable(error.to_string())
        }
    }
}

/// What GLOBAL's records say of a link at frame `n` named `p` by the frame
/// above it: whether a session opens at `n + 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Link {
    /// A session based at `n` with genesis `p` opens; the frame at `n` is
    /// the one its predecessor sealed.
    Opener([u8; 32]),
    /// The shard's first session opens: no frame below it.
    OpenerFirst,
    /// No committee-handoff policy: no session exists anywhere.
    NoPolicy,
    /// No listed session opens there, in the view at `view_frame`.
    NoSession { view_frame: u64 },
    /// The view or its records could not be read, or disagree.
    Unreadable(Unreadable),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unreadable {
    SyncInProgress,
    Unavailable,
    Inconsistent,
}

impl Link {
    /// The link a read of GLOBAL's records gives
    /// ([`CommittedOnce::read_checked`] of [`Links::read_link`]).
    fn of(read: &Result<Option<quil_types::error::Result<Link>>, ViewError>) -> Self {
        match read {
            Ok(None) => Self::NoPolicy,
            Ok(Some(Ok(link))) => *link,
            Ok(Some(Err(_))) => Self::Unreadable(Unreadable::Inconsistent),
            Err(ViewError::SyncInProgress) => Self::Unreadable(Unreadable::SyncInProgress),
            Err(ViewError::Unavailable(_)) => Self::Unreadable(Unreadable::Unavailable),
        }
    }

    fn positive(self) -> bool {
        matches!(self, Link::Opener(_) | Link::OpenerFirst)
    }
}

/// What sequenced ingest does at a link, for GLOBAL frame `G`
/// ([`Links::verdict`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Opener([u8; 32]),
    OpenerFirst,
    /// No session opens there, read at a view that must hold its record:
    /// final.
    Sibling,
    /// Not settled: the view is behind `G - 1`, or unreadable.
    Pending(&'static str),
}

/// What a link's verdict says of the frame stored at the cursor, where the
/// frame above names another: one rule for sequenced ingest
/// ([`ArchiveAppShardIngest::check_cursor_pair`]) and for voters and leaders
/// ([`vote_at_cursor`]).
enum AtCursor {
    /// It is the frame the chain carries there, or the chain carries none.
    Stands,
    /// The chain carries this frame there: the stored one gives way, unless
    /// GLOBAL committed another than this ([`gives_way`]).
    Another([u8; 32]),
    /// Not settled.
    Pending(&'static str),
}

impl AtCursor {
    fn of(verdict: Verdict, stored: [u8; 32], named: [u8; 32]) -> Self {
        match verdict {
            Verdict::Opener(sealed) if sealed == stored => Self::Stands,
            Verdict::OpenerFirst => Self::Stands,
            Verdict::Opener(sealed) => Self::Another(sealed),
            Verdict::Sibling => Self::Another(named),
            Verdict::Pending(cause) => Self::Pending(cause),
        }
    }
}

/// A link's classification as published for voters ([`super::HeldBodies`]):
/// the link, whether sequenced ingest acted on it provisionally, and the
/// GLOBAL sync-install count its records were read under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Published {
    pub(super) link: Link,
    pub(super) provisional: bool,
    pub(super) installs: u64,
}

impl Published {
    /// How a voter reads it, with GLOBAL's sync-install count `installs`
    /// now and the GLOBAL frame `sequenced` sequencing last ran for:
    /// `Some(true)` a final sibling, `Some(false)` not yet known, `None` a
    /// fresh opener verdict, whose named frame the caller compares.
    pub(super) fn sibling_for_vote(&self, installs: u64, sequenced: u64) -> Option<bool> {
        if self.provisional {
            return Some(false);
        }
        match self.link {
            Link::Opener(_) | Link::OpenerFirst if self.installs == installs => None,
            Link::Opener(_) | Link::OpenerFirst => Some(false),
            Link::NoPolicy => Some(true),
            Link::NoSession { view_frame } => Some(view_frame + 1 >= sequenced),
            Link::Unreadable(_) => Some(false),
        }
    }
}

/// The sessions of one shard based at or above the lowest frame a link is
/// classified at, by generation, as read at `view_frame`. Generation
/// indexes and session records are written once, so a refresh reads only
/// generations above `through`; a GLOBAL sync, which can replace them,
/// clears the list ([`Links::note_sequencing`]).
struct Bases {
    view_frame: u64,
    through: Option<u64>,
    at: BTreeMap<u64, Session>,
}

/// A copy taken out of the walk as another frame than the one named
/// ([`ArchiveAppShardIngest::drop_sibling`]).
pub(super) struct Dropped {
    pub(super) frame: AppShardFrame,
    /// Dropped on a provisional verdict: kept until a final one.
    pub(super) pinned: bool,
}

/// What the archive knows of the frame at its cursor, which the walk's
/// lowest named parent must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CursorPair {
    /// Not read since a restart: read from the store at the next walk.
    Unknown,
    Known([u8; 32]),
    /// Found another frame than the chain names; not checked again until
    /// the cursor moves.
    Released,
}

/// The cursor frame a provisional verdict released, kept to be classified
/// again: `stored`, the identity stored there; `named`, what the frame
/// above names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CursorKept {
    pub(super) frame: u64,
    pub(super) stored: [u8; 32],
    pub(super) named: [u8; 32],
}

struct ShardLinks {
    bases: Option<Bases>,
    sealed: HashMap<[u8; 32], Sealed>,
    dropped: BTreeMap<(u64, [u8; 32]), Dropped>,
    /// Links classified Pending with a copy held below them, and since when.
    pending_since: BTreeMap<u64, (Instant, &'static str)>,
    /// Links acted on provisionally, warned once each.
    provisional: BTreeSet<u64>,
    /// Numbers whose committed copy was kept, reported once each.
    guarded: BTreeSet<u64>,
    cursor: CursorPair,
    cursor_kept: Option<CursorKept>,
}

impl Default for ShardLinks {
    fn default() -> Self {
        Self {
            bases: None,
            sealed: HashMap::new(),
            dropped: BTreeMap::new(),
            pending_since: BTreeMap::new(),
            provisional: BTreeSet::new(),
            guarded: BTreeSet::new(),
            cursor: CursorPair::Unknown,
            cursor_kept: None,
        }
    }
}

/// Per-shard state of session-boundary links, and the GLOBAL sync-install
/// count it was read under.
#[derive(Default)]
pub(super) struct Links {
    shards: HashMap<Vec<u8>, ShardLinks>,
    /// GLOBAL's sync-install count when cached records were last cleared.
    records_seen: u64,
    /// The GLOBAL frame sequencing last ran for.
    last_sequenced: u64,
    /// Provisional verdicts acted on since the process started.
    provisional_exits: u64,
    summarized: Option<Instant>,
    /// Added to every elapsed wait, for tests of [`PENDING_BOUND`].
    #[cfg(test)]
    pub(super) skew: Duration,
    /// What every view capture answers, for tests of an unreadable view.
    #[cfg(test)]
    pub(super) view_error: Option<ViewError>,
    /// Called once after a classification's reads, before its verdict is
    /// kept: a GLOBAL sync installing concurrently.
    #[cfg(test)]
    pub(super) on_classify: Option<Box<dyn FnOnce() + Send>>,
    /// Classifications that read GLOBAL's records.
    #[cfg(test)]
    pub(super) record_reads: u64,
}

fn short(id: &[u8; 32]) -> String {
    hex::encode(&id[..8])
}

impl Links {
    /// Nothing classified yet, under GLOBAL's sync-install count
    /// `installs`.
    pub(super) fn new(installs: u64) -> Self {
        Self {
            records_seen: installs,
            ..Self::default()
        }
    }

    fn shard(&mut self, address: &[u8]) -> &mut ShardLinks {
        self.shards.entry(address.to_vec()).or_default()
    }

    fn elapsed(&self, since: Instant) -> Duration {
        let elapsed = since.elapsed();
        #[cfg(test)]
        let elapsed = elapsed + self.skew;
        elapsed
    }

    /// Forget everything (a legacy-history discard).
    pub(super) fn clear(&mut self) {
        self.shards.clear();
    }

    /// The verdict a link's `link` gives sequencing for GLOBAL frame `g`
    /// (design rule 2: a sibling is final only at a view that must hold an
    /// opener's record, `view_frame + 1 >= g`).
    pub(super) fn verdict(link: Link, g: u64) -> Verdict {
        match link {
            Link::Opener(d) => Verdict::Opener(d),
            Link::OpenerFirst => Verdict::OpenerFirst,
            Link::NoPolicy => Verdict::Sibling,
            Link::NoSession { view_frame } if view_frame + 1 >= g => Verdict::Sibling,
            Link::NoSession { .. } => Verdict::Pending("GLOBAL view behind the sequenced frame"),
            Link::Unreadable(Unreadable::SyncInProgress) => {
                Verdict::Pending("GLOBAL state sync in progress")
            }
            Link::Unreadable(Unreadable::Unavailable) => {
                Verdict::Pending("GLOBAL view unavailable")
            }
            Link::Unreadable(Unreadable::Inconsistent) => {
                Verdict::Pending("GLOBAL session records inconsistent")
            }
        }
    }

    /// The copy dropped at `number` with `identity`, taken back.
    pub(super) fn take_dropped(
        &mut self,
        address: &[u8],
        number: u64,
        identity: [u8; 32],
    ) -> Option<AppShardFrame> {
        let shard = self.shards.get_mut(address)?;
        shard
            .dropped
            .remove(&(number, identity))
            .map(|dropped| dropped.frame)
    }

    /// Keep a dropped copy, within [`MAX_DROPPED_PER_SHARD`] unpinned ones:
    /// past it the highest unpinned key leaves (asked for again, as before
    /// copies were kept).
    pub(super) fn keep_dropped(
        &mut self,
        address: &[u8],
        number: u64,
        identity: [u8; 32],
        frame: AppShardFrame,
        pinned: bool,
    ) {
        let dropped = &mut self.shard(address).dropped;
        let pinned = pinned
            || dropped
                .get(&(number, identity))
                .is_some_and(|kept| kept.pinned);
        dropped.insert((number, identity), Dropped { frame, pinned });
        bound_dropped(dropped);
    }

    /// Whether a dropped copy is kept at `number` with `identity`, and
    /// pinned.
    #[cfg(test)]
    pub(super) fn dropped(&self, address: &[u8], number: u64, identity: [u8; 32]) -> Option<bool> {
        self.shards
            .get(address)?
            .dropped
            .get(&(number, identity))
            .map(|dropped| dropped.pinned)
    }

    /// The keys of `address`'s dropped copies.
    #[cfg(test)]
    pub(super) fn dropped_keys(&self, address: &[u8]) -> Vec<(u64, [u8; 32])> {
        self.shards
            .get(address)
            .map(|shard| shard.dropped.keys().copied().collect())
            .unwrap_or_default()
    }

    pub(super) fn cursor_pair(&self, address: &[u8]) -> CursorPair {
        self.shards
            .get(address)
            .map_or(CursorPair::Unknown, |shard| shard.cursor)
    }

    /// `address` materialized the frame of `identity` at its cursor.
    pub(super) fn cursor_known(&mut self, address: &[u8], identity: Option<[u8; 32]>) {
        self.shard(address).cursor = identity.map_or(CursorPair::Unknown, CursorPair::Known);
    }

    pub(super) fn cursor_kept(&self, address: &[u8]) -> Option<CursorKept> {
        self.shards.get(address).and_then(|shard| shard.cursor_kept)
    }

    /// `address` materialized `frame`, of `identity`: prune what lies at or
    /// below it, except what a kept cursor frame still needs.
    pub(super) fn advanced(&mut self, address: &[u8], frame: u64, identity: Option<[u8; 32]>) {
        let shard = self.shard(address);
        shard.cursor = identity.map_or(CursorPair::Unknown, CursorPair::Known);
        let floor = shard
            .cursor_kept
            .map_or(frame, |kept| kept.frame.min(frame));
        for (number, (since, cause)) in shard.pending_since.range(..=frame) {
            info!(address = %hex::encode(address), frame = number, cause, waited_ms = since.elapsed().as_millis() as u64,
                "archive ingest: a link GLOBAL's records could not settle ended as the cursor passed it");
        }
        shard.pending_since = shard.pending_since.split_off(&(frame + 1));
        shard.provisional = shard.provisional.split_off(&(frame + 1));
        shard.guarded = shard.guarded.split_off(&(frame + 1));
        shard.dropped = shard.dropped.split_off(&(frame + 1, [0; 32]));
        if let Some(bases) = shard.bases.as_mut() {
            bases.at.retain(|_, session| session.base_frame >= floor);
            let kept: BTreeSet<[u8; 32]> = bases
                .at
                .values()
                .filter_map(|session| session.id().ok())
                .collect();
            shard.sealed.retain(|id, _| kept.contains(id));
        }
    }

    /// Before a hook's walk for GLOBAL frame `g`: a GLOBAL sync that
    /// installed a chunk since records were cached may have replaced them,
    /// so cached bases, sealed answers and published opener verdicts are
    /// read again. Read before the walk, so a sync installing during it is
    /// seen at the next call. Returns whether they were cleared.
    pub(super) fn note_sequencing(&mut self, installs: u64, g: u64) -> bool {
        let cleared = installs != self.records_seen;
        if cleared {
            for shard in self.shards.values_mut() {
                shard.bases = None;
                shard.sealed.clear();
            }
            info!(
                installs,
                previous = self.records_seen,
                global_frame = g,
                "archive ingest: a GLOBAL state sync installed records since session links were read; \
                 cached session bases and opener verdicts are read again"
            );
            self.records_seen = installs;
        }
        self.last_sequenced = g;
        cleared
    }

    /// The link at `n` named `p`, read from `view` (cached bases refreshed
    /// to the view's frame, generations above the last read only).
    fn read_link(
        shard: &mut ShardLinks,
        view: &CommittedView,
        filter: &[u8],
        n: u64,
        p: [u8; 32],
        floor: u64,
    ) -> quil_types::error::Result<Link> {
        let view_frame = view.frame();
        let refresh = shard
            .bases
            .as_ref()
            .is_none_or(|bases| bases.view_frame != view_frame);
        if refresh {
            refresh_bases(shard, view, filter, floor)?;
        }
        let Some(bases) = shard.bases.as_ref() else {
            return Ok(Link::NoSession { view_frame });
        };
        let opens = bases
            .at
            .values()
            .find(|session| session.base_frame == n && session.genesis == p)
            .cloned();
        match opens {
            Some(session) => Ok(
                match crate::app_handoff::sealed_at(view, &session, &mut shard.sealed)? {
                    Sealed::Frame(digest) => Link::Opener(digest),
                    Sealed::First => Link::OpenerFirst,
                },
            ),
            None => Ok(Link::NoSession {
                view_frame: bases.view_frame,
            }),
        }
    }

    /// A line every [`LINKS_SUMMARY_INTERVAL`] while links wait on GLOBAL's
    /// records or copies stay dropped on a provisional verdict.
    pub(super) fn summarize(&mut self) {
        if self
            .summarized
            .is_some_and(|at| at.elapsed() < LINKS_SUMMARY_INTERVAL)
        {
            return;
        }
        let pending: usize = self.shards.values().map(|s| s.pending_since.len()).sum();
        let pinned_per_shard =
            |shard: &ShardLinks| shard.dropped.values().filter(|d| d.pinned).count();
        let pinned: usize = self.shards.values().map(pinned_per_shard).sum();
        let max_pinned = self
            .shards
            .values()
            .map(pinned_per_shard)
            .max()
            .unwrap_or(0);
        let kept = self
            .shards
            .values()
            .filter(|shard| shard.cursor_kept.is_some())
            .count();
        if pending == 0 && pinned == 0 && kept == 0 {
            return;
        }
        self.summarized = Some(Instant::now());
        info!(pending, pinned, max_pinned, cursor_kept = kept, provisional_exits = self.provisional_exits,
            "archive ingest: session links waiting on GLOBAL's records (pending), and copies dropped on a \
             provisional verdict (pinned), kept in memory until GLOBAL's records settle them; check the \
             GLOBAL state sync and the view's coverage if this persists");
    }
}

/// Within [`MAX_DROPPED_PER_SHARD`] unpinned copies, drop the highest.
fn bound_dropped(dropped: &mut BTreeMap<(u64, [u8; 32]), Dropped>) {
    loop {
        let unpinned = dropped.values().filter(|d| !d.pinned).count();
        if unpinned <= MAX_DROPPED_PER_SHARD {
            return;
        }
        let Some(highest) = dropped
            .iter()
            .rev()
            .find(|(_, d)| !d.pinned)
            .map(|(&key, _)| key)
        else {
            return;
        };
        dropped.remove(&highest);
    }
}

/// The session opening above frame `n` of `filter` under the genesis `p`,
/// read from `global`'s committed records as sequenced ingest reads them;
/// `None` when none is found there, they cannot be read, or a GLOBAL sync
/// installed records meanwhile.
pub(super) fn opening(
    global: &Arc<quil_hypergraph::HypergraphCrdt>,
    filter: &[u8],
    n: u64,
    p: [u8; 32],
) -> Option<Link> {
    let installs = global.global_sync_installs();
    let before = installs.load(Ordering::Acquire);
    let view = crate::app_handoff::committed_view(global).ok()??;
    let link = Links::read_link(&mut ShardLinks::default(), &view, filter, n, p, n).ok()?;
    (link.positive() && installs.load(Ordering::Acquire) == before).then_some(link)
}

/// Whether a header passes over the frame `stored` at the cursor `c` of
/// `filter`, where the chain it carries names `named`: whether sequenced
/// ingest would go on ([`AtCursor`]), read now from GLOBAL's records.
/// `None` while they do not tell: unreadable, installed by a GLOBAL sync
/// meanwhile, or without GLOBAL frame `sequenced`, the last sequenced, which
/// may have committed the stored frame.
pub(super) fn vote_at_cursor(
    committed: &CommittedOnce,
    filter: &[u8],
    c: u64,
    stored: [u8; 32],
    named: [u8; 32],
    sequenced: u64,
) -> Option<bool> {
    let installs = committed.global.global_sync_installs();
    let before = installs.load(Ordering::Acquire);
    let link = Link::of(&committed.read_checked(|view| {
        Links::read_link(&mut ShardLinks::default(), view, filter, c, named, c)
    }));
    let verdict = Links::verdict(link, sequenced.saturating_add(1));
    let passes = match AtCursor::of(verdict, stored, named) {
        AtCursor::Stands => Some(true),
        AtCursor::Another(named) => gives_way(committed, filter, c, named),
        AtCursor::Pending(_) => None,
    };
    passes.filter(|_| installs.load(Ordering::Acquire) == before)
}

/// The frame GLOBAL committed at `number` of `address` (the head's lookup,
/// then the session based there), if any. `None` when the view cannot be
/// read.
fn committed_frame(
    committed: &CommittedOnce,
    address: &[u8],
    number: u64,
) -> Option<Option<[u8; 32]>> {
    match committed.read_checked(|view| {
        crate::app_handoff::committed_or_sealed_digest_in(view, address, number)
    }) {
        Ok(Some(Ok(digest))) => Some(digest),
        Ok(None) => Some(None),
        Ok(Some(Err(_))) | Err(_) => None,
    }
}

/// Whether GLOBAL committed the frame of `identity` at `number` of
/// `address`: such a copy is never dropped. `None` when the view cannot be
/// read.
fn committed_at(
    committed: &CommittedOnce,
    address: &[u8],
    number: u64,
    identity: [u8; 32],
) -> Option<bool> {
    committed_frame(committed, address, number).map(|digest| digest == Some(identity))
}

/// Whether the frame stored at the cursor `c` of `address` gives way to
/// another, `named`: not where GLOBAL committed a frame other than `named`,
/// be it the stored one or a third. `None` when the view cannot be read.
fn gives_way(committed: &CommittedOnce, address: &[u8], c: u64, named: [u8; 32]) -> Option<bool> {
    committed_frame(committed, address, c)
        .map(|digest| digest.is_none_or(|committed| committed == named))
}

/// Read `filter`'s sessions based at or above `floor` into `shard.bases`,
/// from the head down; generations already listed are not read again.
fn refresh_bases(
    shard: &mut ShardLinks,
    view: &CommittedView,
    filter: &[u8],
    floor: u64,
) -> quil_types::error::Result<()> {
    let view_frame = view.frame();
    let Some(head) = handoff::head(view, filter)? else {
        shard.bases = Some(Bases {
            view_frame,
            through: None,
            at: BTreeMap::new(),
        });
        return Ok(());
    };
    let mut bases = match shard.bases.take() {
        Some(bases)
            if bases
                .through
                .is_none_or(|through| through <= head.generation) =>
        {
            bases
        }
        _ => Bases {
            view_frame,
            through: None,
            at: BTreeMap::new(),
        },
    };
    let mut generation = head.generation;
    loop {
        if bases.through.is_some_and(|through| generation <= through) {
            break;
        }
        let session = if generation == head.generation {
            head.clone()
        } else {
            match handoff::session_at_generation(view, filter, generation)? {
                Some(session) => session,
                // A shard whose first session is generation 1 has no
                // legacy source below it.
                None if generation == 0 => break,
                None => {
                    return Err(quil_types::error::QuilError::Store(format!(
                        "committee session generation {generation} below the head is not recorded"
                    )))
                }
            }
        };
        if session.base_frame < floor {
            break;
        }
        bases.at.insert(generation, session);
        let Some(below) = generation.checked_sub(1) else {
            break;
        };
        generation = below;
    }
    bases.through = Some(head.generation);
    bases.view_frame = view_frame;
    shard.bases = Some(bases);
    Ok(())
}

impl ArchiveAppShardIngest {
    /// The lowest frame of `address` a link may be classified at: the
    /// cursor, or a kept cursor frame below it.
    fn links_floor(&mut self, address: &[u8]) -> u64 {
        let cursor = self.last_materialized.get(address).copied().unwrap_or(0);
        self.links
            .shards
            .get(address)
            .and_then(|shard| shard.cursor_kept)
            .map_or(cursor, |kept| kept.frame.min(cursor))
    }

    /// The link at frame `n` of `address` named `p` by the frame above:
    /// a published opener verdict as is, else read from GLOBAL's committed
    /// view, and published for voters.
    pub(super) fn classify_link(
        &mut self,
        address: &[u8],
        n: u64,
        p: [u8; 32],
        committed: &CommittedOnce,
    ) -> Link {
        if let Some(published) = self.held_bodies.link(address, n, p) {
            if published.link.positive() {
                return published.link;
            }
        }
        let floor = self.links_floor(address);
        let stamp = self.links.records_seen;
        let shard = self.links.shard(address);
        let read =
            committed.read_checked(|view| Links::read_link(shard, view, address, n, p, floor));
        #[cfg(test)]
        {
            self.links.record_reads += 1;
            if let Some(hook) = self.links.on_classify.take() {
                hook();
            }
        }
        if let Ok(Some(Err(error))) = &read {
            if let Some(attempts) = crate::bounded_warn::due(
                "archive ingest: GLOBAL's session records for a link",
                address,
                &[],
            ) {
                warn!(attempts, address = %hex::encode(address), frame = n, named = %short(&p), %error,
                    "archive ingest: GLOBAL's session records for a link the frame above names disagree; \
                     the link waits as unsettled");
            }
        }
        let link = Link::of(&read);
        let provisional = self
            .links
            .shards
            .get(address)
            .is_some_and(|shard| shard.provisional.contains(&n))
            && !matches!(
                Links::verdict(link, self.links.last_sequenced),
                Verdict::Opener(_) | Verdict::OpenerFirst | Verdict::Sibling
            );
        self.held_bodies.publish_link(
            address,
            n,
            p,
            Published {
                link,
                provisional,
                installs: stamp,
            },
        );
        link
    }

    /// A link the walk classified `verdict` at `n` for GLOBAL frame `g`,
    /// final: an unsettled wait there ends, a copy kept pinned is now
    /// kept as any dropped copy, and below an opener the refusal at `n`
    /// names `named`, the sealed frame, not the genesis that stood for it.
    /// Another frame named below a sibling is sought in place of the one
    /// refused only as [`Self::carried_chain`] has it.
    pub(super) fn settle_link(
        &mut self,
        address: &[u8],
        n: u64,
        named: [u8; 32],
        verdict: Verdict,
        g: u64,
    ) {
        let shard = self.links.shard(address);
        if let Some((since, cause)) = shard.pending_since.remove(&n) {
            info!(address = %hex::encode(address), frame = n, cause, ?verdict, global_frame = g,
                waited_ms = since.elapsed().as_millis() as u64,
                "archive ingest: GLOBAL's records settled a link that waited");
        }
        if shard.provisional.remove(&n) {
            info!(address = %hex::encode(address), frame = n, ?verdict, named = %short(&named), global_frame = g,
                "archive ingest: a provisional verdict on a link is now final");
        }
        let mut unpinned = false;
        for (&(number, _), dropped) in shard.dropped.range_mut((n, [0; 32])..=(n, [0xff; 32])) {
            if number == n && dropped.pinned {
                dropped.pinned = false;
                unpinned = true;
            }
        }
        if unpinned {
            bound_dropped(&mut shard.dropped);
        }
        if let Some(carried) = self
            .carried
            .get_mut(address)
            .and_then(|carried| carried.get_mut(&n))
            .filter(|_| matches!(verdict, Verdict::Opener(_)))
        {
            *carried = named;
        }
        if let Some(published) = self.held_bodies.link(address, n, named) {
            if published.provisional {
                self.held_bodies.publish_link(
                    address,
                    n,
                    named,
                    Published {
                        provisional: false,
                        ..published
                    },
                );
            }
        }
    }

    /// A link at `n` named `p` the walk cannot settle (`cause`), with a
    /// copy held below it: whether it still waits. Past [`PENDING_BOUND`]
    /// one read at a view behind the sequenced frame is acted on as a
    /// provisional sibling, warned once; one whose records cannot be read
    /// waits until they are.
    pub(super) fn link_waits(
        &mut self,
        address: &[u8],
        n: u64,
        p: [u8; 32],
        cause: &'static str,
        g: u64,
    ) -> bool {
        let link = self
            .held_bodies
            .link(address, n, p)
            .map(|published| published.link);
        let unread = matches!(link, Some(Link::Unreadable(_)));
        let view_frame = match link {
            Some(Link::NoSession { view_frame }) => Some(view_frame),
            _ => None,
        };
        let shard = self.links.shards.entry(address.to_vec()).or_default();
        let since = match shard.pending_since.get(&n) {
            Some(&(since, _)) => since,
            None => {
                let now = Instant::now();
                shard.pending_since.insert(n, (now, cause));
                info!(address = %hex::encode(address), frame = n, named = %short(&p), cause, ?view_frame,
                    global_frame = g, bound_secs = PENDING_BOUND.as_secs(),
                    "archive ingest: GLOBAL's records cannot yet tell whether a session opens above a held \
                     frame; GLOBAL execution waits for them, nothing is dropped");
                now
            }
        };
        let waited = self.links.elapsed(since);
        if waited < PENDING_BOUND {
            return true;
        }
        if unread {
            self.warn_unread(address, n, p, cause, Some(waited));
            return true;
        }
        let shard = self.links.shard(address);
        if shard.provisional.insert(n) {
            self.links.provisional_exits += 1;
            warn!(address = %hex::encode(address), frame = n, named = %short(&p), cause, ?view_frame, global_frame = g,
                waited_secs = waited.as_secs(),
                "archive ingest: a link GLOBAL's records could not settle within the bound is taken as no \
                 session's first frame, provisionally: the held copy is kept in memory, not deleted, and is \
                 taken back if the records later show a session opening there; check the GLOBAL state sync");
        }
        if let Some(published) = self.held_bodies.link(address, n, p) {
            self.held_bodies.publish_link(
                address,
                n,
                p,
                Published {
                    provisional: true,
                    ..published
                },
            );
        }
        false
    }

    /// Whether GLOBAL's records cannot be read of frame `number` of
    /// `address`, where a copy of another frame than `named` is held: none
    /// is dropped or forgotten then, warned while it lasts.
    pub(super) fn records_unread(
        &self,
        address: &[u8],
        number: u64,
        named: [u8; 32],
        committed: &CommittedOnce,
    ) -> bool {
        let unread = committed_at(committed, address, number, named).is_none();
        if unread {
            self.warn_unread(address, number, named, "GLOBAL records unreadable", None);
        }
        unread
    }

    fn warn_unread(
        &self,
        address: &[u8],
        number: u64,
        named: [u8; 32],
        cause: &'static str,
        waited: Option<Duration>,
    ) {
        if let Some(attempts) = crate::bounded_warn::due(
            "archive ingest: GLOBAL's records unreadable over a held frame",
            address,
            &[],
        ) {
            warn!(attempts, address = %hex::encode(address), frame = number, named = %short(&named), cause,
                waited_secs = waited.map_or(0, |waited| waited.as_secs()),
                "archive ingest: GLOBAL's records cannot be read to tell whether a held frame is the one the \
                 chain names; nothing is dropped or applied, and this archive's GLOBAL execution waits, until \
                 they read. Check the GLOBAL state sync and the GLOBAL store's errors");
        }
    }

    /// Whether a copy of `identity` at `number` may be dropped as
    /// another frame than `named`. A copy GLOBAL committed there
    /// is kept, reported once: a header naming another frame there is a
    /// GLOBAL inconsistency, not a sibling. A view that cannot be read may
    /// hide such a commit: the copy is kept until it reads.
    pub(super) fn may_drop(
        &mut self,
        address: &[u8],
        number: u64,
        identity: [u8; 32],
        named: [u8; 32],
    ) -> bool {
        let committed = self.committed_once();
        if self.records_unread(address, number, named, &committed) {
            return false;
        }
        if committed_at(&committed, address, number, identity) == Some(false) {
            return true;
        }
        self.keep_committed(address, number, identity, named);
        false
    }

    /// The chain names another frame at `number` of `address` than GLOBAL
    /// committed there: the copy held is kept, reported once.
    fn keep_committed(&mut self, address: &[u8], number: u64, identity: [u8; 32], named: [u8; 32]) {
        if self.links.shard(address).guarded.insert(number) {
            error!(address = %hex::encode(address), frame = number, copy = %short(&identity), named = %short(&named),
                "archive ingest: the chain GLOBAL carries names another frame than the one GLOBAL committed at \
                 this number; the copy held is kept and the shard waits. Report this line: GLOBAL's \
                 records and the carried headers disagree");
        }
    }

    /// Before a walk: the cursor frame a provisional verdict released is
    /// classified again, even after the cursor moved on. An opener sealed
    /// at the stored frame restores it; a final sibling owes the
    /// body the provisional verdict did not ([`Self::release_cursor_copy`]).
    pub(super) fn revisit_cursor_kept(
        &mut self,
        address: &[u8],
        g: u64,
        committed: &CommittedOnce,
    ) {
        let Some(kept) = self.links.cursor_kept(address) else {
            return;
        };
        let link = self.classify_link(address, kept.frame, kept.named, committed);
        let cursor = self.last_materialized.get(address).copied().unwrap_or(0);
        match Links::verdict(link, g) {
            Verdict::Opener(d) if d == kept.stored => {
                let shard = self.links.shard(address);
                shard.cursor_kept = None;
                if cursor == kept.frame {
                    shard.cursor = CursorPair::Known(kept.stored);
                }
                info!(address = %hex::encode(address), frame = kept.frame, stored = %short(&kept.stored),
                    global_frame = g,
                    "archive ingest: GLOBAL's records show a session opening above the stored cursor frame a \
                     provisional verdict released; it is the frame sealed there and stays");
            }
            // Kept to be looked at again while it may not be released.
            Verdict::Opener(d) => {
                if self.release_cursor_copy(address, kept.frame, kept.stored, d, g) {
                    self.links.shard(address).cursor_kept = None;
                }
            }
            Verdict::Sibling => {
                if self.release_cursor_copy(address, kept.frame, kept.stored, kept.named, g) {
                    self.links.shard(address).cursor_kept = None;
                }
            }
            Verdict::OpenerFirst | Verdict::Pending(_) => {}
        }
    }

    /// The cursor pair: the frame the walk names at the cursor `c` is `p`.
    /// Returns whether the walk waits (an unsettled link at the cursor,
    /// within [`PENDING_BOUND`], or another frame named than GLOBAL
    /// committed there: [`gives_way`]).
    pub(super) fn check_cursor_pair(
        &mut self,
        address: &[u8],
        c: u64,
        p: [u8; 32],
        g: u64,
        committed: &CommittedOnce,
    ) -> bool {
        if c == 0 {
            return false;
        }
        let Some(stored) = self.cursor_identity(address, c) else {
            return false;
        };
        if stored == p {
            return false;
        }
        let link = self.classify_link(address, c, p, committed);
        match AtCursor::of(Links::verdict(link, g), stored, p) {
            AtCursor::Stands => false,
            // A committed cursor frame is kept, and the shard waits, until a
            // carried header names it, or GLOBAL's records no longer commit
            // it (a GLOBAL state sync installed others).
            AtCursor::Another(named) => !self.release_cursor_copy(address, c, stored, named, g),
            AtCursor::Pending(cause) => {
                if self.link_waits(address, c, p, cause, g) {
                    return true;
                }
                let shard = self.links.shard(address);
                shard.cursor = CursorPair::Released;
                shard.cursor_kept = Some(CursorKept {
                    frame: c,
                    stored,
                    named: p,
                });
                warn!(address = %hex::encode(address), frame = c, stored = %short(&stored), named = %short(&p),
                    global_frame = g,
                    "archive ingest: the frame above the cursor names another parent than the stored cursor \
                     frame, and GLOBAL's records cannot yet tell whether a session opens there; sequencing \
                     proceeds, the stored frame is kept and classified again once the records read");
                false
            }
        }
    }

    /// GLOBAL sequenced the frame of `identity` at `address`'s cursor `c`:
    /// the frame above names that one, whichever this archive materialized
    /// there, so voters and the walk compare against it from now on. A
    /// stored frame GLOBAL committed, or may have, stands
    /// ([`Self::may_drop`]).
    pub(super) fn cursor_sequenced(&mut self, address: &[u8], c: u64, identity: [u8; 32]) {
        let stored = self.cursor_identity(address, c);
        if stored == Some(identity)
            || stored.is_some_and(|stored| !self.may_drop(address, c, stored, identity))
        {
            return;
        }
        self.links.cursor_known(address, Some(identity));
        self.held_bodies.set_cursor_id(address, identity);
    }

    /// The identity of the frame materialized at `address`'s cursor `c`, or
    /// GLOBAL sequenced there since ([`Self::cursor_sequenced`]),
    /// read from the store once after a restart; `None` once released.
    pub(super) fn cursor_identity(&mut self, address: &[u8], c: u64) -> Option<[u8; 32]> {
        self.read_cursor_id(address, c).known()
    }

    /// [`Self::cursor_identity`] for voters, who do not count a header over
    /// a cursor frame whose stored header cannot be read.
    pub(super) fn read_cursor_id(&mut self, address: &[u8], c: u64) -> CursorId {
        match self.links.cursor_pair(address) {
            CursorPair::Released => return CursorId::Free,
            CursorPair::Known(stored) => return CursorId::Known(stored),
            CursorPair::Unknown => {}
        }
        let header = match self.clock_store.get_shard_clock_frame_header(address, c) {
            Ok(header) => header,
            Err(quil_types::error::QuilError::NotFound(_)) => return CursorId::Free,
            Err(_) => return CursorId::Unread,
        };
        let Some(stored) = frame_identity(&header) else {
            return CursorId::Free;
        };
        self.links.shard(address).cursor = CursorPair::Known(stored);
        CursorId::Known(stored)
    }

    /// Classify the links where a copy held above `address`'s `cursor`
    /// names another parent than the copy, or the cursor frame, below it
    /// ([`super::HeldBodies::breaks`]), for voters. A verdict read under
    /// the current records that is final is not read again.
    pub(super) fn classify_held_links(
        &mut self,
        address: &[u8],
        cursor: u64,
        cursor_id: Option<[u8; 32]>,
    ) {
        let breaks = self.held_bodies.breaks(address, cursor, cursor_id);
        if breaks.is_empty() {
            return;
        }
        let committed = self.committed_once();
        for (n, parent) in breaks {
            let settled = self
                .held_bodies
                .link(address, n, parent)
                .is_some_and(|published| {
                    published.installs == self.links.records_seen
                        && !matches!(
                            Links::verdict(published.link, self.links.last_sequenced),
                            Verdict::Pending(_)
                        )
                });
            if !settled {
                self.classify_link(address, n, parent, &committed);
            }
        }
    }

    /// Drop the copy right below each frame of `address` held as the one
    /// GLOBAL committed ([`Self::committed_held`]) that is another frame than
    /// the parent it names, on a final verdict: the parent is then missing
    /// and asked for. Voters decline the header over such a copy, so GLOBAL
    /// never carries it and no walk of [`Self::carried_chain`] drops it.
    pub(super) fn drop_unnamed_below_committed(
        &mut self,
        address: &[u8],
        cursor: u64,
        committed: &CommittedOnce,
    ) {
        let mut numbers = self.held.numbers(address);
        numbers.retain(|&number| number > cursor.saturating_add(1));
        for number in numbers.into_iter().rev() {
            let below = number - 1;
            let Some(parent) = self
                .committed_held(address, number, committed)
                .and_then(|frame| frame.header)
                .and_then(|header| <[u8; 32]>::try_from(header.parent_selector.as_slice()).ok())
            else {
                continue;
            };
            let Some(copy) = self
                .held_copy(address, below)
                .filter(|copy| copy.identity != Some(parent))
            else {
                continue;
            };
            let link = self.classify_link(address, below, parent, committed);
            let named = match Links::verdict(link, self.links.last_sequenced) {
                Verdict::Opener(sealed) => sealed,
                Verdict::Sibling => parent,
                Verdict::OpenerFirst | Verdict::Pending(_) => continue,
            };
            if copy.identity == Some(named) || self.holds_named(address, below, named) {
                continue;
            }
            let stored = (!copy.buffered)
                .then(|| {
                    self.clock_store
                        .get_shard_clock_frame(address, below, false)
                        .ok()
                })
                .flatten();
            self.drop_sibling(address, below, named, stored, false);
        }
    }

    /// A final verdict: the stored cursor frame `c` of `stored` is not the
    /// frame the chain carries there, `named`, whose body is owed. The stored
    /// copy is served until that body replaces it: deleted at once, it left
    /// a height with nothing to serve and, after a restart, no copy to show
    /// that the carried frame is owed ([`Self::discarded_copies`]). Returns
    /// false where GLOBAL committed another frame than `named`
    /// ([`gives_way`]), or its records cannot be read.
    pub(super) fn release_cursor_copy(
        &mut self,
        address: &[u8],
        c: u64,
        stored: [u8; 32],
        named: [u8; 32],
        g: u64,
    ) -> bool {
        let committed = self.committed_once();
        if self.records_unread(address, c, named, &committed) {
            return false;
        }
        if gives_way(&committed, address, c, named) != Some(true) {
            self.keep_committed(address, c, stored, named);
            return false;
        }
        let owed = self.owe_sequenced(address, c, named);
        let shard = self.links.shard(address);
        if shard.cursor != CursorPair::Released {
            warn!(address = %hex::encode(address), frame = c, stored = %short(&stored), named = %short(&named),
                global_frame = g, owed,
                "archive ingest: this archive materialized another frame at its cursor than the chain GLOBAL \
                 carries there; the carried frame's body is sought and replaces the stored copy. \
                 Application state from that frame may differ from the network's: report this line");
        }
        // A frame known there since, below a cursor that moved on or
        // sequenced in its place, is not the one released.
        if !matches!(shard.cursor, CursorPair::Known(known) if known != stored) {
            shard.cursor = CursorPair::Released;
        }
        true
    }

    /// Take back a copy dropped at `number` as `identity`, now named there:
    /// buffered again, refused copies now compared against it.
    pub(super) fn restore_dropped(
        &mut self,
        address: &[u8],
        number: u64,
        identity: [u8; 32],
    ) -> bool {
        let Some(frame) = self.links.take_dropped(address, number, identity) else {
            return false;
        };
        if let Some(carried) = self
            .carried
            .get_mut(address)
            .and_then(|carried| carried.get_mut(&number))
        {
            *carried = identity;
        }
        self.buffer_authenticated(address, vec![(number, frame)]);
        info!(address = %hex::encode(address), frame = number, identity = %short(&identity),
            "archive ingest: a copy dropped as another frame is the one the chain now names there; taken back \
             from memory, not asked for");
        true
    }
}

#[cfg(test)]
pub(super) fn keep_dropped_for_test(
    links: &mut Links,
    address: &[u8],
    number: u64,
    identity: [u8; 32],
    pinned: bool,
) {
    links.keep_dropped(address, number, identity, AppShardFrame::default(), pinned);
}
