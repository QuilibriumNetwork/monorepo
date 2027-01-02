//! Archive-side ingest of full app-shard frames.
//!
//! Archives don't run an `AppConsensusEngine`, but they bulk-subscribe to
//! all shard traffic (`[0xFF;32]`) and must materialize every shard's
//! state so they can serve it via HyperSync. This receives the full
//! `AppShardFrame`s published on `shard_frame_bitmask`, verifies them, and
//! materializes them — in strict frame order per shard — into the
//! archive's (global) hypergraph CRDT via its existing
//! `ExecutionEngineManager`.
//!
//! Verification (no consensus participation required):
//!   1. The header's quorum aggregate BLS cert is checked against the
//!      shard committee (active provers under the frame's address) via
//!      `BlsAppFrameValidator` — same check the consensus path uses. This
//!      proves the header (and its `requests_root`) was finalized by the
//!      shard's quorum.
//!   2. The carried `requests` are recomputed to a `requests_root` and
//!      required to equal the signed one — defends against a relay
//!      swapping requests under an otherwise-valid header.
//!
//! A frame that passes, and is admitted (certified, or linked to by a
//! certified frame), is also stored in the archive's clock store, from which
//! it serves shard frames to peers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use quil_types::consensus::{AppFrameValidator, ProverRegistry as ProverRegistryTrait};
use quil_types::crypto::{BlsConstructor, FrameProver, InclusionProver};
use quil_types::proto::global::AppShardFrame;

use crate::app_engine::{compute_requests_root, materialize_app_shard_requests};
use crate::frame_validator::{has_certificate, BlsAppFrameValidator};
use crate::leader_provider::ShardBodyNeed;
use crate::missing_frames::{self, Outcome};
use crate::off_runtime::checked;

mod folded;
mod held_frames;
mod session_links;

use folded::{Around, FoldedRuns, MAX_FOLDED_RUNS_PER_SHARD};
use held_frames::HeldFrames;
use session_links::{Link, Links, Published, Verdict, ViewError};

const SEALED_STATES: &str = "index of a sealed shard state an applied frame brought";

/// Warn with the `attempts` a [`crate::bounded_warn::due`] line counts, or
/// log an occurrence it left out at debug.
macro_rules! warn_due {
    ($due:expr, $($line:tt)+) => {
        match $due {
            Some(attempts) => warn!(attempts, $($line)+),
            None => debug!($($line)+),
        }
    };
}

pub struct ArchiveAppShardIngest {
    /// Shared with the gap fetch, which prepares a fetched frame's historical
    /// storage registrations into it before the frame reaches this ingest.
    validator: Arc<BlsAppFrameValidator>,
    execution_manager: Arc<quil_execution::ExecutionEngineManager>,
    inclusion_prover: Arc<dyn InclusionProver>,
    hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
    /// Per-shard (address) → highest frame number materialized.
    /// Lazily seeded from the durable cursor (`kv_db`) on first access so
    /// it survives restart instead of resetting to 0 and re-materializing
    /// (or skipping frames the CRDT already advanced past).
    last_materialized: HashMap<Vec<u8>, u64>,
    /// Out-of-order verified frames, buffered until the gap fills:
    /// address → (frame_number → frame).
    buffered: HashMap<Vec<u8>, HashMap<u64, AppShardFrame>>,
    /// Frames above the cursor that were admitted and stored for serving, per
    /// address: frame → digest of the stored encoding ([`body_digest`]). A
    /// frame the buffer bound evicted is read back from the store, and
    /// materialized when the stored copy still has this digest, so it counts
    /// as held as a buffered frame does. Kept in memory only: after a restart
    /// such frames are admitted again, from this archive's store first
    /// ([`ArchiveFrameVerifier::stored_above_cursor`]).
    stored: HashMap<Vec<u8>, BTreeMap<u64, [u8; 32]>>,
    /// Frames above the cursor that were admitted and stored for serving past
    /// the digests [`Self::stored`] remembers ([`MAX_STORED_BODIES_PER_SHARD`]),
    /// per address, as runs: first frame → last. They count as held for
    /// proposals; GLOBAL sequencing them admits each again from this
    /// archive's store first, verified, before it is materialized.
    stored_runs: HashMap<Vec<u8>, BTreeMap<u64, u64>>,
    /// Per address, the frame through which [`Self::held_through`] last found
    /// every body above the cursor held, where its next walk starts; lowered
    /// when a frame at or below it stops being held ([`Self::unhold`]).
    held_run_end: HashMap<Vec<u8>, u64>,
    /// What [`Self::holds_bodies_through`] answers, per shard, readable
    /// without this ingest.
    held_bodies: HeldBodies,
    /// Validated frames without a certificate, waiting for a certified
    /// descendant to link to them.
    held: HeldFrames,
    /// Global clock frames, for the certified world-state size app frames price from.
    clock_store: Arc<dyn quil_types::store::ClockStore>,
    /// Where to ask for a frame this archive is missing: `(shard filter, frame)`.
    /// `None` leaves a gap unrecoverable, which is what it was before.
    gap_requests: Option<tokio::sync::mpsc::Sender<(Vec<u8>, u64)>>,
    /// Where to ask, behind every request on `gap_requests`, for frames a
    /// GLOBAL frame after the executing one rewards ([`Self::prefetch_through`]).
    prefetch_requests: Option<tokio::sync::mpsc::Sender<(Vec<u8>, u64)>>,
    /// Frames asked for per address, when, and whether on `gap_requests`, so a
    /// gap that persists across many inbound frames or passes asks once.
    requested: HashMap<Vec<u8>, BTreeMap<u64, (Instant, bool)>>,
    /// Frames received whose anchoring GLOBAL frame is not stored here, per
    /// address: frame → (that GLOBAL frame, since when). Not asked for again
    /// until it is, within the bounds [`Self::await_anchor`] keeps.
    awaiting_anchor: HashMap<Vec<u8>, BTreeMap<u64, (u64, Instant)>>,
    /// The GLOBAL frames [`Self::awaiting_anchor`] waits on.
    anchors_noted: std::collections::BTreeSet<u64>,
    /// When a line last said frames wait for a GLOBAL frame, and how many
    /// GLOBAL frames were noted since without one.
    anchor_line: Option<(Instant, u64)>,
    /// Shards whose next frame sequenced materialization lacks while
    /// frames are buffered above it or a GLOBAL frame waits for it.
    gap_lines: WaitLines,
    /// Shards whose header a GLOBAL proposal held back, as this archive
    /// lacks frame bodies below it ([`Self::holds_bodies_through`]). A
    /// wait ends once the bodies are held, after [`WAIT_LINE_TTL`] with no
    /// proposal holding its header back, or with a legacy history discard;
    /// a pass that finds no proposal of the shard does not end it, as only
    /// this node's own proposals fill the wanted set.
    held_back_lines: WaitLines,
    /// The shards whose gossiped frames this archive ingests.
    tracked: TrackedShards,
    /// Frames received whose session generation executed GLOBAL state has not
    /// authorized, anchored past it, per address: frame → (that anchor, since
    /// when). Not asked for again until execution reaches the anchor
    /// ([`Self::await_execution`]).
    awaiting_execution: HashMap<Vec<u8>, BTreeMap<u64, (u64, Instant)>>,
    /// The operator lines on [`Self::awaiting_execution`].
    execution_deferrals: crate::execution_deferral::DeferralLog,
    /// Frames are materialized only through [`Self::materialize_through`], at
    /// the points the GLOBAL chain sequences, never on arrival.
    sequenced: bool,
    /// The frame a GLOBAL frame waits on per address, since when, and whether
    /// its header-only materialization was refused and logged.
    missing_since: HashMap<Vec<u8>, (u64, Instant, bool)>,
    /// Per address, frames above the cursor whose held copy was another frame
    /// than the one GLOBAL sequences at that number ([`Self::carried_chain`]):
    /// frame → the identity its certified headers name. A copy of another
    /// identity is refused until the cursor passes the frame
    /// ([`Self::refuses_sibling`]), so the gap fetch asks the next endpoint,
    /// not this archive's own store, for the one GLOBAL carried.
    carried: HashMap<Vec<u8>, BTreeMap<u64, [u8; 32]>>,
    /// Links across committee-session boundaries, classified from GLOBAL's
    /// session records, and the copies dropped as other frames
    /// ([`session_links`]).
    links: Links,
    /// How long a provably empty frame's body is sought before the frame is
    /// materialized from its certified header ([`EMPTY_FRAME_BODY_GRACE`]).
    empty_body_grace: Duration,
    /// How long one frame's materialization takes before it is logged with
    /// its steps ([`SLOW_MATERIALIZATION`]).
    slow_materialization: Duration,
    /// The shards allocated provers serve, whose committed GLOBAL tips
    /// [`Self::request_committed_tips`] compares with what this archive serves.
    prover_registry: Arc<dyn ProverRegistryTrait>,
    /// When [`Self::request_committed_tips`] last compared them.
    last_tip_scan: Option<Instant>,
    /// The failed reads of [`Self::request_committed_tips`].
    committed_tip_reads: crate::committed_tip_reads::TipReadLog,
    /// Shards whose committed GLOBAL tip this archive does not serve.
    missing_tips: HashMap<Vec<u8>, MissingTip>,
    /// The frame GLOBAL committed at each shard's tip, once known, so an
    /// unchanged tip costs neither a search of GLOBAL's records nor a read
    /// of the stored copy.
    known_tips: std::sync::Mutex<HashMap<Vec<u8>, KnownTip>>,
    /// How long the last scan took over the shards' tips.
    tip_scan: Duration,
    /// Scans of the shards' tips so far, which rotate the order their digests
    /// are searched for in, so searches that fail do not use every scan's time.
    tip_scans: usize,
    /// Stored copies read to compare with the frame committed at a tip.
    #[cfg(test)]
    tip_copies_read: AtomicU64,
    /// Per shard whose committed GLOBAL tip is above this archive's cursor,
    /// which frames between the two it serves and which it asks for
    /// ([`Self::request_committed_ranges`]).
    committed_ranges: HashMap<Vec<u8>, CommittedRange>,
    /// What [`Self::request_committed_ranges`] did since its last summary.
    range_window: RangeWindow,
    /// Scans of committed ranges so far, which rotate the order shards are
    /// read in, so a shard far behind does not use every scan's reads.
    range_scans: usize,
    /// How long a scan of committed ranges reads the store ([`RANGE_SCAN_TIME`]).
    range_scan_time: Duration,
    /// Frames at or below the cursor whose bodies this archive does not serve,
    /// per address: those materialized from certified headers that carried
    /// no verifiable storage attestation ([`Self::empty_frame_from_header`])
    /// and those a peer asked for and found missing
    /// ([`Self::with_missing_frame_reports`]). Each is asked for until its
    /// certified body is stored, for at most [`OWED_BODY_ASKS`] asks and
    /// [`OWED_BODY_TTL`] ([`Self::request_owed_bodies`]). Kept in memory
    /// only: after a restart a frame is owed again once a peer asks for it, or
    /// the next scan finds it missing at its shard's committed tip.
    owed_bodies: HashMap<Vec<u8>, BTreeMap<u64, OwedBody>>,
    /// When [`Self::request_owed_bodies`] last warned about bodies still owed.
    owed_warned: Option<Instant>,
    /// When each shard's stored frames were last searched for copies a fence
    /// discarded ([`Self::owe_replaced_bodies`]).
    replaced_scanned: HashMap<Vec<u8>, Instant>,
    /// Per shard, the number and identity of the frame materialized last in
    /// this process ([`Self::check_frame_below`]).
    last_identity: HashMap<Vec<u8>, (u64, [u8; 32])>,
    /// Frames peers asked this archive for that it does not serve.
    missing_frame_reports: Option<tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>>,
    /// Where the headers of certified frames refused for their fee vote go
    /// ([`Self::with_fee_fence_offers`]).
    fee_fence_offers: Option<FeeFenceOffers>,
    /// Reported frames found not to be owed, and since when: such a report
    /// is not looked into again for [`NOT_OWED_TTL`]; at most [`MAX_NOT_OWED`].
    not_owed: HashMap<(Vec<u8>, u64), Instant>,
    /// Verifies confidential proofs ahead of materialization, filling the
    /// process-wide verdict cache ([`crate::archive_preverify`]).
    proof_verifier: Arc<crate::archive_preverify::ProofVerifier>,
    /// Verifies the proofs of admitted frames in the background before GLOBAL
    /// sequences them; set by [`Self::sequenced`].
    prewarm: Option<crate::archive_preverify::ProofPrewarm>,
    #[cfg(test)]
    skip_header_authentication: bool,
    /// Frames [`Self::held_through`] stepped over, for tests of its cost.
    #[cfg(test)]
    held_walk_steps: u64,
    /// The frames materialized, by number and identity, for tests that
    /// compare what two archives executed.
    #[cfg(test)]
    materialized_frames: Vec<(u64, Option<[u8; 32]>)>,
    /// GLOBAL committed views captured for held frames ([`CommittedOnce`]),
    /// for tests of their cost.
    #[cfg(test)]
    committed_views: Arc<AtomicU64>,
    /// Searches for copies a fence discarded ([`Self::owe_replaced_bodies`]),
    /// for tests of when they run.
    #[cfg(test)]
    replaced_scans: u64,
}

const GAP_RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// Retry interval while a GLOBAL frame waits on the missing frame: GLOBAL
/// execution is stalled for as long as it is missing.
const GLOBAL_WAIT_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const MAX_BUFFERED_FRAMES_PER_SHARD: usize = 128;
/// Frames above a shard's cursor whose stored bodies are remembered
/// ([`ArchiveAppShardIngest::stored`]), 32 bytes each. The buffer holds at most
/// [`MAX_BUFFERED_FRAMES_PER_SHARD`] frames, and GLOBAL can carry only a recent
/// header, so a shard whose head ran further ahead than the buffer could never
/// have a header proposed again: from 03:20Z on 2026-10-27 about 100 shards
/// sat 270–600 frames behind, growing about 5 a minute, and GLOBAL frames
/// carried almost no shard headers. This bound is about a day of such growth.
/// Frames stored past it are kept as runs
/// ([`ArchiveAppShardIngest::stored_runs`]), so they still count as held:
/// forgotten, they latched a shard whose head ran past it for good.
const MAX_STORED_BODIES_PER_SHARD: usize = 8192;
/// Runs of frames stored past [`MAX_STORED_BODIES_PER_SHARD`] kept per shard,
/// its lowest, 16 bytes each. Frames arrive in order, so a shard's frames make
/// one run, or a few around frames gossip lost; past it the farthest run is
/// forgotten, and its frames are admitted again once the run below reaches
/// them ([`ArchiveAppShardIngest::holds_bodies_through`]).
const MAX_STORED_RUNS_PER_SHARD: usize = 1024;
/// Headers proposals could not carry that wait for the ingest to look into
/// them ([`HeldBodies::frames_held`]), one per shard.
const MAX_WANTED_SHARDS: usize = 4096;
/// Held copies outside the buffer whose identity [`HeldBodies`] remembers
/// one by one per shard, the highest, about 80 bytes each, where GLOBAL
/// carries a shard's recent header; every buffered copy, and every one held
/// as the frame GLOBAL committed, is remembered besides. The copies below
/// them are folded into runs whose frames link ([`folded`]), so a header's
/// chain is followed down to the cursor however far above it the header is.
const MAX_HELD_COPIES_PER_SHARD: usize = 2 * MAX_BUFFERED_FRAMES_PER_SHARD;
/// Stored headers read each time a shard is published for held copies
/// [`HeldBodies`] has no record of ([`HeldBodies::unrecorded`]).
const MAX_COPIES_READ_PER_PUBLISH: usize = 256;
/// Frames of one shard asked for at once while a GLOBAL frame waits on it.
/// Asked one at a time, each only once the one before it arrived, an archive
/// behind by thousands of frames per shard recovered about one frame a second:
/// QmQr15 executed one GLOBAL frame every two hours or more while the network
/// made 3.8 a minute, and fell further behind (2026-10-19).
const GAP_WINDOW: u64 = 32;
/// How far above its cursor a shard's frames are fetched for GLOBAL frames
/// after the executing one. Below the buffer bound, so prefetched frames are
/// never evicted by the frames above them, and small enough that every shard
/// read ahead holding this many frames stays within memory.
const PREFETCH_DEPTH: u64 = 64;
const _: () = assert!(PREFETCH_DEPTH < MAX_BUFFERED_FRAMES_PER_SHARD as u64);
/// Frames without a certificate held per shard until a certified descendant
/// links to them. [`HeldFrames`] bounds what they take decoded too.
const MAX_HELD_FRAMES_PER_SHARD: usize = 32;
/// Frames of one shard that wait for GLOBAL execution to reach their anchor
/// ([`ArchiveAppShardIngest::await_execution`]). Past it the farthest frame is
/// forgotten: it is asked for again like any missing frame once a GLOBAL frame
/// needs it, and verified then.
const MAX_AWAITING_EXECUTION_PER_SHARD: usize = MAX_BUFFERED_FRAMES_PER_SHARD;
/// Frames of all shards that wait for GLOBAL execution to reach their anchor.
/// Past it a frame is not parked: it is asked for like any missing frame.
const MAX_AWAITING_EXECUTION: usize = 4096;
/// The longest a frame waits for GLOBAL execution to reach its anchor before
/// it may be asked for, and verified, again.
const AWAIT_EXECUTION_TTL: Duration = Duration::from_secs(30 * 60);
/// Frames of one shard parked until the GLOBAL frame they are anchored to is
/// stored ([`ArchiveAppShardIngest::await_anchor`]). Past it the farthest
/// frame is forgotten: it is asked for like any missing frame once a GLOBAL
/// frame needs it.
const MAX_AWAITING_ANCHOR_PER_SHARD: usize = MAX_BUFFERED_FRAMES_PER_SHARD;
/// Frames of all shards parked until their GLOBAL anchor is stored. Past it a
/// frame is not parked: it is asked for like any missing frame.
const MAX_AWAITING_ANCHOR: usize = 4096;
/// The longest a frame stays parked for its GLOBAL anchor before it may be
/// asked for again. Gossip carries frames before they are verified, so a
/// parked copy may be forged, or anchored to a GLOBAL frame this archive never
/// stores; it holds back no other copy of the frame for longer.
const AWAIT_ANCHOR_TTL: Duration = Duration::from_secs(10 * 60);
/// The least time between two lines saying frames wait for a GLOBAL frame
/// this archive has not stored.
const AWAIT_ANCHOR_LINE_INTERVAL: Duration = Duration::from_secs(60);
/// The least time between two lines about one shard's wait for frame
/// bodies ([`WaitLines`]).
const WAIT_LINE_INTERVAL: Duration = Duration::from_secs(60);
/// Shards whose wait for frame bodies is tracked for its lines at once;
/// past it a new wait goes unlogged until one ends.
const MAX_WAIT_LINES: usize = 4096;
/// How long a shard's wait for frame bodies lasts before it is logged: one
/// retry interval ([`GAP_RETRY_INTERVAL`]). A wait that one pass opens and
/// the next closes is the normal course of ingest, not worth two lines.
const WAIT_LINE_AFTER: Duration = GAP_RETRY_INTERVAL;
/// How long a shard's wait for frame bodies is followed with no pass
/// looking at it: over ten retry passes, so only a wait no longer checked
/// ages out ([`WaitLines`] says what that means for each wait).
const WAIT_LINE_TTL: Duration = Duration::from_secs(10 * 60);
/// The least time between two sweeps a full map of waits forces
/// ([`WaitLines::due`]): waits that age out one at a time then cost one
/// sweep of the map each this long, not one per new wait.
const FORCED_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// The least time between two reads of the shards the prover registry holds
/// allocations of, when a gossiped frame names a shard outside them
/// ([`TrackedShards`]).
const TRACKED_SHARDS_REFRESH: Duration = Duration::from_secs(10);
/// How often gossiped frames ignored for naming no tracked shard are
/// summarized, while there are any.
const IGNORED_FRAMES_SUMMARY_INTERVAL: Duration = Duration::from_secs(600);
/// How often an archive compares each shard's committed GLOBAL tip with the
/// frame it serves ([`ArchiveAppShardIngest::request_committed_tips`]).
const COMMITTED_TIP_SCAN: Duration = Duration::from_secs(60);
/// How often the frame at a shard's committed tip is asked for while this
/// archive does not serve it.
const COMMITTED_TIP_ASK: Duration = Duration::from_secs(300);
/// How long that frame stays missing before a warning, and between warnings.
const COMMITTED_TIP_WARN: Duration = Duration::from_secs(3600);
/// Frames above shards' cursors read back from the store per scan of
/// committed ranges, across shards
/// ([`ArchiveAppShardIngest::request_committed_ranges`]). The scan holds the
/// ingest, which GLOBAL execution waits for, so an archive that restarted
/// with thousands of such frames confirms them over a few scans.
const RANGE_STORE_READS_PER_SCAN: usize = 2048;
/// The longest a scan of committed ranges reads the store, past its first
/// read: frames carrying many requests are large, and the scan holds the
/// ingest.
const RANGE_SCAN_TIME: Duration = Duration::from_millis(250);
/// Frames of committed ranges asked for per scan, across shards, lowest of
/// each shard first. The gap fetch recovers several hundred frames a minute
/// when endpoints hold them; no scan takes more than half the prefetch queue,
/// which proposals' body checks and owed bodies share.
const RANGE_ASKS_PER_SCAN: usize = 256;
/// Unserved frames of one shard's committed range tracked and asked for at
/// once, its lowest; the store is read further once they are served.
const RANGE_ASKS_PER_SHARD: usize = 64;
/// Asks, one every [`COMMITTED_TIP_ASK`], before a frame of a committed range
/// no member or archive served is warned about: an hour. It is asked for
/// hourly from then on, and again every [`COMMITTED_TIP_ASK`] while peers
/// report it missing.
const RANGE_ASKS_BEFORE_WARN: u32 = 12;
/// How often the committed range summary is logged.
const RANGE_SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

/// A shard's committed GLOBAL tip this archive does not serve, since when,
/// and when it was last asked for and warned about.
struct MissingTip {
    tip: u64,
    /// The highest frame stored: past `tip`, an ended session's.
    served: u64,
    since: Instant,
    asked: Option<Instant>,
    asks: u32,
    warned: Option<Instant>,
}

/// A shard's frames above this archive's cursor through `tip`, the highest
/// frame GLOBAL committed of it: every frame through `scanned_through` was
/// read back, and of those only the `unserved` ones (its lowest, at most
/// [`RANGE_ASKS_PER_SHARD`]) are not served. Frames a seal's drain executed
/// sit here until GLOBAL sequences the successor's first header.
struct CommittedRange {
    cursor: u64,
    tip: u64,
    scanned_through: u64,
    unserved: BTreeMap<u64, UnservedFrame>,
    /// Frames asked for since the range was last served whole, and since
    /// when one was first missing.
    asked_frames: u32,
    since: Option<Instant>,
    /// When its lowest unserved frame was last warned about.
    warned: Option<Instant>,
}

impl CommittedRange {
    fn new(cursor: u64, tip: u64) -> Self {
        Self {
            cursor,
            tip,
            scanned_through: cursor,
            unserved: BTreeMap::new(),
            asked_frames: 0,
            since: None,
            warned: None,
        }
    }

    /// The range after the cursor moved to `cursor` or the tip to `tip`.
    fn retarget(&mut self, cursor: u64, tip: u64) {
        self.unserved
            .retain(|&number, _| number > cursor && number <= tip);
        self.scanned_through = self.scanned_through.clamp(cursor, tip);
        self.cursor = cursor;
        self.tip = tip;
    }

    /// The highest frame through which every frame above the cursor is served.
    fn served_through(&self) -> u64 {
        self.unserved
            .keys()
            .next()
            .map_or(self.scanned_through, |&lowest| {
                (lowest - 1).min(self.scanned_through)
            })
    }

    fn served_whole(&self) -> bool {
        self.unserved.is_empty() && self.scanned_through >= self.tip
    }
}

/// One wait per shard for frame bodies, logged once it has lasted
/// [`WAIT_LINE_AFTER`], at most every [`WAIT_LINE_INTERVAL`] while it
/// lasts, and at its end if its start was logged. A wait no pass looked at
/// for [`WAIT_LINE_TTL`] ends too, in one line for all of them per sweep.
struct WaitLines {
    /// Which wait, for the lines of waits that age out.
    what: &'static str,
    /// What a wait no pass looked at for `ttl_secs` means, for those lines.
    aged_out: &'static str,
    open: HashMap<Vec<u8>, Wait>,
    /// When the waits were last swept for any no pass looked at
    /// ([`Self::sweep`]).
    swept: Instant,
    /// When a full map is swept again for a new wait: no earlier than a
    /// wait can age out, as of the last sweep (a wait's `seen` only moves
    /// on and a new wait starts at now), and after a sweep a full map
    /// forced, no earlier than [`FORCED_SWEEP_INTERVAL`] after it.
    ages_out_from: Instant,
}

/// One shard's wait ([`WaitLines`]).
struct Wait {
    since: Instant,
    /// When a pass last found it still waiting.
    seen: Instant,
    /// When it was last logged; `None` until it lasted [`WAIT_LINE_AFTER`].
    logged: Option<Instant>,
    /// The first frame it lacked when last logged, or first seen.
    from: u64,
}

impl WaitLines {
    fn new(what: &'static str, aged_out: &'static str) -> Self {
        Self {
            what,
            aged_out,
            open: HashMap::new(),
            swept: Instant::now(),
            ages_out_from: Instant::now(),
        }
    }

    /// Whether a line is due for `address`, waiting from frame `from`: the
    /// seconds it waited, first once it has lasted [`WAIT_LINE_AFTER`],
    /// then at most every [`WAIT_LINE_INTERVAL`].
    fn due(&mut self, address: &[u8], from: u64) -> Option<u64> {
        self.due_at(Instant::now(), address, from)
    }

    /// [`Self::due`] at `now`.
    fn due_at(&mut self, now: Instant, address: &[u8], from: u64) -> Option<u64> {
        // A full map is swept for a new wait only once a wait can have aged
        // out, and at most every [`FORCED_SWEEP_INTERVAL`], so a pass over
        // every followed shard sweeps it at most once.
        let new = !self.open.contains_key(address);
        self.sweep(
            now,
            new && self.open.len() >= MAX_WAIT_LINES && now >= self.ages_out_from,
        );
        let full = self.open.len() >= MAX_WAIT_LINES;
        let Some(wait) = self.open.get_mut(address) else {
            if !full {
                let wait = Wait {
                    since: now,
                    seen: now,
                    logged: None,
                    from,
                };
                self.open.insert(address.to_vec(), wait);
            }
            return None;
        };
        wait.seen = now;
        let waited = now.saturating_duration_since(wait.since);
        let due = match wait.logged {
            Some(logged) => now.saturating_duration_since(logged) >= WAIT_LINE_INTERVAL,
            None => waited >= WAIT_LINE_AFTER,
        };
        if !due {
            return None;
        }
        wait.logged = Some(now);
        wait.from = from;
        Some(waited.as_secs().max(1))
    }

    /// End `address`'s wait: the seconds it lasted and the first frame it
    /// lacked when last logged, if its start was logged.
    fn end(&mut self, address: &[u8]) -> Option<(u64, u64)> {
        self.sweep(Instant::now(), false);
        let wait = self.open.remove(address)?;
        wait.logged
            .map(|_| (wait.since.elapsed().as_secs(), wait.from))
    }

    /// End every wait (the frames they waited for were discarded); returns
    /// how many had their start logged.
    fn clear(&mut self) -> usize {
        let logged = self
            .open
            .values()
            .filter(|wait| wait.logged.is_some())
            .count();
        self.open.clear();
        logged
    }

    /// End the waits no pass looked at for [`WAIT_LINE_TTL`], at most every
    /// [`WAIT_LINE_INTERVAL`] or, `now_too`, at once (a full map a wait can
    /// have aged out of), in one line for those whose start was logged.
    fn sweep(&mut self, now: Instant, now_too: bool) {
        if !now_too && now.saturating_duration_since(self.swept) < WAIT_LINE_INTERVAL {
            return;
        }
        self.swept = now;
        let mut aged = Vec::new();
        self.open.retain(|address, wait| {
            let keep = now.saturating_duration_since(wait.seen) < WAIT_LINE_TTL;
            if !keep && wait.logged.is_some() {
                aged.push((
                    hex::encode(address),
                    wait.from,
                    now.saturating_duration_since(wait.since).as_secs(),
                ));
            }
            keep
        });
        let oldest = self.open.values().map(|wait| wait.seen).min();
        let ages_out_from = oldest.unwrap_or(now) + WAIT_LINE_TTL;
        // Waits that age out one at a time would otherwise force one sweep
        // per new wait.
        self.ages_out_from = if now_too {
            ages_out_from.max(now + FORCED_SWEEP_INTERVAL)
        } else {
            ages_out_from
        };
        if aged.is_empty() {
            return;
        }
        let ended = aged.len();
        aged.truncate(4);
        info!(wait = self.what, ended, first = ?aged, ttl_secs = WAIT_LINE_TTL.as_secs(),
            "archive stopped following shards' waits for frame bodies: {}; first lists up to 4 as (address, \
             missing_from, waited_secs)", self.aged_out);
    }
}

/// Why the frames of a range were not asked for
/// ([`ArchiveAppShardIngest::request_frames`]), for wait lines.
#[derive(Debug, Default)]
struct SkippedAsks {
    /// Held without a certificate: they wait for a certified or committed
    /// frame that links to them.
    held_uncertified: usize,
    /// Parked until their GLOBAL anchor is stored.
    parked_anchor: usize,
    /// Parked until GLOBAL execution reaches their anchor.
    parked_execution: usize,
}

/// A frame of a committed range this archive does not serve: since when,
/// when it was last asked for and how often, and whether a peer reported it
/// missing since.
struct UnservedFrame {
    since: Instant,
    asked: Option<Instant>,
    asks: u32,
    demanded: bool,
}

impl UnservedFrame {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            asked: None,
            asks: 0,
            demanded: false,
        }
    }

    /// Whether it is asked for again at `now`: every [`COMMITTED_TIP_ASK`]
    /// for its first [`RANGE_ASKS_BEFORE_WARN`] asks and while peers report
    /// it, hourly otherwise.
    fn due(&self, now: Instant) -> bool {
        let interval = if self.demanded || self.asks < RANGE_ASKS_BEFORE_WARN {
            COMMITTED_TIP_ASK
        } else {
            COMMITTED_TIP_WARN
        };
        self.asked
            .is_none_or(|at| now.saturating_duration_since(at) >= interval)
    }
}

/// What the committed range scans did since the last summary line.
#[derive(Default)]
struct RangeWindow {
    since: Option<Instant>,
    asked: u64,
    recovered: u64,
    reported: u64,
    completed: u64,
    store_reads: u64,
    scans: u64,
    scan_max_ms: u64,
}

/// What a scan of committed ranges may still read from the store: at most
/// [`RANGE_STORE_READS_PER_SCAN`] frames, and none past `until` but its first.
struct ReadBudget {
    reads: usize,
    until: Instant,
}

impl ReadBudget {
    /// Whether one more read fits, which it then takes.
    fn take(&mut self) -> bool {
        if self.reads == 0
            || (self.reads < RANGE_STORE_READS_PER_SCAN && Instant::now() >= self.until)
        {
            return false;
        }
        self.reads -= 1;
        true
    }
}

/// The frame GLOBAL committed at a shard's tip
/// ([`ArchiveAppShardIngest::tip_digest`]).
struct KnownTip {
    session: [u8; 32],
    frame: u64,
    digest: [u8; 32],
    /// Whether this archive's stored copy was read, or stored, as that frame.
    served: bool,
}

/// Bodies owed at once, across shards. A frame found missing beyond this is
/// owed once a peer asks for it again after others were stored or expired.
const MAX_OWED_BODIES: usize = 1024;
/// Owed bodies asked for per retry pass, each at most every
/// [`COMMITTED_TIP_ASK`], on the prefetch queue, which the gap fetch serves
/// only while no frame a waiting GLOBAL frame needs is asked for.
const OWED_BODY_ASKS_PER_PASS: usize = 16;
/// How often an owed body is asked for, at most, and for how long: one ask
/// every [`COMMITTED_TIP_ASK`] for 24 hours. No member or archive serving it
/// by then, it is forgotten until a peer asks for the frame again, or the next
/// scan finds it still missing at its shard's committed tip.
const OWED_BODY_ASKS: u32 = 288;
const OWED_BODY_TTL: Duration = Duration::from_secs(24 * 3600);
const _: () =
    assert!(OWED_BODY_ASKS as u64 * COMMITTED_TIP_ASK.as_secs() == OWED_BODY_TTL.as_secs());
/// How long a reported frame found not to be owed is not looked into again,
/// and how many such frames are remembered.
const NOT_OWED_TTL: Duration = Duration::from_secs(3600);
const MAX_NOT_OWED: usize = 1024;
/// Peer reports of frames this archive does not serve, checked per retry pass.
pub(crate) const MISSING_FRAME_REPORTS_PER_PASS: usize = 64;

/// What a report comes to when reading GLOBAL's state failed with `error`:
/// state this archive does not hold yet is an expected wait, not a fault.
fn global_unread(error: &quil_types::error::QuilError) -> Outcome {
    if quil_execution::global_intrinsic::handoff::global_state_not_ready(error) {
        Outcome::GlobalNotReady
    } else {
        Outcome::Unreadable
    }
}

/// The body of a frame this archive executed, or found missing below its
/// cursor, without serving it: the digest of the output it must carry
/// (`poseidon(output)`, the selector it is stored and linked under) and
/// where that digest came from, since when it is owed, when it was last
/// asked for, whether a copy without its certificate is served meanwhile,
/// and how often a certified body with another output was warned about
/// (once).
struct OwedBody {
    selector: [u8; 32],
    origin: OwedOrigin,
    since: Instant,
    asked: Option<Instant>,
    asks: u32,
    uncertified_served: bool,
    mismatch_warns: u32,
}

/// Where an owed body's output digest came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwedOrigin {
    /// The certified header GLOBAL carried, which this archive executed: the
    /// body carries a certificate of its own.
    Executed,
    /// The digest GLOBAL committed at that height: final as it is, with or
    /// without a certificate of its own (a sealed session's last frame).
    Committed,
    /// The parent the stored frame after it names: that frame authenticates
    /// the body, with or without a certificate of its own.
    Successor,
    /// The frame GLOBAL sequenced where this archive stores another: one of a
    /// session that a fence ended below it. One GLOBAL frame can end a session
    /// and carry that session's next header, which archives execute and serve
    /// though GLOBAL discards it; the successor session makes the number again.
    Replaced,
}

/// Generations back from a shard's head searched for stored copies a fence
/// discarded, and how many frames above each one's base: the second bound only
/// while none up to there is the generation's own.
const REPLACED_GENERATIONS: usize = 8;
const REPLACED_FRAMES: u64 = 16;
const REPLACED_FRAMES_MAX: u64 = 64;
/// How often a shard's stored frames are searched for such copies: once per
/// process, again after this interval, and at once after a body owed as one
/// expired ([`ArchiveAppShardIngest::request_owed_bodies`]).
const REPLACED_SCAN_EVERY: Duration = OWED_BODY_TTL;

/// How long GLOBAL execution waits for the body of a frame whose certified
/// header proves it carried no requests before materializing it from that
/// header. Every gap-fetch round in the meantime asks every member and archive.
const EMPTY_FRAME_BODY_GRACE: Duration = Duration::from_secs(90);

/// GLOBAL's committed view for one call that looks up several held frames
/// ([`ArchiveAppShardIngest::committed_held`]): captured at the first lookup
/// that finds a frame held at its height, then shared by the rest. A view is
/// short-lived, so none outlives its call, nor one sequencing step. Until
/// 2026-11-23 each lookup captured its own, up to 32 for one body check
/// under the ingest.
struct CommittedOnce {
    global: Arc<quil_hypergraph::HypergraphCrdt>,
    view: std::cell::OnceCell<
        std::result::Result<quil_execution::global_intrinsic::handoff::CommittedView, ViewError>,
    >,
    #[cfg(test)]
    captured: Arc<AtomicU64>,
    /// What the capture answers instead, for tests of an unreadable view.
    #[cfg(test)]
    forced: Option<ViewError>,
}

impl CommittedOnce {
    /// For one voter's check, over GLOBAL state `global`.
    fn over(global: Arc<quil_hypergraph::HypergraphCrdt>) -> Self {
        Self {
            global,
            view: std::cell::OnceCell::new(),
            #[cfg(test)]
            captured: Default::default(),
            #[cfg(test)]
            forced: None,
        }
    }

    fn view(
        &self,
    ) -> &std::result::Result<quil_execution::global_intrinsic::handoff::CommittedView, ViewError>
    {
        self.view.get_or_init(|| {
            #[cfg(test)]
            {
                self.captured.fetch_add(1, Ordering::Relaxed);
                if let Some(forced) = self.forced.clone() {
                    return Err(forced);
                }
            }
            quil_execution::global_intrinsic::handoff::CommittedView::capture(&self.global)
                .map_err(|error| ViewError::of(&error))
        })
    }

    /// `read` of the view, `None` where GLOBAL's committed view is
    /// unavailable.
    fn read<T>(
        &self,
        read: impl FnOnce(&quil_execution::global_intrinsic::handoff::CommittedView) -> T,
    ) -> Option<T> {
        self.view().as_ref().ok().map(read)
    }

    /// `read` of the view; `Ok(None)` where none is captured and no
    /// committee-handoff policy is installed, so no session exists
    /// ([`crate::app_handoff::committed_view`]); why it is unavailable
    /// otherwise.
    fn read_checked<T>(
        &self,
        read: impl FnOnce(&quil_execution::global_intrinsic::handoff::CommittedView) -> T,
    ) -> std::result::Result<Option<T>, ViewError> {
        match self.view() {
            Ok(view) => Ok(Some(read(view))),
            #[cfg(test)]
            Err(error) if self.forced.is_some() => Err(error.clone()),
            Err(_) if quil_types::consensus::committee_handoff_policy().is_none() => Ok(None),
            Err(error) => Err(error.clone()),
        }
    }
}

impl ArchiveAppShardIngest {
    /// A [`CommittedOnce`] for one call.
    fn committed_once(&self) -> CommittedOnce {
        CommittedOnce {
            global: self.hypergraph.clone(),
            view: std::cell::OnceCell::new(),
            #[cfg(test)]
            captured: self.committed_views.clone(),
            #[cfg(test)]
            forced: self.links.view_error.clone(),
        }
    }

    pub fn new(
        prover_registry: Arc<dyn ProverRegistryTrait>,
        bls_constructor: Arc<dyn BlsConstructor>,
        frame_prover: Arc<dyn FrameProver>,
        execution_manager: Arc<quil_execution::ExecutionEngineManager>,
        inclusion_prover: Arc<dyn InclusionProver>,
        hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
        clock_store: Arc<dyn quil_types::store::ClockStore>,
    ) -> Self {
        let installs = hypergraph.global_sync_installs();
        Self {
            // clock_store is REQUIRED: post-genesis app frames
            // (global_frame_number > 0) use the deterministic ρ_N-bound
            // output, which the validator recomputes from the anchored global
            // frame's VDF output. Without a clock store that branch
            // (frame_validator: deterministic-output) hard-errors and the
            // archive rejects every post-genesis app frame at ingest, so it
            // never materializes app-shard state.
            prover_registry: prover_registry.clone(),
            tracked: TrackedShards::new(prover_registry.clone(), hypergraph.clone()),
            last_tip_scan: None,
            committed_tip_reads: crate::committed_tip_reads::TipReadLog::new(
                "archive ingest",
                "frames GLOBAL committed that this archive lacks are not asked for",
            ),
            missing_tips: HashMap::new(),
            known_tips: Default::default(),
            tip_scan: Duration::ZERO,
            tip_scans: 0,
            #[cfg(test)]
            tip_copies_read: AtomicU64::new(0),
            committed_ranges: HashMap::new(),
            range_window: RangeWindow::default(),
            range_scans: 0,
            range_scan_time: RANGE_SCAN_TIME,
            owed_bodies: HashMap::new(),
            owed_warned: None,
            replaced_scanned: HashMap::new(),
            last_identity: HashMap::new(),
            missing_frame_reports: None,
            fee_fence_offers: None,
            not_owed: HashMap::new(),
            validator: Arc::new(
                BlsAppFrameValidator::new(prover_registry, bls_constructor, frame_prover)
                    .with_clock_store(clock_store.clone())
                    .with_handoff_authority(hypergraph.clone()),
            ),
            clock_store,
            proof_verifier: {
                let execution_manager = execution_manager.clone();
                Arc::new(
                    move |bundles: &[(Vec<u8>, Vec<u8>)],
                          pacing: &quil_execution::manager::PreverifyPacing<'_>| {
                        execution_manager.preverify_bundles_paced(bundles, pacing)
                    },
                )
            },
            prewarm: None,
            execution_manager,
            inclusion_prover,
            held_bodies: HeldBodies::over(hypergraph.clone()),
            hypergraph,
            last_materialized: HashMap::new(),
            buffered: HashMap::new(),
            stored: HashMap::new(),
            stored_runs: HashMap::new(),
            held_run_end: HashMap::new(),
            held: HeldFrames::default(),
            gap_requests: None,
            prefetch_requests: None,
            requested: HashMap::new(),
            awaiting_anchor: HashMap::new(),
            anchors_noted: std::collections::BTreeSet::new(),
            anchor_line: None,
            gap_lines: WaitLines::new(
                "frame gap",
                "no pass looked at them for ttl_secs, so their shards stopped or are no longer \
                 ingested",
            ),
            held_back_lines: WaitLines::new(
                "held back",
                "no GLOBAL proposal of ours held their shard headers back for ttl_secs",
            ),
            awaiting_execution: HashMap::new(),
            execution_deferrals: crate::execution_deferral::DeferralLog::new("archive ingest"),
            sequenced: false,
            missing_since: HashMap::new(),
            carried: HashMap::new(),
            links: Links::new(installs.load(Ordering::Acquire)),
            empty_body_grace: EMPTY_FRAME_BODY_GRACE,
            slow_materialization: SLOW_MATERIALIZATION,
            #[cfg(test)]
            skip_header_authentication: false,
            #[cfg(test)]
            held_walk_steps: 0,
            #[cfg(test)]
            materialized_frames: Vec::new(),
            #[cfg(test)]
            committed_views: Arc::default(),
            #[cfg(test)]
            replaced_scans: 0,
        }
    }

    /// Materialize only at GLOBAL-sequenced points ([`Self::materialize_through`]).
    ///
    /// GLOBAL reward execution reads shard and world sizes from the state this
    /// ingest writes. Materialized on arrival, the same GLOBAL frame could
    /// credit different rewards on archives that ingested a moment apart,
    /// diverging their prover roots. Arrival-time ingest also
    /// shared the CRDT's staging with an in-place GLOBAL execution, so either
    /// commit could publish the other's partial mutations.
    ///
    /// A sequenced ingest also verifies the confidential proofs of the frames
    /// it admits in the background ([`crate::archive_preverify::ProofPrewarm`]):
    /// they are materialized only once a GLOBAL frame carries their headers,
    /// and verified then, under this ingest, a backlog held it for hours. It
    /// verifies one frame per verifier slot of the execution manager's worker.
    pub fn sequenced(mut self) -> Self {
        self.sequenced = true;
        let manager = self.execution_manager.clone();
        self.prewarm = Some(
            crate::archive_preverify::ProofPrewarm::new(self.proof_verifier.clone())
                .with_lanes(Arc::new(move || manager.proof_verifier_slots())),
        );
        self
    }

    /// Verify proofs with `verifier` instead of the execution manager.
    #[cfg(test)]
    pub(crate) fn with_proof_verifier(
        mut self,
        verifier: Arc<crate::archive_preverify::ProofVerifier>,
    ) -> Self {
        self.proof_verifier = verifier.clone();
        if self.prewarm.is_some() {
            // Every bundle counts as one operation, none expensive.
            let classify = |pairs: &[(Vec<u8>, Vec<u8>)]| crate::archive_preverify::OperationCost {
                operations: pairs.len(),
                expensive: 0,
            };
            self.prewarm = Some(
                crate::archive_preverify::ProofPrewarm::new(verifier)
                    .with_classifier(Arc::new(classify)),
            );
        }
        self
    }

    /// The background pre-verification of admitted frames, if sequenced.
    pub fn proof_prewarm(&self) -> Option<&crate::archive_preverify::ProofPrewarm> {
        self.prewarm.as_ref()
    }

    /// What [`crate::archive_preverify::preverify_through`] verifies with and
    /// reads stored bodies from, outside this ingest.
    pub(crate) fn preverify_sources(
        &self,
    ) -> (
        Arc<crate::archive_preverify::ProofVerifier>,
        Arc<dyn quil_types::store::ClockStore>,
    ) {
        (self.proof_verifier.clone(), self.clock_store.clone())
    }

    /// The bodies of `address` above the cursor through `through` that this
    /// ingest holds, in order, up to the first it lacks and within `budget`
    /// (marked truncated when that cut them short): held ones cloned,
    /// stored ones by number, to be read without this ingest. Nothing changes.
    pub(crate) fn plan_bodies(
        &mut self,
        address: &[u8],
        through: u64,
        budget: &mut crate::archive_preverify::PlanBudget,
    ) -> Vec<crate::archive_preverify::PlannedBody> {
        use crate::archive_preverify::{PlanBudget, PlannedBody};
        let mut bodies = Vec::new();
        let Ok(cursor) = self.materialized_height(address) else {
            return bodies;
        };
        let committed = self.committed_once();
        let mut next = cursor.saturating_add(1);
        while next <= through {
            let held = self
                .buffered
                .get(address)
                .and_then(|frames| frames.get(&next));
            let body = match held {
                Some(frame) => {
                    if !budget.take(PlanBudget::bundle_bytes(&frame.requests)) {
                        break;
                    }
                    let anchor = crate::archive_preverify::frame_anchor(frame);
                    PlannedBody::Held(frame.requests.clone(), anchor)
                }
                None if self
                    .stored
                    .get(address)
                    .is_some_and(|stored| stored.contains_key(&next)) =>
                {
                    // Its bytes are counted once read, without this ingest.
                    if !budget.take(0) {
                        break;
                    }
                    PlannedBody::Stored(next)
                }
                None => match self.committed_held(address, next, &committed) {
                    Some(frame) => {
                        if !budget.take(PlanBudget::bundle_bytes(&frame.requests)) {
                            break;
                        }
                        let anchor = crate::archive_preverify::frame_anchor(&frame);
                        PlannedBody::Held(frame.requests, anchor)
                    }
                    None => break,
                },
            };
            bodies.push(body);
            next += 1;
        }
        bodies
    }

    /// For tests elsewhere in the crate: `address` materialized through
    /// `height`, and a frame rebuilt from its header without waiting for its
    /// body ([`Self::empty_frame_from_header`]).
    #[cfg(test)]
    pub(crate) fn rebuilding_at_once_from(mut self, address: &[u8], height: u64) -> Self {
        self.empty_body_grace = Duration::ZERO;
        self.last_materialized.insert(address.to_vec(), height);
        self
    }

    /// Ask `requests` for any app-shard frame this archive is missing.
    ///
    /// Without it a single missed frame — one produced while this node was
    /// restarting, say — is never recovered: the frames after it buffer
    /// forever, the durable cursor never advances, and that application's
    /// app-shard state is frozen for good. That is invisible while an
    /// application is whole, because a wallet reads its own node, and fatal
    /// once it splits, when a wallet's node covers only part of it and must
    /// read an archive.
    pub fn with_gap_fetch(mut self, requests: tokio::sync::mpsc::Sender<(Vec<u8>, u64)>) -> Self {
        self.gap_requests = Some(requests);
        self
    }

    /// Where this archive's frame service reports each numbered frame a peer
    /// asked for and the store lacks. One below the cursor is a hole: GLOBAL
    /// executed it, from its body or its certified header, but the body was
    /// never stored, so every node replaying the shard from archives stops
    /// there. Such a frame is owed and asked for ([`Self::request_owed_bodies`])
    /// when the stored frame after it names its output. One above the cursor
    /// that GLOBAL committed, through a seal's drain, is asked for at once
    /// ([`Self::request_committed_ranges`]).
    pub fn with_missing_frame_reports(
        mut self,
        reports: tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>,
    ) -> Self {
        self.missing_frame_reports = Some(reports);
        self
    }

    /// Where to offer GLOBAL the header of a certified frame this archive
    /// refuses for its fee vote, as its session's fence evidence
    /// ([`FeeFenceOffers`]).
    pub fn with_fee_fence_offers(mut self, offers: FeeFenceOffers) -> Self {
        self.fee_fence_offers = Some(offers);
        self
    }

    /// Where [`Self::prefetch_through`] asks for frames. The fetcher serves
    /// these only when no request from [`Self::with_gap_fetch`] is waiting.
    pub fn with_prefetch(mut self, requests: tokio::sync::mpsc::Sender<(Vec<u8>, u64)>) -> Self {
        self.prefetch_requests = Some(requests);
        self
    }

    /// Where to fetch a storage registration that neither this archive's
    /// executed GLOBAL state nor its live registry holds: the one an app
    /// frame's GLOBAL anchor names when this archive's execution is behind
    /// that anchor. Executing the next GLOBAL frame first needs the app frames
    /// it rewards, so an archive that fell behind could otherwise never
    /// validate them or execute again: one sat at 869,765 for two days
    /// ("historical storage registration unavailable at epoch 1208"). The
    /// gap fetch prepares them ([`Self::validator`]); each proof is checked
    /// against the root the anchor frame declares.
    pub fn with_storage_history_source(
        mut self,
        source: crate::storage_history::GlobalVertexProofSource,
    ) -> Self {
        self.validator = match Arc::try_unwrap(self.validator) {
            Ok(validator) => Arc::new(validator.with_storage_history_source(source)),
            Err(shared) => shared,
        };
        self
    }

    /// The validator this ingest checks frames with, for preparing a frame's
    /// historical storage registrations without holding the ingest.
    pub fn validator(&self) -> Arc<BlsAppFrameValidator> {
        self.validator.clone()
    }

    /// This ingest's checks on a received frame, to run without holding the
    /// ingest ([`Self::admit_verified`]).
    pub fn verifier(&self) -> ArchiveFrameVerifier {
        ArchiveFrameVerifier {
            held_bodies: self.held_bodies.clone(),
            tracked: self.tracked.clone(),
            validator: self.validator.clone(),
            execution_manager: self.execution_manager.clone(),
            inclusion_prover: self.inclusion_prover.clone(),
            has_forest: self.hypergraph.has_forest(),
            clock_store: self.clock_store.clone(),
            hypergraph: self.hypergraph.clone(),
            fee_fence_offers: self.fee_fence_offers.clone(),
        }
    }

    /// The bodies this ingest holds per shard, as last published, to read
    /// without holding the ingest: a GLOBAL proposal checks the headers it
    /// may carry against them ([`HeldBodies::frames_held`]).
    pub fn held_bodies(&self) -> HeldBodies {
        self.held_bodies.clone()
    }

    /// Look into the headers proposals could not carry
    /// ([`HeldBodies::frames_held`]): publish what is held of each shard and
    /// ask for the first frame it lacks ([`Self::holds_bodies_through`]).
    pub fn look_into_wanted(&mut self) {
        let wanted = self.held_bodies.take_wanted();
        for (address, (through, empty)) in wanted {
            if let Err(error) = self.holds_bodies_through(&address, through, empty) {
                debug!(%error, address = %hex::encode(&address),
                    "shard body check unavailable; its header is held back");
            }
        }
    }

    /// Park frame `number` of `address` until GLOBAL frame `anchor`, which it
    /// is anchored to and which this archive has not stored, is stored: no
    /// request for it goes out before then ([`ArchiveFrameVerifier::missing_anchor`]).
    ///
    /// Every such frame fails validation, so asking for it again only loads
    /// the shard's members: an archive missing GLOBAL frames 907,473–907,511
    /// fetched and refused about 200 frames a second (2026-10-20).
    ///
    /// The frame is not verified yet, so its anchor may be forged. At most
    /// [`MAX_AWAITING_ANCHOR_PER_SHARD`] frames of a shard wait, its lowest,
    /// and [`MAX_AWAITING_ANCHOR`] in all; the first copy's anchor and time
    /// stand. A parked frame is asked for again once its anchor is stored,
    /// once [`AWAIT_ANCHOR_TTL`] passed, or at once when a GLOBAL frame at or
    /// below its anchor waits for it, since that GLOBAL frame sequences only
    /// a copy anchored before it ([`Self::request_frames`]). A frame not
    /// parked is asked for like any missing frame.
    pub fn await_anchor(&mut self, address: &[u8], number: u64, anchor: u64) {
        if self
            .materialized_height(address)
            .is_ok_and(|height| number <= height)
        {
            return;
        }
        if self
            .awaiting_anchor
            .get(address)
            .is_some_and(|waiting| waiting.contains_key(&number))
        {
            return;
        }
        let parked: usize = self.awaiting_anchor.values().map(BTreeMap::len).sum();
        if parked >= MAX_AWAITING_ANCHOR {
            return;
        }
        let waiting = self.awaiting_anchor.entry(address.to_vec()).or_default();
        waiting.insert(number, (anchor, Instant::now()));
        let mut evicted = false;
        while waiting.len() > MAX_AWAITING_ANCHOR_PER_SHARD {
            waiting.pop_last();
            evicted = true;
        }
        let parked_here = waiting.contains_key(&number);
        if evicted {
            self.forget_unawaited_anchors();
        }
        if parked_here && self.anchors_noted.insert(anchor) {
            self.note_anchor_wait(address, number, anchor);
        }
    }

    /// The GLOBAL frame the next frame of `address` to materialize is parked
    /// for ([`Self::await_anchor`]). Unverified: good only to fetch by.
    pub fn next_frame_anchor(&mut self, address: &[u8]) -> Option<u64> {
        let next = self.materialized_height(address).ok()?.checked_add(1)?;
        let (anchor, _) = self.awaiting_anchor.get(address)?.get(&next)?;
        Some(*anchor)
    }

    /// Say that frames wait for a GLOBAL frame this archive has not stored, at
    /// most every [`AWAIT_ANCHOR_LINE_INTERVAL`]: anchors are not verified
    /// before frames park, so a line per anchor would log as fast as gossip
    /// carries made-up ones.
    fn note_anchor_wait(&mut self, address: &[u8], number: u64, anchor: u64) {
        if let Some((at, unlogged)) = self.anchor_line.as_mut() {
            if at.elapsed() < AWAIT_ANCHOR_LINE_INTERVAL {
                *unlogged += 1;
                return;
            }
        }
        let unlogged = self.anchor_line.map_or(0, |(_, unlogged)| unlogged);
        self.anchor_line = Some((Instant::now(), 0));
        let parked: usize = self.awaiting_anchor.values().map(BTreeMap::len).sum();
        info!(anchor, frame = number, address = %log_address(address), parked,
            anchors = self.anchors_noted.len(), unlogged_anchors = unlogged,
            "archive app-shard frames wait for a GLOBAL frame this archive has not stored; \
             they are asked for again once it is, or once a GLOBAL frame needs them");
    }

    /// Keep only the GLOBAL frames parked frames still wait on.
    fn forget_unawaited_anchors(&mut self) {
        let awaited: HashSet<u64> = self
            .awaiting_anchor
            .values()
            .flat_map(|waiting| waiting.values().map(|&(anchor, _)| anchor))
            .collect();
        self.anchors_noted.retain(|anchor| awaited.contains(anchor));
    }

    /// Forget frames parked for their GLOBAL anchor longer than
    /// [`AWAIT_ANCHOR_TTL`]: each is asked for like any missing frame.
    fn expire_anchor_waits(&mut self) {
        let mut expired = false;
        self.awaiting_anchor.retain(|_, waiting| {
            let before = waiting.len();
            waiting.retain(|_, (_, since)| since.elapsed() < AWAIT_ANCHOR_TTL);
            expired |= waiting.len() < before;
            !waiting.is_empty()
        });
        if expired {
            self.forget_unawaited_anchors();
        }
    }

    /// Park frame `number` of `address` until GLOBAL execution, at `executed`,
    /// reaches `anchor`, the GLOBAL frame it is anchored to: executed state
    /// holds no session for the generation its certificate names, which is the
    /// shard's next ([`FrameCheck::AwaitExecution`]). It is asked for again
    /// then, at once when a GLOBAL frame waits for it, or after
    /// [`AWAIT_EXECUTION_TTL`], and verified again; one still unauthorized is
    /// refused then. Only shards this archive holds frames of are parked, at
    /// most [`MAX_AWAITING_EXECUTION_PER_SHARD`] frames each and
    /// [`MAX_AWAITING_EXECUTION`] in all; the first anchor and time stand, so
    /// a copy received again does not extend the wait. Returns whether the
    /// frame waits; one that does not is dropped and asked for as any missing
    /// frame.
    ///
    /// Refused instead, such frames were fetched again and again: an archive
    /// 510 frames behind refused 9870 of them on 83 shards in 24 minutes, and
    /// its gap fetch recovered 3677 (2026-10-25).
    pub fn await_execution(
        &mut self,
        address: &[u8],
        number: u64,
        anchor: u64,
        executed: u64,
    ) -> bool {
        match self.materialized_height(address) {
            Ok(height) if height > 0 && number > height => {}
            _ => return false,
        }
        let parked: usize = self.awaiting_execution.values().map(BTreeMap::len).sum();
        let waiting = self.awaiting_execution.entry(address.to_vec()).or_default();
        if waiting.contains_key(&number) {
            return true;
        }
        if parked >= MAX_AWAITING_EXECUTION {
            if waiting.is_empty() {
                self.awaiting_execution.remove(address);
            }
            return false;
        }
        waiting.insert(number, (anchor, Instant::now()));
        while waiting.len() > MAX_AWAITING_EXECUTION_PER_SHARD {
            waiting.pop_last();
        }
        if !waiting.contains_key(&number) {
            return false;
        }
        let shards = self.awaiting_execution.len();
        self.execution_deferrals
            .deferred(address, number, anchor, executed, Some(shards));
        true
    }

    /// The GLOBAL frame executed state is at; `None` when unreadable.
    fn executed_global_frame(&self) -> Option<u64> {
        self.hypergraph
            .read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
            .ok()
    }

    /// Log the end of a wait for execution once it reached every anchor.
    fn note_execution(&self) {
        if self.execution_deferrals.waiting() {
            if let Some(executed) = self.executed_global_frame() {
                self.execution_deferrals.executed(executed);
            }
        }
    }

    /// Read the cursor co-committed with app state. Read failures must not look
    /// like genesis and trigger reexecution against already advanced state.
    pub fn materialized_height(&mut self, address: &[u8]) -> quil_types::error::Result<u64> {
        if let Some(&h) = self.last_materialized.get(address) {
            return Ok(h);
        }
        let h = self.hypergraph.read_frame_cursor(
            &quil_store::encoding::consensus_materialized_cursor_key(address),
        )?;
        self.last_materialized.insert(address.to_vec(), h);
        Ok(h)
    }

    /// Publish in memory only after state and cursor have committed together.
    fn set_materialized_height(&mut self, address: &[u8], frame: u64) {
        self.last_materialized.insert(address.to_vec(), frame);
        if let Some(stored) = self.stored.get_mut(address) {
            *stored = stored.split_off(&(frame + 1));
            if stored.is_empty() {
                self.stored.remove(address);
            }
        }
        if let Some(runs) = self.stored_runs.get_mut(address) {
            let straddling = runs
                .range(..=frame)
                .next_back()
                .map(|(_, &last)| last)
                .filter(|&last| last > frame);
            *runs = runs.split_off(&(frame + 1));
            if let Some(last) = straddling {
                runs.insert(frame + 1, last);
            }
            if runs.is_empty() {
                self.stored_runs.remove(address);
            }
        }
        if let Some(requested) = self.requested.get_mut(address) {
            *requested = requested.split_off(&(frame + 1));
            if requested.is_empty() {
                self.requested.remove(address);
            }
        }
        if let Some(waiting) = self.awaiting_anchor.get_mut(address) {
            *waiting = waiting.split_off(&(frame + 1));
            if waiting.is_empty() {
                self.awaiting_anchor.remove(address);
            }
            self.forget_unawaited_anchors();
        }
        if let Some(waiting) = self.awaiting_execution.get_mut(address) {
            *waiting = waiting.split_off(&(frame + 1));
            if waiting.is_empty() {
                self.awaiting_execution.remove(address);
            }
        }
        if let Some(range) = self.committed_ranges.get_mut(address) {
            if frame >= range.tip {
                self.committed_ranges.remove(address);
            } else {
                let tip = range.tip;
                range.retarget(frame, tip);
            }
        }
        self.missing_since.remove(address);
        self.links.advanced(address, frame, None);
    }

    /// Retry missing frames and deferred execution even if gossip goes quiet.
    /// Sequenced ingest is driven by GLOBAL execution instead.
    /// Committee-handoff flag day (`LegacyHistory::Discard`): before the
    /// GLOBAL frame `global_frame` executes, once it reaches activation,
    /// discard every application frame chain this archive holds (frames,
    /// per-frame records and cursors; application state kept) and what this
    /// ingest remembers of them. Runs once per store. Returns whether it did.
    pub fn discard_legacy_history_at(
        &mut self,
        global_frame: u64,
    ) -> quil_types::error::Result<bool> {
        let Some(policy) = quil_types::consensus::committee_handoff_policy().filter(|policy| {
            policy.legacy_history == quil_types::consensus::LegacyHistory::Discard
        }) else {
            return Ok(false);
        };
        if global_frame < policy.activation_frame
            || self.clock_store.app_frame_history_discarded()?.is_some()
        {
            return Ok(false);
        }
        self.clock_store.discard_app_frame_history(global_frame)?;
        self.last_materialized.clear();
        self.buffered.clear();
        self.stored.clear();
        self.stored_runs.clear();
        self.held_run_end.clear();
        self.held_bodies.clear();
        self.held.clear();
        self.links.clear();
        self.requested.clear();
        self.owed_bodies.clear();
        self.replaced_scanned.clear();
        self.last_identity.clear();
        self.committed_ranges.clear();
        self.known_tips().clear();
        let waits_ended = self.gap_lines.clear() + self.held_back_lines.clear();
        crate::app_engine::forget_legacy_relay_boundaries();
        tracing::info!(
            global_frame,
            waits_ended,
            "committee-handoff flag day: archive discarded its legacy app frame history; waits_ended: logged \
             shard waits for frame bodies it ends with it"
        );
        Ok(true)
    }

    pub fn retry_pending(&mut self) {
        self.tracked.refresh_if_due();
        self.tracked.report_ignored();
        self.expire_anchor_waits();
        for address in self.held.addresses() {
            self.serve_committed_held(&address);
        }
        self.take_missing_frame_reports();
        self.request_owed_bodies();
        self.note_execution();
        self.look_into_wanted();
        // Last, so the frames proposals' body checks ask for queue first.
        self.request_committed_tips();
        if self.sequenced {
            return;
        }
        let addresses: Vec<_> = self.buffered.keys().cloned().collect();
        for address in addresses {
            self.try_materialize(&address);
        }
    }

    /// Ingest a gossiped full `AppShardFrame` (prost bytes).
    pub fn ingest(&mut self, data: &[u8]) {
        // Refused unread past the bundles and requests, or storage
        // openings, a frame may carry (`frame_bound`).
        let Some(frame) = crate::frame_bound::decode_frame("archive ingest", data) else {
            return;
        };
        let (address, frame_number) = match frame.header.as_ref() {
            Some(h) if !h.address.is_empty() => (h.address.clone(), h.frame_number),
            _ => {
                debug!("archive ingest: shard frame missing header or empty address — dropping");
                return;
            }
        };

        // Reaching here means a full app-shard frame actually arrived on the
        // frame topic. Logged because its ABSENCE is the only symptom when an
        // archive holds no app-shard state, and every rejection below is a
        // warning — so without this, "never received" and "never published"
        // look identical from the archive's log.
        let held = match self.materialized_height(&address) {
            Ok(height) => height,
            Err(error) => {
                if let Some(attempts) = crate::bounded_warn::due(
                    "archive ingest deferred: materialized cursor",
                    &[],
                    &[],
                ) {
                    warn!(attempts, error = %error, "archive ingest deferred: materialized cursor unavailable");
                }
                return;
            }
        };
        debug!(
            frame = frame_number,
            held,
            address = %hex::encode(&address),
            "archive ingest: received a full app-shard frame"
        );
        // Already materialized (or older): ignore, unless this archive owes
        // the frame's body, which is then checked and served, never executed.
        if frame_number <= held {
            if self.wants_owed_body(&address, &frame) {
                let verifier = self.verifier();
                if verifier.missing_anchor(&frame).is_none() {
                    if let Some(certified) = verifier.verify(&frame) {
                        self.store_owed_body(&address, &frame, certified, "gossip");
                    }
                }
            }
            return;
        }

        let verifier = self.verifier();
        if let Some(anchor) = verifier.missing_anchor(&frame) {
            self.await_anchor(&address, frame_number, anchor);
            return;
        }
        let certified = match verifier.check(&frame) {
            FrameCheck::Admit { certified } => certified,
            FrameCheck::AwaitExecution { anchor, executed } => {
                self.await_execution(&address, frame_number, anchor, executed);
                return;
            }
            FrameCheck::Refused => return,
        };
        self.admit(&address, frame, certified);
        if !self.sequenced {
            self.try_materialize(&address);
        }
    }

    /// Admit a frame [`ArchiveFrameVerifier::verify`] passed, as [`Self::ingest`]
    /// does. The gap fetch verifies the frames it recovers without holding the
    /// ingest or the message loop, which used to run every check in turn.
    pub fn admit_verified(&mut self, frame: AppShardFrame, certified: bool) {
        let Some((address, frame_number)) = frame
            .header
            .as_ref()
            .filter(|header| !header.address.is_empty())
            .map(|header| (header.address.clone(), header.frame_number))
        else {
            return;
        };
        match self.materialized_height(&address) {
            Ok(held) if frame_number > held => {}
            Ok(_) => {
                self.store_owed_body(&address, &frame, certified, "gap fetch");
                return;
            }
            Err(error) => {
                if let Some(attempts) = crate::bounded_warn::due(
                    "archive ingest deferred: materialized cursor",
                    &[],
                    &[],
                ) {
                    warn!(attempts, error = %error, "archive ingest deferred: materialized cursor unavailable");
                }
                return;
            }
        }
        let prewarm = self
            .prewarm
            .as_ref()
            .filter(|_| !frame.requests.is_empty())
            .map(|_| frame.requests.clone());
        let anchor = crate::archive_preverify::frame_anchor(&frame);
        self.admit(&address, frame, certified);
        if let (Some(prewarm), Some(requests)) = (self.prewarm.as_ref(), prewarm) {
            prewarm.offer(&address, frame_number, anchor, &requests);
        }
        if !self.sequenced {
            self.try_materialize(&address);
        }
    }

    /// Buffer a validated frame for in-order materialization. A certified
    /// frame is buffered as is; a frame without a certificate only when the
    /// buffered frame after it links to it (`app_frame_links_to_child`), and
    /// otherwise it is held until such a frame arrives. So `buffered` only
    /// ever holds certified frames and the ancestors they authenticate.
    ///
    /// A member may build on a notarized parent before it finalizes; the
    /// child's finalization then makes the parent final with no certificate
    /// of its own. Refusing such a parent leaves archives waiting for it
    /// forever and halts GLOBAL's sequenced ingest.
    fn admit(&mut self, address: &[u8], frame: AppShardFrame, certified: bool) {
        self.admit_frames(address, frame, certified);
        self.publish_held(address);
    }

    fn admit_frames(&mut self, address: &[u8], frame: AppShardFrame, certified: bool) {
        use crate::frame_validator::app_frame_links_to_child;
        let Some(header) = frame.header.clone() else {
            return;
        };
        let number = header.frame_number;
        let linked = self
            .buffered
            .get(address)
            .and_then(|buffered| buffered.get(&(number + 1)))
            .and_then(|child| child.header.as_ref())
            .is_some_and(|child| app_frame_links_to_child(&header, child));
        if !certified && !linked {
            let Ok(identity) = quil_crypto::poseidon::hash_bytes_to_32(&header.output) else {
                return;
            };
            for (address, number) in self.held.insert(address, (number, identity), frame) {
                self.unhold(&address, number);
                // Voters may have counted the evicted one as the copy there.
                if let Some(copy) = self.held_copy(&address, number) {
                    let around = self.around(&address, number);
                    self.held_bodies.renote_copy(&address, number, copy, around);
                }
            }
            return;
        }
        // Held ancestors this frame now authenticates, down the chain.
        let mut authenticated = vec![(number, frame)];
        authenticated.extend(self.take_held_ancestors(address, header));
        self.buffer_authenticated(address, authenticated);
    }

    /// Take out of `held` the frames `child` authenticates, down the chain:
    /// its parent, that frame's parent, and so on, while each is held.
    fn take_held_ancestors(
        &mut self,
        address: &[u8],
        mut child: quil_types::proto::global::FrameHeader,
    ) -> Vec<(u64, AppShardFrame)> {
        use crate::frame_validator::app_frame_links_to_child;
        let mut authenticated = Vec::new();
        while child.frame_number > 0 {
            let below = child.frame_number - 1;
            let parent = self
                .held
                .at(address, below)
                .find(|(_, parent)| {
                    parent
                        .header
                        .as_ref()
                        .is_some_and(|p| app_frame_links_to_child(p, &child))
                })
                .map(|(key, _)| *key);
            let Some(key) = parent else { break };
            let parent = self.held.remove(address, &key).expect("found above");
            child = parent.header.clone().expect("held frames have headers");
            authenticated.push((below, parent));
        }
        authenticated
    }

    /// Buffer `authenticated` frames of `address`: certified ones and the
    /// held ancestors a certified or committed frame links to.
    fn buffer_authenticated(&mut self, address: &[u8], authenticated: Vec<(u64, AppShardFrame)>) {
        let cursor = self.last_materialized.get(address).copied().unwrap_or(0);
        for (number, frame) in authenticated {
            if self.refuses_sibling(&frame) {
                continue;
            }
            match self.store_body(&frame) {
                Some(digest) => self.remember_stored(address, number, digest),
                None => self.forget_stored(address, number),
            }
            if number > cursor {
                let around = self.around(address, number);
                self.held_bodies
                    .note_copy(address, number, &frame, false, around);
            }
            self.buffered
                .entry(address.to_vec())
                .or_default()
                .insert(number, frame);
        }
        // The farthest frame leaves the buffer; stored, it is still held
        // ([`Self::read_back_stored`]).
        let buffered = self.buffered.entry(address.to_vec()).or_default();
        if buffered.len() > MAX_BUFFERED_FRAMES_PER_SHARD {
            if let Some(farthest) = buffered.keys().max().copied() {
                buffered.remove(&farthest);
                self.held_bodies.unbuffer_copy(address, farthest);
                self.unhold(address, farthest);
            }
        }
    }

    /// Remember that the body of frame `number` of `address`, above the
    /// cursor, is stored with `digest`, within [`MAX_STORED_BODIES_PER_SHARD`]:
    /// past it the farthest frame's digest is forgotten and the frame kept in
    /// a stored run ([`Self::stored_runs`]), so it still counts as held.
    fn remember_stored(&mut self, address: &[u8], number: u64, digest: [u8; 32]) {
        if self
            .last_materialized
            .get(address)
            .is_some_and(|&cursor| number <= cursor)
        {
            return;
        }
        let stored = self.stored.entry(address.to_vec()).or_default();
        stored.insert(number, digest);
        if stored.len() > MAX_STORED_BODIES_PER_SHARD {
            let farthest = stored.pop_last().map_or(number, |(farthest, _)| farthest);
            let cursor = self.last_materialized.get(address).copied().unwrap_or(0);
            self.remember_stored_run(address, farthest);
            self.held_bodies
                .note_beyond_bound(address, cursor, farthest);
        }
    }

    /// Keep frame `number` of `address`, stored past the remembered digests,
    /// in its run, within [`MAX_STORED_RUNS_PER_SHARD`]: past it the farthest
    /// run is forgotten.
    fn remember_stored_run(&mut self, address: &[u8], number: u64) {
        let runs = self.stored_runs.entry(address.to_vec()).or_default();
        let below = runs
            .range(..=number)
            .next_back()
            .map(|(&first, &last)| (first, last));
        if below.is_some_and(|(_, last)| last >= number) {
            return;
        }
        let first = match below {
            Some((first, last)) if last.checked_add(1) == Some(number) => first,
            _ => number,
        };
        let last = number
            .checked_add(1)
            .and_then(|above| runs.remove(&above))
            .unwrap_or(number);
        runs.insert(first, last);
        let mut forgotten = Vec::new();
        while runs.len() > MAX_STORED_RUNS_PER_SHARD {
            let Some((farthest, _)) = runs.pop_last() else {
                break;
            };
            forgotten.push(farthest);
        }
        for first in forgotten {
            self.unhold(address, first);
        }
    }

    /// The last frame of the stored run holding frame `number` of `address`.
    fn stored_run_end(&self, address: &[u8], number: u64) -> Option<u64> {
        self.stored_runs
            .get(address)?
            .range(..=number)
            .next_back()
            .and_then(|(_, &last)| (last >= number).then_some(last))
    }

    fn forget_stored(&mut self, address: &[u8], number: u64) {
        if let Some(stored) = self.stored.get_mut(address) {
            stored.remove(&number);
            if stored.is_empty() {
                self.stored.remove(address);
            }
        }
        if let Some(runs) = self.stored_runs.get_mut(address) {
            let run = runs
                .range(..=number)
                .next_back()
                .map(|(&first, &last)| (first, last))
                .filter(|&(_, last)| last >= number);
            if let Some((first, last)) = run {
                runs.remove(&first);
                if first < number {
                    runs.insert(first, number - 1);
                }
                if last > number {
                    runs.insert(number + 1, last);
                }
            }
            if runs.is_empty() {
                self.stored_runs.remove(address);
            }
        }
        self.unhold(address, number);
    }

    /// Frame `number` of `address` may no longer be held: the next walk of
    /// [`Self::held_through`] starts below it, unless it still is.
    fn unhold(&mut self, address: &[u8], number: u64) {
        let holds = self.holds_body(address, number, &self.committed_once());
        if !holds {
            let around = self.around(address, number);
            self.held_bodies.forget_copy(address, number, around);
        }
        if holds
            || self
                .held_run_end
                .get(address)
                .is_none_or(|&end| end < number)
        {
            return;
        }
        self.held_run_end
            .insert(address.to_vec(), number.saturating_sub(1));
    }

    /// Whether the body of frame `number` of `address` is buffered, or stored
    /// with its digest remembered.
    fn body_held(&self, address: &[u8], number: u64) -> bool {
        self.buffered
            .get(address)
            .is_some_and(|frames| frames.contains_key(&number))
            || self
                .stored
                .get(address)
                .is_some_and(|stored| stored.contains_key(&number))
    }

    /// Frame `number` of `address` read back from the store, when its body was
    /// admitted and stored above the cursor and the stored copy is still that
    /// body ([`Self::stored`]); a copy since replaced or lost is forgotten, so
    /// the frame is asked for again.
    fn read_back_stored(&mut self, address: &[u8], number: u64) -> Option<AppShardFrame> {
        let digest = *self.stored.get(address)?.get(&number)?;
        let frame = self
            .clock_store
            .get_shard_clock_frame(address, number, false)
            .ok()
            .filter(|frame| body_digest(frame) == digest);
        if frame.is_none() {
            self.forget_stored(address, number);
            if let Some(attempts) = crate::bounded_warn::due(
                "archive ingest: a shard frame body stored above",
                address,
                &[],
            ) {
                warn!(attempts, address = %hex::encode(address), frame = number,
                    "archive ingest: a shard frame body stored above the cursor is no longer the one admitted; \
                     it is asked for again");
            }
        }
        frame
    }

    /// Whether the body of frame `number` of `address` counts as held for
    /// proposals: buffered, stored with its digest remembered
    /// ([`Self::body_held`]), in a stored run ([`Self::stored_runs`]) or held
    /// as the frame GLOBAL committed at that height ([`Self::committed_held`]).
    fn holds_body(&self, address: &[u8], number: u64, committed: &CommittedOnce) -> bool {
        self.body_held(address, number)
            || self.stored_run_end(address, number).is_some()
            || self.committed_key(address, number, committed).is_some()
    }

    /// The highest frame of `address` through which every body above
    /// `cursor` is held ([`Self::holds_body`]), however far: a bound here
    /// latched a shard whose head ran past it for good, since GLOBAL carries
    /// only a recent header, never one below it. The walk resumes where the
    /// last one ended ([`Self::held_run_end`]) and crosses a stored run at
    /// once: it ran from the cursor on every admit, about N²/2 lookups under
    /// the ingest while a shard N frames behind caught up.
    fn held_through(&mut self, address: &[u8], cursor: u64, committed: &CommittedOnce) -> u64 {
        let mut through = self
            .held_run_end
            .get(address)
            .copied()
            .filter(|&end| end > cursor)
            .unwrap_or(cursor);
        while let Some(next) = through.checked_add(1) {
            #[cfg(test)]
            {
                self.held_walk_steps += 1;
            }
            if let Some(last) = self.stored_run_end(address, next) {
                through = last;
            } else if self.body_held(address, next)
                || self.committed_held(address, next, committed).is_some()
            {
                through = next;
            } else {
                break;
            }
        }
        self.held_run_end.insert(address.to_vec(), through);
        // The held frame GLOBAL committed is the copy at its number, for
        // voters as for sequenced ingest, whatever else is held there.
        let mut numbers = self.held.numbers(address);
        numbers.retain(|&number| number > cursor && number <= through);
        for number in numbers {
            if let Some(frame) = self.committed_held(address, number, committed) {
                let around = self.around(address, number);
                self.held_bodies
                    .note_copy(address, number, &frame, true, around);
            }
        }
        through
    }

    /// [`Self::held_through`], first buffering the held frames the frames
    /// GLOBAL committed above them authenticate
    /// ([`Self::buffer_held_below_committed`]), also where another copy is
    /// buffered: a voter declines the header over that one, which is dropped
    /// so the frame named is asked for
    /// ([`Self::drop_unnamed_below_committed`]).
    fn held_through_committed(&mut self, address: &[u8], cursor: u64) -> u64 {
        let committed = self.committed_once();
        self.buffer_held_below_committed(address, cursor.saturating_add(1), &committed);
        self.drop_unnamed_below_committed(address, cursor, &committed);
        self.held_through(address, cursor, &committed)
    }

    /// The copies held next to frame `number` of `address` in the folded run
    /// holding it, if any: what is left of the run once the copy at `number`
    /// changes. Read from the store before the record is taken.
    fn around(&self, address: &[u8], number: u64) -> Around {
        let (below, above) = self.held_bodies.folded_around(address, number);
        let copy = |next: bool, at: Option<u64>| {
            at.filter(|_| next)
                .and_then(|at| self.held_copy(address, at))
        };
        Around {
            below: copy(below, number.checked_sub(1)),
            above: copy(above, number.checked_add(1)),
        }
    }

    /// Let a header of frame `number` of `address` be checked where a folded
    /// run holds the frame below its last one: a run has its last frame's
    /// identity only, so the header read as unknown for as long as the run
    /// stood. The identity is read from the store before the record is taken.
    fn enter_folded_run_at(&self, address: &[u8], number: u64) {
        let (_, above) = self.held_bodies.folded_around(address, number);
        let identity = above
            .then(|| self.held_copy(address, number))
            .flatten()
            .and_then(|copy| copy.identity);
        if let Some(identity) = identity {
            self.held_bodies.enter_run_at(address, number, identity);
        }
    }

    /// Publish what this ingest holds of `address` ([`HeldBodies`]).
    fn publish_held(&mut self, address: &[u8]) {
        let Ok(cursor) = self.materialized_height(address) else {
            return;
        };
        let through = self.held_through(address, cursor, &self.committed_once());
        self.publish_run(address, cursor, through);
    }

    /// Publish that every body of `address` above `cursor` through `through`
    /// is held, with the frame at the cursor and every held copy's link: a
    /// voter follows a header's chain down them ([`other_copy_in`]), and one
    /// without a record declines the header. Copies without one are read
    /// back here, [`MAX_COPIES_READ_PER_PUBLISH`] at a time.
    fn publish_run(&mut self, address: &[u8], cursor: u64, through: u64) {
        let (_, above) = self.held_bodies.folded_around(address, cursor);
        let above = cursor
            .checked_add(1)
            .filter(|_| above)
            .and_then(|above| self.held_copy(address, above));
        let unrecorded = self
            .held_bodies
            .unrecorded(address, cursor, through)
            .into_iter()
            .filter_map(|number| Some((number, self.held_copy(address, number)?)))
            .collect();
        let cursor_id = self.read_cursor_id(address, cursor);
        self.held_bodies
            .publish(address, (cursor, cursor_id), through, above, unrecorded);
        self.classify_held_links(address, cursor, cursor_id.known());
    }

    /// Serve the frame held without a certificate at `address`'s committed
    /// tip when it is the frame GLOBAL committed there
    /// ([`crate::app_handoff::committed_or_sealed_digest_in`]): a
    /// sealed session's last frame, which the seal's certificate made final.
    /// No certified frame of its session follows it, so it was never
    /// admitted, no archive served it, and every successor replaying to the
    /// seal stopped one frame short (…091f80, frame 4693, 2026-10-20). It
    /// stays held: serving it neither buffers nor materializes it, which
    /// only a certified child or GLOBAL's sequencing does.
    fn serve_committed_held(&self, address: &[u8]) {
        let committed = self.committed_once();
        let Some(Ok(Some(tip))) =
            committed.read(|view| crate::app_handoff::committed_tip_record_in(view, address))
        else {
            return;
        };
        if !self.is_held(address, tip.frame) {
            return;
        }
        let Some(digest) = self.tip_digest(address, &tip, &committed) else {
            return;
        };
        let Some(frame) = self
            .held
            .get(address)
            .and_then(|held| held.get(&(tip.frame, digest)))
        else {
            return;
        };
        // Another copy served there, such as an ended session's, gives way.
        if self.serves_tip(address, tip.frame, digest) || !self.store_for_serving(frame) {
            return;
        }
        info!(address = %hex::encode(address), frame = tip.frame, digest = %hex::encode(&digest[..4]),
            "archive serves the frame GLOBAL committed without a certificate of its own (a sealed session's last frame)");
    }

    fn known_tips(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, KnownTip>> {
        self.known_tips.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The digest GLOBAL committed for the frame at `tip` of `address`, where
    /// the tip names it or an earlier search found it.
    fn known_tip_digest(
        &self,
        address: &[u8],
        tip: &crate::app_handoff::CommittedTip,
    ) -> Option<[u8; 32]> {
        let known = self.known_tips().get(address).and_then(|known| {
            (known.session == tip.session && known.frame == tip.frame).then_some(known.digest)
        });
        let digest = tip.digest.or(known)?;
        if known != Some(digest) {
            self.know_tip(address, tip, digest);
        }
        Some(digest)
    }

    fn know_tip(&self, address: &[u8], tip: &crate::app_handoff::CommittedTip, digest: [u8; 32]) {
        let known = KnownTip {
            session: tip.session,
            frame: tip.frame,
            digest,
            served: false,
        };
        self.known_tips().insert(address.to_vec(), known);
    }

    /// [`Self::known_tip_digest`], else searched for in GLOBAL's records,
    /// which for a session without a frame of its own reads every generation
    /// before it that never ran; `None` if they name none or are unreadable.
    fn tip_digest(
        &self,
        address: &[u8],
        tip: &crate::app_handoff::CommittedTip,
        committed: &CommittedOnce,
    ) -> Option<[u8; 32]> {
        if let Some(digest) = self.known_tip_digest(address, tip) {
            return Some(digest);
        }
        let digest = committed
            .read(|view| {
                crate::app_handoff::committed_or_sealed_digest_in(view, address, tip.frame)
            })?
            .ok()
            .flatten()?;
        self.know_tip(address, tip, digest);
        Some(digest)
    }

    /// Whether the copy this archive serves of frame `frame` of `address`,
    /// its committed tip, is the one GLOBAL committed, `digest`.
    fn serves_tip(&self, address: &[u8], frame: u64, digest: [u8; 32]) -> bool {
        if self.tip_known_served(address, frame, digest) {
            return true;
        }
        #[cfg(test)]
        self.tip_copies_read.fetch_add(1, Ordering::Relaxed);
        let served = self.stored_identity(address, frame) == Some(digest);
        if served {
            self.note_tip_copy(address, frame, digest);
        }
        served
    }

    fn tip_known_served(&self, address: &[u8], frame: u64, digest: [u8; 32]) -> bool {
        self.known_tips()
            .get(address)
            .is_some_and(|known| known.served && known.frame == frame && known.digest == digest)
    }

    /// Remember that the stored copy of frame `number` of `address` is the
    /// one of identity `selector`.
    fn note_tip_copy(&self, address: &[u8], number: u64, selector: [u8; 32]) {
        if let Some(known) = self.known_tips().get_mut(address) {
            if known.frame == number {
                known.served = known.digest == selector;
            }
        }
    }

    /// Ask for the frame at each shard's committed GLOBAL tip this archive
    /// does not serve, on the gap fetch, which asks the shard's members first
    /// and then archives. An archive stores every frame GLOBAL sequences
    /// before executing it, so its served tip trails the committed one only
    /// where GLOBAL committed a frame it never sequenced: a sealed session's
    /// last frame, final through the seal ([`Self::serve_committed_held`]).
    /// Gossiped once, that frame was lost to every archive that restarted
    /// since, and nothing asked for it again (…091f80, frame 4693,
    /// 2026-10-20). A fetched frame is admitted as any fetched frame is, and
    /// served only under the digest GLOBAL committed.
    ///
    /// A tip at or below the highest frame stored is served only if the frame
    /// stored there is the one GLOBAL committed, where its digest is known: a
    /// session can end below frames this archive stored, and the next one
    /// makes their numbers again. An unserved tip at or below the cursor is
    /// owed instead ([`Self::owe_committed_tip`]), whether or not a frame is
    /// stored above it. Digests are searched for until [`RANGE_SCAN_TIME`] is
    /// used up, at least one per scan, across shards in an order that rotates;
    /// the other tips are judged by number until a later scan.
    ///
    /// Each shard is asked at most every [`COMMITTED_TIP_ASK`]; a frame still
    /// missing after [`COMMITTED_TIP_WARN`] is warned about once per that
    /// interval. The frames between each shard's cursor and its committed tip
    /// are then looked into ([`Self::request_committed_ranges`]).
    fn request_committed_tips(&mut self) {
        let Some(sender) = self.gap_requests.clone() else {
            return;
        };
        if self
            .last_tip_scan
            .is_some_and(|at| at.elapsed() < COMMITTED_TIP_SCAN)
        {
            return;
        }
        let started = Instant::now();
        self.last_tip_scan = Some(started);
        let global_frame = self
            .clock_store
            .get_latest_global_clock_frame()
            .ok()
            .and_then(|frame| frame.header)
            .map_or(0, |header| header.frame_number);
        let Ok(summaries) = self
            .prover_registry
            .get_prover_shard_summaries(global_frame)
        else {
            return;
        };
        let filters: Vec<Vec<u8>> = summaries
            .into_iter()
            .map(|summary| summary.filter)
            .filter(|filter| !filter.is_empty())
            .collect();
        let Some(mut tips) =
            self.committed_tip_reads
                .read_tips(&self.hypergraph, &filters, started)
        else {
            return;
        };
        if !tips.is_empty() {
            tips.sort_by(|(a, _), (b, _)| a.cmp(b));
            let turn = self.tip_scans % tips.len();
            tips.rotate_left(turn);
        }
        self.tip_scans = self.tip_scans.wrapping_add(1);
        let ranges: Vec<_> = tips
            .iter()
            .map(|(filter, tip)| (filter.clone(), tip.frame))
            .collect();
        let committed = self.committed_once();
        let mut searches = ReadBudget {
            reads: RANGE_STORE_READS_PER_SCAN,
            until: Instant::now() + self.range_scan_time,
        };
        let mut missing = HashMap::new();
        for (filter, record) in tips {
            let tip = record.frame;
            let tracked = self.missing_tips.remove(&filter);
            let digest = self.known_tip_digest(&filter, &record);
            let served = if digest.is_some_and(|digest| self.tip_known_served(&filter, tip, digest))
            {
                tip
            } else {
                self.clock_store
                    .get_latest_shard_clock_frame_number(&filter)
                    .ok()
                    .flatten()
                    .unwrap_or(0)
            };
            // Fetched there, a frame is stored only if owed, by its digest.
            let at_cursor = self
                .materialized_height(&filter)
                .is_ok_and(|cursor| tip <= cursor);
            // While no digest is known, the number alone tells whether the
            // tip is served.
            let unserved = (tip > 0 && (served >= tip || at_cursor))
                .then(|| {
                    digest.or_else(|| {
                        searches
                            .take()
                            .then(|| self.tip_digest(&filter, &record, &committed))
                            .flatten()
                    })
                })
                .flatten()
                .filter(|&digest| !self.serves_tip(&filter, tip, digest));
            if let Some(digest) = unserved.filter(|_| at_cursor) {
                self.owe_committed_tip(&filter, tip, digest);
                continue;
            }
            if tip == 0 || (served >= tip && unserved.is_none()) {
                if let Some(found) = tracked.filter(|found| found.asks > 0) {
                    info!(filter = %hex::encode(&filter), committed_tip = found.tip, asks = found.asks,
                        missing_secs = found.since.elapsed().as_secs(),
                        "archive serves the frame at a shard's committed GLOBAL tip it had asked its members for");
                }
                continue;
            }
            let now = Instant::now();
            let mut entry = tracked
                .filter(|entry| entry.tip == tip)
                .unwrap_or(MissingTip {
                    tip,
                    served,
                    since: now,
                    asked: None,
                    asks: 0,
                    warned: None,
                });
            entry.served = served;
            if entry
                .asked
                .is_none_or(|at| at.elapsed() >= COMMITTED_TIP_ASK)
                && sender.try_send((filter.clone(), tip)).is_ok()
            {
                entry.asked = Some(now);
                entry.asks += 1;
                crate::inclusion_summary::note_ask(
                    crate::inclusion_summary::Ask::CommittedTip,
                    &filter,
                    1,
                );
            }
            if entry.since.elapsed() >= COMMITTED_TIP_WARN
                && entry
                    .warned
                    .is_none_or(|at| at.elapsed() >= COMMITTED_TIP_WARN)
            {
                entry.warned = Some(now);
                // At or above the committed tip, `served_tip` is an ended
                // session's frame.
                warn!(filter = %hex::encode(&filter), committed_tip = tip, served_tip = entry.served, asks = entry.asks,
                    missing_secs = entry.since.elapsed().as_secs(),
                    "archive cannot find the frame at a shard's committed GLOBAL tip: the shard's members and up to \
                     8 archives were asked (the gap fetch's line for this frame names each answer); members \
                     replaying to this tip stay blocked until one serves it");
            }
            missing.insert(filter, entry);
        }
        self.missing_tips = missing;
        let scanned: HashSet<&Vec<u8>> = ranges.iter().map(|(filter, _)| filter).collect();
        self.known_tips()
            .retain(|filter, _| scanned.contains(filter));
        self.tip_scan = started.elapsed();
        self.request_committed_ranges(Instant::now(), ranges);
    }

    /// Owe the frame GLOBAL committed at `tip` of `address`, `digest`, at or
    /// below the cursor, where a fetched frame is stored only if owed
    /// ([`Self::store_owed_body`]).
    fn owe_committed_tip(&mut self, address: &[u8], tip: u64, digest: [u8; 32]) {
        let owed = self
            .owed_bodies
            .get(address)
            .and_then(|owed| owed.get(&tip));
        if owed.is_some_and(|owed| owed.selector == digest) {
            return;
        }
        if self.owe_sequenced(address, tip, digest) {
            info!(filter = %hex::encode(address), frame = tip, committed = %hex::encode(&digest[..4]),
                "archive stores another frame, or none, where GLOBAL committed one at a shard's tip; asking the \
                 shard's members and archives for the committed one, which nodes replaying the shard need");
        }
    }

    /// Ask for every frame between each shard's cursor and its committed
    /// GLOBAL tip (`tips`) this archive does not serve, on the prefetch queue,
    /// which the gap fetch serves behind frames GLOBAL execution waits on:
    /// the shard's members first, then archives. A fetched frame is admitted
    /// above the cursor and stored for serving, as a gossiped one is; nothing
    /// is materialized before GLOBAL sequences it, so GLOBAL state is the
    /// same whether or not an archive found it.
    ///
    /// GLOBAL commits frames above an archive's cursor through a seal's
    /// drain, which executes up to 8 of a sealed session's certified headers
    /// without sequencing their frames here. Archives stored most of them
    /// when they were gossiped, but asked for none they missed: only frames
    /// GLOBAL execution or a proposal waits on, just above the cursor, and
    /// the frame at the committed tip were ever asked for. Every
    /// successor member replaying such a shard from archives stopped at the
    /// first hole for good: on 2026-10-27, 147 seats on 12 nodes retried
    /// "archive replay is missing shard frame" for hours.
    ///
    /// Each scan reads at most [`RANGE_STORE_READS_PER_SCAN`] frames back from
    /// the store, for at most [`RANGE_SCAN_TIME`], across shards in an order
    /// that rotates, from where the last scan stopped; a body remembered
    /// stored costs none. It tracks at most
    /// [`RANGE_ASKS_PER_SHARD`] unserved frames per shard, its lowest, and
    /// asks for at most [`RANGE_ASKS_PER_SCAN`] (lowest of each shard first,
    /// frames peers reported missing before all) while the prefetch queue is
    /// less than half full. Each frame is asked for every
    /// [`COMMITTED_TIP_ASK`]; after [`RANGE_ASKS_BEFORE_WARN`] asks, hourly,
    /// with a warning per shard, unless peers keep reporting it missing.
    fn request_committed_ranges(&mut self, now: Instant, mut tips: Vec<(Vec<u8>, u64)>) {
        let Some(sender) = self.prefetch_requests.clone() else {
            return;
        };
        let started = Instant::now();
        tips.sort();
        if !tips.is_empty() {
            let turn = self.range_scans % tips.len();
            tips.rotate_left(turn);
        }
        self.range_scans = self.range_scans.wrapping_add(1);
        let mut reads = ReadBudget {
            reads: RANGE_STORE_READS_PER_SCAN,
            until: started + self.range_scan_time,
        };
        let mut ranges = HashMap::new();
        for (filter, tip) in tips {
            let Ok(cursor) = self.materialized_height(&filter) else {
                continue;
            };
            let through = self.committed_range_end(&filter, tip);
            // A shard this archive holds no frames of is left to its prefetch.
            if cursor == 0 || through <= cursor {
                continue;
            }
            let mut range = self
                .committed_ranges
                .remove(&filter)
                .unwrap_or_else(|| CommittedRange::new(cursor, through));
            range.retarget(cursor, through);
            let known: Vec<u64> = range.unserved.keys().copied().collect();
            for number in known {
                match self.serves_frame(&filter, number, &mut reads) {
                    Some(true) => {
                        range.unserved.remove(&number);
                        self.range_window.recovered += 1;
                    }
                    Some(false) => {}
                    None => break,
                }
            }
            while range.scanned_through < through && range.unserved.len() < RANGE_ASKS_PER_SHARD {
                let number = range.scanned_through + 1;
                match self.serves_frame(&filter, number, &mut reads) {
                    Some(true) => {}
                    Some(false) => {
                        range
                            .unserved
                            .entry(number)
                            .or_insert_with(|| UnservedFrame::new(now));
                        if range.since.is_none() {
                            range.since = Some(now);
                        }
                    }
                    None => break,
                }
                range.scanned_through = number;
            }
            if range.served_whole() && range.asked_frames > 0 {
                info!(filter = %hex::encode(&filter), cursor, committed_tip = through,
                    frames = through - cursor, asked_frames = range.asked_frames,
                    missing_secs = range.since.map_or(0, |since| now.saturating_duration_since(since).as_secs()),
                    "archive serves every frame GLOBAL committed above its cursor of a shard again, after asking \
                     the shard's members and archives for those it lacked; members replaying the shard through \
                     them can fetch them now");
                self.range_window.completed += 1;
                range.asked_frames = 0;
                range.since = None;
                range.warned = None;
            }
            if range.served_whole() {
                range.since = None;
            }
            ranges.insert(filter, range);
        }
        self.committed_ranges = ranges;
        let used = RANGE_STORE_READS_PER_SCAN - reads.reads;

        // Lowest of each shard first, across shards in turn; reported first.
        let mut due: Vec<(bool, usize, Vec<u8>, u64)> = Vec::new();
        for (filter, range) in &self.committed_ranges {
            for (rank, (&number, frame)) in range.unserved.iter().enumerate() {
                if frame.due(now) {
                    due.push((!frame.demanded, rank, filter.clone(), number));
                }
            }
        }
        due.sort();
        let room = sender
            .capacity()
            .saturating_sub(sender.max_capacity() / 2)
            .min(RANGE_ASKS_PER_SCAN);
        let mut sent = 0;
        for (_, _, filter, number) in due {
            if sent >= room || sender.capacity() == 0 {
                break;
            }
            sent += self.ask_committed_frame(&filter, number, now);
        }

        self.warn_unserved_committed(now);
        self.range_window.store_reads += used as u64;
        self.range_window.scans += 1;
        self.range_window.scan_max_ms = self
            .range_window
            .scan_max_ms
            .max((std::mem::take(&mut self.tip_scan) + started.elapsed()).as_millis() as u64);
        self.log_committed_ranges(now);
    }

    /// The last frame of `address`'s committed range under committed tip
    /// `tip`: the tip, unless [`Self::request_committed_tips`] asks for the
    /// frame there because this archive does not serve it.
    fn committed_range_end(&self, address: &[u8], tip: u64) -> u64 {
        if self
            .missing_tips
            .get(address)
            .is_some_and(|missing| missing.tip == tip)
        {
            tip.saturating_sub(1)
        } else {
            tip
        }
    }

    /// Whether this archive serves frame `number` of `address`: its body is
    /// remembered stored ([`Self::stored`]), or the store holds it, read
    /// within `reads`; `None` once that is used up.
    fn serves_frame(&self, address: &[u8], number: u64, reads: &mut ReadBudget) -> Option<bool> {
        if self
            .stored
            .get(address)
            .is_some_and(|stored| stored.contains_key(&number))
        {
            return Some(true);
        }
        if !reads.take() {
            return None;
        }
        Some(
            self.clock_store
                .get_shard_clock_frame(address, number, false)
                .is_ok_and(|frame| {
                    frame.header.as_ref().is_some_and(|header| {
                        header.address == address && header.frame_number == number
                    })
                }),
        )
    }

    /// Ask for unserved frame `number` of `address`'s committed range on the
    /// prefetch queue; its own record says when it is due
    /// ([`UnservedFrame::due`]). Returns how many requests went out: none for
    /// a frame parked until its GLOBAL anchor is stored or execution reaches
    /// it ([`Self::request_frames`]), or while the queue is full.
    fn ask_committed_frame(&mut self, address: &[u8], number: u64, now: Instant) -> usize {
        let sent =
            self.request_frames(address, number..=number, false, false, None, Duration::ZERO);
        if sent == 0 {
            return 0;
        }
        if let Some(range) = self.committed_ranges.get_mut(address) {
            if let Some(frame) = range.unserved.get_mut(&number) {
                if frame.asks == 0 {
                    range.asked_frames += 1;
                }
                frame.asked = Some(now);
                frame.asks += 1;
                frame.demanded = false;
            }
        }
        self.range_window.asked += sent as u64;
        sent
    }

    /// Frame `number` of `address`, above its cursor `cursor`, which a peer
    /// asked for and this archive does not serve: when GLOBAL committed it,
    /// it is tracked in the shard's committed range and asked for at once,
    /// at most every [`COMMITTED_TIP_ASK`], ahead of the frames scans find.
    /// The frame at the tip may be asked for already
    /// ([`Self::request_committed_tips`]).
    fn demand_committed_frame(
        &mut self,
        address: &[u8],
        number: u64,
        cursor: u64,
        now: Instant,
    ) -> Outcome {
        if cursor == 0 {
            return Outcome::NotChecked;
        }
        let tip = match crate::app_handoff::committed_tip(&self.hypergraph, address) {
            Ok(Some(tip)) => tip,
            Ok(None) => return Outcome::AboveCursor,
            Err(error) => return global_unread(&error),
        };
        if number > tip {
            return Outcome::AboveCursor;
        }
        let through = self.committed_range_end(address, tip);
        if number > through {
            return Outcome::AboveCursorAsked;
        }
        self.range_window.reported += 1;
        let range = self
            .committed_ranges
            .entry(address.to_vec())
            .or_insert_with(|| CommittedRange::new(cursor, through));
        range.retarget(cursor, through);
        range
            .unserved
            .entry(number)
            .or_insert_with(|| UnservedFrame::new(now))
            .demanded = true;
        if range.since.is_none() {
            range.since = Some(now);
        }
        // Within the shard's bound: the farthest other frame is found again
        // by a later scan.
        while range.unserved.len() > RANGE_ASKS_PER_SHARD {
            let Some(farthest) = range.unserved.keys().rev().find(|&&n| n != number).copied()
            else {
                break;
            };
            range.unserved.remove(&farthest);
            range.scanned_through = range.scanned_through.min(farthest - 1);
        }
        if range
            .unserved
            .get(&number)
            .is_some_and(|frame| frame.due(now))
        {
            self.ask_committed_frame(address, number, now);
        }
        Outcome::AboveCursorAsked
    }

    /// Warn, at most hourly per shard, about the lowest frame of a committed
    /// range asked for [`RANGE_ASKS_BEFORE_WARN`] times and still unserved.
    fn warn_unserved_committed(&mut self, now: Instant) {
        for (filter, range) in self.committed_ranges.iter_mut() {
            let Some((&frame, unserved)) = range
                .unserved
                .iter()
                .find(|(_, frame)| frame.asks >= RANGE_ASKS_BEFORE_WARN)
            else {
                continue;
            };
            if range
                .warned
                .is_some_and(|at| now.saturating_duration_since(at) < COMMITTED_TIP_WARN)
            {
                continue;
            }
            range.warned = Some(now);
            warn!(filter = %hex::encode(filter), frame, committed_tip = range.tip, cursor = range.cursor,
                asks = unserved.asks, missing_secs = now.saturating_duration_since(unserved.since).as_secs(),
                unserved_frames = range.unserved.len(),
                "archive cannot find a shard frame GLOBAL committed above its cursor (executed through a seal's \
                 drain): no member or archive the gap fetch asked holds it (the gap fetch's line for this frame \
                 names each answer); members replaying the shard through it stay blocked until one serves it. A \
                 defect to report with this line; repeated hourly while it lasts");
        }
    }

    /// One line every [`RANGE_SUMMARY_INTERVAL`] while any shard's committed
    /// tip is above this archive's cursor or a frame was asked for, reported
    /// or recovered.
    fn log_committed_ranges(&mut self, now: Instant) {
        let since = *self.range_window.since.get_or_insert(now);
        let interval = now.saturating_duration_since(since);
        if interval < RANGE_SUMMARY_INTERVAL {
            return;
        }
        let window = std::mem::replace(
            &mut self.range_window,
            RangeWindow {
                since: Some(now),
                ..RangeWindow::default()
            },
        );
        let ranges = &self.committed_ranges;
        if ranges.is_empty() && window.asked == 0 && window.recovered == 0 && window.reported == 0 {
            return;
        }
        let frames_above_cursor: u64 = ranges.values().map(|r| r.tip - r.cursor).sum();
        let frames_served: u64 = ranges.values().map(|r| r.served_through() - r.cursor).sum();
        let frames_unread: u64 = ranges.values().map(|r| r.tip - r.scanned_through).sum();
        let frames_unserved: usize = ranges.values().map(|r| r.unserved.len()).sum();
        let shards_unserved = ranges.values().filter(|r| !r.unserved.is_empty()).count();
        let oldest = ranges
            .iter()
            .flat_map(|(filter, range)| {
                range
                    .unserved
                    .iter()
                    .map(move |(&number, frame)| (frame.since, filter, number, frame.asks))
            })
            .min_by_key(|(since, _, number, _)| (*since, *number));
        let (oldest_filter, oldest_frame, oldest_secs, oldest_asks) =
            oldest.map_or((String::new(), 0, 0, 0), |(since, filter, number, asks)| {
                (
                    hex::encode(filter),
                    number,
                    now.saturating_duration_since(since).as_secs(),
                    asks,
                )
            });
        info!(scope = "this archive", interval_secs = interval.as_secs(),
            shards_above_cursor = ranges.len(), frames_above_cursor, frames_served, frames_unread,
            shards_unserved, frames_unserved, frames_asked = window.asked,
            frames_reported = window.reported, frames_recovered = window.recovered,
            shards_served_whole = window.completed, oldest_unserved_shard = %oldest_filter,
            oldest_unserved_frame = oldest_frame, oldest_unserved_secs = oldest_secs,
            oldest_unserved_asks = oldest_asks, scans = window.scans, store_reads = window.store_reads,
            scan_max_ms = window.scan_max_ms,
            "committed range summary: frames GLOBAL committed above this archive's cursors (a seal's drain \
             executes them before GLOBAL sequences them here), how many it serves, has not read back yet or \
             lacks (unserved, its lowest per shard); lacking frames are asked of the shard's members and \
             archives, peers' reports first, and members replaying a shard stop at the first one until it \
             is recovered");
    }

    /// Store an authenticated frame where this archive serves shard frames
    /// from (`get_app_shard_frame`, the latest by frame 0). Only admitted frames
    /// get here: certified ones and the ancestors a certified frame links to.
    /// The receive loop used to store every gossiped frame before this check,
    /// so one forged far-future frame could pin the head an archive serves;
    /// and frames recovered through the gap fetch were never stored at all.
    /// The header's own `storage_attestation` field, which only the header a
    /// GLOBAL frame carries fills and no certificate binds, is stored empty.
    /// Returns whether the frame was stored.
    fn store_for_serving(&self, frame: &AppShardFrame) -> bool {
        self.store_body(frame).is_some()
    }

    /// [`Self::store_for_serving`], returning the digest of what was stored
    /// ([`body_digest`]). Materializing reads a frame's requests and its
    /// header's other fields, never the cleared `storage_attestation`, so the
    /// stored copy materializes as the one received.
    fn store_body(&self, frame: &AppShardFrame) -> Option<[u8; 32]> {
        self.store_body_as(frame, frame_identity(frame.header.as_ref()?)?)
    }

    /// [`Self::store_body`] of the frame of identity `selector`.
    fn store_body_as(&self, frame: &AppShardFrame, selector: [u8; 32]) -> Option<[u8; 32]> {
        if frame
            .header
            .as_ref()
            .is_some_and(|header| !header.storage_attestation.is_empty())
        {
            let mut cleared = frame.clone();
            if let Some(header) = cleared.header.as_mut() {
                header.storage_attestation.clear();
            }
            return self.store_body_as(&cleared, selector);
        }
        let header = frame.header.as_ref()?;
        // Outside every GLOBAL execution footprint, so it does not make a
        // concurrent atomic execution stale.
        if let Err(error) = self
            .clock_store
            .store_shard_clock_frame_for_serving(&selector, frame)
        {
            let due = crate::bounded_warn::due(
                "archive ingest: storing a verified shard frame for",
                &header.address,
                &[],
            );
            warn_due!(
                due,
                frame = header.frame_number,
                %error,
                address = %hex::encode(&header.address),
                "archive ingest: storing a verified shard frame for serving failed"
            );
            return None;
        }
        self.note_tip_copy(&header.address, header.frame_number, selector);
        Some(body_digest(frame))
    }

    /// Whether this archive owes the body of frame `number` of `address`.
    pub(crate) fn owes_body(&self, address: &[u8], number: u64) -> bool {
        self.owed_bodies
            .get(address)
            .is_some_and(|owed| owed.contains_key(&number))
    }

    /// Whether `frame` has the output of a body this archive owes and could
    /// take its place: checked before the frame is verified, which only such
    /// a frame is. A copy without its own certificate cannot replace the one
    /// already served.
    fn wants_owed_body(&self, address: &[u8], frame: &AppShardFrame) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        let Some(owed) = self
            .owed_bodies
            .get(address)
            .and_then(|owed| owed.get(&header.frame_number))
        else {
            return false;
        };
        (has_certificate(frame) || !owed.uncertified_served)
            && quil_crypto::poseidon::hash_bytes_to_32(&header.output)
                .is_ok_and(|selector| selector == owed.selector)
    }

    /// Owe the body of frame `number` of `address`, whose output hashes to
    /// `selector` by `origin`, so [`Self::request_owed_bodies`] asks for it
    /// until it is stored. Returns whether it was newly owed.
    fn owe_body(
        &mut self,
        address: &[u8],
        number: u64,
        selector: [u8; 32],
        origin: OwedOrigin,
    ) -> bool {
        let owed: usize = self.owed_bodies.values().map(BTreeMap::len).sum();
        if owed >= MAX_OWED_BODIES || self.owes_body(address, number) {
            return false;
        }
        self.owed_bodies
            .entry(address.to_vec())
            .or_default()
            .insert(
                number,
                OwedBody {
                    selector,
                    origin,
                    since: Instant::now(),
                    asked: None,
                    asks: 0,
                    uncertified_served: false,
                    mismatch_warns: 0,
                },
            );
        true
    }

    /// Whether the report of frame `number` of `address` was found not to be
    /// owed within [`NOT_OWED_TTL`].
    fn not_owed(&self, address: &[u8], number: u64) -> bool {
        self.not_owed
            .get(&(address.to_vec(), number))
            .is_some_and(|at| at.elapsed() < NOT_OWED_TTL)
    }

    /// Remember that frame `number` of `address` is not owed, within
    /// [`MAX_NOT_OWED`].
    fn note_not_owed(&mut self, address: &[u8], number: u64) {
        self.not_owed.retain(|_, at| at.elapsed() < NOT_OWED_TTL);
        if self.not_owed.len() >= MAX_NOT_OWED {
            if let Some(oldest) = self
                .not_owed
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(key, _)| key.clone())
            {
                self.not_owed.remove(&oldest);
            }
        }
        self.not_owed
            .insert((address.to_vec(), number), Instant::now());
    }

    fn forget_owed_body(&mut self, address: &[u8], number: u64) {
        let Some(owed) = self.owed_bodies.get_mut(address) else {
            return;
        };
        owed.remove(&number);
        if owed.is_empty() {
            self.owed_bodies.remove(address);
        }
    }

    /// Store the verified body of an owed frame at or below the cursor for
    /// serving when its output is the one executed there, the digest
    /// [`OwedBody::selector`] holds; any other body at that height is refused.
    /// It is neither buffered nor executed again: GLOBAL executed the frame.
    /// A copy without its own certificate is final when the digest is the one
    /// GLOBAL committed or the stored frame after it names
    /// ([`OwedOrigin`]); a frame executed from its certified header is served
    /// so only until a certified copy replaces it.
    ///
    /// Every archive used to drop a body arriving after GLOBAL executed its
    /// frame from the certified header, and nothing asked for it again, so
    /// a 90 s miss became a hole every archive served for good: nodes
    /// replaying …d9000a1b40 stopped at frame 5577 ("archive replay is
    /// missing shard frame 5577"), while its members held the body
    /// (2026-10-23).
    fn store_owed_body(
        &mut self,
        address: &[u8],
        frame: &AppShardFrame,
        certified: bool,
        via: &'static str,
    ) {
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        let number = header.frame_number;
        let Some(owed) = self
            .owed_bodies
            .get_mut(address)
            .and_then(|owed| owed.get_mut(&number))
        else {
            return;
        };
        let Ok(selector) = quil_crypto::poseidon::hash_bytes_to_32(&header.output) else {
            return;
        };
        if selector != owed.selector {
            let (origin, expected) = (owed.origin, owed.selector);
            if !certified || origin == OwedOrigin::Replaced {
                debug!(filter = %hex::encode(address), frame = number, via,
                    "archive refused a shard frame body whose output differs from the frame executed at that height");
            } else if origin == OwedOrigin::Successor {
                // A certified frame the stored frame after it does not name:
                // that frame opens a session GLOBAL holds no record of here,
                // and names its genesis. The digest owed is no frame's.
                self.forget_owed_body(address, number);
                self.note_not_owed(address, number);
                warn!(filter = %hex::encode(address), frame = number, via,
                    body = %hex::encode(&selector[..4]), named = %hex::encode(&expected[..4]),
                    "archive stopped asking for the body of a shard frame below its cursor: a certified body has \
                     another output than the stored frame after it names, which then opens a session; nodes \
                     replaying the shard need the frame GLOBAL committed there");
            } else if owed.mismatch_warns == 0 {
                owed.mismatch_warns += 1;
                warn!(filter = %hex::encode(address), frame = number, via,
                    body = %hex::encode(&selector[..4]), executed = %hex::encode(&expected[..4]),
                    "archive refused a certified shard frame body whose output differs from the frame executed at \
                     that height: two certified frames at one height is a defect to report with this line");
            }
            return;
        }
        if !certified && owed.uncertified_served {
            return;
        }
        let (since, asks) = (owed.since, owed.asks);
        let replaces = owed.origin == OwedOrigin::Replaced;
        let complete = certified || owed.origin != OwedOrigin::Executed;
        let discarded = replaces
            .then(|| {
                self.clock_store
                    .get_shard_clock_frame(address, number, false)
                    .ok()
            })
            .flatten();
        if !self.store_for_serving(frame) {
            return;
        }
        if replaces {
            self.forget_owed_body(address, number);
            self.note_replaced(address, number, frame, discarded.as_ref());
            return;
        }
        if !complete {
            if let Some(owed) = self
                .owed_bodies
                .get_mut(address)
                .and_then(|owed| owed.get_mut(&number))
            {
                owed.uncertified_served = true;
            }
            info!(filter = %hex::encode(address), frame = number, via, asks, owed_secs = since.elapsed().as_secs(),
                "archive stored the late body of a shard frame below its cursor without its own certificate; nodes \
                 replaying the shard can fetch it with the certified frame after it, and the archive still asks \
                 for a certified copy");
            return;
        }
        self.forget_owed_body(address, number);
        info!(filter = %hex::encode(address), frame = number, via, asks, owed_secs = since.elapsed().as_secs(),
            "archive stored the late body of a shard frame below its cursor; nodes replaying the shard from \
             archives can fetch it now");
    }

    /// Frame `number` of `address`, `frame`, took the place of `discarded` in
    /// what this archive serves. Its application state stays as `discarded`
    /// left it: every other archive executed that frame too, GLOBAL rewards
    /// read shard sizes from the state, and an archive that rewrote it alone
    /// would compute other rewards than the rest.
    fn note_replaced(
        &mut self,
        address: &[u8],
        number: u64,
        frame: &AppShardFrame,
        discarded: Option<&AppShardFrame>,
    ) {
        if discarded.is_some_and(|discarded| discarded.requests != frame.requests) {
            const DIFFERING: &str = "archive replaced a discarded frame with other requests";
            if let Some(attempts) = crate::bounded_warn::due(DIFFERING, address, &[]) {
                warn!(attempts, filter = %hex::encode(address), frame = number,
                    scope = "every archive that executed the discarded frame",
                    action = "report this line; do not wipe or resync: this state equals the other \
                              archives', and GLOBAL rewards read it",
                    "archive executed a shard frame that GLOBAL then discarded: it serves the frame \
                     GLOBAL sequenced there from now on, but its application state keeps the \
                     discarded frame's requests and lacks the sequenced one's (at most one line per \
                     shard in 10 minutes; attempts counts the frames)");
            }
        } else if discarded.is_none() {
            info!(filter = %hex::encode(address), frame = number,
                "archive serves the frame GLOBAL sequenced where it held no copy of the one it executed; an \
                 earlier line of this shard and frame says whether to report its application state");
        } else {
            info!(filter = %hex::encode(address), frame = number,
                "archive replaced its copy of a shard frame that GLOBAL discarded by the one \
                 GLOBAL sequenced there; both carried the same requests, so its application \
                 state is right");
        }
        if let Some(header) = frame.header.as_ref() {
            if self.last_materialized.get(address) == Some(&number) {
                if let Some(identity) = frame_identity(header) {
                    self.cursor_sequenced(address, number, identity);
                }
            }
            // The frame below may be a discarded one too.
            self.owe_below(address, header);
        }
    }

    /// Owe the frame below the one GLOBAL sequenced with `header`, if this
    /// archive stores another there.
    fn owe_below(&mut self, address: &[u8], header: &quil_types::proto::global::FrameHeader) {
        let below = header.frame_number.saturating_sub(1);
        if below == 0 {
            return;
        }
        match self.sequenced_below(address, header) {
            Ok(Some(identity)) => self.owe_replaced(address, below, identity),
            Ok(None) => {}
            Err(error) => {
                debug!(%error, address = %hex::encode(address), frame = below, "the frame GLOBAL sequenced below one is not known")
            }
        }
    }

    /// The identity of the frame GLOBAL sequenced below the one `header` is
    /// of: the parent it names, or the digest GLOBAL committed there where it
    /// opens a session and names the session's genesis. `None` where the shard
    /// has no session: only a session's fence discards frames.
    fn sequenced_below(
        &self,
        address: &[u8],
        header: &quil_types::proto::global::FrameHeader,
    ) -> quil_types::error::Result<Option<[u8; 32]>> {
        use quil_execution::global_intrinsic::handoff;
        let Some(view) = crate::app_handoff::committed_view(&self.hypergraph)? else {
            return Ok(None);
        };
        if handoff::head(&view, address)?.is_none() {
            return Ok(None);
        }
        let below = header.frame_number.saturating_sub(1);
        if self.opens_session_after(address, below)? {
            return crate::app_handoff::committed_or_sealed_digest_in(&view, address, below);
        }
        Ok(<[u8; 32]>::try_from(header.parent_selector.as_slice()).ok())
    }

    /// On materializing the frame of `header`: whether the frame below it,
    /// which this archive serves, is its parent. The frame materialized last is
    /// remembered, so only a shard's first frame in a process reads a stored
    /// header, and only one whose parent is another (also a session's first,
    /// which names its genesis) reads GLOBAL's records.
    fn check_frame_below(
        &mut self,
        address: &[u8],
        header: &quil_types::proto::global::FrameHeader,
        identity: Option<[u8; 32]>,
    ) {
        let below = header.frame_number.saturating_sub(1);
        let served = self
            .last_identity
            .get(address)
            .filter(|(number, _)| *number == below)
            .map(|&(_, identity)| identity)
            .or_else(|| self.stored_identity(address, below));
        if served.is_some_and(|served| header.parent_selector != served) {
            self.owe_below(address, header);
        }
        match identity {
            Some(identity) => {
                self.last_identity
                    .insert(address.to_vec(), (header.frame_number, identity));
            }
            None => {
                self.last_identity.remove(address);
            }
        }
    }

    /// The identity of the stored frame `number` of `address`.
    fn stored_identity(&self, address: &[u8], number: u64) -> Option<[u8; 32]> {
        self.clock_store
            .get_shard_clock_frame_header(address, number)
            .ok()
            .as_ref()
            .and_then(frame_identity)
    }

    /// Owe the body of frame `number` of `address` under `identity`, the
    /// frame GLOBAL sequenced there, if this archive stores or awaits another.
    fn owe_replaced(&mut self, address: &[u8], number: u64, identity: [u8; 32]) {
        let owed = self
            .owed_bodies
            .get(address)
            .and_then(|owed| owed.get(&number))
            .map(|owed| owed.selector);
        if owed == Some(identity) {
            return;
        }
        match self.stored_identity(address, number) {
            Some(stored) if stored == identity => return,
            None if owed.is_none() => return,
            _ => {}
        }
        if self.owe_sequenced(address, number, identity) {
            info!(filter = %hex::encode(address), frame = number, sequenced = %hex::encode(&identity[..4]),
                "archive stores another copy of a shard frame than the one GLOBAL sequenced there (its \
                 session ended below it): it asks the shard's members and archives for the sequenced one, \
                 which nodes replaying the shard need");
        }
    }

    /// Owe the body of frame `number` of `address` under `identity` as
    /// [`OwedOrigin::Replaced`], in place of whatever was owed there: once
    /// stored, the frame below it is checked too ([`Self::note_replaced`]).
    fn owe_sequenced(&mut self, address: &[u8], number: u64, identity: [u8; 32]) -> bool {
        self.forget_owed_body(address, number);
        self.owe_body(address, number, identity, OwedOrigin::Replaced)
    }

    /// Owe the sequenced frames where this archive stores ones a fence
    /// discarded: those `vouched` names at or below `prior`, the cursor before
    /// this GLOBAL frame, and, at most every [`REPLACED_SCAN_EVERY`], those the
    /// stored frames show ([`Self::discarded_copies`]): left by a build that
    /// did not repair them, or owed when the process stopped.
    fn owe_replaced_bodies(
        &mut self,
        address: &[u8],
        prior: u64,
        vouched: &HashMap<u64, quil_types::proto::global::FrameHeader>,
    ) {
        self.owe_replaced_bodies_at(address, prior, vouched, Instant::now());
    }

    /// [`Self::owe_replaced_bodies`] at `now`.
    fn owe_replaced_bodies_at(
        &mut self,
        address: &[u8],
        prior: u64,
        vouched: &HashMap<u64, quil_types::proto::global::FrameHeader>,
        now: Instant,
    ) {
        let cursor = self.last_materialized.get(address).copied().unwrap_or(0);
        for (&number, header) in vouched {
            if number > prior || header.address != address || header.frame_number != number {
                continue;
            }
            if let Some(identity) = frame_identity(header) {
                if self.last_identity.get(address) != Some(&(number, identity)) {
                    self.owe_replaced(address, number, identity);
                    if number == cursor {
                        self.cursor_sequenced(address, number, identity);
                    }
                }
            }
        }
        if cursor == 0
            || self
                .replaced_scanned
                .get(address)
                .is_some_and(|&at| now.saturating_duration_since(at) < REPLACED_SCAN_EVERY)
        {
            return;
        }
        // Before the search: one that fails or finds a frame no peer holds is
        // not repeated at each GLOBAL frame either.
        self.replaced_scanned.insert(address.to_vec(), now);
        #[cfg(test)]
        {
            self.replaced_scans += 1;
        }
        match self.discarded_copies(address, cursor) {
            Ok(found) => {
                for (number, identity) in found {
                    self.owe_replaced(address, number, identity);
                }
            }
            Err(error) => {
                warn!(%error, filter = %hex::encode(address),
                    retry_secs = REPLACED_SCAN_EVERY.as_secs(),
                    "archive could not look for shard frames it stores that GLOBAL discarded; it looks again \
                     after retry_secs or a restart, and replaces one that a new frame shows at once");
            }
        }
    }

    /// The frames of `address` through `cursor` whose stored copy a fence
    /// discarded, with the identity GLOBAL sequenced there. Discarded copies
    /// lie right above a session's base, so each of the last
    /// [`REPLACED_GENERATIONS`] sessions is read up from there to a frame of
    /// its own, then followed down by the parents its frames name, from the
    /// digest of its closing checkpoint where the read reaches it.
    fn discarded_copies(
        &self,
        address: &[u8],
        cursor: u64,
    ) -> quil_types::error::Result<Vec<(u64, [u8; 32])>> {
        use quil_execution::global_intrinsic::handoff;
        let mut found = Vec::new();
        // Without sessions no fence has discarded a frame.
        let Some(view) = crate::app_handoff::committed_view(&self.hypergraph)? else {
            return Ok(found);
        };
        let Some(head) = handoff::head(&view, address)? else {
            return Ok(found);
        };
        // The last frame the sessions from here down sequenced.
        let mut top = cursor;
        for generation in (1..=head.generation).rev().take(REPLACED_GENERATIONS) {
            let Some(session) = handoff::session_at_generation(&view, address, generation)? else {
                continue;
            };
            let base = session.base_frame;
            if base >= top {
                continue;
            }
            let closed = handoff::closed_checkpoint(&view, &session.id()?)?;
            let end = closed.as_ref().map_or(top, |end| end.frame.min(top));
            top = base;
            let own = |header: &quil_types::proto::global::FrameHeader| {
                header
                    .public_key_signature_bls48581
                    .as_ref()
                    .and_then(|signature| {
                        crate::execution_deferral::claimed_generation(&signature.signature)
                    })
                    == Some(generation)
            };
            let mut headers = Vec::new();
            for number in base + 1..=end.min(base.saturating_add(REPLACED_FRAMES_MAX)) {
                let header = self
                    .clock_store
                    .get_shard_clock_frame_header(address, number)
                    .ok();
                let enough = number - base >= REPLACED_FRAMES && header.as_ref().is_some_and(own);
                headers.push((number, header));
                if enough {
                    break;
                }
            }
            let mut expected = closed
                .filter(|end| headers.last().is_some_and(|(last, _)| *last == end.frame))
                .map(|end| end.digest);
            for (number, header) in headers.into_iter().rev() {
                let stored = header.as_ref().and_then(frame_identity);
                let sequenced = expected.take();
                let (Some(header), Some(stored)) = (header, stored) else {
                    continue;
                };
                match sequenced {
                    Some(identity) if identity != stored => found.push((number, identity)),
                    None if !own(&header) => {}
                    _ => expected = <[u8; 32]>::try_from(header.parent_selector.as_slice()).ok(),
                }
            }
        }
        Ok(found)
    }

    /// Whether frame `number + 1` of `address` opens a committee session:
    /// it then names the session's genesis as its parent, not frame
    /// `number`'s output. `Err` when GLOBAL's records cannot be read.
    fn opens_session_after(&self, address: &[u8], number: u64) -> quil_types::error::Result<bool> {
        use quil_execution::global_intrinsic::handoff;
        let Some(view) = crate::app_handoff::committed_view(&self.hypergraph)? else {
            return Ok(false);
        };
        let Some(head) = handoff::head(&view, address)? else {
            return Ok(false);
        };
        // A successor's base is its predecessor's closing checkpoint, never
        // below that predecessor's base (`app_engine::session_based_at`).
        for generation in (1..=head.generation).rev() {
            match handoff::session_at_generation(&view, address, generation)? {
                Some(session) if session.base_frame == number => return Ok(true),
                Some(session) if session.base_frame < number => return Ok(false),
                _ => {}
            }
        }
        Ok(false)
    }

    /// Owe the body of each frame below the cursor that a peer asked for and
    /// this archive does not serve, under the output GLOBAL committed at that
    /// height (a session's last frame), else the one the stored frame after
    /// it names (`parent_selector`), unless that frame opens a session and
    /// names its genesis instead. A hole left before archives kept asking for
    /// such bodies, or forgotten across a restart, is so recovered the first
    /// time a node replaying the shard asks for it. Only a hole whose next
    /// frame is stored gets that far: of consecutive holes, all but the last
    /// are owed only under a digest GLOBAL committed. A report found not to be
    /// owed is not looked into again for [`NOT_OWED_TTL`]. A frame above the
    /// cursor that GLOBAL committed is asked for at once instead
    /// ([`Self::demand_committed_frame`]). At most
    /// [`MISSING_FRAME_REPORTS_PER_PASS`] reports a pass; the rest wait. What
    /// each came to is counted ([`crate::missing_frames`]).
    fn take_missing_frame_reports(&mut self) {
        let Some(receiver) = self.missing_frame_reports.as_mut() else {
            return;
        };
        let mut reports = Vec::new();
        while reports.len() < MISSING_FRAME_REPORTS_PER_PASS {
            let Ok(report) = receiver.try_recv() else {
                break;
            };
            reports.push(report);
        }
        for (address, number) in reports {
            // Frame 0 asks for the latest, which is never reported.
            if number == 0 {
                continue;
            }
            let outcome = self.take_missing_frame_report(&address, number);
            missing_frames::note(outcome, &address, number, None);
        }
        // The cursor is read without caching it: a peer names the shard.
        missing_frames::complete_examples(
            |address| {
                self.clock_store
                    .get_latest_shard_clock_frame_number(address)
                    .ok()
            },
            |address| {
                if let Some(&cursor) = self.last_materialized.get(address) {
                    return Some(cursor);
                }
                let key = quil_store::encoding::consensus_materialized_cursor_key(address);
                self.hypergraph.read_frame_cursor(&key).ok()
            },
        );
    }

    /// Look into one report of [`Self::take_missing_frame_reports`].
    fn take_missing_frame_report(&mut self, address: &[u8], number: u64) -> Outcome {
        if self.owes_body(address, number) {
            return Outcome::AlreadyOwed;
        }
        if self.not_owed(address, number) {
            return Outcome::NotOwed;
        }
        if self
            .clock_store
            .get_shard_clock_frame(address, number, false)
            .is_ok()
        {
            return Outcome::StoredMeanwhile;
        }
        // Above the cursor: a frame GLOBAL committed there, which every node
        // replaying the shard stops at, is asked for at once. Only a shard
        // whose cursor is cached gets that far.
        if let Some(&cursor) = self.last_materialized.get(address) {
            if number > cursor {
                return self.demand_committed_frame(address, number, cursor, Instant::now());
            }
        }
        // Read before the cursor, which is cached per address: only a shard
        // this archive stores frames of gets that far.
        let next = self
            .clock_store
            .get_shard_clock_frame(address, number + 1, false);
        let child = match next.map(|child| child.header) {
            Ok(Some(child)) => child,
            Err(quil_types::error::QuilError::NotFound(_)) => return Outcome::NoNextFrame,
            Ok(None) | Err(_) => return Outcome::Unreadable,
        };
        match self.materialized_height(address) {
            Ok(height) if number <= height => {}
            // The cursor was not cached until now: the next report of the
            // shard is checked against GLOBAL.
            Ok(_) => return Outcome::NotChecked,
            Err(_) => return Outcome::Unreadable,
        }
        let committed =
            crate::app_handoff::committed_or_sealed_digest(&self.hypergraph, address, number)
                .ok()
                .flatten();
        let (selector, origin) = match committed {
            Some(digest) => (digest, OwedOrigin::Committed),
            // Records unreadable now: the next report looks again.
            None => match self.opens_session_after(address, number) {
                Err(error) => return global_unread(&error),
                Ok(true) => {
                    self.note_not_owed(address, number);
                    return Outcome::NotOwed;
                }
                Ok(false) => match <[u8; 32]>::try_from(child.parent_selector.as_slice()) {
                    Ok(selector) => (selector, OwedOrigin::Successor),
                    Err(_) => return Outcome::Unreadable,
                },
            },
        };
        if !self.owe_body(address, number, selector, origin) {
            return Outcome::OwedFull;
        }
        info!(filter = %hex::encode(address), frame = number,
            "archive does not serve a shard frame below its cursor that a peer asked for; asking the \
             shard's members and archives for its body");
        Outcome::Owed
    }

    /// Ask for each owed body on the prefetch queue, at most every
    /// [`COMMITTED_TIP_ASK`] and [`OWED_BODY_ASKS_PER_PASS`] a pass; forget
    /// one stored with its certificate meanwhile, and one asked for
    /// [`OWED_BODY_ASKS`] times or owed for [`OWED_BODY_TTL`] (warned about
    /// once a pass). One at its shard's committed tip is owed again by the
    /// next scan ([`Self::request_committed_tips`]), so an archive whose
    /// peers come back later still gets it. One served without its
    /// certificate is not owed again: that copy is the frame executed there.
    /// While one has been owed for [`COMMITTED_TIP_WARN`], warn once per that
    /// interval.
    fn request_owed_bodies(&mut self) {
        let mut uncertified: Vec<(Vec<u8>, u64, u32)> = Vec::new();
        let mut expired: Vec<(Vec<u8>, u64, u32)> = Vec::new();
        let mut expired_tips: Vec<(Vec<u8>, u64, u32)> = Vec::new();
        let known_tips = self.known_tips.get_mut().unwrap_or_else(|e| e.into_inner());
        let mut rescan: Vec<Vec<u8>> = Vec::new();
        for (address, owed) in self.owed_bodies.iter_mut() {
            owed.retain(|&number, body| {
                let keep = body.asks < OWED_BODY_ASKS && body.since.elapsed() < OWED_BODY_TTL;
                if !keep {
                    let at_tip = known_tips
                        .get(address)
                        .is_some_and(|tip| tip.frame == number && tip.digest == body.selector);
                    let list = if body.uncertified_served {
                        &mut uncertified
                    } else if at_tip {
                        &mut expired_tips
                    } else {
                        &mut expired
                    };
                    list.push((address.clone(), number, body.asks));
                    if body.origin == OwedOrigin::Replaced {
                        rescan.push(address.clone());
                    }
                }
                keep
            });
        }
        self.owed_bodies.retain(|_, owed| !owed.is_empty());
        // The last search may have run while the debt was owed, and so
        // skipped its frame: the shard is searched again at its next GLOBAL
        // frame, not a whole interval later.
        for address in rescan {
            self.replaced_scanned.remove(&address);
        }
        if let Some((address, number, asks)) = uncertified.first() {
            info!(frames = uncertified.len(), filter = %hex::encode(address), frame = number, asks,
                "archive no longer asks for a certified copy of shard frames at or below its cursor: no member or \
                 archive served one in 24 hours; it keeps serving the copy it stored without a certificate, which \
                 is the frame executed there");
        }
        if let Some((address, number, asks)) = expired.first() {
            warn!(expired = expired.len(), filter = %hex::encode(address), frame = number, asks,
                ttl_secs = OWED_BODY_TTL.as_secs(),
                "archive stopped asking for the bodies of shard frames below its cursor: no member or archive \
                 served one (the gap fetch's line for each frame names each answer); nodes replaying such a \
                 shard from archives stop at the frame, which is owed again once one asks for it (one served \
                 in a copy GLOBAL discarded: at the shard's next GLOBAL frame, which searches its stored \
                 frames again)");
        }
        if let Some((address, number, asks)) = expired_tips.first() {
            warn!(tips = expired_tips.len(), filter = %hex::encode(address), frame = number, asks,
                "archive still lacks the frame GLOBAL committed at a shard's tip, at or below its cursor: no member \
                 or archive served it in 24 hours (the gap fetch's line for the frame names each answer); it is \
                 asked for again while it is the shard's committed tip, and nodes replaying the shard from \
                 archives stop at it until one serves it");
        }
        let Some(sender) = self.prefetch_requests.clone() else {
            return;
        };
        let due: Vec<(Vec<u8>, u64, [u8; 32])> = self
            .owed_bodies
            .iter()
            .flat_map(|(address, owed)| {
                owed.iter()
                    .filter(|(_, body)| {
                        body.asked
                            .is_none_or(|at| at.elapsed() >= COMMITTED_TIP_ASK)
                    })
                    .map(move |(&number, body)| (address.clone(), number, body.selector))
            })
            .take(OWED_BODY_ASKS_PER_PASS)
            .collect();
        for (address, number, selector) in due {
            // A certified copy of another frame there is one a fence
            // discarded ([`OwedOrigin::Replaced`]), not the body owed.
            if self
                .clock_store
                .get_shard_clock_frame(&address, number, false)
                .is_ok_and(|stored| {
                    has_certificate(&stored)
                        && stored.header.as_ref().and_then(frame_identity) == Some(selector)
                })
            {
                self.forget_owed_body(&address, number);
                continue;
            }
            if sender.try_send((address.clone(), number)).is_err() {
                break;
            }
            if let Some(body) = self
                .owed_bodies
                .get_mut(&address)
                .and_then(|owed| owed.get_mut(&number))
            {
                body.asked = Some(Instant::now());
                body.asks += 1;
            }
        }
        let oldest = self
            .owed_bodies
            .iter()
            .flat_map(|(address, owed)| {
                owed.iter()
                    .map(move |(&number, body)| (body.since, address, number))
            })
            .min_by_key(|(since, _, _)| *since)
            .map(|(since, address, number)| (since, hex::encode(address), number));
        let Some((since, filter, frame)) = oldest else {
            return;
        };
        if since.elapsed() >= COMMITTED_TIP_WARN
            && self
                .owed_warned
                .is_none_or(|at| at.elapsed() >= COMMITTED_TIP_WARN)
        {
            self.owed_warned = Some(Instant::now());
            let owed: usize = self.owed_bodies.values().map(BTreeMap::len).sum();
            warn!(owed, shards = self.owed_bodies.len(), oldest_filter = %filter, oldest_frame = frame,
                oldest_owed_secs = since.elapsed().as_secs(),
                "archive still lacks the bodies of shard frames below its cursor: it asks the shards' members \
                 and archives for each at most every 5 minutes, behind the frames GLOBAL execution waits on, for \
                 up to 24 hours, or while it is its shard's committed tip (the gap fetch's line for a frame \
                 names each answer); nodes replaying a shard \
                 from archives stop at such a frame until one serves it");
        }
    }

    fn try_materialize(&mut self, address: &[u8]) {
        if let Err(error) = self.materialize_in_order(address, u64::MAX, &HashMap::new(), None) {
            if let Some(attempts) =
                crate::bounded_warn::due("archive materialize deferred", address, &[])
            {
                warn!(attempts, error = %error, "archive materialize deferred");
            }
        }
    }

    /// Materialize `address`'s buffered frames in order through `through`, the
    /// highest frame of that shard a GLOBAL frame about to execute rewards.
    /// `Ok(false)` while a frame at or below `through` is missing (it is
    /// requested); an error leaves the cursor where it was, for a retry.
    ///
    /// GLOBAL reward execution reads the shard and world sizes this state
    /// makes up, so every archive must hold exactly the frames the GLOBAL chain
    /// has referenced when it executes a frame: never materialize ahead of
    /// that, never execute behind it.
    pub fn materialize_through(
        &mut self,
        address: &[u8],
        through: u64,
    ) -> quil_types::error::Result<bool> {
        self.materialize_in_order(address, through, &HashMap::new(), None)
    }

    /// [`Self::materialize_through`] for GLOBAL frame `global_frame`, which
    /// carries the certified `headers` (by frame number) of this shard. A
    /// frame among them whose body no endpoint serves is materialized from
    /// its header once the header proves the frame carried no requests
    /// ([`Self::empty_frame_from_header`]).
    pub fn materialize_through_vouched(
        &mut self,
        address: &[u8],
        through: u64,
        headers: &HashMap<u64, quil_types::proto::global::FrameHeader>,
        global_frame: u64,
    ) -> quil_types::error::Result<bool> {
        let prior = self.materialized_height(address)?;
        let reached = self.materialize_in_order(address, through, headers, Some(global_frame))?;
        self.owe_replaced_bodies(address, prior, headers);
        Ok(reached)
    }

    /// [`Self::materialize_through_vouched`] through the highest of `headers`,
    /// which may hold several of one number. Once GLOBAL frames move shards
    /// through the headers they executed (`follow_executed_tip_frame`), only
    /// those on the parent chain of the highest are followed
    /// ([`Self::headers_on_chain`]); before, the last of each number.
    pub fn materialize_through_carried(
        &mut self,
        address: &[u8],
        headers: Vec<quil_types::proto::global::FrameHeader>,
        global_frame: u64,
    ) -> quil_types::error::Result<bool> {
        let Some(through) = headers.iter().map(|header| header.frame_number).max() else {
            return Ok(true);
        };
        let follows =
            global_frame > quil_execution::global_intrinsic::handoff::follow_executed_tip_frame();
        let chosen = if follows {
            self.note_sequencing(global_frame);
            let last = self.materialized_height(address)?;
            self.headers_on_chain(address, last, headers, global_frame)
        } else {
            headers.into_iter().map(|h| (h.frame_number, h)).collect()
        };
        self.materialize_through_vouched(address, through, &chosen, global_frame)
    }

    /// Of `headers` of `address` above `last`, by frame number, those on the
    /// parent chain of the highest, read down the headers and the copies held
    /// between them; a number whose headers are all others has none. Below a
    /// session's first frame the chain goes on at the frame sealed there
    /// ([`Self::classify_link`]). The headers through `last`, which no longer
    /// move the shard, are kept, the last of each number.
    ///
    /// This alone decides which of several headers of a number is followed:
    /// [`Self::carried_chain`] gets one at most, on the chain it walks. Where
    /// the chain is not known (a frame it names is not held, or GLOBAL's
    /// records cannot settle a link yet) none is chosen further down, and
    /// that walk waits there and asks for the frame.
    fn headers_on_chain(
        &mut self,
        address: &[u8],
        last: u64,
        headers: Vec<quil_types::proto::global::FrameHeader>,
        global_frame: u64,
    ) -> HashMap<u64, quil_types::proto::global::FrameHeader> {
        let mut chosen = HashMap::new();
        let mut above = BTreeMap::<u64, Vec<_>>::new();
        for header in headers {
            if header.frame_number <= last {
                chosen.insert(header.frame_number, header);
            } else if header.address == address {
                above.entry(header.frame_number).or_default().push(header);
            }
        }
        let committed = self.committed_once();
        let mut named: Option<[u8; 32]> = None;
        let mut next = above.keys().next_back().copied();
        while let Some(number) = next {
            let header = above
                .remove(&number)
                .unwrap_or_default()
                .into_iter()
                .rfind(|header| named.is_none() || frame_identity(header) == named);
            let parent = match (&header, named) {
                (Some(header), _) => <[u8; 32]>::try_from(header.parent_selector.as_slice()).ok(),
                (None, Some(identity)) => {
                    let held = self.held_parent(address, number, identity).or_else(|| {
                        self.restore_dropped(address, number, identity)
                            .then(|| self.held_parent(address, number, identity))
                            .flatten()
                    });
                    if held.is_none() {
                        break;
                    }
                    held
                }
                (None, None) => None,
            };
            chosen.extend(header.map(|header| (number, header)));
            let Some((&highest, _)) = above.last_key_value() else {
                break;
            };
            let below = number - 1;
            named = match parent {
                Some(parent)
                    if self.held_parent(address, below, parent).is_some()
                        || above.get(&below).is_some_and(|headers| {
                            headers.iter().any(|h| frame_identity(h) == Some(parent))
                        }) =>
                {
                    Some(parent)
                }
                // Not a frame known there: a session's first frame names
                // its genesis.
                Some(parent) => {
                    let link = self.classify_link(address, below, parent, &committed);
                    match Links::verdict(link, global_frame) {
                        Verdict::Opener(sealed) => Some(sealed),
                        Verdict::Sibling => Some(parent),
                        Verdict::OpenerFirst | Verdict::Pending(_) => break,
                    }
                }
                None => None,
            };
            next = Some(if named.is_some() { below } else { highest });
        }
        chosen
    }

    /// The parent named by the copy of frame `number` of `address` with
    /// `identity`, when one is held: buffered, without a certificate, or in
    /// the store.
    fn held_parent(&self, address: &[u8], number: u64, identity: [u8; 32]) -> Option<[u8; 32]> {
        let parent = |header: &quil_types::proto::global::FrameHeader| {
            (frame_identity(header) == Some(identity))
                .then(|| <[u8; 32]>::try_from(header.parent_selector.as_slice()).ok())
                .flatten()
        };
        let buffered = self
            .buffered
            .get(address)
            .and_then(|frames| frames.get(&number));
        let held = || {
            self.held
                .get(address)
                .and_then(|held| held.get(&(number, identity)))
        };
        buffered
            .and_then(|frame| frame.header.as_ref().and_then(parent))
            .or_else(|| held().and_then(|frame| frame.header.as_ref().and_then(parent)))
            .or_else(|| {
                let stored = self
                    .clock_store
                    .get_shard_clock_frame_header(address, number);
                stored.ok().as_ref().and_then(parent)
            })
    }

    /// Before a carried chain is read for GLOBAL frame `g`: a GLOBAL sync
    /// installing during the read is seen at the next call, which reads the
    /// session records again.
    fn note_sequencing(&mut self, g: u64) {
        let installs = self.hypergraph.global_sync_installs();
        let cleared = self
            .links
            .note_sequencing(installs.load(Ordering::Acquire), g);
        self.held_bodies
            .note_sequencing(&self.hypergraph, g, cleared);
    }

    /// Frame `number` of `address` to materialize: the held copy, unless the
    /// chain names (`named`) another, which drops it; else the frame GLOBAL
    /// committed; else one rebuilt from its `vouched` header. `None` while
    /// none is at hand.
    fn next_frame(
        &mut self,
        address: &[u8],
        number: u64,
        named: Option<[u8; 32]>,
        vouched: &HashMap<u64, quil_types::proto::global::FrameHeader>,
        committed: &CommittedOnce,
    ) -> Option<NextFrame> {
        // Hashed once per frame, and of the frame returned: a dropped
        // copy's identity is not its replacement's.
        let whole = |frame: AppShardFrame, rebuilt| NextFrame {
            identity: frame.header.as_ref().and_then(frame_identity),
            frame,
            rebuilt,
        };
        let buffered = self
            .buffered
            .get(address)
            .and_then(|m| m.get(&number))
            .cloned();
        let held = buffered.or_else(|| self.read_back_stored(address, number));
        if let Some(held) = held.map(|frame| whole(frame, None)) {
            match named {
                Some(named) if held.identity != Some(named) => {
                    if !self.drop_sibling(address, number, named, Some(held.frame), false) {
                        return None;
                    }
                }
                _ => return Some(held),
            }
        }
        if let Some(frame) = self.committed_held(address, number, committed) {
            let next = whole(frame, None);
            if let Some(identity) = next.identity {
                self.store_body_as(&next.frame, identity);
            }
            info!(address = %hex::encode(address), frame = number,
                "archive sequences the frame GLOBAL committed without a certificate of its own (a sealed session's last frame)");
            return Some(next);
        }
        let (frame, rebuilt) = self.empty_frame_from_header(address, number, vouched)?;
        Some(whole(frame, Some(rebuilt)))
    }

    /// `global_frame`: the GLOBAL frame whose execution sequences these
    /// frames, if any; named by the slow-frame line.
    fn materialize_in_order(
        &mut self,
        address: &[u8],
        through: u64,
        vouched: &HashMap<u64, quil_types::proto::global::FrameHeader>,
        global_frame: Option<u64>,
    ) -> quil_types::error::Result<bool> {
        if let Some(g) = global_frame {
            self.note_sequencing(g);
        }
        let CarriedChain {
            carried,
            broken,
            hold,
        } = if vouched.is_empty() {
            CarriedChain::default()
        } else {
            let last = self.materialized_height(address)?;
            self.carried_chain(address, last, vouched, global_frame)
        };
        // The named frame the frames below wait for, once they do.
        let mut named_missing = None;
        let reached = loop {
            let last = self.materialized_height(address)?;
            if last >= through {
                break true;
            }
            // A link GLOBAL's records cannot settle yet, or a committed
            // copy the chain names another frame for: nothing is
            // materialized until it is settled.
            if hold.is_some() {
                break false;
            }
            let Some(next) = last.checked_add(1) else {
                break true;
            };
            // Below a dropped or missing copy no certified header names:
            // which frame belongs there is known once the carried one
            // arrives.
            if broken.is_some_and(|broken| next < broken) && !carried.contains_key(&next) {
                named_missing = broken;
                break false;
            }
            // A parent held below the frame GLOBAL committed is taken first.
            let committed = self.committed_once();
            self.buffer_held_below_committed(address, next, &committed);
            let named = carried.get(&next).copied();
            let Some(NextFrame {
                frame,
                identity,
                rebuilt,
            }) = self.next_frame(address, next, named, vouched, &committed)
            else {
                break false; // gap — wait for the missing frame (or sync)
            };
            // Named while it materializes: a frame that does not finish
            // holds the ingest, and the watchdog names it.
            let bundles = frame.requests.len();
            let requests: usize = frame.requests.iter().map(|b| b.requests.len()).sum();
            let operations = crate::app_engine::Operations(&frame.requests);
            let _on = quil_types::thread_probe::detail(format_args!(
                "shard {} frame {next}, {bundles} bundles, {requests} requests ({operations})",
                hex::encode(address)
            ));
            let started = Instant::now();
            let fee_multiplier_vote = frame
                .header
                .as_ref()
                .map(|h| h.fee_multiplier_vote)
                .unwrap_or(0);
            let global_frame_number = frame.header.as_ref().map_or(0, |h| h.global_frame_number);
            let world_size = crate::app_engine::certified_world_size(
                self.clock_store.as_ref(),
                global_frame_number,
            )
            .map_err(|e| {
                quil_types::error::QuilError::ExecutionUnavailable(format!(
                    "archive materialize of frame {next}: certified world size unavailable: {e}"
                ))
            })?;
            // Fees decide whether a token operation is admitted, so the archive
            // prices exactly as the committee did: certified header difficulty,
            // vote and anchored world size.
            let materialized = materialize_app_shard_requests(
                self.execution_manager.as_ref(),
                &frame.requests,
                next,
                frame.header.as_ref().map_or(0, |h| h.difficulty),
                world_size,
                fee_multiplier_vote,
                address,
                frame.header.as_ref().map_or(0, |h| h.global_frame_number),
            )?;
            self.set_materialized_height(address, next);
            // At once, as one GLOBAL frame can bring many: the state must be
            // found before the shard's changes leave a lookup's reach. After a
            // failure or a crash the next GLOBAL frame settles it.
            let settled = crate::sealed_shards::settle_applied(&self.hypergraph, address, next);
            crate::bounded_warn::note_retry(SEALED_STATES, next, settled.as_ref().err());
            let linking = Instant::now();
            if let Some(header) = frame.header.as_ref() {
                self.check_frame_below(address, header, identity);
            }
            self.links.cursor_known(address, identity);
            let link_check = linking.elapsed();
            #[cfg(test)]
            self.materialized_frames.push((next, identity));
            if let Some(m) = self.buffered.get_mut(address) {
                m.remove(&next);
            }
            // A frame rebuilt whole is its body, served; one executed
            // without it owes its body, still sought, to serve.
            match rebuilt {
                Some(true) => {
                    if let Some(identity) = identity {
                        self.store_body_as(&frame, identity);
                    }
                }
                Some(false) => {
                    if let Some(selector) = identity {
                        // A copy of another frame stored at this number is
                        // not the frame executed here: no longer served.
                        if let Some(stored) = self
                            .clock_store
                            .get_shard_clock_frame_header(address, next)
                            .ok()
                            .filter(|header| frame_identity(header) != Some(selector))
                        {
                            let _ = self.clock_store.forget_served_shard_frame(
                                address,
                                next,
                                &stored.output,
                            );
                            self.known_tips().remove(address);
                        }
                        self.owe_body(address, next, selector, OwedOrigin::Executed);
                    }
                }
                None => {}
            }
            // Info, not debug: an archive holding app-shard state is a
            // duty, and its only positive evidence. At debug a WORKING
            // ingest is indistinguishable from one that never ran,
            // which is how "the archive attempts zero ingests" was
            // read off a log that simply never said otherwise.
            info!(
                frame = next,
                processed = materialized.processed,
                skipped = materialized.skipped,
                address = %hex::encode(address),
                "archive materialized shard frame"
            );
            let took = started.elapsed();
            record_materialize_steps(requests, took, link_check, &materialized.steps);
            if took >= self.slow_materialization {
                let steps = &materialized.steps;
                // `global_frame` 0: materialized as gossip arrived, not
                // sequenced by a GLOBAL frame.
                info!(
                    global_frame = global_frame.unwrap_or(0),
                    address = %hex::encode(address),
                    frame = next,
                    bundles,
                    requests,
                    %operations,
                    total_ms = took.as_millis() as u64,
                    preverify_ms = steps.preverify.as_millis() as u64,
                    pricing_ms = steps.pricing.as_millis() as u64,
                    process_ms = steps.process.as_millis() as u64,
                    commit_ms = steps.commit.as_millis() as u64,
                    scope = "this archive's application-frame ingest",
                    action = "gossiped application frames waited for the ingest lock, and the \
                              GLOBAL frame named in global_frame (0: none) could not finish before \
                              it; an occasional slow frame (many proofs) is expected; if most \
                              frames take this long, report these lines",
                    "archive shard frame materialization took {}s, holding the ingest lock",
                    took.as_secs()
                );
            }
        };
        // Gap detection: the next-needed frame is missing while frames are
        // buffered ahead of it, or while a GLOBAL frame needs it. Ask for it
        // through `with_gap_fetch` — nothing else will deliver it, since gossip
        // carries a frame once.
        let last = *self.last_materialized.get(address).unwrap_or(&0);
        let next_needed = last + 1;
        let ahead = self
            .buffered
            .get(address)
            .map_or(0, |m| m.keys().filter(|&&f| f > next_needed).count())
            + self.stored.get(address).map_or(0, |stored| {
                stored
                    .range(next_needed + 1..)
                    .filter(|(f, _)| {
                        !self
                            .buffered
                            .get(address)
                            .is_some_and(|m| m.contains_key(*f))
                    })
                    .count()
            });
        // Held, the next frame still waits while a frame the carried chain
        // names above it is missing.
        let missing = !self.body_held(address, next_needed) || named_missing.is_some();
        let waiting = !reached && through != u64::MAX;
        if missing && (ahead > 0 || waiting) {
            // A frame already held without a certificate needs its certified
            // descendant, not itself: ask for the first frame above the run,
            // unless the held copy is doubted ([`Self::held_suffices`]).
            let mut wanted = next_needed;
            let committed = self.committed_once();
            while self.held_suffices(address, wanted, u64::MAX, waiting, &committed) {
                wanted += 1;
            }
            // While a GLOBAL frame waits, every missing frame it needs is asked
            // for at once, up to the window; otherwise the first missing frame.
            let (upto, interval) = if waiting {
                (
                    through.min(last.saturating_add(GAP_WINDOW)).max(wanted),
                    GLOBAL_WAIT_RETRY_INTERVAL,
                )
            } else {
                (wanted, GAP_RETRY_INTERVAL)
            };
            let waiting_global = global_frame.filter(|_| waiting);
            let mut requested = self.request_frames(
                address,
                wanted..=upto,
                true,
                waiting,
                waiting_global,
                interval,
            );
            if let Some(named) = named_missing.filter(|&named| named > upto) {
                requested += self.request_frames(
                    address,
                    named..=named,
                    true,
                    waiting,
                    waiting_global,
                    interval,
                );
            }
            if requested > 0 {
                // Counted into the inclusion summary; a GLOBAL frame waiting on
                // the gap has a warning of its own.
                crate::inclusion_summary::note_gap(address, next_needed, requested);
            }
            if let Some(waited_secs) = self.gap_lines.due(address, next_needed) {
                let skipped = self.skipped_asks(address, next_needed..=upto, waiting);
                info!(address = %hex::encode(address), missing_from = next_needed, asked_from = wanted, upto,
                    named_missing = named_missing.unwrap_or(0),
                    requested, buffered_ahead = ahead, global_frame = global_frame.unwrap_or(0), waited_secs,
                    held_uncertified = skipped.held_uncertified, parked_anchor = skipped.parked_anchor,
                    parked_execution = skipped.parked_execution,
                    "archive app-shard frame gap awaiting recovery: materialization lacks the shard's next \
                     frame, or a frame above it the GLOBAL chain names (named_missing, 0: none) that tells \
                     which frames below it to take, while frames above it are buffered or a GLOBAL frame \
                     (global_frame, 0: none) waits for it; it asks the shard's members and archives (requested 0: asked within the \
                     retry interval or skipped as counted); held_uncertified frames wait for a certified or \
                     committed frame that links to them; logged once it lasts 30s, then each minute while it \
                     lasts");
            }
        } else if let Some((waited_secs, from)) = self.gap_lines.end(address) {
            info!(address = %hex::encode(address), missing_from = from, cursor = last, waited_secs,
                next_held = !missing,
                "archive app-shard frame gap closed: the shard's next frame is held or materialized \
                 (next_held true), or it is still missing with no frame buffered above it and no GLOBAL \
                 frame waiting for it (next_held false), so nothing needs it yet");
        }
        // Bound the buffer to frames still ahead of us. An outstanding request
        // stays: a GLOBAL frame can need a frame with nothing buffered past it,
        // and advancing the cursor clears it.
        self.held.remove_through(address, last);
        if let Some(m) = self.buffered.get_mut(address) {
            m.retain(|&f, _| f > last);
            if m.is_empty() {
                self.buffered.remove(address);
            }
        }
        if let Some(carried) = self.carried.get_mut(address) {
            carried.retain(|&f, _| f > last);
            if carried.is_empty() {
                self.carried.remove(address);
            }
        }
        self.publish_held(address);
        Ok(reached)
    }

    /// The identity each frame of `address` above `last` must have to be the
    /// one GLOBAL sequences: each certified header in `vouched` names its own
    /// and its parent's (`parent_selector`), and a buffered copy of the
    /// identity named names its parent in turn, down the buffer
    /// ([`walk_carried_chain`], which GLOBAL voters walk too): archives
    /// materialize the frames GLOBAL carries, whatever copy each holds at a
    /// number. A buffered copy of another identity is dropped and asked for
    /// again ([`Self::drop_sibling`]). A frame held without a certificate that
    /// the chain names, or that GLOBAL committed at its number, is taken as
    /// the copy there ([`Self::take_held_named`]). Returns the identities, and
    /// the highest frame whose dropped or missing copy left the frames below
    /// it unnamed.
    ///
    /// Once GLOBAL frames move shards through the headers they executed
    /// (`follow_executed_tip_frame`), a number whose copy was dropped for
    /// another identity is owed under the one named now, unless GLOBAL's
    /// records cannot yet tell which frame that name stands for.
    fn carried_chain(
        &mut self,
        address: &[u8],
        last: u64,
        vouched: &HashMap<u64, quil_types::proto::global::FrameHeader>,
        global_frame: Option<u64>,
    ) -> CarriedChain {
        let headers: ChainHeaders = vouched
            .iter()
            .filter(|(&number, header)| {
                number > last && header.address == address && header.frame_number == number
            })
            .map(|(&number, header)| {
                let parent = <[u8; 32]>::try_from(header.parent_selector.as_slice()).ok();
                (number, (frame_identity(header), parent))
            })
            .collect();
        let g = global_frame.unwrap_or(0);
        let follows = global_frame.is_some_and(|frame| {
            frame > quil_execution::global_intrinsic::handoff::follow_executed_tip_frame()
        });
        let mut carried = HashMap::new();
        let mut broken = None;
        let mut hold = None;
        let committed = self.committed_once();
        self.revisit_cursor_kept(address, g, &committed);
        let at_last = walk_carried_chain(last, &headers, |number, identity, has_header| {
            let mut named = identity;
            let mut copy = self.held_copy(address, number);
            // Dropped on a final verdict below the cursor's sessions, or
            // on a provisional one: kept until a verdict names it.
            let differs = |copy: Option<ChainCopy>, named| {
                copy.is_none_or(|copy| copy.identity != Some(named))
            };
            if differs(copy, named) && self.restore_dropped(address, number, named) {
                copy = self.held_copy(address, number);
            }
            let mut provisional = false;
            let mut unsettled = false;
            if !has_header && differs(copy, named) && !self.holds_named(address, number, named) {
                // The frame above names a parent this archive does not hold
                // here: a session's first frame names its genesis.
                let verdict =
                    Links::verdict(self.classify_link(address, number, named, &committed), g);
                match verdict {
                    Verdict::Opener(sealed) => {
                        self.settle_link(address, number, sealed, verdict, g);
                        named = sealed;
                        if differs(copy, named) && self.restore_dropped(address, number, named) {
                            copy = self.held_copy(address, number);
                        }
                    }
                    Verdict::OpenerFirst => {
                        return Visit {
                            copy,
                            named,
                            down_to: number,
                            stop: true,
                        };
                    }
                    Verdict::Sibling => self.settle_link(address, number, named, verdict, g),
                    Verdict::Pending(cause) => {
                        unsettled = true;
                        if self.holds_any(address, number, copy.is_some()) {
                            if self.link_waits(address, number, named, cause, g) {
                                hold = Some(number);
                                return Visit {
                                    copy,
                                    named,
                                    down_to: number,
                                    stop: true,
                                };
                            }
                            provisional = true;
                        }
                    }
                }
            }
            // The frame GLOBAL committed there, held without a certificate,
            // is the copy at its number: named otherwise, it is kept and
            // the shard waits, as a buffered committed copy is, unless the
            // link above is only provisionally none of a session's.
            if differs(copy, named) && !self.holds_named(address, number, named) {
                let sealed = self
                    .committed_held(address, number, &committed)
                    .and_then(|frame| frame.header.as_ref().and_then(frame_identity));
                match sealed {
                    Some(sealed) if provisional => named = sealed,
                    Some(sealed) if !self.may_drop(address, number, sealed, named) => {
                        hold = Some(number);
                        return Visit {
                            copy,
                            named,
                            down_to: number,
                            stop: true,
                        };
                    }
                    _ => {}
                }
            }
            // A copy held there may be the frame GLOBAL committed: none is
            // dropped or forgotten while the records cannot be read.
            if differs(copy, named)
                && !self.holds_named(address, number, named)
                && self.holds_any(address, number, copy.is_some())
                && self.records_unread(address, number, named, &committed)
            {
                hold = Some(number);
                return Visit {
                    copy,
                    named,
                    down_to: number,
                    stop: true,
                };
            }
            carried.insert(number, named);
            if follows && !unsettled {
                let owed = self.carried.get_mut(address);
                if let Some(owed) = owed.and_then(|owed| owed.get_mut(&number)) {
                    *owed = named;
                }
            }
            if differs(copy, named) {
                // A stored copy is read back whole: kept once dropped.
                let stored = copy.filter(|copy| !copy.buffered).and_then(|_| {
                    self.clock_store
                        .get_shard_clock_frame(address, number, false)
                        .ok()
                });
                if copy.is_some() && !self.drop_sibling(address, number, named, stored, provisional)
                {
                    hold = Some(number);
                    return Visit {
                        copy,
                        named,
                        down_to: number,
                        stop: true,
                    };
                }
                if self.take_held_named(address, number, named) {
                    copy = self.held_copy(address, number);
                } else {
                    if copy.is_none()
                        && (self.body_held(address, number)
                            || self.stored_run_end(address, number).is_some())
                    {
                        // Its stored copy cannot be read: asked for again.
                        self.forget_stored(address, number);
                    }
                    if !provisional {
                        // Another frame held there would keep the named one
                        // from being asked for ([`Self::request_frames`]).
                        self.forget_held(address, number);
                    }
                    // Dropped now or before: asked for until the carried
                    // frame arrives.
                    if self
                        .carried
                        .get(address)
                        .is_some_and(|carried| carried.contains_key(&number))
                    {
                        let requested = self.request_frames(
                            address,
                            number..=number,
                            true,
                            true,
                            global_frame,
                            GLOBAL_WAIT_RETRY_INTERVAL,
                        );
                        crate::inclusion_summary::note_ask(
                            crate::inclusion_summary::Ask::Carried,
                            address,
                            requested,
                        );
                    }
                }
            }
            // A named frame not held names no parent: which frames below it
            // GLOBAL carries is known once it arrives, so they wait, and it
            // is asked for here or by the gap fetch.
            let parent = copy
                .filter(|copy| copy.identity == Some(named))
                .and_then(|copy| copy.parent);
            if !has_header && parent.is_none() {
                broken = broken.max(Some(number));
            }
            Visit {
                copy,
                named,
                down_to: number,
                stop: false,
            }
        });
        if hold.is_none() {
            if let Some(named) = at_last {
                if self.check_cursor_pair(address, last, named, g, &committed) {
                    hold = Some(last);
                }
            }
        }
        self.links.summarize();
        CarriedChain {
            carried,
            broken,
            hold,
        }
    }

    /// Whether the frame of identity `named` is held without a certificate at
    /// `number` of `address`.
    fn holds_named(&self, address: &[u8], number: u64, named: [u8; 32]) -> bool {
        self.held
            .get(address)
            .and_then(|held| held.get(&(number, named)))
            .is_some()
    }

    /// Buffer the frame of `address` held without a certificate at `number`
    /// under the identity `named`, which the chain GLOBAL carries names
    /// there: that authenticates it as a certified child would. Left held,
    /// every ask skipped it as held, and the frames above it waited for good.
    fn take_held_named(&mut self, address: &[u8], number: u64, named: [u8; 32]) -> bool {
        let Some(frame) = self.held.remove(address, &(number, named)) else {
            return false;
        };
        if let Some(carried) = self
            .carried
            .get_mut(address)
            .and_then(|carried| carried.get_mut(&number))
        {
            *carried = named;
        }
        self.buffer_authenticated(address, vec![(number, frame)]);
        info!(address = %hex::encode(address), frame = number, identity = %hex::encode(&named[..4]),
            "archive takes a shard frame held without a certificate of its own: the chain GLOBAL carries \
             names it there, or GLOBAL committed it (a sealed session's last frame)");
        true
    }

    /// Forget the frames held without a certificate at `number` of `address`,
    /// none of them the one the chain GLOBAL carries names there.
    fn forget_held(&mut self, address: &[u8], number: u64) {
        self.held.remove_at(address, number);
    }

    /// The copy of frame `number` of `address` this archive would apply
    /// there: the one in the buffer, else the one stored above the cursor
    /// (evicted by the buffer bound, [`Self::stored`] and
    /// [`Self::stored_runs`]), read by its stored header. A stored copy
    /// names its parent as a buffered one does: a walk stopped there left
    /// the frames below unchecked against the chain GLOBAL carries.
    fn held_copy(&self, address: &[u8], number: u64) -> Option<ChainCopy> {
        let chain_copy = |header: &quil_types::proto::global::FrameHeader, buffered| ChainCopy {
            identity: frame_identity(header),
            parent: <[u8; 32]>::try_from(header.parent_selector.as_slice()).ok(),
            buffered,
        };
        if let Some(header) = self
            .buffered
            .get(address)
            .and_then(|m| m.get(&number))
            .and_then(|frame| frame.header.as_ref())
        {
            return Some(chain_copy(header, true));
        }
        let stored = self
            .stored
            .get(address)
            .is_some_and(|stored| stored.contains_key(&number))
            || self.stored_run_end(address, number).is_some();
        if !stored {
            return None;
        }
        self.clock_store
            .get_shard_clock_frame_header(address, number)
            .ok()
            .map(|header| chain_copy(&header, false))
    }

    /// Whether any copy of frame `number` of `address` is held: buffered
    /// (`buffered`), stored, or held without a certificate. A stored copy's
    /// identity is not remembered, only its body's digest.
    fn holds_any(&self, address: &[u8], number: u64, buffered: bool) -> bool {
        buffered
            || self.body_held(address, number)
            || self.stored_run_end(address, number).is_some()
            || self.is_held(address, number)
    }

    /// Drop the held copy of frame `number` of `address`, another frame than
    /// the one with `identity` that GLOBAL sequences there, and refuse such
    /// copies until the cursor passes it ([`Self::refuses_sibling`]).
    ///
    /// The copy, buffered or read back as `frame`, is kept in memory
    /// ([`Links::keep_dropped`]); `pinned`: on a provisional verdict, kept
    /// until a final one. Returns false, dropping nothing, for a copy
    /// GLOBAL committed at that number ([`Self::may_drop`]).
    fn drop_sibling(
        &mut self,
        address: &[u8],
        number: u64,
        identity: [u8; 32],
        frame: Option<AppShardFrame>,
        pinned: bool,
    ) -> bool {
        let frame = frame.or_else(|| {
            self.buffered
                .get(address)
                .and_then(|m| m.get(&number))
                .cloned()
        });
        let copy = frame
            .as_ref()
            .and_then(|frame| frame.header.as_ref())
            .and_then(frame_identity);
        if let Some(copy) = copy {
            if !self.may_drop(address, number, copy, identity) {
                return false;
            }
        }
        if let (Some(copy), Some(frame)) = (copy, frame) {
            self.links
                .keep_dropped(address, number, copy, frame, pinned);
        }
        if let Some(buffered) = self.buffered.get_mut(address) {
            buffered.remove(&number);
        }
        self.held_bodies.unbuffer_copy(address, number);
        self.forget_stored(address, number);
        self.carried
            .entry(address.to_vec())
            .or_default()
            .insert(number, identity);
        warn!(address = %hex::encode(address), frame = number, carried = %hex::encode(identity),
            "archive holds another frame of a shard than the one the GLOBAL chain carries at that number; it \
             drops its copy and asks for the carried frame");
        true
    }

    /// Whether `frame` is another frame than the one GLOBAL sequences at its
    /// number, found so when this archive's copy was dropped
    /// ([`Self::carried`]).
    fn refuses_sibling(&self, frame: &AppShardFrame) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        self.carried
            .get(&header.address)
            .and_then(|carried| carried.get(&header.frame_number))
            .is_some_and(|&identity| frame_identity(header) != Some(identity))
    }

    /// Ask for the frames of `address` that a GLOBAL frame after the executing
    /// one rewards, through `through` and at most [`PREFETCH_DEPTH`] above the
    /// cursor, behind every request a waiting GLOBAL frame makes. They wait in
    /// the buffer, unmaterialized, for the GLOBAL frame that sequences them.
    /// Only for a shard this archive already holds frames of: the stored GLOBAL
    /// frames this reads ahead in are not verified against executed state yet,
    /// and a header naming any other address may be forged. Returns how many
    /// frames were asked for.
    pub fn prefetch_through(
        &mut self,
        address: &[u8],
        through: u64,
    ) -> quil_types::error::Result<usize> {
        let last = self.materialized_height(address)?;
        let upto = through.min(last.saturating_add(PREFETCH_DEPTH));
        if last == 0 || upto <= last {
            return Ok(0);
        }
        let requested = self.request_frames(
            address,
            last + 1..=upto,
            false,
            false,
            None,
            GAP_RETRY_INTERVAL,
        );
        crate::inclusion_summary::note_ask(
            crate::inclusion_summary::Ask::Prefetch,
            address,
            requested,
        );
        Ok(requested)
    }

    /// Whether this archive holds every frame of `address` that
    /// materializing it through `through` needs: each frame above its cursor
    /// buffered, stored with its digest remembered ([`Self::stored`]: frames
    /// the buffer bound evicted), in a stored run ([`Self::stored_runs`]:
    /// frames past the remembered digests), or held as the frame GLOBAL
    /// committed at that height (a sealed session's last frame); `through`
    /// itself may instead be
    /// provably empty (`empty`: its certified header's `requests_root` is all
    /// zero), which [`Self::empty_frame_from_header`] rebuilds from that
    /// header. The first frame it lacks is asked for, with those above it to
    /// the prefetch depth, for a shard it already holds frames of: a header
    /// naming any other address may be forged (a bundle carrying several
    /// shards' headers rides without verification). What is held is
    /// published for proposals ([`Self::held_bodies`]), and `through` read
    /// back where it is held inside a folded run, so the next check of its
    /// header follows its chain ([`Self::enter_folded_run_at`]).
    ///
    /// Buffered frames alone, a shard whose head ran more than the buffer
    /// bound past its cursor could never be held through a header GLOBAL can
    /// still carry, and its headers were held back for good; remembered
    /// digests alone, so was one whose head ran more than
    /// [`MAX_STORED_BODIES_PER_SHARD`] past it.
    ///
    /// A GLOBAL prover proposes a shard's certified header only while this
    /// holds. Execution on every archive waits for the body of each frame a
    /// GLOBAL frame sequences, so a header whose body its committee never
    /// released halted GLOBAL for everyone. Held back, it rides a later
    /// GLOBAL frame within its anchor window once the body arrives.
    pub fn holds_bodies_through(
        &mut self,
        address: &[u8],
        through: u64,
        empty: bool,
    ) -> quil_types::error::Result<bool> {
        let last = self.materialized_height(address)?;
        let held = self.held_through_committed(address, last);
        self.publish_run(address, last, held);
        self.enter_folded_run_at(address, through);
        if through <= held || (empty && through == held + 1) {
            if let Some((waited_secs, from)) = self.held_back_lines.end(address) {
                info!(address = %hex::encode(address), missing_from = from, cursor = last, through,
                    waited_secs,
                    "archive holds every application frame body below a shard header it held back from \
                     GLOBAL proposals; the header can be proposed again");
            }
            return Ok(true);
        }
        let number = held + 1;
        let known = last > 0
            || self.buffered.contains_key(address)
            || self.stored.contains_key(address)
            || self.stored_runs.contains_key(address);
        if known || self.held.holds_any_of(address) {
            // A stored run above counts as held: its frames are admitted
            // again only once GLOBAL sequences them.
            let upto = through.min(number.saturating_add(PREFETCH_DEPTH));
            let upto = self
                .stored_runs
                .get(address)
                .and_then(|runs| runs.range(number..).next())
                .map_or(upto, |(&first, _)| upto.min(first.saturating_sub(1)));
            let requested = self.request_frames(
                address,
                number..=upto,
                false,
                false,
                None,
                GAP_RETRY_INTERVAL,
            );
            crate::inclusion_summary::note_ask(
                crate::inclusion_summary::Ask::HeldBack,
                address,
                requested,
            );
            if let Some(waited_secs) = self.held_back_lines.due(address, number) {
                let skipped = self.skipped_asks(address, number..=upto, false);
                info!(address = %hex::encode(address), missing_from = number, cursor = last, through,
                    upto, requested, waited_secs, held_uncertified = skipped.held_uncertified,
                    parked_anchor = skipped.parked_anchor, parked_execution = skipped.parked_execution,
                    "archive holds a shard header back from GLOBAL proposals: it lacks application frame \
                     bodies from missing_from, which it asks the shard's members and archives for \
                     (requested 0: asked within the last 30s or skipped as counted); held_uncertified \
                     frames wait for a certified or committed frame that links to them; logged once it \
                     lasts 30s, then each minute while it lasts");
            }
        }
        Ok(false)
    }

    /// Why frames of `frames` of `address` would not be asked for, for wait
    /// lines ([`SkippedAsks`]); `global_waits` as in [`Self::request_frames`].
    fn skipped_asks(
        &self,
        address: &[u8],
        frames: RangeInclusive<u64>,
        global_waits: bool,
    ) -> SkippedAsks {
        let committed = self.committed_once();
        let parked = |waiting: Option<&BTreeMap<u64, (u64, Instant)>>| {
            waiting.map_or(0, |waiting| waiting.range(frames.clone()).count())
        };
        SkippedAsks {
            held_uncertified: frames
                .clone()
                .filter(|&number| {
                    self.held_suffices(address, number, *frames.end(), global_waits, &committed)
                })
                .count(),
            parked_anchor: parked(self.awaiting_anchor.get(address)),
            parked_execution: parked(self.awaiting_execution.get(address)),
        }
    }

    /// Ask at once for the frames of `address` that materializing it through
    /// `through` needs and this archive lacks, for a shard header a GLOBAL
    /// proposal carries that GLOBAL execution would vouch for (the caller
    /// checks it) and whose bodies this voter lacks: on the gap queue, again every [`GLOBAL_WAIT_RETRY_INTERVAL`], up
    /// to [`GAP_WINDOW`] frames, for any shard, as a finalized GLOBAL frame
    /// asks. The vote waits for them within the adapter's 20 s patience; the
    /// retry pass ([`Self::look_into_wanted`]) runs every 30 s and asks only
    /// for shards this archive holds frames of, so a voter missing a new or
    /// stopped shard's frames declined its header for good. Publishing the
    /// shard makes the ingest take its frames ([`TrackedShards::tracks`]).
    /// A header whose frame is held inside a folded run is read back, so the
    /// next check follows its chain ([`Self::enter_folded_run_at`]).
    /// Returns how many frames were asked for.
    pub fn ask_for_vote(
        &mut self,
        address: &[u8],
        through: u64,
        empty: bool,
    ) -> quil_types::error::Result<usize> {
        let last = self.materialized_height(address)?;
        let held = self.held_through_committed(address, last);
        self.publish_run(address, last, held);
        self.enter_folded_run_at(address, through);
        if through <= held || (empty && through == held + 1) {
            return Ok(0);
        }
        let number = held + 1;
        let upto = through.min(number.saturating_add(GAP_WINDOW - 1));
        // A stored run above counts as held, as in `holds_bodies_through`.
        let upto = self
            .stored_runs
            .get(address)
            .and_then(|runs| runs.range(number..).next())
            .map_or(upto, |(&first, _)| upto.min(first.saturating_sub(1)));
        let requested = self.request_frames(
            address,
            number..=upto,
            true,
            false,
            None,
            GLOBAL_WAIT_RETRY_INTERVAL,
        );
        crate::inclusion_summary::note_ask(crate::inclusion_summary::Ask::Vote, address, requested);
        Ok(requested)
    }

    /// Whether the copy held without a certificate at `number` of `address`
    /// keeps that frame from being asked for, in a range of asks ending at
    /// `last`. A frame above makes an honest copy final, so that one is asked
    /// for instead. But such a copy needs no signature, so any endpoint asked
    /// and any peer that gossips can make one up, and it kept the shard's own
    /// frame from ever being asked for. The frame is asked for all the same:
    /// - at `last`, since no ask above it can settle the copy;
    /// - while a GLOBAL frame waits for it (`global_waits`);
    /// - when the frame above is buffered, or held as the one GLOBAL
    ///   committed: the copy is still held, so that frame does not link to it.
    ///
    /// The copy GLOBAL committed always suffices.
    fn held_suffices(
        &self,
        address: &[u8],
        number: u64,
        last: u64,
        global_waits: bool,
        committed: &CommittedOnce,
    ) -> bool {
        if !self.is_held(address, number) {
            return false;
        }
        let above = number.saturating_add(1);
        let doubted = global_waits
            || number == last
            || self
                .buffered
                .get(address)
                .is_some_and(|buffered| buffered.contains_key(&above))
            || self.committed_key(address, above, committed).is_some();
        !doubted || self.committed_key(address, number, committed).is_some()
    }

    /// Ask for each frame of `frames` neither buffered nor held by a copy that
    /// suffices ([`Self::held_suffices`]), unless it was asked for within
    /// `interval` (at this priority or above). `urgent` asks
    /// on `gap_requests`, otherwise on `prefetch_requests`. A full queue
    /// leaves the rest for the next pass.
    /// `global_waits`: a GLOBAL frame waits for these frames, so one parked
    /// until execution reaches its anchor is asked for at once.
    /// `waiting_global`: the GLOBAL frame that waits for these frames, when
    /// one does and it is known.
    fn request_frames(
        &mut self,
        address: &[u8],
        frames: RangeInclusive<u64>,
        urgent: bool,
        global_waits: bool,
        waiting_global: Option<u64>,
        interval: Duration,
    ) -> usize {
        let sender = if urgent {
            self.gap_requests.clone()
        } else {
            self.prefetch_requests.clone()
        };
        let Some(sender) = sender else { return 0 };
        let mut sent = 0;
        let mut stored: HashMap<u64, bool> = HashMap::new();
        let mut executed: Option<Option<u64>> = None;
        let mut unparked = false;
        let committed = self.committed_once();
        let last = *frames.end();
        for number in frames {
            if self.body_held(address, number)
                || self.held_suffices(address, number, last, global_waits, &committed)
            {
                continue;
            }
            if let Some((anchor, since)) = self
                .awaiting_anchor
                .get(address)
                .and_then(|waiting| waiting.get(&number))
                .copied()
            {
                // A GLOBAL frame carries only frames anchored before it, so
                // the parked copy is not the one a GLOBAL frame at or below
                // its anchor waits for; and no copy holds the others back
                // past its time.
                let not_needed = waiting_global.is_some_and(|global| anchor >= global)
                    || since.elapsed() >= AWAIT_ANCHOR_TTL;
                let clock = &self.clock_store;
                if !not_needed
                    && !*stored
                        .entry(anchor)
                        .or_insert_with(|| clock.get_global_clock_frame_header(anchor).is_ok())
                {
                    continue;
                }
                // The anchor arrived, so the frame can validate now, or
                // another copy is needed: ask at once.
                if let Some(waiting) = self.awaiting_anchor.get_mut(address) {
                    waiting.remove(&number);
                    if waiting.is_empty() {
                        self.awaiting_anchor.remove(address);
                    }
                }
                unparked = true;
                if let Some(requested) = self.requested.get_mut(address) {
                    requested.remove(&number);
                }
            }
            if let Some((anchor, since)) = self
                .awaiting_execution
                .get(address)
                .and_then(|waiting| waiting.get(&number))
                .copied()
            {
                // A GLOBAL frame waiting for this one sequences only a frame
                // anchored at or below the executed frame, so the parked copy
                // is not it: ask at once. A gap alone does not (unsequenced
                // ingest asks for the first missing frame urgently too).
                // Unreadable, the cursor holds nothing back: verification then
                // refuses as before.
                let reached = global_waits
                    || executed
                        .get_or_insert_with(|| self.executed_global_frame())
                        .is_none_or(|executed| executed >= anchor);
                if !reached && since.elapsed() < AWAIT_EXECUTION_TTL {
                    continue;
                }
                // Execution reached the anchor: verify the frame again, so ask at once.
                if let Some(waiting) = self.awaiting_execution.get_mut(address) {
                    waiting.remove(&number);
                    if waiting.is_empty() {
                        self.awaiting_execution.remove(address);
                    }
                }
                if let Some(requested) = self.requested.get_mut(address) {
                    requested.remove(&number);
                }
            }
            let due = self
                .requested
                .get(address)
                .and_then(|requested| requested.get(&number))
                .is_none_or(|&(at, was_urgent)| {
                    (urgent && !was_urgent) || at.elapsed() >= interval
                });
            if !due {
                continue;
            }
            if sender.try_send((address.to_vec(), number)).is_err() {
                break;
            }
            self.requested
                .entry(address.to_vec())
                .or_default()
                .insert(number, (Instant::now(), urgent));
            sent += 1;
        }
        if let Some(Some(executed)) = executed {
            self.execution_deferrals.executed(executed);
        }
        if unparked {
            self.forget_unawaited_anchors();
        }
        sent
    }

    /// The frame held without a certificate at `number` of `address` under
    /// the digest GLOBAL committed there: a sealed session's last frame,
    /// final through the seal. Its successor's first frame names the
    /// session's genesis, not this frame, so no certified frame ever links to
    /// it, and the GLOBAL frame sequencing the successor waited on it forever
    /// (…091f80, frame 4693, GLOBAL frame 935144, 2026-10-25). Committed state
    /// is the same on every archive, so every archive takes the same frame.
    fn committed_held(
        &self,
        address: &[u8],
        number: u64,
        committed: &CommittedOnce,
    ) -> Option<AppShardFrame> {
        let key = self.committed_key(address, number, committed)?;
        self.held
            .get(address)
            .and_then(|held| held.get(&key))
            .cloned()
    }

    /// The key [`Self::committed_held`]'s frame is held under.
    fn committed_key(
        &self,
        address: &[u8],
        number: u64,
        committed: &CommittedOnce,
    ) -> Option<(u64, [u8; 32])> {
        if !self.is_held(address, number) {
            return None;
        }
        // The head's lookup finds the frames of its own sessions; a frame
        // sealed below a later session's base, the session based there.
        let digest = committed
            .read(|view| crate::app_handoff::committed_or_sealed_digest_in(view, address, number))?
            .ok()
            .flatten()?;
        let key = (number, digest);
        self.held
            .get(address)
            .and_then(|held| held.get(&key))
            .map(|_| key)
    }

    /// Buffer the frames of `address` held without a certificate, from `next`
    /// up, that a frame GLOBAL committed above them links down to
    /// ([`Self::committed_held`]); returns how many. Committed state
    /// authenticates that frame as a certified child would, and so each held
    /// parent it links down to. A sealed session's last frame often has no
    /// certificate of its own, nor its parent, final only through it. No certified frame follows them, so
    /// the parent stayed held, every ask skipped it as held, and every
    /// header above it was held back after archives restarted across the
    /// seal (devnet, 2026-11-22).
    fn buffer_held_below_committed(
        &mut self,
        address: &[u8],
        next: u64,
        committed: &CommittedOnce,
    ) -> usize {
        let mut numbers = self.held.numbers(address);
        numbers.retain(|&number| number > next && self.is_held(address, number - 1));
        let mut taken = 0;
        for number in numbers.into_iter().rev() {
            let Some(frame) = self.committed_held(address, number, committed) else {
                continue;
            };
            let Some(header) = frame.header else {
                continue;
            };
            let cursor = self.last_materialized.get(address).copied().unwrap_or(0);
            let authenticated: Vec<_> = self
                .take_held_ancestors(address, header)
                .into_iter()
                .filter(|(below, _)| *below > cursor)
                .collect();
            let Some(&(lowest, _)) = authenticated.last() else {
                continue;
            };
            let frames = authenticated.len();
            self.buffer_authenticated(address, authenticated);
            info!(address = %hex::encode(address), committed_frame = number, lowest, frames, cursor,
                "archive takes frames held without a certificate of their own below the frame GLOBAL \
                 committed (a sealed session's last frame), which links down to them; headers above \
                 them can be proposed again");
            taken += frames;
        }
        taken
    }

    /// Whether a frame `number` of `address` is held without a certificate.
    fn is_held(&self, address: &[u8], number: u64) -> bool {
        self.held.at(address, number).next().is_some()
    }

    /// Whether a copy of frame `number` of `address` admitted just now
    /// recovered it: at or below the cursor, or held for proposals
    /// ([`Self::holds_body`]), and not only waiting for a descendant.
    fn recovered(&self, address: &[u8], number: u64) -> bool {
        self.last_materialized
            .get(address)
            .is_some_and(|&cursor| number <= cursor)
            || self.holds_body(address, number, &self.committed_once())
    }

    /// The frame `number` of `address`, rebuilt from the certified header the
    /// executing GLOBAL frame carries, when no endpoint has served its body for
    /// [`EMPTY_FRAME_BODY_GRACE`] and the header proves the frame carried no
    /// requests (an all-zero `requests_root`, which the frame's output binds),
    /// with whether it is whole.
    ///
    /// Materializing a frame reads only its requests and header fields, so
    /// such a frame leaves exactly the state its body would, on every archive,
    /// whether or not it holds the body. The header carries the committee's
    /// storage attestation ([`crate::app_handoff::frame_from_carried_header`]):
    /// rebuilt with it, the frame is its body, and once it passes full
    /// validation it is stored for serving. Rebuilt without it (the header
    /// holds none, or it does not verify), the frame is executed on its
    /// certificate and output and not served: its body is owed and asked for
    /// until it arrives ([`Self::store_owed_body`]). A frame that carried
    /// requests cannot be rebuilt and keeps waiting for its body.
    ///
    /// GLOBAL 903,302 rewarded frame 2063 of a shard whose body no member or
    /// archive served, and every archive's execution stopped there
    /// (2026-10-19); decided 2026-10-19.
    fn empty_frame_from_header(
        &mut self,
        address: &[u8],
        number: u64,
        vouched: &HashMap<u64, quil_types::proto::global::FrameHeader>,
    ) -> Option<(AppShardFrame, bool)> {
        let header = vouched
            .get(&number)
            .filter(|header| header.address == address && header.frame_number == number)?;
        if !requests_root_is_empty(&header.requests_root) {
            return None;
        }
        let since = match self.missing_since.get(address) {
            Some(&(frame, since, _)) if frame == number => since,
            _ => {
                self.missing_since
                    .insert(address.to_vec(), (number, Instant::now(), false));
                return None;
            }
        };
        if since.elapsed() < self.empty_body_grace {
            return None;
        }
        let (frame, missing) = crate::app_handoff::frame_from_carried_header(header);
        let whole = match missing {
            Some(reason) => Err(reason),
            None => self.authenticate_body(&frame),
        };
        let reason = match whole {
            Ok(()) => {
                info!(frame = number, address = %hex::encode(address), waited_secs = since.elapsed().as_secs(),
                    attested = frame.storage_attestation.is_some(),
                    "archive materialized an empty shard frame from the certified header GLOBAL carried, with its \
                     committee's storage attestation: no endpoint served its body, and this archive serves the \
                     rebuilt one");
                return Some((frame, true));
            }
            Err(reason) => reason,
        };
        let frame = AppShardFrame {
            storage_attestation: None,
            ..frame
        };
        if let Err(refused) = self.authenticate_header(&frame) {
            if let Some(entry) = self.missing_since.get_mut(address).filter(|entry| !entry.2) {
                entry.2 = true;
                warn!(frame = number, address = %hex::encode(address), reason = %refused,
                    "archive cannot materialize an empty shard frame from its header: the header does not authenticate");
            }
            return None;
        }
        warn!(frame = number, address = %hex::encode(address), waited_secs = since.elapsed().as_secs(), %reason,
            "archive materialized an empty shard frame from its certified header without its storage attestation: \
             no endpoint served its body, which this archive asks for to serve");
        Some((frame, false))
    }

    /// Full validation of a frame rebuilt with its storage attestation:
    /// certificate, deterministic output and possession.
    fn authenticate_body(&self, frame: &AppShardFrame) -> Result<(), String> {
        #[cfg(test)]
        if self.skip_header_authentication {
            return Ok(());
        }
        match self.validator.validate(frame) {
            Ok(true) => Ok(()),
            Ok(false) => Err("certificate refused".into()),
            Err(error) => Err(format!("full validation failed: {error}")),
        }
    }

    /// Certificate and deterministic output (which binds `requests_root`),
    /// without the storage attestation the body would carry.
    fn authenticate_header(&self, frame: &AppShardFrame) -> Result<(), String> {
        #[cfg(test)]
        if self.skip_header_authentication {
            return Ok(());
        }
        match self.validator.validate_certified_without_storage(frame) {
            Ok(true) => Ok(()),
            Ok(false) => Err("certificate refused".into()),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// The checks a received app-shard frame passes before [`ArchiveAppShardIngest`]
/// admits it, apart from the ingest, so they can run without holding it.
#[derive(Clone)]
pub struct ArchiveFrameVerifier {
    /// What the ingest holds per shard, whose cursors tell a frame above the
    /// cursor ([`Self::stored_above_cursor`]).
    held_bodies: HeldBodies,
    /// The shards whose gossiped frames the ingest takes ([`ingest_gossiped`]).
    tracked: TrackedShards,
    validator: Arc<BlsAppFrameValidator>,
    execution_manager: Arc<quil_execution::ExecutionEngineManager>,
    inclusion_prover: Arc<dyn InclusionProver>,
    has_forest: bool,
    clock_store: Arc<dyn quil_types::store::ClockStore>,
    /// GLOBAL state frames verify against, whose executed frame tells a frame
    /// that waits for execution from one that is refused.
    hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
    /// [`ArchiveAppShardIngest::with_fee_fence_offers`].
    fee_fence_offers: Option<FeeFenceOffers>,
}

/// How many offered frames [`FeeFenceOffers`] remembers.
const FEE_FENCE_OFFERS_KEPT: usize = 64;

/// Where an archive offers GLOBAL the header of a certified frame it
/// refuses for its fee vote: its session's fence evidence
/// (`quil_execution::global_intrinsic::handoff::fee_fence`), once per frame.
/// Every archive refuses such a frame's body, and GLOBAL leaders hold its
/// descendants back for that body, so a header no member submitted (its
/// members withheld it, or refused the frame) halted the shard's GLOBAL
/// inclusion for every member, with no bound (devnet r6, 2026-11-12). The
/// archives hold the header from ingest. Whether one offers it decides
/// only that GLOBAL sees it: GLOBAL fences from a frame that carries it,
/// which every archive validates and executes alike.
#[derive(Clone)]
pub struct FeeFenceOffers {
    offer: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    offered: Arc<std::sync::Mutex<std::collections::VecDeque<OfferedFrame>>>,
}

/// A frame [`FeeFenceOffers`] offered: its shard, number and output digest.
type OfferedFrame = (Vec<u8>, u64, [u8; 32]);

impl FeeFenceOffers {
    /// Offers that hand each header's canonical bytes to `offer`.
    pub fn new(offer: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> Self {
        Self {
            offer,
            offered: Default::default(),
        }
    }

    /// The key [`Self::offer_once`] remembers `frame` by.
    fn key(frame: &AppShardFrame) -> Option<OfferedFrame> {
        let header = frame.header.as_ref()?;
        let digest = quil_crypto::poseidon::hash_bytes_to_32(&header.output).ok()?;
        Some((header.address.clone(), header.frame_number, digest))
    }

    /// Whether `frame`'s header was offered.
    fn offered(&self, frame: &AppShardFrame) -> bool {
        Self::key(frame).is_some_and(|key| {
            self.offered
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&key)
        })
    }

    /// Offer `frame`'s header unless it was offered already. True when
    /// offered now.
    fn offer_once(&self, frame: &AppShardFrame) -> bool {
        let Some(key) = Self::key(frame) else {
            return false;
        };
        {
            let mut offered = self.offered.lock().unwrap_or_else(|e| e.into_inner());
            if offered.contains(&key) {
                return false;
            }
            offered.push_back(key);
            if offered.len() > FEE_FENCE_OFFERS_KEPT {
                offered.pop_front();
            }
        }
        match crate::app_handoff::canonical_header(frame) {
            Ok(bytes) => {
                (self.offer)(bytes);
                true
            }
            Err(_) => false,
        }
    }
}

/// What [`ArchiveFrameVerifier::check`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameCheck {
    /// It may be admitted; `certified` says whether it carries its own
    /// certificate.
    Admit { certified: bool },
    /// GLOBAL state executed through `executed` holds no session for its
    /// generation, and it is anchored past it, at `anchor`: it waits for
    /// execution to reach the anchor
    /// ([`ArchiveAppShardIngest::await_execution`]).
    AwaitExecution { anchor: u64, executed: u64 },
    /// Refused (logged).
    Refused,
}

impl ArchiveFrameVerifier {
    /// Whether the message loop queues gossiped `data` for [`ingest_gossiped`]:
    /// its header's address, decoded alone, names a shard this archive tracks
    /// as last read ([`TrackedShards`]). Never waits: while the shards are read, or
    /// before they were first read, a frame is queued, and checked again
    /// there. A frame not queued is counted and summarized, and asked for when
    /// a GLOBAL frame needs it, like a frame the full queue dropped.
    pub fn may_queue(&self, data: &[u8]) -> bool {
        // The frame bound runs after this, so the header's other fields are
        // skipped: an entry of a repeated one takes heap however few bytes
        // encode it.
        #[derive(Clone, PartialEq, prost::Message)]
        struct HeaderOnly {
            #[prost(message, optional, tag = "1")]
            header: Option<AddressOnly>,
        }
        /// `FrameHeader.address`.
        #[derive(Clone, PartialEq, prost::Message)]
        struct AddressOnly {
            #[prost(bytes = "vec", tag = "1")]
            address: Vec<u8>,
        }
        let queued = match <HeaderOnly as prost::Message>::decode(data) {
            Ok(HeaderOnly {
                header: Some(header),
            }) if !header.address.is_empty() => {
                self.tracked.tracks_now(&header.address, &self.held_bodies)
            }
            _ => false,
        };
        if !queued {
            self.tracked.ignore(data.len());
        }
        queued
    }

    /// Frame `number` of `address` as this archive's store holds it, when it
    /// is above the shard's cursor as the ingest last published it
    /// ([`HeldBodies`]); unverified, like a frame any endpoint serves. Bodies
    /// stored above the cursor are remembered in memory only, so after a
    /// restart an archive whose shards ran far ahead of their cursors admits
    /// them again from here before it asks the network.
    pub fn stored_above_cursor(&self, address: &[u8], number: u64) -> Option<AppShardFrame> {
        let cursor = self.held_bodies.cursor(address)?;
        if number <= cursor {
            return None;
        }
        self.clock_store
            .get_shard_clock_frame(address, number, false)
            .ok()
            .filter(|frame| {
                frame.header.as_ref().is_some_and(|header| {
                    header.address == address && header.frame_number == number
                })
            })
    }

    /// The GLOBAL frame `frame` is anchored to, when this archive has not
    /// stored it. Validation derives the frame's output from that GLOBAL
    /// frame, so it cannot pass before the GLOBAL frame is stored.
    pub fn missing_anchor(&self, frame: &AppShardFrame) -> Option<u64> {
        let anchor = frame.header.as_ref()?.global_frame_number;
        (anchor > 0
            && self
                .clock_store
                .get_global_clock_frame_header(anchor)
                .is_err())
        .then_some(anchor)
    }

    /// `Some(certified)` when `frame` may be admitted, `certified` saying
    /// whether it carries its own certificate; `None` when refused or when it
    /// waits for execution ([`Self::check`]).
    pub fn verify(&self, frame: &AppShardFrame) -> Option<bool> {
        match self.check(frame) {
            FrameCheck::Admit { certified } => Some(certified),
            FrameCheck::AwaitExecution { .. } | FrameCheck::Refused => None,
        }
    }

    /// Offer GLOBAL a refused certified `frame`'s header when it is fee vote
    /// fence evidence ([`FeeFenceOffers`]), once.
    fn offer_fee_fence(&self, frame: &AppShardFrame) {
        let Some(offers) = self.fee_fence_offers.as_ref() else {
            return;
        };
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        if !quil_execution::fee_vote::fee_vote_out_of_bounds_at(
            header.global_frame_number,
            header.fee_multiplier_vote,
        ) || offers.offered(frame)
            || !self.fee_fence_may_apply(header)
            || !matches!(self.validator.validate_fee_fence_evidence(frame), Ok(true))
        {
            return;
        }
        if offers.offer_once(frame) {
            info!(
                frame = header.frame_number,
                address = %hex::encode(&header.address),
                anchor = header.global_frame_number,
                fee_vote = header.fee_multiplier_vote,
                "archive ingest: offered GLOBAL a refused certified frame voting out of bounds \
                 as its session's fence; GLOBAL fences the session at its executed tip unless \
                 it executed a descendant first"
            );
        }
    }

    /// Whether GLOBAL, by the committed state this archive holds, may still
    /// fence the session whose certificate `header` claims, unverified
    /// (`quil_execution::global_intrinsic::handoff::fee_fence::open_to_fence`).
    /// Not when that session is no longer its shard's head (fenced or
    /// ended) or is closing for a split or merge, or the frame is at or below
    /// its executed tip: offered, such a header cost a certificate
    /// verification here and one publish per archive, to be refused by
    /// GLOBAL. A claim past the head this archive holds, on a
    /// shard with no session here, none readable, or state it cannot read,
    /// does not tell: the session may be one GLOBAL has not executed here.
    fn fee_fence_may_apply(&self, header: &quil_types::proto::global::FrameHeader) -> bool {
        use quil_execution::global_intrinsic::handoff::{self, fee_fence, CommittedView};
        let Ok(view) = CommittedView::capture(&self.hypergraph) else {
            return true;
        };
        let claimed = header
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|sig| crate::execution_deferral::claimed_generation(&sig.signature));
        let held = handoff::head(&view, &header.address)
            .ok()
            .flatten()
            .map(|head| head.generation);
        let (Some(claimed), Some(held)) = (claimed, held) else {
            return true;
        };
        if claimed > held {
            return true;
        }
        claimed == held
            && match fee_fence::open_to_fence(&view, &header.address, header.frame_number) {
                Ok(_) => true,
                Err(error) => !matches!(error, quil_types::error::QuilError::InvalidArgument(_)),
            }
    }

    /// Whether `frame` may be admitted, waits for GLOBAL execution to reach
    /// its anchor, or is refused (logged).
    pub fn check(&self, frame: &AppShardFrame) -> FrameCheck {
        let Some(header) = frame
            .header
            .as_ref()
            .filter(|header| !header.address.is_empty())
        else {
            return FrameCheck::Refused;
        };
        let (address, frame_number) = (&header.address, header.frame_number);
        // 1. Quorum BLS cert + VDF against the shard committee. A frame with
        // no certificate of its own is one a certified descendant finalized
        // (see `admit`): it gets every check but the quorum here, and is only
        // ever materialized once a certified frame links to it.
        let certified = has_certificate(frame);
        // `certified` means only that a signature is present; nothing here has
        // verified it. A line for each shard's signed frames and one for all
        // the unsigned ones keeps an unsigned frame from hiding a signed one's
        // refusal. A forged signature still can: such a frame takes the line of
        // the shard it names, and while they keep coming a genuine refusal
        // there may only be counted in that line, and shown at debug.
        let claimed = if certified { &address[..] } else { &[] };
        let due = |reason| crate::bounded_warn::due(reason, claimed, &[]);
        let validated = if certified {
            self.validator.validate(frame)
        } else {
            self.validator.validate_proposal(frame)
        };
        match validated {
            Ok(true) => {}
            Ok(false) => {
                warn_due!(
                    due("archive ingest: shard frame REJECTED"),
                    frame = frame_number,
                    address = %hex::encode(address),
                    "archive ingest: shard frame REJECTED — quorum cert / signature validation returned false"
                );
                return FrameCheck::Refused;
            }
            Err(e) => {
                let anchor = header.global_frame_number;
                let executed = self
                    .hypergraph
                    .read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
                    .ok()
                    .filter(|&executed| {
                        crate::execution_deferral::awaits_execution(&e, anchor, executed)
                    })
                    // Only the shard's next generation can be authorized by
                    // GLOBAL frames not yet executed; any other is refused, so a
                    // header naming an arbitrary generation is not parked.
                    .filter(|_| {
                        let claimed = header.public_key_signature_bls48581.as_ref().and_then(|s| {
                            crate::execution_deferral::claimed_generation(&s.signature)
                        });
                        claimed.is_some()
                            && claimed
                                == crate::execution_deferral::next_generation(
                                    &self.hypergraph,
                                    address,
                                )
                    });
                if let Some(executed) = executed {
                    debug!(frame = frame_number, address = %hex::encode(address), anchor, executed, error = %e,
                        "archive ingest: shard frame waits for GLOBAL execution to reach its anchor");
                    return FrameCheck::AwaitExecution { anchor, executed };
                }
                // Elevated from debug: this is the primary "why wasn't my shard
                // frame accepted" signal. A common cause is the anchored GLOBAL
                // frame being absent from the local clock store (ρ_N unavailable,
                // frame_validator.rs), which chains directly off any global-frame
                // propagation gap.
                warn_due!(
                    due("archive ingest: shard frame validation FAILED"),
                    frame = frame_number,
                    address = %hex::encode(address),
                    certified,
                    error = %e,
                    "archive ingest: shard frame validation FAILED — rejecting"
                );
                if certified {
                    self.offer_fee_fence(frame);
                }
                return FrameCheck::Refused;
            }
        }

        // 2. Verify the carried requests recompute to the signed root.
        match requests_match_root(
            frame,
            Some(self.execution_manager.as_ref()),
            Some(self.inclusion_prover.as_ref()),
            self.has_forest,
        ) {
            Ok(()) => FrameCheck::Admit { certified },
            Err(RequestsMismatch::Unconvertible { converted, total }) => {
                warn_due!(
                    due("archive ingest: request bundles not convertible"),
                    frame = frame_number,
                    address = %hex::encode(address),
                    converted,
                    total,
                    "archive ingest: {} of {} request bundles failed canonical conversion (consensus-wire converter gap) — rejecting frame",
                    total.saturating_sub(converted),
                    total
                );
                FrameCheck::Refused
            }
            Err(RequestsMismatch::Recompute(e)) => {
                warn_due!(
                    due("archive ingest: requests_root recompute errored"),
                    frame = frame_number,
                    address = %hex::encode(address),
                    error = %e,
                    "archive ingest: requests_root recompute errored — rejecting frame"
                );
                FrameCheck::Refused
            }
            Err(RequestsMismatch::Root) => {
                warn_due!(
                    due("archive ingest: requests_root mismatch — rejecting"),
                    frame = frame_number,
                    address = %hex::encode(address),
                    "archive ingest: requests_root mismatch — rejecting"
                );
                FrameCheck::Refused
            }
        }
    }
}

/// Why a frame's carried requests do not match its header's `requests_root`.
#[derive(Debug)]
pub enum RequestsMismatch {
    /// `total - converted` request bundles have no canonical encoding.
    Unconvertible { converted: usize, total: usize },
    /// The root could not be recomputed.
    Recompute(quil_types::error::QuilError),
    /// The recomputed root differs from the header's.
    Root,
}

impl std::fmt::Display for RequestsMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unconvertible { converted, total } => write!(
                f,
                "{} of {total} request bundles have no canonical encoding",
                total.saturating_sub(*converted)
            ),
            Self::Recompute(error) => write!(f, "requests_root recompute errored: {error}"),
            Self::Root => {
                f.write_str("the carried requests do not match the header's requests_root")
            }
        }
    }
}

/// Whether `frame`'s carried requests recompute to its header's signed
/// `requests_root`, as the application committee judges them: the certificate
/// covers the header only, so this defends against a relay swapping requests
/// under an otherwise valid header.
pub fn requests_match_root(
    frame: &AppShardFrame,
    execution_manager: Option<&quil_execution::ExecutionEngineManager>,
    inclusion_prover: Option<&dyn InclusionProver>,
    has_forest: bool,
) -> Result<(), RequestsMismatch> {
    let Some(header) = frame.header.as_ref() else {
        return Err(RequestsMismatch::Root);
    };
    let canonical: Vec<Vec<u8>> = frame
        .requests
        .iter()
        // An application frame never carries a claim or a nullify report.
        .filter_map(|b| crate::consensus_wire::app_bundle_to_canonical_bytes(b).ok())
        .collect();
    if canonical.len() != frame.requests.len() {
        return Err(RequestsMismatch::Unconvertible {
            converted: canonical.len(),
            total: frame.requests.len(),
        });
    }
    let recomputed = compute_requests_root(
        &canonical,
        &header.address,
        header.frame_number,
        execution_manager,
        inclusion_prover,
        has_forest,
    )
    .map_err(RequestsMismatch::Recompute)?;
    if recomputed != header.requests_root {
        return Err(RequestsMismatch::Root);
    }
    Ok(())
}

/// The digest of a frame's encoding as it is stored, with its header's
/// `storage_attestation` cleared, which a body read back from the store must
/// match ([`ArchiveAppShardIngest::stored`]).
fn body_digest(frame: &AppShardFrame) -> [u8; 32] {
    use sha2::Digest as _;
    if frame
        .header
        .as_ref()
        .is_some_and(|header| !header.storage_attestation.is_empty())
    {
        let mut cleared = frame.clone();
        if let Some(header) = cleared.header.as_mut() {
            header.storage_attestation.clear();
        }
        return body_digest(&cleared);
    }
    sha2::Sha256::digest(prost::Message::encode_to_vec(frame)).into()
}

/// Per shard, the run of frames above its cursor whose bodies an archive's
/// ingest holds, published by the ingest
/// ([`ArchiveAppShardIngest::holds_bodies_through`]) and read without it.
///
/// A GLOBAL proposal checks the headers it may carry against it. It used to
/// wait up to 2 s for the ingest itself, which sequenced execution holds while
/// it materializes and the receive loop held while it verified each gossiped
/// frame, and to carry no shard header at all when the wait ran out: on
/// 2026-10-27 most proposals of every archive did.
#[derive(Clone)]
pub struct HeldBodies {
    inner: Arc<std::sync::Mutex<HeldBodiesInner>>,
}

#[derive(Default)]
struct HeldBodiesInner {
    runs: HashMap<Vec<u8>, HeldRun>,
    /// Shards whose frames ran further above the cursor than the ingest
    /// remembers digests of ([`MAX_STORED_BODIES_PER_SHARD`]), since when,
    /// until a header of theirs can be proposed again.
    beyond_bound: HashMap<Vec<u8>, Instant>,
    /// Headers a proposal could not carry, per shard: (frame, empty).
    wanted: HashMap<Vec<u8>, (u64, bool)>,
    /// Per shard, the copies held above the cursor by frame
    /// ([`HeldBodies::note_copy`]).
    copies: HashMap<Vec<u8>, BTreeMap<u64, HeldCopy>>,
    /// Per shard, the copies held above the cursor that `copies` no longer
    /// has one by one ([`MAX_HELD_COPIES_PER_SHARD`]). A frame is in one of
    /// the two or, its copy unread, in neither ([`HeldBodies::unrecorded`]).
    folded: HashMap<Vec<u8>, FoldedRuns>,
    /// Per shard, links across session boundaries sequenced ingest
    /// classified, by the frame below and the parent named there
    /// ([`session_links`]).
    links: HashMap<Vec<u8>, ShardPublished>,
    /// Each shard's cursor frame.
    cursor_ids: HashMap<Vec<u8>, CursorId>,
    /// GLOBAL state: a published opener verdict counts only while its
    /// sync-install count is the one the verdict was read under
    /// ([`Published::sibling_for_vote`]), and its records settle a header's
    /// own link no held copy names ([`HeldBodies::check`]).
    global: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    /// The GLOBAL frame sequencing last ran for.
    sequenced: u64,
    /// What a voter's view capture answers, for tests of an unreadable view.
    #[cfg(test)]
    view_error: Option<ViewError>,
    /// What happens to the record while a check reads GLOBAL's records, for
    /// tests ([`HeldBodies::check`]).
    #[cfg(test)]
    before_reread: Option<Box<dyn FnOnce() + Send>>,
}

/// The identity of a copy held above a shard's cursor ([`HeldBodies`]), the
/// identity its parent has, whether it is held as the frame GLOBAL
/// committed there, and whether it is buffered
/// ([`ArchiveAppShardIngest::buffered`]).
#[derive(Clone, Copy, Debug)]
struct HeldCopy {
    identity: [u8; 32],
    parent: Option<[u8; 32]>,
    committed: bool,
    buffered: bool,
}

/// What this archive knows of the frame at a shard's cursor, which the
/// lowest parent a header's chain names must be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CursorId {
    Known([u8; 32]),
    /// None is stored, or sequencing goes on over another
    /// ([`session_links::CursorPair::Released`]): any parent stands.
    Free,
    /// Its stored header could not be read: whether a chain links to it is
    /// not known.
    #[default]
    Unread,
}

impl CursorId {
    fn known(self) -> Option<[u8; 32]> {
        match self {
            Self::Known(identity) => Some(identity),
            Self::Free | Self::Unread => None,
        }
    }
}

/// A shard's cursor, the highest frame through which every body above it is
/// held, and whether a header past the frame buffer was refused since one
/// was last proposable.
#[derive(Clone, Copy, Debug)]
struct HeldRun {
    cursor: u64,
    through: u64,
    refused: bool,
}

impl HeldRun {
    /// Whether every body a header at `through` needs is held; `empty`: its
    /// own is provably empty.
    fn holds(&self, through: u64, empty: bool) -> bool {
        through <= self.through || (empty && through == self.through + 1)
    }
}

impl HeldBodies {
    /// Records nothing yet, over GLOBAL state `global`.
    fn over(global: Arc<quil_hypergraph::HypergraphCrdt>) -> Self {
        let held = Self {
            inner: Default::default(),
        };
        held.lock().global = Some(global);
        held
    }

    /// [`other_copy_in`] for `need`: the shard's run while the chain `need`
    /// names is the one held, `None` for a shard without one. Sequenced
    /// ingest classifies the links held copies name; the one `need`'s own
    /// header names above the cursor,
    /// whose frame may be empty and its body held by nobody, is read here
    /// when that alone is missing, as ingest reads it once GLOBAL carries the
    /// header. Only an opening it finds counts, for this answer alone;
    /// otherwise the header is checked again later.
    ///
    /// Where the chain names another frame than the one at the cursor, the
    /// records say now whether sequenced ingest would go on
    /// ([`session_links::vote_at_cursor`]). What ingest last published there
    /// may be older than the fence that discarded the stored frame, and
    /// nothing published it again while the header was declined.
    ///
    /// The records are read without the lock, and only for a copy held below
    /// the header, so no other user of the record waits.
    fn check(&self, need: &ShardBodyNeed) -> Option<Result<HeldRun, HeldMismatch>> {
        let below = need.frame_number.checked_sub(1);
        let (mut run, mut found, own, global) = {
            let inner = self.lock();
            let run = *inner.runs.get(&need.address)?;
            let copies = inner.held_copies(&need.address);
            let links = inner.vote_links(need);
            let Some(found) = other_copy_in(&run, copies, &links, need) else {
                return Some(Ok(run));
            };
            let own = below.zip(need.parent).filter(|&(below, parent)| {
                found == Mismatch::Held(HeldMismatch::Unknown(below))
                    && copies.at(below).is_some()
                    && links.unpublished(below, parent)
            });
            (run, found, own, inner.global.clone())
        };
        if let (Some((below, parent)), Some(global)) = (own, global.as_ref()) {
            if let Some(link) = session_links::opening(global, &need.address, below, parent) {
                #[cfg(test)]
                self.run_before_reread();
                let inner = self.lock();
                // Ingest may have published meanwhile: every answer from
                // here on is over this run.
                run = *inner.runs.get(&need.address)?;
                let mut links = inner.vote_links(need);
                links.own = Some(((below, parent), link));
                let copies = inner.held_copies(&need.address);
                match other_copy_in(&run, copies, &links, need) {
                    Some(other) => found = other,
                    None => return Some(Ok(run)),
                }
            }
        }
        let (cursor, stored, named) = match found {
            Mismatch::Held(held) => return Some(Err(held)),
            Mismatch::Cursor {
                cursor,
                stored,
                named,
            } => (cursor, stored, named),
        };
        let above = cursor + 1;
        let Some(global) = global else {
            return Some(Err(HeldMismatch::Unknown(above)));
        };
        let committed = CommittedOnce::over(global);
        #[cfg(test)]
        let committed = CommittedOnce {
            forced: self.lock().view_error.clone(),
            ..committed
        };
        let sequenced = self.lock().sequenced;
        let passes = session_links::vote_at_cursor(
            &committed,
            &need.address,
            cursor,
            stored,
            named,
            sequenced,
        );
        Some(match passes {
            Some(true) => Ok(run),
            Some(false) => Err(HeldMismatch::Other(above)),
            None => Err(HeldMismatch::Unknown(above)),
        })
    }

    /// Run what a test put between the two reads of the record in
    /// [`Self::check`].
    #[cfg(test)]
    fn run_before_reread(&self) {
        let publish = self.lock().before_reread.take();
        if let Some(publish) = publish {
            publish();
        }
    }

    /// The record, also after a holder panicked.
    fn lock(&self) -> std::sync::MutexGuard<'_, HeldBodiesInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The application frames materializing `address` through `through`
    /// executes, when every body it needs is held, as
    /// [`ArchiveAppShardIngest::holds_bodies_through`] last found; `None`
    /// otherwise, and the header is left for the ingest to look into
    /// ([`ArchiveAppShardIngest::look_into_wanted`]).
    pub fn frames_held(&self, address: &[u8], through: u64, empty: bool) -> Option<u64> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        if let Some(run) = inner.runs.get_mut(address) {
            if run.holds(through, empty) {
                let frames = through.saturating_sub(run.cursor);
                if std::mem::take(&mut run.refused) {
                    // Held past the frame buffer: read back from the store.
                    crate::inclusion_summary::note_caught_up(address, frames);
                }
                if let Some(since) = inner.beyond_bound.remove(address) {
                    info!(scope = "GLOBAL inclusion of this shard", address = %hex::encode(address),
                        cursor = run.cursor, through, frames, beyond_secs = since.elapsed().as_secs(),
                        "archive holds every application frame body of a shard from its cursor through a header \
                         GLOBAL can carry, after its frames ran more than the remembered digests above the \
                         cursor; the header can be proposed, and GLOBAL sequencing it admits the frames past \
                         them again from this archive's store");
                }
                return Some(frames);
            }
            let gap = through.saturating_sub(run.cursor);
            if gap > MAX_BUFFERED_FRAMES_PER_SHARD as u64 {
                run.refused = true;
                crate::inclusion_summary::note_behind(address, gap);
            }
        }
        inner.want(address, through, empty);
        None
    }

    /// [`Self::frames_held`] for a GLOBAL proposal's header `need`, held as
    /// the frame the header names ([`Self::held_for_vote`]): a leader does
    /// not propose a header whose frame, or a parent below it, this archive
    /// holds as another frame, as its own voter would decline it. One it
    /// cannot tell of is left for the ingest to look into, as one whose
    /// bodies it lacks: of a shard no frame arrives for, nothing else reads
    /// the copies off the record back.
    pub fn frames_held_for(&self, need: &ShardBodyNeed) -> Option<u64> {
        let checked = self.check(need);
        if let Some(Err(mismatch)) = checked {
            if matches!(mismatch, HeldMismatch::Unknown(_)) {
                self.lock()
                    .want(&need.address, need.frame_number, need.empty);
            }
            return None;
        }
        // Only the run checked counts: one published since was not.
        let held = matches!(checked, Some(Ok(run)) if run.holds(need.frame_number, need.empty));
        self.frames_held(&need.address, need.frame_number, need.empty)
            .filter(|_| held)
    }

    /// [`Self::frames_held`] for a GLOBAL voter: the same answer, recording
    /// nothing, and only while the bodies held are the frames the header
    /// `need` names ([`Self::other_copy`]). A proposal's headers are not
    /// verified when the voter checks them, so a leader's forged header must
    /// not fill the wanted list, mark a shard behind or refused, or end its
    /// beyond-bound warning; the voter asks for what it lacks only once
    /// execution would vouch for the header
    /// ([`ArchiveAppShardIngest::ask_for_vote`]).
    ///
    /// Sequenced ingest materializes at each number only the frame the
    /// carried header names, and down the buffered chain the parent each
    /// such frame names; it drops another copy there and waits for the
    /// named one. Answered by number only, a voter holding another frame at
    /// that number voted, and a frame finalized that no archive could
    /// execute.
    pub fn held_for_vote(&self, need: &ShardBodyNeed) -> Option<u64> {
        let through = need.frame_number;
        let holds = |run: &HeldRun| run.holds(through, need.empty);
        if !self.lock().runs.get(&need.address).is_some_and(holds) {
            return None;
        }
        let run = self.check(need)?.ok().filter(holds)?;
        Some(through.saturating_sub(run.cursor))
    }

    /// The first frame, from `need`'s down, at which this archive holds a
    /// body of another frame than the one `need`'s header names there, or
    /// the parent the buffered chain names: the frames sequenced ingest
    /// would drop and wait for ([`ArchiveAppShardIngest::carried_chain`]).
    pub fn other_copy(&self, need: &ShardBodyNeed) -> Option<HeldMismatch> {
        self.check(need)?.err()
    }

    /// Remember the identity of `frame`, held at `number` of `address` above
    /// the cursor; `committed`: held as the frame GLOBAL committed there,
    /// which sequenced ingest takes as the copy at its number
    /// ([`ArchiveAppShardIngest::committed_held`]); otherwise it is buffered
    /// ([`Self::unbuffer_copy`]). Past [`MAX_HELD_COPIES_PER_SHARD`] copies
    /// outside the buffer the lowest of them is folded; `around`: the copies
    /// next to it in the folded run it leaves.
    fn note_copy(
        &self,
        address: &[u8],
        number: u64,
        frame: &AppShardFrame,
        committed: bool,
        around: Around,
    ) {
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        let copy = frame_identity(header).map(|identity| HeldCopy {
            identity,
            parent: <[u8; 32]>::try_from(header.parent_selector.as_slice()).ok(),
            committed,
            buffered: !committed,
        });
        self.lock().replace_copy(address, number, copy, around);
    }

    /// Remember `copy` as the one held at `number` of `address`, in place of
    /// a frame no longer held there.
    fn renote_copy(&self, address: &[u8], number: u64, copy: ChainCopy, around: Around) {
        let copy = HeldCopy::uncommitted(copy);
        self.lock().replace_copy(address, number, copy, around);
    }

    /// Frame `number` of `address` left the buffer; its copy, if still held,
    /// is remembered within [`MAX_HELD_COPIES_PER_SHARD`].
    fn unbuffer_copy(&self, address: &[u8], number: u64) {
        let mut inner = self.lock();
        if let Some(copies) = inner.copies.get_mut(address) {
            if let Some(copy) = copies.get_mut(&number) {
                copy.buffered = false;
            }
            inner.fold_copies(address);
        }
    }

    /// Frame `number` of `address` is no longer held.
    fn forget_copy(&self, address: &[u8], number: u64, around: Around) {
        self.lock().replace_copy(address, number, None, around);
    }

    /// Whether a folded run of `address` holds frame `number` and the one
    /// right below it, and `number` and the one right above it.
    fn folded_around(&self, address: &[u8], number: u64) -> (bool, bool) {
        self.lock()
            .folded
            .get(address)
            .and_then(|folded| folded.holding(number))
            .map_or((false, false), |(last, run)| {
                (run.first < number, last > number)
            })
    }

    /// A header of frame `number` of `address`, held as the frame with
    /// `identity`, enters the folded run holding it there
    /// ([`FoldedRuns::enter_at`]).
    fn enter_run_at(&self, address: &[u8], number: u64, identity: [u8; 32]) {
        if let Some(folded) = self.lock().folded.get_mut(address) {
            folded.enter_at(number, identity);
        }
    }

    /// The lowest frames of `address` above `cursor` through `through`, held,
    /// whose copy is not on record: it could not be read when the run holding
    /// it was split, or was forgotten past [`MAX_FOLDED_RUNS_PER_SHARD`]. None
    /// at that bound, where reading one back only forgets another.
    fn unrecorded(&self, address: &[u8], cursor: u64, through: u64) -> Vec<u64> {
        let inner = self.lock();
        let held = inner.held_copies(address);
        let mut unrecorded = Vec::new();
        if held
            .folded
            .is_some_and(|folded| folded.len() >= MAX_FOLDED_RUNS_PER_SHARD)
        {
            return unrecorded;
        }
        let mut next = cursor.saturating_add(1);
        while next <= through && unrecorded.len() < MAX_COPIES_READ_PER_PUBLISH {
            let last = match held.folded.and_then(|folded| folded.holding(next)) {
                Some((last, _)) => last,
                None => {
                    if !held.copies.is_some_and(|copies| copies.contains_key(&next)) {
                        unrecorded.push(next);
                    }
                    next
                }
            };
            let Some(above) = last.checked_add(1) else {
                break;
            };
            next = above;
        }
        unrecorded
    }

    /// `address`'s frames ran past [`MAX_STORED_BODIES_PER_SHARD`] above its
    /// `cursor`, to `farthest`: warned once, until a header of its can be
    /// proposed again ([`Self::frames_held`]), which logs the end.
    fn note_beyond_bound(&self, address: &[u8], cursor: u64, farthest: u64) {
        let mut inner = self.lock();
        if inner.beyond_bound.contains_key(address) {
            return;
        }
        inner.beyond_bound.insert(address.to_vec(), Instant::now());
        warn!(scope = "GLOBAL inclusion of this shard", address = %hex::encode(address), cursor, farthest,
            frames_behind = farthest.saturating_sub(cursor), bound = MAX_STORED_BODIES_PER_SHARD,
            reason = "GLOBAL frames carried none of the shard's headers while it produced this many frames",
            "archive ingest: a shard's frames run more than the remembered digests above its cursor; frames \
             past them are kept as stored runs, so its newest header is proposed once every body below it is \
             held, and GLOBAL sequencing it admits them again from this archive's store. Check the shard's \
             inclusion in the GLOBAL proposal summary; a line follows when its header can be proposed again");
    }

    /// `address`'s cursor as last published.
    pub fn cursor(&self, address: &[u8]) -> Option<u64> {
        self.lock().runs.get(address).map(|run| run.cursor)
    }

    /// `above`: the copy right above the cursor, where a folded run holds
    /// both; `unrecorded`: held copies read back ([`Self::unrecorded`]).
    fn publish(
        &self,
        address: &[u8],
        (cursor, cursor_id): (u64, CursorId),
        through: u64,
        above: Option<ChainCopy>,
        unrecorded: Vec<(u64, ChainCopy)>,
    ) {
        let mut inner = self.lock();
        if let Some(copies) = inner.copies.get_mut(address) {
            *copies = copies.split_off(&cursor.saturating_add(1));
        }
        if let Some(folded) = inner.folded.get_mut(address) {
            folded.cut(cursor, above);
        }
        if !unrecorded.is_empty() {
            let copies = inner.copies.entry(address.to_vec()).or_default();
            for (number, copy) in unrecorded {
                copies.extend(HeldCopy::uncommitted(copy).map(|copy| (number, copy)));
            }
        }
        inner.fold_copies(address);
        inner.cursor_ids.insert(address.to_vec(), cursor_id);
        if let Some(links) = inner.links.get_mut(address) {
            *links = links.split_off(&(cursor, [0; 32]));
            if links.is_empty() {
                inner.links.remove(address);
            }
        }
        match inner.runs.get_mut(address) {
            Some(run) => {
                run.cursor = cursor;
                run.through = through;
            }
            None => {
                inner.runs.insert(
                    address.to_vec(),
                    HeldRun {
                        cursor,
                        through,
                        refused: false,
                    },
                );
            }
        }
    }

    /// The link at frame `number` of `address` named `parent`, as last
    /// classified.
    fn link(&self, address: &[u8], number: u64, parent: [u8; 32]) -> Option<Published> {
        self.lock()
            .links
            .get(address)
            .and_then(|links| links.get(&(number, parent)))
            .copied()
    }

    fn publish_link(&self, address: &[u8], number: u64, parent: [u8; 32], link: Published) {
        self.lock()
            .links
            .entry(address.to_vec())
            .or_default()
            .insert((number, parent), link);
    }

    /// Sequencing runs for GLOBAL frame `sequenced` over GLOBAL state
    /// `global`; `cleared`: records were read again, so opener verdicts read
    /// before are no longer used.
    fn note_sequencing(
        &self,
        global: &Arc<quil_hypergraph::HypergraphCrdt>,
        sequenced: u64,
        cleared: bool,
    ) {
        let mut inner = self.lock();
        inner.global = Some(global.clone());
        inner.sequenced = sequenced;
        if cleared {
            for links in inner.links.values_mut() {
                links.retain(|_, published| {
                    !matches!(published.link, Link::Opener(_) | Link::OpenerFirst)
                });
            }
        }
    }

    /// Where a copy held above `address`'s `cursor` names another parent
    /// than the copy below it, or than the cursor frame `cursor_id`: the
    /// frame below and the parent named.
    fn breaks(
        &self,
        address: &[u8],
        cursor: u64,
        cursor_id: Option<[u8; 32]>,
    ) -> Vec<(u64, [u8; 32])> {
        let inner = self.lock();
        let held = inner.held_copies(address);
        let folded = held.folded.into_iter().flat_map(FoldedRuns::iter);
        let copies = held.copies.into_iter().flatten();
        folded
            .map(|run| (run.first, run.parent))
            .chain(copies.map(|(&number, copy)| (number, copy.parent)))
            .filter_map(|(number, parent)| {
                let below = number
                    .checked_sub(1)
                    .filter(|&below| below >= cursor && below > 0)?;
                let parent = parent?;
                let stands = if below == cursor {
                    cursor_id
                } else {
                    held.at(below).map(|copy| copy.identity)
                }?;
                (stands != parent).then_some((below, parent))
            })
            .collect()
    }

    fn set_cursor_id(&self, address: &[u8], identity: [u8; 32]) {
        self.lock()
            .cursor_ids
            .insert(address.to_vec(), CursorId::Known(identity));
    }

    fn take_wanted(&self) -> HashMap<Vec<u8>, (u64, bool)> {
        std::mem::take(&mut self.lock().wanted)
    }

    fn clear(&self) {
        let mut inner = self.lock();
        inner.runs.clear();
        inner.wanted.clear();
        inner.beyond_bound.clear();
        inner.copies.clear();
        inner.folded.clear();
        inner.links.clear();
        inner.cursor_ids.clear();
    }
}

/// Where a GLOBAL proposal's shard header and the copies an archive holds
/// below it disagree ([`HeldBodies::other_copy`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldMismatch {
    /// The copy held at this frame is another frame than the one named.
    Other(u64),
    /// Whether the copy held at this frame, or below it, is the one named is
    /// not known: its identity is not on record or its link not settled.
    Unknown(u64),
}

/// What [`other_copy_in`] finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mismatch {
    /// Above the cursor.
    Held(HeldMismatch),
    /// The chain names `named` at the cursor, where this archive
    /// materialized `stored`, and no published link says that `stored` is
    /// the frame below a session's first.
    Cursor {
        cursor: u64,
        stored: [u8; 32],
        named: [u8; 32],
    },
}

/// One shard's held copies on record ([`HeldBodiesInner`]).
#[derive(Clone, Copy)]
struct HeldCopies<'a> {
    copies: Option<&'a BTreeMap<u64, HeldCopy>>,
    folded: Option<&'a FoldedRuns>,
}

/// A held copy, or a folded run entered at its last frame or where a vote
/// asked: that frame's identity, and the lowest frame reached from it by
/// links already checked, with the parent that one names.
#[derive(Clone, Copy)]
struct Linked {
    identity: [u8; 32],
    committed: bool,
    buffered: bool,
    first: u64,
    parent: Option<[u8; 32]>,
}

impl HeldCopies<'_> {
    /// What is on record at frame `number`; `None` inside a folded run,
    /// whose frames have no identity of their own on record but where a vote
    /// asked ([`FoldedRuns::enter_at`]).
    fn at(&self, number: u64) -> Option<Linked> {
        if let Some(copy) = self.copies.and_then(|copies| copies.get(&number)) {
            return Some(Linked {
                identity: copy.identity,
                committed: copy.committed,
                buffered: copy.buffered,
                first: number,
                parent: copy.parent,
            });
        }
        let run = self.folded.and_then(|folded| folded.entered_at(number))?;
        Some(Linked {
            identity: run.identity,
            committed: false,
            buffered: false,
            first: run.first,
            parent: run.parent,
        })
    }
}

/// [`HeldBodies::other_copy`] over one shard's run and remembered copies,
/// at the frames sequenced ingest checks ([`walk_carried_chain`]). A copy
/// of another identity there is a mismatch, as is a held copy whose
/// identity is not on record, or one above the cursor's successor that
/// names no parent: the check ends without one only where the chain links
/// to the frame at the cursor or a session opens;
/// the frame GLOBAL committed is the copy at its number and names its
/// parent, as for sequenced ingest, also below a link not classified yet.
///
/// Where a copy below a frame without a carried header is another frame
/// than the parent named, the link there is read as sequenced ingest last
/// classified it ([`session_links`]): a session's first frame names its
/// genesis, and the frame its predecessor sealed is the one held below. A
/// link not classified, or not final, is no vote: sequenced ingest would
/// wait there.
fn other_copy_in(
    run: &HeldRun,
    copies: HeldCopies<'_>,
    links: &VoteLinks<'_>,
    need: &ShardBodyNeed,
) -> Option<Mismatch> {
    let headers = BTreeMap::from([(need.frame_number, (need.selector, need.parent))]);
    let mut mismatch = None;
    let at_cursor = walk_carried_chain(run.cursor, &headers, |number, named, has_header| {
        let pass = Visit {
            copy: None,
            named,
            down_to: number,
            stop: false,
        };
        if number > run.through {
            return pass;
        }
        let Some(copy) = copies.at(number) else {
            mismatch = Some(HeldMismatch::Unknown(number));
            return Visit { stop: true, ..pass };
        };
        let mut named = named;
        if copy.identity != named {
            let mut at = |verdict| {
                mismatch = Some(verdict);
                Visit { stop: true, ..pass }
            };
            if has_header {
                return at(HeldMismatch::Other(number));
            }
            match links.read(number, named) {
                LinkRead::Opener(d) if d == copy.identity => named = d,
                LinkRead::OpenerFirst => return Visit { stop: true, ..pass },
                LinkRead::Opener(_) | LinkRead::Sibling => return at(HeldMismatch::Other(number)),
                LinkRead::Unsettled if copy.committed => named = copy.identity,
                LinkRead::Unsettled => return at(HeldMismatch::Unknown(number)),
            }
        }
        // Nothing names the frames below: sequenced ingest waits there. A
        // header names its own frame's parent.
        let own = has_header && copy.first == number;
        if copy.parent.is_none() && !own && copy.first > run.cursor + 1 {
            mismatch = Some(HeldMismatch::Unknown(copy.first));
            return Visit { stop: true, ..pass };
        }
        Visit {
            copy: Some(ChainCopy {
                identity: Some(copy.identity),
                parent: copy.parent,
                buffered: copy.buffered,
            }),
            named,
            down_to: copy.first,
            stop: false,
        }
    });
    if let Some(held) = mismatch {
        return Some(Mismatch::Held(held));
    }
    // The frame the chain names at the cursor is the one this archive
    // materialized there, or the one its predecessor sealed below a
    // session's first frame; else the caller asks GLOBAL's records.
    let named = at_cursor.filter(|_| run.cursor > 0)?;
    let stored = match links.cursor_id {
        CursorId::Known(stored) => stored,
        CursorId::Free => return None,
        CursorId::Unread => {
            return Some(Mismatch::Held(HeldMismatch::Unknown(run.cursor + 1)));
        }
    };
    if named == stored {
        return None;
    }
    match links.read(run.cursor, named) {
        LinkRead::Opener(d) if d == stored => None,
        LinkRead::OpenerFirst => None,
        _ => Some(Mismatch::Cursor {
            cursor: run.cursor,
            stored,
            named,
        }),
    }
}

/// A shard's published link verdicts, by the frame below a link and the
/// parent named there.
type ShardPublished = BTreeMap<(u64, [u8; 32]), Published>;

/// What a voter reads of the links sequenced ingest classified for one
/// shard ([`HeldBodies`]).
struct VoteLinks<'a> {
    links: Option<&'a ShardPublished>,
    cursor_id: CursorId,
    installs: u64,
    sequenced: u64,
    /// The opening the checked header itself names, read for this check
    /// ([`HeldBodies::check`]).
    own: Option<((u64, [u8; 32]), Link)>,
}

/// A link as a voter reads it ([`VoteLinks::read`]).
enum LinkRead {
    /// A session opens above; the frame below is the one named here.
    Opener([u8; 32]),
    OpenerFirst,
    /// No session opens there, finally.
    Sibling,
    /// Not classified, not final, acted on provisionally, or read before
    /// a GLOBAL sync installed records.
    Unsettled,
}

impl VoteLinks<'_> {
    /// Whether sequenced ingest never classified the link.
    fn unpublished(&self, number: u64, named: [u8; 32]) -> bool {
        self.links
            .is_none_or(|links| !links.contains_key(&(number, named)))
    }

    fn read(&self, number: u64, named: [u8; 32]) -> LinkRead {
        match self.own {
            Some((at, Link::Opener(sealed))) if at == (number, named) => {
                return LinkRead::Opener(sealed)
            }
            Some((at, Link::OpenerFirst)) if at == (number, named) => return LinkRead::OpenerFirst,
            _ => {}
        }
        let Some(published) = self.links.and_then(|links| links.get(&(number, named))) else {
            // A link sequenced ingest never classified (no held chain names
            // it): without a handoff policy no session opens anywhere, so
            // the copy is another frame; with one, the voter cannot tell.
            return if quil_types::consensus::committee_handoff_policy().is_none() {
                LinkRead::Sibling
            } else {
                LinkRead::Unsettled
            };
        };
        match published.sibling_for_vote(self.installs, self.sequenced) {
            Some(true) => LinkRead::Sibling,
            Some(false) => LinkRead::Unsettled,
            None => match published.link {
                Link::Opener(d) => LinkRead::Opener(d),
                Link::OpenerFirst => LinkRead::OpenerFirst,
                _ => LinkRead::Unsettled,
            },
        }
    }
}

impl HeldCopy {
    fn uncommitted(copy: ChainCopy) -> Option<Self> {
        Some(Self {
            identity: copy.identity?,
            parent: copy.parent,
            committed: false,
            buffered: copy.buffered,
        })
    }
}

impl HeldBodiesInner {
    /// Leave a header of `address` at `through` for the ingest to look into
    /// ([`ArchiveAppShardIngest::look_into_wanted`]); the highest of a shard
    /// stands.
    fn want(&mut self, address: &[u8], through: u64, empty: bool) {
        if self.wanted.len() < MAX_WANTED_SHARDS || self.wanted.contains_key(address) {
            let wanted = self
                .wanted
                .entry(address.to_vec())
                .or_insert((through, empty));
            if through > wanted.0 {
                *wanted = (through, empty);
            }
        }
    }

    fn held_copies(&self, address: &[u8]) -> HeldCopies<'_> {
        HeldCopies {
            copies: self.copies.get(address),
            folded: self.folded.get(address),
        }
    }

    /// Record `copy` as the one held at `number` of `address`, `None` for
    /// none, taking the frame out of the folded run holding it
    /// ([`FoldedRuns::take_out`]).
    fn replace_copy(
        &mut self,
        address: &[u8],
        number: u64,
        copy: Option<HeldCopy>,
        around: Around,
    ) {
        if let Some(folded) = self.folded.get_mut(address) {
            folded.take_out(number, around);
        }
        let copies = self.copies.entry(address.to_vec()).or_default();
        match copy {
            Some(copy) => {
                copies.insert(number, copy);
            }
            None => {
                copies.remove(&number);
            }
        }
        self.fold_copies(address);
    }

    /// Past [`MAX_HELD_COPIES_PER_SHARD`] copies of `address` outside the
    /// buffer, fold the lowest of them ([`folded`]). The one GLOBAL committed
    /// is kept, as a voter reads the link above it by that
    /// ([`other_copy_in`]); held frames are few
    /// ([`MAX_HELD_FRAMES_PER_SHARD`]).
    fn fold_copies(&mut self, address: &[u8]) {
        if let Some(copies) = self.copies.get_mut(address) {
            let folds = |copy: &HeldCopy| !copy.buffered && !copy.committed;
            let past = copies
                .values()
                .filter(|copy| folds(copy))
                .count()
                .saturating_sub(MAX_HELD_COPIES_PER_SHARD);
            if past > 0 {
                let lowest: Vec<_> = copies
                    .iter()
                    .filter(|(_, copy)| folds(copy))
                    .map(|(&number, &copy)| (number, copy))
                    .take(past)
                    .collect();
                let runs = self.folded.entry(address.to_vec()).or_default();
                for (number, copy) in lowest {
                    copies.remove(&number);
                    runs.fold(number, copy.identity, copy.parent);
                }
            }
            if copies.is_empty() {
                self.copies.remove(address);
            }
        }
        if self.folded.get(address).is_some_and(FoldedRuns::is_empty) {
            self.folded.remove(address);
        }
    }

    fn vote_links(&self, need: &ShardBodyNeed) -> VoteLinks<'_> {
        VoteLinks {
            links: self.links.get(&need.address),
            cursor_id: self
                .cursor_ids
                .get(&need.address)
                .copied()
                .unwrap_or_default(),
            installs: self.global.as_ref().map_or(0, |global| {
                global.global_sync_installs().load(Ordering::Acquire)
            }),
            sequenced: self.sequenced,
            own: None,
        }
    }
}

/// The carried headers of one shard a walk starts from
/// ([`walk_carried_chain`]), by frame number: the identity each names for
/// its own frame and for its parent.
type ChainHeaders = BTreeMap<u64, (Option<[u8; 32]>, Option<[u8; 32]>)>;

/// A copy of a shard frame held where a walk down a carried chain looks
/// ([`walk_carried_chain`]): its identity, its parent's, and whether it is
/// buffered (else stored, or remembered by a voter).
#[derive(Clone, Copy, Debug)]
struct ChainCopy {
    identity: Option<[u8; 32]>,
    parent: Option<[u8; 32]>,
    buffered: bool,
}

/// Walk, top down, the frames of a shard above `last` that sequenced ingest
/// checks for the carried `headers` (by frame number: the identity and the
/// parent each names): each header names its own frame and its parent, and
/// a held copy of the frame named names its parent in turn. `visit` is
/// called at each frame named, with the identity named there and whether a
/// header is at it, and returns the copy held there, if any. Below a frame
/// that neither a header nor a held copy of the frame named names a
/// parent for, the walk resumes at the next header below.
///
/// One walk for both sides: sequenced ingest drops a copy it reaches of
/// another identity and waits for the named one
/// ([`ArchiveAppShardIngest::carried_chain`]), so a GLOBAL voter or leader
/// counting a header as held ([`HeldBodies::other_copy`]) must check every
/// copy it reaches. Walked down remembered copies instead, a voter whose
/// remembered copies had gaps over buffered ones voted for a header whose
/// execution waited.
///
/// `visit` may name another identity for the frame than the one passed
/// (the frame a session's predecessor sealed, below the session's first
/// frame), whose held copy then names the parent, and may stop the
/// walk. Returns the identity named at `last`, when the walk reached it
/// down a named chain. A `visit` that knows the frames below to link sends
/// the walk down past them (`down_to`).
fn walk_carried_chain(
    last: u64,
    headers: &ChainHeaders,
    mut visit: impl FnMut(u64, [u8; 32], bool) -> Visit,
) -> Option<[u8; 32]> {
    let mut named = None;
    let mut number = headers.keys().next_back().copied().unwrap_or(0);
    while number > last {
        let header = headers.get(&number);
        if let Some(&(identity, _)) = header {
            named = identity;
        }
        let Some(identity) = named else {
            // Nothing names this frame: resume at the next header below.
            number = headers.range(..number).next_back().map_or(0, |(&n, _)| n);
            continue;
        };
        let step = visit(number, identity, header.is_some());
        if step.stop {
            return None;
        }
        named = match header {
            Some(&(_, parent)) if step.down_to == number => parent,
            _ => step
                .copy
                .filter(|copy| copy.identity == Some(step.named))
                .and_then(|copy| copy.parent),
        };
        number = step.down_to.min(number).saturating_sub(1);
    }
    named.filter(|_| number == last)
}

/// What [`ArchiveAppShardIngest::carried_chain`] found down a carried
/// chain: the identity named at each frame, the highest frame below which
/// the chain is not known, and a frame the walk waits at.
#[derive(Default)]
struct CarriedChain {
    carried: HashMap<u64, [u8; 32]>,
    broken: Option<u64>,
    hold: Option<u64>,
}

/// The frame [`ArchiveAppShardIngest::next_frame`] found to materialize.
struct NextFrame {
    frame: AppShardFrame,
    identity: Option<[u8; 32]>,
    /// Rebuilt from its header, and whether whole.
    rebuilt: Option<bool>,
}

/// What [`walk_carried_chain`]'s `visit` found at a frame: the copy held
/// there, the identity the frame has, the lowest frame known to link to it
/// down held copies, whose parent the copy then names, and whether the walk
/// stops.
#[derive(Clone, Copy)]
struct Visit {
    copy: Option<ChainCopy>,
    named: [u8; 32],
    down_to: u64,
    stop: bool,
}

/// The shards whose gossiped frames an archive ingests: those the prover
/// registry holds allocations of, as last read, and those the ingest holds
/// frames of ([`HeldBodies`]). Gossip carries frames naming any address, and
/// the ingest remembered every address and anchor a frame named before it
/// verified the frame, logging each anchor with the address: frames naming
/// made-up shards grew the ingest's memory and log without bound. Frames of
/// other shards are ignored before the ingest is taken, counted and summarized
/// every [`IGNORED_FRAMES_SUMMARY_INTERVAL`]. GLOBAL carries no frame of a shard
/// without allocated provers; a frame of a shard that gained provers since the
/// registry was read is asked for once a GLOBAL frame needs it, and the
/// registry is read again within [`TRACKED_SHARDS_REFRESH`].
#[derive(Clone)]
pub struct TrackedShards {
    inner: Arc<TrackedShardsInner>,
}

struct TrackedShardsInner {
    registry: Arc<dyn ProverRegistryTrait>,
    /// GLOBAL state, whose executed frame the registry is read at.
    hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
    known: std::sync::Mutex<KnownShards>,
    ignored_frames: AtomicU64,
    ignored_bytes: AtomicU64,
}

#[derive(Default)]
struct KnownShards {
    filters: HashSet<Vec<u8>>,
    /// When the registry was last read; `None` before it was.
    read: Option<Instant>,
    /// When ignored frames were last summarized.
    reported: Option<Instant>,
}

impl TrackedShards {
    pub fn new(
        registry: Arc<dyn ProverRegistryTrait>,
        hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
    ) -> Self {
        Self {
            inner: Arc::new(TrackedShardsInner {
                registry,
                hypergraph,
                known: std::sync::Mutex::new(KnownShards::default()),
                ignored_frames: AtomicU64::new(0),
                ignored_bytes: AtomicU64::new(0),
            }),
        }
    }

    fn known(&self) -> std::sync::MutexGuard<'_, KnownShards> {
        self.inner.known.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether frames of `address` are ingested. Reads the registry again
    /// when it was last read [`TRACKED_SHARDS_REFRESH`] ago or more and
    /// `address` is neither held nor known.
    fn tracks(&self, address: &[u8], held: &HeldBodies) -> bool {
        held.cursor(address).is_some() || self.registered(address)
    }

    /// Whether the prover registry, last read, names `address` as a shard
    /// with provers. Reads it again when it was last read
    /// [`TRACKED_SHARDS_REFRESH`] ago or more and `address` is not known.
    pub fn registered(&self, address: &[u8]) -> bool {
        let mut known = self.known();
        if known.filters.contains(address) {
            return true;
        }
        if known
            .read
            .is_some_and(|at| at.elapsed() < TRACKED_SHARDS_REFRESH)
        {
            return false;
        }
        self.read_registry(&mut known);
        known.filters.contains(address)
    }

    /// [`Self::tracks`] without reading the registry or waiting for another
    /// reader: true while the registry is read or before it was first read.
    fn tracks_now(&self, address: &[u8], held: &HeldBodies) -> bool {
        let known = match self.inner.known.try_lock() {
            Ok(known) => known,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return true,
        };
        if known.read.is_none() || known.filters.contains(address) {
            return true;
        }
        drop(known);
        held.cursor(address).is_some()
    }

    /// Read the registry when it was last read [`TRACKED_SHARDS_REFRESH`] ago
    /// or more, so shards that gained provers are known before their frames
    /// arrive.
    fn refresh_if_due(&self) {
        let mut known = self.known();
        if known
            .read
            .is_none_or(|at| at.elapsed() >= TRACKED_SHARDS_REFRESH)
        {
            self.read_registry(&mut known);
        }
    }

    fn read_registry(&self, known: &mut KnownShards) {
        known.read = Some(Instant::now());
        let executed = self
            .inner
            .hypergraph
            .read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
            .unwrap_or(0);
        match self.inner.registry.get_prover_shard_summaries(executed) {
            Ok(summaries) => {
                known.filters = summaries
                    .into_iter()
                    .map(|summary| summary.filter)
                    .filter(|filter| !filter.is_empty())
                    .collect();
            }
            Err(error) => {
                debug!(%error, "archive ingest: prover registry unreadable; the shards last read stand");
            }
        }
    }

    /// Count a gossiped frame of `bytes` ignored.
    fn ignore(&self, bytes: usize) {
        self.inner.ignored_frames.fetch_add(1, Ordering::Relaxed);
        self.inner
            .ignored_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Summarize the gossiped frames ignored since the last summary, at most
    /// every [`IGNORED_FRAMES_SUMMARY_INTERVAL`].
    fn report_ignored(&self) {
        let mut known = self.known();
        if known
            .reported
            .is_some_and(|at| at.elapsed() < IGNORED_FRAMES_SUMMARY_INTERVAL)
        {
            return;
        }
        let frames = self.inner.ignored_frames.swap(0, Ordering::Relaxed);
        let bytes = self.inner.ignored_bytes.swap(0, Ordering::Relaxed);
        if frames == 0 {
            return;
        }
        let interval_secs = known.reported.map_or(0, |at| at.elapsed().as_secs());
        known.reported = Some(Instant::now());
        info!(frames, bytes, interval_secs, tracked_shards = known.filters.len(),
            scope = "gossip from remote peers",
            action = "none: GLOBAL carries no frame of a shard without allocated provers, and a frame \
                      of a shard that gained provers is asked for when a GLOBAL frame needs it; if \
                      most frames are ignored, report this line",
            "archive ignored gossiped application frames that name no shard it tracks or do not decode");
    }
}

/// `address` in hex for a log line, at most its first 64 bytes: a frame
/// names any address before it is verified.
fn log_address(address: &[u8]) -> String {
    const SHOWN: usize = 64;
    if address.len() <= SHOWN {
        hex::encode(address)
    } else {
        format!(
            "{}… ({} bytes)",
            hex::encode(&address[..SHOWN]),
            address.len()
        )
    }
}

/// What the application frames one thread materialized spent, step by step,
/// since the sum was last taken ([`take_materialize_steps`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaterializeStepSum {
    pub frames: u32,
    /// Frames that carried no request.
    pub empty: u32,
    /// Each materialization whole, from its world-size read to its log line.
    pub total: Duration,
    pub preverify: Duration,
    pub pricing: Duration,
    pub process: Duration,
    /// The commit step: placed-coin fold, accumulator report, CRDT commit.
    pub commit: Duration,
    pub fold: Duration,
    /// The accumulator report, and the state reads it made.
    pub report: Duration,
    pub report_reads: u64,
    /// Whether the frame below is the parent the frame names, and the
    /// cursor's identity.
    pub link_check: Duration,
}

impl MaterializeStepSum {
    /// The materializations' time that no step, nor their CRDT commits'
    /// `crdt` within the commit step, names.
    pub fn unnamed(&self, crdt: Duration) -> Duration {
        let named = self.preverify
            + self.pricing
            + self.process
            + self.fold
            + self.report
            + crdt
            + self.link_check;
        self.total.saturating_sub(named)
    }
}

thread_local! {
    static MATERIALIZE_STEPS: std::cell::RefCell<MaterializeStepSum> =
        std::cell::RefCell::new(MaterializeStepSum::default());
}

fn record_materialize_steps(
    requests: usize,
    took: Duration,
    link_check: Duration,
    steps: &crate::app_engine::MaterializeSteps,
) {
    MATERIALIZE_STEPS.with(|sum| {
        let mut sum = sum.borrow_mut();
        sum.frames += 1;
        sum.empty += u32::from(requests == 0);
        sum.total += took;
        sum.preverify += steps.preverify;
        sum.pricing += steps.pricing;
        sum.process += steps.process;
        sum.commit += steps.commit;
        sum.fold += steps.fold;
        sum.report += steps.report;
        sum.report_reads += steps.report_reads;
        sum.link_check += link_check;
    });
}

/// This thread's application-frame materializations since the sum was last
/// taken, and start it again.
pub fn take_materialize_steps() -> MaterializeStepSum {
    MATERIALIZE_STEPS.with(|sum| std::mem::take(&mut *sum.borrow_mut()))
}

/// Lock `ingest`, marking the wait on this thread's probe when another
/// holds it: GLOBAL execution holds it while it materializes the application
/// frames a GLOBAL frame carries, and the gossip ingest thread waits behind
/// it.
pub fn lock_ingest(
    ingest: &std::sync::Mutex<ArchiveAppShardIngest>,
) -> std::sync::MutexGuard<'_, ArchiveAppShardIngest> {
    match ingest.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            let _wait = quil_types::thread_probe::section(
                quil_types::thread_probe::Section::ArchiveIngestLockWait,
            );
            ingest.lock().unwrap_or_else(|p| p.into_inner())
        }
    }
}

/// One shard frame's materialization this long is logged with its steps.
/// Each such frame takes at least this long, so the line is bounded to one
/// per this interval.
const SLOW_MATERIALIZATION: Duration = Duration::from_secs(5);

/// Ingest a gossiped full `AppShardFrame` (prost bytes) as
/// [`ArchiveAppShardIngest::ingest`] does, verifying it without holding
/// `ingest`, which is held only to read the cursor and to admit.
///
/// The receive loop used to verify every gossiped frame of every shard while
/// it held the ingest, which GLOBAL execution and proposals wait for.
///
/// Only frames of a shard this archive tracks are taken ([`TrackedShards`]).
pub fn ingest_gossiped(
    ingest: &std::sync::Mutex<ArchiveAppShardIngest>,
    verifier: &ArchiveFrameVerifier,
    data: &[u8],
) {
    let lock = || lock_ingest(ingest);
    // Refused unread past the bundles and requests, or storage openings,
    // a frame may carry (`frame_bound`).
    let Some(frame) = crate::frame_bound::decode_frame("archive ingest", data) else {
        return;
    };
    let (address, frame_number) = match frame.header.as_ref() {
        Some(h) if !h.address.is_empty() => (h.address.clone(), h.frame_number),
        _ => {
            debug!("archive ingest: shard frame missing header or empty address — dropping");
            return;
        }
    };
    // Before anything is remembered of it, or the ingest is taken.
    if !verifier.tracked.tracks(&address, &verifier.held_bodies) {
        verifier.tracked.ignore(data.len());
        return;
    }
    {
        let mut guard = lock();
        let held = match guard.materialized_height(&address) {
            Ok(height) => height,
            Err(error) => {
                if let Some(attempts) = crate::bounded_warn::due(
                    "archive ingest deferred: materialized cursor",
                    &[],
                    &[],
                ) {
                    warn!(attempts, error = %error, "archive ingest deferred: materialized cursor unavailable");
                }
                return;
            }
        };
        debug!(
            frame = frame_number,
            held,
            address = %hex::encode(&address),
            "archive ingest: received a full app-shard frame"
        );
        // Already materialized (or older): ignore, unless this archive owes
        // the frame's body, which is then checked and served, never executed.
        if frame_number <= held && !guard.wants_owed_body(&address, &frame) {
            return;
        }
    }
    if let Some(anchor) = verifier.missing_anchor(&frame) {
        lock().await_anchor(&address, frame_number, anchor);
        return;
    }
    match verifier.check(&frame) {
        FrameCheck::Admit { certified } => lock().admit_verified(frame, certified),
        FrameCheck::AwaitExecution { anchor, executed } => {
            lock().await_execution(&address, frame_number, anchor, executed);
        }
        FrameCheck::Refused => {}
    }
}

/// What [`admit_fetched`] made of the frames one endpoint served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchedFrames {
    /// The frame asked for was admitted, or waits for its GLOBAL anchor to
    /// be stored.
    Admitted,
    /// The frame asked for failed verification.
    Refused,
    /// The frame asked for waits for GLOBAL execution to reach `anchor`
    /// ([`FrameCheck::AwaitExecution`]). Not recovered from this endpoint:
    /// another may serve a copy that verifies now.
    AwaitsExecution { anchor: u64, executed: u64 },
    /// The frame asked for has no certificate, and no frame this archive has
    /// makes it final. Unless preparing it found its certified descendant,
    /// this endpoint may have made it up: another may serve the shard's own.
    Held,
    /// As [`Self::Held`], and a frame of the run above it was refused: this
    /// endpoint's run cannot make the frame final, but another's may.
    RunRefused,
}

/// Whether the gap fetch asks its next source for a frame after the copy one
/// source served (this archive's store included) was refused, given the
/// error preparing that copy returned, if any. Only a copy that cannot be
/// verified yet ends the round: its storage registrations, certified
/// descendant or GLOBAL anchor were unavailable, which any other copy waits
/// for too, and the ingest asks again later. A copy that verification
/// refused says nothing about the others.
///
/// Three archives had stored frame 16207 of shard …091000 as certified by
/// generation 46, before that session ended at 16206. Generation 47's
/// frame 16207, which GLOBAL executed, verified, but each retry refused the
/// stored copy as outside its session's terminal checkpoint and ended the
/// round there, never asking the endpoints serving the other copy; GLOBAL
/// halted at 944,910 (2026-10-27).
pub fn gap_fetch_asks_next_source(prepare_error: Option<&quil_types::error::QuilError>) -> bool {
    use quil_types::error::QuilError;
    prepare_error.is_none_or(|error| {
        !matches!(
            error,
            QuilError::ExecutionUnavailable(_)
                | QuilError::NotFound(_)
                | QuilError::Store(_)
                | QuilError::Io(_)
                | QuilError::P2p(_)
                | QuilError::Internal(_)
                | QuilError::SyncRootsDiffer(_)
        )
    })
}

/// Check the frames a gap fetch recovered from one endpoint (the frame asked
/// for first, then the run up to its certified descendant) and admit them to
/// `ingest`, which is held only to admit.
pub fn admit_fetched(
    ingest: &std::sync::Mutex<ArchiveAppShardIngest>,
    verifier: &ArchiveFrameVerifier,
    address: &[u8],
    frames: Vec<AppShardFrame>,
) -> FetchedFrames {
    let lock = || lock_ingest(ingest);
    let mut outcome = FetchedFrames::Admitted;
    // The frame asked for, when only a frame after it can make it final.
    let mut uncertified = None;
    let mut refused_above = false;
    for (index, frame) in frames.into_iter().enumerate() {
        let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        if let Some(anchor) = verifier.missing_anchor(&frame) {
            lock().await_anchor(address, number, anchor);
            continue;
        }
        match verifier.check(&frame) {
            // Not the frame GLOBAL sequences there: the next endpoint is asked.
            FrameCheck::Admit { .. } if lock().refuses_sibling(&frame) => {
                if index == 0 {
                    return FetchedFrames::Refused;
                }
                refused_above = true;
            }
            FrameCheck::Admit { certified } => {
                lock().admit_verified(frame, certified);
                if index == 0 && !certified {
                    uncertified = Some(number);
                }
            }
            FrameCheck::AwaitExecution { anchor, executed } => {
                lock().await_execution(address, number, anchor, executed);
                if index == 0 {
                    outcome = FetchedFrames::AwaitsExecution { anchor, executed };
                }
            }
            FrameCheck::Refused if index == 0 => return FetchedFrames::Refused,
            FrameCheck::Refused => refused_above = true,
        }
    }
    if uncertified.is_some_and(|number| !lock().recovered(address, number)) {
        return if refused_above {
            FetchedFrames::RunRefused
        } else {
            FetchedFrames::Held
        };
    }
    outcome
}

#[cfg(test)]
thread_local! {
    /// This thread's [`frame_identity`] hashes, by the output hashed.
    static FRAME_HASHES: std::cell::RefCell<HashMap<Vec<u8>, usize>> = Default::default();
}

/// A shard frame's identity, `Poseidon(output)`: what its certificate signs
/// and what its child names as `parent_selector`.
fn frame_identity(header: &quil_types::proto::global::FrameHeader) -> Option<[u8; 32]> {
    #[cfg(test)]
    FRAME_HASHES.with(|hashes| {
        *hashes
            .borrow_mut()
            .entry(header.output.clone())
            .or_default() += 1;
    });
    quil_crypto::poseidon::hash_bytes_to_32(&header.output).ok()
}

/// The `requests_root` of a frame with no requests: zero bytes, 32 on the
/// forest path and 64 on the legacy one ([`compute_requests_root`]).
pub fn requests_root_is_empty(root: &[u8]) -> bool {
    matches!(root.len(), 32 | 64) && root.iter().all(|&byte| byte == 0)
}

/// Frames above a gap-fetched frame without a certificate that the gap
/// fetch follows to the certified descendant making it final: as many as
/// the ingest holds without one.
const MAX_LINKED_RUN: usize = MAX_HELD_FRAMES_PER_SHARD;

/// Check the header of a frame without a certificate whose body a gap fetch
/// drops. A missing anchor is this node's lack, not the endpoint's
/// ([`gap_fetch_asks_next_source`]).
fn check_dropped(
    validator: &BlsAppFrameValidator,
    frame: &AppShardFrame,
) -> quil_types::error::Result<()> {
    use quil_types::error::QuilError;
    if let Some((anchor, _)) = validator.missing_global_anchor(frame) {
        return Err(QuilError::ExecutionUnavailable(format!(
            "a frame below the certified descendant is anchored to GLOBAL frame {anchor}, not held"
        )));
    }
    if !validator.validate_linked_without_storage(frame)? {
        return Err(QuilError::InvalidArgument(
            "a frame below the certified descendant is invalid".into(),
        ));
    }
    Ok(())
}

/// What [`crate::frame_validator::app_frame_links_to_child`] reads of a
/// parent, without the rest of its header, which is as large as the peer that
/// served it chose.
fn link_of(header: quil_types::proto::global::FrameHeader) -> AppShardFrame {
    AppShardFrame {
        header: Some(quil_types::proto::global::FrameHeader {
            address: header.address,
            frame_number: header.frame_number,
            rank: header.rank,
            output: header.output,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The certified descendant that ends a gap-fetched `run`, whose body may
/// have been `dropped`, and the frames below it.
fn descendant_of<'a>(
    run: &'a [AppShardFrame],
    dropped: Option<&'a AppShardFrame>,
) -> (&'a AppShardFrame, &'a [AppShardFrame]) {
    match dropped {
        Some(descendant) => (descendant, run),
        None => run.split_last().expect("the run holds the fetched frame"),
    }
}

/// Prepare the historical storage registrations a gap-fetched frame's
/// validation needs ([`BlsAppFrameValidator::prepare_storage_history`]),
/// returning the frames to hand the ingest and whether preparing succeeded.
///
/// A frame without a certificate is final only through a certified
/// descendant, and its registrations are fetched only once that descendant's
/// certificate and every link down to the frame check out, as a member's
/// archive replay does. The run up to the descendant comes from `fetch` and
/// is handed over with the frame. The gap fetch used to prepare certified
/// frames only, so the ingest refused such a frame on every retry and never
/// asked for its descendant: one archive sat at GLOBAL 870,123 for 20 hours
/// on frames 291–292 of a shard (2026-10-12).
///
/// The frames above the one asked for are kept while what they take decoded
/// fits `MAX_REPLAY_CHAIN_BYTES`, header included, as a replay's chain must.
/// Past it the header is checked, which is all that authenticates the frames
/// below, and only what the next frame links to is kept of it ([`link_of`]).
/// The frame is not handed over: the ingest asks for it on its own, as it
/// does for any frame it lacks. Refusing the run instead would leave the
/// archive below a frame it can never prepare. The run was bounded by count
/// only, so one peer could make each fetch hold 33 frames of any size.
pub async fn prepare_gap_fetched<F, Fut>(
    validator: &BlsAppFrameValidator,
    frame: AppShardFrame,
    mut fetch: F,
) -> (Vec<AppShardFrame>, quil_types::error::Result<()>)
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Option<AppShardFrame>>,
{
    use quil_types::error::QuilError;
    // A sealed session's last frame has no certificate of its own and no
    // certified frame after it; the digest GLOBAL committed for it
    // authenticates it instead. Its registrations were never prepared: the
    // search for a descendant stopped first, and validation then refused it
    // where this archive no longer resolves its GLOBAL anchor's registrations
    // locally, so the frame the committed-tip request fetched was never held
    // or served.
    if !has_certificate(&frame) && validator.committed_by_global(&frame) {
        let prepared = validator.prepare_storage_history_of_linked(&frame).await;
        return (vec![frame], prepared);
    }
    let mut run = vec![frame];
    // The last frame followed, when its body was dropped: its header if
    // certified, which ends the run, else its link.
    let mut dropped: Option<AppShardFrame> = None;
    let mut room = crate::frame_validator::MAX_REPLAY_CHAIN_BYTES as u64;
    let mut followed = 0;
    while let Some(parent) = dropped
        .as_ref()
        .or(run.last())
        .filter(|frame| !has_certificate(frame))
        .and_then(|frame| frame.header.as_ref())
    {
        let number = parent.frame_number + 1;
        if followed == MAX_LINKED_RUN {
            return (
                run,
                Err(QuilError::ExecutionUnavailable(format!(
                    "no certified descendant within {MAX_LINKED_RUN} frames"
                ))),
            );
        }
        let Some(child) = fetch(number).await else {
            return (
                run,
                Err(QuilError::ExecutionUnavailable(format!(
                    "certified descendant unavailable: frame {number} not fetched"
                ))),
            );
        };
        if !child
            .header
            .as_ref()
            .is_some_and(|child| crate::frame_validator::app_frame_links_to_child(parent, child))
        {
            return (
                run,
                Err(QuilError::InvalidArgument(format!(
                    "fetched frame {number} does not link to the frame below it"
                ))),
            );
        }
        followed += 1;
        if let Some(bytes) = crate::frame_bound::decoded_within(&child, room) {
            room -= bytes;
            run.push(child);
            dropped = None;
            continue;
        }
        let child = crate::frame_validator::without_body(child);
        // Its output binds its parent, so it is checked before the rest of its
        // header goes too.
        dropped = if has_certificate(&child) {
            Some(child)
        } else {
            let check = validator.clone();
            let (child, sound) = checked(child, move |child| check_dropped(&check, child)).await;
            if let Err(error) = sound {
                return (run, Err(error));
            }
            child.header.map(link_of)
        };
    }
    let check = validator.clone();
    let ((run, dropped), certified) = checked((run, dropped), move |(run, dropped)| {
        let (descendant, linked) = descendant_of(run, dropped.as_ref());
        Ok::<_, QuilError>(
            linked.is_empty() || check.validate_certified_without_storage(descendant)?,
        )
    })
    .await;
    let prepared = async {
        if !certified? {
            return Err(QuilError::InvalidSignature(
                "certified descendant of a gap-fetched frame is invalid".into(),
            ));
        }
        let (descendant, linked) = descendant_of(&run, dropped.as_ref());
        validator.prepare_storage_history(descendant).await?;
        for frame in linked.iter().rev() {
            validator.prepare_storage_history_of_linked(frame).await?;
        }
        Ok(())
    }
    .await;
    (run, prepared)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use quil_types::proto::global::FrameHeader;

    pub(crate) mod held;
    mod held_chain;
    mod run_bytes;

    fn fixture() -> (
        ArchiveAppShardIngest,
        Arc<quil_hypergraph::testing::MemStore>,
    ) {
        fixture_with_clock(None)
    }

    /// The fixture, serving from `clock` when given.
    fn fixture_with_clock(
        clock: Option<Arc<dyn quil_types::store::ClockStore>>,
    ) -> (
        ArchiveAppShardIngest,
        Arc<quil_hypergraph::testing::MemStore>,
    ) {
        let store = Arc::new(quil_hypergraph::testing::MemStore::new());
        let inclusion = Arc::new(quil_types::crypto::NoopInclusionProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            inclusion,
        ));
        (fixture_over(crdt, clock), store)
    }

    /// The fixture over the GLOBAL state `crdt`, serving from `clock` when given.
    fn fixture_over(
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        clock: Option<Arc<dyn quil_types::store::ClockStore>>,
    ) -> ArchiveAppShardIngest {
        fixture_with_registry(
            crdt,
            clock,
            Arc::new(crate::test_support::TestProverRegistry::new()),
        )
    }

    /// [`fixture_over`] with the prover registry `registry`.
    fn fixture_with_registry(
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        clock: Option<Arc<dyn quil_types::store::ClockStore>>,
        registry: Arc<crate::test_support::TestProverRegistry>,
    ) -> ArchiveAppShardIngest {
        let inclusion = Arc::new(quil_types::crypto::NoopInclusionProver);
        let crypto = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            inclusion.clone(),
            crypto.key_manager,
            crdt.clone(),
            crypto.circuit_compiler,
            crypto.clock_store.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            false,
        ));
        ArchiveAppShardIngest::new(
            registry,
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            manager,
            inclusion,
            crdt,
            clock.unwrap_or(crypto.clock_store),
        )
    }

    /// GLOBAL state in which `filter`'s first session sealed at frame
    /// `frame` with checkpoint digest `digest`, and its successor is based
    /// there without a frame of its own.
    fn sealed_global(
        filter: &[u8],
        frame: u64,
        digest: [u8; 32],
    ) -> Arc<quil_hypergraph::HypergraphCrdt> {
        sealed_sessions(filter, &[(frame, digest)]).0
    }

    /// GLOBAL state in which `filter`'s sessions sealed one after another,
    /// generation 1 first, each at its `seals` entry's frame with that
    /// checkpoint digest; the head is based at the last seal without a
    /// frame of its own. Returns the state and each successor, by seal.
    fn sealed_sessions(
        filter: &[u8],
        seals: &[(u64, [u8; 32])],
    ) -> (
        Arc<quil_hypergraph::HypergraphCrdt>,
        Vec<quil_cw_consensus::handoff::Session>,
    ) {
        let global = global_without_sessions();
        let successors = seal_sessions(&global, &committee(), filter, seals);
        (global, successors)
    }

    /// GLOBAL state committed at frame 1 without a session.
    fn global_without_sessions() -> Arc<quil_hypergraph::HypergraphCrdt> {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        global.commit_with_global_cursor(1, &cursor).unwrap();
        global
    }

    fn committee() -> Vec<quil_crypto::FalconSigner> {
        (0..3)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect()
    }

    fn sorted_keys(signers: &[quil_crypto::FalconSigner]) -> Vec<Vec<u8>> {
        use quil_types::crypto::Signer as _;
        let mut keys: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        keys.sort();
        keys
    }

    /// The checkpoint digest [`seal_sessions`] takes for a session that seals
    /// at its base, never having run.
    const NEVER_RAN: [u8; 32] = [0; 32];

    /// [`sealed_sessions`] of one more shard, `filter`, in `global`.
    fn seal_sessions(
        global: &Arc<quil_hypergraph::HypergraphCrdt>,
        signers: &[quil_crypto::FalconSigner],
        filter: &[u8],
        seals: &[(u64, [u8; 32])],
    ) -> Vec<quil_cw_consensus::handoff::Session> {
        use quil_cw_consensus::handoff::{Checkpoint, Seal, Session};
        use quil_execution::global_intrinsic::handoff::{
            self, CertificateSubmission, DesiredCommittee,
        };
        let members = sorted_keys(signers);
        let mut source = Session {
            chain_id: [7; 32],
            filter: filter.to_vec(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members: members.clone(),
        };
        let state = quil_execution::hypergraph_state::HypergraphState::new(global.clone());
        let commit = |number| {
            state.commit().unwrap();
            state.abort();
            global
                .commit_with_global_cursor(
                    number,
                    &quil_store::encoding::global_materialized_cursor_key(),
                )
                .unwrap();
        };
        let mut at = handoff::CommittedView::capture(global).unwrap().frame() + 1;
        handoff::initialize(&state, at, &source).unwrap();
        commit(at);
        let mut successors = Vec::new();
        at += 1;
        for &(frame, digest) in seals {
            let ran = digest != NEVER_RAN;
            let digest = if ran { digest } else { source.genesis };
            let request = handoff::schedule(
                &state,
                at,
                vec![filter.to_vec()],
                vec![DesiredCommittee {
                    filter: filter.to_vec(),
                    members: members.clone(),
                }],
            )
            .unwrap();
            commit(at);
            let seal = Seal {
                request: request.id().unwrap(),
                session: source.id().unwrap(),
                view: 9,
                checkpoint: Checkpoint {
                    frame,
                    view: if ran { 5 } else { 0 },
                    digest,
                    state_roots: [[1; 32]; 4],
                    history_root: [0; 32],
                },
            };
            let certificate = crate::test_support::certify_seal(&source, signers, &seal);
            if ran {
                handoff::record_session_tip(&state, at + 1, &seal.session, &seal.checkpoint)
                    .unwrap();
            }
            assert!(handoff::apply_submission(
                &state,
                at + 1,
                &CertificateSubmission { seal, certificate }
            )
            .unwrap());
            commit(at + 1);
            source = handoff::head(&state, filter).unwrap().unwrap();
            assert_eq!(
                (source.generation, source.base_frame),
                (successors.len() as u64 + 2, frame),
                "premise: the successor is based at the seal"
            );
            successors.push(source.clone());
            at += 2;
        }
        if let Some(&(frame, _)) = seals.last() {
            assert_eq!(
                crate::app_handoff::committed_tip(global, filter).unwrap(),
                Some(frame)
            );
        }
        successors
    }

    /// A capture that calls `on_read` before each record it reads.
    struct WatchedCapture {
        inner: Arc<dyn quil_types::store::SnapshotReadable>,
        on_read: Arc<dyn Fn() + Send + Sync>,
    }

    impl quil_types::store::SnapshotReadable for WatchedCapture {
        fn load_tree_blob(
            &self,
            set: &str,
            phase: &str,
            shard: &quil_types::store::ShardKey,
        ) -> quil_types::error::Result<Option<Vec<u8>>> {
            self.inner.load_tree_blob(set, phase, shard)
        }

        fn read_record(&self, key: &[u8]) -> quil_types::error::Result<Option<Vec<u8>>> {
            self.inner.read_record(key)
        }

        fn load_vertex_underlying_raw(
            &self,
            set: &str,
            phase: &str,
            shard: &quil_types::store::ShardKey,
            key: &[u8],
        ) -> quil_types::error::Result<Option<Vec<u8>>> {
            (self.on_read)();
            self.inner
                .load_vertex_underlying_raw(set, phase, shard, key)
        }
    }

    /// `global`'s committed state, whose views call `on_read` before each
    /// point read of a record: two for one that exists.
    fn watched(
        global: Arc<quil_hypergraph::HypergraphCrdt>,
        on_read: impl Fn() + Send + Sync + 'static,
    ) -> Arc<quil_hypergraph::HypergraphCrdt> {
        let on_read: Arc<dyn Fn() + Send + Sync> = Arc::new(on_read);
        let store = quil_hypergraph::testing::MemStore::new();
        store.capture_from(move || {
            let inner = global.capture_whole_snapshot(&[0xff; 32])?.snapshot;
            let on_read = on_read.clone();
            Ok(Some(Arc::new(WatchedCapture { inner, on_read })))
        });
        Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(store),
            Arc::new(quil_hypergraph::testing::StubProver),
        ))
    }

    /// A registry in which provers serve `filters`.
    fn registry_serving(filters: &[Vec<u8>]) -> Arc<crate::test_support::TestProverRegistry> {
        let registry = crate::test_support::TestProverRegistry::new();
        let summary = |filter: &Vec<u8>| quil_types::consensus::ProverShardSummary {
            filter: filter.clone(),
            status_counts: HashMap::new(),
            total_size: 1,
        };
        registry.set_summaries(filters.iter().map(summary).collect());
        Arc::new(registry)
    }

    /// Refused frames of two shards: a line for each shard's certified ones,
    /// one for all uncertified ones, whatever shards they name, and every
    /// occurrence left out still at debug.
    #[test]
    fn a_refused_frames_line_is_keyed_by_its_certified_shard() {
        let (ingest, _store) = fixture();
        let verifier = ingest.verifier();
        let frame = |shard: u8, certified: bool| {
            let mut frame = verified_frame(&[shard; 32], 5);
            if certified {
                frame.header.as_mut().unwrap().public_key_signature_bls48581 =
                    Some(quil_types::proto::keys::Bls48581AggregateSignature {
                        signature: vec![1; 3],
                        ..Default::default()
                    });
            }
            frame
        };
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install_at(tracing::Level::DEBUG);
        let mut checked = 0;
        let mut warned_after = |shard, certified| {
            checked += 1;
            assert!(matches!(
                verifier.check(&frame(shard, certified)),
                FrameCheck::Refused
            ));
            let lines = logs.lines_with("rejecting");
            assert_eq!(lines.len(), checked, "INGEST-DEBUG: {lines:?}");
            lines.iter().filter(|line| line.contains(" WARN ")).count()
        };
        assert_eq!(warned_after(1, false), 1);
        assert_eq!(warned_after(2, false), 1, "INGEST-KEY uncertified");
        assert_eq!(warned_after(1, true), 2, "INGEST-KEY certified");
        assert_eq!(warned_after(2, true), 3, "INGEST-KEY second shard");
        assert_eq!(warned_after(2, true), 3);
    }

    /// Two shards whose frames the store refuses get a line each.
    #[test]
    fn a_refused_serving_write_is_one_line_per_shard() {
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _store) = fixture_with_clock(Some(clock.clone()));
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        for shard in [1u8, 1, 2, 2] {
            let mut frame = verified_frame(&[shard; 32], 5);
            frame.header.as_mut().unwrap().output = vec![5; 32];
            clock.fail_next_shard_stage();
            assert!(ingest.store_body(&frame).is_none());
        }
        let warned = logs.lines_with("storing a verified shard frame");
        assert_eq!(warned.len(), 2, "SERVING-KEY: {warned:?}");
    }

    // These fixtures enter after certificate validation to exercise the gap
    // queue and the actual materializer/cursor commit independently of crypto.
    fn verified_frame(filter: &[u8], number: u64) -> AppShardFrame {
        AppShardFrame {
            header: Some(FrameHeader {
                address: filter.to_vec(),
                frame_number: number,
                ..Default::default()
            }),
            requests: Vec::new(),
            storage_attestation: None,
        }
    }

    /// An archive ingest holding frames 1 and 2 of `filter`'s [`chain`] and,
    /// at 3, another frame than the chain's, with the chain's frame 3: the
    /// frame a GLOBAL proposal's header names there. Each header carries a
    /// requests root and state roots, as a proposal's does.
    pub(crate) fn ingest_holding_another_frame(
        filter: &[u8],
    ) -> (ArchiveAppShardIngest, AppShardFrame) {
        let mut frames = chain(filter, 3);
        for frame in &mut frames {
            let header = frame.header.as_mut().unwrap();
            header.requests_root = vec![0x01; 32];
            header.state_roots = vec![vec![0; 32]; 4];
        }
        let mut other = frames[2].clone();
        other.header.as_mut().unwrap().output = vec![0xb3; 32];
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        for frame in [&frames[0], &frames[1], &other] {
            ingest.admit(filter, frame.clone(), true);
        }
        (ingest, frames[2].clone())
    }

    /// Admit `frame` of `filter` to `ingest`, certified.
    pub(crate) fn admit_certified(
        ingest: &mut ArchiveAppShardIngest,
        filter: &[u8],
        frame: AppShardFrame,
    ) {
        ingest.admit(filter, frame, true);
    }

    /// Frames `1..=to` of one shard, each naming the one before it.
    fn chain(filter: &[u8], to: u64) -> Vec<AppShardFrame> {
        let mut frames: Vec<AppShardFrame> = Vec::new();
        for number in 1..=to {
            let mut frame = verified_frame(filter, number);
            let header = frame.header.as_mut().unwrap();
            header.rank = number * 2;
            header.output = vec![number as u8; 32];
            if let Some(parent) = frames.last() {
                header.parent_selector = quil_crypto::poseidon::hash_bytes_to_32(
                    &parent.header.as_ref().unwrap().output,
                )
                .unwrap()
                .to_vec();
            }
            frames.push(frame);
        }
        frames
    }

    /// A recorded sealed state is indexed as soon as the shard's sealed frame
    /// is applied, before any GLOBAL frame executes: one GLOBAL frame can
    /// bring more of the shard's frames than a lookup searches back over.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_applied_sealed_frame_is_indexed_before_the_next_global_frame() {
        let app = quil_execution::domains::QUIL_TOKEN;
        let filter = [app.as_slice(), &[0, 1, 0]].concat();
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.set_unified_tree(true);
        let location = quil_hypergraph::Location {
            app_address: app,
            data_address: [1; 32],
        };
        crdt.add_vertex(&location, b"sealed").unwrap();
        crdt.commit(1).unwrap();
        let root: [u8; 32] = crdt
            .sub_shard_commitment_for_filter("vertex", "adds", &filter)
            .try_into()
            .unwrap();
        let key = quil_store::encoding::owed_sealed_shards_key();
        let sealed = quil_hypergraph::SealedShard {
            filter: filter.clone(),
            generation: 1,
            sealed_frame: 2,
            recorded_at: 1,
            roots: [root, [0; 32], [0; 32], [0; 32]],
        };
        crdt.settle_sealed_shards(&key, 1, &[sealed], &[], &[])
            .unwrap();

        let mut ingest = fixture_over(crdt.clone(), None).sequenced();
        for frame in chain(&filter, 2) {
            ingest.admit(&filter, frame, true);
        }
        let settled = |ingest: &mut ArchiveAppShardIngest, through| {
            assert!(ingest.materialize_through(&filter, through).unwrap());
            let entry = quil_types::store::HypergraphStore::get_root_version(
                store.as_ref(),
                "vertex",
                "adds",
                &filter,
                &root,
            );
            let owed = crdt.owed_sealed_shards(&key).unwrap().unwrap().len();
            (entry.unwrap().is_some(), owed)
        };
        assert_eq!(settled(&mut ingest, 1), (false, 1), "not applied yet");
        assert_eq!(settled(&mut ingest, 2), (true, 0), "applied");
    }

    /// The step sum of materialized frames names the commit step's parts and
    /// the link check, and what no step names.
    #[tokio::test(flavor = "multi_thread")]
    async fn materialized_frames_name_the_time_of_their_steps() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, _) = fixture();
        for frame in chain(&filter, 3) {
            ingest.admit(&filter, frame, true);
        }
        let _ = take_materialize_steps();
        let _ = quil_hypergraph::take_commit_timing();
        ingest.retry_pending();
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
        let steps = take_materialize_steps();
        let crdt = quil_hypergraph::take_commit_timing().total();
        assert_eq!((steps.frames, steps.empty), (3, 3));
        for (step, took) in [
            ("fold", steps.fold),
            ("report", steps.report),
            ("link_check", steps.link_check),
        ] {
            assert!(took > Duration::ZERO, "step_timed: {step} took no time");
        }
        assert!(
            steps.fold + steps.report + crdt <= steps.commit,
            "the commit step holds its parts: {steps:?}"
        );
        let named = steps.preverify + steps.pricing + steps.process;
        let named = named + steps.fold + steps.report + crdt + steps.link_check;
        assert_eq!(
            named + steps.unnamed(crdt),
            steps.total,
            "steps_sum_to_the_total: {steps:?}"
        );
    }

    /// A held frame is hashed once to materialize it; where the chain's
    /// headers name the frames, reading the chain hashes each copy once more
    /// and the header the GLOBAL frame carries.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_frame_is_hashed_once_to_materialize() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let frames = chain(&filter, top);
        let hashes = |ingest: &mut ArchiveAppShardIngest, vouched: &HashMap<_, _>| {
            FRAME_HASHES.with(|hashes| hashes.borrow_mut().clear());
            assert!(ingest
                .materialize_in_order(&filter, top, vouched, None)
                .unwrap());
            FRAME_HASHES.with(|hashes| {
                let hashes = hashes.borrow();
                let of = |frame: &AppShardFrame| {
                    let output = &frame.header.as_ref().unwrap().output;
                    hashes.get(output).copied().unwrap_or(0)
                };
                frames[1..].iter().map(of).collect::<Vec<usize>>()
            })
        };
        let held = || {
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            let mut ingest = fixture_with_clock(Some(clock)).0.sequenced();
            ingest.admit(&filter, frames[0].clone(), true);
            assert!(ingest.materialize_through(&filter, 1).unwrap());
            for frame in &frames[1..] {
                ingest.admit(&filter, frame.clone(), true);
            }
            ingest
        };
        let gossiped = hashes(&mut held(), &HashMap::new());
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        let sequenced = hashes(&mut held(), &vouched);
        println!("REACH frame hashes gossiped {gossiped:?} sequenced {sequenced:?}");
        assert_eq!(
            (gossiped, sequenced),
            (vec![1, 1, 1, 1], vec![2, 2, 2, 3]),
            "frame_hashed_again"
        );
    }

    /// Where the held copy is dropped for the frame the chain names, that
    /// frame's identity is used, not the dropped copy's.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dropped_siblings_replacement_has_its_own_identity() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, frames, sibling) = sibling_fixture(&filter, 2, 2);
        ingest.skip_header_authentication = true;
        ingest.empty_body_grace = Duration::ZERO;
        ingest
            .missing_since
            .insert(filter.clone(), (2, Instant::now(), false));
        let header = quil_types::proto::global::FrameHeader {
            requests_root: vec![0; 32],
            ..frames[1].header.clone().unwrap()
        };
        let named = identity_of(&frames[1]);
        assert_ne!(named, identity_of(&sibling), "premise");
        let vouched = HashMap::from([(2, header)]);
        let committed = ingest.committed_once();
        let next = ingest
            .next_frame(&filter, 2, Some(named), &vouched, &committed)
            .expect("rebuilt from the vouched header");
        assert_eq!(dropped_frames(&ingest, &filter), vec![2]);
        assert_eq!(next.frame.header, vouched.get(&2).cloned(), "premise");
        println!("REACH replacement identity");
        assert_eq!(
            next.identity,
            Some(named),
            "replacement_identity: the dropped copy's was kept"
        );
    }

    /// A frame the committee notarized and a certified descendant finalized
    /// has no certificate of its own. It is held until a certified frame
    /// links to it, then materialized in order; one that does not link never is.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_uncertified_frame_is_admitted_only_under_a_certified_descendant() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 5);
        let buffered = |ingest: &ArchiveAppShardIngest| {
            let mut numbers: Vec<u64> = ingest
                .buffered
                .get(&filter)
                .map_or(Vec::new(), |m| m.keys().copied().collect());
            numbers.sort();
            numbers
        };

        // The ancestor first: held, then promoted by its certified child.
        let (mut ingest, _) = fixture();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[1].clone(), false);
        assert_eq!(buffered(&ingest), vec![1]);
        ingest.admit(&filter, frames[2].clone(), true);
        assert_eq!(buffered(&ingest), vec![1, 2, 3]);
        ingest.retry_pending();
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);

        // The child first: the ancestor is buffered on arrival. A chain of
        // two held frames is promoted by one certified descendant.
        let (mut ingest, _) = fixture();
        ingest.admit(&filter, frames[2].clone(), true);
        ingest.admit(&filter, frames[1].clone(), false);
        assert_eq!(buffered(&ingest), vec![2, 3]);
        let (mut ingest, _) = fixture();
        ingest.admit(&filter, frames[1].clone(), false);
        ingest.admit(&filter, frames[2].clone(), false);
        ingest.admit(&filter, frames[3].clone(), true);
        assert_eq!(buffered(&ingest), vec![2, 3, 4]);

        // An impostor at the same height never links, whatever arrives.
        let (mut ingest, _) = fixture();
        let mut impostor = frames[1].clone();
        impostor.header.as_mut().unwrap().output = vec![0xee; 32];
        ingest.admit(&filter, impostor, false);
        ingest.admit(&filter, frames[2].clone(), true);
        assert_eq!(buffered(&ingest), vec![3]);

        // A held run asks for the certified frame above it, not for itself.
        let (mut ingest, _) = fixture();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        ingest = ingest.with_gap_fetch(tx);
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[4].clone(), true);
        ingest.admit(&filter, frames[1].clone(), false);
        ingest.admit(&filter, frames[2].clone(), false);
        ingest.retry_pending();
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 1);
        assert_eq!(rx.try_recv().unwrap(), (filter.clone(), 4));
    }

    /// An admitted frame is stored where the archive serves shard frames from,
    /// whether gossiped or recovered by the gap fetch. A frame without a
    /// certificate is stored only once a certified frame links to it, and an
    /// impostor at its height never is.
    #[tokio::test(flavor = "multi_thread")]
    async fn admitted_frames_are_stored_for_serving() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (mut ingest, _) = fixture_with_clock(Some(clock.clone()));
        let served = |number| clock.get_shard_clock_frame(&filter, number, false).ok();
        ingest.admit(&filter, frames[0].clone(), true);
        assert_eq!(served(1), Some(frames[0].clone()));
        let mut impostor = frames[1].clone();
        impostor.header.as_mut().unwrap().output = vec![0xee; 32];
        ingest.admit(&filter, impostor, false);
        ingest.admit(&filter, frames[1].clone(), false);
        assert_eq!(served(2), None, "held until a certified frame links to it");
        ingest.admit(&filter, frames[2].clone(), true);
        assert_eq!(served(2), Some(frames[1].clone()));
        assert_eq!(served(3), Some(frames[2].clone()));
        assert_eq!(
            clock.get_latest_shard_clock_frame(&filter).unwrap(),
            frames[2]
        );

        // The gap fetch admits what it recovered above the cursor, a frame of
        // a committed range say, through `admit_verified`: stored for
        // serving, one without a certificate once its certified descendant
        // follows, and materialized only when GLOBAL sequences it.
        let frames = chain(&filter, 6);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let mut ingest = ingest.sequenced().rebuilding_at_once_from(&filter, 3);
        let served = |number| clock.get_shard_clock_frame(&filter, number, false).ok();
        ingest.admit_verified(frames[4].clone(), false);
        assert_eq!(served(5), None, "held until a certified frame links to it");
        ingest.admit_verified(frames[5].clone(), true);
        assert_eq!(served(5), Some(frames[4].clone()));
        assert_eq!(served(6), Some(frames[5].clone()));
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
    }

    /// A sealed session's last frame has no certificate of its own and no
    /// certified frame after it, so it was held and never served, and every
    /// successor replaying to the seal stopped one frame short (…091f80,
    /// frame 4693, 2026-10-20). Held at GLOBAL's committed tip under the
    /// digest the seal committed, it is served, still neither buffered nor
    /// materialized; an impostor at that height never is.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_frame_global_committed_is_stored_for_serving() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest =
            fixture_over(sealed_global(&filter, 3, sealed), Some(clock.clone())).sequenced();
        let served = |number| clock.get_shard_clock_frame(&filter, number, false).ok();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[1].clone(), true);
        let mut impostor = frames[2].clone();
        impostor.header.as_mut().unwrap().output = vec![0xee; 32];
        ingest.admit(&filter, impostor, false);
        ingest.retry_pending();
        assert_eq!(
            served(3),
            None,
            "an impostor at the committed tip is never served"
        );
        ingest.admit(&filter, frames[2].clone(), false);
        assert_eq!(served(3), None, "held");
        ingest.retry_pending();
        assert_eq!(served(3), Some(frames[2].clone()));
        assert_eq!(
            clock.get_latest_shard_clock_frame(&filter).unwrap(),
            frames[2]
        );
        assert!(ingest.is_held(&filter, 3), "still held");
        assert!(
            ingest
                .buffered
                .get(&filter)
                .is_some_and(|buffered| !buffered.contains_key(&3)),
            "never buffered"
        );
        ingest.retry_pending();
        assert_eq!(served(3), Some(frames[2].clone()));

        // Under any other committed digest, nothing held is served.
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest =
            fixture_over(sealed_global(&filter, 3, [0x33; 32]), Some(clock.clone())).sequenced();
        ingest.admit(&filter, frames[2].clone(), false);
        ingest.retry_pending();
        assert!(clock.get_shard_clock_frame(&filter, 3, false).is_err());
    }

    /// A sealed session's last frame stays held: its successor's first frame
    /// names the session's genesis, so no certified frame links to it. GLOBAL's
    /// sequencing takes it under the digest the seal committed and serves it,
    /// so the GLOBAL frame sequencing the successor does not wait on it forever
    /// (…091f80, frame 4693, GLOBAL frame 935144, 2026-10-25); an impostor at
    /// that height never is taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn sequencing_takes_the_sealed_last_frame_global_committed() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let mut frames = chain(&filter, 4);
        frames[3].header.as_mut().unwrap().parent_selector = vec![0x5e; 32];
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest =
            fixture_over(sealed_global(&filter, 3, sealed), Some(clock.clone())).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[1].clone(), true);
        let mut impostor = frames[2].clone();
        impostor.header.as_mut().unwrap().output = vec![0xee; 32];
        ingest.admit(&filter, impostor, false);
        ingest.admit(&filter, frames[3].clone(), true);
        assert!(
            !ingest.materialize_through(&filter, 4).unwrap(),
            "an impostor is never sequenced"
        );
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 2);
        ingest.admit(&filter, frames[2].clone(), false);
        assert!(ingest.is_held(&filter, 3), "no certified frame links to it");
        assert!(ingest.materialize_through(&filter, 4).unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 4);
        assert_eq!(
            clock.get_shard_clock_frame(&filter, 3, false).ok(),
            Some(frames[2].clone())
        );
        assert!(!ingest.is_held(&filter, 3));
    }

    /// An archive that lost a sealed session's last frame (it restarted after
    /// the frame was gossiped) never asked for it again, and no archive
    /// served it (…091f80, frame 4693, 2026-10-20). A shard whose committed
    /// GLOBAL tip is above the frame the archive serves gets that frame asked
    /// for on the gap fetch, at most every few minutes; once fetched and
    /// served under the committed digest, it is not asked for again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_committed_tip_the_archive_does_not_serve_is_asked_for() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let registry = Arc::new(crate::test_support::TestProverRegistry::new());
        registry.set_summaries(vec![quil_types::consensus::ProverShardSummary {
            filter: filter.clone(),
            status_counts: HashMap::new(),
            total_size: 1,
        }]);
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let mut ingest = fixture_with_registry(
            sealed_global(&filter, 3, sealed),
            Some(clock.clone()),
            registry,
        )
        .with_gap_fetch(tx)
        .sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[1].clone(), true);
        ingest.retry_pending();
        assert_eq!(
            rx.try_recv().unwrap(),
            (filter.clone(), 3),
            "the committed tip above the served frame 2"
        );
        ingest.last_tip_scan = None;
        ingest.retry_pending();
        assert!(rx.try_recv().is_err(), "asked at most once per interval");
        assert_eq!(
            ingest.missing_tips.get(&filter).map(|missing| (
                missing.tip,
                missing.served,
                missing.asks
            )),
            Some((3, 2, 1))
        );

        // The fetched frame, without a certificate of its own, is served
        // under the committed digest; then nothing is missing.
        ingest.admit(&filter, frames[2].clone(), false);
        ingest.retry_pending();
        assert_eq!(
            clock.get_shard_clock_frame(&filter, 3, false).ok(),
            Some(frames[2].clone())
        );
        ingest.last_tip_scan = None;
        ingest.retry_pending();
        assert!(rx.try_recv().is_err());
        assert!(ingest.missing_tips.is_empty());
    }

    /// An archive restarted over a store in which `filter`'s first session
    /// left frames 4 to 8 although GLOBAL sealed it at frame 3, with its
    /// cursor at `cursor`; GLOBAL has executed the next session through its
    /// frame 5. Frame 5 is stored as `at_tip` picks from the discarded and
    /// the committed copy.
    struct OldHead {
        filter: Vec<u8>,
        clock: Arc<quil_store::testing::InMemoryClockStore>,
        ingest: ArchiveAppShardIngest,
        gaps: Requests,
        prefetches: Requests,
        discarded: AppShardFrame,
        committed: AppShardFrame,
    }

    impl OldHead {
        fn new(
            cursor: u64,
            at_tip: impl FnOnce(&AppShardFrame, &AppShardFrame) -> Option<AppShardFrame>,
        ) -> Self {
            Self::with_tip(cursor, false, at_tip)
        }

        /// [`Self::new`]; `sealed`: the next session ended at its frame 5, and
        /// the one after it has no frame yet.
        fn with_tip(
            cursor: u64,
            sealed: bool,
            at_tip: impl FnOnce(&AppShardFrame, &AppShardFrame) -> Option<AppShardFrame>,
        ) -> Self {
            Self::stored_through(8, cursor, sealed, at_tip)
        }

        /// [`Self::with_tip`]; `top`: the last frame the first session left.
        fn stored_through(
            top: u64,
            cursor: u64,
            sealed: bool,
            at_tip: impl FnOnce(&AppShardFrame, &AppShardFrame) -> Option<AppShardFrame>,
        ) -> Self {
            use quil_types::store::ClockStore as _;
            let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
            let frames = chain(&filter, 5);
            let committed = frames[4].clone();
            let mut old = chain(&filter, 8);
            for frame in &mut old[3..] {
                let header = frame.header.as_mut().unwrap();
                header.output = vec![0xd0 + header.frame_number as u8; 32];
            }
            let discarded = old[4].clone();
            old.truncate(top as usize);
            let first = (3, identity_of(&frames[2]));
            let tip = (5, identity_of(&committed));
            let global = if sealed {
                sealed_sessions(&filter, &[first, tip]).0
            } else {
                let global = sealed_sessions(&filter, &[first]).0;
                crate::test_support::write_session_tip_digest(&global, &filter, Some(tip));
                global
            };
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            let tip = at_tip(&discarded, &committed);
            let others = old.iter().filter(|frame| **frame != discarded);
            for frame in others.chain(&tip) {
                let selector = identity_of(frame);
                clock
                    .store_shard_clock_frame_for_serving(&selector, frame)
                    .unwrap();
            }
            let registry = registry_serving(std::slice::from_ref(&filter));
            let (gap, gaps) = tokio::sync::mpsc::channel(8);
            let (prefetch, prefetches) = tokio::sync::mpsc::channel(8);
            let ingest = fixture_with_registry(global, Some(clock.clone()), registry)
                .with_gap_fetch(gap)
                .with_prefetch(prefetch)
                .sequenced()
                .rebuilding_at_once_from(&filter, cursor);
            Self {
                filter,
                clock,
                ingest,
                gaps,
                prefetches,
                discarded,
                committed,
            }
        }

        /// The frames one tip scan and the pass after it ask for, on the gap
        /// queue and on the prefetch queue.
        fn scan(&mut self) -> (Vec<u64>, Vec<u64>) {
            self.ingest.last_tip_scan = None;
            self.ingest.retry_pending();
            self.ingest.retry_pending();
            let numbers = |requests: &mut Requests| {
                let taken = take_requests(requests);
                taken.into_iter().map(|(_, number)| number).collect()
            };
            (numbers(&mut self.gaps), numbers(&mut self.prefetches))
        }

        /// The copy of the tip this archive serves.
        fn serves(&self) -> Option<AppShardFrame> {
            use quil_types::store::ClockStore as _;
            self.clock
                .get_shard_clock_frame(&self.filter, 5, false)
                .ok()
        }
    }

    /// An archive that kept an ended session's frames above the next
    /// session's tip counted as serving that tip, by number, and never asked
    /// for the frame GLOBAL committed there. It asks, spaced as for any
    /// missing tip, until it stores that frame.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_tip_below_an_old_sessions_head_is_asked_for() {
        let mut archive = OldHead::new(3, |discarded, _| Some(discarded.clone()));
        assert_eq!(archive.serves(), Some(archive.discarded.clone()));
        assert_eq!(
            archive.scan().0,
            vec![5],
            "OLD-HEAD: the stored frame 5 is not the one GLOBAL committed"
        );
        assert!(archive.scan().0.is_empty(), "asked once per interval");
        let missing = archive.ingest.missing_tips.get_mut(&archive.filter);
        let missing = missing.expect("tracked until it is served");
        assert_eq!((missing.tip, missing.served, missing.asks), (5, 8, 1));
        missing.asked = Instant::now().checked_sub(COMMITTED_TIP_ASK);
        assert_eq!(archive.scan().0, vec![5], "asked again an interval later");

        let (filter, committed) = (archive.filter.clone(), archive.committed.clone());
        archive.ingest.admit(&filter, committed.clone(), true);
        assert_eq!(archive.serves(), Some(committed));
        assert!(archive.scan().0.is_empty(), "served: no longer asked for");
        assert!(archive.ingest.missing_tips.is_empty());
    }

    /// As above, with no copy at the tip at all below the old head.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_tip_absent_below_an_old_sessions_head_is_asked_for() {
        let mut archive = OldHead::new(3, |_, _| None);
        assert_eq!(
            archive.scan().0,
            vec![5],
            "ABSENT: the store holds no frame 5, only frames above it"
        );
    }

    /// An archive storing the frame GLOBAL committed at the tip asks for
    /// nothing there, whatever lies above it, before or at its cursor.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_served_committed_tip_is_not_asked_for() {
        for cursor in [3, 5] {
            let mut archive = OldHead::new(cursor, |_, committed| Some(committed.clone()));
            for _ in 0..3 {
                assert_eq!(
                    archive.scan(),
                    (vec![], vec![]),
                    "SERVED: frame 5 is the committed one, cursor {cursor}"
                );
            }
            assert!(archive.ingest.missing_tips.is_empty());
            assert!(!archive.ingest.owes_body(&archive.filter, 5));
        }
    }

    /// Without a digest known for the tip, its number decides, as it did.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_tip_of_unknown_digest_is_judged_by_its_number() {
        let mut archive = OldHead::with_tip(3, true, |discarded, _| Some(discarded.clone()));
        archive.ingest.links.view_error = Some(ViewError::Unavailable("test".into()));
        assert_eq!(
            archive.scan(),
            (vec![], vec![]),
            "UNKNOWN: no digest tells the stored frame 5 is another"
        );
        assert!(archive.ingest.missing_tips.is_empty());
    }

    /// At or below the cursor a fetched frame is stored only if owed: the
    /// committed one is owed there, and takes the place of a discarded copy
    /// or of none. The frame below it is then owed too, as its child names
    /// another than the one stored.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_tip_at_the_cursor_is_owed_below_an_old_sessions_head() {
        for stored in [true, false] {
            let mut archive = OldHead::new(5, |discarded, _| stored.then(|| discarded.clone()));
            assert_eq!(
                archive.scan(),
                (vec![], vec![5]),
                "OWED: frame 5 at the cursor, a discarded copy stored: {stored}"
            );
            assert_eq!(archive.scan(), (vec![], vec![]), "asked once per interval");
            let committed = archive.committed.clone();
            archive.ingest.admit_verified(committed.clone(), true);
            assert_eq!(archive.serves(), Some(committed));
            assert_eq!(archive.scan(), (vec![], vec![4]));
            assert!(!archive.ingest.owes_body(&archive.filter, 5));
        }
    }

    /// A tip executed from its header, with nothing stored at or above it, was
    /// asked for as a missing tip once its debt expired or the archive had
    /// restarted, and every answer dropped as not owed. It is owed while it
    /// is the tip; a debt it already has stays as it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_absent_tip_at_the_cursor_is_owed_with_nothing_stored_above_it() {
        for restarted in [false, true] {
            let mut archive = OldHead::stored_through(4, 5, false, |_, _| None);
            let (filter, committed) = (archive.filter.clone(), archive.committed.clone());
            if !restarted {
                let (identity, origin) = (identity_of(&committed), OwedOrigin::Executed);
                assert!(archive.ingest.owe_body(&filter, 5, identity, origin));
                assert_eq!(archive.scan().1, vec![5]);
                let owed = archive.ingest.owed_bodies.get_mut(&filter).unwrap();
                let owed = owed.get_mut(&5).unwrap();
                assert_eq!((owed.origin, owed.asks), (origin, 1), "KEPT: its own debt");
                owed.asks = OWED_BODY_ASKS;
            }
            let asked = archive.scan();
            archive.ingest.admit_verified(committed.clone(), true);
            assert_eq!(
                archive.serves(),
                Some(committed),
                "TOP-TIP: the frame fetched for the tip is dropped, restarted: {restarted}"
            );
            assert_eq!(asked, (vec![], vec![5]), "on the prefetch queue alone");
            assert!(!archive.ingest.owes_body(&filter, 5));
        }
    }

    /// A debt that expires while a copy without its certificate is served was
    /// logged as a frame the archive lacks, at which replaying nodes stop.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_expired_debt_served_without_a_certificate_is_not_logged_as_lacking() {
        let mut archive = OldHead::stored_through(4, 5, false, |_, _| None);
        let filter = archive.filter.clone();
        let below = chain(&filter, 2).remove(1);
        for frame in [archive.committed.clone(), below] {
            let number = frame.header.as_ref().unwrap().frame_number;
            let (identity, origin) = (identity_of(&frame), OwedOrigin::Executed);
            assert!(archive.ingest.owe_body(&filter, number, identity, origin));
            archive.scan();
            archive.ingest.admit_verified(frame, false);
            let owed = archive.ingest.owed_bodies.get_mut(&filter).unwrap();
            let owed = owed.get_mut(&number).unwrap();
            assert!(owed.uncertified_served, "premise: served meanwhile");
            owed.asks = OWED_BODY_ASKS;
            let mut asked = Default::default();
            let log = logged(|| asked = archive.scan());
            assert!(
                !log.contains("still lacks the frame") && !log.contains("stopped asking"),
                "SERVED-EXPIRED: frame {number} is served: {log}"
            );
            assert!(log.contains("no longer asks for a certified copy"), "{log}");
            assert_eq!(asked, (vec![], vec![]), "served: not owed again");
            assert!(!archive.ingest.owes_body(&filter, number));
        }
        assert_eq!(archive.serves(), Some(archive.committed.clone()));
    }

    /// The committed frame, held without a certificate of its own, was not
    /// stored while a copy an ended session left there was both stored and
    /// held: that copy counted as the served one. It takes that copy's place
    /// and is no longer asked for.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_committed_tip_replaces_a_stored_copy_that_is_held_too() {
        let mut archive = OldHead::with_tip(3, true, |discarded, _| Some(discarded.clone()));
        let filter = archive.filter.clone();
        for frame in [archive.discarded.clone(), archive.committed.clone()] {
            let identity = identity_of(&frame);
            archive.ingest.admit(&filter, frame, false);
            let held = archive.ingest.held.get(&filter).unwrap();
            assert!(held.get(&(5, identity)).is_some(), "premise: held");
        }
        assert_eq!(archive.serves(), Some(archive.discarded.clone()));
        let asked = archive.scan();
        assert_eq!(
            archive.serves(),
            Some(archive.committed.clone()),
            "HELD-TIP: the held frame GLOBAL committed is not served"
        );
        assert_eq!(asked, (vec![], vec![]), "served: no longer asked for");
    }

    /// An owed tip no peer serves within its allowance is owed again while it
    /// is the committed tip, so an archive whose peers come back later still
    /// gets it; the line says so, and only a body no longer asked for is
    /// logged as such.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_expired_owed_tip_is_asked_for_again_and_logged_so() {
        let mut archive = OldHead::new(5, |discarded, _| Some(discarded.clone()));
        let filter = archive.filter.clone();
        assert_eq!(archive.scan(), (vec![], vec![5]), "premise: owed");
        let expire = |ingest: &mut ArchiveAppShardIngest, number: u64| {
            let owed = ingest.owed_bodies.get_mut(&filter).unwrap();
            owed.get_mut(&number).unwrap().asks = OWED_BODY_ASKS;
        };
        expire(&mut archive.ingest, 5);
        let mut asked = Default::default();
        let log = logged(|| asked = archive.scan());
        assert_eq!(asked, (vec![], vec![5]), "EXPIRED-TIP: not asked for again");
        assert!(
            log.contains("asked for again while it is the shard's committed tip"),
            "EXPIRED-TIP-LINE: {log}"
        );
        assert!(!log.contains("stopped asking"), "EXPIRED-TIP-LINE: {log}");

        let origin = OwedOrigin::Executed;
        assert!(archive.ingest.owe_body(&filter, 2, [2; 32], origin));
        expire(&mut archive.ingest, 2);
        let log = logged(|| asked = archive.scan());
        assert_eq!(asked, (vec![], vec![]));
        assert!(log.contains("stopped asking"), "EXPIRED-OTHER: {log}");
        assert!(!archive.ingest.owes_body(&filter, 2));

        let committed = archive.committed.clone();
        archive.ingest.admit_verified(committed.clone(), true);
        assert_eq!(archive.serves(), Some(committed), "a late peer heals it");
    }

    /// Each scan searched GLOBAL's records for the digest of every shard's
    /// tip, every generation that never ran included, and read back the
    /// stored copy, under the ingest lock. Over as many shards as mainnet
    /// has, idle ones included, an unchanged tip costs only the reads that
    /// tell it is unchanged: the head, its session and its tip.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unchanged_tip_is_neither_searched_for_nor_read_again() {
        use quil_types::store::ClockStore as _;
        const SHARDS: u8 = 229;
        const IDLE: u8 = 48;
        let global = global_without_sessions();
        let signers = committee();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let filters: Vec<_> = (0..SHARDS).map(|shard| vec![shard + 1; 32]).collect();
        for (shard, filter) in filters.iter().enumerate() {
            let frame = frame_with_output(filter, 5);
            let digest = identity_of(&frame);
            if shard < usize::from(IDLE) {
                let seals = [(5, digest), (5, NEVER_RAN), (5, NEVER_RAN)];
                seal_sessions(&global, &signers, filter, &seals);
            } else {
                seal_sessions(&global, &signers, filter, &[]);
                crate::test_support::write_session_tip_digest(&global, filter, Some((5, digest)));
            }
            clock
                .store_shard_clock_frame_for_serving(&digest, &frame)
                .unwrap();
        }
        let reads = Arc::new(AtomicU64::new(0));
        let counted = reads.clone();
        let global = watched(global, move || {
            counted.fetch_add(1, Ordering::Relaxed);
        });
        let (gap, mut gaps) = tokio::sync::mpsc::channel(8);
        let registry = registry_serving(&filters);
        let mut ingest = fixture_with_registry(global, Some(clock), registry)
            .with_gap_fetch(gap)
            .sequenced();
        ingest.range_scan_time = Duration::from_secs(3600);
        let mut scan = |name: &str| {
            ingest.last_tip_scan = None;
            let started = Instant::now();
            ingest.request_committed_tips();
            let took = started.elapsed();
            let records = reads.swap(0, Ordering::Relaxed);
            let copies = ingest.tip_copies_read.swap(0, Ordering::Relaxed);
            println!(
                "TIP-READS {name}: record_point_reads={records} stored_copies={copies} \
                 took_us={}",
                took.as_micros()
            );
            (records, copies)
        };
        assert_eq!(scan("first").1, u64::from(SHARDS), "each copy is read once");
        let (records, copies) = scan("unchanged");
        let tips = u64::from(SHARDS) * 3 * 2;
        assert_eq!(records, tips, "SEARCHED: point reads for unchanged tips");
        assert_eq!(copies, 0, "READ-BACK: stored copies of unchanged tips");
        assert!(gaps.try_recv().is_err(), "every tip is served");
    }

    /// Digests are searched for within the scan's time, at least one per
    /// scan; a tip not searched for yet is judged by its number, and a later
    /// scan gets to it.
    #[tokio::test(flavor = "multi_thread")]
    async fn searches_for_tip_digests_are_bounded_per_scan() {
        use quil_types::store::ClockStore as _;
        let global = global_without_sessions();
        let signers = committee();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let filters: Vec<_> = (1..=3u8).map(|shard| vec![shard; 32]).collect();
        for filter in &filters {
            seal_sessions(&global, &signers, filter, &[(5, [5; 32])]);
            let old = frame_with_output(filter, 5);
            clock
                .store_shard_clock_frame_for_serving(&identity_of(&old), &old)
                .unwrap();
        }
        let (gap, mut gaps) = tokio::sync::mpsc::channel(8);
        let registry = registry_serving(&filters);
        let mut ingest = fixture_with_registry(global, Some(clock), registry)
            .with_gap_fetch(gap)
            .sequenced();
        ingest.range_scan_time = Duration::ZERO;
        for filter in &filters {
            ingest.last_materialized.insert(filter.clone(), 3);
        }
        for filter in &filters {
            ingest.last_tip_scan = None;
            ingest.request_committed_tips();
            assert_eq!(
                take_requests(&mut gaps),
                vec![(filter.clone(), 5)],
                "SEARCHES: one per scan once its time is used up"
            );
        }
    }

    /// A search that finds no digest is made again by every scan. One early in
    /// the shards' order used up each scan's time, and the tips after it were
    /// judged by number for good. Each scan starts at another shard.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_tip_search_does_not_hold_back_the_shards_after_it() {
        use quil_types::store::ClockStore as _;
        let global = global_without_sessions();
        let signers = committee();
        let (failing, later) = (vec![1; 32], vec![2; 32]);
        seal_sessions(&global, &signers, &later, &[(5, [5; 32])]);
        // Based at frame 5, with no record of the session sealed there.
        let view = quil_execution::global_intrinsic::handoff::CommittedView::capture(&global);
        let next = view.unwrap().frame() + 1;
        let session = quil_cw_consensus::handoff::Session {
            chain_id: [7; 32],
            filter: failing.clone(),
            generation: 1,
            genesis: [9; 32],
            base_frame: 5,
            authorization: [0; 32],
            members: sorted_keys(&signers),
        };
        let state = quil_execution::hypergraph_state::HypergraphState::new(global.clone());
        quil_execution::global_intrinsic::handoff::initialize(&state, next, &session).unwrap();
        state.commit().unwrap();
        state.abort();
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        global.commit_with_global_cursor(next, &cursor).unwrap();
        let digest = crate::app_handoff::committed_or_sealed_digest(&global, &failing, 5);
        assert!(!matches!(digest, Ok(Some(_))), "premise: {digest:?}");

        let filters = [failing, later.clone()];
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        for filter in &filters {
            let old = frame_with_output(filter, 5);
            clock
                .store_shard_clock_frame_for_serving(&identity_of(&old), &old)
                .unwrap();
        }
        let (gap, mut gaps) = tokio::sync::mpsc::channel(8);
        let registry = registry_serving(&filters);
        let mut ingest = fixture_with_registry(global, Some(clock), registry)
            .with_gap_fetch(gap)
            .sequenced();
        ingest.range_scan_time = Duration::ZERO;
        for filter in &filters {
            ingest.last_materialized.insert(filter.clone(), 3);
            ingest.last_tip_scan = None;
            ingest.request_committed_tips();
        }
        assert_eq!(
            take_requests(&mut gaps),
            vec![(later, 5)],
            "ROTATED: the failing search came first in both scans"
        );
    }

    /// The scan's longest time, which its summary line names, left out the
    /// shards' tips.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_scan_time_logged_counts_the_tips() {
        let filter = vec![1; 32];
        let global = sealed_global(&filter, 5, [5; 32]);
        let slow = Duration::from_millis(20);
        let global = watched(global, move || std::thread::sleep(slow));
        let (gap, _gaps) = tokio::sync::mpsc::channel(8);
        let (prefetch, _prefetches) = tokio::sync::mpsc::channel(8);
        let registry = registry_serving(std::slice::from_ref(&filter));
        let mut ingest = fixture_with_registry(global, None, registry)
            .with_gap_fetch(gap)
            .with_prefetch(prefetch)
            .sequenced();
        ingest.request_committed_tips();
        let logged = ingest.range_window.scan_max_ms;
        assert!(logged >= 20, "SCAN-TIME: {logged} ms of at least 20");
    }

    /// A shard whose committed GLOBAL tip cannot be read was left out of the
    /// scan without a line, so the archive never asked for its missing
    /// frames. It is one warning naming the shard, however often it scans.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreadable_committed_tip_is_logged_once() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let registry = Arc::new(crate::test_support::TestProverRegistry::new());
        registry.set_summaries(vec![quil_types::consensus::ProverShardSummary {
            filter: filter.clone(),
            status_counts: HashMap::new(),
            total_size: 1,
        }]);
        let global = sealed_global(&filter, 3, [5; 32]);
        crate::test_support::write_session_tip(&global, &filter, None);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (tx, mut asked) = tokio::sync::mpsc::channel(8);
        let mut ingest = fixture_with_registry(global, Some(clock), registry)
            .with_gap_fetch(tx)
            .sequenced();
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        for _ in 0..3 {
            ingest.last_tip_scan = None;
            ingest.request_committed_tips();
        }
        assert!(asked.try_recv().is_err(), "nothing known to ask for");
        let lines = logs.lines_with("committed GLOBAL tips of shards unreadable");
        assert_eq!(lines.len(), 1, "archive_tip_read_failure_lines: {lines:?}");
        assert!(
            lines[0].contains("archive ingest") && lines[0].contains(&hex::encode(&filter)),
            "{lines:?}"
        );
    }

    /// GLOBAL commits frames above an archive's cursor through a seal's
    /// drain, without sequencing them here. One this archive missed was never
    /// asked for, neither when the committed tip was compared with what it
    /// serves nor when a peer reported it missing, so every successor member
    /// replaying the shard from archives stopped there for good ("archive
    /// replay is missing shard frame", 147 seats, 2026-10-27). It is asked
    /// for on the prefetch queue by the committed tip scan, and at once when
    /// a peer reports it missing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_frame_global_executed_above_the_cursor_is_asked_for() {
        type Requests = tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 8);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[7].header.as_ref().unwrap().output)
                .unwrap();
        let registry = Arc::new(crate::test_support::TestProverRegistry::new());
        registry.set_summaries(vec![quil_types::consensus::ProverShardSummary {
            filter: filter.clone(),
            status_counts: HashMap::new(),
            total_size: 1,
        }]);
        // Materialized through frame 1; GLOBAL drained the session through
        // its seal at frame 8, and gossip brought every frame but frame 4.
        let drained = |reports: Requests| {
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            let (gap, gaps) = tokio::sync::mpsc::channel(64);
            let (prefetch, prefetches) = tokio::sync::mpsc::channel(64);
            let mut ingest = fixture_with_registry(
                sealed_global(&filter, 8, sealed),
                Some(clock),
                registry.clone(),
            )
            .with_gap_fetch(gap)
            .with_prefetch(prefetch)
            .with_missing_frame_reports(reports)
            .sequenced()
            .rebuilding_at_once_from(&filter, 1);
            for index in [1, 2, 4, 5, 6, 7] {
                ingest.admit(&filter, frames[index].clone(), true);
            }
            (ingest, gaps, prefetches)
        };
        let asked = |requests: &mut Requests| {
            let mut asked = Vec::new();
            while let Ok(request) = requests.try_recv() {
                asked.push(request);
            }
            asked
        };

        let (_report, reports) = tokio::sync::mpsc::channel(8);
        let (mut ingest, mut gaps, mut prefetches) = drained(reports);
        ingest.retry_pending();
        assert!(asked(&mut gaps).is_empty(), "the committed tip is served");
        assert_eq!(
            asked(&mut prefetches),
            vec![(filter.clone(), 4)],
            "the frame GLOBAL executed above the cursor that this archive does not serve is asked for"
        );

        // Between scans, a node replaying the shard asks for it.
        let (report, reports) = tokio::sync::mpsc::channel(8);
        let (mut ingest, _gaps, mut prefetches) = drained(reports);
        ingest.last_tip_scan = Some(Instant::now());
        report.try_send((filter.clone(), 4)).unwrap();
        ingest.retry_pending();
        assert_eq!(
            asked(&mut prefetches),
            vec![(filter.clone(), 4)],
            "a reported frame GLOBAL executed above the cursor is asked for at once"
        );
    }

    type Requests = tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>;

    fn take_requests(requests: &mut Requests) -> Vec<(Vec<u8>, u64)> {
        let mut taken = Vec::new();
        while let Ok(request) = requests.try_recv() {
            taken.push(request);
        }
        taken
    }

    /// Frame `number` of `filter` with an output of its own, to store.
    fn frame_with_output(filter: &[u8], number: u64) -> AppShardFrame {
        let mut frame = verified_frame(filter, number);
        frame.header.as_mut().unwrap().output = number.to_be_bytes().repeat(4);
        frame
    }

    /// Log lines written while `run` runs, at info and above.
    fn logged(run: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        let bytes = lines.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    /// A scan asks for at most [`RANGE_ASKS_PER_SCAN`] frames across shards
    /// and [`RANGE_ASKS_PER_SHARD`] per shard, the lowest of each first and
    /// shards in turn; each frame at most every [`COMMITTED_TIP_ASK`]; none
    /// while the prefetch queue is half full. Frames found served are not
    /// asked for again, and the shard's next unserved frames are.
    #[tokio::test(flavor = "multi_thread")]
    async fn committed_range_asks_are_bounded_per_scan_per_shard_and_in_time() {
        let filters: Vec<Vec<u8>> = (1..=5u8).map(|byte| vec![byte; 32]).collect();
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(1024);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock));
        let mut ingest = ingest.with_prefetch(prefetch.clone()).sequenced();
        // Read budget only: no scan of this test runs out of time.
        ingest.range_scan_time = Duration::from_secs(3600);
        for filter in &filters {
            ingest.last_materialized.insert(filter.clone(), 100);
        }
        // 300 frames above each cursor committed, none served.
        let tips: Vec<(Vec<u8>, u64)> =
            filters.iter().map(|filter| (filter.clone(), 400)).collect();
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let of = |asked: &[(Vec<u8>, u64)], filter: &Vec<u8>| -> Vec<u64> {
            asked
                .iter()
                .filter(|(asked, _)| asked == filter)
                .map(|(_, number)| *number)
                .collect()
        };

        ingest.request_committed_ranges(at(0), tips.clone());
        let first = take_requests(&mut prefetches);
        assert_eq!(first.len(), RANGE_ASKS_PER_SCAN);
        for filter in &filters {
            let asked = of(&first, filter);
            assert!(asked.len() <= RANGE_ASKS_PER_SHARD);
            assert!(
                asked.len() >= RANGE_ASKS_PER_SCAN / filters.len(),
                "shards in turn"
            );
            assert_eq!(
                asked,
                (101..101 + asked.len() as u64).collect::<Vec<_>>(),
                "lowest first"
            );
            assert_eq!(
                ingest.committed_ranges[filter].unserved.len(),
                RANGE_ASKS_PER_SHARD
            );
        }
        // The rest of the tracked frames, then none within the interval.
        ingest.request_committed_ranges(at(60), tips.clone());
        let second = take_requests(&mut prefetches);
        assert_eq!(
            second.len(),
            filters.len() * RANGE_ASKS_PER_SHARD - RANGE_ASKS_PER_SCAN
        );
        ingest.request_committed_ranges(at(120), tips.clone());
        assert!(
            take_requests(&mut prefetches).is_empty(),
            "asked at most every interval"
        );
        ingest.request_committed_ranges(at(360), tips.clone());
        assert_eq!(
            take_requests(&mut prefetches).len(),
            RANGE_ASKS_PER_SCAN,
            "asked again after it"
        );

        // A prefetch queue half full or more takes none, until it drains.
        for _ in 0..512 {
            prefetch.try_send((vec![0; 32], 0)).unwrap();
        }
        ingest.request_committed_ranges(at(720), tips.clone());
        assert_eq!(
            take_requests(&mut prefetches).len(),
            512,
            "none asked while the queue is half full"
        );
        ingest.request_committed_ranges(at(780), tips.clone());
        assert_eq!(take_requests(&mut prefetches).len(), RANGE_ASKS_PER_SCAN);

        // Served now, the first shard's tracked frames are not asked for
        // again; its next unserved ones are.
        let shard = &filters[0];
        for number in 101..=164 {
            assert!(ingest.store_for_serving(&frame_with_output(shard, number)));
        }
        ingest.request_committed_ranges(at(1200), tips.clone());
        let asked = of(&take_requests(&mut prefetches), shard);
        assert!(
            asked.len() >= RANGE_ASKS_PER_SCAN / filters.len(),
            "{asked:?}"
        );
        assert_eq!(asked, (165..165 + asked.len() as u64).collect::<Vec<_>>());
        assert_eq!(ingest.committed_ranges[shard].served_through(), 164);
    }

    /// An archive that restarted remembers no stored bodies above its
    /// cursors: it reads them back, [`RANGE_STORE_READS_PER_SCAN`] a scan,
    /// and asks the network for none it serves.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restarted_archive_reads_its_committed_ranges_back_within_the_read_budget() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock));
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(1024);
        let mut ingest = ingest.with_prefetch(prefetch).sequenced();
        for number in 2..=5001 {
            assert!(ingest.store_for_serving(&frame_with_output(&filter, number)));
        }
        ingest.last_materialized.insert(filter.clone(), 1);
        ingest.range_scan_time = Duration::from_secs(3600);
        assert!(ingest.stored.is_empty());
        let tips = vec![(filter.clone(), 5001)];
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let read_through = |ingest: &ArchiveAppShardIngest| {
            let range = &ingest.committed_ranges[&filter];
            (
                range.scanned_through,
                range.served_through(),
                range.served_whole(),
            )
        };

        ingest.request_committed_ranges(at(0), tips.clone());
        assert_eq!(read_through(&ingest), (2049, 2049, false));
        ingest.request_committed_ranges(at(60), tips.clone());
        assert_eq!(read_through(&ingest), (4097, 4097, false));
        ingest.request_committed_ranges(at(120), tips.clone());
        assert_eq!(read_through(&ingest), (5001, 5001, true));
        assert_eq!(ingest.range_window.store_reads, 5000);
        ingest.request_committed_ranges(at(180), tips.clone());
        assert_eq!(
            ingest.range_window.store_reads, 5000,
            "a range served whole is not read again"
        );
        assert!(
            take_requests(&mut prefetches).is_empty(),
            "nothing it serves is asked for"
        );
    }

    /// A scan reads the store for at most [`RANGE_SCAN_TIME`], past its first
    /// read, so every scan makes progress; the next scan goes on from there.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_committed_range_scan_reads_the_store_within_its_time_budget() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock));
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(64);
        let mut ingest = ingest.with_prefetch(prefetch).sequenced();
        for number in 2..=11 {
            assert!(ingest.store_for_serving(&frame_with_output(&filter, number)));
        }
        ingest.last_materialized.insert(filter.clone(), 1);
        ingest.range_scan_time = Duration::ZERO;
        let tips = vec![(filter.clone(), 11)];
        let start = Instant::now();
        for (scan, through) in [(0, 2), (1, 3), (2, 4)] {
            ingest.request_committed_ranges(start + Duration::from_secs(60 * scan), tips.clone());
            assert_eq!(ingest.committed_ranges[&filter].scanned_through, through);
        }
        ingest.range_scan_time = RANGE_SCAN_TIME;
        ingest.request_committed_ranges(start + Duration::from_secs(180), tips);
        assert!(ingest.committed_ranges[&filter].served_whole());
        assert!(take_requests(&mut prefetches).is_empty());
    }

    /// The cursor passing frames of a committed range forgets them, and the
    /// range once it reaches the committed tip.
    #[tokio::test(flavor = "multi_thread")]
    async fn committed_range_state_is_cleared_as_the_cursor_passes() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock));
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(1024);
        let mut ingest = ingest.with_prefetch(prefetch).sequenced();
        ingest.last_materialized.insert(filter.clone(), 100);
        let tips = vec![(filter.clone(), 400)];
        let start = Instant::now();
        ingest.request_committed_ranges(start, tips.clone());
        assert_eq!(take_requests(&mut prefetches).len(), RANGE_ASKS_PER_SHARD);
        ingest.set_materialized_height(&filter, 150);
        let range = &ingest.committed_ranges[&filter];
        assert_eq!(range.unserved.keys().next(), Some(&151));
        assert_eq!((range.cursor, range.served_through()), (150, 150));
        ingest.set_materialized_height(&filter, 400);
        assert!(ingest.committed_ranges.is_empty());
        ingest.request_committed_ranges(start + COMMITTED_TIP_ASK, tips);
        assert!(ingest.committed_ranges.is_empty());
        assert!(take_requests(&mut prefetches).is_empty());
    }

    /// A frame of a committed range no member or archive serves is asked for
    /// every [`COMMITTED_TIP_ASK`] for [`RANGE_ASKS_BEFORE_WARN`] asks, then
    /// warned about and asked for hourly, at once when a peer reports it
    /// missing; once it is served it is asked for no more, and a line says
    /// the range is served whole.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unserved_committed_frame_is_warned_about_hourly_and_asked_for_on_demand() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 8);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[7].header.as_ref().unwrap().output)
                .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(64);
        let mut ingest = fixture_over(sealed_global(&filter, 8, sealed), Some(clock))
            .with_prefetch(prefetch)
            .sequenced()
            .rebuilding_at_once_from(&filter, 1);
        for index in [1, 2, 4, 5, 6, 7] {
            ingest.admit(&filter, frames[index].clone(), true);
        }
        let tips = vec![(filter.clone(), 8)];
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let unserved = "archive cannot find a shard frame GLOBAL committed above its cursor";
        let mut log = String::new();
        macro_rules! scan {
            ($secs:expr) => {{
                log += &logged(|| ingest.request_committed_ranges(at($secs), tips.clone()));
                take_requests(&mut prefetches)
            }};
        }
        let once = vec![(filter.clone(), 4)];
        for ask in 0..RANGE_ASKS_BEFORE_WARN as u64 {
            assert_eq!(scan!(ask * 300), once);
            assert!(scan!(ask * 300 + 60).is_empty());
        }
        // Asked twelve times by 3300 s: warned, then asked hourly.
        assert_eq!(log.matches(unserved).count(), 1, "{log}");
        assert!(
            log.contains("frame=4 committed_tip=8 cursor=1 asks=12"),
            "{log}"
        );
        assert!(scan!(3600).is_empty());
        // A peer reports it missing: asked at once.
        ingest.demand_committed_frame(&filter, 4, 1, at(3700));
        assert_eq!(take_requests(&mut prefetches), once);
        assert!(scan!(4000).is_empty());
        assert!(scan!(6900).is_empty());
        assert_eq!(
            log.matches(unserved).count(),
            2,
            "warned again an hour later"
        );
        assert_eq!(scan!(7300), once, "asked hourly");
        // Recovered: served, asked for no more, warned about no more.
        ingest.admit_verified(frames[3].clone(), true);
        assert!(scan!(7400).is_empty());
        assert!(ingest.committed_ranges[&filter].served_whole());
        assert!(scan!(11000).is_empty());
        assert_eq!(log.matches(unserved).count(), 2);
        assert_eq!(
            log.matches("archive serves every frame GLOBAL committed above its cursor")
                .count(),
            1,
            "{log}"
        );
        assert!(log.contains("committed range summary"), "{log}");
        assert!(log.contains("frames_recovered=1"), "{log}");
    }

    /// A frame a peer reports missing is tracked within the shard's bound of
    /// [`RANGE_ASKS_PER_SHARD`] frames, ahead of the farthest one a scan
    /// found, which the scan finds again; one above the committed tip is not
    /// asked for.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reported_frame_is_tracked_within_the_shard_bound() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(1024);
        let mut ingest = fixture_over(sealed_global(&filter, 400, [4; 32]), Some(clock))
            .with_prefetch(prefetch)
            .sequenced()
            .rebuilding_at_once_from(&filter, 100);
        ingest.range_scan_time = Duration::from_secs(3600);
        let start = Instant::now();
        ingest.request_committed_ranges(start, vec![(filter.clone(), 400)]);
        assert_eq!(take_requests(&mut prefetches).len(), RANGE_ASKS_PER_SHARD);
        ingest.demand_committed_frame(&filter, 300, 100, start);
        assert_eq!(take_requests(&mut prefetches), vec![(filter.clone(), 300)]);
        let range = &ingest.committed_ranges[&filter];
        assert_eq!(range.unserved.len(), RANGE_ASKS_PER_SHARD);
        assert!(range.unserved.contains_key(&300) && !range.unserved.contains_key(&164));
        assert_eq!(range.scanned_through, 163);
        ingest.demand_committed_frame(&filter, 401, 100, start);
        assert!(take_requests(&mut prefetches).is_empty(), "not committed");
        assert!(!ingest.committed_ranges[&filter].unserved.contains_key(&401));
        // Served, the tracked frames make room for the one evicted.
        for number in 101..=163 {
            assert!(ingest.store_for_serving(&frame_with_output(&filter, number)));
        }
        ingest.request_committed_ranges(start + COMMITTED_TIP_ASK, vec![(filter.clone(), 400)]);
        let asked = take_requests(&mut prefetches);
        assert_eq!(asked.first(), Some(&(filter.clone(), 164)));
    }

    /// A gap-fetched frame without a certificate of its own is prepared
    /// only once its certified descendant is found, which a sealed session's
    /// last frame never has: its registrations were never prepared, so
    /// validation could refuse it and the frame was never served. The frame
    /// GLOBAL committed is prepared at once, without asking for a
    /// descendant, held and served; any other frame still needs one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_gap_fetched_committed_frame_is_prepared_without_a_descendant_and_served() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest =
            fixture_over(sealed_global(&filter, 3, sealed), Some(clock.clone())).sequenced();
        let validator = ingest.validator();
        let asked = std::sync::Mutex::new(Vec::new());
        let fetch = |number: u64| {
            asked.lock().unwrap().push(number);
            async { None }
        };
        let (run, prepared) = prepare_gap_fetched(&validator, frames[2].clone(), fetch).await;
        assert!(prepared.is_ok(), "{prepared:?}");
        assert!(
            asked.lock().unwrap().is_empty(),
            "no descendant is asked for"
        );
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[1].clone(), true);
        for frame in run {
            ingest.admit(&filter, frame, false);
        }
        ingest.retry_pending();
        assert_eq!(
            clock.get_shard_clock_frame(&filter, 3, false).ok(),
            Some(frames[2].clone())
        );

        let mut impostor = frames[2].clone();
        impostor.header.as_mut().unwrap().output = vec![0xee; 32];
        let (_, prepared) = prepare_gap_fetched(&validator, impostor, fetch).await;
        assert!(prepared.is_err());
        assert_eq!(
            *asked.lock().unwrap(),
            vec![4],
            "any other frame still needs its certified descendant"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_gap_fetch_retries_then_drains_and_restores_its_cursor() {
        let (mut ingest, _) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        ingest = ingest.with_gap_fetch(tx);
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(2, verified_frame(&filter, 2));
        ingest.retry_pending();
        assert_eq!(rx.try_recv().unwrap(), (filter.clone(), 1));
        ingest.retry_pending();
        assert!(rx.try_recv().is_err(), "one active request per gap");
        // The peer had no frame / connection failed. No new gossip arrives.
        ingest
            .requested
            .get_mut(&filter)
            .unwrap()
            .get_mut(&1)
            .unwrap()
            .0 = Instant::now() - GAP_RETRY_INTERVAL;
        ingest.retry_pending();
        assert_eq!(
            rx.try_recv().unwrap(),
            (filter.clone(), 1),
            "timer retries without inbound frames"
        );
        ingest
            .buffered
            .get_mut(&filter)
            .unwrap()
            .insert(1, verified_frame(&filter, 1));
        ingest.retry_pending();
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 2);
        assert!(ingest.buffered.is_empty());
        assert!(ingest.requested.is_empty());
        ingest.last_materialized.clear();
        assert_eq!(
            ingest.materialized_height(&filter).unwrap(),
            2,
            "recover the co-committed cursor"
        );
    }

    /// Sequenced ingest materializes only when GLOBAL execution asks, in
    /// order, exactly through the frame asked for, and asks for a missing
    /// frame a GLOBAL frame needs even with nothing buffered past it.
    #[tokio::test(flavor = "multi_thread")]
    async fn sequenced_ingest_materializes_only_through_what_global_execution_asks() {
        let (ingest, _) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let mut ingest = ingest.with_gap_fetch(tx).sequenced();
        for number in 1..=3 {
            ingest
                .buffered
                .entry(filter.clone())
                .or_default()
                .insert(number, verified_frame(&filter, number));
        }
        ingest.retry_pending();
        assert_eq!(
            ingest.materialized_height(&filter).unwrap(),
            0,
            "nothing on arrival or on the timer"
        );

        assert!(ingest.materialize_through(&filter, 2).unwrap());
        assert_eq!(
            ingest.materialized_height(&filter).unwrap(),
            2,
            "exactly through the frame asked for"
        );
        assert!(ingest.buffered[&filter].contains_key(&3));

        assert!(
            !ingest.materialize_through(&filter, 4).unwrap(),
            "frame 4 is missing"
        );
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
        assert_eq!(
            rx.try_recv().unwrap(),
            (filter.clone(), 4),
            "requested with nothing buffered past it"
        );
        assert!(!ingest.materialize_through(&filter, 4).unwrap());
        assert!(rx.try_recv().is_err(), "one active request per gap");
        // GLOBAL execution is waiting: the request is repeated sooner than an
        // ordinary gap's.
        ingest
            .requested
            .get_mut(&filter)
            .unwrap()
            .get_mut(&4)
            .unwrap()
            .0 = Instant::now() - GLOBAL_WAIT_RETRY_INTERVAL;
        assert!(!ingest.materialize_through(&filter, 4).unwrap());
        assert_eq!(
            rx.try_recv().unwrap(),
            (filter.clone(), 4),
            "retried while GLOBAL waits"
        );

        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(4, verified_frame(&filter, 4));
        assert!(ingest.materialize_through(&filter, 4).unwrap());
        assert!(
            ingest.materialize_through(&filter, 1).unwrap(),
            "behind the cursor is already there"
        );
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 4);
    }

    /// A GLOBAL prover proposes a shard's certified header only while it
    /// holds every body executing it needs. A frame whose body never arrives,
    /// at the header or below it, holds the header back and is asked for; a
    /// provably empty header stands in for its own body only. Once the body
    /// arrives the header rides and is sequenced as before.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_shard_header_is_proposed_only_while_its_bodies_are_held() {
        let (ingest, _) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(256);
        let mut ingest = ingest.with_prefetch(prefetch_tx).sequenced();
        let buffer = |ingest: &mut ArchiveAppShardIngest, number: u64| {
            ingest
                .buffered
                .entry(filter.clone())
                .or_default()
                .insert(number, verified_frame(&filter, number));
        };
        assert!(!ingest.holds_bodies_through(&filter, 2, false).unwrap());
        assert!(
            prefetch_rx.try_recv().is_err(),
            "a shard this archive holds nothing of is not asked for"
        );
        buffer(&mut ingest, 1);
        buffer(&mut ingest, 3);
        assert!(ingest.holds_bodies_through(&filter, 1, false).unwrap());
        assert!(
            !ingest.holds_bodies_through(&filter, 3, false).unwrap(),
            "frame 2's body was never released"
        );
        assert_eq!(
            prefetch_rx.try_recv().unwrap(),
            (filter.clone(), 2),
            "and is asked for"
        );
        assert!(
            !ingest.holds_bodies_through(&filter, 3, true).unwrap(),
            "an empty header stands in for its own body, not for one below it"
        );
        assert!(!ingest.holds_bodies_through(&filter, 4, false).unwrap());

        buffer(&mut ingest, 2);
        assert!(ingest.holds_bodies_through(&filter, 3, false).unwrap());
        assert!(!ingest.holds_bodies_through(&filter, 4, false).unwrap());
        assert!(
            ingest.holds_bodies_through(&filter, 4, true).unwrap(),
            "a provably empty frame is rebuilt from its header"
        );
        assert!(ingest.materialize_through(&filter, 3).unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
        assert!(
            ingest.holds_bodies_through(&filter, 2, false).unwrap(),
            "behind the cursor is already there"
        );
    }

    /// A shard whose head ran more than the frame buffer past its cursor
    /// holds every body it received: those the buffer bound evicted were
    /// stored for serving, and are read back from the store, so the shard's
    /// header can be proposed and executed. Buffered frames alone, such a
    /// shard's headers were held back for good: from 03:20Z on 2026-10-27
    /// about 100 shards sat 270–600 frames behind and GLOBAL frames carried
    /// almost no shard headers.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_shard_further_ahead_than_the_frame_buffer_holds_the_bodies_it_received() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 201);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let mut ingest = ingest.sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(ingest.materialize_through(&filter, 1).unwrap());
        for frame in &frames[1..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 1);
        assert!(
            (2..=201).all(|number| clock.get_shard_clock_frame(&filter, number, false).is_ok()),
            "every frame received is stored for serving"
        );
        assert!(
            ingest.buffered[&filter].len() < 200,
            "the buffer is full: frames past its bound were evicted"
        );
        assert!(
            ingest.holds_bodies_through(&filter, 201, false).unwrap(),
            "shard latched: all 200 frames above its cursor were received and stored, yet the header 200 \
             frames ahead is held back from every GLOBAL proposal"
        );
        assert!(ingest.materialize_through(&filter, 201).unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 201);
    }

    /// A proof bundle carrying `filter`'s header `number`, as a GLOBAL
    /// proposal takes it from the mempool.
    fn shard_header_proof(filter: &[u8], number: u64) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::{
            FrameHeader as ProofHeader, TYPE_FRAME_HEADER,
        };
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let header = ProofHeader {
            address: filter.to_vec(),
            frame_number: number,
            global_frame_number: 99,
            ..Default::default()
        };
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_FRAME_HEADER,
                inner_bytes: header.to_canonical_bytes().unwrap(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// Whether a GLOBAL proposal within the application frame budget carries
    /// `filter`'s header `number`, by what `held` publishes.
    fn proposed(held: &HeldBodies, filter: &[u8], number: u64) -> bool {
        use crate::leader_provider::{hold_back_unavailable_shard_proofs, ShardBodyNeed};
        let available = |needs: &[ShardBodyNeed]| -> Vec<Option<u64>> {
            needs
                .iter()
                .map(|need| held.frames_held(&need.address, need.frame_number, need.empty))
                .collect()
        };
        let proof = shard_header_proof(filter, number);
        hold_back_unavailable_shard_proofs(vec![proof.clone()], &available, None, Some(256)).ready
            == vec![proof]
    }

    /// Serve what the ingest asked for as the gap fetch does, from this
    /// archive's store first ([`ArchiveFrameVerifier::stored_above_cursor`]),
    /// else from `network`, frame `n` at index `n - 1`, and admit it. Returns
    /// how many frames were served.
    fn serve_asked(
        ingest: &mut ArchiveAppShardIngest,
        asked: &mut [&mut Requests],
        network: &[AppShardFrame],
    ) -> usize {
        let verifier = ingest.verifier();
        let mut served = 0;
        for requests in asked.iter_mut() {
            for (address, number) in take_requests(requests) {
                let frame = verifier
                    .stored_above_cursor(&address, number)
                    .or_else(|| network.get(number as usize - 1).cloned());
                if let Some(frame) = frame {
                    ingest.admit(&address, frame, true);
                    served += 1;
                }
            }
        }
        served
    }

    /// A shard whose head ran further above its cursor than the bodies this
    /// archive remembers digests of ([`MAX_STORED_BODIES_PER_SHARD`]) still
    /// holds every body it received: those past the bound are kept as stored
    /// runs. Its newest header is proposed within the application frame
    /// budget; GLOBAL sequencing it admits the frames past the bound again
    /// from this archive's store and materializes them all; and the shard's
    /// next header is proposed as any other. Forgotten past the bound, such
    /// a shard's headers were never proposed again: GLOBAL carries only a
    /// recent header. Finding what is held walks each frame about once, not
    /// from the cursor on every admit.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_shard_further_ahead_than_the_remembered_bodies_is_proposed_again_and_catches_up() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let head = 1 + (MAX_STORED_BODIES_PER_SHARD + MAX_BUFFERED_FRAMES_PER_SHARD) as u64 + 1000;
        let frames = chain(&filter, head + 1);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock));
        let (gap_tx, mut gap_rx) = tokio::sync::mpsc::channel(4096);
        let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(4096);
        let mut ingest = ingest
            .with_gap_fetch(gap_tx)
            .with_prefetch(prefetch_tx)
            .sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(ingest.materialize_through(&filter, 1).unwrap());
        let steps_before = ingest.held_walk_steps;
        let started = logged(|| {
            for frame in &frames[1..head as usize] {
                ingest.admit(&filter, frame.clone(), true);
            }
        });
        let admitted = head - 1;
        assert!(
            ingest.held_walk_steps - steps_before <= 4 * admitted,
            "finding what is held walked {} frames for {admitted} admitted: it walks from the cursor on every admit",
            ingest.held_walk_steps - steps_before
        );
        assert_eq!(
            ingest.stored[&filter].len(),
            MAX_STORED_BODIES_PER_SHARD,
            "the remembered digests are full"
        );
        assert_eq!(
            started
                .matches("frames run more than the remembered digests above its cursor")
                .count(),
            1,
            "the start is logged once: {started}"
        );
        assert!(started.contains("frames_behind=8193"), "{started}");

        assert!(
            ingest.holds_bodies_through(&filter, head, false).unwrap(),
            "shard latched: every frame above its cursor was received and stored, yet the header {} frames \
             ahead is held back from every GLOBAL proposal",
            head - 1
        );
        let held = ingest.held_bodies();
        let ended = logged(|| assert!(proposed(&held, &filter, head)));
        assert!(
            ended.contains("the header can be proposed") && ended.contains("beyond_secs="),
            "the end is logged with its duration: {ended}"
        );

        let mut rounds = 0;
        while !ingest.materialize_through(&filter, head).unwrap() {
            rounds += 1;
            assert!(rounds <= head, "GLOBAL execution makes no progress");
            let served = serve_asked(&mut ingest, &mut [&mut gap_rx, &mut prefetch_rx], &[]);
            assert!(
                served > 0,
                "GLOBAL waits on frame {} and nothing it asks for is served from the store",
                ingest.materialized_height(&filter).unwrap() + 1
            );
        }
        assert_eq!(ingest.materialized_height(&filter).unwrap(), head);
        assert!(!ingest.stored_runs.contains_key(&filter));

        ingest.admit(&filter, frames[head as usize].clone(), true);
        assert!(
            proposed(&held, &filter, head + 1),
            "the shard's next header rides"
        );
        assert_eq!(held.frames_held(&filter, head + 1, false), Some(1));
    }

    /// Frames stored past the remembered digests are kept in at most
    /// [`MAX_STORED_RUNS_PER_SHARD`] runs, the lowest. A shard whose frames
    /// arrived with more holes than that past the digests is asked for the
    /// frame above its held run until the run reaches its head, the
    /// forgotten runs' frames admitted again from the store, and its header
    /// is then proposed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_shard_with_more_stored_runs_than_kept_is_proposed_once_its_holes_are_filled() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let remembered = 1 + MAX_STORED_BODIES_PER_SHARD as u64;
        let runs = MAX_STORED_RUNS_PER_SHARD as u64 + 64;
        let head = remembered + 2 * runs;
        let frames = chain(&filter, head);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock));
        let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(4096);
        let mut ingest = ingest.with_prefetch(prefetch_tx).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(ingest.materialize_through(&filter, 1).unwrap());
        for frame in &frames[1..remembered as usize] {
            ingest.admit(&filter, frame.clone(), true);
        }
        // Past the digests, every other frame is lost on the way.
        for number in (remembered + 2..=head).step_by(2) {
            ingest.admit(&filter, frames[number as usize - 1].clone(), true);
        }
        assert_eq!(
            ingest.stored_runs[&filter].len(),
            MAX_STORED_RUNS_PER_SHARD,
            "the runs are bounded"
        );
        let held = ingest.held_bodies();
        let mut passes = 0;
        while !ingest.holds_bodies_through(&filter, head, false).unwrap() {
            passes += 1;
            assert!(passes <= 2 * runs, "the held run never reaches the head");
            assert!(
                ingest.stored_runs.get(&filter).map_or(0, |runs| runs.len())
                    <= MAX_STORED_RUNS_PER_SHARD
            );
            assert!(!proposed(&held, &filter, head));
            let served = serve_asked(&mut ingest, &mut [&mut prefetch_rx], &frames);
            assert!(served > 0, "the frame above the held run is not asked for");
        }
        assert!(proposed(&held, &filter, head));
    }

    /// An archive restarted while a shard's head ran further above its cursor
    /// than the remembered digests remembers none of its bodies. It admits
    /// them again from its store, from the cursor up, the prefetch depth per
    /// retry pass, and proposes the shard's header once they reach it; the
    /// same bound stopped it again past the digests.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restarted_archive_proposes_a_shard_further_ahead_than_the_remembered_bodies_again() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let head = 1 + (MAX_STORED_BODIES_PER_SHARD + MAX_BUFFERED_FRAMES_PER_SHARD) as u64 + 1000;
        let frames = chain(&filter, head);
        let store = Arc::new(quil_hypergraph::testing::MemStore::new());
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store,
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        let clock: Arc<dyn quil_types::store::ClockStore> =
            Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(crdt.clone(), Some(clock.clone())).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(ingest.materialize_through(&filter, 1).unwrap());
        for frame in &frames[1..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        drop(ingest);

        let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(4096);
        let mut restarted = fixture_over(crdt, Some(clock))
            .with_prefetch(prefetch_tx)
            .sequenced();
        assert_eq!(restarted.materialized_height(&filter).unwrap(), 1);
        let held = restarted.held_bodies();
        let mut passes = 0;
        while !restarted
            .holds_bodies_through(&filter, head, false)
            .unwrap()
        {
            passes += 1;
            assert!(
                passes <= head / PREFETCH_DEPTH + 2,
                "the restarted archive never holds the shard's head again"
            );
            let served = serve_asked(&mut restarted, &mut [&mut prefetch_rx], &[]);
            assert!(
                served > 0,
                "frames this archive stored are not admitted again"
            );
        }
        assert!(proposed(&held, &filter, head));
    }

    /// A body read back from the store counts as held only when this ingest
    /// admitted it: a frame that never arrived holds every header above it
    /// back and is asked for, though another copy sits in the store, and
    /// nothing past it is executed; a stored copy that is no longer the body
    /// admitted is not executed, and is asked for again.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_bodies_this_archive_admitted_are_read_back_from_the_store() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 201);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(256);
        let mut ingest = ingest.with_prefetch(prefetch_tx).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(ingest.materialize_through(&filter, 1).unwrap());
        // Frame 150 never arrives; a copy that does not link to frame 151 is
        // stored anyway, as a writer this ingest does not check could.
        for frame in &frames[1..] {
            if frame.header.as_ref().unwrap().frame_number != 150 {
                ingest.admit(&filter, frame.clone(), true);
            }
        }
        let mut forged = frames[149].clone();
        forged.header.as_mut().unwrap().output = vec![0xee; 32];
        clock
            .store_shard_clock_frame_for_serving(&[0xee; 32], &forged)
            .unwrap();
        assert!(ingest.holds_bodies_through(&filter, 149, false).unwrap());
        assert!(
            !ingest.holds_bodies_through(&filter, 201, false).unwrap(),
            "frame 150 was never received"
        );
        assert_eq!(
            prefetch_rx.try_recv().unwrap(),
            (filter.clone(), 150),
            "and is asked for, not the frames above it this archive holds"
        );
        assert!(prefetch_rx.try_recv().is_err());
        let held = ingest.held_bodies();
        assert_eq!(held.frames_held(&filter, 201, false), None);
        assert_eq!(held.frames_held(&filter, 149, false), Some(148));
        assert!(!ingest.materialize_through(&filter, 201).unwrap());
        assert_eq!(
            ingest.materialized_height(&filter).unwrap(),
            149,
            "nothing past the missing frame is executed"
        );
        let verifier = ingest.verifier();
        assert_eq!(verifier.stored_above_cursor(&filter, 149), None);
        assert_eq!(
            verifier.stored_above_cursor(&filter, 151),
            Some(frames[150].clone()),
            "a frame stored above the cursor can be admitted again from the store"
        );

        // Frame 180's stored copy is replaced by another body after it was
        // admitted: execution stops below it, and it is asked for again.
        let mut replaced = frames[179].clone();
        replaced.header.as_mut().unwrap().fee_multiplier_vote = 9;
        clock
            .store_shard_clock_frame_for_serving(&[0xdd; 32], &replaced)
            .unwrap();
        ingest.admit(&filter, frames[149].clone(), true);
        assert!(ingest.holds_bodies_through(&filter, 201, false).unwrap());
        assert!(!ingest.materialize_through(&filter, 201).unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 179);
        assert!(!ingest.holds_bodies_through(&filter, 201, false).unwrap());
        assert_eq!(prefetch_rx.try_recv().unwrap(), (filter.clone(), 180));

        ingest.admit(&filter, frames[179].clone(), true);
        assert!(ingest.holds_bodies_through(&filter, 201, false).unwrap());
        assert!(ingest.materialize_through(&filter, 201).unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 201);
    }

    /// What the ingest holds is read without it, so a proposal does not wait
    /// for execution or intake holding the ingest. A header it has published
    /// nothing for is left to the ingest, which publishes the shard on its
    /// next retry pass.
    #[tokio::test(flavor = "multi_thread")]
    async fn held_bodies_answer_while_the_ingest_is_held() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let unknown = vec![0x42; 32];
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        for frame in chain(&filter, 3) {
            ingest.admit(&filter, frame, true);
        }
        let held = ingest.held_bodies();
        let ingest = std::sync::Mutex::new(ingest);
        let execution = ingest.lock().unwrap();
        assert_eq!(held.frames_held(&filter, 3, false), Some(3));
        assert_eq!(
            held.frames_held(&filter, 4, true),
            Some(4),
            "a provably empty header stands in for its own body"
        );
        assert_eq!(held.frames_held(&filter, 5, true), None);
        assert_eq!(held.frames_held(&unknown, 1, true), None);
        drop(execution);
        ingest.lock().unwrap().retry_pending();
        assert_eq!(held.frames_held(&unknown, 1, true), Some(1));
        assert_eq!(held.frames_held(&unknown, 1, false), None);
    }

    /// A voter's need for frame `frame_number` of `address`, naming no
    /// identity: answered by number.
    fn vote_need(address: &[u8], frame_number: u64, empty: bool) -> ShardBodyNeed {
        ShardBodyNeed {
            address: address.to_vec(),
            frame_number,
            empty,
            vote: true,
            ..Default::default()
        }
    }

    /// A need for `header`'s bodies, naming its identity and its parent's.
    fn header_need(header: &FrameHeader, vote: bool) -> ShardBodyNeed {
        ShardBodyNeed {
            vote,
            ..ShardBodyNeed::for_vote(header)
        }
    }

    /// A body counts as held for a GLOBAL proposal's header only as the
    /// frame the header names, and below it as the parents the held chain
    /// names: sequenced ingest drops another copy there and waits for the
    /// named frame. An archive holding another frame at the header's number,
    /// at its parent's, or further down the held chain, neither votes for
    /// the header nor proposes it, and says where; one whose copy there it
    /// no longer remembers neither. The leader's check records nothing then.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_counts_as_held_only_as_the_frame_the_header_names() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 4);
        let identity = |output: &[u8]| quil_crypto::poseidon::hash_bytes_to_32(output).unwrap();
        let header = |frame: &AppShardFrame| frame.header.clone().unwrap();
        // Another certified frame 2, and a frame 3 naming it.
        let mut other2 = frames[1].clone();
        other2.header.as_mut().unwrap().output = vec![0xb2; 32];
        let mut other3 = frames[2].clone();
        other3.header.as_mut().unwrap().output = vec![0xb3; 32];
        other3.header.as_mut().unwrap().parent_selector = identity(&[0xb2; 32]).to_vec();

        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        for frame in &frames[..3] {
            ingest.admit(&filter, frame.clone(), true);
        }
        let held = ingest.held_bodies();
        for vote in [true, false] {
            let need = header_need(&header(&frames[2]), vote);
            assert_eq!(held.other_copy(&need), None);
            let answer = if vote {
                held.held_for_vote(&need)
            } else {
                held.frames_held_for(&need)
            };
            assert_eq!(answer, Some(3), "the named chain is held (vote: {vote})");
        }
        assert_eq!(
            held.held_for_vote(&header_need(&header(&frames[3]), true)),
            None,
            "frame 4 is not held"
        );
        let mut empty4 = header(&frames[3]);
        empty4.requests_root = vec![0; 32];
        assert_eq!(
            held.held_for_vote(&header_need(&empty4, true)),
            Some(4),
            "a provably empty header on the held chain stands in for its body"
        );

        let sibling = header_need(&header(&other3), true);
        assert_eq!(
            held.held_for_vote(&sibling),
            None,
            "held_by_number: sibling_body_voted: a voter holding another frame 3 voted"
        );
        assert_eq!(held.other_copy(&sibling), Some(HeldMismatch::Other(3)));
        let mut on_other = empty4.clone();
        on_other.parent_selector = identity(&[0xb3; 32]).to_vec();
        assert_eq!(
            held.other_copy(&header_need(&on_other, true)),
            Some(HeldMismatch::Other(3)),
            "held_parent_unchecked: the header's parent is checked too"
        );
        assert_eq!(
            held.frames_held_for(&header_need(&header(&other3), false)),
            None,
            "leader_by_number: a leader holding another frame 3 proposes no header naming its own"
        );
        assert!(
            !held.lock().wanted.contains_key(&filter),
            "a leader's check of a header naming another frame records nothing"
        );

        // Down the held chain: the archive holds another frame 2 under the
        // named frame 3.
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, other2.clone(), true);
        ingest.admit(&filter, frames[2].clone(), true);
        let held = ingest.held_bodies();
        let named = header_need(&header(&frames[2]), true);
        assert_eq!(
            held.held_for_vote(&named),
            None,
            "held_parent_unchecked: frame 3's parent is held as another frame"
        );
        assert_eq!(held.other_copy(&named), Some(HeldMismatch::Other(2)));
        let mut empty3 = header(&frames[2]);
        empty3.frame_number = 4;
        empty3.output = vec![0x44; 32];
        empty3.requests_root = vec![0; 32];
        empty3.parent_selector = identity(&frames[2].header.as_ref().unwrap().output).to_vec();
        assert_eq!(
            held.other_copy(&header_need(&empty3, true)),
            Some(HeldMismatch::Other(2)),
            "held_chain_unwalked: the chain is followed down the held copies"
        );
        assert_eq!(
            held.held_for_vote(&vote_need(&filter, 3, false)),
            Some(3),
            "a need naming no identity is answered by number"
        );
    }

    /// The identities of held copies are remembered for every buffered
    /// frame and the highest [`MAX_HELD_COPIES_PER_SHARD`] others above the
    /// cursor, so a shard far ahead of it costs a bounded record; a header
    /// whose frame is held as a copy forgotten in between is not counted as
    /// held, while one at the head of the shard still is. Materializing
    /// forgets the copies below the cursor.
    #[tokio::test(flavor = "multi_thread")]
    async fn held_copies_are_remembered_in_a_bounded_window() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let window = MAX_BUFFERED_FRAMES_PER_SHARD as u64;
        let to = 4 * window;
        let frames = chain(&filter, to);
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        for frame in &frames {
            ingest.admit(&filter, frame.clone(), true);
        }
        let held = ingest.held_bodies();
        let copies = held.lock().copies.get(&filter).map_or(0, BTreeMap::len);
        assert_eq!(
            copies,
            MAX_BUFFERED_FRAMES_PER_SHARD + MAX_HELD_COPIES_PER_SHARD,
            "held_copies_unbounded: {copies} copies remembered"
        );
        let need = |number: u64| {
            ShardBodyNeed::for_vote(frames[number as usize - 1].header.as_ref().unwrap())
        };
        assert_eq!(held.held_for_vote(&need(to)), Some(to), "the head is held");
        assert_eq!(
            held.held_for_vote(&need(window)),
            Some(window),
            "the buffer is held"
        );
        assert_eq!(
            held.other_copy(&need(window + 10)),
            Some(HeldMismatch::Unknown(window + 10)),
            "a copy forgotten in between is not counted as held"
        );
        assert!(ingest.materialize_through(&filter, 2).unwrap());
        assert!(
            held.lock().copies[&filter].keys().all(|&number| number > 2),
            "held_copies_kept: copies at or below the cursor are forgotten"
        );
    }

    /// Sequenced ingest checks, below a carried header and its parent, every
    /// buffered copy down the chain the header names, and the first copy
    /// held below them, buffered or stored; it drops one of another frame
    /// and waits for the named one. A voter checks exactly those copies:
    /// buffered ones are remembered while buffered, so a shard whose cursor
    /// advanced with more frames held above it than copies are remembered
    /// still has the buffered copies a header's chain runs through checked,
    /// and the stored copies below them in the runs they fold into.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_voter_checks_the_buffered_chain_execution_checks() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let window = MAX_BUFFERED_FRAMES_PER_SHARD as u64;
        let first = 2 * window;
        let cursor = 8;
        let named = first + cursor;
        let frames = chain(&filter, 4 * window + 8);
        // Another certified frame at the lowest number of the buffer's
        // upper run; the chain's frame above names its own.
        let mut other = frames[first as usize].clone();
        other.header.as_mut().unwrap().output = vec![0xa5; 32];
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        for frame in &frames[..first as usize] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(ingest.materialize_through(&filter, cursor).unwrap());
        // The buffer takes the next `cursor` frames, above the frames that
        // left it stored; the rest are stored too.
        ingest.admit(&filter, other.clone(), true);
        for frame in &frames[first as usize + 1..first as usize + 130] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(ingest.buffered[&filter].contains_key(&(first + 1)));
        assert!(ingest.buffered[&filter].contains_key(&named));
        let header = frames[named as usize - 1].header.clone().unwrap();
        let held = ingest.held_bodies();
        let need = header_need(&header, true);
        assert_eq!(
            held.held_for_vote(&need),
            None,
            "unchecked_chain_voted: a voter voted for a header whose buffered chain execution drops a copy of"
        );
        assert_eq!(
            held.other_copy(&need),
            Some(HeldMismatch::Other(first + 1)),
            "buffered_copy_forgotten: the buffered copy the chain runs through is checked"
        );
        assert_eq!(held.frames_held_for(&header_need(&header, false)), None);
        // Execution drops that copy.
        let vouched = HashMap::from([(named, header.clone())]);
        ingest.carried_chain(&filter, cursor, &vouched, None);
        assert!(
            !ingest.buffered[&filter].contains_key(&(first + 1)),
            "sequenced ingest drops the copy the voter checked"
        );
        // With the named frame, the chain is held: the walk ends at the
        // stored copy below the buffer's upper run, as execution's does.
        ingest.admit(&filter, frames[first as usize].clone(), true);
        assert_eq!(held.held_for_vote(&need), Some(named - cursor));

        // Frames past the remembered copies: the stored copies below that
        // run fold into one, which links the chain to the cursor.
        for frame in &frames[first as usize + 130..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert_eq!(
            (held.held_for_vote(&need), held.other_copy(&need)),
            (Some(named - cursor), None),
            "folded_copy_unvoted: a chain held down to the cursor is not voted for"
        );
    }

    /// Whether a buffered copy's parent is a session's genesis cannot be told
    /// while GLOBAL's records cannot be read: the walk is retried, and drops no
    /// copy. Copies linked by identity need no record.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_walk_whose_records_cannot_be_read_drops_no_copy() {
        use quil_execution::global_intrinsic::handoff;
        struct Unset;
        impl Drop for Unset {
            fn drop(&mut self) {
                handoff::set_follow_executed_tip_frame_for_thread(None);
            }
        }
        let _policy = install_handoff_policy();
        let _unset = Unset;
        handoff::set_follow_executed_tip_frame_for_thread(Some(0));
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        for linked in [true, false] {
            let mut frames = chain(&filter, 4);
            if !linked {
                frames[1].header.as_mut().unwrap().parent_selector = vec![0x5e; 32];
            }
            let (ingest, _) = fixture();
            let mut ingest = ingest.sequenced();
            for frame in &frames {
                ingest.admit(&filter, frame.clone(), true);
            }
            let vouched = HashMap::from([(4, frames[3].header.clone().unwrap())]);
            let walked = ingest.carried_chain(&filter, 0, &vouched, Some(1));
            assert_eq!(
                (walked.hold.is_none(), ingest.buffered[&filter].len()),
                (linked, 4),
                "unreadable: a copy that needs the records must stop the walk, and none be dropped"
            );
        }
    }

    /// A new session's first frame names the session's genesis, not the
    /// sealed session's last frame below it, which is held as the frame
    /// GLOBAL committed there and sequenced without checking its identity
    /// ([`ArchiveAppShardIngest::committed_held`]). A voter and a leader
    /// count such a header as held, as execution does; checked as another
    /// frame, every voter declined each new session's first header.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_header_over_the_sealed_last_frame_global_committed_is_held() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let mut frames = chain(&filter, 4);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let (global, successors) = sealed_sessions(&filter, &[(3, sealed)]);
        // The new session's first frame names its genesis.
        frames[3].header.as_mut().unwrap().parent_selector = successors[0].genesis.to_vec();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[1].clone(), true);
        ingest.admit(&filter, frames[2].clone(), false);
        ingest.admit(&filter, frames[3].clone(), true);
        assert!(ingest.is_held(&filter, 3), "no certified frame links to it");
        let header = frames[3].header.clone().unwrap();
        let held = ingest.held_bodies();
        assert_eq!(
            held.other_copy(&header_need(&header, true)),
            None,
            "committed_copy_checked: the frame GLOBAL committed is checked against the header's parent"
        );
        assert_eq!(held.held_for_vote(&header_need(&header, true)), Some(4));
        assert_eq!(held.frames_held_for(&header_need(&header, false)), Some(4));
        let vouched = HashMap::from([(4, header)]);
        assert!(
            ingest
                .materialize_through_vouched(&filter, 4, &vouched, 1)
                .unwrap(),
            "sequenced ingest takes it too"
        );
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 4);
    }

    /// The chain of [`a_header_over_the_sealed_last_frame_global_committed_is_held`]
    /// with the sealed last frame's parent also held without a certificate:
    /// final only through the frame GLOBAL committed, which no certified
    /// frame links to.
    fn held_parent_below_sealed_last_frame(
        filter: &[u8],
    ) -> (ArchiveAppShardIngest, Vec<AppShardFrame>) {
        let mut frames = chain(filter, 4);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let (global, successors) = sealed_sessions(filter, &[(3, sealed)]);
        // The new session's first frame names its genesis.
        frames[3].header.as_mut().unwrap().parent_selector = successors[0].genesis.to_vec();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(filter, frames[0].clone(), true);
        ingest.admit(filter, frames[1].clone(), false);
        ingest.admit(filter, frames[2].clone(), false);
        ingest.admit(filter, frames[3].clone(), true);
        assert!(
            ingest.is_held(filter, 2),
            "premise: no certified frame links to it"
        );
        assert!(
            ingest.is_held(filter, 3),
            "premise: no certified frame links to it"
        );
        (ingest, frames)
    }

    /// After an archive restart across a seal, the sealed last frame and
    /// its parent arrived without certificates. The parent is final only
    /// through the frame GLOBAL committed, yet stayed held: every ask
    /// skipped it as held, and every header above it was held back from
    /// GLOBAL proposals. The committed frame authenticates it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_parent_held_below_the_sealed_last_frame_is_taken() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, frames) = held_parent_below_sealed_last_frame(&filter);
        let holds = ingest.holds_bodies_through(&filter, 4, false).unwrap();
        println!("REACH restart-gap body check answered {holds}");
        assert!(
            holds,
            "held_below_committed: the header over the seal is held back"
        );
        assert!(!ingest.is_held(&filter, 2), "taken, not held");
        let header = frames[3].header.clone().unwrap();
        assert_eq!(
            ingest
                .held_bodies()
                .held_for_vote(&header_need(&header, true)),
            Some(4)
        );
        let vouched = HashMap::from([(4, header)]);
        assert!(ingest
            .materialize_through_vouched(&filter, 4, &vouched, 1)
            .unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 4);
    }

    /// Sequenced materialization takes the same parent when GLOBAL
    /// sequences the header over the seal before any body check ran.
    #[tokio::test(flavor = "multi_thread")]
    async fn sequenced_materialization_takes_a_parent_held_below_the_sealed_last_frame() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, frames) = held_parent_below_sealed_last_frame(&filter);
        let vouched = HashMap::from([(4, frames[3].header.clone().unwrap())]);
        let reached = ingest
            .materialize_through_vouched(&filter, 4, &vouched, 1)
            .unwrap();
        println!("REACH restart-gap materialization reached {reached}");
        assert!(
            reached,
            "held_below_committed: materialization stopped at the held parent"
        );
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 4);
    }

    /// Frames `1..=to` of `filter`'s [`chain`] over GLOBAL state in which
    /// a session sealed at each of `seals` with the identity of the chain's
    /// frame there; the frame after each seal opens the successor and
    /// names its genesis, as a session's first frame does.
    fn chain_over_seals(
        filter: &[u8],
        to: u64,
        seals: &[u64],
    ) -> (Vec<AppShardFrame>, Arc<quil_hypergraph::HypergraphCrdt>) {
        let mut frames = chain(filter, to);
        let checkpoints: Vec<_> = seals
            .iter()
            .map(|&frame| {
                let header = frames[frame as usize - 1].header.as_ref().unwrap();
                (frame, frame_identity(header).unwrap())
            })
            .collect();
        let (global, successors) = sealed_sessions(filter, &checkpoints);
        for (&frame, successor) in seals.iter().zip(&successors) {
            frames[frame as usize]
                .header
                .as_mut()
                .unwrap()
                .parent_selector = successor.genesis.to_vec();
        }
        (frames, global)
    }

    /// Materialize `filter` through `top` under its certified header in
    /// `frames`, after a voter's check of that header; returns the
    /// voter's answer, whether the ingest reached `top`, and the frames
    /// below `top` it dropped as another frame than GLOBAL's.
    fn vote_then_sequence(
        ingest: &mut ArchiveAppShardIngest,
        filter: &[u8],
        frames: &[AppShardFrame],
        top: u64,
    ) -> (Option<u64>, Option<HeldMismatch>, bool, Vec<u64>) {
        let header = frames[top as usize - 1].header.clone().unwrap();
        let held = ingest.held_bodies();
        let vote = held.held_for_vote(&header_need(&header, true));
        let other = held.other_copy(&header_need(&header, true));
        let vouched = HashMap::from([(top, header)]);
        let reached = ingest
            .materialize_through_vouched(filter, top, &vouched, 1)
            .unwrap()
            && ingest.materialized_height(filter).unwrap() == top;
        let dropped = ingest
            .carried
            .get(filter)
            .map(|carried| carried.keys().copied().collect())
            .unwrap_or_default();
        (vote, other, reached, dropped)
    }

    /// A sealed session's last frame, admitted with a certificate and so
    /// buffered, under the next session's first frame, which names the
    /// session's genesis rather than it: GLOBAL committed that last frame,
    /// so it is the frame GLOBAL sequences there. A voter and sequenced
    /// ingest must take it under a header vouched above the opener.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vouched_opener_at_cursor_plus_2_keeps_the_sealed_last_frame() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 4;
        let (frames, global) = chain_over_seals(&filter, top, &[cursor + 1]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.buffered[&filter].contains_key(&(cursor + 1)),
            "premise: the sealed last frame is buffered"
        );
        let (vote, other, reached, dropped) =
            vote_then_sequence(&mut ingest, &filter, &frames, top);
        println!(
            "REACH sibling vote {vote:?} other {other:?} reached {reached} dropped {dropped:?}"
        );
        assert_eq!(
            vote,
            Some(top - cursor),
            "opener_vote_declined: a voter declined the header over the sealed last frame ({other:?})"
        );
        assert!(
            dropped.is_empty(),
            "sealed_last_frame_dropped: sequenced ingest dropped {dropped:?} as another frame"
        );
        assert!(
            reached,
            "opener_stalled: sequenced ingest did not reach the vouched header"
        );
    }

    /// Two session boundaries above the cursor, each sealed session's last
    /// frame held without a certificate, as no certified frame links to
    /// it: the next session's first frame names that session's genesis.
    /// GLOBAL committed both, the lower one only through the head's
    /// predecessor; a header vouched above both must be voted and reached.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_session_boundaries_above_the_cursor_are_both_taken() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 8;
        let seals = [cursor + 2, cursor + 5];
        let (frames, global) = chain_over_seals(&filter, top, &seals);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            let number = frame.header.as_ref().unwrap().frame_number;
            ingest.admit(&filter, frame.clone(), !seals.contains(&number));
        }
        for number in seals {
            assert!(
                ingest.is_held(&filter, number),
                "premise: no certified frame links to {number}"
            );
        }
        let (vote, other, reached, dropped) =
            vote_then_sequence(&mut ingest, &filter, &frames, top);
        let height = ingest.materialized_height(&filter).unwrap();
        println!(
            "REACH siblings vote {vote:?} other {other:?} reached {reached} height {height} \
             dropped {dropped:?}"
        );
        assert_eq!(
            vote,
            Some(top - cursor),
            "boundaries_vote_declined: a voter declined the header over both seals ({other:?})"
        );
        assert!(
            dropped.is_empty(),
            "sealed_last_frame_dropped: sequenced ingest dropped {dropped:?} as another frame"
        );
        assert!(
            reached,
            "boundaries_stalled: sequenced ingest stopped at {height} below the vouched header"
        );
    }

    /// The frames of `filter` sequenced ingest dropped as another frame
    /// than the chain carries there.
    fn dropped_frames(ingest: &ArchiveAppShardIngest, filter: &[u8]) -> Vec<u64> {
        ingest
            .carried
            .get(filter)
            .map(|carried| carried.keys().copied().collect())
            .unwrap_or_default()
    }

    /// [`a_vouched_opener_at_cursor_plus_2_keeps_the_sealed_last_frame`]
    /// on the sequence path alone, with no voter and no peer that answers:
    /// the sealed last frame GLOBAL committed is in hand, so sequenced
    /// ingest must keep it and reach the header without asking anyone.
    #[tokio::test(flavor = "multi_thread")]
    async fn sequenced_ingest_keeps_the_sealed_last_frame_under_an_opener() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 4;
        let (frames, global) = chain_over_seals(&filter, top, &[cursor + 1]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (asks, mut asked) = tokio::sync::mpsc::channel(64);
        let mut ingest = fixture_over(global, Some(clock))
            .sequenced()
            .with_gap_fetch(asks);
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        while asked.try_recv().is_ok() {}
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        let reached = ingest
            .materialize_through_vouched(&filter, top, &vouched, 1)
            .unwrap();
        let height = ingest.materialized_height(&filter).unwrap();
        let dropped = dropped_frames(&ingest, &filter);
        let mut asks = Vec::new();
        while let Ok((_, number)) = asked.try_recv() {
            asks.push(number);
        }
        println!(
            "REACH siblings reached {reached} height {height} dropped {dropped:?} asked {asks:?}"
        );
        assert!(
            dropped.is_empty(),
            "sealed_kept: sequenced ingest dropped {dropped:?} as another frame"
        );
        assert!(
            reached && height == top && asks.is_empty(),
            "reached_without_peer: sequenced ingest stopped at {height} after asking for {asks:?}"
        );
    }

    /// [`two_session_boundaries_above_the_cursor_are_both_taken`] on the
    /// sequence path alone, with no voter call before it.
    #[tokio::test(flavor = "multi_thread")]
    async fn sequenced_ingest_takes_two_session_boundaries_without_a_vote() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 8;
        let seals = [cursor + 2, cursor + 5];
        let (frames, global) = chain_over_seals(&filter, top, &seals);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            let number = frame.header.as_ref().unwrap().frame_number;
            ingest.admit(&filter, frame.clone(), !seals.contains(&number));
        }
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        let reached = ingest
            .materialize_through_vouched(&filter, top, &vouched, 1)
            .unwrap();
        let height = ingest.materialized_height(&filter).unwrap();
        let dropped = dropped_frames(&ingest, &filter);
        println!("REACH held copy reached {reached} height {height} dropped {dropped:?}");
        assert!(
            reached && height == top,
            "boundaries_stalled: sequenced ingest stopped at {height} below the vouched header"
        );
        assert!(
            dropped.is_empty(),
            "sealed_last_frame_dropped: sequenced ingest dropped {dropped:?} as another frame"
        );
    }

    /// [`sequenced_ingest_takes_two_session_boundaries_without_a_vote`] with
    /// no carried header to name the sealed frames: GLOBAL's committed state
    /// alone authenticates each.
    #[tokio::test(flavor = "multi_thread")]
    async fn ingest_takes_two_session_boundaries_without_a_carried_header() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 8;
        let seals = [cursor + 2, cursor + 5];
        let (frames, global) = chain_over_seals(&filter, top, &seals);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            let number = frame.header.as_ref().unwrap().frame_number;
            ingest.admit(&filter, frame.clone(), !seals.contains(&number));
        }
        let reached = ingest.materialize_through(&filter, top).unwrap();
        let height = ingest.materialized_height(&filter).unwrap();
        assert!(
            reached && height == top,
            "boundaries_stalled: ingest stopped at {height} with no carried header"
        );
    }

    /// Another frame than `frame` at its number, with the same parent.
    fn sibling_of(frame: &AppShardFrame, tag: u8) -> AppShardFrame {
        let mut sibling = frame.clone();
        sibling.header.as_mut().unwrap().output = vec![tag; 32];
        sibling
    }

    fn identity_of(frame: &AppShardFrame) -> [u8; 32] {
        frame_identity(frame.header.as_ref().unwrap()).unwrap()
    }

    /// `filter`'s chain through `top` with another frame at `at` admitted
    /// in place of the chain's own, over GLOBAL state without sessions:
    /// the ingest at cursor 1, the sibling and the frames above it
    /// admitted, the chain's own frame at `at` not.
    fn sibling_fixture(
        filter: &[u8],
        top: u64,
        at: u64,
    ) -> (ArchiveAppShardIngest, Vec<AppShardFrame>, AppShardFrame) {
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _store) = fixture_with_clock(Some(clock));
        sibling_over(ingest, filter, top, at)
    }

    /// [`sibling_fixture`] for a new `ingest`.
    fn sibling_over(
        ingest: ArchiveAppShardIngest,
        filter: &[u8],
        top: u64,
        at: u64,
    ) -> (ArchiveAppShardIngest, Vec<AppShardFrame>, AppShardFrame) {
        let frames = chain(filter, top);
        let mut ingest = ingest.sequenced();
        ingest.admit(filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(filter, 1).unwrap(),
            "premise: the cursor"
        );
        let sibling = sibling_of(&frames[at as usize - 1], 0xA0);
        for frame in &frames[1..] {
            let number = frame.header.as_ref().unwrap().frame_number;
            let frame = if number == at { &sibling } else { frame };
            ingest.admit(filter, frame.clone(), true);
        }
        assert!(
            ingest.buffered[filter].contains_key(&at),
            "premise: the sibling is buffered"
        );
        (ingest, frames, sibling)
    }

    fn sequence_to(
        ingest: &mut ArchiveAppShardIngest,
        filter: &[u8],
        frames: &[AppShardFrame],
        top: u64,
        global_frame: u64,
    ) -> bool {
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        ingest
            .materialize_through_vouched(filter, top, &vouched, global_frame)
            .unwrap()
            && ingest.materialized_height(filter).unwrap() == top
    }

    /// A link GLOBAL's view cannot classify (unavailable, then a GLOBAL
    /// state sync in progress) over a held copy: nothing is dropped and
    /// GLOBAL execution waits; once the view reads, the copy that is no
    /// session's sealed frame is dropped and the named one taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreadable_view_drops_nothing_until_it_reads() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let (mut ingest, frames, sibling) = sibling_fixture(&filter, top, 2);
        let mut waits = Vec::new();
        for error in [
            ViewError::Unavailable("test".into()),
            ViewError::SyncInProgress,
        ] {
            ingest.links.view_error = Some(error);
            waits.push(sequence_to(&mut ingest, &filter, &frames, top, 1));
        }
        let dropped = dropped_frames(&ingest, &filter);
        let kept = ingest.buffered[&filter].contains_key(&2);
        println!("REACH siblings waits {waits:?} dropped {dropped:?} kept {kept}");
        assert!(
            waits.iter().all(|reached| !reached) && dropped.is_empty() && kept,
            "nothing_dropped: an unreadable view dropped {dropped:?} (kept {kept}, reached {waits:?})"
        );
        ingest.links.view_error = None;
        assert!(
            !sequence_to(&mut ingest, &filter, &frames, top, 1),
            "premise: the named frame is not held yet"
        );
        assert_eq!(
            dropped_frames(&ingest, &filter),
            vec![2],
            "premise: dropped once read"
        );
        assert_eq!(
            ingest.links.dropped(&filter, 2, identity_of(&sibling)),
            Some(false),
            "premise: the dropped copy is kept, unpinned"
        );
        ingest.admit(&filter, frames[1].clone(), true);
        assert!(
            sequence_to(&mut ingest, &filter, &frames, top, 1),
            "named_reached: the named frame was not taken once it arrived"
        );
    }

    /// A header naming another frame at a number where GLOBAL committed
    /// the copy held: the committed copy is kept and the shard waits.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_committed_copy_is_never_dropped_as_a_sibling() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 2;
        let (mut frames, global) = chain_over_seals(&filter, top + 1, &[cursor + 1]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        ingest.admit(&filter, frames[1].clone(), true);
        // The header at 3 names a forged frame W at 2.
        frames[2].header.as_mut().unwrap().parent_selector = vec![0x57; 32];
        ingest.admit(&filter, frames[2].clone(), true);
        let reached = sequence_to(&mut ingest, &filter, &frames, top, 1);
        let kept = ingest.buffered[&filter].contains_key(&2);
        let dropped = dropped_frames(&ingest, &filter);
        println!("REACH siblings reached {reached} kept {kept} dropped {dropped:?}");
        assert!(
            kept && dropped.is_empty() && !reached,
            "committed_copy_kept: the copy GLOBAL committed was dropped ({dropped:?}, reached {reached})"
        );
    }

    /// A sealed session's last frame under a generation-0 (migrated legacy)
    /// session: the frame sealed there is the legacy tip, the session's
    /// genesis.
    #[test]
    fn a_generation_zero_session_seals_its_legacy_tip() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (global, _) = sealed_sessions(&filter, &[]);
        let view =
            quil_execution::global_intrinsic::handoff::CommittedView::capture(&global).unwrap();
        let mut zero = quil_execution::global_intrinsic::handoff::head(&view, &filter)
            .unwrap()
            .unwrap();
        zero.generation = 0;
        zero.base_frame = 5;
        zero.genesis = [0x5A; 32];
        let sealed = crate::app_handoff::sealed_at(&view, &zero, &mut HashMap::new())
            .map_err(|e| e.to_string());
        println!("REACH held copy sealed {sealed:?}");
        assert_eq!(
            sealed,
            Ok(crate::app_handoff::Sealed::Frame([0x5A; 32])),
            "gen0_classified_opener: generation 0's sealed frame is not its legacy tip"
        );
    }

    /// A link over a held sibling that a view staying behind the sequenced
    /// GLOBAL frame does not settle: GLOBAL execution waits within the bound,
    /// then the sibling is dropped provisionally, kept pinned in memory, and
    /// the named frame is taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unsettled_link_is_acted_on_provisionally_past_the_bound() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let (earlier, _) = sealed_sessions(&filter, &[]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (mut ingest, frames, sibling) =
            sibling_over(fixture_over(earlier, Some(clock)), &filter, top, 2);
        let waited = sequence_to(&mut ingest, &filter, &frames, top, 5);
        let kept = ingest.buffered[&filter].contains_key(&2);
        println!("REACH siblings waited {waited} kept {kept}");
        assert!(
            !waited && kept,
            "global_waits_while_pending: within the bound the sibling was dropped or passed"
        );
        ingest.links.skew = session_links::PENDING_BOUND + Duration::from_secs(1);
        assert!(
            !sequence_to(&mut ingest, &filter, &frames, top, 5),
            "premise: nothing named held"
        );
        let pinned = ingest.links.dropped(&filter, 2, identity_of(&sibling));
        let vote = ingest.held_bodies().held_for_vote(&header_need(
            frames[top as usize - 1].header.as_ref().unwrap(),
            true,
        ));
        println!("REACH siblings pinned {pinned:?} vote {vote:?}");
        assert_eq!(
            pinned,
            Some(true),
            "exits_at_bound: the sibling is not kept pinned past the bound"
        );
        assert_eq!(
            vote, None,
            "provisional_not_voted: a voter took a provisional link"
        );
        ingest.admit(&filter, frames[1].clone(), true);
        assert!(
            sequence_to(&mut ingest, &filter, &frames, top, 5),
            "exits_at_bound: the named frame was not taken past the bound"
        );
    }

    /// A session's sealed frame dropped provisionally while GLOBAL's view
    /// is behind is taken back from memory once the view shows the
    /// session opening above it, without asking anyone.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_provisional_drop_of_a_sealed_frame_is_revised() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 4;
        let (frames, later) = chain_over_seals(&filter, top, &[cursor + 1]);
        let (earlier, _) = sealed_sessions(&filter, &[]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(earlier, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        ingest.links.skew = session_links::PENDING_BOUND + Duration::from_secs(1);
        assert!(
            !sequence_to(&mut ingest, &filter, &frames, top, 5),
            "premise: dropped provisionally"
        );
        let sealed = identity_of(&frames[cursor as usize]);
        let pinned = ingest.links.dropped(&filter, cursor + 1, sealed);
        ingest.hypergraph = later;
        let reached = sequence_to(&mut ingest, &filter, &frames, top, 5);
        println!("REACH held copy pinned {pinned:?} reached {reached}");
        assert!(
            reached,
            "provisional_revised: the sealed frame dropped provisionally was not taken back"
        );
    }

    /// An opener verdict cached from GLOBAL records a GLOBAL state sync
    /// then replaced (another session in a listed generation): each call in
    /// `global_frames` sequences at that GLOBAL frame. Returns the link as
    /// published after each.
    fn verdict_after_install(global_frames: &[u64]) -> Vec<Option<Link>> {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 4;
        let (frames, global) = chain_over_seals(&filter, top, &[cursor + 1]);
        let genesis: [u8; 32] = frames[cursor as usize + 1]
            .header
            .as_ref()
            .unwrap()
            .parent_selector
            .as_slice()
            .try_into()
            .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        let link = |ingest: &ArchiveAppShardIngest| {
            ingest
                .held_bodies
                .link(&filter, cursor + 1, genesis)
                .map(|published| published.link)
        };
        let first = global_frames[0];
        ingest
            .materialize_through_vouched(&filter, cursor, &vouched, first)
            .unwrap();
        assert!(
            matches!(link(&ingest), Some(Link::Opener(_))),
            "premise: the opener verdict is cached"
        );
        let (_, replaced) = chain_over_seals(&filter, top, &[cursor + 1]);
        ingest.hypergraph = replaced.clone();
        replaced.note_global_sync_install();
        let mut links = Vec::new();
        for &global_frame in &global_frames[1..] {
            ingest
                .materialize_through_vouched(&filter, cursor, &vouched, global_frame)
                .unwrap();
            ingest.publish_held(&filter);
            links.push(link(&ingest));
        }
        links
    }

    /// GLOBAL frames apart: the verdict is read again.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_opener_verdict_is_read_again_after_a_sync_install() {
        let links = verdict_after_install(&[10, 15]);
        println!("REACH siblings links {links:?}");
        assert!(
            !matches!(links[0], Some(Link::Opener(_))),
            "verdict_reread: the opener verdict outlived the records it was read from"
        );
    }

    /// The next GLOBAL frame, and the same one again: the verdict is read
    /// again whatever the GLOBAL frames' distance.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_opener_verdict_is_read_again_at_any_global_step() {
        let step1 = verdict_after_install(&[10, 11]);
        let step0 = verdict_after_install(&[10, 10]);
        println!("REACH siblings step1 {step1:?} step0 {step0:?}");
        assert!(
            !matches!(step1[0], Some(Link::Opener(_))),
            "verdict_reread_step1: the opener verdict outlived the records at the next GLOBAL frame"
        );
        assert!(
            !matches!(step0[0], Some(Link::Opener(_))),
            "verdict_reread_step0: the opener verdict outlived the records at the same GLOBAL frame"
        );
    }

    /// A GLOBAL state sync installing while a link is classified: the
    /// verdict read then is no vote, and the next sequencing reads the
    /// records again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sync_install_during_a_classification_is_seen_next() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 4;
        let (frames, global) = chain_over_seals(&filter, top, &[cursor + 1]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global.clone(), Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        let need = header_need(frames[top as usize - 1].header.as_ref().unwrap(), true);
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        // An install before the call clears the cached verdict, so the
        // walk classifies the link; another installs during that read.
        global.note_global_sync_install();
        let installer = global.clone();
        ingest.links.on_classify = Some(Box::new(move || installer.note_global_sync_install()));
        let reads = ingest.links.record_reads;
        ingest
            .materialize_through_vouched(&filter, cursor, &vouched, 10)
            .unwrap();
        assert!(
            ingest.links.record_reads > reads,
            "premise: the walk classified the link"
        );
        let stale = ingest.held_bodies().held_for_vote(&need);
        println!("REACH sibling stale {stale:?}");
        assert_eq!(
            stale, None,
            "stale_not_voted: a verdict read while a sync installed was voted"
        );
        let reads = ingest.links.record_reads;
        ingest
            .materialize_through_vouched(&filter, cursor, &vouched, 11)
            .unwrap();
        let reread = ingest.links.record_reads > reads;
        let vote = ingest.held_bodies().held_for_vote(&need);
        println!("REACH sibling reread {reread} vote {vote:?}");
        assert!(
            reread && vote == Some(top - cursor),
            "reread_after_concurrent_install: the next sequencing did not read the records again \
             (reread {reread}, vote {vote:?})"
        );
    }

    /// A view behind the GLOBAL frame sequenced, at which a session opening
    /// is not yet recorded, then GLOBAL's view at a later frame that holds
    /// it: the cached session bases are read again at the new view.
    #[tokio::test(flavor = "multi_thread")]
    async fn session_bases_are_read_again_at_a_later_view() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 1;
        let top = cursor + 4;
        let (frames, later) = chain_over_seals(&filter, top, &[cursor + 1]);
        let (earlier, _) = sealed_sessions(&filter, &[]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(earlier, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        for frame in &frames[cursor as usize..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            !sequence_to(&mut ingest, &filter, &frames, top, 5),
            "premise: the earlier view is behind; the link waits"
        );
        ingest.hypergraph = later;
        let reached = sequence_to(&mut ingest, &filter, &frames, top, 5);
        let dropped = dropped_frames(&ingest, &filter);
        println!("REACH siblings reached {reached} dropped {dropped:?}");
        assert!(
            reached && dropped.is_empty(),
            "classified_opener: the later view's session was not read ({dropped:?})"
        );
    }

    /// The frame above the cursor names another parent than the frame
    /// materialized there while GLOBAL's view is too far behind to tell
    /// whether a session opens there: past the bound sequencing proceeds, the stored
    /// frame kept; once the view shows the session, it is the sealed frame
    /// and stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unsettled_cursor_link_keeps_the_stored_frame() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 2;
        let top = cursor + 1;
        let (frames, later) = chain_over_seals(&filter, top, &[cursor]);
        let (earlier, _) = sealed_sessions(&filter, &[]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(earlier, Some(clock.clone())).sequenced();
        for frame in &frames[..cursor as usize] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        let sealed = identity_of(&frames[cursor as usize - 1]);
        ingest.links.skew = session_links::PENDING_BOUND + Duration::from_secs(1);
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        ingest
            .materialize_through_vouched(&filter, top, &vouched, 5)
            .unwrap();
        let stored = clock
            .get_shard_clock_frame_header(&filter, cursor)
            .ok()
            .as_ref()
            .and_then(frame_identity);
        let owed = ingest
            .owed_bodies
            .get(&filter)
            .is_some_and(|owed| owed.contains_key(&cursor));
        let kept = ingest.links.cursor_kept(&filter);
        println!(
            "REACH siblings stored {} owed {owed} kept {kept:?}",
            stored == Some(sealed)
        );
        assert!(
            stored == Some(sealed) && !owed,
            "cursor_copy_kept: a provisional verdict released the stored cursor frame (owed {owed})"
        );
        assert!(
            kept.is_some_and(|kept| kept.frame == cursor && kept.stored == sealed),
            "released: the stored cursor frame is not kept for a later verdict ({kept:?})"
        );
        ingest.hypergraph = later;
        ingest
            .materialize_through_vouched(&filter, top, &vouched, 5)
            .unwrap();
        let kept = ingest.links.cursor_kept(&filter);
        println!("REACH siblings restored kept {kept:?}");
        assert!(
            kept.is_none()
                && clock
                    .get_shard_clock_frame_header(&filter, cursor)
                    .ok()
                    .as_ref()
                    .and_then(frame_identity)
                    == Some(sealed),
            "cursor_restored: the sealed cursor frame was not restored ({kept:?})"
        );
    }

    /// GLOBAL's records failing to read past the bound a view merely behind is
    /// given: a failed read says nothing of the frame, so the copy held above
    /// the cursor stays, not even dropped provisionally, and nothing is
    /// materialized.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_read_past_the_bound_drops_and_applies_nothing() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let (mut ingest, frames, sibling) = sibling_fixture(&filter, top, 2);
        ingest.links.view_error = Some(ViewError::Unavailable("test".into()));
        let first = sequence_to(&mut ingest, &filter, &frames, top, 1);
        ingest.links.skew = session_links::PENDING_BOUND + Duration::from_secs(1);
        let past = sequence_to(&mut ingest, &filter, &frames, top, 1);
        let kept = ingest.buffered[&filter]
            .get(&2)
            .is_some_and(|frame| identity_of(frame) == identity_of(&sibling));
        assert_eq!(
            (
                first || past,
                kept,
                dropped_frames(&ingest, &filter),
                ingest.links.dropped(&filter, 2, identity_of(&sibling)),
                ingest.materialized_height(&filter).unwrap(),
            ),
            (false, true, Vec::new(), None, 1),
            "failed_read_holds: a failed read dropped the copy or applied a frame"
        );
    }

    /// The same at the cursor: nothing above it is materialized, and the frame
    /// stored there is neither released nor sought as another.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_read_past_the_bound_waits_at_the_cursor() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 2;
        let top = cursor + 1;
        let (frames, global) = chain_over_seals(&filter, top, &[cursor]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        for frame in &frames[..cursor as usize] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        ingest.links.view_error = Some(ViewError::Unavailable("test".into()));
        ingest.admit(&filter, frames[top as usize - 1].clone(), true);
        ingest.links.skew = session_links::PENDING_BOUND + Duration::from_secs(1);
        let reached = [0; 2].map(|_| sequence_to(&mut ingest, &filter, &frames, top, 5));
        let owed = ingest
            .owed_bodies
            .get(&filter)
            .is_some_and(|owed| owed.contains_key(&cursor));
        assert_eq!(
            (
                reached,
                ingest.materialized_height(&filter).unwrap(),
                owed,
                ingest.links.cursor_kept(&filter).is_some(),
            ),
            ([false; 2], cursor, false, false),
            "failed_read_cursor: a failed read applied a frame or released the stored one"
        );
        ingest.links.view_error = None;
        assert!(
            sequence_to(&mut ingest, &filter, &frames, top, 5),
            "failed_read_cursor: the frame is taken once the records read"
        );
    }

    /// A carried header names another frame than the copy held at its number,
    /// buffered or held without a certificate, while GLOBAL's records cannot be
    /// read: the copy may be the one GLOBAL committed there, so it is neither
    /// dropped nor forgotten until they read.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_a_header_differs_from_is_kept_while_the_records_cannot_be_read() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 2);
        let sibling = sibling_of(&frames[1], 0xA0);
        let vouched = HashMap::from([(2, frames[1].header.clone().unwrap())]);
        let mut kept = Vec::new();
        let mut kept_once_read = Vec::new();
        for certified in [true, false] {
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            let (ingest, _store) = fixture_with_clock(Some(clock));
            let mut ingest = ingest.sequenced();
            ingest.admit(&filter, frames[0].clone(), true);
            assert!(
                ingest.materialize_through(&filter, 1).unwrap(),
                "premise: the cursor"
            );
            ingest.admit(&filter, sibling.clone(), certified);
            let holds = |ingest: &ArchiveAppShardIngest| {
                let buffered = ingest
                    .buffered
                    .get(&filter)
                    .is_some_and(|buffered| buffered.contains_key(&2));
                buffered || ingest.is_held(&filter, 2)
            };
            assert!(holds(&ingest), "premise: the copy is held");
            ingest.links.view_error = Some(ViewError::Unavailable("test".into()));
            ingest.carried_chain(&filter, 1, &vouched, Some(1));
            kept.push(holds(&ingest));
            ingest.links.view_error = None;
            ingest.carried_chain(&filter, 1, &vouched, Some(1));
            kept_once_read.push(holds(&ingest));
        }
        assert_eq!(
            kept,
            [true, true],
            "unread_copy_kept: a copy (certified, uncertified) was dropped on a failed read"
        );
        assert_eq!(kept_once_read, [false, false], "premise: dropped once read");
    }

    /// Sets the frame from which GLOBAL frames move shards through the headers
    /// they executed, on this thread until dropped.
    struct FollowFrom;

    impl FollowFrom {
        fn set(frame: Option<u64>) -> Self {
            quil_execution::global_intrinsic::handoff::set_follow_executed_tip_frame_for_thread(
                frame,
            );
            Self
        }
    }

    impl Drop for FollowFrom {
        fn drop(&mut self) {
            quil_execution::global_intrinsic::handoff::set_follow_executed_tip_frame_for_thread(
                None,
            );
        }
    }

    /// A sealed session's last frame, sought in place of another copy, while a
    /// GLOBAL state sync makes its link unreadable: the genesis the frame above
    /// names is not taken for the frame sought, which is accepted on arrival.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unreadable_link_leaves_the_frame_sought_there() {
        let _follow = FollowFrom::set(Some(0));
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 4;
        let (frames, global) = chain_over_seals(&filter, top, &[2]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global.clone(), Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, sibling_of(&frames[1], 0xA0), true);
        for frame in &frames[2..] {
            ingest.admit(&filter, frame.clone(), true);
        }
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        ingest.carried_chain(&filter, 0, &vouched, Some(5));
        let sealed = identity_of(&frames[1]);
        assert_eq!(
            ingest.carried[&filter].get(&2),
            Some(&sealed),
            "premise: the sealed frame is sought"
        );
        global.note_global_sync_install();
        ingest.links.view_error = Some(ViewError::SyncInProgress);
        assert!(
            !sequence_to(&mut ingest, &filter, &frames, top, 6),
            "premise: the sealed frame is not held"
        );
        let sought = ingest.carried[&filter].get(&2).copied();
        ingest.admit(&filter, frames[1].clone(), true);
        let accepted = ingest.buffered[&filter].contains_key(&2);
        assert_eq!(
            (sought, accepted),
            (Some(sealed), true),
            "sought_kept: an unreadable link changed the frame sought below it"
        );
    }

    /// A frame dropped for the one a carried header named, which a later
    /// header's chain names after all: from the follow executed tip frame on it
    /// is accepted again; before it, the frame named first stays the one
    /// sought.
    #[tokio::test(flavor = "current_thread")]
    async fn a_frame_named_again_is_accepted_from_the_follow_frame_on() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let named_first = sibling_of(&frames[1], 0xB0);
        let mut accepted = Vec::new();
        for follow in [None, Some(5), Some(0)] {
            let _follow = FollowFrom::set(follow);
            let (ingest, _) = fixture();
            let mut ingest = ingest.sequenced();
            for frame in [&frames[0], &sibling_of(&frames[1], 0xA0), &frames[2]] {
                ingest.admit(&filter, frame.clone(), true);
            }
            let first = HashMap::from([(2, named_first.header.clone().unwrap())]);
            ingest.carried_chain(&filter, 0, &first, Some(4));
            assert_eq!(
                ingest.carried[&filter].get(&2),
                Some(&identity_of(&named_first)),
                "premise: another frame is sought"
            );
            let later = HashMap::from([(3, frames[2].header.clone().unwrap())]);
            ingest.carried_chain(&filter, 0, &later, Some(5));
            ingest.admit(&filter, frames[1].clone(), true);
            accepted.push(ingest.buffered[&filter].contains_key(&2));
        }
        assert_eq!(
            accepted,
            [false, false, true],
            "named_again: the frame sought must follow the chain from the frame on, not before"
        );
    }

    /// The header of a session's first frame, empty, its body held by nobody:
    /// no copy held names the genesis it does, so sequenced ingest never
    /// classified that link. A leader and a voter count it over the frame its
    /// predecessor sealed, above the cursor and at it, and decline it while
    /// GLOBAL's records, behind the frame it sequenced last, show no such
    /// session.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_frames_header_counts_over_the_sealed_frame_without_its_body() {
        use quil_types::consensus::{self, CommitteeHandoffPolicy, LegacyHistory};
        // The process's, as on every network with sessions: without one a
        // voter takes no link for a session's.
        struct NoPolicy;
        impl Drop for NoPolicy {
            fn drop(&mut self) {
                consensus::set_committee_handoff_policy(None);
            }
        }
        let _restore = NoPolicy;
        consensus::set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history: LegacyHistory::Migrate,
            membership_boundary_frame: 0,
            first_session_boundary_frame: 0,
        }));
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (frames, global) = chain_over_seals(&filter, 3, &[2]);
        let (earlier, _) = sealed_sessions(&filter, &[]);
        let need = |vote| ShardBodyNeed {
            empty: true,
            ..header_need(frames[2].header.as_ref().unwrap(), vote)
        };
        let mut counted = Vec::new();
        for global in [global, earlier] {
            for cursor in [1, 2] {
                let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
                let mut ingest = fixture_over(global.clone(), Some(clock)).sequenced();
                for frame in &frames[..2] {
                    ingest.admit(&filter, frame.clone(), true);
                }
                assert!(
                    ingest.materialize_through(&filter, cursor).unwrap(),
                    "premise: the cursor"
                );
                ingest.publish_held(&filter);
                let held = ingest.held_bodies();
                held.note_sequencing(&global, 5, false);
                counted.push((
                    held.frames_held_for(&need(false)),
                    held.held_for_vote(&need(true)),
                ));
            }
        }
        assert_eq!(
            counted,
            [
                (Some(2), Some(2)),
                (Some(1), Some(1)),
                (None, None),
                (None, None)
            ],
            "first_header_counted: leader and voter over the sealed frame, at cursors 1 and 2, with the \
             session recorded and not"
        );
    }

    /// The frame above the cursor names another parent than the frame
    /// materialized there, and no session opens there: the carried frame's
    /// body is sought, and the stored frame served until it arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_final_sibling_at_the_cursor_releases_the_stored_frame() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 2;
        let top = cursor + 1;
        let mut frames = chain(&filter, top);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _store) = fixture_with_clock(Some(clock.clone()));
        let mut ingest = ingest.sequenced();
        for frame in &frames[..cursor as usize] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        frames[top as usize - 1]
            .header
            .as_mut()
            .unwrap()
            .parent_selector = vec![0x57; 32];
        ingest.admit(&filter, frames[top as usize - 1].clone(), true);
        let vouched = HashMap::from([(top, frames[top as usize - 1].header.clone().unwrap())]);
        ingest
            .materialize_through_vouched(&filter, cursor, &vouched, 1)
            .unwrap();
        let served = clock.get_shard_clock_frame_header(&filter, cursor).is_ok();
        let owed = ingest
            .owed_bodies
            .get(&filter)
            .is_some_and(|owed| owed.contains_key(&cursor));
        println!("REACH held copy served {served} owed {owed}");
        assert!(
            owed,
            "final_half2_ran: the carried frame's body is not sought"
        );
        assert!(
            served,
            "cursor_copy_unserved: nothing is served while the carried frame's body is sought"
        );
    }

    /// A frame the carried chain names, stored but not buffered (the
    /// buffer bound evicted it), names its parent as a buffered copy does:
    /// a buffered certified frame of another identity below it is dropped
    /// and the carried frame waited for, as on an archive holding the
    /// named frame buffered, and a voter holding the same copies declines
    /// the header.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stored_named_frame_names_its_parent() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let (mut ingest, frames, sibling) = sibling_fixture(&filter, top, 3);
        // Frame 4 leaves the buffer as the bound evicts it; it stays stored.
        ingest.buffered.get_mut(&filter).unwrap().remove(&4);
        ingest.held_bodies.unbuffer_copy(&filter, 4);
        ingest.unhold(&filter, 4);
        assert!(
            ingest
                .stored
                .get(&filter)
                .is_some_and(|s| s.contains_key(&4)),
            "premise: frame 4 is stored"
        );
        let (vote, other, reached, dropped) =
            vote_then_sequence(&mut ingest, &filter, &frames, top);
        let applied: Vec<_> = ingest
            .materialized_frames
            .iter()
            .filter(|(number, _)| *number == 3)
            .map(|(_, identity)| *identity)
            .collect();
        println!(
            "REACH fencing vote {vote:?} other {other:?} reached {reached} dropped {dropped:?} applied {}",
            applied.contains(&Some(identity_of(&sibling)))
        );
        assert!(
            dropped == vec![3] && !reached && applied.is_empty(),
            "stored_named_sibling_applied: the sibling below a stored named frame was not dropped \
             (dropped {dropped:?}, reached {reached})"
        );
        assert_eq!(
            other,
            Some(HeldMismatch::Other(3)),
            "stored_named_voted: a voter passed the sibling below a stored named frame"
        );
        ingest.admit(&filter, frames[2].clone(), true);
        assert!(
            sequence_to(&mut ingest, &filter, &frames, top, 1),
            "named_reached: the carried frame was not taken once it arrived"
        );
        assert!(ingest
            .materialized_frames
            .contains(&(3, Some(identity_of(&frames[2])))));
    }

    /// A sealed session's last frame below a later session boundary, as an
    /// archive two sessions behind fetches it: GLOBAL committed it, so it
    /// is prepared at once, without a certified descendant it never has.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_gap_fetched_seal_below_a_later_boundary_is_committed() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (frames, global) = chain_over_seals(&filter, 5, &[2, 4]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let ingest = fixture_over(global, Some(clock)).sequenced();
        let validator = ingest.validator();
        let asked = std::sync::Mutex::new(Vec::new());
        let fetch = |number: u64| {
            asked.lock().unwrap().push(number);
            async { None }
        };
        let committed = validator.committed_by_global(&frames[1]);
        let (run, prepared) = prepare_gap_fetched(&validator, frames[1].clone(), fetch).await;
        let asked = asked.lock().unwrap().clone();
        println!(
            "REACH gapseal committed {committed} asked {asked:?} run {} prepared {}",
            run.len(),
            prepared.is_ok()
        );
        assert!(
            committed && asked.is_empty(),
            "lower_seal_uncommitted: the seal below a later boundary was not taken as committed \
             (asked {asked:?})"
        );
        assert!(prepared.is_ok(), "{prepared:?}");
    }

    /// The frame above the cursor names another parent than the stored
    /// cursor frame, which GLOBAL committed there (a sealed session's last
    /// frame): a final sibling verdict keeps the committed copy served,
    /// owes no other body and holds the shard, as a buffered copy is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_committed_cursor_frame_is_never_released() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let cursor = 2;
        let top = cursor + 1;
        let (mut frames, global) = chain_over_seals(&filter, top, &[cursor]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock.clone())).sequenced();
        for frame in &frames[..cursor as usize] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.materialize_through(&filter, cursor).unwrap(),
            "premise: the cursor"
        );
        // The header above names a forged frame W at the cursor.
        frames[top as usize - 1]
            .header
            .as_mut()
            .unwrap()
            .parent_selector = vec![0x57; 32];
        ingest.admit(&filter, frames[top as usize - 1].clone(), true);
        assert_eq!(
            counted_at_cursor(&ingest, &frames[top as usize - 1]),
            (None, None, Some(HeldMismatch::Other(top))),
            "committed_cursor_voted: a header naming another frame than the committed one was counted"
        );
        let reached = sequence_to(&mut ingest, &filter, &frames, top, 1);
        let served = clock
            .get_shard_clock_frame_header(&filter, cursor)
            .ok()
            .as_ref()
            .and_then(frame_identity);
        let owed = ingest
            .owed_bodies
            .get(&filter)
            .is_some_and(|owed| owed.contains_key(&cursor));
        let sealed = identity_of(&frames[cursor as usize - 1]);
        println!(
            "REACH serving served {} owed {owed} reached {reached}",
            served == Some(sealed)
        );
        assert!(
            served == Some(sealed) && !owed && !reached,
            "committed_cursor_released: the committed cursor frame was released (owed {owed}, \
             reached {reached})"
        );
    }

    /// Whether a leader and a voter count the header of `frame`, whose body
    /// may be missing, and what they find it to differ from.
    fn counted_at_cursor(
        ingest: &ArchiveAppShardIngest,
        frame: &AppShardFrame,
    ) -> (Option<u64>, Option<u64>, Option<HeldMismatch>) {
        let need = |vote| ShardBodyNeed {
            empty: true,
            ..header_need(frame.header.as_ref().unwrap(), vote)
        };
        let held = ingest.held_bodies();
        (
            held.frames_held_for(&need(false)),
            held.held_for_vote(&need(true)),
            held.other_copy(&need(true)),
        )
    }

    /// An ingest over GLOBAL state `global` that materialized `frames`
    /// through 2, but another frame than theirs at 2, its cursor.
    fn discarded_at_cursor(
        filter: &[u8],
        frames: &[AppShardFrame],
        global: Arc<quil_hypergraph::HypergraphCrdt>,
    ) -> ArchiveAppShardIngest {
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(filter, frames[0].clone(), true);
        ingest.admit(filter, sibling_of(&frames[1], 0xA2), true);
        assert!(
            ingest.materialize_through(filter, 2).unwrap(),
            "premise: the cursor"
        );
        ingest
    }

    /// `frame` naming a frame nobody made as its parent.
    fn forged_over(frame: &AppShardFrame) -> AppShardFrame {
        let mut forged = frame.clone();
        forged.header.as_mut().unwrap().parent_selector = vec![0x57; 32];
        forged
    }

    /// The frame above the cursor names another frame than the one
    /// materialized there, which GLOBAL never committed: a leader and a
    /// voter count its header, with its body or without, as sequenced
    /// ingest then goes on over it. While GLOBAL's records cannot be read,
    /// or lack the GLOBAL frame sequenced last, which may have committed the
    /// frame at the cursor, neither does.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_discarded_frame_at_the_cursor_counts_as_ingest_takes_it() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let (global, _) = sealed_sessions(&filter, &[]);
        let mut ingest = discarded_at_cursor(&filter, &frames, global.clone());
        let passes = (Some(1), Some(1), None);
        let waits = (None, None, Some(HeldMismatch::Unknown(3)));
        let header_alone = counted_at_cursor(&ingest, &frames[2]);
        ingest.admit(&filter, frames[2].clone(), true);
        assert_eq!(
            [header_alone, counted_at_cursor(&ingest, &frames[2])],
            [passes; 2],
            "discarded_cursor_declined: the header alone, then with its body"
        );
        let held = ingest.held_bodies();
        held.lock().view_error = Some(ViewError::Unavailable("test".into()));
        assert_eq!(
            counted_at_cursor(&ingest, &frames[2]),
            waits,
            "unread_cursor_voted: counted over records that cannot be read"
        );
        held.lock().view_error = None;
        // The records end at GLOBAL frame 2.
        held.note_sequencing(&global, 3, false);
        assert_eq!(
            counted_at_cursor(&ingest, &frames[2]),
            waits,
            "lagging_cursor_voted: counted over records behind the frame sequenced last"
        );
        held.note_sequencing(&global, 2, false);
        assert_eq!(
            counted_at_cursor(&ingest, &frames[2]),
            passes,
            "premise: counted once the records hold it"
        );
        assert!(
            sequence_to(&mut ingest, &filter, &frames, 3, 3),
            "premise: sequenced ingest goes on over it"
        );
    }

    /// GLOBAL sequences another frame at the cursor than the one
    /// materialized there, by its header or, once a later header named it,
    /// by the body that replaces the copy: from then on the frame above is
    /// compared with that one, which GLOBAL committed. A header naming a
    /// third frame is declined, and sequenced ingest waits over it, before
    /// that too: GLOBAL's records name the frame committed there.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_frame_sequenced_at_the_cursor_is_the_one_compared() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (frames, global) = chain_over_seals(&filter, 3, &[2]);
        let forged = forged_over(&frames[2]);
        let over_forged = [&frames[..2], std::slice::from_ref(&forged)].concat();
        let mut ingest = discarded_at_cursor(&filter, &frames, global.clone());
        assert_eq!(
            [&frames[2], &forged].map(|frame| counted_at_cursor(&ingest, frame)),
            [
                (Some(1), Some(1), None),
                (None, None, Some(HeldMismatch::Other(3))),
            ],
            "uncommitted_named_voted: the chain's own header, then one naming a third frame"
        );
        ingest.admit(&filter, forged.clone(), true);
        assert!(
            !sequence_to(&mut ingest, &filter, &over_forged, 3, 5),
            "uncommitted_named_applied: sequenced ingest went on over a frame GLOBAL did not commit"
        );
        for by_body in [false, true] {
            let mut ingest = discarded_at_cursor(&filter, &frames, global.clone());
            // Frame 3's body is not held, so the cursor stays.
            let carried = if by_body { 3 } else { 2 };
            sequence_to(&mut ingest, &filter, &frames, carried, 5);
            if by_body {
                ingest.admit_verified(frames[1].clone(), true);
            }
            assert_eq!(
                ingest.materialized_height(&filter).unwrap(),
                2,
                "premise: the cursor"
            );
            assert_eq!(
                ingest.links.cursor_pair(&filter),
                session_links::CursorPair::Known(identity_of(&frames[1])),
                "sequenced_cursor_unknown: the frame sequenced there is not compared (by its body {by_body})"
            );
            // The records end at GLOBAL frame 4.
            ingest.held_bodies.note_sequencing(&global, 4, false);
            assert_eq!(
                counted_at_cursor(&ingest, &frames[2]),
                (Some(1), Some(1), None),
                "premise: the chain's own header counts (by its body {by_body})"
            );
            assert_eq!(
                counted_at_cursor(&ingest, &forged),
                (None, None, Some(HeldMismatch::Other(3))),
                "third_frame_voted: a header naming a third frame counts (by its body {by_body})"
            );
            ingest.admit(&filter, forged.clone(), true);
            assert!(
                !sequence_to(&mut ingest, &filter, &over_forged, 3, 5),
                "third_frame_applied: sequenced ingest went on over it (by its body {by_body})"
            );
        }
    }

    /// The cursor frame a provisional verdict released is found another
    /// frame than the chain's once the cursor moved on: it is owed, and the
    /// frame at the present cursor is still the one compared.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_release_below_the_cursor_leaves_the_present_pair() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let (earlier, _) = sealed_sessions(&filter, &[]);
        let mut ingest = discarded_at_cursor(&filter, &frames, earlier);
        ingest.admit(&filter, frames[2].clone(), true);
        ingest.links.skew = session_links::PENDING_BOUND + Duration::from_secs(1);
        assert!(
            sequence_to(&mut ingest, &filter, &frames, 3, 5),
            "premise: past the bound"
        );
        assert!(
            ingest.links.cursor_kept(&filter).is_some(),
            "premise: provisional"
        );
        // Its records end at GLOBAL frame 4.
        ingest.hypergraph = chain_over_seals(&filter, 3, &[1]).1;
        sequence_to(&mut ingest, &filter, &frames, 3, 5);
        let owed = ingest
            .owed_bodies
            .get(&filter)
            .and_then(|owed| owed.get(&2))
            .map(|owed| owed.selector);
        assert_eq!(
            owed,
            Some(identity_of(&frames[1])),
            "premise: released, finally"
        );
        assert_eq!(
            ingest.links.cursor_pair(&filter),
            session_links::CursorPair::Known(identity_of(&frames[2])),
            "present_pair_released: a release below the cursor ended the check at it"
        );
    }

    /// A copy dropped as another frame and evicted from memory since, which a
    /// later header's chain names after all: it is asked for again, accepted
    /// on arrival, and the shard moves through it.
    #[tokio::test(flavor = "current_thread")]
    async fn an_evicted_dropped_copy_named_again_is_asked_for() {
        let _follow = FollowFrom::set(Some(0));
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let (asks, mut asked) = tokio::sync::mpsc::channel(64);
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced().with_gap_fetch(asks);
        for frame in &frames {
            ingest.admit(&filter, frame.clone(), true);
        }
        let named_first = sibling_of(&frames[1], 0xB0);
        let first = HashMap::from([(2, named_first.header.clone().unwrap())]);
        ingest.carried_chain(&filter, 0, &first, Some(4));
        assert!(
            ingest
                .links
                .take_dropped(&filter, 2, identity_of(&frames[1]))
                .is_some(),
            "premise: dropped, then evicted"
        );
        drain_asks(&mut asked);
        // Past the wait between two asks for one frame.
        ingest.requested.clear();
        let waited = !sequence_to(&mut ingest, &filter, &frames, 3, 5);
        let asks = drain_asks(&mut asked);
        assert!(
            waited && asks.contains(&2),
            "evicted_unasked: the frame named again was not asked for ({asks:?})"
        );
        ingest.admit(&filter, frames[1].clone(), true);
        assert!(
            sequence_to(&mut ingest, &filter, &frames, 3, 5),
            "evicted_refused: the frame asked for was not taken"
        );
    }

    /// The frames an ingest asks for, by shard and number.
    type Asked = tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>;

    /// An ingest at cursor 1 where the session based there ran frames 2 and
    /// 3 and sealed at 3 without a certificate of its own for it, and the
    /// next session opened at 4: `admitted` are admitted in order, each with
    /// whether it is certified, then the opener. With the chain's frames and
    /// the frames asked for since.
    fn over_a_held_seal(
        filter: &[u8],
        admitted: impl Fn(&[AppShardFrame]) -> Vec<(AppShardFrame, bool)>,
    ) -> (ArchiveAppShardIngest, Vec<AppShardFrame>, Asked) {
        let (frames, global) = chain_over_seals(filter, 4, &[1, 3]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (asks, mut asked) = tokio::sync::mpsc::channel(64);
        let mut ingest = fixture_over(global, Some(clock))
            .sequenced()
            .with_gap_fetch(asks);
        ingest.admit(filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(filter, 1).unwrap(),
            "premise: the cursor"
        );
        for (frame, certified) in admitted(&frames) {
            ingest.admit(filter, frame, certified);
        }
        ingest.admit(filter, frames[3].clone(), true);
        while asked.try_recv().is_ok() {}
        (ingest, frames, asked)
    }

    fn drain_asks(asked: &mut Asked) -> Vec<u64> {
        let mut numbers = Vec::new();
        while let Ok((_, number)) = asked.try_recv() {
            numbers.push(number);
        }
        numbers
    }

    /// The identity materialized at `number`, if any.
    fn applied_at(ingest: &ArchiveAppShardIngest, number: u64) -> Option<[u8; 32]> {
        ingest
            .materialized_frames
            .iter()
            .find(|(at, _)| *at == number)
            .and_then(|(_, identity)| *identity)
    }

    /// A sealed last frame held without a certificate names its parent: a
    /// fenced session's frame buffered there is not applied, the parent is
    /// asked for, and taken once it arrives, certified or not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_sealed_last_frame_names_its_parent() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        for certified in [true, false] {
            let (mut ingest, frames, mut asked) = over_a_held_seal(&filter, |frames| {
                vec![
                    (sibling_of(&frames[1], 0xA2), true),
                    (frames[2].clone(), false),
                ]
            });
            let reached = sequence_to(&mut ingest, &filter, &frames, 4, 1);
            let applied = applied_at(&ingest, 2);
            let asks = drain_asks(&mut asked);
            println!(
                "REACH sibling reached {reached} applied {} asked {asks:?}",
                applied.is_some()
            );
            assert!(
                !reached && applied.is_none(),
                "fenced_frame_applied: a fenced session's frame was applied below the held sealed frame"
            );
            assert!(
                asks.contains(&2),
                "named_parent_unasked: the parent the held sealed frame names was not asked for ({asks:?})"
            );
            ingest.admit(&filter, frames[1].clone(), certified);
            assert!(
                sequence_to(&mut ingest, &filter, &frames, 4, 1)
                    && applied_at(&ingest, 2) == Some(identity_of(&frames[1])),
                "named_parent_untaken: the wait outlasted the parent's arrival (certified {certified})"
            );
        }
    }

    /// The voter's side of [`a_held_sealed_last_frame_names_its_parent`]: it
    /// declines the header over a fenced session's frame and asks for the
    /// parent, and a check after the parent arrived, though without a
    /// certificate, takes it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_voter_checks_the_parent_a_held_sealed_last_frame_names() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, frames, mut asked) = over_a_held_seal(&filter, |frames| {
            vec![
                (sibling_of(&frames[1], 0xA2), true),
                (frames[2].clone(), false),
            ]
        });
        let need = header_need(frames[3].header.as_ref().unwrap(), true);
        let held = ingest.held_bodies();
        let (vote, other) = (held.held_for_vote(&need), held.other_copy(&need));
        println!("REACH sibling vote {vote:?} other {other:?}");
        assert!(
            vote.is_none() && other == Some(HeldMismatch::Other(2)),
            "fenced_frame_voted: a voter passed a fenced session's frame below the held sealed frame ({other:?})"
        );
        ingest.ask_for_vote(&filter, 4, false).unwrap();
        let asks = drain_asks(&mut asked);
        assert!(
            asks.contains(&2),
            "voted_parent_unasked: the declined vote waits for a frame nobody asked for ({asks:?})"
        );
        ingest.admit(&filter, frames[1].clone(), false);
        ingest.ask_for_vote(&filter, 4, false).unwrap();
        let (vote, other) = (held.held_for_vote(&need), held.other_copy(&need));
        assert_eq!(
            vote,
            Some(3),
            "held_parent_declined: the vote outlasted the parent's arrival ({other:?})"
        );
    }

    /// A fenced session's copy of the sealed last frame was dropped; the
    /// wait for the sealed frame ends when it arrives without a
    /// certificate, with no restart.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_wait_for_a_sealed_last_frame_ends_when_it_is_held() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, frames, _asked) = over_a_held_seal(&filter, |frames| {
            vec![
                (frames[1].clone(), true),
                (sibling_of(&frames[2], 0xA3), true),
            ]
        });
        assert!(
            !sequence_to(&mut ingest, &filter, &frames, 4, 1),
            "premise: the sealed frame is missing"
        );
        assert_eq!(
            dropped_frames(&ingest, &filter),
            vec![3],
            "premise: the fenced copy is dropped"
        );
        ingest.admit(&filter, frames[2].clone(), false);
        assert!(ingest.is_held(&filter, 3), "premise: held");
        let reached = sequence_to(&mut ingest, &filter, &frames, 4, 1);
        println!("REACH sibling reached {reached}");
        assert!(
            reached && applied_at(&ingest, 3) == Some(identity_of(&frames[2])),
            "held_seal_waited: the wait for the sealed frame outlasted its arrival"
        );
    }

    /// A sealed last frame held over its own buffered parent: applied with
    /// nothing dropped or asked for.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_sealed_last_frame_over_its_buffered_parent_waits_for_nothing() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, frames, mut asked) = over_a_held_seal(&filter, |frames| {
            vec![(frames[1].clone(), true), (frames[2].clone(), false)]
        });
        let (vote, other, reached, dropped) = vote_then_sequence(&mut ingest, &filter, &frames, 4);
        let asks = drain_asks(&mut asked);
        println!(
            "REACH sibling vote {vote:?} other {other:?} reached {reached} dropped {dropped:?} asked {asks:?}"
        );
        assert_eq!(vote, Some(3), "held_seal_declined: {other:?}");
        assert!(
            reached && dropped.is_empty() && asks.is_empty(),
            "buffered_parent_waited: reached {reached} dropped {dropped:?} asked {asks:?}"
        );
    }

    /// The sealed last frame held beside a fenced session's buffered copy:
    /// the sealed one is the copy there, for the archive and for a voter,
    /// until it leaves the bounded held frames; then a voter sees the other.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_sealed_last_frame_precedes_a_buffered_copy() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let fixture = || {
            over_a_held_seal(&filter, |frames| {
                vec![
                    (frames[1].clone(), true),
                    (sibling_of(&frames[2], 0xA3), true),
                    (frames[2].clone(), false),
                ]
            })
        };
        let (mut ingest, frames, mut asked) = fixture();
        let (vote, other, reached, _) = vote_then_sequence(&mut ingest, &filter, &frames, 4);
        let asks = drain_asks(&mut asked);
        println!("REACH sibling vote {vote:?} other {other:?} reached {reached} asked {asks:?}");
        assert!(
            reached && asks.is_empty() && applied_at(&ingest, 3) == Some(identity_of(&frames[2])),
            "buffered_copy_preferred: reached {reached} asked {asks:?}"
        );
        assert_eq!(vote, Some(3), "sealed_copy_unnoted: {other:?}");

        let (mut ingest, frames, _asked) = fixture();
        for tag in 0..MAX_HELD_FRAMES_PER_SHARD as u8 {
            ingest.admit(&filter, sibling_of(&frames[1], 0xC0 + tag), false);
        }
        assert!(!ingest.is_held(&filter, 3), "premise: evicted");
        let need = header_need(frames[3].header.as_ref().unwrap(), true);
        let other = ingest.held_bodies().other_copy(&need);
        println!("REACH sibling other {other:?}");
        assert_eq!(
            other,
            Some(HeldMismatch::Other(3)),
            "evicted_seal_voted: a voter counts a sealed frame no longer held"
        );
    }

    /// The sealed last frame's parent held without a certificate beside a
    /// fenced session's buffered copy, more than one frame above the
    /// cursor: a voter's check takes it, before the archive's cursor nears.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_parent_above_the_next_frame_is_taken() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (frames, global) = chain_over_seals(&filter, 5, &[1, 4]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, 1).unwrap(),
            "premise: the cursor"
        );
        ingest.admit(&filter, frames[1].clone(), true);
        ingest.admit(&filter, sibling_of(&frames[2], 0xA3), true);
        ingest.admit(&filter, frames[2].clone(), false);
        ingest.admit(&filter, frames[3].clone(), false);
        ingest.admit(&filter, frames[4].clone(), true);
        assert!(
            ingest.is_held(&filter, 3) && ingest.is_held(&filter, 4),
            "premise: held"
        );
        ingest.ask_for_vote(&filter, 5, false).unwrap();
        let need = header_need(frames[4].header.as_ref().unwrap(), true);
        let held = ingest.held_bodies();
        let (vote, other) = (held.held_for_vote(&need), held.other_copy(&need));
        println!("REACH sibling vote {vote:?} other {other:?}");
        assert_eq!(vote, Some(4), "deep_held_parent_declined: {other:?}");
        let reached = sequence_to(&mut ingest, &filter, &frames, 5, 1);
        assert!(
            reached && applied_at(&ingest, 3) == Some(identity_of(&frames[2])),
            "deep_held_parent_waited: the held parent was not taken"
        );
    }

    /// Another frame held without a certificate where the chain names one
    /// this archive lacks: the named one is asked for, and taken once it
    /// arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_frame_the_chain_does_not_name_blocks_no_ask() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, frames, mut asked) = over_a_held_seal(&filter, |frames| {
            vec![
                (sibling_of(&frames[1], 0xA2), false),
                (frames[2].clone(), true),
            ]
        });
        assert!(
            ingest.is_held(&filter, 2),
            "premise: the other frame is held"
        );
        let first = sequence_to(&mut ingest, &filter, &frames, 4, 1);
        let asks = drain_asks(&mut asked);
        println!("REACH sibling reached {first} asked {asks:?}");
        assert!(
            !first && asks.contains(&2),
            "unnamed_held_blocks_ask: the named frame was not asked for ({asks:?})"
        );
        ingest.admit(&filter, frames[1].clone(), true);
        assert!(
            sequence_to(&mut ingest, &filter, &frames, 4, 1),
            "unnamed_held_waited: the wait outlasted the named frame's arrival"
        );
    }

    /// A frame held without a certificate that a carried header names as
    /// its parent is taken, though that header's own body never arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_frame_a_carried_header_names_is_taken() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (global, _) = sealed_sessions(&filter, &[]);
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, 1).unwrap(),
            "premise: the cursor"
        );
        ingest.admit(&filter, frames[1].clone(), false);
        sequence_to(&mut ingest, &filter, &frames, 3, 1);
        let applied = applied_at(&ingest, 2);
        println!("REACH sibling applied {}", applied.is_some());
        assert_eq!(
            applied,
            Some(identity_of(&frames[1])),
            "named_held_waited: the held frame the carried header names was not taken"
        );
    }

    /// A carried header naming another frame where the held one is the
    /// frame GLOBAL committed: nothing is applied and a voter declines, as
    /// with a buffered committed copy.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_header_against_a_held_sealed_last_frame_holds_the_shard() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (mut ingest, mut frames, _asked) = over_a_held_seal(&filter, |frames| {
            vec![(frames[1].clone(), true), (frames[2].clone(), false)]
        });
        frames[2] = sibling_of(&frames[2], 0xA3);
        let need = header_need(frames[2].header.as_ref().unwrap(), true);
        let other = ingest.held_bodies().other_copy(&need);
        let reached = sequence_to(&mut ingest, &filter, &frames, 3, 1);
        let height = ingest.materialized_height(&filter).unwrap();
        println!("REACH sibling other {other:?} reached {reached} height {height}");
        assert!(
            !reached && height == 1,
            "held_seal_overridden: a header naming another frame applied the held one (height {height})"
        );
        assert_eq!(
            other,
            Some(HeldMismatch::Other(3)),
            "held_seal_misnamed_voted: a voter passed a header naming another frame"
        );
    }

    /// The hold of [`a_committed_cursor_frame_is_never_released`] ends once
    /// GLOBAL's records no longer commit the cursor frame (a GLOBAL state
    /// sync installed others), or once a carried header names it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_hold_at_a_committed_cursor_frame_ends() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        for install in [true, false] {
            let (frames, global) = chain_over_seals(&filter, 3, &[2]);
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            let mut ingest = fixture_over(global, Some(clock)).sequenced();
            for frame in &frames[..2] {
                ingest.admit(&filter, frame.clone(), true);
            }
            assert!(
                ingest.materialize_through(&filter, 2).unwrap(),
                "premise: the cursor"
            );
            let mut forged = frames.clone();
            forged[2].header.as_mut().unwrap().parent_selector = vec![0x57; 32];
            ingest.admit(&filter, forged[2].clone(), true);
            assert!(
                !sequence_to(&mut ingest, &filter, &forged, 3, 1),
                "premise: held"
            );
            let reached = if install {
                let (installed, _) = sealed_sessions(&filter, &[]);
                ingest.hypergraph = installed.clone();
                installed.note_global_sync_install();
                sequence_to(&mut ingest, &filter, &forged, 3, 1)
            } else {
                ingest.admit(&filter, frames[2].clone(), true);
                sequence_to(&mut ingest, &filter, &frames, 3, 1)
            };
            println!("REACH sibling install {install} reached {reached}");
            assert!(
                reached,
                "cursor_hold_endless: the hold outlasted its cause (install {install})"
            );
        }
    }

    /// Two fenced frames below a certified one: the copy released at the
    /// cursor is owed as a replaced one, so once the carried frame is stored
    /// the fenced one below is replaced too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_released_cursor_copy_is_owed_as_replaced() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 4);
        let (global, _) = sealed_sessions(&filter, &[]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        let fenced2 = sibling_of(&frames[1], 0xA2);
        let mut fenced3 = sibling_of(&frames[2], 0xA3);
        fenced3.header.as_mut().unwrap().parent_selector = identity_of(&fenced2).to_vec();
        for frame in [&frames[0], &fenced2, &fenced3] {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.materialize_through(&filter, 3).unwrap(),
            "premise: the cursor"
        );
        ingest.admit(&filter, frames[3].clone(), true);
        let vouched = HashMap::from([(4, frames[3].header.clone().unwrap())]);
        ingest
            .materialize_through_vouched(&filter, 4, &vouched, 1)
            .unwrap();
        let owed = |ingest: &ArchiveAppShardIngest, number: u64| {
            ingest
                .owed_bodies
                .get(&filter)
                .and_then(|owed| owed.get(&number))
                .map(|owed| owed.selector)
        };
        let at3 = owed(&ingest, 3);
        println!(
            "REACH sibling named {}",
            at3 == Some(identity_of(&frames[2]))
        );
        assert_eq!(
            at3,
            Some(identity_of(&frames[2])),
            "released_unowed: the carried frame is not owed at the cursor"
        );
        ingest.admit_verified(frames[2].clone(), true);
        assert_eq!(
            owed(&ingest, 2),
            Some(identity_of(&frames[1])),
            "cascade_stopped: the fenced frame below the replaced one is not owed"
        );
    }

    /// A seal two sessions back is the frame GLOBAL sequenced below the
    /// first frame of the session after it, and the digest recovery reads.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_seal_two_sessions_back_is_looked_up() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (frames, global) = chain_over_seals(&filter, 5, &[2, 4]);
        let sealed = Some(identity_of(&frames[1]));
        let recovered =
            crate::app_history_recovery::committed_digest(Some(&global), &filter, 2).unwrap();
        let ingest = fixture_over(global, None).sequenced();
        let below = ingest
            .sequenced_below(&filter, frames[2].header.as_ref().unwrap())
            .unwrap();
        println!(
            "REACH sibling below {} recovered {}",
            below == sealed,
            recovered == sealed
        );
        assert_eq!(
            below, sealed,
            "sequenced_below_missed: the lower seal is not found"
        );
        assert_eq!(
            recovered, sealed,
            "recovery_missed: the lower seal is not found"
        );
    }

    /// A copy below a stored one that is off the record is no agreement: a
    /// voter declines there, until the shard's next publish has read it back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_off_the_record_below_a_stored_one_is_read_back() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let frames = chain(&filter, top);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _store) = fixture_with_clock(Some(clock));
        let mut ingest = ingest.sequenced();
        for frame in &frames {
            ingest.admit(&filter, frame.clone(), true);
        }
        assert!(
            ingest.materialize_through(&filter, 1).unwrap(),
            "premise: the cursor"
        );
        for number in [3, 4] {
            ingest.buffered.get_mut(&filter).unwrap().remove(&number);
            ingest.held_bodies.unbuffer_copy(&filter, number);
            ingest.unhold(&filter, number);
        }
        ingest
            .held_bodies
            .forget_copy(&filter, 3, Around::default());
        let header = frames[top as usize - 1].header.clone().unwrap();
        let need = header_need(&header, true);
        let off = ingest.held_bodies().other_copy(&need);
        ingest.holds_bodies_through(&filter, top, false).unwrap();
        let read_back = ingest.held_bodies().other_copy(&need);
        println!("REACH siblings other {off:?} then {read_back:?}");
        assert_eq!(
            (off, read_back),
            (Some(HeldMismatch::Unknown(3)), None),
            "off_record_copy_misread: off the record, then after the next publish"
        );
    }

    /// Design rule 2: a link no session opens at, read at a GLOBAL view
    /// behind the frame sequenced, is not final. Sequencing drops nothing
    /// and a voter does not read it as a sibling.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sibling_is_final_only_at_a_view_holding_the_records() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let at = 3;
        let frames = chain_over_seals(&filter, top, &[]).0;
        let (earlier, _) = sealed_sessions(&filter, &[]);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(earlier, Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        assert!(
            ingest.materialize_through(&filter, 1).unwrap(),
            "premise: the cursor"
        );
        let sibling = sibling_of(&frames[at as usize - 1], 0xA0);
        for frame in &frames[1..] {
            let number = frame.header.as_ref().unwrap().frame_number;
            let frame = if number == at { &sibling } else { frame };
            ingest.admit(&filter, frame.clone(), true);
        }
        let reached = sequence_to(&mut ingest, &filter, &frames, top, top);
        let dropped = dropped_frames(&ingest, &filter);
        let kept = ingest.buffered[&filter].contains_key(&at);
        let need = header_need(frames[top as usize - 1].header.as_ref().unwrap(), true);
        let other = ingest.held_bodies().other_copy(&need);
        println!(
            "REACH siblings reached {reached} dropped {dropped:?} kept {kept} other {other:?}"
        );
        assert!(
            !reached && dropped.is_empty() && kept,
            "sibling_dropped_early: a link at a lagging view was acted on as final ({dropped:?})"
        );
        assert_ne!(
            other,
            Some(HeldMismatch::Other(at)),
            "sibling_vote_early: a voter read a link at a lagging view as final"
        );
    }

    /// A copy dropped on a final sibling verdict: the named frame is taken
    /// when it arrives, another copy still refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dropped_sibling_still_refuses_other_copies() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = 5;
        let (mut ingest, frames, _sibling) = sibling_fixture(&filter, top, 3);
        assert!(
            !sequence_to(&mut ingest, &filter, &frames, top, 1),
            "premise: dropped"
        );
        let named = identity_of(&frames[2]);
        ingest.admit(&filter, frames[2].clone(), true);
        let overwrites = ingest
            .buffered
            .get(&filter)
            .and_then(|buffered| buffered.get(&3))
            .map(identity_of)
            == Some(named);
        let other = sibling_of(&frames[2], 0xB0);
        ingest.admit(&filter, other, true);
        let refused = ingest
            .buffered
            .get(&filter)
            .and_then(|buffered| buffered.get(&3))
            .map(identity_of)
            == Some(named);
        println!("REACH held copy overwrites {overwrites} refused {refused}");
        assert!(
            overwrites,
            "named_overwrites: the named frame was not taken"
        );
        assert!(
            refused,
            "other_refused: another copy replaced the named frame"
        );
    }

    /// Copies kept after drops: at most [`session_links::MAX_DROPPED_PER_SHARD`]
    /// unpinned ones, the highest leaving first; pinned ones whatever their
    /// number.
    #[test]
    fn dropped_copies_are_bounded_but_pinned_ones_stay() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let mut links = Links::new(0);
        session_links::keep_dropped_for_test(&mut links, &filter, 50, [0x50; 32], true);
        for number in 10..19 {
            session_links::keep_dropped_for_test(
                &mut links,
                &filter,
                number,
                [number as u8; 32],
                false,
            );
        }
        let keys = links.dropped_keys(&filter);
        println!(
            "REACH held copy keys {:?}",
            keys.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
        assert_eq!(
            links.dropped(&filter, 50, [0x50; 32]),
            Some(true),
            "provisional_pinned: a pinned copy was evicted"
        );
        assert!(
            keys.len() == session_links::MAX_DROPPED_PER_SHARD + 1
                && links.dropped(&filter, 18, [18; 32]).is_none()
                && links.dropped(&filter, 10, [10; 32]).is_some(),
            "pinned_taken: the unpinned bound kept the wrong copies ({keys:?})"
        );
    }

    /// A body check over a shard holding [`MAX_HELD_FRAMES_PER_SHARD`]
    /// frames without certificates, none the frame GLOBAL committed, reads
    /// GLOBAL's committed view once. Until 2026-11-23 each held frame's
    /// lookup captured its own: 32 for one check, under the ingest.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_check_over_held_frames_reads_one_committed_view() {
        const CHECKS: u64 = 200;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let top = MAX_HELD_FRAMES_PER_SHARD as u64 + 1;
        let frames = chain(&filter, top);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest =
            fixture_over(sealed_global(&filter, 3, [0x77; 32]), Some(clock)).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        for frame in &frames[1..] {
            ingest.admit(&filter, frame.clone(), false);
        }
        assert!(
            (2..=top).all(|number| ingest.is_held(&filter, number)),
            "premise: every frame above the first is held"
        );
        let before = ingest.committed_views.load(Ordering::Relaxed);
        let started = Instant::now();
        for _ in 0..CHECKS {
            assert!(!ingest.holds_bodies_through(&filter, top, false).unwrap());
        }
        let micros = started.elapsed().as_micros() / u128::from(CHECKS);
        let views = ingest.committed_views.load(Ordering::Relaxed) - before;
        println!(
            "REACH restart-gap committed views {views}/{CHECKS} body checks, {micros} us each"
        );
        assert!(
            views <= CHECKS,
            "view_once: {views} committed views for {CHECKS} body checks over {} held frames",
            top - 1
        );
    }

    /// A held frame the frame GLOBAL committed does not link down to stays
    /// held: committed state authenticates only its own chain, so the body
    /// check still holds the header above it back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_frame_the_committed_frame_does_not_link_to_stays_held() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let mut frames = chain(&filter, 4);
        frames[2].header.as_mut().unwrap().parent_selector = vec![0x5d; 32];
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let (global, successors) = sealed_sessions(&filter, &[(3, sealed)]);
        // The new session's first frame names its genesis.
        frames[3].header.as_mut().unwrap().parent_selector = successors[0].genesis.to_vec();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let mut ingest = fixture_over(global, Some(clock)).sequenced();
        for (frame, certified) in frames.iter().zip([true, false, false, true]) {
            ingest.admit(&filter, frame.clone(), certified);
        }
        assert!(ingest.is_held(&filter, 2), "premise: held");
        assert!(
            ingest
                .committed_held(&filter, 3, &ingest.committed_once())
                .is_some(),
            "premise: GLOBAL committed the held frame 3"
        );
        let holds = ingest.holds_bodies_through(&filter, 4, false).unwrap();
        let held = ingest.is_held(&filter, 2);
        println!("REACH restart-gap unlinked frame held {held} body check {holds}");
        assert!(
            held && !holds,
            "held_unlinked: a frame the committed frame does not link to was taken"
        );
    }

    /// The gap and held-back waits: a wait that ends within
    /// [`WAIT_LINE_AFTER`] logs neither its start nor its end; one that
    /// lasts logs its start once, repeats at most every
    /// [`WAIT_LINE_INTERVAL`], and logs its end. Until 2026-11-23 every wait
    /// logged its start and end at once, two lines for each one-pass gap.
    #[test]
    fn a_wait_line_starts_only_once_the_wait_lasted() {
        let ago = |by: Duration| Instant::now().checked_sub(by).unwrap();
        let mut lines = WaitLines::new("test", "test");
        let first = lines.due(b"brief", 5);
        let ended = lines.end(b"brief");
        println!("REACH restart-gap brief wait start {first:?} end {ended:?}");
        assert!(
            first.is_none() && ended.is_none(),
            "wait_after: a wait shorter than its threshold logged {first:?} and {ended:?}"
        );
        assert_eq!(lines.due(b"lasting", 5), None);
        lines.open.get_mut(&b"lasting"[..]).unwrap().since = ago(WAIT_LINE_AFTER);
        let start = lines.due(b"lasting", 6);
        assert!(
            start.is_some_and(|secs| secs >= WAIT_LINE_AFTER.as_secs()),
            "wait_after: a lasting wait's start was not logged: {start:?}"
        );
        assert_eq!(lines.due(b"lasting", 7), None, "within the interval");
        let wait = lines.open.get_mut(&b"lasting"[..]).unwrap();
        wait.logged = wait.logged.map(|_| ago(WAIT_LINE_INTERVAL));
        assert!(lines.due(b"lasting", 8).is_some(), "repeated after it");
        let ended = lines.end(b"lasting");
        assert!(
            ended.is_some_and(|(_, from)| from == 8),
            "wait_after: a logged wait's end was not logged: {ended:?}"
        );
    }

    /// A held-back wait lasts across retry passes whose wanted set lacks
    /// its shard: only this node's own proposals fill that set, so a
    /// window in which it proposes nothing says nothing of the wait. Its
    /// start is logged once it has lasted, and it ends only when the
    /// bodies are held, by the TTL or by a discard. Until 2026-11-23 such a
    /// pass ended the wait: a logged wait got a false "no longer holds a
    /// header back" line, and one that never lasted two windows was never
    /// logged.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_back_wait_lasts_across_passes_that_do_not_want_its_shard() {
        let (ingest, _) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (prefetch_tx, _prefetch_rx) = tokio::sync::mpsc::channel(256);
        let mut ingest = ingest.with_prefetch(prefetch_tx).sequenced();
        for number in [1, 3] {
            ingest
                .buffered
                .entry(filter.clone())
                .or_default()
                .insert(number, verified_frame(&filter, number));
        }
        let held = ingest.held_bodies();
        let propose = |ingest: &mut ArchiveAppShardIngest| {
            assert_eq!(
                held.frames_held(&filter, 3, false),
                None,
                "premise: frame 2 is missing"
            );
            ingest.look_into_wanted();
        };
        propose(&mut ingest);
        let since = Instant::now().checked_sub(WAIT_LINE_AFTER).unwrap();
        let wait = ingest.held_back_lines.open.get_mut(&filter);
        assert!(
            wait.is_some(),
            "premise: the proposal opened a held-back wait"
        );
        wait.unwrap().since = since;
        ingest.look_into_wanted();
        ingest.look_into_wanted();
        propose(&mut ingest);
        let wait = ingest.held_back_lines.open.get(&filter);
        let (kept, logged) = (
            wait.is_some_and(|wait| wait.since == since),
            wait.is_some_and(|wait| wait.logged.is_some()),
        );
        println!("REACH restart-gap held-back wait kept {kept} start logged {logged}");
        assert!(
            kept && logged,
            "wait_absent: passes without the shard ended its held-back wait (kept {kept}, logged {logged})"
        );
    }

    /// At the cap of waits followed, waits no pass looked at for
    /// [`WAIT_LINE_TTL`] end, so a new wait is still logged; while every
    /// followed wait is live, a new one is not followed. Until 2026-11-23
    /// a wait ended only with a gap-free pass of its own shard: a shard
    /// that stopped kept its entry, and at the cap no new wait was logged
    /// again.
    #[test]
    fn waits_no_pass_looks_at_age_out_so_new_waits_log_at_the_cap() {
        let ago = |by: Duration| Instant::now().checked_sub(by).unwrap();
        let mut lines = WaitLines::new("test", "test");
        for shard in 0..MAX_WAIT_LINES as u32 {
            lines.due(&shard.to_be_bytes(), 1);
        }
        assert_eq!(lines.open.len(), MAX_WAIT_LINES, "premise: at the cap");
        lines.due(b"live cap", 1);
        assert!(
            !lines.open.contains_key(&b"live cap"[..]),
            "live waits fill the cap"
        );
        // The TTL passes: every instant the waits hold moves back by it.
        for wait in lines.open.values_mut() {
            wait.seen = ago(WAIT_LINE_TTL);
        }
        lines.ages_out_from = lines.ages_out_from.checked_sub(WAIT_LINE_TTL).unwrap();
        // Whether its start logs at once is another test's rule (wait_after).
        let first = lines.due(b"new", 1);
        let followed = lines.open.contains_key(&b"new"[..]);
        if let Some(wait) = lines.open.get_mut(&b"new"[..]) {
            wait.since = ago(WAIT_LINE_AFTER);
        }
        let start = first.or(lines.due(b"new", 2));
        println!("REACH restart-gap cap followed {followed} start {start:?}");
        assert!(
            followed && start.is_some(),
            "wait_age_out: at the cap of stale waits a new wait went unlogged"
        );
        assert_eq!(lines.open.len(), 1, "the stale waits ended");
    }

    /// A full map whose waits age out one at a time, each as a new wait
    /// arrives, is swept at most every [`FORCED_SWEEP_INTERVAL`] and
    /// [`WAIT_LINE_INTERVAL`], and once the floor passed: a longer floor
    /// refuses new waits at the cap for longer. Until 2026-11-23 each new
    /// wait forced a sweep of the whole map there, 4096 sweeps of 4096
    /// waits per TTL.
    #[test]
    fn staggered_waits_aging_out_one_at_a_time_force_a_sweep_at_most_each_second() {
        const STEP: Duration = Duration::from_millis(10);
        let key = |n: usize| u32::try_from(n).unwrap().to_be_bytes();
        let mut lines = WaitLines::new("test", "test");
        let t0 = Instant::now();
        for n in 0..MAX_WAIT_LINES {
            lines.due_at(t0 + STEP * u32::try_from(n).unwrap(), &key(n), 1);
        }
        let first_arrival = t0 + WAIT_LINE_TTL;
        let aged_at_first = lines
            .open
            .values()
            .filter(|wait| first_arrival.saturating_duration_since(wait.seen) >= WAIT_LINE_TTL)
            .count();
        assert_eq!(lines.open.len(), MAX_WAIT_LINES, "premise: at the cap");
        assert_eq!(aged_at_first, 1, "premise: one wait ages out per arrival");
        let arrivals = u32::try_from(WAIT_LINE_TTL.as_millis() / STEP.as_millis()).unwrap();
        let mut sweeps = 0u32;
        for k in 0..arrivals {
            let swept = lines.swept;
            let n = MAX_WAIT_LINES + usize::try_from(k).unwrap();
            lines.due_at(first_arrival + STEP * k, &key(n), 1);
            sweeps += u32::from(lines.swept != swept);
        }
        let bound = WAIT_LINE_TTL.as_secs() / FORCED_SWEEP_INTERVAL.as_secs()
            + WAIT_LINE_TTL.as_secs() / WAIT_LINE_INTERVAL.as_secs()
            + 1;
        // The first fill's waits age out one a step. Each sweep frees those
        // aged since the last, so the map refills and is swept again once
        // the floor passed: at least each second while they age. A longer
        // floor refuses more new waits at the cap.
        let aging = STEP * u32::try_from(MAX_WAIT_LINES).unwrap();
        let floor = aging.as_secs() / FORCED_SWEEP_INTERVAL.as_secs();
        println!("REACH restart-gap staggered sweeps {sweeps}/{arrivals} bounds {floor}..={bound}");
        assert!(
            u64::from(sweeps) <= bound,
            "sweep_floor: {sweeps} sweeps of a full map in one TTL, bound {bound}"
        );
        assert!(
            u64::from(sweeps) >= floor,
            "sweep_floor_long: {sweeps} sweeps of a full map in one TTL, at least {floor}"
        );
    }

    /// The flag day's discard of legacy history ends the gap and held-back
    /// waits with the frames they waited for, as it clears the rest of
    /// what ingest remembers of them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_legacy_history_discard_ends_every_wait() {
        use quil_types::consensus::{set_committee_handoff_policy, CommitteeHandoffPolicy};
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (mut ingest, _) = fixture_with_clock(Some(clock));
        ingest.gap_lines.due(b"gap", 1);
        ingest.held_back_lines.due(b"held back", 1);
        set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
            activation_frame: 10,
            chain_id: [0; 32],
            legacy_history: quil_types::consensus::LegacyHistory::Discard,
            membership_boundary_frame: 10,
            first_session_boundary_frame: 10,
        }));
        let discarded = ingest.discard_legacy_history_at(10);
        set_committee_handoff_policy(None);
        assert!(discarded.unwrap(), "premise: the flag day discards");
        let left = (
            ingest.gap_lines.open.len(),
            ingest.held_back_lines.open.len(),
        );
        println!("REACH restart-gap discard left waits {left:?}");
        assert_eq!(
            left,
            (0, 0),
            "wait_discard: the discard left waits followed"
        );
    }

    /// A GLOBAL voter's body check answers as a leader's does and records
    /// nothing: the proposal's headers are not verified yet, so a leader's
    /// forged header can neither fill the wanted list nor mark a shard
    /// behind or refused. A leader's check of the same header records it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_voters_body_check_records_nothing() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let forged = vec![0x43; 32];
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        for frame in chain(&filter, 3) {
            ingest.admit(&filter, frame, true);
        }
        let held = ingest.held_bodies();
        assert_eq!(held.held_for_vote(&vote_need(&filter, 3, false)), Some(3));
        assert_eq!(
            held.held_for_vote(&vote_need(&filter, 4, true)),
            Some(4),
            "a provably empty header stands in for its own body"
        );
        assert_eq!(held.held_for_vote(&vote_need(&filter, 4, false)), None);
        assert_eq!(held.held_for_vote(&vote_need(&filter, 900, false)), None);
        assert_eq!(held.held_for_vote(&vote_need(&forged, 7, false)), None);
        {
            let inner = held.lock();
            assert!(
                inner.wanted.is_empty(),
                "vote_check_recorded: a voter's check filled the wanted list: {:?}",
                inner.wanted.keys().map(hex::encode).collect::<Vec<_>>()
            );
            assert!(
                !inner.runs[&filter].refused,
                "vote_check_recorded: a voter's check marked the shard refused"
            );
        }
        assert_eq!(held.frames_held(&filter, 900, false), None);
        let inner = held.lock();
        assert!(
            inner.wanted.contains_key(&filter) && inner.runs[&filter].refused,
            "a leader's check records as before"
        );
    }

    /// A voter lacking the bodies of a header execution vouches for asks for them
    /// at once on the gap queue, also for a shard it holds no frame of (a new
    /// or stopped shard). The retry pass asks only every 30 s and only for
    /// shards it holds frames of, past the 20 s vote patience, so such a
    /// voter declined the header for good. Asking publishes the shard, so the
    /// ingest takes its frames.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_voter_asks_at_once_for_a_shard_it_holds_no_frame_of() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let new = vec![0x44; 32];
        let (gap, mut gaps) = tokio::sync::mpsc::channel(64);
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(64);
        let (ingest, _) = fixture();
        let mut ingest = ingest
            .with_gap_fetch(gap)
            .with_prefetch(prefetch)
            .sequenced();
        for frame in chain(&filter, 3) {
            ingest.admit(&filter, frame, true);
        }
        assert_eq!(ingest.ask_for_vote(&filter, 3, false).unwrap(), 0);
        assert_eq!(ingest.ask_for_vote(&filter, 4, true).unwrap(), 0);
        assert_eq!(
            ingest.ask_for_vote(&new, 3, false).unwrap(),
            3,
            "vote_fetch_slow: a voter asks at once for a shard it holds no frame of"
        );
        let mut asked = Vec::new();
        while let Ok(request) = gaps.try_recv() {
            asked.push(request);
        }
        assert_eq!(
            asked,
            vec![(new.clone(), 1), (new.clone(), 2), (new.clone(), 3)],
            "vote_fetch_slow: a voter lacking a new shard's bodies asks for them at once on the gap queue"
        );
        assert!(prefetches.try_recv().is_err());
        assert_eq!(
            ingest.held_bodies().cursor(&new),
            Some(0),
            "the shard is published, so its frames are taken"
        );
        assert_eq!(
            ingest.ask_for_vote(&new, 3, false).unwrap(),
            0,
            "asked within the retry interval: not again"
        );
        assert_eq!(ingest.ask_for_vote(&filter, 5, false).unwrap(), 2);
        assert_eq!(gaps.try_recv().unwrap(), (filter.clone(), 4));
        assert_eq!(gaps.try_recv().unwrap(), (filter.clone(), 5));
    }

    /// A voter asks for at most [`GAP_WINDOW`] frames of a shard per header,
    /// as a finalized GLOBAL frame does, so a header far ahead of what this
    /// archive holds cannot flood the gap queue; and it does not ask for the
    /// frames of a stored run above what it holds, which count as held
    /// ([`ArchiveAppShardIngest::holds_bodies_through`]).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_voters_ask_stops_at_the_gap_window_and_at_a_stored_run() {
        let far = vec![0x45; 32];
        let stored = vec![0x46; 32];
        let (gap, mut gaps) = tokio::sync::mpsc::channel(256);
        let (ingest, _) = fixture();
        let mut ingest = ingest.with_gap_fetch(gap).sequenced();
        let mut drain = || {
            let mut asked = Vec::new();
            while let Ok((address, number)) = gaps.try_recv() {
                asked.push((address[0], number));
            }
            asked
        };

        assert_eq!(
            ingest.ask_for_vote(&far, 100, false).unwrap(),
            GAP_WINDOW as usize,
            "vote_ask_unwindowed: a header 100 frames ahead asks for {GAP_WINDOW} frames only"
        );
        assert_eq!(
            drain(),
            (1..=GAP_WINDOW)
                .map(|number| (0x45, number))
                .collect::<Vec<_>>()
        );

        for number in 10..=20 {
            ingest.remember_stored_run(&stored, number);
        }
        assert_eq!(
            ingest.stored_runs[&stored].iter().collect::<Vec<_>>(),
            vec![(&10, &20)],
            "setup: frames 10 to 20 are one stored run"
        );
        assert_eq!(
            ingest.ask_for_vote(&stored, 15, false).unwrap(),
            9,
            "vote_ask_into_run: frames a stored run holds are not asked for"
        );
        assert_eq!(
            drain(),
            (1..=9).map(|number| (0x46, number)).collect::<Vec<_>>()
        );
    }

    /// Each path asking for frame bodies this archive lacks is counted in the
    /// inclusion summary under its own name, with the shards it asked for,
    /// and the counts start over each interval. Only the gap path was
    /// counted, so a stalled shard's summary read `gap_shards=0` whether or
    /// not the held-back, vote, committed-tip, carried or prefetch path asked
    /// for its frames.
    #[tokio::test(flavor = "multi_thread")]
    async fn each_ask_for_frame_bodies_is_counted_under_its_path() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        crate::inclusion_summary::roll_now();
        // The summary the interval ends with shows `frames` asked for of
        // `shard` on path `asked`, and nothing on the others, else fails
        // saying `why`.
        let expect = |asked: &str, shard: &[u8], frames: u64, why: &str| {
            crate::inclusion_summary::roll_now();
            let line = logs
                .lines_with("application shard inclusion summary")
                .pop()
                .unwrap_or_default();
            let fields: Vec<&str> = line.split_whitespace().collect();
            for path in [
                "gap",
                "held_back",
                "vote",
                "committed_tip",
                "carried",
                "prefetch",
            ] {
                let (shards, frames, named) = if path == asked {
                    let suffix = hex::encode(&shard[shard.len() - 4..]);
                    (1, frames, format!("{suffix}:{frames}"))
                } else {
                    (0, 0, String::new())
                };
                let shards_field = if path == "gap" {
                    "gap_shards".to_owned()
                } else {
                    format!("{path}_ask_shards")
                };
                for field in [
                    format!("{shards_field}={shards}"),
                    format!("{path}_frames_requested={frames}"),
                    format!("{path}_asked={named}"),
                ] {
                    assert!(fields.contains(&field.as_str()), "{why}: {field}: {line}");
                }
            }
        };

        // Gap: the first missing frame below a buffered one.
        let (ingest, _) = fixture();
        let (gap, mut gaps) = tokio::sync::mpsc::channel(64);
        let mut ingest = ingest.with_gap_fetch(gap);
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(2, verified_frame(&filter, 2));
        ingest.retry_pending();
        assert_eq!(gaps.try_recv().unwrap(), (filter.clone(), 1));
        expect("gap", &filter, 1, "gap asks count under gap only");

        // Held back: a body below a header this archive's proposals hold back.
        let (ingest, _) = fixture();
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(64);
        let mut ingest = ingest.with_prefetch(prefetch).sequenced();
        for number in [1, 3] {
            ingest
                .buffered
                .entry(filter.clone())
                .or_default()
                .insert(number, verified_frame(&filter, number));
        }
        assert!(!ingest.holds_bodies_through(&filter, 3, false).unwrap());
        assert_eq!(prefetches.try_recv().unwrap(), (filter.clone(), 2));
        expect(
            "held_back",
            &filter,
            1,
            "held-back asks count under held_back only, the last interval's gone",
        );

        // Vote: the bodies of a header a voter lacks, of a shard it holds none of.
        let new = vec![0x44; 32];
        let (ingest, _) = fixture();
        let (gap, _gaps) = tokio::sync::mpsc::channel(64);
        let mut ingest = ingest.with_gap_fetch(gap).sequenced();
        assert_eq!(ingest.ask_for_vote(&new, 3, false).unwrap(), 3);
        expect("vote", &new, 3, "vote asks count under vote only");

        // Committed tip: the frame GLOBAL committed above the one served.
        let frames = chain(&filter, 3);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let registry = Arc::new(crate::test_support::TestProverRegistry::new());
        registry.set_summaries(vec![quil_types::consensus::ProverShardSummary {
            filter: filter.clone(),
            status_counts: HashMap::new(),
            total_size: 1,
        }]);
        let (gap, mut gaps) = tokio::sync::mpsc::channel(8);
        let mut ingest = fixture_with_registry(
            sealed_global(&filter, 3, sealed),
            Some(Arc::new(quil_store::testing::InMemoryClockStore::new())),
            registry,
        )
        .with_gap_fetch(gap)
        .sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, frames[1].clone(), true);
        ingest.retry_pending();
        assert_eq!(gaps.try_recv().unwrap(), (filter.clone(), 3));
        expect(
            "committed_tip",
            &filter,
            1,
            "committed-tip asks count under committed_tip only",
        );

        // Carried: the frame GLOBAL carries where a copy of another was dropped.
        let frames = chain(&filter, 2);
        let mut other = frames[1].clone();
        other.header.as_mut().unwrap().output = vec![0xb2; 32];
        let (gap, mut gaps) = tokio::sync::mpsc::channel(64);
        let (ingest, _) = fixture();
        let mut ingest = ingest.with_gap_fetch(gap).sequenced();
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, other, true);
        while gaps.try_recv().is_ok() {}
        crate::inclusion_summary::roll_now();
        let vouched = HashMap::from([(2, frames[1].header.clone().unwrap())]);
        ingest.carried_chain(&filter, 1, &vouched, None);
        assert_eq!(gaps.try_recv().unwrap(), (filter.clone(), 2));
        expect(
            "carried",
            &filter,
            1,
            "carried asks count under carried only",
        );

        // Prefetch: frames above the cursor a later GLOBAL frame rewards.
        let (ingest, _) = fixture();
        let (prefetch, mut prefetches) = tokio::sync::mpsc::channel(64);
        let mut ingest = ingest.with_prefetch(prefetch).sequenced();
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(1, verified_frame(&filter, 1));
        assert!(ingest.materialize_through(&filter, 1).unwrap());
        crate::inclusion_summary::roll_now();
        assert_eq!(ingest.prefetch_through(&filter, 4).unwrap(), 3);
        assert_eq!(prefetches.try_recv().unwrap(), (filter.clone(), 2));
        expect(
            "prefetch",
            &filter,
            3,
            "prefetch asks count under prefetch only",
        );
    }

    /// GLOBAL sequences the frames its certified headers name, by identity:
    /// at each number an archive materializes only the frame the carried
    /// header names, and down the buffer the parent each such frame names.
    /// A buffered copy that is not the carried frame, nor the parent the
    /// carried chain names down the buffer, is dropped, asked for again and
    /// refused when it comes back; the frames below a dropped parent wait
    /// for the carried one.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_archive_materializes_only_the_shard_frames_global_carried() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let mut other2 = frames[1].clone();
        other2.header.as_mut().unwrap().output = vec![0xb2; 32];
        let mut other3 = frames[2].clone();
        let header = other3.header.as_mut().unwrap();
        header.output = vec![0xb3; 32];
        header.parent_selector = quil_crypto::poseidon::hash_bytes_to_32(&[0xb2; 32])
            .unwrap()
            .to_vec();
        let (gap, mut gaps) = tokio::sync::mpsc::channel(64);
        let (ingest, _) = fixture();
        let mut ingest = ingest.with_gap_fetch(gap).sequenced();
        let buffered = |ingest: &ArchiveAppShardIngest| {
            let mut numbers: Vec<u64> = ingest
                .buffered
                .get(&filter)
                .map_or(Vec::new(), |m| m.keys().copied().collect());
            numbers.sort();
            numbers
        };
        ingest.admit(&filter, frames[0].clone(), true);
        ingest.admit(&filter, other2.clone(), true);
        ingest.admit(&filter, other3.clone(), true);
        assert_eq!(
            buffered(&ingest),
            vec![1, 2, 3],
            "setup: the other branch is held"
        );
        let vouched = HashMap::from([(3, frames[2].header.clone().unwrap())]);

        assert!(
            !ingest
                .materialize_through_vouched(&filter, 3, &vouched, 0)
                .unwrap()
                && ingest.materialized_height(&filter).unwrap() == 0,
            "carried_sibling: frames GLOBAL did not carry must not be materialized"
        );
        assert_eq!(buffered(&ingest), vec![1], "both other frames are dropped");
        let mut asked = Vec::new();
        while let Ok((address, number)) = gaps.try_recv() {
            assert_eq!(address, filter);
            asked.push(number);
        }
        assert_eq!(
            asked,
            vec![3, 2],
            "the carried frames are asked for at once"
        );

        ingest.admit(&filter, other2, true);
        ingest.admit(&filter, other3, true);
        assert_eq!(
            buffered(&ingest),
            vec![1],
            "carried_admitted: a dropped frame must be refused when it comes back"
        );
        assert!(
            !ingest
                .materialize_through_vouched(&filter, 3, &vouched, 0)
                .unwrap()
                && ingest.materialized_height(&filter).unwrap() == 0,
            "carried_sibling: frames below a dropped copy wait for the carried one"
        );

        ingest.admit(&filter, frames[2].clone(), true);
        ingest.admit(&filter, frames[1].clone(), true);
        assert!(ingest
            .materialize_through_vouched(&filter, 3, &vouched, 0)
            .unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
    }

    /// GLOBAL carries frame 4, whose header names frame 3; an archive that
    /// holds 4 and another certified frame 2, but not 3, cannot tell which
    /// frame 2 the carried chain runs through until 3 arrives. It holds its
    /// cursor below the missing named frame, asks for that frame again each
    /// retry interval and logs the wait, and then executes what an archive
    /// holding the carried chain executes. A GLOBAL voter holding the same
    /// copies does not vote for the header while the named frame is missing,
    /// nor while it holds another frame 2.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_archive_waits_below_a_named_frame_it_does_not_hold() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 4);
        let mut other2 = frames[1].clone();
        other2.header.as_mut().unwrap().output = vec![0xb2; 32];
        let vouched = HashMap::from([(4, frames[3].header.clone().unwrap())]);
        let need = header_need(frames[3].header.as_ref().unwrap(), true);

        let (one, _) = fixture();
        let mut one = one.sequenced();
        for frame in &frames {
            one.admit(&filter, frame.clone(), true);
        }
        let (gap, mut gaps) = tokio::sync::mpsc::channel(64);
        let (two, _) = fixture();
        let mut two = two.with_gap_fetch(gap).sequenced();
        for frame in [&frames[0], &other2, &frames[3]] {
            two.admit(&filter, frame.clone(), true);
        }
        let mut drain = || {
            let mut asked = Vec::new();
            while let Ok((address, number)) = gaps.try_recv() {
                assert_eq!(address, filter);
                asked.push(number);
            }
            asked
        };
        for archive in [&mut one, &mut two] {
            assert!(archive.materialize_through(&filter, 1).unwrap());
        }
        drain();

        assert!(one
            .materialize_through_vouched(&filter, 4, &vouched, 0)
            .unwrap());
        assert!(!two
            .materialize_through_vouched(&filter, 4, &vouched, 0)
            .unwrap());
        assert_eq!(
            two.materialized_height(&filter).unwrap(),
            1,
            "named_missing: an archive lacking the named frame 3 materialized the frame 2 it held"
        );
        assert_eq!(drain(), vec![3], "the named frame is asked for");
        assert_eq!(
            two.held_bodies().held_for_vote(&need),
            None,
            "a voter lacking the named frame does not vote for its child"
        );

        // No peer serves frame 3: it is asked for again each retry interval,
        // and the wait is logged once it lasts.
        assert!(!two
            .materialize_through_vouched(&filter, 4, &vouched, 0)
            .unwrap());
        assert!(drain().is_empty(), "asked once per interval");
        for request in two.requested.get_mut(&filter).unwrap().values_mut() {
            request.0 = Instant::now() - GLOBAL_WAIT_RETRY_INTERVAL;
        }
        if let Some(wait) = two.gap_lines.open.get_mut(&filter) {
            wait.since = Instant::now() - WAIT_LINE_AFTER;
        }
        let lines = logged(|| {
            assert!(!two
                .materialize_through_vouched(&filter, 4, &vouched, 0)
                .unwrap());
        });
        assert_eq!(drain(), vec![3], "named_missing_retry: asked for again");
        assert!(
            lines.contains("awaiting recovery") && lines.contains("named_missing=3"),
            "named_missing_logged: the wait is logged: {lines}"
        );
        assert_eq!(two.materialized_height(&filter).unwrap(), 1);

        // Frame 3 arrives: it names frame 2, so the other frame 2 is dropped
        // and the carried one asked for.
        two.admit(&filter, frames[2].clone(), true);
        assert!(!two
            .materialize_through_vouched(&filter, 4, &vouched, 0)
            .unwrap());
        assert_eq!(two.materialized_height(&filter).unwrap(), 1);
        assert_eq!(drain(), vec![2]);
        assert_eq!(
            two.held_bodies().held_for_vote(&need),
            None,
            "a voter holding another frame 2 does not vote for the header"
        );
        two.admit(&filter, frames[1].clone(), true);
        assert_eq!(two.held_bodies().held_for_vote(&need), Some(3));
        assert!(two
            .materialize_through_vouched(&filter, 4, &vouched, 0)
            .unwrap());
        assert_eq!(
            two.materialized_frames, one.materialized_frames,
            "both archives executed the same frames"
        );
    }

    /// Archives that hold different bodies execute the same GLOBAL frame
    /// alike: what each materializes follows the headers the frame carries,
    /// not what it happens to hold beyond them.
    #[tokio::test(flavor = "multi_thread")]
    async fn archives_holding_different_bodies_sequence_a_global_frame_alike() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (one, _) = fixture();
        let (two, _) = fixture();
        let mut archives = [one.sequenced(), two.sequenced()];
        for (held, archive) in [3, 2].into_iter().zip(archives.iter_mut()) {
            for number in 1..=held {
                archive
                    .buffered
                    .entry(filter.clone())
                    .or_default()
                    .insert(number, verified_frame(&filter, number));
            }
        }
        // The leader held frame 3's header back: the GLOBAL frame carries 2.
        for archive in archives.iter_mut() {
            assert!(archive.materialize_through(&filter, 2).unwrap());
            assert_eq!(archive.materialized_height(&filter).unwrap(), 2);
        }
    }

    /// A GLOBAL frame waiting on a shard asks for every missing frame it needs
    /// at once, up to the window, and each only once per retry interval. Frames
    /// later GLOBAL frames need are asked for behind those, up to the prefetch
    /// depth, only for a shard already held, and are not materialized until a
    /// GLOBAL frame sequences them. A frame only prefetched is asked for again
    /// at once when a GLOBAL frame comes to wait on it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_waiting_global_frame_asks_for_a_window_of_frames_and_prefetches_behind_it() {
        let (ingest, _) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(256);
        let mut ingest = ingest
            .with_gap_fetch(tx)
            .with_prefetch(prefetch_tx)
            .sequenced();
        let drain = |rx: &mut tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>| {
            let mut frames = Vec::new();
            while let Ok((address, number)) = rx.try_recv() {
                assert_eq!(address, filter);
                frames.push(number);
            }
            frames
        };

        assert_eq!(
            ingest.prefetch_through(&filter, 50).unwrap(),
            0,
            "no frame of this shard held yet"
        );
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(1, verified_frame(&filter, 1));
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(5, verified_frame(&filter, 5));
        assert!(!ingest.materialize_through(&filter, 200).unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 1);
        let window: Vec<u64> = (2..=1 + GAP_WINDOW).filter(|&number| number != 5).collect();
        assert_eq!(
            drain(&mut rx),
            window,
            "the window above the cursor, less what is buffered"
        );
        assert!(!ingest.materialize_through(&filter, 200).unwrap());
        assert!(drain(&mut rx).is_empty(), "each asked once per interval");

        assert_eq!(
            ingest.prefetch_through(&filter, 500).unwrap(),
            (PREFETCH_DEPTH - GAP_WINDOW) as usize
        );
        assert_eq!(
            drain(&mut prefetch_rx),
            (2 + GAP_WINDOW..=1 + PREFETCH_DEPTH).collect::<Vec<_>>(),
            "behind the window, to the prefetch depth"
        );
        assert_eq!(ingest.prefetch_through(&filter, 500).unwrap(), 0);

        for number in 2..=40 {
            ingest
                .buffered
                .entry(filter.clone())
                .or_default()
                .insert(number, verified_frame(&filter, number));
        }
        assert!(ingest.materialize_through(&filter, 20).unwrap());
        assert_eq!(
            ingest.materialized_height(&filter).unwrap(),
            20,
            "prefetched frames wait for their GLOBAL frame"
        );
        assert!(
            ingest.requested[&filter].keys().all(|&number| number > 20),
            "requests at or below the cursor are dropped"
        );
        assert!(!ingest.materialize_through(&filter, 60).unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 40);
        assert_eq!(
            drain(&mut rx),
            (41..=60).collect::<Vec<_>>(),
            "prefetched frames a GLOBAL frame waits on"
        );
        assert!(drain(&mut prefetch_rx).is_empty());

        ingest.admit_verified(verified_frame(&filter, 3), true);
        assert!(
            ingest
                .buffered
                .get(&filter)
                .is_none_or(|buffered| !buffered.contains_key(&3)),
            "below the cursor"
        );
        ingest.admit_verified(verified_frame(&filter, 41), true);
        assert!(ingest.buffered[&filter].contains_key(&41));
    }

    /// A frame anchored to a GLOBAL frame this archive has not stored cannot
    /// validate, so it is not asked for again, however long a GLOBAL frame
    /// waits on it, until that GLOBAL frame is stored; then it is asked for
    /// at once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_frame_anchored_to_a_missing_global_frame_is_asked_for_once_that_frame_is_stored() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock: Arc<dyn quil_types::store::ClockStore> =
            Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let mut ingest = ingest.with_gap_fetch(tx).sequenced();
        let drain = |rx: &mut tokio::sync::mpsc::Receiver<(Vec<u8>, u64)>| {
            let mut frames = Vec::new();
            while let Ok((_, number)) = rx.try_recv() {
                frames.push(number);
            }
            frames
        };
        let all_due = |ingest: &mut ArchiveAppShardIngest| {
            for request in ingest.requested.get_mut(&filter).unwrap().values_mut() {
                request.0 = Instant::now() - GLOBAL_WAIT_RETRY_INTERVAL;
            }
        };
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(1, verified_frame(&filter, 1));
        assert!(!ingest.materialize_through(&filter, 3).unwrap());
        assert_eq!(drain(&mut rx), vec![2, 3]);

        let mut anchored = verified_frame(&filter, 2);
        anchored.header.as_mut().unwrap().global_frame_number = 907_473;
        let verifier = ingest.verifier();
        assert_eq!(verifier.missing_anchor(&anchored), Some(907_473));
        assert_eq!(
            verifier.missing_anchor(&verified_frame(&filter, 2)),
            None,
            "a frame anchored to no GLOBAL frame"
        );
        ingest.await_anchor(&filter, 2, 907_473);
        ingest.await_anchor(&filter, 1, 907_473);
        assert_eq!(
            ingest.awaiting_anchor[&filter]
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![2],
            "not at or below the cursor"
        );

        all_due(&mut ingest);
        assert!(!ingest.materialize_through(&filter, 3).unwrap());
        assert_eq!(
            drain(&mut rx),
            vec![3],
            "the parked frame is not asked for again"
        );

        let txn = clock.new_transaction(false).unwrap();
        clock
            .put_global_clock_frame(
                &quil_types::proto::global::GlobalFrame {
                    header: Some(quil_types::proto::global::GlobalFrameHeader {
                        frame_number: 907_473,
                        ..Default::default()
                    }),
                    requests: Vec::new(),
                },
                txn.as_ref(),
            )
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(verifier.missing_anchor(&anchored), None);
        assert!(!ingest.materialize_through(&filter, 3).unwrap());
        assert_eq!(
            drain(&mut rx),
            vec![2],
            "asked for at once, ahead of its retry interval"
        );
        assert!(ingest.awaiting_anchor.is_empty() && ingest.anchors_noted.is_empty());

        ingest.await_anchor(&filter, 3, 907_480);
        for number in 2..=3 {
            ingest
                .buffered
                .entry(filter.clone())
                .or_default()
                .insert(number, verified_frame(&filter, number));
        }
        assert!(ingest.materialize_through(&filter, 3).unwrap());
        assert!(
            ingest.awaiting_anchor.is_empty() && ingest.anchors_noted.is_empty(),
            "frames at or below the cursor no longer wait"
        );
    }

    /// A frame that waits for GLOBAL execution to reach its anchor is not asked
    /// for again until execution does, or at once when a GLOBAL frame waits
    /// for it: that frame sequences only one anchored at or below the
    /// executed frame, so the parked copy is not it. A copy received again
    /// keeps the first wait. Only shards this archive holds frames of are
    /// parked, within the per-shard and overall caps.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_frame_awaiting_execution_is_asked_for_once_execution_reaches_its_anchor() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let global = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        global.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let execute = |number: u64| {
            global
                .commit_with_global_cursor(
                    number,
                    &quil_store::encoding::global_materialized_cursor_key(),
                )
                .unwrap();
        };
        execute(907_000);
        let filter = vec![0x5c; 32];
        let (urgent_tx, mut urgent_rx) = tokio::sync::mpsc::channel(256);
        let (prefetch_tx, mut prefetch_rx) = tokio::sync::mpsc::channel(256);
        let mut ingest = fixture_over(global.clone(), None)
            .with_gap_fetch(urgent_tx)
            .with_prefetch(prefetch_tx)
            .sequenced();
        ingest.last_materialized.insert(filter.clone(), 1);
        // `urgent` asks on the gap fetch, `waits` for a waiting GLOBAL frame.
        let mut ask_for = |ingest: &mut ArchiveAppShardIngest, urgent: bool, waits: bool| {
            for request in ingest
                .requested
                .values_mut()
                .flat_map(|requested| requested.values_mut())
            {
                request.0 = Instant::now() - GAP_RETRY_INTERVAL;
            }
            ingest.request_frames(
                &filter,
                2..=4,
                urgent,
                waits,
                None,
                GLOBAL_WAIT_RETRY_INTERVAL,
            );
            let rx = if urgent {
                &mut urgent_rx
            } else {
                &mut prefetch_rx
            };
            let mut frames = Vec::new();
            while let Ok((_, number)) = rx.try_recv() {
                frames.push(number);
            }
            frames
        };
        assert_eq!(ask_for(&mut ingest, false, false), vec![2, 3, 4]);
        assert!(ingest.await_execution(&filter, 3, 907_473, 907_000));
        assert!(
            !ingest.await_execution(&filter, 1, 907_473, 907_000),
            "at or below the cursor"
        );
        assert!(
            !ingest.await_execution(&[0x5d; 32], 3, 907_473, 907_000),
            "a shard this archive holds no frames of"
        );
        assert!(ingest.execution_deferrals.waiting());
        assert_eq!(
            ask_for(&mut ingest, false, false),
            vec![2, 4],
            "frame 3 waits for execution"
        );
        let first = ingest.awaiting_execution[&filter][&3];
        assert!(ingest.await_execution(&filter, 3, 907_480, 907_000));
        assert_eq!(
            ingest.awaiting_execution[&filter][&3], first,
            "a copy received again keeps the first wait"
        );
        execute(907_472);
        assert_eq!(ask_for(&mut ingest, false, false), vec![2, 4]);
        execute(907_473);
        assert_eq!(
            ask_for(&mut ingest, false, false),
            vec![2, 3, 4],
            "asked for again once execution reached its anchor"
        );
        assert!(ingest.awaiting_execution.is_empty());
        assert!(
            !ingest.execution_deferrals.waiting(),
            "the wait's end is logged"
        );

        // A forged copy anchored far ahead cannot hold back a GLOBAL frame
        // that waits for the real one.
        assert!(ingest.await_execution(&filter, 3, 908_000, 907_473));
        assert_eq!(ask_for(&mut ingest, false, false), vec![2, 4]);
        assert_eq!(
            ask_for(&mut ingest, true, false),
            vec![2, 4],
            "a gap alone does not release it"
        );
        assert_eq!(
            ask_for(&mut ingest, true, true),
            vec![2, 3, 4],
            "asked for at once for a waiting GLOBAL frame"
        );
        assert!(ingest.awaiting_execution.is_empty());

        let cap = MAX_AWAITING_EXECUTION_PER_SHARD as u64;
        for number in 2..=cap + 6 {
            ingest.await_execution(&filter, number, 908_000, 907_473);
        }
        let waiting = &ingest.awaiting_execution[&filter];
        assert_eq!(waiting.len(), MAX_AWAITING_EXECUTION_PER_SHARD);
        assert_eq!(
            waiting.keys().next_back().copied(),
            Some(cap + 1),
            "the farthest frames are forgotten"
        );
        let shards = MAX_AWAITING_EXECUTION / MAX_AWAITING_EXECUTION_PER_SHARD;
        for shard in 1..shards {
            let address = vec![shard as u8; 32];
            ingest.last_materialized.insert(address.clone(), 1);
            for number in 2..=cap + 1 {
                assert!(ingest.await_execution(&address, number, 908_000, 907_473));
            }
        }
        let address = vec![0xfe; 32];
        ingest.last_materialized.insert(address.clone(), 1);
        assert!(
            !ingest.await_execution(&address, 2, 908_000, 907_473),
            "the overall cap"
        );
        assert!(!ingest.awaiting_execution.contains_key(&address));
    }

    /// A frame no endpoint serves is materialized from the certified header the
    /// GLOBAL frame carries only when that header proves it had no requests,
    /// and only after the body has been sought for the grace period. A frame
    /// that had requests, or one the GLOBAL frame does not carry, keeps waiting.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_empty_frame_is_materialized_from_its_certified_header() {
        let (ingest, _) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut ingest = ingest.with_gap_fetch(tx).sequenced();
        ingest.skip_header_authentication = true;
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(1, verified_frame(&filter, 1));
        let header = |number: u64, requests_root: Vec<u8>| quil_types::proto::global::FrameHeader {
            requests_root,
            ..verified_frame(&filter, number).header.unwrap()
        };
        let vouched = |header: quil_types::proto::global::FrameHeader| {
            HashMap::from([(header.frame_number, header)])
        };

        let empty = vouched(header(2, vec![0; 32]));
        assert!(
            !ingest
                .materialize_through_vouched(&filter, 2, &empty, 0)
                .unwrap(),
            "the body is sought first"
        );
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 1);
        ingest.missing_since.get_mut(&filter).unwrap().1 = Instant::now() - EMPTY_FRAME_BODY_GRACE;
        assert!(
            !ingest.materialize_through(&filter, 2).unwrap(),
            "only a header the GLOBAL frame carries"
        );
        assert!(ingest
            .materialize_through_vouched(&filter, 2, &empty, 0)
            .unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 2);
        assert!(ingest.missing_since.is_empty());

        let with_requests = vouched(header(3, vec![7; 32]));
        assert!(!ingest
            .materialize_through_vouched(&filter, 3, &with_requests, 0)
            .unwrap());
        assert!(
            ingest.missing_since.is_empty(),
            "a frame with requests is never rebuilt"
        );
        let legacy_empty = vouched(header(3, vec![0; 64]));
        assert!(!ingest
            .materialize_through_vouched(&filter, 3, &legacy_empty, 0)
            .unwrap());
        ingest.missing_since.get_mut(&filter).unwrap().1 = Instant::now() - EMPTY_FRAME_BODY_GRACE;
        let elsewhere = HashMap::from([(
            3,
            quil_types::proto::global::FrameHeader {
                address: vec![9; 32],
                ..header(3, vec![0; 64])
            },
        )]);
        assert!(
            !ingest
                .materialize_through_vouched(&filter, 3, &elsewhere, 0)
                .unwrap(),
            "another shard's header"
        );
        assert!(ingest
            .materialize_through_vouched(&filter, 3, &legacy_empty, 0)
            .unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
    }

    /// A frame materialized from a certified header that carried no storage
    /// attestation owes its body: it is asked for on the prefetch queue,
    /// behind the frames GLOBAL execution waits on, until one arrives. A body
    /// whose output is the one executed is then stored for serving, neither
    /// buffered nor executed again; a body with another output is refused,
    /// and one without its certificate is served only until a certified one
    /// replaces it. A frame its header rebuilds whole (here, one committing to
    /// no attestation) is served at once and owes nothing. Archives used to
    /// drop such a body below their cursor, so every one served a hole at
    /// that frame for good (…d9000a1b40, frame 5577, 2026-10-23).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_frame_executed_from_its_header_has_its_late_body_stored_for_serving() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 3);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let (gap, mut gaps) = tokio::sync::mpsc::channel(64);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let mut ingest = ingest.with_gap_fetch(gap).with_prefetch(tx).sequenced();
        ingest.skip_header_authentication = true;
        ingest.empty_body_grace = Duration::ZERO;
        let served = |number| clock.get_shard_clock_frame(&filter, number, false).ok();
        ingest.admit(&filter, frames[0].clone(), true);
        let mut body = frames[1].clone();
        let header = body.header.as_mut().unwrap();
        header.requests_root = vec![0; 32];
        header.storage_attestation_root = vec![1; 32];
        let vouched = HashMap::from([(2, body.header.clone().unwrap())]);
        assert!(
            !ingest
                .materialize_through_vouched(&filter, 2, &vouched, 0)
                .unwrap(),
            "the body is sought first"
        );
        assert!(ingest
            .materialize_through_vouched(&filter, 2, &vouched, 0)
            .unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 2);
        assert_eq!(
            served(2),
            None,
            "a frame rebuilt without its attestation is not served"
        );
        while gaps.try_recv().is_ok() {}
        while rx.try_recv().is_ok() {}

        ingest.retry_pending();
        assert_eq!(
            rx.try_recv().ok(),
            Some((filter.clone(), 2)),
            "the body is asked for again"
        );
        assert!(
            gaps.try_recv().is_err(),
            "not ahead of the frames GLOBAL execution waits on"
        );
        ingest.retry_pending();
        assert!(rx.try_recv().is_err(), "at most once per interval");

        let mut impostor = body.clone();
        impostor.header.as_mut().unwrap().output = vec![0xee; 32];
        ingest.admit_verified(impostor, true);
        assert_eq!(served(2), None, "a body with another output is refused");

        ingest.admit_verified(body.clone(), false);
        assert_eq!(
            served(2),
            Some(body.clone()),
            "a copy without its certificate is served meanwhile"
        );
        assert!(
            ingest.owes_body(&filter, 2),
            "a certified one is still asked for"
        );
        let mut certified = body.clone();
        let header = certified.header.as_mut().unwrap();
        header.public_key_signature_bls48581 =
            Some(quil_types::proto::keys::Bls48581AggregateSignature {
                signature: vec![1],
                ..Default::default()
            });
        header.storage_attestation = vec![0xaa; 8];
        ingest.admit_verified(certified.clone(), true);
        certified
            .header
            .as_mut()
            .unwrap()
            .storage_attestation
            .clear();
        assert_eq!(
            served(2),
            Some(certified),
            "replaced, without the header's uncertified attestation field"
        );
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 2);
        assert!(
            ingest
                .buffered
                .get(&filter)
                .is_none_or(|buffered| !buffered.contains_key(&2)),
            "never buffered"
        );
        assert!(ingest.owed_bodies.is_empty());
        ingest.retry_pending();
        assert!(rx.try_recv().is_err(), "a stored body is not asked for");

        let mut whole = frames[2].clone();
        whole.header.as_mut().unwrap().requests_root = vec![0; 32];
        let vouched = HashMap::from([(3, whole.header.clone().unwrap())]);
        assert!(!ingest
            .materialize_through_vouched(&filter, 3, &vouched, 0)
            .unwrap());
        assert!(ingest
            .materialize_through_vouched(&filter, 3, &vouched, 0)
            .unwrap());
        assert_eq!(
            served(3),
            Some(whole),
            "rebuilt whole, it is served at once"
        );
        assert!(ingest.owed_bodies.is_empty());
    }

    /// A frame below the cursor that a peer asks for and this archive does
    /// not serve, a hole left before archives kept asking for such bodies,
    /// is owed once reported, when the stored frame after it names its
    /// output: it is asked for, and its body is stored for serving, final
    /// without a certificate of its own, as that frame authenticates it. A
    /// report of a stored frame, of one above the cursor or of one without a
    /// stored successor is ignored. An owed body asked for its whole
    /// allowance is forgotten.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_missing_frame_a_peer_asks_for_is_recovered_for_serving() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 4);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let (gap, _gaps) = tokio::sync::mpsc::channel(64);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let (report, reports) = tokio::sync::mpsc::channel(8);
        let mut ingest = ingest
            .with_gap_fetch(gap)
            .with_prefetch(tx)
            .with_missing_frame_reports(reports)
            .sequenced();
        for index in [0, 2, 3] {
            ingest.admit(&filter, frames[index].clone(), true);
        }
        // Executed through frame 4, frame 2 from its header before this fix.
        ingest.last_materialized.insert(filter.clone(), 4);
        for number in [2, 2, 3, 5] {
            report.try_send((filter.clone(), number)).unwrap();
        }
        report.try_send((vec![9; 32], 2)).unwrap();
        ingest.retry_pending();
        let mut asked = Vec::new();
        while let Ok(request) = rx.try_recv() {
            asked.push(request);
        }
        assert_eq!(asked, vec![(filter.clone(), 2)]);

        ingest.admit_verified(frames[1].clone(), false);
        assert_eq!(
            clock.get_shard_clock_frame(&filter, 2, false).ok(),
            Some(frames[1].clone())
        );
        assert!(ingest.owed_bodies.is_empty());

        assert!(ingest.owe_body(&filter, 7, [7; 32], OwedOrigin::Successor));
        ingest
            .owed_bodies
            .get_mut(&filter)
            .unwrap()
            .get_mut(&7)
            .unwrap()
            .asks = OWED_BODY_ASKS;
        ingest.retry_pending();
        assert!(
            ingest.owed_bodies.is_empty(),
            "asked for its whole allowance"
        );
        assert!(rx.try_recv().is_err());
    }

    /// A certified body with another output than the stored frame after it
    /// names shows that frame opens a session GLOBAL holds no record of: the
    /// hole is no longer owed, and its reports are not looked into again for
    /// a while. Another output for a frame this archive executed is warned
    /// about once. A copy without its own certificate is not verified while
    /// one is served: it could not replace it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_owed_body_contradicted_or_already_served_is_not_asked_for_again() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 4);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let (gap, _gaps) = tokio::sync::mpsc::channel(64);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let (report, reports) = tokio::sync::mpsc::channel(8);
        let mut ingest = ingest
            .with_gap_fetch(gap)
            .with_prefetch(tx)
            .with_missing_frame_reports(reports)
            .sequenced();
        for index in [0, 2, 3] {
            ingest.admit(&filter, frames[index].clone(), true);
        }
        ingest.last_materialized.insert(filter.clone(), 4);
        report.try_send((filter.clone(), 2)).unwrap();
        ingest.retry_pending();
        assert_eq!(rx.try_recv().ok(), Some((filter.clone(), 2)));
        let mut other = frames[1].clone();
        other.header.as_mut().unwrap().output = vec![0xee; 32];
        ingest.admit_verified(other.clone(), true);
        assert!(
            !ingest.owes_body(&filter, 2),
            "the digest owed is no frame's"
        );
        report.try_send((filter.clone(), 2)).unwrap();
        ingest.retry_pending();
        assert!(
            !ingest.owes_body(&filter, 2) && rx.try_recv().is_err(),
            "nor owed again for a while"
        );

        let selector =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[1].header.as_ref().unwrap().output)
                .unwrap();
        assert!(ingest.owe_body(&filter, 2, selector, OwedOrigin::Executed));
        let warns = |ingest: &ArchiveAppShardIngest| ingest.owed_bodies[&filter][&2].mismatch_warns;
        ingest.admit_verified(other.clone(), false);
        assert_eq!(
            warns(&ingest),
            0,
            "another output without a certificate is no defect"
        );
        ingest.admit_verified(other.clone(), true);
        ingest.admit_verified(other, true);
        assert_eq!(
            warns(&ingest),
            1,
            "two certified frames at one height: warned once, and still owed"
        );

        let mut certified = frames[1].clone();
        certified
            .header
            .as_mut()
            .unwrap()
            .public_key_signature_bls48581 =
            Some(quil_types::proto::keys::Bls48581AggregateSignature {
                signature: vec![1],
                ..Default::default()
            });
        assert!(ingest.wants_owed_body(&filter, &frames[1]));
        ingest.admit_verified(frames[1].clone(), false);
        assert!(
            !ingest.wants_owed_body(&filter, &frames[1]),
            "one copy without its certificate is served"
        );
        assert!(ingest.wants_owed_body(&filter, &certified));
    }

    /// Installs a committee-handoff policy until the value returned is dropped.
    fn install_handoff_policy() -> impl Drop {
        use quil_types::consensus::{CommitteeHandoffPolicy, LegacyHistory};
        struct RestorePolicy(Option<CommitteeHandoffPolicy>);
        impl Drop for RestorePolicy {
            fn drop(&mut self) {
                quil_types::consensus::set_committee_handoff_policy(self.0);
            }
        }
        let restore = RestorePolicy(quil_types::consensus::committee_handoff_policy());
        quil_types::consensus::set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [1; 32],
            legacy_history: LegacyHistory::Discard,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        }));
        restore
    }

    /// While GLOBAL's records cannot be read (a committee-handoff policy is
    /// installed and this archive holds no GLOBAL cursor yet), whether the
    /// frame after a reported hole opens a session cannot be told: the hole
    /// is not owed, nor remembered as not owed, so the next report looks
    /// again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_whose_session_cannot_be_told_is_looked_into_again() {
        let _policy = install_handoff_policy();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 4);
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (ingest, _) = fixture_with_clock(Some(clock.clone()));
        let (gap, _gaps) = tokio::sync::mpsc::channel(64);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let (report, reports) = tokio::sync::mpsc::channel(8);
        let mut ingest = ingest
            .with_gap_fetch(gap)
            .with_prefetch(tx)
            .with_missing_frame_reports(reports)
            .sequenced();
        for index in [0, 2, 3] {
            ingest.admit(&filter, frames[index].clone(), true);
        }
        ingest.last_materialized.insert(filter.clone(), 4);
        assert!(
            ingest.opens_session_after(&filter, 2).is_err(),
            "GLOBAL's records cannot be read"
        );
        report.try_send((filter.clone(), 2)).unwrap();
        ingest.retry_pending();
        assert!(
            !ingest.owes_body(&filter, 2) && rx.try_recv().is_err(),
            "not owed"
        );
        assert!(!ingest.not_owed(&filter, 2), "nor remembered as not owed");
    }

    /// A session's first frame names the session's genesis as its parent,
    /// not the frame before it: a hole at a sealed session's last frame is
    /// owed under the digest GLOBAL committed for it, so its genuine body,
    /// final through the seal without a certificate of its own, is served.
    /// Owed under the next frame's parent, it was refused for good.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_hole_at_a_sealed_sessions_last_frame_is_owed_under_the_committed_digest() {
        use quil_types::store::ClockStore as _;
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let frames = chain(&filter, 4);
        let sealed =
            quil_crypto::poseidon::hash_bytes_to_32(&frames[2].header.as_ref().unwrap().output)
                .unwrap();
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let (gap, _gaps) = tokio::sync::mpsc::channel(64);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let (report, reports) = tokio::sync::mpsc::channel(8);
        let mut ingest = fixture_over(sealed_global(&filter, 3, sealed), Some(clock.clone()))
            .with_gap_fetch(gap)
            .with_prefetch(tx)
            .with_missing_frame_reports(reports)
            .sequenced();
        assert!(ingest.opens_session_after(&filter, 3).unwrap());
        assert!(!ingest.opens_session_after(&filter, 2).unwrap());
        let mut opening = frames[3].clone();
        opening.header.as_mut().unwrap().parent_selector = vec![0x77; 32];
        for frame in [&frames[0], &frames[1], &opening] {
            ingest.admit(&filter, frame.clone(), true);
        }
        ingest.last_materialized.insert(filter.clone(), 4);
        report.try_send((filter.clone(), 3)).unwrap();
        ingest.retry_pending();
        assert_eq!(rx.try_recv().ok(), Some((filter.clone(), 3)));
        ingest.admit_verified(frames[2].clone(), false);
        assert_eq!(
            clock.get_shard_clock_frame(&filter, 3, false).ok(),
            Some(frames[2].clone())
        );
        assert!(
            ingest.owed_bodies.is_empty(),
            "final through the seal, it owes nothing more"
        );
    }

    /// An archive of [`chain`]'s frames 1, 3 and 4 with its cursor at 4, where
    /// peers' reports go, and the logs of this thread.
    struct Reported {
        ingest: ArchiveAppShardIngest,
        report: tokio::sync::mpsc::Sender<(Vec<u8>, u64)>,
        filter: Vec<u8>,
        clock: Arc<quil_store::testing::InMemoryClockStore>,
        store: Arc<quil_hypergraph::testing::MemStore>,
        logs: crate::outage::test_logs::CapturedLogs,
        _installed: tracing::subscriber::DefaultGuard,
    }

    impl Reported {
        fn new() -> Self {
            let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
            let frames = chain(&filter, 4);
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            let (ingest, store) = fixture_with_clock(Some(clock.clone()));
            let (report, reports) = tokio::sync::mpsc::channel(8);
            let mut ingest = ingest.with_missing_frame_reports(reports).sequenced();
            for index in [0, 2, 3] {
                ingest.admit(&filter, frames[index].clone(), true);
            }
            ingest.last_materialized.insert(filter.clone(), 4);
            let logs = crate::outage::test_logs::CapturedLogs::default();
            let _installed = logs.install();
            Self {
                ingest,
                report,
                filter,
                clock,
                store,
                logs,
                _installed,
            }
        }

        /// The same archive with its cursor at `cursor`, over a GLOBAL state
        /// that can be read and committed the shard through frame `tip`.
        fn over_sealed(tip: u64, cursor: u64) -> Self {
            let mut reported = Self::new();
            let filter = reported.filter.clone();
            let frames = chain(&filter, tip);
            let output = &frames.last().unwrap().header.as_ref().unwrap().output;
            let sealed = quil_crypto::poseidon::hash_bytes_to_32(output).unwrap();
            let global = sealed_global(&filter, tip, sealed);
            let (report, reports) = tokio::sync::mpsc::channel(8);
            reported.report = report;
            reported.ingest = fixture_over(global, Some(reported.clock.clone()))
                .with_missing_frame_reports(reports)
                .sequenced()
                .rebuilding_at_once_from(&filter, cursor);
            reported
        }

        /// A report of `number` is counted as `outcome` alone, with the shard's
        /// latest stored frame `latest` and its cursor `cursor`.
        fn expect(&mut self, number: u64, outcome: &str, latest: &str, cursor: &str) {
            self.report.try_send((self.filter.clone(), number)).unwrap();
            self.ingest.take_missing_frame_reports();
            let shard = hex::encode(&self.filter);
            let example = format!("{outcome}:{shard}:{number}:{latest}:{cursor}");
            crate::missing_frames::tests::expect_only(&self.logs, outcome, 1, &example);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_owed_is_counted() {
        Reported::new().expect(2, "owed", "4", "4");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_of_a_body_owed_already_is_counted() {
        let mut reported = Reported::new();
        let filter = reported.filter.clone();
        assert!(reported
            .ingest
            .owe_body(&filter, 2, [7; 32], OwedOrigin::Successor));
        reported.expect(2, "already_owed", "4", "4");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_found_not_owed_is_counted() {
        let mut reported = Reported::new();
        let filter = reported.filter.clone();
        reported.ingest.note_not_owed(&filter, 2);
        reported.expect(2, "not_owed", "4", "4");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_of_a_frame_stored_meanwhile_is_counted() {
        Reported::new().expect(3, "stored_meanwhile", "4", "4");
    }

    /// Frame 5 is above the cursor and past what GLOBAL committed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_above_the_cursor_is_counted() {
        Reported::over_sealed(4, 4).expect(5, "above_cursor", "4", "4");
    }

    /// A cursor that is not cached is read for the example, and not cached:
    /// peers name the shards reported.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_without_a_stored_next_frame_is_counted() {
        let mut reported = Reported::new();
        reported.ingest.last_materialized.clear();
        reported.expect(5, "no_next_frame", "4", "0");
        assert!(
            reported.ingest.last_materialized.is_empty(),
            "a peer's report caches no cursor"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_past_the_owed_bound_is_counted() {
        let mut reported = Reported::new();
        for number in 0..MAX_OWED_BODIES as u64 {
            assert!(reported
                .ingest
                .owe_body(&[9; 32], number, [7; 32], OwedOrigin::Successor));
        }
        reported.expect(2, "owed_full", "4", "4");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_with_unreadable_records_is_counted() {
        let mut reported = Reported::new();
        reported.ingest.last_materialized.clear();
        reported.store.fail_commit_setup(true, false);
        reported.expect(2, "unreadable", "4", "unread");
    }

    /// Frame 2, which GLOBAL drained above the cursor, is asked for.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_of_a_committed_frame_above_the_cursor_is_counted() {
        Reported::over_sealed(8, 1).expect(2, "above_cursor_asked", "4", "1");
    }

    /// The frame at the committed tip, which the scan of committed tips asks
    /// for, is one GLOBAL committed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_of_the_committed_tip_asked_for_is_counted() {
        let mut reported = Reported::over_sealed(8, 1);
        let missing = MissingTip {
            tip: 8,
            served: 4,
            since: Instant::now(),
            asked: None,
            asks: 0,
            warned: None,
        };
        let filter = reported.filter.clone();
        reported.ingest.missing_tips.insert(filter, missing);
        reported.expect(8, "above_cursor_asked", "4", "1");
    }

    /// GLOBAL committed frame 2, but it is not looked up under a cursor of 0.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_above_a_cursor_of_zero_is_not_checked() {
        Reported::over_sealed(8, 0).expect(2, "not_checked", "4", "0");
    }

    /// Nor under a cursor not cached since a restart.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_above_a_cursor_not_cached_is_not_checked() {
        let mut reported = Reported::over_sealed(8, 1);
        reported.ingest.last_materialized.clear();
        reported.expect(2, "not_checked", "4", "0");
    }

    /// An archive without a GLOBAL cursor holds no GLOBAL state yet: no fault.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_before_the_first_global_frame_waits_for_global() {
        let mut reported = Reported::new();
        reported.store.capture_snapshots();
        reported.expect(5, "global_not_ready", "4", "4");
    }

    /// Nor is it one for a hole below the cursor, whose session is unknown.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_whose_session_is_not_known_yet_waits_for_global() {
        let _policy = install_handoff_policy();
        let mut reported = Reported::new();
        reported.store.capture_snapshots();
        reported.expect(2, "global_not_ready", "4", "4");
    }

    /// Nor while a GLOBAL state sync goes on after a restart.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_during_a_global_sync_waits_for_global() {
        let mut reported = Reported::over_sealed(8, 1);
        crate::test_support::begin_global_sync(&reported.ingest.hypergraph);
        reported.expect(2, "global_not_ready", "4", "1");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_commit_keeps_the_frame_for_a_timer_retry() {
        let (mut ingest, store) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 0);
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(1, verified_frame(&filter, 1));
        store.fail_commit_setup(true, false);
        ingest.retry_pending();
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 0);
        assert!(ingest.buffered[&filter].contains_key(&1));
        ingest.last_materialized.clear();
        assert!(
            ingest.materialized_height(&filter).is_err(),
            "a failed cursor read is not genesis"
        );
        store.fail_commit_setup(false, false);
        ingest.retry_pending();
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 1);
    }

    /// A cursor store that refuses reads warns once, not at each shard frame.
    #[test]
    fn unreadable_cursors_are_one_line() {
        use prost::Message as _;
        let (mut ingest, store) = fixture();
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        store.fail_commit_setup(true, false);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        for number in 1..=5 {
            ingest.ingest(&verified_frame(&filter, number).encode_to_vec());
        }
        let warned = logs.lines_with("materialized cursor unavailable");
        assert_eq!(warned.len(), 1, "UNBOUNDED-WARN cursor read: {warned:?}");
    }

    /// A certified frame of `filter` carrying `bundles` empty bundles.
    fn frame_with_bundles(filter: &[u8], number: u64, bundles: usize) -> AppShardFrame {
        let mut frame = verified_frame(filter, number);
        frame.requests = (0..bundles)
            .map(|index| quil_types::proto::global::MessageBundle {
                requests: Vec::new(),
                timestamp: (number * 100 + index as u64) as i64,
            })
            .collect();
        frame
    }

    type Seen = Arc<std::sync::Mutex<Vec<usize>>>;

    /// A verifier recording how many bundles each call got, and whether
    /// `ingest` (once set) was free while it ran.
    fn recording_verifier(
        seen: Seen,
        ingest: Arc<std::sync::OnceLock<Arc<std::sync::Mutex<ArchiveAppShardIngest>>>>,
        free: Arc<std::sync::Mutex<Vec<bool>>>,
        busy: bool,
    ) -> Arc<crate::archive_preverify::ProofVerifier> {
        Arc::new(
            move |pairs: &[(Vec<u8>, Vec<u8>)],
                  _: &quil_execution::manager::PreverifyPacing<'_>| {
                seen.lock().unwrap().push(pairs.len());
                if let Some(ingest) = ingest.get() {
                    free.lock().unwrap().push(ingest.try_lock().is_ok());
                }
                quil_execution::manager::PreverifyCounts {
                    operations: pairs.len(),
                    verified: if busy { 0 } else { pairs.len() },
                    busy: if busy { pairs.len() } else { 0 },
                    ..Default::default()
                }
            },
        )
    }

    /// A sequenced (archive) ingest verifies the proofs of a frame it admits
    /// in the background, before any GLOBAL frame sequences it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_admitted_frame_has_its_proofs_verified_in_the_background() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let seen: Seen = Default::default();
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced().with_proof_verifier(recording_verifier(
            seen.clone(),
            Default::default(),
            Default::default(),
            false,
        ));
        ingest.admit_verified(frame_with_bundles(&filter, 1, 2), true);
        // A frame without bundles has nothing to verify.
        ingest.admit_verified(frame_with_bundles(&filter, 2, 0), true);
        let deadline = Instant::now() + Duration::from_secs(10);
        while seen.lock().unwrap().is_empty() {
            assert!(
                Instant::now() < deadline,
                "the admitted frame was never verified"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(*seen.lock().unwrap(), vec![2]);
        let (pending, stats) = ingest.proof_prewarm().unwrap().stats();
        assert_eq!((pending, stats.queued), (0, 1));
        assert_eq!(
            ingest.materialized_height(&filter).unwrap(),
            0,
            "nothing materialized"
        );
    }

    /// The GLOBAL hook's pre-verification verifies every frame it is about to
    /// materialize while the ingest is free; within its frame bound, and the
    /// locked pass then materializes them all.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_global_pre_verification_runs_without_the_ingest_and_within_its_bound() {
        use crate::archive_preverify::{preverify_through_within, PrepassLimits};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let seen: Seen = Default::default();
        let free: Arc<std::sync::Mutex<Vec<bool>>> = Default::default();
        let cell: Arc<std::sync::OnceLock<Arc<std::sync::Mutex<ArchiveAppShardIngest>>>> =
            Default::default();
        let (ingest, _) = fixture();
        // Not sequenced: no background verification to race with.
        let mut ingest = ingest.with_proof_verifier(recording_verifier(
            seen.clone(),
            cell.clone(),
            free.clone(),
            false,
        ));
        ingest.sequenced = true;
        for number in 1..=3 {
            ingest.admit_verified(frame_with_bundles(&filter, number, 1), true);
        }
        let ingest = Arc::new(std::sync::Mutex::new(ingest));
        let _ = cell.set(ingest.clone());
        // The byte bound: room for one frame's bundles.
        let one = crate::archive_preverify::PlanBudget::bundle_bytes(
            &frame_with_bundles(&filter, 1, 1).requests,
        );
        let limits = PrepassLimits {
            max_bytes: one,
            ..Default::default()
        };
        let report = preverify_through_within(&ingest, 7, &[(filter.clone(), 3)], limits);
        assert!(report.truncated);
        assert_eq!((report.frames, report.counts.verified), (1, 1));
        // The frame bound.
        let limits = PrepassLimits {
            max_frames: 2,
            ..Default::default()
        };
        let report = preverify_through_within(&ingest, 7, &[(filter.clone(), 3)], limits);
        assert!(report.truncated);
        assert_eq!(
            (report.shards, report.frames, report.counts.verified),
            (1, 2, 2)
        );
        assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
        assert_eq!(
            *free.lock().unwrap(),
            vec![true, true],
            "verified while the ingest was free"
        );
        // The frame past the bound is left to the locked pass, which
        // materializes all three.
        assert!(ingest
            .lock()
            .unwrap()
            .materialize_through(&filter, 3)
            .unwrap());
        assert_eq!(
            ingest.lock().unwrap().materialized_height(&filter).unwrap(),
            3
        );
        // Nothing above the cursor is left to verify.
        let report = preverify_through_within(&ingest, 8, &[(filter.clone(), 3)], limits);
        assert_eq!(report.frames, 0);
    }

    /// The GLOBAL hook's pre-verification judges the frames it read together
    /// as frames anchored from the lowest of them on, never as one frame at
    /// that anchor: a refund due only at a later one is still verified ahead,
    /// not under the ingest lock.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_global_pre_verification_judges_its_frames_from_their_lowest_anchor() {
        use crate::archive_preverify::{preverify_through_within, PrepassLimits};
        use quil_execution::manager::{ExecutingFrame, PreverifyCounts, PreverifyPacing};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let judged: Arc<std::sync::Mutex<Vec<ExecutingFrame>>> = Default::default();
        let seen = judged.clone();
        let (ingest, _) = fixture();
        // Not sequenced: no background verification to race with.
        let mut ingest = ingest.with_proof_verifier(Arc::new(
            move |_: &[(Vec<u8>, Vec<u8>)], pacing: &PreverifyPacing<'_>| {
                seen.lock().unwrap().push(pacing.executing);
                PreverifyCounts::default()
            },
        ));
        ingest.sequenced = true;
        for (number, anchor) in [(1, 77), (2, 78)] {
            let mut frame = frame_with_bundles(&filter, number, 1);
            frame.header.as_mut().unwrap().global_frame_number = anchor;
            ingest.admit_verified(frame, true);
        }
        let ingest = Arc::new(std::sync::Mutex::new(ingest));
        let limits = PrepassLimits::default();
        let report = preverify_through_within(&ingest, 79, &[(filter, 2)], limits);
        assert_eq!(report.frames, 2, "setup: both frames are read");
        assert_eq!(
            *judged.lock().unwrap(),
            [ExecutingFrame::AppFrom(Some(77))],
            "LATER FRAME JUDGED AT THE LOWEST ANCHOR"
        );
    }

    /// Proofs that found no worker slot are retried for the busy window,
    /// then left to the locked pass.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_global_pre_verification_gives_up_on_busy_workers_after_its_window() {
        use crate::archive_preverify::{preverify_through_within, PrepassLimits};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let seen: Seen = Default::default();
        let (ingest, _) = fixture();
        let mut ingest = ingest.with_proof_verifier(recording_verifier(
            seen.clone(),
            Default::default(),
            Default::default(),
            true,
        ));
        ingest.sequenced = true;
        ingest.admit_verified(frame_with_bundles(&filter, 1, 1), true);
        let ingest = std::sync::Mutex::new(ingest);
        let limits = PrepassLimits {
            busy_window: Duration::from_millis(300),
            busy_pause: Duration::from_millis(50),
            ..Default::default()
        };
        let start = Instant::now();
        let report = preverify_through_within(&ingest, 7, &[(filter.clone(), 1)], limits);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(report.rounds > 1, "busy proofs are retried");
        assert_eq!(report.counts.busy, 1);
        assert!(ingest
            .lock()
            .unwrap()
            .materialize_through(&filter, 1)
            .unwrap());
    }

    /// A round that verified some of the proofs restarts the busy window, so
    /// a frame with more operations than slots, each longer than the window,
    /// has them all verified before the ingest is taken (2026-11-04: an
    /// archive verified two of four in 580 s, then held the ingest 658 s for
    /// the other two).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_global_pre_verification_keeps_retrying_while_rounds_verify() {
        use crate::archive_preverify::{preverify_through_within, PrepassLimits};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let rounds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let verifier: Arc<crate::archive_preverify::ProofVerifier> = Arc::new({
            let rounds = rounds.clone();
            move |pairs: &[(Vec<u8>, Vec<u8>)], _: &quil_execution::manager::PreverifyPacing<'_>| {
                // Two slots: each round verifies two, past the window, and
                // leaves the rest busy.
                let round = rounds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let left = pairs.len().saturating_sub(2 * round);
                std::thread::sleep(Duration::from_millis(400));
                quil_execution::manager::PreverifyCounts {
                    operations: pairs.len(),
                    cached: pairs.len() - left,
                    verified: left.min(2),
                    busy: left.saturating_sub(2),
                    ..Default::default()
                }
            }
        });
        let (ingest, _) = fixture();
        let mut ingest = ingest.with_proof_verifier(verifier);
        ingest.sequenced = true;
        ingest.admit_verified(frame_with_bundles(&filter, 1, 4), true);
        let ingest = std::sync::Mutex::new(ingest);
        let limits = PrepassLimits {
            busy_window: Duration::from_millis(300),
            busy_pause: Duration::from_millis(50),
            ..Default::default()
        };
        let report = preverify_through_within(&ingest, 7, &[(filter.clone(), 1)], limits);
        assert_eq!(
            (report.rounds, report.counts.verified, report.counts.busy),
            (2, 4, 0),
            "a round that verified two of four, past the busy window, left the \
             other two to the locked pass"
        );
    }

    /// While a shard frame materializes, this thread's probe names the
    /// shard, the frame and its size after the GLOBAL frame it is sequenced
    /// by, so the watchdog of a materializer that does not return can name
    /// the frame it is on (2026-10-27: every archive hung on GLOBAL frame
    /// 945,000 and its warning named only the message loop). The name goes
    /// once the frame is done.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_materializing_shard_frame_is_named_on_the_thread_probe() {
        use quil_types::thread_probe::{self as probe, ThreadProbe};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        for number in 1..=2 {
            ingest
                .buffered
                .entry(filter.clone())
                .or_default()
                .insert(number, verified_frame(&filter, number));
        }
        let thread_probe = ThreadProbe::new();
        let installed = probe::install(thread_probe.clone());
        // What the probe names whenever this thread logs.
        let named = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let logs = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_writer({
                    let (thread_probe, named) = (thread_probe.clone(), named.clone());
                    move || {
                        named.lock().unwrap().push(thread_probe.detail());
                        std::io::sink()
                    }
                })
                .finish(),
        );
        {
            let _global = probe::detail(format_args!("GLOBAL frame {}", 945_000));
            assert!(ingest
                .materialize_through_vouched(&filter, 2, &HashMap::new(), 945_000)
                .unwrap());
            assert_eq!(thread_probe.detail(), "GLOBAL frame 945000");
        }
        drop(logs);
        drop(installed);
        let shard = hex::encode(&filter);
        let named = named.lock().unwrap().clone();
        for number in 1..=2 {
            let expected = format!(
                "GLOBAL frame 945000: shard {shard} frame {number}, 0 bundles, 0 requests (none)"
            );
            assert!(named.contains(&expected), "{expected:?} not in {named:?}");
        }
        assert_eq!(thread_probe.detail(), "");
    }

    /// A thread that waits for the ingest another holds is marked as waiting
    /// for it, so a blocked ingest thread names the wait.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_contended_ingest_lock_wait_is_marked_on_the_thread_probe() {
        use quil_types::thread_probe::{self as probe, Section, ThreadProbe};
        let ingest = Arc::new(std::sync::Mutex::new(fixture().0));
        let held = ingest.lock().unwrap();
        let thread_probe = ThreadProbe::new();
        let waiter = std::thread::spawn({
            let (ingest, thread_probe) = (ingest.clone(), thread_probe.clone());
            move || {
                let _installed = probe::install(thread_probe);
                drop(lock_ingest(&ingest));
            }
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while thread_probe.snapshot().section.map(|mark| mark.section)
            != Some(Section::ArchiveIngestLockWait)
        {
            assert!(Instant::now() < deadline, "the wait was never marked");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(held);
        waiter.join().unwrap();
        assert_eq!(thread_probe.snapshot().section, None);
    }

    /// While a shard frame materializes, the probe names its requests by
    /// operation, and each bundle by its place and operations while it is
    /// priced and executed, so a frame that does not finish names what it
    /// executes (2026-10-27: the shard frame GLOBAL frame 945,000 hung on
    /// carried a coin delivery). A slow frame's line counts them too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_materializing_frame_names_its_operations_by_type() {
        use quil_execution::token_intrinsic::constants::{TYPE_COIN_DELIVERY, TYPE_LATTICE_SHIELD};
        use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};
        use quil_types::thread_probe::{self as probe, ThreadProbe};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (ingest, _) = fixture();
        let mut ingest = ingest.sequenced();
        ingest.slow_materialization = Duration::ZERO;
        let tagged = |prefix: u32, version: &[u8]| {
            let mut canonical_bytes = prefix.to_be_bytes().to_vec();
            canonical_bytes.extend_from_slice(version);
            MessageRequest {
                timestamp: 0,
                request: Some(Request::TokenOperation(
                    quil_types::proto::token::TokenOperation { canonical_bytes },
                )),
            }
        };
        // Not encodable: each bundle is skipped, and logged, while named.
        let unencodable = || MessageRequest {
            timestamp: 0,
            request: Some(Request::PresenceReport(vec![0xff])),
        };
        let mut frame = verified_frame(&filter, 1);
        frame.requests = vec![
            MessageBundle {
                requests: vec![
                    tagged(TYPE_LATTICE_SHIELD, b"QCT3SH\0\x03"),
                    tagged(TYPE_COIN_DELIVERY, b"QCT3DL\0\x01"),
                    unencodable(),
                ],
                timestamp: 1,
            },
            MessageBundle {
                requests: vec![unencodable()],
                timestamp: 2,
            },
        ];
        ingest
            .buffered
            .entry(filter.clone())
            .or_default()
            .insert(1, frame);
        let thread_probe = ThreadProbe::new();
        let installed = probe::install(thread_probe.clone());
        // What the probe names whenever this thread logs, and the lines.
        let named = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let written = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer({
                    let (thread_probe, named, written) =
                        (thread_probe.clone(), named.clone(), written.clone());
                    move || {
                        named.lock().unwrap().push(thread_probe.detail());
                        Capture(written.clone())
                    }
                })
                .finish(),
        );
        {
            let _global = probe::detail(format_args!("GLOBAL frame {}", 945_000));
            assert!(ingest
                .materialize_through_vouched(&filter, 1, &HashMap::new(), 945_000)
                .unwrap());
        }
        drop(logs);
        drop(installed);
        let shard = hex::encode(&filter);
        let named = named.lock().unwrap().clone();
        let on = format!(
            "GLOBAL frame 945000: shard {shard} frame 1, 2 bundles, 4 requests \
             (batch_shield 1, coin_delivery 1, other 2)"
        );
        for expected in [
            on.clone(),
            format!("{on}: bundle 1 of 2 (batch_shield 1, coin_delivery 1, other 1)"),
            format!("{on}: bundle 2 of 2 (other 1)"),
        ] {
            assert!(named.contains(&expected), "{expected:?} not in {named:?}");
        }
        let written = String::from_utf8(written.lock().unwrap().clone()).unwrap();
        let slow = written
            .lines()
            .find(|line| line.contains("archive shard frame materialization took"))
            .unwrap_or_else(|| panic!("no slow-frame line in {written}"));
        assert!(
            slow.contains("operations=batch_shield 1, coin_delivery 1, other 2"),
            "{slow}"
        );
        assert!(slow.contains("global_frame=945000"), "{slow}");
        assert_eq!(thread_probe.detail(), "");
    }

    /// Gossiped frames naming made-up shards, each anchored to a GLOBAL frame
    /// this archive has not stored, leave nothing behind before they are
    /// verified: no cursor, no parked frame, no anchor and no line per frame.
    #[tokio::test(flavor = "multi_thread")]
    async fn reproduces_unregistered_address_frames_growing_archive_ingest_maps() {
        const FRAMES: u64 = 1000;
        const BOUND: usize = 16;
        let (ingest, _) = fixture();
        let ingest = std::sync::Mutex::new(ingest);
        let verifier = ingest.lock().unwrap().verifier();
        let lines = logged(|| {
            for i in 0..FRAMES {
                let mut address = vec![0xa5; 1024];
                address[..8].copy_from_slice(&i.to_be_bytes());
                let mut frame = verified_frame(&address, 1 + i);
                frame.header.as_mut().unwrap().global_frame_number = u64::MAX - i;
                ingest_gossiped(&ingest, &verifier, &prost::Message::encode_to_vec(&frame));
            }
        });
        let ingest = ingest.lock().unwrap();
        let cursors = ingest.last_materialized.len();
        let parked: usize = ingest.awaiting_anchor.values().map(BTreeMap::len).sum();
        let anchors = ingest.anchors_noted.len();
        let wait_lines = lines.matches("wait for a GLOBAL frame").count();
        assert!(
            cursors <= BOUND && parked <= BOUND && anchors <= BOUND && wait_lines <= BOUND,
            "{FRAMES} unverified gossiped frames naming made-up 1 KiB shard addresses grew the \
             archive ingest without bound: {cursors} cursors, {parked} parked frames and \
             {anchors} anchors remembered, {wait_lines} wait lines and {} bytes logged",
            lines.len()
        );
    }

    /// An ingest over a RocksDB clock store (kept open by the returned
    /// database) whose prover registry holds allocations of `filters`, asking
    /// for missing frames on the returned receiver.
    fn tracking_fixture(
        filters: &[Vec<u8>],
    ) -> (
        ArchiveAppShardIngest,
        quil_store::RocksDb,
        Arc<crate::test_support::TestProverRegistry>,
        Requests,
    ) {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock: Arc<dyn quil_types::store::ClockStore> =
            Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let registry = Arc::new(crate::test_support::TestProverRegistry::new());
        registry.set_summaries(
            filters
                .iter()
                .map(|filter| quil_types::consensus::ProverShardSummary {
                    filter: filter.clone(),
                    status_counts: HashMap::new(),
                    total_size: 1,
                })
                .collect(),
        );
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        let ingest = fixture_with_registry(crdt, Some(clock), registry.clone())
            .with_gap_fetch(tx)
            .sequenced();
        (ingest, db, registry, rx)
    }

    fn frame_numbers(requests: &mut Requests) -> Vec<u64> {
        take_requests(requests)
            .into_iter()
            .map(|(_, number)| number)
            .collect()
    }

    fn parked_frames(ingest: &ArchiveAppShardIngest) -> usize {
        ingest.awaiting_anchor.values().map(BTreeMap::len).sum()
    }

    /// Frames of a shard outside the prover registry are ignored before the
    /// ingest is taken, and before the message loop queues them, and
    /// summarized; once the shard enters the registry, its frames are taken
    /// after the next read of it. A shard this archive holds frames of is
    /// taken whether or not the registry names it.
    #[tokio::test(flavor = "multi_thread")]
    async fn gossiped_frames_are_taken_only_for_tracked_shards() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (ingest, _db, registry, _requests) = tracking_fixture(&[]);
        let ingest = std::sync::Mutex::new(ingest);
        let verifier = ingest.lock().unwrap().verifier();
        let anchored = |number: u64| {
            let mut frame = verified_frame(&filter, number);
            frame.header.as_mut().unwrap().global_frame_number = 77;
            prost::Message::encode_to_vec(&frame)
        };
        assert!(
            verifier.may_queue(&anchored(1)),
            "queued before the registry is first read"
        );

        ingest_gossiped(&ingest, &verifier, &anchored(1));
        {
            let ingest = ingest.lock().unwrap();
            assert!(ingest.last_materialized.is_empty() && ingest.awaiting_anchor.is_empty());
        }
        assert!(!verifier.may_queue(&anchored(1)));
        assert!(!verifier.may_queue(b"not a frame"));
        let summary = logged(|| ingest.lock().unwrap().tracked.report_ignored());
        assert!(
            summary.contains("name no shard it tracks") && summary.contains("frames=3"),
            "{summary}"
        );
        assert!(
            logged(|| ingest.lock().unwrap().tracked.report_ignored()).is_empty(),
            "summarized once, while there is something to say"
        );

        registry.set_summaries(vec![quil_types::consensus::ProverShardSummary {
            filter: filter.clone(),
            status_counts: HashMap::new(),
            total_size: 1,
        }]);
        ingest_gossiped(&ingest, &verifier, &anchored(1));
        assert!(
            ingest.lock().unwrap().awaiting_anchor.is_empty(),
            "the registry is read at most every {TRACKED_SHARDS_REFRESH:?}"
        );
        verifier.tracked.known().read = Some(Instant::now() - TRACKED_SHARDS_REFRESH);
        ingest_gossiped(&ingest, &verifier, &anchored(1));
        assert_eq!(
            ingest.lock().unwrap().awaiting_anchor[&filter]
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![1],
            "taken once the shard is in the registry"
        );
        assert!(verifier.may_queue(&anchored(2)));

        let held = vec![0x42; 32];
        let mut frame = verified_frame(&held, 1);
        frame.header.as_mut().unwrap().global_frame_number = 77;
        let bytes = prost::Message::encode_to_vec(&frame);
        assert!(!verifier.may_queue(&bytes));
        ingest
            .lock()
            .unwrap()
            .admit_verified(verified_frame(&held, 2), true);
        assert!(
            verifier.may_queue(&bytes),
            "a shard this archive holds frames of"
        );
        ingest_gossiped(&ingest, &verifier, &bytes);
        assert!(ingest.lock().unwrap().awaiting_anchor.contains_key(&held));
    }

    /// Whether the message loop queues a gossiped frame is decided from its
    /// header's address alone, before the frame bound runs: a header of 2^20
    /// empty state roots, two bytes each, takes no heap for them there.
    #[tokio::test(flavor = "multi_thread")]
    async fn queueing_a_frame_reads_only_its_header_address() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (ingest, _db, _registry, _requests) = tracking_fixture(&[]);
        let verifier = ingest.verifier();
        let mut frame = verified_frame(&filter, 1);
        frame.header.as_mut().unwrap().state_roots = vec![Vec::new(); 1 << 20];
        let data = prost::Message::encode_to_vec(&frame);
        // One-time state is set up before the measurement.
        assert!(
            verifier.may_queue(&data),
            "ADDRESS-UNREAD: a frame is queued before the registry is first read"
        );
        let (queued, held) = crate::test_alloc::peak_by(|| verifier.may_queue(&data));
        assert!(queued);
        assert!(
            held < isize::try_from(data.len()).unwrap(),
            "HEADER-DECODED: deciding on a frame of {} bytes held {held} bytes",
            data.len()
        );
    }

    /// A gossiped frame of a tracked shard carrying 16,385 bundles and
    /// requests is not decoded, so it parks nothing; one of 16,384 parks.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_gossiped_frame_past_the_frame_bound_parks_nothing() {
        use quil_types::proto::global::{MessageBundle, MessageRequest};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (ingest, _db, _registry, _requests) = tracking_fixture(std::slice::from_ref(&filter));
        let ingest = std::sync::Mutex::new(ingest);
        let verifier = ingest.lock().unwrap().verifier();
        let carrying = |number: u64, items: usize| {
            let mut frame = verified_frame(&filter, number);
            frame.header.as_mut().unwrap().global_frame_number = 77;
            frame.requests = vec![
                MessageBundle {
                    requests: vec![MessageRequest::default(); items - 2],
                    timestamp: 5,
                },
                MessageBundle::default(),
            ];
            prost::Message::encode_to_vec(&frame)
        };
        ingest_gossiped(&ingest, &verifier, &carrying(1, 16_385));
        assert!(
            ingest.lock().unwrap().awaiting_anchor.is_empty(),
            "FRAME-BOUND: a frame of 16,385 bundles and requests was decoded and parked"
        );
        ingest_gossiped(&ingest, &verifier, &carrying(2, 16_384));
        let parked: Vec<u64> = ingest
            .lock()
            .unwrap()
            .awaiting_anchor
            .get(&filter)
            .map(|frames| frames.keys().copied().collect())
            .unwrap_or_default();
        assert_eq!(parked, vec![2], "a frame at the bound parks");
    }

    /// A gossiped frame of a tracked shard carrying more bundles and
    /// requests than a frame may is refused unread through either entry
    /// and parks nothing; one at the limit is read.
    #[tokio::test(flavor = "multi_thread")]
    async fn gossiped_frames_past_the_frame_bound_are_refused_unread() {
        use crate::frame_bound::{bundles_of, refused_here, MAX_APP_FRAME_ITEMS};
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (ingest, _db, _registry, _requests) = tracking_fixture(std::slice::from_ref(&filter));
        let ingest = std::sync::Mutex::new(ingest);
        let verifier = ingest.lock().unwrap().verifier();
        let carrying = |number: u64, items: usize| {
            let mut frame = verified_frame(&filter, number);
            frame.header.as_mut().unwrap().global_frame_number = 77;
            frame.requests = bundles_of(items);
            prost::Message::encode_to_vec(&frame)
        };
        let before = refused_here();
        ingest_gossiped(&ingest, &verifier, &carrying(1, MAX_APP_FRAME_ITEMS + 1));
        ingest
            .lock()
            .unwrap()
            .ingest(&carrying(2, MAX_APP_FRAME_ITEMS + 1));
        assert_eq!(
            refused_here(),
            before + 2,
            "FRAME-BOUND: a frame past the bound was decoded"
        );
        assert!(ingest.lock().unwrap().awaiting_anchor.is_empty());
        ingest_gossiped(&ingest, &verifier, &carrying(3, MAX_APP_FRAME_ITEMS));
        assert_eq!(refused_here(), before + 2, "a frame at the bound is read");
    }

    /// Forged frames of a tracked shard park at most
    /// [`MAX_AWAITING_ANCHOR_PER_SHARD`] frames, the shard's lowest, and log
    /// one line; a GLOBAL frame waiting for a parked frame anchored at or
    /// after it asks for the frame at once, and its fetched copy is admitted
    /// and materialized.
    #[tokio::test(flavor = "multi_thread")]
    async fn forged_anchors_of_a_tracked_shard_are_parked_within_the_shard_bound() {
        let filter = quil_execution::domains::QUIL_TOKEN.to_vec();
        let (ingest, _db, _registry, mut requests) = tracking_fixture(&[filter.clone()]);
        let ingest = std::sync::Mutex::new(ingest);
        let verifier = ingest.lock().unwrap().verifier();
        let lines = logged(|| {
            for i in 0..1000u64 {
                let mut frame = verified_frame(&filter, 1 + i);
                frame.header.as_mut().unwrap().global_frame_number = u64::MAX - i;
                ingest_gossiped(&ingest, &verifier, &prost::Message::encode_to_vec(&frame));
            }
        });
        let mut ingest = ingest.into_inner().unwrap();
        assert_eq!(parked_frames(&ingest), MAX_AWAITING_ANCHOR_PER_SHARD);
        assert_eq!(
            ingest.awaiting_anchor[&filter].keys().next_back(),
            Some(&(MAX_AWAITING_ANCHOR_PER_SHARD as u64)),
            "the lowest frames stay"
        );
        assert_eq!(ingest.anchors_noted.len(), MAX_AWAITING_ANCHOR_PER_SHARD);
        assert_eq!(
            lines.matches("wait for a GLOBAL frame").count(),
            1,
            "{lines}"
        );

        ingest.await_anchor(&filter, 1, 950);
        assert_eq!(
            ingest.awaiting_anchor[&filter][&1u64].0,
            u64::MAX,
            "the first copy's anchor stands"
        );

        assert!(!ingest
            .materialize_through_vouched(&filter, 3, &HashMap::new(), 1000)
            .unwrap());
        assert_eq!(
            frame_numbers(&mut requests),
            vec![1, 2, 3],
            "a GLOBAL frame sequences no copy anchored at or after it"
        );
        assert!(!ingest.awaiting_anchor[&filter].contains_key(&1u64));
        assert_eq!(
            ingest.anchors_noted.len(),
            MAX_AWAITING_ANCHOR_PER_SHARD - 3
        );

        for number in 1..=3 {
            ingest.admit_verified(verified_frame(&filter, number), true);
        }
        assert!(ingest
            .materialize_through_vouched(&filter, 3, &HashMap::new(), 1000)
            .unwrap());
        assert_eq!(ingest.materialized_height(&filter).unwrap(), 3);
    }

    /// At most [`MAX_AWAITING_ANCHOR`] frames park in all: past it a frame is
    /// not parked, and a GLOBAL frame waiting for it asks for it and
    /// materializes the copy fetched. A frame parked on an anchor never stored
    /// below the waiting GLOBAL frame is asked for once
    /// [`AWAIT_ANCHOR_TTL`] passed; the retry pass forgets the others then.
    #[tokio::test(flavor = "multi_thread")]
    async fn parked_frames_are_bounded_in_all_and_in_time() {
        let shards = MAX_AWAITING_ANCHOR / MAX_AWAITING_ANCHOR_PER_SHARD;
        let filters: Vec<Vec<u8>> = (0..=shards)
            .map(|shard| vec![shard as u8 + 1; 32])
            .collect();
        let (mut ingest, _db, _registry, mut requests) = tracking_fixture(&filters);
        for filter in &filters[..shards] {
            for number in 1..=MAX_AWAITING_ANCHOR_PER_SHARD as u64 {
                ingest.await_anchor(filter, number, 100);
            }
        }
        assert_eq!(parked_frames(&ingest), MAX_AWAITING_ANCHOR);
        let last = &filters[shards];
        ingest.await_anchor(last, 1, 900);
        assert!(!ingest.awaiting_anchor.contains_key(last), "past the bound");
        assert!(!ingest
            .materialize_through_vouched(last, 1, &HashMap::new(), 1000)
            .unwrap());
        assert_eq!(frame_numbers(&mut requests), vec![1]);
        ingest.admit_verified(verified_frame(last, 1), true);
        assert!(ingest
            .materialize_through_vouched(last, 1, &HashMap::new(), 1000)
            .unwrap());

        let first = &filters[0];
        assert!(!ingest
            .materialize_through_vouched(first, 3, &HashMap::new(), 1000)
            .unwrap());
        assert_eq!(
            frame_numbers(&mut requests),
            Vec::<u64>::new(),
            "anchored before the waiting GLOBAL frame, to a frame not stored yet"
        );
        for parked in ingest.awaiting_anchor.get_mut(first).unwrap().values_mut() {
            parked.1 = Instant::now() - AWAIT_ANCHOR_TTL;
        }
        assert!(!ingest
            .materialize_through_vouched(first, 3, &HashMap::new(), 1000)
            .unwrap());
        assert_eq!(frame_numbers(&mut requests), vec![1, 2, 3], "past its time");
        assert_eq!(
            ingest.awaiting_anchor[first].len(),
            MAX_AWAITING_ANCHOR_PER_SHARD - 3,
            "the rest wait for the retry pass"
        );
        ingest.expire_anchor_waits();
        assert!(!ingest.awaiting_anchor.contains_key(first));
        assert_eq!(
            parked_frames(&ingest),
            MAX_AWAITING_ANCHOR - MAX_AWAITING_ANCHOR_PER_SHARD
        );
        assert_eq!(
            ingest.anchors_noted.iter().copied().collect::<Vec<_>>(),
            vec![100]
        );
    }

    /// Fence offers remember the last [`FEE_FENCE_OFFERS_KEPT`] headers:
    /// one more forgets the oldest, which is offered again, and keeps the
    /// rest.
    #[test]
    fn fee_fence_offers_forget_only_the_oldest_past_their_bound() {
        let sent = Arc::new(std::sync::Mutex::new(0usize));
        let sink = sent.clone();
        let offers = FeeFenceOffers::new(Arc::new(move |_| *sink.lock().unwrap() += 1));
        let frame = |number: u64| AppShardFrame {
            header: Some(FrameHeader {
                address: vec![0x77; 32],
                frame_number: number,
                output: vec![number as u8; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        let kept = FEE_FENCE_OFFERS_KEPT as u64;
        for number in 1..=kept + 1 {
            assert!(offers.offer_once(&frame(number)), "first offer of {number}");
        }
        assert!(!offers.offered(&frame(1)), "EVICT: the oldest is forgotten");
        assert!(
            (2..=kept + 1).all(|number| offers.offered(&frame(number))),
            "EVICT: the rest are kept"
        );
        assert!(
            !offers.offer_once(&frame(2)),
            "a kept one is not offered again"
        );
        assert!(
            offers.offer_once(&frame(1)),
            "the forgotten one is offered again"
        );
        assert_eq!(*sent.lock().unwrap(), FEE_FENCE_OFFERS_KEPT + 2);
    }

    /// An archive weighs a fence offer by its committed GLOBAL state only
    /// where that state tells. A header claiming no generation, on a shard
    /// with no session here, or claiming a generation past the head held may
    /// be one GLOBAL has executed past this archive, and is offered; one of
    /// the head's generation above its executed tip is offered too. One
    /// claiming an earlier generation than the head's is not: GLOBAL
    /// refuses it as another session's.
    #[test]
    fn a_fence_offer_is_refused_only_where_committed_state_tells() {
        use quil_cw_consensus::_codec::Encode as _;
        use quil_cw_consensus::_consensus::{
            simplex::types::Proposal,
            types::{Epoch, Round, View},
        };
        let filter = vec![0x7a; 32];
        // The first session sealed at frame 3; its successor, generation
        // 2, is the head.
        let verifier = fixture_over(sealed_global(&filter, 3, [0x33; 32]), None).verifier();
        let header = |address: &[u8], generation: Option<u64>| FrameHeader {
            address: address.to_vec(),
            frame_number: 100,
            public_key_signature_bls48581: generation.map(|generation| {
                let certificate = Proposal::new(
                    Round::new(Epoch::new(generation), View::new(5)),
                    View::new(0),
                    quil_cw_consensus::_crypto::sha256::Digest([0; 32]),
                )
                .encode()
                .to_vec();
                quil_types::proto::keys::Bls48581AggregateSignature {
                    signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&certificate),
                    ..Default::default()
                }
            }),
            ..Default::default()
        };
        assert!(
            verifier.fee_fence_may_apply(&header(&[0x7b; 32], Some(1))),
            "UNKNOWN: refused an offer for a shard with no session here"
        );
        assert!(
            verifier.fee_fence_may_apply(&header(&filter, None)),
            "UNKNOWN: refused an offer claiming no generation"
        );
        assert!(
            verifier.fee_fence_may_apply(&header(&filter, Some(3))),
            "AHEAD: refused an offer claiming a generation past the head held"
        );
        assert!(
            verifier.fee_fence_may_apply(&header(&filter, Some(2))),
            "OPEN: refused an offer of the head's session above its executed tip"
        );
        assert!(
            !verifier.fee_fence_may_apply(&header(&filter, Some(1))),
            "LOWER: offered a fence of a session the head has succeeded"
        );
    }

    /// A shard's stored frames are searched for copies a fence discarded at
    /// its first GLOBAL frame in a process, then not again until
    /// [`REPLACED_SCAN_EVERY`] has passed, and at the first frame after.
    #[test]
    fn the_search_for_discarded_copies_runs_again_when_its_interval_ends() {
        let filter = vec![0x5c; 32];
        let (mut ingest, _) = fixture();
        ingest.last_materialized.insert(filter.clone(), 4);
        let none = HashMap::new();
        let start = Instant::now();
        ingest.owe_replaced_bodies_at(&filter, 4, &none, start);
        assert_eq!(ingest.replaced_scans, 1, "FIRST FRAME: not searched");
        let last_second = start + REPLACED_SCAN_EVERY - Duration::from_secs(1);
        ingest.owe_replaced_bodies_at(&filter, 4, &none, last_second);
        assert_eq!(
            ingest.replaced_scans, 1,
            "INTERVAL: searched again before it ended"
        );
        ingest.owe_replaced_bodies_at(&filter, 4, &none, start + REPLACED_SCAN_EVERY);
        assert_eq!(
            ingest.replaced_scans, 2,
            "INTERVAL END: not searched again once it ended"
        );
    }

    /// A search that runs while a discarded copy's body is owed skips that
    /// frame. Once the debt expires the shard is searched again at its next
    /// GLOBAL frame, so the frame is owed again then, not an interval later.
    /// Another debt expiring forces no search.
    #[test]
    fn an_expired_debt_for_a_discarded_copy_is_searched_for_at_the_next_frame() {
        let filter = vec![0x5d; 32];
        let (mut ingest, _) = fixture();
        ingest.last_materialized.insert(filter.clone(), 4);
        let none = HashMap::new();
        let expire = |ingest: &mut ArchiveAppShardIngest, number: u64| {
            ingest
                .owed_bodies
                .get_mut(&filter)
                .unwrap()
                .get_mut(&number)
                .unwrap()
                .asks = OWED_BODY_ASKS;
            ingest.request_owed_bodies();
            assert!(ingest.owed_bodies.is_empty(), "SETUP: the debt expired");
        };

        assert!(ingest.owe_body(&filter, 2, [2; 32], OwedOrigin::Executed));
        ingest.owe_replaced_bodies(&filter, 4, &none);
        assert_eq!(ingest.replaced_scans, 1, "SETUP: the first search");
        expire(&mut ingest, 2);
        ingest.owe_replaced_bodies(&filter, 4, &none);
        assert_eq!(
            ingest.replaced_scans, 1,
            "OTHER DEBT: a body owed for another reason expiring forced a search"
        );

        assert!(ingest.owe_body(&filter, 3, [3; 32], OwedOrigin::Replaced));
        expire(&mut ingest, 3);
        ingest.owe_replaced_bodies(&filter, 4, &none);
        assert_eq!(
            ingest.replaced_scans, 2,
            "EXPIRED DEBT: the shard is not searched again until an interval after the search that \
             skipped its frame"
        );
    }
}
