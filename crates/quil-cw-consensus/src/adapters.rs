//! Quilibrium adapters for commonware `simplex`.
//!
//! simplex's `Engine` is driven by three application traits — `Automaton`
//! (propose/verify a payload), `Relay` (broadcast the block bytes behind a
//! payload digest), and `Reporter` (observe notarization/finalization). This
//! module implements those three commonware traits over three **narrow,
//! Quilibrium-facing seam traits** so the engine-facing glue is fixed here and
//! the real state wiring (leader_provider / frame validation / materialize)
//! lives behind the seams (implemented in quil-engine):
//!
//! - [`GlobalProposer`] ← `Automaton`: build the next global frame on a parent
//! (propose) and validate a proposed frame (verify).
//! - [`FrameSink`] ← `Relay`: ship the `GlobalFrame` bytes to peers.
//! - [`FrameFinalizer`] ← `Reporter`: commit/materialize on finalize, write a
//! candidate on notarize, report equivocation.
//!
//! The consensus digest `D` is the frame identity (`Sha256` here; the real node
//! uses `Poseidon(output)[..32]` — a 32-byte hash either way). Block bytes
//! travel out-of-band via [`FrameSink`]; simplex only gossips digests + certs.
//! A shared [`BlockStore`] maps digest → frame bytes across the three adapters.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use commonware_actor::Feedback;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_runtime::{Clock, Spawner};
use commonware_utils::channel::oneshot;
use commonware_utils::sync::Mutex;

use crate::falcon_base::FalconPublicKey;
use crate::falcon_simplex::SimplexFalconScheme;

use commonware_consensus::simplex::types::{Activity, Context};
use commonware_consensus::simplex::Plan;
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Epochable as _, Relay, Reporter, Viewable as _,
};

/// Digest type consensus agrees on (the frame identity).
pub type Digest = Sha256Digest;
/// simplex activity for the Falcon scheme.
pub type FalconActivity = Activity<SimplexFalconScheme, Digest>;

/// The coordinates Simplex selected for this proposal. Application frame
/// numbers are independent of views: nullified rounds can leave gaps, and a
/// committee transition starts another epoch. A terminal handoff must bind
/// these exact coordinates, not infer the parent view from a local clock head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposalContext {
    pub epoch: u64,
    pub view: u64,
    pub parent_view: u64,
    pub parent: Digest,
    /// The view's leader as a prover address (Poseidon of its Falcon key);
    /// `None` for a context not made by Simplex.
    pub leader: Option<[u8; 32]>,
}

impl From<Context<Digest, FalconPublicKey>> for ProposalContext {
    fn from(context: Context<Digest, FalconPublicKey>) -> Self {
        Self {
            epoch: context.epoch().get(),
            view: context.view().get(),
            parent_view: context.parent.0.get(),
            parent: context.parent.1,
            leader: prover_address(&context.leader),
        }
    }
}

/// A committee member's prover address, `poseidon(public key)`, remembered:
/// every proposal and vote asks for its leader's.
fn prover_address(key: &FalconPublicKey) -> Option<[u8; 32]> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    static REMEMBERED: LazyLock<Mutex<HashMap<FalconPublicKey, [u8; 32]>>> =
        LazyLock::new(Default::default);
    if let Some(address) = REMEMBERED
        .lock()
        .ok()
        .and_then(|cache| cache.get(key).copied())
    {
        return Some(address);
    }
    let address = quil_crypto::poseidon::hash_bytes_to_32(key.as_ref()).ok()?;
    if let Ok(mut cache) = REMEMBERED.lock() {
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert(key.clone(), address);
    }
    Some(address)
}

/// Re-exported so seam implementors (quil-engine) needn't depend on commonware-p2p.
pub use commonware_p2p::Recipients;

/// Wrap a 32-byte frame identity (`Poseidon(output)[..32]`) as the consensus
/// digest. simplex treats the digest opaquely, so any 32-byte identity is valid.
pub fn digest_from_identity(identity: [u8; 32]) -> Digest {
    Sha256Digest(identity)
}

/// The 32 raw identity bytes behind a consensus digest.
pub fn digest_to_identity(digest: &Digest) -> [u8; 32] {
    digest.0
}

/// Shared digest → frame-bytes store. `Automaton::propose` seals the frame it
/// built; successful `verify` seals the exact peer bytes the application
/// accepted. Frames arriving from peers are candidates until application
/// validation succeeds. The first body that arrives under a digest stays its
/// candidate; a different body arriving later is kept beside it as an
/// alternate, one per sending member ([`BlockStore::put_from`]), never in its
/// place ([`BlockStore::put`]). Once sealed, no other body is kept for the digest,
/// so a re-proposed/unverified block at a finalized digest cannot overwrite
/// the finalized frame (the "preserve finalized app shard frames" fix).
///
/// The store is bounded by [`BlockStoreLimits`]. Each block carries a view:
/// the latest certificate's view when it arrived, raised when a notarization
/// or finalization names it. Once a view finalizes, blocks more than
/// `keep_views` below it are dropped: consensus no longer builds on or votes
/// for them, and the window leaves the slower readers of finalized bodies
/// (materialization, recovery) time to take them. A reader that takes them
/// later than that holds the window at the lowest view it still has to take
/// ([`BlockStore::hold_from`]). Past `keep_bytes` after a finalization,
/// the verified or certified blocks of views below both the finalized view
/// and the latest `protected_views` views leave the window early.
/// The candidates' bodies (of blocks no certificate names and this node
/// never verified) have caps of their own, those of the sender holding the
/// most going first, and so do the other bodies held beside a certified
/// block's first while none is verified, the oldest views' first. Over the byte
/// cap, the latter go first, then the blocks of views below the latest
/// `protected_views` views, candidates before vouched blocks and the oldest
/// views first, and only then the candidates' bodies of
/// later views: an application shard's finalized bodies older than the
/// protected views thus go before a new proposal, and a later reader of one
/// (recovery) reads it from storage or fetches it again. Over the block cap
/// alone, the candidates' bodies go first, then the blocks of the oldest views.
/// Never a verified or certified block of the protected views, nor a finalized
/// body a reader has still to take. Each member's candidate bodies of one view
/// are held to a quota as well. A body that arrives after a certificate named
/// it is stored as certified. Past three quarters of its byte cap the store
/// warns.
#[derive(Clone, Default)]
pub struct BlockStore {
    inner: Arc<Mutex<Blocks>>,
}

/// A [`BlockStore`] handle that does not keep the blocks alive: once the
/// host that owns the store stops, its bodies are freed.
#[derive(Clone)]
pub struct WeakBlockStore {
    inner: std::sync::Weak<Mutex<Blocks>>,
}

impl WeakBlockStore {
    pub fn upgrade(&self) -> Option<BlockStore> {
        self.inner.upgrade().map(|inner| BlockStore { inner })
    }
}

/// How often a vote looks for its proposal's body, and how many times.
const BODY_POLL: std::time::Duration = std::time::Duration::from_millis(100);
const BODY_POLLS: u32 = 60;
/// How long a vote waits for its proposal's body before it is refused.
pub const BODY_WAIT: std::time::Duration =
    std::time::Duration::from_millis(BODY_POLL.as_millis() as u64 * BODY_POLLS as u64);
/// Digests [`BlockStore::first_arrival`] remembers votes gave up on.
const MAX_UNDELIVERED: usize = 64;

/// How long a [`BlockStore`] keeps blocks, and how many it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockStoreLimits {
    /// Views below the latest finalized view whose blocks are kept.
    pub keep_views: u64,
    /// Bytes held at most after a finalization: past them, the verified or
    /// certified blocks of views below the finalized one, the protected ones
    /// and what a reader still has to take leave the window early. While
    /// finalization lags, the blocks above the finalized view stay past
    /// them, bounded by the byte cap alone; candidates stay under their own
    /// caps.
    pub keep_bytes: usize,
    /// Views below the latest certified view whose verified or certified
    /// blocks are never evicted over a cap.
    pub protected_views: u64,
    /// Blocks held at most, unless protected.
    pub max_blocks: usize,
    /// Bytes held at most, unless protected.
    pub max_bytes: usize,
    /// Candidates (blocks no certificate names and this node never
    /// verified) held at most.
    pub max_candidate_blocks: usize,
    /// Candidate bytes held at most. The bodies held beside a certified
    /// block's first one are held up to as many bytes again, apart from the
    /// candidates, so that neither crowds the other out.
    pub max_candidate_bytes: usize,
    /// Candidate bodies one committee member's deliveries keep at most per
    /// view (the latest certificate's when each arrived): past it, its own
    /// oldest of that view go. Over the candidate caps, the bodies of the
    /// member holding the most go first, so others' bodies, the leader's
    /// proposal among them, are not crowded out by one member's.
    pub max_sender_candidate_blocks: usize,
    /// Candidate bytes one committee member's deliveries keep at most per
    /// view, as [`Self::max_sender_candidate_blocks`].
    pub max_sender_candidate_bytes: usize,
}

impl Default for BlockStoreLimits {
    /// Sized for an application shard, whose finalizer may hold finalized
    /// bodies here until its engine materializes them. The candidate caps
    /// hold eight GLOBAL frames of the 16 MiB maximum, or 1024 smaller
    /// blocks; honest members deliver about one proposal per view, and a
    /// member's quota per view holds two of the largest frames. Its window
    /// is bounded by views alone.
    fn default() -> Self {
        Self {
            keep_views: 1024,
            keep_bytes: usize::MAX,
            protected_views: 32,
            max_blocks: 4096,
            max_bytes: 512 << 20,
            max_candidate_blocks: 1024,
            max_candidate_bytes: 128 << 20,
            max_sender_candidate_blocks: 256,
            max_sender_candidate_bytes: 32 << 20,
        }
    }
}

impl BlockStoreLimits {
    /// GLOBAL: its finalizer takes each finalized body when the finalization
    /// is reported, and notarized and finalized frames are also kept in the
    /// clock store, which readers of older frames check first, so a short
    /// window suffices. Its frames grew from about 4 MB to about 9 MB, and
    /// may reach 16 MiB: 128 views of 9 MB frames fill the byte cap. A
    /// finalization therefore keeps at most half the cap, 512 MiB, about 59
    /// frames of 9 MB, the finalized frames of views below the protected
    /// ones going first. Of 16 MiB frames the 33 protected views alone take
    /// 528 MiB; with the candidate budget full and a new proposal, 672 MiB
    /// stays below three quarters of the cap (768 MiB), where the store
    /// warns. With the alternates' budget full too the store passes that
    /// mark: peers delivering bodies can raise the warn, at most once a
    /// minute. So can finalization lagging: the certified frames above the
    /// finalized view stay until the byte cap, as their finalization reads
    /// them.
    pub fn global() -> Self {
        Self {
            keep_views: 128,
            keep_bytes: 512 << 20,
            max_bytes: 1 << 30,
            ..Self::default()
        }
    }
}

/// Reports the lowest view whose finalized bodies a reader of a
/// [`BlockStore`] still has to take, if any.
pub type BlockHold = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// Minimum interval between two eviction log lines of one store.
const EVICTION_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Bodies a [`BlockStore`] holds at most under one digest no body of was
/// verified, the first included. Attributed bodies are one per sending
/// member ([`BlockStore::put_from`]), so they number at most the committee
/// size; this ceiling bounds a digest's bodies at 64 × the largest body
/// (with the store's byte caps bounding them all) and the checks a
/// voter runs per proposal. A member then cannot crowd the leader's body
/// out unless 63 other members deliver bodies under its digest first.
pub const MAX_BODIES_PER_DIGEST: usize = 64;

/// Alternates under one digest from deliveries that name no sender
/// ([`BlockStore::put`]).
pub const MAX_UNATTRIBUTED_ALTERNATES: usize = 3;

#[derive(Clone)]
struct StoredBlock {
    /// The first body that arrived, or the one this node verified or built.
    bytes: Vec<u8>,
    /// Different bodies that arrived later under the same digest, in
    /// arrival order; none once a body is verified.
    alternates: Vec<Vec<u8>>,
    /// Where each held body came from: the first body's, then each
    /// alternate's, in that order.
    origins: Vec<Origin>,
    /// Alternates delivered without a sender.
    unattributed: usize,
    verified: bool,
    /// A notarization or finalization names this digest.
    certified: bool,
    /// The view consensus last placed this block at (see [`BlockStore`]).
    view: u64,
    /// Arrival order of the digest.
    seq: u64,
}

/// Where one held body came from.
#[derive(Clone)]
struct Origin {
    /// Names the body among every body the store held
    /// ([`BlockStore::unchecked_candidate`]).
    body: u64,
    /// The committee member whose delivery it is, if the delivery named one.
    sender: Option<Vec<u8>>,
    /// Other members that delivered the same bytes later, which are not held
    /// again: a member relaying the leader's body before the leader's own
    /// delivery arrives must not hide that the leader delivered it, nor
    /// drop it by filling its own quota ([`Blocks::remove_body`]).
    relays: Vec<Vec<u8>>,
    /// The latest certificate's view when the body arrived: the view its
    /// sender's quota counts it in.
    view: u64,
}

impl Origin {
    /// Whether `sender` delivered this body, first or as a relay.
    fn delivered_by(&self, sender: &[u8]) -> bool {
        self.sender.as_deref() == Some(sender) || self.relays.iter().any(|relay| relay == sender)
    }
}

/// The candidate bodies one sender's deliveries hold (the deliveries that
/// name no sender count as one sender).
#[derive(Default)]
struct SenderUse {
    count: usize,
    bytes: usize,
    /// By the view each body arrived in ([`Origin::view`]).
    views: std::collections::BTreeMap<u64, ViewUse>,
}

/// One sender's candidate bodies of one view.
#[derive(Default)]
struct ViewUse {
    count: usize,
    bytes: usize,
    /// By body number (arrival order): its digest and length.
    bodies: std::collections::BTreeMap<u64, (Digest, usize)>,
}

impl SenderUse {
    /// The number and digest of the sender's oldest body: the first to
    /// arrive of its lowest view.
    fn oldest(&self) -> Option<(u64, Digest)> {
        let (_, view) = self.views.first_key_value()?;
        let (body, (digest, _)) = view.bodies.first_key_value()?;
        Some((*body, *digest))
    }
}

impl StoredBlock {
    /// This node verified or built the block, or a certificate names it.
    fn vouched(&self) -> bool {
        self.verified || self.certified
    }

    /// Each body held with its origin: the first, then the alternates.
    fn bodies(&self) -> impl Iterator<Item = (&Vec<u8>, &Origin)> {
        std::iter::once(&self.bytes)
            .chain(self.alternates.iter())
            .zip(self.origins.iter())
    }

    /// The bytes held for this block, its alternates included.
    fn size(&self) -> usize {
        self.bytes.len() + self.alternate_bytes()
    }

    /// The bytes of the alternates held beside the first body.
    fn alternate_bytes(&self) -> usize {
        self.alternates.iter().map(Vec::len).sum::<usize>()
    }

    /// Bytes counted against the candidate caps: all of a candidate's.
    fn candidate_bytes(&self) -> usize {
        if self.vouched() {
            0
        } else {
            self.size()
        }
    }

    /// Bytes of the bodies held beside a certified block's first one while
    /// none of its bodies is verified (a verified block holds none). A
    /// certificate vouches for one body under its digest, not for the others
    /// members delivered under it, so these have a cap of their own.
    fn certified_alternate_bytes(&self) -> usize {
        if self.vouched() {
            self.alternate_bytes()
        } else {
            0
        }
    }
}

struct Blocks {
    map: HashMap<Digest, StoredBlock>,
    limits: BlockStoreLimits,
    /// Names the store in its log lines.
    scope: String,
    bytes: usize,
    candidates: usize,
    candidate_bytes: usize,
    /// [`StoredBlock::certified_alternate_bytes`] of every block.
    certified_alternate_bytes: usize,
    /// Every candidate's bodies, by the sender whose delivery each is.
    senders: HashMap<Option<Vec<u8>>, SenderUse>,
    /// The highest view a certificate named.
    certified_view: u64,
    /// The highest finalized view.
    finalized_view: u64,
    /// Digests certificates named, with the highest such view, so that a
    /// body arriving after its certificate is stored as certified. Pruned
    /// with the window, and at most `max_blocks` of them.
    certified_digests: HashMap<Digest, u64>,
    /// What [`BlockStore::hold_from`] reported at the latest finalization.
    held_view: Option<u64>,
    hold: Option<BlockHold>,
    next_seq: u64,
    /// Names the next body stored ([`Origin::body`]).
    next_body: u64,
    /// The latest digests a vote gave up on without a body, oldest first
    /// ([`BlockStore::first_arrival`]); at most [`MAX_UNDELIVERED`].
    undelivered: VecDeque<Digest>,
    evicted: Evicted,
    trimmed: Trimmed,
    pressure: Pressure,
}

/// Blocks evicted over a cap since the last eviction log line.
#[derive(Default)]
struct Evicted {
    candidates: u64,
    vouched: u64,
    bytes: u64,
    last_report: Option<std::time::Instant>,
}

/// What finalizations trimmed past `keep_bytes` since the last trim line.
#[derive(Default)]
struct Trimmed {
    pending: Option<WindowTrim>,
    last_report: Option<std::time::Instant>,
}

/// The store's bytes past three quarters of its byte cap ([`pressure_marks`]).
#[derive(Default)]
struct Pressure {
    /// When the bytes passed the high mark, until they are back at the low.
    since: Option<std::time::Instant>,
    /// The most bytes held since.
    peak: usize,
    /// Whether a line reported this stretch.
    reported: bool,
    last_report: Option<std::time::Instant>,
}

/// Past the first mark, three quarters of `max_bytes`, a store warns that it
/// nears its byte cap; it is back once at the second, five eighths of it.
fn pressure_marks(max_bytes: usize) -> (usize, usize) {
    (max_bytes - max_bytes / 4, max_bytes - max_bytes / 8 * 3)
}

/// A store's line about its bytes nearing its byte cap: past the high mark
/// at once, again at most once a [`EVICTION_REPORT_INTERVAL`], and back at
/// the low mark once a line reported it.
#[derive(Debug, PartialEq, Eq)]
enum PressureLine {
    /// Past the high mark for `lasted` (zero: it just passed it).
    Above {
        lasted: std::time::Duration,
        peak: usize,
    },
    /// Back at the low mark after `lasted` past the high one.
    Cleared {
        lasted: std::time::Duration,
        peak: usize,
    },
}

/// The lines one change of a store logs: what it evicted over a cap, what
/// finalizations trimmed past `keep_bytes`, and its bytes nearing the byte
/// cap.
struct CapReport {
    scope: String,
    candidates: u64,
    vouched: u64,
    bytes: u64,
    held_blocks: usize,
    held_bytes: usize,
    max_bytes: usize,
    candidate_bytes: usize,
    alternate_bytes: usize,
    keep_bytes: usize,
    since_previous: Option<std::time::Duration>,
    pressure: Option<PressureLine>,
    trim: Option<WindowTrim>,
    /// Since the trim line before `trim`'s, if one was logged.
    trim_since_previous: Option<std::time::Duration>,
}

/// What finalizations took out of the window past `keep_bytes` since the
/// last trim line: `finalizations` that trimmed took `blocks` of `bytes`;
/// the latest, when `finalized` finalized, took views below `floor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowTrim {
    finalizations: u64,
    blocks: u64,
    bytes: u64,
    floor: u64,
    finalized: u64,
}

impl CapReport {
    fn log(&self) {
        if self.candidates > 0 || self.vouched > 0 {
            self.log_evictions();
        }
        if let Some(trim) = self.trim {
            let window = match self.trim_since_previous {
                Some(elapsed) => format!("the last {}s", elapsed.as_secs()),
                None => "the store started".to_string(),
            };
            tracing::info!(
                scope = %self.scope,
                trimming_finalizations = trim.finalizations,
                trimmed_blocks = trim.blocks,
                trimmed_bytes = trim.bytes,
                floor_view = trim.floor,
                finalized_view = trim.finalized,
                held_blocks = self.held_blocks,
                held_bytes = self.held_bytes,
                keep_bytes = self.keep_bytes,
                "consensus block store trimmed verified or certified blocks of old views past \
                 its byte budget at finalizations since {window}: the latest, of \
                 finalized_view, took views below floor_view only; held_bytes above \
                 keep_bytes are newer blocks and candidates, held until they finalize, leave \
                 the window or the byte cap evicts them"
            );
        }
        match self.pressure {
            Some(PressureLine::Above { lasted, peak }) => tracing::warn!(
                scope = %self.scope,
                held_bytes = self.held_bytes,
                held_blocks = self.held_blocks,
                max_bytes = self.max_bytes,
                peak_bytes = peak,
                candidate_bytes = self.candidate_bytes,
                alternate_bytes = self.alternate_bytes,
                above_for_s = lasted.as_secs(),
                "consensus block store past three quarters of its byte cap: at the cap it \
                 evicts verified or certified blocks of old views; candidate_bytes and \
                 alternate_bytes are peer deliveries this node has not verified; report this \
                 line if it repeats"
            ),
            Some(PressureLine::Cleared { lasted, peak }) => tracing::info!(
                scope = %self.scope,
                held_bytes = self.held_bytes,
                max_bytes = self.max_bytes,
                peak_bytes = peak,
                above_for_s = lasted.as_secs(),
                "consensus block store back below five eighths of its byte cap"
            ),
            None => {}
        }
    }

    fn log_evictions(&self) {
        let window = match self.since_previous {
            Some(elapsed) => format!("the last {}s", elapsed.as_secs()),
            None => "the store started".to_string(),
        };
        if self.vouched > 0 {
            tracing::warn!(
                scope = %self.scope,
                candidates = self.candidates,
                vouched = self.vouched,
                bytes = self.bytes,
                held_blocks = self.held_blocks,
                held_bytes = self.held_bytes,
                "consensus block store over its limits since {window}: evicted verified or \
                 certified blocks of old views; a body still needed is read from storage or \
                 fetched again; report this line if it repeats"
            );
        } else {
            tracing::info!(
                scope = %self.scope,
                candidates = self.candidates,
                bytes = self.bytes,
                held_blocks = self.held_blocks,
                held_bytes = self.held_bytes,
                "consensus block store over its limits since {window}: evicted candidate blocks \
                 no certificate names (peer deliveries or proposals that did not notarize)"
            );
        }
    }
}

impl Default for Blocks {
    fn default() -> Self {
        Self::new(BlockStoreLimits::default(), "consensus".to_string())
    }
}

impl Blocks {
    fn new(limits: BlockStoreLimits, scope: String) -> Self {
        Self {
            map: HashMap::new(),
            limits,
            scope,
            bytes: 0,
            candidates: 0,
            candidate_bytes: 0,
            certified_alternate_bytes: 0,
            senders: HashMap::new(),
            certified_view: 0,
            finalized_view: 0,
            certified_digests: HashMap::new(),
            held_view: None,
            hold: None,
            next_seq: 0,
            next_body: 0,
            undelivered: VecDeque::new(),
            evicted: Evicted::default(),
            trimmed: Trimmed::default(),
            pressure: Pressure::default(),
        }
    }

    /// Store `bytes` under `digest`, replacing what is held there.
    fn insert(
        &mut self,
        digest: Digest,
        bytes: Vec<u8>,
        verified: bool,
        sender: Option<&[u8]>,
    ) -> Option<CapReport> {
        self.place(digest, bytes, verified, sender);
        self.enforce_caps()
    }

    /// [`Self::insert`] without enforcing the caps.
    fn place(&mut self, digest: Digest, bytes: Vec<u8>, verified: bool, sender: Option<&[u8]>) {
        let (view, seq, certified) = match self.take(&digest) {
            Some(old) => (old.view.max(self.certified_view), old.seq, old.certified),
            None => {
                self.next_seq += 1;
                match self.certified_digests.get(&digest) {
                    Some(view) => (self.certified_view.max(*view), self.next_seq, true),
                    None => (self.certified_view, self.next_seq, false),
                }
            }
        };
        let origin = self.origin(sender);
        self.add(
            digest,
            StoredBlock {
                bytes,
                alternates: Vec::new(),
                origins: vec![origin],
                unattributed: 0,
                verified,
                certified,
                view,
                seq,
            },
        );
    }

    /// Store a peer's `bytes` under `digest` as a candidate: the first body
    /// stays, and a different later one is kept as an alternate unless its
    /// `sender` already delivered a body held here, or, with no sender,
    /// [`MAX_UNATTRIBUTED_ALTERNATES`] such are held; never over
    /// [`MAX_BODIES_PER_DIGEST`]. A sender's copy of a body already held is
    /// recorded as its delivery of that body ([`Origin::relays`], at most
    /// [`MAX_BODIES_PER_DIGEST`] per digest), not held again. Nothing changes
    /// once a body under `digest` is verified.
    fn offer(
        &mut self,
        digest: Digest,
        bytes: Vec<u8>,
        sender: Option<&[u8]>,
    ) -> Option<CapReport> {
        if !self.map.contains_key(&digest) {
            self.place(digest, bytes, false, sender);
            self.hold_quota(sender);
            return self.enforce_caps();
        }
        let certified_view = self.certified_view;
        let held = self.map.get(&digest)?;
        if held.verified {
            return None;
        }
        let refused = match sender {
            Some(sender) => held
                .origins
                .iter()
                .any(|origin| origin.delivered_by(sender)),
            None => held.unattributed >= MAX_UNATTRIBUTED_ALTERNATES,
        };
        if refused {
            return None;
        }
        let same = held.bodies().position(|(held, _)| *held == bytes);
        let relays: usize = held.origins.iter().map(|origin| origin.relays.len()).sum();
        let alternates = held.alternates.len();
        if let Some(index) = same {
            if let Some(sender) = sender.filter(|_| relays < MAX_BODIES_PER_DIGEST) {
                let origin = &mut self.map.get_mut(&digest)?.origins[index];
                origin.relays.push(sender.to_vec());
            }
            return None;
        }
        if alternates + 1 >= MAX_BODIES_PER_DIGEST {
            return None;
        }
        let origin = self.origin(sender);
        let mut block = self.take(&digest)?;
        // A body kept beside a candidate's keeps it as recent as the latest
        // certificate, as replacing it did. A refused delivery changes
        // nothing, and only a certificate moves a vouched block's view: a
        // member that re-sent any body under each certified digest this node
        // did not verify otherwise kept them all from the window's prune and
        // from eviction.
        if !block.vouched() {
            block.view = block.view.max(certified_view);
        }
        block.alternates.push(bytes);
        block.origins.push(origin);
        if sender.is_none() {
            block.unattributed += 1;
        }
        self.add(digest, block);
        self.hold_quota(sender);
        self.enforce_caps()
    }

    /// Hold `sender`'s candidate bodies of the current view to its quota
    /// ([`BlockStoreLimits::max_sender_candidate_blocks`] and bytes), its own
    /// oldest of that view going first. Deliveries that name no sender are
    /// this node's own (recoveries, replays) and have none.
    fn hold_quota(&mut self, sender: Option<&[u8]>) {
        let Some(sender) = sender else {
            return;
        };
        let key = Some(sender.to_vec());
        let view = self.certified_view;
        loop {
            let Some(held) = self
                .senders
                .get(&key)
                .and_then(|user| user.views.get(&view))
            else {
                return;
            };
            if held.count <= self.limits.max_sender_candidate_blocks
                && held.bytes <= self.limits.max_sender_candidate_bytes
            {
                return;
            }
            let Some((body, (digest, _))) = held.bodies.first_key_value() else {
                return;
            };
            let (body, digest) = (*body, *digest);
            if !self.remove_body(&digest, body) {
                return;
            }
        }
    }

    /// The origin of a body `sender` delivered (`None`: no sender named),
    /// under a number no other body of this store had.
    fn origin(&mut self, sender: Option<&[u8]>) -> Origin {
        self.next_body += 1;
        Origin {
            body: self.next_body,
            sender: sender.map(<[u8]>::to_vec),
            relays: Vec::new(),
            view: self.certified_view,
        }
    }

    fn add(&mut self, digest: Digest, block: StoredBlock) {
        self.bytes += block.size();
        if !block.vouched() {
            self.candidates += 1;
            for (bytes, origin) in block.bodies() {
                self.charge(digest, origin, bytes.len());
            }
        }
        self.candidate_bytes += block.candidate_bytes();
        self.certified_alternate_bytes += block.certified_alternate_bytes();
        self.map.insert(digest, block);
    }

    fn take(&mut self, digest: &Digest) -> Option<StoredBlock> {
        let block = self.map.remove(digest)?;
        self.bytes -= block.size();
        if !block.vouched() {
            self.candidates -= 1;
            for (_, origin) in block.bodies() {
                self.discharge(origin);
            }
        }
        self.candidate_bytes -= block.candidate_bytes();
        self.certified_alternate_bytes -= block.certified_alternate_bytes();
        Some(block)
    }

    /// Count a candidate's body against its sender.
    fn charge(&mut self, digest: Digest, origin: &Origin, len: usize) {
        let user = self.senders.entry(origin.sender.clone()).or_default();
        user.count += 1;
        user.bytes += len;
        let view = user.views.entry(origin.view).or_default();
        view.count += 1;
        view.bytes += len;
        view.bodies.insert(origin.body, (digest, len));
    }

    /// Undo [`Self::charge`].
    fn discharge(&mut self, origin: &Origin) {
        let Some(user) = self.senders.get_mut(&origin.sender) else {
            return;
        };
        if let Some(view) = user.views.get_mut(&origin.view) {
            if let Some((_, len)) = view.bodies.remove(&origin.body) {
                view.count -= 1;
                view.bytes -= len;
                user.count -= 1;
                user.bytes -= len;
            }
            if view.bodies.is_empty() {
                user.views.remove(&origin.view);
            }
        }
        if user.views.is_empty() {
            self.senders.remove(&origin.sender);
        }
    }

    /// Drop the body numbered `body` from `digest`'s block: an alternate, or
    /// the first body, whose place the earliest alternate then takes (with
    /// none, the block goes). A body other members delivered too
    /// ([`Origin::relays`]) is not dropped but passes to the earliest of
    /// them, whose quota then counts it. False if no such body is held.
    fn remove_body(&mut self, digest: &Digest, body: u64) -> bool {
        let Some(mut block) = self.take(digest) else {
            return false;
        };
        let Some(index) = block.origins.iter().position(|origin| origin.body == body) else {
            self.add(*digest, block);
            return false;
        };
        // A member relaying the leader's body before the leader's own copy
        // arrived holds it under its own quota: filling that quota with
        // made-up candidates must not drop the leader's body.
        let origin = &mut block.origins[index];
        if !origin.relays.is_empty() {
            if index > 0 && origin.sender.is_none() {
                block.unattributed -= 1;
            }
            origin.sender = Some(origin.relays.remove(0));
            self.add(*digest, block);
            return true;
        }
        if index == 0 && block.alternates.is_empty() {
            self.add(*digest, block);
            self.evict(digest);
            return true;
        }
        let len = if index == 0 {
            let next = block.alternates.remove(0);
            std::mem::replace(&mut block.bytes, next).len()
        } else {
            block.alternates.remove(index - 1).len()
        };
        let origin = block.origins.remove(index);
        // The body that left the alternates: the one removed, or the one now
        // first.
        let left = if index == 0 {
            &block.origins[0]
        } else {
            &origin
        };
        if left.sender.is_none() {
            block.unattributed -= 1;
        }
        if block.vouched() {
            self.evicted.vouched += 1;
        } else {
            self.evicted.candidates += 1;
        }
        self.evicted.bytes += len as u64;
        self.add(*digest, block);
        true
    }

    /// The number and digest of the candidate body to evict first over a
    /// candidate cap or the store's caps: the oldest of the sender whose
    /// candidate bodies are the most `by_bytes` (else by count), ties going
    /// to the sender whose oldest body arrived first. One member's
    /// deliveries thus go before a body of any sender holding less, the
    /// leader's proposal among them.
    fn crowding_victim(&self, by_bytes: bool) -> Option<(u64, Digest)> {
        self.senders
            .values()
            .filter_map(|user| Some((user, user.oldest()?)))
            .max_by_key(|(user, (body, _))| {
                let (first, second) = if by_bytes {
                    (user.bytes, user.count)
                } else {
                    (user.count, user.bytes)
                };
                (first, second, std::cmp::Reverse(*body))
            })
            .map(|(_, oldest)| oldest)
    }

    /// Drop the alternates held beside `digest`'s first body.
    fn drop_alternates(&mut self, digest: &Digest) {
        let Some(mut block) = self.take(digest) else {
            return;
        };
        self.evicted.candidates += block.alternates.len() as u64;
        self.evicted.bytes += block.alternate_bytes() as u64;
        block.alternates.clear();
        block.origins.truncate(1);
        block.unattributed = 0;
        self.add(*digest, block);
    }

    fn note_certificate(&mut self, view: u64) {
        if self.certified_view == 0 && view > 0 {
            // Blocks restored before any certificate take the first view one
            // names, so the window does not drop them at the first
            // finalization.
            for block in self.map.values_mut() {
                block.view = block.view.max(view);
            }
        }
        self.certified_view = self.certified_view.max(view);
    }

    /// A certificate names `digest`; `view` is its view, when it is one of
    /// this store's. A candidate's alternates then count against the cap of
    /// those beside certified blocks.
    fn certify(&mut self, digest: &Digest, view: Option<u64>) -> Option<CapReport> {
        if let Some(view) = view {
            self.note_certificate(view);
        }
        let view = view.unwrap_or(self.certified_view);
        let known = self.certified_digests.entry(*digest).or_insert(view);
        *known = (*known).max(view);
        while self.certified_digests.len() > self.limits.max_blocks {
            let Some(oldest) = self
                .certified_digests
                .iter()
                .min_by_key(|(_, view)| **view)
                .map(|(digest, _)| *digest)
            else {
                break;
            };
            self.certified_digests.remove(&oldest);
        }
        let mut block = self.take(digest)?;
        block.certified = true;
        block.view = block.view.max(view);
        self.add(*digest, block);
        self.enforce_caps()
    }

    /// `view` finalized, and a reader still has to take the finalized bodies
    /// from `held` on.
    fn finalize(&mut self, view: u64, held: Option<u64>) -> Option<CapReport> {
        self.finalize_at(view, held, std::time::Instant::now())
    }

    /// [`Self::finalize`] at `now`.
    fn finalize_at(
        &mut self,
        view: u64,
        held: Option<u64>,
        now: std::time::Instant,
    ) -> Option<CapReport> {
        self.note_certificate(view);
        self.held_view = held;
        if view <= self.finalized_view {
            return None;
        }
        self.finalized_view = view;
        let anchor = held.map_or(view, |held| held.min(view));
        let below = anchor.saturating_sub(self.limits.keep_views);
        let stale: Vec<Digest> = self
            .map
            .iter()
            .filter(|(_, block)| block.view < below)
            .map(|(digest, _)| *digest)
            .collect();
        for digest in stale {
            self.take(&digest);
        }
        self.certified_digests
            .retain(|_, certified| *certified >= below);
        // Past `keep_bytes`, the verified or certified blocks of old views
        // leave the window early, so that frames larger than its views were
        // sized for do not fill the byte cap, the oldest views first. Only
        // views below the finalized one go: while finalization lags, a
        // certified block above it is one its finalization still has to
        // read, and only the byte cap bounds those. Candidates stay: a body
        // is stored at the certified view when it arrives, only a lower
        // bound of its block's view, so a member catching up holds peers'
        // bodies of later views at old ones until their certificates come.
        let floor = self.eviction_floor().min(anchor);
        let (mut blocks, mut bytes) = (0, 0);
        while self.bytes > self.limits.keep_bytes {
            let Some(victim) = self.eviction_victim(|block| block.vouched() && block.view < floor)
            else {
                break;
            };
            if let Some(block) = self.take(&victim) {
                blocks += 1;
                bytes += block.size() as u64;
            }
        }
        if blocks > 0 {
            let trim = self.trimmed.pending.get_or_insert(WindowTrim {
                finalizations: 0,
                blocks: 0,
                bytes: 0,
                floor,
                finalized: view,
            });
            trim.finalizations += 1;
            trim.blocks += blocks;
            trim.bytes += bytes;
            trim.floor = floor;
            trim.finalized = view;
        }
        self.cap_report(now)
    }

    /// Blocks of views below this one may go over a cap: below the
    /// protected views and below what a reader still has to take.
    fn eviction_floor(&self) -> u64 {
        let floor = self
            .certified_view
            .saturating_sub(self.limits.protected_views);
        self.held_view.map_or(floor, |held| floor.min(held))
    }

    fn enforce_caps(&mut self) -> Option<CapReport> {
        let limits = self.limits;
        // A member writes the header the digest hashes, so it can make up
        // any number of digests: evicted oldest first, a member's tiny made-up
        // candidates evicted the leader's proposal of the same view. The
        // bodies of the sender holding the most go first.
        while self.candidates > limits.max_candidate_blocks
            || self.candidate_bytes > limits.max_candidate_bytes
        {
            let by_bytes = self.candidates <= limits.max_candidate_blocks;
            let Some((body, victim)) = self.crowding_victim(by_bytes) else {
                break;
            };
            if !self.remove_body(&victim, body) {
                break;
            }
        }
        // A member could otherwise add one body of the largest size under
        // each certified digest this node did not verify, and no cap would
        // reach it. Counted with the candidates, these went last and filled
        // the budget, and each new proposal was then evicted on arrival. They
        // go oldest view first; the first body stays.
        while self.certified_alternate_bytes > limits.max_candidate_bytes {
            let Some(victim) = self.eviction_victim(|block| block.certified_alternate_bytes() > 0)
            else {
                break;
            };
            self.drop_alternates(&victim);
        }
        // Over the byte cap, they go before any block, so that they cannot
        // push a new proposal's body out either.
        while self.bytes > limits.max_bytes {
            let Some(victim) = self.eviction_victim(|block| block.certified_alternate_bytes() > 0)
            else {
                break;
            };
            self.drop_alternates(&victim);
        }
        // A reader still has to take the finalized bodies from the held view
        // on; those it took go as other blocks of old views do.
        let floor = self.eviction_floor();
        let old = |block: &StoredBlock| block.view < floor;
        while self.map.len() > limits.max_blocks || self.bytes > limits.max_bytes {
            let over_bytes = self.bytes > limits.max_bytes;
            // Over the byte cap, alone or with the block cap, the blocks of
            // views below the protected ones go first: GLOBAL's verified
            // frames of its window can fill the cap, and with the candidates
            // going first each new proposal's body was evicted on arrival,
            // before a voter read it.
            if over_bytes {
                if let Some(victim) = self.eviction_victim(old) {
                    self.evict(&victim);
                    continue;
                }
            }
            // Then candidates, the member holding the most first. Over the
            // block cap alone they go first, made-up digests costing a member
            // nothing, and the blocks of old views after them.
            let by_bytes = self.map.len() <= limits.max_blocks;
            if let Some((body, victim)) = self.crowding_victim(by_bytes) {
                if !self.remove_body(&victim, body) {
                    break;
                }
                continue;
            }
            if over_bytes {
                break;
            }
            let Some(victim) = self.eviction_victim(old) else {
                break;
            };
            self.evict(&victim);
        }
        self.cap_report(std::time::Instant::now())
    }

    /// The block to evict first among the `eligible`: candidates before
    /// vouched blocks, then the lowest view, then the earliest arrival.
    /// Candidate bodies go by [`Self::crowding_victim`] instead, body by
    /// body, but over the byte cap a candidate of a view below the protected
    /// ones goes here, as a block.
    fn eviction_victim(&self, eligible: impl Fn(&StoredBlock) -> bool) -> Option<Digest> {
        self.map
            .iter()
            .filter(|(_, block)| eligible(*block))
            .min_by_key(|(_, block)| (block.vouched(), block.view, block.seq))
            .map(|(digest, _)| *digest)
    }

    fn evict(&mut self, digest: &Digest) {
        if let Some(block) = self.take(digest) {
            if block.vouched() {
                self.evicted.vouched += 1;
            } else {
                self.evicted.candidates += 1;
            }
            self.evicted.bytes += block.size() as u64;
        }
    }

    /// Evictions, and the finalizations' trims of the window past
    /// `keep_bytes`, each at most once per [`EVICTION_REPORT_INTERVAL`], the
    /// first after a quiet interval at once; and the [`PressureLine`] due.
    fn cap_report(&mut self, now: std::time::Instant) -> Option<CapReport> {
        let pressure = self.pressure_line(now);
        let trim_since_previous = self
            .trimmed
            .last_report
            .map(|last| now.saturating_duration_since(last));
        let trim = if self.trimmed.pending.is_some()
            && trim_since_previous.is_none_or(|elapsed| elapsed >= EVICTION_REPORT_INTERVAL)
        {
            self.trimmed.last_report = Some(now);
            self.trimmed.pending.take()
        } else {
            None
        };
        let since_previous = self
            .evicted
            .last_report
            .map(|last| now.saturating_duration_since(last));
        let evictions = (self.evicted.candidates > 0 || self.evicted.vouched > 0)
            && since_previous.is_none_or(|elapsed| elapsed >= EVICTION_REPORT_INTERVAL);
        if !evictions && pressure.is_none() && trim.is_none() {
            return None;
        }
        let (candidates, vouched, bytes) = if evictions {
            self.evicted.last_report = Some(now);
            (
                std::mem::take(&mut self.evicted.candidates),
                std::mem::take(&mut self.evicted.vouched),
                std::mem::take(&mut self.evicted.bytes),
            )
        } else {
            (0, 0, 0)
        };
        Some(CapReport {
            scope: self.scope.clone(),
            candidates,
            vouched,
            bytes,
            held_blocks: self.map.len(),
            held_bytes: self.bytes,
            max_bytes: self.limits.max_bytes,
            candidate_bytes: self.candidate_bytes,
            alternate_bytes: self.certified_alternate_bytes,
            keep_bytes: self.limits.keep_bytes,
            since_previous,
            pressure,
            trim,
            trim_since_previous,
        })
    }

    /// The line due about the bytes nearing the byte cap: past the high mark
    /// ([`pressure_marks`]) at once and then at most once a
    /// [`EVICTION_REPORT_INTERVAL`] until they are back at the low mark,
    /// which is reported if a line reported the stretch.
    fn pressure_line(&mut self, now: std::time::Instant) -> Option<PressureLine> {
        let (high, low) = pressure_marks(self.limits.max_bytes);
        let bytes = self.bytes;
        let pressure = &mut self.pressure;
        let since = match pressure.since {
            Some(since) => since,
            None if bytes > high => {
                pressure.since = Some(now);
                pressure.peak = 0;
                pressure.reported = false;
                now
            }
            None => return None,
        };
        pressure.peak = pressure.peak.max(bytes);
        let lasted = now.saturating_duration_since(since);
        if bytes <= low {
            pressure.since = None;
            return pressure.reported.then_some(PressureLine::Cleared {
                lasted,
                peak: pressure.peak,
            });
        }
        if pressure
            .last_report
            .is_some_and(|last| now.saturating_duration_since(last) < EVICTION_REPORT_INTERVAL)
        {
            return None;
        }
        pressure.last_report = Some(now);
        pressure.reported = true;
        Some(PressureLine::Above {
            lasted,
            peak: pressure.peak,
        })
    }
}

impl BlockStore {
    pub fn downgrade(&self) -> WeakBlockStore {
        WeakBlockStore {
            inner: Arc::downgrade(&self.inner),
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// A store bounded by `limits`, named `scope` in its log lines.
    pub fn with_limits(limits: BlockStoreLimits, scope: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Blocks::new(limits, scope.into()))),
        }
    }

    /// The host this store serves, for its log lines.
    fn scope(&self) -> String {
        self.inner.lock().scope.clone()
    }

    /// Insert an unverified block candidate that names no sender (a local
    /// recovery, or ingress that does not attribute its blocks). The first
    /// body that arrives under `digest` stays its candidate: a digest names
    /// the frame header's output, which does not cover the body, so a later
    /// delivery that replaced it let any peer holding a proposal swap its body
    /// before the voters checked it, and they refused the honest proposal. A
    /// different later body is kept as an alternate (at most
    /// [`MAX_UNATTRIBUTED_ALTERNATES`] of these), which a voter checks only
    /// when the first one fails ([`BlockStore::candidates`]). Once one body
    /// passes application validation and is sealed, peer ingress cannot
    /// substitute or add bytes for that digest.
    pub fn put(&self, digest: Digest, bytes: Vec<u8>) {
        let report = self.inner.lock().offer(digest, bytes, None);
        if let Some(report) = report {
            report.log();
        }
    }

    /// [`Self::put`] for a block the committee member `sender` delivered:
    /// each member's first body under a digest is held, its later ones are
    /// not, so no one member can crowd another's body out
    /// ([`MAX_BODIES_PER_DIGEST`]).
    pub fn put_from(&self, digest: Digest, bytes: Vec<u8>, sender: &[u8]) {
        let report = self.inner.lock().offer(digest, bytes, Some(sender));
        if let Some(report) = report {
            report.log();
        }
    }

    /// A vote for `digest` ended without a body to check.
    fn note_undelivered(&self, digest: Digest) {
        let mut inner = self.inner.lock();
        if !inner.undelivered.contains(&digest) {
            if inner.undelivered.len() == MAX_UNDELIVERED {
                inner.undelivered.pop_front();
            }
            inner.undelivered.push_back(digest);
        }
    }

    /// Whether the body about to be stored under `digest` comes after a vote
    /// gave up on it; `None` when a body is held already. Reported once.
    pub fn first_arrival(&self, digest: &Digest) -> Option<bool> {
        let mut inner = self.inner.lock();
        if inner.map.contains_key(digest) {
            return None;
        }
        let gave_up = inner.undelivered.iter().position(|missed| missed == digest);
        if let Some(index) = gave_up {
            inner.undelivered.remove(index);
        }
        Some(gave_up.is_some())
    }

    /// Every body held under `digest`: the first that arrived (or the one
    /// sealed), then the alternates in arrival order.
    pub fn candidates(&self, digest: &Digest) -> Vec<Vec<u8>> {
        self.candidates_bounded(digest, usize::MAX)
    }

    /// [`Self::candidates`] of at most `max_bytes` each, refusing oversized
    /// recovery input before copying peer-controlled bytes.
    pub fn candidates_bounded(&self, digest: &Digest, max_bytes: usize) -> Vec<Vec<u8>> {
        let inner = self.inner.lock();
        let Some(stored) = inner.map.get(digest) else {
            return Vec::new();
        };
        std::iter::once(&stored.bytes)
            .chain(stored.alternates.iter())
            .filter(|bytes| bytes.len() <= max_bytes)
            .cloned()
            .collect()
    }

    /// A body held under `digest` whose number is not in `checked`, with its
    /// number and whether `leader` delivered it: the one `leader` delivered
    /// ([`Self::put_from`]), else the first in arrival order (the sealed
    /// body, once one is). A voter takes them one at a time, so a body
    /// arriving while it checks another is not missed.
    pub fn unchecked_candidate(
        &self,
        digest: &Digest,
        leader: &[u8],
        checked: &[u64],
    ) -> Option<(u64, Vec<u8>, bool)> {
        let inner = self.inner.lock();
        let stored = inner.map.get(digest)?;
        let bodies = std::iter::once(&stored.bytes)
            .chain(stored.alternates.iter())
            .zip(stored.origins.iter())
            .filter(|(_, origin)| !checked.contains(&origin.body));
        let from_leader = |origin: &Origin| origin.delivered_by(leader);
        let (bytes, origin) = bodies
            .clone()
            .find(|&(_, origin)| from_leader(origin))
            .or_else(|| bodies.clone().next())?;
        Some((origin.body, bytes.clone(), from_leader(origin)))
    }
    pub fn get(&self, digest: &Digest) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .map
            .get(digest)
            .map(|stored| stored.bytes.clone())
    }

    /// Whether `sender` delivered a body under `digest` whose number is not
    /// in `checked` ([`Self::unchecked_candidate`]), without copying it.
    pub fn holds_unchecked_from(&self, digest: &Digest, sender: &[u8], checked: &[u64]) -> bool {
        self.inner.lock().map.get(digest).is_some_and(|stored| {
            stored
                .origins
                .iter()
                .any(|origin| origin.delivered_by(sender) && !checked.contains(&origin.body))
        })
    }

    /// Refuse oversized recovery input before copying peer-controlled bytes.
    pub fn get_bounded(&self, digest: &Digest, max_bytes: usize) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .map
            .get(digest)
            .filter(|stored| stored.bytes.len() <= max_bytes)
            .map(|stored| stored.bytes.clone())
    }

    /// Seal the exact bytes that passed application validation (or were built
    /// locally). Idempotent: once a digest is sealed, a later `seal`/`put`
    /// cannot substitute different bytes for it.
    pub fn seal(&self, digest: Digest, bytes: Vec<u8>) {
        let report = {
            let mut inner = self.inner.lock();
            let sealed = inner.map.get(&digest).is_some_and(|stored| stored.verified);
            if sealed {
                None
            } else {
                inner.insert(digest, bytes, true, None)
            }
        };
        if let Some(report) = report {
            report.log();
        }
    }

    /// Return the current bytes together with whether this node's application
    /// validator accepted and sealed this exact value. A replica can learn a
    /// finalization certificate before locally verifying its block, so the
    /// reporter must preserve that distinction for the finalizer.
    pub fn get_with_verification(&self, digest: &Digest) -> Option<(Vec<u8>, bool)> {
        self.inner
            .lock()
            .map
            .get(digest)
            .map(|stored| (stored.bytes.clone(), stored.verified))
    }

    /// A certificate of `view` names `digest`: its block, if held, is one
    /// consensus or its finalizer may still need, at least until `view`
    /// leaves the window.
    pub fn certified(&self, digest: &Digest, view: u64) {
        let report = self.inner.lock().certify(digest, Some(view));
        if let Some(report) = report {
            report.log();
        }
    }

    /// A finalization this node recorded earlier names `digest`, at a view
    /// that may belong to another consensus instance: keep its block as a
    /// certified one without moving this store's views.
    pub fn recorded_final(&self, digest: &Digest) {
        let report = self.inner.lock().certify(digest, None);
        if let Some(report) = report {
            report.log();
        }
    }

    /// A certificate of `view` that names no block (a nullification).
    pub fn observe_certificate(&self, view: u64) {
        self.inner.lock().note_certificate(view);
    }

    /// `view` finalized: drop the blocks more than `keep_views` below it, or
    /// below the view the hold reports if that is lower. Past `keep_bytes`
    /// ([`BlockStoreLimits::keep_bytes`]), the verified or certified blocks
    /// of views below `view`, the protected views and the held view go too,
    /// the oldest views first; one line per interval sums such trims.
    /// Candidates and the blocks of `view` and above stay.
    pub fn finalized(&self, view: u64) {
        // Asked outside the store's lock: the reader takes its own lock, and
        // holds it while it reads the store.
        let hold = self.inner.lock().hold.clone();
        let held = hold.and_then(|hold| hold());
        let report = self.inner.lock().finalize(view, held);
        if let Some(report) = report {
            report.log();
        }
    }

    /// Let a reader that takes finalized bodies later than their
    /// finalization (the application finalizer delivers them in order) hold
    /// the window: `hold` reports the lowest view it still has to take. Asked
    /// at each finalization, outside the store's lock.
    pub fn hold_from(&self, hold: BlockHold) {
        self.inner.lock().hold = Some(hold);
    }

    /// The blocks and bytes held.
    pub fn usage(&self) -> (usize, usize) {
        let inner = self.inner.lock();
        (inner.map.len(), inner.bytes)
    }
}

// ---------------------------------------------------------------------------
// Seam traits (Quilibrium-facing; impl'd in quil-engine against real state).
// ---------------------------------------------------------------------------

/// Longest a pacing leader holds its turn before giving the view up.
const PROPOSE_PATIENCE: std::time::Duration = std::time::Duration::from_secs(20);

/// Longest a voter keeps asking to check a proposal it could not check yet.
pub const VERIFY_PATIENCE: std::time::Duration = std::time::Duration::from_secs(20);

/// How often a turn or vote waiting for an execution on this node asks
/// whether it would only wait again ([`GlobalProposer::still_deferred`]).
pub const BUSY_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// Proposer calls (builds and checks) one host runs at once, each on a thread
/// of its own. The others wait for a slot without holding a thread.
const CALL_SLOTS: usize = 2;

/// From here on a call, or a wait for a slot, is long against its view, and a
/// view lost to it was lost to this node's own slowness. A tenth of the 10 s
/// app frames aim for, and five times the longest check measured on mainnet
/// (193 ms in 7735 windows; the builds that held a slot longest took up to
/// 4.6 s). A view that ended sooner after this node asked was nearly over.
pub const LONG_CALL: std::time::Duration = std::time::Duration::from_secs(1);

/// The ledger's reason for a turn or vote whose view ended [`LONG_CALL`] or
/// more after it asked for a call slot, without one.
pub const NO_CALL_SLOT: &str = "view ended waiting for a call slot";

/// The ledger's reason for a turn or vote whose view ended while its call ran,
/// [`LONG_CALL`] or more after the call was asked for.
pub const CALL_OUTLASTED_VIEW: &str = "view ended while the call ran";

/// As [`NO_CALL_SLOT`], but sooner after it asked: the wait is not what lost
/// the view.
pub const BRIEF_SLOT_WAIT: &str = "view ended under 1 s into the wait for a call slot";

/// As [`CALL_OUTLASTED_VIEW`], but sooner after it was asked for.
pub const BRIEF_CALL: &str = "view ended under 1 s after its call was asked for";

/// The ledger's reason for a turn or vote whose view was over when this node
/// came to it: it asked for no slot.
pub const REACHED_TOO_LATE: &str = "view had ended before this node reached it";

/// Whether `reason` says only that the view was over, or nearly, when this
/// node asked for a call: what the turn or vote waited for before that, if
/// anything, is what lost the view.
fn ended_soon(reason: &str) -> bool {
    matches!(reason, REACHED_TOO_LATE | BRIEF_SLOT_WAIT | BRIEF_CALL)
}

/// The ledger's reason for a vote whose view ended while it waited for the
/// proposal's block, or under [`LONG_CALL`] into the check after that wait.
pub const BLOCK_AFTER_VIEW: &str = "view ended before its block arrived or was checked";

/// The ledger's reason for a turn or vote whose view ended before it was tried
/// again, or under [`LONG_CALL`] into that try, where the earlier try noted
/// none.
const ENDED_BETWEEN_TRIES: &str = "view ended before the next try was answered";

/// The ledger's reason for a turn or vote whose call panicked or was refused
/// by a stopping host.
const CALL_FAILED: &str = "the call ended without an answer";

/// Why a proposer could not decide yet, and when to ask it again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deferral {
    /// How long until asking again can succeed.
    pub delay: std::time::Duration,
    /// Wait as long as the view lasts: the wait does not count toward the
    /// turn's or the vote's patience. Set while this node executes, which
    /// ends by itself and says nothing about the proposal.
    pub until_view_end: bool,
    /// What the wait is for, for the log line of a view's first such wait.
    pub why: Option<String>,
}

impl Deferral {
    /// Wait, as long as the view lasts, for an execution on this node to end.
    pub fn busy(why: impl Into<String>) -> Self {
        Self {
            delay: BUSY_POLL,
            until_view_end: true,
            why: Some(why.into()),
        }
    }
}

/// A wait within the turn's or the vote's patience.
impl From<std::time::Duration> for Deferral {
    fn from(delay: std::time::Duration) -> Self {
        Self {
            delay,
            until_view_end: false,
            why: None,
        }
    }
}

/// Builds and validates frames: the `Automaton` behind consensus.
///
/// simplex calls `propose` ONLY on the round leader, so no leadership check is
/// needed here. The adapter runs [`Self::propose_or_defer`] and
/// [`Self::verify_or_defer`] on threads of their own, a bounded number at once
/// per host, so they may block (a VDF prove, a private execution) without
/// holding up the host's own tasks. Every other method it calls runs on the
/// host's runtime and must return at once.
pub trait GlobalProposer: Send + Sync + 'static {
    /// Build the next frame on parent `parent_digest` for consensus `view`.
    /// Returns `(frame_identity_digest, canonical_frame_bytes)`, or `None` if
    /// this node cannot build (e.g. it lacks the parent) — simplex then times
    /// out and nullifies the view (mirrors the existing leader-can't-build SKIP).
    fn propose(&self, view: u64, parent_digest: Digest) -> Option<(Digest, Vec<u8>)>;

    /// Validate a proposed frame `digest` for `view` and the consensus-selected
    /// `parent_digest`. The frame's own parent must match this digest; a valid
    /// self-contained frame is not enough to authorize another ancestry.
    /// `bytes` is the frame body
    /// if already delivered (via `FrameSink`), else `None` (not yet arrived →
    /// return `false` so the view nullifies rather than votes blind).
    fn verify(
        &self,
        view: u64,
        parent_digest: Digest,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> bool;

    /// After `propose` declined: how long until asking again for the same view
    /// can succeed, or `None` to give the view up. A leader that is only pacing
    /// itself must hold its turn; dropping it nullifies the view at network
    /// speed and the committee burns hundreds of views per frame.
    fn propose_retry(&self) -> Option<std::time::Duration> {
        None
    }

    /// After `propose` declined and [`Self::propose_retry`] asks again:
    /// whether the turn lacks the selected parent itself. A session's
    /// proposer asks the one it wraps, to hold the turn for the parent once
    /// and not once in each of the two.
    fn lacks_parent(&self) -> bool {
        false
    }

    /// How long this node paces itself before it produces the proposal for
    /// `context`. The adapter waits it out before each call of
    /// [`Self::propose_with_context`], so nothing the proposal holds (an
    /// execution lease, a runtime thread) is held through the wait. `None`
    /// once the wait is over, or while it cannot be told yet: the adapter
    /// asks again before the next attempt.
    fn proposal_pacing(&self, _context: ProposalContext) -> Option<std::time::Duration> {
        None
    }

    /// Build with all consensus coordinates. Ordinary frame implementations
    /// can use the default; session-aware handoff implementations must override
    /// it to validate the epoch and selected parent view before producing bytes.
    fn propose_with_context(&self, context: ProposalContext) -> Option<(Digest, Vec<u8>)> {
        self.propose(context.view, context.parent)
    }

    /// [`Self::propose_with_context`], or `Err` when this node could not build
    /// yet for a reason of its own that clears. The adapter asks again after
    /// the deferral's delay while the view lasts, within the turn's patience
    /// unless [`Deferral::until_view_end`].
    fn propose_or_defer(
        &self,
        context: ProposalContext,
    ) -> Result<Option<(Digest, Vec<u8>)>, Deferral> {
        Ok(self.propose_with_context(context))
    }

    /// After a [`Deferral::until_view_end`]: whether asking again for
    /// `context` would only be deferred again. Asked on the host's runtime
    /// every [`BUSY_POLL`], so it must not wait or read a store. Wrapping
    /// proposers forward it.
    fn still_deferred(&self, _context: ProposalContext) -> bool {
        false
    }

    /// Validate with the same complete context as proposal production.
    fn verify_with_context(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> bool {
        self.verify(context.view, context.parent, digest, bytes)
    }

    /// How long to wait before checking the proposal `bytes`, when something
    /// it needs is on its way to this node (its GLOBAL anchor, just ahead of
    /// this node's latest); `None` checks it now. Wrapping proposers forward
    /// it to the one that knows.
    fn verify_delay(
        &self,
        _context: ProposalContext,
        _bytes: &[u8],
    ) -> Option<std::time::Duration> {
        None
    }

    /// [`Self::verify_with_context`], or `Err` when this node could not check
    /// the proposal yet for a reason of its own that clears (its execution was
    /// busy, see also [`Self::verify_delay`]). The adapter asks again after the
    /// deferral's delay while the view lasts, within [`VERIFY_PATIENCE`] unless
    /// [`Deferral::until_view_end`]. No attempt accepts without a complete
    /// check of its own, so deferring never accepts more; one that defers
    /// again may ask only what it waits for.
    fn verify_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> Result<bool, Deferral> {
        if let Some(delay) = bytes
            .as_deref()
            .and_then(|bytes| self.verify_delay(context, bytes))
        {
            return Err(delay.into());
        }
        Ok(self.verify_with_context(context, digest, bytes))
    }

    /// The adapter declined `context`'s proposal because it was still
    /// deferred, `waited` in all, when [`VERIFY_PATIENCE`] ran out. Called
    /// once per check, so a proposer can report why without a line per
    /// deferral.
    fn verify_patience_ran_out(&self, _context: ProposalContext, _waited: std::time::Duration) {}
}

/// Ships frame bytes to peers — the `Relay` behind consensus. In the node this
/// wraps the `:8340` fan-out (`publish_frame`).
pub trait FrameSink: Send + Sync + 'static {
    /// Broadcast the frame `bytes` (identified by `digest`) to `recipients`
    /// (`All` on initial propose; a subset when forwarding to lagging peers).
    fn broadcast(&self, digest: Digest, bytes: Vec<u8>, recipients: Recipients<FalconPublicKey>);

    /// Broadcast this node's own proposal of `view` to every peer.
    fn propose(&self, _view: u64, digest: Digest, bytes: Vec<u8>) {
        self.broadcast(digest, bytes, Recipients::All);
    }
}

/// Observes consensus outcomes — the `Reporter` behind consensus. In the node
/// this drives the finalized-frame commit/materialize + candidate write.
pub trait FrameFinalizer: Send + Sync + 'static {
    /// A frame was NOTARIZED (2-phase candidate). Write it as a candidate so a
    /// later `propose` can build on this uncommitted tip.
    fn on_notarized(&self, view: u64, digest: Digest, bytes: Option<Vec<u8>>);
    /// A member's vote to notarize `view`'s proposal arrived, or with `quorum`
    /// its notarization or finalization certificate. Called for each, before
    /// the certificate's body is checked, so it must return at once. After a
    /// restart the journal's votes and certificates are reported again.
    fn on_votes(&self, _view: u64, _quorum: bool) {}
    /// A frame was FINALIZED (committed). Materialize + persist + rewards/lifecycle.
    /// `cert` is the serialized simplex finalization certificate (proposal +
    /// Falcon quorum cert) — carried so the finalizer can attach it to a coverage
    /// bundle for off-chain / global-level verification (reward
    /// attribution). `None` if the reporter couldn't recover it.
    /// `locally_verified` is true only when the reported bytes are the immutable
    /// value this node's application verifier accepted (or built locally) — a
    /// replica can learn a finalization certificate before locally verifying its
    /// block, and the finalizer must preserve that distinction.
    fn on_finalized(
        &self,
        view: u64,
        digest: Digest,
        bytes: Option<Vec<u8>>,
        cert: Option<Vec<u8>>,
        locally_verified: bool,
    );
    /// A proposer equivocated (double-propose/finalize). Drives a ProverKick.
    fn on_equivocation(&self, _view: u64) {}
    /// Whether `bytes`, a body held under `digest` that this node never
    /// verified, can be the block a certificate of `view` names, judged
    /// without executing it. A digest names the frame header's output, which
    /// does not cover the rest of the body, so another member can deliver a
    /// different body under it ahead of the leader's. The reporter hands on
    /// the first held body that passes, and none if no body does. The default
    /// accepts any body.
    fn authenticates(&self, _view: u64, _digest: &Digest, _bytes: &[u8]) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Automaton adapter
// ---------------------------------------------------------------------------

/// `Automaton` + `CertifiableAutomaton` over a [`GlobalProposer`]. Holds a
/// runtime context `E` to run each propose/verify call on a thread of its own,
/// so a blocking prove or execution never holds a worker of the host's
/// runtime: with every worker held, the host sent no vote or nullify at all.
///
/// `E` need not be `Clone` (runtime contexts aren't): both the `Clone` impl and
/// per-call spawning vend a fresh child via `Supervisor::child`.
pub struct FalconAutomaton<E: Spawner + Clock, Pr: GlobalProposer> {
    context: E,
    proposer: Arc<Pr>,
    store: BlockStore,
    liveness: Option<Arc<Liveness>>,
    /// The host's [`CALL_SLOTS`], shared by every clone.
    slots: Arc<tokio::sync::Semaphore>,
}

impl<E: Spawner + Clock, Pr: GlobalProposer> Clone for FalconAutomaton<E, Pr> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.child("automaton"),
            proposer: self.proposer.clone(),
            store: self.store.clone(),
            liveness: self.liveness.clone(),
            slots: self.slots.clone(),
        }
    }
}

impl<E: Spawner + Clock, Pr: GlobalProposer> FalconAutomaton<E, Pr> {
    pub fn new(context: E, proposer: Arc<Pr>, store: BlockStore) -> Self {
        Self {
            context,
            proposer,
            store,
            liveness: None,
            slots: Arc::new(tokio::sync::Semaphore::new(CALL_SLOTS)),
        }
    }

    /// Also count, in `liveness`, how each proposal and vote of this member
    /// ended, under the reason the proposer noted ([`Liveness::note`]).
    pub fn with_liveness(mut self, liveness: Option<Arc<Liveness>>) -> Self {
        self.liveness = liveness;
        self
    }
}

/// Run `call`, which may block, on a thread of its own once a slot is free,
/// and return its answer. The slot is held until the call returns. When the
/// view ends first (`view` closes), a call not started yet never runs, and one
/// running is left to end by itself. `Err` names why there is no answer:
/// [`REACHED_TOO_LATE`] when the view was over before this asked for a slot.
/// `log` counts how long the call waits for its slot and holds it.
async fn on_own_thread<E: Spawner + Clock, T: Send + 'static, V>(
    context: E,
    slots: &Arc<tokio::sync::Semaphore>,
    view: &mut oneshot::Sender<V>,
    log: Option<CallLog>,
    call: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
    if view.is_closed() {
        return Err(REACHED_TOO_LATE);
    }
    let asked = context.current();
    let since_asked =
        move |now: std::time::SystemTime| now.duration_since(asked).unwrap_or_default();
    let slot = tokio::select! {
        biased;
        _ = view.closed() => {
            let waited = since_asked(context.current());
            if let Some(log) = log.as_ref() {
                log.waited(waited);
            }
            return Err(if waited < LONG_CALL { BRIEF_SLOT_WAIT } else { NO_CALL_SLOT });
        }
        slot = slots.clone().acquire_owned() => slot.map_err(|_| CALL_FAILED)?,
    };
    let since = context.current();
    let clock = context.child("view_end");
    let held = log.clone();
    let running = context.dedicated().spawn(move |ctx| async move {
        let _slot = slot;
        // Dropped before the slot, so no call that gave its slot up still
        // counts as running, also when the call panics.
        let _held = held.map(|log| HeldSlot::begin(log, ctx, since_asked(since), since));
        call()
    });
    tokio::select! {
        biased;
        answer = running => answer.map_err(|_| CALL_FAILED),
        _ = view.closed() => {
            if let Some(log) = log.as_ref() {
                log.view_ended();
            }
            let taken = since_asked(clock.current());
            Err(if taken < LONG_CALL { BRIEF_CALL } else { CALL_OUTLASTED_VIEW })
        }
    }
}

/// Where one call on a thread of its own is counted
/// ([`Liveness::take_held_calls`]).
#[derive(Clone)]
struct CallLog {
    liveness: Arc<Liveness>,
    step: Step,
    view: u64,
    /// [`CALL_RUNS`], [`CALL_OUTLIVED`], or [`CALL_ENDED`] and the interval.
    stage: Arc<std::sync::atomic::AtomicU64>,
    /// How long the call held its slot, in milliseconds; 0 until it ended.
    held_ms: Arc<std::sync::atomic::AtomicU64>,
}

/// The call has not ended, nor has its view.
const CALL_RUNS: u64 = 0;
/// The view ended before the call.
const CALL_OUTLIVED: u64 = 1;
/// The call ended, in the interval ([`Calls::interval`]) added to this.
const CALL_ENDED: u64 = 2;

impl CallLog {
    fn new(liveness: Option<&Arc<Liveness>>, step: Step, view: u64) -> Option<Self> {
        liveness.map(|liveness| Self {
            liveness: liveness.clone(),
            step,
            view,
            stage: Arc::new(CALL_RUNS.into()),
            held_ms: Arc::default(),
        })
    }

    /// The view ended after the call had waited `time` for a slot in vain.
    fn waited(&self, time: std::time::Duration) {
        if let Ok(mut state) = self.liveness.inner.lock() {
            state.calls.ended.waited(millis(time));
        }
    }

    /// The view ended with the call unanswered.
    fn view_ended(&self) {
        let before = self
            .stage
            .swap(CALL_OUTLIVED, std::sync::atomic::Ordering::AcqRel);
        // It returned meanwhile, and was counted as in time. Once that count
        // is taken it stays so: the next interval did not count the call.
        if before >= CALL_ENDED {
            if let Ok(mut state) = self.liveness.inner.lock() {
                if before == CALL_ENDED + state.calls.interval {
                    let held_ms = self.held_ms.load(std::sync::atomic::Ordering::Acquire);
                    state.calls.ended.outlive(self.step, held_ms);
                }
            }
        }
    }
}

/// A call holding its slot, on the call's own thread; dropped when it returns.
struct HeldSlot<E: Clock> {
    log: CallLog,
    clock: E,
}

impl<E: Clock> HeldSlot<E> {
    /// The call of `log` starts on this thread; it got its slot at `since`,
    /// having waited `waited` for it.
    fn begin(
        log: CallLog,
        clock: E,
        waited: std::time::Duration,
        since: std::time::SystemTime,
    ) -> Self {
        let cpu = ThreadCpu::start();
        let steps = (log.step == Step::Propose).then(|| StepClock::start(cpu));
        if let Ok(mut state) = log.liveness.inner.lock() {
            state.calls.running.push(RunningCall {
                stage: log.stage.clone(),
                step: log.step,
                view: log.view,
                waited,
                since,
                cpu,
                steps,
            });
        }
        Self { log, clock }
    }
}

impl<E: Clock> Drop for HeldSlot<E> {
    fn drop(&mut self) {
        let now = self.clock.current();
        if self.log.step == Step::Propose {
            StepClock::stop();
        }
        let Ok(mut state) = self.log.liveness.inner.lock() else {
            return;
        };
        let calls = &mut state.calls;
        let Some(at) = calls
            .running
            .iter()
            .position(|call| Arc::ptr_eq(&call.stage, &self.log.stage))
        else {
            return;
        };
        let call = calls.running.swap_remove(at);
        let held = call.held(now, false);
        self.log
            .held_ms
            .store(held.held_ms, std::sync::atomic::Ordering::Release);
        let before = self.log.stage.swap(
            CALL_ENDED + calls.interval,
            std::sync::atomic::Ordering::AcqRel,
        );
        calls
            .ended
            .count(&mut calls.samples, held, before == CALL_OUTLIVED);
        calls.ended.time(&call, held);
    }
}

/// What a proposal build does, for the time it takes ([`build_step`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildStep {
    /// What no other step names.
    Other,
    /// Reading the parent, or executing it privately.
    Parent,
    /// Reading the anchor, the committee and the parent's state roots.
    StateRead,
    /// Taking messages from the pool and choosing those of the frame.
    Collect,
    /// Asking what GLOBAL already decided about each message.
    Outlook,
    /// Coin deliveries, the requests root, the header and its storage
    /// attestation.
    Proofs,
    /// Publishing the state's snapshot and storing the sealed body.
    StoreWrite,
}

impl BuildStep {
    pub const ALL: [Self; 7] = [
        Self::Other,
        Self::Parent,
        Self::StateRead,
        Self::Collect,
        Self::Outlook,
        Self::Proofs,
        Self::StoreWrite,
    ];

    /// Its name in log lines.
    pub fn name(self) -> &'static str {
        match self {
            Self::Other => "work outside the timed steps",
            Self::Parent => "parent",
            Self::StateRead => "state read",
            Self::Collect => "collect",
            Self::Outlook => "outlook",
            Self::Proofs => "proofs",
            Self::StoreWrite => "store write",
        }
    }
}

/// Elapsed and CPU milliseconds; the CPU time is `None` where the system does
/// not tell it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StepTime {
    pub ms: u64,
    pub cpu_ms: Option<u64>,
}

/// The longest build of an interval ([`HeldCalls::longest_build`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldBuild {
    pub held_ms: u64,
    /// How long it waited for its slot before.
    pub waited_ms: u64,
    /// By [`BuildStep::ALL`]; `None` for a step it did not come to.
    pub steps: [Option<StepTime>; BuildStep::ALL.len()],
}

impl HeldBuild {
    pub fn step(&self, step: BuildStep) -> Option<StepTime> {
        self.steps[step as usize]
    }

    /// The step that took longest, by name, or the wait for the slot, which
    /// has no CPU time.
    pub fn largest(&self) -> (&'static str, StepTime) {
        let waited = StepTime {
            ms: self.waited_ms,
            cpu_ms: None,
        };
        BuildStep::ALL
            .into_iter()
            .filter_map(|step| Some((step.name(), self.step(step)?)))
            .fold(("slot wait", waited), |largest, step| {
                if step.1.ms > largest.1.ms {
                    step
                } else {
                    largest
                }
            })
    }
}

/// The time each step of one build took so far. The build's thread moves it
/// on ([`build_step`]); any thread can read it.
struct StepClock {
    started: std::time::Instant,
    cpu: Option<ThreadCpu>,
    times: std::sync::Mutex<StepTimes>,
}

#[derive(Clone)]
struct StepTimes {
    step: BuildStep,
    /// When `step` began: since the build's start, and in CPU time.
    since: (std::time::Duration, Option<std::time::Duration>),
    spent: [Option<(std::time::Duration, Option<std::time::Duration>)>; BuildStep::ALL.len()],
}

thread_local! {
    /// The clock of the build this thread runs.
    static BUILD: std::cell::RefCell<Option<Arc<StepClock>>> = const { std::cell::RefCell::new(None) };
}

/// The build on this thread goes on with `step`. Its time counts there until
/// the next call; a step come back to adds up. Nothing on a thread that runs
/// no build. Two clock reads.
pub fn build_step(step: BuildStep) {
    BUILD.with_borrow(|build| {
        if let Some(clock) = build {
            let now = clock.now();
            if let Ok(mut times) = clock.times.lock() {
                times.enter(step, now);
            }
        }
    });
}

impl StepClock {
    /// A build starts on this thread, whose CPU time `cpu` counts from here.
    fn start(cpu: Option<ThreadCpu>) -> Arc<Self> {
        let clock = Arc::new(Self {
            started: std::time::Instant::now(),
            cpu,
            times: std::sync::Mutex::new(StepTimes::new(cpu.is_some())),
        });
        BUILD.set(Some(clock.clone()));
        clock
    }

    /// The build on this thread ended.
    fn stop() {
        BUILD.set(None);
    }

    fn now(&self) -> (std::time::Duration, Option<std::time::Duration>) {
        (self.started.elapsed(), self.cpu.and_then(ThreadCpu::used))
    }

    fn read(&self) -> [Option<StepTime>; BuildStep::ALL.len()] {
        let now = self.now();
        let Ok(times) = self.times.lock() else {
            return Default::default();
        };
        times.read(now)
    }
}

impl StepTimes {
    fn new(tells_cpu: bool) -> Self {
        let zero = std::time::Duration::ZERO;
        Self {
            step: BuildStep::Other,
            since: (zero, tells_cpu.then_some(zero)),
            spent: Default::default(),
        }
    }

    fn enter(&mut self, step: BuildStep, now: (std::time::Duration, Option<std::time::Duration>)) {
        let (spent, cpu) = self.spent[self.step as usize]
            .unwrap_or((std::time::Duration::ZERO, Some(std::time::Duration::ZERO)));
        let used = now.1.zip(self.since.1);
        self.spent[self.step as usize] = Some((
            spent + now.0.saturating_sub(self.since.0),
            cpu.zip(used)
                .map(|(cpu, (now, since))| cpu + now.saturating_sub(since)),
        ));
        self.step = step;
        self.since = now;
    }

    /// The times with the running step's so far.
    fn read(
        &self,
        now: (std::time::Duration, Option<std::time::Duration>),
    ) -> [Option<StepTime>; BuildStep::ALL.len()] {
        let mut times = self.clone();
        times.enter(self.step, now);
        times.spent.map(|spent| {
            spent.map(|(elapsed, cpu)| StepTime {
                ms: millis(elapsed),
                cpu_ms: cpu.map(millis),
            })
        })
    }
}

/// The CPU time of one thread, which any thread can read while it lives.
#[derive(Clone, Copy)]
struct ThreadCpu {
    clock: libc::clockid_t,
    start: std::time::Duration,
}

impl ThreadCpu {
    /// The calling thread's, from now on; `None` where it cannot be read.
    fn start() -> Option<Self> {
        let clock = Self::own_clock()?;
        let start = Self::read(clock)?;
        Some(Self { clock, start })
    }

    /// CPU time used since the start.
    fn used(self) -> Option<std::time::Duration> {
        Self::read(self.clock).map(|now| now.saturating_sub(self.start))
    }

    #[cfg(target_os = "linux")]
    fn own_clock() -> Option<libc::clockid_t> {
        let mut clock = 0;
        // SAFETY: the calling thread is alive, and the call writes only
        // `clock`.
        let failed = unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), &mut clock) };
        (failed == 0).then_some(clock)
    }

    /// Only Linux names another thread's CPU clock this way.
    #[cfg(not(target_os = "linux"))]
    fn own_clock() -> Option<libc::clockid_t> {
        None
    }

    fn read(clock: libc::clockid_t) -> Option<std::time::Duration> {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes only the timespec it is given; a clock
        // whose thread is gone is an error, not undefined.
        if unsafe { libc::clock_gettime(clock, &mut now) } != 0 {
            return None;
        }
        Some(std::time::Duration::new(
            u64::try_from(now.tv_sec).ok()?,
            u32::try_from(now.tv_nsec).ok()?,
        ))
    }
}

/// A turn's or vote's wait, in one view, for an execution on this node: one
/// log line when it starts and one when it ends.
struct BusyWait {
    step: &'static str,
    view: u64,
    /// The host, as its block store names it.
    host: String,
    since: Option<std::time::SystemTime>,
}

impl BusyWait {
    fn new(step: Step, view: u64, store: &BlockStore) -> Self {
        Self {
            step: match step {
                Step::Propose => "proposal",
                Step::Verify => "vote",
            },
            view,
            host: store.scope(),
            since: None,
        }
    }

    fn begin(&mut self, now: std::time::SystemTime, deferral: &Deferral) {
        if self.since.is_some() {
            return;
        }
        self.since = Some(now);
        tracing::info!(
            host = %self.host,
            view = self.view,
            step = self.step,
            cause = deferral.why.as_deref().unwrap_or("unrecorded"),
            scope = "local",
            action = "wait",
            "consensus step waits for an execution on this node to end"
        );
    }

    /// The step was answered, or (`view_ended`) its view ended first.
    fn end(&mut self, now: std::time::SystemTime, view_ended: bool) {
        let Some(since) = self.since.take() else {
            return;
        };
        tracing::info!(
            host = %self.host,
            view = self.view,
            step = self.step,
            waited_ms = now.duration_since(since).unwrap_or_default().as_millis() as u64,
            view_ended,
            "consensus step stopped waiting for an execution on this node"
        );
    }
}

impl<E: Spawner + Clock + Send + 'static, Pr: GlobalProposer> Automaton for FalconAutomaton<E, Pr> {
    type Digest = Digest;
    type Context = Context<Digest, FalconPublicKey>;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let (mut tx, rx) = oneshot::channel();
        let proposal_context = ProposalContext::from(context);
        let proposer = self.proposer.clone();
        let store = self.store.clone();
        let liveness = self.liveness.clone();
        let slots = self.slots.clone();
        let view = proposal_context.view;
        self.context.child("propose").spawn(move |ctx| async move {
            // How long the turn took, from this ask to its end; a declined
            // one ends in the view's nullify.
            let asked = ctx.current();
            // Where it went: pacing, waits between attempts, and the rest.
            let mut split = TurnWait::default();
            let settle = |proposed: bool, mut split: TurnWait| {
                if let Some(liveness) = liveness.as_ref() {
                    split.total = ctx.current().duration_since(asked).unwrap_or_default();
                    liveness.settle_turn(proposal_context.view, proposed, split);
                }
            };
            // Bounded under `leader_timeout` (30s); simplex drops the receiver
            // when the view ends.
            let mut waited = std::time::Duration::ZERO;
            let mut busy = BusyWait::new(Step::Propose, proposal_context.view, &store);
            loop {
                // Asked before every attempt, not once per view: a leader
                // that cannot tell its pacing when the view starts (its
                // parent's height or timestamp is not known here yet) learns
                // it while it retries. Asked once, such a leader built as
                // soon as its parent published and then paced inside the
                // build, on a mempool copy taken seconds before the frame was
                // due: an archive publishing late carried about 10 shard
                // headers where the others carried about 95 (2026-11-04).
                if let Some(pacing) = proposer.proposal_pacing(proposal_context) {
                    ctx.sleep(pacing).await;
                    split.pacing += pacing;
                    if tx.is_closed() {
                        settle(false, split);
                        return;
                    }
                }
                split.attempts = split.attempts.saturating_add(1);
                let answer = {
                    let (proposer, store) = (proposer.clone(), store.clone());
                    let log = CallLog::new(liveness.as_ref(), Step::Propose, view);
                    on_own_thread(ctx.child("propose_call"), &slots, &mut tx, log, move || {
                        let built = proposer.propose_or_defer(proposal_context)?;
                        // Locally-produced bytes came directly from the
                        // application proposer and are the value Simplex is
                        // about to certify — seal them so peer ingress can't
                        // substitute a different body later.
                        Ok::<_, Deferral>(built.map(|(digest, bytes)| {
                            store.seal(digest, bytes);
                            digest
                        }))
                    })
                    .await
                };
                let deferral = match answer {
                    Ok(Ok(Some(digest))) => {
                        busy.end(ctx.current(), false);
                        let _ = tx.send(digest);
                        settle(true, split);
                        return;
                    }
                    Ok(Ok(None)) => None,
                    Ok(Err(deferral)) => Some(deferral),
                    Err(reason) => {
                        busy.end(ctx.current(), tx.is_closed());
                        if let Some(liveness) = liveness.as_ref() {
                            if ended_soon(reason) && split.attempts > 1 {
                                liveness.note_unless_noted(
                                    Step::Propose,
                                    view,
                                    ENDED_BETWEEN_TRIES,
                                );
                            } else {
                                liveness.note(Step::Propose, view, reason, "");
                            }
                        }
                        settle(false, split);
                        return;
                    }
                };
                if let Some(deferral) = deferral.as_ref().filter(|d| d.until_view_end) {
                    busy.begin(ctx.current(), deferral);
                    loop {
                        ctx.sleep(deferral.delay).await;
                        split.retries += deferral.delay;
                        if tx.is_closed() {
                            busy.end(ctx.current(), true);
                            settle(false, split);
                            return;
                        }
                        if !proposer.still_deferred(proposal_context) {
                            break;
                        }
                    }
                    continue;
                }
                busy.end(ctx.current(), false);
                let retry = deferral
                    .map(|deferral| deferral.delay)
                    .or_else(|| proposer.propose_retry());
                match retry {
                    Some(delay) if waited < PROPOSE_PATIENCE && !tx.is_closed() => {
                        ctx.sleep(delay).await;
                        waited += delay;
                        split.retries += delay;
                    }
                    // drop tx → receiver cancelled → simplex nullifies the view.
                    _ => {
                        settle(false, split);
                        return;
                    }
                }
            }
        });
        rx
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let (mut tx, rx) = oneshot::channel();
        // Peer ingress names a block's sender by its committee key.
        let leader = AsRef::<[u8]>::as_ref(&context.leader).to_vec();
        let proposal_context = ProposalContext::from(context);
        let proposer = self.proposer.clone();
        let store = self.store.clone();
        let liveness = self.liveness.clone();
        let slots = self.slots.clone();
        let view = proposal_context.view;
        self.context.child("verify").spawn(move |ctx| async move {
            // The block bytes travel out-of-band (FrameSink → :8340) and may
            // arrive slightly after the vote-request digest. Poll the store a
            // bounded number of times before giving up, so an ordinary delivery
            // reorder nullifies a view only when the block is genuinely missing
            // (which the resolver/catch-up then backfills).
            // Up to [`BODY_WAIT`]: the block travels over :8340 out-of-band and, under CPU
            // load (co-located localnet, mTLS handshake + decode), can lag the
            // vote-request by seconds. Bounded well under `leader_timeout` (30s).
            //
            // The body the leader sent is checked first. The digest names the
            // header's output, not the body, so another member can deliver a
            // different body under it ahead of the leader's: after each body
            // that fails, this voter takes the next it has not checked, and
            // waits within the same bound for the leader's, until one passes
            // or the leader's own body fails ([`BlockStore::put_from`]).
            let mut checked: Vec<u64> = Vec::new();
            let mut waited = 0u32;
            // A voter busy with its own execution (for example publishing the
            // previous frame) answers once it is free, not with a nullify.
            let mut deferred = std::time::Duration::ZERO;
            let mut ran_out = false;
            let mut ok = false;
            let mut asked = false;
            let mut busy = BusyWait::new(Step::Verify, proposal_context.view, &store);
            loop {
                let (candidate, from_leader) =
                    match store.unchecked_candidate(&payload, &leader, &checked) {
                        Some((body, bytes, from_leader)) => {
                            checked.push(body);
                            (Some(bytes), from_leader)
                        }
                        None if waited < BODY_POLLS && !tx.is_closed() => {
                            ctx.sleep(BODY_POLL).await;
                            waited += 1;
                            continue;
                        }
                        // No body arrived: the proposer judges the proposal
                        // without one, as before.
                        None if checked.is_empty() => {
                            store.note_undelivered(payload);
                            (None, false)
                        }
                        None => break,
                    };
                ok = loop {
                    let answer = {
                        let (proposer, store) = (proposer.clone(), store.clone());
                        let body = candidate.clone();
                        let log = CallLog::new(liveness.as_ref(), Step::Verify, view);
                        on_own_thread(ctx.child("verify_call"), &slots, &mut tx, log, move || {
                            let verdict =
                                proposer.verify_or_defer(proposal_context, payload, body.clone());
                            // On success, seal the EXACT bytes the application
                            // validated, so a racing peer candidate at the
                            // same digest can't replace them.
                            if let (Ok(true), Some(bytes)) = (&verdict, body) {
                                store.seal(payload, bytes);
                            }
                            verdict
                        })
                        .await
                    };
                    let deferral = match answer {
                        Ok(Ok(ok)) => break ok,
                        Ok(Err(deferral)) => deferral,
                        // The view is over, or the call failed: dropping `tx`
                        // answers neither way.
                        Err(reason) => {
                            busy.end(ctx.current(), tx.is_closed());
                            if let Some(liveness) = liveness.as_ref() {
                                if !ended_soon(reason) || (waited == 0 && !asked) {
                                    liveness.note(Step::Verify, view, reason, "");
                                } else {
                                    let reason = if asked {
                                        ENDED_BETWEEN_TRIES
                                    } else {
                                        BLOCK_AFTER_VIEW
                                    };
                                    liveness.note_unless_noted(Step::Verify, view, reason);
                                }
                                liveness.settle(Step::Verify, view, false);
                            }
                            return;
                        }
                    };
                    asked = true;
                    // A deferral can rest on what an unchecked body claims (an
                    // app frame's GLOBAL anchor just ahead), so another
                    // member's body must not keep the leader's waiting: once
                    // the leader's is here, it is checked instead, and
                    // decides.
                    let leaders_waits =
                        || !from_leader && store.holds_unchecked_from(&payload, &leader, &checked);
                    if leaders_waits() {
                        break false;
                    }
                    if deferral.until_view_end {
                        busy.begin(ctx.current(), &deferral);
                        let turn_over = loop {
                            ctx.sleep(deferral.delay).await;
                            if tx.is_closed() || leaders_waits() {
                                break true;
                            }
                            if !proposer.still_deferred(proposal_context) {
                                break false;
                            }
                        };
                        if turn_over {
                            break false;
                        }
                        continue;
                    }
                    busy.end(ctx.current(), false);
                    if deferred >= VERIFY_PATIENCE || tx.is_closed() {
                        ran_out |= deferred >= VERIFY_PATIENCE;
                        break false;
                    }
                    ctx.sleep(deferral.delay).await;
                    deferred += deferral.delay;
                };
                if ok || candidate.is_none() || from_leader || ran_out || tx.is_closed() {
                    break;
                }
            }
            busy.end(ctx.current(), tx.is_closed());
            // Once per check, however many of its bodies were still deferred.
            if ran_out && !ok {
                proposer.verify_patience_ran_out(proposal_context, deferred);
            }
            if let Some(liveness) = liveness.as_ref() {
                liveness.settle(Step::Verify, proposal_context.view, ok);
            }
            let _ = tx.send(ok);
        });
        rx
    }
}

impl<E: Spawner + Clock + Send + 'static, Pr: GlobalProposer> CertifiableAutomaton
    for FalconAutomaton<E, Pr>
{
    // Default certify() = always-true is correct: our verify already gates the
    // frame, and there is no separate reconstruction step.
}

// ---------------------------------------------------------------------------
// Relay adapter
// ---------------------------------------------------------------------------

/// `Relay` over a [`FrameSink`]; reads the frame bytes from the [`BlockStore`]
/// and ships them per the simplex `Plan`.
pub struct FalconRelay<Sk: FrameSink> {
    sink: Arc<Sk>,
    store: BlockStore,
}

impl<Sk: FrameSink> Clone for FalconRelay<Sk> {
    fn clone(&self) -> Self {
        Self {
            sink: self.sink.clone(),
            store: self.store.clone(),
        }
    }
}

impl<Sk: FrameSink> FalconRelay<Sk> {
    pub fn new(sink: Arc<Sk>, store: BlockStore) -> Self {
        Self { sink, store }
    }
}

impl<Sk: FrameSink> Relay for FalconRelay<Sk> {
    type Digest = Digest;
    type PublicKey = FalconPublicKey;
    type Plan = Plan<FalconPublicKey>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        // Our own proposal is sealed when built. A forward ships only a body
        // this node verified: another member can deliver a different body
        // under the digest ahead of the leader's, and the first one held may
        // be that body.
        // Without a block (shouldn't happen for our own proposal), or a
        // verified body to forward, there is nothing to ship.
        match plan {
            Plan::Propose { round } => {
                let Some(bytes) = self.store.get(&payload) else {
                    return Feedback::Closed;
                };
                self.sink.propose(round.view().get(), payload, bytes);
            }
            Plan::Forward { recipients, .. } => {
                let Some((bytes, true)) = self.store.get_with_verification(&payload) else {
                    return Feedback::Closed;
                };
                self.sink.broadcast(payload, bytes, recipients);
            }
        }
        Feedback::Ok
    }
}

// ---------------------------------------------------------------------------
// Reporter adapter
// ---------------------------------------------------------------------------

/// Views over which [`Liveness`] counts distinct voters and keeps tallies.
const LIVENESS_VIEWS: u64 = 16;

/// Views a noted reason waits for its step to end before it is dropped.
const NOTE_VIEWS: u64 = 64;

/// Distinct peers [`Liveness`] remembers having blocked.
const BLOCKED_PEERS: usize = 256;

/// Waits [`Liveness`] keeps per interval for the median of the turns given
/// up while behind ([`Liveness::take_behind_give_ups`]); the count and the
/// maximum include every turn.
const BEHIND_WAIT_SAMPLES: usize = 256;

/// Calls [`Liveness`] keeps per interval for the median time a call held its
/// slot ([`Liveness::take_held_calls`]), the latest ones; the count and the
/// longest include every call.
const HELD_CALL_SAMPLES: usize = 1024;

/// What one consensus instance has seen, for operators: how far its views
/// advanced, which of them ended in a certificate, how many members voted
/// recently and for what, and why this member's own turns and votes went as
/// they did. A session that starts but never produces a frame shows here
/// whether views move, whether enough members vote for any one proposal, and
/// why this member declined to propose or voted against a proposal.
#[derive(Default)]
pub struct Liveness {
    inner: std::sync::Mutex<LivenessState>,
    /// The host's block store, for the bodies behind the notarize votes
    /// ([`Liveness::notarized`]); bound by the host's reporter, and not kept
    /// alive by it.
    blocks: std::sync::OnceLock<WeakBlockStore>,
    /// Set once [`Liveness::notarized`] has warned that no store is bound.
    unbound_warned: std::sync::atomic::AtomicBool,
    /// Whether notarize votes keep their signatures ([`Liveness::keep_votes`]).
    keep_votes: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct LivenessState {
    snapshot: LivenessSnapshot,
    /// Votes received per recent view.
    views: std::collections::BTreeMap<u64, ViewVotes>,
    /// Why a step that has not ended yet failed; the latest note wins.
    notes: std::collections::BTreeMap<(Step, u64), (&'static str, String)>,
    decisions: Decisions,
    blocked: std::collections::BTreeSet<FalconPublicKey>,
    /// Views whose turn this member gave up because it is behind
    /// ([`Liveness::note_behind`]), until the turn ends.
    behind: std::collections::BTreeSet<u64>,
    /// Turns given up while behind since the last
    /// [`Liveness::take_behind_give_ups`]: their count, the longest wait,
    /// and the first [`BEHIND_WAIT_SAMPLES`] waits in milliseconds.
    behind_give_ups: (u64, u64, Vec<u64>),
    /// Where the longest of those waits went.
    behind_longest: TurnWait,
    calls: Calls,
}

/// The proposer calls that held a slot since the last
/// [`Liveness::take_held_calls`].
#[derive(Default)]
struct Calls {
    /// How many times they were taken.
    interval: u64,
    /// At most one per slot.
    running: Vec<RunningCall>,
    /// Those that returned; the median is told only when they are taken.
    ended: HeldCalls,
    /// The last [`HELD_CALL_SAMPLES`] hold times, in milliseconds.
    samples: VecDeque<u64>,
}

struct RunningCall {
    /// How long it waited for its slot.
    waited: std::time::Duration,
    /// A build's.
    steps: Option<Arc<StepClock>>,
    /// The stage of its [`CallLog`], which also tells it from the others.
    stage: Arc<std::sync::atomic::AtomicU64>,
    step: Step,
    view: u64,
    since: std::time::SystemTime,
    cpu: Option<ThreadCpu>,
}

impl RunningCall {
    fn held(&self, now: std::time::SystemTime, running: bool) -> HeldCall {
        HeldCall {
            step: self.step,
            view: self.view,
            held_ms: millis(now.duration_since(self.since).unwrap_or_default()),
            cpu_ms: self.cpu.and_then(ThreadCpu::used).map(millis),
            running,
        }
    }
}

fn millis(time: std::time::Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Default)]
struct ViewVotes {
    /// Signers per proposal digest.
    notarize: std::collections::BTreeMap<[u8; 32], std::collections::BTreeSet<u32>>,
    nullify: std::collections::BTreeSet<u32>,
    finalize: std::collections::BTreeSet<u32>,
    /// The notarize votes themselves, per proposal (parent view, digest).
    evidence: std::collections::BTreeMap<(u64, [u8; 32]), Evidence>,
    /// The nullify votes themselves: round epoch and signature bytes per
    /// signer; a signer's first vote stays.
    nullify_evidence: std::collections::BTreeMap<u32, (u64, Vec<u8>)>,
}

struct Evidence {
    epoch: u64,
    /// Signature bytes per signer; a signer's first vote stays.
    signatures: std::collections::BTreeMap<u32, Vec<u8>>,
}

/// A proposal of a recent view with the notarize votes received for it, and
/// the body this node built or verified ([`Liveness::notarized`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotarizedProposal {
    pub epoch: u64,
    pub view: u64,
    pub parent: u64,
    pub payload: [u8; 32],
    /// Signer index and signature bytes, in ascending signer order. Not
    /// checked: consensus verifies vote signatures only in batches, once a
    /// certificate could form.
    pub votes: Vec<(u32, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// One nullify vote of a recent view ([`Liveness::nullify_votes`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NullifyKey {
    /// The round epoch (a session's generation).
    pub epoch: u64,
    pub view: u64,
    pub signer: u32,
}

/// One notarize vote of a recent view ([`Liveness::notarize_votes`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NotarizeKey {
    /// The round epoch (a session's generation).
    pub epoch: u64,
    pub view: u64,
    pub parent: u64,
    pub payload: [u8; 32],
    pub signer: u32,
}

impl ViewVotes {
    fn tally(&self, view: u64) -> ViewTally {
        ViewTally {
            view,
            notarize: self
                .notarize
                .values()
                .map(|signers| signers.len())
                .max()
                .unwrap_or(0),
            proposals: self.notarize.len(),
            nullify: self.nullify.len(),
            finalize: self.finalize.len(),
        }
    }

    fn signers(&self) -> impl Iterator<Item = u32> + '_ {
        self.notarize
            .values()
            .flatten()
            .chain(&self.nullify)
            .chain(&self.finalize)
            .copied()
    }
}

/// Votes received for one view. Each came from its own signer (consensus
/// drops any other), but its signature is checked only later, in a batch,
/// once a certificate could form; a bad one blocks its peer ([`Liveness`]
/// counts those).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewTally {
    pub view: u64,
    /// The most signers behind any one proposal.
    pub notarize: usize,
    /// Distinct proposals voted for (more than one: a leader equivocated).
    pub proposals: usize,
    pub nullify: usize,
    pub finalize: usize,
}

/// Who voted in one recent view ([`Liveness::view_signers`]), by signer
/// (member) index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewSigners {
    pub view: u64,
    /// The signers behind the view's best-supported proposal, as counted by
    /// [`ViewTally::notarize`].
    pub notarize: std::collections::BTreeSet<u32>,
    pub nullify: std::collections::BTreeSet<u32>,
    pub finalize: std::collections::BTreeSet<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LivenessSnapshot {
    /// Highest view any vote or certificate named.
    pub view: u64,
    pub notarized: u64,
    pub nullified: u64,
    pub finalized: u64,
    /// Distinct members that voted in the last [`LIVENESS_VIEWS`] views.
    pub voters: usize,
    pub notarize_votes: u64,
    pub nullify_votes: u64,
    pub finalize_votes: u64,
    /// The highest view with votes.
    pub current: ViewTally,
    /// Of the last [`LIVENESS_VIEWS`] views, the one whose best proposal had
    /// the most notarize votes.
    pub best: ViewTally,
    /// Of the last [`LIVENESS_VIEWS`] views, the one with the most nullify
    /// votes.
    pub most_nullified: ViewTally,
    /// Messages consensus discarded as invalid, and from how many peers.
    pub blocked: u64,
    pub blocked_peers: usize,
}

/// One part this member plays in a view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// Leading the view: building its proposal.
    Propose,
    /// Checking the leader's proposal before voting for it.
    Verify,
}

impl Step {
    /// What the step's call to the proposer does, for log lines.
    pub fn call(self) -> &'static str {
        match self {
            Step::Propose => "build",
            Step::Verify => "check",
        }
    }
}

/// One proposer call that held a call slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldCall {
    pub step: Step,
    pub view: u64,
    /// How long it held its slot, so far if it still runs.
    pub held_ms: u64,
    /// The CPU time of its own thread in that time; `None` where the system
    /// does not tell it.
    pub cpu_ms: Option<u64>,
    /// It had not returned when the interval ended.
    pub running: bool,
}

/// The proposer calls that held a call slot in one interval
/// ([`Liveness::take_held_calls`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldCalls {
    pub calls: u64,
    /// Those whose view ended before they returned.
    pub outlived: u64,
    /// Those of `outlived` that held their slot for [`LONG_CALL`] or longer:
    /// checks, and builds.
    pub long_checks: u64,
    pub long_builds: u64,
    /// The middle hold time (the upper one of an even count).
    pub median_ms: u64,
    pub longest: Option<HeldCall>,
    /// The longest wait for a slot, also one that got none.
    pub longest_wait_ms: u64,
    pub longest_build: Option<HeldBuild>,
}

impl HeldCalls {
    fn count(&mut self, samples: &mut VecDeque<u64>, call: HeldCall, outlived: bool) {
        self.calls += 1;
        if outlived {
            self.outlive(call.step, call.held_ms);
        }
        if samples.len() == HELD_CALL_SAMPLES {
            samples.pop_front();
        }
        samples.push_back(call.held_ms);
        if self
            .longest
            .is_none_or(|longest| call.held_ms > longest.held_ms)
        {
            self.longest = Some(call);
        }
    }

    /// The wait for its slot of `call`, just counted as `held`, and, of a
    /// build, its steps when it is the longest.
    fn time(&mut self, call: &RunningCall, held: HeldCall) {
        let waited_ms = millis(call.waited);
        self.waited(waited_ms);
        let Some(steps) = call.steps.as_ref() else {
            return;
        };
        if self
            .longest_build
            .is_none_or(|longest| held.held_ms > longest.held_ms)
        {
            self.longest_build = Some(HeldBuild {
                held_ms: held.held_ms,
                waited_ms,
                steps: steps.read(),
            });
        }
    }

    /// A call waited `ms` for a slot.
    fn waited(&mut self, ms: u64) {
        self.longest_wait_ms = self.longest_wait_ms.max(ms);
    }

    /// A counted call of `step`, which held its slot for `held_ms`, outlived
    /// its view.
    fn outlive(&mut self, step: Step, held_ms: u64) {
        self.outlived += 1;
        if held_ms >= millis(LONG_CALL) {
            match step {
                Step::Propose => self.long_builds += 1,
                Step::Verify => self.long_checks += 1,
            }
        }
    }

    /// The steps whose calls kept the slots from other turns and votes, for
    /// log lines: those of the long calls ([`LONG_CALL`]) that outlived their
    /// view, else that of the longest call, if it was long. `None`: no call
    /// was, so none is to blame.
    pub fn holders(&self) -> Option<&'static str> {
        match (self.long_checks > 0, self.long_builds > 0) {
            (true, false) => Some("proposal checks"),
            (false, true) => Some("proposal builds"),
            (true, true) => Some("proposal checks and builds"),
            (false, false) => self
                .longest
                .filter(|call| call.held_ms >= millis(LONG_CALL))
                .map(|call| match call.step {
                    Step::Propose => "proposal builds",
                    Step::Verify => "proposal checks",
                }),
        }
    }
}

/// A step that ended without success, and why.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub view: u64,
    pub reason: &'static str,
    pub detail: String,
}

/// How this member's turns and votes ended, one count per view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decisions {
    pub proposed: u64,
    /// Turns this member led without proposing, by reason.
    pub declined: std::collections::BTreeMap<&'static str, u64>,
    pub last_declined: Option<Outcome>,
    pub accepted: u64,
    /// Proposals this member refused to vote for, by reason.
    pub refused: std::collections::BTreeMap<&'static str, u64>,
    pub last_refused: Option<Outcome>,
}

/// Turns this member gave up because it was behind its committee (a GLOBAL
/// state sync installing), over one interval: how many, and how long each
/// waited from the ask for a proposal to the give-up, which is when the
/// view's nullify can start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BehindGiveUps {
    pub turns: u64,
    /// The middle wait (the upper one of an even count), in milliseconds.
    pub median_ms: u64,
    pub max_ms: u64,
    /// Where the longest wait went.
    pub longest: TurnWait,
}

/// One turn's wait, from the ask for a proposal to the turn's end, and
/// where it went ([`Liveness::settle_turn`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TurnWait {
    pub total: std::time::Duration,
    /// Asleep for the proposer's pacing before its attempts.
    pub pacing: std::time::Duration,
    /// Asleep between declined attempts (the parent waits).
    pub retries: std::time::Duration,
    /// Times the proposer was asked to build.
    pub attempts: u32,
}

impl TurnWait {
    /// The rest of the wait: inside the proposer's calls (its parent read,
    /// the behind probe, the pacing and retry asks).
    pub fn calls(&self) -> std::time::Duration {
        self.total.saturating_sub(self.pacing + self.retries)
    }

    /// `pacing 4100 ms, retries 500 ms between 3 attempts, calls 1300 ms`;
    /// empty for a wait never split (no attempt).
    pub fn describe(&self) -> String {
        if self.attempts == 0 {
            return String::new();
        }
        format!(
            "pacing {} ms, retries {} ms between {} attempts, calls {} ms",
            self.pacing.as_millis(),
            self.retries.as_millis(),
            self.attempts,
            self.calls().as_millis(),
        )
    }
}

/// A wait known only in total.
impl From<std::time::Duration> for TurnWait {
    fn from(total: std::time::Duration) -> Self {
        Self {
            total,
            ..Self::default()
        }
    }
}

impl Liveness {
    fn vote(&self, view: u64, count: impl FnOnce(&mut LivenessSnapshot, &mut ViewVotes)) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        let state = &mut *state;
        state.snapshot.view = state.snapshot.view.max(view);
        let floor = state.snapshot.view.saturating_sub(LIVENESS_VIEWS);
        let mut ignored = ViewVotes::default();
        let votes = if view > floor {
            state.views.entry(view).or_default()
        } else {
            &mut ignored
        };
        count(&mut state.snapshot, votes);
        state.views.retain(|recent, _| *recent > floor);
    }

    #[cfg(test)]
    fn notarize(&self, view: u64, signer: u32, proposal: [u8; 32]) {
        self.notarize_vote(view, signer, proposal, None)
    }

    /// Count a notarize vote and, with `evidence` (round epoch, parent view
    /// and signature), keep it; a signer's first vote of a proposal stays.
    fn notarize_vote(
        &self,
        view: u64,
        signer: u32,
        payload: [u8; 32],
        evidence: Option<(u64, u64, Vec<u8>)>,
    ) {
        self.vote(view, |s, votes| {
            s.notarize_votes += 1;
            votes.notarize.entry(payload).or_default().insert(signer);
            if let Some((epoch, parent, signature)) = evidence {
                votes
                    .evidence
                    .entry((parent, payload))
                    .or_insert_with(|| Evidence {
                        epoch,
                        signatures: Default::default(),
                    })
                    .signatures
                    .entry(signer)
                    .or_insert(signature);
            }
        })
    }

    #[cfg(test)]
    fn evidence(
        &self,
        view: u64,
        epoch: u64,
        parent: u64,
        payload: [u8; 32],
        signer: u32,
        signature: Vec<u8>,
    ) {
        self.notarize_vote(view, signer, payload, Some((epoch, parent, signature)))
    }

    #[cfg(test)]
    fn nullify(&self, view: u64, signer: u32) {
        self.nullify_vote(view, signer, None)
    }

    /// Count a nullify vote and, with `evidence` (round epoch and
    /// signature), keep it; a signer's first nullify of a view stays.
    fn nullify_vote(&self, view: u64, signer: u32, evidence: Option<(u64, Vec<u8>)>) {
        self.vote(view, |s, votes| {
            s.nullify_votes += 1;
            votes.nullify.insert(signer);
            if let Some(evidence) = evidence {
                votes.nullify_evidence.entry(signer).or_insert(evidence);
            }
        })
    }

    fn finalize(&self, view: u64, signer: u32) {
        self.vote(view, |s, votes| {
            s.finalize_votes += 1;
            votes.finalize.insert(signer);
        })
    }

    fn certificate(&self, view: u64, record: impl FnOnce(&mut LivenessSnapshot)) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        record(&mut state.snapshot);
        state.snapshot.view = state.snapshot.view.max(view);
    }

    pub fn snapshot(&self) -> LivenessSnapshot {
        let Ok(state) = self.inner.lock() else {
            return LivenessSnapshot::default();
        };
        let mut snapshot = state.snapshot;
        snapshot.voters = state
            .views
            .values()
            .flat_map(ViewVotes::signers)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let tallies = || state.views.iter().map(|(view, votes)| votes.tally(*view));
        snapshot.current = tallies().last().unwrap_or_default();
        snapshot.best = tallies()
            .max_by_key(|tally| (tally.notarize, tally.view))
            .unwrap_or_default();
        snapshot.most_nullified = tallies()
            .max_by_key(|tally| (tally.nullify, tally.view))
            .unwrap_or_default();
        snapshot.blocked_peers = state.blocked.len();
        snapshot
    }

    /// Who voted in `view` while it is one of the last [`LIVENESS_VIEWS`]
    /// views; `None` for a view without votes or one that left them.
    pub fn view_signers(&self, view: u64) -> Option<ViewSigners> {
        let Ok(state) = self.inner.lock() else {
            return None;
        };
        let votes = state.views.get(&view)?;
        Some(ViewSigners {
            view,
            notarize: votes
                .notarize
                .values()
                .max_by_key(|signers| signers.len())
                .cloned()
                .unwrap_or_default(),
            nullify: votes.nullify.clone(),
            finalize: votes.finalize.clone(),
        })
    }

    /// Let [`Self::notarized`] read the bodies `store` holds while its host
    /// runs. The first binding stays.
    pub fn bind_blocks(&self, store: &BlockStore) {
        let _ = self.blocks.set(store.downgrade());
    }

    /// Keep the signatures of the notarize and nullify votes this consensus
    /// reports, for [`Self::notarize_votes`], [`Self::notarized`] and
    /// [`Self::nullify_votes`] (presence reports).
    /// Off by default: then no signature is decoded, copied or stored.
    pub fn keep_votes(&self, keep: bool) {
        self.keep_votes
            .store(keep, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether notarize votes keep their signatures ([`Self::keep_votes`]).
    pub fn keeps_votes(&self) -> bool {
        self.keep_votes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The proposals of the recent views that received notarize votes, in
    /// ascending view order, each with its votes and the body this node
    /// built or verified; a proposal without such a body is left out.
    pub fn notarized(&self) -> Vec<NotarizedProposal> {
        let Some(blocks) = self.blocks.get().and_then(WeakBlockStore::upgrade) else {
            // A host that failed part-way through activation never bound its
            // store; a bound store that is gone is an ordinary shutdown.
            if self.blocks.get().is_none()
                && !self
                    .unbound_warned
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                tracing::warn!(
                    "consensus liveness has no block store bound, so notarized proposals are reported without \
                     bodies; this node's consensus activation did not finish (defect to report with the \
                     preceding activation errors)",
                );
            }
            return Vec::new();
        };
        let recent: Vec<NotarizedProposal> = {
            let Ok(state) = self.inner.lock() else {
                return Vec::new();
            };
            state
                .views
                .iter()
                .flat_map(|(view, votes)| {
                    votes
                        .evidence
                        .iter()
                        .map(move |((parent, payload), evidence)| NotarizedProposal {
                            epoch: evidence.epoch,
                            view: *view,
                            parent: *parent,
                            payload: *payload,
                            votes: evidence
                                .signatures
                                .iter()
                                .map(|(signer, signature)| (*signer, signature.clone()))
                                .collect(),
                            body: Vec::new(),
                        })
                })
                .collect()
        };
        recent
            .into_iter()
            .filter_map(|mut proposal| {
                let (body, verified) =
                    blocks.get_with_verification(&digest_from_identity(proposal.payload))?;
                verified.then(|| {
                    proposal.body = body;
                    proposal
                })
            })
            .collect()
    }

    /// Every notarize vote of the recent views, in ascending view order,
    /// with its signature bytes where `wanted` asks for them and `None`
    /// elsewhere, so a caller that keeps the result of checking a vote
    /// copies only the votes it has not checked yet. No body is read.
    pub fn notarize_votes(
        &self,
        wanted: impl Fn(&NotarizeKey) -> bool,
    ) -> Vec<(NotarizeKey, Option<Vec<u8>>)> {
        let Ok(state) = self.inner.lock() else {
            return Vec::new();
        };
        let mut votes = Vec::new();
        for (view, recent) in &state.views {
            for ((parent, payload), evidence) in &recent.evidence {
                for (signer, signature) in &evidence.signatures {
                    let key = NotarizeKey {
                        epoch: evidence.epoch,
                        view: *view,
                        parent: *parent,
                        payload: *payload,
                        signer: *signer,
                    };
                    let signature = wanted(&key).then(|| signature.clone());
                    votes.push((key, signature));
                }
            }
        }
        votes
    }

    /// Every kept nullify vote of the recent views, in ascending view and
    /// signer order, with its signature bytes where `wanted` asks for them
    /// and `None` elsewhere ([`Self::notarize_votes`]).
    pub fn nullify_votes(
        &self,
        wanted: impl Fn(&NullifyKey) -> bool,
    ) -> Vec<(NullifyKey, Option<Vec<u8>>)> {
        let Ok(state) = self.inner.lock() else {
            return Vec::new();
        };
        let mut votes = Vec::new();
        for (view, recent) in &state.views {
            for (signer, (epoch, signature)) in &recent.nullify_evidence {
                let key = NullifyKey {
                    epoch: *epoch,
                    view: *view,
                    signer: *signer,
                };
                let signature = wanted(&key).then(|| signature.clone());
                votes.push((key, signature));
            }
        }
        votes
    }

    pub fn decisions(&self) -> Decisions {
        self.inner
            .lock()
            .map(|state| state.decisions.clone())
            .unwrap_or_default()
    }

    /// Why `step` of `view` has not succeeded (so far): the reason its outcome
    /// is counted under if it ends without success. A later note replaces it.
    pub fn note(&self, step: Step, view: u64, reason: &'static str, detail: impl Into<String>) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        let floor = state.snapshot.view.saturating_sub(NOTE_VIEWS);
        state.notes.retain(|(_, noted), _| *noted > floor);
        state.notes.insert((step, view), (reason, detail.into()));
    }

    /// As [`Self::note`], but an earlier note of this step and view stays: it
    /// says more than that the view ended.
    fn note_unless_noted(&self, step: Step, view: u64, reason: &'static str) {
        let noted = self
            .inner
            .lock()
            .is_ok_and(|state| state.notes.contains_key(&(step, view)));
        if !noted {
            self.note(step, view, reason, "");
        }
    }

    /// Why this member gives its turn in `view` up at once: it is behind
    /// its committee for longer than the turn could wait. Noted as
    /// [`Self::note`] does; the turn's wait also counts in
    /// [`Self::take_behind_give_ups`] once [`Self::settle_turn`] ends it.
    pub fn note_behind(&self, view: u64, reason: &'static str, detail: impl Into<String>) {
        self.note(Step::Propose, view, reason, detail);
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        let floor = state.snapshot.view.saturating_sub(NOTE_VIEWS);
        state.behind.retain(|noted| *noted > floor);
        state.behind.insert(view);
    }

    /// This member's turn in `view` ended after `waited` since it was asked
    /// for a proposal ([`Self::settle`]).
    pub fn settle_turn(&self, view: u64, proposed: bool, waited: TurnWait) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        if state.behind.remove(&view) && !proposed {
            let wait = u64::try_from(waited.total.as_millis()).unwrap_or(u64::MAX);
            let longest = state.behind_give_ups.0 == 0 || wait > state.behind_give_ups.1;
            if longest {
                state.behind_longest = waited;
            }
            let (turns, max, waits) = &mut state.behind_give_ups;
            *turns += 1;
            *max = (*max).max(wait);
            if waits.len() < BEHIND_WAIT_SAMPLES {
                waits.push(wait);
            }
        }
        Self::settle_state(&mut state, Step::Propose, view, proposed);
    }

    /// The turns given up while behind since the last call, which starts a
    /// new interval.
    pub fn take_behind_give_ups(&self) -> BehindGiveUps {
        let Ok(mut state) = self.inner.lock() else {
            return BehindGiveUps::default();
        };
        let (turns, max_ms, mut waits) = std::mem::take(&mut state.behind_give_ups);
        waits.sort_unstable();
        BehindGiveUps {
            turns,
            median_ms: waits.get(waits.len() / 2).copied().unwrap_or_default(),
            max_ms,
            longest: std::mem::take(&mut state.behind_longest),
        }
    }

    /// The proposer calls that held a call slot since the last take, which
    /// starts a new interval at `now`. One still running counts with its time
    /// so far, and again, with all its time, in the interval it ends in. One
    /// that returned just before its view's end was seen counts as outliving
    /// its view only if that was seen in the same interval, so `outlived`
    /// never exceeds `calls`.
    pub fn take_held_calls(&self, now: std::time::SystemTime) -> HeldCalls {
        let Ok(mut state) = self.inner.lock() else {
            return HeldCalls::default();
        };
        let calls = &mut state.calls;
        calls.interval += 1;
        let mut taken = std::mem::take(&mut calls.ended);
        let mut samples = std::mem::take(&mut calls.samples);
        for call in &calls.running {
            let outlived = call.stage.load(std::sync::atomic::Ordering::Acquire) == CALL_OUTLIVED;
            let held = call.held(now, true);
            taken.count(&mut samples, held, outlived);
            taken.time(call, held);
        }
        drop(state);
        let samples = samples.make_contiguous();
        samples.sort_unstable();
        taken.median_ms = samples.get(samples.len() / 2).copied().unwrap_or_default();
        taken
    }

    /// `step` of `view` ended, successfully or under its last note.
    pub fn settle(&self, step: Step, view: u64, succeeded: bool) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        Self::settle_state(&mut state, step, view, succeeded);
    }

    fn settle_state(state: &mut LivenessState, step: Step, view: u64, succeeded: bool) {
        let (reason, detail) = state
            .notes
            .remove(&(step, view))
            .unwrap_or(("unexplained", String::new()));
        let decisions = &mut state.decisions;
        let (done, failed, last) = match step {
            Step::Propose => (
                &mut decisions.proposed,
                &mut decisions.declined,
                &mut decisions.last_declined,
            ),
            Step::Verify => (
                &mut decisions.accepted,
                &mut decisions.refused,
                &mut decisions.last_refused,
            ),
        };
        if succeeded {
            *done += 1;
        } else {
            *failed.entry(reason).or_default() += 1;
            *last = Some(Outcome {
                view,
                reason,
                detail,
            });
        }
    }

    fn blocked(&self, peer: FalconPublicKey) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        state.snapshot.blocked += 1;
        if state.blocked.len() < BLOCKED_PEERS {
            state.blocked.insert(peer);
        }
    }

    fn observe(&self, activity: &FalconActivity) {
        use commonware_consensus::simplex::types::Attributable as _;
        use commonware_consensus::Viewable as _;
        let signer = |participant: commonware_utils::Participant| usize::from(participant) as u32;
        match activity {
            Activity::Notarize(vote) => {
                let evidence = if self.keep_votes.load(std::sync::atomic::Ordering::Relaxed) {
                    vote.attestation.signature.get().map(|signature| {
                        (
                            vote.proposal.round.epoch().get(),
                            vote.proposal.parent.get(),
                            signature.to_vec(),
                        )
                    })
                } else {
                    None
                };
                self.notarize_vote(
                    vote.view().get(),
                    signer(vote.signer()),
                    vote.proposal.payload.0,
                    evidence,
                );
            }
            Activity::Nullify(vote) => {
                let evidence = if self.keep_votes.load(std::sync::atomic::Ordering::Relaxed) {
                    vote.attestation
                        .signature
                        .get()
                        .map(|signature| (vote.round.epoch().get(), signature.to_vec()))
                } else {
                    None
                };
                self.nullify_vote(vote.view().get(), signer(vote.signer()), evidence);
            }
            Activity::Finalize(vote) => self.finalize(vote.view().get(), signer(vote.signer())),
            Activity::Notarization(cert) => {
                let view = cert.view().get();
                self.certificate(view, |s| s.notarized = s.notarized.max(view));
            }
            Activity::Nullification(cert) => {
                let view = cert.view().get();
                self.certificate(view, |s| s.nullified = s.nullified.max(view));
            }
            Activity::Finalization(cert) => {
                let view = cert.view().get();
                self.certificate(view, |s| s.finalized = s.finalized.max(view));
            }
            _ => {}
        }
    }
}

/// `Blocker` that blocks nobody (as [`crate::p2p_bridge::NoopBlocker`]) but
/// counts, in [`Liveness`], what consensus discarded: a vote with a bad
/// signature, from a non-member, or signed by someone other than its sender,
/// and undecodable messages. It also counts every message of another epoch,
/// which honest members send around a handoff, so a real blocker here would
/// cut them off; the batcher's discard summary tells these apart.
pub struct CountingBlocker {
    liveness: Option<Arc<Liveness>>,
}

impl CountingBlocker {
    pub fn new(liveness: Option<Arc<Liveness>>) -> Self {
        Self { liveness }
    }
}

impl Clone for CountingBlocker {
    fn clone(&self) -> Self {
        Self {
            liveness: self.liveness.clone(),
        }
    }
}

impl commonware_p2p::Blocker for CountingBlocker {
    type PublicKey = FalconPublicKey;
    fn block(&mut self, peer: FalconPublicKey) -> Feedback {
        if let Some(liveness) = self.liveness.as_ref() {
            liveness.blocked(peer);
        }
        Feedback::Ok
    }
}

/// `Reporter` over a [`FrameFinalizer`]; maps simplex activities to the
/// candidate-write / commit / equivocation hooks.
pub struct FalconReporter<Fin: FrameFinalizer> {
    finalizer: Arc<Fin>,
    store: BlockStore,
    liveness: Option<Arc<Liveness>>,
    late: Option<Arc<crate::late_finalize::LateFinalizes>>,
}

impl<Fin: FrameFinalizer> Clone for FalconReporter<Fin> {
    fn clone(&self) -> Self {
        Self {
            finalizer: self.finalizer.clone(),
            store: self.store.clone(),
            liveness: self.liveness.clone(),
            late: self.late.clone(),
        }
    }
}

impl<Fin: FrameFinalizer> FalconReporter<Fin> {
    pub fn new(finalizer: Arc<Fin>, store: BlockStore) -> Self {
        Self {
            finalizer,
            store,
            liveness: None,
            late: None,
        }
    }

    /// Also keep every finalize vote, notarization and finalization in
    /// `late`, which extends the certificates published to GLOBAL.
    pub fn with_late_finalizes(
        mut self,
        late: Option<Arc<crate::late_finalize::LateFinalizes>>,
    ) -> Self {
        self.late = late;
        self
    }

    /// Also record every vote and certificate in `liveness`, which reads the
    /// bodies behind notarize votes from this reporter's store.
    pub fn with_liveness(mut self, liveness: Option<Arc<Liveness>>) -> Self {
        if let Some(liveness) = liveness.as_ref() {
            liveness.bind_blocks(&self.store);
        }
        self.liveness = liveness;
        self
    }

    /// The body a certificate of `view` names, and whether this node verified
    /// it: the body it verified or built, else the first held body the
    /// finalizer authenticates ([`FrameFinalizer::authenticates`]). The first
    /// body that arrived under `digest` may be another member's, sent ahead of
    /// the leader's.
    fn certified_body(&self, view: u64, digest: &Digest) -> (Option<Vec<u8>>, bool) {
        match self.store.get_with_verification(digest) {
            Some((bytes, true)) => (Some(bytes), true),
            Some(_) => (
                self.store
                    .candidates(digest)
                    .into_iter()
                    .find(|bytes| self.finalizer.authenticates(view, digest, bytes)),
                false,
            ),
            None => (None, false),
        }
    }
}

impl<Fin: FrameFinalizer> Reporter for FalconReporter<Fin> {
    type Activity = FalconActivity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Some(liveness) = self.liveness.as_ref() {
            liveness.observe(&activity);
        }
        match activity {
            Activity::Notarization(n) => {
                let digest = n.proposal.payload;
                let view: u64 = n.proposal.round.view().get();
                self.finalizer.on_votes(view, true);
                if let Some(late) = self.late.as_ref() {
                    late.notarized(view, std::time::Instant::now());
                }
                self.store.certified(&digest, view);
                let (bytes, _) = self.certified_body(view, &digest);
                self.finalizer.on_notarized(view, digest, bytes);
            }
            Activity::Certification(n) => {
                self.store
                    .certified(&n.proposal.payload, n.proposal.round.view().get());
            }
            Activity::Nullification(n) => {
                self.store.observe_certificate(n.round.view().get());
            }
            Activity::Finalization(f) => {
                let digest = f.proposal.payload;
                let view: u64 = f.proposal.round.view().get();
                self.finalizer.on_votes(view, true);
                // Before the finalizer can hand the certificate to the
                // engine, which asks for its window.
                if let Some(late) = self.late.as_ref() {
                    late.finalized(&f, std::time::Instant::now());
                }
                self.store.certified(&digest, view);
                // Distinguish "we sealed the exact validated/built bytes" from
                // "we only learned the finalization cert" (bytes present but
                // never locally verified) — the finalizer needs it to decide
                // whether to trust the local bytes or re-fetch.
                let (bytes, locally_verified) = self.certified_body(view, &digest);
                // Serialize the finalization certificate (proposal + Falcon
                // quorum cert) so the finalizer can carry it into a coverage
                // bundle for global-level reward verification.
                let cert = Some(crate::app_cert::encode_finalization(&f));
                self.finalizer
                    .on_finalized(view, digest, bytes, cert, locally_verified);
                // Views far below this one, and below what a finalizer still
                // holds (`BlockStore::hold_from`), leave the store's window.
                self.store.finalized(view);
            }
            Activity::ConflictingNotarize(_)
            | Activity::ConflictingFinalize(_)
            | Activity::NullifyFinalize(_) => {
                self.finalizer.on_equivocation(0);
            }
            Activity::Notarize(vote) => {
                self.finalizer
                    .on_votes(vote.proposal.round.view().get(), false);
            }
            // Each member's first finalize vote of a view, unverified: one
            // that missed the certificate can still sign the copy published
            // to GLOBAL.
            Activity::Finalize(vote) => {
                if let Some(late) = self.late.as_ref() {
                    late.vote(vote, std::time::Instant::now());
                }
            }
            // Other votes are not surfaced to the Quilibrium layer (simplex
            // handles quorum internally).
            _ => {}
        }
        Feedback::Ok
    }
}

#[cfg(test)]
mod block_store_seal_tests {
    use super::*;

    fn digest(byte: u8) -> Digest {
        digest_from_identity([byte; 32])
    }

    /// A later different body never replaces the first: it waits beside it,
    /// up to the alternate cap, until a body is sealed.
    #[test]
    fn later_bodies_wait_beside_the_first() {
        let store = BlockStore::new();
        let block = digest(4);
        let bodies: [&[u8]; 4] = [b"first", b"second", b"first", b"second"];
        for body in bodies {
            store.put(block, body.to_vec());
        }
        assert_eq!(store.get(&block), Some(b"first".to_vec()));
        assert_eq!(
            store.get_with_verification(&block),
            Some((b"first".to_vec(), false))
        );
        assert_eq!(
            store.candidates(&block),
            vec![b"first".to_vec(), b"second".to_vec()],
            "a repeated body is held once"
        );
        for n in 0..10u8 {
            store.put(block, vec![n]);
        }
        let held = store.candidates(&block);
        assert_eq!(held.len(), 1 + MAX_UNATTRIBUTED_ALTERNATES);
        assert_eq!(held[..3], [b"first".to_vec(), b"second".to_vec(), vec![0]]);
        assert_eq!(store.usage(), (1, held.iter().map(Vec::len).sum::<usize>()));
        assert_eq!(
            store.candidates_bounded(&block, 1),
            held[2..].to_vec(),
            "oversized bodies are not copied"
        );
        store.seal(block, b"second".to_vec());
        store.put(block, b"first".to_vec());
        store.put_from(block, b"third".to_vec(), b"member");
        assert_eq!(store.candidates(&block), vec![b"second".to_vec()]);
        assert_eq!(store.usage(), (1, 6));
        assert!(store.candidates(&digest(5)).is_empty());
    }

    /// Each member's first body under a digest is held and its later ones
    /// are not, so one member's bodies never crowd out another's; all
    /// bodies stop at the per-digest ceiling.
    #[test]
    fn each_member_holds_one_body_per_digest() {
        let store = BlockStore::new();
        let block = digest(6);
        for n in 0..10u8 {
            store.put_from(block, vec![n], b"member");
        }
        store.put_from(block, b"leader".to_vec(), b"leader");
        store.put_from(block, b"again".to_vec(), b"leader");
        store.put_from(block, vec![0], b"other");
        assert_eq!(
            store.candidates(&block),
            vec![vec![0], b"leader".to_vec()],
            "the first body of each member, a repeated body once"
        );
        for n in 0..100u32 {
            store.put_from(block, n.to_be_bytes().to_vec(), &n.to_be_bytes());
        }
        assert_eq!(store.candidates(&block).len(), MAX_BODIES_PER_DIGEST);
        store.put(block, b"unattributed".to_vec());
        assert_eq!(store.candidates(&block).len(), MAX_BODIES_PER_DIGEST);
    }

    #[test]
    fn unverified_candidates_are_distinguished_from_verified_blocks() {
        let store = BlockStore::new();
        let block = digest(1);
        store.put(block, b"candidate".to_vec());
        assert_eq!(store.get(&block), Some(b"candidate".to_vec()));
        assert_eq!(
            store.get_with_verification(&block),
            Some((b"candidate".to_vec(), false))
        );
    }

    #[test]
    fn verified_bytes_cannot_be_substituted() {
        let store = BlockStore::new();
        let block = digest(2);
        let verified = b"committee-validated bytes".to_vec();
        store.put(block, verified.clone());
        store.seal(block, verified.clone());
        // A later peer `put` at the same digest must NOT overwrite the sealed value.
        store.put(block, b"same digest, substituted body".to_vec());
        assert_eq!(store.get(&block), Some(verified.clone()));
        assert_eq!(store.get_with_verification(&block), Some((verified, true)));
    }

    #[test]
    fn sealing_uses_the_bytes_that_were_validated() {
        let store = BlockStore::new();
        let block = digest(3);
        let validated = b"validated candidate".to_vec();
        store.put(block, validated.clone());
        // Model peer ingress racing between the Automaton's read and the end of
        // application validation: `seal` freezes the clone that was actually
        // checked, not whichever candidate is currently stored.
        store.put(block, b"racing replacement".to_vec());
        store.seal(block, validated.clone());
        assert_eq!(store.get_with_verification(&block), Some((validated, true)));
    }

    /// A forward ships only a body this node verified: the first body held
    /// under a digest may be another member's, sent ahead of the leader's.
    #[test]
    fn a_forward_ships_only_a_verified_body() {
        use commonware_consensus::types::{Epoch, Round, View};
        #[derive(Default)]
        struct Shipped(Mutex<Vec<Vec<u8>>>);
        impl FrameSink for Shipped {
            fn broadcast(&self, _: Digest, bytes: Vec<u8>, _: Recipients<FalconPublicKey>) {
                self.0.lock().push(bytes);
            }
        }
        let store = BlockStore::new();
        let block = digest(9);
        store.put_from(block, b"other".to_vec(), b"member");
        store.put_from(block, b"leader".to_vec(), b"leader");
        let sink = Arc::new(Shipped::default());
        let mut relay = FalconRelay::new(sink.clone(), store.clone());
        let forward = || Plan::Forward {
            round: Round::new(Epoch::new(0), View::new(1)),
            recipients: Recipients::Some(Vec::new()),
        };
        assert!(matches!(
            relay.broadcast(block, forward()),
            Feedback::Closed
        ));
        assert!(sink.0.lock().is_empty(), "no unverified body is forwarded");
        store.seal(block, b"leader".to_vec());
        assert!(matches!(relay.broadcast(block, forward()), Feedback::Ok));
        assert_eq!(*sink.0.lock(), vec![b"leader".to_vec()]);
    }

    /// Only this node's own proposal reaches the sink as one, with its view:
    /// a forwarded block is another leader's.
    #[test]
    fn only_an_own_proposal_is_shipped_with_its_view() {
        use commonware_consensus::types::{Epoch, Round, View};
        #[derive(Default)]
        struct Shipped(Mutex<Vec<Option<u64>>>);
        impl FrameSink for Shipped {
            fn broadcast(&self, _: Digest, _: Vec<u8>, _: Recipients<FalconPublicKey>) {
                self.0.lock().push(None);
            }
            fn propose(&self, view: u64, _: Digest, _: Vec<u8>) {
                self.0.lock().push(Some(view));
            }
        }
        let store = BlockStore::new();
        let block = digest(9);
        store.seal(block, b"own".to_vec());
        let sink = Arc::new(Shipped::default());
        let mut relay = FalconRelay::new(sink.clone(), store);
        let round = Round::new(Epoch::new(0), View::new(7));
        relay.broadcast(block, Plan::Propose { round });
        let recipients = Recipients::Some(Vec::new());
        relay.broadcast(block, Plan::Forward { round, recipients });
        assert_eq!(
            *sink.0.lock(),
            [Some(7), None],
            "OWN PROPOSAL UNMARKED: the sink cannot tell the leader's own send"
        );
    }
}

#[cfg(test)]
mod block_store_bound_tests {
    use super::*;

    fn digest_n(n: u32) -> Digest {
        let mut identity = [0u8; 32];
        identity[..4].copy_from_slice(&n.to_be_bytes());
        identity[31] = 0xb5;
        digest_from_identity(identity)
    }

    fn held(store: &BlockStore, digests: impl IntoIterator<Item = u32>) -> usize {
        digests
            .into_iter()
            .filter(|n| store.get(&digest_n(*n)).is_some())
            .count()
    }

    /// Candidate bytes are capped as well as their count.
    #[test]
    fn candidate_bytes_are_capped() {
        let limits = BlockStoreLimits {
            max_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for n in 1..=100 {
            store.put(digest_n(n), vec![3; 4 << 10]);
        }
        assert_eq!(store.usage(), (16, 64 << 10));
        assert_eq!(held(&store, 85..=100), 16);
    }

    /// A certificate vouches for one body under its digest, not for the
    /// others members deliver under it: those have a cap of their own, and
    /// the oldest views' go first, while every certified digest keeps its
    /// first body. Candidates do not evict them.
    #[test]
    fn bodies_beside_a_certified_one_are_capped() {
        let limits = BlockStoreLimits {
            max_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for n in 1..=32u32 {
            let block = digest_n(n);
            store.certified(&block, u64::from(n));
            store.put_from(block, vec![1; 1 << 10], b"leader");
            store.put_from(block, vec![2; 16 << 10], b"member");
        }
        let (blocks, bytes) = store.usage();
        assert_eq!(blocks, 32, "every certified digest keeps its first body");
        assert!(
            bytes <= (32 << 10) + (64 << 10),
            "bodies beside certified ones escape their cap: {bytes} bytes held"
        );
        assert_eq!(store.candidates(&digest_n(32)).len(), 2);
        assert_eq!(store.candidates(&digest_n(1)), vec![vec![1; 1 << 10]]);
        store.seal(digest_n(32), vec![2; 16 << 10]);
        assert_eq!(store.usage(), (32, (31 << 10) + (16 << 10) + (48 << 10)));
        for n in 100..=200 {
            store.put(digest_n(n), vec![3; 4 << 10]);
        }
        assert_eq!(held(&store, 185..=200), 16);
        assert_eq!(
            store.candidates(&digest_n(31)).len(),
            2,
            "candidates evicted a body beside a certified one"
        );
    }

    /// Bodies members deliver beside certified digests this node never
    /// verified fill only their own budget: a member that keeps it full
    /// cannot make the store evict each new proposal's body on arrival, before
    /// the voter checks it.
    #[test]
    fn bodies_beside_certified_ones_never_evict_a_new_proposal() {
        let limits = BlockStoreLimits {
            max_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for n in 1..=32u32 {
            let block = digest_n(n);
            store.certified(&block, u64::from(n));
            store.put_from(block, vec![1; 1 << 10], b"leader");
            store.put_from(block, vec![2; 16 << 10], b"member");
        }
        assert_eq!(store.candidates(&digest_n(32)).len(), 2, "rig check");
        for n in 100..=104u32 {
            let proposal = digest_n(n);
            store.put_from(proposal, vec![3; 4 << 10], b"leader");
            assert_eq!(
                store.candidates(&proposal),
                vec![vec![3; 4 << 10]],
                "the proposal's body was crowded out by bodies beside certified ones"
            );
        }
    }

    /// A certificate naming a candidate moves its alternates under the cap of
    /// those beside certified blocks at once, not at the next delivery.
    #[test]
    fn a_certificate_holds_a_candidates_alternates_to_their_cap() {
        let limits = BlockStoreLimits {
            max_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for n in 1..=4u32 {
            let block = digest_n(n);
            store.certified(&block, u64::from(n));
            store.put_from(block, vec![1; 1 << 10], b"leader");
            store.put_from(block, vec![2; 15 << 10], b"member");
        }
        let late = digest_n(5);
        store.put_from(late, vec![1; 1 << 10], b"leader");
        store.put_from(late, vec![2; 16 << 10], b"member");
        assert_eq!(store.usage(), (5, (5 << 10) + (76 << 10)), "rig check");
        store.certified(&late, 5);
        assert_eq!(
            store.candidates(&digest_n(1)).len(),
            1,
            "a certificate left the bodies beside certified ones over their cap"
        );
        assert_eq!(store.candidates(&late).len(), 2);
        assert_eq!(store.usage(), (5, (5 << 10) + (61 << 10)));
    }

    /// Over the byte cap, the bodies beside certified ones go before a new
    /// proposal's body, oldest view first.
    #[test]
    fn over_the_byte_cap_bodies_beside_certified_ones_go_first() {
        let limits = BlockStoreLimits {
            max_bytes: 40 << 10,
            max_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for n in 1..=2u32 {
            let block = digest_n(n);
            store.certified(&block, u64::from(n));
            store.put_from(block, vec![1; 1 << 10], b"leader");
            store.put_from(block, vec![2; 16 << 10], b"member");
        }
        assert_eq!(store.usage(), (2, 34 << 10), "rig check");
        store.put_from(digest_n(3), vec![3; 8 << 10], b"leader");
        assert_eq!(
            store.candidates(&digest_n(3)),
            vec![vec![3; 8 << 10]],
            "the proposal's body was crowded out by bodies beside certified ones"
        );
        assert_eq!(store.candidates(&digest_n(1)).len(), 1);
        assert_eq!(store.candidates(&digest_n(2)).len(), 2);
        assert_eq!(store.usage(), (3, 26 << 10));
    }

    /// A finalization drops the blocks more than `keep_views` below it and
    /// keeps the rest, certified or not.
    #[test]
    fn finalization_drops_only_blocks_below_the_window() {
        let limits = BlockStoreLimits {
            keep_views: 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for view in 1..=30u32 {
            store.observe_certificate(view.into());
            store.put(digest_n(view), vec![view as u8; 8]);
            if view % 2 == 0 {
                store.certified(&digest_n(view), view.into());
            }
        }
        store.finalized(30);
        assert_eq!(held(&store, 1..=19), 0);
        assert_eq!(held(&store, 20..=30), 11);
        assert_eq!(store.usage(), (11, 88));
        // An older finalization reported late prunes nothing more.
        store.finalized(25);
        assert_eq!(store.usage().0, 11);
    }

    /// A block restored at startup, before any certificate, takes the view
    /// of the first one, so that finalization does not drop it.
    #[test]
    fn blocks_restored_before_any_certificate_survive_the_first_finalization() {
        let limits = BlockStoreLimits {
            keep_views: 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        store.put(digest_n(1), vec![1; 8]);
        store.seal(digest_n(2), vec![2; 8]);
        store.finalized(500);
        assert_eq!(held(&store, 1..=2), 2);
        store.finalized(600);
        assert_eq!(held(&store, 1..=2), 0);
    }

    /// Over the byte cap, vouched blocks of old views go first, then
    /// candidates; verified or certified blocks of the latest views stay even
    /// when they alone exceed the cap.
    #[test]
    fn over_the_byte_cap_recent_vouched_blocks_stay() {
        let limits = BlockStoreLimits {
            keep_views: 1000,
            protected_views: 2,
            max_bytes: 10 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        store.observe_certificate(1);
        store.seal(digest_n(1), vec![1; 3 << 10]);
        store.observe_certificate(10);
        store.seal(digest_n(2), vec![2; 3 << 10]);
        store.put(digest_n(3), vec![3; 2 << 10]);
        store.put(digest_n(4), vec![4; 2 << 10]);
        assert_eq!(held(&store, 1..=4), 4);
        // The verified block of view 1 (below the protected views) goes
        // before a candidate of the latest view.
        store.certified(&digest_n(4), 10);
        store.put(digest_n(5), vec![5; 2 << 10]);
        assert!(store.get(&digest_n(1)).is_none());
        assert_eq!(held(&store, [2, 3, 4, 5]), 4);
        // Room for a recent verified block: with no block of an old view
        // left, the candidates go; a certified one is vouched for and stays.
        store.seal(digest_n(6), vec![6; 4 << 10]);
        assert_eq!(held(&store, [1, 3, 5]), 0);
        assert_eq!(held(&store, [2, 4, 6]), 3);
        // Protected blocks alone may exceed the cap.
        store.seal(digest_n(7), vec![7; 4 << 10]);
        assert_eq!(held(&store, [2, 4, 6, 7]), 4);
        assert_eq!(store.usage(), (4, 13 << 10));
    }

    /// About the average GLOBAL frame its limits were first sized for.
    const AVERAGE_GLOBAL_FRAME: usize = 4_300_000;

    /// GLOBAL frames twice the average: its window's verified frames alone
    /// pass GLOBAL's byte cap while no finalization moves the window.
    const GLOBAL_FRAME: usize = 2 * AVERAGE_GLOBAL_FRAME;

    /// Seal and certify a frame of `GLOBAL_FRAME` bytes for each view, each
    /// finalized in turn, as GLOBAL's own verified frames.
    fn fill_verified(store: &BlockStore, views: std::ops::RangeInclusive<u32>) {
        fill_frames(store, views, GLOBAL_FRAME);
    }

    /// [`fill_verified`] with frames of `frame` bytes.
    fn fill_frames(store: &BlockStore, views: std::ops::RangeInclusive<u32>, frame: usize) {
        for view in views {
            store.observe_certificate(view.into());
            store.seal(digest_n(view), vec![0; frame]);
            store.certified(&digest_n(view), view.into());
            store.finalized(view.into());
        }
    }

    /// About GLOBAL's average frame once its frames grew (7.6 to 9 MB).
    const GROWN_GLOBAL_FRAME: usize = 9_000_000;

    /// The largest GLOBAL frame.
    const MAX_GLOBAL_FRAME: usize = 16 << 20;

    /// GLOBAL's frames grew past twice the size its window of views was
    /// sized for, and may grow to the largest frame. Over two windows of
    /// views of each size, and with members filling the candidate budget,
    /// the store must stay below three quarters of its byte cap, where it
    /// warns, and keep every verified frame of the protected views and the
    /// leader's new proposal: a window of 9 MB frames filled the cap, which
    /// then evicted at every frame.
    #[test]
    fn global_window_of_grown_frames_stays_below_the_warn_mark() {
        let limits = BlockStoreLimits::global();
        let warn = limits.max_bytes / 4 * 3;
        let window = limits.keep_views as u32;
        let last = 2 * window;
        for frame in [AVERAGE_GLOBAL_FRAME, GROWN_GLOBAL_FRAME, MAX_GLOBAL_FRAME] {
            let store = BlockStore::with_limits(limits, "GLOBAL");
            for view in 1..=last {
                fill_frames(&store, view..=view, frame);
                let bytes = store.usage().1;
                if view == 1 {
                    println!("REACH global-window");
                }
                assert!(
                    bytes <= warn,
                    "GLOBAL-WINDOW: {bytes} bytes of {frame}-byte frames at view {view} pass \
                     three quarters of GLOBAL's byte cap ({warn})"
                );
            }
            // Members fill the candidate budget, each to its quota of the
            // view; then the leader's proposal arrives.
            let quota = limits.max_sender_candidate_bytes / frame;
            let budget = limits.max_candidate_bytes / frame;
            let made_up = |member: u32, n: u32| 10_000 + 100 * member + n;
            for member in 0..budget.div_ceil(quota) as u32 {
                for n in 0..quota as u32 {
                    store.put_from(
                        digest_n(made_up(member, n)),
                        vec![0; frame],
                        &member.to_be_bytes(),
                    );
                }
            }
            let proposal = digest_n(last + 1);
            store.put_from(proposal, vec![1; frame], b"leader");
            let leader_held = store
                .get(&proposal)
                .is_some_and(|body| body.len() == frame && body.iter().all(|byte| *byte == 1));
            let members = budget.div_ceil(quota) as u32;
            let candidates = held(
                &store,
                (0..members).flat_map(|m| (0..quota as u32).map(move |n| made_up(m, n))),
            );
            assert_eq!(
                candidates + usize::from(leader_held),
                budget,
                "rig check: the candidate budget is full"
            );
            let bytes = store.usage().1;
            assert!(
                bytes <= warn,
                "GLOBAL-WINDOW: {bytes} bytes of {frame}-byte frames and candidates pass three \
                 quarters of GLOBAL's byte cap ({warn})"
            );
            let floor = last - limits.protected_views as u32;
            assert_eq!(
                held(&store, floor..=last) as u32,
                last - floor + 1,
                "GLOBAL-WINDOW: a verified {frame}-byte frame of the protected views went"
            );
            assert!(
                leader_held,
                "LIVENESS: {frame}-byte frames evicted the leader's new proposal"
            );
        }
    }

    /// Seal and certify a frame of `frame` bytes for each view while
    /// finalization lags: no finalization names them.
    fn fill_certified(store: &BlockStore, views: std::ops::RangeInclusive<u32>, frame: usize) {
        for view in views {
            store.observe_certificate(view.into());
            store.seal(digest_n(view), vec![0; frame]);
            store.certified(&digest_n(view), view.into());
        }
    }

    /// GLOBAL's history of `MAX_GLOBAL_FRAME` frames finalized to view
    /// `finalized`, then the frames of the next `lag + 1` views certified
    /// and the first of them finalized: its finalization leaves `lag`
    /// certified frames above it. Returns the store, the history still held
    /// before that finalization, and the newly finalized view.
    fn lag_finalization(lag: u32) -> (BlockStore, usize, u32) {
        let limits = BlockStoreLimits::global();
        let finalized = 2 * limits.keep_views as u32;
        let next = finalized + 1;
        let store = BlockStore::with_limits(limits, "GLOBAL");
        fill_frames(&store, 1..=finalized, MAX_GLOBAL_FRAME);
        fill_certified(&store, next..=next + lag, MAX_GLOBAL_FRAME);
        let history = held(&store, 1..=finalized);
        assert_eq!(
            held(&store, next..=next + lag) as u32,
            lag + 1,
            "rig check: every certified frame held before {next} finalizes"
        );
        assert!(history > 0, "rig check: finalized history to trim");
        println!("REACH global-lag {lag}");
        store.finalized(next.into());
        (store, history, next)
    }

    /// While finalization lags, the byte budget trims finalized frames
    /// only: a certified frame above the finalized view is one its own
    /// finalization still reads. Trimmed at the certified view's protected
    /// floor, 16 MiB frames 40 views behind lost the next frames to
    /// finalize, which then waited on peers.
    #[test]
    fn lagging_finalization_keeps_every_unfinalized_certified_frame() {
        let lag = 40;
        let (store, _, next) = lag_finalization(lag);
        let unfinalized = held(&store, next + 1..=next + lag) as u32;
        assert_eq!(
            unfinalized,
            lag,
            "GLOBAL-LAG: {} of {lag} certified 16 MiB frames above finalized view {next} went",
            lag - unfinalized
        );
        assert!(
            store.get(&digest_n(next)).is_some(),
            "GLOBAL-LAG: the frame of finalized view {next} went"
        );
        assert_eq!(
            held(&store, 1..next),
            0,
            "the trim leaves finalized history while the store is past its byte budget"
        );
    }

    /// At a lag of exactly 32 views, the protected views' floor is the
    /// finalized view; at 33 it is above it, and the trim must stop at the
    /// finalized view all the same, after every frame of the history below.
    #[test]
    fn trim_at_the_lag_edges_keeps_the_finalized_view_and_above() {
        for lag in [32, 33] {
            let (store, history, next) = lag_finalization(lag);
            let kept = held(&store, next..=next + lag) as u32;
            assert_eq!(
                kept,
                lag + 1,
                "GLOBAL-LAG: at a lag of {lag} views {} frames of finalized view {next} or \
                 above went",
                lag + 1 - kept
            );
            assert_eq!(
                held(&store, 1..next),
                0,
                "at a lag of {lag} views the trim left finalized history ({history} frames \
                 before)"
            );
        }
    }

    /// A store at exactly `keep_bytes` keeps every block; one byte past it,
    /// a finalization trims the oldest view's block, and its report names
    /// the blocks, bytes and floor of the trim for its line.
    #[test]
    fn trim_starts_one_byte_past_keep_bytes_and_reports_it() {
        let limits = BlockStoreLimits {
            keep_bytes: 8 << 10,
            protected_views: 2,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        fill_frames(&store, 1..=7, 1 << 10);
        let finalize = |view: u32, frame: usize| {
            store.observe_certificate(view.into());
            store.seal(digest_n(view), vec![0; frame]);
            store.certified(&digest_n(view), view.into());
            store
                .inner
                .lock()
                .finalize(view.into(), None)
                .and_then(|report| report.trim)
        };
        let trim = finalize(8, 1 << 10);
        println!("REACH window-trim");
        assert_eq!(
            store.usage(),
            (8, 8 << 10),
            "TRIM-EDGE: a block went at keep_bytes"
        );
        assert_eq!(trim, None, "TRIM-EDGE: a trim reported at keep_bytes");
        let trim = finalize(9, 1);
        assert_eq!(
            store.usage(),
            (8, (7 << 10) + 1),
            "TRIM-EDGE: one byte past keep_bytes, not the oldest block alone went"
        );
        assert_eq!(held(&store, 2..=9), 8);
        assert_eq!(
            trim,
            Some(WindowTrim {
                blocks: 1,
                bytes: 1 << 10,
                finalizations: 1,
                floor: 7,
                finalized: 9,
            }),
            "TRIM-EDGE: the trim's report"
        );
    }

    /// A member that is catching up stores a peer's body of a later view
    /// at its own certified view, only a lower bound of the block's view,
    /// until a certificate names it. Finalizations that pass that view past
    /// `keep_bytes` must leave the body: the next certificates need it, and
    /// trimmed, it was fetched from peers again.
    #[test]
    fn trim_past_keep_bytes_keeps_a_body_stored_at_an_old_view() {
        let limits = BlockStoreLimits {
            keep_bytes: 8 << 10,
            protected_views: 2,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        fill_frames(&store, 1..=4, 1 << 10);
        let early = digest_n(10);
        store.put_from(early, vec![7; 4 << 10], b"peer");
        let stored_view = || store.inner.lock().map.get(&early).map(|block| block.view);
        assert_eq!(
            stored_view(),
            Some(4),
            "rig check: the body is held at the certified view"
        );
        fill_frames(&store, 5..=8, 1 << 10);
        println!("REACH trim-early-body");
        let floor = store.inner.lock().eviction_floor().min(8);
        assert!(
            stored_view().is_none_or(|view| view < floor),
            "rig check: the body's view is below the trim's floor ({floor})"
        );
        assert!(
            held(&store, 1..=8) < 8,
            "rig check: the finalizations trimmed past keep_bytes"
        );
        store.certified(&early, 10);
        assert!(
            store
                .get(&early)
                .is_some_and(|body| body.len() == 4 << 10 && body.iter().all(|byte| *byte == 7)),
            "TRIM-EARLY: the trim took a peer's body stored at view 4 before its \
             certificate of view 10 arrived"
        );
    }

    /// GLOBAL trims at about every finalization once its frames grew: a
    /// steady stream of trimming finalizations logs one trim line per
    /// interval, the first at once, each summing the finalizations, blocks
    /// and bytes since the line before and naming the latest floor and
    /// finalized view.
    #[test]
    fn trimming_finalizations_log_one_line_per_interval() {
        let limits = BlockStoreLimits {
            keep_bytes: 4 << 10,
            protected_views: 2,
            ..BlockStoreLimits::default()
        };
        let mut blocks = Blocks::new(limits, "test".to_string());
        for view in 1..=4u32 {
            blocks.note_certificate(view.into());
            blocks.place(digest_n(view), vec![0; 1 << 10], true, None);
        }
        let start = std::time::Instant::now();
        let mut lines = Vec::new();
        // 180 finalizations, one a second, each over keep_bytes by one
        // frame: each trims the oldest view's.
        for view in 5..=184u32 {
            blocks.note_certificate(view.into());
            blocks.place(digest_n(view), vec![0; 1 << 10], true, None);
            let at = start + std::time::Duration::from_secs(u64::from(view - 5));
            if let Some(trim) = blocks
                .finalize_at(view.into(), None, at)
                .and_then(|report| report.trim)
            {
                lines.push((view, trim));
            }
        }
        println!("REACH trim-interval");
        assert_eq!(
            blocks.map.len(),
            4,
            "rig check: each finalization trimmed back to keep_bytes"
        );
        let trim = |finalizations: u64, finalized: u64| WindowTrim {
            finalizations,
            blocks: finalizations,
            bytes: finalizations << 10,
            floor: finalized - 2,
            finalized,
        };
        assert_eq!(
            lines.iter().map(|(view, _)| *view).collect::<Vec<_>>(),
            vec![5, 65, 125],
            "TRIM-INTERVAL: 180 trimming finalizations over 180 s gave {} trim lines",
            lines.len()
        );
        assert_eq!(
            lines.iter().map(|(_, trim)| *trim).collect::<Vec<_>>(),
            vec![trim(1, 5), trim(60, 65), trim(60, 125)],
            "TRIM-INTERVAL: a line's sums"
        );
        assert_eq!(
            blocks.trimmed.pending,
            Some(trim(59, 184)),
            "TRIM-INTERVAL: the trims since the last line"
        );
    }

    /// Whether `digest`'s body is the leader's frame of `GLOBAL_FRAME` ones.
    fn holds_leader_frame(store: &BlockStore, digest: &Digest) -> bool {
        store
            .get(digest)
            .is_some_and(|body| body.len() == GLOBAL_FRAME && body.iter().all(|byte| *byte == 1))
    }

    /// GLOBAL's verified frames fill its byte cap while finalization lags,
    /// no finalization moving the window. A new proposal's body must then
    /// not be the one evicted: the voter refused each proposal whose body it
    /// could not read.
    #[test]
    fn global_verified_frames_never_evict_a_new_proposal() {
        let limits = BlockStoreLimits::global();
        let store = BlockStore::with_limits(limits, "GLOBAL");
        let window = limits.keep_views as u32;
        fill_certified(&store, 1..=window, GLOBAL_FRAME);
        assert!(
            store.usage().1 + GLOBAL_FRAME > limits.max_bytes,
            "rig check: the byte cap binds"
        );
        let proposal = digest_n(window + 1);
        store.put_from(proposal, vec![1; GLOBAL_FRAME], b"leader");
        assert!(
            holds_leader_frame(&store, &proposal),
            "LIVENESS: verified frames of old views evicted the new proposal's body on arrival"
        );
        assert!(store.usage().1 <= limits.max_bytes);
        let floor = window - limits.protected_views as u32;
        assert_eq!(held(&store, floor..=window) as u32, window - floor + 1);
    }

    /// GLOBAL halted: nothing finalizes, so its window never moves, and the
    /// views go on by nullification while every proposal is refused (this
    /// node seals only its own). The verified frames notarized before the
    /// halt, while finalization lagged, fill the byte cap; each new
    /// proposal's body must still be held when it arrives, or the voters
    /// refuse it and the halt never ends.
    #[test]
    fn halted_global_never_evicts_a_new_proposal() {
        let limits = BlockStoreLimits::global();
        let store = BlockStore::with_limits(limits, "GLOBAL");
        let halt = limits.keep_views as u32;
        fill_certified(&store, 1..=halt, GLOBAL_FRAME);
        assert!(
            store.usage().1 + GLOBAL_FRAME > limits.max_bytes,
            "rig check: the byte cap binds"
        );
        for view in halt + 1..=3 * halt {
            let proposal = digest_n(10_000 + view);
            if view % 4 == 0 {
                store.seal(proposal, vec![0; GLOBAL_FRAME]);
            } else {
                store.put_from(proposal, vec![1; GLOBAL_FRAME], &(view % 4).to_be_bytes());
                assert!(
                    holds_leader_frame(&store, &proposal),
                    "LIVENESS: halted GLOBAL evicted the proposal of view {view} on arrival"
                );
            }
            store.observe_certificate(view.into());
            assert!(store.usage().1 <= limits.max_bytes);
        }
    }

    /// Over GLOBAL's byte cap, a member flooding made-up frames still loses
    /// only its own: its quota holds them per view, and with no block of an
    /// old view left to evict, its bodies go before the leader's proposal.
    #[test]
    fn over_the_global_byte_cap_a_flooding_members_frames_go_first() {
        let limits = BlockStoreLimits::global();
        let store = BlockStore::with_limits(limits, "GLOBAL");
        let window = limits.keep_views as u32;
        fill_certified(&store, 1..=window, GLOBAL_FRAME);
        let proposal = digest_n(1000);
        store.put_from(proposal, vec![1; GLOBAL_FRAME], b"leader");
        for n in 0..64u32 {
            store.put_from(digest_n(2000 + n), vec![0; GLOBAL_FRAME], b"member");
        }
        assert!(
            holds_leader_frame(&store, &proposal),
            "VULNERABLE: a member's made-up frames evicted the leader's proposal"
        );
        let quota = limits.max_sender_candidate_bytes / GLOBAL_FRAME;
        assert_eq!(held(&store, 2000..2064), quota);
        assert_eq!(held(&store, 2064 - quota as u32..2064), quota);
        let floor = window - limits.protected_views as u32;
        assert_eq!(held(&store, floor..=window) as u32, window - floor + 1);

        // Every verified frame protected: over the byte cap only candidates
        // can go, and the members holding the most lose theirs first.
        let limits = BlockStoreLimits {
            protected_views: 1 << 10,
            ..BlockStoreLimits::global()
        };
        let store = BlockStore::with_limits(limits, "GLOBAL");
        let views = (limits.max_bytes / GLOBAL_FRAME - 2 * quota) as u32;
        fill_verified(&store, 1..=views);
        store.put_from(proposal, vec![1; GLOBAL_FRAME], b"leader");
        for member in 0..4u32 {
            for n in 0..16u32 {
                let made_up = digest_n(3000 + 100 * member + n);
                store.put_from(made_up, vec![0; GLOBAL_FRAME], &member.to_be_bytes());
            }
        }
        assert!(store.usage().1 <= limits.max_bytes);
        let flooded = (0..4u32).flat_map(|member| 3000 + 100 * member..3016 + 100 * member);
        assert!(
            held(&store, flooded) < 4 * quota,
            "rig check: the byte cap reached the members' frames"
        );
        assert!(
            holds_leader_frame(&store, &proposal),
            "VULNERABLE: members' made-up frames evicted the leader's proposal over the byte cap"
        );
        assert_eq!(held(&store, 1..=views), views as usize);
    }

    /// A reader still taking finalized bodies holds the window at the lowest
    /// view it has to take; once it lets go, the next finalization prunes.
    #[test]
    fn a_hold_keeps_bodies_a_reader_has_not_taken() {
        let limits = BlockStoreLimits {
            keep_views: 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        let pending = Arc::new(std::sync::Mutex::new(Some(5u64)));
        let hold = pending.clone();
        store.hold_from(Arc::new(move || *hold.lock().unwrap()));
        for view in 1..=30u32 {
            store.observe_certificate(view.into());
            store.put(digest_n(view), vec![view as u8; 8]);
            store.certified(&digest_n(view), view.into());
        }
        store.finalized(30);
        assert_eq!(held(&store, 1..=30), 30);
        *pending.lock().unwrap() = None;
        store.finalized(31);
        assert_eq!(held(&store, 1..=20), 0);
        assert_eq!(held(&store, 21..=30), 10);
    }

    /// Over the byte cap, a reader's hold keeps the finalized bodies it has
    /// still to take, and only those: the ones it took go before a new
    /// proposal's body, as with no reader, or each proposal was evicted on
    /// arrival and refused until the reader caught up.
    #[test]
    fn over_the_byte_cap_a_hold_keeps_only_bodies_the_reader_has_not_taken() {
        let limits = BlockStoreLimits {
            keep_views: 10,
            protected_views: 2,
            max_bytes: 32 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        let pending = Arc::new(std::sync::Mutex::new(Some(15u64)));
        let hold = pending.clone();
        store.hold_from(Arc::new(move || *hold.lock().unwrap()));
        for view in 1..=30u32 {
            store.observe_certificate(view.into());
            store.seal(digest_n(view), vec![view as u8; 1 << 10]);
            store.certified(&digest_n(view), view.into());
            store.finalized(view.into());
        }
        assert_eq!(
            store.usage(),
            (26, 26 << 10),
            "rig check: views 5 to 30 held"
        );
        // The reader lags: nothing more finalizes while views go on, and
        // each proposal is verified and certified after it arrives.
        for view in 31..=40u32 {
            store.observe_certificate(view.into());
            let proposal = digest_n(1000 + view);
            store.put_from(proposal, vec![0xaa; 1 << 10], b"leader");
            assert_eq!(
                store.get(&proposal),
                Some(vec![0xaa; 1 << 10]),
                "LIVENESS: with a reader's hold, the proposal of view {view} was evicted on \
                 arrival while bodies the reader took were held"
            );
            store.seal(proposal, vec![0xaa; 1 << 10]);
            store.certified(&proposal, view.into());
        }
        // A member floods made-up candidates: the bodies the reader took
        // go, then the member's own, never one the reader has still to take.
        store.observe_certificate(41);
        let proposal = digest_n(1041);
        store.put_from(proposal, vec![0xaa; 1 << 10], b"leader");
        for n in 0..8u32 {
            store.put_from(digest_n(2000 + n), vec![0xbb; 1 << 10], b"member");
        }
        assert_eq!(
            held(&store, 15..=30),
            16,
            "HOLD: a finalized body the reader has still to take was evicted over the byte cap"
        );
        assert_eq!(store.get(&proposal), Some(vec![0xaa; 1 << 10]));
        assert_eq!(
            held(&store, 1..=14),
            0,
            "the bodies the reader took went first"
        );
        assert_eq!(held(&store, 1031..=1040), 10);
        assert_eq!(held(&store, 2000..2008), 5);
        assert_eq!(store.usage(), (32, 32 << 10));
    }

    /// Over the block and byte caps at once, the blocks of views below the
    /// protected ones go before a new proposal's body, as over the byte cap
    /// alone.
    #[test]
    fn over_both_caps_blocks_of_old_views_go_before_a_new_proposal() {
        let limits = BlockStoreLimits {
            keep_views: 1000,
            protected_views: 2,
            max_blocks: 16,
            max_bytes: 16 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for view in 1..=16u32 {
            store.observe_certificate(view.into());
            store.seal(digest_n(view), vec![view as u8; 1 << 10]);
            store.certified(&digest_n(view), view.into());
        }
        assert_eq!(store.usage(), (16, 16 << 10), "rig check: at both caps");
        for view in 17..=40u32 {
            store.observe_certificate(view.into());
            let proposal = digest_n(view);
            store.put_from(proposal, vec![0xaa; 1 << 10], b"leader");
            assert_eq!(
                store.get(&proposal),
                Some(vec![0xaa; 1 << 10]),
                "LIVENESS: over both caps, the proposal of view {view} was evicted on arrival"
            );
            store.seal(proposal, vec![0xaa; 1 << 10]);
            store.certified(&proposal, view.into());
            assert_eq!(store.usage(), (16, 16 << 10));
        }
        assert_eq!(held(&store, 25..=40), 16);
    }

    /// Past three quarters of its byte cap a store warns at once, then at
    /// most once a minute until it is back at five eighths, and says so:
    /// an operator sees it nearing the cap before it evicts verified blocks.
    #[test]
    fn a_store_nearing_its_byte_cap_warns_at_once_then_once_a_minute() {
        let limits = BlockStoreLimits {
            max_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let mut blocks = Blocks::new(limits, "test".to_string());
        let start = std::time::Instant::now();
        let secs = std::time::Duration::from_secs;
        let line = |blocks: &mut Blocks, at: u64| {
            blocks
                .cap_report(start + secs(at))
                .and_then(|report| report.pressure)
        };
        for n in 1..=4u32 {
            blocks.place(digest_n(n), vec![0; 12 << 10], true, None);
        }
        assert_eq!(
            line(&mut blocks, 0),
            None,
            "NEAR-CAP: warned at three quarters"
        );
        blocks.place(digest_n(5), vec![0; 1 << 10], true, None);
        assert_eq!(
            line(&mut blocks, 0),
            Some(PressureLine::Above {
                lasted: secs(0),
                peak: 49 << 10,
            }),
            "NEAR-CAP: no warn past three quarters of the byte cap"
        );
        assert_eq!(
            line(&mut blocks, 59),
            None,
            "NEAR-CAP: warned twice in a minute"
        );
        blocks.place(digest_n(6), vec![0; 2 << 10], true, None);
        assert_eq!(
            line(&mut blocks, 60),
            Some(PressureLine::Above {
                lasted: secs(60),
                peak: 51 << 10,
            }),
            "NEAR-CAP: no warn a minute later"
        );
        blocks.take(&digest_n(6));
        blocks.take(&digest_n(5));
        assert_eq!(blocks.bytes, 48 << 10);
        assert_eq!(
            line(&mut blocks, 61),
            None,
            "NEAR-CAP: back above five eighths"
        );
        blocks.take(&digest_n(1));
        assert_eq!(
            line(&mut blocks, 62),
            Some(PressureLine::Cleared {
                lasted: secs(62),
                peak: 51 << 10,
            }),
            "NEAR-CAP: no line once back at five eighths"
        );
        assert_eq!(
            line(&mut blocks, 63),
            None,
            "NEAR-CAP: said twice it was back"
        );
        // Past the mark again within a minute of the last warn: the next
        // one waits for the minute.
        blocks.place(digest_n(7), vec![0; 13 << 10], true, None);
        assert_eq!(
            line(&mut blocks, 70),
            None,
            "NEAR-CAP: warned twice in a minute"
        );
        assert_eq!(
            line(&mut blocks, 120),
            Some(PressureLine::Above {
                lasted: secs(50),
                peak: 49 << 10,
            }),
            "NEAR-CAP: no warn a minute after the last"
        );
    }

    /// A body that arrives after a certificate named it is stored as a
    /// certified block, not as an evictable candidate.
    #[test]
    fn a_body_arriving_after_its_certificate_is_kept_as_certified() {
        let limits = BlockStoreLimits {
            max_candidate_blocks: 4,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        store.observe_certificate(10);
        store.certified(&digest_n(1), 10);
        store.put(digest_n(1), vec![1; 8]);
        for n in 2..=20 {
            store.put(digest_n(n), vec![2; 8]);
        }
        assert_eq!(
            store.get_with_verification(&digest_n(1)),
            Some((vec![1; 8], false))
        );
        assert_eq!(held(&store, 2..=20), 4);
    }

    /// A member writes the header its digest hashes, so it can make up
    /// digests at will. However many or large its made-up candidates of a
    /// view are, they go before the leader's proposal of that view.
    #[test]
    fn one_members_made_up_candidates_never_evict_the_leaders_proposal() {
        let limits = BlockStoreLimits {
            max_candidate_blocks: 4,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        let proposal = digest_n(1);
        store.put_from(proposal, b"leader".to_vec(), b"leader");
        for i in 0..1024u32 {
            store.put_from(digest_n(1000 + i), vec![i as u8; 1], b"member");
        }
        assert_eq!(
            store.candidates(&proposal),
            vec![b"leader".to_vec()],
            "VULNERABLE: the leader's proposal was evicted by one member's made-up candidates"
        );
        assert_eq!(store.usage().0, 4);
        let limits = BlockStoreLimits {
            max_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        store.put_from(proposal, vec![1; 16 << 10], b"leader");
        for i in 0..8u32 {
            store.put_from(digest_n(2000 + i), vec![2; 16 << 10], b"member");
        }
        assert_eq!(
            store.candidates(&proposal),
            vec![vec![1; 16 << 10]],
            "VULNERABLE: the leader's proposal was evicted by one member's made-up candidates of \
             the largest size"
        );
        assert_eq!(store.usage(), (4, 64 << 10));
    }

    /// A certificate keeps a block it names until its view leaves the
    /// window. A member re-sending a body under each certified digest this
    /// node did not verify, which the store refuses, must not keep them
    /// there: past `max_blocks`, each new candidate was evicted on arrival.
    #[test]
    fn a_refused_redelivery_does_not_keep_a_certified_block() {
        let limits = BlockStoreLimits {
            keep_views: 4,
            protected_views: 2,
            max_blocks: 8,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        for view in 1..=20u32 {
            store.put(digest_n(view), vec![view as u8; 8]);
            store.certified(&digest_n(view), view.into());
            for again in 1..=view {
                store.put(digest_n(again), vec![again as u8; 8]);
            }
            store.finalized(view.into());
        }
        let proposal = digest_n(100);
        store.put(proposal, vec![0xaa; 8]);
        assert_eq!(
            store.get(&proposal),
            Some(vec![0xaa; 8]),
            "VULNERABLE: refused re-deliveries kept {} certified blocks past the window, and the \
             new proposal was evicted",
            store.usage().0
        );
        assert_eq!(held(&store, 16..=20), 5);
        // The re-sent bodies of digests the window dropped are candidates
        // again, under the caps (`max_blocks`): the two newest stay.
        assert_eq!(held(&store, 1..=15), 2);
        assert_eq!(store.usage().0, 8);
    }

    /// A member's candidate bodies of one view are held to its quota, its
    /// own oldest going first and never another sender's, even when its
    /// oldest is the first body under the leader's digest; the bodies of
    /// another view have a quota of their own.
    #[test]
    fn a_members_candidates_past_its_quota_evict_only_its_own() {
        let limits = BlockStoreLimits {
            max_sender_candidate_blocks: 4,
            max_sender_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        let contested = digest_n(50);
        store.put_from(contested, b"forged".to_vec(), b"member");
        store.put_from(contested, b"leader".to_vec(), b"leader");
        store.put_from(digest_n(1), vec![1; 1 << 10], b"leader");
        for n in 10..20u32 {
            store.put_from(digest_n(n), vec![2; 1 << 10], b"member");
        }
        assert_eq!(
            held(&store, 10..20),
            4,
            "VULNERABLE: a member's candidates of one view exceed its quota"
        );
        assert_eq!(held(&store, 16..20), 4, "its newest stay");
        assert_eq!(store.candidates(&contested), vec![b"leader".to_vec()]);
        assert_eq!(held(&store, [1]), 1);
        // An alternate it adds under the leader's digest counts as well.
        store.put_from(digest_n(1), vec![3; 1 << 10], b"member");
        assert_eq!(store.candidates(&digest_n(1)).len(), 2);
        assert_eq!(held(&store, 10..20), 3);
        // So do its bytes.
        store.put_from(digest_n(30), vec![4; 63 << 10], b"member");
        assert_eq!(
            held(&store, 10..20),
            0,
            "VULNERABLE: a member's candidate bytes of one view exceed its quota"
        );
        assert_eq!(
            store.candidates(&digest_n(1)),
            vec![vec![1; 1 << 10], vec![3; 1 << 10]]
        );
        store.observe_certificate(1);
        for n in 40..44u32 {
            store.put_from(digest_n(n), vec![5; 1 << 10], b"member");
        }
        assert_eq!(held(&store, 40..44), 4);
        assert_eq!(held(&store, [1, 30, 50]), 3, "another view's quota");
    }

    /// A member that relays the leader's body before the leader's own copy
    /// arrives holds it under its own quota; filling that quota with
    /// made-up candidates does not drop the leader's body, which stays
    /// held as the leader's.
    #[test]
    fn a_body_relayed_first_outlives_the_relaying_members_quota() {
        let limits = BlockStoreLimits {
            max_sender_candidate_blocks: 4,
            max_sender_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        let proposal = digest_n(50);
        store.put_from(proposal, b"leader".to_vec(), b"member");
        store.put_from(proposal, b"leader".to_vec(), b"leader");
        for n in 10..20u32 {
            store.put_from(digest_n(n), vec![2; 1 << 10], b"member");
        }
        assert_eq!(
            store.candidates(&proposal),
            vec![b"leader".to_vec()],
            "VULNERABLE: a member that relayed the leader's body first dropped it by filling \
             its own quota"
        );
        assert!(store.holds_unchecked_from(&proposal, b"leader", &[]));
        assert_eq!(held(&store, 10..20), 4, "its own quota still holds");
        // Held as the leader's now, it no longer counts against the member.
        assert_eq!(held(&store, 16..20), 4);
    }

    /// Over the candidate caps, the bodies of the sender holding the most
    /// go first: members that each hold more than the leader do not evict
    /// its proposal, whether they deliver before or after it, by count or by
    /// bytes, and neither does this node's own unattributed input.
    #[test]
    fn members_together_go_before_a_leader_holding_less() {
        let limits = BlockStoreLimits {
            max_candidate_blocks: 16,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        let proposal = digest_n(1);
        for round in 0..2u32 {
            for member in 0..8u32 {
                for n in 0..4u32 {
                    let made_up = digest_n(1000 + round * 100 + member * 10 + n);
                    store.put_from(made_up, vec![member as u8; 8], &member.to_be_bytes());
                }
            }
            if round == 0 {
                store.put_from(proposal, vec![0xaa; 8], b"leader");
            }
            assert_eq!(
                store.candidates(&proposal),
                vec![vec![0xaa; 8]],
                "VULNERABLE: members together evicted the leader's proposal"
            );
            assert_eq!(store.usage().0, 16);
        }
        for n in 0..64u32 {
            store.put(digest_n(3000 + n), vec![9; 8]);
        }
        assert_eq!(store.candidates(&proposal), vec![vec![0xaa; 8]]);
        let limits = BlockStoreLimits {
            max_candidate_bytes: 64 << 10,
            ..BlockStoreLimits::default()
        };
        let store = BlockStore::with_limits(limits, "test");
        store.put_from(proposal, vec![0xaa; 4 << 10], b"leader");
        for member in 0..4u32 {
            let made_up = digest_n(2000 + member);
            store.put_from(made_up, vec![member as u8; 16 << 10], &member.to_be_bytes());
        }
        assert_eq!(
            store.candidates(&proposal),
            vec![vec![0xaa; 4 << 10]],
            "VULNERABLE: members' large bodies together evicted the leader's smaller proposal"
        );
        assert_eq!(store.usage(), (4, (4 << 10) + (48 << 10)));
    }
}

#[cfg(test)]
mod liveness_tests {
    use super::*;

    /// A view's tally counts the signers behind its best-supported proposal,
    /// not the sum over proposals, so a split committee never looks like a
    /// quorum; votes repeated by one signer count once.
    #[test]
    fn view_tallies_count_distinct_signers_behind_one_proposal() {
        let liveness = Liveness::default();
        for signer in 0..5 {
            liveness.notarize(7, signer, [1; 32]);
        }
        liveness.notarize(7, 0, [1; 32]);
        for signer in 5..8 {
            liveness.notarize(7, signer, [2; 32]);
        }
        for signer in 0..3 {
            liveness.nullify(8, signer);
        }
        liveness.finalize(7, 1);
        let seen = liveness.snapshot();
        assert_eq!(
            seen.best,
            ViewTally {
                view: 7,
                notarize: 5,
                proposals: 2,
                nullify: 0,
                finalize: 1
            }
        );
        assert_eq!(
            seen.current,
            ViewTally {
                view: 8,
                notarize: 0,
                proposals: 0,
                nullify: 3,
                finalize: 0
            }
        );
        assert_eq!(seen.most_nullified, seen.current);
        assert_eq!(seen.voters, 8);
        assert_eq!(seen.notarize_votes, 9);
        // Views older than the window leave the tallies and the voter count:
        // view 7 drops out, view 8 stays.
        liveness.nullify(7 + LIVENESS_VIEWS, 9);
        let seen = liveness.snapshot();
        assert_eq!(seen.best.notarize, 0);
        assert_eq!(seen.voters, 4);
    }

    /// A view's signers name the members behind its best-supported proposal
    /// and its other votes, while the view is recent.
    #[test]
    fn view_signers_name_the_members_behind_the_best_proposal() {
        let liveness = Liveness::default();
        assert_eq!(liveness.view_signers(7), None, "no votes");
        for signer in [0, 2, 3] {
            liveness.notarize(7, signer, [1; 32]);
        }
        liveness.notarize(7, 4, [2; 32]);
        liveness.nullify(7, 4);
        liveness.nullify(7, 5);
        liveness.finalize(7, 0);
        let set = |signers: &[u32]| {
            signers
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(
            liveness.view_signers(7),
            Some(ViewSigners {
                view: 7,
                notarize: set(&[0, 2, 3]),
                nullify: set(&[4, 5]),
                finalize: set(&[0])
            }),
        );
        liveness.nullify(7 + LIVENESS_VIEWS, 1);
        assert_eq!(liveness.view_signers(7), None, "left the recent views");
    }

    /// Each step ends once per view under the last reason noted for it, and
    /// a success forgets the reasons noted before it.
    #[test]
    fn outcomes_are_counted_once_per_view_under_their_last_reason() {
        let liveness = Liveness::default();
        liveness.note(Step::Propose, 3, "parent unavailable", "not yet");
        liveness.note(
            Step::Propose,
            3,
            "leader not ready to build on the parent",
            "frame 0",
        );
        liveness.settle(Step::Propose, 3, false);
        liveness.note(Step::Propose, 4, "parent unavailable", "not yet");
        liveness.settle(Step::Propose, 4, true);
        liveness.note(
            Step::Verify,
            4,
            "pre-state root differs",
            "phase vertex adds",
        );
        liveness.settle(Step::Verify, 4, false);
        liveness.settle(Step::Verify, 5, false);
        liveness.settle(Step::Verify, 6, true);
        let decided = liveness.decisions();
        assert_eq!(decided.proposed, 1);
        assert_eq!(
            decided.declined.into_iter().collect::<Vec<_>>(),
            vec![("leader not ready to build on the parent", 1)]
        );
        assert_eq!(
            decided.last_declined.map(|o| (o.view, o.detail)),
            Some((3, "frame 0".to_string()))
        );
        assert_eq!(decided.accepted, 1);
        assert_eq!(
            decided.refused.into_iter().collect::<Vec<_>>(),
            vec![("pre-state root differs", 1), ("unexplained", 1)],
        );
        assert_eq!(decided.last_refused.map(|o| o.view), Some(5));
    }

    /// Only turns given up while behind count, with their waits: how many
    /// per interval, the middle and the longest; a turn noted behind that
    /// proposed after all, and a turn declined after its parent waits, do
    /// not. The median keeps the first waits of an interval; the count and
    /// the maximum keep all of them.
    #[test]
    fn behind_give_ups_report_their_count_median_and_max_per_interval() {
        let ms = |n: u64| TurnWait::from(std::time::Duration::from_millis(n));
        let liveness = Liveness::default();
        for (view, wait) in [(1, 30), (2, 10), (3, 20)] {
            liveness.note_behind(view, "parent unavailable", "global state sync in progress");
            liveness.settle_turn(view, false, ms(wait));
        }
        liveness.note_behind(4, "parent unavailable", "global state sync in progress");
        liveness.settle_turn(4, true, ms(900));
        liveness.note(Step::Propose, 5, "parent unavailable", "not yet");
        liveness.settle_turn(5, false, ms(3_000));
        liveness.settle_turn(6, false, ms(4_000));
        assert_eq!(
            liveness.take_behind_give_ups(),
            BehindGiveUps {
                turns: 3,
                median_ms: 20,
                max_ms: 30,
                longest: ms(30),
            },
            "turns given up while behind: count, median and max"
        );
        let decided = liveness.decisions();
        assert_eq!(decided.proposed, 1);
        assert_eq!(decided.declined.get("parent unavailable"), Some(&4));
        assert_eq!(
            liveness.take_behind_give_ups(),
            BehindGiveUps::default(),
            "each interval starts over"
        );

        let turns = BEHIND_WAIT_SAMPLES as u64 + 44;
        for view in 10..10 + turns {
            liveness.note_behind(view, "parent unavailable", "global state sync in progress");
            liveness.settle_turn(view, false, ms(view - 10));
        }
        assert_eq!(
            liveness.take_behind_give_ups(),
            BehindGiveUps {
                turns,
                median_ms: BEHIND_WAIT_SAMPLES as u64 / 2,
                max_ms: turns - 1,
                longest: ms(turns - 1),
            },
            "turns given up while behind past the kept waits"
        );
    }

    /// The longest turn given up while behind in an interval says where its
    /// wait went: pacing, the waits between its attempts, and the rest in
    /// the proposer's calls; an interval without one says nothing.
    #[test]
    fn the_longest_give_up_says_where_its_wait_went() {
        let ms = std::time::Duration::from_millis;
        let liveness = Liveness::default();
        let longest = TurnWait {
            total: ms(7_300),
            pacing: ms(4_100),
            retries: ms(500),
            attempts: 3,
        };
        for (view, wait) in [
            (1, TurnWait::from(ms(1_000))),
            (2, longest),
            (3, ms(900).into()),
        ] {
            liveness.note_behind(view, "parent unavailable", "global state sync in progress");
            liveness.settle_turn(view, false, wait);
        }
        let gave_up = liveness.take_behind_give_ups();
        assert_eq!(
            gave_up.longest, longest,
            "the longest says where its wait went"
        );
        assert_eq!(
            gave_up.longest.describe(),
            "pacing 4100 ms, retries 500 ms between 3 attempts, calls 2700 ms",
            "the longest says where its wait went"
        );
        assert_eq!(
            liveness.take_behind_give_ups().longest.describe(),
            "",
            "each interval starts over"
        );
    }

    /// Notarize votes are kept with their signatures for the recent views and
    /// returned only for a proposal whose body this node sealed.
    #[test]
    fn notarized_proposals_carry_their_votes_and_sealed_body() {
        let liveness = Liveness::default();
        liveness.evidence(7, 3, 6, [1; 32], 2, vec![0xa2]);
        assert!(liveness.notarized().is_empty(), "no block store bound");
        assert!(
            liveness
                .unbound_warned
                .load(std::sync::atomic::Ordering::Relaxed),
            "an unbound store warns once"
        );
        let store = BlockStore::new();
        liveness.bind_blocks(&store);
        liveness.evidence(7, 3, 6, [1; 32], 0, vec![0xa0]);
        liveness.evidence(7, 3, 6, [1; 32], 2, vec![0xff]);
        liveness.evidence(8, 3, 7, [2; 32], 1, vec![0xb1]);
        store.put(digest_from_identity([2; 32]), b"candidate".to_vec());
        assert!(liveness.notarized().is_empty(), "no body sealed yet");
        store.seal(digest_from_identity([1; 32]), b"body".to_vec());
        assert_eq!(
            liveness.notarized(),
            vec![NotarizedProposal {
                epoch: 3,
                view: 7,
                parent: 6,
                payload: [1; 32],
                votes: vec![(0, vec![0xa0]), (2, vec![0xa2])],
                body: b"body".to_vec(),
            }],
            "a signer's first vote stays",
        );
        let key = |view, parent, payload, signer| NotarizeKey {
            epoch: 3,
            view,
            parent,
            payload,
            signer,
        };
        assert_eq!(
            liveness.notarize_votes(|key| key.signer == 2),
            vec![
                (key(7, 6, [1; 32], 0), None),
                (key(7, 6, [1; 32], 2), Some(vec![0xa2])),
                (key(8, 7, [2; 32], 1), None),
            ],
            "every vote is listed, with only the wanted signatures, and none needs a body",
        );
        // Votes leave with their view.
        liveness.nullify(7 + LIVENESS_VIEWS, 9);
        assert!(liveness.notarized().is_empty());
        assert_eq!(liveness.notarize_votes(|_| true).len(), 1);
    }

    /// A member's real notarize vote of view 9 whose parent is view 5 (not
    /// the view before, so a swap of the two shows), with its scheme.
    fn signed_notarize() -> (
        SimplexFalconScheme,
        commonware_consensus::simplex::types::Notarize<SimplexFalconScheme, Digest>,
    ) {
        use commonware_consensus::simplex::types::{Notarize, Proposal};
        use commonware_consensus::types::{Epoch, Round, View};
        use commonware_cryptography::Signer as _;
        use commonware_utils::ordered::Set;
        use quil_types::crypto::Signer as _;
        let mut keys: Vec<_> = (0..2)
            .map(|_| {
                let key = quil_crypto::FalconSigner::generate();
                crate::falcon_base::FalconPrivateKey::from_bytes(
                    key.private_key(),
                    key.public_key(),
                )
                .unwrap()
            })
            .collect();
        keys.sort_by_key(|key| key.public_key().as_ref().to_vec());
        let participants: Set<_> = keys
            .iter()
            .map(|key| key.public_key())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let scheme = SimplexFalconScheme::signer(b"test", participants, keys[1].clone()).unwrap();
        let proposal = Proposal::new(
            Round::new(Epoch::new(3), View::new(9)),
            View::new(5),
            digest_from_identity([4; 32]),
        );
        let vote = Notarize::sign(&scheme, proposal).unwrap();
        (scheme, vote)
    }

    /// A notarize vote consensus reports keeps its round, parent view,
    /// payload, signer and signature as signed, so the vote verifies again
    /// from what [`Liveness`] returns.
    #[test]
    fn a_reported_notarize_keeps_its_round_parent_and_signature() {
        use commonware_consensus::simplex::types::Proposal;
        use commonware_consensus::types::{Epoch, Round, View};
        let (scheme, vote) = signed_notarize();
        let liveness = Liveness::default();
        liveness.keep_votes(true);
        liveness.observe(&Activity::Notarize(vote.clone()));
        let votes = liveness.notarize_votes(|_| true);
        let key = NotarizeKey {
            epoch: 3,
            view: 9,
            parent: 5,
            payload: [4; 32],
            signer: 1,
        };
        assert_eq!(
            votes,
            vec![(
                key,
                Some(vote.attestation.signature.get().unwrap().to_vec())
            )]
        );
        let listed = Proposal::new(
            Round::new(Epoch::new(key.epoch), View::new(key.view)),
            View::new(key.parent),
            digest_from_identity(key.payload),
        );
        assert!(
            scheme.verify_notarize(&listed, &vote.attestation),
            "the listed vote verifies as consensus checks it"
        );
    }

    /// A nullify vote consensus reports keeps its round and signature when
    /// presence reports ask for votes, so it verifies again from what
    /// [`Liveness`] returns; otherwise it is only counted.
    #[test]
    fn a_reported_nullify_keeps_its_round_and_signature_when_asked() {
        use commonware_consensus::simplex::types::Nullify;
        use commonware_consensus::types::{Epoch, Round, View};
        let (scheme, _) = signed_notarize();
        let vote =
            Nullify::sign::<Digest>(&scheme, Round::new(Epoch::new(3), View::new(11))).unwrap();
        let liveness = Liveness::default();
        liveness.observe(&Activity::Nullify(vote.clone()));
        assert_eq!(liveness.snapshot().nullify_votes, 1, "the vote is counted");
        assert!(
            liveness.nullify_votes(|_| true).is_empty(),
            "and its signature not kept"
        );
        liveness.keep_votes(true);
        liveness.observe(&Activity::Nullify(vote.clone()));
        let key = NullifyKey {
            epoch: 3,
            view: 11,
            signer: 1,
        };
        let signature = vote.attestation.signature.get().unwrap().to_vec();
        assert_eq!(
            liveness.nullify_votes(|_| true),
            vec![(key, Some(signature))]
        );
        assert_eq!(liveness.nullify_votes(|_| false), vec![(key, None)]);
        assert!(
            scheme.verify_nullify(&vote),
            "the listed vote verifies as consensus checks it"
        );
    }

    /// Unless presence reports ask for them, notarize votes are only
    /// counted: no signature is kept.
    #[test]
    fn notarize_signatures_are_kept_only_when_asked() {
        let (_, vote) = signed_notarize();
        let liveness = Liveness::default();
        liveness.observe(&Activity::Notarize(vote.clone()));
        assert_eq!(liveness.snapshot().notarize_votes, 1, "the vote is counted");
        assert!(
            liveness.notarize_votes(|_| true).is_empty(),
            "and its signature not kept"
        );
        assert!(liveness
            .inner
            .lock()
            .unwrap()
            .views
            .values()
            .all(|votes| votes.evidence.is_empty()));
        liveness.keep_votes(true);
        liveness.observe(&Activity::Notarize(vote));
        assert_eq!(liveness.notarize_votes(|_| true).len(), 1);
    }

    /// Liveness reads the host's bodies only while the host's store lives:
    /// a retired host's bodies are freed.
    #[test]
    fn a_dropped_block_store_is_not_kept_alive() {
        let liveness = Liveness::default();
        let store = BlockStore::new();
        liveness.bind_blocks(&store);
        liveness.evidence(7, 3, 6, [1; 32], 0, vec![0xa0]);
        store.seal(digest_from_identity([1; 32]), b"body".to_vec());
        assert_eq!(liveness.notarized().len(), 1);
        drop(store);
        assert!(
            liveness.notarized().is_empty(),
            "the bodies went with their store"
        );
    }

    /// A call that held its slot counts with its step, view and time: so far
    /// while it runs, in all once it returned, and as outliving its view in
    /// every interval it ran past it. Each interval starts over.
    #[test]
    fn a_held_call_counts_while_it_runs_and_when_it_returned() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        let secs = std::time::Duration::from_secs;
        deterministic::Runner::default().start(|context| async move {
            let liveness = Arc::new(Liveness::default());
            let call = |step, view| CallLog::new(Some(&liveness), step, view).unwrap();
            let (check, build) = (call(Step::Verify, 7), call(Step::Propose, 8));
            let start = context.current();
            let zero = std::time::Duration::ZERO;
            let checking = HeldSlot::begin(check.clone(), context.child("check"), zero, start);
            context.sleep(secs(10)).await;
            let building = HeldSlot::begin(
                build.clone(),
                context.child("build"),
                zero,
                context.current(),
            );
            check.view_ended();
            context.sleep(secs(30)).await;
            drop(building);
            // It returned just before its view's end was seen.
            build.view_ended();
            let shown = |held: HeldCalls| {
                let longest = held.longest.expect("a call held its slot");
                assert_eq!(
                    longest.cpu_ms.is_some(),
                    cfg!(target_os = "linux"),
                    "the CPU time is told where the system tells it"
                );
                (
                    (held.calls, held.outlived, held.median_ms / 1_000),
                    (longest.step, longest.view),
                    (longest.held_ms / 1_000, longest.running),
                )
            };
            assert_eq!(
                shown(liveness.take_held_calls(context.current())),
                ((2, 2, 40), (Step::Verify, 7), (40, true)),
                "running_call_uncounted: a call still running counts with its time so far"
            );
            context.sleep(secs(20)).await;
            drop(checking);
            assert_eq!(
                shown(liveness.take_held_calls(context.current())),
                ((1, 1, 60), (Step::Verify, 7), (60, false)),
                "a call that returned counts with all its time"
            );
            assert_eq!(
                liveness.take_held_calls(context.current()),
                HeldCalls::default(),
                "each interval starts over"
            );
        });
    }

    /// The median keeps the latest calls of an interval, a bounded number;
    /// the count and the longest include every call.
    #[test]
    fn the_calls_kept_for_the_median_are_bounded() {
        let (mut held, mut samples) = (HeldCalls::default(), VecDeque::new());
        let calls = HELD_CALL_SAMPLES as u64 + 10;
        for view in 0..calls {
            let call = HeldCall {
                step: Step::Verify,
                view,
                held_ms: calls - view,
                cpu_ms: None,
                running: false,
            };
            held.count(&mut samples, call, false);
        }
        assert_eq!(samples.len(), HELD_CALL_SAMPLES, "held_samples_unbounded");
        assert_eq!(samples.back(), Some(&1), "the latest stay");
        assert_eq!(held.calls, calls);
        assert_eq!(held.longest.map(|call| call.view), Some(0));
    }

    /// A call whose view ends before it returns is counted as outliving it,
    /// and its slot is free once it returned. Here the view ends at once, so
    /// the call was not long. Control: `QUIL_MUTATION_BRIEF_CALL_IS_SLOW`.
    #[test]
    fn a_call_past_its_views_end_is_counted_as_outliving_it() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        deterministic::Runner::default().start(|context| async move {
            let liveness = Arc::new(Liveness::default());
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let (mut view, ended) = oneshot::channel::<()>();
            {
                let log = CallLog::new(Some(&liveness), Step::Propose, 9);
                let call = on_own_thread(context.child("call"), &slots, &mut view, log, || ());
                futures::pin_mut!(call);
                // It takes the slot and starts its call, which this runtime
                // runs only once this task waits.
                assert!(futures::poll!(call.as_mut()).is_pending());
                drop(ended);
                assert_eq!(call.await, Err(BRIEF_CALL), "brief_call_named_slow");
            }
            context.sleep(std::time::Duration::from_secs(1)).await;
            assert_eq!(slots.available_permits(), 1, "the call returned");
            let held = liveness.take_held_calls(context.current());
            assert_eq!((held.calls, held.outlived), (1, 1), "outlived_uncounted");
            let longest = held.longest.expect("the call held its slot");
            assert_eq!((longest.step, longest.view), (Step::Propose, 9));
            assert_eq!(held.long_builds, 0, "it was not long");
        });
    }

    /// A call that still blocks a second after it was asked for, when its view
    /// ends, outlasted the view.
    #[test]
    fn a_call_blocking_its_view_for_long_outlasted_it() {
        use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
        cw_tokio::Runner::default().start(|context| async move {
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let (mut view, ended) = oneshot::channel::<()>();
            let (release, blocked) = std::sync::mpsc::channel::<()>();
            let call = on_own_thread(context.child("call"), &slots, &mut view, None, move || {
                let _ = blocked.recv();
            });
            futures::pin_mut!(call);
            assert!(futures::poll!(call.as_mut()).is_pending());
            context.sleep(LONG_CALL).await;
            drop(ended);
            assert_eq!(call.await, Err(CALL_OUTLASTED_VIEW));
            drop(release);
        });
    }

    /// A view that ends while its call waits for a slot was lost to the wait
    /// only when that was long; 166 ms is the wait a mainnet line once blamed
    /// slow calls for. Either wait is counted. Control:
    /// `QUIL_MUTATION_BRIEF_WAIT_IS_SLOW`.
    #[test]
    fn only_a_long_wait_for_a_slot_is_named_as_what_lost_the_view() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        for (ms, reason) in [
            (166, BRIEF_SLOT_WAIT),
            (900, BRIEF_SLOT_WAIT),
            (1_000, NO_CALL_SLOT),
        ] {
            deterministic::Runner::default().start(|context| async move {
                let liveness = Arc::new(Liveness::default());
                let slots = Arc::new(tokio::sync::Semaphore::new(0));
                let (mut view, ended) = oneshot::channel::<()>();
                let log = CallLog::new(Some(&liveness), Step::Verify, 9);
                let call = on_own_thread(context.child("call"), &slots, &mut view, log, || ());
                futures::pin_mut!(call);
                assert!(futures::poll!(call.as_mut()).is_pending());
                context.sleep(std::time::Duration::from_millis(ms)).await;
                drop(ended);
                assert_eq!(call.await, Err(reason), "brief_wait_named_slow: {ms} ms");
                let held = liveness.take_held_calls(context.current());
                assert_eq!(held.calls, 0);
                assert!(
                    (ms..ms + 50).contains(&held.longest_wait_ms),
                    "{held:?} after {ms} ms"
                );
            });
        }
    }

    /// Defers every ask by a second, noting `why` when it has a reason.
    struct AlwaysDefers {
        liveness: Arc<Liveness>,
        why: Option<&'static str>,
    }
    impl AlwaysDefers {
        fn defer(&self, step: Step, view: u64) -> Deferral {
            if let Some(why) = self.why {
                self.liveness.note(step, view, why, "");
            }
            std::time::Duration::from_secs(1).into()
        }
    }
    impl GlobalProposer for AlwaysDefers {
        fn propose(&self, _: u64, _: Digest) -> Option<(Digest, Vec<u8>)> {
            None
        }
        fn verify(&self, _: u64, _: Digest, _: Digest, _: Option<Vec<u8>>) -> bool {
            false
        }
        fn propose_or_defer(
            &self,
            context: ProposalContext,
        ) -> Result<Option<(Digest, Vec<u8>)>, Deferral> {
            Err(self.defer(Step::Propose, context.view))
        }
        fn verify_or_defer(
            &self,
            context: ProposalContext,
            _: Digest,
            _: Option<Vec<u8>>,
        ) -> Result<bool, Deferral> {
            Err(self.defer(Step::Verify, context.view))
        }
    }

    /// A view that ends half a second into a wait for a call slot was lost to
    /// what its turn or vote waited for before: 5 s for the block, or the
    /// second an earlier try was deferred for. Control:
    /// `QUIL_MUTATION_BRIEF_SLOT_WAIT_HIDES_WAIT`.
    #[test]
    fn a_brief_slot_wait_names_the_longer_wait_before_it() {
        use commonware_consensus::types::{Epoch, Round, View};
        use commonware_cryptography::Signer as _;
        use commonware_math::algebra::Random as _;
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        let ms = std::time::Duration::from_millis;
        let why = "parent executing here";
        for (step, late_block, noted, reason) in [
            (Step::Verify, true, None, BLOCK_AFTER_VIEW),
            (Step::Verify, false, Some(why), why),
            (Step::Verify, false, None, ENDED_BETWEEN_TRIES),
            (Step::Propose, false, Some(why), why),
            (Step::Propose, false, None, ENDED_BETWEEN_TRIES),
        ] {
            deterministic::Runner::default().start(|context| async move {
                let liveness = Arc::new(Liveness::default());
                let store = BlockStore::new();
                let digest = digest_from_identity([7; 32]);
                let proposer = AlwaysDefers {
                    liveness: liveness.clone(),
                    why: noted,
                };
                let mut automaton = FalconAutomaton::new(
                    context.child("automaton"),
                    Arc::new(proposer),
                    store.clone(),
                )
                .with_liveness(Some(liveness.clone()));
                let slots = automaton.slots.clone();
                let take_slots = || slots.clone().acquire_many_owned(CALL_SLOTS as u32);
                let mut taken = None;
                if late_block {
                    taken = Some(take_slots().await.unwrap());
                } else {
                    store.put(digest, vec![7]);
                }
                let at = Context {
                    round: Round::new(Epoch::new(1), View::new(6)),
                    leader: crate::falcon_base::FalconPrivateKey::random(
                        commonware_utils::test_rng(),
                    )
                    .public_key(),
                    parent: (View::new(5), digest_from_identity([1; 32])),
                };
                let (turn, vote) = match step {
                    Step::Propose => (Some(automaton.propose(at).await), None),
                    Step::Verify => (None, Some(automaton.verify(at, digest).await)),
                };
                if late_block {
                    context.sleep(ms(5_000)).await;
                    store.put(digest, vec![7]);
                    context.sleep(ms(500)).await;
                } else {
                    // The first try was deferred; the next finds no slot.
                    context.sleep(ms(500)).await;
                    taken = Some(take_slots().await.unwrap());
                    context.sleep(ms(1_000)).await;
                }
                drop((turn, vote));
                context.sleep(ms(100)).await;
                drop(taken);
                let case = format!("{step:?}, late block {late_block}, noted {noted:?}");
                let waited = liveness.take_held_calls(context.current()).longest_wait_ms;
                assert!((300..1_000).contains(&waited), "{case}: {waited} ms");
                let decisions = liveness.decisions();
                let lost = match step {
                    Step::Propose => decisions.declined,
                    Step::Verify => decisions.refused,
                };
                assert_eq!(
                    lost.into_keys().collect::<Vec<_>>(),
                    [reason],
                    "brief_slot_wait_hides_wait: {case}"
                );
            });
        }
    }

    /// A view that is over before its call asks for a slot waited for none:
    /// the slots are free, and no wait is counted. Control:
    /// `QUIL_MUTATION_ENDED_VIEW_IS_SLOT_WAIT`.
    #[test]
    fn a_view_over_before_its_call_asks_is_no_slot_wait() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        deterministic::Runner::default().start(|context| async move {
            let liveness = Arc::new(Liveness::default());
            let slots = Arc::new(tokio::sync::Semaphore::new(CALL_SLOTS));
            let (mut view, ended) = oneshot::channel::<()>();
            drop(ended);
            let log = CallLog::new(Some(&liveness), Step::Verify, 9);
            let answer = on_own_thread(context.child("call"), &slots, &mut view, log, || ()).await;
            assert_eq!(
                answer,
                Err(REACHED_TOO_LATE),
                "ended_view_counted_as_slot_wait"
            );
            assert_eq!(
                liveness.take_held_calls(context.current()),
                HeldCalls::default()
            );
        });
    }

    /// The time of each step adds up over every stretch of it, with the
    /// running one's so far, and the largest of them and the slot wait is
    /// named. Control: `QUIL_MUTATION_STEP_COUNTS_ONCE`.
    #[test]
    fn a_builds_steps_add_up_and_the_largest_is_named() {
        let ms = std::time::Duration::from_millis;
        let at = |elapsed, cpu| (ms(elapsed), Some(ms(cpu)));
        let mut times = StepTimes::new(true);
        times.enter(BuildStep::Collect, at(5, 1));
        times.enter(BuildStep::Outlook, at(105, 101));
        times.enter(BuildStep::Collect, at(505, 301));
        times.enter(BuildStep::Proofs, at(905, 401));
        let steps = times.read(at(1_000, 406));
        let time = |ms, cpu_ms| {
            Some(StepTime {
                ms,
                cpu_ms: Some(cpu_ms),
            })
        };
        let build = HeldBuild {
            held_ms: 1_000,
            waited_ms: 450,
            steps,
        };
        assert_eq!(build.step(BuildStep::Other), time(5, 1));
        assert_eq!(
            build.step(BuildStep::Collect),
            time(500, 200),
            "step_not_summed"
        );
        assert_eq!(build.step(BuildStep::Outlook), time(400, 200));
        assert_eq!(build.step(BuildStep::Proofs), time(95, 5));
        assert_eq!(build.step(BuildStep::StateRead), None, "never came to it");
        assert_eq!(build.largest(), ("collect", time(500, 200).unwrap()));
        let waited = HeldBuild {
            waited_ms: 501,
            ..build
        };
        assert_eq!(
            waited.largest(),
            (
                "slot wait",
                StepTime {
                    ms: 501,
                    cpu_ms: None
                }
            )
        );
        // No CPU time where the system tells none.
        let mut blind = StepTimes::new(false);
        blind.enter(BuildStep::Collect, (ms(5), None));
        let steps = blind.read((ms(9), None));
        assert_eq!(
            steps[BuildStep::Collect as usize],
            Some(StepTime {
                ms: 4,
                cpu_ms: None
            })
        );
    }

    /// The longest build is kept with its wait and steps beside a check that
    /// held its slot longer, and a shorter build does not replace it. Control:
    /// `QUIL_MUTATION_BUILD_ONLY_IF_LONGEST_CALL`.
    #[test]
    fn the_longest_build_is_kept_beside_a_longer_check() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        let secs = std::time::Duration::from_secs;
        deterministic::Runner::default().start(|context| async move {
            let liveness = Arc::new(Liveness::default());
            for (step, held, came_to) in [
                (Step::Verify, 9, BuildStep::Proofs),
                (Step::Propose, 3, BuildStep::Outlook),
                (Step::Propose, 1, BuildStep::Collect),
            ] {
                let log = CallLog::new(Some(&liveness), step, held).unwrap();
                let now = context.current();
                let slot = HeldSlot::begin(log, context.child("call"), secs(held * 2), now);
                build_step(came_to);
                context.sleep(secs(held)).await;
                drop(slot);
                // No build runs here any more.
                build_step(BuildStep::StoreWrite);
            }
            let held = liveness.take_held_calls(context.current());
            assert_eq!(held.longest.map(|call| call.step), Some(Step::Verify));
            assert_eq!(held.longest_wait_ms, 18_000);
            let build = held.longest_build.expect("longest_build_lost");
            assert_eq!((build.held_ms / 1_000, build.waited_ms), (3, 6_000));
            let came_to: Vec<_> = BuildStep::ALL
                .into_iter()
                .filter(|step| build.step(*step).is_some())
                .collect();
            assert_eq!(came_to, [BuildStep::Other, BuildStep::Outlook]);
        });
    }

    /// A view's end seen only after its call returned and was taken is not
    /// counted against the next interval, which has not counted the call.
    #[test]
    fn a_view_end_seen_after_its_call_was_taken_counts_nowhere() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        deterministic::Runner::default().start(|context| async move {
            let liveness = Arc::new(Liveness::default());
            let call = |step, view| CallLog::new(Some(&liveness), step, view).unwrap();
            let late = call(Step::Verify, 7);
            let zero = std::time::Duration::ZERO;
            let checking =
                HeldSlot::begin(late.clone(), context.child("late"), zero, context.current());
            context.sleep(std::time::Duration::from_secs(10)).await;
            drop(checking);
            let taken = liveness.take_held_calls(context.current());
            assert_eq!((taken.calls, taken.outlived), (1, 0));
            late.view_ended();
            let next = liveness.take_held_calls(context.current());
            assert_eq!((next.calls, next.outlived), (0, 0), "outlived_beyond_calls");
            // An end seen in the call's own interval still counts, by the
            // time the call took.
            let build = call(Step::Propose, 8);
            let building = HeldSlot::begin(
                build.clone(),
                context.child("build"),
                zero,
                context.current(),
            );
            context.sleep(LONG_CALL).await;
            drop(building);
            build.view_ended();
            let last = liveness.take_held_calls(context.current());
            assert_eq!((last.calls, last.outlived, last.long_builds), (1, 1, 1));
        });
    }

    /// The steps named are those of the long calls that outlived their view,
    /// not of every call; without one, that of the longest, and none when no
    /// call was long. Control: `QUIL_MUTATION_SHORT_CALLS_ARE_BLAMED`.
    #[test]
    fn the_steps_that_held_the_slots_are_named() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        let millis = std::time::Duration::from_millis;
        let (check, build) = (Step::Verify, Step::Propose);
        let mut named = Vec::new();
        for calls in [
            // Each call's step, milliseconds and whether it outlived its view.
            &[(check, 9_000, true), (build, 1_000, false)][..],
            &[(build, 9_000, true), (check, 1_000, false)],
            &[(check, 1_000, true), (build, 9_000, true)],
            &[(check, 9_000, false), (build, 1_000, false)],
            &[(check, 1_000, false), (build, 9_000, false)],
            &[(check, 50, true), (build, 9_000, false)],
            &[(check, 190, true), (build, 900, true)],
            &[],
        ] {
            let held = deterministic::Runner::default().start(|context| async move {
                let liveness = Arc::new(Liveness::default());
                for (step, held, outlived) in calls {
                    let log = CallLog::new(Some(&liveness), *step, 7).unwrap();
                    let now = context.current();
                    let slot = HeldSlot::begin(log.clone(), context.child("call"), millis(0), now);
                    context.sleep(millis(*held)).await;
                    if *outlived {
                        log.view_ended();
                    }
                    drop(slot);
                }
                liveness.take_held_calls(context.current())
            });
            named.push(held.holders());
        }
        assert_eq!(
            named,
            [
                Some("proposal checks"),
                Some("proposal builds"),
                Some("proposal checks and builds"),
                Some("proposal checks"),
                Some("proposal builds"),
                Some("proposal builds"),
                None,
                None,
            ],
            "holding_step_misnamed"
        );
    }

    #[test]
    fn blocked_messages_are_counted_with_their_distinct_peers() {
        use commonware_cryptography::Signer as _;
        use commonware_math::algebra::Random as _;
        use commonware_p2p::Blocker as _;
        let liveness = Arc::new(Liveness::default());
        let mut blocker = CountingBlocker::new(Some(liveness.clone()));
        let peers: Vec<_> = (0..2)
            .map(|_| {
                crate::falcon_base::FalconPrivateKey::random(commonware_utils::test_rng())
                    .public_key()
            })
            .collect();
        for peer in [&peers[0], &peers[0], &peers[1]] {
            blocker.block((*peer).clone());
        }
        let seen = liveness.snapshot();
        assert_eq!((seen.blocked, seen.blocked_peers), (3, 2));
    }
}

#[cfg(test)]
mod block_store_flood_reproducer {
    use super::*;

    fn candidate(n: u32) -> Digest {
        let mut identity = [0u8; 32];
        identity[..4].copy_from_slice(&n.to_be_bytes());
        identity[31] = 0xf1;
        digest_from_identity(identity)
    }

    /// A peer that sends GLOBAL blocks under distinct digests (any decodable
    /// frame with a fresh `output`) has each stored as a candidate. The store
    /// must stay bounded (at most 1024 candidates by default) and keep the
    /// verified block consensus still needs.
    #[test]
    fn reproduces_unbounded_candidate_flood() {
        let store = BlockStore::new();
        let verified = candidate(0);
        store.seal(verified, vec![1; 1024]);
        let flood: u32 = 4096;
        for n in 1..=flood {
            store.put(candidate(n), vec![2; 64]);
        }
        let held = (1..=flood)
            .filter(|n| store.get(&candidate(*n)).is_some())
            .count();
        assert!(
            held <= 1024,
            "block store grows without bound: it holds all {held} of {flood} flooded peer \
             candidates"
        );
        assert!(
            store.get(&candidate(flood)).is_some(),
            "the newest candidate was evicted before older flood candidates"
        );
        assert_eq!(
            store.get_with_verification(&verified),
            Some((vec![1; 1024], true)),
            "the flood displaced the verified block"
        );
    }
}
